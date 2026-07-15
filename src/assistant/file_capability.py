"""FD-scoped, review-gated access to small local text files.

This module intentionally has no API that accepts an absolute path.  A trusted
caller first opens a directory or file and turns that descriptor into a grant;
only then can untrusted relative names be considered.  Directory traversal is
performed exclusively with Linux ``openat2(2)`` and its strictest useful
resolution flags.  There is deliberately no compatibility fallback.

Patch application is a replacement operation, never an in-place write.  The
replacement is reviewed as immutable data, written to a private same-directory
staging file, fsynced, and atomically exchanged with the reviewed inode.  The
displaced object is checked after that exchange, closing the final pathname
race before the operation is committed.
"""

from __future__ import annotations

from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
import difflib
import errno
import hashlib
import hmac
import math
import os
import platform
import secrets
import stat
import struct
import threading
import time
import unicodedata
from collections.abc import Iterator
from types import TracebackType
from typing import Final


MAX_FILE_BYTES: Final = 1_048_576
MAX_DIFF_BYTES: Final = 4_194_304
DEFAULT_UNDO_TTL_SECONDS: Final = 300.0
MAX_UNDO_TTL_SECONDS: Final = 900.0

_AT_FDCWD: Final = -100
_RESOLVE_NO_XDEV: Final = 0x01
_RESOLVE_NO_MAGICLINKS: Final = 0x02
_RESOLVE_NO_SYMLINKS: Final = 0x04
_RESOLVE_BENEATH: Final = 0x08
_REQUIRED_RESOLVE: Final = (
    _RESOLVE_BENEATH
    | _RESOLVE_NO_MAGICLINKS
    | _RESOLVE_NO_SYMLINKS
    | _RESOLVE_NO_XDEV
)
_RENAME_EXCHANGE: Final = 0x02
_STAGE_ATTEMPTS: Final = 16
_DIGEST_DOMAIN: Final = b"aios-file-patch-review-v1"


class FileCapabilityError(RuntimeError):
    """Base class for a fail-closed file capability error."""


class CapabilityUnavailable(FileCapabilityError):
    """The kernel cannot enforce the required pathname policy."""


class InvalidGrant(FileCapabilityError):
    """An FD is closed, of the wrong kind, or no longer matches its grant."""


class PathRejected(FileCapabilityError):
    """A relative path is malformed or cannot be resolved safely."""


class UnsupportedFile(FileCapabilityError):
    """The granted object is not a bounded, regular UTF-8 text file."""


class FileTooLarge(UnsupportedFile):
    """File content exceeds the hard byte limit."""


class NotTextFile(UnsupportedFile):
    """File content is not accepted UTF-8 text."""


class StaleReview(FileCapabilityError):
    """The reviewed object or action changed before application."""


class ApprovalMismatch(FileCapabilityError):
    """The approval token is not the exact reviewed action digest."""


class UndoExpired(FileCapabilityError):
    """The short undo window has elapsed."""


class AtomicityError(FileCapabilityError):
    """An atomic replacement could not be completed or safely rolled back."""


class _OpenHow(ctypes.Structure):
    _fields_ = [
        ("flags", ctypes.c_uint64),
        ("mode", ctypes.c_uint64),
        ("resolve", ctypes.c_uint64),
    ]


def _openat2_number() -> int | None:
    if platform.system() != "Linux":
        return None
    # openat2 was assigned 437 in the generic table used by all architectures
    # supported by this image.  Unknown architectures fail closed instead of
    # guessing a syscall number.
    machine = platform.machine().casefold()
    if machine in {
        "aarch64",
        "arm64",
        "armv7l",
        "i386",
        "i486",
        "i586",
        "i686",
        "ppc64",
        "ppc64le",
        "riscv64",
        "s390x",
        "x86_64",
    }:
        return 437
    return None


_OPENAT2_NR = _openat2_number()
_LIBC = ctypes.CDLL(None, use_errno=True)
_LIBC.syscall.restype = ctypes.c_long
_RENAMEAT2 = getattr(_LIBC, "renameat2", None)
if _RENAMEAT2 is not None:
    _RENAMEAT2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    _RENAMEAT2.restype = ctypes.c_int


def _openat2_raw(dir_fd: int, path: bytes, flags: int, mode: int = 0) -> int:
    number = _OPENAT2_NR
    if number is None:
        raise CapabilityUnavailable("required Linux openat2 confinement is unavailable")
    if not path or b"\x00" in path:
        raise PathRejected("relative path is not safe")
    how = _OpenHow(flags=flags, mode=mode, resolve=_REQUIRED_RESOLVE)
    ctypes.set_errno(0)
    result = _LIBC.syscall(
        ctypes.c_long(number),
        ctypes.c_int(dir_fd),
        ctypes.c_char_p(path),
        ctypes.byref(how),
        ctypes.c_size_t(ctypes.sizeof(how)),
    )
    if result >= 0:
        fd = int(result)
        os.set_inheritable(fd, False)
        return fd
    error = ctypes.get_errno()
    if error in {errno.ENOSYS, errno.E2BIG, errno.EINVAL}:
        raise CapabilityUnavailable("required Linux openat2 confinement is unavailable")
    raise OSError(error, os.strerror(error))


def _probe_openat2() -> None:
    try:
        probe = _openat2_raw(
            _AT_FDCWD,
            b".",
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
        )
    except CapabilityUnavailable:
        raise
    except OSError as exc:
        raise CapabilityUnavailable(
            "required Linux openat2 confinement cannot be enforced"
        ) from exc
    else:
        os.close(probe)


def _duplicate_fd(fd: int) -> int:
    if isinstance(fd, bool) or not isinstance(fd, int):
        raise TypeError("grant source must be an open integer file descriptor")
    try:
        duplicate = os.dup(fd)
        os.set_inheritable(duplicate, False)
        return duplicate
    except OSError as exc:
        raise InvalidGrant("grant source is not an open file descriptor") from exc


def _grant_signature(metadata: os.stat_result) -> tuple[int, int, int]:
    return (metadata.st_dev, metadata.st_ino, metadata.st_mode)


class DirectoryGrant:
    """An owned duplicate of a trusted, already-open non-root directory FD."""

    __slots__ = (
        "_closed",
        "_fd",
        "_identity",
        "_lock",
        "_signature",
    )

    def __init__(self, fd: int) -> None:
        _probe_openat2()
        duplicate = _duplicate_fd(fd)
        try:
            metadata = os.fstat(duplicate)
            if not stat.S_ISDIR(metadata.st_mode):
                raise InvalidGrant("directory grant requires a directory descriptor")
            root = os.stat("/", follow_symlinks=False)
            if (metadata.st_dev, metadata.st_ino) == (root.st_dev, root.st_ino):
                raise InvalidGrant("filesystem root cannot be granted")
            probe = _openat2_raw(
                duplicate,
                b".",
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
            )
            try:
                if _grant_signature(os.fstat(probe)) != _grant_signature(metadata):
                    raise InvalidGrant("directory grant identity could not be verified")
            finally:
                os.close(probe)
        except BaseException:
            os.close(duplicate)
            raise
        self._fd = duplicate
        self._signature = _grant_signature(metadata)
        self._identity = secrets.token_bytes(32)
        self._closed = False
        self._lock = threading.RLock()

    @property
    def closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                os.close(self._fd)
                self._fd = -1
                self._closed = True

    def __enter__(self) -> DirectoryGrant:
        with self._lock:
            _verify_directory_grant(self)
        return self

    def __exit__(
        self,
        _exception_type: type[BaseException] | None,
        _exception: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"DirectoryGrant(closed={self._closed})"

    def __del__(self) -> None:
        try:
            self.close()
        except (AttributeError, OSError):
            pass


class FileGrant:
    """An owned duplicate of a trusted, already-open regular-file FD."""

    __slots__ = (
        "_closed",
        "_fd",
        "_identity",
        "_lock",
        "_signature",
    )

    def __init__(self, fd: int) -> None:
        _probe_openat2()
        duplicate = _duplicate_fd(fd)
        try:
            metadata = os.fstat(duplicate)
            if not stat.S_ISREG(metadata.st_mode):
                raise InvalidGrant("file grant requires a regular-file descriptor")
        except BaseException:
            os.close(duplicate)
            raise
        self._fd = duplicate
        self._signature = _grant_signature(metadata)
        self._identity = secrets.token_bytes(32)
        self._closed = False
        self._lock = threading.RLock()

    @property
    def closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                os.close(self._fd)
                self._fd = -1
                self._closed = True

    def __enter__(self) -> FileGrant:
        with self._lock:
            _verify_file_grant(self)
        return self

    def __exit__(
        self,
        _exception_type: type[BaseException] | None,
        _exception: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"FileGrant(closed={self._closed})"

    def __del__(self) -> None:
        try:
            self.close()
        except (AttributeError, OSError):
            pass


def _verify_directory_grant(grant: DirectoryGrant) -> os.stat_result:
    if grant._closed:
        raise InvalidGrant("directory grant is closed")
    try:
        metadata = os.fstat(grant._fd)
    except OSError as exc:
        raise InvalidGrant("directory grant is no longer valid") from exc
    if not stat.S_ISDIR(metadata.st_mode):
        raise InvalidGrant("directory grant no longer refers to a directory")
    if _grant_signature(metadata) != grant._signature:
        raise InvalidGrant("directory grant metadata changed")
    return metadata


def _verify_file_grant(grant: FileGrant) -> os.stat_result:
    if grant._closed:
        raise InvalidGrant("file grant is closed")
    try:
        metadata = os.fstat(grant._fd)
    except OSError as exc:
        raise InvalidGrant("file grant is no longer valid") from exc
    if not stat.S_ISREG(metadata.st_mode):
        raise InvalidGrant("file grant no longer refers to a regular file")
    if _grant_signature(metadata) != grant._signature:
        raise InvalidGrant("file grant metadata changed")
    return metadata


def _validate_limit(max_bytes: int) -> int:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
        raise TypeError("max_bytes must be an integer")
    if max_bytes < 1 or max_bytes > MAX_FILE_BYTES:
        raise ValueError("max_bytes is outside the capability's hard bounds")
    return max_bytes


def _relative_path(value: str) -> tuple[str, tuple[str, ...]]:
    if not isinstance(value, str):
        raise TypeError("relative path must be text")
    if not value or value.startswith("/") or "\x00" in value:
        raise PathRejected("relative path is not safe")
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise PathRejected("relative path is not valid UTF-8") from exc
    if len(encoded) > 4_096:
        raise PathRejected("relative path exceeds the capability limit")
    components = tuple(value.split("/"))
    if any(component in {"", ".", ".."} for component in components):
        raise PathRejected("relative path is not safe")
    if any(len(component.encode("utf-8")) > 255 for component in components):
        raise PathRejected("relative path component exceeds the capability limit")
    return value, components


def _open_relative(dir_fd: int, relative_path: str, flags: int) -> int:
    return _openat2_raw(dir_fd, relative_path.encode("utf-8"), flags | os.O_CLOEXEC)


def _open_parent(
    grant: DirectoryGrant,
    components: tuple[str, ...],
) -> tuple[int, str]:
    basename = components[-1]
    if len(components) == 1:
        path = "."
    else:
        path = "/".join(components[:-1])
    parent_fd = _open_relative(
        grant._fd,
        path,
        os.O_RDONLY | os.O_DIRECTORY,
    )
    metadata = os.fstat(parent_fd)
    if not stat.S_ISDIR(metadata.st_mode):
        os.close(parent_fd)
        raise PathRejected("relative parent is not a directory")
    return parent_fd, basename


def _metadata_signature(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _validate_text(data: bytes, max_bytes: int) -> str:
    if len(data) > max_bytes:
        raise FileTooLarge("file exceeds the capability byte limit")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise NotTextFile("file is not valid UTF-8 text") from exc
    for character in text:
        if unicodedata.category(character) == "Cc" and character not in "\t\n\r\f":
            raise NotTextFile("file contains binary control data")
    return text


@dataclass(frozen=True, slots=True, repr=False)
class _LoadedFile:
    data: bytes
    text: str
    metadata: os.stat_result
    sha256: str


def _read_regular(fd: int, max_bytes: int) -> _LoadedFile:
    try:
        before = os.fstat(fd)
    except OSError as exc:
        raise UnsupportedFile("file descriptor cannot be inspected") from exc
    if not stat.S_ISREG(before.st_mode):
        raise UnsupportedFile("only regular files can be read")
    if before.st_size > max_bytes:
        raise FileTooLarge("file exceeds the capability byte limit")

    chunks: list[bytes] = []
    offset = 0
    while offset <= max_bytes:
        try:
            block = os.pread(fd, min(65_536, max_bytes + 1 - offset), offset)
        except OSError as exc:
            raise UnsupportedFile("regular file could not be read") from exc
        if not block:
            break
        chunks.append(block)
        offset += len(block)
        if offset > max_bytes:
            raise FileTooLarge("file exceeds the capability byte limit")
    data = b"".join(chunks)
    try:
        after = os.fstat(fd)
    except OSError as exc:
        raise StaleReview("file changed while it was read") from exc
    if _metadata_signature(before) != _metadata_signature(after):
        raise StaleReview("file changed while it was read")
    if len(data) != after.st_size:
        raise StaleReview("file size changed while it was read")
    text = _validate_text(data, max_bytes)
    return _LoadedFile(
        data=data,
        text=text,
        metadata=after,
        sha256=hashlib.sha256(data).hexdigest(),
    )


def read_text(
    grant: DirectoryGrant | FileGrant,
    relative_path: str | None = None,
    *,
    max_bytes: int = MAX_FILE_BYTES,
) -> str:
    """Read bounded UTF-8 text through a pre-authorized descriptor grant.

    A directory grant requires one canonical relative path.  A file grant
    accepts no path at all, preventing a model-provided name from expanding
    the authority of an already-open file descriptor.
    """

    limit = _validate_limit(max_bytes)
    if isinstance(grant, FileGrant):
        if relative_path is not None:
            raise PathRejected("a file grant does not accept a path")
        with grant._lock:
            _verify_file_grant(grant)
            return _read_regular(grant._fd, limit).text
    if not isinstance(grant, DirectoryGrant):
        raise TypeError("grant must be a DirectoryGrant or FileGrant")
    if relative_path is None:
        raise PathRejected("a directory grant requires a relative path")
    _path, components = _relative_path(relative_path)
    with grant._lock:
        _verify_directory_grant(grant)
        try:
            parent_fd, basename = _open_parent(grant, components)
            try:
                target_fd = _open_relative(parent_fd, basename, os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    return _read_regular(target_fd, limit).text
                finally:
                    os.close(target_fd)
            finally:
                os.close(parent_fd)
        except CapabilityUnavailable:
            raise
        except UnsupportedFile:
            raise
        except OSError as exc:
            raise PathRejected("relative file cannot be resolved safely") from exc


@dataclass(frozen=True, slots=True, repr=False)
class FileReview:
    """Immutable, content-bearing proposal that must receive exact approval."""

    relative_path: str
    st_dev: int
    st_ino: int
    st_mode: int
    st_size: int
    st_mtime_ns: int
    st_ctime_ns: int
    base_sha256: str
    proposed_bytes: bytes
    diff: str
    action_digest: str
    _grant_identity: bytes
    _parent_dev: int
    _parent_ino: int
    _parent_mode: int
    _max_bytes: int

    @property
    def proposed_text(self) -> str:
        return self.proposed_bytes.decode("utf-8")

    def __repr__(self) -> str:
        return (
            "FileReview("
            f"base_bytes={self.st_size}, proposed_bytes={len(self.proposed_bytes)}"
            ")"
        )


def _digest_fields(fields: tuple[bytes, ...]) -> str:
    digest = hashlib.sha256()
    digest.update(_DIGEST_DOMAIN)
    for field in fields:
        digest.update(struct.pack(">Q", len(field)))
        digest.update(field)
    return digest.hexdigest()


def _review_digest(review: FileReview) -> str:
    return _digest_fields(
        (
            review._grant_identity,
            review.relative_path.encode("utf-8"),
            str(review.st_dev).encode("ascii"),
            str(review.st_ino).encode("ascii"),
            str(review.st_mode).encode("ascii"),
            str(review.st_size).encode("ascii"),
            str(review.st_mtime_ns).encode("ascii"),
            str(review.st_ctime_ns).encode("ascii"),
            review.base_sha256.encode("ascii"),
            review.proposed_bytes,
            review.diff.encode("utf-8"),
            str(review._parent_dev).encode("ascii"),
            str(review._parent_ino).encode("ascii"),
            str(review._parent_mode).encode("ascii"),
            str(review._max_bytes).encode("ascii"),
        )
    )


def _proposed_bytes(value: str | bytes, max_bytes: int) -> tuple[bytes, str]:
    if isinstance(value, str):
        try:
            data = value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise NotTextFile("proposed content is not valid UTF-8 text") from exc
    elif isinstance(value, bytes):
        data = value
    else:
        raise TypeError("proposed content must be text or bytes")
    return data, _validate_text(data, max_bytes)


def _unified_diff(before: str, after: str) -> str:
    diff = "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile="before",
            tofile="after",
            lineterm="\n",
        )
    )
    if len(diff.encode("utf-8")) > MAX_DIFF_BYTES:
        raise FileTooLarge("review diff exceeds the capability byte limit")
    return diff


def review_patch(
    grant: DirectoryGrant,
    relative_path: str,
    proposed_content: str | bytes,
    *,
    max_bytes: int = MAX_FILE_BYTES,
) -> FileReview:
    """Create an immutable replacement review without changing the file."""

    if not isinstance(grant, DirectoryGrant):
        raise TypeError("patch review requires a DirectoryGrant")
    limit = _validate_limit(max_bytes)
    canonical_path, components = _relative_path(relative_path)
    proposed, proposed_text = _proposed_bytes(proposed_content, limit)
    with grant._lock:
        _verify_directory_grant(grant)
        try:
            parent_fd, basename = _open_parent(grant, components)
            try:
                parent = os.fstat(parent_fd)
                target_fd = _open_relative(parent_fd, basename, os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    loaded = _read_regular(target_fd, limit)
                finally:
                    os.close(target_fd)
            finally:
                os.close(parent_fd)
        except CapabilityUnavailable:
            raise
        except UnsupportedFile:
            raise
        except OSError as exc:
            raise PathRejected("relative file cannot be resolved safely") from exc
        if loaded.data == proposed:
            raise FileCapabilityError("proposed content is unchanged")
        metadata = loaded.metadata
        review = FileReview(
            relative_path=canonical_path,
            st_dev=metadata.st_dev,
            st_ino=metadata.st_ino,
            st_mode=metadata.st_mode,
            st_size=metadata.st_size,
            st_mtime_ns=metadata.st_mtime_ns,
            st_ctime_ns=metadata.st_ctime_ns,
            base_sha256=loaded.sha256,
            proposed_bytes=proposed,
            diff=_unified_diff(loaded.text, proposed_text),
            action_digest="",
            _grant_identity=grant._identity,
            _parent_dev=parent.st_dev,
            _parent_ino=parent.st_ino,
            _parent_mode=parent.st_mode,
            _max_bytes=limit,
        )
        object.__setattr__(review, "action_digest", _review_digest(review))
        return review


class UndoArtifact:
    """A private, unlinked snapshot usable only during a short undo window."""

    __slots__ = (
        "_active",
        "_applied_ctime_ns",
        "_applied_dev",
        "_applied_ino",
        "_applied_mode",
        "_applied_mtime_ns",
        "_applied_sha256",
        "_applied_size",
        "_expires_at",
        "_fd",
        "_grant_identity",
        "_lock",
        "_max_bytes",
        "_parent_dev",
        "_parent_ino",
        "_parent_mode",
        "_relative_path",
        "_snapshot_sha256",
    )

    def __init__(
        self,
        *,
        fd: int,
        expires_at: float,
        grant_identity: bytes,
        relative_path: str,
        parent: os.stat_result,
        snapshot_sha256: str,
        applied: os.stat_result,
        applied_sha256: str,
        max_bytes: int,
    ) -> None:
        self._fd = fd
        self._expires_at = expires_at
        self._grant_identity = grant_identity
        self._relative_path = relative_path
        self._parent_dev = parent.st_dev
        self._parent_ino = parent.st_ino
        self._parent_mode = parent.st_mode
        self._snapshot_sha256 = snapshot_sha256
        self._applied_dev = applied.st_dev
        self._applied_ino = applied.st_ino
        self._applied_mode = applied.st_mode
        self._applied_size = applied.st_size
        self._applied_mtime_ns = applied.st_mtime_ns
        self._applied_ctime_ns = applied.st_ctime_ns
        self._applied_sha256 = applied_sha256
        self._max_bytes = max_bytes
        self._active = True
        self._lock = threading.RLock()

    @property
    def active(self) -> bool:
        with self._lock:
            return self._active

    @property
    def expired(self) -> bool:
        with self._lock:
            return self._active and time.monotonic() > self._expires_at

    def __repr__(self) -> str:
        return f"UndoArtifact(active={self.active}, expired={self.expired})"

    def __del__(self) -> None:
        try:
            delete_undo(self)
        except (AttributeError, OSError):
            pass


def _validate_ttl(ttl_seconds: float) -> float:
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
        raise TypeError("undo_ttl_seconds must be a number")
    ttl = float(ttl_seconds)
    if not math.isfinite(ttl) or ttl <= 0 or ttl > MAX_UNDO_TTL_SECONDS:
        raise ValueError("undo_ttl_seconds is outside the capability's hard bounds")
    return ttl


def _create_private_file(parent_fd: int, prefix: str) -> tuple[int, str]:
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    for _attempt in range(_STAGE_ATTEMPTS):
        name = f".{prefix}-{secrets.token_hex(16)}"
        try:
            fd = _openat2_raw(parent_fd, name.encode("ascii"), flags | os.O_CLOEXEC, 0o600)
        except FileExistsError:
            continue
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) != 0o600:
            try:
                os.close(fd)
            finally:
                try:
                    os.unlink(name, dir_fd=parent_fd)
                except OSError:
                    pass
            raise FileCapabilityError("private staging permissions could not be enforced")
        return fd, name
    raise FileCapabilityError("private staging name could not be allocated")


def _write_all(fd: int, data: bytes) -> None:
    offset = 0
    while offset < len(data):
        written = os.write(fd, data[offset:])
        if written <= 0:
            raise OSError(errno.EIO, "short staging write")
        offset += written


def _same_object(metadata: os.stat_result, expected: os.stat_result) -> bool:
    return (
        metadata.st_dev == expected.st_dev
        and metadata.st_ino == expected.st_ino
        and metadata.st_mode == expected.st_mode
    )


def _unlink_same(parent_fd: int, name: str, expected: os.stat_result) -> None:
    metadata = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    if not _same_object(metadata, expected):
        raise AtomicityError("private staging object was replaced")
    os.unlink(name, dir_fd=parent_fd)


def _discard_named(
    parent_fd: int,
    name: str | None,
    expected: os.stat_result | None,
) -> None:
    if name is None or expected is None:
        return
    try:
        _unlink_same(parent_fd, name, expected)
    except (FileNotFoundError, AtomicityError):
        pass


def _rename_exchange(parent_fd: int, left: str, right: str) -> None:
    renameat2 = _RENAMEAT2
    if renameat2 is None:
        raise CapabilityUnavailable("atomic rename exchange is unavailable")
    ctypes.set_errno(0)
    result = renameat2(
        parent_fd,
        left.encode("utf-8"),
        parent_fd,
        right.encode("utf-8"),
        _RENAME_EXCHANGE,
    )
    if result != 0:
        error = ctypes.get_errno()
        if error in {errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP}:
            raise CapabilityUnavailable("atomic rename exchange is unavailable")
        raise OSError(error, os.strerror(error))


def _matches_review(loaded: _LoadedFile, review: FileReview) -> bool:
    metadata = loaded.metadata
    return (
        metadata.st_dev == review.st_dev
        and metadata.st_ino == review.st_ino
        and metadata.st_mode == review.st_mode
        and metadata.st_size == review.st_size
        and metadata.st_mtime_ns == review.st_mtime_ns
        and metadata.st_ctime_ns == review.st_ctime_ns
        and hmac.compare_digest(loaded.sha256, review.base_sha256)
    )


def _parent_matches(parent: os.stat_result, review: FileReview) -> bool:
    return (
        parent.st_dev == review._parent_dev
        and parent.st_ino == review._parent_ino
        and parent.st_mode == review._parent_mode
    )


def _make_unlinked_snapshot(
    parent_fd: int,
    data: bytes,
) -> tuple[int, os.stat_result]:
    snapshot_fd, snapshot_name = _create_private_file(parent_fd, "aios-undo")
    snapshot_metadata: os.stat_result | None = None
    try:
        _write_all(snapshot_fd, data)
        os.fsync(snapshot_fd)
        snapshot_metadata = os.fstat(snapshot_fd)
        _unlink_same(parent_fd, snapshot_name, snapshot_metadata)
        os.fsync(parent_fd)
        unlinked = os.fstat(snapshot_fd)
        if unlinked.st_nlink != 0:
            raise FileCapabilityError("private undo snapshot could not be detached")
        os.lseek(snapshot_fd, 0, os.SEEK_SET)
        return snapshot_fd, unlinked
    except BaseException:
        _discard_named(parent_fd, snapshot_name, snapshot_metadata)
        os.close(snapshot_fd)
        raise


def _review_current(
    parent_fd: int,
    basename: str,
    review: FileReview,
) -> tuple[int, _LoadedFile]:
    try:
        fd = _open_relative(parent_fd, basename, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise StaleReview("reviewed file is no longer present") from exc
    try:
        loaded = _read_regular(fd, review._max_bytes)
    except BaseException:
        os.close(fd)
        raise
    if not _matches_review(loaded, review):
        os.close(fd)
        raise StaleReview("reviewed file changed before approval")
    return fd, loaded


def _displaced_matches(
    parent_fd: int,
    stage_name: str,
    review: FileReview,
) -> bool:
    try:
        fd = _open_relative(parent_fd, stage_name, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return False
    try:
        loaded = _read_regular(fd, review._max_bytes)
        return _matches_review(loaded, review)
    except FileCapabilityError:
        return False
    finally:
        os.close(fd)


def apply_review(
    grant: DirectoryGrant,
    review: FileReview,
    approval_digest: str,
    *,
    undo_ttl_seconds: float = DEFAULT_UNDO_TTL_SECONDS,
) -> UndoArtifact:
    """Apply exactly one reviewed replacement and return a private undo token."""

    if not isinstance(grant, DirectoryGrant):
        raise TypeError("patch application requires a DirectoryGrant")
    if not isinstance(review, FileReview):
        raise TypeError("review must be a FileReview")
    if not isinstance(approval_digest, str):
        raise TypeError("approval digest must be text")
    ttl = _validate_ttl(undo_ttl_seconds)
    recalculated = _review_digest(review)
    if not hmac.compare_digest(recalculated, review.action_digest):
        raise StaleReview("review object is not internally consistent")
    if not hmac.compare_digest(approval_digest, review.action_digest):
        raise ApprovalMismatch("approval does not match the reviewed action")
    _validate_text(review.proposed_bytes, review._max_bytes)
    _canonical, components = _relative_path(review.relative_path)

    with grant._lock:
        _verify_directory_grant(grant)
        if not hmac.compare_digest(grant._identity, review._grant_identity):
            raise StaleReview("review belongs to a different directory grant")
        try:
            parent_fd, basename = _open_parent(grant, components)
        except (OSError, PathRejected) as exc:
            raise StaleReview("reviewed parent directory changed") from exc

        current_fd = -1
        snapshot_fd = -1
        stage_fd = -1
        stage_name: str | None = None
        stage_metadata: os.stat_result | None = None
        exchanged = False
        try:
            parent = os.fstat(parent_fd)
            if not _parent_matches(parent, review):
                raise StaleReview("reviewed parent directory changed")
            current_fd, current = _review_current(parent_fd, basename, review)
            snapshot_fd, _snapshot_metadata = _make_unlinked_snapshot(
                parent_fd,
                current.data,
            )
            stage_fd, stage_name = _create_private_file(parent_fd, "aios-stage")
            _write_all(stage_fd, review.proposed_bytes)
            os.fsync(stage_fd)
            stage_metadata = os.fstat(stage_fd)
            if stage_metadata.st_size != len(review.proposed_bytes):
                raise AtomicityError("private staging write was incomplete")
            os.fsync(parent_fd)

            # Check the path immediately before exchange, then verify the
            # displaced inode after exchange.  The second check detects a
            # replacement in the otherwise unavoidable final race window.
            path_now = os.stat(basename, dir_fd=parent_fd, follow_symlinks=False)
            if not _same_object(path_now, current.metadata):
                raise StaleReview("reviewed file was replaced before application")
            _rename_exchange(parent_fd, stage_name, basename)
            exchanged = True
            if not _displaced_matches(parent_fd, stage_name, review):
                try:
                    _rename_exchange(parent_fd, stage_name, basename)
                    exchanged = False
                    os.fsync(parent_fd)
                except BaseException as rollback_error:
                    raise AtomicityError("replacement race could not be rolled back") from rollback_error
                raise StaleReview("reviewed file was replaced during application")
            applied = os.stat(basename, dir_fd=parent_fd, follow_symlinks=False)
            if not _same_object(applied, stage_metadata):
                try:
                    _rename_exchange(parent_fd, stage_name, basename)
                    exchanged = False
                    os.fsync(parent_fd)
                except BaseException as rollback_error:
                    raise AtomicityError("replacement race could not be rolled back") from rollback_error
                raise StaleReview("replacement target changed during application")
            os.fsync(parent_fd)
            displaced = os.stat(stage_name, dir_fd=parent_fd, follow_symlinks=False)
            try:
                _unlink_same(parent_fd, stage_name, displaced)
            except BaseException as cleanup_error:
                try:
                    _rename_exchange(parent_fd, stage_name, basename)
                    exchanged = False
                    os.fsync(parent_fd)
                except BaseException as rollback_error:
                    raise AtomicityError("failed replacement could not be rolled back") from rollback_error
                raise AtomicityError("displaced file could not be detached") from cleanup_error
            stage_name = None
            exchanged = False
            # The exchange itself was already made durable.  This second fsync
            # durably records removal of its private displaced-file name.
            os.fsync(parent_fd)
            artifact = UndoArtifact(
                fd=snapshot_fd,
                expires_at=time.monotonic() + ttl,
                grant_identity=grant._identity,
                relative_path=review.relative_path,
                parent=parent,
                snapshot_sha256=review.base_sha256,
                applied=applied,
                applied_sha256=hashlib.sha256(review.proposed_bytes).hexdigest(),
                max_bytes=review._max_bytes,
            )
            snapshot_fd = -1
            return artifact
        except CapabilityUnavailable:
            if exchanged and stage_name is not None:
                try:
                    _rename_exchange(parent_fd, stage_name, basename)
                except BaseException as rollback_error:
                    raise AtomicityError("unavailable operation could not be rolled back") from rollback_error
            raise
        except (ApprovalMismatch, FileCapabilityError):
            if exchanged and stage_name is not None:
                try:
                    _rename_exchange(parent_fd, stage_name, basename)
                    exchanged = False
                    os.fsync(parent_fd)
                except BaseException as rollback_error:
                    raise AtomicityError("failed replacement could not be rolled back") from rollback_error
            raise
        except OSError as exc:
            if exchanged and stage_name is not None:
                try:
                    _rename_exchange(parent_fd, stage_name, basename)
                    exchanged = False
                    os.fsync(parent_fd)
                except BaseException as rollback_error:
                    raise AtomicityError("failed replacement could not be rolled back") from rollback_error
            raise AtomicityError("atomic replacement failed") from exc
        finally:
            if stage_name is not None and not exchanged:
                _discard_named(parent_fd, stage_name, stage_metadata)
            if stage_fd >= 0:
                os.close(stage_fd)
            if snapshot_fd >= 0:
                os.close(snapshot_fd)
            if current_fd >= 0:
                os.close(current_fd)
            os.close(parent_fd)


def _artifact_current_matches(loaded: _LoadedFile, artifact: UndoArtifact) -> bool:
    metadata = loaded.metadata
    return (
        metadata.st_dev == artifact._applied_dev
        and metadata.st_ino == artifact._applied_ino
        and metadata.st_mode == artifact._applied_mode
        and metadata.st_size == artifact._applied_size
        and metadata.st_mtime_ns == artifact._applied_mtime_ns
        and metadata.st_ctime_ns == artifact._applied_ctime_ns
        and hmac.compare_digest(loaded.sha256, artifact._applied_sha256)
    )


def _artifact_parent_matches(parent: os.stat_result, artifact: UndoArtifact) -> bool:
    return (
        parent.st_dev == artifact._parent_dev
        and parent.st_ino == artifact._parent_ino
        and parent.st_mode == artifact._parent_mode
    )


def undo_patch(grant: DirectoryGrant, artifact: UndoArtifact) -> None:
    """Restore an unexpired snapshot if the applied file is still unchanged."""

    if not isinstance(grant, DirectoryGrant):
        raise TypeError("undo requires a DirectoryGrant")
    if not isinstance(artifact, UndoArtifact):
        raise TypeError("artifact must be an UndoArtifact")
    with artifact._lock:
        if not artifact._active:
            raise StaleReview("undo artifact is no longer active")
        if time.monotonic() > artifact._expires_at:
            raise UndoExpired("undo window has expired")
        with grant._lock:
            _verify_directory_grant(grant)
            if not hmac.compare_digest(grant._identity, artifact._grant_identity):
                raise StaleReview("undo belongs to a different directory grant")
            _canonical, components = _relative_path(artifact._relative_path)
            try:
                parent_fd, basename = _open_parent(grant, components)
            except (OSError, PathRejected) as exc:
                raise StaleReview("undo parent directory changed") from exc

            stage_fd = -1
            current_fd = -1
            stage_name: str | None = None
            stage_metadata: os.stat_result | None = None
            exchanged = False
            try:
                parent = os.fstat(parent_fd)
                if not _artifact_parent_matches(parent, artifact):
                    raise StaleReview("undo parent directory changed")
                current_fd = _open_relative(
                    parent_fd,
                    basename,
                    os.O_RDONLY | os.O_NOFOLLOW,
                )
                current = _read_regular(current_fd, artifact._max_bytes)
                if not _artifact_current_matches(current, artifact):
                    raise StaleReview("applied file changed before undo")
                snapshot = _read_regular(artifact._fd, artifact._max_bytes)
                if not hmac.compare_digest(snapshot.sha256, artifact._snapshot_sha256):
                    raise StaleReview("undo snapshot is no longer valid")

                stage_fd, stage_name = _create_private_file(parent_fd, "aios-stage")
                _write_all(stage_fd, snapshot.data)
                os.fsync(stage_fd)
                stage_metadata = os.fstat(stage_fd)
                os.fsync(parent_fd)
                path_now = os.stat(basename, dir_fd=parent_fd, follow_symlinks=False)
                if not _same_object(path_now, current.metadata):
                    raise StaleReview("applied file was replaced before undo")
                _rename_exchange(parent_fd, stage_name, basename)
                exchanged = True
                displaced_fd = _open_relative(
                    parent_fd,
                    stage_name,
                    os.O_RDONLY | os.O_NOFOLLOW,
                )
                try:
                    displaced = _read_regular(displaced_fd, artifact._max_bytes)
                finally:
                    os.close(displaced_fd)
                if not _artifact_current_matches(displaced, artifact):
                    try:
                        _rename_exchange(parent_fd, stage_name, basename)
                        exchanged = False
                        os.fsync(parent_fd)
                    except BaseException as rollback_error:
                        raise AtomicityError("undo race could not be rolled back") from rollback_error
                    raise StaleReview("applied file was replaced during undo")
                restored = os.stat(basename, dir_fd=parent_fd, follow_symlinks=False)
                if stage_metadata is None or not _same_object(restored, stage_metadata):
                    try:
                        _rename_exchange(parent_fd, stage_name, basename)
                        exchanged = False
                        os.fsync(parent_fd)
                    except BaseException as rollback_error:
                        raise AtomicityError("undo race could not be rolled back") from rollback_error
                    raise StaleReview("restored target changed during undo")
                os.fsync(parent_fd)
                displaced_metadata = os.stat(
                    stage_name,
                    dir_fd=parent_fd,
                    follow_symlinks=False,
                )
                _unlink_same(parent_fd, stage_name, displaced_metadata)
                stage_name = None
                exchanged = False
                os.fsync(parent_fd)
                os.close(artifact._fd)
                artifact._fd = -1
                artifact._active = False
            except (CapabilityUnavailable, FileCapabilityError):
                if exchanged and stage_name is not None:
                    try:
                        _rename_exchange(parent_fd, stage_name, basename)
                        exchanged = False
                        os.fsync(parent_fd)
                    except BaseException as rollback_error:
                        raise AtomicityError("failed undo could not be rolled back") from rollback_error
                raise
            except OSError as exc:
                if exchanged and stage_name is not None:
                    try:
                        _rename_exchange(parent_fd, stage_name, basename)
                        exchanged = False
                        os.fsync(parent_fd)
                    except BaseException as rollback_error:
                        raise AtomicityError("failed undo could not be rolled back") from rollback_error
                raise AtomicityError("atomic undo failed") from exc
            finally:
                if stage_name is not None and not exchanged:
                    _discard_named(parent_fd, stage_name, stage_metadata)
                if stage_fd >= 0:
                    os.close(stage_fd)
                if current_fd >= 0:
                    os.close(current_fd)
                os.close(parent_fd)


def delete_undo(artifact: UndoArtifact) -> None:
    """Explicitly destroy a private undo snapshot; this operation is idempotent."""

    if not isinstance(artifact, UndoArtifact):
        raise TypeError("artifact must be an UndoArtifact")
    with artifact._lock:
        if artifact._active:
            os.close(artifact._fd)
            artifact._fd = -1
            artifact._active = False


__all__ = [
    "ApprovalMismatch",
    "AtomicityError",
    "CapabilityUnavailable",
    "DEFAULT_UNDO_TTL_SECONDS",
    "DirectoryGrant",
    "FileCapabilityError",
    "FileGrant",
    "FileReview",
    "FileTooLarge",
    "InvalidGrant",
    "MAX_DIFF_BYTES",
    "MAX_FILE_BYTES",
    "MAX_UNDO_TTL_SECONDS",
    "NotTextFile",
    "PathRejected",
    "StaleReview",
    "UndoArtifact",
    "UndoExpired",
    "UnsupportedFile",
    "apply_review",
    "delete_undo",
    "read_text",
    "review_patch",
    "undo_patch",
]
