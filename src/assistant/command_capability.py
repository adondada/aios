"""Review-bound, fail-closed command execution for AI OS.

This module deliberately does not interpret natural language and does not expose a
shell.  A caller first creates an immutable :class:`CommandReview`, presents its
canonical details to the user, and may then execute it once by returning the exact
SHA-256 approval digest.  Open file descriptors pin every reviewed filesystem
object between those two operations.

The real runner uses bubblewrap for namespaces and mounts.  A small worker inside
the sandbox applies no-new-privileges, Landlock, and a libseccomp policy before it
executes the one reviewed executable.  Both the platform probes and runner are
injectable so policy tests do not silently weaken themselves on development hosts
where those facilities are absent.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ctypes
import ctypes.util
import errno
import hashlib
import hmac
import json
import math
import os
from pathlib import Path, PurePosixPath
import signal
import stat
import struct
import subprocess
import threading
import time
from typing import Final, Literal, Protocol, Sequence


REVIEW_VERSION: Final = 1
SANDBOX_POLICY: Final = "aios-command-v1-landlock3-seccomp1"
MIN_LANDLOCK_ABI: Final = 3
MAX_ARGUMENTS: Final = 128
MAX_ARGUMENT_BYTES: Final = 32_768
MAX_EXECUTABLE_BYTES: Final = 512 * 1024 * 1024
MAX_WORKSPACE_ENTRIES: Final = 20_000
MAX_WORKSPACE_BYTES: Final = 512 * 1024 * 1024
MAX_WORKSPACE_DEPTH: Final = 64
MAX_STREAM_BYTES: Final = 1_048_576
_DIGEST_SIZE: Final = 65_536
_SAFE_ENV: Final[dict[str, str]] = {
    "HOME": "/home/aios",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "PATH": "/usr/bin:/bin",
    "TMPDIR": "/tmp",
}
_LANDLOCK_CREATE_RULESET_VERSION: Final = 1
_LANDLOCK_SYSCALLS: Final[dict[str, tuple[int, int, int]]] = {
    "x86_64": (444, 445, 446),
    "aarch64": (444, 445, 446),
}


class CommandCapabilityError(RuntimeError):
    """A fail-closed command review or execution error with a stable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class FileIdentity:
    """Identity and change metadata captured from an already-open object."""

    device: int
    inode: int
    mode: int
    size: int
    mtime_ns: int
    ctime_ns: int
    uid: int
    gid: int

    @classmethod
    def from_stat(cls, value: os.stat_result) -> FileIdentity:
        return cls(
            device=value.st_dev,
            inode=value.st_ino,
            mode=value.st_mode,
            size=value.st_size,
            mtime_ns=value.st_mtime_ns,
            ctime_ns=value.st_ctime_ns,
            uid=value.st_uid,
            gid=value.st_gid,
        )

    def public(self) -> dict[str, int]:
        return {
            "device": self.device,
            "inode": self.inode,
            "mode": self.mode,
            "size": self.size,
            "mtime_ns": self.mtime_ns,
            "ctime_ns": self.ctime_ns,
            "uid": self.uid,
            "gid": self.gid,
        }


@dataclass(frozen=True)
class ExecutionDependency:
    """An exact interpreter or ELF loader needed by the reviewed executable."""

    path: str
    identity: FileIdentity
    sha256: str
    fd: int = field(repr=False, compare=False)

    def public(self) -> dict[str, object]:
        return {
            "path": self.path,
            "identity": self.identity.public(),
            "sha256": self.sha256,
        }


@dataclass(frozen=True)
class WorkspaceRequest:
    """A directory to expose read-only or read-write inside the sandbox."""

    path: Path
    writable: bool = False


@dataclass(frozen=True)
class WorkspaceGrant:
    """The reviewed identity and complete tree digest for one workspace."""

    path: str
    mount_path: str
    writable: bool
    identity: FileIdentity
    tree_sha256: str
    fd: int = field(repr=False, compare=False)

    def public(self) -> dict[str, object]:
        return {
            "path": self.path,
            "mount_path": self.mount_path,
            "writable": self.writable,
            "identity": self.identity.public(),
            "tree_sha256": self.tree_sha256,
        }


@dataclass(frozen=True)
class ExecutionLimits:
    """Reviewed wall-clock and independent stream limits."""

    timeout_seconds: float = 30.0
    stdout_bytes: int = 262_144
    stderr_bytes: int = 262_144

    def validate(self) -> None:
        if not math.isfinite(self.timeout_seconds) or not 0.1 <= self.timeout_seconds <= 600.0:
            raise CommandCapabilityError("invalid_limit", "timeout must be between 0.1 and 600 seconds")
        for name, value in (("stdout", self.stdout_bytes), ("stderr", self.stderr_bytes)):
            if isinstance(value, bool) or not 1 <= value <= MAX_STREAM_BYTES:
                raise CommandCapabilityError(
                    "invalid_limit", f"{name} limit must be between 1 and {MAX_STREAM_BYTES} bytes"
                )

    def public(self) -> dict[str, int | float]:
        return {
            "timeout_seconds": self.timeout_seconds,
            "stdout_bytes": self.stdout_bytes,
            "stderr_bytes": self.stderr_bytes,
        }


class _ReviewState:
    """Mutable lifetime state intentionally excluded from the public review."""

    def __init__(self, descriptors: Sequence[int]) -> None:
        self.descriptors = tuple(descriptors)
        self.lock = threading.Lock()
        self.closed = False
        self.consumed = False

    def close_locked(self) -> None:
        if self.closed:
            return
        self.closed = True
        for descriptor in self.descriptors:
            try:
                os.close(descriptor)
            except OSError:
                pass


@dataclass(frozen=True)
class CommandReview:
    """A one-shot immutable review whose digest is the approval token."""

    version: int
    sandbox_policy: str
    executable_path: str
    executable_identity: FileIdentity
    executable_sha256: str
    dependencies: tuple[ExecutionDependency, ...]
    argv: tuple[str, ...]
    workspaces: tuple[WorkspaceGrant, ...]
    cwd: str
    network: bool
    limits: ExecutionLimits
    approval_digest: str
    executable_fd: int = field(repr=False, compare=False)
    _state: _ReviewState = field(repr=False, compare=False)

    def public(self) -> dict[str, object]:
        """Return all and only the fields bound by ``approval_digest``."""

        return {
            "version": self.version,
            "sandbox_policy": self.sandbox_policy,
            "executable": {
                "path": self.executable_path,
                "identity": self.executable_identity.public(),
                "sha256": self.executable_sha256,
                "dependencies": [item.public() for item in self.dependencies],
            },
            "argv": list(self.argv),
            "workspaces": [item.public() for item in self.workspaces],
            "cwd": self.cwd,
            "network": self.network,
            "limits": self.limits.public(),
        }

    def close(self) -> None:
        """Release pinned grants.  A closed review can never be executed."""

        with self._state.lock:
            self._state.close_locked()

    def __enter__(self) -> CommandReview:
        return self

    def __exit__(self, _type: object, _value: object, _traceback: object) -> None:
        self.close()


@dataclass(frozen=True)
class SandboxSupport:
    """Host facilities proven available before a launch is assembled."""

    bubblewrap_path: Path
    libseccomp: str
    landlock_abi: int


class SandboxProbes(Protocol):
    def inspect(self) -> SandboxSupport:
        """Fail unless bubblewrap, libseccomp, and the required Landlock ABI exist."""


@dataclass(frozen=True)
class SandboxLaunch:
    """Exact low-level process launch consumed by a sandbox runner."""

    argv: tuple[str, ...]
    pass_fds: tuple[int, ...]
    timeout_seconds: float
    stdout_limit: int
    stderr_limit: int


ResultStatus = Literal["exited", "timed_out", "cancelled", "output_limit"]


@dataclass(frozen=True)
class CommandResult:
    """Bounded raw output and termination metadata."""

    status: ResultStatus
    returncode: int
    stdout: bytes
    stderr: bytes
    stdout_truncated: bool
    stderr_truncated: bool
    duration_seconds: float


class SandboxRunner(Protocol):
    def run(self, launch: SandboxLaunch, cancel: threading.Event | None = None) -> CommandResult:
        """Run one already-reviewed sandbox launch."""


def _landlock_syscalls() -> tuple[int, int, int]:
    machine = os.uname().machine
    try:
        return _LANDLOCK_SYSCALLS[machine]
    except KeyError as exc:
        raise CommandCapabilityError("landlock_unavailable", f"unsupported Landlock architecture: {machine}") from exc


def _query_landlock_abi() -> int:
    create_ruleset, _add_rule, _restrict_self = _landlock_syscalls()
    libc = ctypes.CDLL(None, use_errno=True)
    result = int(
        libc.syscall(
            ctypes.c_long(create_ruleset),
            ctypes.c_void_p(),
            ctypes.c_size_t(0),
            ctypes.c_uint(_LANDLOCK_CREATE_RULESET_VERSION),
        )
    )
    if result < 0:
        error = ctypes.get_errno()
        raise CommandCapabilityError(
            "landlock_unavailable", f"Landlock ABI query failed: {os.strerror(error)}"
        )
    return result


class HostSandboxProbes:
    """Strict production checks; absence is an error, never a compatibility mode."""

    def __init__(self, bubblewrap_path: Path = Path("/usr/bin/bwrap")) -> None:
        self.bubblewrap_path = bubblewrap_path

    def inspect(self) -> SandboxSupport:
        try:
            descriptor = _open_strict(self.bubblewrap_path, directory=False)
        except CommandCapabilityError as exc:
            raise CommandCapabilityError("bubblewrap_unavailable", "bubblewrap is missing or unsafe") from exc
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o022:
                raise CommandCapabilityError("bubblewrap_unavailable", "bubblewrap has unsafe ownership or mode")
            if metadata.st_mode & 0o111 == 0:
                raise CommandCapabilityError("bubblewrap_unavailable", "bubblewrap is not executable")
        finally:
            os.close(descriptor)
        library = ctypes.util.find_library("seccomp")
        if not library:
            raise CommandCapabilityError("seccomp_unavailable", "libseccomp is required")
        abi = _query_landlock_abi()
        if abi < MIN_LANDLOCK_ABI:
            raise CommandCapabilityError(
                "landlock_unavailable", f"Landlock ABI {MIN_LANDLOCK_ABI} or newer is required"
            )
        return SandboxSupport(self.bubblewrap_path, library, abi)


def _terminate_process_group(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=0.5)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        pass


class SubprocessSandboxRunner:
    """No-shell runner with bounded pipes and whole-process-group termination."""

    def run(self, launch: SandboxLaunch, cancel: threading.Event | None = None) -> CommandResult:
        if not launch.argv:
            raise CommandCapabilityError("invalid_launch", "sandbox launch argv is empty")
        started = time.monotonic()
        try:
            process = subprocess.Popen(
                launch.argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd="/",
                env={"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PATH": "/usr/bin:/bin"},
                close_fds=True,
                pass_fds=launch.pass_fds,
                start_new_session=True,
                shell=False,
            )
        except OSError as exc:
            raise CommandCapabilityError("launch_failed", "bubblewrap could not be started") from exc

        assert process.stdout is not None
        assert process.stderr is not None
        stdout_parts: list[bytes] = []
        stderr_parts: list[bytes] = []
        exceeded = threading.Event()
        stdout_truncated = threading.Event()
        stderr_truncated = threading.Event()

        def drain(stream: object, chunks: list[bytes], limit: int, truncated: threading.Event) -> None:
            total = 0
            reader = stream
            while True:
                block = reader.read(65_536)  # type: ignore[attr-defined]
                if not block:
                    return
                remaining = limit - total
                if remaining > 0:
                    chunks.append(block[:remaining])
                    total += min(len(block), remaining)
                if len(block) > remaining:
                    truncated.set()
                    exceeded.set()
                    _terminate_process_group(process)
                    return

        stdout_thread = threading.Thread(
            target=drain,
            args=(process.stdout, stdout_parts, launch.stdout_limit, stdout_truncated),
            name="aios-command-stdout",
            daemon=True,
        )
        stderr_thread = threading.Thread(
            target=drain,
            args=(process.stderr, stderr_parts, launch.stderr_limit, stderr_truncated),
            name="aios-command-stderr",
            daemon=True,
        )
        stdout_thread.start()
        stderr_thread.start()

        status: ResultStatus = "exited"
        deadline = started + launch.timeout_seconds
        while process.poll() is None:
            if exceeded.is_set():
                status = "output_limit"
                _terminate_process_group(process)
                break
            if cancel is not None and cancel.is_set():
                status = "cancelled"
                _terminate_process_group(process)
                break
            if time.monotonic() >= deadline:
                status = "timed_out"
                _terminate_process_group(process)
                break
            try:
                process.wait(timeout=min(0.05, max(0.001, deadline - time.monotonic())))
            except subprocess.TimeoutExpired:
                continue

        if process.poll() is None:
            _terminate_process_group(process)
        returncode = process.wait()
        stdout_thread.join(timeout=1.0)
        stderr_thread.join(timeout=1.0)
        if stdout_thread.is_alive() or stderr_thread.is_alive():
            _terminate_process_group(process)
            process.stdout.close()
            process.stderr.close()
            raise CommandCapabilityError("output_failed", "sandbox output pipes did not close")
        process.stdout.close()
        process.stderr.close()
        if exceeded.is_set():
            status = "output_limit"
        return CommandResult(
            status=status,
            returncode=returncode,
            stdout=b"".join(stdout_parts),
            stderr=b"".join(stderr_parts),
            stdout_truncated=stdout_truncated.is_set(),
            stderr_truncated=stderr_truncated.is_set(),
            duration_seconds=time.monotonic() - started,
        )


def _validate_text(value: str, field_name: str, *, allow_empty: bool) -> str:
    if not isinstance(value, str):
        raise CommandCapabilityError("invalid_command", f"{field_name} must be text")
    if not allow_empty and not value:
        raise CommandCapabilityError("invalid_command", f"{field_name} must not be empty")
    try:
        encoded = value.encode("utf-8", "strict")
    except UnicodeEncodeError as exc:
        raise CommandCapabilityError("invalid_command", f"{field_name} is not valid UTF-8") from exc
    if b"\x00" in encoded:
        raise CommandCapabilityError("invalid_command", f"{field_name} contains NUL")
    if any(character < 32 or character == 127 for character in encoded):
        raise CommandCapabilityError("invalid_command", f"{field_name} contains a control character")
    return value


def _lexical_absolute(path: Path, field_name: str) -> tuple[str, tuple[str, ...]]:
    raw = os.fspath(path)
    if not isinstance(raw, str):
        raise CommandCapabilityError("invalid_path", f"{field_name} must be a text path")
    _validate_text(raw, field_name, allow_empty=False)
    pure = PurePosixPath(raw)
    if not pure.is_absolute() or any(part in ("", ".", "..") for part in pure.parts[1:]):
        raise CommandCapabilityError("invalid_path", f"{field_name} must be absolute without traversal")
    normalized = "/" + "/".join(pure.parts[1:])
    return normalized, tuple(pure.parts[1:])


def _open_strict(path: Path, *, directory: bool) -> int:
    _normalized, components = _lexical_absolute(path, "path")
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        if not components:
            if not directory:
                raise CommandCapabilityError("invalid_path", "an executable cannot be the filesystem root")
            return descriptor
        for index, component in enumerate(components):
            final = index == len(components) - 1
            flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
            if not final or directory:
                flags |= os.O_DIRECTORY
            try:
                child = os.open(component, flags, dir_fd=descriptor)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    code = "symlink_rejected"
                    message = "symlinks and non-directory path ancestors are not allowed"
                else:
                    code = "path_unavailable"
                    message = "reviewed path is unavailable"
                raise CommandCapabilityError(code, message) from exc
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise


def _identity(descriptor: int) -> FileIdentity:
    return FileIdentity.from_stat(os.fstat(descriptor))


def _same_identity(actual: FileIdentity, expected: FileIdentity) -> bool:
    return actual == expected


def _hash_regular_fd(descriptor: int, *, maximum: int) -> tuple[FileIdentity, str]:
    before = _identity(descriptor)
    if not stat.S_ISREG(before.mode):
        raise CommandCapabilityError("invalid_file", "reviewed executable dependency is not a regular file")
    if before.size > maximum:
        raise CommandCapabilityError("file_too_large", "reviewed file exceeds the hashing limit")
    digest = hashlib.sha256()
    offset = 0
    while offset < before.size:
        block = os.pread(descriptor, min(_DIGEST_SIZE, before.size - offset), offset)
        if not block:
            raise CommandCapabilityError("file_changed", "reviewed file changed while it was hashed")
        digest.update(block)
        offset += len(block)
    after = _identity(descriptor)
    if not _same_identity(after, before):
        raise CommandCapabilityError("file_changed", "reviewed file changed while it was hashed")
    return before, digest.hexdigest()


def _resolve_system_dependency(path: str) -> Path:
    raw, _parts = _lexical_absolute(Path(path), "execution dependency")
    resolved = Path(os.path.realpath(raw))
    normalized, _resolved_parts = _lexical_absolute(resolved, "execution dependency")
    if normalized != "/usr" and not normalized.startswith("/usr/"):
        raise CommandCapabilityError(
            "unsafe_executable", "interpreters and ELF loaders must resolve beneath /usr"
        )
    return Path(normalized)


def _elf_interpreter(descriptor: int) -> str | None:
    header = os.pread(descriptor, 64, 0)
    if len(header) < 16 or not header.startswith(b"\x7fELF"):
        return None
    elf_class = header[4]
    byte_order = header[5]
    if byte_order == 1:
        prefix = "<"
    elif byte_order == 2:
        prefix = ">"
    else:
        raise CommandCapabilityError("unsafe_executable", "ELF executable has an invalid byte order")
    try:
        if elf_class == 2:
            if len(header) < 64:
                raise struct.error
            program_offset = int(struct.unpack_from(prefix + "Q", header, 32)[0])
            entry_size = int(struct.unpack_from(prefix + "H", header, 54)[0])
            entry_count = int(struct.unpack_from(prefix + "H", header, 56)[0])
            offset_index, size_index = 8, 32
        elif elf_class == 1:
            if len(header) < 52:
                raise struct.error
            program_offset = int(struct.unpack_from(prefix + "I", header, 28)[0])
            entry_size = int(struct.unpack_from(prefix + "H", header, 42)[0])
            entry_count = int(struct.unpack_from(prefix + "H", header, 44)[0])
            offset_index, size_index = 4, 16
        else:
            raise CommandCapabilityError("unsafe_executable", "unsupported ELF class")
    except struct.error as exc:
        raise CommandCapabilityError("unsafe_executable", "truncated ELF header") from exc
    if entry_count > 256 or entry_size < (56 if elf_class == 2 else 32):
        raise CommandCapabilityError("unsafe_executable", "invalid ELF program header table")
    for index in range(entry_count):
        entry = os.pread(descriptor, entry_size, program_offset + index * entry_size)
        if len(entry) != entry_size:
            raise CommandCapabilityError("unsafe_executable", "truncated ELF program header table")
        entry_type = int(struct.unpack_from(prefix + "I", entry, 0)[0])
        if entry_type != 3:  # PT_INTERP
            continue
        value_format = "Q" if elf_class == 2 else "I"
        interpreter_offset = int(struct.unpack_from(prefix + value_format, entry, offset_index)[0])
        interpreter_size = int(struct.unpack_from(prefix + value_format, entry, size_index)[0])
        if not 2 <= interpreter_size <= 4_096:
            raise CommandCapabilityError("unsafe_executable", "invalid ELF interpreter path")
        raw = os.pread(descriptor, interpreter_size, interpreter_offset)
        if len(raw) != interpreter_size or not raw.endswith(b"\x00") or b"\x00" in raw[:-1]:
            raise CommandCapabilityError("unsafe_executable", "invalid ELF interpreter path")
        try:
            return raw[:-1].decode("utf-8", "strict")
        except UnicodeDecodeError as exc:
            raise CommandCapabilityError("unsafe_executable", "ELF interpreter path is not UTF-8") from exc
    return ""


def _execution_dependency_paths(descriptor: int) -> tuple[Path, ...]:
    prefix = os.pread(descriptor, 4_096, 0)
    if prefix.startswith(b"#!"):
        line = prefix[2:].split(b"\n", 1)[0]
        if len(line) > 255:
            raise CommandCapabilityError("unsafe_executable", "script interpreter line is too long")
        try:
            interpreter = line.decode("utf-8", "strict").strip()
        except UnicodeDecodeError as exc:
            raise CommandCapabilityError("unsafe_executable", "script interpreter is not UTF-8") from exc
        if not interpreter or any(character.isspace() for character in interpreter):
            raise CommandCapabilityError(
                "unsafe_executable", "script interpreters with arguments are not supported"
            )
        interpreter_path = _resolve_system_dependency(interpreter)
        interpreter_fd = _open_strict(interpreter_path, directory=False)
        try:
            nested = _elf_interpreter(interpreter_fd)
            if nested is None:
                raise CommandCapabilityError("unsafe_executable", "script interpreter is not an ELF executable")
        finally:
            os.close(interpreter_fd)
        if nested:
            return (interpreter_path, _resolve_system_dependency(nested))
        return (interpreter_path,)
    interpreter = _elf_interpreter(descriptor)
    if interpreter is None:
        raise CommandCapabilityError("unsafe_executable", "executable must be ELF or use an exact shebang")
    if interpreter:
        return (_resolve_system_dependency(interpreter),)
    return ()


class _TreeBudget:
    def __init__(self) -> None:
        self.entries = 0
        self.bytes = 0


def _digest_record(digest: object, *values: bytes) -> None:
    hasher = digest
    for value in values:
        hasher.update(len(value).to_bytes(8, "big"))  # type: ignore[attr-defined]
        hasher.update(value)  # type: ignore[attr-defined]


def _workspace_tree_digest(descriptor: int, *, writable: bool) -> tuple[FileIdentity, str]:
    root_before = _identity(descriptor)
    if not stat.S_ISDIR(root_before.mode):
        raise CommandCapabilityError("invalid_workspace", "workspace is not a directory")
    hasher = hashlib.sha256()
    budget = _TreeBudget()

    def visit(directory_fd: int, relative: bytes, depth: int, root_device: int) -> None:
        if depth > MAX_WORKSPACE_DEPTH:
            raise CommandCapabilityError("workspace_too_large", "workspace is nested too deeply")
        directory_before = _identity(directory_fd)
        if directory_before.device != root_device:
            raise CommandCapabilityError("unsafe_workspace", "workspace contains a nested filesystem")
        names = sorted(os.listdir(directory_fd), key=os.fsencode)
        _digest_record(hasher, b"D", relative, json.dumps(directory_before.public(), sort_keys=True).encode())
        for name in names:
            encoded_name = os.fsencode(name)
            if b"/" in encoded_name or encoded_name in (b".", b".."):
                raise CommandCapabilityError("unsafe_workspace", "workspace contains an unsafe name")
            child_relative = encoded_name if not relative else relative + b"/" + encoded_name
            budget.entries += 1
            if budget.entries > MAX_WORKSPACE_ENTRIES:
                raise CommandCapabilityError("workspace_too_large", "workspace contains too many entries")
            try:
                child_metadata = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            except OSError as exc:
                raise CommandCapabilityError("workspace_changed", "workspace changed during review") from exc
            if child_metadata.st_dev != root_device:
                raise CommandCapabilityError("unsafe_workspace", "workspace contains a nested filesystem")
            if stat.S_ISLNK(child_metadata.st_mode):
                raise CommandCapabilityError("symlink_rejected", "workspace symlinks are not allowed")
            if stat.S_ISDIR(child_metadata.st_mode):
                try:
                    child_fd = os.open(
                        name,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                        dir_fd=directory_fd,
                    )
                except OSError as exc:
                    raise CommandCapabilityError("workspace_changed", "workspace changed during review") from exc
                try:
                    visit(child_fd, child_relative, depth + 1, root_device)
                finally:
                    os.close(child_fd)
                continue
            if not stat.S_ISREG(child_metadata.st_mode):
                raise CommandCapabilityError("unsafe_workspace", "workspace contains a special file")
            if writable and child_metadata.st_nlink != 1:
                raise CommandCapabilityError(
                    "unsafe_workspace", "writable workspace contains a multiply-linked file"
                )
            budget.bytes += child_metadata.st_size
            if budget.bytes > MAX_WORKSPACE_BYTES:
                raise CommandCapabilityError("workspace_too_large", "workspace contents exceed the hashing limit")
            try:
                child_fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=directory_fd)
            except OSError as exc:
                raise CommandCapabilityError("workspace_changed", "workspace changed during review") from exc
            try:
                identity, content_digest = _hash_regular_fd(child_fd, maximum=MAX_WORKSPACE_BYTES)
            finally:
                os.close(child_fd)
            if FileIdentity.from_stat(child_metadata) != identity:
                raise CommandCapabilityError("workspace_changed", "workspace changed during review")
            _digest_record(
                hasher,
                b"F",
                child_relative,
                json.dumps(identity.public(), sort_keys=True).encode(),
                content_digest.encode(),
            )
        directory_after = _identity(directory_fd)
        if not _same_identity(directory_after, directory_before):
            raise CommandCapabilityError("workspace_changed", "workspace changed during review")

    visit(descriptor, b"", 0, root_before.device)
    root_after = _identity(descriptor)
    if not _same_identity(root_after, root_before):
        raise CommandCapabilityError("workspace_changed", "workspace changed during review")
    return root_before, hasher.hexdigest()


def _canonical_digest(value: dict[str, object]) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _review_digest(review: CommandReview) -> str:
    return _canonical_digest(review.public())


def _validate_arguments(arguments: Sequence[str]) -> tuple[str, ...]:
    if isinstance(arguments, (str, bytes)):
        raise CommandCapabilityError("invalid_command", "argv must be a sequence of separate arguments")
    values = tuple(arguments)
    if len(values) > MAX_ARGUMENTS:
        raise CommandCapabilityError("invalid_command", "argv contains too many arguments")
    total = 0
    for index, value in enumerate(values):
        _validate_text(value, f"argv[{index}]", allow_empty=True)
        total += len(value.encode("utf-8")) + 1
    if total > MAX_ARGUMENT_BYTES:
        raise CommandCapabilityError("invalid_command", "argv exceeds the review limit")
    return values


def _validate_cwd(
    workspaces: Sequence[WorkspaceGrant], cwd_workspace: int | None, cwd_relative: str
) -> str:
    if cwd_workspace is None:
        if cwd_relative:
            raise CommandCapabilityError("invalid_cwd", "a relative cwd requires a workspace")
        return "/home/aios"
    if isinstance(cwd_workspace, bool) or not 0 <= cwd_workspace < len(workspaces):
        raise CommandCapabilityError("invalid_cwd", "cwd workspace index is outside the grant list")
    _validate_text(cwd_relative, "cwd", allow_empty=True)
    pure = PurePosixPath(cwd_relative)
    if pure.is_absolute() or any(part in ("", ".", "..") for part in pure.parts):
        raise CommandCapabilityError("invalid_cwd", "cwd must be a relative path without traversal")
    descriptor = os.dup(workspaces[cwd_workspace].fd)
    try:
        for component in pure.parts:
            child = os.open(
                component,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=descriptor,
            )
            os.close(descriptor)
            descriptor = child
    except OSError as exc:
        raise CommandCapabilityError("invalid_cwd", "cwd is not an existing workspace directory") from exc
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass
    suffix = "" if not pure.parts else "/" + "/".join(pure.parts)
    return f"/workspace/{cwd_workspace}{suffix}"


def create_review(
    executable: Path,
    argv: Sequence[str] = (),
    *,
    workspaces: Sequence[WorkspaceRequest] = (),
    cwd_workspace: int | None = None,
    cwd_relative: str = "",
    network: bool = False,
    limits: ExecutionLimits = ExecutionLimits(),
) -> CommandReview:
    """Pin, hash, and canonically review one exact command action."""

    if not isinstance(network, bool):
        raise CommandCapabilityError("invalid_network_policy", "network review must be an explicit boolean")
    limits.validate()
    validated_argv = _validate_arguments(argv)
    executable_path, _components = _lexical_absolute(executable, "executable")
    descriptors: list[int] = []
    try:
        executable_fd = _open_strict(Path(executable_path), directory=False)
        descriptors.append(executable_fd)
        executable_identity, executable_digest = _hash_regular_fd(
            executable_fd, maximum=MAX_EXECUTABLE_BYTES
        )
        if executable_identity.mode & 0o111 == 0:
            raise CommandCapabilityError("unsafe_executable", "reviewed executable has no execute bit")
        dependencies: list[ExecutionDependency] = []
        seen_dependencies: set[str] = set()
        for dependency_path in _execution_dependency_paths(executable_fd):
            normalized = str(dependency_path)
            if normalized in seen_dependencies:
                continue
            seen_dependencies.add(normalized)
            dependency_fd = _open_strict(dependency_path, directory=False)
            descriptors.append(dependency_fd)
            identity, digest = _hash_regular_fd(dependency_fd, maximum=MAX_EXECUTABLE_BYTES)
            if identity.mode & 0o111 == 0:
                raise CommandCapabilityError("unsafe_executable", "execution dependency is not executable")
            dependencies.append(ExecutionDependency(normalized, identity, digest, dependency_fd))

        grants: list[WorkspaceGrant] = []
        normalized_paths: list[str] = []
        for index, request in enumerate(workspaces):
            if not isinstance(request, WorkspaceRequest):
                raise CommandCapabilityError("invalid_workspace", "workspace grant has an invalid type")
            if not isinstance(request.writable, bool):
                raise CommandCapabilityError("invalid_workspace", "workspace mode must be explicit")
            workspace_path, _workspace_parts = _lexical_absolute(request.path, "workspace")
            if workspace_path == "/":
                raise CommandCapabilityError("unsafe_workspace", "the filesystem root cannot be a workspace")
            for previous in normalized_paths:
                if (
                    workspace_path == previous
                    or workspace_path.startswith(previous + "/")
                    or previous.startswith(workspace_path + "/")
                ):
                    raise CommandCapabilityError("overlapping_workspace", "workspace grants must not overlap")
            workspace_fd = _open_strict(Path(workspace_path), directory=True)
            descriptors.append(workspace_fd)
            identity, tree_digest = _workspace_tree_digest(workspace_fd, writable=request.writable)
            if identity.uid != os.getuid():
                raise CommandCapabilityError("unsafe_workspace", "workspace must be owned by the current user")
            normalized_paths.append(workspace_path)
            grants.append(
                WorkspaceGrant(
                    workspace_path,
                    f"/workspace/{index}",
                    request.writable,
                    identity,
                    tree_digest,
                    workspace_fd,
                )
            )
        cwd = _validate_cwd(grants, cwd_workspace, cwd_relative)
        state = _ReviewState(descriptors)
        placeholder = CommandReview(
            version=REVIEW_VERSION,
            sandbox_policy=SANDBOX_POLICY,
            executable_path=executable_path,
            executable_identity=executable_identity,
            executable_sha256=executable_digest,
            dependencies=tuple(dependencies),
            argv=validated_argv,
            workspaces=tuple(grants),
            cwd=cwd,
            network=network,
            limits=limits,
            approval_digest="",
            executable_fd=executable_fd,
            _state=state,
        )
        digest = _review_digest(placeholder)
        return CommandReview(
            version=placeholder.version,
            sandbox_policy=placeholder.sandbox_policy,
            executable_path=placeholder.executable_path,
            executable_identity=placeholder.executable_identity,
            executable_sha256=placeholder.executable_sha256,
            dependencies=placeholder.dependencies,
            argv=placeholder.argv,
            workspaces=placeholder.workspaces,
            cwd=placeholder.cwd,
            network=placeholder.network,
            limits=placeholder.limits,
            approval_digest=digest,
            executable_fd=placeholder.executable_fd,
            _state=state,
        )
    except BaseException:
        for descriptor in descriptors:
            try:
                os.close(descriptor)
            except OSError:
                pass
        raise


def _revalidate_regular(descriptor: int, identity: FileIdentity, digest: str) -> None:
    actual_identity, actual_digest = _hash_regular_fd(descriptor, maximum=MAX_EXECUTABLE_BYTES)
    if actual_identity != identity or not hmac.compare_digest(actual_digest, digest):
        raise CommandCapabilityError("grant_changed", "a reviewed executable object changed before launch")


def _revalidate_review(review: CommandReview) -> None:
    if review.version != REVIEW_VERSION or review.sandbox_policy != SANDBOX_POLICY:
        raise CommandCapabilityError("invalid_review", "review policy is not supported")
    if not hmac.compare_digest(_review_digest(review), review.approval_digest):
        raise CommandCapabilityError("invalid_review", "review fields do not match their digest")
    _revalidate_regular(review.executable_fd, review.executable_identity, review.executable_sha256)
    for dependency in review.dependencies:
        _revalidate_regular(dependency.fd, dependency.identity, dependency.sha256)
    for workspace in review.workspaces:
        identity, digest = _workspace_tree_digest(workspace.fd, writable=workspace.writable)
        if identity != workspace.identity or not hmac.compare_digest(digest, workspace.tree_sha256):
            raise CommandCapabilityError("grant_changed", "a reviewed workspace changed before launch")


def _sealed_json_fd(value: dict[str, object]) -> int:
    if not hasattr(os, "memfd_create"):
        raise CommandCapabilityError("sandbox_unavailable", "sealed memory files are required")
    flags = getattr(os, "MFD_CLOEXEC", 0x0001) | getattr(os, "MFD_ALLOW_SEALING", 0x0002)
    descriptor = os.memfd_create("aios-command", flags)
    try:
        payload = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        os.write(descriptor, payload)
        os.lseek(descriptor, 0, os.SEEK_SET)
        import fcntl

        seals = (
            getattr(fcntl, "F_SEAL_SEAL", 0x0001)
            | getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
            | getattr(fcntl, "F_SEAL_GROW", 0x0004)
            | getattr(fcntl, "F_SEAL_WRITE", 0x0008)
        )
        fcntl.fcntl(descriptor, getattr(fcntl, "F_ADD_SEALS", 1033), seals)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _open_runtime_file(path: Path) -> int | None:
    try:
        resolved = Path(os.path.realpath(path))
        descriptor = _open_strict(resolved, directory=False)
    except CommandCapabilityError:
        return None
    metadata = os.fstat(descriptor)
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o022:
        os.close(descriptor)
        return None
    return descriptor


def _build_launch(review: CommandReview, support: SandboxSupport) -> tuple[SandboxLaunch, tuple[int, ...]]:
    if support.landlock_abi < MIN_LANDLOCK_ABI or not support.libseccomp:
        raise CommandCapabilityError("sandbox_unavailable", "required Landlock and seccomp support is absent")
    runtime_fds: list[int] = []
    bwrap_fd = _open_strict(support.bubblewrap_path, directory=False)
    runtime_fds.append(bwrap_fd)
    bwrap_metadata = os.fstat(bwrap_fd)
    if not stat.S_ISREG(bwrap_metadata.st_mode) or bwrap_metadata.st_mode & 0o022:
        raise CommandCapabilityError("bubblewrap_unavailable", "bubblewrap changed or has an unsafe mode")
    worker_path = Path(__file__).with_name("command_worker.py")
    worker_fd = _open_strict(worker_path, directory=False)
    runtime_fds.append(worker_fd)

    runtime_mounts: list[tuple[int, str]] = []
    for source, destination in (
        (Path("/etc/ld.so.cache"), "/etc/ld.so.cache"),
        (Path("/etc/nsswitch.conf"), "/etc/nsswitch.conf"),
        (Path("/etc/hosts"), "/etc/hosts"),
    ):
        descriptor = _open_runtime_file(source)
        if descriptor is not None:
            runtime_fds.append(descriptor)
            runtime_mounts.append((descriptor, destination))
    if review.network:
        for source, destination in (
            (Path("/etc/resolv.conf"), "/etc/resolv.conf"),
            (Path("/etc/ssl/certs/ca-certificates.crt"), "/etc/ssl/certs/ca-certificates.crt"),
        ):
            descriptor = _open_runtime_file(source)
            if descriptor is not None:
                runtime_fds.append(descriptor)
                runtime_mounts.append((descriptor, destination))

    landlock_rules: list[dict[str, str]] = [
        {"path": "/usr", "access": "r"},
        {"path": "/run/aios/executable", "access": "rx"},
        {"path": "/proc", "access": "r"},
        {"path": "/dev", "access": "rw"},
        {"path": "/tmp", "access": "rw"},
        {"path": "/home/aios", "access": "rw"},
    ]
    for dependency in review.dependencies:
        landlock_rules.append({"path": dependency.path, "access": "rx"})
    for workspace in review.workspaces:
        landlock_rules.append(
            {"path": workspace.mount_path, "access": "rw" if workspace.writable else "r"}
        )
    config_fd = _sealed_json_fd(
        {
            "version": 1,
            "argv": list(review.argv),
            "cwd": review.cwd,
            "network": review.network,
            "minimum_landlock_abi": MIN_LANDLOCK_ABI,
            "landlock_rules": landlock_rules,
            "cpu_seconds": max(1, min(601, math.ceil(review.limits.timeout_seconds) + 1)),
        }
    )
    runtime_fds.append(config_fd)

    arguments: list[str] = [
        f"/proc/self/fd/{bwrap_fd}",
        "--die-with-parent",
        "--new-session",
        "--unshare-all",
    ]
    if review.network:
        arguments.append("--share-net")
    arguments.extend(
        [
            "--disable-userns",
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--tmpfs",
            "/",
            "--dir",
            "/usr",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib",
            "/lib64",
            "--dir",
            "/etc",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/home",
            "--dir",
            "/home/aios",
            "--dir",
            "/run",
            "--dir",
            "/run/aios",
            "--dir",
            "/workspace",
        ]
    )
    for key, value in _SAFE_ENV.items():
        arguments.extend(("--setenv", key, value))
    for descriptor, destination in runtime_mounts:
        parent = str(PurePosixPath(destination).parent)
        if parent not in ("/", "/etc"):
            arguments.extend(("--dir", parent))
        arguments.extend(("--ro-bind", f"/proc/self/fd/{descriptor}", destination))
    arguments.extend(
        (
            "--ro-bind",
            f"/proc/self/fd/{worker_fd}",
            "/run/aios/command_worker.py",
            "--ro-bind",
            f"/proc/self/fd/{config_fd}",
            "/run/aios/config.json",
            "--ro-bind",
            f"/proc/self/fd/{review.executable_fd}",
            "/run/aios/executable",
        )
    )
    for dependency in review.dependencies:
        arguments.extend(("--ro-bind", f"/proc/self/fd/{dependency.fd}", dependency.path))
    for workspace in review.workspaces:
        option = "--bind" if workspace.writable else "--ro-bind"
        arguments.extend((option, f"/proc/self/fd/{workspace.fd}", workspace.mount_path))
    arguments.extend(
        (
            "--chdir",
            review.cwd,
            "--",
            "/usr/bin/python3",
            "/run/aios/command_worker.py",
            "/run/aios/config.json",
        )
    )
    pass_fds = tuple(dict.fromkeys((*runtime_fds, *review._state.descriptors)))
    return (
        SandboxLaunch(
            argv=tuple(arguments),
            pass_fds=pass_fds,
            timeout_seconds=review.limits.timeout_seconds,
            stdout_limit=review.limits.stdout_bytes,
            stderr_limit=review.limits.stderr_bytes,
        ),
        tuple(runtime_fds),
    )


class CommandCapability:
    """Coordinate exact approval, revalidation, sandbox assembly, and execution."""

    def __init__(
        self,
        *,
        probes: SandboxProbes | None = None,
        runner: SandboxRunner | None = None,
    ) -> None:
        self.probes = probes or HostSandboxProbes()
        self.runner = runner or SubprocessSandboxRunner()

    def execute(
        self,
        review: CommandReview,
        approval_digest: str,
        *,
        cancel: threading.Event | None = None,
    ) -> CommandResult:
        """Execute once, only when approval exactly matches the immutable review."""

        if not isinstance(approval_digest, str) or not hmac.compare_digest(
            approval_digest, review.approval_digest
        ):
            raise CommandCapabilityError("approval_mismatch", "approval digest does not exactly match review")
        with review._state.lock:
            if review._state.closed:
                raise CommandCapabilityError("review_closed", "review grants are already closed")
            if review._state.consumed:
                raise CommandCapabilityError("review_consumed", "review has already been used")
            review._state.consumed = True
            runtime_fds: tuple[int, ...] = ()
            try:
                _revalidate_review(review)
                support = self.probes.inspect()
                launch, runtime_fds = _build_launch(review, support)
                return self.runner.run(launch, cancel)
            finally:
                for descriptor in runtime_fds:
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
                review._state.close_locked()


__all__ = [
    "CommandCapability",
    "CommandCapabilityError",
    "CommandResult",
    "CommandReview",
    "ExecutionLimits",
    "HostSandboxProbes",
    "SandboxLaunch",
    "SandboxProbes",
    "SandboxRunner",
    "SandboxSupport",
    "SubprocessSandboxRunner",
    "WorkspaceRequest",
    "create_review",
]
