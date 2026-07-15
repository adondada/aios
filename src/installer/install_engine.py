"""Privileged executor for the sole supported AI OS installation recipe.

The GTK installer must never import or call this module in-process.  It passes a
validated, secret-free plan and a separately sealed credential memfd to this
root-only helper.  This file intentionally has no generic command, package,
partition, copy-tree, or path-selection interface.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import dataclass, field
import fcntl
import hashlib
from importlib import metadata
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import stat
import subprocess
import sys
from typing import Any, NoReturn, Protocol, TextIO

try:  # Installed flat in /usr/lib/aios; imported as a package in developer tools.
    from .install_plan import (
        ESP_SIZE_BYTES,
        MINIMUM_DISK_SIZE_BYTES,
        DiskIdentity,
        InstallPlan,
        InstallPlanError,
        load_install_plan,
    )
except ImportError:  # pragma: no cover - exercised by the installed script layout
    from install_plan import (
        ESP_SIZE_BYTES,
        MINIMUM_DISK_SIZE_BYTES,
        DiskIdentity,
        InstallPlan,
        InstallPlanError,
        load_install_plan,
    )


PROFILE_ID = "uefi-gpt-ext4-xfce-v1"
TARGET_MOUNTPOINT = Path("/mnt")
GLOBAL_LOCK_PATH = Path("/run/lock/aios-installer.lock")
LIVE_BOOT_MOUNT = Path("/run/archiso/bootmnt")

# These are build-time contracts, not command-line options.  A generated local
# repository holds the complete dependency closure.  Network namespaces and a
# strict config parser make an online fallback impossible during installation.
OFFLINE_REPO_DIR = Path("/usr/share/aios/repo/x86_64")
OFFLINE_REPO_DB = OFFLINE_REPO_DIR / "aios-offline.db"
OFFLINE_REPO_FILES = OFFLINE_REPO_DIR / "aios-offline.files.tar.zst"
OFFLINE_REPO_CHECKSUMS = OFFLINE_REPO_DIR / "SHA256SUMS"
OFFLINE_REPO_PACKAGES = OFFLINE_REPO_DIR / "packages.txt"
OFFLINE_PACMAN_CONF = Path("/usr/share/aios/offline-pacman.conf")
HOST_PACMAN_CONF = Path("/etc/pacman.conf")
HOST_MIRRORLIST = Path("/etc/pacman.d/mirrorlist")
PACMAN_SYNC_DIR = Path("/var/lib/pacman/sync")

EXPECTED_OFFLINE_PACMAN_CONF = """[options]
Architecture = auto
SigLevel = Required DatabaseOptional
LocalFileSigLevel = Required
ParallelDownloads = 1
DisableDownloadTimeout
DisableSandboxFilesystem

[aios-offline]
Server = file:///usr/share/aios/repo/x86_64
"""

REQUIRED_PACKAGE_VERSIONS: Mapping[str, str] = {
    "archinstall": "4.4-1",
    "arch-install-scripts": "31-1",
}

BASE_PACKAGES = (
    "base",
    "sudo",
    "linux-firmware",
    "mkinitcpio",
)
KERNEL_PACKAGES = ("linux",)
TARGET_PACKAGES = (
    "alsa-utils",
    "amd-ucode",
    "brltty",
    "bubblewrap",
    "efibootmgr",
    "espeakup",
    "gtk4",
    "gvfs",
    "intel-ucode",
    "lightdm",
    "lightdm-gtk-greeter",
    "llama-cpp",
    "mesa",
    "network-manager-applet",
    "networkmanager",
    "noto-fonts",
    "pipewire",
    "pipewire-alsa",
    "pipewire-pulse",
    "polkit-gnome",
    "python",
    "python-gobject",
    "qemu-guest-agent",
    "systemd-resolvconf",
    "thunar",
    "tumbler",
    "wireplumber",
    "xdg-desktop-portal",
    "xdg-desktop-portal-gtk",
    "xdg-user-dirs",
    "xdg-utils",
    "xf86-video-vesa",
    "xfce4-panel",
    "xfce4-session",
    "xfce4-settings",
    "xfce4-terminal",
    "xfconf",
    "xfdesktop",
    "xfwm4",
    "xorg-server",
    "xorg-xinit",
)
TARGET_SERVICES = (
    "NetworkManager.service",
    "lightdm.service",
    "systemd-timesyncd.service",
)

MODEL_FILENAME = "qwen2.5-0.5b-instruct-q4_k_m.gguf"
MODEL_RELATIVE_PATH = PurePosixPath("usr/share/aios/models") / MODEL_FILENAME
MODEL_SHA256 = "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db"
MODEL_SIZE_BYTES = 491_400_032
MODEL_ENV_EXPECTED: Mapping[str, str] = {
    "AIOS_MODEL_REPOSITORY": "Qwen/Qwen2.5-0.5B-Instruct-GGUF",
    "AIOS_MODEL_REVISION": "9217f5db79a29953eb74d5343926648285ec7e67",
    "AIOS_MODEL_FILENAME": MODEL_FILENAME,
    "AIOS_MODEL_URL": (
        "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/"
        "9217f5db79a29953eb74d5343926648285ec7e67/"
        "qwen2.5-0.5b-instruct-q4_k_m.gguf"
    ),
    "AIOS_MODEL_SHA256": MODEL_SHA256,
    "AIOS_MODEL_SIZE": str(MODEL_SIZE_BYTES),
    "AIOS_MODEL_LICENSE": "Apache-2.0",
    "AIOS_MODEL_INSTALL_DIR": "/usr/share/aios/models",
}


@dataclass(frozen=True, slots=True)
class PayloadEntry:
    """One fixed regular file copied from the trusted live filesystem."""

    relative_path: PurePosixPath
    mode: int

    def __post_init__(self) -> None:
        if self.relative_path.is_absolute() or ".." in self.relative_path.parts:
            raise ValueError("payload paths must be normalized and relative")
        if not self.relative_path.parts:
            raise ValueError("payload paths cannot be empty")


# Keep this allowlist explicit.  In particular it excludes aios-setup, live user
# creation, autologin, readiness services, sysusers, and the live sudo rule.
PAYLOAD_MANIFEST = (
    PayloadEntry(PurePosixPath("etc/os-release"), 0o644),
    PayloadEntry(PurePosixPath("usr/lib/aios/assistant/__init__.py"), 0o644),
    PayloadEntry(PurePosixPath("usr/lib/aios/assistant/ai.py"), 0o755),
    PayloadEntry(PurePosixPath("usr/lib/aios/assistant/aios_chat.py"), 0o755),
    PayloadEntry(PurePosixPath("usr/lib/aios/assistant/assistantd.py"), 0o755),
    PayloadEntry(PurePosixPath("usr/lib/aios/assistant/client.py"), 0o644),
    PayloadEntry(PurePosixPath("usr/lib/aios/assistant/presentation.py"), 0o644),
    PayloadEntry(PurePosixPath("usr/lib/aios/assistant/protocol.py"), 0o644),
    PayloadEntry(PurePosixPath("usr/bin/ai"), 0o755),
    PayloadEntry(PurePosixPath("usr/bin/aios-chat"), 0o755),
    PayloadEntry(PurePosixPath("usr/lib/systemd/user/aios-assistantd.service"), 0o644),
    PayloadEntry(PurePosixPath("usr/share/applications/org.aios.Chat.desktop"), 0o644),
    PayloadEntry(PurePosixPath("etc/xdg/autostart/aios-shortcut.desktop"), 0o644),
    PayloadEntry(PurePosixPath("usr/local/lib/aios/configure-assistant-shortcut"), 0o755),
    PayloadEntry(PurePosixPath("usr/share/aios/model.env"), 0o644),
    PayloadEntry(MODEL_RELATIVE_PATH, 0o644),
    PayloadEntry(
        PurePosixPath("usr/share/licenses/aios-model-qwen2.5-0.5b/LICENSE"),
        0o644,
    ),
    PayloadEntry(PurePosixPath("usr/share/doc/aios/security-model.md"), 0o644),
)

FORBIDDEN_PAYLOAD_FRAGMENTS = (
    "aios-live",
    "aios-ready",
    "aios-setup",
    "autologin",
    "create-live-user",
    "sudoers.d/10-aios-live",
)

MAX_PLAN_BYTES = 64 * 1024
MAX_SECRETS_BYTES = 4 * 1024
MAX_COMMAND_OUTPUT_BYTES = 1024 * 1024
SECRETS_SCHEMA_VERSION = 1


class EngineError(RuntimeError):
    """Expected failure carrying only a credential-safe public message."""

    def __init__(self, code: str, public_message: str):
        super().__init__(public_message)
        self.code = code
        self.public_message = public_message


class PreflightError(EngineError):
    def __init__(self, public_message: str):
        super().__init__("preflight_refused", public_message)


class DependencyError(EngineError):
    def __init__(self, public_message: str):
        super().__init__("dependency_error", public_message)


class SecretsError(EngineError):
    def __init__(self, public_message: str):
        super().__init__("invalid_secrets", public_message)


class PayloadError(EngineError):
    def __init__(self, public_message: str):
        super().__init__("payload_error", public_message)


class InstallationError(EngineError):
    def __init__(self, public_message: str):
        super().__init__("installation_error", public_message)


@dataclass(frozen=True, slots=True)
class InstallSecrets:
    """Validated password hash; its repr never includes credential material."""

    user_password_hash: str = field(repr=False)

    def __repr__(self) -> str:
        return "InstallSecrets(user_password_hash=<redacted>)"

    __str__ = __repr__


# The unprivileged frontend uses libxcrypt's canonical yescrypt setting.  Do
# not accept merely yescrypt-looking strings: chpasswd can store an unusable
# setting verbatim and archinstall 4.4 does not report that boolean failure.
_YESCRYPT_HASH = re.compile(
    r"^\$y\$j9T\$[./A-Za-z0-9]{22}\$[./A-Za-z0-9]{43}$"
)
_SHA512_CRYPT_HASH = re.compile(
    r"^\$6\$(?:rounds=[1-9][0-9]{3,8}\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$"
)


def load_install_secrets(raw: bytes | str) -> InstallSecrets:
    """Parse the exact credential schema without accepting plaintext aliases."""

    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    if not isinstance(data, bytes) or len(data) > MAX_SECRETS_BYTES:
        raise SecretsError("secrets JSON is too large")

    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise SecretsError("secrets JSON contains a duplicate field")
            result[key] = value
        return result

    def reject_constant(_value: str) -> NoReturn:
        raise SecretsError("secrets JSON contains a non-finite number")

    try:
        decoded = json.loads(
            data,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SecretsError("secrets JSON is invalid") from exc

    if not isinstance(decoded, dict) or set(decoded) != {
        "schema_version",
        "user_password_hash",
    }:
        raise SecretsError("secrets JSON has an unsupported shape")
    if type(decoded["schema_version"]) is not int or decoded["schema_version"] != 1:
        raise SecretsError("secrets JSON requires schema_version 1")
    password_hash = decoded["user_password_hash"]
    if not isinstance(password_hash, str) or len(password_hash) > 255:
        raise SecretsError("user_password_hash must be a supported crypt hash")
    if not (
        _YESCRYPT_HASH.fullmatch(password_hash)
        or _SHA512_CRYPT_HASH.fullmatch(password_hash)
    ):
        raise SecretsError("only yescrypt or SHA-512 crypt password hashes are accepted")
    return InstallSecrets(password_hash)


def validate_secret_fd(fd: int) -> os.stat_result:
    """Require an immutable sealed memfd, rejecting ordinary regular files.

    Linux reports a memfd as a regular file, so ``S_ISREG`` alone cannot make
    this distinction.  Full seals plus a zero link count provide a host-testable
    check and prevent the unprivileged sender from changing bytes after review.
    """

    if type(fd) is not int or fd < 0:
        raise SecretsError("secrets fd must be a non-negative integer")
    try:
        info = os.fstat(fd)
    except OSError as exc:
        raise SecretsError("secrets fd is not open") from exc
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 0:
        raise SecretsError("secrets must be supplied through a sealed memfd")

    seal_names = ("F_SEAL_SEAL", "F_SEAL_SHRINK", "F_SEAL_GROW", "F_SEAL_WRITE")
    if not hasattr(fcntl, "F_GET_SEALS") or any(
        not hasattr(fcntl, name) for name in seal_names
    ):
        raise SecretsError("sealed memfd validation is unavailable")
    required_seals = 0
    for name in seal_names:
        required_seals |= int(getattr(fcntl, name))
    try:
        actual_seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
    except OSError as exc:
        raise SecretsError("ordinary files cannot be used for secrets") from exc
    if actual_seals & required_seals != required_seals:
        raise SecretsError("secrets memfd must be immutable and fully sealed")
    try:
        fd_flags = fcntl.fcntl(fd, fcntl.F_GETFD)
        fcntl.fcntl(fd, fcntl.F_SETFD, fd_flags | fcntl.FD_CLOEXEC)
    except OSError as exc:
        raise SecretsError("could not protect the secrets memfd from child processes") from exc
    return info


def validate_distinct_fds(plan_fd: int, secrets_fd: int) -> None:
    if plan_fd == secrets_fd:
        raise SecretsError("plan and secrets must use distinct file descriptors")
    try:
        plan_info = os.fstat(plan_fd)
        secret_info = os.fstat(secrets_fd)
    except OSError as exc:
        raise SecretsError("plan or secrets fd is not open") from exc
    plan_object = (plan_info.st_dev, plan_info.st_ino, plan_info.st_rdev)
    secret_object = (secret_info.st_dev, secret_info.st_ino, secret_info.st_rdev)
    if plan_object == secret_object:
        raise SecretsError("plan and secrets must not refer to the same object")


def _read_fd_limited(fd: int, maximum: int, *, pread: bool = False) -> bytes:
    chunks: list[bytes] = []
    total = 0
    offset = 0
    while True:
        try:
            amount = min(64 * 1024, maximum + 1 - total)
            chunk = os.pread(fd, amount, offset) if pread else os.read(fd, amount)
        except OSError as exc:
            raise EngineError("fd_read_error", "could not read an input fd") from exc
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        offset += len(chunk)
        if total > maximum:
            raise EngineError("fd_too_large", "an input document is too large")
    return b"".join(chunks)


def read_plan_fd(fd: int) -> InstallPlan:
    try:
        return load_install_plan(_read_fd_limited(fd, MAX_PLAN_BYTES))
    except InstallPlanError as exc:
        raise PreflightError("installation plan validation failed") from exc


def read_secrets_fd(fd: int) -> InstallSecrets:
    validate_secret_fd(fd)
    try:
        return load_install_secrets(_read_fd_limited(fd, MAX_SECRETS_BYTES, pread=True))
    except EngineError:
        raise


def require_root(euid: int | None = None) -> None:
    actual = os.geteuid() if euid is None else euid
    if actual != 0:
        raise PreflightError("the installation engine must run as root")


@contextmanager
def exclusive_installer_lock(path: Path = GLOBAL_LOCK_PATH) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise PreflightError("cannot open the global installer lock") from exc
    try:
        os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise PreflightError("another AI OS installation is already running") from exc
        yield
    finally:
        os.close(fd)


Command = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


def run_command(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
    """Run one fixed argv without a shell, stdin, inherited output, or locale drift."""

    if not argv or any(not isinstance(value, str) or not value for value in argv):
        raise ValueError("command argv must contain non-empty strings")
    env = {
        "HOME": "/root",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/bin",
    }
    completed = subprocess.run(
        list(argv),
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    if len(completed.stdout) + len(completed.stderr) > MAX_COMMAND_OUTPUT_BYTES:
        raise DependencyError("a system command returned excessive output")
    if completed.returncode != 0:
        raise DependencyError("a required system command failed")
    return completed


def check_required_versions(command: Command = run_command) -> None:
    for package, expected in REQUIRED_PACKAGE_VERSIONS.items():
        result = command(("pacman", "-Q", package))
        if result.stdout.strip() != f"{package} {expected}":
            raise DependencyError(f"{package} must be exactly {expected}")


def _parse_model_env(path: Path) -> dict[str, str]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise PayloadError("the bundled model manifest is missing") from exc
    values: dict[str, str] = {}
    for line in lines:
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise PayloadError("the bundled model manifest is malformed")
        key, value = line.split("=", 1)
        if key in values or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise PayloadError("the bundled model manifest is malformed")
        values[key] = value
    return values


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise PayloadError("AI OS payload inputs must be regular files")
        with os.fdopen(fd, "rb") as source:
            while block := source.read(1024 * 1024):
                digest.update(block)
    except OSError as exc:
        raise PayloadError("could not read an AI OS payload file") from exc
    return digest.hexdigest()


def _safe_directory_chain(
    root: Path,
    relative_path: PurePosixPath,
    *,
    create: bool,
) -> Path:
    """Reject symlink/non-directory ancestors below a trusted root."""

    try:
        root_info = root.lstat()
    except OSError as exc:
        raise PayloadError("an AI OS payload root is unavailable") from exc
    if not stat.S_ISDIR(root_info.st_mode):
        raise PayloadError("an AI OS payload root is not a directory")
    current = root
    for part in relative_path.parts[:-1]:
        current /= part
        try:
            info = current.lstat()
        except FileNotFoundError:
            if not create:
                raise PayloadError("an AI OS payload source directory is missing")
            try:
                current.mkdir(mode=0o755)
                info = current.lstat()
            except OSError as exc:
                raise PayloadError("could not create an AI OS payload directory") from exc
        except OSError as exc:
            raise PayloadError("could not inspect an AI OS payload directory") from exc
        if not stat.S_ISDIR(info.st_mode):
            raise PayloadError("AI OS payload paths cannot traverse symlinks")
    return current


def validate_payload_sources(live_root: Path = Path("/")) -> None:
    manifest_paths = [str(entry.relative_path) for entry in PAYLOAD_MANIFEST]
    if len(manifest_paths) != len(set(manifest_paths)):
        raise PayloadError("the AI OS payload allowlist contains a duplicate")
    if any(
        fragment in path.casefold()
        for path in manifest_paths
        for fragment in FORBIDDEN_PAYLOAD_FRAGMENTS
    ):
        raise PayloadError("the AI OS payload allowlist contains a live-only file")

    for entry in PAYLOAD_MANIFEST:
        _safe_directory_chain(live_root, entry.relative_path, create=False)
        source = live_root.joinpath(*entry.relative_path.parts)
        try:
            source_info = source.lstat()
        except OSError as exc:
            raise PayloadError("an allowlisted AI OS payload file is missing") from exc
        if not stat.S_ISREG(source_info.st_mode):
            raise PayloadError("AI OS payload sources must be regular files")

    model_env = live_root / "usr/share/aios/model.env"
    if _parse_model_env(model_env) != dict(MODEL_ENV_EXPECTED):
        raise PayloadError("the bundled model manifest does not match the pinned model")
    model = live_root.joinpath(*MODEL_RELATIVE_PATH.parts)
    if model.stat().st_size != MODEL_SIZE_BYTES or _sha256_file(model) != MODEL_SHA256:
        raise PayloadError("the bundled model failed size or SHA-256 verification")


def _copy_regular_file(source: Path, target: Path, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        source_flags = os.O_RDONLY | os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            source_flags |= os.O_NOFOLLOW
        source_fd = os.open(source, source_flags)
        if not stat.S_ISREG(os.fstat(source_fd).st_mode):
            os.close(source_fd)
            raise PayloadError("AI OS payload sources must be regular files")
        target_fd = os.open(target, flags, mode)
        with os.fdopen(source_fd, "rb") as source_file, os.fdopen(target_fd, "wb") as target_file:
            shutil.copyfileobj(source_file, target_file, length=1024 * 1024)
            target_file.flush()
            os.fsync(target_file.fileno())
        os.chmod(target, mode, follow_symlinks=False)
        os.chown(target, 0, 0, follow_symlinks=False)
    except OSError as exc:
        raise PayloadError("could not install an AI OS payload file") from exc


def install_payload(live_root: Path, target_root: Path) -> None:
    validate_payload_sources(live_root)
    for entry in PAYLOAD_MANIFEST:
        source = live_root.joinpath(*entry.relative_path.parts)
        target = target_root.joinpath(*entry.relative_path.parts)
        _safe_directory_chain(target_root, entry.relative_path, create=True)
        source_digest = _sha256_file(source)
        if entry.relative_path == PurePosixPath("etc/os-release") and target.is_symlink():
            # Arch owns /usr/lib/os-release and normally exposes it through this
            # exact relative link.  Replace only that known package-created link;
            # any other symlink remains a fail-closed O_NOFOLLOW error.
            if os.readlink(target) not in ("../usr/lib/os-release", "/usr/lib/os-release"):
                raise PayloadError("the target os-release link is unexpected")
            target.unlink()
        _copy_regular_file(source, target, entry.mode)
        if _sha256_file(target) != source_digest:
            raise PayloadError("an installed AI OS payload file failed verification")

    target_model = target_root.joinpath(*MODEL_RELATIVE_PATH.parts)
    if target_model.stat().st_size != MODEL_SIZE_BYTES:
        raise PayloadError("the installed model has the wrong size")
    if _sha256_file(target_model) != MODEL_SHA256:
        raise PayloadError("the installed model failed SHA-256 verification")

    wants_relative = PurePosixPath("etc/systemd/user/default.target.wants/aios-assistantd.service")
    wants = _safe_directory_chain(target_root, wants_relative, create=True)
    link = wants / "aios-assistantd.service"
    try:
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to("/usr/lib/systemd/user/aios-assistantd.service")
    except OSError as exc:
        raise PayloadError("could not enable the installed assistant service") from exc


@dataclass(frozen=True, slots=True)
class StockPacmanConfiguration:
    pacman_conf: bytes
    mirrorlist: bytes


def capture_stock_pacman_configuration(
    pacman_conf: Path = HOST_PACMAN_CONF,
    mirrorlist: Path = HOST_MIRRORLIST,
) -> StockPacmanConfiguration:
    try:
        config = pacman_conf.read_bytes()
        mirrors = mirrorlist.read_bytes()
    except OSError as exc:
        raise DependencyError("the stock pacman configuration is unavailable") from exc
    if b"[core]" not in config or b"[extra]" not in config:
        raise DependencyError("the stock pacman configuration lacks official repositories")
    if b"/etc/pacman.d/mirrorlist" not in config or b"Server" not in mirrors:
        raise DependencyError("the stock Arch mirror configuration is invalid")
    return StockPacmanConfiguration(config, mirrors)


def validate_offline_repository(
    repo_dir: Path = OFFLINE_REPO_DIR,
    repo_db: Path = OFFLINE_REPO_DB,
    pacman_conf: Path = OFFLINE_PACMAN_CONF,
) -> None:
    if not repo_dir.is_dir() or not repo_db.is_symlink():
        raise DependencyError("the generated offline package repository is missing")
    try:
        if os.readlink(repo_db) != "aios-offline.db.tar.zst":
            raise DependencyError("the offline repository database link is not pinned")
    except OSError as exc:
        raise DependencyError("the offline repository database is unavailable") from exc
    database_archive = repo_dir / "aios-offline.db.tar.zst"
    files_archive = repo_dir / "aios-offline.files.tar.zst"
    checksum_path = repo_dir / "SHA256SUMS"
    packages_path = repo_dir / "packages.txt"
    required_metadata = (database_archive, files_archive, checksum_path, packages_path)
    if any(not path.is_file() or path.is_symlink() for path in required_metadata):
        raise DependencyError("the offline repository metadata is incomplete")
    try:
        text = pacman_conf.read_text(encoding="utf-8")
    except OSError as exc:
        raise DependencyError("the offline pacman configuration is missing") from exc
    expected_config = EXPECTED_OFFLINE_PACMAN_CONF.replace(
        "file:///usr/share/aios/repo/x86_64",
        f"file://{repo_dir}",
    )
    if text != expected_config:
        raise DependencyError("the offline pacman configuration is not the pinned policy")

    try:
        package_names = packages_path.read_text(encoding="utf-8").splitlines()
        checksum_lines = checksum_path.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError) as exc:
        raise DependencyError("the offline repository manifests are unreadable") from exc
    if package_names != sorted(set(package_names)) or any(
        not re.fullmatch(r"[a-z0-9@._+:-]+", package) for package in package_names
    ):
        raise DependencyError("the offline package-name manifest is malformed")
    required_roots = set(BASE_PACKAGES + KERNEL_PACKAGES + TARGET_PACKAGES)
    if not required_roots.issubset(package_names):
        raise DependencyError("the offline repository lacks a required package root")

    checksums: dict[str, str] = {}
    for line in checksum_lines:
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9@._+:-]+)", line)
        if not match or match.group(2) in checksums:
            raise DependencyError("the offline checksum manifest is malformed")
        checksums[match.group(2)] = match.group(1)
    repository_files = {
        path.name
        for path in repo_dir.iterdir()
        if path.is_file()
        and not path.is_symlink()
        and (
            path.name.endswith(".pkg.tar.zst")
            or path.name.endswith(".pkg.tar.zst.sig")
            or path.name in {database_archive.name, files_archive.name}
        )
    }
    if set(checksums) != repository_files:
        raise DependencyError("the offline checksum manifest does not cover the repository")
    archives = {name for name in repository_files if name.endswith(".pkg.tar.zst")}
    if any(f"{archive}.sig" not in repository_files for archive in archives):
        raise DependencyError("an offline package signature is missing")
    for name, expected_digest in checksums.items():
        if _sha256_file(repo_dir / name) != expected_digest:
            raise DependencyError("an offline repository file failed SHA-256 verification")


def _write_root_file(path: Path, contents: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.aios-new")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(temporary, flags, mode)
        with os.fdopen(fd, "wb") as output:
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary, mode, follow_symlinks=False)
        os.chown(temporary, 0, 0, follow_symlinks=False)
        os.replace(temporary, path)
    except OSError as exc:
        temporary.unlink(missing_ok=True)
        raise InstallationError("could not restore the target pacman configuration") from exc


def restore_target_pacman_configuration(
    target_root: Path,
    stock: StockPacmanConfiguration,
) -> None:
    _safe_directory_chain(
        target_root,
        PurePosixPath("etc/pacman.conf"),
        create=False,
    )
    _safe_directory_chain(
        target_root,
        PurePosixPath("etc/pacman.d/mirrorlist"),
        create=False,
    )
    _write_root_file(target_root / "etc/pacman.conf", stock.pacman_conf)
    _write_root_file(target_root / "etc/pacman.d/mirrorlist", stock.mirrorlist)
    sync_dir = target_root / "var/lib/pacman/sync"
    if sync_dir.is_dir():
        for stale in sync_dir.glob("aios-offline.db*"):
            if stale.is_file() or stale.is_symlink():
                stale.unlink()


def enter_private_offline_namespace(
    command: Command = run_command,
    *,
    unshare: Callable[[int], None] = os.unshare,
    offline_pacman_conf: Path = OFFLINE_PACMAN_CONF,
    host_pacman_conf: Path = HOST_PACMAN_CONF,
    pacman_sync_dir: Path = PACMAN_SYNC_DIR,
) -> None:
    # Keep numeric fallbacks for Python builds that omit Linux clone constants.
    clone_newns = int(getattr(os, "CLONE_NEWNS", 0x00020000))
    clone_newnet = int(getattr(os, "CLONE_NEWNET", 0x40000000))
    try:
        unshare(clone_newns | clone_newnet)
        pacman_sync_dir.mkdir(parents=True, exist_ok=True)
        command(("mount", "--make-rprivate", "/"))
        command(("mount", "--bind", str(offline_pacman_conf), str(host_pacman_conf)))
        command(
            (
                "mount",
                "--options",
                "remount,bind,ro",
                str(host_pacman_conf),
            )
        )
        command(
            (
                "mount",
                "--types",
                "tmpfs",
                "--options",
                "mode=0755,nosuid,nodev,noexec",
                "tmpfs",
                str(pacman_sync_dir),
            )
        )
    except (OSError, EngineError) as exc:
        raise DependencyError("could not create the private offline install namespace") from exc


@dataclass(frozen=True, slots=True)
class DiskSnapshot:
    requested_path: str
    canonical_path: str
    device_type: str
    size_bytes: int
    removable: bool
    model: str
    serial: str
    wwn: str
    major_minor: str
    logical_sector_bytes: int
    member_paths: tuple[str, ...]
    member_devnos: tuple[str, ...]
    mountpoints: tuple[str, ...] = ()
    swaps: tuple[str, ...] = ()
    holders: tuple[str, ...] = ()
    live_media_devno: str = ""

    def mutation_fingerprint(self) -> str:
        document = {
            "canonical_path": self.canonical_path,
            "size_bytes": self.size_bytes,
            "model": self.model,
            "serial": self.serial,
            "wwn": self.wwn,
            "major_minor": self.major_minor,
            "logical_sector_bytes": self.logical_sector_bytes,
            "member_devnos": self.member_devnos,
        }
        encoded = json.dumps(document, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    def disk_identity(self) -> DiskIdentity:
        return DiskIdentity(
            path=self.requested_path,
            size_bytes=self.size_bytes,
            model=self.model,
            serial=self.serial,
        )


def _device_devno(path: str) -> str:
    try:
        info = os.stat(path, follow_symlinks=True)
    except OSError as exc:
        raise PreflightError("the selected target device does not exist") from exc
    if not stat.S_ISBLK(info.st_mode):
        raise PreflightError("the selected target is not a block device")
    return f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"


def _holders_for(devnos: Sequence[str], sys_dev_block: Path = Path("/sys/dev/block")) -> tuple[str, ...]:
    holders: set[str] = set()
    for devno in devnos:
        try:
            device_sysfs = (sys_dev_block / devno).resolve(strict=True)
            holder_dir = device_sysfs / "holders"
            holders.update(entry.name for entry in holder_dir.iterdir())
        except OSError as exc:
            raise PreflightError("could not inspect target device holders") from exc
    return tuple(sorted(holders))


def _string_field(node: Mapping[str, object], name: str) -> str:
    value = node.get(name, "")
    if value is None:
        return ""
    if not isinstance(value, str):
        raise PreflightError("lsblk returned malformed device metadata")
    return value.strip()


def probe_disk(
    path: str,
    command: Command = run_command,
    *,
    device_devno: Callable[[str], str] = _device_devno,
    holders_for: Callable[[Sequence[str]], tuple[str, ...]] = _holders_for,
    live_boot_mount: Path = LIVE_BOOT_MOUNT,
) -> DiskSnapshot:
    argv = (
        "lsblk",
        "--json",
        "--bytes",
        "--paths",
        "--output",
        "PATH,TYPE,SIZE,RM,MOUNTPOINTS,MAJ:MIN,LOG-SEC,MODEL,SERIAL,WWN",
        path,
    )
    result = command(argv)
    try:
        document = json.loads(result.stdout)
        roots = document["blockdevices"]
        if not isinstance(roots, list) or len(roots) != 1 or not isinstance(roots[0], dict):
            raise ValueError
        root: Mapping[str, object] = roots[0]
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise PreflightError("lsblk returned malformed device metadata") from exc

    members: list[Mapping[str, object]] = []

    def visit(node: Mapping[str, object]) -> None:
        members.append(node)
        children = node.get("children", [])
        if children is None:
            return
        if not isinstance(children, list) or any(not isinstance(child, dict) for child in children):
            raise PreflightError("lsblk returned malformed child metadata")
        for child in children:
            visit(child)

    visit(root)
    member_paths = tuple(_string_field(node, "path") for node in members)
    member_devnos = tuple(_string_field(node, "maj:min") for node in members)
    if any(not value for value in member_paths + member_devnos):
        raise PreflightError("lsblk omitted required target metadata")
    if device_devno(path) != member_devnos[0]:
        raise PreflightError("the selected device node changed during inspection")

    mountpoints: set[str] = set()
    for node in members:
        values = node.get("mountpoints", [])
        if values is None:
            continue
        if not isinstance(values, list):
            raise PreflightError("lsblk returned malformed mount metadata")
        mountpoints.update(value for value in values if isinstance(value, str) and value)

    swap_result = command(("swapon", "--show", "--noheadings", "--raw", "--output", "NAME"))
    swaps_found: set[str] = set()
    for line in swap_result.stdout.splitlines():
        swap_path = line.strip()
        if not swap_path:
            continue
        if swap_path in member_paths:
            swaps_found.add(swap_path)
            continue
        try:
            if device_devno(swap_path) in member_devnos:
                swaps_found.add(swap_path)
        except PreflightError:
            # Active swap files are necessarily on a mounted filesystem, which
            # is independently refused above.  Non-block paths can be ignored.
            continue
    swaps = tuple(sorted(swaps_found))

    live_result = command(
        (
            "findmnt",
            "--noheadings",
            "--output",
            "MAJ:MIN",
            "--mountpoint",
            str(live_boot_mount),
        )
    )
    live_lines = [line.strip() for line in live_result.stdout.splitlines() if line.strip()]
    if len(live_lines) != 1 or not re.fullmatch(r"[0-9]+:[0-9]+", live_lines[0]):
        raise PreflightError("could not identify the live installation medium")

    size = root.get("size")
    removable = root.get("rm")
    sector = root.get("log-sec")
    if type(size) is not int or type(sector) is not int or type(removable) not in (bool, int):
        raise PreflightError("lsblk returned malformed numeric metadata")
    if removable not in (False, 0, True, 1):
        raise PreflightError("lsblk returned malformed removable metadata")

    return DiskSnapshot(
        requested_path=path,
        canonical_path=_string_field(root, "path"),
        device_type=_string_field(root, "type"),
        size_bytes=size,
        removable=bool(removable),
        model=_string_field(root, "model"),
        serial=_string_field(root, "serial"),
        wwn=_string_field(root, "wwn"),
        major_minor=member_devnos[0],
        logical_sector_bytes=sector,
        member_paths=member_paths,
        member_devnos=member_devnos,
        mountpoints=tuple(sorted(mountpoints)),
        swaps=swaps,
        holders=holders_for(member_devnos),
        live_media_devno=live_lines[0],
    )


def validate_disk_snapshot(
    plan: InstallPlan,
    snapshot: DiskSnapshot,
    *,
    uefi_present: bool | None = None,
) -> None:
    if uefi_present is None:
        uefi_present = Path("/sys/firmware/efi").is_dir()
    if not uefi_present:
        raise PreflightError("this install profile requires a UEFI boot")
    if snapshot.device_type != "disk":
        raise PreflightError("the selected target must be a whole disk")
    if snapshot.removable:
        raise PreflightError("removable disks are not accepted by this install profile")
    if snapshot.size_bytes < MINIMUM_DISK_SIZE_BYTES:
        raise PreflightError("the selected disk is smaller than 24 GiB")
    if snapshot.logical_sector_bytes not in (512, 4096):
        raise PreflightError("the selected disk has an unsupported logical sector size")
    if snapshot.mountpoints:
        raise PreflightError("the selected disk or one of its children is mounted")
    if snapshot.swaps:
        raise PreflightError("the selected disk or one of its children is active swap")
    if snapshot.holders:
        raise PreflightError("the selected disk has active holder devices")
    if not snapshot.live_media_devno:
        raise PreflightError("the live installation medium could not be identified")
    if snapshot.live_media_devno in snapshot.member_devnos:
        raise PreflightError("the selected target contains the live installation medium")
    try:
        observed = snapshot.disk_identity()
    except InstallPlanError as exc:
        raise PreflightError("the selected disk identity is invalid") from exc
    if observed != plan.disk:
        raise PreflightError("the selected disk no longer matches the reviewed plan")


class DiskProbe(Protocol):
    def __call__(self, path: str) -> DiskSnapshot: ...


def preflight_disk(
    plan: InstallPlan,
    probe: DiskProbe = probe_disk,
    *,
    uefi_present: bool | None = None,
) -> DiskSnapshot:
    snapshot = probe(plan.disk.path)
    validate_disk_snapshot(plan, snapshot, uefi_present=uefi_present)
    return snapshot


@dataclass(frozen=True, slots=True)
class ArchinstallBindings:
    device_handler: Any
    FilesystemHandler: Any
    Installer: Any
    DeviceModification: Any
    DiskLayoutConfiguration: Any
    DiskLayoutType: Any
    FilesystemType: Any
    ModificationStatus: Any
    PartitionFlag: Any
    PartitionModification: Any
    PartitionType: Any
    Size: Any
    Unit: Any
    Bootloader: Any
    LocaleConfiguration: Any
    PacmanConfiguration: Any
    Password: Any
    User: Any
    SysCommand: Any


def load_archinstall_bindings() -> ArchinstallBindings:
    # Merely importing archinstall.lib.installer auto-loads every registered
    # `archinstall.plugin` entry point as root.  Enumerating metadata does not
    # execute entry points, so refuse a non-empty set before the first import.
    try:
        plugin_entries = tuple(metadata.entry_points(group="archinstall.plugin"))
    except Exception as exc:
        raise DependencyError("could not verify the archinstall plugin set") from exc
    if plugin_entries:
        raise DependencyError("archinstall plugins are forbidden by the fixed install profile")
    try:
        from archinstall.lib.command import SysCommand
        from archinstall.lib.disk.device_handler import device_handler
        from archinstall.lib.disk.filesystem import FilesystemHandler
        from archinstall.lib.installer import Installer
        from archinstall.lib.models.bootloader import Bootloader
        from archinstall.lib.models.device import (
            DeviceModification,
            DiskLayoutConfiguration,
            DiskLayoutType,
            FilesystemType,
            ModificationStatus,
            PartitionFlag,
            PartitionModification,
            PartitionType,
            Size,
            Unit,
        )
        from archinstall.lib.models.locale import LocaleConfiguration
        from archinstall.lib.models.pacman import PacmanConfiguration
        from archinstall.lib.models.users import Password, User
    except ImportError as exc:
        raise DependencyError("the pinned archinstall Python API is unavailable") from exc
    return ArchinstallBindings(
        device_handler=device_handler,
        FilesystemHandler=FilesystemHandler,
        Installer=Installer,
        DeviceModification=DeviceModification,
        DiskLayoutConfiguration=DiskLayoutConfiguration,
        DiskLayoutType=DiskLayoutType,
        FilesystemType=FilesystemType,
        ModificationStatus=ModificationStatus,
        PartitionFlag=PartitionFlag,
        PartitionModification=PartitionModification,
        PartitionType=PartitionType,
        Size=Size,
        Unit=Unit,
        Bootloader=Bootloader,
        LocaleConfiguration=LocaleConfiguration,
        PacmanConfiguration=PacmanConfiguration,
        Password=Password,
        User=User,
        SysCommand=SysCommand,
    )


def build_archinstall_layout(
    plan: InstallPlan,
    api: ArchinstallBindings,
    *,
    device_path: Path | None = None,
) -> Any:
    """Construct exactly a 1 GiB ESP and remaining-disk ext4 root."""

    selected_path = device_path or Path(plan.disk.path)
    device = api.device_handler.get_device(selected_path)
    if device is None:
        raise PreflightError("archinstall could not resolve the selected disk")
    sector_size = device.device_info.sector_size
    usable_end = device.device_info.total_size.gpt_end().align()
    esp_start = api.Size(1, api.Unit.MiB, sector_size)
    esp_length = api.Size(ESP_SIZE_BYTES // (1024**3), api.Unit.GiB, sector_size)
    esp = api.PartitionModification(
        status=api.ModificationStatus.CREATE,
        type=api.PartitionType.PRIMARY,
        start=esp_start,
        length=esp_length,
        mountpoint=Path("/boot"),
        fs_type=api.FilesystemType.FAT32,
        flags=[api.PartitionFlag.BOOT, api.PartitionFlag.ESP],
    )
    root_start = esp.end
    root_length = usable_end - root_start
    root = api.PartitionModification(
        status=api.ModificationStatus.CREATE,
        type=api.PartitionType.PRIMARY,
        start=root_start,
        length=root_length,
        mountpoint=Path("/"),
        fs_type=api.FilesystemType.EXT4,
        mount_options=[],
        flags=[],
    )
    modification = api.DeviceModification(device, wipe=True, partitions=[esp, root])
    return api.DiskLayoutConfiguration(
        config_type=api.DiskLayoutType.Default,
        device_modifications=[modification],
    )


def private_namespace_installer_class(api: ArchinstallBindings) -> Any:
    """Return an Installer variant whose chroots stay in our namespaces.

    Archinstall 4.4 defaults to ``arch-chroot -S``.  That asks host PID 1 to
    create a unit outside this process's private mount/network namespaces, so it
    cannot see the privately mounted target and would regain the host network.
    The pinned API centralizes normal install-path chroots in these two methods.
    """

    class PrivateNamespaceInstaller(api.Installer):  # type: ignore[misc, name-defined]
        def _chroot_argv(self, *args: str) -> list[str]:
            return ["arch-chroot", str(self.target), *args]

        def run_command(self, cmd: str, peek_output: bool = False) -> Any:
            argv = ["arch-chroot", str(self.target), *shlex.split(cmd)]
            return api.SysCommand(argv, peek_output=peek_output)

        def arch_chroot(
            self,
            cmd: str,
            run_as: str | None = None,
            peek_output: bool = False,
        ) -> Any:
            if run_as:
                argv = [
                    "arch-chroot",
                    str(self.target),
                    "su",
                    "-",
                    run_as,
                    "-c",
                    cmd,
                ]
                return api.SysCommand(argv, peek_output=peek_output)
            return self.run_command(cmd, peek_output=peek_output)

    return PrivateNamespaceInstaller


class ProgressEmitter:
    """Credential-free JSON Lines protocol for the unprivileged frontend."""

    def __init__(self, stream: TextIO | None = None):
        self._stream = stream if stream is not None else sys.stdout

    def emit(self, stage: str, status: str, **details: object) -> None:
        event: dict[str, object] = {
            "protocol_version": 1,
            "event": "install_progress",
            "profile": PROFILE_ID,
            "stage": stage,
            "status": status,
        }
        event.update(details)
        serialized = json.dumps(event, allow_nan=False, sort_keys=True, separators=(",", ":"))
        self._stream.write(serialized + "\n")
        self._stream.flush()


def _lock_target_root(command: Command, target_root: Path) -> None:
    # The hash never appears in argv or logs.  Archinstall sends it to chpasswd
    # on stdin; this separate fixed argv merely makes the root lock explicit.
    # Do not use arch-chroot -S here: systemd-run would escape the private
    # mount/network namespaces and cannot see the target mount created there.
    command(("arch-chroot", str(target_root), "passwd", "--lock", "root"))


def verify_target_accounts(
    target_root: Path,
    username: str,
    expected_password_hash: str,
    *,
    require_root_locked: bool,
) -> None:
    """Fail closed if archinstall silently failed to apply the reviewed hash."""

    shadow = target_root / "etc/shadow"
    try:
        _safe_directory_chain(
            target_root,
            PurePosixPath("etc/shadow"),
            create=False,
        )
        info = shadow.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise InstallationError("the target shadow database is not a regular file")
        entries: dict[str, str] = {}
        for line in shadow.read_text(encoding="utf-8").splitlines():
            fields = line.split(":")
            if len(fields) != 9 or not fields[0] or fields[0] in entries:
                raise InstallationError("the target shadow database is malformed")
            entries[fields[0]] = fields[1]
    except UnicodeDecodeError as exc:
        raise InstallationError("the target shadow database is malformed") from exc
    except OSError as exc:
        raise InstallationError("could not verify the target account database") from exc

    # Never include either actual or expected hashes in an exception or event.
    if entries.get(username) != expected_password_hash:
        raise InstallationError("the target user password hash was not applied")
    if require_root_locked:
        root_hash = entries.get("root", "")
        if not root_hash.startswith(("!", "*")):
            raise InstallationError("the target root account is not locked")


def verify_layout_device_binding(
    layout: Any,
    snapshot: DiskSnapshot,
    *,
    device_devno: Callable[[str], str] = _device_devno,
) -> None:
    """Bind archinstall's cached device object to the final kernel identity."""

    try:
        modifications = layout.device_modifications
        if len(modifications) != 1:
            raise ValueError
        bound_path = str(modifications[0].device.device_info.path)
    except (AttributeError, TypeError, ValueError) as exc:
        raise PreflightError("archinstall returned an unexpected device layout") from exc
    if bound_path != snapshot.canonical_path:
        raise PreflightError("archinstall resolved a different target device")
    if device_devno(bound_path) != snapshot.major_minor:
        raise PreflightError("the archinstall target device changed before mutation")


def _require_regular_nonempty(path: Path, description: str) -> None:
    try:
        info = path.lstat()
    except OSError as exc:
        raise InstallationError(f"the target {description} is missing") from exc
    if not stat.S_ISREG(info.st_mode) or info.st_size <= 0:
        raise InstallationError(f"the target {description} is invalid")


def finalize_and_verify_boot_artifacts(target_root: Path, layout: Any) -> None:
    """Brand and verify the minimum boot chain archinstall may fail past."""

    try:
        modifications = layout.device_modifications
        root_partition = modifications[0].partitions[1]
        partuuid = root_partition.partuuid
    except (AttributeError, IndexError, TypeError) as exc:
        raise InstallationError("the installed root partition identity is unavailable") from exc
    if not isinstance(partuuid, str) or not re.fullmatch(
        r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}",
        partuuid,
    ):
        raise InstallationError("the installed root PARTUUID is invalid")

    required_files = {
        target_root / "boot/vmlinuz-linux": "kernel image",
        target_root / "boot/initramfs-linux.img": "initramfs",
        target_root / "boot/loader/loader.conf": "systemd-boot loader configuration",
        target_root / "boot/EFI/systemd/systemd-bootx64.efi": "systemd-boot EFI binary",
        target_root / "boot/EFI/BOOT/BOOTX64.EFI": "fallback EFI binary",
    }
    for path, description in required_files.items():
        _require_regular_nonempty(path, description)

    loader_conf = target_root / "boot/loader/loader.conf"
    try:
        defaults = [
            line.split(None, 1)[1]
            for line in loader_conf.read_text(encoding="utf-8").splitlines()
            if line.startswith("default ") and len(line.split(None, 1)) == 2
        ]
    except (OSError, UnicodeError) as exc:
        raise InstallationError("the systemd-boot loader configuration is unreadable") from exc
    if len(defaults) != 1 or not re.fullmatch(r"[A-Za-z0-9_.+-]+\.conf", defaults[0]):
        raise InstallationError("the systemd-boot default entry is invalid")
    entry = target_root / "boot/loader/entries" / defaults[0]
    _require_regular_nonempty(entry, "boot loader entry")
    try:
        lines = entry.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        raise InstallationError("the boot loader entry is unreadable") from exc

    branded: list[str] = []
    title_seen = False
    for line in lines:
        if line.startswith("title"):
            if title_seen:
                raise InstallationError("the boot loader entry has duplicate titles")
            branded.append("title\tAI OS (linux)")
            title_seen = True
        else:
            branded.append(line)
    if not title_seen:
        raise InstallationError("the boot loader entry has no title")
    try:
        entry.write_text("\n".join(branded) + "\n", encoding="utf-8")
    except OSError as exc:
        raise InstallationError("could not brand the boot loader entry") from exc

    tokens = "\n".join(branded)
    required_patterns = (
        r"(?m)^title\s+AI OS \(linux\)$",
        r"(?m)^linux\s+/vmlinuz-linux$",
        r"(?m)^initrd\s+/initramfs-linux\.img$",
    )
    if any(re.search(pattern, tokens) is None for pattern in required_patterns):
        raise InstallationError("the boot loader entry does not match the installed root")
    option_lines = [line.split()[1:] for line in branded if line.startswith("options ")]
    if len(option_lines) != 1 or not {
        f"root=PARTUUID={partuuid}",
        "rootfstype=ext4",
        "rw",
    }.issubset(option_lines[0]):
        raise InstallationError("the boot loader entry does not match the installed root")


def perform_installation(
    plan: InstallPlan,
    secrets: InstallSecrets,
    initial_snapshot: DiskSnapshot,
    *,
    probe: DiskProbe = probe_disk,
    api: ArchinstallBindings | None = None,
    command: Command = run_command,
    emitter: ProgressEmitter | None = None,
    live_root: Path = Path("/"),
    target_root: Path = TARGET_MOUNTPOINT,
    stock_pacman: StockPacmanConfiguration,
    enter_namespace: Callable[[], None] | None = None,
    uefi_present: bool | None = None,
    layout_device_devno: Callable[[str], str] = _device_devno,
) -> None:
    """Execute the already-reviewed plan; all mutation begins after re-probe."""

    output = emitter or ProgressEmitter()
    validate_disk_snapshot(plan, initial_snapshot, uefi_present=uefi_present)
    namespace = enter_namespace or (lambda: enter_private_offline_namespace(command))
    namespace()
    bindings = api or load_archinstall_bindings()
    reviewed_snapshot = preflight_disk(plan, probe, uefi_present=uefi_present)
    if reviewed_snapshot.mutation_fingerprint() != initial_snapshot.mutation_fingerprint():
        raise PreflightError("the selected disk changed after preflight")
    layout = build_archinstall_layout(
        plan,
        bindings,
        device_path=Path(reviewed_snapshot.canonical_path),
    )
    filesystem = bindings.FilesystemHandler(layout)

    # This is intentionally adjacent to the first destructive API call.  It
    # catches device-node retargeting, hotplug replacement, and newly active
    # mounts/swap/holders after the UI's preflight.
    output.emit("disk", "verified", plan_sha256=plan.sha256())
    current_snapshot = preflight_disk(plan, probe, uefi_present=uefi_present)
    if current_snapshot.mutation_fingerprint() != reviewed_snapshot.mutation_fingerprint():
        raise PreflightError("the selected disk changed after preflight")
    verify_layout_device_binding(
        layout,
        current_snapshot,
        device_devno=layout_device_devno,
    )
    filesystem.perform_filesystem_operations()
    output.emit("disk", "mutated", plan_sha256=plan.sha256())

    output.emit("base", "installing")
    installer_class = private_namespace_installer_class(bindings)
    with installer_class(
        target_root,
        layout,
        base_packages=list(BASE_PACKAGES),
        kernels=list(KERNEL_PACKAGES),
        silent=True,
    ) as installation:
        installation.mount_ordered_layout()
        installation.sanity_check(offline=True, skip_ntp=True, skip_wkd=True)
        locale_config = bindings.LocaleConfiguration(
            plan.keyboard_layout,
            plan.locale,
            "UTF-8",
        )
        installation.minimal_installation(
            hostname=plan.hostname,
            locale_config=locale_config,
            pacman_config=bindings.PacmanConfiguration.default(),
        )
        installation.add_bootloader(
            bindings.Bootloader.Systemd,
            uki_enabled=False,
            bootloader_removable=False,
        )
        installation.add_additional_packages(list(TARGET_PACKAGES))
        user = bindings.User(
            plan.username,
            bindings.Password(enc_password=secrets.user_password_hash),
            True,
        )
        installation.create_users(user)
        verify_target_accounts(
            target_root,
            plan.username,
            secrets.user_password_hash,
            require_root_locked=False,
        )
        installation.enable_service(list(TARGET_SERVICES))
        if installation.set_timezone(plan.timezone) is False:
            raise InstallationError("could not configure the target timezone")
        _lock_target_root(command, target_root)
        verify_target_accounts(
            target_root,
            plan.username,
            secrets.user_password_hash,
            require_root_locked=True,
        )

        output.emit("payload", "installing")
        install_payload(live_root, target_root)
        restore_target_pacman_configuration(target_root, stock_pacman)
        installation.genfstab()
        finalize_and_verify_boot_artifacts(target_root, layout)
        if installation.post_install_check():
            raise InstallationError("archinstall did not complete every required step")

    output.emit("complete", "succeeded", plan_sha256=plan.sha256())


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise PreflightError("the installation engine command line is invalid")


def _parser() -> argparse.ArgumentParser:
    parser = _SafeArgumentParser(description="AI OS fixed-profile installation engine")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preflight", action="store_true")
    mode.add_argument("--install", action="store_true")
    parser.add_argument("--plan-fd", type=int, required=True, metavar="FD")
    parser.add_argument("--secrets-fd", type=int, metavar="FD")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    emitter = ProgressEmitter()
    try:
        args = _parser().parse_args(argv)
        require_root()
        if args.install and args.secrets_fd is None:
            raise SecretsError("--install requires --secrets-fd")
        if args.preflight and args.secrets_fd is not None:
            raise SecretsError("--preflight does not accept credential material")
        if args.secrets_fd is not None:
            validate_distinct_fds(args.plan_fd, args.secrets_fd)

        try:
            plan = read_plan_fd(args.plan_fd)
        finally:
            try:
                os.close(args.plan_fd)
            except OSError:
                pass
        secrets = None
        if args.install:
            try:
                secrets = read_secrets_fd(args.secrets_fd)
            finally:
                # The validated hash remains in a redacting object.  The raw
                # JSON memfd must not survive into archinstall child processes.
                try:
                    os.close(args.secrets_fd)
                except OSError:
                    pass
        with exclusive_installer_lock():
            emitter.emit("preflight", "started", plan_sha256=plan.sha256())
            check_required_versions()
            validate_offline_repository()
            stock = capture_stock_pacman_configuration()
            validate_payload_sources()
            initial = preflight_disk(plan)
            emitter.emit(
                "preflight",
                "succeeded",
                plan_sha256=plan.sha256(),
                disk_path=plan.disk.path,
            )
            if args.install:
                if secrets is None:  # Defensive narrowing; argparse checks above.
                    raise SecretsError("credential material is unavailable")
                # Archinstall's logger and pacstrap peek output are not part of
                # the public protocol.  Discard them so stdout remains JSONL and
                # third-party exception/log text cannot disclose credentials.
                with Path(os.devnull).open("w", encoding="utf-8") as discard:
                    with redirect_stdout(discard), redirect_stderr(discard):
                        perform_installation(
                            plan,
                            secrets,
                            initial,
                            stock_pacman=stock,
                            emitter=emitter,
                        )
        return 0
    except EngineError as exc:
        emitter.emit("error", "failed", code=exc.code, message=exc.public_message)
        return 2
    except KeyboardInterrupt:
        emitter.emit(
            "error",
            "failed",
            code="cancelled",
            message="the installation engine was interrupted",
        )
        return 130
    except SystemExit as exc:
        if exc.code in (None, 0):
            return 0
        emitter.emit(
            "error",
            "failed",
            code="internal_error",
            message="the installation engine failed safely",
        )
        return 3
    except Exception:
        # Do not serialize arbitrary exception text: it may originate in a
        # third-party library and could accidentally include credential input.
        emitter.emit(
            "error",
            "failed",
            code="internal_error",
            message="the installation engine failed safely",
        )
        return 3


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
