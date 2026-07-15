#!/usr/bin/env python3
"""AI OS graphical setup for the first deliberately narrow install profile.

The UI can install only one reviewed recipe: a UEFI system, one erased whole
disk, GPT, a 1 GiB FAT32 ESP mounted at /boot, an ext4 root filesystem, XFCE,
and the compact local-AI profile.  The privileged helper independently
revalidates the plan and the target immediately before mutation.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import threading
from typing import Any

from install_plan import (
    MINIMUM_DISK_SIZE_BYTES,
    DiskIdentity,
    InstallPlan,
    InstallPlanError,
    destructive_confirmation_for,
)
from state import InstallerState, load_options, option_by_id, validate_state


SOURCE_LIBRARY_ROOT = Path(__file__).resolve().parents[1]
if (SOURCE_LIBRARY_ROOT / "assistant").is_dir():
    sys.path.insert(0, str(SOURCE_LIBRARY_ROOT))
from assistant.client import ask as broker_ask  # noqa: E402


SYSTEM_OPTIONS = Path("/usr/share/aios/installer-options.json")
SOURCE_OPTIONS = Path(__file__).resolve().parents[2] / "config" / "installer-options.json"
UEFI_FIRMWARE_PATH = Path("/sys/firmware/efi")

LSBLK_ARGV = (
    "/usr/bin/lsblk",
    "--json",
    "--bytes",
    "--paths",
    "--output",
    "PATH,TYPE,SIZE,RO,RM,MOUNTPOINTS,MODEL,SERIAL",
)
OPENSSL_ARGV = ("/usr/bin/openssl", "passwd", "-6", "-stdin")
INSTALL_ARGV_PREFIX = (
    "/usr/bin/sudo",
    "-n",
    "-C",
)
INSTALL_ARGV_SUFFIX = (
    "/usr/bin/python",
    "/usr/lib/aios/install_engine.py",
    "--install",
)
MAX_LSBLK_JSON_BYTES = 1024 * 1024
MAX_PROGRESS_LINE_BYTES = 64 * 1024
SECRETS_SCHEMA_VERSION = 1
_SHA512_CRYPT_HASH = re.compile(
    r"^\$6\$(?:rounds=[1-9][0-9]{3,8}\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$"
)


class InstallerUIError(RuntimeError):
    """A credential-safe failure suitable for a concise UI message."""


def options_path() -> Path:
    override = os.environ.get("AIOS_INSTALLER_OPTIONS")
    if override:
        return Path(override)
    if SYSTEM_OPTIONS.exists():
        return SYSTEM_OPTIONS
    return SOURCE_OPTIONS


def _command_environment() -> dict[str, str]:
    return {
        "HOME": "/nonexistent",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/bin",
    }


def uefi_boot_available(path: Path = UEFI_FIRMWARE_PATH) -> bool:
    """Return whether this live session was booted through UEFI."""

    return path.is_dir()


def _mounted_descendant(node: Mapping[str, object]) -> bool:
    mountpoints = node.get("mountpoints")
    if isinstance(mountpoints, str):
        if mountpoints:
            return True
    elif isinstance(mountpoints, list):
        if any(isinstance(value, str) and value for value in mountpoints):
            return True
    elif mountpoints is not None:
        raise InstallerUIError("lsblk returned malformed mount metadata")

    children = node.get("children", [])
    if children is None:
        return False
    if not isinstance(children, list) or any(not isinstance(child, dict) for child in children):
        raise InstallerUIError("lsblk returned malformed child metadata")
    return any(_mounted_descendant(child) for child in children)


def parse_candidate_disks(raw: str | bytes) -> list[DiskIdentity]:
    """Parse lsblk JSON into safe, install-plan-compatible whole disks."""

    encoded = raw.encode("utf-8") if isinstance(raw, str) else raw
    if not isinstance(encoded, bytes) or len(encoded) > MAX_LSBLK_JSON_BYTES:
        raise InstallerUIError("lsblk returned too much data")
    try:
        document = json.loads(encoded)
        roots = document["blockdevices"]
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise InstallerUIError("lsblk returned malformed device metadata") from exc
    if not isinstance(roots, list) or any(not isinstance(node, dict) for node in roots):
        raise InstallerUIError("lsblk returned malformed device metadata")

    candidates: list[DiskIdentity] = []
    seen_paths: set[str] = set()
    for node in roots:
        if node.get("type") != "disk":
            continue
        size = node.get("size")
        read_only = node.get("ro")
        removable = node.get("rm")
        if type(size) is not int or size < MINIMUM_DISK_SIZE_BYTES:  # noqa: E721
            continue
        if read_only not in (False, 0) or removable not in (False, 0):
            continue
        if _mounted_descendant(node):
            continue
        path = node.get("path")
        model = node.get("model")
        serial = node.get("serial")
        if not all(isinstance(value, str) and value.strip() for value in (path, model, serial)):
            # The root helper binds all three identity values.  A disk with an
            # incomplete identity cannot safely enter a destructive plan.
            continue
        try:
            candidate = DiskIdentity(
                path=path.strip(),
                size_bytes=size,
                model=model.strip(),
                serial=serial.strip(),
            )
        except InstallPlanError:
            continue
        if candidate.path not in seen_paths:
            candidates.append(candidate)
            seen_paths.add(candidate.path)
    return sorted(candidates, key=lambda item: item.path)


def discover_candidate_disks(
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> list[DiskIdentity]:
    """Inspect block devices once using a fixed, read-only lsblk invocation."""

    completed = run(
        LSBLK_ARGV,
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_command_environment(),
    )
    if completed.returncode != 0:
        raise InstallerUIError("disk discovery failed")
    return parse_candidate_disks(completed.stdout)


def format_disk_size(size_bytes: int) -> str:
    return f"{size_bytes / (1024**3):.1f} GiB"


def disk_display_name(disk: DiskIdentity) -> str:
    return (
        f"{disk.path} — {format_disk_size(disk.size_bytes)} — "
        f"{disk.model} — serial {disk.serial}"
    )


def public_installer_choices(state: InstallerState) -> dict[str, object]:
    """Return only non-identity choices which may be sent to the model."""

    # Keep this an explicit allowlist.  Disk identity, destructive confirmation,
    # hostname, username, and every credential are intentionally absent even if
    # future InstallerState versions grow those fields.
    return {
        "boot_mode": "uefi",
        "storage_profile": "erase-whole-disk-gpt-fat32-esp-ext4-root",
        "shell_id": state.shell_id,
        "ai_profile_id": state.ai_profile_id,
        "web_policy": state.web_policy,
        "file_scope": state.file_scope,
        "command_policy": state.command_policy,
        "cloud_models_enabled": state.cloud_models_enabled,
    }


def build_confirmed_plan(
    *,
    disk: DiskIdentity | None,
    hostname: str,
    username: str,
    password: str,
    password_confirmation: str,
    destructive_confirmation: str,
    uefi_present: bool,
) -> InstallPlan:
    """Validate all variable UI inputs without retaining credential material."""

    if not uefi_present:
        raise InstallerUIError("This first install path requires a UEFI boot.")
    if disk is None:
        raise InstallerUIError("Select an eligible whole disk.")
    if not password:
        raise InstallerUIError("Enter a password for the new account.")
    if len(password) > 1024 or any(character in password for character in "\x00\r\n"):
        raise InstallerUIError("The account password contains an unsupported character.")
    if password != password_confirmation:
        raise InstallerUIError("The two account passwords do not match.")
    expected = destructive_confirmation_for(disk)
    if destructive_confirmation != expected:
        raise InstallerUIError("Type the destructive confirmation exactly as shown.")
    try:
        return InstallPlan.create(
            disk=disk,
            hostname=hostname,
            username=username,
            destructive_confirmation=destructive_confirmation,
        )
    except InstallPlanError as exc:
        raise InstallerUIError(str(exc)) from exc


def hash_password_sha512(
    password: str,
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> str:
    """Hash a password through openssl stdin; plaintext never enters argv/env."""

    completed = run(
        OPENSSL_ARGV,
        check=False,
        input=password + "\n",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="strict",
        env=_command_environment(),
    )
    lines = completed.stdout.splitlines() if completed.returncode == 0 else []
    if len(lines) != 1 or not _SHA512_CRYPT_HASH.fullmatch(lines[0]):
        raise InstallerUIError("Could not create the account password hash.")
    return lines[0]


def encode_install_secrets(password_hash: str) -> bytes:
    """Encode exactly the privileged engine's versioned, hash-only schema."""

    if not _SHA512_CRYPT_HASH.fullmatch(password_hash):
        raise InstallerUIError("Refusing an unsupported password hash.")
    return json.dumps(
        {
            "schema_version": SECRETS_SCHEMA_VERSION,
            "user_password_hash": password_hash,
        },
        allow_nan=False,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")


def create_sealed_memfd(name: str, payload: bytes) -> int:
    """Create an immutable, non-filesystem input object for the root helper."""

    if not isinstance(payload, bytes) or not payload:
        raise InstallerUIError("Refusing an empty installer input document.")
    required = ("MFD_ALLOW_SEALING", "F_ADD_SEALS", "F_SEAL_SEAL", "F_SEAL_SHRINK", "F_SEAL_GROW", "F_SEAL_WRITE")
    if not hasattr(os, "memfd_create") or any(
        not hasattr(os if item == "MFD_ALLOW_SEALING" else fcntl, item)
        for item in required
    ):
        raise InstallerUIError("This system cannot create sealed installer inputs.")
    flags = int(getattr(os, "MFD_CLOEXEC", 0)) | int(os.MFD_ALLOW_SEALING)
    try:
        fd = os.memfd_create(name, flags)
        os.fchmod(fd, 0o600)
        offset = 0
        while offset < len(payload):
            written = os.write(fd, payload[offset:])
            if written <= 0:
                raise OSError("short memfd write")
            offset += written
        os.lseek(fd, 0, os.SEEK_SET)
        seals = (
            fcntl.F_SEAL_SEAL
            | fcntl.F_SEAL_SHRINK
            | fcntl.F_SEAL_GROW
            | fcntl.F_SEAL_WRITE
        )
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
        return fd
    except OSError as exc:
        if "fd" in locals():
            os.close(fd)
        raise InstallerUIError("Could not seal an installer input document.") from exc


def validate_sealed_memfd(fd: int) -> None:
    """Revalidate that an input number names an immutable anonymous memfd."""

    if type(fd) is not int or fd < 3:  # noqa: E721
        raise InstallerUIError("Installer input descriptors are invalid.")
    try:
        info = os.fstat(fd)
        seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
    except (OSError, AttributeError) as exc:
        raise InstallerUIError("Installer input descriptors are invalid.") from exc
    required = (
        fcntl.F_SEAL_SEAL
        | fcntl.F_SEAL_SHRINK
        | fcntl.F_SEAL_GROW
        | fcntl.F_SEAL_WRITE
    )
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 0
        or seals & required != required
    ):
        raise InstallerUIError("Installer inputs must be immutable sealed memfds.")


def install_argv_for_fds(plan_fd: int, secrets_fd: int) -> tuple[str, ...]:
    """Bind the fixed helper invocation to the two already-validated fd numbers."""

    if (
        type(plan_fd) is not int  # noqa: E721
        or type(secrets_fd) is not int  # noqa: E721
        or plan_fd < 3
        or secrets_fd < 3
        or plan_fd == secrets_fd
    ):
        raise InstallerUIError("Installer input descriptors are invalid.")
    close_from = max(plan_fd, secrets_fd) + 1
    return (
        *INSTALL_ARGV_PREFIX,
        str(close_from),
        *INSTALL_ARGV_SUFFIX,
        "--plan-fd",
        str(plan_fd),
        "--secrets-fd",
        str(secrets_fd),
    )


def start_install_process(
    plan: InstallPlan,
    password: str,
    *,
    hash_password: Callable[[str], str] = hash_password_sha512,
    memfd_builder: Callable[[str, bytes], int] = create_sealed_memfd,
    popen: Callable[..., Any] = subprocess.Popen,
    close_fd: Callable[[int], None] = os.close,
    validate_fd: Callable[[int], None] = validate_sealed_memfd,
) -> Any:
    """Hash, seal, and launch the fixed privileged installer command."""

    password_hash = hash_password(password)
    plan_payload = plan.canonical_json().encode("utf-8")
    secrets_payload = encode_install_secrets(password_hash)
    plan_fd = memfd_builder("aios-install-plan", plan_payload)
    secrets_fd: int | None = None
    try:
        secrets_fd = memfd_builder("aios-install-secrets", secrets_payload)
        if plan_fd == secrets_fd:
            raise InstallerUIError("Installer plan and secrets must use distinct memfds.")
        validate_fd(plan_fd)
        validate_fd(secrets_fd)
        install_argv = install_argv_for_fds(plan_fd, secrets_fd)
        return popen(
            install_argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            close_fds=True,
            pass_fds=(plan_fd, secrets_fd),
            cwd="/",
            env=_command_environment(),
            shell=False,
            start_new_session=True,
        )
    finally:
        close_fd(plan_fd)
        if secrets_fd is not None and secrets_fd != plan_fd:
            close_fd(secrets_fd)


def parse_progress_event(line: str) -> dict[str, object]:
    """Accept only the install engine's bounded JSON-lines progress protocol."""

    if not isinstance(line, str) or not line or len(line.encode("utf-8")) > MAX_PROGRESS_LINE_BYTES:
        raise InstallerUIError("Installer progress output is invalid.")
    try:
        event = json.loads(line)
    except json.JSONDecodeError as exc:
        raise InstallerUIError("Installer progress output is invalid.") from exc
    if not isinstance(event, dict):
        raise InstallerUIError("Installer progress output is invalid.")
    if event.get("protocol_version") != 1 or event.get("event") != "install_progress":
        raise InstallerUIError("Installer progress protocol is unsupported.")
    if not isinstance(event.get("stage"), str) or not isinstance(event.get("status"), str):
        raise InstallerUIError("Installer progress output is incomplete.")
    for optional in ("code", "message"):
        if optional in event and not isinstance(event[optional], str):
            raise InstallerUIError("Installer progress output is invalid.")
    return event


def terminate_install_process(process: Any) -> None:
    """Request cancellation of the entire sudo/engine process group."""

    if process.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGTERM)
    except (OSError, ProcessLookupError):
        try:
            process.terminate()
        except OSError:
            pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
        except (OSError, ProcessLookupError):
            try:
                process.kill()
            except OSError:
                pass


def ask_assistant(
    message: str,
    page: str,
    public_choices: dict[str, Any],
    *,
    timeout: float = 120.0,
) -> tuple[str, bool]:
    """Ask the per-user broker without ever exposing installer credentials."""

    try:
        response = broker_ask(
            message,
            surface="installer",
            page=page,
            choices=public_choices,
            timeout=timeout,
        )
        text = response["text"]
        if not isinstance(text, str) or not text.strip():
            raise ValueError("assistant returned no text")
        return text.strip(), True
    except (OSError, TimeoutError, ValueError, RuntimeError):
        return fallback_help(message, page), False


def fallback_help(message: str, page: str) -> str:
    """Clearly identified non-AI help used when no local model broker is ready."""

    lowered = message.casefold()
    if "encrypt" in lowered or "luks" in lowered:
        answer = "Encryption protects the installed data when the machine is off. The first supported install profile is not encrypted; encryption remains a separately tested future path."
    elif "plasma" in lowered or "gnome" in lowered or "xfce" in lowered:
        answer = "This first install profile uses XFCE. Other desktop choices remain post-install targets until their install paths are tested."
    elif "uefi" in lowered or "bios" in lowered or "boot" in lowered:
        answer = "This first install profile requires the live image to be booted in UEFI mode. BIOS sessions can explore setup but cannot start installation."
    elif "disk" in lowered or "storage" in lowered or "erase" in lowered:
        answer = "The supported path erases one whole unmounted disk, creates GPT, a 1 GiB FAT32 /boot partition, and an ext4 root partition."
    elif "model" in lowered or "ram" in lowered or "ai" in lowered:
        answer = "The compact bundled model is the only AI profile installed by this first path."
    elif "web" in lowered or "search" in lowered:
        answer = "The proposed default asks before each web request. Retrieved pages are untrusted and cannot approve computer actions."
    elif "file" in lowered or "command" in lowered or "permission" in lowered:
        answer = "The safest default grants selected files only and asks before every patch or command. You can widen access later."
    else:
        answer = f"This page is “{page}”. The local AI service is not running, so only built-in setup help is available."
    return answer


def self_test() -> int:
    options = load_options(options_path())
    state = InstallerState()
    validate_state(state, options)
    assert option_by_id(options, "shells", "xfce")["name"] == "XFCE"
    public = public_installer_choices(state)
    assert "credentials" not in state.public_summary()
    assert not {"disk", "serial", "confirmation", "hostname", "username", "password"} & set(public)
    print(json.dumps({"status": "ok", "shells": len(options["shells"]), "ai_profiles": len(options["ai_profiles"])}))
    return 0


def run_gui(smoke_test: bool = False) -> int:
    try:
        import gi

        gi.require_version("Gtk", "4.0")
        from gi.repository import GLib, Gtk
    except (ImportError, ValueError) as exc:
        print(f"AI OS Setup requires GTK 4 and PyGObject: {exc}", file=sys.stderr)
        return 2

    class SetupApplication(Gtk.Application):
        def __init__(self) -> None:
            super().__init__(application_id="org.aios.Setup")
            self.state = InstallerState(shell_id="xfce", ai_profile_id="compact")
            self.uefi_present = uefi_boot_available()
            self.stack: Gtk.Stack | None = None
            self.assistant_history: Gtk.TextBuffer | None = None
            self.assistant_entry: Gtk.Entry | None = None
            self.assistant_button: Gtk.Button | None = None
            self.status_label: Gtk.Label | None = None
            self.review_label: Gtk.Label | None = None
            self.disk_dropdown: Gtk.DropDown | None = None
            self.disk_status_label: Gtk.Label | None = None
            self.disk_details_label: Gtk.Label | None = None
            self.hostname_entry: Gtk.Entry | None = None
            self.username_entry: Gtk.Entry | None = None
            self.password_entry: Gtk.Entry | None = None
            self.password_confirmation_entry: Gtk.Entry | None = None
            self.confirmation_label: Gtk.Label | None = None
            self.confirmation_entry: Gtk.Entry | None = None
            self.install_button: Gtk.Button | None = None
            self.cancel_button: Gtk.Button | None = None
            self.install_gate_label: Gtk.Label | None = None
            self.progress_buffer: Gtk.TextBuffer | None = None
            self.candidate_disks: list[DiskIdentity] = []
            self.selected_disk: DiskIdentity | None = None
            self.assistant_request_number = 0
            self.install_in_progress = False
            self.installation_succeeded = False
            self.cancel_requested = False
            self.install_process: Any | None = None

        def do_activate(self) -> None:
            window = Gtk.ApplicationWindow(application=self)
            window.set_title("AI OS Setup")
            window.set_default_size(1180, 760)

            outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
            if self.uefi_present:
                banner_text = "Limited first install path — the selected whole disk will be permanently erased"
            else:
                banner_text = "BIOS session — the first install path requires UEFI, so Install is disabled"
            banner = Gtk.Label(label=banner_text)
            banner.add_css_class("warning")
            banner.set_margin_top(8)
            banner.set_margin_bottom(8)
            outer.append(banner)

            content = Gtk.Paned.new(Gtk.Orientation.HORIZONTAL)
            content.set_wide_handle(True)
            outer.append(content)

            setup_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            setup_box.set_margin_start(16)
            setup_box.set_margin_end(16)
            setup_box.set_margin_bottom(16)
            self.stack = Gtk.Stack()
            self.stack.set_transition_type(Gtk.StackTransitionType.SLIDE_LEFT_RIGHT)
            sidebar = Gtk.StackSidebar()
            sidebar.set_stack(self.stack)
            sidebar.set_size_request(190, -1)
            setup_box.append(sidebar)
            setup_box.append(self.stack)
            content.set_start_child(setup_box)

            self.add_pages(Gtk)
            content.set_end_child(self.build_assistant(Gtk))
            content.set_position(800)
            content.set_resize_end_child(False)

            window.set_child(outer)
            window.present()
            self.refresh_disks(Gtk)
            if smoke_test:
                GLib.timeout_add(750, self.finish_smoke_test)

        def finish_smoke_test(self) -> bool:
            print("AI OS Setup GTK smoke test passed")
            self.quit()
            return False

        def page_box(self, Gtk: Any, title: str, body: str) -> Any:
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
            box.set_hexpand(True)
            box.set_margin_top(28)
            box.set_margin_start(24)
            box.set_margin_end(24)
            heading = Gtk.Label(label=title, xalign=0)
            heading.add_css_class("title-1")
            description = Gtk.Label(label=body, xalign=0, wrap=True)
            description.add_css_class("dim-label")
            box.append(heading)
            box.append(description)
            return box

        def add_pages(self, Gtk: Any) -> None:
            assert self.stack is not None
            welcome = self.page_box(
                Gtk,
                "Welcome to AI OS",
                "This first installable path is intentionally narrow and independently revalidated before it changes a disk.",
            )
            welcome.append(Gtk.Label(label="Setup and the local assistant remain usable without a network connection or cloud account.", xalign=0, wrap=True))
            self.stack.add_titled(welcome, "welcome", "Welcome")

            network = self.page_box(
                Gtk,
                "Network",
                "The first installation path uses the bundled offline repository and model. A network connection is not required.",
            )
            network.append(Gtk.Label(label="NetworkManager will be enabled on the installed XFCE system.", xalign=0, wrap=True))
            self.stack.add_titled(network, "network", "Network")

            storage = self.page_box(
                Gtk,
                "Storage",
                "Choose one eligible whole disk. It and all of its existing partitions will be permanently erased.",
            )
            storage.append(Gtk.Label(label="Fixed layout: GPT · 1 GiB FAT32 /boot · remaining space ext4 / · no encryption", xalign=0, wrap=True))
            self.disk_dropdown = Gtk.DropDown.new_from_strings(["Scanning for eligible disks…"])
            self.disk_dropdown.connect("notify::selected", self.on_disk_selected)
            storage.append(self.disk_dropdown)
            refresh = Gtk.Button(label="Rescan disks")
            refresh.connect("clicked", lambda _button: self.refresh_disks(Gtk))
            storage.append(refresh)
            self.disk_status_label = Gtk.Label(xalign=0, wrap=True)
            self.disk_status_label.add_css_class("dim-label")
            storage.append(self.disk_status_label)
            self.disk_details_label = Gtk.Label(xalign=0, wrap=True, selectable=True)
            storage.append(self.disk_details_label)
            self.stack.add_titled(storage, "storage", "Storage")

            account = self.page_box(
                Gtk,
                "Account",
                "Identity is placed only in the validated install plan. The password is hashed through stdin and sent separately in a sealed in-memory file.",
            )
            self.hostname_entry = Gtk.Entry(placeholder_text="Hostname (for example ai-os)")
            self.hostname_entry.set_text("ai-os")
            self.username_entry = Gtk.Entry(placeholder_text="Username")
            self.password_entry = Gtk.Entry(placeholder_text="Password")
            self.password_entry.set_visibility(False)
            self.password_confirmation_entry = Gtk.Entry(placeholder_text="Confirm password")
            self.password_confirmation_entry.set_visibility(False)
            for entry in (
                self.hostname_entry,
                self.username_entry,
                self.password_entry,
                self.password_confirmation_entry,
            ):
                entry.connect("changed", lambda _entry: self.inputs_changed())
                account.append(entry)
            account.append(Gtk.Label(label="Passwords are never placed in the plan, assistant context, command line, environment, or installer progress log.", xalign=0, wrap=True))
            self.stack.add_titled(account, "account", "Account")

            experience = self.page_box(
                Gtk,
                "Desktop",
                "The first tested install path is fixed to XFCE. Other desktops and window managers remain visible in the product roadmap, not this destructive path.",
            )
            experience.append(Gtk.Label(label="XFCE · LightDM · NetworkManager", xalign=0))
            self.stack.add_titled(experience, "experience", "Desktop")

            assistant = self.page_box(
                Gtk,
                "Local assistant",
                "The compact profile installs Qwen2.5-0.5B-Instruct Q4_K_M (491,400,032 bytes, Apache-2.0) for private offline chat.",
            )
            assistant.append(Gtk.Label(label="Profile: Compact (fixed for this first path)", xalign=0))
            assistant.append(Gtk.Label(label="SHA-256: 74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db", xalign=0, wrap=True, selectable=True))
            self.stack.add_titled(assistant, "assistant", "Assistant")

            permissions = self.page_box(Gtk, "Assistant permissions", "The install profile starts with conservative broker policies; these do not grant capabilities directly to model text.")
            permissions.append(Gtk.Label(label="Web: ask before every request", xalign=0))
            permissions.append(Gtk.Label(label="Files: only files or folders you select", xalign=0))
            permissions.append(Gtk.Label(label="Commands: show and approve each command", xalign=0))
            self.stack.add_titled(permissions, "permissions", "Permissions")

            review = self.page_box(Gtk, "Review", "Review the fixed recipe and selected identities. Passwords and the destructive confirmation are never echoed here.")
            self.review_label = Gtk.Label(xalign=0, yalign=0, wrap=True, selectable=True)
            review.append(self.review_label)
            self.stack.add_titled(review, "review", "Review")

            install_body = (
                "Type the exact disk-bound phrase below to unlock Install. The root helper rechecks disk identity, mounts, boot mode, and the offline payload."
                if self.uefi_present
                else "This live session was booted through BIOS. Reboot the live image in UEFI mode to use the first supported install path."
            )
            install = self.page_box(Gtk, "Install", install_body)
            self.confirmation_label = Gtk.Label(xalign=0, wrap=True, selectable=True)
            install.append(self.confirmation_label)
            self.confirmation_entry = Gtk.Entry(placeholder_text="Exact destructive confirmation")
            self.confirmation_entry.connect("changed", lambda _entry: self.inputs_changed())
            install.append(self.confirmation_entry)
            self.install_gate_label = Gtk.Label(xalign=0, wrap=True)
            self.install_gate_label.add_css_class("dim-label")
            install.append(self.install_gate_label)
            actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            self.install_button = Gtk.Button(label="Erase disk and install AI OS")
            self.install_button.add_css_class("destructive-action")
            self.install_button.connect("clicked", self.on_install)
            self.install_button.set_sensitive(False)
            self.cancel_button = Gtk.Button(label="Cancel installation")
            self.cancel_button.connect("clicked", self.on_cancel_install)
            self.cancel_button.set_sensitive(False)
            actions.append(self.install_button)
            actions.append(self.cancel_button)
            install.append(actions)
            progress = Gtk.TextView(editable=False, cursor_visible=False, wrap_mode=Gtk.WrapMode.WORD_CHAR)
            self.progress_buffer = progress.get_buffer()
            self.progress_buffer.set_text("Installation has not started.\n")
            progress_scroll = Gtk.ScrolledWindow(vexpand=True, min_content_height=170)
            progress_scroll.set_child(progress)
            install.append(progress_scroll)
            self.stack.add_titled(install, "install", "Install")
            self.update_review()
            self.update_install_gate()

        def refresh_disks(self, Gtk: Any) -> None:
            if self.install_in_progress or self.disk_dropdown is None:
                return
            previous_path = self.selected_disk.path if self.selected_disk else None
            try:
                candidates = discover_candidate_disks()
                failure = ""
            except InstallerUIError:
                candidates = []
                failure = "Disk discovery failed safely. No disk can be selected."
            self.candidate_disks = candidates
            labels = ["Select an eligible whole disk…"] + [disk_display_name(disk) for disk in candidates]
            self.disk_dropdown.set_model(Gtk.StringList.new(labels))
            selected = 0
            if previous_path is not None:
                for index, disk in enumerate(candidates, start=1):
                    if disk.path == previous_path:
                        selected = index
                        break
            self.disk_dropdown.set_selected(selected)
            self.selected_disk = candidates[selected - 1] if selected else None
            if self.disk_status_label is not None:
                if failure:
                    status = failure
                elif candidates:
                    status = f"Found {len(candidates)} eligible unmounted, non-removable disk(s) of at least 24 GiB."
                else:
                    status = "No eligible disk found. Disks need a model and serial identity and may not have mounted descendants."
                self.disk_status_label.set_text(status)
            self.update_disk_details()

        def on_disk_selected(self, widget: Any, _param: Any) -> None:
            selected = widget.get_selected()
            if 1 <= selected <= len(self.candidate_disks):
                self.selected_disk = self.candidate_disks[selected - 1]
            else:
                self.selected_disk = None
            self.update_disk_details()

        def update_disk_details(self) -> None:
            if self.disk_details_label is not None:
                if self.selected_disk is None:
                    self.disk_details_label.set_text("No target selected.")
                else:
                    disk = self.selected_disk
                    self.disk_details_label.set_text(
                        f"Path: {disk.path}\nSize: {disk.size_bytes} bytes ({format_disk_size(disk.size_bytes)})\n"
                        f"Model: {disk.model}\nSerial: {disk.serial}"
                    )
            if self.confirmation_label is not None:
                phrase = destructive_confirmation_for(self.selected_disk) if self.selected_disk else "Select an eligible disk to generate its confirmation phrase."
                self.confirmation_label.set_text(phrase)
            if self.confirmation_entry is not None:
                self.confirmation_entry.set_text("")
            self.inputs_changed()

        def input_values(self) -> tuple[str, str, str, str, str]:
            assert self.hostname_entry is not None
            assert self.username_entry is not None
            assert self.password_entry is not None
            assert self.password_confirmation_entry is not None
            assert self.confirmation_entry is not None
            return (
                self.hostname_entry.get_text(),
                self.username_entry.get_text(),
                self.password_entry.get_text(),
                self.password_confirmation_entry.get_text(),
                self.confirmation_entry.get_text(),
            )

        def inputs_changed(self) -> None:
            self.update_review()
            self.update_install_gate()

        def current_plan(self) -> InstallPlan:
            hostname, username, password, password_confirmation, confirmation = self.input_values()
            return build_confirmed_plan(
                disk=self.selected_disk,
                hostname=hostname,
                username=username,
                password=password,
                password_confirmation=password_confirmation,
                destructive_confirmation=confirmation,
                uefi_present=self.uefi_present,
            )

        def update_review(self) -> None:
            if self.review_label is None:
                return
            hostname = self.hostname_entry.get_text() if self.hostname_entry is not None else ""
            username = self.username_entry.get_text() if self.username_entry is not None else ""
            if self.selected_disk is None:
                target = "No eligible target selected"
            else:
                target = disk_display_name(self.selected_disk)
            self.review_label.set_text(
                f"Boot mode: UEFI required ({'available' if self.uefi_present else 'not available in this session'})\n"
                f"Target: {target}\n"
                "Storage: erase whole disk · GPT · 1 GiB FAT32 /boot · ext4 / · no encryption\n"
                f"Hostname: {hostname or 'not entered'}\n"
                f"Username: {username or 'not entered'}\n"
                "Desktop: XFCE\nAI profile: Compact\n"
                "Password: retained only in the hidden entry until installation starts"
            )

        def update_install_gate(self) -> None:
            if self.install_button is None or self.install_gate_label is None:
                return
            if self.installation_succeeded:
                self.install_button.set_sensitive(False)
                self.install_gate_label.set_text("Installation completed successfully.")
                return
            if self.install_in_progress:
                self.install_button.set_sensitive(False)
                return
            try:
                self.current_plan()
            except (InstallerUIError, InstallPlanError) as exc:
                self.install_button.set_sensitive(False)
                self.install_gate_label.set_text(str(exc))
            else:
                self.install_button.set_sensitive(True)
                self.install_gate_label.set_text("Exact confirmation accepted. Installation is ready to start.")

        def on_install(self, _button: Any) -> None:
            if self.install_in_progress or self.installation_succeeded:
                return
            try:
                plan = self.current_plan()
            except (InstallerUIError, InstallPlanError) as exc:
                if self.install_gate_label is not None:
                    self.install_gate_label.set_text(str(exc))
                return
            assert self.password_entry is not None
            assert self.password_confirmation_entry is not None
            password = self.password_entry.get_text()
            # Credential material leaves GTK only as one worker argument and is
            # removed from both entry buffers before any privileged process runs.
            self.password_entry.set_text("")
            self.password_confirmation_entry.set_text("")
            self.install_in_progress = True
            self.cancel_requested = False
            if self.install_button is not None:
                self.install_button.set_sensitive(False)
            if self.cancel_button is not None:
                self.cancel_button.set_sensitive(True)
            if self.install_gate_label is not None:
                self.install_gate_label.set_text("Hashing credentials and preparing sealed installer inputs…")
            if self.progress_buffer is not None:
                self.progress_buffer.set_text("Starting the fixed offline install profile…\n")
            threading.Thread(
                target=self.install_in_worker,
                args=(plan, password),
                name="aios-install-runner",
                daemon=True,
            ).start()

        def install_in_worker(self, plan: InstallPlan, password: str) -> None:
            outcome = "failed"
            try:
                process = start_install_process(plan, password)
                password = ""
                self.install_process = process
                if self.cancel_requested:
                    terminate_install_process(process)
                if process.stdout is None:
                    raise InstallerUIError("Installer progress stream is unavailable.")
                saw_success = False
                while True:
                    line = process.stdout.readline(MAX_PROGRESS_LINE_BYTES + 1)
                    if not line:
                        break
                    try:
                        event = parse_progress_event(line)
                    except InstallerUIError:
                        GLib.idle_add(self.append_progress, "The installer emitted invalid progress data; it will fail closed.")
                        terminate_install_process(process)
                        break
                    GLib.idle_add(self.show_progress_event, event)
                    saw_success = saw_success or (
                        event["stage"] == "complete"
                        and event["status"] == "succeeded"
                    )
                returncode = process.wait()
                if self.cancel_requested:
                    outcome = "cancelled"
                elif returncode == 0 and saw_success:
                    outcome = "succeeded"
            except (OSError, InstallerUIError, ValueError):
                outcome = "cancelled" if self.cancel_requested else "failed"
            finally:
                password = ""
                self.install_process = None
                GLib.idle_add(self.finish_install, outcome)

        def show_progress_event(self, event: dict[str, object]) -> bool:
            stage = str(event["stage"]).replace("_", " ").title()
            status = str(event["status"]).replace("_", " ")
            message = event.get("message")
            text = f"{stage}: {status}"
            if isinstance(message, str) and message:
                text += f" — {message}"
            self.append_progress(text)
            if self.install_gate_label is not None:
                self.install_gate_label.set_text(text)
            return False

        def append_progress(self, text: str) -> bool:
            if self.progress_buffer is None:
                return False
            start, end = self.progress_buffer.get_bounds()
            previous = self.progress_buffer.get_text(start, end, False)
            self.progress_buffer.set_text(previous + text.strip() + "\n")
            return False

        def finish_install(self, outcome: str) -> bool:
            self.install_in_progress = False
            if self.cancel_button is not None:
                self.cancel_button.set_sensitive(False)
            if outcome == "succeeded":
                self.installation_succeeded = True
                if self.install_button is not None:
                    self.install_button.set_label("AI OS installed")
                message = "Installation completed successfully. Restart when ready."
            elif outcome == "cancelled":
                message = "Installation was cancelled. The selected disk may now be incomplete or unbootable."
            else:
                message = "Installation failed safely. Review progress, rescan the target, and enter the account password again before retrying."
            self.append_progress(message)
            if self.install_gate_label is not None:
                self.install_gate_label.set_text(message)
            self.update_install_gate()
            return False

        def on_cancel_install(self, _button: Any) -> None:
            if not self.install_in_progress:
                return
            self.cancel_requested = True
            if self.cancel_button is not None:
                self.cancel_button.set_sensitive(False)
            if self.install_gate_label is not None:
                self.install_gate_label.set_text("Cancelling; the disk may be left incomplete…")
            process = self.install_process
            if process is not None:
                threading.Thread(
                    target=terminate_install_process,
                    args=(process,),
                    name="aios-install-cancel",
                    daemon=True,
                ).start()

        def build_assistant(self, Gtk: Any) -> Any:
            panel = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
            panel.set_size_request(340, -1)
            panel.set_margin_top(20)
            panel.set_margin_bottom(20)
            panel.set_margin_start(16)
            panel.set_margin_end(16)
            title = Gtk.Label(label="Setup assistant", xalign=0)
            title.add_css_class("title-2")
            self.status_label = Gtk.Label(label="Checking local model…", xalign=0, wrap=True)
            self.status_label.add_css_class("dim-label")
            transcript = Gtk.TextView(editable=False, cursor_visible=False, wrap_mode=Gtk.WrapMode.WORD_CHAR)
            self.assistant_history = transcript.get_buffer()
            self.assistant_history.set_text("Ask about any setup choice. Disk identity, confirmations, account fields, and credentials are never sent to the assistant.\n")
            scroll = Gtk.ScrolledWindow(vexpand=True)
            scroll.set_child(transcript)
            self.assistant_entry = Gtk.Entry(placeholder_text="Ask about this step…")
            self.assistant_entry.connect("activate", self.on_ask)
            self.assistant_button = Gtk.Button(label="Ask")
            self.assistant_button.connect("clicked", self.on_ask)
            panel.append(title)
            panel.append(self.status_label)
            panel.append(scroll)
            panel.append(self.assistant_entry)
            panel.append(self.assistant_button)
            return panel

        def on_ask(self, _widget: Any) -> None:
            assert self.assistant_entry is not None
            assert self.assistant_history is not None
            assert self.stack is not None
            message = self.assistant_entry.get_text().strip()
            if not message:
                return
            page = self.stack.get_visible_child_name() or "unknown"
            self.append_assistant_turn("You", message)
            self.assistant_entry.set_text("")
            self.assistant_entry.set_sensitive(False)
            if self.assistant_button is not None:
                self.assistant_button.set_sensitive(False)
            if self.status_label is not None:
                self.status_label.set_text("Thinking with the bundled local model…")
            self.assistant_request_number += 1
            request_number = self.assistant_request_number
            worker = threading.Thread(
                target=self.ask_in_worker,
                args=(request_number, message, page, public_installer_choices(self.state)),
                name="aios-setup-assistant",
                daemon=True,
            )
            worker.start()

        def append_assistant_turn(self, role: str, text: str) -> None:
            assert self.assistant_history is not None
            start, end = self.assistant_history.get_bounds()
            previous = self.assistant_history.get_text(start, end, False).rstrip()
            self.assistant_history.set_text(f"{previous}\n\n{role}: {text.strip()}\n")

        def ask_in_worker(
            self,
            request_number: int,
            message: str,
            page: str,
            public_choices: dict[str, Any],
        ) -> None:
            answer, used_model = ask_assistant(message, page, public_choices, timeout=120.0)
            GLib.idle_add(self.finish_assistant_request, request_number, answer, used_model)

        def finish_assistant_request(
            self,
            request_number: int,
            answer: str,
            used_model: bool,
        ) -> bool:
            if request_number != self.assistant_request_number:
                return False
            self.append_assistant_turn("AI OS", answer)
            if self.status_label is not None:
                self.status_label.set_text("Local model connected" if used_model else "Built-in help only — local model is not running")
            if self.assistant_entry is not None:
                self.assistant_entry.set_sensitive(True)
                self.assistant_entry.grab_focus()
            if self.assistant_button is not None:
                self.assistant_button.set_sensitive(True)
            return False

    return SetupApplication().run(None)


def main() -> int:
    parser = argparse.ArgumentParser(description="AI OS graphical setup")
    parser.add_argument("--self-test", action="store_true", help="validate options without starting GTK")
    parser.add_argument("--smoke-test", action="store_true", help="open the GTK window briefly, then exit successfully")
    args = parser.parse_args()
    return self_test() if args.self_test else run_gui(smoke_test=args.smoke_test)


if __name__ == "__main__":
    raise SystemExit(main())
