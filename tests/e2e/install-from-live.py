#!/usr/bin/env python3
"""Install AI OS onto the one disposable disk accepted by the E2E harness.

This program is copied only into a specially built smoke-test ISO.  It still
requires both per-build QEMU fw_cfg material and an exact nonce-bound virtual
disk identity before constructing a production installation plan.
"""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import signal
import shutil
import stat
import subprocess
import sys
import time
from typing import cast


LIBRARY = Path("/usr/lib/aios")
sys.path.insert(0, str(LIBRARY))
from install_plan import DiskIdentity, InstallPlan, destructive_confirmation_for  # noqa: E402


FW_CFG = Path("/sys/firmware/qemu_fw_cfg/by_name/opt/aios/e2e/raw")
ARMING_FILE = Path("/usr/share/aios/e2e/arming")
TARGET_DISK = Path("/dev/sda")
TARGET_SIZE_BYTES = 32 * 1024**3
TARGET_MODEL = "INSTALL_DISK"
TARGET_VENDOR = "AIOS"
TARGET_USERNAME = "aios-test"
TARGET_ROOT = Path("/mnt")
E2E_ASSETS = Path("/usr/share/aios/e2e")


class E2EFailure(RuntimeError):
    pass


def serial(message: str) -> None:
    clean = "".join(character for character in message if character.isprintable())[:2048]
    try:
        with Path("/dev/ttyS0").open("a", encoding="utf-8") as output:
            output.write(clean + "\n")
            output.flush()
    except OSError:
        pass


def handle_termination(signum: int, _frame: object) -> None:
    """Emit a useful host-visible marker before systemd kills the unit cgroup."""

    try:
        signal_name = signal.Signals(signum).name
    except ValueError:
        signal_name = str(signum)
    serial(f"AIOS_INSTALL_FAILED signal={signal_name}")
    os._exit(128 + signum)


def run(argv: list[str], *, stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    stream_args = {"stdin": subprocess.DEVNULL} if stdin is None else {"input": stdin}
    completed = subprocess.run(
        argv,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={
            "HOME": "/root",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/bin",
        },
        **stream_args,
    )
    if completed.returncode != 0:
        raise E2EFailure(f"required test command failed: {argv[0]}")
    return cast(subprocess.CompletedProcess[bytes], completed)


def load_arming_material() -> tuple[bytes, str]:
    try:
        info = ARMING_FILE.lstat()
        lines = ARMING_FILE.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError) as exc:
        raise E2EFailure("per-build arming material is unavailable") from exc
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or stat.S_IMODE(info.st_mode) != 0o400
        or len(lines) != 2
        or not lines[0].startswith("AIOS_E2E_")
        or len(lines[0]) != len("AIOS_E2E_") + 32
        or not all(character in "0123456789abcdef" for character in lines[0][9:])
        or not lines[1].startswith("AE")
        or len(lines[1]) != 18
        or not all(character in "0123456789abcdef" for character in lines[1][2:])
        or lines[0][9:25] != lines[1][2:]
    ):
        raise E2EFailure("per-build arming material is invalid")
    return lines[0].encode("ascii"), lines[1]


def require_test_hardware() -> dict[str, object]:
    if not Path("/sys/firmware/efi").is_dir():
        raise E2EFailure("test guest did not boot with UEFI")
    expected_marker, expected_serial = load_arming_material()
    run(["modprobe", "qemu_fw_cfg"])
    try:
        marker = FW_CFG.read_bytes().rstrip(b"\x00")
    except OSError as exc:
        raise E2EFailure("test-only QEMU marker is absent") from exc
    if marker != expected_marker:
        raise E2EFailure("test-only QEMU marker does not match")

    result = run(
        [
            "lsblk",
            "--json",
            "--bytes",
            "--nodeps",
            "--output",
            "PATH,TYPE,SIZE,RO,RM,MODEL,SERIAL,VENDOR",
        ]
    )
    try:
        roots = json.loads(result.stdout)["blockdevices"]
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise E2EFailure("could not inspect the disposable target") from exc
    if not isinstance(roots, list) or any(not isinstance(node, dict) for node in roots):
        raise E2EFailure("disposable target metadata has an unexpected shape")
    candidates = [
        node
        for node in roots
        if node.get("type") == "disk"
        and type(node.get("size")) is int
        and int(node["size"]) >= 24 * 1024**3
        and node.get("ro") in (False, 0)
        and node.get("rm") in (False, 0)
    ]
    if len(candidates) != 1:
        raise E2EFailure("the test guest must expose exactly one eligible target disk")
    disk = candidates[0]
    expected_fields = {"path", "type", "size", "ro", "rm", "model", "serial", "vendor"}
    if not isinstance(disk, dict) or set(disk) != expected_fields:
        raise E2EFailure("disposable target metadata has an unexpected shape")
    if (
        disk["path"] != str(TARGET_DISK)
        or disk["type"] != "disk"
        or disk["ro"] not in (False, 0)
        or disk["rm"] not in (False, 0)
        or disk["size"] != TARGET_SIZE_BYTES
        or disk["serial"] != expected_serial
        or not isinstance(disk["model"], str)
        or disk["model"].strip() != TARGET_MODEL
        or not isinstance(disk["vendor"], str)
        or disk["vendor"].strip() != TARGET_VENDOR
    ):
        raise E2EFailure("the exact disposable target was not found")
    if not stat.S_ISBLK(TARGET_DISK.stat().st_mode):
        raise E2EFailure("the disposable target is not a block device")
    return disk


def sealed_memfd(name: str, contents: bytes) -> int:
    fd = os.memfd_create(name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        os.write(fd, contents)
        os.lseek(fd, 0, os.SEEK_SET)
        seals = (
            fcntl.F_SEAL_SEAL
            | fcntl.F_SEAL_SHRINK
            | fcntl.F_SEAL_GROW
            | fcntl.F_SEAL_WRITE
        )
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
        return fd
    except BaseException:
        os.close(fd)
        raise


def password_hash() -> str:
    hashed = run(
        ["openssl", "passwd", "-6", "-salt", "aios-e2e", "-stdin"],
        stdin=b"aios-e2e\n",
    ).stdout.decode("ascii").strip()
    if not hashed.startswith("$6$aios-e2e$"):
        raise E2EFailure("test password hashing failed")
    return hashed


def invoke_production_engine(disk: dict[str, object]) -> None:
    size = disk["size"]
    if type(size) is not int:  # noqa: E721 - bool is not an acceptable size
        raise E2EFailure("the disposable target size changed after validation")
    identity = DiskIdentity(
        path=str(disk["path"]),
        size_bytes=size,
        model=str(disk["model"]).strip(),
        serial=str(disk["serial"]),
    )
    plan = InstallPlan.create(
        disk=identity,
        hostname="aios-e2e",
        username=TARGET_USERNAME,
        destructive_confirmation=destructive_confirmation_for(identity),
    )
    secrets = json.dumps(
        {"schema_version": 1, "user_password_hash": password_hash()},
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    plan_fd = sealed_memfd("aios-e2e-plan", plan.canonical_json().encode("utf-8"))
    secrets_fd = sealed_memfd("aios-e2e-secrets", secrets)
    try:
        process = subprocess.Popen(
            [
                "/usr/bin/python",
                "/usr/lib/aios/install_engine.py",
                "--install",
                "--plan-fd",
                str(plan_fd),
                "--secrets-fd",
                str(secrets_fd),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            pass_fds=(plan_fd, secrets_fd),
            close_fds=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        assert process.stdout is not None
        for line in process.stdout:
            serial("AIOS_ENGINE " + line.rstrip())
        if process.wait() != 0:
            raise E2EFailure("the production install engine failed")
    finally:
        os.close(plan_fd)
        os.close(secrets_fd)


def install_target_probe() -> None:
    run(["udevadm", "settle"])
    root_partition = Path("/dev/sda2")
    if not root_partition.exists():
        raise E2EFailure("the installed root partition is missing")
    TARGET_ROOT.mkdir(parents=True, exist_ok=True)
    run(["mount", str(root_partition), str(TARGET_ROOT)])
    try:
        copies = (
            (
                E2E_ASSETS / "installed-ready",
                TARGET_ROOT / "usr/local/lib/aios/installed-ready",
                0o755,
            ),
            (
                E2E_ASSETS / "aios-installed-ready.service",
                TARGET_ROOT / "etc/systemd/system/aios-installed-ready.service",
                0o644,
            ),
            (
                E2E_ASSETS / "lightdm-autologin.conf",
                TARGET_ROOT / "etc/lightdm/lightdm.conf.d/90-aios-e2e.conf",
                0o644,
            ),
            (
                E2E_ASSETS / "chat-autostart.desktop",
                TARGET_ROOT / "etc/xdg/autostart/aios-e2e-chat.desktop",
                0o644,
            ),
        )
        for source, target, mode in copies:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target, follow_symlinks=False)
            target.chmod(mode)
            os.chown(target, 0, 0)

        wants = TARGET_ROOT / "etc/systemd/system/graphical.target.wants"
        wants.mkdir(parents=True, exist_ok=True)
        link = wants / "aios-installed-ready.service"
        link.unlink(missing_ok=True)
        link.symlink_to("/etc/systemd/system/aios-installed-ready.service")
        run(["arch-chroot", str(TARGET_ROOT), "groupadd", "--force", "autologin"])
        run(
            [
                "arch-chroot",
                str(TARGET_ROOT),
                "usermod",
                "--append",
                "--groups",
                "autologin",
                TARGET_USERNAME,
            ]
        )
    finally:
        run(["umount", "--recursive", str(TARGET_ROOT)])


def main() -> int:
    signal.signal(signal.SIGTERM, handle_termination)
    signal.signal(signal.SIGINT, handle_termination)
    try:
        serial("AIOS_INSTALL_E2E_STARTED")
        disk = require_test_hardware()
        invoke_production_engine(disk)
        install_target_probe()
        serial("AIOS_INSTALL_COMPLETE")
        time.sleep(1)
        run(["systemctl", "poweroff"])
        return 0
    except (E2EFailure, OSError, ValueError):
        serial("AIOS_INSTALL_FAILED")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
