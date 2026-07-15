from __future__ import annotations

from dataclasses import replace
from contextlib import nullcontext, redirect_stdout
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "installer"))

import install_engine as engine  # noqa: E402
from install_plan import (  # noqa: E402
    MINIMUM_DISK_SIZE_BYTES,
    DiskIdentity,
    InstallPlan,
    destructive_confirmation_for,
)


def supported_plan(**changes: object) -> InstallPlan:
    disk = changes.pop(
        "disk",
        DiskIdentity(
            path="/dev/vda",
            size_bytes=32 * 1024**3,
            model="AIOS Test Disk",
            serial="AIOS-E2E-TARGET",
        ),
    )
    values: dict[str, object] = {
        "disk": disk,
        "hostname": "ai-os",
        "username": "alice",
        "destructive_confirmation": destructive_confirmation_for(disk),
    }
    values.update(changes)
    return InstallPlan(**values)  # type: ignore[arg-type]


def safe_snapshot(**changes: object) -> engine.DiskSnapshot:
    values: dict[str, object] = {
        "requested_path": "/dev/vda",
        "canonical_path": "/dev/vda",
        "device_type": "disk",
        "size_bytes": 32 * 1024**3,
        "removable": False,
        "model": "AIOS Test Disk",
        "serial": "AIOS-E2E-TARGET",
        "wwn": "0x123456",
        "major_minor": "252:0",
        "logical_sector_bytes": 512,
        "member_paths": ("/dev/vda", "/dev/vda1", "/dev/vda2"),
        "member_devnos": ("252:0", "252:1", "252:2"),
        "mountpoints": (),
        "swaps": (),
        "holders": (),
        "live_media_devno": "11:0",
    }
    values.update(changes)
    return engine.DiskSnapshot(**values)  # type: ignore[arg-type]


def completed(argv: tuple[str, ...], stdout: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(argv, 0, stdout, "")


class FixedContractsTests(unittest.TestCase):
    def test_profile_packages_services_and_offline_paths_are_fixed(self) -> None:
        self.assertEqual(engine.PROFILE_ID, "uefi-gpt-ext4-xfce-v1")
        self.assertEqual(engine.OFFLINE_REPO_DIR, Path("/usr/share/aios/repo/x86_64"))
        self.assertEqual(
            engine.OFFLINE_PACMAN_CONF,
            Path("/usr/share/aios/offline-pacman.conf"),
        )
        self.assertEqual(engine.OFFLINE_REPO_DB.name, "aios-offline.db")
        self.assertEqual(
            engine.REQUIRED_PACKAGE_VERSIONS,
            {"archinstall": "4.4-1", "arch-install-scripts": "31-1"},
        )
        self.assertEqual(engine.BASE_PACKAGES, ("base", "sudo", "linux-firmware", "mkinitcpio"))
        self.assertEqual(engine.KERNEL_PACKAGES, ("linux",))
        self.assertEqual(
            engine.TARGET_SERVICES,
            (
                "NetworkManager.service",
                "lightdm.service",
                "systemd-timesyncd.service",
            ),
        )
        for package in (
            "alsa-utils",
            "brltty",
            "espeakup",
            "xfce4-panel",
            "xfce4-session",
            "lightdm",
            "networkmanager",
            "llama-cpp",
            "gtk4",
            "python-gobject",
        ):
            self.assertIn(package, engine.TARGET_PACKAGES)
        configured_roots = {
            line
            for line in (ROOT / "config/target-packages.x86_64")
            .read_text(encoding="utf-8")
            .splitlines()
            if line and not line.startswith("#")
        }
        requested_roots = set(
            engine.BASE_PACKAGES + engine.KERNEL_PACKAGES + engine.TARGET_PACKAGES
        )
        self.assertEqual(requested_roots, configured_roots)
        self.assertNotIn("xfce4", engine.TARGET_PACKAGES)
        self.assertNotIn("xfce4-goodies", engine.TARGET_PACKAGES)

    def test_payload_manifest_is_an_exact_install_owned_allowlist(self) -> None:
        paths = {str(entry.relative_path) for entry in engine.PAYLOAD_MANIFEST}
        self.assertEqual(
            paths,
            {
                "etc/os-release",
                "usr/lib/aios/assistant/__init__.py",
                "usr/lib/aios/assistant/ai.py",
                "usr/lib/aios/assistant/aios_chat.py",
                "usr/lib/aios/assistant/assistantd.py",
                "usr/lib/aios/assistant/client.py",
                "usr/lib/aios/assistant/presentation.py",
                "usr/lib/aios/assistant/protocol.py",
                "usr/bin/ai",
                "usr/bin/aios-chat",
                "usr/lib/systemd/user/aios-assistantd.service",
                "usr/share/applications/org.aios.Chat.desktop",
                "etc/xdg/autostart/aios-shortcut.desktop",
                "usr/local/lib/aios/configure-assistant-shortcut",
                "usr/share/aios/model.env",
                "usr/share/aios/models/qwen2.5-0.5b-instruct-q4_k_m.gguf",
                "usr/share/licenses/aios-model-qwen2.5-0.5b/LICENSE",
                "usr/share/doc/aios/security-model.md",
            },
        )
        lowered = "\n".join(sorted(paths)).casefold()
        for forbidden in engine.FORBIDDEN_PAYLOAD_FRAGMENTS:
            self.assertNotIn(forbidden, lowered)
        self.assertNotIn("etc/sudoers", lowered)
        self.assertNotIn("org.aios.Setup.desktop", paths)
        self.assertNotIn("usr/bin/aios-setup", paths)


class SecretBoundaryTests(unittest.TestCase):
    YESCRYPT = "$y$j9T$abcdefghijklmnopqrstuv$ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq"
    SHA512 = "$6$rounds=5000$abcdefghijklmnop$" + "A" * 86

    def sealed_memfd(self, payload: bytes) -> int:
        fd = os.memfd_create("aios-test-secrets", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        os.write(fd, payload)
        os.lseek(fd, 0, os.SEEK_SET)
        seals = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
        return fd

    def test_only_crypt_hashes_are_accepted_and_repr_is_redacted(self) -> None:
        for password_hash in (self.YESCRYPT, self.SHA512):
            with self.subTest(prefix=password_hash[:2]):
                secrets = engine.load_install_secrets(
                    json.dumps(
                        {"schema_version": 1, "user_password_hash": password_hash}
                    )
                )
                self.assertEqual(secrets.user_password_hash, password_hash)
                self.assertNotIn(password_hash, repr(secrets))

        invalid_documents = (
            {"schema_version": 1, "password": "plaintext"},
            {"schema_version": 1, "user_password_hash": "plaintext"},
            {"schema_version": 1, "user_password_hash": "$2b$bcrypt"},
            {
                "schema_version": 1,
                "user_password_hash": "$y$a$a$" + "A" * 20,
            },
            {
                "schema_version": 1,
                "user_password_hash": self.YESCRYPT,
                "passphrase": "secret",
            },
        )
        for document in invalid_documents:
            with self.subTest(document=set(document)), self.assertRaises(engine.SecretsError):
                engine.load_install_secrets(json.dumps(document))

    def test_sealed_memfd_is_required_and_regular_files_are_rejected(self) -> None:
        payload = json.dumps(
            {"schema_version": 1, "user_password_hash": self.YESCRYPT}
        ).encode()
        sealed = self.sealed_memfd(payload)
        unsealed = os.memfd_create("unsealed", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            os.write(unsealed, payload)
            engine.validate_secret_fd(sealed)
            self.assertEqual(engine.read_secrets_fd(sealed).user_password_hash, self.YESCRYPT)
            with self.assertRaisesRegex(engine.SecretsError, "fully sealed"):
                engine.validate_secret_fd(unsealed)
            with tempfile.NamedTemporaryFile() as regular:
                regular.write(payload)
                regular.flush()
                with self.assertRaisesRegex(engine.SecretsError, "sealed memfd"):
                    engine.validate_secret_fd(regular.fileno())
        finally:
            os.close(sealed)
            os.close(unsealed)

    def test_validator_sets_close_on_exec_even_if_sender_cleared_it(self) -> None:
        payload = json.dumps(
            {"schema_version": 1, "user_password_hash": self.YESCRYPT}
        ).encode()
        fd = os.memfd_create("inheritable-secrets", os.MFD_ALLOW_SEALING)
        try:
            os.write(fd, payload)
            seals = (
                fcntl.F_SEAL_SEAL
                | fcntl.F_SEAL_SHRINK
                | fcntl.F_SEAL_GROW
                | fcntl.F_SEAL_WRITE
            )
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
            self.assertEqual(fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC, 0)
            engine.validate_secret_fd(fd)
            self.assertEqual(
                fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC,
                fcntl.FD_CLOEXEC,
            )
        finally:
            os.close(fd)

    def test_plan_and_secret_channels_must_be_distinct_objects(self) -> None:
        fd = self.sealed_memfd(b"{}")
        duplicate = os.dup(fd)
        other = self.sealed_memfd(b"{}")
        try:
            with self.assertRaisesRegex(engine.SecretsError, "distinct"):
                engine.validate_distinct_fds(fd, fd)
            with self.assertRaisesRegex(engine.SecretsError, "same object"):
                engine.validate_distinct_fds(fd, duplicate)
            engine.validate_distinct_fds(fd, other)
        finally:
            os.close(fd)
            os.close(duplicate)
            os.close(other)


class DependencyBoundaryTests(unittest.TestCase):
    def test_engine_is_root_only(self) -> None:
        engine.require_root(0)
        with self.assertRaisesRegex(engine.PreflightError, "root"):
            engine.require_root(1000)

    def test_package_versions_use_fixed_pacman_argv(self) -> None:
        calls: list[tuple[str, ...]] = []

        def command(argv: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
            calls.append(tuple(argv))
            versions = {
                "archinstall": "4.4-1",
                "arch-install-scripts": "31-1",
            }
            package = argv[-1]
            return completed(tuple(argv), f"{package} {versions[package]}\n")

        engine.check_required_versions(command)
        self.assertEqual(
            calls,
            [
                ("pacman", "-Q", "archinstall"),
                ("pacman", "-Q", "arch-install-scripts"),
            ],
        )

        def wrong(argv: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
            return completed(tuple(argv), f"{argv[-1]} 999-1\n")

        with self.assertRaisesRegex(engine.DependencyError, "exactly 4.4-1"):
            engine.check_required_versions(wrong)

    def test_offline_repo_config_has_one_file_server_and_no_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repo = root / "repo/x86_64"
            repo.mkdir(parents=True)
            database_archive = repo / "aios-offline.db.tar.zst"
            files_archive = repo / "aios-offline.files.tar.zst"
            package_archive = repo / "base-1-any.pkg.tar.zst"
            package_signature = repo / "base-1-any.pkg.tar.zst.sig"
            for path, contents in (
                (database_archive, b"database"),
                (files_archive, b"files"),
                (package_archive, b"package"),
                (package_signature, b"signature"),
            ):
                path.write_bytes(contents)
            database = repo / "aios-offline.db"
            database.symlink_to(database_archive.name)
            (repo / "packages.txt").write_text(
                "\n".join(
                    sorted(
                        set(
                            engine.BASE_PACKAGES
                            + engine.KERNEL_PACKAGES
                            + engine.TARGET_PACKAGES
                        )
                    )
                )
                + "\n",
                encoding="utf-8",
            )
            checksummed = (
                database_archive,
                files_archive,
                package_archive,
                package_signature,
            )
            (repo / "SHA256SUMS").write_text(
                "\n".join(
                    f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}"
                    for path in checksummed
                )
                + "\n",
                encoding="ascii",
            )
            config = root / "offline-pacman.conf"
            valid_config = engine.EXPECTED_OFFLINE_PACMAN_CONF.replace(
                "file:///usr/share/aios/repo/x86_64",
                f"file://{repo}",
            )
            config.write_text(valid_config, encoding="utf-8")
            engine.validate_offline_repository(repo, database, config)

            for unsafe in (
                valid_config.replace(
                    "Architecture = auto",
                    "Architecture = auto\nInclude = /etc/pacman.d/mirrorlist",
                ),
                valid_config.replace(
                    f"file://{repo}", "https://example.invalid/repo"
                ),
                valid_config.replace("[aios-offline]", "[core]\n[aios-offline]"),
            ):
                config.write_text(unsafe, encoding="utf-8")
                with self.subTest(unsafe=unsafe), self.assertRaises(engine.DependencyError):
                    engine.validate_offline_repository(repo, database, config)

    def test_private_namespace_uses_only_fixed_mount_argv(self) -> None:
        calls: list[tuple[str, ...]] = []
        unshare_flags: list[int] = []
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            offline = root / "offline.conf"
            host = root / "pacman.conf"
            sync = root / "sync"
            offline.touch()
            host.touch()

            def command(argv: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
                calls.append(tuple(argv))
                return completed(tuple(argv))

            engine.enter_private_offline_namespace(
                command,
                unshare=unshare_flags.append,
                offline_pacman_conf=offline,
                host_pacman_conf=host,
                pacman_sync_dir=sync,
            )

        expected_flags = int(getattr(os, "CLONE_NEWNS", 0x00020000)) | int(
            getattr(os, "CLONE_NEWNET", 0x40000000)
        )
        self.assertEqual(unshare_flags, [expected_flags])
        self.assertEqual(
            calls,
            [
                ("mount", "--make-rprivate", "/"),
                ("mount", "--bind", str(offline), str(host)),
                ("mount", "--options", "remount,bind,ro", str(host)),
                (
                    "mount",
                    "--types",
                    "tmpfs",
                    "--options",
                    "mode=0755,nosuid,nodev,noexec",
                    "tmpfs",
                    str(sync),
                ),
            ],
        )

    def test_target_gets_stock_online_config_not_offline_config(self) -> None:
        stock = engine.StockPacmanConfiguration(
            b"[options]\n[core]\nInclude = /etc/pacman.d/mirrorlist\n[extra]\n",
            b"Server = https://mirror.example/$repo/os/$arch\n",
        )
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary)
            (target / "etc/pacman.d").mkdir(parents=True)
            sync = target / "var/lib/pacman/sync"
            sync.mkdir(parents=True)
            (sync / "aios-offline.db").write_bytes(b"stale")
            engine.restore_target_pacman_configuration(target, stock)
            self.assertEqual((target / "etc/pacman.conf").read_bytes(), stock.pacman_conf)
            self.assertEqual(
                (target / "etc/pacman.d/mirrorlist").read_bytes(),
                stock.mirrorlist,
            )
            self.assertFalse((sync / "aios-offline.db").exists())


class DiskPreflightTests(unittest.TestCase):
    def test_safe_snapshot_must_match_all_reviewed_identity_fields(self) -> None:
        plan = supported_plan()
        snapshot = safe_snapshot()
        engine.validate_disk_snapshot(plan, snapshot, uefi_present=True)

        refusals = (
            (replace(snapshot, device_type="part"), "whole disk"),
            (replace(snapshot, removable=True), "removable"),
            (replace(snapshot, size_bytes=MINIMUM_DISK_SIZE_BYTES - 1), "24 GiB"),
            (replace(snapshot, logical_sector_bytes=2048), "sector"),
            (replace(snapshot, mountpoints=("/home",)), "mounted"),
            (replace(snapshot, swaps=("/dev/vda2",)), "swap"),
            (replace(snapshot, holders=("dm-0",)), "holder"),
            (replace(snapshot, live_media_devno="252:1"), "live"),
            (replace(snapshot, serial="CHANGED"), "reviewed plan"),
        )
        for changed, message in refusals:
            with self.subTest(message=message), self.assertRaisesRegex(
                engine.PreflightError, message
            ):
                engine.validate_disk_snapshot(plan, changed, uefi_present=True)
        with self.assertRaisesRegex(engine.PreflightError, "UEFI"):
            engine.validate_disk_snapshot(plan, snapshot, uefi_present=False)

    def test_probe_uses_fixed_read_only_argv_and_checks_the_device_tree(self) -> None:
        calls: list[tuple[str, ...]] = []
        lsblk = {
            "blockdevices": [
                {
                    "path": "/dev/vda",
                    "type": "disk",
                    "size": 32 * 1024**3,
                    "rm": False,
                    "mountpoints": [None],
                    "maj:min": "252:0",
                    "log-sec": 512,
                    "model": "AIOS Test Disk ",
                    "serial": "AIOS-E2E-TARGET ",
                    "wwn": "0x123456",
                    "children": [
                        {
                            "path": "/dev/vda1",
                            "type": "part",
                            "size": 1024**3,
                            "rm": False,
                            "mountpoints": [None],
                            "maj:min": "252:1",
                            "log-sec": 512,
                            "model": None,
                            "serial": None,
                            "wwn": None,
                        }
                    ],
                }
            ]
        }

        def command(argv: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
            calls.append(tuple(argv))
            if argv[0] == "lsblk":
                return completed(tuple(argv), json.dumps(lsblk))
            if argv[0] == "swapon":
                return completed(tuple(argv), "")
            if argv[0] == "findmnt":
                return completed(tuple(argv), "11:0\n")
            raise AssertionError(argv)

        snapshot = engine.probe_disk(
            "/dev/vda",
            command,
            device_devno=lambda _path: "252:0",
            holders_for=lambda devnos: () if tuple(devnos) == ("252:0", "252:1") else ("bad",),
        )
        self.assertEqual(snapshot.model, "AIOS Test Disk")
        self.assertEqual(snapshot.serial, "AIOS-E2E-TARGET")
        self.assertEqual(snapshot.member_devnos, ("252:0", "252:1"))
        self.assertEqual(
            calls,
            [
                (
                    "lsblk",
                    "--json",
                    "--bytes",
                    "--paths",
                    "--output",
                    "PATH,TYPE,SIZE,RM,MOUNTPOINTS,MAJ:MIN,LOG-SEC,MODEL,SERIAL,WWN",
                    "/dev/vda",
                ),
                ("swapon", "--show", "--noheadings", "--raw", "--output", "NAME"),
                (
                    "findmnt",
                    "--noheadings",
                    "--output",
                    "MAJ:MIN",
                    "--mountpoint",
                    "/run/archiso/bootmnt",
                ),
            ],
        )

    def test_mutation_fingerprint_binds_kernel_identity_not_transient_state(self) -> None:
        original = safe_snapshot()
        transient = replace(original, mountpoints=("/tmp",), holders=("dm-0",))
        changed = replace(original, major_minor="253:0")
        self.assertEqual(original.mutation_fingerprint(), transient.mutation_fingerprint())
        self.assertNotEqual(original.mutation_fingerprint(), changed.mutation_fingerprint())


class FakeSize:
    FACTORS = {"MiB": 1024**2, "GiB": 1024**3}

    def __init__(self, value: int, unit: str, sector_size: object):
        self.bytes = value * self.FACTORS.get(unit, 1)
        self.sector_size = sector_size

    @classmethod
    def from_bytes(cls, value: int, sector_size: object) -> FakeSize:
        result = cls(0, "B", sector_size)
        result.bytes = value
        return result

    def __add__(self, other: FakeSize) -> FakeSize:
        return self.from_bytes(self.bytes + other.bytes, self.sector_size)

    def __sub__(self, other: FakeSize) -> FakeSize:
        return self.from_bytes(self.bytes - other.bytes, self.sector_size)

    def gpt_end(self) -> FakeSize:
        return self

    def align(self) -> FakeSize:
        return self


class FakePartition:
    def __init__(self, **kwargs: object):
        self.__dict__.update(kwargs)

    @property
    def end(self) -> FakeSize:
        return self.start + self.length


class FakeDeviceModification:
    def __init__(self, device: object, *, wipe: bool, partitions: list[FakePartition]):
        self.device = device
        self.wipe = wipe
        self.partitions = partitions


class FakeLayout:
    def __init__(self, **kwargs: object):
        self.__dict__.update(kwargs)


class FakeDeviceHandler:
    def __init__(self):
        total = FakeSize.from_bytes(32 * 1024**3 - 1024**2, "sector")
        self.device = SimpleNamespace(
            device_info=SimpleNamespace(
                path=Path("/dev/vda"),
                sector_size="sector",
                total_size=total,
            )
        )
        self.paths: list[Path] = []

    def get_device(self, path: Path) -> object:
        self.paths.append(path)
        return self.device


def fake_bindings(
    *,
    filesystem_handler: object = object,
    installer: object = object,
) -> tuple[engine.ArchinstallBindings, FakeDeviceHandler]:
    handler = FakeDeviceHandler()
    constants = SimpleNamespace(
        CREATE="create",
        PRIMARY="primary",
        FAT32="fat32",
        EXT4="ext4",
        BOOT="boot",
        ESP="esp",
        Default="default",
        Systemd="systemd-boot",
        MiB="MiB",
        GiB="GiB",
    )
    class SysCommandFactory:
        def __init__(self) -> None:
            self.calls: list[tuple[list[str], bool]] = []

        def __call__(self, argv: list[str], *, peek_output: bool = False) -> object:
            self.calls.append((argv, peek_output))
            return SimpleNamespace(argv=argv, peek_output=peek_output)

    syscommand = SysCommandFactory()

    bindings = engine.ArchinstallBindings(
        device_handler=handler,
        FilesystemHandler=filesystem_handler,
        Installer=installer,
        DeviceModification=FakeDeviceModification,
        DiskLayoutConfiguration=FakeLayout,
        DiskLayoutType=constants,
        FilesystemType=constants,
        ModificationStatus=constants,
        PartitionFlag=constants,
        PartitionModification=FakePartition,
        PartitionType=constants,
        Size=FakeSize,
        Unit=constants,
        Bootloader=constants,
        LocaleConfiguration=lambda *args: args,
        PacmanConfiguration=SimpleNamespace(default=lambda: "pacman-default"),
        Password=lambda **kwargs: SimpleNamespace(**kwargs),
        User=lambda *args: args,
        SysCommand=syscommand,
    )
    return bindings, handler


class ArchinstallRecipeTests(unittest.TestCase):
    def test_archinstall_plugins_are_refused_before_their_code_can_load(self) -> None:
        fake_entry = SimpleNamespace(name="untrusted")
        with mock.patch.object(engine.metadata, "entry_points", return_value=(fake_entry,)):
            with self.assertRaisesRegex(engine.DependencyError, "plugins are forbidden"):
                engine.load_archinstall_bindings()

    def test_layout_is_one_gib_fat32_esp_then_remaining_ext4_root(self) -> None:
        bindings, handler = fake_bindings()
        layout = engine.build_archinstall_layout(supported_plan(), bindings)
        modification = layout.device_modifications[0]
        esp, root = modification.partitions

        self.assertEqual(handler.paths, [Path("/dev/vda")])
        self.assertTrue(modification.wipe)
        self.assertEqual(esp.start.bytes, 1024**2)
        self.assertEqual(esp.length.bytes, 1024**3)
        self.assertEqual(esp.mountpoint, Path("/boot"))
        self.assertEqual(esp.fs_type, "fat32")
        self.assertEqual(esp.flags, ["boot", "esp"])
        self.assertEqual(root.start.bytes, 1024**2 + 1024**3)
        self.assertEqual(
            root.length.bytes,
            handler.device.device_info.total_size.bytes - root.start.bytes,
        )
        self.assertEqual(root.mountpoint, Path("/"))
        self.assertEqual(root.fs_type, "ext4")
        self.assertEqual(root.flags, [])

    def test_archinstall_chroots_cannot_escape_the_private_namespace(self) -> None:
        class Installer:
            def __init__(self, target: Path):
                self.target = target

        bindings, _handler = fake_bindings(installer=Installer)
        installer_class = engine.private_namespace_installer_class(bindings)
        installation = installer_class(Path("/target"))
        self.assertEqual(
            installation._chroot_argv("chpasswd", "--encrypted"),
            ["arch-chroot", "/target", "chpasswd", "--encrypted"],
        )
        installation.arch_chroot("bootctl --no-variables install", peek_output=True)
        installation.arch_chroot("id", run_as="alice")
        self.assertEqual(
            bindings.SysCommand.calls,
            [
                (
                    ["arch-chroot", "/target", "bootctl", "--no-variables", "install"],
                    True,
                ),
                (
                    ["arch-chroot", "/target", "su", "-", "alice", "-c", "id"],
                    False,
                ),
            ],
        )
        self.assertNotIn("-S", json.dumps(bindings.SysCommand.calls))

    def test_install_sequence_reprobes_immediately_before_first_disk_mutation(self) -> None:
        events: list[object] = []
        filesystem_instances: list[object] = []
        installer_instances: list[object] = []

        class Filesystem:
            def __init__(self, layout: object):
                self.layout = layout
                self.calls = 0
                filesystem_instances.append(self)

            def perform_filesystem_operations(self) -> None:
                events.append("filesystem-mutation")
                self.calls += 1

        class Installer:
            def __init__(self, target: Path, layout: object, **kwargs: object):
                self.target = target
                self.layout = layout
                self.kwargs = kwargs
                self.calls: list[tuple[object, ...]] = []
                installer_instances.append(self)

            def __enter__(self) -> Installer:
                return self

            def __exit__(self, *args: object) -> None:
                self.calls.append(("exit",))

            def mount_ordered_layout(self) -> None:
                self.calls.append(("mount",))

            def sanity_check(self, **kwargs: object) -> None:
                self.calls.append(("sanity", kwargs))

            def minimal_installation(self, **kwargs: object) -> None:
                self.calls.append(("minimal", kwargs))

            def add_bootloader(self, bootloader: object, **kwargs: object) -> None:
                self.calls.append(("bootloader", bootloader, kwargs))

            def add_additional_packages(self, packages: list[str]) -> None:
                self.calls.append(("packages", packages))

            def create_users(self, user: object) -> None:
                self.calls.append(("user", user))

            def enable_service(self, services: list[str]) -> None:
                self.calls.append(("services", services))

            def set_timezone(self, timezone: str) -> bool:
                self.calls.append(("timezone", timezone))
                return True

            def genfstab(self) -> None:
                self.calls.append(("genfstab",))

            def post_install_check(self) -> list[str]:
                self.calls.append(("post_install_check",))
                return []

        bindings, _handler = fake_bindings(
            filesystem_handler=Filesystem,
            installer=Installer,
        )
        snapshot = safe_snapshot()

        def probe(_path: str) -> engine.DiskSnapshot:
            events.append("reprobe")
            return snapshot

        command_calls: list[tuple[str, ...]] = []

        def command(argv: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
            command_calls.append(tuple(argv))
            return completed(tuple(argv))

        output = io.StringIO()
        password_hash = SecretBoundaryTests.YESCRYPT
        stock = engine.StockPacmanConfiguration(b"stock", b"mirrors")
        with (
            mock.patch.object(
                engine,
                "install_payload",
                side_effect=lambda live, target: events.append(("payload", live, target)),
            ),
            mock.patch.object(
                engine,
                "restore_target_pacman_configuration",
                side_effect=lambda target, config: events.append(("restore", target, config)),
            ),
            mock.patch.object(engine, "verify_target_accounts"),
            mock.patch.object(engine, "finalize_and_verify_boot_artifacts"),
        ):
            engine.perform_installation(
                supported_plan(),
                engine.InstallSecrets(password_hash),
                snapshot,
                probe=probe,
                api=bindings,
                command=command,
                emitter=engine.ProgressEmitter(output),
                live_root=Path("/live"),
                target_root=Path("/target"),
                stock_pacman=stock,
                enter_namespace=lambda: events.append("namespace"),
                uefi_present=True,
                layout_device_devno=lambda _path: "252:0",
            )

        self.assertEqual(
            events[:4],
            ["namespace", "reprobe", "reprobe", "filesystem-mutation"],
        )
        self.assertEqual(filesystem_instances[0].calls, 1)
        installation = installer_instances[0]
        self.assertEqual(installation.target, Path("/target"))
        self.assertEqual(
            installation.kwargs,
            {
                "base_packages": list(engine.BASE_PACKAGES),
                "kernels": list(engine.KERNEL_PACKAGES),
                "silent": True,
            },
        )
        calls = installation.calls
        self.assertIn(
            ("sanity", {"offline": True, "skip_ntp": True, "skip_wkd": True}),
            calls,
        )
        self.assertIn(("packages", list(engine.TARGET_PACKAGES)), calls)
        self.assertIn(("services", list(engine.TARGET_SERVICES)), calls)
        boot = next(call for call in calls if call[0] == "bootloader")
        self.assertEqual(
            boot,
            (
                "bootloader",
                "systemd-boot",
                {"uki_enabled": False, "bootloader_removable": False},
            ),
        )
        user_call = next(call for call in calls if call[0] == "user")
        self.assertEqual(user_call[1][0], "alice")
        self.assertEqual(user_call[1][1].enc_password, password_hash)
        self.assertTrue(user_call[1][2])
        self.assertEqual(
            command_calls,
            [("arch-chroot", "/target", "passwd", "--lock", "root")],
        )
        self.assertNotIn(password_hash, output.getvalue())
        self.assertNotIn(password_hash, json.dumps(command_calls))

    def test_changed_refingerprint_aborts_before_filesystem_operations(self) -> None:
        calls: list[str] = []

        class Filesystem:
            def __init__(self, _layout: object):
                pass

            def perform_filesystem_operations(self) -> None:
                calls.append("mutated")

        bindings, _handler = fake_bindings(filesystem_handler=Filesystem)
        original = safe_snapshot()
        changed = replace(original, major_minor="253:0", member_devnos=("253:0",))
        with self.assertRaisesRegex(engine.PreflightError, "changed after preflight"):
            engine.perform_installation(
                supported_plan(),
                engine.InstallSecrets(SecretBoundaryTests.YESCRYPT),
                original,
                probe=lambda _path: changed,
                api=bindings,
                command=lambda argv: completed(tuple(argv)),
                stock_pacman=engine.StockPacmanConfiguration(b"stock", b"mirrors"),
                enter_namespace=lambda: None,
                uefi_present=True,
                layout_device_devno=lambda _path: "252:0",
            )
        self.assertEqual(calls, [])

    def test_target_account_verification_fails_closed_on_missing_hash_or_unlocked_root(self) -> None:
        password_hash = SecretBoundaryTests.YESCRYPT
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary)
            shadow = target / "etc/shadow"
            shadow.parent.mkdir(parents=True)

            def write(user_hash: str, root_hash: str = "!") -> None:
                shadow.write_text(
                    f"root:{root_hash}:20000:0:99999:7:::\n"
                    f"alice:{user_hash}:20000:0:99999:7:::\n",
                    encoding="utf-8",
                )

            write(password_hash)
            engine.verify_target_accounts(
                target,
                "alice",
                password_hash,
                require_root_locked=True,
            )
            write("!")
            with self.assertRaisesRegex(engine.InstallationError, "not applied"):
                engine.verify_target_accounts(
                    target,
                    "alice",
                    password_hash,
                    require_root_locked=False,
                )
            write(password_hash, root_hash=password_hash)
            with self.assertRaisesRegex(engine.InstallationError, "root account"):
                engine.verify_target_accounts(
                    target,
                    "alice",
                    password_hash,
                    require_root_locked=True,
                )

    def test_boot_postconditions_require_kernel_initramfs_efi_and_matching_partuuid(self) -> None:
        partuuid = "12345678-1234-5678-9abc-123456789abc"
        layout = SimpleNamespace(
            device_modifications=[
                SimpleNamespace(
                    partitions=[
                        SimpleNamespace(partuuid="esp"),
                        SimpleNamespace(partuuid=partuuid),
                    ]
                )
            ]
        )
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary)
            files = {
                "boot/vmlinuz-linux": b"kernel",
                "boot/initramfs-linux.img": b"initramfs",
                "boot/EFI/systemd/systemd-bootx64.efi": b"systemd-boot",
                "boot/EFI/BOOT/BOOTX64.EFI": b"fallback",
                "boot/loader/loader.conf": b"default test_linux.conf\ntimeout 15\n",
                "boot/loader/entries/test_linux.conf": (
                    "title\tArch Linux (linux)\n"
                    "linux\t/vmlinuz-linux\n"
                    "initrd\t/initramfs-linux.img\n"
                    f"options root=PARTUUID={partuuid} rw rootfstype=ext4\n"
                ).encode(),
            }
            for relative, contents in files.items():
                path = target / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(contents)

            engine.finalize_and_verify_boot_artifacts(target, layout)
            entry = target / "boot/loader/entries/test_linux.conf"
            self.assertIn("title\tAI OS (linux)", entry.read_text(encoding="utf-8"))
            self.assertNotIn("Arch Linux", entry.read_text(encoding="utf-8"))

            (target / "boot/initramfs-linux.img").unlink()
            with self.assertRaisesRegex(engine.InstallationError, "initramfs"):
                engine.finalize_and_verify_boot_artifacts(target, layout)


class PayloadTests(unittest.TestCase):
    def _populate_payload(self, live: Path, model_bytes: bytes) -> dict[str, str]:
        expected = dict(engine.MODEL_ENV_EXPECTED)
        expected["AIOS_MODEL_SIZE"] = str(len(model_bytes))
        expected["AIOS_MODEL_SHA256"] = hashlib.sha256(model_bytes).hexdigest()
        for entry in engine.PAYLOAD_MANIFEST:
            path = live.joinpath(*entry.relative_path.parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"payload:" + str(entry.relative_path).encode())
        live.joinpath(*engine.MODEL_RELATIVE_PATH.parts).write_bytes(model_bytes)
        manifest = "\n".join(f"{key}={value}" for key, value in expected.items()) + "\n"
        (live / "usr/share/aios/model.env").write_text(manifest, encoding="utf-8")
        return expected

    def test_payload_copy_verifies_every_file_and_model_then_enables_user_unit(self) -> None:
        model = b"small test model"
        digest = hashlib.sha256(model).hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            live = root / "live"
            target = root / "target"
            expected_env = self._populate_payload(live, model)
            packaged_os_release = target / "usr/lib/os-release"
            packaged_os_release.parent.mkdir(parents=True)
            packaged_os_release.write_text("NAME=Arch Linux\n", encoding="utf-8")
            target_etc = target / "etc"
            target_etc.mkdir(parents=True)
            (target_etc / "os-release").symlink_to("../usr/lib/os-release")
            with (
                mock.patch.object(engine, "MODEL_SIZE_BYTES", len(model)),
                mock.patch.object(engine, "MODEL_SHA256", digest),
                mock.patch.object(engine, "MODEL_ENV_EXPECTED", expected_env),
            ):
                engine.validate_payload_sources(live)
                engine.install_payload(live, target)

            for entry in engine.PAYLOAD_MANIFEST:
                source = live.joinpath(*entry.relative_path.parts)
                installed = target.joinpath(*entry.relative_path.parts)
                self.assertEqual(installed.read_bytes(), source.read_bytes())
                self.assertEqual(installed.stat().st_mode & 0o777, entry.mode)
            service_link = (
                target
                / "etc/systemd/user/default.target.wants/aios-assistantd.service"
            )
            self.assertTrue(service_link.is_symlink())
            self.assertEqual(
                os.readlink(service_link),
                "/usr/lib/systemd/user/aios-assistantd.service",
            )
            self.assertFalse((target / "usr/bin/aios-setup").exists())
            self.assertFalse((target / "etc/sudoers.d/10-aios-live").exists())
            self.assertFalse((target / "etc/os-release").is_symlink())
            self.assertEqual(
                (target / "etc/os-release").read_bytes(),
                (live / "etc/os-release").read_bytes(),
            )

    def test_tampered_model_is_refused(self) -> None:
        model = b"known model"
        with tempfile.TemporaryDirectory() as temporary:
            live = Path(temporary)
            expected_env = self._populate_payload(live, model)
            with (
                mock.patch.object(engine, "MODEL_SIZE_BYTES", len(model)),
                mock.patch.object(engine, "MODEL_SHA256", "0" * 64),
                mock.patch.object(engine, "MODEL_ENV_EXPECTED", expected_env),
            ):
                with self.assertRaisesRegex(engine.PayloadError, "SHA-256"):
                    engine.validate_payload_sources(live)

    def test_payload_never_traverses_a_target_ancestor_symlink(self) -> None:
        model = b"small model"
        digest = hashlib.sha256(model).hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            live = root / "live"
            target = root / "target"
            outside = root / "outside"
            target.mkdir()
            outside.mkdir()
            (target / "usr").symlink_to(outside, target_is_directory=True)
            expected_env = self._populate_payload(live, model)
            with (
                mock.patch.object(engine, "MODEL_SIZE_BYTES", len(model)),
                mock.patch.object(engine, "MODEL_SHA256", digest),
                mock.patch.object(engine, "MODEL_ENV_EXPECTED", expected_env),
            ):
                with self.assertRaisesRegex(engine.PayloadError, "symlinks"):
                    engine.install_payload(live, target)
            self.assertEqual(list(outside.iterdir()), [])


class CliProtocolTests(unittest.TestCase):
    def test_install_closes_secret_fd_and_suppresses_all_third_party_output(self) -> None:
        plan_fd = os.memfd_create("plan", os.MFD_CLOEXEC)
        secret_fd = os.memfd_create(
            "secret",
            os.MFD_ALLOW_SEALING,
        )
        os.write(plan_fd, supported_plan().canonical_json().encode())
        os.lseek(plan_fd, 0, os.SEEK_SET)
        os.write(
            secret_fd,
            json.dumps(
                {
                    "schema_version": 1,
                    "user_password_hash": SecretBoundaryTests.YESCRYPT,
                }
            ).encode(),
        )
        seals = (
            fcntl.F_SEAL_SEAL
            | fcntl.F_SEAL_SHRINK
            | fcntl.F_SEAL_GROW
            | fcntl.F_SEAL_WRITE
        )
        fcntl.fcntl(secret_fd, fcntl.F_ADD_SEALS, seals)
        output = io.StringIO()
        try:
            with (
                redirect_stdout(output),
                mock.patch.object(engine, "require_root"),
                mock.patch.object(engine, "exclusive_installer_lock", return_value=nullcontext()),
                mock.patch.object(engine, "check_required_versions"),
                mock.patch.object(engine, "validate_offline_repository"),
                mock.patch.object(
                    engine,
                    "capture_stock_pacman_configuration",
                    return_value=engine.StockPacmanConfiguration(b"stock", b"mirrors"),
                ),
                mock.patch.object(engine, "validate_payload_sources"),
                mock.patch.object(engine, "preflight_disk", return_value=safe_snapshot()),
                mock.patch.object(
                    engine,
                    "perform_installation",
                    side_effect=lambda *args, **kwargs: print(
                        "RAW THIRD-PARTY OUTPUT WITH SECRET MATERIAL"
                    ),
                ),
            ):
                result = engine.main(
                    (
                        "--install",
                        "--plan-fd",
                        str(plan_fd),
                        "--secrets-fd",
                        str(secret_fd),
                    )
                )
            self.assertEqual(result, 0)
            for line in output.getvalue().splitlines():
                event = json.loads(line)
                self.assertEqual(event["event"], "install_progress")
            self.assertNotIn("RAW THIRD-PARTY", output.getvalue())
            with self.assertRaises(OSError):
                os.fstat(secret_fd)
        finally:
            try:
                os.close(plan_fd)
            except OSError:
                pass
            try:
                os.close(secret_fd)
            except OSError:
                pass

    def test_unexpected_exceptions_and_system_exit_are_sanitized(self) -> None:
        for failure in (RuntimeError("PLAINTEXT SECRET"), SystemExit("PLAINTEXT SECRET")):
            output = io.StringIO()
            with redirect_stdout(output), mock.patch.object(
                engine, "require_root", side_effect=failure
            ):
                result = engine.main(("--preflight", "--plan-fd", "999"))
            self.assertEqual(result, 3)
            self.assertNotIn("PLAINTEXT SECRET", output.getvalue())
            event = json.loads(output.getvalue())
            self.assertEqual(event["code"], "internal_error")


if __name__ == "__main__":
    unittest.main()
