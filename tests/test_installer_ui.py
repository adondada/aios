from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "installer"))

from aios_setup import (  # noqa: E402
    INSTALL_ARGV_PREFIX,
    INSTALL_ARGV_SUFFIX,
    LSBLK_ARGV,
    OPENSSL_ARGV,
    InstallerUIError,
    build_confirmed_plan,
    create_sealed_memfd,
    destructive_confirmation_for,
    discover_candidate_disks,
    install_argv_for_fds,
    parse_progress_event,
    public_installer_choices,
    start_install_process,
    terminate_install_process,
    validate_sealed_memfd,
)
from install_plan import DiskIdentity  # noqa: E402
from state import InstallerState  # noqa: E402


DISK_SIZE = 64 * 1024**3
PASSWORD = "correct horse battery staple"
PASSWORD_HASH = "$6$abcdefghijklmnop$" + "A" * 86


def sample_disk() -> DiskIdentity:
    return DiskIdentity(
        path="/dev/nvme0n1",
        size_bytes=DISK_SIZE,
        model="Example NVMe",
        serial="SERIAL 123/ABC",
    )


def confirmed_plan():
    disk = sample_disk()
    return build_confirmed_plan(
        disk=disk,
        hostname="ai-os",
        username="alice",
        password=PASSWORD,
        password_confirmation=PASSWORD,
        destructive_confirmation=destructive_confirmation_for(disk),
        uefi_present=True,
    )


class DiskDiscoveryTests(unittest.TestCase):
    def test_fixed_read_only_lsblk_filters_unsafe_targets(self) -> None:
        document = {
            "blockdevices": [
                {
                    "path": "/dev/nvme0n1",
                    "type": "disk",
                    "size": DISK_SIZE,
                    "ro": False,
                    "rm": False,
                    "mountpoints": [None],
                    "model": " Example NVMe ",
                    "serial": " SERIAL 123/ABC ",
                    "children": [
                        {
                            "path": "/dev/nvme0n1p1",
                            "type": "part",
                            "mountpoints": [None],
                        }
                    ],
                },
                {
                    "path": "/dev/sda",
                    "type": "disk",
                    "size": DISK_SIZE,
                    "ro": False,
                    "rm": False,
                    "mountpoints": [None],
                    "model": "Mounted",
                    "serial": "MOUNTED",
                    "children": [{"type": "part", "mountpoints": ["/"]}],
                },
                {
                    "path": "/dev/sdb",
                    "type": "disk",
                    "size": DISK_SIZE,
                    "ro": True,
                    "rm": False,
                    "mountpoints": [None],
                    "model": "Read only",
                    "serial": "READONLY",
                },
                {
                    "path": "/dev/sdc",
                    "type": "disk",
                    "size": DISK_SIZE,
                    "ro": False,
                    "rm": True,
                    "mountpoints": [None],
                    "model": "Removable",
                    "serial": "REMOVABLE",
                },
                {
                    "path": "/dev/sdd",
                    "type": "disk",
                    "size": 23 * 1024**3,
                    "ro": False,
                    "rm": False,
                    "mountpoints": [None],
                    "model": "Small",
                    "serial": "SMALL",
                },
                {
                    "path": "/dev/sde",
                    "type": "disk",
                    "size": DISK_SIZE,
                    "ro": False,
                    "rm": False,
                    "mountpoints": [None],
                    "model": "No identity",
                    "serial": None,
                },
            ]
        }
        observed: dict[str, object] = {}

        def fake_run(argv, **kwargs):
            observed["argv"] = argv
            observed["kwargs"] = kwargs
            return SimpleNamespace(returncode=0, stdout=json.dumps(document), stderr="")

        candidates = discover_candidate_disks(run=fake_run)

        self.assertEqual(observed["argv"], LSBLK_ARGV)
        kwargs = observed["kwargs"]
        self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
        self.assertIs(kwargs["stdout"], subprocess.PIPE)
        self.assertIs(kwargs["stderr"], subprocess.PIPE)
        self.assertNotIn("shell", kwargs)
        self.assertEqual(candidates, [sample_disk()])

    def test_discovery_failure_and_malformed_mount_metadata_fail_closed(self) -> None:
        with self.assertRaises(InstallerUIError):
            discover_candidate_disks(
                run=lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=1, stdout="", stderr="failure"
                )
            )
        malformed = {
            "blockdevices": [
                {
                    "path": "/dev/vda",
                    "type": "disk",
                    "size": DISK_SIZE,
                    "ro": False,
                    "rm": False,
                    "mountpoints": {"unexpected": True},
                    "model": "Disk",
                    "serial": "SERIAL",
                }
            ]
        }
        with self.assertRaises(InstallerUIError):
            discover_candidate_disks(
                run=lambda *_args, **_kwargs: SimpleNamespace(
                    returncode=0, stdout=json.dumps(malformed), stderr=""
                )
            )


class ConfirmationAndContextTests(unittest.TestCase):
    def test_only_exact_disk_bound_confirmation_unlocks_plan(self) -> None:
        disk = sample_disk()
        phrase = destructive_confirmation_for(disk)
        plan = build_confirmed_plan(
            disk=disk,
            hostname="ai-os",
            username="alice",
            password=PASSWORD,
            password_confirmation=PASSWORD,
            destructive_confirmation=phrase,
            uefi_present=True,
        )
        self.assertEqual(plan.destructive_confirmation, phrase)
        self.assertNotIn(PASSWORD, plan.canonical_json())

        for wrong in ("", phrase + " ", phrase.casefold(), phrase.replace("/dev/nvme0n1", "/dev/sda")):
            with self.subTest(wrong=wrong), self.assertRaises(InstallerUIError):
                build_confirmed_plan(
                    disk=disk,
                    hostname="ai-os",
                    username="alice",
                    password=PASSWORD,
                    password_confirmation=PASSWORD,
                    destructive_confirmation=wrong,
                    uefi_present=True,
                )

    def test_bios_and_password_mismatch_keep_plan_locked(self) -> None:
        disk = sample_disk()
        values = {
            "disk": disk,
            "hostname": "ai-os",
            "username": "alice",
            "password": PASSWORD,
            "password_confirmation": PASSWORD,
            "destructive_confirmation": destructive_confirmation_for(disk),
            "uefi_present": True,
        }
        with self.assertRaisesRegex(InstallerUIError, "UEFI"):
            build_confirmed_plan(**(values | {"uefi_present": False}))
        with self.assertRaisesRegex(InstallerUIError, "do not match"):
            build_confirmed_plan(**(values | {"password_confirmation": "different"}))

    def test_assistant_context_omits_all_install_identity_and_secret_fields(self) -> None:
        public = public_installer_choices(InstallerState())
        serialized = json.dumps(public, sort_keys=True).casefold()
        for forbidden in (
            "serial",
            "confirmation",
            "hostname",
            "username",
            "account",
            "password",
            PASSWORD.casefold(),
        ):
            self.assertNotIn(forbidden, serialized)
        self.assertEqual(public["shell_id"], "xfce")
        self.assertEqual(public["ai_profile_id"], "compact")


class SecureLaunchTests(unittest.TestCase):
    def test_plaintext_uses_hash_stdin_only_and_never_privileged_argv_env_or_plan(self) -> None:
        hash_call: dict[str, object] = {}
        privileged_call: dict[str, object] = {}
        memfds: list[tuple[str, bytes]] = []
        closed: list[int] = []
        fake_process = object()

        def fake_hash_run(argv, **kwargs):
            hash_call["argv"] = argv
            hash_call["kwargs"] = kwargs
            return SimpleNamespace(returncode=0, stdout=PASSWORD_HASH + "\n", stderr="")

        def fake_hash(password: str) -> str:
            from aios_setup import hash_password_sha512

            return hash_password_sha512(password, run=fake_hash_run)

        def fake_memfd(name: str, payload: bytes) -> int:
            memfds.append((name, payload))
            return 10 + len(memfds) - 1

        def fake_popen(argv, **kwargs):
            privileged_call["argv"] = argv
            privileged_call["kwargs"] = kwargs
            return fake_process

        process = start_install_process(
            confirmed_plan(),
            PASSWORD,
            hash_password=fake_hash,
            memfd_builder=fake_memfd,
            popen=fake_popen,
            close_fd=closed.append,
            validate_fd=lambda _fd: None,
        )

        self.assertIs(process, fake_process)
        self.assertEqual(hash_call["argv"], OPENSSL_ARGV)
        hash_kwargs = hash_call["kwargs"]
        self.assertEqual(hash_kwargs["input"], PASSWORD + "\n")
        self.assertNotIn(PASSWORD, json.dumps(hash_call["argv"]))
        self.assertNotIn(PASSWORD, json.dumps(hash_kwargs["env"]))

        self.assertEqual(
            privileged_call["argv"],
            (
                *INSTALL_ARGV_PREFIX,
                "12",
                *INSTALL_ARGV_SUFFIX,
                "--plan-fd",
                "10",
                "--secrets-fd",
                "11",
            ),
        )
        launch = privileged_call["kwargs"]
        self.assertFalse(launch["shell"])
        self.assertIs(launch["stdin"], subprocess.DEVNULL)
        self.assertIs(launch["stderr"], subprocess.DEVNULL)
        self.assertEqual(launch["pass_fds"], (10, 11))
        self.assertNotIn("preexec_fn", launch)
        self.assertTrue(launch["close_fds"])
        self.assertEqual(closed, [10, 11])
        self.assertEqual([name for name, _payload in memfds], ["aios-install-plan", "aios-install-secrets"])

        plan_document = json.loads(memfds[0][1])
        secrets_document = json.loads(memfds[1][1])
        self.assertEqual(
            set(secrets_document), {"schema_version", "user_password_hash"}
        )
        self.assertEqual(secrets_document["user_password_hash"], PASSWORD_HASH)
        self.assertEqual(plan_document["account"]["username"], "alice")
        for value in (
            json.dumps(privileged_call["argv"]),
            json.dumps(launch["env"]),
            memfds[0][1].decode("utf-8"),
        ):
            self.assertNotIn(PASSWORD, value)
            self.assertNotIn(PASSWORD_HASH, value)

    @unittest.skipUnless(hasattr(os, "memfd_create"), "Linux memfd is required")
    def test_memfd_is_immutable_sealed_and_not_filesystem_linked(self) -> None:
        first = create_sealed_memfd("aios-test-plan", b'{"safe":true}')
        second = create_sealed_memfd("aios-test-secrets", b'{"schema_version":1}')
        try:
            self.assertNotEqual(first, second)
            validate_sealed_memfd(first)
            validate_sealed_memfd(second)
            required = (
                fcntl.F_SEAL_SEAL
                | fcntl.F_SEAL_SHRINK
                | fcntl.F_SEAL_GROW
                | fcntl.F_SEAL_WRITE
            )
            self.assertEqual(fcntl.fcntl(first, fcntl.F_GET_SEALS) & required, required)
            self.assertEqual(os.fstat(first).st_nlink, 0)
            with self.assertRaises(OSError):
                os.write(first, b"mutation")
        finally:
            os.close(first)
            os.close(second)

    @unittest.skipUnless(hasattr(os, "memfd_create"), "Linux memfd is required")
    def test_high_source_fds_reach_child_under_their_actual_numbers(self) -> None:
        held: list[int] = []
        for _index in range(6):
            held.extend(os.pipe())
        plan_fd = create_sealed_memfd("aios-remap-plan", b"PLAN")
        secrets_fd = create_sealed_memfd("aios-remap-secrets", b"SECRETS")
        try:
            self.assertGreater(plan_fd, 4)
            install_argv = install_argv_for_fds(plan_fd, secrets_fd)
            self.assertEqual(
                install_argv[: len(INSTALL_ARGV_PREFIX)], INSTALL_ARGV_PREFIX
            )
            self.assertEqual(
                install_argv[len(INSTALL_ARGV_PREFIX)],
                str(max(plan_fd, secrets_fd) + 1),
            )
            completed = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import os,sys; print(os.read(int(sys.argv[1]),99).decode(), os.read(int(sys.argv[2]),99).decode())",
                    str(plan_fd),
                    str(secrets_fd),
                ],
                check=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                pass_fds=(plan_fd, secrets_fd),
                close_fds=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(completed.stdout, "PLAN SECRETS\n")
        finally:
            os.close(plan_fd)
            os.close(secrets_fd)
            for fd in held:
                os.close(fd)


class ProgressProtocolTests(unittest.TestCase):
    def test_structured_progress_is_accepted(self) -> None:
        event = parse_progress_event(
            '{"protocol_version":1,"event":"install_progress",'
            '"profile":"uefi-gpt-ext4-xfce-v1","stage":"base","status":"installing"}\n'
        )
        self.assertEqual(event["stage"], "base")

    def test_unstructured_or_wrong_version_output_is_rejected(self) -> None:
        for line in (
            "sudo failed\n",
            '{"protocol_version":2,"event":"install_progress","stage":"x","status":"y"}\n',
            '{"protocol_version":1,"event":"other","stage":"x","status":"y"}\n',
        ):
            with self.subTest(line=line), self.assertRaises(InstallerUIError):
                parse_progress_event(line)

    def test_cancellation_escalates_the_process_group_after_timeout(self) -> None:
        process = SimpleNamespace(
            pid=321,
            poll=lambda: None,
            wait=lambda timeout: (_ for _ in ()).throw(
                subprocess.TimeoutExpired(cmd="install", timeout=timeout)
            ),
            terminate=lambda: None,
            kill=lambda: None,
        )
        with (
            patch("aios_setup.os.getpgid", return_value=654),
            patch("aios_setup.os.killpg") as killpg,
        ):
            terminate_install_process(process)
        self.assertEqual(
            killpg.call_args_list,
            [call(654, signal.SIGTERM), call(654, signal.SIGKILL)],
        )


if __name__ == "__main__":
    unittest.main()
