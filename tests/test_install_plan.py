from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "installer"))

from install_plan import (  # noqa: E402
    ESP_SIZE_BYTES,
    MINIMUM_DISK_SIZE_BYTES,
    DiskIdentity,
    InstallPlan,
    InstallPlanError,
    destructive_confirmation_for,
    load_install_plan,
)


def disk(**changes: object) -> DiskIdentity:
    values: dict[str, object] = {
        "path": "/dev/nvme0n1",
        "size_bytes": 256 * 1024**3,
        "model": "Example Fast Disk",
        "serial": "SERIAL 1234/AB",
    }
    values.update(changes)
    return DiskIdentity(**values)  # type: ignore[arg-type]


def plan(**changes: object) -> InstallPlan:
    target = changes.pop("disk", disk())
    values: dict[str, object] = {
        "disk": target,
        "hostname": "ai-os",
        "username": "alice",
        "destructive_confirmation": destructive_confirmation_for(target),
    }
    values.update(changes)
    return InstallPlan(**values)  # type: ignore[arg-type]


class SupportedPlanTests(unittest.TestCase):
    def test_schema_v1_serializes_only_the_first_supported_recipe(self) -> None:
        document = plan().to_dict()

        self.assertEqual(document["schema_version"], 1)
        self.assertEqual(document["boot_mode"], "uefi")
        self.assertEqual(
            document["storage"],
            {
                "mode": "erase-whole-disk",
                "partition_table": "gpt",
                "encryption": "none",
                "partitions": [
                    {
                        "role": "esp",
                        "size_bytes": ESP_SIZE_BYTES,
                        "filesystem": "fat32",
                        "mount_point": "/boot",
                    },
                    {
                        "role": "root",
                        "size": "remaining",
                        "filesystem": "ext4",
                        "mount_point": "/",
                    },
                ],
            },
        )
        self.assertEqual(document["system"]["shell"], "xfce")
        self.assertEqual(document["system"]["ai_profile"], "compact")
        self.assertEqual(document["system"]["timezone"], "UTC")
        self.assertEqual(document["system"]["locale"], "en_US.UTF-8")
        self.assertEqual(document["system"]["keyboard_layout"], "us")
        self.assertEqual(document["system"]["network_manager"], "NetworkManager")
        self.assertEqual(
            document["account"],
            {"username": "alice", "sudo": True, "root_locked": True},
        )

    def test_round_trip_is_exact_and_digest_is_canonical(self) -> None:
        original = plan()
        pretty = json.dumps(original.to_dict(), indent=4, ensure_ascii=False)
        reordered = dict(reversed(list(original.to_dict().items())))

        parsed_pretty = load_install_plan(pretty)
        parsed_reordered = load_install_plan(reordered)

        self.assertEqual(parsed_pretty, original)
        self.assertEqual(parsed_reordered, original)
        self.assertEqual(parsed_pretty.canonical_json(), parsed_reordered.canonical_json())
        self.assertEqual(parsed_pretty.sha256(), parsed_reordered.sha256())
        self.assertRegex(original.sha256(), r"^[0-9a-f]{64}$")
        self.assertNotIn('": ', original.canonical_json())
        self.assertNotIn('", "', original.canonical_json())

    def test_public_summary_is_reviewable_but_omits_confirmation(self) -> None:
        install_plan = plan()
        summary = install_plan.public_summary()
        serialized = json.dumps(summary).casefold()

        self.assertEqual(summary["plan_sha256"], install_plan.sha256())
        self.assertNotIn("destructive_confirmation", summary)
        self.assertNotIn("password", serialized)
        self.assertNotIn("passphrase", serialized)
        self.assertEqual(summary["disk"]["path"], "/dev/nvme0n1")

    def test_disk_confirmation_is_exact_and_binds_all_identity_fields(self) -> None:
        original = disk()
        phrase = destructive_confirmation_for(original)
        self.assertIn(original.path, phrase)
        self.assertIn(str(original.size_bytes), phrase)
        self.assertIn(json.dumps(original.serial), phrase)
        plan(disk=original, destructive_confirmation=phrase)

        for changed in (
            disk(path="/dev/vda"),
            disk(size_bytes=original.size_bytes + 1),
            disk(serial="DIFFERENT"),
        ):
            with self.assertRaisesRegex(InstallPlanError, "does not exactly match"):
                plan(disk=changed, destructive_confirmation=phrase)


class StrictSchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.document = plan().to_dict()

    def assert_rejected(self, document: object, pattern: str | None = None) -> None:
        with self.assertRaisesRegex(InstallPlanError, pattern or ".+"):
            InstallPlan.from_dict(document)

    def test_unknown_and_missing_fields_are_rejected_at_every_level(self) -> None:
        mutations = []
        for path, key in (
            ((), "future"),
            (("disk",), "wwn"),
            (("storage",), "swap"),
            (("storage", "partitions", 0), "flags"),
            (("system",), "packages"),
            (("account",), "groups"),
        ):
            changed = deepcopy(self.document)
            target = changed
            for component in path:
                target = target[component]
            target[key] = "unsupported"
            mutations.append(changed)
        for changed in mutations:
            with self.subTest(changed=changed):
                self.assert_rejected(changed, "unknown")

        missing = deepcopy(self.document)
        del missing["system"]["locale"]
        self.assert_rejected(missing, "missing")

    def test_any_credential_shaped_field_is_rejected_before_execution(self) -> None:
        for key in ("password", "passphrase", "password_hash", "encryption-key"):
            changed = deepcopy(self.document)
            changed["account"][key] = "do-not-store-this"
            with self.subTest(key=key):
                self.assert_rejected(changed, "secret field")

    def test_unsupported_modes_filesystems_and_shells_are_rejected(self) -> None:
        cases = (
            (("boot_mode",), "bios"),
            (("storage", "mode"), "alongside"),
            (("storage", "partition_table"), "mbr"),
            (("storage", "encryption"), "luks2"),
            (("storage", "partitions", 0, "filesystem"), "ext4"),
            (("storage", "partitions", 1, "filesystem"), "btrfs"),
            (("system", "shell"), "plasma"),
            (("system", "ai_profile"), "large"),
        )
        for path, unsupported in cases:
            changed = deepcopy(self.document)
            target = changed
            for component in path[:-1]:
                target = target[component]
            target[path[-1]] = unsupported
            with self.subTest(path=path):
                self.assert_rejected(changed, "supports only")

    def test_partition_shape_order_and_exact_constants_are_enforced(self) -> None:
        changed = deepcopy(self.document)
        changed["storage"]["partitions"].reverse()
        self.assert_rejected(changed)

        changed = deepcopy(self.document)
        changed["storage"]["partitions"][0]["size_bytes"] = ESP_SIZE_BYTES - 1
        self.assert_rejected(changed, "supports only")

        changed = deepcopy(self.document)
        changed["account"]["sudo"] = 1
        self.assert_rejected(changed, "supports only")

    def test_duplicate_json_fields_and_nonfinite_numbers_are_rejected(self) -> None:
        duplicate = plan().canonical_json().replace(
            '"schema_version":1', '"schema_version":1,"schema_version":1', 1
        )
        with self.assertRaisesRegex(InstallPlanError, "duplicate JSON field"):
            InstallPlan.from_json(duplicate)
        with self.assertRaisesRegex(InstallPlanError, "non-finite"):
            InstallPlan.from_json('{"size":NaN}')


class IdentityValidationTests(unittest.TestCase):
    def test_device_must_be_a_normalized_safe_path_below_dev(self) -> None:
        invalid = (
            "/tmp/vda",
            "/dev",
            "dev/vda",
            "/dev/../etc/passwd",
            "/dev//vda",
            "/dev/vda;shutdown",
            "/dev/vda\n/dev/sdb",
        )
        for path in invalid:
            with self.subTest(path=path), self.assertRaises(InstallPlanError):
                disk(path=path)

        self.assertEqual(disk(path="/dev/vda").path, "/dev/vda")
        self.assertEqual(
            disk(path="/dev/disk/by-id/nvme-Example_1").path,
            "/dev/disk/by-id/nvme-Example_1",
        )

    def test_disk_minimum_is_24_gib_and_bool_is_not_an_integer(self) -> None:
        with self.assertRaisesRegex(InstallPlanError, "24 GiB"):
            disk(size_bytes=MINIMUM_DISK_SIZE_BYTES - 1)
        with self.assertRaisesRegex(InstallPlanError, "integer"):
            disk(size_bytes=True)
        self.assertEqual(
            disk(size_bytes=MINIMUM_DISK_SIZE_BYTES).size_bytes,
            MINIMUM_DISK_SIZE_BYTES,
        )

    def test_safe_hostname_and_username_rules(self) -> None:
        for hostname in ("-aios", "aios-", "AIOS", "ai os", "a" * 64 + ".local"):
            with self.subTest(hostname=hostname), self.assertRaises(InstallPlanError):
                plan(hostname=hostname)
        for username in ("root", "Alice", "9alice", "alice smith", "a" * 33):
            with self.subTest(username=username), self.assertRaises(InstallPlanError):
                plan(username=username)

        self.assertEqual(plan(hostname="ai-os.local", username="alice_2").username, "alice_2")

    def test_control_and_formatting_characters_are_rejected_in_all_identity_text(self) -> None:
        cases = (
            {"model": "disk\x1b[31m"},
            {"serial": "serial\nnext"},
            {"serial": "serial\u202e"},
            {"serial": " serial"},
        )
        for changes in cases:
            with self.subTest(changes=changes), self.assertRaises(InstallPlanError):
                disk(**changes)


if __name__ == "__main__":
    unittest.main()
