"""Validated, secret-free installation plans for the first supported target.

This module deliberately models one installation recipe.  It is pure Python so
an unprivileged UI and a privileged executor can validate exactly the same
document before either side acts on it.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import PurePosixPath
import re
from typing import Any, Mapping
import unicodedata


SCHEMA_VERSION = 1
GIB = 1024**3
MINIMUM_DISK_SIZE_BYTES = 24 * GIB
ESP_SIZE_BYTES = GIB
MAX_PLAN_JSON_BYTES = 64 * 1024


class InstallPlanError(ValueError):
    """Raised when an installation plan is malformed or unsupported."""


_DEVICE_COMPONENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+:-]*$")
_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_USERNAME = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_SECRET_FIELD_NAMES = {
    "credential",
    "credentials",
    "encryptionkey",
    "keyfile",
    "password",
    "passwordhash",
    "passphrase",
    "secret",
    "secrets",
}


def _has_suspicious_character(value: str) -> bool:
    return any(
        unicodedata.category(character).startswith("C")
        or character in {"\u2028", "\u2029"}
        for character in value
    )


def _validate_text(value: object, field: str, *, maximum: int) -> str:
    if not isinstance(value, str):
        raise InstallPlanError(f"{field} must be a string")
    if not value or value != value.strip():
        raise InstallPlanError(f"{field} must be non-empty without surrounding whitespace")
    if len(value) > maximum:
        raise InstallPlanError(f"{field} is too long")
    if _has_suspicious_character(value):
        raise InstallPlanError(f"{field} contains a control or formatting character")
    return value


def _validate_device_path(value: object) -> str:
    path = _validate_text(value, "disk.path", maximum=255)
    parsed = PurePosixPath(path)
    if not parsed.is_absolute() or len(parsed.parts) < 3 or parsed.parts[1] != "dev":
        raise InstallPlanError("disk.path must name a device below /dev")
    if str(parsed) != path or any(part in {".", ".."} for part in parsed.parts):
        raise InstallPlanError("disk.path must be an absolute, normalized path")
    if any(not _DEVICE_COMPONENT.fullmatch(part) for part in parsed.parts[2:]):
        raise InstallPlanError("disk.path contains unsafe characters")
    return path


def _validate_hostname(value: object) -> str:
    hostname = _validate_text(value, "system.hostname", maximum=253)
    labels = hostname.split(".")
    if any(not _HOST_LABEL.fullmatch(label) for label in labels):
        raise InstallPlanError(
            "system.hostname must contain only lowercase DNS labels without edge hyphens"
        )
    return hostname


def _validate_username(value: object) -> str:
    username = _validate_text(value, "account.username", maximum=32)
    if not _USERNAME.fullmatch(username) or username == "root":
        raise InstallPlanError(
            "account.username must be a non-root lowercase user name beginning with a letter"
        )
    return username


def _expect_mapping(value: object, context: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise InstallPlanError(f"{context} must be an object")
    if any(not isinstance(key, str) for key in value):
        raise InstallPlanError(f"{context} field names must be strings")
    return value


def _expect_exact_fields(
    value: object, expected: set[str] | frozenset[str], context: str
) -> Mapping[str, Any]:
    mapping = _expect_mapping(value, context)
    actual = set(mapping)
    unknown = sorted(actual - expected)
    missing = sorted(expected - actual)
    if unknown:
        raise InstallPlanError(f"unknown {context} field(s): {', '.join(unknown)}")
    if missing:
        raise InstallPlanError(f"missing {context} field(s): {', '.join(missing)}")
    return mapping


def _normalized_field_name(value: str) -> str:
    return "".join(character for character in value.casefold() if character.isalnum())


def _reject_secret_fields(value: object, context: str = "plan") -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if isinstance(key, str) and _normalized_field_name(key) in _SECRET_FIELD_NAMES:
                raise InstallPlanError(f"secret field {key!r} is forbidden in an install plan")
            _reject_secret_fields(child, f"{context}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _reject_secret_fields(child, f"{context}[{index}]")


def _require_exact(value: object, expected: object, field: str) -> None:
    # bool is an int subclass, so use exact types for security-relevant values.
    if type(value) is not type(expected) or value != expected:  # noqa: E721
        raise InstallPlanError(f"{field} supports only {expected!r} in schema v1")


@dataclass(frozen=True, slots=True)
class DiskIdentity:
    """UI-observed identity which the root helper must re-verify."""

    path: str
    size_bytes: int
    model: str
    serial: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", _validate_device_path(self.path))
        if type(self.size_bytes) is not int:  # noqa: E721
            raise InstallPlanError("disk.size_bytes must be an integer")
        if self.size_bytes < MINIMUM_DISK_SIZE_BYTES:
            raise InstallPlanError(
                f"disk.size_bytes must be at least {MINIMUM_DISK_SIZE_BYTES} bytes (24 GiB)"
            )
        object.__setattr__(
            self, "model", _validate_text(self.model, "disk.model", maximum=256)
        )
        object.__setattr__(
            self, "serial", _validate_text(self.serial, "disk.serial", maximum=256)
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "size_bytes": self.size_bytes,
            "model": self.model,
            "serial": self.serial,
        }

    @classmethod
    def from_dict(cls, value: object) -> DiskIdentity:
        mapping = _expect_exact_fields(
            value, {"path", "size_bytes", "model", "serial"}, "disk"
        )
        return cls(
            path=mapping["path"],  # type: ignore[arg-type]
            size_bytes=mapping["size_bytes"],  # type: ignore[arg-type]
            model=mapping["model"],  # type: ignore[arg-type]
            serial=mapping["serial"],  # type: ignore[arg-type]
        )


def destructive_confirmation_for(disk: DiskIdentity) -> str:
    """Return the only confirmation accepted for ``disk``.

    JSON quoting makes serial boundaries unambiguous even when a vendor serial
    contains spaces or punctuation.
    """

    if not isinstance(disk, DiskIdentity):
        raise InstallPlanError("confirmation requires a validated DiskIdentity")
    quoted_serial = json.dumps(disk.serial, ensure_ascii=True, separators=(",", ":"))
    return f"ERASE {disk.path} | size={disk.size_bytes} | serial={quoted_serial}"


_STORAGE = {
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
}


@dataclass(frozen=True, slots=True)
class InstallPlan:
    """Immutable schema-v1 plan; credential material belongs in another channel."""

    disk: DiskIdentity
    hostname: str
    username: str
    destructive_confirmation: str
    schema_version: int = SCHEMA_VERSION
    boot_mode: str = "uefi"
    shell: str = "xfce"
    ai_profile: str = "compact"
    timezone: str = "UTC"
    locale: str = "en_US.UTF-8"
    keyboard_layout: str = "us"
    network_manager: str = "NetworkManager"
    storage_mode: str = "erase-whole-disk"
    partition_table: str = "gpt"
    encryption: str = "none"
    esp_size_bytes: int = ESP_SIZE_BYTES
    esp_filesystem: str = "fat32"
    esp_mount_point: str = "/boot"
    root_size: str = "remaining"
    root_filesystem: str = "ext4"
    root_mount_point: str = "/"
    user_is_sudo: bool = True
    root_locked: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.disk, DiskIdentity):
            raise InstallPlanError("disk must be a validated DiskIdentity")
        object.__setattr__(self, "hostname", _validate_hostname(self.hostname))
        object.__setattr__(self, "username", _validate_username(self.username))
        confirmation = _validate_text(
            self.destructive_confirmation, "destructive_confirmation", maximum=1024
        )
        if confirmation != destructive_confirmation_for(self.disk):
            raise InstallPlanError(
                "destructive_confirmation does not exactly match disk path, size, and serial"
            )

        fixed_values = {
            "schema_version": (self.schema_version, SCHEMA_VERSION),
            "boot_mode": (self.boot_mode, "uefi"),
            "shell": (self.shell, "xfce"),
            "ai_profile": (self.ai_profile, "compact"),
            "timezone": (self.timezone, "UTC"),
            "locale": (self.locale, "en_US.UTF-8"),
            "keyboard_layout": (self.keyboard_layout, "us"),
            "network_manager": (self.network_manager, "NetworkManager"),
            "storage.mode": (self.storage_mode, "erase-whole-disk"),
            "storage.partition_table": (self.partition_table, "gpt"),
            "storage.encryption": (self.encryption, "none"),
            "storage.esp.size_bytes": (self.esp_size_bytes, ESP_SIZE_BYTES),
            "storage.esp.filesystem": (self.esp_filesystem, "fat32"),
            "storage.esp.mount_point": (self.esp_mount_point, "/boot"),
            "storage.root.size": (self.root_size, "remaining"),
            "storage.root.filesystem": (self.root_filesystem, "ext4"),
            "storage.root.mount_point": (self.root_mount_point, "/"),
            "account.sudo": (self.user_is_sudo, True),
            "account.root_locked": (self.root_locked, True),
        }
        for field, (actual, expected) in fixed_values.items():
            _require_exact(actual, expected, field)

    @classmethod
    def create(
        cls,
        *,
        disk: DiskIdentity,
        hostname: str,
        username: str,
        destructive_confirmation: str,
    ) -> InstallPlan:
        """Build the sole supported plan from the UI's variable inputs."""

        return cls(
            disk=disk,
            hostname=hostname,
            username=username,
            destructive_confirmation=destructive_confirmation,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "boot_mode": self.boot_mode,
            "disk": self.disk.to_dict(),
            "destructive_confirmation": self.destructive_confirmation,
            "storage": {
                "mode": self.storage_mode,
                "partition_table": self.partition_table,
                "encryption": self.encryption,
                "partitions": [dict(partition) for partition in _STORAGE["partitions"]],
            },
            "system": {
                "hostname": self.hostname,
                "shell": self.shell,
                "ai_profile": self.ai_profile,
                "timezone": self.timezone,
                "locale": self.locale,
                "keyboard_layout": self.keyboard_layout,
                "network_manager": self.network_manager,
            },
            "account": {
                "username": self.username,
                "sudo": self.user_is_sudo,
                "root_locked": self.root_locked,
            },
        }

    @classmethod
    def from_dict(cls, value: object) -> InstallPlan:
        _reject_secret_fields(value)
        plan = _expect_exact_fields(
            value,
            {
                "schema_version",
                "boot_mode",
                "disk",
                "destructive_confirmation",
                "storage",
                "system",
                "account",
            },
            "plan",
        )
        _require_exact(plan["schema_version"], SCHEMA_VERSION, "schema_version")
        _require_exact(plan["boot_mode"], "uefi", "boot_mode")

        storage = _expect_exact_fields(
            plan["storage"],
            {"mode", "partition_table", "encryption", "partitions"},
            "storage",
        )
        _require_exact(storage["mode"], "erase-whole-disk", "storage.mode")
        _require_exact(storage["partition_table"], "gpt", "storage.partition_table")
        _require_exact(storage["encryption"], "none", "storage.encryption")
        partitions = storage["partitions"]
        if not isinstance(partitions, list) or len(partitions) != 2:
            raise InstallPlanError("storage.partitions must contain exactly ESP and root")
        for index, (partition, expected) in enumerate(zip(partitions, _STORAGE["partitions"])):
            parsed_partition = _expect_exact_fields(
                partition, set(expected), f"storage.partitions[{index}]"
            )
            for field, expected_value in expected.items():
                _require_exact(
                    parsed_partition[field],
                    expected_value,
                    f"storage.partitions[{index}].{field}",
                )

        system = _expect_exact_fields(
            plan["system"],
            {
                "hostname",
                "shell",
                "ai_profile",
                "timezone",
                "locale",
                "keyboard_layout",
                "network_manager",
            },
            "system",
        )
        for field, expected in {
            "shell": "xfce",
            "ai_profile": "compact",
            "timezone": "UTC",
            "locale": "en_US.UTF-8",
            "keyboard_layout": "us",
            "network_manager": "NetworkManager",
        }.items():
            _require_exact(system[field], expected, f"system.{field}")

        account = _expect_exact_fields(
            plan["account"], {"username", "sudo", "root_locked"}, "account"
        )
        _require_exact(account["sudo"], True, "account.sudo")
        _require_exact(account["root_locked"], True, "account.root_locked")

        return cls(
            disk=DiskIdentity.from_dict(plan["disk"]),
            hostname=system["hostname"],  # type: ignore[arg-type]
            username=account["username"],  # type: ignore[arg-type]
            destructive_confirmation=plan["destructive_confirmation"],  # type: ignore[arg-type]
        )

    @classmethod
    def from_json(cls, value: str | bytes) -> InstallPlan:
        if not isinstance(value, (str, bytes)):
            raise InstallPlanError("plan JSON must be text or bytes")
        raw = value.encode("utf-8") if isinstance(value, str) else value
        if len(raw) > MAX_PLAN_JSON_BYTES:
            raise InstallPlanError("plan JSON is too large")

        def reject_duplicate_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
            result: dict[str, object] = {}
            for key, child in pairs:
                if key in result:
                    raise InstallPlanError(f"duplicate JSON field: {key}")
                result[key] = child
            return result

        def reject_constant(value: str) -> None:
            raise InstallPlanError(f"non-finite JSON number is forbidden: {value}")

        try:
            decoded = json.loads(
                raw,
                object_pairs_hook=reject_duplicate_fields,
                parse_constant=reject_constant,
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise InstallPlanError(f"invalid plan JSON: {exc}") from exc
        return cls.from_dict(decoded)

    def canonical_json(self) -> str:
        return json.dumps(
            self.to_dict(),
            ensure_ascii=True,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )

    def sha256(self) -> str:
        return hashlib.sha256(self.canonical_json().encode("utf-8")).hexdigest()

    def public_summary(self) -> dict[str, object]:
        """Return a log/UI-safe review without the typed confirmation token."""

        summary = self.to_dict()
        del summary["destructive_confirmation"]
        summary["plan_sha256"] = self.sha256()
        return summary


def load_install_plan(value: str | bytes | Mapping[str, Any]) -> InstallPlan:
    """Validate either a decoded object or a serialized plan."""

    if isinstance(value, Mapping):
        return InstallPlan.from_dict(value)
    return InstallPlan.from_json(value)

