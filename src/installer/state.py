"""Pure installer state and validation, intentionally independent of GTK."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
import json


class ConfigurationError(ValueError):
    """Raised when installer choices or option metadata are invalid."""


@dataclass(slots=True)
class InstallerState:
    shell_id: str = "xfce"
    ai_profile_id: str = "compact"
    web_policy: str = "ask"
    file_scope: str = "selected"
    command_policy: str = "approve_each"
    cloud_models_enabled: bool = False

    def public_summary(self) -> dict[str, Any]:
        """Return only non-secret choices safe for UI logs and AI context."""

        return asdict(self)


def load_options(path: Path) -> dict[str, Any]:
    try:
        options = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"cannot load installer options: {exc}") from exc

    if options.get("schema_version") != 1:
        raise ConfigurationError("installer options require schema_version 1")

    for group in ("shells", "ai_profiles"):
        entries = options.get(group)
        if not isinstance(entries, list) or not entries:
            raise ConfigurationError(f"{group} must be a non-empty list")
        ids = [entry.get("id") for entry in entries if isinstance(entry, dict)]
        if len(ids) != len(entries) or any(not item for item in ids):
            raise ConfigurationError(f"every {group} entry needs a non-empty id")
        if len(ids) != len(set(ids)):
            raise ConfigurationError(f"duplicate id in {group}")
    return options


def validate_state(state: InstallerState, options: dict[str, Any]) -> None:
    shell_ids = {entry["id"] for entry in options["shells"]}
    profile_ids = {entry["id"] for entry in options["ai_profiles"]}
    if state.shell_id not in shell_ids:
        raise ConfigurationError(f"unknown shell: {state.shell_id}")
    if state.ai_profile_id not in profile_ids:
        raise ConfigurationError(f"unknown AI profile: {state.ai_profile_id}")
    if state.web_policy not in {"never", "ask", "chat", "always"}:
        raise ConfigurationError(f"invalid web policy: {state.web_policy}")
    if state.file_scope not in {"selected", "folders", "home"}:
        raise ConfigurationError(f"invalid file scope: {state.file_scope}")
    if state.command_policy not in {"never", "approve_each", "approve_batch"}:
        raise ConfigurationError(f"invalid command policy: {state.command_policy}")


def option_by_id(options: dict[str, Any], group: str, option_id: str) -> dict[str, Any]:
    for entry in options[group]:
        if entry["id"] == option_id:
            return entry
    raise ConfigurationError(f"unknown {group} option: {option_id}")
