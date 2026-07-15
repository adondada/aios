"""Small, versioned protocol for the per-user AI OS assistant socket."""

from __future__ import annotations

import json
import math
import re
from typing import Any


PROTOCOL_VERSION = 1
MAX_WIRE_BYTES = 65_536
MAX_RESPONSE_BYTES = 262_144
MAX_MESSAGE_BYTES = 32_768
MAX_CONTEXT_BYTES = 16_384
ALLOWED_SURFACES = frozenset({"desktop", "installer"})
_PAGE_PATTERN = re.compile(r"^[a-z0-9_-]{1,64}$")
_SECRET_FIELDS = frozenset(
    {
        "password",
        "passphrase",
        "recovery_key",
        "encryption_key",
        "wifi_password",
        "secret",
        "api_key",
        "access_token",
        "refresh_token",
    }
)


class ProtocolError(ValueError):
    """A rejected request or malformed response, with a stable public code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _without_unsafe_controls(value: str, field: str) -> str:
    if "\x00" in value or any(ord(character) < 32 and character not in "\n\t" for character in value):
        raise ProtocolError("invalid_text", f"{field} contains an unsupported control character")
    if "<|im_" in value.casefold():
        raise ProtocolError("invalid_text", f"{field} contains a reserved model delimiter")
    return value


def validate_message(value: Any) -> str:
    if not isinstance(value, str):
        raise ProtocolError("invalid_message", "message must be text")
    cleaned = _without_unsafe_controls(value.strip(), "message")
    if not cleaned:
        raise ProtocolError("invalid_message", "message must not be empty")
    if len(cleaned.encode("utf-8")) > MAX_MESSAGE_BYTES:
        raise ProtocolError("message_too_large", "message exceeds the local assistant limit")
    return cleaned


def validate_surface(value: Any) -> str:
    if value not in ALLOWED_SURFACES:
        raise ProtocolError("invalid_surface", "surface is not supported")
    return str(value)


def validate_page(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _PAGE_PATTERN.fullmatch(value):
        raise ProtocolError("invalid_page", "page must be a short setup identifier")
    return value


def _inspect_public_value(value: Any, *, key: str = "choices", depth: int = 0) -> None:
    if depth > 8:
        raise ProtocolError("invalid_context", "public choices are nested too deeply")
    if value is None or isinstance(value, (bool, int, str)):
        if isinstance(value, str):
            _without_unsafe_controls(value, key)
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ProtocolError("invalid_context", "public choices contain a non-finite number")
        return
    if isinstance(value, list):
        for item in value:
            _inspect_public_value(item, key=key, depth=depth + 1)
        return
    if isinstance(value, dict):
        for child_key, item in value.items():
            if not isinstance(child_key, str) or not child_key:
                raise ProtocolError("invalid_context", "public choice keys must be non-empty text")
            normalized = child_key.casefold().replace("-", "_")
            if (
                normalized in _SECRET_FIELDS
                or normalized.endswith("_password")
                or normalized.endswith("_passphrase")
                or normalized.endswith("_secret")
                or normalized.endswith("_token")
                or normalized.endswith("_api_key")
            ):
                raise ProtocolError("secret_context", "credential fields cannot enter assistant context")
            _without_unsafe_controls(child_key, "choice key")
            _inspect_public_value(item, key=child_key, depth=depth + 1)
        return
    raise ProtocolError("invalid_context", "public choices contain an unsupported value")


def validate_choices(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ProtocolError("invalid_context", "choices must be an object")
    _inspect_public_value(value)
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(encoded) > MAX_CONTEXT_BYTES:
        raise ProtocolError("context_too_large", "public choices exceed the assistant context limit")
    return value


def validate_request(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ProtocolError("invalid_request", "request must be an object")
    allowed = {"version", "type", "surface", "page", "message", "choices"}
    if set(value) - allowed:
        raise ProtocolError("unknown_field", "request contains an unknown field")
    if value.get("version") != PROTOCOL_VERSION or isinstance(value.get("version"), bool):
        raise ProtocolError("unsupported_version", "unsupported assistant protocol version")
    if value.get("type") != "chat":
        raise ProtocolError("invalid_type", "only local chat requests are supported")
    request = {
        "version": PROTOCOL_VERSION,
        "type": "chat",
        "surface": validate_surface(value.get("surface")),
        "message": validate_message(value.get("message")),
        "choices": validate_choices(value.get("choices")),
    }
    page = validate_page(value.get("page"))
    if page is not None:
        request["page"] = page
    return request


def encode_line(value: dict[str, Any], *, limit: int = MAX_WIRE_BYTES) -> bytes:
    try:
        payload = json.dumps(
            value,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ProtocolError("invalid_json", "message is not JSON serializable") from exc
    if len(payload) > limit:
        raise ProtocolError("wire_too_large", "assistant protocol message is too large")
    return payload + b"\n"


def decode_line(payload: bytes, *, limit: int = MAX_WIRE_BYTES) -> Any:
    if not payload or len(payload) > limit:
        raise ProtocolError("wire_too_large", "assistant protocol message is empty or too large")
    try:
        return json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("invalid_json", "assistant protocol message is not valid UTF-8 JSON") from exc


def validate_response(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ProtocolError("invalid_response", "assistant response must be an object")
    if value.get("version") != PROTOCOL_VERSION:
        raise ProtocolError("unsupported_version", "assistant response has an unsupported version")
    response_type = value.get("type")
    if response_type == "error":
        code = value.get("code")
        message = value.get("error")
        if not isinstance(code, str) or not isinstance(message, str):
            raise ProtocolError("invalid_response", "assistant error response is malformed")
        return value
    if response_type != "chat_result":
        raise ProtocolError("invalid_response", "assistant response type is not supported")
    text = validate_message(value.get("text"))
    if len(text.encode("utf-8")) > MAX_RESPONSE_BYTES:
        raise ProtocolError("response_too_large", "assistant response is too large")
    mode = value.get("mode")
    model = value.get("model")
    if mode != "local" or not isinstance(model, str) or not model:
        raise ProtocolError("invalid_response", "assistant response metadata is malformed")
    return {**value, "text": text}
