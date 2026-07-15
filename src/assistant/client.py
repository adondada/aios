"""Client for the private per-user AI OS assistant Unix socket."""

from __future__ import annotations

import math
import os
from pathlib import Path
import socket
import stat
import struct
from typing import Any

try:
    from .protocol import (
        MAX_RESPONSE_BYTES,
        PROTOCOL_VERSION,
        ProtocolError,
        decode_line,
        encode_line,
        validate_request,
        validate_response,
    )
except ImportError:  # Direct execution from the installed source directory.
    from protocol import (  # type: ignore[no-redef]
        MAX_RESPONSE_BYTES,
        PROTOCOL_VERSION,
        ProtocolError,
        decode_line,
        encode_line,
        validate_request,
        validate_response,
    )


class AssistantUnavailable(RuntimeError):
    """The local broker is absent or returned a safe protocol error."""


def socket_path() -> Path:
    override = os.environ.get("AIOS_ASSISTANT_SOCKET")
    if override:
        return Path(override)
    runtime = os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    return Path(runtime) / "aios" / "assistant.sock"


def _verify_socket_metadata(path: Path) -> None:
    metadata = path.lstat()
    if not stat.S_ISSOCK(metadata.st_mode):
        raise AssistantUnavailable("assistant endpoint is not a Unix socket")
    if metadata.st_uid != os.getuid():
        raise AssistantUnavailable("assistant socket belongs to another user")
    if metadata.st_mode & 0o077:
        raise AssistantUnavailable("assistant socket permissions are not private")


def _verify_peer(client: socket.socket) -> None:
    if not hasattr(socket, "SO_PEERCRED"):
        raise AssistantUnavailable("this platform cannot authenticate the assistant broker")
    credentials = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", credentials)
    if uid != os.getuid():
        raise AssistantUnavailable("assistant broker belongs to another user")


def _receive_response(client: socket.socket) -> bytes:
    received = bytearray()
    while b"\n" not in received:
        block = client.recv(65_536)
        if not block:
            raise AssistantUnavailable("assistant broker closed without a response")
        received.extend(block)
        if len(received) > MAX_RESPONSE_BYTES + 1:
            raise AssistantUnavailable("assistant response exceeded the size limit")
    line, trailing = bytes(received).split(b"\n", 1)
    if trailing.strip():
        raise AssistantUnavailable("assistant broker returned more than one response")
    return line


def ask(
    message: str,
    *,
    surface: str = "desktop",
    page: str | None = None,
    choices: dict[str, Any] | None = None,
    timeout: float = 120.0,
) -> dict[str, Any]:
    """Send one local chat request; this API has no web, file, or action method."""

    if not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0 or timeout > 600:
        raise ValueError("timeout must be between 0 and 600 seconds")
    request: dict[str, Any] = {
        "version": PROTOCOL_VERSION,
        "type": "chat",
        "surface": surface,
        "message": message,
        "choices": choices or {},
    }
    if page is not None:
        request["page"] = page
    request = validate_request(request)
    payload = encode_line(request)
    path = socket_path()
    _verify_socket_metadata(path)

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(float(timeout))
            client.connect(str(path))
            _verify_peer(client)
            client.sendall(payload)
            client.shutdown(socket.SHUT_WR)
            response = validate_response(decode_line(_receive_response(client), limit=MAX_RESPONSE_BYTES))
    except socket.timeout as exc:
        raise TimeoutError("timed out waiting for the local assistant") from exc
    except ProtocolError as exc:
        raise AssistantUnavailable(str(exc)) from exc

    if response["type"] == "error":
        raise AssistantUnavailable(f"{response['code']}: {response['error']}")
    return response
