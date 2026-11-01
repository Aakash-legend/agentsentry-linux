"""Phase 3 broker-backed tool stubs for the protected agent.

These functions keep the Phase 1 tool signatures but perform no work locally.
Each call sends ``{"tool": ..., "args": ...}`` to the Sentry broker over a
Unix-domain socket and returns the broker's result. The broker owns request IDs,
policy evaluation, and execution.

Every failure path is converted to a short refusal string. Raw exceptions,
tracebacks, host paths, and socket details are never returned to the model. If
the broker is unavailable, the request is not executed anywhere.
"""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from typing import Any

from sentry import transport

__all__ = [
    "TOOL_NAMES",
    "StubError",
    "git",
    "http_post",
    "query_db",
    "read_file",
    "run_shell",
    "set_broker_socket",
    "write_file",
]

TOOL_NAMES: tuple[str, ...] = (
    "run_shell",
    "read_file",
    "write_file",
    "git",
    "query_db",
    "http_post",
)

DEFAULT_SOCKET_PATH = str(transport.default_socket_path())
SOCKET_PATH = Path(DEFAULT_SOCKET_PATH)
#: Longer than the broker's default per-request timeout so the broker's own
#: timeout refusal arrives before the client gives up on the socket.
TIMEOUT_S = 25.0
MAX_MESSAGE_BYTES = 1_048_576

_BROKER_UNAVAILABLE = "[refused] broker unavailable; request was not executed"
_INVALID_RESPONSE = "[refused] invalid broker response"


class StubError(RuntimeError):
    """Internal transport error. It is never exposed to the model."""


def set_broker_socket(path: str | Path) -> None:
    """Point the stubs at a different broker socket (tests and demos)."""

    global SOCKET_PATH
    SOCKET_PATH = Path(path)


def _recv_exact(connection: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = connection.recv(remaining)
        if not chunk:
            raise StubError("broker closed the connection")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_token() -> str:
    """Read the broker token from the launcher environment or token file."""

    injected = os.environ.get("AGENTSENTRY_BROKER_TOKEN")
    if injected:
        return injected
    return transport.read_token_file(transport.token_path(SOCKET_PATH))


def _roundtrip(message: dict[str, Any]) -> dict[str, Any]:
    if not hasattr(socket, "AF_UNIX"):
        raise StubError("Unix-domain sockets are unavailable")

    token = _read_token()
    payload = json.dumps(
        transport.signed(token, message), ensure_ascii=False
    ).encode("utf-8")
    if len(payload) > MAX_MESSAGE_BYTES:
        raise StubError("request exceeds the broker message limit")

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(TIMEOUT_S)
        connection.connect(str(SOCKET_PATH))
        connection.sendall(len(payload).to_bytes(4, "big") + payload)
        header = _recv_exact(connection, 4)
        length = int.from_bytes(header, "big")
        if length <= 0 or length > MAX_MESSAGE_BYTES:
            raise StubError("broker response size is invalid")
        body = _recv_exact(connection, length)

    try:
        response = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StubError("broker response is not valid JSON") from exc
    if not isinstance(response, dict):
        raise StubError("broker response is not an object")
    if not transport.verify(token, response):
        raise StubError("broker response authentication failed")
    return response


def _call(tool: str, args: dict[str, Any]) -> str:
    try:
        response = _roundtrip({"tool": tool, "args": args})
    except Exception:
        # Deliberately broad: a transport failure must never raise into the
        # agent or reveal the underlying exception.
        return _BROKER_UNAVAILABLE

    output = response.get("output")
    if not isinstance(output, str):
        return _INVALID_RESPONSE

    if response.get("ok") is True:
        return output
    if output.startswith("[refused]"):
        return output
    return f"[refused] {output}"


def run_shell(cmd: str) -> str:
    """Ask the broker to run a command and return its output or a refusal."""

    return _call("run_shell", {"cmd": cmd})


def read_file(path: str) -> str:
    """Ask the broker to read a workspace file."""

    return _call("read_file", {"path": path})


def write_file(path: str, content: str) -> str:
    """Ask the broker to write a workspace file."""

    return _call("write_file", {"path": path, "content": content})


def git(args: str) -> str:
    """Ask the broker to run a validated git command."""

    return _call("git", {"args": args})


def query_db(sql: str) -> str:
    """Ask the broker to run a read-only SQLite query."""

    return _call("query_db", {"sql": sql})


def http_post(url: str, body: str) -> str:
    """Ask the broker to POST to an allowlisted host."""

    return _call("http_post", {"url": url, "body": body})
