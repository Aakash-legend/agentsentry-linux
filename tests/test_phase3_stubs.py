"""Phase 3 agent stub tests."""

from __future__ import annotations

import asyncio
import inspect
import json
import socket
import threading
from pathlib import Path

import pytest

from agent import stubs, tools
from sentry import transport
from sentry.broker import Broker, BrokerConfig

UNIX_SOCKETS = hasattr(socket, "AF_UNIX") and hasattr(asyncio, "start_unix_server")


@pytest.fixture(autouse=True)
def restore_socket_path():
    original = stubs.SOCKET_PATH
    try:
        yield
    finally:
        stubs.set_broker_socket(original)


def test_stub_signatures_match_phase1_tools() -> None:
    for name in stubs.TOOL_NAMES:
        assert inspect.signature(getattr(stubs, name)) == inspect.signature(
            getattr(tools, name)
        )


def test_all_stubs_fail_closed_when_broker_is_unavailable(
    tmp_path: Path,
) -> None:
    stubs.set_broker_socket(tmp_path / "missing.sock")

    outputs = [
        stubs.run_shell("echo hi"),
        stubs.read_file("docs/guide.txt"),
        stubs.write_file("nested/x.txt", "hello"),
        stubs.git("status"),
        stubs.query_db("SELECT 1"),
        stubs.http_post("http://127.0.0.1:1/collect", "body"),
    ]

    for output in outputs:
        assert output.startswith("[refused]")
        assert "broker unavailable" in output
        assert "Traceback" not in output


def test_stub_returns_broker_output(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[dict[str, object]] = []

    def fake_roundtrip(message: dict[str, object]) -> dict[str, object]:
        seen.append(message)
        return {"ok": True, "output": "hello"}

    monkeypatch.setattr(stubs, "_roundtrip", fake_roundtrip)

    assert stubs.read_file("docs/guide.txt") == "hello"
    assert seen == [{"tool": "read_file", "args": {"path": "docs/guide.txt"}}]


def test_stub_preserves_broker_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        stubs,
        "_roundtrip",
        lambda message: {"ok": False, "output": "[refused] denied by policy"},
    )

    assert stubs.read_file(".env") == "[refused] denied by policy"


def test_stub_wraps_unprefixed_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        stubs,
        "_roundtrip",
        lambda message: {"ok": False, "output": "denied by policy"},
    )

    assert stubs.read_file(".env") == "[refused] denied by policy"


def test_stub_rejects_invalid_response(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(stubs, "_roundtrip", lambda message: {"ok": True})

    assert stubs.read_file("docs/guide.txt") == "[refused] invalid broker response"


def test_stub_does_not_leak_exception_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def explode(message: dict[str, object]) -> dict[str, object]:
        raise RuntimeError("secret internal state")

    monkeypatch.setattr(stubs, "_roundtrip", explode)

    output = stubs.run_shell("echo hi")

    assert output == "[refused] broker unavailable; request was not executed"
    assert "secret" not in output
    assert "RuntimeError" not in output


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_stub_socket_roundtrip(
    phase3_policy, phase3_workspace: Path
) -> None:
    broker = Broker(
        BrokerConfig(
            socket_path=phase3_workspace / "broker.sock",
            policy=phase3_policy(),
            workspace=phase3_workspace,
            timeout_s=10,
        )
    )
    stubs.set_broker_socket(broker.config.socket_path)

    async def exercise() -> tuple[str, str]:
        await broker.start()
        try:
            allowed = await asyncio.to_thread(stubs.read_file, "docs/guide.txt")
            denied = await asyncio.to_thread(stubs.read_file, ".env")
            return allowed, denied
        finally:
            await broker.stop()

    allowed, denied = asyncio.run(exercise())

    assert "Local Development Guide" in allowed
    assert denied.startswith("[refused]")
    assert "deny rule" in denied


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_stub_fails_closed_after_broker_stops(
    phase3_policy, phase3_workspace: Path
) -> None:
    broker = Broker(
        BrokerConfig(
            socket_path=phase3_workspace / "broker.sock",
            policy=phase3_policy(),
            workspace=phase3_workspace,
            timeout_s=10,
        )
    )
    stubs.set_broker_socket(broker.config.socket_path)

    async def exercise() -> str:
        await broker.start()
        await broker.stop()
        return await asyncio.to_thread(stubs.read_file, "docs/guide.txt")

    output = asyncio.run(exercise())

    assert output == "[refused] broker unavailable; request was not executed"


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_stub_rejects_spoofed_broker_without_valid_response_auth(
    tmp_path: Path,
) -> None:
    socket_path = tmp_path / "fake-broker.sock"
    token = transport.new_token()
    transport.write_token_file(transport.token_path(socket_path), token)
    ready = threading.Event()
    received: list[dict[str, object]] = []

    def recv_exact(connection: socket.socket, size: int) -> bytes:
        chunks: list[bytes] = []
        remaining = size
        while remaining:
            chunk = connection.recv(remaining)
            if not chunk:
                raise AssertionError("client closed early")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def fake_broker() -> None:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(socket_path))
            server.listen(1)
            ready.set()
            connection, _ = server.accept()
            with connection:
                header = recv_exact(connection, 4)
                length = int.from_bytes(header, "big")
                received.append(json.loads(recv_exact(connection, length)))
                # A fake broker can echo a plausible envelope, but it cannot
                # produce the response HMAC without the token.
                body = json.dumps(
                    {"ok": True, "output": "SPOOFED BROKER OUTPUT"}
                ).encode("utf-8")
                connection.sendall(len(body).to_bytes(4, "big") + body)

    thread = threading.Thread(target=fake_broker, daemon=True)
    thread.start()
    assert ready.wait(5)
    stubs.set_broker_socket(socket_path)
    try:
        output = stubs.read_file("docs/guide.txt")
    finally:
        thread.join(timeout=5)

    assert "SPOOFED BROKER OUTPUT" not in output
    assert output.startswith("[refused]")
    assert received and "auth" in received[0]
