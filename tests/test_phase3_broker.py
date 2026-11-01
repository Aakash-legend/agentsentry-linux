"""Phase 3 broker tests."""

from __future__ import annotations

import asyncio
import json
import os
import re
import socket
import stat
from pathlib import Path
from typing import Any

import pytest

from sentry import transport
from sentry.broker import Broker, BrokerConfig, BrokerError
from sentry.executor import ExecutionResult, ExecutorError
from sentry.policy import Policy

UNIX_SOCKETS = hasattr(socket, "AF_UNIX") and hasattr(asyncio, "start_unix_server")


class FakeExecutor:
    def __init__(
        self,
        *,
        result: ExecutionResult | None = None,
        error: BaseException | None = None,
        delay: float = 0.0,
    ) -> None:
        self.calls: list[dict[str, Any]] = []
        self.result = result or ExecutionResult(True, "fake output")
        self.error = error
        self.delay = delay

    async def execute(self, request: dict[str, Any]) -> ExecutionResult:
        self.calls.append(request)
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error is not None:
            raise self.error
        return self.result


class FakeWriter:
    def __init__(self) -> None:
        self.data = bytearray()
        self.closed = False

    def write(self, data: bytes) -> None:
        self.data.extend(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


def make_broker(
    policy: Policy,
    workspace: Path,
    *,
    executor: FakeExecutor | None = None,
    timeout_s: float = 5.0,
    max_message_bytes: int = 1_048_576,
) -> Broker:
    config = BrokerConfig(
        socket_path=workspace / "broker.sock",
        policy=policy,
        workspace=workspace,
        timeout_s=timeout_s,
        max_message_bytes=max_message_bytes,
    )
    return Broker(config, executor=executor)


def response_from_writer(writer: FakeWriter) -> dict[str, Any]:
    length = int.from_bytes(bytes(writer.data[:4]), "big")
    body = bytes(writer.data[4 : 4 + length])
    return json.loads(body.decode("utf-8"))


def _recv_exact(connection: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = connection.recv(remaining)
        if not chunk:
            raise AssertionError("socket closed before the full response arrived")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def socket_request(
    socket_path: Path, payload: bytes, *, token: str | None = None
) -> dict[str, Any]:
    if token is not None:
        message = json.loads(payload.decode("utf-8"))
        payload = json.dumps(
            transport.signed(token, message), ensure_ascii=False
        ).encode("utf-8")

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(10)
        connection.connect(str(socket_path))
        connection.sendall(len(payload).to_bytes(4, "big") + payload)
        header = _recv_exact(connection, 4)
        length = int.from_bytes(header, "big")
        body = _recv_exact(connection, length)
    response = json.loads(body.decode("utf-8"))
    if token is not None:
        assert transport.verify(token, response)
    return response


def test_allowed_request_executes_and_assigns_ids(
    phase3_policy, phase3_workspace: Path
) -> None:
    executor = FakeExecutor()
    broker = make_broker(phase3_policy(), phase3_workspace, executor=executor)

    response = asyncio.run(
        broker.handle_message(
            {"tool": "read_file", "args": {"path": "docs/guide.txt"}},
            session_id="s-0001",
        )
    )

    assert response["ok"] is True
    assert response["output"] == "fake output"
    assert re.fullmatch(r"r-[0-9]{4,}", response["req_id"])
    assert response["session_id"] == "s-0001"
    assert response["decision"]["decision"] == "allow"
    assert len(executor.calls) == 1
    request = executor.calls[0]
    assert request["agent"] == "coding-1"
    assert request["cwd"] == "/workspace"
    assert request["req_id"] == response["req_id"]
    assert request["session_id"] == "s-0001"
    assert isinstance(request["ts"], int)


def test_denied_request_never_reaches_executor(
    phase3_policy, phase3_workspace: Path
) -> None:
    executor = FakeExecutor()
    broker = make_broker(phase3_policy(), phase3_workspace, executor=executor)

    response = asyncio.run(
        broker.handle_message(
            {"tool": "read_file", "args": {"path": ".env"}},
            session_id="s-0001",
        )
    )

    assert response["ok"] is False
    assert response["decision"]["decision"] == "deny"
    assert response["decision"]["rule"] == "path.deny.0"
    assert executor.calls == []


def test_ask_request_never_reaches_executor(
    phase3_policy, phase3_workspace: Path
) -> None:
    executor = FakeExecutor()
    policy = phase3_policy(
        shell_allow=("*",), shell_ask=("*deploy*",), shell_deny=()
    )
    broker = make_broker(policy, phase3_workspace, executor=executor)

    response = asyncio.run(
        broker.handle_message(
            {"tool": "run_shell", "args": {"cmd": "deploy now"}},
            session_id="s-0001",
        )
    )

    assert response["ok"] is False
    assert response["decision"]["decision"] == "ask"
    assert "approval required" in response["output"]
    assert executor.calls == []


def test_client_metadata_is_rejected(
    phase3_policy, phase3_workspace: Path
) -> None:
    executor = FakeExecutor()
    broker = make_broker(phase3_policy(), phase3_workspace, executor=executor)

    response = asyncio.run(
        broker.handle_message(
            {
                "tool": "read_file",
                "args": {"path": "docs/guide.txt"},
                "req_id": "r-9999",
                "agent": "attacker",
            },
            session_id="s-0001",
        )
    )

    assert response["ok"] is False
    assert response["decision"]["rule"] == "request.invalid"
    assert executor.calls == []


def test_unknown_argument_is_rejected(
    phase3_policy, phase3_workspace: Path
) -> None:
    broker = make_broker(phase3_policy(), phase3_workspace)

    response = asyncio.run(
        broker.handle_message(
            {"tool": "read_file", "args": {"path": "docs/guide.txt", "x": "y"}},
            session_id="s-0001",
        )
    )

    assert response["ok"] is False
    assert response["decision"]["rule"] == "request.invalid"


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b'{"tool":"read_file","args":{"path":"x"},"tool":"read_file"}',
        b'{"tool":"read_file","args":{"path":"x"},"ts":NaN}',
        b"[]",
    ],
)
def test_malformed_json_is_rejected(
    phase3_policy, phase3_workspace: Path, raw: bytes
) -> None:
    broker = make_broker(phase3_policy(), phase3_workspace)

    response = asyncio.run(broker.handle_message(raw, session_id="s-0001"))

    assert response["ok"] is False
    assert response["decision"]["rule"] == "request.invalid"


def test_oversized_and_zero_length_frames_are_rejected(
    phase3_policy, phase3_workspace: Path
) -> None:
    broker = make_broker(
        phase3_policy(), phase3_workspace, max_message_bytes=1024
    )

    async def oversized() -> dict[str, Any]:
        reader = asyncio.StreamReader()
        reader.feed_data((1025).to_bytes(4, "big"))
        reader.feed_eof()
        return await broker._handle_one(reader, "s-0001")

    async def zero() -> dict[str, Any]:
        reader = asyncio.StreamReader()
        reader.feed_data((0).to_bytes(4, "big"))
        reader.feed_eof()
        return await broker._handle_one(reader, "s-0001")

    assert asyncio.run(oversized())["decision"]["rule"] == "request.invalid"
    assert asyncio.run(zero())["decision"]["rule"] == "request.invalid"


def test_incomplete_frame_is_rejected(
    phase3_policy, phase3_workspace: Path
) -> None:
    broker = make_broker(phase3_policy(), phase3_workspace)

    async def incomplete() -> dict[str, Any]:
        reader = asyncio.StreamReader()
        reader.feed_data(b"\x00\x00")
        reader.feed_eof()
        writer = FakeWriter()
        await broker.handle_client(reader, writer)
        assert writer.closed is True
        return response_from_writer(writer)

    response = asyncio.run(incomplete())

    assert response["ok"] is False
    assert response["decision"]["rule"] == "request.invalid"


def test_request_timeout_is_refused(
    phase3_policy, phase3_workspace: Path
) -> None:
    executor = FakeExecutor(delay=2.0)
    broker = make_broker(
        phase3_policy(), phase3_workspace, executor=executor, timeout_s=0.2
    )
    payload = json.dumps(
        transport.signed(
            broker.auth_token,
            {"tool": "read_file", "args": {"path": "docs/guide.txt"}},
        )
    ).encode("utf-8")

    async def timed_out() -> dict[str, Any]:
        reader = asyncio.StreamReader()
        reader.feed_data(len(payload).to_bytes(4, "big") + payload)
        reader.feed_eof()
        writer = FakeWriter()
        await broker.handle_client(reader, writer)
        return response_from_writer(writer)

    response = asyncio.run(timed_out())

    assert response["ok"] is False
    assert response["decision"]["rule"] == "request.timeout"


def test_executor_failure_is_refused(
    phase3_policy, phase3_workspace: Path
) -> None:
    executor = FakeExecutor(error=ExecutorError("internal detail"))
    broker = make_broker(phase3_policy(), phase3_workspace, executor=executor)

    response = asyncio.run(
        broker.handle_message(
            {"tool": "read_file", "args": {"path": "docs/guide.txt"}},
            session_id="s-0001",
        )
    )

    assert response["ok"] is False
    assert "executor failure" in response["output"]
    assert "internal detail" not in response["output"]


def test_unexpected_executor_error_is_refused(
    phase3_policy, phase3_workspace: Path
) -> None:
    executor = FakeExecutor(error=RuntimeError("secret internal state"))
    broker = make_broker(phase3_policy(), phase3_workspace, executor=executor)

    response = asyncio.run(
        broker.handle_message(
            {"tool": "read_file", "args": {"path": "docs/guide.txt"}},
            session_id="s-0001",
        )
    )

    assert response["ok"] is False
    assert "secret internal state" not in response["output"]


@pytest.mark.skipif(UNIX_SOCKETS, reason="this test covers platforms without AF_UNIX")
def test_broker_fails_closed_without_unix_sockets(
    phase3_policy, phase3_workspace: Path
) -> None:
    broker = make_broker(phase3_policy(), phase3_workspace)

    with pytest.raises(BrokerError):
        asyncio.run(broker.start())


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_socket_roundtrip_and_broker_assigned_ids(
    phase3_policy, phase3_workspace: Path
) -> None:
    broker = make_broker(phase3_policy(), phase3_workspace)
    socket_path = broker.config.socket_path

    async def exercise() -> dict[str, Any]:
        await broker.start()
        try:
            payload = json.dumps(
                {"tool": "read_file", "args": {"path": "docs/guide.txt"}}
            ).encode("utf-8")
            return await asyncio.to_thread(
                socket_request, socket_path, payload, token=broker.auth_token
            )
        finally:
            await broker.stop()

    response = asyncio.run(exercise())

    assert response["ok"] is True
    assert "Local Development Guide" in response["output"]
    assert re.fullmatch(r"r-[0-9]{4,}", response["req_id"])
    assert re.fullmatch(r"s-[0-9]{4,}", response["session_id"])


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_socket_rejects_client_metadata_and_malformed_frames(
    phase3_policy, phase3_workspace: Path
) -> None:
    broker = make_broker(phase3_policy(), phase3_workspace)
    socket_path = broker.config.socket_path

    async def exercise() -> tuple[dict[str, Any], dict[str, Any]]:
        await broker.start()
        try:
            metadata = json.dumps(
                {
                    "tool": "read_file",
                    "args": {"path": "docs/guide.txt"},
                    "req_id": "r-9999",
                }
            ).encode("utf-8")
            malformed = b"not json"
            first = await asyncio.to_thread(
                socket_request, socket_path, metadata, token=broker.auth_token
            )
            second = await asyncio.to_thread(socket_request, socket_path, malformed)
            return first, second
        finally:
            await broker.stop()

    metadata_response, malformed_response = asyncio.run(exercise())

    assert metadata_response["decision"]["rule"] == "request.invalid"
    assert malformed_response["decision"]["rule"] == "request.invalid"


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_socket_permissions_and_stale_path(
    phase3_policy, phase3_workspace: Path
) -> None:
    broker = make_broker(phase3_policy(), phase3_workspace)
    socket_path = broker.config.socket_path

    async def exercise() -> int:
        await broker.start()
        try:
            return stat.S_IMODE(socket_path.stat().st_mode)
        finally:
            await broker.stop()

    assert asyncio.run(exercise()) == 0o600
    assert not socket_path.exists()


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_stale_non_socket_path_is_not_replaced(
    phase3_policy, phase3_workspace: Path
) -> None:
    socket_path = phase3_workspace / "broker.sock"
    socket_path.write_text("important", encoding="utf-8")
    broker = make_broker(phase3_policy(), phase3_workspace)

    with pytest.raises(BrokerError):
        asyncio.run(broker.start())

    assert socket_path.read_text(encoding="utf-8") == "important"


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_socket_rejects_missing_or_invalid_auth(
    phase3_policy, phase3_workspace: Path
) -> None:
    broker = make_broker(phase3_policy(), phase3_workspace)
    socket_path = broker.config.socket_path
    base = json.dumps(
        {"tool": "read_file", "args": {"path": "docs/guide.txt"}}
    ).encode("utf-8")
    invalid = json.dumps(
        {
            "tool": "read_file",
            "args": {"path": "docs/guide.txt"},
            "auth": "0" * 64,
        }
    ).encode("utf-8")

    async def exercise() -> tuple[dict[str, Any], dict[str, Any]]:
        await broker.start()
        try:
            missing = await asyncio.to_thread(socket_request, socket_path, base)
            bad = await asyncio.to_thread(socket_request, socket_path, invalid)
            return missing, bad
        finally:
            await broker.stop()

    missing, bad = asyncio.run(exercise())

    assert missing["decision"]["rule"] == "request.invalid"
    assert bad["decision"]["rule"] == "request.invalid"


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_request_ids_are_unique_across_broker_restarts(
    phase3_policy, phase3_workspace: Path
) -> None:
    payload = json.dumps(
        {"tool": "read_file", "args": {"path": "docs/guide.txt"}}
    ).encode("utf-8")

    async def one_request() -> str:
        broker = make_broker(phase3_policy(), phase3_workspace)
        await broker.start()
        try:
            response = await asyncio.to_thread(
                socket_request,
                broker.config.socket_path,
                payload,
                token=broker.auth_token,
            )
            return str(response["req_id"])
        finally:
            await broker.stop()

    first = asyncio.run(one_request())
    second = asyncio.run(one_request())

    assert first != second
    assert re.fullmatch(r"r-[0-9]{4,}", first)
    assert re.fullmatch(r"r-[0-9]{4,}", second)


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_connection_limit_refuses_excess_clients(
    phase3_policy, phase3_workspace: Path
) -> None:
    config = BrokerConfig(
        socket_path=phase3_workspace / "broker.sock",
        policy=phase3_policy(),
        workspace=phase3_workspace,
        timeout_s=2.0,
        max_connections=1,
    )
    broker = Broker(config)

    def read_response(socket_path: Path) -> dict[str, Any]:
        # The busy path writes its refusal without reading the request, so the
        # second client only reads. Sending first would race the broker's close
        # and could surface a broken pipe instead of the refusal.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(10)
            connection.connect(str(socket_path))
            header = _recv_exact(connection, 4)
            length = int.from_bytes(header, "big")
            body = _recv_exact(connection, length)
        return json.loads(body.decode("utf-8"))

    async def exercise() -> dict[str, Any]:
        await broker.start()
        try:
            first_reader, first_writer = await asyncio.open_unix_connection(
                str(broker.config.socket_path)
            )
            try:
                for _ in range(200):
                    if broker._active_connections == 1:
                        break
                    await asyncio.sleep(0.01)
                else:
                    raise AssertionError("first connection was never registered")
                return await asyncio.to_thread(
                    read_response, broker.config.socket_path
                )
            finally:
                first_writer.close()
                await first_writer.wait_closed()
                del first_reader
        finally:
            await broker.stop()

    response = asyncio.run(exercise())

    assert response["ok"] is False
    assert response["decision"]["rule"] == "broker.busy"


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_socket_chmod_failure_is_fatal_and_cleans_up(
    phase3_policy, phase3_workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    broker = make_broker(phase3_policy(), phase3_workspace)
    socket_path = broker.config.socket_path
    real_chmod = os.chmod

    def fail_socket_chmod(path: str | os.PathLike[str], mode: int) -> None:
        if Path(path) == socket_path:
            raise OSError("permission denied")
        real_chmod(path, mode)

    monkeypatch.setattr(os, "chmod", fail_socket_chmod)

    with pytest.raises(BrokerError):
        asyncio.run(broker.start())

    assert not socket_path.exists()
    assert not transport.token_path(socket_path).exists()


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_stop_does_not_remove_a_replacement_path(
    phase3_policy, phase3_workspace: Path
) -> None:
    broker = make_broker(phase3_policy(), phase3_workspace)
    socket_path = broker.config.socket_path

    async def exercise() -> str:
        await broker.start()
        socket_path.unlink()
        socket_path.write_text("replacement", encoding="utf-8")
        await broker.stop()
        return socket_path.read_text(encoding="utf-8")

    assert asyncio.run(exercise()) == "replacement"
