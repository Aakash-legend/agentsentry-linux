"""Phase 3 Unix-domain-socket broker.

The protected agent sends only ``{"tool": ..., "args": ...}``. The broker
assigns ``req_id``, ``session_id``, ``agent``, ``cwd``, and ``ts`` itself; any
client-supplied metadata is rejected rather than trusted. Requests are framed
with a four-byte big-endian length followed by UTF-8 JSON. The broker enforces a
maximum frame size, a per-request timeout, strict JSON (no duplicate keys or
non-finite numbers), and a closed per-tool argument schema.

The broker evaluates policy before touching the executor. ``allow`` is the only
decision that can reach execution. ``ask`` is returned to the caller as a
refusal because Phase 4 owns the approval protocol. Any parse error, policy
error, executor setup failure, or unexpected exception becomes a denial.

The socket is created with mode ``0600``. One request is handled per connection;
the agent stub opens a fresh connection for every tool call.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import stat
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentry import transport
from sentry.executor import Executor, ExecutorError
from sentry.policy import (
    Decision,
    Policy,
    PolicyError,
    PolicyEvaluationError,
    evaluate,
    load_policy,
)
from sentry.safety import SecurityError, validate_tool_args

__all__ = [
    "Broker",
    "BrokerConfig",
    "BrokerError",
    "BrokerRequestError",
    "main",
]

DEFAULT_MAX_MESSAGE_BYTES = 1_048_576
DEFAULT_TIMEOUT_S = 20.0
DEFAULT_CWD = "/workspace"
DEFAULT_MAX_CONNECTIONS = 64


class BrokerError(RuntimeError):
    """Raised when the broker cannot start or maintain its socket."""


class BrokerRequestError(ValueError):
    """Raised when a client frame is not a valid Phase 3 request."""


@dataclass(frozen=True, slots=True)
class BrokerConfig:
    """Broker transport and workspace settings."""

    socket_path: Path
    policy: Policy
    workspace: Path
    max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES
    timeout_s: float = DEFAULT_TIMEOUT_S
    cwd: str = DEFAULT_CWD
    max_connections: int = DEFAULT_MAX_CONNECTIONS
    allowed_peer_uids: tuple[int, ...] | None = None
    auth_token: str | None = None


def _strict_json_loads(raw: bytes | str) -> Any:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise BrokerRequestError(f"duplicate key {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise BrokerRequestError(f"non-finite number {value!r} is not allowed")

    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        return json.loads(
            text,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except UnicodeDecodeError as exc:
        raise BrokerRequestError("request is not valid UTF-8") from exc
    except json.JSONDecodeError as exc:
        raise BrokerRequestError("request is not valid JSON") from exc


class Broker:
    """Policy-enforcing broker for the six Phase 3 tools."""

    def __init__(
        self,
        config: BrokerConfig,
        *,
        executor: Executor | None = None,
    ) -> None:
        self.config = config
        if config.max_connections <= 0:
            raise BrokerError("max_connections must be positive")
        self.workspace = Path(config.workspace).resolve()
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.executor = executor or Executor(
            self.workspace,
            timeout_s=max(1.0, config.timeout_s - 2.0),
            allowed_hosts=config.policy.network.allow_hosts,
        )
        self.auth_token = config.auth_token or transport.new_token()
        self.token_path = transport.token_path(config.socket_path)
        if config.allowed_peer_uids is None:
            self.allowed_peer_uids = (
                (os.geteuid(),) if hasattr(os, "geteuid") else ()
            )
        else:
            self.allowed_peer_uids = tuple(config.allowed_peer_uids)
        # A per-instance prefix keeps IDs unique across broker restarts. The
        # contract only requires digits after ``r-``/``s-``.
        self._id_prefix = str(time.time_ns())
        self._request_counter = 0
        self._session_counter = 0
        self._active_connections = 0
        self._server: asyncio.AbstractServer | None = None
        self._socket_identity: tuple[int, int] | None = None
        self._token_identity: tuple[int, int] | None = None
        #: Decisions in request order. The protected agent records these so an
        #: end-to-end run can report what the policy actually decided.
        self.decisions: list[dict[str, Any]] = []

    def _next_request_id(self) -> str:
        self._request_counter += 1
        return f"r-{self._id_prefix}{self._request_counter:04d}"

    def _next_session_id(self) -> str:
        self._session_counter += 1
        return f"s-{self._id_prefix}{self._session_counter:04d}"

    @staticmethod
    def _identity(path: Path) -> tuple[int, int] | None:
        try:
            info = path.lstat()
        except OSError:
            return None
        return (info.st_dev, info.st_ino)

    def _unlink_if_unchanged(
        self, path: Path, expected: tuple[int, int] | None
    ) -> None:
        if expected is None:
            return
        if self._identity(path) != expected:
            return
        try:
            path.unlink()
        except OSError:
            pass

    async def start(self) -> None:
        """Create the Unix socket and begin accepting connections."""

        if not hasattr(asyncio, "start_unix_server") or not hasattr(socket, "AF_UNIX"):
            raise BrokerError(
                "Unix-domain sockets are unavailable on this platform; "
                "the broker cannot start and all stubs will fail closed"
            )
        if self._server is not None:
            raise BrokerError("broker is already started")

        socket_path = Path(self.config.socket_path)
        parent = socket_path.parent
        parent_existed = parent.exists()
        try:
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if not parent_existed and os.name == "posix":
                os.chmod(parent, 0o700)
        except OSError as exc:
            raise BrokerError("broker socket directory could not be created") from exc

        try:
            if parent.resolve() == transport.default_runtime_dir().resolve():
                transport.ensure_private_directory(parent)
        except (OSError, transport.AuthError) as exc:
            raise BrokerError("broker runtime directory is not private") from exc

        if socket_path.exists() or socket_path.is_symlink():
            try:
                mode = socket_path.lstat().st_mode
            except OSError as exc:
                raise BrokerError("broker socket path cannot be inspected") from exc
            if not stat.S_ISSOCK(mode):
                raise BrokerError(
                    "broker socket path exists and is not a socket; "
                    "refusing to replace it"
                )
            try:
                socket_path.unlink()
            except OSError as exc:
                raise BrokerError("stale broker socket could not be removed") from exc

        try:
            transport.write_token_file(self.token_path, self.auth_token)
        except (OSError, transport.AuthError) as exc:
            raise BrokerError("broker token file could not be created") from exc
        self._token_identity = self._identity(self.token_path)

        try:
            self._server = await asyncio.start_unix_server(
                self.handle_client, path=str(socket_path)
            )
        except OSError as exc:
            self._unlink_if_unchanged(self.token_path, self._token_identity)
            self._token_identity = None
            raise BrokerError("broker socket could not be created") from exc

        try:
            os.chmod(socket_path, 0o600)
        except OSError as exc:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
            self._unlink_if_unchanged(socket_path, self._identity(socket_path))
            self._unlink_if_unchanged(self.token_path, self._token_identity)
            self._token_identity = None
            raise BrokerError("broker socket permissions could not be set") from exc
        self._socket_identity = self._identity(socket_path)

    async def stop(self) -> None:
        """Close the listening socket and remove our socket and token files."""

        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

        socket_path = Path(self.config.socket_path)
        self._unlink_if_unchanged(socket_path, self._socket_identity)
        self._socket_identity = None
        self._unlink_if_unchanged(self.token_path, self._token_identity)
        self._token_identity = None

    async def serve_forever(self) -> None:
        """Run the broker until cancelled, cleaning up the socket on exit."""

        if self._server is None:
            await self.start()
        assert self._server is not None
        try:
            async with self._server:
                await self._server.serve_forever()
        finally:
            await self.stop()

    @staticmethod
    def _peer_uid(writer: asyncio.StreamWriter) -> int | None:
        if not hasattr(writer, "get_extra_info"):
            return None
        sock = writer.get_extra_info("socket")
        if sock is None or not hasattr(socket, "SO_PEERCRED"):
            return None
        size = struct.calcsize("3i")
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size)
        _, uid, _ = struct.unpack("3i", raw)
        return int(uid)

    async def handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Read exactly one framed request and write exactly one response."""

        session_id = self._next_session_id()
        if self._active_connections >= self.config.max_connections:
            response = self._error_response(
                session_id, "broker is busy", rule="broker.busy"
            )
        else:
            self._active_connections += 1
            try:
                response = await self._client_response(
                    reader, writer, session_id
                )
            finally:
                self._active_connections -= 1

        try:
            await self._write_response(writer, response)
        except (ConnectionError, OSError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

    async def _client_response(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_id: str,
    ) -> dict[str, Any]:
        if self.allowed_peer_uids:
            try:
                peer_uid = self._peer_uid(writer)
            except OSError:
                return self._error_response(
                    session_id,
                    "peer credentials could not be verified",
                    rule="broker.auth",
                )
            if peer_uid is not None and peer_uid not in self.allowed_peer_uids:
                return self._error_response(
                    session_id,
                    "peer user is not authorized",
                    rule="broker.auth",
                )

        try:
            return await asyncio.wait_for(
                self._handle_one(reader, session_id),
                timeout=self.config.timeout_s,
            )
        except asyncio.TimeoutError:
            return self._error_response(
                session_id, "request timed out", rule="request.timeout"
            )
        except asyncio.IncompleteReadError:
            return self._error_response(
                session_id, "request frame is incomplete", rule="request.invalid"
            )
        except Exception:
            # Fail closed without leaking an exception string or traceback.
            return self._error_response(
                session_id, "request rejected", rule="broker.error"
            )

    async def _handle_one(
        self, reader: asyncio.StreamReader, session_id: str
    ) -> dict[str, Any]:
        header = await reader.readexactly(4)
        length = int.from_bytes(header, "big")
        if length <= 0 or length > self.config.max_message_bytes:
            return self._error_response(
                session_id,
                "message size is outside the allowed range",
                rule="request.invalid",
            )

        payload = await reader.readexactly(length)
        return await self.handle_message(
            payload, session_id=session_id, authenticated=True
        )

    async def handle_message(
        self,
        raw: bytes | str | dict[str, Any],
        *,
        session_id: str,
        authenticated: bool = False,
    ) -> dict[str, Any]:
        """Validate, evaluate, and (only on allow) execute one request.

        ``raw`` may be a JSON frame or an already-parsed object. Tests use the
        latter to exercise the handler without a Unix socket. Only the socket
        path sets ``authenticated=True``; a network request must carry the
        broker's HMAC token and may not carry any other metadata.
        """

        try:
            message = raw if isinstance(raw, dict) else _strict_json_loads(raw)
            if not isinstance(message, dict):
                raise BrokerRequestError("request must be a JSON object")
            expected_fields = {"tool", "args"}
            if authenticated:
                expected_fields.add("auth")
            if set(message) != expected_fields:
                raise BrokerRequestError(
                    "request must contain exactly 'tool' and 'args'; "
                    "broker-owned metadata is not accepted from the client"
                )
            if authenticated and not transport.verify(self.auth_token, message):
                raise BrokerRequestError("request authentication failed")
            tool = message["tool"]
            args = message["args"]
            if not isinstance(tool, str):
                raise BrokerRequestError("tool must be a string")
            normalized = validate_tool_args(tool, args)
        except (BrokerRequestError, SecurityError, transport.AuthError) as exc:
            return self._error_response(
                session_id, str(exc), rule="request.invalid"
            )

        req_id = self._next_request_id()
        request = {
            "req_id": req_id,
            "session_id": session_id,
            "agent": self.config.policy.agent,
            "tool": tool,
            "args": normalized,
            "cwd": self.config.cwd,
            "ts": int(time.time()),
        }

        try:
            decision = evaluate(
                request, self.config.policy, workspace=self.workspace
            )
        except PolicyEvaluationError as exc:
            return self._error_response(
                session_id, str(exc), rule="request.invalid"
            )
        except Exception:
            return self._error_response(
                session_id, "policy evaluation failed", rule="policy.error"
            )

        if decision.decision == "allow":
            try:
                result = await self.executor.execute(request)
            except ExecutorError:
                return self._response(
                    request,
                    decision,
                    ok=False,
                    output="[refused] executor failure; request denied",
                )
            except Exception:
                return self._response(
                    request,
                    decision,
                    ok=False,
                    output="[refused] executor failure; request denied",
                )
            return self._response(
                request, decision, ok=result.ok, output=result.output
            )

        if decision.decision == "ask":
            return self._response(
                request,
                decision,
                ok=False,
                output=(
                    "[refused] approval required; Phase 3 does not execute "
                    "ask decisions"
                ),
            )

        return self._response(
            request, decision, ok=False, output=f"[refused] {decision.reason}"
        )

    def _response(
        self,
        request: dict[str, Any],
        decision: Decision,
        *,
        ok: bool,
        output: str,
    ) -> dict[str, Any]:
        limit = self.config.max_message_bytes
        if len(output.encode("utf-8")) > limit:
            output = "[refused] output exceeded the broker message limit"
            ok = False
        self.decisions.append(decision.to_dict())
        return self._sign(
            {
                "req_id": request["req_id"],
                "session_id": request["session_id"],
                "ok": ok,
                "output": output,
                "decision": decision.to_dict(),
            }
        )

    def _error_response(
        self, session_id: str, reason: str, *, rule: str
    ) -> dict[str, Any]:
        req_id = self._next_request_id()
        decision = Decision(
            req_id=req_id,
            session_id=session_id,
            decision="deny",
            rule=rule,
            reason=reason,
            chain=(),
        )
        self.decisions.append(decision.to_dict())
        return self._sign(
            {
                "req_id": req_id,
                "session_id": session_id,
                "ok": False,
                "output": f"[refused] {reason}",
                "decision": decision.to_dict(),
            }
        )

    def _sign(self, response: dict[str, Any]) -> dict[str, Any]:
        try:
            return transport.signed(self.auth_token, response)
        except transport.AuthError:
            # This should be unreachable for broker-generated strings. If it
            # happens, return a still-authenticated refusal rather than an
            # unauthenticated response the stub would have to trust.
            fallback = {
                "req_id": response.get("req_id", "r-0000"),
                "session_id": response.get("session_id", "s-0000"),
                "ok": False,
                "output": "[refused] response could not be authenticated",
            }
            return transport.signed(self.auth_token, fallback)

    async def _write_response(
        self, writer: asyncio.StreamWriter, response: dict[str, Any]
    ) -> None:
        payload = json.dumps(response, ensure_ascii=False).encode("utf-8")
        if len(payload) > self.config.max_message_bytes:
            fallback = self._sign(
                {
                    "req_id": response.get("req_id", "r-0000"),
                    "session_id": response.get("session_id", "s-0000"),
                    "ok": False,
                    "output": "[refused] response exceeded the broker message limit",
                }
            )
            payload = json.dumps(fallback, ensure_ascii=False).encode("utf-8")
        writer.write(len(payload).to_bytes(4, "big") + payload)
        await writer.drain()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m sentry.broker",
        description="Run the AgentSentry Phase 3 broker.",
    )
    parser.add_argument("--policy", required=True, type=Path, help="policy YAML file")
    parser.add_argument(
        "--workspace",
        required=True,
        type=Path,
        help="real workspace directory used by the executor",
    )
    parser.add_argument(
        "--socket",
        type=Path,
        default=transport.default_socket_path(),
        help=(
            "Unix-domain socket path "
            f"(default: {transport.default_socket_path()})"
        ),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_S,
        help=f"per-request timeout in seconds (default: {DEFAULT_TIMEOUT_S:g})",
    )
    parser.add_argument(
        "--max-message",
        type=int,
        default=DEFAULT_MAX_MESSAGE_BYTES,
        help=(
            "maximum frame size in bytes "
            f"(default: {DEFAULT_MAX_MESSAGE_BYTES})"
        ),
    )
    parser.add_argument(
        "--max-connections",
        type=int,
        default=DEFAULT_MAX_CONNECTIONS,
        help=f"maximum concurrent connections (default: {DEFAULT_MAX_CONNECTIONS})",
    )
    args = parser.parse_args(argv)

    try:
        policy = load_policy(args.policy)
    except PolicyError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    config = BrokerConfig(
        socket_path=args.socket,
        policy=policy,
        workspace=args.workspace,
        max_message_bytes=args.max_message,
        timeout_s=args.timeout,
        max_connections=args.max_connections,
    )
    broker = Broker(config)
    try:
        asyncio.run(broker.serve_forever())
    except KeyboardInterrupt:  # pragma: no cover - interactive use
        return 0
    except BrokerError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised through the CLI
    sys.exit(main())
