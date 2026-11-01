"""Broker lifecycle for protected agent runs.

Baseline runs use :mod:`agent.tools` directly and never start a broker.
Protected runs use :mod:`agent.stubs` and must have a running broker before the
LangChain agent starts. This module owns that broker's dedicated event-loop
thread, private socket directory, authentication token, and clean shutdown.

The runtime is deliberately fail-closed: if the broker cannot start, the
protected run raises instead of falling back to the undefended tools.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import tempfile
import threading
from pathlib import Path
from types import TracebackType
from typing import Any

from agent import stubs
from sentry.broker import Broker, BrokerConfig
from sentry.policy import Policy, load_policy

__all__ = [
    "BrokerRuntime",
    "ProtectedModeError",
    "load_protected_policy",
]

DEFAULT_BROKER_TIMEOUT_S = 20.0


class ProtectedModeError(RuntimeError):
    """Raised when protected mode cannot start or stop safely."""


def load_protected_policy(source: Policy | str | Path | None) -> Policy:
    """Load the Phase 2 policy used by a protected run.

    A protected run never invents a policy. The caller must pass a parsed
    :class:`Policy` or a path to an existing policy YAML file.
    """

    if isinstance(source, Policy):
        return source
    if source is None:
        raise ProtectedModeError(
            "protected mode requires a policy (pass --policy or a Policy object)"
        )
    try:
        return load_policy(source)
    except Exception as exc:
        raise ProtectedModeError(f"protected policy could not be loaded: {exc}") from exc


class BrokerRuntime:
    """Run one broker in a background thread for the duration of a protected run."""

    def __init__(
        self,
        policy: Policy | str | Path | None,
        workspace: str | Path,
        *,
        socket_path: str | Path | None = None,
        timeout_s: float = DEFAULT_BROKER_TIMEOUT_S,
        executor: Any | None = None,
    ) -> None:
        self.policy = load_protected_policy(policy)
        self.workspace = Path(workspace).resolve()
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.timeout_s = float(timeout_s)
        if self.timeout_s <= 0:
            raise ProtectedModeError("broker timeout must be positive")
        self._requested_socket = Path(socket_path) if socket_path is not None else None
        self.socket_path: Path | None = None
        self.broker: Broker | None = None
        self._executor = executor
        self._temp_dir: Path | None = None
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ready = threading.Event()
        self._error: BaseException | None = None
        self._installed = False
        self._old_socket: Path | None = None
        self._old_token: str | None = None

    def start(self) -> BrokerRuntime:
        """Create the socket, start the broker thread, and point stubs at it."""

        if self._thread is not None:
            raise ProtectedModeError("broker runtime is already started")

        if self._requested_socket is None:
            self._temp_dir = Path(tempfile.mkdtemp(prefix="agentsentry-broker-"))
            self.socket_path = self._temp_dir / "broker.sock"
        else:
            self.socket_path = self._requested_socket
            self.socket_path.parent.mkdir(parents=True, exist_ok=True)

        config = BrokerConfig(
            socket_path=self.socket_path,
            policy=self.policy,
            workspace=self.workspace,
            timeout_s=self.timeout_s,
        )
        self.broker = Broker(config, executor=self._executor)
        self._thread = threading.Thread(
            target=self._serve,
            name="agentsentry-broker",
            daemon=True,
        )
        self._thread.start()

        if not self._ready.wait(max(5.0, self.timeout_s + 5.0)):
            self.stop()
            raise ProtectedModeError("broker did not become ready in time")
        if self._error is not None:
            error = self._error
            self._error = None
            self.stop()
            raise ProtectedModeError(f"broker failed to start: {error}") from error

        self._old_socket = stubs.SOCKET_PATH
        self._old_token = os.environ.get("AGENTSENTRY_BROKER_TOKEN")
        stubs.set_broker_socket(self.socket_path)
        os.environ["AGENTSENTRY_BROKER_TOKEN"] = self.broker.auth_token
        self._installed = True
        return self

    def _serve(self) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        try:
            asyncio.set_event_loop(loop)
            assert self.broker is not None
            loop.run_until_complete(self.broker.start())
            self._ready.set()
            loop.run_forever()
        except BaseException as exc:  # noqa: BLE001 - reported to the starter thread
            self._error = exc
            self._ready.set()
        finally:
            if self.broker is not None:
                try:
                    loop.run_until_complete(self.broker.stop())
                except BaseException:  # noqa: BLE001 - shutdown is best effort
                    pass
            loop.close()

    def stop(self) -> None:
        """Stop the broker thread and restore the stubs' previous socket/token."""

        if self._installed:
            if self._old_socket is not None:
                stubs.set_broker_socket(self._old_socket)
            if self._old_token is None:
                os.environ.pop("AGENTSENTRY_BROKER_TOKEN", None)
            else:
                os.environ["AGENTSENTRY_BROKER_TOKEN"] = self._old_token
            self._installed = False

        thread = self._thread
        if thread is not None:
            loop = self._loop
            if loop is not None and not loop.is_closed():
                try:
                    loop.call_soon_threadsafe(loop.stop)
                except RuntimeError:
                    pass
            thread.join(timeout=max(5.0, self.timeout_s + 5.0))
            if thread.is_alive():
                raise ProtectedModeError("broker thread did not stop cleanly")
            self._thread = None
            self._loop = None

        if self._temp_dir is not None:
            shutil.rmtree(self._temp_dir, ignore_errors=True)
            self._temp_dir = None

    @property
    def running(self) -> bool:
        """Return True while the broker thread is alive."""

        return self._thread is not None and self._thread.is_alive()

    def __enter__(self) -> BrokerRuntime:
        return self.start()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.stop()
