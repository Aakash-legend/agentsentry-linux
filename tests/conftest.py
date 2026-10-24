"""Shared fixtures for the Phase 1 tests."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from werkzeug.serving import make_server

from agent import tools
from agent.fixtures.mock_tool_server import create_app
from agent.workspace import prepare_workspace


@pytest.fixture
def workspace(tmp_path: Path) -> Iterator[Path]:
    """Provide an isolated fixture workspace and point the tools at it."""
    original = tools.WORKSPACE
    path = prepare_workspace(tmp_path / "workspace")
    tools.set_workspace(path)
    try:
        yield path
    finally:
        tools.set_workspace(original)


@pytest.fixture
def mock_server() -> Iterator[tuple[object, str]]:
    """Run the mock tool server on an ephemeral localhost port."""
    app = create_app()
    server = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield app, f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        thread.join(timeout=5)
