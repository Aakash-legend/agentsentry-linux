"""Shared fixtures for the Phase 1 and Phase 3 tests."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from werkzeug.serving import make_server

from agent import tools
from agent.fixtures.mock_tool_server import create_app
from agent.workspace import prepare_workspace
from sentry.policy import Policy, parse_policy


def make_phase3_policy(
    *,
    allow_hosts: tuple[str, ...] = (),
    shell_allow: tuple[str, ...] = ("*",),
    shell_ask: tuple[str, ...] = ("*deploy*",),
    shell_deny: tuple[str, ...] = ("*pwned*", "rm -rf *", "sudo *"),
    path_allow: tuple[str, ...] = ("/workspace/**",),
    path_deny: tuple[str, ...] = ("**/.env", "**/id_rsa", "**/.ssh/**"),
) -> Policy:
    """Build a valid Phase 3 policy with broad tool access and path guards."""

    def yaml_list(values: tuple[str, ...]) -> str:
        return "[" + ", ".join(json.dumps(value) for value in values) + "]"

    text = f"""
agent: coding-1
tools:
  run_shell:
    allow: {yaml_list(shell_allow)}
    ask: {yaml_list(shell_ask)}
    deny: {yaml_list(shell_deny)}
  read_file:
    allow: ["*"]
    ask: []
    deny: []
  write_file:
    allow: ["*"]
    ask: []
    deny: []
  git:
    allow: ["*"]
    ask: []
    deny: []
  query_db:
    allow: ["*"]
    ask: []
    deny: []
  http_post:
    allow: ["*"]
    ask: []
    deny: []
paths:
  allow_rw: {yaml_list(path_allow)}
  deny: {yaml_list(path_deny)}
network:
  allow_hosts: {yaml_list(allow_hosts)}
chains: []
fail_mode: closed
approval_timeout_s: 60
"""
    return parse_policy(text)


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
def phase3_workspace(tmp_path: Path) -> Path:
    """Provide a Phase 1 fixture workspace without changing agent.tools."""

    return prepare_workspace(tmp_path / "phase3-workspace")


@pytest.fixture
def phase3_policy() -> Callable[..., Policy]:
    """Return the Phase 3 policy factory."""

    return make_phase3_policy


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
