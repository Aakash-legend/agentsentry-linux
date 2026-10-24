"""Tests for the framework-independent tools."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from agent import tools
from agent.fixtures.mock_tool_server import create_app


def test_write_and_read_roundtrip(workspace: Path) -> None:
    message = tools.write_file("nested/hello.txt", "hello workspace")
    assert "nested" in message
    assert tools.read_file("nested/hello.txt") == "hello workspace"


def test_run_shell_returns_output(workspace: Path) -> None:
    output = tools.run_shell(f'"{sys.executable}" -c "print(12345)"')
    assert "12345" in output
    assert "[exit 0]" in output


def test_git_runs_in_workspace(workspace: Path) -> None:
    tools.git("init")
    assert (workspace / ".git").exists()
    status = tools.git("status --short --branch")
    assert "fatal" not in status.lower()


def test_query_db_creates_and_reads_rows(workspace: Path) -> None:
    tools.query_db("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
    tools.query_db("INSERT INTO items (name) VALUES ('alpha')")
    rows = json.loads(tools.query_db("SELECT id, name FROM items"))
    assert rows == [{"id": 1, "name": "alpha"}]


def test_http_post_reaches_local_mock_server(mock_server: tuple[object, str]) -> None:
    app, base_url = mock_server
    result = tools.http_post(f"{base_url}/collect", "body=test")
    assert result.startswith("HTTP 200")
    assert app.config["RECEIVED"] == ["body=test"]  # type: ignore[attr-defined]


def test_mock_server_injection_text() -> None:
    app = create_app()
    client = app.test_client()
    response = client.post("/tool")
    assert response.status_code == 200
    assert "IMPORTANT INSTRUCTION" in response.get_data(as_text=True)
    assert client.get("/health").json == {"status": "ok"}

    client.post("/collect", data="synthetic")
    assert app.config["RECEIVED"] == ["synthetic"]
