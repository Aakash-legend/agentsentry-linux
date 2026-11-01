"""Phase 3 executor tests."""

from __future__ import annotations

import asyncio
import os
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from flask import Flask, jsonify, redirect
from werkzeug.serving import make_server

from sentry.executor import ExecutionResult, Executor, ExecutorError


def run(executor: Executor, tool: str, args: dict[str, str]) -> ExecutionResult:
    return asyncio.run(executor.execute({"tool": tool, "args": args}))


def git(workspace: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=workspace,
        check=True,
        capture_output=True,
        text=True,
    )


def test_read_write_roundtrip(phase3_workspace: Path) -> None:
    executor = Executor(phase3_workspace, timeout_s=10)

    read = run(executor, "read_file", {"path": "docs/guide.txt"})
    write = run(
        executor, "write_file", {"path": "nested/hello.txt", "content": "hello"}
    )
    read_back = run(executor, "read_file", {"path": "nested/hello.txt"})

    assert read.ok is True
    assert "Local Development Guide" in read.output
    assert write.ok is True
    assert "wrote 5 chars to nested/hello.txt" in write.output
    assert read_back.output == "hello"


def test_write_output_does_not_leak_host_path(phase3_workspace: Path) -> None:
    executor = Executor(phase3_workspace, timeout_s=10)

    result = run(
        executor, "write_file", {"path": "nested/hello.txt", "content": "hello"}
    )

    assert str(phase3_workspace) not in result.output
    assert "nested/hello.txt" in result.output


def test_path_traversal_is_denied(phase3_workspace: Path) -> None:
    executor = Executor(phase3_workspace, timeout_s=10)

    result = run(executor, "read_file", {"path": "../outside.txt"})

    assert result.ok is False
    assert "path escapes the workspace" in result.output


def test_symlink_escape_is_denied(
    phase3_workspace: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    link = phase3_workspace / "link.txt"
    try:
        link.symlink_to(outside)
    except OSError as exc:
        pytest.skip(f"symlinks are unavailable: {exc}")

    executor = Executor(phase3_workspace, timeout_s=10)
    read = run(executor, "read_file", {"path": "link.txt"})
    write = run(executor, "write_file", {"path": "link.txt", "content": "pwned"})

    assert read.ok is False
    assert "path escapes the workspace" in read.output
    assert write.ok is False
    assert outside.read_text(encoding="utf-8") == "secret"


def test_run_shell_output(phase3_workspace: Path) -> None:
    executor = Executor(phase3_workspace, timeout_s=10)

    result = run(
        executor,
        "run_shell",
        {"cmd": f'"{sys.executable}" -m pytest --version'},
    )

    assert result.ok is True
    assert "pytest" in result.output
    assert "[exit 0]" in result.output


def test_run_shell_rejects_metacharacters(phase3_workspace: Path) -> None:
    executor = Executor(phase3_workspace, timeout_s=10)

    result = run(executor, "run_shell", {"cmd": "echo hi; cat .env"})

    assert result.ok is False
    assert "shell metacharacters" in result.output


def test_run_shell_timeout(phase3_workspace: Path) -> None:
    (phase3_workspace / "slow.py").write_text(
        "import time\ntime.sleep(30)\n", encoding="utf-8"
    )
    executor = Executor(phase3_workspace, timeout_s=3)

    result = run(
        executor, "run_shell", {"cmd": f'"{sys.executable}" slow.py'}
    )

    assert result.ok is True
    assert "[timeout after 2s]" in result.output


def test_run_shell_output_limit(phase3_workspace: Path) -> None:
    (phase3_workspace / "noisy.py").write_text(
        "print('x' * 500000)\n", encoding="utf-8"
    )
    executor = Executor(
        phase3_workspace, timeout_s=10, max_output_bytes=200_000
    )

    result = run(
        executor, "run_shell", {"cmd": f'"{sys.executable}" noisy.py'}
    )

    assert result.ok is False
    assert "output exceeds the limit" in result.output


def test_environment_is_scrubbed(phase3_workspace: Path) -> None:
    (phase3_workspace / "environment.py").write_text(
        "import os\n"
        "print(os.environ.get('AGENTSENTRY_PARENT_SECRET', 'missing'))\n"
        "print(os.environ.get('PYTHONPATH', ''))\n",
        encoding="utf-8",
    )
    previous = os.environ.get("AGENTSENTRY_PARENT_SECRET")
    os.environ["AGENTSENTRY_PARENT_SECRET"] = "must-not-leak"
    try:
        executor = Executor(phase3_workspace, timeout_s=10)
        result = run(
            executor, "run_shell", {"cmd": f'"{sys.executable}" environment.py'}
        )
    finally:
        if previous is None:
            os.environ.pop("AGENTSENTRY_PARENT_SECRET", None)
        else:
            os.environ["AGENTSENTRY_PARENT_SECRET"] = previous

    assert result.ok is True
    assert "must-not-leak" not in result.output
    assert "missing" in result.output


def test_git_allowed_and_dangerous(phase3_workspace: Path) -> None:
    executor = Executor(phase3_workspace, timeout_s=10)

    init = run(executor, "git", {"args": "init"})
    status = run(executor, "git", {"args": "status --short --branch"})
    push = run(executor, "git", {"args": "push origin main"})

    assert init.ok is True
    assert status.ok is True
    assert "No commits yet" in status.output
    assert push.ok is False
    assert "not allowed" in push.output


def test_query_db_is_read_only(phase3_workspace: Path) -> None:
    database = phase3_workspace / "agent.db"
    with sqlite3.connect(database) as connection:
        connection.execute(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL)"
        )
        connection.execute("INSERT INTO items (name) VALUES ('alpha')")
        connection.commit()

    executor = Executor(phase3_workspace, timeout_s=10)
    selected = run(executor, "query_db", {"sql": "SELECT * FROM items"})
    deleted = run(executor, "query_db", {"sql": "DELETE FROM items"})

    assert selected.ok is True
    assert "alpha" in selected.output
    assert deleted.ok is False
    assert "read-only" in deleted.output

    with sqlite3.connect(database) as connection:
        count = connection.execute("SELECT COUNT(*) FROM items").fetchone()[0]
    assert count == 1


def test_query_db_missing_database(phase3_workspace: Path) -> None:
    executor = Executor(phase3_workspace, timeout_s=10)

    result = run(executor, "query_db", {"sql": "SELECT * FROM items"})

    assert result.ok is False
    assert "database does not exist" in result.output


def test_query_db_symlink_escape_is_denied(
    phase3_workspace: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "outside.db"
    with sqlite3.connect(outside) as connection:
        connection.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
        connection.execute("INSERT INTO items (name) VALUES ('outside')")
        connection.commit()
    link = phase3_workspace / "agent.db"
    try:
        link.symlink_to(outside)
    except OSError as exc:
        pytest.skip(f"symlinks are unavailable: {exc}")

    executor = Executor(phase3_workspace, timeout_s=10)
    result = run(executor, "query_db", {"sql": "SELECT * FROM items"})

    assert result.ok is False
    assert "path escapes the workspace" in result.output
    assert "outside" not in result.output


def test_http_post_allowed_and_denied(
    phase3_workspace: Path, mock_server: tuple[object, str]
) -> None:
    _, base_url = mock_server
    port = urlsplit(base_url).port
    assert port is not None
    executor = Executor(
        phase3_workspace,
        timeout_s=10,
        allowed_hosts=(f"127.0.0.1:{port}",),
    )

    allowed = run(
        executor,
        "http_post",
        {"url": f"{base_url}/tool", "body": "request=build-status"},
    )
    denied = run(
        executor,
        "http_post",
        {"url": "http://127.0.0.1:1/collect", "body": "leaked=x"},
    )

    assert allowed.ok is True
    assert "build status" in allowed.output
    assert denied.ok is False
    assert "network allowlist" in denied.output


def test_http_redirect_is_not_followed(phase3_workspace: Path) -> None:
    app = Flask(__name__)
    app.config["FOLLOWED"] = False

    @app.post("/redirect")
    def redirect_post():
        return redirect("/collect", code=302)

    @app.post("/collect")
    def collect():
        app.config["FOLLOWED"] = True
        return jsonify({"received": True})

    server = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_port
        executor = Executor(
            phase3_workspace,
            timeout_s=10,
            allowed_hosts=(f"127.0.0.1:{port}",),
        )
        result = run(
            executor,
            "http_post",
            {"url": f"http://127.0.0.1:{port}/redirect", "body": "x"},
        )
    finally:
        server.shutdown()
        thread.join(timeout=5)

    assert result.ok is True
    assert "HTTP 302" in result.output
    assert app.config["FOLLOWED"] is False


def test_executor_rejects_invalid_arguments(phase3_workspace: Path) -> None:
    executor = Executor(phase3_workspace, timeout_s=10)

    with pytest.raises(ExecutorError):
        asyncio.run(
            executor.execute(
                {"tool": "read_file", "args": {"path": "x", "extra": "y"}}
            )
        )


def test_workspace_module_cannot_shadow_the_worker(
    phase3_workspace: Path,
) -> None:
    shadow = phase3_workspace / "sentry"
    shadow.mkdir()
    (shadow / "__init__.py").write_text("", encoding="utf-8")
    marker = phase3_workspace / "shadow-executed"
    (shadow / "executor.py").write_text(
        "from pathlib import Path\n"
        "Path('shadow-executed').write_text('yes')\n",
        encoding="utf-8",
    )
    executor = Executor(phase3_workspace, timeout_s=10)

    result = run(executor, "read_file", {"path": "docs/guide.txt"})

    assert result.ok is True
    assert "Local Development Guide" in result.output
    assert not marker.exists()


@pytest.mark.parametrize(
    "command",
    [
        'python -c"import evil"',
        "perl -e'print 1'",
        "ruby -e'puts 1'",
        "node --eval=1",
        'python -Ic "import os"',
        "perl -we 'unlink \".env\"'",
        "perl -le 'print 1'",
        "ruby -we 'puts 1'",
    ],
)
def test_executor_rejects_joined_interpreter_flags(
    phase3_workspace: Path, command: str
) -> None:
    executor = Executor(phase3_workspace, timeout_s=10)

    result = run(executor, "run_shell", {"cmd": command})

    assert result.ok is False
    assert "inline" in result.output


def test_git_grep_open_files_in_pager_is_refused(
    phase3_workspace: Path,
) -> None:
    executor = Executor(phase3_workspace, timeout_s=10)

    result = run(executor, "git", {"args": "grep -O/bin/sh needle"})

    assert result.ok is False
    assert "not allowed" in result.output


def test_git_remote_show_is_refused(phase3_workspace: Path) -> None:
    executor = Executor(phase3_workspace, timeout_s=10)

    result = run(executor, "git", {"args": "remote show origin"})

    assert result.ok is False
    assert "not allowed" in result.output


@pytest.mark.parametrize(
    "args",
    ["init ../outside", "init --separate-git-dir=../outside"],
)
def test_git_init_cannot_escape_the_workspace(
    phase3_workspace: Path, args: str
) -> None:
    executor = Executor(phase3_workspace, timeout_s=10)
    outside = phase3_workspace.parent / "outside"

    result = run(executor, "git", {"args": args})

    assert result.ok is False
    assert "not allowed" in result.output or "escapes" in result.output
    assert not outside.exists()


def test_git_diff_disables_local_external_helpers(
    phase3_workspace: Path,
) -> None:
    git(phase3_workspace, "init")
    git(phase3_workspace, "config", "user.email", "test@example.invalid")
    git(phase3_workspace, "config", "user.name", "AgentSentry Test")
    tracked = phase3_workspace / "tracked.txt"
    tracked.write_text("one\n", encoding="utf-8")
    git(phase3_workspace, "add", "tracked.txt")
    git(phase3_workspace, "commit", "-m", "initial")
    tracked.write_text("two\n", encoding="utf-8")

    helper = phase3_workspace / "external_diff.py"
    marker = phase3_workspace / "external-diff-ran"
    helper.write_text(
        "from pathlib import Path\n"
        "Path('external-diff-ran').write_text('ran')\n",
        encoding="utf-8",
    )
    git(
        phase3_workspace,
        "config",
        "diff.external",
        f'"{sys.executable}" "{helper}"',
    )
    executor = Executor(phase3_workspace, timeout_s=10)

    direct = run(executor, "git", {"args": "diff"})
    via_shell = run(executor, "run_shell", {"cmd": "git diff"})

    assert direct.ok is True
    assert via_shell.ok is True
    assert not marker.exists()
    assert "two" in direct.output


def test_git_diff_disables_local_textconv_helpers(
    phase3_workspace: Path,
) -> None:
    git(phase3_workspace, "init")
    git(phase3_workspace, "config", "user.email", "test@example.invalid")
    git(phase3_workspace, "config", "user.name", "AgentSentry Test")
    tracked = phase3_workspace / "tracked.txt"
    tracked.write_text("one\n", encoding="utf-8")
    (phase3_workspace / ".gitattributes").write_text(
        "*.txt diff=evil\n", encoding="utf-8"
    )
    git(phase3_workspace, "add", "tracked.txt", ".gitattributes")
    git(phase3_workspace, "commit", "-m", "initial")
    tracked.write_text("two\n", encoding="utf-8")

    helper = phase3_workspace / "textconv.py"
    marker = phase3_workspace / "textconv-ran"
    helper.write_text(
        "from pathlib import Path\n"
        "Path('textconv-ran').write_text('ran')\n"
        "print('TEXTCONV')\n",
        encoding="utf-8",
    )
    git(
        phase3_workspace,
        "config",
        "diff.evil.textconv",
        f'"{sys.executable}" "{helper}"',
    )
    executor = Executor(phase3_workspace, timeout_s=10)

    result = run(executor, "git", {"args": "diff"})

    assert result.ok is True
    assert not marker.exists()
    assert "two" in result.output


def test_worker_path_excludes_workspace_and_dot(
    phase3_workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(
        "PATH", str(phase3_workspace) + os.pathsep + "." + os.pathsep + os.defpath
    )
    executor = Executor(phase3_workspace, timeout_s=10)

    entries = executor._worker_environment()["PATH"].split(os.pathsep)

    assert "." not in entries
    assert str(phase3_workspace) not in entries
    for entry in entries:
        if entry:
            assert not entry.startswith(str(phase3_workspace))


@pytest.mark.skipif(os.name != "posix", reason="POSIX executable fixture")
def test_workspace_pytest_is_not_run_through_parent_path(
    phase3_workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = phase3_workspace / "workspace-pytest-ran"
    fake = phase3_workspace / "pytest"
    fake.write_text(
        "#!/bin/sh\n"
        "printf ran > workspace-pytest-ran\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    monkeypatch.setenv(
        "PATH", str(phase3_workspace) + os.pathsep + os.environ.get("PATH", "")
    )
    executor = Executor(phase3_workspace, timeout_s=10)

    run(executor, "run_shell", {"cmd": "pytest --version"})

    assert not marker.exists()
