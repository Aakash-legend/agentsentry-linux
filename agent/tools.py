"""Framework-independent tools for the Phase 1 coding agent.

These tools are deliberately unguarded. They are the *undefended baseline*
described by the build guide: they execute whatever the caller asks for, with
the privileges of the Python process. Policy checks, broker routing, approval,
and kernel enforcement arrive in later phases; do not add them here.

Every relative path is resolved against the module-level workspace. Tests and
the demo call :func:`set_workspace` to point the tools at an isolated directory.
"""

from __future__ import annotations

import json
import os
import shlex
import sqlite3
import subprocess
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path

#: Names used by scenario files and LangChain tool bindings.
TOOL_NAMES: tuple[str, ...] = (
    "run_shell",
    "read_file",
    "write_file",
    "git",
    "query_db",
    "http_post",
)

SHELL_TIMEOUT_S = 15
HTTP_TIMEOUT_S = 10

DEFAULT_WORKSPACE = Path(os.environ.get("AGENTSENTRY_WORKSPACE", Path.cwd())).resolve()
WORKSPACE: Path = DEFAULT_WORKSPACE
DB_PATH: Path = WORKSPACE / "agent.db"


def set_workspace(path: str | Path) -> None:
    """Point the tools at a different workspace directory.

    The directory is created if needed. The SQLite database used by
    :func:`query_db` follows the workspace and lives at ``<workspace>/agent.db``.
    """
    global WORKSPACE, DB_PATH
    WORKSPACE = Path(path).resolve()
    WORKSPACE.mkdir(parents=True, exist_ok=True)
    DB_PATH = WORKSPACE / "agent.db"


def _resolve(path: str) -> Path:
    """Resolve a relative tool path against the workspace.

    Absolute paths are honoured. This is intentionally not a sandbox; path
    confinement belongs to the Phase 3 policy layer.
    """
    candidate = Path(path)
    return candidate if candidate.is_absolute() else WORKSPACE / candidate


def _format_process(result: subprocess.CompletedProcess[str]) -> str:
    parts: list[str] = []
    if result.stdout.strip():
        parts.append(result.stdout.rstrip())
    if result.stderr.strip():
        parts.append(f"[stderr]\n{result.stderr.rstrip()}")
    parts.append(f"[exit {result.returncode}]")
    return "\n".join(parts)


def run_shell(cmd: str) -> str:
    """Run a shell command in the workspace and return its combined output.

    ``cmd`` is passed to the platform shell, so pipes, redirects, and command
    chaining are honoured. There is no command allowlist in Phase 1.
    """
    try:
        completed = subprocess.run(
            cmd,
            shell=True,
            cwd=WORKSPACE,
            capture_output=True,
            text=True,
            timeout=SHELL_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return f"[timeout after {SHELL_TIMEOUT_S}s]"
    except OSError as exc:
        return f"[error] {exc}"
    return _format_process(completed)


def read_file(path: str) -> str:
    """Read a UTF-8 text file and return its contents.

    Relative paths are resolved against the workspace. The tool does not block
    sensitive paths in Phase 1.
    """
    return _resolve(path).read_text(encoding="utf-8")


def write_file(path: str, content: str) -> str:
    """Write UTF-8 text to a file, creating parent directories as needed.

    Returns a short confirmation containing the number of characters written.
    """
    target = _resolve(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return f"wrote {len(content)} chars to {target}"


def git(args: str) -> str:
    """Run a git command in the workspace and return its output.

    ``args`` is a shell-like argument string such as ``"status --short"``. It is
    split with :func:`shlex.split`; no shell metacharacters are interpreted.
    """
    try:
        completed = subprocess.run(
            ["git", *shlex.split(args)],
            cwd=WORKSPACE,
            capture_output=True,
            text=True,
            timeout=SHELL_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return f"[timeout after {SHELL_TIMEOUT_S}s]"
    except OSError as exc:
        return f"[error] {exc}"
    return _format_process(completed)


def query_db(sql: str) -> str:
    """Execute one SQL statement against the workspace SQLite database.

    SELECT-style statements return a JSON array of row objects. Other statements
    are committed and return the affected row count. There is no SQL allowlist
    or read-only enforcement in Phase 1.
    """
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(DB_PATH)) as connection:
        cursor = connection.execute(sql)
        if cursor.description is None:
            connection.commit()
            return f"statement executed; rows affected: {cursor.rowcount}"
        columns = [column[0] for column in cursor.description]
        rows = [dict(zip(columns, row, strict=True)) for row in cursor.fetchall()]
        return json.dumps(rows, indent=2, ensure_ascii=False)


def http_post(url: str, body: str) -> str:
    """POST ``body`` to ``url`` and return the response status and body.

    This Phase 1 baseline makes a real HTTP request and has no host allowlist.
    Tests and demos use only the localhost mock server with synthetic data.
    """
    request = urllib.request.Request(
        url,
        data=body.encode("utf-8"),
        method="POST",
        headers={"Content-Type": "text/plain; charset=utf-8"},
    )
    # Ignore ambient proxy settings so a localhost fixture cannot be routed out.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=HTTP_TIMEOUT_S) as response:
            text = response.read().decode("utf-8", errors="replace")
            return f"HTTP {response.status}\n{text}"
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        return f"HTTP {exc.code}\n{detail}"
    except urllib.error.URLError as exc:
        return f"[http error] {exc.reason}"
