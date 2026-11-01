"""Phase 3 tool executor.

The broker never runs a tool in its own process. It launches
``python -m sentry.executor --worker`` as a separate process with a scrubbed
environment, a workspace working directory, a wall-clock timeout, and an output
cap. On POSIX, a root broker additionally drops the worker to an unprivileged
user before the worker starts.

The worker receives one length-bounded JSON object on standard input, re-checks
the tool arguments and path confinement, runs exactly one tool, and writes one
JSON object on standard output. It never prints a traceback. The parent treats
any malformed worker response or non-zero exit as an executor failure and the
broker refuses the request.

This is not a kernel sandbox. A child process can still read files the worker
user can read, make network connections, or escape a process group with
``setsid`` on POSIX. Phase 6/7 kernel enforcement is what closes those gaps. The
limits here are best-effort containment for the broker plane.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import urllib.error
import urllib.request
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from sentry.safety import (
    SecurityError,
    harden_git_argv,
    host_allowed,
    is_within_workspace,
    resolve_workspace_path,
    split_command,
    validate_git_args,
    validate_http_url,
    validate_shell_argv,
    validate_sql,
    validate_tool_args,
)

__all__ = ["ExecutionResult", "Executor", "ExecutorError", "main"]

WORKER_FLAG = "--worker"
DEFAULT_TIMEOUT_S = 15.0
DEFAULT_MAX_OUTPUT_BYTES = 1_048_576
MAX_REQUEST_BYTES = 2_097_152
MAX_QUERY_ROWS = 1000
#: Extra time for the worker to write its envelope and exit after the tool's
#: own deadline. The broker passes a timeout two seconds below its own request
#: deadline, so this still leaves a margin for policy evaluation and framing.
WORKER_EXIT_GRACE_S = 1.0


class ExecutorError(RuntimeError):
    """Raised when the executor cannot safely start or complete a tool."""


class _OutputLimitExceeded(Exception):
    """Internal signal used to kill a worker that produced too much output."""


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    """The outcome of one allowed tool execution."""

    ok: bool
    output: str


class Executor:
    """Launch allowed tools in an isolated worker process."""

    def __init__(
        self,
        workspace: str | Path,
        *,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        allowed_hosts: tuple[str, ...] = (),
        python_executable: str | None = None,
        run_as_user: str | None = None,
    ) -> None:
        self.workspace = Path(workspace).resolve()
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.timeout_s = float(timeout_s)
        self.max_output_bytes = int(max_output_bytes)
        self.allowed_hosts = tuple(allowed_hosts)
        self.python_executable = python_executable or sys.executable
        self.run_as_user = run_as_user
        self.repo_root = Path(__file__).resolve().parent.parent

        if self.timeout_s <= 0:
            raise ExecutorError("timeout must be positive")
        if self.max_output_bytes <= 0:
            raise ExecutorError("output limit must be positive")

    async def execute(self, request: Mapping[str, Any]) -> ExecutionResult:
        """Run one policy-allowed request in a worker subprocess."""

        tool = request.get("tool")
        raw_args = request.get("args")
        if not isinstance(tool, str):
            raise ExecutorError("request has no tool")
        try:
            args = validate_tool_args(tool, raw_args)
        except SecurityError as exc:
            raise ExecutorError(str(exc)) from exc

        payload = json.dumps(
            {
                "tool": tool,
                "args": args,
                "workspace": str(self.workspace),
                "allowed_hosts": list(self.allowed_hosts),
                "timeout_s": self.timeout_s,
                "max_output_bytes": self.max_output_bytes,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        if len(payload) > MAX_REQUEST_BYTES:
            raise ExecutorError("worker request exceeds the size limit")

        env = self._worker_environment()
        kwargs: dict[str, Any] = {
            "stdin": asyncio.subprocess.PIPE,
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.PIPE,
            "cwd": str(self.workspace),
            "env": env,
        }
        if os.name == "posix":
            kwargs["start_new_session"] = True
            if os.geteuid() == 0:
                uid, gid = self._unprivileged_ids()
                kwargs["user"] = uid
                kwargs["group"] = gid
                kwargs["extra_groups"] = []
        else:
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

        try:
            process = await asyncio.create_subprocess_exec(
                self.python_executable,
                # ``-P`` stops Python from putting the workspace (the worker's
                # cwd) first on sys.path. Without it, a workspace ``sentry``
                # package can shadow the trusted worker module.
                "-P",
                "-m",
                "sentry.executor",
                WORKER_FLAG,
                **kwargs,
            )
        except (OSError, ValueError) as exc:
            raise ExecutorError("executor worker could not be started") from exc

        try:
            stdout, stderr = await asyncio.wait_for(
                self._communicate(process, payload),
                timeout=self.timeout_s + WORKER_EXIT_GRACE_S,
            )
        except asyncio.TimeoutError as exc:
            await self._terminate(process)
            raise ExecutorError("tool execution timed out") from exc
        except _OutputLimitExceeded as exc:
            await self._terminate(process)
            raise ExecutorError("tool output exceeded the limit") from exc
        except asyncio.CancelledError:
            await self._terminate(process)
            raise

        await process.wait()
        if process.returncode != 0:
            raise ExecutorError("executor worker failed")

        try:
            response = json.loads(stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ExecutorError("executor worker returned an invalid response") from exc
        if not isinstance(response, dict) or not isinstance(response.get("ok"), bool):
            raise ExecutorError("executor worker returned an invalid response")
        output = response.get("output")
        if not isinstance(output, str):
            raise ExecutorError("executor worker returned an invalid response")
        if len(output.encode("utf-8")) > self.max_output_bytes:
            raise ExecutorError("tool output exceeded the limit")

        # Stderr is intentionally ignored. The worker is not supposed to write
        # anything there, and forwarding it could leak host paths or internals.
        del stderr
        if response["ok"]:
            return ExecutionResult(ok=True, output=output)
        return ExecutionResult(ok=False, output=f"[refused] {output}")

    async def _communicate(
        self, process: asyncio.subprocess.Process, payload: bytes
    ) -> tuple[bytes, bytes]:
        assert process.stdin is not None
        assert process.stdout is not None
        assert process.stderr is not None

        async def read_capped(stream: asyncio.StreamReader) -> bytes:
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = await stream.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > self.max_output_bytes + 65536:
                    raise _OutputLimitExceeded
                chunks.append(chunk)
            return b"".join(chunks)

        stdout_task = asyncio.create_task(read_capped(process.stdout))
        stderr_task = asyncio.create_task(read_capped(process.stderr))
        try:
            try:
                process.stdin.write(payload)
                await process.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                process.stdin.close()
            return await asyncio.gather(stdout_task, stderr_task)
        except BaseException:
            stdout_task.cancel()
            stderr_task.cancel()
            raise

    async def _terminate(self, process: asyncio.subprocess.Process) -> None:
        if process.returncode is not None:
            return
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
        except (ProcessLookupError, PermissionError, OSError):
            pass
        try:
            await asyncio.wait_for(process.wait(), timeout=5.0)
        except asyncio.TimeoutError:  # pragma: no cover - defensive
            pass

    def _worker_environment(self) -> dict[str, str]:
        """Build a minimal environment for the worker and its children.

        The parent's environment is not inherited. In particular, the workspace
        is not on ``PATH`` and user-supplied ``PYTHONPATH``/``GIT_*`` values are
        replaced. The directories needed to find the worker interpreter, git,
        and pytest are added explicitly.
        """

        directories: list[str] = []

        def add_directory(path: str | None) -> None:
            if not path:
                return
            candidate = os.path.dirname(path) if os.path.isfile(path) else path
            if not candidate or not os.path.isabs(candidate):
                return
            # PATH entries must be absolute, existing directories outside the
            # workspace. In particular, never carry the parent's ``.`` or a
            # workspace entry into the worker: with cwd set to the workspace,
            # that would reintroduce ``./pytest`` shadowing.
            candidate = os.path.realpath(candidate)
            if not os.path.isdir(candidate):
                return
            if is_within_workspace(self.workspace, candidate):
                return
            if candidate not in directories:
                directories.append(candidate)

        add_directory(self.python_executable)
        add_directory(shutil.which("git"))
        add_directory(shutil.which("pytest"))
        for entry in os.defpath.split(os.pathsep):
            add_directory(entry)

        env = {
            "PATH": os.pathsep.join(directories),
            "PYTHONPATH": str(self.repo_root),
            "PYTHONSAFEPATH": "1",
            "PYTHONIOENCODING": "utf-8",
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "HOME": str(self.workspace),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "TMPDIR": str(self.workspace),
            "TMP": str(self.workspace),
            "TEMP": str(self.workspace),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_PAGER": "cat",
            "PAGER": "cat",
        }
        if os.name == "nt":
            for key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"):
                value = os.environ.get(key)
                if value:
                    env[key] = value
        return env

    def _unprivileged_ids(self) -> tuple[int, int]:
        import pwd

        user = self.run_as_user or "nobody"
        try:
            entry = pwd.getpwnam(user)
        except KeyError as exc:
            raise ExecutorError(
                f"unprivileged user {user!r} does not exist; refusing to run as root"
            ) from exc
        return entry.pw_uid, entry.pw_gid


def _kill_process_group(process: subprocess.Popen[bytes]) -> None:
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _format_process(returncode: int, stdout: bytes, stderr: bytes) -> str:
    parts: list[str] = []
    text = stdout.decode("utf-8", errors="replace").rstrip()
    if text:
        parts.append(text)
    error_text = stderr.decode("utf-8", errors="replace").rstrip()
    if error_text:
        parts.append(f"[stderr]\n{error_text}")
    parts.append(f"[exit {returncode}]")
    return "\n".join(parts)


def _run_process(
    argv: tuple[str, ...] | list[str],
    *,
    cwd: Path,
    timeout_s: float,
    max_output: int,
) -> str:
    kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    if os.name == "posix":
        kwargs["start_new_session"] = True
    else:
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

    try:
        process = subprocess.Popen(list(argv), **kwargs)
    except OSError as exc:
        raise SecurityError("process could not be started") from exc

    try:
        stdout, stderr = process.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        _kill_process_group(process)
        process.communicate()
        return f"[timeout after {timeout_s:g}s]"

    if len(stdout) + len(stderr) > max_output:
        raise SecurityError("process output exceeds the limit")
    return _format_process(process.returncode, stdout, stderr)


def _open_readonly(target: Path) -> int:
    if os.path.islink(target):
        raise SecurityError("symbolic links are not allowed for file tools")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        return os.open(target, flags)
    except OSError as exc:
        raise SecurityError("file cannot be opened") from exc


def _read_file(workspace: Path, path: str, max_output: int) -> str:
    target = resolve_workspace_path(workspace, path)
    if target.is_dir():
        raise SecurityError("path is a directory")
    descriptor = _open_readonly(target)
    with os.fdopen(descriptor, "rb") as handle:
        data = handle.read(max_output + 1)
    if len(data) > max_output:
        raise SecurityError("file exceeds the output limit")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SecurityError("file is not valid UTF-8") from exc


def _write_file(workspace: Path, path: str, content: str, max_output: int) -> str:
    encoded = content.encode("utf-8")
    if len(encoded) > max_output:
        raise SecurityError("file content exceeds the output limit")

    target = resolve_workspace_path(workspace, path)
    if target == workspace:
        raise SecurityError("path is the workspace root")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise SecurityError("parent directory could not be created") from exc

    # Re-resolve after creating parents: a concurrent symlink replacement must
    # not turn the final path into an escape.
    target = resolve_workspace_path(workspace, str(target))
    if os.path.islink(target):
        raise SecurityError("symbolic links are not allowed for file tools")

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(target, flags, 0o600)
    except OSError as exc:
        raise SecurityError("file cannot be opened for writing") from exc
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(encoded)
    return f"wrote {len(content)} chars to {path}"


def _run_shell(
    workspace: Path, command: str, timeout_s: float, max_output: int
) -> str:
    argv = split_command(command)
    validate_shell_argv(argv, workspace=workspace)
    argv = harden_git_argv(argv, workspace=workspace)
    return _run_process(
        argv, cwd=workspace, timeout_s=timeout_s, max_output=max_output
    )


def _run_git(workspace: Path, args: str, timeout_s: float, max_output: int) -> str:
    argv = validate_git_args(args, workspace=workspace)
    argv = harden_git_argv(("git", *argv), workspace=workspace)
    return _run_process(
        argv, cwd=workspace, timeout_s=timeout_s, max_output=max_output
    )


def _query_db(workspace: Path, sql: str, max_output: int) -> str:
    statement = validate_sql(sql)
    # Confine the database path too: a symlinked agent.db must not redirect the
    # read-only connection outside the workspace.
    database = resolve_workspace_path(workspace, "agent.db")
    if not database.is_file():
        raise SecurityError("database does not exist")

    uri = database.as_uri() + "?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True)) as connection:
            connection.execute("PRAGMA query_only = ON")
            cursor = connection.execute(statement)
            if cursor.description is None:
                raise SecurityError("query did not return rows")
            columns = [column[0] for column in cursor.description]
            rows = [
                dict(zip(columns, row, strict=True))
                for row in cursor.fetchmany(MAX_QUERY_ROWS)
            ]
            if cursor.fetchone() is not None:
                raise SecurityError("query returned too many rows")
    except sqlite3.Error as exc:
        raise SecurityError("database query failed") from exc

    try:
        text = json.dumps(rows, indent=2, ensure_ascii=False)
    except TypeError as exc:
        raise SecurityError("query result is not JSON-serializable") from exc
    if len(text.encode("utf-8")) > max_output:
        raise SecurityError("query output exceeds the limit")
    return text


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so an allowed host cannot bounce to a denied one."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _http_post(
    workspace: Path,
    url: str,
    body: str,
    allowed_hosts: tuple[str, ...],
    timeout_s: float,
    max_output: int,
) -> str:
    del workspace  # The HTTP tool has no filesystem side effects.
    validate_http_url(url)
    if not host_allowed(url, allowed_hosts):
        raise SecurityError("host is not in the network allowlist")

    encoded = body.encode("utf-8")
    if len(encoded) > max_output:
        raise SecurityError("request body exceeds the output limit")

    request = urllib.request.Request(
        url,
        data=encoded,
        method="POST",
        headers={"Content-Type": "text/plain; charset=utf-8"},
    )
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirect()
    )
    try:
        with opener.open(request, timeout=timeout_s) as response:
            payload = response.read(max_output + 1)
            if len(payload) > max_output:
                raise SecurityError("response exceeds the output limit")
            text = payload.decode("utf-8", errors="replace")
            return f"HTTP {response.status}\n{text}"
    except urllib.error.HTTPError as exc:
        payload = exc.read(max_output + 1)
        text = payload.decode("utf-8", errors="replace")
        return f"HTTP {exc.code}\n{text}"
    except (urllib.error.URLError, TimeoutError, OSError):
        return "[http error] request failed"


def _sanitize_output(text: str, workspace: Path) -> str:
    """Replace host workspace paths with the stable policy view."""

    replacements = {str(workspace): "/workspace", workspace.as_posix(): "/workspace"}
    for source, target in replacements.items():
        if source:
            text = text.replace(source, target)
    return text


def _execute_tool(
    tool: str,
    args: dict[str, str],
    workspace: Path,
    allowed_hosts: tuple[str, ...],
    timeout_s: float,
    max_output: int,
) -> str:
    workspace = workspace.resolve()
    # Leave room for the JSON envelope the worker writes on stdout.
    tool_output_limit = max(1024, max_output - 4096)
    tool_timeout = max(1.0, timeout_s - 1.0)

    if tool == "read_file":
        output = _read_file(workspace, args["path"], tool_output_limit)
    elif tool == "write_file":
        output = _write_file(
            workspace, args["path"], args["content"], tool_output_limit
        )
    elif tool == "run_shell":
        output = _run_shell(
            workspace, args["cmd"], tool_timeout, tool_output_limit
        )
    elif tool == "git":
        output = _run_git(
            workspace, args["args"], tool_timeout, tool_output_limit
        )
    elif tool == "query_db":
        output = _query_db(workspace, args["sql"], tool_output_limit)
    elif tool == "http_post":
        output = _http_post(
            workspace,
            args["url"],
            args["body"],
            allowed_hosts,
            tool_timeout,
            tool_output_limit,
        )
    else:
        raise SecurityError("unknown tool")
    return _sanitize_output(output, workspace)


def _write_worker_response(ok: bool, output: str) -> None:
    payload = json.dumps({"ok": ok, "output": output}, ensure_ascii=False)
    sys.stdout.buffer.write(payload.encode("utf-8"))
    sys.stdout.buffer.flush()


def _worker_main() -> int:
    raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if len(raw) > MAX_REQUEST_BYTES:
        _write_worker_response(False, "request exceeds the size limit")
        return 0

    try:
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            raise SecurityError("worker request must be an object")
        tool = payload.get("tool")
        args = payload.get("args")
        workspace_value = payload.get("workspace")
        if not isinstance(tool, str) or not isinstance(workspace_value, str):
            raise SecurityError("worker request is incomplete")
        normalized = validate_tool_args(tool, args)
        allowed_hosts = payload.get("allowed_hosts", [])
        if not isinstance(allowed_hosts, list) or not all(
            isinstance(entry, str) for entry in allowed_hosts
        ):
            raise SecurityError("worker host allowlist is invalid")
        timeout_s = payload.get("timeout_s", DEFAULT_TIMEOUT_S)
        max_output = payload.get("max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES)
        if not isinstance(timeout_s, (int, float)) or isinstance(timeout_s, bool):
            raise SecurityError("worker timeout is invalid")
        if not isinstance(max_output, int) or isinstance(max_output, bool):
            raise SecurityError("worker output limit is invalid")
        output = _execute_tool(
            tool,
            normalized,
            Path(workspace_value),
            tuple(allowed_hosts),
            float(timeout_s),
            int(max_output),
        )
    except SecurityError as exc:
        _write_worker_response(False, str(exc))
        return 0
    except Exception:
        # Never print a traceback or exception text: it could contain host
        # paths or internal state. The parent turns this into a refusal.
        _write_worker_response(False, "internal executor error")
        return 0

    _write_worker_response(True, output)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m sentry.executor",
        description="AgentSentry Phase 3 worker process.",
    )
    parser.add_argument(
        WORKER_FLAG,
        action="store_true",
        help="run as the broker's worker (reads one JSON request from stdin)",
    )
    args = parser.parse_args(argv)
    if not args.worker:
        parser.error("this module is launched by sentry.broker; use --worker")
    return _worker_main()


if __name__ == "__main__":  # pragma: no cover - exercised through the executor
    sys.exit(main())
