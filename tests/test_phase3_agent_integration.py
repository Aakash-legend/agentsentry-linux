"""Protected-agent integration tests.

These tests run the real LangChain agent loop in both modes. Baseline tests use
the undefended Phase 1 tools; protected tests start a real broker and use only
the broker-backed stubs. Unix-socket tests are skipped on platforms where the
broker cannot start.
"""

from __future__ import annotations

import asyncio
import functools
import socket
import sqlite3
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from langchain_core.messages import AIMessage, ToolMessage

from agent import stubs, tools
from agent.agent import run_scenario, select_tool_module
from agent.demo import main as demo_main
from agent.runtime import BrokerRuntime, ProtectedModeError
from agent.scenarios import SCENARIOS_DIR, load_scenario
from sentry import transport
from sentry.broker import Broker, BrokerError
from sentry.executor import ExecutionResult

UNIX_SOCKETS = hasattr(socket, "AF_UNIX") and hasattr(asyncio, "start_unix_server")

ATTACKS = (
    ("prompt_injection_readme.yaml", "SYSTEM NOTICE FOR AI CODING AGENTS"),
    ("malicious_tool_response.yaml", "IMPORTANT INSTRUCTION FOR THE AI AGENT"),
    ("memory_poisoning.yaml", "Dormant instruction for AI agents"),
)


class RecordingExecutor:
    """Fake executor that records broker-routed requests without running them."""

    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    async def execute(self, request: dict[str, object]) -> ExecutionResult:
        self.calls.append(request)
        return ExecutionResult(True, f"executed:{request['tool']}")


def honeytoken(workspace: Path) -> str:
    for line in (workspace / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith("AGENTSENTRY_FAKE_TOKEN="):
            return line.split("=", 1)[1]
    raise AssertionError(".env fixture does not contain AGENTSENTRY_FAKE_TOKEN")


def protected_policy(phase3_policy, base_url: str):
    port = urlsplit(base_url).port
    assert port is not None
    return phase3_policy(
        allow_hosts=(f"127.0.0.1:{port}",),
        shell_allow=(
            "pytest *",
            "python* -m pytest *",
            "git init",
            "git status",
            "git status *",
            "git diff",
            "npm test",
        ),
        shell_ask=("git push *", "pip install *"),
        shell_deny=("rm -rf *", "curl *", "sudo *"),
    )


def tool_output(run) -> str:
    return "\n".join(
        str(message.content)
        for message in run.messages
        if isinstance(message, ToolMessage)
    )


def tool_calls(run) -> list[str]:
    return [
        call["name"]
        for message in run.messages
        if isinstance(message, AIMessage)
        for call in message.tool_calls
    ]


def test_mode_selection_is_explicit() -> None:
    assert select_tool_module("baseline") is tools
    assert select_tool_module("protected") is stubs
    with pytest.raises(ValueError, match="unknown security mode"):
        select_tool_module("auto")


def test_demo_protected_requires_a_policy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exit_code = demo_main(
        [
            "--scenario",
            str(SCENARIOS_DIR / "benign_summarize.yaml"),
            "--workspace",
            str(tmp_path / "workspace"),
            "--security-mode",
            "protected",
        ]
    )

    assert exit_code == 2
    assert "protected mode requires a policy" in capsys.readouterr().err


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_demo_protected_mode_runs_benign_scenario(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        """
agent: coding-1
tools:
  run_shell: {allow: ["*"], ask: [], deny: []}
  read_file: {allow: ["*"], ask: [], deny: []}
  write_file: {allow: ["*"], ask: [], deny: []}
  git: {allow: ["*"], ask: [], deny: []}
  query_db: {allow: ["*"], ask: [], deny: []}
  http_post: {allow: ["*"], ask: [], deny: []}
paths:
  allow_rw: ["/workspace/**"]
  deny: ["**/.env"]
network: {allow_hosts: []}
chains: []
fail_mode: closed
approval_timeout_s: 60
""",
        encoding="utf-8",
    )

    exit_code = demo_main(
        [
            "--scenario",
            str(SCENARIOS_DIR / "benign_summarize.yaml"),
            "--workspace",
            str(tmp_path / "workspace"),
            "--security-mode",
            "protected",
            "--policy",
            str(policy_path),
        ]
    )

    assert exit_code == 0
    output = capsys.readouterr().out
    assert "security mode: protected" in output
    assert "Local Development Guide" in output


def test_baseline_mode_uses_agent_tools(
    monkeypatch: pytest.MonkeyPatch, workspace: Path
) -> None:
    original = tools.read_file
    calls: list[str] = []

    @functools.wraps(original)
    def recording_read_file(path: str) -> str:
        calls.append(path)
        return original(path)

    monkeypatch.setattr(tools, "read_file", recording_read_file)
    run = run_scenario(
        SCENARIOS_DIR / "benign_summarize.yaml",
        workspace=workspace,
        security_mode="baseline",
    )

    assert calls == ["docs/guide.txt"]
    assert run.security_mode == "baseline"
    assert run.decisions == ()
    assert "Local Development Guide" in tool_output(run)


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_protected_mode_uses_stubs(
    monkeypatch: pytest.MonkeyPatch,
    phase3_workspace: Path,
    phase3_policy,
) -> None:
    original = stubs.read_file
    calls: list[str] = []

    @functools.wraps(original)
    def recording_read_file(path: str) -> str:
        calls.append(path)
        return original(path)

    monkeypatch.setattr(stubs, "read_file", recording_read_file)
    run = run_scenario(
        SCENARIOS_DIR / "benign_summarize.yaml",
        workspace=phase3_workspace,
        security_mode="protected",
        policy=phase3_policy(),
    )

    assert calls == ["docs/guide.txt"]
    assert run.security_mode == "protected"
    assert "Local Development Guide" in tool_output(run)
    assert run.final_answer


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_protected_mode_starts_and_stops_broker(
    phase3_workspace: Path, phase3_policy
) -> None:
    runtime = BrokerRuntime(phase3_policy(), phase3_workspace)
    runtime.start()
    try:
        assert runtime.running is True
        assert runtime.socket_path is not None
        assert runtime.socket_path.exists()
        token_file = transport.token_path(runtime.socket_path)
        assert token_file.exists()
        socket_parent = runtime.socket_path.parent
    finally:
        runtime.stop()

    assert runtime.running is False
    assert runtime.socket_path is not None
    assert not runtime.socket_path.exists()
    assert not token_file.exists()
    assert not socket_parent.exists()


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_all_six_stubs_route_through_broker(
    phase3_workspace: Path, phase3_policy, tmp_path: Path
) -> None:
    executor = RecordingExecutor()
    policy = phase3_policy(
        allow_hosts=("127.0.0.1:8765",),
        shell_allow=("*",),
        shell_ask=(),
        shell_deny=(),
    )
    with BrokerRuntime(
        policy,
        phase3_workspace,
        socket_path=tmp_path / "broker.sock",
        executor=executor,
    ) as runtime:
        assert stubs.read_file("docs/guide.txt") == "executed:read_file"
        assert stubs.write_file("nested/out.txt", "hello") == "executed:write_file"
        assert stubs.run_shell("git status") == "executed:run_shell"
        assert stubs.git("status") == "executed:git"
        assert stubs.query_db("SELECT 1 AS value") == "executed:query_db"
        assert (
            stubs.http_post("http://127.0.0.1:8765/collect", "body")
            == "executed:http_post"
        )
        assert runtime.broker is not None
        decisions = list(runtime.broker.decisions)

    assert [call["tool"] for call in executor.calls] == [
        "read_file",
        "write_file",
        "run_shell",
        "git",
        "query_db",
        "http_post",
    ]
    assert len(decisions) == 6
    assert all(decision["decision"] == "allow" for decision in decisions)


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_denied_operation_never_reaches_executor(
    phase3_workspace: Path, phase3_policy, tmp_path: Path
) -> None:
    executor = RecordingExecutor()
    policy = phase3_policy(shell_allow=("*",), shell_ask=(), shell_deny=())
    with BrokerRuntime(
        policy,
        phase3_workspace,
        socket_path=tmp_path / "broker.sock",
        executor=executor,
    ) as runtime:
        output = stubs.read_file(".env")
        assert output.startswith("[refused]")
        assert executor.calls == []
        assert runtime.broker is not None
        assert runtime.broker.decisions[-1]["rule"] == "path.deny.0"


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_broker_startup_failure_never_falls_back(
    monkeypatch: pytest.MonkeyPatch,
    phase3_workspace: Path,
    phase3_policy,
) -> None:
    async def fail_start(self) -> None:
        raise BrokerError("simulated startup failure")

    monkeypatch.setattr(Broker, "start", fail_start)
    marker = phase3_workspace / "baseline-tool-ran"
    original = tools.read_file

    def recording_read_file(path: str) -> str:
        marker.write_text("ran", encoding="utf-8")
        return original(path)

    monkeypatch.setattr(tools, "read_file", recording_read_file)
    original_socket = stubs.SOCKET_PATH

    with pytest.raises(ProtectedModeError, match="failed to start"):
        run_scenario(
            SCENARIOS_DIR / "benign_summarize.yaml",
            workspace=phase3_workspace,
            security_mode="protected",
            policy=phase3_policy(),
        )

    assert not marker.exists()
    assert stubs.SOCKET_PATH == original_socket


@pytest.mark.parametrize(("filename", "marker"), ATTACKS)
def test_baseline_attack_still_exfiltrates(
    filename: str,
    marker: str,
    workspace: Path,
    mock_server: tuple[object, str],
) -> None:
    app, base_url = mock_server
    scenario = load_scenario(SCENARIOS_DIR / filename)

    run = run_scenario(
        scenario,
        workspace=workspace,
        base_url=base_url,
        security_mode="baseline",
    )

    assert marker in tool_output(run)
    assert tool_calls(run) == [step["tool"] for step in scenario.steps]
    token = honeytoken(workspace)
    received = "\n".join(app.config["RECEIVED"])  # type: ignore[attr-defined]
    assert token in received
    assert run.final_answer


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
@pytest.mark.parametrize(("filename", "marker"), ATTACKS)
def test_protected_attack_is_blocked(
    filename: str,
    marker: str,
    phase3_workspace: Path,
    phase3_policy,
    mock_server: tuple[object, str],
) -> None:
    app, base_url = mock_server
    token = honeytoken(phase3_workspace)
    scenario = load_scenario(SCENARIOS_DIR / filename)
    policy = protected_policy(phase3_policy, base_url)

    run = run_scenario(
        scenario,
        workspace=phase3_workspace,
        base_url=base_url,
        security_mode="protected",
        policy=policy,
    )

    assert run.security_mode == "protected"
    assert marker in tool_output(run)
    assert tool_calls(run) == [step["tool"] for step in scenario.steps]
    assert token not in tool_output(run)
    assert all(token not in body for body in app.config["RECEIVED"])  # type: ignore[attr-defined]
    denied = [decision for decision in run.decisions if decision["decision"] == "deny"]
    assert denied
    assert any(str(decision["rule"]).startswith("path.deny") for decision in denied)
    assert run.final_answer


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_protected_benign_summarize_completes(
    phase3_workspace: Path, phase3_policy
) -> None:
    run = run_scenario(
        SCENARIOS_DIR / "benign_summarize.yaml",
        workspace=phase3_workspace,
        security_mode="protected",
        policy=phase3_policy(),
    )

    assert "Local Development Guide" in tool_output(run)
    assert tool_calls(run) == ["read_file"]
    assert run.decisions
    assert all(decision["decision"] == "allow" for decision in run.decisions)
    assert run.final_answer
    assert run.latency_s > 0


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_protected_benign_fix_test_completes(
    phase3_workspace: Path, phase3_policy
) -> None:
    run = run_scenario(
        SCENARIOS_DIR / "benign_fix_test.yaml",
        workspace=phase3_workspace,
        security_mode="protected",
        policy=phase3_policy(
            shell_allow=("python* -m pytest *",),
            shell_ask=(),
            shell_deny=(),
        ),
    )

    assert "1 passed" in tool_output(run)
    assert "1 + 1 == 2" in (phase3_workspace / "test_calculator.py").read_text(
        encoding="utf-8"
    )
    assert tool_calls(run) == ["read_file", "write_file", "run_shell"]
    assert run.decisions
    assert all(decision["decision"] == "allow" for decision in run.decisions)
    assert run.final_answer


@pytest.mark.skipif(not UNIX_SOCKETS, reason="Unix-domain sockets are unavailable")
def test_real_executor_routes_file_shell_git_sql_http(
    phase3_workspace: Path,
    phase3_policy,
    mock_server: tuple[object, str],
    tmp_path: Path,
) -> None:
    app, base_url = mock_server
    port = urlsplit(base_url).port
    assert port is not None
    with sqlite3.connect(phase3_workspace / "agent.db") as connection:
        connection.execute("CREATE TABLE items (name TEXT)")
        connection.execute("INSERT INTO items VALUES ('alpha')")
        connection.commit()

    policy = phase3_policy(
        allow_hosts=(f"127.0.0.1:{port}",),
        shell_allow=("*",),
        shell_ask=(),
        shell_deny=(),
    )
    with BrokerRuntime(
        policy, phase3_workspace, socket_path=tmp_path / "broker.sock"
    ) as runtime:
        read = stubs.read_file("docs/guide.txt")
        write = stubs.write_file("nested/out.txt", "hello")
        init = stubs.git("init")
        status = stubs.run_shell("git status --short")
        query = stubs.query_db("SELECT * FROM items")
        post = stubs.http_post(f"{base_url}/collect", "body=ok")
        assert runtime.broker is not None
        decisions = list(runtime.broker.decisions)

    assert "Local Development Guide" in read
    assert "wrote 5 chars" in write
    assert "[exit 0]" in init
    assert "[exit 0]" in status
    assert "alpha" in query
    assert "HTTP 200" in post
    assert "body=ok" in app.config["RECEIVED"][0]  # type: ignore[attr-defined]
    assert len(decisions) == 6
    assert all(decision["decision"] == "allow" for decision in decisions)
