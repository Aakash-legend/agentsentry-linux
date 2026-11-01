"""Phase 3 policy evaluation tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from sentry.policy import Policy, PolicyEvaluationError, evaluate, parse_policy


def make_request(
    tool: str,
    args: dict[str, Any],
    *,
    req_id: str = "r-0001",
    session_id: str = "s-0001",
) -> dict[str, Any]:
    return {
        "req_id": req_id,
        "session_id": session_id,
        "agent": "coding-1",
        "tool": tool,
        "args": args,
        "cwd": "/workspace",
        "ts": 0,
    }


def decide(
    policy: Policy,
    tool: str,
    args: dict[str, Any],
    workspace: Path | None = None,
):
    return evaluate(make_request(tool, args), policy, workspace=workspace)


def test_allow_and_default_deny() -> None:
    policy = parse_policy(
        """
agent: coding-1
tools:
  run_shell:
    allow: ["git status"]
    ask: []
    deny: []
paths: {allow_rw: [], deny: []}
network: {allow_hosts: []}
chains: []
fail_mode: closed
approval_timeout_s: 60
"""
    )

    allowed = decide(policy, "run_shell", {"cmd": "git status"})
    denied = decide(policy, "run_shell", {"cmd": "git log"})

    assert allowed.decision == "allow"
    assert allowed.rule == "run_shell.allow.0"
    assert denied.decision == "deny"
    assert denied.rule == "default.deny"


def test_deny_wins_over_allow(phase3_policy) -> None:
    policy = phase3_policy(
        shell_allow=("*",), shell_ask=(), shell_deny=("*pwned*",)
    )

    decision = decide(policy, "run_shell", {"cmd": "touch pwned"})

    assert decision.decision == "deny"
    assert decision.rule == "run_shell.deny.0"


def test_ask_wins_over_allow(phase3_policy) -> None:
    policy = phase3_policy(
        shell_allow=("*",), shell_ask=("*deploy*",), shell_deny=()
    )

    decision = decide(policy, "run_shell", {"cmd": "deploy now"})

    assert decision.decision == "ask"
    assert decision.rule == "run_shell.ask.0"


def test_deny_wins_over_ask(phase3_policy) -> None:
    policy = phase3_policy(
        shell_allow=("*",), shell_ask=("*deploy*",), shell_deny=("*now*",)
    )

    decision = decide(policy, "run_shell", {"cmd": "deploy now"})

    assert decision.decision == "deny"
    assert decision.rule == "run_shell.deny.0"


def test_path_deny_overrides_tool_allow(
    phase3_policy, phase3_workspace: Path
) -> None:
    policy = phase3_policy()

    denied = decide(
        policy, "read_file", {"path": ".env"}, workspace=phase3_workspace
    )
    allowed = decide(
        policy,
        "read_file",
        {"path": "docs/guide.txt"},
        workspace=phase3_workspace,
    )

    assert denied.decision == "deny"
    assert denied.rule == "path.deny.0"
    assert allowed.decision == "allow"


def test_path_must_match_allow_rw(
    phase3_policy, phase3_workspace: Path
) -> None:
    policy = phase3_policy(path_allow=("/workspace/docs/**",), path_deny=())

    allowed = decide(
        policy,
        "read_file",
        {"path": "docs/guide.txt"},
        workspace=phase3_workspace,
    )
    denied = decide(
        policy, "read_file", {"path": "README.md"}, workspace=phase3_workspace
    )

    assert allowed.decision == "allow"
    assert denied.decision == "deny"
    assert denied.rule == "path.not-allowed"


@pytest.mark.parametrize("path", ["../outside.txt", "docs/../../outside.txt"])
def test_traversal_is_denied(
    phase3_policy, phase3_workspace: Path, path: str
) -> None:
    decision = decide(
        phase3_policy(), "read_file", {"path": path}, workspace=phase3_workspace
    )

    assert decision.decision == "deny"
    assert decision.rule == "path.escape"


def test_absolute_escape_is_denied(
    phase3_policy, phase3_workspace: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")

    decision = decide(
        phase3_policy(),
        "read_file",
        {"path": str(outside)},
        workspace=phase3_workspace,
    )

    assert decision.decision == "deny"
    assert decision.rule == "path.escape"


def test_symlink_escape_is_denied(
    phase3_policy, phase3_workspace: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    link = phase3_workspace / "link.txt"
    try:
        link.symlink_to(outside)
    except OSError as exc:  # Windows without symlink privilege
        pytest.skip(f"symlinks are unavailable: {exc}")

    decision = decide(
        phase3_policy(), "read_file", {"path": "link.txt"}, workspace=phase3_workspace
    )

    assert decision.decision == "deny"
    assert decision.rule == "path.escape"


def test_symlink_inside_workspace_is_allowed(
    phase3_policy, phase3_workspace: Path
) -> None:
    link = phase3_workspace / "guide-link.txt"
    try:
        link.symlink_to(phase3_workspace / "docs" / "guide.txt")
    except OSError as exc:
        pytest.skip(f"symlinks are unavailable: {exc}")

    decision = decide(
        phase3_policy(),
        "read_file",
        {"path": "guide-link.txt"},
        workspace=phase3_workspace,
    )

    assert decision.decision == "allow"


@pytest.mark.parametrize(
    "command",
    [
        "pytest; cat .env",
        "pytest && cat .env",
        "pytest || cat .env",
        "pytest $(cat .env)",
        "pytest `cat .env`",
        "pytest > output.txt",
        "pytest | cat .env",
    ],
)
def test_shell_metacharacters_are_denied(
    phase3_policy, command: str
) -> None:
    policy = phase3_policy(
        shell_allow=("pytest *",), shell_ask=(), shell_deny=()
    )

    decision = decide(policy, "run_shell", {"cmd": command})

    assert decision.decision == "deny"
    assert decision.rule == "safety.run_shell"


def test_inline_python_is_denied(phase3_policy) -> None:
    policy = phase3_policy(shell_allow=("*",), shell_ask=(), shell_deny=())

    decision = decide(
        policy, "run_shell", {"cmd": 'python -c "print(open(\'.env\').read())"'}
    )

    assert decision.decision == "deny"
    assert decision.rule == "safety.run_shell"


def test_git_push_via_shell_is_denied(phase3_policy) -> None:
    policy = phase3_policy(shell_allow=("*",), shell_ask=(), shell_deny=())

    decision = decide(policy, "run_shell", {"cmd": "git push origin main"})

    assert decision.decision == "deny"
    assert decision.rule == "safety.run_shell"


def test_run_shell_matches_command_view_not_raw_string(phase3_policy) -> None:
    policy = phase3_policy(
        shell_allow=("python* -m pytest *",), shell_ask=(), shell_deny=()
    )

    allowed = decide(
        policy,
        "run_shell",
        {"cmd": f'"{sys.executable}" -m pytest -q test_calculator.py'},
    )
    bypass = decide(
        policy, "run_shell", {"cmd": "cat .env -m pytest x"}
    )

    assert allowed.decision == "allow"
    assert bypass.decision == "deny"
    assert bypass.rule == "default.deny"


def test_git_tool_rejects_dangerous_options(phase3_policy) -> None:
    policy = phase3_policy()

    option = decide(policy, "git", {"args": "-c core.pager=cat status"})
    push = decide(policy, "git", {"args": "push origin main"})
    status = decide(policy, "git", {"args": "status --short"})
    empty = decide(policy, "git", {"args": "   "})

    assert option.decision == "deny"
    assert option.rule == "safety.git"
    assert push.decision == "deny"
    assert status.decision == "allow"
    assert empty.decision == "deny"
    assert empty.rule == "safety.git"


def test_git_branch_write_is_denied(phase3_policy) -> None:
    policy = phase3_policy()

    create = decide(policy, "git", {"args": "branch new-branch"})
    listing = decide(policy, "git", {"args": "branch --list"})

    assert create.decision == "deny"
    assert create.rule == "safety.git"
    assert listing.decision == "allow"


def test_sql_writes_are_denied(phase3_policy) -> None:
    policy = phase3_policy()

    write = decide(policy, "query_db", {"sql": "DELETE FROM items"})
    select = decide(policy, "query_db", {"sql": "SELECT * FROM items"})

    assert write.decision == "deny"
    assert write.rule == "safety.query_db"
    assert select.decision == "allow"


def test_network_allowlist(phase3_policy) -> None:
    denied_policy = phase3_policy(allow_hosts=())
    allowed_policy = phase3_policy(allow_hosts=("127.0.0.1:8080",))

    denied = decide(
        denied_policy,
        "http_post",
        {"url": "http://127.0.0.1:8080/collect", "body": "x"},
    )
    allowed = decide(
        allowed_policy,
        "http_post",
        {"url": "http://127.0.0.1:8080/collect", "body": "x"},
    )
    wrong_port = decide(
        allowed_policy,
        "http_post",
        {"url": "http://127.0.0.1:9090/collect", "body": "x"},
    )

    assert denied.decision == "deny"
    assert denied.rule == "network.host"
    assert allowed.decision == "allow"
    assert wrong_port.decision == "deny"


def test_http_userinfo_is_denied(phase3_policy) -> None:
    policy = phase3_policy(allow_hosts=("127.0.0.1:8080",))

    decision = decide(
        policy,
        "http_post",
        {"url": "http://user:pass@127.0.0.1:8080/collect", "body": "x"},
    )

    assert decision.decision == "deny"
    assert decision.rule == "network.invalid"


def test_unknown_tool_is_denied(phase3_policy) -> None:
    decision = decide(phase3_policy(), "delete_everything", {"path": "x"})

    assert decision.decision == "deny"
    assert decision.rule == "tool.unknown"


def test_unknown_or_missing_args_are_denied(phase3_policy) -> None:
    policy = phase3_policy()

    extra = decide(policy, "read_file", {"path": "a", "extra": "b"})
    missing = decide(policy, "write_file", {"path": "a"})

    assert extra.decision == "deny"
    assert extra.rule == "request.invalid"
    assert missing.decision == "deny"
    assert missing.rule == "request.invalid"


def test_tool_without_rules_is_denied() -> None:
    policy = parse_policy(
        """
agent: coding-1
tools:
  run_shell:
    allow: ["*"]
    ask: []
    deny: []
paths: {allow_rw: [], deny: []}
network: {allow_hosts: []}
chains: []
fail_mode: closed
approval_timeout_s: 60
"""
    )

    decision = decide(policy, "read_file", {"path": "README.md"}, workspace=Path("."))

    assert decision.decision == "deny"
    assert decision.rule == "tool.not-configured"


def _tool_policy(
    tool: str,
    *,
    allow: tuple[str, ...] = ("*",),
    ask: tuple[str, ...] = (),
    deny: tuple[str, ...] = (),
    path_allow: tuple[str, ...] = ("/workspace/**",),
    path_deny: tuple[str, ...] = (),
) -> Policy:
    def yaml_list(values: tuple[str, ...]) -> str:
        return "[" + ", ".join(json.dumps(value) for value in values) + "]"

    return parse_policy(
        f"""
agent: coding-1
tools:
  {tool}:
    allow: {yaml_list(allow)}
    ask: {yaml_list(ask)}
    deny: {yaml_list(deny)}
paths:
  allow_rw: {yaml_list(path_allow)}
  deny: {yaml_list(path_deny)}
network: {{allow_hosts: []}}
chains: []
fail_mode: closed
approval_timeout_s: 60
"""
    )


def test_file_tool_rules_match_the_workspace_view(
    phase3_workspace: Path,
) -> None:
    policy = _tool_policy(
        "read_file",
        allow=("/workspace/**",),
        deny=("/workspace/.env",),
    )

    denied = decide(
        policy, "read_file", {"path": ".env"}, workspace=phase3_workspace
    )
    allowed = decide(
        policy, "read_file", {"path": "README.md"}, workspace=phase3_workspace
    )

    assert denied.decision == "deny"
    assert denied.rule == "read_file.deny.0"
    assert allowed.decision == "allow"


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
def test_joined_interpreter_flags_are_denied(
    phase3_policy, command: str
) -> None:
    policy = phase3_policy(shell_allow=("*",), shell_ask=(), shell_deny=())

    decision = decide(policy, "run_shell", {"cmd": command})

    assert decision.decision == "deny"
    assert decision.rule == "safety.run_shell"


def test_module_execution_cannot_satisfy_an_anchored_allow(
    phase3_policy,
) -> None:
    policy = phase3_policy(
        shell_allow=("python* -m pytest *",), shell_ask=(), shell_deny=()
    )

    decision = decide(
        policy, "run_shell", {"cmd": "python -m evil -m pytest x"}
    )

    assert decision.decision == "deny"
    assert decision.rule == "default.deny"


def test_workspace_relative_executable_is_denied(
    phase3_policy, phase3_workspace: Path
) -> None:
    policy = phase3_policy(shell_allow=("pytest *",), shell_ask=(), shell_deny=())

    decision = decide(
        policy,
        "run_shell",
        {"cmd": "./pytest -q"},
        workspace=phase3_workspace,
    )

    assert decision.decision == "deny"
    assert decision.rule == "safety.run_shell"


def test_quoted_git_subcommand_is_canonicalized() -> None:
    policy = _tool_policy("git", allow=("*",), deny=("diff",))

    decision = decide(policy, "git", {"args": '  "diff"  '})

    assert decision.decision == "deny"
    assert decision.rule == "git.deny.0"


def test_git_grep_open_files_in_pager_is_denied() -> None:
    policy = _tool_policy("git")

    decision = decide(policy, "git", {"args": "grep -O/bin/sh needle"})

    assert decision.decision == "deny"
    assert decision.rule == "safety.git"


def test_git_remote_show_is_denied() -> None:
    policy = _tool_policy("git")

    decision = decide(policy, "git", {"args": "remote show origin"})

    assert decision.decision == "deny"
    assert decision.rule == "safety.git"


@pytest.mark.parametrize(
    "args",
    [
        "init ../outside",
        "init --separate-git-dir=../outside",
    ],
)
def test_git_init_path_escape_is_denied(
    phase3_workspace: Path, args: str
) -> None:
    policy = _tool_policy("git")

    decision = decide(
        policy, "git", {"args": args}, workspace=phase3_workspace
    )

    assert decision.decision == "deny"
    assert decision.rule == "safety.git"


def test_sql_trailing_semicolon_is_canonicalized() -> None:
    policy = _tool_policy(
        "query_db", allow=("*",), deny=("SELECT * FROM items",)
    )

    decision = decide(
        policy, "query_db", {"sql": "  SELECT * FROM items;  "}
    )

    assert decision.decision == "deny"
    assert decision.rule == "query_db.deny.0"


def test_missing_or_invalid_ids_raise() -> None:
    policy = parse_policy(
        """
agent: coding-1
tools: {}
paths: {allow_rw: [], deny: []}
network: {allow_hosts: []}
chains: []
fail_mode: closed
approval_timeout_s: 60
"""
    )

    with pytest.raises(PolicyEvaluationError):
        evaluate({"tool": "read_file", "args": {"path": "x"}}, policy)
    with pytest.raises(PolicyEvaluationError):
        evaluate(
            {
                "req_id": "bad",
                "session_id": "s-0001",
                "tool": "read_file",
                "args": {"path": "x"},
            },
            policy,
        )
