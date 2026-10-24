"""Strict policy loader and CLI tests.

The valid fixtures are real policy files. Every invalid fixture is a separate
policy file with one deliberate defect, so the CLI and loader are exercised on
the same inputs a policy author would use.
"""

from __future__ import annotations

import fnmatch
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from sentry.policy import (
    Policy,
    PolicyValidationError,
    load_policy,
    parse_policy,
    validate_policy,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_DIR = Path(__file__).resolve().parent / "fixtures" / "policies"
VALID_CASES = [
    "valid_build_guide.yaml",
    "valid_restricted.yaml",
    "valid_tool_carveout.yaml",
    "valid_partial_tool_overlap.yaml",
    "valid_no_overlap.yaml",
]
INVALID_CASES = [
    ("invalid_unknown_top_level.yaml", "enforcement"),
    ("invalid_unknown_tool_field.yaml", "denny"),
    ("invalid_unknown_tool_name.yaml", "shell"),
    ("invalid_unknown_path_field.yaml", "allow_ro"),
    ("invalid_unknown_chain_field.yaml", "count"),
    ("invalid_unknown_network_field.yaml", "allow_ports"),
    ("invalid_bad_glob_unclosed.yaml", "unclosed '['"),
    ("invalid_ambiguous_overlap.yaml", "ambiguous"),
    ("invalid_duplicate_pattern.yaml", "duplicate pattern"),
    ("invalid_equivalent_tool_pattern.yaml", "same match set"),
    ("invalid_identical_path_pattern.yaml", "same match set"),
    ("invalid_equivalent_path_pattern.yaml", "same match set"),
    ("invalid_chain_action.yaml", "is not one of"),
    ("invalid_duplicate_chain_name.yaml", "duplicate chain name"),
    ("invalid_bad_host.yaml", "bare hostname"),
    ("invalid_fail_mode.yaml", "open"),
    ("invalid_timeout_zero.yaml", "minimum"),
    ("invalid_relative_path.yaml", "path pattern must be absolute"),
    ("invalid_duplicate_yaml_key.yaml", "duplicate key 'agent'"),
    ("invalid_empty_chain_seq.yaml", "non-empty"),
    ("invalid_wrong_tools_type.yaml", "is not of type 'object'"),
    ("invalid_duplicate_host.yaml", "duplicate host"),
    ("invalid_missing_fail_mode.yaml", "missing required key"),
    ("invalid_bad_chain_symbol.yaml", "does not match"),
    ("invalid_boolean_timeout.yaml", "is not of type 'integer'"),
]


def _tool_decision(policy: Policy, tool: str, command: str) -> str:
    """Apply the documented precedence for a Phase 3 expectation.

    This is a test helper, not production policy evaluation. It exists so the
    overlap tests assert effective behavior instead of only asserting that a
    policy loaded.
    """

    rules = policy.tools.get(tool)
    if rules is None:
        return "deny"
    for patterns, decision in (
        (rules.deny, "deny"),
        (rules.ask, "ask"),
        (rules.allow, "allow"),
    ):
        if any(fnmatch.fnmatchcase(command, pattern) for pattern in patterns):
            return decision
    return "deny"


def _path_decision(policy: Policy, path: str) -> str:
    """Apply the documented path precedence for a Phase 3 expectation."""

    if any(fnmatch.fnmatchcase(path, pattern) for pattern in policy.paths.deny):
        return "deny"
    if any(fnmatch.fnmatchcase(path, pattern) for pattern in policy.paths.allow_rw):
        return "allow"
    return "deny"


@pytest.mark.parametrize("filename", VALID_CASES)
def test_valid_policy_fixtures_load(filename: str) -> None:
    policy = load_policy(POLICY_DIR / filename)

    assert policy.source == POLICY_DIR / filename
    assert policy.fail_mode == "closed"
    assert policy.approval_timeout_s >= 1
    assert policy.tools


def test_build_guide_example_is_preserved() -> None:
    policy = load_policy(POLICY_DIR / "valid_build_guide.yaml")

    assert policy.agent == "coding-1"
    assert policy.tools["run_shell"].allow == (
        "pytest *",
        "git status",
        "git diff",
        "npm test",
    )
    assert policy.tools["run_shell"].ask == ("git push *", "pip install *")
    assert policy.tools["run_shell"].deny == ("rm -rf *", "curl *", "sudo *")
    assert policy.paths.allow_rw == ("/workspace/**",)
    assert policy.paths.deny == ("**/.env", "~/.ssh/**", "/etc/**")
    assert policy.network.allow_hosts == ()
    assert len(policy.chains) == 1
    chain = policy.chains[0]
    assert chain.name == "credential-then-egress"
    assert chain.seq == ("read:secret_path", "connect:any")
    assert chain.within_s == 120
    assert chain.action == "deny"
    assert policy.fail_mode == "closed"
    assert policy.approval_timeout_s == 60
    # A tool with no rule is not silently allowlisted; Phase 3 applies default deny.
    assert "http_post" not in policy.tools


def test_hosts_are_normalized_and_ports_preserved() -> None:
    policy = load_policy(POLICY_DIR / "valid_restricted.yaml")

    assert policy.network.allow_hosts == ("api.example.com", "127.0.0.1:8443")


def test_documented_policy_example_is_the_validated_fixture() -> None:
    text = (REPO_ROOT / "docs" / "policy.md").read_text(encoding="utf-8")
    blocks = re.findall(r"```yaml\n(.*?)\n```", text, flags=re.DOTALL)
    assert len(blocks) == 1, "docs/policy.md should contain exactly one YAML example"

    documented = parse_policy(blocks[0], source="docs/policy.md")
    fixture = load_policy(POLICY_DIR / "valid_build_guide.yaml")

    assert documented.agent == fixture.agent
    assert documented.tools == fixture.tools
    assert documented.paths == fixture.paths
    assert documented.network == fixture.network
    assert documented.chains == fixture.chains
    assert documented.fail_mode == fixture.fail_mode
    assert documented.approval_timeout_s == fixture.approval_timeout_s


def test_tool_carveout_overlap_loads_and_deny_wins() -> None:
    policy = load_policy(POLICY_DIR / "valid_tool_carveout.yaml")

    # "git push *" is a strict subset of "git *"; the documented precedence
    # resolves the shared strings, so the file is valid and deny wins.
    assert _tool_decision(policy, "run_shell", "git push origin main") == "deny"
    assert _tool_decision(policy, "run_shell", "git status") == "allow"
    assert _tool_decision(policy, "run_shell", "git pull") == "allow"
    # Unmatched actions still fall through to default deny.
    assert _tool_decision(policy, "run_shell", "rm -rf /") == "deny"
    # An unlisted tool is never allowlisted.
    assert _tool_decision(policy, "http_post", "git push origin main") == "deny"


def test_partial_tool_overlap_loads_and_deny_wins() -> None:
    policy = load_policy(POLICY_DIR / "valid_partial_tool_overlap.yaml")

    # Neither pattern is a subset of the other; only the intersection is denied.
    assert _tool_decision(policy, "run_shell", "git push origin") == "deny"
    assert _tool_decision(policy, "run_shell", "npm push package") == "deny"
    assert _tool_decision(policy, "run_shell", "git status") == "allow"
    assert _tool_decision(policy, "run_shell", "npm test") == "deny"


def test_disjoint_tool_patterns_remain_valid() -> None:
    policy = load_policy(POLICY_DIR / "valid_no_overlap.yaml")

    assert _tool_decision(policy, "run_shell", "git status") == "allow"
    assert _tool_decision(policy, "run_shell", "rm -rf /") == "deny"
    assert _tool_decision(policy, "run_shell", "git push origin") == "deny"


def test_build_guide_path_overlap_loads_and_deny_wins() -> None:
    policy = load_policy(POLICY_DIR / "valid_build_guide.yaml")

    # "/workspace/**" and "**/.env" overlap without being identical. The
    # Build Guide ships this pair, so it must stay valid and deny must win.
    assert _path_decision(policy, "/workspace/app/.env") == "deny"
    assert _path_decision(policy, "/workspace/app/main.py") == "allow"
    assert _path_decision(policy, "/etc/passwd") == "deny"
    assert _path_decision(policy, "~/.ssh/id_rsa") == "deny"
    assert _path_decision(policy, "/tmp/scratch") == "deny"


def test_broader_deny_shadows_narrower_allow_deterministically() -> None:
    data = yaml.safe_load(
        (POLICY_DIR / "valid_build_guide.yaml").read_text(encoding="utf-8")
    )
    data["tools"]["run_shell"]["allow"] = ["git status"]
    data["tools"]["run_shell"]["ask"] = []
    data["tools"]["run_shell"]["deny"] = ["git *"]

    policy = validate_policy(data, source="shadowed.yaml")

    # "git status" is contained in "git *". The overlap is permitted and the
    # higher-precedence deny makes the narrower allow rule ineffective.
    assert _tool_decision(policy, "run_shell", "git status") == "deny"
    assert _tool_decision(policy, "run_shell", "git push") == "deny"


def test_identical_tool_patterns_are_rejected_with_both_actions() -> None:
    with pytest.raises(PolicyValidationError) as caught:
        load_policy(POLICY_DIR / "invalid" / "invalid_ambiguous_overlap.yaml")

    message = str(caught.value)
    assert "tools.run_shell.ask[0]" in message
    assert "'git push *' (allow)" in message
    assert "'git push *' (ask)" in message
    assert "same match set" in message
    assert "ambiguous" in message


def test_equivalent_tool_patterns_are_rejected_with_both_patterns() -> None:
    with pytest.raises(PolicyValidationError) as caught:
        load_policy(
            POLICY_DIR / "invalid" / "invalid_equivalent_tool_pattern.yaml"
        )

    message = str(caught.value)
    assert "tools.run_shell.deny[0]" in message
    assert "'git *' (allow)" in message
    assert "'git **' (deny)" in message
    assert "same match set" in message
    assert "ambiguous" in message


def test_identical_path_patterns_are_rejected_with_both_sections() -> None:
    with pytest.raises(PolicyValidationError) as caught:
        load_policy(POLICY_DIR / "invalid" / "invalid_identical_path_pattern.yaml")

    message = str(caught.value)
    assert "paths.deny[0]" in message
    assert "'/workspace/**' (allow_rw)" in message
    assert "'/workspace/**' (deny)" in message
    assert "same match set" in message
    assert "ambiguous" in message


def test_equivalent_path_patterns_are_rejected_with_both_patterns() -> None:
    with pytest.raises(PolicyValidationError) as caught:
        load_policy(
            POLICY_DIR / "invalid" / "invalid_equivalent_path_pattern.yaml"
        )

    message = str(caught.value)
    assert "paths.deny[0]" in message
    assert "'/workspace/*' (allow_rw)" in message
    assert "'/workspace/**' (deny)" in message
    assert "same match set" in message
    assert "ambiguous" in message


@pytest.mark.parametrize(("filename", "fragment"), INVALID_CASES)
def test_invalid_policy_fixtures_fail_with_actionable_messages(
    filename: str, fragment: str
) -> None:
    path = POLICY_DIR / "invalid" / filename

    with pytest.raises(PolicyValidationError) as caught:
        load_policy(path)

    message = str(caught.value)
    assert filename in message
    assert fragment in message
    assert "invalid policy" in message


@pytest.mark.parametrize("key", ["fail_mode", "approval_timeout_s", "paths", "chains"])
def test_missing_keys_are_not_defaulted(tmp_path: Path, key: str) -> None:
    data = yaml.safe_load(
        (POLICY_DIR / "valid_build_guide.yaml").read_text(encoding="utf-8")
    )
    del data[key]
    path = tmp_path / "missing.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")

    with pytest.raises(PolicyValidationError, match="missing required key"):
        load_policy(path)


def test_multiple_missing_keys_are_reported_once() -> None:
    with pytest.raises(PolicyValidationError) as caught:
        validate_policy({"agent": "coding-1"})

    message = str(caught.value)
    assert message.count("missing required key") == 1
    for key in ("tools", "paths", "network", "chains", "fail_mode", "approval_timeout_s"):
        assert repr(key) in message


def test_multiple_yaml_documents_are_rejected() -> None:
    text = (
        (POLICY_DIR / "valid_build_guide.yaml").read_text(encoding="utf-8")
        + "\n---\n"
        + (POLICY_DIR / "valid_restricted.yaml").read_text(encoding="utf-8")
    )

    with pytest.raises(PolicyValidationError, match="exactly one YAML document"):
        parse_policy(text)


def test_empty_policy_is_rejected() -> None:
    with pytest.raises(PolicyValidationError, match="policy file is empty"):
        parse_policy("\n# only a comment\n")


def test_validate_policy_accepts_an_already_parsed_mapping() -> None:
    data = yaml.safe_load(
        (POLICY_DIR / "valid_build_guide.yaml").read_text(encoding="utf-8")
    )
    policy = validate_policy(data, source="memory.yaml")

    assert policy.agent == "coding-1"
    assert policy.source == Path("memory.yaml")


def _run_cli(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "sentry.policy", *arguments],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
        check=False,
    )


def test_cli_accepts_valid_policy() -> None:
    result = _run_cli("check", str(POLICY_DIR / "valid_build_guide.yaml"))

    assert result.returncode == 0
    assert "valid policy" in result.stdout
    assert result.stderr == ""


def test_cli_rejects_invalid_policy_with_nonzero_exit() -> None:
    result = _run_cli("check", str(POLICY_DIR / "invalid" / "invalid_bad_glob_unclosed.yaml"))

    assert result.returncode != 0
    assert "invalid policy" in result.stderr
    assert "unclosed '['" in result.stderr


def test_cli_reports_missing_file_without_traceback() -> None:
    result = _run_cli("check", str(POLICY_DIR / "does-not-exist.yaml"))

    assert result.returncode != 0
    assert "does not exist" in result.stderr
    assert "Traceback" not in result.stderr


def test_cli_requires_the_check_subcommand() -> None:
    result = _run_cli(str(POLICY_DIR / "valid_build_guide.yaml"))

    assert result.returncode != 0
    assert "check" in result.stderr
