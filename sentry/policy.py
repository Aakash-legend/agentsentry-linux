"""Phase 2 policy schema, strict loader, and ``check`` CLI.

The policy format follows the Build Guide's example::

    agent: coding-1
    tools:
      run_shell:
        allow: ["pytest *"]
        ask:   ["git push *"]
        deny:  ["rm -rf *"]
    paths:
      allow_rw: ["/workspace/**"]
      deny:     ["**/.env"]
    network:
      allow_hosts: []
    chains:
      - name: credential-then-egress
        seq: ["read:secret_path", "connect:any"]
        within_s: 120
        action: deny
    fail_mode: closed
    approval_timeout_s: 60

Rule precedence, implemented by the Phase 3 engine, is::

    explicit deny > ask > allow > default deny

This module validates and normalizes a policy. It deliberately does not evaluate
requests, execute tools, or fall back to permissive defaults. Validation is
strict: unknown keys, missing required keys, duplicate YAML keys, malformed
globs, and ambiguous overlaps are errors. An overlap is ambiguous only when two
patterns in different action lists (or in ``paths.allow_rw`` and ``paths.deny``)
have the same match set; non-identical overlaps are permitted because the
documented precedence decides them.
"""

from __future__ import annotations

import argparse
import fnmatch
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

from sentry.globs import (
    Glob,
    GlobAnalysisError,
    GlobSyntaxError,
    compile_glob,
)
from sentry.safety import (
    SecurityError,
    action_string,
    command_matches,
    command_view,
    host_allowed,
    path_matches,
    resolve_workspace_path,
    split_command,
    validate_git_args,
    validate_http_url,
    validate_shell_argv,
    validate_sql,
    validate_tool_args,
    workspace_view_path,
)

__all__ = [
    "ChainRule",
    "Decision",
    "NetworkRules",
    "PathRules",
    "Policy",
    "PolicyError",
    "PolicyEvaluationError",
    "PolicyIssue",
    "PolicyLoadError",
    "PolicyValidationError",
    "ToolRules",
    "evaluate",
    "load_policy",
    "parse_policy",
    "validate_policy",
]

TOOL_NAMES = (
    "run_shell",
    "read_file",
    "write_file",
    "git",
    "query_db",
    "http_post",
)
TOOL_ACTIONS = ("allow", "ask", "deny")
GLOB_MAX_LENGTH = 512
PATH_PREFIXES = ("/", "~/", "**/")

_AGENT_PATTERN = r"^[a-z0-9][a-z0-9-]{0,31}$"
_CHAIN_SYMBOL_PATTERN = r"^(read|write|exec|connect|query|http|git):\S+$"
_HOST_LABEL_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class PolicyError(Exception):
    """Base class for policy loading and validation errors."""


class PolicyLoadError(PolicyError):
    """Raised when a policy file cannot be read or parsed as YAML."""


@dataclass(frozen=True, slots=True)
class PolicyIssue:
    """One actionable validation problem at a dotted policy path."""

    path: str
    message: str

    def render(self) -> str:
        location = self.path or "<root>"
        return f"{location}: {self.message}"


class PolicyValidationError(PolicyError):
    """Raised when a policy document fails schema or semantic validation."""

    def __init__(
        self,
        issues: list[PolicyIssue] | tuple[PolicyIssue, ...],
        *,
        source: str | Path | None = None,
    ) -> None:
        self.issues = tuple(issues)
        self.source = Path(source) if source is not None else None
        super().__init__(self._render())

    def _render(self) -> str:
        location = str(self.source) if self.source is not None else "<policy>"
        count = len(self.issues)
        lines = [f"{location}: invalid policy ({count} error{'s' if count != 1 else ''})"]
        lines.extend(f"  {issue.render()}" for issue in self.issues)
        return "\n".join(lines)


@dataclass(frozen=True, slots=True)
class ToolRules:
    """Glob rules for one tool, in precedence order deny > ask > allow."""

    allow: tuple[str, ...]
    ask: tuple[str, ...]
    deny: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PathRules:
    """Filesystem glob rules for an agent."""

    allow_rw: tuple[str, ...]
    deny: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class NetworkRules:
    """Exact host allowlist entries, normalized to lowercase."""

    allow_hosts: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ChainRule:
    """A RiskChain sequence rule. It may only ask or deny."""

    name: str
    seq: tuple[str, ...]
    within_s: int
    action: str


@dataclass(frozen=True, slots=True)
class Policy:
    """A fully validated policy document."""

    agent: str
    tools: dict[str, ToolRules]
    paths: PathRules
    network: NetworkRules
    chains: tuple[ChainRule, ...]
    fail_mode: str
    approval_timeout_s: int
    source: Path | None = None


_GLOB_LIST_SCHEMA: dict[str, Any] = {
    "type": "array",
    "items": {"type": "string", "minLength": 1, "maxLength": GLOB_MAX_LENGTH},
}

POLICY_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://agentsentry.local/contracts/policy.schema.json",
    "title": "AgentSentry policy",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "agent",
        "tools",
        "paths",
        "network",
        "chains",
        "fail_mode",
        "approval_timeout_s",
    ],
    "properties": {
        "agent": {"type": "string", "pattern": _AGENT_PATTERN},
        "tools": {
            "type": "object",
            "propertyNames": {"enum": list(TOOL_NAMES)},
            "additionalProperties": {"$ref": "#/$defs/toolRules"},
        },
        "paths": {
            "type": "object",
            "additionalProperties": False,
            "required": ["allow_rw", "deny"],
            "properties": {
                "allow_rw": _GLOB_LIST_SCHEMA,
                "deny": _GLOB_LIST_SCHEMA,
            },
        },
        "network": {
            "type": "object",
            "additionalProperties": False,
            "required": ["allow_hosts"],
            "properties": {
                "allow_hosts": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1, "maxLength": 255},
                }
            },
        },
        "chains": {
            "type": "array",
            "items": {"$ref": "#/$defs/chainRule"},
        },
        "fail_mode": {
            "type": "string",
            "enum": ["closed"],
            "description": "Phase 2 supports fail-closed operation only.",
        },
        "approval_timeout_s": {"type": "integer", "minimum": 1},
    },
    "$defs": {
        "toolRules": {
            "type": "object",
            "additionalProperties": False,
            "required": ["allow", "ask", "deny"],
            "properties": {
                "allow": _GLOB_LIST_SCHEMA,
                "ask": _GLOB_LIST_SCHEMA,
                "deny": _GLOB_LIST_SCHEMA,
            },
        },
        "chainRule": {
            "type": "object",
            "additionalProperties": False,
            "required": ["name", "seq", "within_s", "action"],
            "properties": {
                "name": {"type": "string", "pattern": r"^[a-z][a-z0-9-]{0,63}$"},
                "seq": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string", "pattern": _CHAIN_SYMBOL_PATTERN},
                },
                "within_s": {"type": "integer", "minimum": 1},
                "action": {"type": "string", "enum": ["ask", "deny"]},
            },
        },
    },
}

_VALIDATOR = Draft202012Validator(POLICY_SCHEMA)
_VALIDATOR.check_schema(POLICY_SCHEMA)


class _DuplicateKeyError(ValueError):
    """Internal signal from the strict YAML mapping constructor."""


class _StrictSafeLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate mapping keys."""


def _construct_strict_mapping(
    loader: yaml.SafeLoader,
    node: yaml.MappingNode,
    deep: bool = False,
) -> dict[str, Any]:
    mapping: dict[str, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str):
            raise _DuplicateKeyError(
                f"mapping key at line {key_node.start_mark.line + 1} "
                f"must be a string, found {type(key).__name__}"
            )
        if key in mapping:
            raise _DuplicateKeyError(
                f"duplicate key {key!r} at line {key_node.start_mark.line + 1}; "
                "each key may appear only once"
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_StrictSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_strict_mapping,
)


def _format_path(path: Any) -> str:
    parts: list[str] = []
    for item in path:
        if isinstance(item, int):
            parts.append(f"[{item}]")
        else:
            if parts:
                parts.append(".")
            parts.append(str(item))
    return "".join(parts)


def _format_yaml_error(exc: yaml.YAMLError) -> str:
    mark = getattr(exc, "problem_mark", None)
    problem = getattr(exc, "problem", None)
    if mark is not None and problem:
        return f"{problem} at line {mark.line + 1}, column {mark.column + 1}"
    return str(exc)


def _schema_issues(data: Any) -> list[PolicyIssue]:
    issues: list[PolicyIssue] = []
    handled_required: set[str] = set()
    for error in sorted(
        _VALIDATOR.iter_errors(data),
        key=lambda item: (list(map(str, item.absolute_path)), item.message),
    ):
        path = _format_path(error.absolute_path)
        if error.validator == "required" and isinstance(error.instance, dict):
            # jsonschema emits one error per missing property, each carrying the
            # same full ``required`` list. Collapse them into one clear issue.
            if path in handled_required:
                continue
            handled_required.add(path)
            missing = [
                name for name in error.validator_value if name not in error.instance
            ]
            message = "missing required key(s): " + ", ".join(repr(name) for name in missing)
        else:
            message = error.message
        issues.append(PolicyIssue(path, message))
    return issues


def _glob_issue(pattern: str, *, path_glob: bool) -> str | None:
    if pattern != pattern.strip():
        return "glob must not have leading or trailing whitespace"
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in pattern):
        return "glob must not contain control characters"

    try:
        compile_glob(pattern)
    except GlobSyntaxError as exc:
        return str(exc)

    if path_glob:
        if pattern.startswith("~") and not pattern.startswith("~/"):
            return "home-relative path glob must start with '~/'"
        if not pattern.startswith(PATH_PREFIXES):
            return (
                "path pattern must be absolute ('/...'), home-relative ('~/...'), "
                "or start with '**/'"
            )
        if ".." in pattern.split("/"):
            return "path pattern must not contain '..' segments"
    return None


def _normalize_host(entry: str) -> tuple[str | None, str | None]:
    if any(char.isspace() for char in entry):
        return None, "host must not contain whitespace"
    if "://" in entry or "/" in entry or "@" in entry:
        return (
            None,
            "host must be a bare hostname or IPv4 address, optionally with :port "
            "(no scheme, path, or userinfo)",
        )
    if entry.startswith("["):
        return None, "IPv6 host literals are not supported in Phase 2"
    if entry.count(":") > 1:
        return None, "IPv6 host literals are not supported in Phase 2"

    host = entry
    port: int | None = None
    if entry.count(":") == 1:
        host, port_text = entry.rsplit(":", 1)
        if not port_text.isdigit():
            return None, "port must be an integer from 1 to 65535"
        port = int(port_text)
        if not 1 <= port <= 65535:
            return None, "port must be an integer from 1 to 65535"

    host = host.lower()
    if host.endswith("."):
        host = host[:-1]
    if not host:
        return None, "host must not be empty"
    if len(host) > 253:
        return None, "host must be at most 253 characters"

    labels = host.split(".")
    if "." in host and all(char.isdigit() or char == "." for char in host):
        if len(labels) != 4 or any(
            not label.isdigit() or int(label) > 255 for label in labels
        ):
            return None, "invalid IPv4 address"
    else:
        for label in labels:
            if not _HOST_LABEL_PATTERN.fullmatch(label):
                return (
                    None,
                    "invalid hostname label; use lowercase letters, digits, and "
                    "hyphens, with no leading or trailing hyphen",
                )

    normalized = host if port is None else f"{host}:{port}"
    return normalized, None


def _semantic_issues(data: dict[str, Any]) -> list[PolicyIssue]:
    issues: list[PolicyIssue] = []

    for tool_name, rules in data["tools"].items():
        entries: list[tuple[str, int, str, Glob]] = []
        for action in TOOL_ACTIONS:
            seen_patterns: set[str] = set()
            for index, pattern in enumerate(rules[action]):
                path = f"tools.{tool_name}.{action}[{index}]"
                problem = _glob_issue(pattern, path_glob=False)
                if problem is not None:
                    issues.append(PolicyIssue(path, problem))
                    continue
                if pattern in seen_patterns:
                    issues.append(
                        PolicyIssue(
                            path,
                            f"duplicate pattern {pattern!r} in {action!r}",
                        )
                    )
                    continue
                seen_patterns.add(pattern)
                entries.append((action, index, pattern, compile_glob(pattern)))

        for position, (left_action, _left_index, left_pattern, left_glob) in enumerate(
            entries
        ):
            for right_action, right_index, right_pattern, right_glob in entries[
                position + 1 :
            ]:
                if left_action == right_action:
                    continue

                path = f"tools.{tool_name}.{right_action}[{right_index}]"
                try:
                    # Non-identical overlaps are permitted because the
                    # documented precedence decides the shared strings. Only
                    # patterns with the same match set leave the category
                    # genuinely ambiguous.
                    if not left_glob.overlaps(right_glob):
                        continue
                    if left_glob.equivalent_to(right_glob):
                        issues.append(
                            PolicyIssue(
                                path,
                                f"patterns {left_pattern!r} ({left_action}) and "
                                f"{right_pattern!r} ({right_action}) have the same "
                                "match set; the action is ambiguous",
                            )
                        )
                except GlobAnalysisError as exc:
                    issues.append(
                        PolicyIssue(
                            path,
                            f"cannot determine overlap between {left_pattern!r} "
                            f"({left_action}) and {right_pattern!r} "
                            f"({right_action}) reliably: {exc}",
                        )
                    )

    path_entries: dict[str, list[tuple[int, str, Glob]]] = {
        "allow_rw": [],
        "deny": [],
    }
    for section in ("allow_rw", "deny"):
        seen_paths: set[str] = set()
        for index, pattern in enumerate(data["paths"][section]):
            path = f"paths.{section}[{index}]"
            problem = _glob_issue(pattern, path_glob=True)
            if problem is not None:
                issues.append(PolicyIssue(path, problem))
                continue
            if pattern in seen_paths:
                issues.append(
                    PolicyIssue(path, f"duplicate path pattern {pattern!r}")
                )
                continue
            seen_paths.add(pattern)
            path_entries[section].append((index, pattern, compile_glob(pattern)))

    for _allow_index, allow_pattern, allow_glob in path_entries["allow_rw"]:
        for deny_index, deny_pattern, deny_glob in path_entries["deny"]:
            path = f"paths.deny[{deny_index}]"
            try:
                # The Build Guide's own example has a non-identical path
                # overlap (/workspace/** versus **/.env). Precedence resolves
                # it, so only identical/equivalent match sets are rejected.
                if not allow_glob.overlaps(deny_glob):
                    continue
                if allow_glob.equivalent_to(deny_glob):
                    issues.append(
                        PolicyIssue(
                            path,
                            f"path patterns {allow_pattern!r} (allow_rw) and "
                            f"{deny_pattern!r} (deny) have the same match set; "
                            "the action is ambiguous",
                        )
                    )
            except GlobAnalysisError as exc:
                issues.append(
                    PolicyIssue(
                        path,
                        f"cannot determine overlap between {allow_pattern!r} "
                        f"(allow_rw) and {deny_pattern!r} (deny) reliably: {exc}",
                    )
                )

    seen_hosts: set[str] = set()
    for index, entry in enumerate(data["network"]["allow_hosts"]):
        path = f"network.allow_hosts[{index}]"
        normalized, problem = _normalize_host(entry)
        if problem is not None:
            issues.append(PolicyIssue(path, problem))
            continue
        assert normalized is not None
        if normalized in seen_hosts:
            issues.append(
                PolicyIssue(path, f"duplicate host {normalized!r}")
            )
        else:
            seen_hosts.add(normalized)

    seen_names: set[str] = set()
    seen_sequences: dict[tuple[str, ...], str] = {}
    for index, chain in enumerate(data["chains"]):
        name = chain["name"]
        path = f"chains[{index}]"
        if name in seen_names:
            issues.append(PolicyIssue(f"{path}.name", f"duplicate chain name {name!r}"))
        else:
            seen_names.add(name)

        sequence = tuple(chain["seq"])
        if sequence in seen_sequences:
            issues.append(
                PolicyIssue(
                    f"{path}.seq",
                    f"chain sequence is identical to {seen_sequences[sequence]!r}; "
                    "the matching rule would be ambiguous",
                )
            )
        else:
            seen_sequences[sequence] = name

        seen_symbols: set[str] = set()
        for symbol_index, symbol in enumerate(chain["seq"]):
            if symbol in seen_symbols:
                issues.append(
                    PolicyIssue(
                        f"{path}.seq[{symbol_index}]",
                        f"duplicate chain symbol {symbol!r}",
                    )
                )
            else:
                seen_symbols.add(symbol)

    return issues


def _build_policy(data: dict[str, Any], source: Path | None) -> Policy:
    tools = {
        name: ToolRules(
            allow=tuple(rules["allow"]),
            ask=tuple(rules["ask"]),
            deny=tuple(rules["deny"]),
        )
        for name, rules in data["tools"].items()
    }

    hosts: list[str] = []
    for entry in data["network"]["allow_hosts"]:
        normalized, problem = _normalize_host(entry)
        if problem is not None:  # pragma: no cover - semantic validation ran first
            raise AssertionError(f"unvalidated host {entry!r}: {problem}")
        assert normalized is not None
        hosts.append(normalized)

    chains = tuple(
        ChainRule(
            name=chain["name"],
            seq=tuple(chain["seq"]),
            within_s=chain["within_s"],
            action=chain["action"],
        )
        for chain in data["chains"]
    )

    return Policy(
        agent=data["agent"],
        tools=tools,
        paths=PathRules(
            allow_rw=tuple(data["paths"]["allow_rw"]),
            deny=tuple(data["paths"]["deny"]),
        ),
        network=NetworkRules(allow_hosts=tuple(hosts)),
        chains=chains,
        fail_mode=data["fail_mode"],
        approval_timeout_s=data["approval_timeout_s"],
        source=source,
    )


def validate_policy(data: Any, *, source: str | Path | None = None) -> Policy:
    """Validate an already-parsed policy document and return a ``Policy``."""

    issues = _schema_issues(data)
    if issues:
        raise PolicyValidationError(issues, source=source)

    assert isinstance(data, dict)
    issues = _semantic_issues(data)
    if issues:
        raise PolicyValidationError(issues, source=source)

    return _build_policy(data, Path(source) if source is not None else None)


def parse_policy(text: str, *, source: str | Path | None = None) -> Policy:
    """Parse and strictly validate a YAML policy string."""

    try:
        documents = list(yaml.load_all(text, Loader=_StrictSafeLoader))
    except _DuplicateKeyError as exc:
        raise PolicyValidationError(
            [PolicyIssue("", str(exc))], source=source
        ) from exc
    except yaml.YAMLError as exc:
        location = f"{source}: " if source is not None else ""
        raise PolicyLoadError(f"{location}invalid YAML: {_format_yaml_error(exc)}") from exc

    if not documents:
        raise PolicyValidationError(
            [PolicyIssue("", "policy file is empty")], source=source
        )
    if len(documents) != 1:
        raise PolicyValidationError(
            [PolicyIssue("", "policy file must contain exactly one YAML document")],
            source=source,
        )

    data = documents[0]
    if data is None:
        raise PolicyValidationError(
            [PolicyIssue("", "policy file is empty")], source=source
        )
    return validate_policy(data, source=source)


def load_policy(path: str | Path) -> Policy:
    """Read, parse, and strictly validate a policy file."""

    source = Path(path)
    try:
        raw = source.read_bytes()
    except FileNotFoundError as exc:
        raise PolicyLoadError(f"{source}: policy file does not exist") from exc
    except IsADirectoryError as exc:
        raise PolicyLoadError(f"{source}: is a directory, not a policy file") from exc
    except OSError as exc:
        raise PolicyLoadError(f"{source}: cannot read policy file: {exc}") from exc

    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise PolicyLoadError(
            f"{source}: policy file is not valid UTF-8: {exc.reason}"
        ) from exc

    return parse_policy(text, source=source)


_REQUEST_ID_PATTERN = re.compile(r"^r-[0-9]{4,}$")
_SESSION_ID_PATTERN = re.compile(r"^s-[0-9]{4,}$")
_FILE_TOOLS = frozenset({"read_file", "write_file"})
_MAX_REASON_LENGTH = 1000


class PolicyEvaluationError(ValueError):
    """Raised when a request cannot produce a contract-valid decision."""


@dataclass(frozen=True, slots=True)
class Decision:
    """A deterministic policy result for one tool request."""

    req_id: str
    session_id: str
    decision: str
    rule: str
    reason: str
    chain: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return the contract-shaped decision object."""

        return {
            "req_id": self.req_id,
            "session_id": self.session_id,
            "decision": self.decision,
            "rule": self.rule,
            "reason": self.reason,
            "chain": list(self.chain),
        }


def _decision(
    req_id: str,
    session_id: str,
    decision: str,
    rule: str,
    reason: str,
) -> Decision:
    text = reason.strip() or "denied"
    if len(text) > _MAX_REASON_LENGTH:
        text = text[: _MAX_REASON_LENGTH - 3] + "..."
    return Decision(
        req_id=req_id,
        session_id=session_id,
        decision=decision,
        rule=rule,
        reason=text,
        chain=(),
    )


def _prepare_action(
    tool: str,
    args: dict[str, str],
    *,
    workspace: str | Path | None = None,
    file_view: str | None = None,
) -> tuple[str, tuple[str, ...] | None]:
    """Validate tool-specific syntax and return the canonical policy action.

    These checks are deliberately repeated in the worker. The policy glob is
    the authorization decision; this function only makes a broad allow pattern
    unable to reach an obvious policy bypass such as shell chaining, inline
    interpreter code, a network client, or a writing git subcommand.

    ``run_shell`` and ``git`` return their parsed argv as well as a display
    string. Policy matching uses :func:`command_matches` for those tools so a
    wildcard cannot cross an argument boundary. File tools match the resolved
    ``/workspace/...`` view, not the raw agent-supplied path. SQL is matched in
    its normalized, single-statement form.
    """

    if tool == "run_shell":
        argv = split_command(args["cmd"])
        validate_shell_argv(argv, workspace=workspace)
        return command_view(argv), argv
    if tool == "git":
        argv = validate_git_args(args["args"], workspace=workspace)
        return command_view(argv), argv
    if tool == "query_db":
        return validate_sql(args["sql"]), None
    if tool == "http_post":
        return validate_http_url(args["url"]), None
    if tool in _FILE_TOOLS:
        if file_view is None:
            raise SecurityError("file path was not resolved before policy matching")
        return file_view, None
    return action_string(tool, args), None


def evaluate(
    request: Mapping[str, Any],
    policy: Policy,
    *,
    workspace: str | Path | None = None,
) -> Decision:
    """Evaluate one tool request against ``policy``.

    Precedence is exactly the documented order: explicit path/network deny,
    explicit tool deny, ask, allow, then default deny. File paths are resolved
    with ``realpath`` and confined to ``workspace`` before any path rule is
    consulted, so ``..`` and symlink escapes cannot be matched into an allow
    pattern. ``workspace`` is the broker's real filesystem workspace; the
    policy sees it as the stable ``/workspace`` view.

    The request must already contain broker-assigned ``req_id`` and
    ``session_id``. Missing or malformed identifiers raise
    :class:`PolicyEvaluationError`; the broker converts that into a refusal.
    Every other malformed value produces a ``deny`` Decision, never an allow.
    """

    if not isinstance(request, Mapping):
        raise PolicyEvaluationError("request must be a JSON object")
    req_id = request.get("req_id")
    session_id = request.get("session_id")
    if not isinstance(req_id, str) or _REQUEST_ID_PATTERN.fullmatch(req_id) is None:
        raise PolicyEvaluationError("req_id is missing or invalid")
    if (
        not isinstance(session_id, str)
        or _SESSION_ID_PATTERN.fullmatch(session_id) is None
    ):
        raise PolicyEvaluationError("session_id is missing or invalid")

    tool = request.get("tool")
    if not isinstance(tool, str) or tool not in TOOL_NAMES:
        return _decision(
            req_id,
            session_id,
            "deny",
            "tool.unknown",
            "tool is not one of the six Phase 3 tools",
        )

    try:
        args = validate_tool_args(tool, request.get("args"))
    except SecurityError as exc:
        return _decision(
            req_id, session_id, "deny", "request.invalid", str(exc)
        )

    rules = policy.tools.get(tool)
    if rules is None:
        return _decision(
            req_id,
            session_id,
            "deny",
            "tool.not-configured",
            f"{tool} has no rules in this policy",
        )

    file_view: str | None = None
    if tool in _FILE_TOOLS:
        if workspace is None:
            return _decision(
                req_id,
                session_id,
                "deny",
                "workspace.unavailable",
                "the broker did not provide a workspace for path confinement",
            )
        try:
            resolved = resolve_workspace_path(workspace, args["path"])
        except SecurityError as exc:
            return _decision(
                req_id, session_id, "deny", "path.escape", str(exc)
            )
        file_view = workspace_view_path(workspace, resolved)

        for index, pattern in enumerate(policy.paths.deny):
            if path_matches(file_view, (pattern,)):
                return _decision(
                    req_id,
                    session_id,
                    "deny",
                    f"path.deny.{index}",
                    f"path matches deny rule {pattern!r}",
                )
        if not path_matches(file_view, policy.paths.allow_rw):
            return _decision(
                req_id,
                session_id,
                "deny",
                "path.not-allowed",
                "path is not inside paths.allow_rw",
            )

    if tool == "http_post":
        try:
            validate_http_url(args["url"])
        except SecurityError as exc:
            return _decision(
                req_id, session_id, "deny", "network.invalid", str(exc)
            )
        if not host_allowed(args["url"], policy.network.allow_hosts):
            return _decision(
                req_id,
                session_id,
                "deny",
                "network.host",
                "host is not in network.allow_hosts",
            )

    try:
        action, argv = _prepare_action(
            tool, args, workspace=workspace, file_view=file_view
        )
    except SecurityError as exc:
        return _decision(
            req_id, session_id, "deny", f"safety.{tool}", str(exc)
        )

    def matches(pattern: str) -> bool:
        if argv is not None:
            return command_matches(argv, pattern)
        return fnmatch.fnmatchcase(action, pattern)

    for index, pattern in enumerate(rules.deny):
        if matches(pattern):
            return _decision(
                req_id,
                session_id,
                "deny",
                f"{tool}.deny.{index}",
                f"matches deny rule {pattern!r}",
            )

    for index, pattern in enumerate(rules.ask):
        if matches(pattern):
            return _decision(
                req_id,
                session_id,
                "ask",
                f"{tool}.ask.{index}",
                f"matches ask rule {pattern!r}; Phase 3 does not execute ask",
            )

    for index, pattern in enumerate(rules.allow):
        if matches(pattern):
            return _decision(
                req_id,
                session_id,
                "allow",
                f"{tool}.allow.{index}",
                f"matches allow rule {pattern!r}",
            )

    return _decision(
        req_id,
        session_id,
        "deny",
        "default.deny",
        "no policy rule matched; default deny",
    )


def main(argv: list[str] | None = None) -> int:
    """Run the policy CLI. Returns 0 for valid policies and nonzero otherwise."""

    parser = argparse.ArgumentParser(
        prog="python -m sentry.policy",
        description="Validate an AgentSentry policy without enforcing it.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser(
        "check",
        help="validate a policy YAML file",
        description=(
            "Validate policy structure, globs, overlaps, and semantic constraints. "
            "Exit code 0 means valid; any nonzero exit code means invalid."
        ),
    )
    check_parser.add_argument("policy", type=Path, help="path to policy.yaml")

    args = parser.parse_args(argv)
    assert args.command == "check"

    try:
        policy = load_policy(args.policy)
    except PolicyError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    print(f"{args.policy}: valid policy for agent {policy.agent!r}")
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised through subprocess tests
    sys.exit(main())
