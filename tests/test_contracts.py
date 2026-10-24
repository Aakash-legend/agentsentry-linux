"""Validate the six schemas and examples published in docs/contracts.md.

The contract document is the source. Each schema and example is fenced in a
JSON block preceded by an HTML marker such as ``<!-- schema:tool-request -->``.
This test makes the documentation executable instead of trusting prose.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from sentry.contracts import canonicalize, request_hash

CONTRACTS_PATH = Path(__file__).resolve().parents[1] / "docs" / "contracts.md"

CONTRACT_NAMES = frozenset(
    {
        "tool-request",
        "decision",
        "kernel-event",
        "approval-request",
        "approval-response",
        "audit-entry",
    }
)

_BLOCK = re.compile(
    r"<!--\s*(schema|example):([a-z0-9-]+)\s*-->\s*```json\n(.*?)\n```",
    re.DOTALL,
)


def _load_blocks() -> tuple[dict[str, Any], dict[str, Any]]:
    """Return the documented schemas and examples keyed by contract name."""
    text = CONTRACTS_PATH.read_text(encoding="utf-8")
    schemas: dict[str, Any] = {}
    examples: dict[str, Any] = {}

    for kind, name, body in _BLOCK.findall(text):
        target = schemas if kind == "schema" else examples
        assert name not in target, f"duplicate {kind} block for {name}"
        target[name] = json.loads(body)

    return schemas, examples


def test_six_schemas_validate_their_six_examples() -> None:
    schemas, examples = _load_blocks()

    assert set(schemas) == CONTRACT_NAMES
    assert set(examples) == CONTRACT_NAMES

    for name in sorted(CONTRACT_NAMES):
        schema = schemas[name]
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        Draft202012Validator.check_schema(schema)

        errors = sorted(
            Draft202012Validator(schema).iter_errors(examples[name]),
            key=lambda error: list(error.path),
        )
        assert not errors, f"{name} example failed: {[error.message for error in errors]}"


def test_unknown_top_level_fields_are_rejected() -> None:
    schemas, examples = _load_blocks()

    for name in sorted(CONTRACT_NAMES):
        example = copy.deepcopy(examples[name])
        example["unexpected_field"] = True
        assert not Draft202012Validator(schemas[name]).is_valid(example), name


def test_examples_use_consistent_request_ids() -> None:
    _, examples = _load_blocks()
    request = examples["tool-request"]

    for name in ("decision", "approval-request", "approval-response"):
        assert examples[name]["req_id"] == request["req_id"]
        assert examples[name]["session_id"] == request["session_id"]


def test_approval_request_and_response_are_distinct() -> None:
    schemas, _ = _load_blocks()
    request_properties = set(schemas["approval-request"]["properties"])
    response_properties = set(schemas["approval-response"]["properties"])

    assert "decision" not in request_properties
    assert {"summary", "risk", "expires_at"}.isdisjoint(response_properties)
    assert {"nonce", "request_hash"} <= request_properties & response_properties


@pytest.mark.parametrize("name", sorted(CONTRACT_NAMES))
def test_each_required_field_is_enforced(name: str) -> None:
    schemas, examples = _load_blocks()
    schema = schemas[name]
    validator = Draft202012Validator(schema)

    for field in schema["required"]:
        broken = copy.deepcopy(examples[name])
        del broken[field]
        assert not validator.is_valid(broken), f"{name} accepted a document without {field}"


@pytest.mark.parametrize(
    ("name", "field", "value"),
    [
        ("tool-request", "req_id", 192),
        ("tool-request", "session_id", "session-1"),
        ("tool-request", "tool", "rm"),
        ("tool-request", "ts", "1761300000"),
        ("decision", "decision", "maybe"),
        ("decision", "chain", ["not-a-normalized-symbol"]),
        ("kernel-event", "verdict", "allow"),
        ("kernel-event", "cg", -1),
        ("approval-request", "nonce", "not-a-nonce"),
        ("approval-request", "risk", "unknown"),
        ("approval-response", "decision", "allow"),
        ("approval-response", "request_hash", "ABC"),
        ("audit-entry", "seq", -1),
        ("audit-entry", "event", "tool_request"),
        ("audit-entry", "entry_hash", "ABC"),
    ],
)
def test_invalid_contract_examples_are_rejected(
    name: str, field: str, value: object
) -> None:
    schemas, examples = _load_blocks()
    broken = copy.deepcopy(examples[name])
    broken[field] = value

    assert not Draft202012Validator(schemas[name]).is_valid(broken)


def test_tool_args_is_the_only_open_object() -> None:
    schemas, examples = _load_blocks()
    validator = Draft202012Validator(schemas["tool-request"])

    request = copy.deepcopy(examples["tool-request"])
    request["args"]["extra"] = {"nested": [1, True, None, "value"]}
    assert validator.is_valid(request)

    request["args"] = ["not", "an", "object"]
    assert not validator.is_valid(request)


def test_documented_hashes_match_the_shared_implementation() -> None:
    _, examples = _load_blocks()
    request = examples["tool-request"]
    audit = examples["audit-entry"]
    hashed_audit_fields = {key: value for key, value in audit.items() if key != "entry_hash"}

    expected_request_hash = request_hash(request)
    assert expected_request_hash == examples["approval-request"]["request_hash"]
    assert expected_request_hash == examples["approval-response"]["request_hash"]
    assert expected_request_hash == audit["req_hash"]
    assert hashlib.sha256(canonicalize(hashed_audit_fields)).hexdigest() == audit["entry_hash"]
