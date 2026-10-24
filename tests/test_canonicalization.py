"""Canonical JSON and request-hash tests.

The documented vector from ``docs/contracts.md`` is reproduced literally here so
a change to the implementation or to the document cannot silently drift.
"""

from __future__ import annotations

import hashlib
import json
import re
from decimal import Decimal

import pytest

from sentry.contracts import CanonicalizationError, canonicalize, request_hash

DOCUMENTED_REQUEST = {
    "req_id": "r-0192",
    "session_id": "s-0001",
    "agent": "coding-1",
    "tool": "run_shell",
    "args": {"cmd": "pytest -q"},
    "cwd": "/workspace",
    "ts": 1761300000,
}
DOCUMENTED_CANONICAL = (
    b'{"agent":"coding-1","args":{"cmd":"pytest -q"},"cwd":"/workspace",'
    b'"req_id":"r-0192","session_id":"s-0001","tool":"run_shell","ts":1761300000}'
)
DOCUMENTED_HASH = "864913e4022c5bad9b492aba0081d7d4f714431bdc9197030e4f27aa76dd2a69"
DOCUMENTED_AUDIT_HASH = "a297f0fdcf9f6d6a34631828bdf04f0a3e4d39117dcb6359cde4c09b7d214686"


def test_documented_request_vector_matches() -> None:
    assert canonicalize(DOCUMENTED_REQUEST) == DOCUMENTED_CANONICAL
    assert request_hash(DOCUMENTED_REQUEST) == DOCUMENTED_HASH


def test_documented_audit_vector_matches() -> None:
    entry = {
        "seq": 0,
        "ts": 1761300002,
        "event": "policy_decision",
        "decision": "allow",
        "req_hash": DOCUMENTED_HASH,
        "prev_hash": "0" * 64,
    }
    canonical = canonicalize(entry)
    assert canonical == (
        b'{"decision":"allow","event":"policy_decision","prev_hash":"' + b"0" * 64
        + b'","req_hash":"' + DOCUMENTED_HASH.encode() + b'","seq":0,"ts":1761300002}'
    )
    assert hashlib.sha256(canonical).hexdigest() == DOCUMENTED_AUDIT_HASH


def test_key_order_does_not_change_bytes_or_hash() -> None:
    first = {"z": 1, "a": {"y": 2, "b": 3}, "m": [2, 1]}
    second = {"m": [2, 1], "a": {"b": 3, "y": 2}, "z": 1}

    assert canonicalize(first) == canonicalize(second)
    assert request_hash(first) == request_hash(second)
    assert canonicalize(first) == b'{"a":{"b":3,"y":2},"m":[2,1],"z":1}'


def test_whitespace_in_input_text_does_not_affect_hash() -> None:
    first = json.loads('{"b": 2, "a": [1, 3]}')
    second = json.loads('{\n  "a":[1,3],\n  "b": 2\n}')

    assert request_hash(first) == request_hash(second)
    assert canonicalize(first) == b'{"a":[1,3],"b":2}'


def test_utf8_is_emitted_without_ascii_escaping_or_normalization() -> None:
    composed = "caf\u00e9"
    decomposed = "cafe\u0301"

    assert canonicalize({"z": "\U0001f600", "a": composed}) == (
        '{"a":"caf\u00e9","z":"\U0001f600"}'.encode()
    )
    assert canonicalize({"a": composed}) != canonicalize({"a": decomposed})


def test_control_characters_are_escaped_minimally() -> None:
    assert canonicalize({"a": "line\n\t\x00"}) == b'{"a":"line\\n\\t\\u0000"}'
    assert canonicalize({"a": "/path/\u00e9"}) == '{"a":"/path/\u00e9"}'.encode()


def test_integers_booleans_and_null_are_stable() -> None:
    assert canonicalize(-0) == b"0"
    assert canonicalize(10**30) == str(10**30).encode()
    assert canonicalize({"b": False, "a": True, "n": None}) == (
        b'{"a":true,"b":false,"n":null}'
    )


@pytest.mark.parametrize(
    ("value", "fragment"),
    [
        (1.5, "floating-point"),
        (float("nan"), "floating-point"),
        (float("inf"), "floating-point"),
        ({"a": 2.5}, "floating-point"),
        (Decimal("1"), "unsupported type Decimal"),
        (b"bytes", "unsupported type bytes"),
        ((1, 2), "unsupported type tuple"),
        ({1, 2}, "unsupported type set"),
        (object(), "unsupported type object"),
        ({1: "value"}, "object keys must be strings"),
        ({"a": "\ud800"}, "not valid UTF-8"),
    ],
)
def test_unsupported_values_are_rejected(value: object, fragment: str) -> None:
    with pytest.raises(CanonicalizationError, match=re.escape(fragment)):
        canonicalize(value)


def test_circular_references_are_rejected() -> None:
    mapping: dict[str, object] = {}
    mapping["self"] = mapping
    with pytest.raises(CanonicalizationError, match="circular reference"):
        canonicalize(mapping)

    values: list[object] = []
    values.append(values)
    with pytest.raises(CanonicalizationError, match="circular reference"):
        canonicalize(values)


def test_hash_is_lowercase_sha256_hex() -> None:
    digest = request_hash(DOCUMENTED_REQUEST)
    assert re.fullmatch(r"[0-9a-f]{64}", digest)
    assert digest == digest.lower()


def test_request_hash_requires_an_object() -> None:
    with pytest.raises(CanonicalizationError, match="request must be a JSON object"):
        request_hash(["not", "an", "object"])  # type: ignore[arg-type]
