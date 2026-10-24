"""Deterministic contract serialization and request hashing.

Approval binding and the audit chain must hash exactly the same bytes on every
component and on every platform. This module is the single implementation of the
canonical JSON rules documented in ``docs/contracts.md``.

Canonical form is UTF-8 JSON with:

* object keys sorted by Unicode code point at every nesting level;
* no insignificant whitespace;
* strings escaped only where JSON requires it, with non-ASCII characters kept
  as UTF-8;
* integers only (no floats, exponents, or non-finite values);
* booleans and null in their JSON spellings.

Values that cannot be represented deterministically are rejected instead of
being coerced. In particular, floats are rejected because ``1.0`` and ``1``
would otherwise hash differently for the same logical request.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

__all__ = ["CanonicalizationError", "canonicalize", "request_hash"]


class CanonicalizationError(ValueError):
    """Raised when a value cannot be serialized canonically."""


def _path(path: str, key: str | int) -> str:
    if isinstance(key, int):
        return f"{path}[{key}]"
    if path == "$":
        return f"$.{key}"
    return f"{path}.{key}"


def _check_string(value: str, path: str) -> None:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError(
            f"{path}: string is not valid UTF-8 ({exc.reason}); "
            "lone surrogates cannot be canonicalized"
        ) from exc


def _validate(value: Any, path: str, seen: set[int]) -> None:
    # bool is a subclass of int, so it must be handled first.
    if value is None or isinstance(value, bool):
        return

    if isinstance(value, str):
        _check_string(value, path)
        return

    # Reject int subclasses (for example IntEnum) and every non-integer number.
    if type(value) is int:
        return

    if isinstance(value, float):
        raise CanonicalizationError(
            f"{path}: floating-point numbers are not allowed; "
            "use an integer or a string encoded by the caller"
        )

    if isinstance(value, dict):
        marker = id(value)
        if marker in seen:
            raise CanonicalizationError(f"{path}: circular reference detected")
        seen.add(marker)
        try:
            for key, item in value.items():
                if type(key) is not str:
                    raise CanonicalizationError(
                        f"{path}: object keys must be strings, "
                        f"found {type(key).__name__}"
                    )
                _check_string(key, f"{path}.<key>")
                _validate(item, _path(path, key), seen)
        finally:
            seen.remove(marker)
        return

    if type(value) is list:
        marker = id(value)
        if marker in seen:
            raise CanonicalizationError(f"{path}: circular reference detected")
        seen.add(marker)
        try:
            for index, item in enumerate(value):
                _validate(item, _path(path, index), seen)
        finally:
            seen.remove(marker)
        return

    raise CanonicalizationError(
        f"{path}: unsupported type {type(value).__name__}; "
        "only object, array, string, integer, boolean, and null are allowed"
    )


def canonicalize(value: Any) -> bytes:
    """Return the canonical UTF-8 JSON bytes for ``value``.

    The value must contain only JSON-compatible types: ``dict`` with string
    keys, ``list``, ``str``, ``int``, ``bool``, and ``None``. Tuples, floats,
    decimals, bytes, sets, and arbitrary objects are rejected rather than
    coerced. Object key order is irrelevant; array order is preserved.
    """

    try:
        _validate(value, "$", set())
    except RecursionError as exc:  # pragma: no cover - defensive depth guard
        raise CanonicalizationError("value is nested too deeply") from exc

    try:
        text = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError, UnicodeEncodeError) as exc:  # pragma: no cover
        raise CanonicalizationError(f"value cannot be serialized canonically: {exc}") from exc

    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:  # pragma: no cover - pre-validated
        raise CanonicalizationError(f"value is not valid UTF-8: {exc.reason}") from exc


def request_hash(request: dict[str, Any]) -> str:
    """Return the lowercase SHA-256 hash of a canonical tool request.

    The caller is responsible for schema validation. This function only checks
    that the request is a JSON object and that every value can be canonicalized.
    """

    if not isinstance(request, dict):
        raise CanonicalizationError(
            "request must be a JSON object, "
            f"found {type(request).__name__}"
        )
    return hashlib.sha256(canonicalize(request)).hexdigest()
