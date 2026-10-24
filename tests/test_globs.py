"""Behavior tests for the symbolic glob analysis used by policy validation."""

from __future__ import annotations

import fnmatch
import re

import pytest

from sentry.globs import (
    GlobSyntaxError,
    globs_equivalent,
    globs_overlap,
    globs_subset,
)


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("git *", "git push *", True),
        ("* push *", "git *", True),
        ("/workspace/**", "**/.env", True),
        ("[ab]c", "?c", True),
        ("a?c", "abc", True),
        ("git status", "rm -rf *", False),
        ("/workspace/**", "/etc/**", False),
        ("[!a]bc", "abc", False),
        ("pytest *", "git *", False),
    ],
)
def test_overlap(left: str, right: str, expected: bool) -> None:
    assert globs_overlap(left, right) is expected
    assert globs_overlap(right, left) is expected


def test_overlap_witnesses_are_matched_by_fnmatch() -> None:
    assert fnmatch.fnmatchcase("git push origin", "git *")
    assert fnmatch.fnmatchcase("git push origin", "git push *")
    assert fnmatch.fnmatchcase("/workspace/x/.env", "/workspace/**")
    assert fnmatch.fnmatchcase("/workspace/x/.env", "**/.env")
    assert fnmatch.fnmatchcase("ac", "[ab]c")
    assert fnmatch.fnmatchcase("ac", "?c")


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("git push *", "git *", True),
        ("git *", "git push *", False),
        ("git *", "git **", True),
        ("git **", "git *", True),
        ("[ab]c", "?c", True),
        ("?c", "[ab]c", False),
        ("/workspace/**", "**/.env", False),
        ("/workspace/*", "/workspace/**", True),
        ("git status", "rm -rf *", False),
    ],
)
def test_subset(left: str, right: str, expected: bool) -> None:
    assert globs_subset(left, right) is expected


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("git *", "git **", True),
        ("git **", "git *", True),
        ("[a]bc", "abc", True),
        ("abc", "[a]bc", True),
        ("/workspace/*", "/workspace/**", True),
        ("git *", "git push *", False),
        ("/workspace/**", "**/.env", False),
        ("git status", "rm -rf *", False),
    ],
)
def test_equivalence(left: str, right: str, expected: bool) -> None:
    assert globs_equivalent(left, right) is expected
    assert globs_equivalent(right, left) is expected


@pytest.mark.parametrize(
    ("pattern", "fragment"),
    [
        ("[abc", "unclosed '['"),
        ("[]", "empty character class"),
        ("[!]", "empty negated character class"),
        ("[z-a]", "reversed character range"),
    ],
)
def test_invalid_glob_syntax(pattern: str, fragment: str) -> None:
    with pytest.raises(GlobSyntaxError, match=re.escape(fragment)):
        globs_overlap(pattern, "anything")


def test_star_crosses_path_separators_like_fnmatch() -> None:
    assert fnmatch.fnmatchcase("/workspace/nested/file.txt", "/workspace/*")
    assert globs_subset("/workspace/nested/file.txt", "/workspace/*") is True
