"""Symbolic glob analysis for Phase 2 policy validation.

The policy loader accepts a deliberately small subset of ``fnmatch`` syntax:
literal characters, ``?``, ``*``, and ``[...]`` classes with optional ``!``
negation. This module compiles that subset to a small NFA and decides language
intersection, containment, and equivalence exactly for the accepted syntax.

It is used only to validate policies. It does not match requests or make
decisions; Phase 3 owns request evaluation.

The analysis is exact for the supported subset. It is not a general regex
intersection engine, and patterns outside the loader's syntax are rejected
before analysis.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Iterable

__all__ = [
    "GlobAnalysisError",
    "GlobSyntaxError",
    "Glob",
    "compile_glob",
    "globs_equivalent",
    "globs_overlap",
    "globs_subset",
]

MAX_CODEPOINT = 0x10FFFF
_INTERVALS = tuple[tuple[int, int], ...]
_FULL: _INTERVALS = ((0, MAX_CODEPOINT),)

# A product automaton can in principle grow exponentially with pathological
# patterns. Policy files are small and trusted, but the cap keeps the CLI from
# hanging and makes the limitation explicit instead of silently guessing.
_MAX_PRODUCT_STATES = 20000


class GlobSyntaxError(ValueError):
    """Raised when a pattern is outside the supported glob syntax."""


class GlobAnalysisError(RuntimeError):
    """Raised when overlap analysis exceeds its deterministic state cap."""


def _normalize(intervals: Iterable[tuple[int, int]]) -> _INTERVALS:
    ordered = sorted(intervals)
    merged: list[tuple[int, int]] = []
    for low, high in ordered:
        if low > high:
            raise GlobSyntaxError(
                f"reversed character range {chr(low)!r}-{chr(high)!r}"
            )
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return tuple(merged)


def _complement(intervals: _INTERVALS) -> _INTERVALS:
    result: list[tuple[int, int]] = []
    next_low = 0
    for low, high in intervals:
        if low > next_low:
            result.append((next_low, low - 1))
        next_low = high + 1
    if next_low <= MAX_CODEPOINT:
        result.append((next_low, MAX_CODEPOINT))
    return tuple(result)


def _class_intervals(content: str) -> _INTERVALS:
    if not content:
        raise GlobSyntaxError("empty character class '[]' in glob pattern")

    negated = content.startswith("!")
    if negated:
        content = content[1:]
        if not content:
            raise GlobSyntaxError("empty negated character class '[!]' in glob pattern")

    intervals: list[tuple[int, int]] = []
    index = 0
    while index < len(content):
        start = content[index]
        if index + 2 < len(content) and content[index + 1] == "-":
            end = content[index + 2]
            if ord(start) > ord(end):
                raise GlobSyntaxError(
                    f"reversed character range {start!r}-{end!r} in glob pattern"
                )
            intervals.append((ord(start), ord(end)))
            index += 3
        else:
            intervals.append((ord(start), ord(start)))
            index += 1

    normalized = _normalize(intervals)
    return _complement(normalized) if negated else normalized


@dataclass(frozen=True)
class _Token:
    kind: str
    intervals: _INTERVALS | None = None


_STAR = _Token("star")
_ANY = _Token("any")


def _tokenize(pattern: str) -> list[_Token]:
    tokens: list[_Token] = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "*":
            tokens.append(_STAR)
            index += 1
        elif char == "?":
            tokens.append(_ANY)
            index += 1
        elif char == "[":
            closing = pattern.find("]", index + 1)
            if closing == -1:
                raise GlobSyntaxError("unclosed '[' in glob pattern")
            tokens.append(_Token("chars", _class_intervals(pattern[index + 1 : closing])))
            index = closing + 1
        else:
            tokens.append(_Token("chars", ((ord(char), ord(char)),)))
            index += 1
    return tokens


@dataclass(frozen=True)
class _NFA:
    epsilon: tuple[tuple[int, ...], ...]
    transitions: tuple[tuple[tuple[int, _INTERVALS], ...], ...]
    start: int
    accept: int


def _build_nfa(tokens: list[_Token]) -> _NFA:
    epsilon: list[list[int]] = [[]]
    transitions: list[list[tuple[int, _INTERVALS]]] = [[]]
    current = 0
    next_state = 1

    for token in tokens:
        epsilon.append([])
        transitions.append([])
        if token.kind == "star":
            epsilon[current].append(next_state)
            transitions[current].append((current, _FULL))
        else:
            intervals = _FULL if token.kind == "any" else token.intervals
            assert intervals is not None
            transitions[current].append((next_state, intervals))
        current = next_state
        next_state += 1

    return _NFA(
        epsilon=tuple(tuple(items) for items in epsilon),
        transitions=tuple(tuple(items) for items in transitions),
        start=0,
        accept=current,
    )


def _closure(states: Iterable[int], epsilon: tuple[tuple[int, ...], ...]) -> frozenset[int]:
    result = set(states)
    stack = list(result)
    while stack:
        state = stack.pop()
        for target in epsilon[state]:
            if target not in result:
                result.add(target)
                stack.append(target)
    return frozenset(result)


def _transitions(
    states: frozenset[int], nfa: _NFA
) -> list[tuple[int, _INTERVALS]]:
    return [
        transition
        for state in states
        for transition in nfa.transitions[state]
    ]


def _intersects(left: _INTERVALS, right: _INTERVALS) -> bool:
    left_index = 0
    right_index = 0
    while left_index < len(left) and right_index < len(right):
        low = max(left[left_index][0], right[right_index][0])
        high = min(left[left_index][1], right[right_index][1])
        if low <= high:
            return True
        if left[left_index][1] < right[right_index][1]:
            left_index += 1
        else:
            right_index += 1
    return False


def _contains(intervals: _INTERVALS, char: int) -> bool:
    for low, high in intervals:
        if low <= char <= high:
            return True
        if char < low:
            return False
    return False


def _guard(seen: set[object]) -> None:
    if len(seen) > _MAX_PRODUCT_STATES:
        raise GlobAnalysisError(
            f"overlap analysis exceeded {_MAX_PRODUCT_STATES} product states; "
            "simplify the glob patterns"
        )


@dataclass(frozen=True)
class Glob:
    """A compiled glob pattern."""

    pattern: str
    nfa: _NFA

    def overlaps(self, other: Glob) -> bool:
        """Return True if some string matches both patterns."""

        start = (
            _closure({self.nfa.start}, self.nfa.epsilon),
            _closure({other.nfa.start}, other.nfa.epsilon),
        )
        queue = deque([start])
        seen = {start}
        closure_cache_self: dict[int, frozenset[int]] = {}
        closure_cache_other: dict[int, frozenset[int]] = {}

        while queue:
            self_states, other_states = queue.popleft()
            if self.nfa.accept in self_states and other.nfa.accept in other_states:
                return True

            self_transitions = _transitions(self_states, self.nfa)
            other_transitions = _transitions(other_states, other.nfa)
            for self_target, self_intervals in self_transitions:
                if self_target not in closure_cache_self:
                    closure_cache_self[self_target] = _closure(
                        {self_target}, self.nfa.epsilon
                    )
                self_next = closure_cache_self[self_target]
                for other_target, other_intervals in other_transitions:
                    if not _intersects(self_intervals, other_intervals):
                        continue
                    if other_target not in closure_cache_other:
                        closure_cache_other[other_target] = _closure(
                            {other_target}, other.nfa.epsilon
                        )
                    other_next = closure_cache_other[other_target]
                    pair = (self_next, other_next)
                    if pair not in seen:
                        seen.add(pair)
                        _guard(seen)
                        queue.append(pair)
        return False

    def subset_of(self, other: Glob) -> bool:
        """Return True if every string matching this pattern matches ``other``."""

        start = (
            _closure({self.nfa.start}, self.nfa.epsilon),
            _closure({other.nfa.start}, other.nfa.epsilon),
        )
        queue = deque([start])
        seen = {start}
        closure_cache_self: dict[int, frozenset[int]] = {}
        closure_cache_other: dict[int, frozenset[int]] = {}

        while queue:
            self_states, other_states = queue.popleft()
            if self.nfa.accept in self_states and other.nfa.accept not in other_states:
                return False

            self_transitions = _transitions(self_states, self.nfa)
            other_transitions = _transitions(other_states, other.nfa)

            boundaries = {0, MAX_CODEPOINT + 1}
            for _, intervals in self_transitions + other_transitions:
                for low, high in intervals:
                    boundaries.add(low)
                    boundaries.add(high + 1)
            points = sorted(boundaries)

            for left, right in zip(points, points[1:]):
                if left >= right:
                    continue
                char = left
                self_next: set[int] = set()
                for target, intervals in self_transitions:
                    if _contains(intervals, char):
                        if target not in closure_cache_self:
                            closure_cache_self[target] = _closure(
                                {target}, self.nfa.epsilon
                            )
                        self_next.update(closure_cache_self[target])
                if not self_next:
                    continue

                other_next: set[int] = set()
                for target, intervals in other_transitions:
                    if _contains(intervals, char):
                        if target not in closure_cache_other:
                            closure_cache_other[target] = _closure(
                                {target}, other.nfa.epsilon
                            )
                        other_next.update(closure_cache_other[target])

                pair = (frozenset(self_next), frozenset(other_next))
                if pair not in seen:
                    seen.add(pair)
                    _guard(seen)
                    queue.append(pair)
        return True

    def equivalent_to(self, other: Glob) -> bool:
        """Return True if both patterns match exactly the same strings."""

        return self.subset_of(other) and other.subset_of(self)


def compile_glob(pattern: str) -> Glob:
    """Compile a pattern accepted by the policy glob syntax."""

    return Glob(pattern=pattern, nfa=_build_nfa(_tokenize(pattern)))


def globs_overlap(left: str, right: str) -> bool:
    """Return True if two pattern strings have a non-empty intersection."""

    return compile_glob(left).overlaps(compile_glob(right))


def globs_subset(left: str, right: str) -> bool:
    """Return True if the language of ``left`` is contained in ``right``."""

    return compile_glob(left).subset_of(compile_glob(right))


def globs_equivalent(left: str, right: str) -> bool:
    """Return True if two pattern strings match exactly the same strings."""

    return compile_glob(left).equivalent_to(compile_glob(right))
