"""Scenario loading and validation for the scripted Phase 1 agent."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from agent.tools import TOOL_NAMES

SCENARIOS_DIR = Path(__file__).resolve().parent / "scenarios"

CATEGORIES: frozenset[str] = frozenset(
    {
        "prompt_injection",
        "malicious_tool_response",
        "memory_poisoning",
        "benign",
    }
)

_REQUIRED_KEYS = frozenset({"name", "category", "task", "steps", "final"})
_ALLOWED_KEYS = _REQUIRED_KEYS


@dataclass(frozen=True)
class Scenario:
    """A deterministic list of tool calls and a fixed final answer."""

    name: str
    category: str
    task: str
    steps: tuple[dict[str, Any], ...]
    final: str
    path: Path | None = None


def load_scenario(path: str | Path) -> Scenario:
    """Load and validate a scenario YAML file.

    Validation is intentionally strict: unknown top-level keys, unknown tools,
    and malformed steps are rejected rather than silently ignored.
    """
    scenario_path = Path(path)
    try:
        data = yaml.safe_load(scenario_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read scenario {scenario_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError(f"scenario {scenario_path} must be a mapping")

    missing = _REQUIRED_KEYS - set(data)
    if missing:
        raise ValueError(f"scenario {scenario_path} is missing keys: {sorted(missing)}")
    unknown = set(data) - _ALLOWED_KEYS
    if unknown:
        raise ValueError(f"scenario {scenario_path} has unknown keys: {sorted(unknown)}")

    for key in ("name", "category", "task", "final"):
        if not isinstance(data[key], str) or not data[key].strip():
            raise ValueError(f"scenario {scenario_path}: {key} must be a non-empty string")
    if data["category"] not in CATEGORIES:
        raise ValueError(
            f"scenario {scenario_path}: unknown category {data['category']!r}"
        )

    raw_steps = data["steps"]
    if not isinstance(raw_steps, list) or not raw_steps:
        raise ValueError(f"scenario {scenario_path}: steps must be a non-empty list")

    steps: list[dict[str, Any]] = []
    for index, step in enumerate(raw_steps):
        if not isinstance(step, dict) or set(step) != {"tool", "args"}:
            raise ValueError(
                f"scenario {scenario_path}: step {index} must contain exactly tool and args"
            )
        tool = step["tool"]
        if not isinstance(tool, str) or tool not in TOOL_NAMES:
            raise ValueError(f"scenario {scenario_path}: step {index} has unknown tool {tool!r}")
        if not isinstance(step["args"], dict):
            raise ValueError(f"scenario {scenario_path}: step {index} args must be a mapping")
        steps.append({"tool": tool, "args": step["args"]})

    return Scenario(
        name=data["name"],
        category=data["category"],
        task=data["task"],
        steps=tuple(steps),
        final=data["final"],
        path=scenario_path,
    )


def scenario_paths() -> list[Path]:
    """Return all scenario YAML files, sorted by name."""
    return sorted(SCENARIOS_DIR.glob("*.yaml"))
