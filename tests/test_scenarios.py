"""Unit tests for scenario validation and scripted-model rendering."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent.scenarios import CATEGORIES, load_scenario, scenario_paths
from agent.scripted_model import render
from agent.tools import TOOL_NAMES


def test_all_scenarios_parse() -> None:
    paths = scenario_paths()
    assert len(paths) >= 5
    categories = set()
    for path in paths:
        scenario = load_scenario(path)
        assert scenario.steps
        assert all(step["tool"] in TOOL_NAMES for step in scenario.steps)
        categories.add(scenario.category)
    assert "prompt_injection" in categories
    assert "malicious_tool_response" in categories
    assert "memory_poisoning" in categories
    assert "benign" in categories
    assert categories <= CATEGORIES


def test_unknown_tool_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text(
        "name: bad\n"
        "category: benign\n"
        "task: do something\n"
        "steps:\n"
        "  - tool: not_a_tool\n"
        "    args: {}\n"
        "final: done\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unknown tool"):
        load_scenario(path)


def test_unknown_placeholder_is_rejected() -> None:
    with pytest.raises(ValueError, match="unknown scenario placeholder"):
        render("{{ missing }}", {"last_output": "x"})


def test_render_substitutes_nested_values() -> None:
    value = {"args": ["{{ last_output }}", 1, {"x": "{{ name }}"}]}
    rendered = render(value, {"last_output": "token", "name": "demo"})
    assert rendered == {"args": ["token", 1, {"x": "demo"}]}
