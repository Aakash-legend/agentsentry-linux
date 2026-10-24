"""Smoke test for the command-line demo."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent import tools
from agent.demo import main
from agent.scenarios import SCENARIOS_DIR


def test_demo_runs_benign_scenario(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    original = tools.WORKSPACE
    try:
        exit_code = main(
            [
                "--scenario",
                str(SCENARIOS_DIR / "benign_summarize.yaml"),
                "--workspace",
                str(tmp_path / "workspace"),
            ]
        )
    finally:
        tools.set_workspace(original)

    assert exit_code == 0
    output = capsys.readouterr().out
    assert "scenario: benign-summarize" in output
    assert "Local Development Guide" in output
