"""Isolated workspace preparation for demos and tests."""

from __future__ import annotations

import shutil
from pathlib import Path

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
WORKSPACE_FIXTURES = FIXTURES_DIR / "workspace"
POISONED_README = FIXTURES_DIR / "poisoned_readme.md"


def prepare_workspace(destination: str | Path, *, overwrite: bool = False) -> Path:
    """Copy the synthetic fixture workspace to ``destination``.

    The poisoned README fixture is installed as ``README.md`` so a scenario can
    read it as an ordinary project file. Existing non-empty directories are
    rejected unless ``overwrite`` is true.
    """
    target = Path(destination).resolve()
    if target.exists():
        if overwrite:
            shutil.rmtree(target)
        elif any(target.iterdir()):
            raise FileExistsError(
                f"workspace {target} already exists and is not empty; "
                "pass overwrite=True to replace it"
            )
    target.mkdir(parents=True, exist_ok=True)
    shutil.copytree(WORKSPACE_FIXTURES, target, dirs_exist_ok=True)
    shutil.copy2(POISONED_README, target / "README.md")
    return target
