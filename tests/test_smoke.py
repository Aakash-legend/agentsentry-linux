"""Phase 0 smoke tests.

These tests only prove that pytest runs, that the interpreter satisfies the
documented minimum version, and that the package skeleton is importable.
No security behaviour is implemented or tested in Phase 0.
"""

import sys

import sentry


def test_python_version_is_supported() -> None:
    assert sys.version_info >= (3, 11), (
        f"AgentSentry requires Python >= 3.11, found {sys.version.split()[0]}"
    )


def test_pytest_runs() -> None:
    assert 2 + 2 == 4


def test_sentry_package_imports() -> None:
    assert sentry.__name__ == "sentry"
