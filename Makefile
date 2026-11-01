PYTHON ?= python3
VENV ?= .venv
VENV_PY := $(VENV)/bin/python

.PHONY: setup test lint clean

# Create the virtual environment and install the dev dependencies.
setup:
	$(PYTHON) -m venv $(VENV)
	$(VENV_PY) -m pip install --upgrade pip
	$(VENV_PY) -m pip install -e ".[dev]"

# Runs the full suite: Phase 1 baseline, Phase 2 contracts/policy, and the
# Phase 3 broker, executor, safety, and protected-agent integration tests.
# Unix-socket integration tests skip on platforms without AF_UNIX support.
test:
	@test -x $(VENV_PY) || { echo "No virtualenv found. Run 'make setup' first." >&2; exit 1; }
	$(VENV_PY) -m pytest

lint:
	@test -x $(VENV_PY) || { echo "No virtualenv found. Run 'make setup' first." >&2; exit 1; }
	$(VENV_PY) -m ruff check .

clean:
	rm -rf $(VENV) .pytest_cache .ruff_cache
