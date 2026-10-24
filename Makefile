PYTHON ?= python3
VENV ?= .venv
VENV_PY := $(VENV)/bin/python

.PHONY: setup test lint clean

# Create the virtual environment and install the dev dependencies.
setup:
	$(PYTHON) -m venv $(VENV)
	$(VENV_PY) -m pip install --upgrade pip
	$(VENV_PY) -m pip install -e ".[dev]"

# Phase 0 smoke tests only; no security behaviour is tested yet.
test:
	@test -x $(VENV_PY) || { echo "No virtualenv found. Run 'make setup' first." >&2; exit 1; }
	$(VENV_PY) -m pytest

lint:
	@test -x $(VENV_PY) || { echo "No virtualenv found. Run 'make setup' first." >&2; exit 1; }
	$(VENV_PY) -m ruff check .

clean:
	rm -rf $(VENV) .pytest_cache .ruff_cache
