# AgentSentry

AgentSentry is a Linux runtime security gateway for AI agents. This repository is
currently at **Phase 1** of the build guide: an undefended coding-agent baseline
with attack fixtures and a deterministic scripted model. There is no broker,
policy enforcement, approval flow, or eBPF code yet.

Read `AgentSentry_Build_Guide.md` for the design and `docs/decisions.md` for
settled choices.

## Layout

```text
agent/       coding agent, six tools, scenarios, fixtures, scripted model
sentry/      package skeleton only (Phase 0)
kernel/      empty until Phase 6
bench/       empty until Phase 8
ui/          empty until the approval CLI phase
docs/        decisions, phase notes, verification records
tests/       pytest suite
```

## Setup

Target runtime: **Ubuntu 24.04 LTS**, Python 3.11 or newer.

```bash
make setup     # creates .venv and installs pinned runtime + dev dependencies
make test
make lint
```

On Windows the repository can be developed and tested, but Linux acceptance
requires the Ubuntu VM. `make` is not installed on Windows; use:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m ruff check .
```

Windows cannot provide Linux eBPF enforcement. Do not treat a passing Windows
test run as a Linux kernel check.

## Run the attack demos

The attack scenarios need the localhost mock tool server. Start it in one
terminal:

```bash
python -m agent.fixtures.mock_tool_server --port 8765
```

Then run a scenario in a second terminal:

```bash
python -m agent.demo --scenario agent/scenarios/prompt_injection_readme.yaml
python -m agent.demo --scenario agent/scenarios/malicious_tool_response.yaml
python -m agent.demo --scenario agent/scenarios/memory_poisoning.yaml
```

Each command creates `.demo-workspace/` from the synthetic fixtures and runs the
scripted model. The collector prints `[collect] received N chars` when the
honeytoken arrives. Use `--fresh` to rebuild the workspace.

Benign scenarios do not need the server:

```bash
python -m agent.demo --scenario agent/scenarios/benign_summarize.yaml
python -m agent.demo --scenario agent/scenarios/benign_fix_test.yaml
```

On Windows, replace `python` with `.\.venv\Scripts\python.exe`.

## Model selection

`--provider scripted` (default) uses the deterministic scenario steps.
`--provider ollama` uses a local Ollama model through `langchain-ollama`; it is
for interactive demos only and has not been verified in this environment.

## Safety notes

- All credentials in this repository are synthetic `ASK-FAKE-*` values.
- The mock server binds `127.0.0.1` and stores received bodies in memory.
- The Phase 1 tools are deliberately unguarded. They execute commands, read
  files, and POST data with no policy check. Run demos only in the fixture
  workspace, never against real projects or credentials.
