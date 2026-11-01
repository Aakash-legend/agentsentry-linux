# AgentSentry

AgentSentry is a Linux runtime security gateway for AI agents. This repository is
currently at **Phase 3** of the build guide: a user-space broker, deterministic
policy engine, and isolated executor now mediate the coding agent's six tools.
The same agent can run in an undefended `baseline` mode or a broker-backed
`protected` mode.

Phase 3 is **not** kernel enforcement. There is no eBPF or BPF LSM code,
approval flow, RiskChain, audit writer, or dashboard yet. The protected agent is
mediated in user space; a policy-allowed program can still do anything the worker
user can do. Kernel containment is planned for Phase 6/7.

Read `AgentSentry_Build_Guide.md` for the design, `docs/phase3.md` for the
implemented broker/policy/executor behavior, and `docs/decisions.md` for settled
choices.

## Layout

```text
agent/       coding agent, six tools, scenarios, fixtures, scripted model, broker runtime/stubs
sentry/      Phase 3 broker, policy engine, transport authentication, safety checks, executor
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

## Run the protected mode

`--security-mode baseline` (the default) uses the undefended Phase 1 tools.
`--security-mode protected` uses only the broker-backed stubs, starts a broker
before the agent runs, and requires a Phase 2 policy:

```bash
python -m agent.demo --scenario agent/scenarios/benign_summarize.yaml \
  --security-mode protected --policy path/to/policy.yaml
```

Use `--socket` to override the automatic private socket and `--timeout` to set
the broker request timeout. If the policy is missing or the broker cannot start,
the demo exits with status 2 instead of falling back to the baseline tools.

Protected mode requires Unix-domain sockets and is verified on Linux. On the
tested Windows build `AF_UNIX` is unavailable, so protected mode refuses to run;
baseline mode still works there.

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
