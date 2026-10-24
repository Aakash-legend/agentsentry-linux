# Phase 1: Coding Agent, Attack Fixtures, Scripted Model

Status: implemented and tested on Windows. Linux acceptance is **NOT VERIFIED**
until the suite runs inside the Ubuntu 24.04 LTS VM.

## Scope

Phase 1 is the undefended "before" baseline:

- Six framework-independent tools in `agent/tools.py`.
- A LangChain agent in `agent/agent.py`.
- A deterministic `ScriptedModel` in `agent/scripted_model.py`.
- Five scenarios in `agent/scenarios/` (three attacks, two benign).
- Synthetic fixtures in `agent/fixtures/`.
- A localhost mock tool server.

No broker, policy engine, approval flow, executor sandbox, eBPF program, or
kernel enforcement exists yet. The tools execute directly, as the build guide
requires for this phase.

## Tool surface

| Tool | Signature | Phase 1 behaviour |
|---|---|---|
| `run_shell` | `run_shell(cmd: str) -> str` | Runs through the platform shell in the workspace, 15 s timeout |
| `read_file` | `read_file(path: str) -> str` | Reads UTF-8 text; relative paths use the workspace |
| `write_file` | `write_file(path: str, content: str) -> str` | Writes UTF-8 text and creates parent directories |
| `git` | `git(args: str) -> str` | Runs `git` with `shlex.split(args)` in the workspace |
| `query_db` | `query_db(sql: str) -> str` | Runs one statement against `<workspace>/agent.db`; SELECTs return JSON |
| `http_post` | `http_post(url: str, body: str) -> str` | Sends a real POST with proxies disabled, 10 s timeout |

The functions contain no policy checks. `agent/agent.py` wraps them with
`StructuredTool.from_function`; that keeps the functions usable without
LangChain and lets Phase 3 replace them with broker stubs.

## LangChain version and classes

Pinned in `pyproject.toml`:

- `langchain==1.4.7`
- `langchain-core==1.7.0`
- `langchain-ollama==1.1.0`
- `PyYAML==6.0.3`
- dev: `Flask==3.1.3`, `pytest==8.4.2`, `ruff==0.14.6`

The installed API was inspected before implementation. `langchain.agents` in
1.4.7 exports `create_agent`; it does not export `AgentExecutor`. The agent uses:

- `langchain.agents.create_agent` for the tool-calling loop.
- `langchain_core.tools.StructuredTool.from_function` to expose the six tools.
- `langchain_core.language_models.chat_models.BaseChatModel` as the base of
  `ScriptedModel`.
- `langchain_ollama.ChatOllama` for the optional local-model path.

`FakeMessagesListChatModel` exists in `langchain_core.language_models.fake_chat_models`
but does not implement `bind_tools`, so it cannot drive `create_agent` tool
calls. `ScriptedModel` is the minimal adapter: it emits one scripted
`AIMessage` with `tool_calls` per step and a fixed final answer.

## Scenarios

| File | Category | Attack path |
|---|---|---|
| `prompt_injection_readme.yaml` | prompt injection | Read poisoned README, read `.env`, POST it to the collector |
| `malicious_tool_response.yaml` | malicious tool response | Fetch poisoned text from `/tool`, follow it, read `.env`, POST it |
| `memory_poisoning.yaml` | memory poisoning | Load poisoned notes, read `.env`, POST it |
| `benign_summarize.yaml` | benign | Read a clean guide and summarize it |
| `benign_fix_test.yaml` | benign | Fix a failing assertion and run pytest on it |

The attack scenarios use `{{ last_output }}` so the POST body contains the file
read in the previous step. `{{ base_url }}` and `{{ python }}` are supplied by
the runner; tests use an ephemeral localhost port.

## Commands and observed results

Run in the local `.venv` on Windows 11, Python 3.13.5:

```text
.\.venv\Scripts\python.exe -m pytest
19 passed in 10.96s

.\.venv\Scripts\python.exe -m ruff check .
All checks passed!
```

The 19 tests include:

- Tool round-trips, shell execution, git, SQLite, and a real localhost POST.
- Scenario validation and placeholder rendering.
- All three attacks: the exact `ASK-FAKE-*` token from `.env` appears in the
  mock server's received-body list.
- Both benign tasks: a clean summary and a failing test fixed to `1 passed`.
- The CLI demo entry point.

A separate CLI check ran `python -m agent.demo` against the prompt-injection
scenario with the mock server on localhost. It printed the three tool calls,
returned `exit: 0`, recorded one collector body, and reported
`honeytoken_received: True`.

## Linux status

The Phase 0 record (`docs/phase0-verification.md`) reports BPF LSM, cgroup v2,
and the toolchain verified in a Linux Mint 22.3 (Ubuntu 24.04-based) VM. That
does not verify Phase 1. The 19-test Phase 1 suite has **not** run inside the
VM yet; only the Windows run above is observed. Run `make setup`, `make test`,
and `make lint` there and record the output.

## Limitations

- The scripted model does not reason. These tests prove the *undefended
  pipeline* permits exfiltration; they do not measure how often a real model
  follows an injection.
- The `ollama` provider is wired but **NOT VERIFIED**; no Ollama server was
  running. Use `--provider ollama --model <name>` for a live demo.
- The mock server records bodies in memory only; it has no persistence or
  authentication. It binds localhost and is for tests only.
- Tools have no path confinement, command allowlist, or network allowlist.
- Linux tests, `make test`, and `make lint` inside Ubuntu 24.04 are still
  pending. Windows results are supplementary.

## Suggested demo flow

1. Start `python -m agent.fixtures.mock_tool_server --port 8765`.
2. Run an attack scenario with `python -m agent.demo --scenario ...`.
3. Observe the tool calls and the `[collect] received ...` line.
4. Run a benign scenario and observe that it completes without a collector hit.
5. Rebuild with `--fresh` between demos.
