# Decision Log

Record confirmed architecture and environment decisions here. Do not record
guesses as decisions. Use `Proposed` or `Deferred` when an item is not settled.

Entry format:

- **Date:** YYYY-MM-DD
- **Decision:** what was decided
- **Reason:** why
- **Alternatives:** what was considered and rejected
- **Status:** Confirmed / Proposed / Deferred

---

## D-001: Build guide is the implementation source of truth

- **Date:** 2026-10-24
- **Decision:** `AgentSentry_Build_Guide.md` governs implementation whenever it
  conflicts with `AgentSentry_Project.md`.
- **Reason:** The build guide is the newer, corrected project description and
  explicitly resolves conflicts in the original proposal (Part D5).
- **Alternatives:** Follow the original proposal (rejected: it contains claims
  the build guide corrects, including "first system", "tamper-proof" audit, and
  an LLM in the decision path).
- **Status:** Confirmed

## D-002: Target runtime is Ubuntu 24.04 LTS in VirtualBox

- **Date:** 2026-10-24
- **Decision:** Linux builds, runtime tests, and all eBPF work target an Ubuntu
  24.04 LTS guest in VirtualBox on the Windows development machine.
- **Reason:** The build guide targets an Ubuntu LTS guest with Python 3.11+ and
  a BPF-LSM-capable kernel. Ubuntu 24.04 ships Python 3.12. The project owner
  confirmed 24.04 LTS as the target.
- **Alternatives:** Ubuntu 22.04 (rejected: ships Python 3.10, below the
  documented 3.11 minimum); WSL2 (rejected as the primary environment: the build
  guide warns BPF LSM may be unsupported, and this remains unverified); native
  Windows (not viable: eBPF is Linux-only and Windows cannot provide Linux eBPF
  enforcement).
- **Status:** Confirmed

## D-003: Repository layout

- **Date:** 2026-10-24
- **Decision:** Use the build guide layout: `agent/`, `sentry/`, `kernel/`,
  `bench/`, `ui/`, `docs/`, `tests/`.
- **Reason:** Fixed by B11 of the build guide and by the shared preamble.
- **Alternatives:** None considered; the layout is prescribed.
- **Status:** Confirmed

## D-004: Python project tooling

- **Date:** 2026-10-24
- **Decision:** Use `pyproject.toml` with setuptools, `requires-python = ">=3.11"`,
  pytest for tests, and Ruff for linting. Runtime dependencies are empty in
  Phase 0; pytest and Ruff are dev-only extras.
- **Reason:** The build guide specifies pytest and Python 3.11+. The guide does
  not name a linter, so Ruff was chosen because it is free, open source, and
  requires no runtime services.
- **Alternatives:** `requirements.txt` only (rejected: no single source of
  project metadata); flake8/pylint (not chosen: more configuration for the same
  Phase 0 purpose).
- **Status:** Confirmed (linter choice is a project decision, not a guideline
  requirement)

## D-005: Phase 0 contains no security logic

- **Date:** 2026-10-24
- **Decision:** Phase 0 contains only repository scaffolding, a smoke test, the
  Makefile targets `setup`, `test`, and `lint`, and documentation.
- **Reason:** The build guide defines Phase 0 as environment and skeleton work
  and instructs not to write security logic yet.
- **Alternatives:** Build broker/kernel stubs early (rejected: out of scope and
  risks placeholder features that appear implemented but do nothing).
- **Status:** Confirmed

## D-006: Existing `MintG` VirtualBox VM is left unchanged

- **Date:** 2026-10-24
- **Decision:** Do not start, resize, re-network, or modify `MintG` until its
  distribution and version are verified by the project owner. No VM snapshot
  has been taken.
- **Reason:** The VM name and old Guest Additions version suggest it may not be
  Ubuntu 24.04. The target runtime is confirmed as Ubuntu 24.04 LTS.
- **Alternatives:** Reuse `MintG` immediately (rejected: unverified guest OS);
  create a new VM now (deferred until the owner checks `MintG`).
- **Status:** Confirmed

## D-007: Linux prerequisites are unverified

- **Date:** 2026-10-24
- **Decision:** BPF LSM, cgroup v2, the Linux toolchain, `bpftool`, and Docker
  are recorded as **NOT VERIFIED** until checked inside the target Ubuntu VM.
- **Reason:** Phase 0 repository work was performed on Windows. Windows cannot
  provide or verify Linux kernel enforcement.
- **Alternatives:** Infer support from documentation (rejected: the guide
  requires checking each machine).
- **Status:** Confirmed

## D-008: LangChain version and agent API

- **Date:** 2026-10-24
- **Decision:** Pin `langchain==1.4.7`, `langchain-core==1.7.0`, and
  `langchain-ollama==1.1.0`. Use `langchain.agents.create_agent` with
  `StructuredTool.from_function` wrappers, and a `BaseChatModel` subclass for the
  scripted model.
- **Reason:** The installed 1.4.7 API was inspected before coding. Its
  `langchain.agents` module exports `create_agent` and does not export
  `AgentExecutor`. `FakeMessagesListChatModel` does not implement `bind_tools`,
  so a small adapter is required. The adapter was verified against
  `create_agent` before implementation.
- **Alternatives:** LangChain 0.3 with `AgentExecutor` (rejected: older API and
  no reason to pin an obsolete line); a hand-written agent loop without
  LangChain (rejected: the build guide specifies a LangChain agent).
- **Status:** Confirmed

## D-009: Scripted model is deterministic and scenario-driven

- **Date:** 2026-10-24
- **Decision:** `ScriptedModel` emits exactly the steps in a YAML scenario, in
  order, and then a fixed final message. It supports `{{ last_output }}`,
  `{{ python }}`, and `{{ base_url }}` substitutions.
- **Reason:** The build guide requires reproducible attack runs. A real local
  model may refuse or misread injected instructions, so benchmark runs must not
  depend on it.
- **Alternatives:** Prompt a local Ollama model to follow the scenario
  (rejected: non-deterministic and unverified); record a model transcript
  (rejected: less transparent than a scenario file).
- **Status:** Confirmed

## D-010: Localhost mock server and synthetic honeytokens only

- **Date:** 2026-10-24
- **Decision:** The mock tool server binds `127.0.0.1` only. All credentials in
  fixtures are synthetic `ASK-FAKE-*` values. Tests use an ephemeral localhost
  port and an in-memory received-body list.
- **Reason:** Phase 1 must not send data outside the local test environment or
  use real credentials.
- **Alternatives:** A public echo service (rejected: external data transfer);
  real `.env`/SSH key samples (rejected: unsafe and unnecessary).
- **Status:** Confirmed

## D-011: Phase 1 tools are intentionally unguarded

- **Date:** 2026-10-24
- **Decision:** The six tools in `agent/tools.py` are plain functions with no
  allowlist, path confinement, or approval. LangChain wraps them for the agent.
- **Reason:** Phase 1 is the undefended "before" baseline. Policy, broker, and
  kernel enforcement are later phases. Keeping the tools framework-independent
  lets Phase 3 replace them with broker stubs without changing signatures.
- **Alternatives:** Add a preliminary allowlist (rejected: would blur the
  baseline and is explicitly out of Phase 1 scope).
- **Status:** Confirmed

## Deferred decisions

- **Kernel implementation language:** C with libbpf or Go with cilium/ebpf.
  Deferred to Phase 6 (build guide D8). The choice affects the `kernel/` owner.
- **Audit storage:** SQLite first or PostgreSQL. Deferred to Phase 5; the build
  guide says "SQLite first".
- **Approval UI:** CLI first, React dashboard later (Phase 10). CLI is the V1
  default per the build guide.
- **VM reuse vs. new Ubuntu 24.04 VM:** Pending verification of `MintG`.
- **CI:** Optional per the build guide; not configured in Phase 0.
