# Phase 0 Verification

This file records observed results only. An item is marked **VERIFIED** only if
the command was actually run and its output observed. Everything else is
**NOT VERIFIED**.

Date of record: 2026-10-24
Host used for repository work: Windows 11 (PowerShell 5.1)

## Windows development host (observed)

| Check | Result | Status |
|---|---|---|
| Operating system | Windows 11 Home Single Language 10.0.26300, 64-bit | VERIFIED |
| Git | 2.51.0.windows.1 | VERIFIED |
| Python (Windows) | 3.13.5 (Anaconda), pip 25.1 | VERIFIED |
| pytest (Windows) | 8.3.4 | VERIFIED |
| `make` | Not installed on Windows | VERIFIED (absent) |
| `gcc` / `clang` / `docker` | Not installed on Windows | VERIFIED (absent) |
| VirtualBox | 7.2.4 r170995 installed | VERIFIED |

## Linux / Ubuntu 24.04 LTS prerequisites (NOT VERIFIED)

No command in this section has been run inside the target Ubuntu VM.

| Check | Expected | Status |
|---|---|---|
| Ubuntu release | 24.04 LTS | NOT VERIFIED |
| Kernel version | Supported kernel for BPF LSM | NOT VERIFIED |
| `/sys/kernel/security/lsm` contains `bpf` | `bpf` present in list | NOT VERIFIED |
| `CONFIG_BPF_LSM` in kernel config | `=y` | NOT VERIFIED |
| `/sys/kernel/btf/vmlinux` present | Present (CO-RE) | NOT VERIFIED |
| cgroup v2 mounted (`cgroup2fs`) | `stat -fc %T /sys/fs/cgroup` -> `cgroup2fs` | NOT VERIFIED |
| `bpftool` installed and can list programs | `bpftool prog list` succeeds | NOT VERIFIED |
| `build-essential`, Clang, LLVM | Installed | NOT VERIFIED |
| `libbpf-dev` headers | `/usr/include/bpf/libbpf.h` present | NOT VERIFIED |
| `linux-tools` for running kernel | `bpftool` version matches kernel | NOT VERIFIED |
| Python 3.11 or newer | >= 3.11 | NOT VERIFIED |
| `pip`, `venv` | Working | NOT VERIFIED |
| Git | Installed | NOT VERIFIED |
| Docker | Daemon running, user in `docker` group | NOT VERIFIED |
| `make` | Installed | NOT VERIFIED |
| VM snapshot | Taken after verification | NOT TAKEN |

## Phase 0 repository checks (run on Windows, 2026-10-24)

| Check | Command | Observed result | Status |
|---|---|---|---|
| Git repository initialized | `git init -b main` | Empty repository created on branch `main`; no commits | VERIFIED |
| `pyproject.toml` parses | `python -c "tomllib.load(...)"` | name `agentsentry`, requires-python `>=3.11`, dev extras `pytest`, `ruff` | VERIFIED |
| Makefile recipes use tabs | `Select-String -Pattern "^\t" Makefile` | All 8 recipe lines use tabs | VERIFIED |
| Smoke tests | `python -m pytest` | 3 passed in 0.02s (Python 3.13.5, pytest 8.3.4) | VERIFIED (Windows only) |
| Lint | `python -m ruff check .` | Ruff is not installed on Windows; command not run | NOT RUN |
| `make test` | `make test` | `make` is not installed on Windows | NOT RUN |
| Linux acceptance | `make setup`, `make test`, `make lint` inside Ubuntu | Not executed; no VM access | NOT VERIFIED |

The Windows pytest run is a supplementary check only. It does not satisfy the
Phase 0 acceptance criterion, which requires `make test` to pass inside the
target Ubuntu 24.04 LTS VM.

## Files created in Phase 0

- `agent/.gitkeep`
- `bench/.gitkeep`
- `kernel/.gitkeep`
- `ui/.gitkeep`
- `sentry/__init__.py`
- `tests/test_smoke.py`
- `docs/decisions.md`
- `docs/phase0-verification.md`
- `pyproject.toml`
- `Makefile`
- `.gitignore`

The existing `AgentSentry_Build_Guide.md` and `AgentSentry_Project.md` were not
modified.
