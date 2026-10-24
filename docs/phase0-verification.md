# Phase 0 Verification

This file records observed results only. An item is marked **VERIFIED** only if the command was actually run and its output was observed. Everything else is **NOT VERIFIED** or **NOT RUN**, as appropriate.

**Date of record:** 2026-10-24  
**Windows development host:** Windows 11 Home Single Language, PowerShell 5.1  
**Linux test VM:** Linux Mint 22.3 (Zena), Ubuntu 24.04-based  
**Linux kernel:** `6.14.0-37-generic`

## 1. Windows development host

| Check | Result | Status |
|---|---|---|
| Operating system | Windows 11 Home Single Language 10.0.26300, 64-bit | VERIFIED |
| Git | 2.51.0.windows.1 | VERIFIED |
| Python (Windows) | 3.13.5 (Anaconda), pip 25.1 | VERIFIED |
| pytest (Windows) | 8.3.4 | VERIFIED |
| `make` | Not installed on Windows | VERIFIED (absent) |
| `gcc` / `clang` / `docker` | Not installed on Windows at initial verification | VERIFIED (absent at that time) |
| VirtualBox | 7.2.4 r170995 installed | VERIFIED |

## 2. Linux VM and kernel prerequisites

The following checks were run inside the Linux Mint VM.

| Check | Observed result | Status |
|---|---|---|
| Linux distribution | Linux Mint 22.3 (Zena), Ubuntu 24.04-based | VERIFIED |
| Kernel version | `6.14.0-37-generic` | VERIFIED |
| BPF LSM kernel configuration | `CONFIG_BPF_LSM=y` | VERIFIED |
| cgroup BPF kernel configuration | `CONFIG_CGROUP_BPF=y` | VERIFIED |
| Kernel BTF configuration | `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_DEBUG_INFO_BTF_MODULES=y` | VERIFIED |
| BPF LSM active at runtime | `/sys/kernel/security/lsm` includes `bpf` after GRUB configuration and reboot | VERIFIED |
| BPF LSM program type | `eBPF program type lsm is available` | VERIFIED |
| cgroup v2 | `stat -fc %T /sys/fs/cgroup` returned `cgroup2fs` | VERIFIED |
| BPF filesystem | `/sys/fs/bpf` mounted as type `bpf` | VERIFIED |
| Security filesystem | `/sys/kernel/security` mounted as type `securityfs` | VERIFIED |
| Kernel BTF availability | `/sys/kernel/btf/vmlinux` readable; `bpftool btf list` showed `vmlinux` | VERIFIED |
| Relevant LSM hook symbols | BTF output showed `bpf_lsm_file_open`, `bpf_lsm_bprm_check_security`, and `bpf_lsm_socket_connect` | VERIFIED |
| Kernel lockdown | `/sys/kernel/security/lockdown` showed `[none] integrity confidentiality` | VERIFIED |
| `bpftool` | Installed; feature probe and program/link listing succeeded | VERIFIED |
| Clang and LLVM | Installed | VERIFIED |
| `libbpf-dev` and development libraries | Installed; standalone BPF program compiled and linked successfully | VERIFIED |
| Linux tools for running kernel | `bpftool` version reported `v7.6.0 using libbpf v1.6` after installing matching kernel tools | VERIFIED |
| Python | Python 3.12.3 | VERIFIED |
| Git | Git 2.43.0 | VERIFIED |
| Make | GNU Make 4.3 | VERIFIED |
| Python virtual environment | Project `.venv` created successfully by `make setup` | VERIFIED |
| Docker daemon running | Not checked in the recorded outputs | NOT VERIFIED |
| User membership in `docker` group | Not checked in the recorded outputs | NOT VERIFIED |
| VirtualBox snapshot after verification | No snapshot confirmation recorded | NOT VERIFIED |

### BPF LSM activation

Initially, `/sys/kernel/security/lsm` did not include `bpf`. The GRUB configuration was updated to include a BPF LSM parameter, and the VM was rebooted. A subsequent observed output included:

`lockdown,capability,landlock,yama,apparmor,bpf,ima,evm`

This confirmed that BPF LSM was active at runtime. The current active list retains the other listed LSMs.

## 3. Standalone BPF LSM smoke test

A standalone test was created under `~/agentsentry-bpf-smoke`, outside the AgentSentry repository. It used a minimal `lsm/file_open` program that returned the previous LSM decision without denying file access.

| Check | Observed result | Status |
|---|---|---|
| Kernel type header generation | `vmlinux.h` generated from `/sys/kernel/btf/vmlinux` | VERIFIED |
| BPF source compilation | `smoke.bpf.c` compiled into `smoke.bpf.o` | VERIFIED |
| Loader compilation | `smoke.c` compiled and linked against libbpf | VERIFIED |
| BPF object load | Loader reported successful load and attachment | VERIFIED |
| LSM attachment | `bpftool prog list` showed `agentsentry_smoke_file_open` as an LSM program | VERIFIED |
| Link verification | `bpftool link list` showed an LSM link associated with program ID 724 | VERIFIED |
| Cleanup | After Ctrl+C, the program search and link listing returned no output | VERIFIED |

**Scope limitation:** This smoke test verified loading, attachment, and cleanup of a custom BPF LSM program. It did not implement file-access logging, deny rules, cgroup-scoped AgentSentry policies, or the AgentSentry risk engine.

## 4. Phase 0 repository checks

The repository was cloned into the Linux VM from:

`https://github.com/Aakash-legend/agentsentry-linux.git`

The Linux repository working tree was reported clean immediately after cloning.

| Check | Command | Observed result | Status |
|---|---|---|---|
| Git repository | `git status` | On branch `main`, up to date with `origin/main`, working tree clean at time of check | VERIFIED |
| Project setup | `make setup` | Installed AgentSentry in editable mode and installed development dependencies, including pytest and Ruff | VERIFIED |
| Linux smoke tests | `make test` | `3 passed in 0.03s` | VERIFIED |
| Linux lint | `make lint` | `All checks passed!` | VERIFIED |
| Windows smoke tests | `python -m pytest` | 3 passed in 0.02s using Python 3.13.5 and pytest 8.3.4 | VERIFIED (Windows only) |
| Windows Ruff lint | `python -m ruff check .` | Ruff was not installed on Windows at the initial check | NOT RUN at that time |
| Docker-based tests | No Docker test run recorded | Not executed | NOT VERIFIED |

The Linux `make test` and `make lint` results satisfy the recorded Python repository checks inside the VM. They do not prove that AgentSentry runtime enforcement is implemented.

## 5. Files created in the original Phase 0 foundation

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

The original `AgentSentry_Build_Guide.md` and `AgentSentry_Project.md` were not modified as part of the initial Phase 0 foundation.

The standalone smoke-test files are located separately in `~/agentsentry-bpf-smoke` and are not part of the repository file list above.

## 6. Remaining Phase 0 items

- [ ] Verify Docker daemon status and the required user/group access, if Docker is required by the current Phase 0 guide.
- [ ] Take and confirm a VirtualBox snapshot after the verified environment setup.
- [ ] Review all Phase 0 acceptance criteria in `AgentSentry_Build_Guide.md` and confirm that each is supported by observed evidence.
- [ ] Commit and push this updated verification record to the repository.

**Current conclusion:** The Linux VM's core BPF LSM prerequisites, standalone BPF LSM load/attach/cleanup smoke test, Python setup, three repository tests, and lint checks have been verified. Phase 0 should only be marked fully complete after the remaining acceptance criteria in the build guide have been reviewed and resolved.