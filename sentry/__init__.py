"""AgentSentry sentry package.

Phase 3 provides contract canonicalization/hashing, strict policy loading, the
deterministic policy engine, shared safety checks, authenticated Unix-socket
transport, a user-space broker, and a separate-process tool executor.

This is user-space mediation, not kernel enforcement. This package still
contains no eBPF or BPF LSM code, approval manager, RiskChain, audit writer,
advisor, or dashboard. A policy-allowed program can still do anything the
worker user can do until Phase 6/7 adds the kernel boundary.
"""

__version__ = "0.0.0"
