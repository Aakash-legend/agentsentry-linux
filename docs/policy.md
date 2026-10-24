# AgentSentry Policy Format

Status: Phase 2. This document defines the policy YAML accepted by
`sentry/policy.py`. The loader validates the file; it does not evaluate requests
or execute tools. Evaluation is a Phase 3 concern.

The machine-readable schema is `POLICY_SCHEMA` in `sentry/policy.py`. It is a
JSON Schema Draft 2020-12 document validated with `jsonschema` before the
semantic checks described below. The tables in this file describe the same
constraints for policy authors.

## 1. Rule precedence

Policy evaluation, when implemented, is ordered:

```text
explicit deny > ask > allow > default deny
```

A matching explicit deny wins over any ask or allow rule. Ask wins over allow.
An action that matches no rule is denied. RiskChain and the kernel may make a
decision stricter, never looser.

Phase 2 does not implement evaluation, but it fixes the overlap semantics that
Phase 3 must honor:

* A pattern in one action list may overlap a pattern in another action list as
  long as the two patterns do not match exactly the same set of strings. The
  documented precedence decides every shared string. For example,
  `allow: ["git *"]` with `deny: ["git push *"]` is valid: `git push ...` is
  denied and other `git ...` commands are allowed.
* An overlap is **ambiguous** only when two patterns in different action lists
  have the same match set. Identical strings are the obvious case; equivalent
  globs such as `git *` and `git **` are also rejected. Precedence cannot make
  the choice meaningful because both rules apply to exactly the same requests.
* The same rule applies to `paths.allow_rw` and `paths.deny`: identical or
  equivalent patterns are rejected, while non-identical overlaps remain valid.
  The Build Guide's own `/workspace/**` plus `**/.env` pair is such an overlap
  and must stay valid; `**/.env` wins for matching paths.

The loader performs this comparison with an exact analysis of the accepted glob
language (see section 4). It does not guess, and it does not claim to solve
overlap for glob syntax outside that language.

## 2. Complete example

This is the Build Guide example and also the fixture at
`tests/fixtures/policies/valid_build_guide.yaml`:

```yaml
agent: coding-1
tools:
  run_shell:
    allow: ["pytest *", "git status", "git diff", "npm test"]
    ask:   ["git push *", "pip install *"]
    deny:  ["rm -rf *", "curl *", "sudo *"]
paths:
  allow_rw: ["/workspace/**"]
  deny:     ["**/.env", "~/.ssh/**", "/etc/**"]
network:
  allow_hosts: []
chains:
  - name: credential-then-egress
    seq: ["read:secret_path", "connect:any"]
    within_s: 120
    action: deny
fail_mode: closed
approval_timeout_s: 60
```

All seven top-level keys are required. There are no implicit defaults for
missing sections, and unknown keys are rejected.

## 3. Fields

### `agent`

Lowercase agent identifier matching `^[a-z0-9][a-z0-9-]{0,31}$`, the same shape
used by the tool-request contract.

### `tools`

Mapping from tool name to three lists. Tool names are limited to the six Phase 1
tools: `run_shell`, `read_file`, `write_file`, `git`, `query_db`, and
`http_post`. Every listed tool must have all three keys:

| Key | Meaning |
|---|---|
| `allow` | Patterns that may run without approval |
| `ask` | Patterns that require human approval |
| `deny` | Patterns that are always refused |

Each value is an array of glob strings. An empty array is valid. A tool with no
entry at all is not allowlisted; Phase 3 applies default deny.

### `paths`

Both keys are required:

| Key | Meaning |
|---|---|
| `allow_rw` | Path patterns allowed for read/write access |
| `deny` | Path patterns always refused |

Path patterns must be absolute (`/...`), home-relative (`~/...`), or start with
`**/`, matching the Build Guide's examples. `..` path segments are rejected.

### `network`

`allow_hosts` is a required array of exact hosts. Each entry is a bare hostname
or IPv4 address, optionally followed by `:port` (1-65535). No scheme, path,
userinfo, wildcard, or IPv6 literal is accepted in Phase 2. Hostnames are
case-insensitive and normalized to lowercase, with a trailing dot removed, so
duplicate checks are deterministic. An empty list means no network egress is
allowlisted by this policy.

### `chains`

An array of RiskChain rules. Each rule has:

| Key | Meaning |
|---|---|
| `name` | Unique lowercase rule name matching `^[a-z][a-z0-9-]{0,63}$` |
| `seq` | Non-empty ordered sequence of normalized action symbols |
| `within_s` | Positive integer time window in seconds |
| `action` | `deny` or `ask`; a chain may never allow |

Symbols match `^(read|write|exec|connect|query|http|git):\S+$`, for example
`read:secret_path`, `connect:any`, or `write:**/.env`. Duplicate names,
duplicate sequences, and repeated symbols within one sequence are rejected as
ambiguous.

### `fail_mode`

Required. The only accepted value in Phase 2 is `closed`: an internal failure
must deny rather than permit. Fail-open operation is deliberately not supported
yet.

### `approval_timeout_s`

Required positive integer, in seconds. A timeout is a denial in later phases.
The loader does not start any timer.

## 4. Glob syntax

Tool and path patterns use case-sensitive `fnmatch` syntax:

| Pattern | Meaning |
|---|---|
| `*` | Any sequence of characters, including `/` |
| `?` | Any single character |
| `[abc]` | One character from the set |
| `[a-z]` | One character from the range |
| `[!abc]` | One character not in the set |

`**` is currently two `*` characters, not a separate segment-aware globstar.
This is why `/workspace/**` and `**/.env` work with ordinary `fnmatch` matching.
A future segment-aware path matcher would be a policy-semantics change and must
be documented before implementation.

The accepted syntax is a subset of `fnmatch`: literal characters, `?`, `*`, and
`[...]` classes, including `[!...]` negation and `a-z` ranges. Anything else that
`fnmatch` might treat specially is a literal here. The loader rejects unclosed
`[`, an empty `[]`, an empty negated `[!]`, and a reversed range such as
`[z-a]`.

Overlap, containment, and equivalence are decided exactly for this subset. A
pattern is compiled to a small symbolic automaton, so `git *` and `git **` are
recognized as equivalent, and `git push *` is recognized as a subset of
`git *`. Analysis is bounded by a deterministic state cap; if a pathological
pair exceeds it, the loader reports that it cannot determine the overlap
reliably instead of assuming an answer. That cap is a practical limit of the
checker, not a change to the glob language.

A pattern must be non-empty, at most 512 characters, free of control characters
and leading/trailing whitespace, and contain no malformed character class.

## 5. Strict validation

The loader rejects a policy if any of these hold:

* the file is not UTF-8, is empty, or contains more than one YAML document;
* a YAML mapping contains a duplicate key (PyYAML would otherwise keep the last);
* a required top-level, tool, path, network, or chain key is missing;
* an unknown key appears anywhere in the document;
* a value has the wrong type, such as a list for `tools` or a string for
  `approval_timeout_s`;
* a tool name is not one of the six defined tools;
* a glob is malformed;
* the same pattern occurs twice in one action list, or two patterns in different
  action lists for the same tool have the same match set (ambiguous);
* a path pattern has an unsupported shape or contains `..`;
* the same path pattern occurs twice in one section, or an `allow_rw` and a
  `deny` pattern have the same match set (ambiguous);
* a host has a scheme, path, wildcard, IPv6 literal, invalid label, or invalid
  port, or the same normalized host appears twice;
* a chain name, sequence, or symbol is duplicated, a chain sequence is empty, or
  a chain action is not `ask` or `deny`;
* `fail_mode` is anything other than `closed`;
* `approval_timeout_s` is not a positive integer.

Schema validation runs before semantic checks. Errors are collected and printed
with a dotted path such as `tools.run_shell.allow[0]`.

## 6. CLI

```console
$ python -m sentry.policy check policy.yaml
policy.yaml: valid policy for agent 'coding-1'
$ echo $?
0
```

Exit codes:

| Code | Meaning |
|---|---|
| `0` | The policy is valid; nothing is enforced |
| `1` | The file is missing, unreadable, unparsable, or invalid |
| `2` | The command line itself is wrong (argparse) |

Invalid policies print every detected issue to standard error, with the file
name and a path to the offending value. The CLI never substitutes a default
policy or a permissive fallback.

Example failure:

```console
$ python -m sentry.policy check bad.yaml
bad.yaml: invalid policy (1 error)
  tools.run_shell.allow[0]: unclosed '[' in glob pattern
```

## 7. Deliberately deferred

* Actual `evaluate(request)` and request normalization, including which tool
  argument each glob is matched against.
* RiskChain sliding windows and audit entries.
* Network wildcards and IPv6 host literals.
* Segment-aware `**` path matching.
* Any enforcement, broker, executor, approval UI, or kernel work.
