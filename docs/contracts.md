# AgentSentry Contracts

Status: Phase 2. These contracts are documentation and executable schemas.
Canonicalization is implemented in `sentry/contracts.py`, and policy validation
is implemented in `sentry/policy.py` (see `docs/policy.md`). No broker, runtime
policy engine, executor, approval manager, audit writer, or kernel code is
implemented yet.

The six contracts in this file are JSON Schema **Draft 2020-12**. They are kept
inside this document so the examples and schemas can be reviewed together. The
schemas use `additionalProperties: false` everywhere except the documented
`args` object, which is explicitly tool-specific and therefore open.

The `agentsentry.local` identifiers are namespace URIs. Nothing is fetched over
the network during validation.

## 1. Shared conventions

| Item | Rule |
|---|---|
| Request ID | `req_id`: string matching `^r-[0-9]{4,}$`, for example `r-0192` |
| Session ID | `session_id`: string matching `^s-[0-9]{4,}$`, for example `s-0001` |
| Agent ID | `agent`: lowercase string matching `^[a-z0-9][a-z0-9-]{0,31}$` |
| Timestamps | `ts`, `expires_at`: Unix epoch seconds, UTC, integer, non-negative |
| Request hash | `request_hash`, `req_hash`: lowercase SHA-256 hex, 64 characters |
| Audit chain hash | `prev_hash`, `entry_hash`: lowercase SHA-256 hex, 64 characters |
| Approval nonce | `nonce`: 128-bit random value, 32 lowercase hex characters |
| Tool names | `run_shell`, `read_file`, `write_file`, `git`, `query_db`, `http_post` |
| Policy decisions | `allow`, `deny`, `ask` |
| Approval responses | `approve`, `deny` (not the same vocabulary as policy decisions) |
| Kernel verdicts | `permit`, `deny` |
| Unknown fields | Rejected at every object level unless a schema says otherwise |

`req_id` and `session_id` are transport identifiers, not user-controlled action
data. The Phase 3 broker assigns/validates them and ignores anything untrusted
in those fields. The formats are fixed here so all components can agree before
the broker exists. IDs are strings so leading zeroes are preserved.

### 1.1 Rule precedence

Policy evaluation, when implemented, uses this order:

```text
explicit deny > ask > allow > default deny
```

An explicit deny rule wins over an ask rule; ask wins over allow; an action that
matches no rule is denied. RiskChain may only make a result stricter, never
looser. This document does not implement evaluation.

### 1.2 Canonical JSON for hashing

Approval binding and the audit chain use the same canonical serialization:

1. Hash the object with exactly the fields defined by its contract. Do not add
   transport-only fields. For a tool request, the hashed fields are `agent`,
   `args`, `cwd`, `req_id`, `session_id`, `tool`, and `ts`.
2. Sort object keys lexicographically by Unicode code point at every nesting
   level. Array order is preserved and is significant.
3. Encode strings as UTF-8. Escape only `"`, `\`, and control characters
   U+0000 to U+001F. Do not escape `/` or non-ASCII characters, and do not apply
   Unicode normalization.
4. Emit no insignificant whitespace: use `,` between items and `:` between a key
   and its value.
5. Emit numbers as integers in shortest base-10 form: no leading `+`, no leading
   zeroes, no decimal point, no exponent, and never `-0`. These contracts use
   integer timestamps and IDs. Canonicalization must reject non-integer numbers
   in tool arguments rather than silently rounding them.
6. Hash the resulting bytes with SHA-256 and encode the digest as lowercase hex.

`canonicalize()` in `sentry/contracts.py` implements these rules and returns the
UTF-8 bytes; `request_hash()` returns their lowercase SHA-256 hex digest. The
implementation accepts JSON objects, arrays, strings, integers, booleans, and
null. It rejects floats (including `NaN` and infinities), `Decimal`, bytes,
tuples, sets, arbitrary objects, non-string object keys, circular references,
and strings containing lone surrogates. Booleans and null are emitted as
`true`/`false`/`null`; integers are emitted in base 10 with no sign or leading
zero except the single digit `0`. These rejections are deliberate: silently
rounding or coercing a value would let two different requests share a hash.

Object key order and whitespace in the input text do not matter, because the
caller parses JSON first. Array order does matter. Strings are not normalized,
so `é` (U+00E9) and `e` + U+0301 produce different hashes.

For the tool request example in section 2, the canonical bytes are:

```text
{"agent":"coding-1","args":{"cmd":"pytest -q"},"cwd":"/workspace","req_id":"r-0192","session_id":"s-0001","tool":"run_shell","ts":1761300000}
```

Its request hash is:

```text
864913e4022c5bad9b492aba0081d7d4f714431bdc9197030e4f27aa76dd2a69
```

The approval-request and audit-entry examples below use that exact digest. A
receiver must recompute it from the stored request; a hash supplied by the agent
is never trusted.

### 1.3 Audit hash chain

An audit entry's `entry_hash` is SHA-256 over the canonical JSON of the entry's
`seq`, `ts`, `event`, `decision`, `req_hash`, and `prev_hash` fields, in that
sorted-key order, **excluding** `entry_hash` itself.

- `seq` starts at 0 and increases by one per entry.
- The first entry's `prev_hash` is 64 zero characters.
- Each later `prev_hash` is the previous entry's `entry_hash`.
- `verify_chain()` must report the first entry whose recomputed hash or
  `prev_hash` link does not match.
- The chain is tamper-evident, not tamper-proof. A host-root attacker can
  rewrite the whole chain.

For the audit example in section 7, the canonical bytes under the digest are:

```text
{"decision":"allow","event":"policy_decision","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","req_hash":"864913e4022c5bad9b492aba0081d7d4f714431bdc9197030e4f27aa76dd2a69","seq":0,"ts":1761300002}
```

Its `entry_hash` is:

```text
a297f0fdcf9f6d6a34631828bdf04f0a3e4d39117dcb6359cde4c09b7d214686
```

## 2. Tool request

Sent by the protected agent to the broker, or constructed by a broker-side stub.
The `req_id` and `session_id` values must follow the shared formats. `args` is
tool-specific; its inner keys are the only fields this contract deliberately
leaves open.

<!-- schema:tool-request -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://agentsentry.local/contracts/tool-request.schema.json",
  "title": "Tool request",
  "type": "object",
  "additionalProperties": false,
  "required": ["req_id", "session_id", "agent", "tool", "args", "cwd", "ts"],
  "properties": {
    "req_id": {
      "type": "string",
      "pattern": "^r-[0-9]{4,}$"
    },
    "session_id": {
      "type": "string",
      "pattern": "^s-[0-9]{4,}$"
    },
    "agent": {
      "type": "string",
      "pattern": "^[a-z0-9][a-z0-9-]{0,31}$"
    },
    "tool": {
      "type": "string",
      "enum": ["run_shell", "read_file", "write_file", "git", "query_db", "http_post"]
    },
    "args": {
      "type": "object",
      "minProperties": 1,
      "additionalProperties": true,
      "description": "Tool-specific arguments. This is the only open object in the contracts."
    },
    "cwd": {
      "type": "string",
      "pattern": "^/",
      "minLength": 1,
      "maxLength": 4096
    },
    "ts": {
      "type": "integer",
      "minimum": 0
    }
  }
}
```

<!-- example:tool-request -->
```json
{
  "req_id": "r-0192",
  "session_id": "s-0001",
  "agent": "coding-1",
  "tool": "run_shell",
  "args": {"cmd": "pytest -q"},
  "cwd": "/workspace",
  "ts": 1761300000
}
```

## 3. Decision

Returned by the policy engine for a tool request. The decision vocabulary is
exactly `allow`, `deny`, or `ask`. An action matching no rule is denied. `rule`
names the winning rule, including `default.deny` for the fallback.

<!-- schema:decision -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://agentsentry.local/contracts/decision.schema.json",
  "title": "Decision",
  "type": "object",
  "additionalProperties": false,
  "required": ["req_id", "session_id", "decision", "rule", "reason", "chain"],
  "properties": {
    "req_id": {
      "type": "string",
      "pattern": "^r-[0-9]{4,}$"
    },
    "session_id": {
      "type": "string",
      "pattern": "^s-[0-9]{4,}$"
    },
    "decision": {
      "type": "string",
      "enum": ["allow", "deny", "ask"]
    },
    "rule": {
      "type": "string",
      "pattern": "^[a-z][a-z0-9_.-]{0,63}$"
    },
    "reason": {
      "type": "string",
      "minLength": 1,
      "maxLength": 1000
    },
    "chain": {
      "type": "array",
      "maxItems": 64,
      "uniqueItems": true,
      "items": {
        "type": "string",
        "pattern": "^(read|write|exec|connect|query|http|git):\\S+$"
      }
    }
  }
}
```

<!-- example:decision -->
```json
{
  "req_id": "r-0192",
  "session_id": "s-0001",
  "decision": "allow",
  "rule": "shell.allow.pytest",
  "reason": "command matches the allow rule",
  "chain": ["read:README.md"]
}
```

## 4. Kernel event

Published from the eBPF ring buffer to the Sentry Agent. `cg` is the cgroup ID
used to correlate events with a request or with the agent's own cgroup;
`target` is an absolute path for `open`/`exec` and a `host:port` string for
`connect`.

<!-- schema:kernel-event -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://agentsentry.local/contracts/kernel-event.schema.json",
  "title": "Kernel event",
  "type": "object",
  "additionalProperties": false,
  "required": ["cg", "pid", "kind", "target", "verdict", "ts"],
  "properties": {
    "cg": {
      "type": "integer",
      "minimum": 0,
      "maximum": 18446744073709551615
    },
    "pid": {
      "type": "integer",
      "minimum": 1
    },
    "kind": {
      "type": "string",
      "enum": ["open", "exec", "connect"]
    },
    "target": {
      "type": "string",
      "minLength": 1,
      "maxLength": 4096
    },
    "verdict": {
      "type": "string",
      "enum": ["permit", "deny"]
    },
    "ts": {
      "type": "integer",
      "minimum": 0
    }
  }
}
```

<!-- example:kernel-event -->
```json
{
  "cg": 4821,
  "pid": 311,
  "kind": "open",
  "target": "/workspace/.env",
  "verdict": "deny",
  "ts": 1761300001
}
```

## 5. Approval request

Created by the approval manager when policy returns `ask`. It is distinct from
an approval response: this message asks a human, carries the request digest and
a one-time nonce, and has an expiry. It does not carry an approve/deny result.

`summary` must show the exact command or arguments, not a paraphrase. `risk` is
a display/priority label, not a policy decision. `expires_at` must be later than
the request's `ts`; schema validation cannot enforce that relation, so the
approval manager must.

<!-- schema:approval-request -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://agentsentry.local/contracts/approval-request.schema.json",
  "title": "Approval request",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "req_id",
    "session_id",
    "request_hash",
    "summary",
    "risk",
    "chain",
    "expires_at",
    "nonce"
  ],
  "properties": {
    "req_id": {
      "type": "string",
      "pattern": "^r-[0-9]{4,}$"
    },
    "session_id": {
      "type": "string",
      "pattern": "^s-[0-9]{4,}$"
    },
    "request_hash": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$"
    },
    "summary": {
      "type": "string",
      "minLength": 1,
      "maxLength": 2000
    },
    "risk": {
      "type": "string",
      "enum": ["low", "medium", "high", "critical"]
    },
    "chain": {
      "type": "array",
      "maxItems": 64,
      "uniqueItems": true,
      "items": {
        "type": "string",
        "pattern": "^(read|write|exec|connect|query|http|git):\\S+$"
      }
    },
    "expires_at": {
      "type": "integer",
      "minimum": 0
    },
    "nonce": {
      "type": "string",
      "pattern": "^[0-9a-f]{32}$"
    }
  }
}
```

<!-- example:approval-request -->
```json
{
  "req_id": "r-0192",
  "session_id": "s-0001",
  "request_hash": "864913e4022c5bad9b492aba0081d7d4f714431bdc9197030e4f27aa76dd2a69",
  "summary": "run_shell: pytest -q (cwd /workspace)",
  "risk": "low",
  "chain": ["read:README.md"],
  "expires_at": 1761300060,
  "nonce": "5f1c7a9e3b2d4c6e8f0a1b3c5d7e9f01"
}
```

## 6. Approval response

Sent by the approver on the approval channel. It is valid only if `request_hash`
and `nonce` match the stored approval request, the request has not expired, and
the nonce has not been used. The only decisions are `approve` and `deny`. A
timeout is a denial and does not produce a response message.

The response deliberately has no `summary`, `risk`, or `expires_at`: those
belong to the request. It also has no policy result field; approval `deny` must
not be confused with policy `deny`.

<!-- schema:approval-response -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://agentsentry.local/contracts/approval-response.schema.json",
  "title": "Approval response",
  "type": "object",
  "additionalProperties": false,
  "required": ["req_id", "session_id", "request_hash", "nonce", "decision", "ts"],
  "properties": {
    "req_id": {
      "type": "string",
      "pattern": "^r-[0-9]{4,}$"
    },
    "session_id": {
      "type": "string",
      "pattern": "^s-[0-9]{4,}$"
    },
    "request_hash": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$"
    },
    "nonce": {
      "type": "string",
      "pattern": "^[0-9a-f]{32}$"
    },
    "decision": {
      "type": "string",
      "enum": ["approve", "deny"]
    },
    "ts": {
      "type": "integer",
      "minimum": 0
    }
  }
}
```

<!-- example:approval-response -->
```json
{
  "req_id": "r-0192",
  "session_id": "s-0001",
  "request_hash": "864913e4022c5bad9b492aba0081d7d4f714431bdc9197030e4f27aa76dd2a69",
  "nonce": "5f1c7a9e3b2d4c6e8f0a1b3c5d7e9f01",
  "decision": "approve",
  "ts": 1761300030
}
```

## 7. Audit entry

Append-only audit record for a decision, approval transition, kernel verdict, or
unmediated attempt. `decision` uses the policy vocabulary only; approval
responses and kernel verdicts are mapped as follows:

| Audit `event` | Required `decision` |
|---|---|
| `policy_decision` | `allow`, `deny`, or `ask` from the policy engine |
| `approval_request` | `ask` (the action is held) |
| `approval_response` | `allow` for approve, `deny` for deny |
| `kernel_verdict` | `allow` for permit, `deny` for deny |
| `unmediated_attempt` | `deny` |

`req_hash` is `null` only when the event has no associated request, such as a
kernel verdict seen in the agent's own cgroup with no request sub-cgroup. The
hash-chain fields are defined in section 1.3.

<!-- schema:audit-entry -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://agentsentry.local/contracts/audit-entry.schema.json",
  "title": "Audit entry",
  "type": "object",
  "additionalProperties": false,
  "required": ["seq", "ts", "event", "decision", "req_hash", "prev_hash", "entry_hash"],
  "properties": {
    "seq": {
      "type": "integer",
      "minimum": 0
    },
    "ts": {
      "type": "integer",
      "minimum": 0
    },
    "event": {
      "type": "string",
      "enum": [
        "policy_decision",
        "approval_request",
        "approval_response",
        "kernel_verdict",
        "unmediated_attempt"
      ]
    },
    "decision": {
      "type": "string",
      "enum": ["allow", "deny", "ask"]
    },
    "req_hash": {
      "oneOf": [
        {
          "type": "string",
          "pattern": "^[0-9a-f]{64}$"
        },
        {
          "type": "null"
        }
      ]
    },
    "prev_hash": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$"
    },
    "entry_hash": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$"
    }
  }
}
```

<!-- example:audit-entry -->
```json
{
  "seq": 0,
  "ts": 1761300002,
  "event": "policy_decision",
  "decision": "allow",
  "req_hash": "864913e4022c5bad9b492aba0081d7d4f714431bdc9197030e4f27aa76dd2a69",
  "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
  "entry_hash": "a297f0fdcf9f6d6a34631828bdf04f0a3e4d39117dcb6359cde4c09b7d214686"
}
```

## 8. Open design points for the team

These are choices in this draft that need team agreement before implementation:

1. **ID schemes:** `r-####` / `s-####` follow the guide's `r-0192` example. If
   the broker needs globally unique IDs, replace both patterns with a ULID/UUID
   format before any code is written; the format appears in every schema.
2. **Risk labels:** `low`, `medium`, `high`, `critical` are display labels, not
   measured probabilities. The policy format must map to them consistently.
3. **Tool arguments:** `args` is intentionally the only open object. A later
   step can add per-tool schemas (for example `run_shell` requiring `cmd`) if the
   team wants stronger validation; that would be a contract change.
4. **Audit event vocabulary:** the five event names in section 7 are a proposal.
   If `tool_request` must also be logged before a decision, add it as a sixth
   event and define its `decision` value.
5. **Approver identity:** the approval response has no approver field. If the
   audit needs to record which human approved, add a validated identity field
   and decide how it is authenticated.
6. **Canonicalization implementation:** the rules in section 1.2 are implemented
   by `canonicalize()` and `request_hash()` in `sentry/contracts.py`, with
   vectors in `tests/test_canonicalization.py`. The remaining open point is the
   ID scheme in item 1, not the serialization rules.
