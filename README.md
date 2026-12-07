# agui-replay-ledger

**Make streaming AG-UI agent runs crash-safe, tenant-isolated, and tamper-evident in a single SQLite file.**

`agui-replay-ledger` combines HMAC-SHA256 scope-bound replay cursors, an append-only hash-chained event ledger, zero-payload audit receipts, and standardized sandbox permission profiles using only Python 3.11+ stdlib (`hmac`, `hashlib`, `sqlite3`, `base64`, `json`) and `pydantic`.

[![CI](https://github.com/MarkLernReBar/agui-replay-ledger/actions/workflows/ci.yml/badge.svg)](https://github.com/MarkLernReBar/agui-replay-ledger/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Tests: 277 passed](https://img.shields.io/badge/tests-277%20passed-brightgreen)
![Dependencies: pydantic + stdlib](https://img.shields.io/badge/deps-pydantic%20%2B%20stdlib-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)

![agui-replay-ledger demo](assets/demo.gif)

[Watch full-resolution MP4](assets/demo.mp4)

## Why standard approaches break

| Failure mode | What naive setups do | What agui-replay-ledger guarantees mechanically |
| --- | --- | --- |
| Dropped 5G or mobile SSE connections | Hold stream buffers only in memory or Redis pub/sub. A reconnect restarts the run from scratch, drops the tail, or duplicates events. | Persists every event in one SQLite file (`SQLiteLedger`) with monotonic per-run sequence numbers and idempotent `event_id` appends (`IdempotencyConflictError` on mismatched reuse). `replay_from_cursor` resumes from the exact committed position. |
| Guessable `run_id` values leaking transcripts | Trust client offsets like `?after=42` or raw `run_id` query parameters. One missing check exposes another tenant's transcript. | Signs every cursor with HMAC-SHA256 over `(tenant_id, principal_id, thread_id, run_id, sequence, event_id, issued_at)` and filters every ledger query on all four scope coordinates. |
| Error-message enumeration of foreign runs | Return different errors for expired, forbidden, malformed, and unknown cursors so callers can probe which runs exist. | `ReplayCursorSigner.verify` raises one identical `ReplayCursorError("Replay cursor is invalid or expired.")` for tampered, expired, malformed, and foreign-scope tokens. |
| Silent ledger edits after a run | Store run history in mutable rows where a script or bug can `UPDATE` or `DELETE` past events silently. | SQLite triggers abort `UPDATE` and `DELETE` on the event table, and every row records a SHA-256 chain hash verified by `verify_chain`. |
| Audit logs leaking prompts and secrets | Archive full prompts, tool arguments, and headers into retention logs, creating a second credential exposure point. | `ReceiptProjector` builds `agui-run-receipt.v1` receipts from ledger metadata alone, hashes all references with keyed `HMAC-SHA256` (`ReferenceHasher`), and never loads event payloads. |

## Verify in 30 seconds

Install, run the 277-test suite, and execute the offline demo with zero API keys and no database server:

```bash
git clone https://github.com/MarkLernReBar/agui-replay-ledger.git
cd agui-replay-ledger
python3 -m pip install -e ".[dev]"

# End-to-end proof: SQLite ledger, signed cursor resume, cross-tenant rejection,
# sandbox profiles, zero-payload receipt, and SHA-256 chain verification
PYTHONPATH=src python3 examples/demo.py

# Full test, lint, and type-check gates
pytest -q
ruff check src tests examples
mypy src --ignore-missing-imports
```

Captured output from `PYTHONPATH=src python3 examples/demo.py`:

```text
1. Record a multi-event agent run into a SQLite ledger
  events committed : 11
  terminal         : sequence 11 (completed)
  ok  sequences are monotonic 1..11

3. Resume from the cursor
  seq  8  TEXT_MESSAGE_CONTENT   ebee59e18974
  seq  9  TEXT_MESSAGE_END       6bb27eac2cba
  seq 10  STEP_FINISHED          fe1ec7c6e782
  seq 11  RUN_FINISHED           405236f33aac
  ok  resume returns exactly the remaining events
  ok  resume is idempotent

4. Reject replays that must not succeed
  cross-tenant  : ReplayCursorError: Replay cursor is invalid or expired.
  tampered      : ReplayCursorError: Replay cursor is invalid or expired.
  malformed     : ReplayCursorError: Replay cursor is invalid or expired.
  ok  the failure text is identical and non-enumerating
  ok  a foreign scope sees no events

6. Project a redacted audit receipt
  ok  receipt schema version
  ok  receipt chain is verified
  ok  receipt carries no raw payload values
  ok  receipt carries no raw identifiers

7. Verify the tamper-evident chain
  chain verified   : True
  rows checked     : 11
  ok  hash chain re-derives cleanly

ALL 30 CHECKS PASSED
```

Or install directly from GitHub:

```bash
pip install "git+https://github.com/MarkLernReBar/agui-replay-ledger.git"
```

## Architecture

A run commits once to the ledger, resumes through an unforgeable cursor, and projects to a payload-free receipt.

```mermaid
flowchart LR
    A["RunScope<br/>tenant, principal,<br/>thread, run"] --> B["Append-Only Ledger<br/>monotonic seq, idempotent<br/>per-run SHA-256 hash chain"]
    B --> C["Signed Scope-Bound<br/>Replay Cursor<br/>HMAC-SHA256, constant-time compare"]
    C --> D["Resumable Tail<br/>replay_from_cursor<br/>exact committed position"]
    B --> E["Redacted Audit Receipt<br/>allowlisted fields<br/>hashes, never payloads"]
```

### Quickstart API

Write events to `SQLiteLedger`, mint a cursor per SSE frame, verify it against the caller's scope on reconnect, and replay the remaining tail:

```python
from agui_replay_ledger import (
    ReplayCursorError,
    ReplayCursorSigner,
    RunScope,
    SQLiteLedger,
)

scope = RunScope.of(
    tenant_id="tenant-northwind",
    principal_id="principal-42",
    thread_id="thread-7",
    run_id="run-0001",
)

signer = ReplayCursorSigner(secret=b"<32 random bytes from your secret store>")
ledger = SQLiteLedger("agent-runs.sqlite3")  # or InMemoryLedger()

# 1. Write the stream. The ledger assigns monotonic sequence numbers.
ledger.append(scope=scope, event_type="RUN_STARTED", event_id="ev-1",
              payload={"type": "RUN_STARTED"})
ledger.append(scope=scope, event_type="TEXT_MESSAGE_START", event_id="ev-2",
              payload={"type": "TEXT_MESSAGE_START", "messageId": "m1", "role": "assistant"})
ledger.append(scope=scope, event_type="TEXT_MESSAGE_CONTENT", event_id="ev-3",
              payload={"type": "TEXT_MESSAGE_CONTENT", "messageId": "m1", "delta": "hi"})
ledger.append(scope=scope, event_type="TEXT_MESSAGE_END", event_id="ev-4",
              payload={"type": "TEXT_MESSAGE_END", "messageId": "m1"})
ledger.append(scope=scope, event_type="RUN_FINISHED", event_id="ev-5",
              payload={"type": "RUN_FINISHED"}, is_terminal=True,
              terminal_status="completed")

# 2. Send a cursor with each SSE frame (for example as `id: <cursor>`).
event = ledger.get_event(scope=scope, sequence=1, event_id="ev-1")
token = signer.sign(
    tenant_id=scope.tenant_id, principal_id=scope.principal_id,
    thread_id=scope.thread_id, run_id=scope.run_id,
    sequence=event.sequence, event_id=event.event_id,
)

# 3. On reconnect, verify against the caller's own scope, then replay the tail.
try:
    cursor = signer.verify(
        token,
        tenant_id=scope.tenant_id,
        principal_id=scope.principal_id,
        thread_id=scope.thread_id,
        run_id=scope.run_id,
    )
except ReplayCursorError:
    # One message for tampered, expired, malformed, and foreign scopes alike.
    raise

for row in ledger.replay_from_cursor(scope=scope, cursor=cursor):
    print(row.sequence, row.event_type, row.payload)
```

Project an audit receipt you can log, retain, and share without exposing prompts or tool arguments:

```python
from agui_replay_ledger import ReceiptProjector, ReferenceHasher

projector = ReceiptProjector(ledger, hasher=ReferenceHasher(receipt_secret))
receipt = projector.project(
    scope=scope,
    runtime_identity={"provider": "anthropic", "model": "claude-sonnet-4"},
)
print(receipt.to_dict())  # hashes and counts only, never prompts or tool args
```

### Signed scope-bound cursors

A raw `?after=42` offset is a claim the client makes about your database. If the server trusts it, a client can increment offsets until a replay returns rows and enumerate active runs. Distinct error responses ("expired", "forbidden", "not found") create the same oracle.

A signed cursor moves the claim back to the server. The signed payload binds all four scope coordinates plus sequence, event ID, and `issued_at`. Verification runs a constant-time HMAC-SHA256 check plus four scope checks and fails flat with one message:

```text
ReplayCursorError: Replay cursor is invalid or expired.
```

Forged signatures, expired tokens, malformed strings, and foreign tenants produce that exact error and disclose nothing about whether a run exists. See [docs/protocol.md](docs/protocol.md) for the wire format and ordered verification steps.

### Module responsibilities

| Module | Responsibility | Mechanical guarantee |
| --- | --- | --- |
| `cursor.py` | Mint and verify replay cursors | HMAC-SHA256 over canonical bytes, constant-time compare, signed timestamp, full scope binding, single non-enumerating error |
| `ledger.py` | Store and replay events | Monotonic per-run sequence, idempotent `event_id` append, SQLite append-only triggers, per-run SHA-256 hash chain, scope-filtered reads only |
| `receipts.py` | Project audit receipts | Allowlisted fields, keyed `HMAC-SHA256` reference hashes, payloads never loaded, `redact_value()` preview scrubbing |
| `permissions.py` | Enforce sandbox profiles | Three profiles, validated absolute globs, declaration-order first match, immutable `/skills/**` guard, default deny |

### Ledger guarantees

- **Monotonic sequence.** `sequence` starts at 1 and increments by 1 per run inside the insert transaction under a per-run write lock so concurrent writers cannot duplicate or skip numbers.
- **Idempotent append.** Re-appending the same `event_id` with identical content returns the existing row. Reusing an `event_id` with different content raises `IdempotencyConflictError` instead of overwriting history.
- **Append-only storage.** SQLite triggers abort `UPDATE` and `DELETE` on the event table, and the Python API exposes no mutation method.
- **Tamper-evident hash chain.** Every row commits `chain_hash(n) = SHA-256(chain_hash(n-1) || n || event_id || payload_hash)` from an empty genesis predecessor. `verify_chain(scope=...)` re-derives the full chain and reports the first divergence caused by any out-of-band edit.
- **Tenant isolation.** Every read filters on `(tenant_id, principal_id, thread_id, run_id)`. There is no "list all runs" method and no cross-scope fallback.

### Standardized sandbox permission profiles

| Profile | Reads | Writes |
| --- | --- | --- |
| `read_only` | Everywhere | Denied everywhere |
| `workspace_write` | Workspace root and `/skills/**` | Workspace root only (`.env` denied) |
| `contract_workspace_write` | Workspace root, contract root, and `/skills/**` | Workspace and contract roots (`.env` denied) |

Rules evaluate in declaration order where the first match wins. Approved skill assets under `/skills/**` are guarded first (write denied, read allowed) so later writable roots cannot unlock them. Globs must be absolute, reject `..` traversal and control characters, and match against lexically normalized concrete paths so `/workspace/../secret` resolves as `/secret`.

```python
from agui_replay_ledger import PermissionConfig, build_permission_rules, check_path

rules = build_permission_rules(
    PermissionConfig(
        profile="workspace_write",
        workspace_root="/srv/agent/**",
    )
)
check_path(rules, "/srv/agent/out.txt", "write").allowed  # True
check_path(rules, "/srv/agent/.env", "write").allowed     # False
check_path(rules, "/etc/passwd", "read").allowed          # False
```

You can also load profiles from environment variables with `AGUI_AGENT_PERMISSION_PROFILE`, `AGUI_AGENT_PERMISSION_WORKSPACE_ROOT`, `AGUI_AGENT_PERMISSION_CONTRACT_ROOT`, and `AGUI_AGENT_PERMISSION_REQUIRE_PROFILE`.

### Zero-payload audit receipts and redaction

`ReceiptProjector` reads only ledger metadata (sequences, event types, hashes, timings, and counts). Event payloads are never loaded into memory, so prompts, tool arguments, and headers cannot enter a receipt. Identifiers and free text (such as terminal reasons) become keyed `HMAC-SHA256` hashes via `ReferenceHasher` so operators can correlate logs without storing raw PII. Runtime identity validates against an allowlist and rejects unknown keys. Callers that need bounded previews can pass text through `redact_value()`, which strips bearer tokens, `key=value` secrets, and known token prefixes while capping depth, breadth, and length. See [docs/protocol.md#receipt-schema](docs/protocol.md#receipt-schema) for every field and [SECURITY.md](SECURITY.md) for the security boundary.

### Non-goals

- **Not a message broker.** The ledger is the durable source of truth, not the live transport.
- **Not a multi-writer distributed store.** `SQLiteLedger` runs in a single file. For a shared multi-host store, implement the `EventLedger` abstract interface against your database.
- **Not cursor encryption.** Cursors are signed, not encrypted. A client can inspect its own position and scope but cannot alter either.
- **Not a retention scheduler.** Pruning old runs remains under application control.

<!-- PORTFOLIO_STACK_START -->
## Part of the Proof-Carrying Agents stack

This repository belongs to **Layer 2. Zero-secret security, streams, and verified actions** in Mark Lerner's open-source [Proof-Carrying Agents portfolio](https://github.com/MarkLernReBar). Every repository replaces prompt guesswork with a mechanical check you can verify offline.

| Repository | Mechanical guarantee |
| --- | --- |
| [outbound-claim-guard](https://github.com/MarkLernReBar/outbound-claim-guard) | Zero-LLM fail-closed prompt-leak and span-based numeric claim-grounding firewall for AI outbound copy |
| [crm-effect-dag](https://github.com/MarkLernReBar/crm-effect-dag) | Compile-approve-execute DAG planner for multi-object CRM mutations with leases, schema-tolerant batching, and zero-PII readbacks |
| [agent-mandate-gateway](https://github.com/MarkLernReBar/agent-mandate-gateway) | Bounded autonomous-agent pilot mandates, unforgeable capability gateway, cursor-pinned discovery, and two-phase usage accounting |
| [webhook-floor-auth](https://github.com/MarkLernReBar/webhook-floor-auth) | Zero-dependency downgrade-proof multi-scheme webhook signature verifier with monotonic security floors |
| [federated-tenant-auth-edge](https://github.com/MarkLernReBar/federated-tenant-auth-edge) | Unicode-proven federated SSO domain admission, host-tenant anti-loop pinning, and pure custom-auth MFA state machine |
| [mcp-grant-proxy](https://github.com/MarkLernReBar/mcp-grant-proxy) | Zero-secret multi-tenant stdio MCP proxy with single-use HMAC grants and 3D pre-flight cost reservation |
| [tool-refusal-boundary](https://github.com/MarkLernReBar/tool-refusal-boundary) | Zero-echo structural tool validation refusals and Unicode 15.1 secret admission |
| **agui-replay-ledger** (this repo) | HMAC-signed resume cursors and hash-chained SQLite AG-UI stream ledger |
| [django-tenant-outbox](https://github.com/MarkLernReBar/django-tenant-outbox) | Multi-tenant Django outbox with pre-effect authority, two-phase idempotency, DLQ reconciliation, cadence algebra, and RLS reaping |
| [verified-agent-actions](https://github.com/MarkLernReBar/verified-agent-actions) | SHA-256 pinned approved copy and closed-loop destination readback verification |
| [slack-agent-surface](https://github.com/MarkLernReBar/slack-agent-surface) | Zero-dep TypeScript Slack Block Kit validator, double-tap firewall, and session streaming |
| [scene-cue-video](https://github.com/MarkLernReBar/scene-cue-video) | Contract-bound narrated video scene prop resolver, TTS cue alignment, and TypeScript offscreen measurement runtime |

Explore all 6 layers and the complete 50-repository architecture map on the [MarkLernReBar profile](https://github.com/MarkLernReBar).
<!-- PORTFOLIO_STACK_END -->

## License

MIT. See [LICENSE](LICENSE).
