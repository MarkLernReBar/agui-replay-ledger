# agui-replay-ledger

Make streaming AG-UI / agent runs **replayable**, **tenant-isolated** and **auditable** — with
no web framework, no ORM and no database server.

An agent run is a stream of events. Three things go wrong with that in production:

1. **A connection drops mid-stream.** The client reconnects and either re-renders from the
   start, loses the tail, or silently resumes at the wrong position.
2. **A run identifier leaks.** A client asks for `run_id=...` and, if ids are guessable or
   echoes are unchecked, reads another tenant's transcript.
3. **Nobody can reconstruct what happened.** Nobody wants a second copy of prompts and tool
   arguments, and once one exists it is a credential-discovery surface.

This package is the small, dependency-light layer that fixes all three:

- **HMAC-signed, timestamped, scope-bound replay cursors.** The client holds an opaque token
  that names a committed ledger position. It cannot be moved, extended past its expiry, or
  pointed at another tenant — and every rejection is one indistinguishable error.
- **An append-only event ledger.** SQLite (a single file) or in-memory, with monotonic
  sequence numbers, idempotent append keyed on a stable event id, an aborted-on-`UPDATE`
  guarantee, and a per-run hash chain for tamper evidence.
- **Redacted run receipts.** A read-only audit projection that hashes references and never
  reads event payload content, so the receipt can be logged, shared and retained.
- **Standard sandbox permission profiles.** `read_only`, `workspace_write` and
  `contract_workspace_write`, with validated path globs, first-match evaluation and an
  immutable guard on approved skill assets.

Standard library `hmac`, `hashlib`, `sqlite3`, `base64`, `json` plus `pydantic` for the typed
shapes. Nothing else.


## Demo Video

[![Watch agui-replay-ledger demo](assets/demo-poster.png)](assets/demo.mp4)

*[Watch the 15-second interactive product demo (MP4)](assets/demo.mp4)*

## How it fits together

A run is written once, then read back through a cursor the client cannot forge or aim.

```mermaid
flowchart LR
    A["RunScope<br/>tenant · principal<br/>thread · run"] --> B["Append-Only Ledger<br/>monotonic seq · idempotent<br/>per-run hash chain"]
    B --> C["Signed Scope-Bound<br/>Replay Cursor<br/>HMAC-SHA256 · constant-time compare"]
    C --> D["Resumable Tail<br/>replay_from_cursor<br/>exact committed position"]
    B --> E["Redacted Audit Receipt<br/>allowlisted fields<br/>hashes, never payloads"]
```

## Install

```bash
pip install "git+https://github.com/MarkLernReBar/agui-replay-ledger.git"
# or, from a checkout:
pip install -e ".[dev]"
```

Python 3.11+.

## Quickstart

```python
from agui_replay_ledger import (
    ReplayCursorSigner, ReplayCursorError, RunScope, SQLiteLedger,
)

scope = RunScope.of(
    tenant_id="tenant-northwind",
    principal_id="principal-42",
    thread_id="thread-7",
    run_id="run-0001",
)

signer = ReplayCursorSigner(secret=b"<32 random bytes from your secret store>")
ledger = SQLiteLedger("agent-runs.sqlite3")          # or InMemoryLedger()

# 1. Write the stream. Sequence numbers are assigned by the ledger.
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

# 2. Send a cursor with each SSE frame (e.g. `id: <cursor>`).
event = ledger.get_event(scope=scope, sequence=1, event_id="ev-1")
token = signer.sign(
    tenant_id=scope.tenant_id, principal_id=scope.principal_id,
    thread_id=scope.thread_id, run_id=scope.run_id,
    sequence=event.sequence, event_id=event.event_id,
)

# 3. On reconnect, verify against the caller's own scope, then replay the tail.
try:
    cursor = signer.verify(token, tenant_id=scope.tenant_id,
                           principal_id=scope.principal_id,
                           thread_id=scope.thread_id, run_id=scope.run_id)
except ReplayCursorError:
    # One message for tampered, expired, malformed and foreign scopes alike.
    raise

for row in ledger.replay_from_cursor(scope=scope, cursor=cursor):
    print(row.sequence, row.event_type, row.payload)
```

Then produce a receipt you can actually keep:

```python
from agui_replay_ledger import ReceiptProjector, ReferenceHasher

projector = ReceiptProjector(ledger, hasher=ReferenceHasher(receipt_secret))
receipt = projector.project(scope=scope,
                            runtime_identity={"provider": "anthropic",
                                              "model": "claude-sonnet-4"})
print(receipt.to_dict())   # hashes and counts only — no prompt, no tool args
```

Run the end-to-end demo, which proves all of the above including the cross-tenant rejection:

```bash
PYTHONPATH=src python3 examples/demo.py
```

## Why a signed cursor instead of `?after=42`

An offset is a claim the client makes about your data. If the server trusts it, the client can
enumerate: change `after` until the replay is not empty, and you have learned that a run
exists. If the server answers "expired" versus "forbidden" versus "not found", the error itself
enumerates.

A cursor moves the claim to the server. The signed body carries the whole scope and the exact
committed position, so verification is a local HMAC check plus an equality check on four
coordinates, and the failure mode is deliberately flat:

```
ReplayCursorError: Replay cursor is invalid or expired.
```

Identical for a forged signature, an expired token, a malformed string and a foreign tenant.
Nothing about the run is disclosed, including whether it exists. See
[docs/protocol.md](docs/protocol.md) for the byte format and the ordered verification steps.

## What each module does

| Module | Responsibility | Guarantee |
| --- | --- | --- |
| `cursor.py` | Mint and verify replay cursors | HMAC-SHA256 over a canonical body, constant-time compare, timestamp inside the signed body, full scope binding, one non-enumerating error |
| `ledger.py` | Store and replay events | Monotonic sequence per run, idempotent append, append-only triggers, per-run hash chain, scope-filtered reads only |
| `receipts.py` | Project audit receipts | Allowlisted fields, keyed reference hashes, payloads never loaded, credential-shaped text redaction for previews |
| `permissions.py` | Describe sandbox permissions | Three profiles, validated globs, declaration-order first match, immutable skill guard, default deny |

## Ledger guarantees

**Monotonic sequence.** `sequence` starts at 1 and increments by one per run; it is computed
inside the same transaction that inserts the row, under a per-run write lock, so concurrent
writers cannot duplicate or skip a number.

**Idempotent append.** `event_id` is the stable protocol identifier. Appending the same id with
identical content returns the existing row, so a retried HTTP handler cannot duplicate the
stream. Reusing an id with *different* content raises `IdempotencyConflictError` instead of
silently overwriting.

**Append-only.** SQLite triggers abort `UPDATE` and `DELETE` on the event table. There is no
update path in the API at all.

**Tamper-evident.** Every row carries

```
chain_hash(n) = SHA-256(chain_hash(n-1) ‖ n ‖ event_id ‖ payload_hash)
```

with the empty string as the genesis predecessor. `verify_chain(scope=...)` re-derives it and
reports the first divergence. It is a detection mechanism, not a repair mechanism: if a row was
changed out of band, the run is reported unverified.

**Tenant-isolated.** Every read filters on `(tenant_id, principal_id, thread_id, run_id)`. There
is no "list all runs" call and no cross-scope fallback — a foreign scope simply yields no rows.

## Permission profiles

| Profile | Reads | Writes |
| --- | --- | --- |
| `read_only` | everywhere | denied everywhere |
| `workspace_write` | workspace root + `/skills/**` | workspace root only; `.env` denied |
| `contract_workspace_write` | workspace + contract roots + `/skills/**` | workspace + contract roots; `.env` denied |

Rules are evaluated in declaration order and the first match wins, matching the way
Deep-Agents-style filesystem permission engines resolve overlapping rules. Approved skill assets
are guarded **first** (write denied, read allowed), so a later writable workspace root cannot
make them writable.

Globs are absolute, may not traverse (`..`), may not contain control characters, and use `**` to
cross directory separators. Concrete paths are normalized lexically before matching, so
`/workspace/../secret` is evaluated as `/secret` and cannot escape a narrowed root.

```python
from agui_replay_ledger import PermissionConfig, build_permission_rules, check_path

rules = build_permission_rules(PermissionConfig(
    profile="workspace_write",
    workspace_root="/srv/agent/**",
))
check_path(rules, "/srv/agent/out.txt", "write").allowed   # True
check_path(rules, "/srv/agent/.env", "write").allowed      # False
check_path(rules, "/etc/passwd", "read").allowed           # False
```

Configuration can come from the environment:
`AGUI_AGENT_PERMISSION_PROFILE`, `AGUI_AGENT_PERMISSION_WORKSPACE_ROOT`,
`AGUI_AGENT_PERMISSION_CONTRACT_ROOT`, `AGUI_AGENT_PERMISSION_REQUIRE_PROFILE`.

## Receipts, redaction and references

A receipt is a *projection* over ledger metadata: sequences, event types, hashes and counts. It
never opens an event payload, so a prompt, a tool argument or a header cannot travel through it.
Identifiers and free text (such as a terminal reason) are replaced by keyed
`HMAC-SHA256` references under a receipt key, which is what lets you join a receipt to logs and
traces without exposing the value.

Runtime identity is allowlisted (provider must be on a list, model must match a shape), unknown
keys are refused, and a pre-provider policy decision must match a strict schema and re-derive its
own reference hash. For callers that genuinely need a bounded preview of a payload,
`redact_value()` strips bearer tokens, `key=value` secrets and known token shapes, and caps
depth, breadth and length.

Full field-by-field schema: [docs/protocol.md#receipt-schema](docs/protocol.md#receipt-schema).

## Testing and development

```bash
ruff check src tests examples
pytest -v
PYTHONPATH=src python3 examples/demo.py
```

The suite covers cursor signing, expiry, tampering and cross-scope rejection; monotonic
sequencing, idempotency and lifecycle grammar; cursor-anchored replay; chain verification
including an out-of-band write; receipt redaction and schema validation; and permission profile
enforcement. Both ledger backends run the same behaviour tests.

## Non-goals

- Not an event bus or a message broker. The ledger is the durable record, not the transport.
- Not a multi-writer distributed ledger. SQLite is a single-file store; for a shared backend,
  implement `EventLedger` against your own database.
- Not encryption. Cursors are signed, not encrypted: a client can read its own position and
  scope, which is why the token is treated as opaque anyway.
- Not a retention policy. Trimming old runs is your decision; the ledger will not do it for you.

## License

MIT — see [LICENSE](LICENSE).
