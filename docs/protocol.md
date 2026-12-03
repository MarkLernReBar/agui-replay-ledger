# Protocol: cursors, ledger, receipts, permissions

This document is the normative description of the four surfaces. It is written so an
independent implementation can be checked against this one.

- [Cursor token format](#cursor-token-format)
- [Scope binding](#scope-binding)
- [Non-enumerating validation](#non-enumerating-validation)
- [Ledger](#ledger)
- [Receipt schema](#receipt-schema)
- [Permission profiles](#permission-profiles)
- [Constants](#constants)

---

## Cursor token format

A replay cursor is an opaque, URL-safe ASCII string. Clients MUST treat it as opaque and MUST
send it back unchanged.

```
token      = body_b64 "." signature_b64
body_b64   = base64url(payload_json)          with '=' padding removed
signature_b64 = base64url(HMAC-SHA256(key, payload_json_bytes))   with '=' padding removed
payload_json_bytes = JSON, keys sorted, separators "," and ":", ensure_ascii, UTF-8
```

Base64url uses the URL-safe alphabet (`-` and `_`); padding is stripped and MUST be restored
before decoding. A token with a length above 4096 characters is rejected before any decoding.

### Payload

| Key | Type | Meaning |
| --- | --- | --- |
| `v` | int | schema version, currently `1` |
| `iat` | int | issue time, seconds since the Unix epoch |
| `tid` | string | tenant id |
| `pid` | string | principal (user or membership) id |
| `thid` | string | thread id |
| `rid` | string | run id |
| `seq` | int | ledger sequence, `>= 1` |
| `eid` | string | ledger event id at that sequence |

The key set MUST be exactly these eight keys. A payload with an extra or missing key is
rejected even if the signature is valid. String values MUST be non-empty, at most 160
characters, and unchanged by whitespace normalization.

### Signing derivation

The signing key is derived from the secret for domain separation:

```
key = HMAC-SHA256(secret, "agui-replay-ledger:cursor:" + salt)
```

The default salt is `agui-replay-ledger.cursor.v1`. A cursor signed under one salt does not
verify under another, even with the same secret, so one secret may serve several purposes. The
secret MUST be at least 16 bytes; a random 32-byte value is recommended. Weak secrets are
refused at construction time, not at verification time.

### Verification algorithm

Verification MUST perform these steps in this order and MUST return the same failure for every
one of them:

1. Reject a non-string token.
2. Trim surrounding whitespace; reject an empty token or one longer than 4096 characters.
3. Split on `.`; require exactly two parts.
4. Base64url-decode both parts; reject on any decode error.
5. Compute `HMAC-SHA256(key, body_bytes)` and compare with
   `hmac.compare_digest(expected, provided)`. **This happens before parsing the body**, so a
   forged token never reaches the JSON decoder.
6. Parse the body as JSON. Require an object with exactly the eight documented keys.
7. Require `v == 1`, `iat` an integer, `seq` an integer `>= 1`, and the four scope fields plus
   `eid` to be non-empty, bounded strings.
8. Age check: reject if `iat > now + clock_skew_seconds` (a future timestamp beyond tolerated
   clock skew) or if `now - iat > max_age_seconds`.
9. Scope check: compare `(tid, pid, thid, rid)` with the caller's own scope using a
   constant-time comparison over a joined byte string.

Defaults: `max_age_seconds = 86400` (24 hours), `clock_skew_seconds = 60`.

A verified cursor is an authenticated claim that `eid` was committed at `seq` in `rid` for the
given scope. It is not proof that the row still exists; the ledger re-checks that
([cursor-anchored replay](#cursor-anchored-replay)).

---

## Scope binding

The authenticated scope is the tuple

```
(tenant_id, principal_id, thread_id, run_id)
```

and a cursor additionally binds the position `(sequence, event_id)`. All six coordinates are
inside the signed body. There is no separate "tenant" or "user" parameter that is not covered by
the signature, and verification requires the caller to supply all four scope coordinates — a
missing or malformed coordinate is itself a generic failure.

Guidance:

- `tenant_id` is the isolation boundary. Never resolve it from a request body when an
  authenticated context already carries it.
- `principal_id` is the acting person or membership. Binding it means one member of a tenant
  cannot replay another member's run by guessing a run id.
- `thread_id` keeps the cursor meaningful if run ids are reused per thread.
- `run_id` plus `(sequence, event_id)` is the actual position.

A cursor is therefore not transferable: the same run id in two tenants produces two
incompatible cursors.

---

## Non-enumerating validation

Every cursor failure raises one exception type with one message:

```
ReplayCursorError: Replay cursor is invalid or expired.
```

This is a security invariant, not a style choice:

- A distinguishable "expired" answer tells an attacker the token was once valid, hence that the
  run and scope exist.
- A distinguishable "wrong tenant" answer turns the endpoint into an existence oracle.
- A distinguishable "malformed signature" answer separates a token in the wild from a guess.

Implementations MUST NOT include the token, the scope, the run id, or the specific failing step
in the message. Callers that need to diagnose their own integration should log the failure
locally with a correlation id, never echo it to the client.

The same invariant applies at the ledger boundary: a foreign scope yields *no rows*, not an
error naming the mismatch, for read operations. Writes and cursor-anchored replays — where the
caller has already proven ownership of a cursor — do raise a typed mismatch error, because there
is no enumeration surface left once the caller holds a valid signed cursor for the scope.

---

## Ledger

### Row

| Column | Type | Notes |
| --- | --- | --- |
| `tenant_id` | TEXT | part of the primary key |
| `principal_id` | TEXT | part of the primary key |
| `thread_id` | TEXT | part of the primary key |
| `run_id` | TEXT | part of the primary key |
| `sequence` | INTEGER | part of the primary key, `>= 1`, contiguous |
| `event_id` | TEXT | unique per tenant |
| `event_type` | TEXT | AG-UI event name, `<= 64` chars |
| `payload` | TEXT | canonical JSON |
| `payload_hash` | TEXT | SHA-256 of the canonical payload |
| `chain_hash` | TEXT | tamper-evident link, see below |
| `is_terminal` | INTEGER | `0` or `1` |
| `terminal_status` | TEXT | `completed`, `error` or `cancelled` when terminal |
| `terminal_reason` | TEXT | free text; hashed before entering a receipt |
| `created_at` | REAL | epoch seconds |

```sql
PRIMARY KEY (tenant_id, principal_id, thread_id, run_id, sequence)
UNIQUE      (tenant_id, event_id)
```

Canonical JSON: keys sorted, `,` and `:` separators, `ensure_ascii=False`, non-finite numbers
refused, payload bounded to 512 KiB. Equal content therefore always hashes equally, regardless of
key order.

### Sequence allocation

`sequence = previous_sequence + 1` is computed inside the same write transaction that inserts the
row, which for SQLite is a `BEGIN IMMEDIATE` transaction. Two concurrent appends to the same run
cannot produce a duplicate or a gap. Sequences start at 1; sequence 0 means "before the first
event" and is only valid as a replay cursor position.

### Idempotent append

`event_id` is the idempotency key, scoped to the tenant. Appending an id that already exists:

- identical `event_type`, `payload_hash`, `is_terminal` and `terminal_status` → return the
  existing row unchanged;
- anything different → `IdempotencyConflictError`.

Reuse across two runs in the same tenant is a conflict. Reuse across tenants is not, because the
uniqueness constraint is `(tenant_id, event_id)`.

### Append-only

```sql
CREATE TRIGGER agent_events_no_update BEFORE UPDATE ON agent_events
  BEGIN SELECT RAISE(ABORT, 'agui ledger is append-only'); END;
CREATE TRIGGER agent_events_no_delete BEFORE DELETE ON agent_events
  BEGIN SELECT RAISE(ABORT, 'agui ledger is append-only'); END;
```

There is no update or delete method on the API. A correction is a new event.

### Hash chain

For sequence `n`, with `H(0) = ""`:

```
chain_hash(n) = SHA-256( chain_hash(n-1) + "|" + n + "|" + event_id + "|" + payload_hash )
```

`verify_chain(scope=...)` walks a run in sequence order, requires contiguous numbers starting at
1, re-derives each link and reports the first divergence as
`ChainVerification(ok=False, checked=k, first_bad_sequence=n, reason=...)`.

Because the chain covers only `sequence`, `event_id` and `payload_hash`, it is identical across
backends and across clock differences. It detects modification, reordering, insertion and
deletion within a run; it is not a signature and does not prove who wrote the row.

### Lifecycle grammar

Appends are validated against the canonical AG-UI lifecycle before they are committed.

| Event | Rule |
| --- | --- |
| `RUN_STARTED` | must be the first event; may appear once |
| `RUN_FINISHED` / `RUN_ERROR` | must be terminal; only these may terminate |
| `RUN_ERROR` | must settle the run as `error` |
| `RUN_FINISHED` | no open text-message, step or tool lifecycle may remain |
| `TEXT_MESSAGE_START` | one per `messageId`; opens it |
| `TEXT_MESSAGE_CONTENT` | requires an open `messageId` |
| `TEXT_MESSAGE_END` | requires an open `messageId`; closes it |
| `STEP_STARTED` / `STEP_FINISHED` | one open step per `stepName` |
| `TOOL_CALL_START` / `TOOL_CALL_ARGS` / `TOOL_CALL_END` / `TOOL_CALL_RESULT` | args require `started`, end requires `started`, result requires `ended` |

If a payload carries a `type` key it must equal `event_type`. Any event after a terminal event
raises `TerminalRunError`.

### Replay

```
events(scope=..., after_sequence=k, limit=n)     -> rows with sequence > k, ordered, n <= 1000
metadata(scope=..., after_sequence=k, limit=n)   -> the same rows without payloads
```

`after_sequence > latest` raises `ReplaySequenceError` rather than returning an empty list, so a
stale position is visible to the caller instead of looking like "the run ended".

### Cursor-anchored replay

`replay_from_cursor(scope, cursor, limit)` requires a *verified* cursor, then:

1. the cursor's scope must equal the requested scope, else `ScopeMismatchError`;
2. `cursor.sequence` must not exceed the committed latest, else `ReplaySequenceError`;
3. the committed event at `cursor.sequence` must exist and its `event_id` must equal
   `cursor.event_id`, else `ReplaySequenceError`;
4. return the events after that position.

Step 3 is what turns "a signed position" into "a signed position that is really in this ledger".
A cursor from another database, another replica that never received the row, or a truncated run
is refused rather than silently restarted. Replaying the same cursor twice returns the same
events, so a retried reconnect is safe.

---

## Receipt schema

A receipt is produced from ledger **metadata** only. Implementations MUST NOT read
`payload` while projecting a receipt.

```
schema_version  "agui-run-receipt.v1"
status          terminal_status, else "running" (events exist) or "empty"
terminal        {count, sequence, last_committed_sequence, post_terminal_event_count, reason_hash}
ledger          {event_count, head_chain_hash, chain_verified, chain_checked, event_type_counts}
timings         {first_event_at, last_event_at}         ISO-8601 UTC
cancellation    {requested, settled}
retry           {parent_run_ref_hash}
runtime         {provider, model}
receipts        {context_profile, knowledge, provider_resolution, provider, pre_provider_policy}
correlation     {tenant_ref_hash, principal_ref_hash, thread_ref_hash, run_ref_hash,
                 event_ref_hash, ledger_receipt_ref_hash, readback_ref_hash}
```

JSON field names are camelCase aliases of the snake_case model fields (`last_committed_sequence`
→ `lastCommittedSequence`).

### Redaction rules

- No event payload is read; only counts and hashes derived from metadata appear.
- All identifiers are replaced by keyed references:

  ```
  reference(kind, *values) = HMAC-SHA256(receipt_key, JSON([kind, *values]))   -> 64 hex chars
  ```

- `terminal_reason` and any other free text is hashed, never copied.
- `runtime.provider` must be on the provider allowlist; `runtime.model` must match
  `^[A-Za-z0-9._:/-]{1,128}$`. Anything else becomes `null`.
- `receipt_refs` accepts only `context_profile`, `knowledge`, `provider_resolution`, `provider`
  and `parent_run_ref_hash`, and every value must be a 64-character hex reference or `null`. An
  unknown key is refused, so raw data cannot be smuggled into a receipt through an extra field.
- `runtime_identity` accepts only `provider` and `model`; an unknown key is refused.

`receipt_digest(receipt)` is SHA-256 over the canonical JSON of the receipt, for chaining or
comparison.

### Pre-provider policy decision

A receipt may carry a re-derivable record of the authority check made immediately before provider
I/O.

```
schema_version    "agui.pre-provider-policy.v1"
decision          "allow"
decision_point    "worker_pre_provider"
tenant_active     true
principal_active  true
membership_active true
run_membership_match true
capability_active true
decision_ref_hash reference("pre-provider-policy", tenant_id, run_id, schema_version, decision,
                            decision_point, tenant_active, principal_active,
                            membership_active, run_membership_match, capability_active)
```

Exactly these nine keys. A missing key, a `false` value, a different `decision_point`, or a
`decision_ref_hash` that does not re-derive is refused, so a stored decision cannot be edited
after the fact without detection. `mint_policy_decision()` builds a valid one; once the record
exists, `assert_policy_decision_holds()` raises `PermissionError` if it no longer validates.

### Redaction primitives (for previews only)

`redact_value(value)` and `redact_text(text)` are provided for callers that must show a bounded
preview of a payload (for example tool arguments in a UI):

| Rule | Behavior |
| --- | --- |
| Sensitive key | key normalized (lowercase, non-alphanumerics removed) equals or ends with `apikey`, `authorization`, `cookie`, `credential`, `password`, `privatekey`, `secret`, `signingkey`, `token` → value becomes `[redacted]` |
| Bearer | `Bearer <token>` → `Bearer [redacted]` |
| Inline assignment | `secret=…`, `token: …`, `password = …` → value becomes `[redacted]` |
| Token shapes | `sk-…`, `gh[pousr]_…`, `xox[a-z]-…`, three-segment JWT → `[redacted]` |
| Bounds | depth 6, 40 items per collection, 20 000 source chars, 1 000 output chars |
| JSON strings | a string that parses as JSON is recursively redacted and re-serialized |
| Markup | tags and control characters are stripped |

These primitives are a defense in depth for *previews*. The receipt itself never needs them
because it never reads payload content.

---

## Permission profiles

Three profiles are defined.

`read_only` (default)

| # | Operations | Paths | Mode |
| --- | --- | --- | --- |
| 1 | write | `/skills/**` | deny |
| 2 | read | `/skills/**` | allow |
| 3 | read | `/**` | allow |
| 4 | write | `/**` | deny |

`workspace_write`

| # | Operations | Paths | Mode |
| --- | --- | --- | --- |
| 1 | write | `/skills/**` | deny |
| 2 | read | `/skills/**` | allow |
| 3 | read, write | `<workspace>/.env`, `<workspace>/**/.env` | deny |
| 4 | read, write | `<workspace_root>` | allow |
| 5 | read, write | `/**` | deny |

`contract_workspace_write`

| # | Operations | Paths | Mode |
| --- | --- | --- | --- |
| 1 | write | `/skills/**` | deny |
| 2 | read | `/skills/**` | allow |
| 3 | read, write | `<workspace>/.env`, `<workspace>/**/.env`, `<contract>/.env`, `<contract>/**/.env` | deny |
| 4 | read, write | `<contract_root>`, `<workspace_root>` | allow |
| 5 | read, write | `/**` | deny |

Defaults: `workspace_root = /workspace/**`, `contract_root = /contracts/**`,
`approved_skills_root = /skills/**`.

### Evaluation

Rules are evaluated in declaration order; the **first** rule whose paths match the request path
and whose operations include the request operation decides the outcome. If no rule matches, the
result is `deny` with `default = true`. This mirrors the declaration-order resolution used by
Deep-Agents-style filesystem permission lists and makes the skill guard unweakenable: it sits
before any writable root, so a later `allow` cannot re-open it.

### Glob grammar

- Must be absolute, at most 256 characters.
- Must not contain `..`, control characters, backslashes, or empty segments (`//`).
- Must not end with a separator (except the root `/`).
- `*` and `?` match within one path segment.
- `**` matches zero or more path segments, so `/workspace/**` also matches `/workspace` itself.

Concrete paths are normalized lexically first (`posixpath.normpath` after ensuring a leading `/`),
so `/workspace/../secret` is checked as `/secret`. A trailing separator and duplicate separators
are removed.

### Configuration validation

| Condition | Result |
| --- | --- |
| profile not one of the three | issue |
| `require_profile` set with an empty profile | issue |
| writable profile with `workspace_root` of `/**` or `/` | issue |
| `contract_workspace_write` with `contract_root` of `/**` or `/` | issue |
| contract root equal to workspace root | issue |
| `read_only` | warning that writes are denied |

`build_permission_rules(config)` returns the safe `read_only` list when the configuration is
invalid and `require_profile` is false, and raises `PermissionConfigError` when
`require_profile` is true. An invalid configuration never silently widens access.

---

## Constants

| Constant | Value |
| --- | --- |
| cursor schema version | `1` |
| default cursor max age | 86400 s |
| default clock skew | 60 s |
| max cursor length | 4096 chars |
| minimum secret length | 16 bytes |
| max identifier length | 160 chars |
| max event type length | 64 chars |
| max payload size | 512 KiB |
| replay limit bounds | 1 … 1000 (default 500) |
| receipt schema | `agui-run-receipt.v1` |
| policy schema | `agui.pre-provider-policy.v1` |
| perm profiles | `read_only`, `workspace_write`, `contract_workspace_write` |
