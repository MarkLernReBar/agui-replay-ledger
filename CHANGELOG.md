# Changelog

All notable changes to `agui-replay-ledger` are recorded here. This project
adheres to [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2025-12-03

First public release. Four pieces that fit together to make a streaming
AG-UI / agent run replayable, tenant-isolated and auditable, with no web
framework, no ORM and no database server.

### Added

- **Replay cursors** (`cursor.py`). HMAC-SHA256 signed, timestamped,
  scope-bound position tokens. The full `(tenant_id, principal_id,
  thread_id, run_id, sequence, event_id)` claim lives inside the signed
  body; verification is a local constant-time signature check plus an
  equality check on the four scope coordinates. Every rejection — forged,
  expired, malformed, wrong schema version or foreign scope — raises the
  same `ReplayCursorError` with one non-enumerating message. Minimum
  secret length is 16 bytes; a random 32-byte value is recommended.
- **Event ledger** (`ledger.py`). Append-only SQLite and in-memory
  backends sharing one behaviour surface. Monotonic per-run sequence
  numbers allocated inside the insert transaction, idempotent append keyed
  on `event_id` (identical content returns the existing row,
  `IdempotencyConflictError` on reuse with different content), SQLite
  triggers that abort `UPDATE` and `DELETE`, a per-run
  `SHA-256` hash chain re-derived by `verify_chain()`, a strict lifecycle
  grammar, and scope-filtered reads only.
- **Redacted audit receipts** (`receipts.py`). A read-only projection over
  ledger metadata that never loads event payloads. Allowlisted runtime
  identity, keyed `HMAC-SHA256` references for identifiers and free text,
  strict validation of a pre-provider policy decision, and a bounded
  `redact_value()` preview path that strips bearer tokens, `key=value`
  secrets and known token shapes.
- **Sandbox permission profiles** (`permissions.py`). `read_only`,
  `workspace_write` and `contract_workspace_write`, with validated absolute
  globs (no `..`, no control characters, `**` crosses separators),
  declaration-order first-match evaluation, an immutable guard on approved
  skill assets, and explicit `.env` denies inside writable roots.
- `py.typed` marker and inline types, published under PEP 561 so downstream
  type checkers see the package as typed.
- Typed protocol reference and byte formats in
  [docs/protocol.md](docs/protocol.md).
- End-to-end demo in [examples/demo.py](examples/demo.py) proving scoped
  append, cursor replay, cross-tenant rejection, tamper detection, redacted
  receipts and permission enforcement.
- Continuous integration across Python 3.11, 3.12, 3.13 and 3.14 running
  `ruff`, `mypy`, `pytest`, the demo, and a wheel build.

[0.1.0]: https://github.com/MarkLernReBar/agui-replay-ledger/releases/tag/v0.1.0
