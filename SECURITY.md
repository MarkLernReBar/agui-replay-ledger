# Security Policy

`agui-replay-ledger` sits on the boundary between a streaming agent run and
the clients that reconnect to it. The properties below are deliberate design
choices, and they are the ones a report should be measured against.

## Reporting a vulnerability

Report privately through GitHub's
[security advisories](https://github.com/MarkLernReBar/agui-replay-ledger/security/advisories/new)
rather than a public issue. Please include the affected version, a minimal
reproduction, and the impact you believe is reachable. Expect an
acknowledgement within a few days. We will credit reporters who want credit
and will coordinate disclosure timing with you.

## Supported versions

The project is pre-1.0. Security fixes land on `main` and are released as a
new patch or minor version; only the latest release is supported.

## Design properties

### HMAC scope binding

A replay cursor is not an offset the client can move. The signed body binds
all four scope coordinates and the exact committed position:

```
tenant_id · principal_id · thread_id · run_id · sequence · event_id
```

The signature is `HMAC-SHA256` over a canonical body under a key derived
from the caller's secret. Verification takes the caller's *own* scope and
requires the decoded body to match it coordinate for coordinate, so a token
minted for one tenant cannot be replayed against another even if it is a
valid signature. See
[docs/protocol.md#verification-algorithm](docs/protocol.md#verification-algorithm).

### Non-enumerating errors

Verification failure is deliberately flat. A forged signature, an expired
token, a truncated or malformed string, an unknown schema version and a
foreign scope all raise the same `ReplayCursorError` with the same message.
An attacker probing with guessed tokens learns nothing about whether a run
exists, who owns it, or why a token was rejected. The error is not an oracle.

### Constant-time comparison

Every signature check uses `hmac.compare_digest`, not `==`, including the
pre-provider policy reference check in the receipt path. There is no
data-dependent early exit on signature material.

### Payload-free receipts

A receipt is a projection over ledger *metadata* — sequence numbers, event
types, hashes and counts. It never opens an event payload, so a prompt, a
tool argument or an authorization header cannot travel through it. Identifiers
and free text (such as a terminal reason) are replaced by keyed `HMAC-SHA256`
references, runtime identity is allowlisted, and unknown keys are refused.
Where a caller genuinely needs a bounded preview, `redact_value()` strips
bearer tokens, `key=value` secrets and known token shapes and caps depth,
breadth and length.

## Operational requirements

These are on the operator, not the library:

- **Use a real secret.** The cursor secret must be at least
  `MIN_SECRET_BYTES` (16) bytes and should be a random 32-byte value from a
  secret store. A short or low-entropy secret weakens the signature.
- **Rotate with overlap.** Cursors are valid for
  `DEFAULT_CURSOR_MAX_AGE_SECONDS` (24 hours) by default and cannot be
  re-signed without the key. Rotate the secret only when existing cursors
  may expire, or run dual verification during the overlap window.
- **Keep the receipt key separate.** The receipt reference key should be a
  different secret from the cursor signing key, so disclosure of one does
  not compromise the other.
- **Treat cursors as opaque.** They are signed, not encrypted: a client can
  read back its own position and scope. Do not place anything else in them.
- **Protect the ledger file.** SQLite triggers make out-of-band writes to the
  event table *detectable* through `verify_chain()`, not impossible. The file
  still needs filesystem-level protection.

## Out of scope

- Not a confidentiality mechanism. Cursors are signed, not encrypted.
- Not encryption at rest for the ledger. Use filesystem or volume
  encryption.
- Not a multi-writer distributed ledger. SQLite is a single-file store; a
  shared backend is the operator's to implement against `EventLedger`.
- Not a retention or deletion policy.
- Vulnerabilities in `pydantic` or CPython itself — report those upstream.
