"""agui-replay-ledger: replayable, tenant-isolated, auditable agent runs.

Four small pieces that fit together:

``cursor``
    HMAC-SHA256 signed, timestamped, scope-bound replay cursors with a
    deliberately non-enumerating failure mode.
``ledger``
    An append-only SQLite or in-memory event ledger with monotonic
    sequence numbers, idempotent append, a tamper-evident hash chain and
    cursor-based resumable replay.
``receipts``
    A redacted, read-only run audit receipt that hashes references instead
    of leaking prompt or secret payloads.
``permissions``
    Standardized agent sandbox permission profiles with validated path
    globs and declaration-order evaluation.

The package needs no web framework, no ORM and no database server: standard
library ``hmac``/``hashlib``/``sqlite3`` plus pydantic for the typed shapes.
"""

from __future__ import annotations

from .cursor import (
    CURSOR_SCHEMA_VERSION,
    DEFAULT_CURSOR_MAX_AGE_SECONDS,
    ReplayCursor,
    ReplayCursorError,
    ReplayCursorSigner,
    sign_cursor,
)
from .ledger import (
    RUN_ERROR,
    RUN_FINISHED,
    RUN_STARTED,
    ChainVerification,
    EventLedger,
    IdempotencyConflictError,
    InMemoryLedger,
    LedgerError,
    LedgerEvent,
    LedgerEventMeta,
    LifecycleError,
    ReplaySequenceError,
    RunScope,
    RunSummary,
    ScopeMismatchError,
    SQLiteLedger,
    TerminalRunError,
    canonical_payload_hash,
)
from .permissions import (
    CONTRACT_WORKSPACE_WRITE,
    READ_ONLY,
    WORKSPACE_WRITE,
    PathDecision,
    PathGlobError,
    PermissionConfig,
    PermissionConfigError,
    PermissionDeniedError,
    PermissionRule,
    PermissionValidation,
    assert_path_allowed,
    build_permission_rules,
    check_path,
    path_matches_glob,
    validate_path_glob,
    validate_permission_config,
)
from .receipts import (
    RECEIPT_SCHEMA_VERSION,
    ReceiptError,
    ReceiptProjector,
    ReferenceHasher,
    RunReceipt,
    receipt_digest,
    redact_value,
    safe_json,
)
from .scope import ScopeError

__version__ = "0.1.0"

__all__ = [
    "CONTRACT_WORKSPACE_WRITE",
    "CURSOR_SCHEMA_VERSION",
    "DEFAULT_CURSOR_MAX_AGE_SECONDS",
    "READ_ONLY",
    "RECEIPT_SCHEMA_VERSION",
    "RUN_ERROR",
    "RUN_FINISHED",
    "RUN_STARTED",
    "WORKSPACE_WRITE",
    "ChainVerification",
    "EventLedger",
    "IdempotencyConflictError",
    "InMemoryLedger",
    "LedgerError",
    "LedgerEvent",
    "LedgerEventMeta",
    "LifecycleError",
    "PathDecision",
    "PathGlobError",
    "PermissionConfig",
    "PermissionConfigError",
    "PermissionDeniedError",
    "PermissionRule",
    "PermissionValidation",
    "ReceiptError",
    "ReceiptProjector",
    "ReferenceHasher",
    "ReplayCursor",
    "ReplayCursorError",
    "ReplayCursorSigner",
    "ReplaySequenceError",
    "RunReceipt",
    "RunScope",
    "RunSummary",
    "SQLiteLedger",
    "ScopeError",
    "ScopeMismatchError",
    "TerminalRunError",
    "assert_path_allowed",
    "build_permission_rules",
    "canonical_payload_hash",
    "check_path",
    "path_matches_glob",
    "receipt_digest",
    "redact_value",
    "safe_json",
    "sign_cursor",
    "validate_path_glob",
    "validate_permission_config",
    "__version__",
]
