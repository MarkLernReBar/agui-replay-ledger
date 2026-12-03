"""Append-only event ledger with monotonic sequence numbers.

The ledger is the authoritative record of an agent run: one ordered,
immutable row per streamed event. Its guarantees are the ones a resume
depends on:

monotonic sequence
    Sequence numbers start at 1 and increase by exactly one per run. The
    number is assigned inside the same transaction that inserts the row, so
    two concurrent writers cannot produce a duplicate or a gap.
idempotent append
    ``event_id`` is a stable protocol identifier. Re-appending the same id
    with the same content returns the existing row; reusing an id with
    different content raises :class:`IdempotencyConflictError` instead of
    silently overwriting. A retried HTTP handler, therefore, cannot
    duplicate or corrupt the stream.
append-only
    SQLite triggers abort ``UPDATE`` and ``DELETE``. History is never
    rewritten in place.
tamper-evident
    Each row stores a ``chain_hash`` over the previous row's chain hash,
    its own sequence, event id and payload hash. :meth:`EventLedger.verify_chain`
    re-derives the chain and reports the first divergence.
tenant-isolated replay
    Every read filters on the full ``(tenant, principal, thread, run)``
    scope. There is no "list all runs" call and no cross-scope fallback.
resumable
    A verified :class:`~agui_replay_ledger.cursor.ReplayCursor` can be
    replayed directly: :meth:`EventLedger.replay_from_cursor` confirms the
    cursor anchors a committed position before returning the remaining
    events.

Two backends ship here: :class:`SQLiteLedger` (a single file, no server)
and :class:`InMemoryLedger` (tests and single-process use). Both implement
the same :class:`EventLedger` interface, which can point at Redis, Kafka or
a table in your own database.

Cost note: appending reads the run's existing rows to validate the lifecycle
grammar, so append cost grows with the length of the run rather than staying
constant. Agent runs are normally hundreds of events, where that is not a
factor; a batch-append or a persisted lifecycle-state column can be layered
on top for very long streams.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from .cursor import ReplayCursor
from .scope import RunScope, ScopeError, validate_scope_id

MAX_PAYLOAD_BYTES = 512 * 1024
MAX_EVENT_TYPE_LENGTH = 64
MAX_REPLAY_LIMIT = 1000
DEFAULT_REPLAY_LIMIT = 500
_HASH_HEX_LENGTH = 64

RUN_STARTED = "RUN_STARTED"
RUN_FINISHED = "RUN_FINISHED"
RUN_ERROR = "RUN_ERROR"
TERMINAL_EVENT_TYPES = frozenset({RUN_FINISHED, RUN_ERROR})
RESERVED_TERMINAL_STATUSES = frozenset({"completed", "error", "cancelled"})
_GENESIS_PREVIOUS = ""

class LedgerError(ValueError):
    """Base class for fail-closed ledger errors."""


class ScopeMismatchError(LedgerError):
    """The referenced authority does not belong to this scope."""


class IdempotencyConflictError(LedgerError):
    """A stable event identifier was reused with different content."""


class TerminalRunError(LedgerError):
    """A caller attempted to append after the run's terminal event."""


class ReplaySequenceError(LedgerError):
    """A replay position does not identify a committed ledger position."""


class LifecycleError(LedgerError):
    """An event would violate the canonical AG-UI lifecycle grammar."""


# ---------------------------------------------------------------------------
# Canonical payloads
# ---------------------------------------------------------------------------


def canonical_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Return a canonical, JSON-safe copy suitable for immutable persistence."""

    if not isinstance(payload, Mapping):
        raise LedgerError("Event payload must be a mapping")
    try:
        encoded = json.dumps(
            dict(payload),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise LedgerError("Event payload is not JSON-serializable") from exc
    if len(encoded.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise LedgerError(f"Event payload exceeds {MAX_PAYLOAD_BYTES} bytes")
    value = json.loads(encoded)
    if not isinstance(value, dict):
        raise LedgerError("Event payload must be an object")
    return value


def canonical_payload_hash(payload: Mapping[str, Any]) -> str:
    """SHA-256 over the canonical form, so equal content hashes equally."""

    encoded = json.dumps(
        canonical_payload(payload),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def chain_hash(previous: str, *, sequence: int, event_id: str, payload_hash: str) -> str:
    """Derive one link of the tamper-evident chain.

    ``previous`` is empty for sequence 1 and the prior row's ``chain_hash``
    afterwards.
    """

    material = f"{previous}|{sequence}|{event_id}|{payload_hash}".encode()
    return hashlib.sha256(material).hexdigest()


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------


class LedgerEventMeta(BaseModel):
    """Everything about an event except its payload.

    Receipts and chain verification read only this shape, so the payload
    never has to be loaded (or leaked) to audit a run.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    principal_id: str
    thread_id: str
    run_id: str
    sequence: int
    event_id: str
    event_type: str
    payload_hash: str
    chain_hash: str
    is_terminal: bool
    terminal_status: str | None = None
    terminal_reason: str = ""
    created_at: float = 0.0

    @property
    def scope_tuple(self) -> tuple[str, str, str, str]:
        return (self.tenant_id, self.principal_id, self.thread_id, self.run_id)


class LedgerEvent(LedgerEventMeta):
    """A complete, immutable ledger row."""

    payload: dict[str, Any]

    @property
    def scope(self) -> RunScope:
        return RunScope(
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            thread_id=self.thread_id,
            run_id=self.run_id,
        )


class RunSummary(BaseModel):
    """Derived, payload-free facts about one run's ledger history."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    principal_id: str
    thread_id: str
    run_id: str
    event_count: int
    latest_sequence: int
    terminal_count: int
    terminal_sequence: int | None
    terminal_status: str | None
    terminal_reason: str
    post_terminal_count: int
    event_type_counts: dict[str, int]
    first_created_at: float | None
    last_created_at: float | None
    last_event_id: str | None
    head_chain_hash: str | None

    @property
    def status(self) -> str:
        if self.terminal_status:
            return self.terminal_status
        return "running" if self.event_count else "empty"


class ChainVerification(BaseModel):
    """The outcome of re-deriving the tamper-evident chain."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ok: bool
    checked: int
    first_bad_sequence: int | None = None
    reason: str | None = None


def _coerce_scope(scope: RunScope | Mapping[str, Any]) -> RunScope:
    if isinstance(scope, RunScope):
        return scope
    if isinstance(scope, Mapping):
        try:
            return RunScope(
                tenant_id=scope["tenant_id"],
                principal_id=scope["principal_id"],
                thread_id=scope["thread_id"],
                run_id=scope["run_id"],
            )
        except (KeyError, ValueError) as exc:
            raise ScopeError("A run scope requires tenant, principal, thread and run ids") from exc
    raise ScopeError("A run scope is required")


# ---------------------------------------------------------------------------
# Lifecycle grammar
# ---------------------------------------------------------------------------


def _new_lifecycle_state() -> dict[str, Any]:
    return {"started": False, "messages": {}, "steps": set(), "tools": {}}


def _payload_identity(payload: Mapping[str, Any], key: str, label: str) -> str:
    value = str(payload.get(key) or "").strip()
    if not value:
        raise LifecycleError(f"{label} requires {key}")
    return value


def advance_lifecycle(
    state: dict[str, Any],
    *,
    event_type: str,
    payload: Mapping[str, Any],
    is_terminal: bool,
    terminal_status: str | None,
) -> None:
    """Validate one event against the AG-UI lifecycle grammar and advance it.

    ``state`` is mutated in place so a replay appends with the same checks a
    live stream would have.
    """

    declared = payload.get("type")
    if declared is not None and declared != event_type:
        raise LifecycleError("Stored event type does not match its payload")

    if not state["started"]:
        if event_type != RUN_STARTED or is_terminal:
            raise LifecycleError(f"{RUN_STARTED} must be the first lifecycle event")
        state["started"] = True
        return

    if event_type == RUN_STARTED:
        raise LifecycleError(f"{RUN_STARTED} may occur only once")
    if event_type in TERMINAL_EVENT_TYPES and not is_terminal:
        raise LifecycleError(f"{event_type} must be terminal")
    if is_terminal:
        if event_type not in TERMINAL_EVENT_TYPES:
            raise LifecycleError(f"Only {RUN_FINISHED} or {RUN_ERROR} may terminate a run")
        if event_type == "RUN_ERROR" and terminal_status != "error":
            raise LifecycleError("RUN_ERROR must settle the run as error")
        if event_type == RUN_FINISHED and terminal_status == "error":
            raise LifecycleError("RUN_FINISHED cannot settle the run as error")
        if event_type == RUN_FINISHED:
            open_messages = [key for key, status in state["messages"].items() if status == "open"]
            open_tools = [key for key, status in state["tools"].items() if status != "result"]
            if open_messages or state["steps"] or open_tools:
                raise LifecycleError(
                    "RUN_FINISHED requires closed message, step and tool lifecycles"
                )
        return

    if event_type == "TEXT_MESSAGE_START":
        message_id = _payload_identity(payload, "messageId", event_type)
        if message_id in state["messages"]:
            raise LifecycleError("Text message lifecycle was already started")
        state["messages"][message_id] = "open"
    elif event_type == "TEXT_MESSAGE_CONTENT":
        message_id = _payload_identity(payload, "messageId", event_type)
        if state["messages"].get(message_id) != "open":
            raise LifecycleError("Text content requires an open message")
    elif event_type == "TEXT_MESSAGE_END":
        message_id = _payload_identity(payload, "messageId", event_type)
        if state["messages"].get(message_id) != "open":
            raise LifecycleError("Text message end requires an open message")
        state["messages"][message_id] = "closed"
    elif event_type == "STEP_STARTED":
        step_name = _payload_identity(payload, "stepName", event_type)
        if step_name in state["steps"]:
            raise LifecycleError("Step lifecycle was already started")
        state["steps"].add(step_name)
    elif event_type == "STEP_FINISHED":
        step_name = _payload_identity(payload, "stepName", event_type)
        if step_name not in state["steps"]:
            raise LifecycleError("Step finish requires an open step")
        state["steps"].remove(step_name)
    elif event_type == "TOOL_CALL_START":
        tool_call_id = _payload_identity(payload, "toolCallId", event_type)
        if tool_call_id in state["tools"]:
            raise LifecycleError("Tool lifecycle was already started")
        state["tools"][tool_call_id] = "started"
    elif event_type == "TOOL_CALL_ARGS":
        tool_call_id = _payload_identity(payload, "toolCallId", event_type)
        if state["tools"].get(tool_call_id) != "started":
            raise LifecycleError("Tool arguments require an open tool call")
    elif event_type == "TOOL_CALL_END":
        tool_call_id = _payload_identity(payload, "toolCallId", event_type)
        if state["tools"].get(tool_call_id) != "started":
            raise LifecycleError("Tool end requires an open tool call")
        state["tools"][tool_call_id] = "ended"
    elif event_type == "TOOL_CALL_RESULT":
        tool_call_id = _payload_identity(payload, "toolCallId", event_type)
        if state["tools"].get(tool_call_id) != "ended":
            raise LifecycleError("Tool result requires a closed tool call")
        state["tools"][tool_call_id] = "result"


# ---------------------------------------------------------------------------
# Ledger interface
# ---------------------------------------------------------------------------


class EventLedger(ABC):
    """Storage-independent append-only ledger behaviour."""

    def __init__(self, *, clock: Callable[[], float] | None = None) -> None:
        self._clock = clock or time.time

    # -- storage primitives (backend specific) ---------------------------

    @abstractmethod
    def _write_transaction(self, scope: RunScope) -> Any:
        """Context manager holding the per-run write lock/transaction."""

    @abstractmethod
    def _insert(self, event: LedgerEvent) -> None:
        """Insert a fully-formed event row. Caller holds the write transaction."""

    @abstractmethod
    def _events(self, scope: RunScope, *, after_sequence: int, limit: int) -> list[LedgerEvent]:
        """Rows ordered by sequence, strictly greater than ``after_sequence``."""

    @abstractmethod
    def _metadata(
        self, scope: RunScope, *, after_sequence: int, limit: int
    ) -> list[LedgerEventMeta]:
        """Metadata rows ordered by sequence, payloads not loaded."""

    @abstractmethod
    def close(self) -> None:
        """Release backend resources. Safe to call more than once."""

    # -- writes ----------------------------------------------------------

    def append(
        self,
        *,
        scope: RunScope | Mapping[str, Any],
        event_type: str,
        payload: Mapping[str, Any],
        event_id: str,
        is_terminal: bool = False,
        terminal_status: str | None = None,
        terminal_reason: str = "",
    ) -> LedgerEvent:
        """Append one event, idempotently and in order.

        Returns the committed event. Re-appending the same ``event_id`` with
        identical content returns the existing row; a conflicting reuse
        raises :class:`IdempotencyConflictError`.
        """

        resolved = _coerce_scope(scope)
        if not isinstance(event_type, str) or not event_type.strip():
            raise LedgerError("event_type is required")
        if len(event_type) > MAX_EVENT_TYPE_LENGTH:
            raise LedgerError(f"event_type exceeds {MAX_EVENT_TYPE_LENGTH} characters")
        if not isinstance(event_id, str):
            raise LedgerError("event_id is required")
        try:
            clean_event_id = validate_scope_id(event_id, field="event_id")
        except ScopeError as exc:
            raise LedgerError(str(exc)) from exc
        if not isinstance(is_terminal, bool):
            raise LedgerError("is_terminal must be a boolean")
        if terminal_status is not None:
            if not isinstance(terminal_status, str) or not terminal_status.strip():
                raise LedgerError("terminal_status must be a non-empty string")
            terminal_status = terminal_status.strip()
        if is_terminal:
            if terminal_status not in RESERVED_TERMINAL_STATUSES:
                raise LedgerError(
                    "A terminal event requires one of: "
                    + ", ".join(sorted(RESERVED_TERMINAL_STATUSES))
                )
        elif terminal_status is not None:
            raise LedgerError("A non-terminal event cannot set a terminal status")

        canonical = canonical_payload(payload)
        payload_hash = canonical_payload_hash(canonical)

        with self._write_transaction(resolved):
            rows = list(self._iter_events(resolved))
            existing = next((row for row in rows if row.event_id == clean_event_id), None)
            if existing is not None:
                if (
                    existing.event_type != event_type
                    or existing.payload_hash != payload_hash
                    or existing.is_terminal != is_terminal
                    or (existing.terminal_status or None) != terminal_status
                ):
                    raise IdempotencyConflictError(
                        "Event identifier was reused with different content"
                    )
                return existing
            if any(row.is_terminal for row in rows):
                raise TerminalRunError("Run already has a terminal event")

            state = _new_lifecycle_state()
            for row in rows:
                advance_lifecycle(
                    state,
                    event_type=row.event_type,
                    payload=row.payload,
                    is_terminal=row.is_terminal,
                    terminal_status=row.terminal_status,
                )
            advance_lifecycle(
                state,
                event_type=event_type,
                payload=canonical,
                is_terminal=is_terminal,
                terminal_status=terminal_status,
            )

            sequence = (rows[-1].sequence if rows else 0) + 1
            previous = rows[-1].chain_hash if rows else _GENESIS_PREVIOUS
            event = LedgerEvent(
                tenant_id=resolved.tenant_id,
                principal_id=resolved.principal_id,
                thread_id=resolved.thread_id,
                run_id=resolved.run_id,
                sequence=sequence,
                event_id=clean_event_id,
                event_type=event_type,
                payload=canonical,
                payload_hash=payload_hash,
                chain_hash=chain_hash(
                    previous,
                    sequence=sequence,
                    event_id=clean_event_id,
                    payload_hash=payload_hash,
                ),
                is_terminal=is_terminal,
                terminal_status=terminal_status,
                terminal_reason=str(terminal_reason or ""),
                created_at=float(self._clock()),
            )
            self._insert(event)
            return event

    def append_run_started(
        self,
        *,
        scope: RunScope | Mapping[str, Any],
        event_id: str,
        payload: Mapping[str, Any] | None = None,
    ) -> LedgerEvent:
        return self.append(
            scope=scope,
            event_type=RUN_STARTED,
            event_id=event_id,
            payload={"type": RUN_STARTED, **(dict(payload) if payload else {})},
        )

    # -- reads -----------------------------------------------------------

    def events(
        self,
        *,
        scope: RunScope | Mapping[str, Any],
        after_sequence: int = 0,
        limit: int = DEFAULT_REPLAY_LIMIT,
    ) -> list[LedgerEvent]:
        """Ordered events strictly after ``after_sequence`` within ``scope``."""

        resolved = _coerce_scope(scope)
        if after_sequence < 0 or limit < 1 or limit > MAX_REPLAY_LIMIT:
            raise ReplaySequenceError("Invalid replay range")
        return self._events(resolved, after_sequence=after_sequence, limit=limit)

    def metadata(
        self,
        *,
        scope: RunScope | Mapping[str, Any],
        after_sequence: int = 0,
        limit: int = DEFAULT_REPLAY_LIMIT,
    ) -> list[LedgerEventMeta]:
        resolved = _coerce_scope(scope)
        if after_sequence < 0 or limit < 1 or limit > MAX_REPLAY_LIMIT:
            raise ReplaySequenceError("Invalid replay range")
        return self._metadata(resolved, after_sequence=after_sequence, limit=limit)

    def latest_sequence(self, *, scope: RunScope | Mapping[str, Any]) -> int:
        resolved = _coerce_scope(scope)
        latest = 0
        for row in self._iter_meta(resolved):
            latest = row.sequence
        return latest

    def get_event(
        self,
        *,
        scope: RunScope | Mapping[str, Any],
        sequence: int,
        event_id: str | None = None,
    ) -> LedgerEvent | None:
        resolved = _coerce_scope(scope)
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
            raise ReplaySequenceError("Invalid replay sequence")
        for row in self._iter_events(resolved):
            if row.sequence == sequence and (event_id is None or row.event_id == event_id):
                return row
        return None

    def terminal_meta(self, *, scope: RunScope | Mapping[str, Any]) -> LedgerEventMeta | None:
        resolved = _coerce_scope(scope)
        terminal: LedgerEventMeta | None = None
        for row in self._iter_meta(resolved):
            if row.is_terminal:
                terminal = row
        return terminal

    def replay_from_cursor(
        self,
        *,
        scope: RunScope | Mapping[str, Any],
        cursor: ReplayCursor,
        limit: int = DEFAULT_REPLAY_LIMIT,
    ) -> list[LedgerEvent]:
        """Replay the events after a verified cursor.

        The cursor must belong to the caller's scope, and it must anchor a
        real committed position: if its ``(sequence, event_id)`` pair is not
        in the ledger, the resume is refused rather than silently restarted.
        """

        resolved = _coerce_scope(scope)
        if not isinstance(cursor, ReplayCursor):
            raise ReplaySequenceError("A verified replay cursor is required")
        if cursor.scope_tuple != resolved.as_tuple():
            raise ScopeMismatchError("Replay cursor does not belong to this scope")
        latest = self.latest_sequence(scope=resolved)
        if cursor.sequence > latest:
            raise ReplaySequenceError("Replay cursor is ahead of the committed ledger")
        anchor = self.get_event(
            scope=resolved,
            sequence=cursor.sequence,
            event_id=cursor.event_id,
        )
        if anchor is None:
            raise ReplaySequenceError(
                "Replay cursor does not anchor a committed ledger position"
            )
        return self.events(scope=resolved, after_sequence=cursor.sequence, limit=limit)

    def run_summary(self, *, scope: RunScope | Mapping[str, Any]) -> RunSummary:
        resolved = _coerce_scope(scope)
        rows = list(self._iter_meta(resolved))
        counts: dict[str, int] = {}
        terminal_sequence: int | None = None
        terminal_status: str | None = None
        terminal_reason = ""
        terminal_count = 0
        for row in rows:
            counts[row.event_type] = counts.get(row.event_type, 0) + 1
            if row.is_terminal:
                terminal_count += 1
                terminal_sequence = row.sequence
                terminal_status = row.terminal_status
                terminal_reason = row.terminal_reason
        post_terminal = (
            sum(1 for row in rows if row.sequence > terminal_sequence)
            if terminal_sequence is not None
            else 0
        )
        return RunSummary(
            tenant_id=resolved.tenant_id,
            principal_id=resolved.principal_id,
            thread_id=resolved.thread_id,
            run_id=resolved.run_id,
            event_count=len(rows),
            latest_sequence=rows[-1].sequence if rows else 0,
            terminal_count=terminal_count,
            terminal_sequence=terminal_sequence,
            terminal_status=terminal_status,
            terminal_reason=terminal_reason,
            post_terminal_count=post_terminal,
            event_type_counts=counts,
            first_created_at=rows[0].created_at if rows else None,
            last_created_at=rows[-1].created_at if rows else None,
            last_event_id=rows[-1].event_id if rows else None,
            head_chain_hash=rows[-1].chain_hash if rows else None,
        )

    def verify_chain(self, *, scope: RunScope | Mapping[str, Any]) -> ChainVerification:
        """Re-derive the hash chain and report the first divergence."""

        resolved = _coerce_scope(scope)
        rows = list(self._iter_meta(resolved))
        previous = _GENESIS_PREVIOUS
        expected_sequence = 1
        for row in rows:
            if row.sequence != expected_sequence:
                return ChainVerification(
                    ok=False,
                    checked=expected_sequence - 1,
                    first_bad_sequence=row.sequence,
                    reason="sequence gap",
                )
            derived = chain_hash(
                previous,
                sequence=row.sequence,
                event_id=row.event_id,
                payload_hash=row.payload_hash,
            )
            if derived != row.chain_hash:
                return ChainVerification(
                    ok=False,
                    checked=expected_sequence - 1,
                    first_bad_sequence=row.sequence,
                    reason="chain hash mismatch",
                )
            previous = row.chain_hash
            expected_sequence += 1
        return ChainVerification(ok=True, checked=len(rows))

    # -- internal iteration ----------------------------------------------

    def _iter_events(self, scope: RunScope) -> Iterator[LedgerEvent]:
        cursor = 0
        while True:
            page = self._events(scope, after_sequence=cursor, limit=MAX_REPLAY_LIMIT)
            if not page:
                return
            yield from page
            cursor = page[-1].sequence
            if len(page) < MAX_REPLAY_LIMIT:
                return

    def _iter_meta(self, scope: RunScope) -> Iterator[LedgerEventMeta]:
        cursor = 0
        while True:
            page = self._metadata(scope, after_sequence=cursor, limit=MAX_REPLAY_LIMIT)
            if not page:
                return
            yield from page
            cursor = page[-1].sequence
            if len(page) < MAX_REPLAY_LIMIT:
                return


# ---------------------------------------------------------------------------
# In-memory backend
# ---------------------------------------------------------------------------


class InMemoryLedger(EventLedger):
    """A process-local ledger. Nothing survives a restart."""

    def __init__(self, *, clock: Callable[[], float] | None = None) -> None:
        super().__init__(clock=clock)
        self._rows: dict[tuple[str, str, str, str], list[LedgerEvent]] = {}
        self._mutex = threading.RLock()

    @contextmanager
    def _write_transaction(self, scope: RunScope) -> Iterator[None]:
        with self._mutex:
            yield

    def _insert(self, event: LedgerEvent) -> None:
        self._rows.setdefault(event.scope_tuple, []).append(event)

    def _slice(
        self, scope: RunScope, after_sequence: int, limit: int
    ) -> list[LedgerEvent]:
        rows = self._rows.get(scope.as_tuple(), [])
        selected = [row for row in rows if row.sequence > after_sequence]
        return selected[:limit]

    def _events(self, scope: RunScope, *, after_sequence: int, limit: int) -> list[LedgerEvent]:
        with self._mutex:
            return list(self._slice(scope, after_sequence, limit))

    def _metadata(
        self, scope: RunScope, *, after_sequence: int, limit: int
    ) -> list[LedgerEventMeta]:
        with self._mutex:
            return [
                LedgerEventMeta(**row.model_dump(exclude={"payload"}))
                for row in self._slice(scope, after_sequence, limit)
            ]

    def close(self) -> None:
        self._rows.clear()


# ---------------------------------------------------------------------------
# SQLite backend
# ---------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_events (
    tenant_id       TEXT    NOT NULL,
    principal_id    TEXT    NOT NULL,
    thread_id       TEXT    NOT NULL,
    run_id          TEXT    NOT NULL,
    sequence        INTEGER NOT NULL,
    event_id        TEXT    NOT NULL,
    event_type      TEXT    NOT NULL,
    payload         TEXT    NOT NULL,
    payload_hash    TEXT    NOT NULL,
    chain_hash      TEXT    NOT NULL,
    is_terminal     INTEGER NOT NULL,
    terminal_status TEXT,
    terminal_reason TEXT    NOT NULL DEFAULT '',
    created_at      REAL    NOT NULL,
    PRIMARY KEY (tenant_id, principal_id, thread_id, run_id, sequence),
    UNIQUE (tenant_id, event_id)
);
CREATE INDEX IF NOT EXISTS agent_events_scope_seq
    ON agent_events (tenant_id, principal_id, thread_id, run_id, sequence);
CREATE TRIGGER IF NOT EXISTS agent_events_no_update
    BEFORE UPDATE ON agent_events
    BEGIN SELECT RAISE(ABORT, 'agui ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS agent_events_no_delete
    BEFORE DELETE ON agent_events
    BEGIN SELECT RAISE(ABORT, 'agui ledger is append-only'); END;
"""

_SELECT_COLUMNS = (
    "tenant_id, principal_id, thread_id, run_id, sequence, event_id, event_type, "
    "payload_hash, chain_hash, is_terminal, terminal_status, terminal_reason, created_at"
)


class SQLiteLedger(EventLedger):
    """A single-file append-only ledger. No server, no ORM."""

    def __init__(
        self,
        path: str | os.PathLike[str] = ":memory:",
        *,
        clock: Callable[[], float] | None = None,
        busy_timeout_ms: int = 5000,
        lock_retries: int = 50,
        lock_retry_delay: float = 0.01,
    ) -> None:
        super().__init__(clock=clock)
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._mutex = threading.RLock()
        self._lock_retries = max(1, int(lock_retries))
        self._lock_retry_delay = max(0.0, float(lock_retry_delay))
        self._connection = sqlite3.connect(
            self.path,
            isolation_level=None,
            check_same_thread=False,
        )
        self._connection.row_factory = sqlite3.Row
        self._connection.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
        if self.path != ":memory:":
            self._connection.execute("PRAGMA journal_mode = WAL")
            self._connection.execute("PRAGMA synchronous = FULL")
        self._connection.executescript(_SCHEMA)

    # -- write path -------------------------------------------------------

    @contextmanager
    def _write_transaction(self, scope: RunScope) -> Iterator[None]:
        with self._mutex:
            self._begin_immediate()
            try:
                yield
            except BaseException:
                self._connection.execute("ROLLBACK")
                raise
            self._connection.execute("COMMIT")

    def _begin_immediate(self) -> None:
        last_error: sqlite3.OperationalError | None = None
        for attempt in range(self._lock_retries):
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                return
            except sqlite3.OperationalError as exc:  # pragma: no cover - timing dependent
                last_error = exc
                if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                    raise
                if attempt + 1 < self._lock_retries:
                    time.sleep(self._lock_retry_delay)
        raise LedgerError(f"SQLite ledger write lock unavailable: {last_error}")

    def _insert(self, event: LedgerEvent) -> None:
        self._connection.execute(
            """
            INSERT INTO agent_events (
                tenant_id, principal_id, thread_id, run_id, sequence, event_id,
                event_type, payload, payload_hash, chain_hash, is_terminal,
                terminal_status, terminal_reason, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.tenant_id,
                event.principal_id,
                event.thread_id,
                event.run_id,
                event.sequence,
                event.event_id,
                event.event_type,
                json.dumps(
                    event.payload,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                ),
                event.payload_hash,
                event.chain_hash,
                1 if event.is_terminal else 0,
                event.terminal_status,
                event.terminal_reason,
                event.created_at,
            ),
        )

    # -- read path --------------------------------------------------------

    def _rows(
        self,
        scope: RunScope,
        *,
        after_sequence: int,
        limit: int,
        columns: str = _SELECT_COLUMNS,
    ) -> list[sqlite3.Row]:
        return list(
            self._connection.execute(
                f"""
                SELECT {columns}
                FROM agent_events
                WHERE tenant_id = ? AND principal_id = ? AND thread_id = ? AND run_id = ?
                  AND sequence > ?
                ORDER BY sequence ASC
                LIMIT ?
                """,
                (*scope.as_tuple(), after_sequence, limit),
            )
        )

    def _events(self, scope: RunScope, *, after_sequence: int, limit: int) -> list[LedgerEvent]:
        with self._mutex:
            rows = self._rows(
                scope,
                after_sequence=after_sequence,
                limit=limit,
                columns=f"{_SELECT_COLUMNS}, payload",
            )
        return [self._to_event(row, payload=json.loads(row["payload"])) for row in rows]

    def _metadata(
        self, scope: RunScope, *, after_sequence: int, limit: int
    ) -> list[LedgerEventMeta]:
        with self._mutex:
            rows = self._rows(scope, after_sequence=after_sequence, limit=limit)
        return [self._to_meta(row) for row in rows]

    def _to_event(self, row: sqlite3.Row, *, payload: dict[str, Any]) -> LedgerEvent:
        return LedgerEvent(**self._to_meta(row).model_dump(), payload=payload)

    @staticmethod
    def _to_meta(row: sqlite3.Row) -> LedgerEventMeta:
        return LedgerEventMeta(
            tenant_id=str(row["tenant_id"]),
            principal_id=str(row["principal_id"]),
            thread_id=str(row["thread_id"]),
            run_id=str(row["run_id"]),
            sequence=int(row["sequence"]),
            event_id=str(row["event_id"]),
            event_type=str(row["event_type"]),
            payload_hash=str(row["payload_hash"]),
            chain_hash=str(row["chain_hash"]),
            is_terminal=bool(row["is_terminal"]),
            terminal_status=row["terminal_status"],
            terminal_reason=str(row["terminal_reason"] or ""),
            created_at=float(row["created_at"]),
        )

    def get_event(
        self,
        *,
        scope: RunScope | Mapping[str, Any],
        sequence: int,
        event_id: str | None = None,
    ) -> LedgerEvent | None:
        resolved = _coerce_scope(scope)
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
            raise ReplaySequenceError("Invalid replay sequence")
        with self._mutex:
            row = self._connection.execute(
                f"""
                SELECT {_SELECT_COLUMNS}, payload FROM agent_events
                WHERE tenant_id = ? AND principal_id = ? AND thread_id = ? AND run_id = ?
                  AND sequence = ?
                """,
                (*resolved.as_tuple(), sequence),
            ).fetchone()
        if row is None:
            return None
        if event_id is not None and str(row["event_id"]) != event_id:
            return None
        return self._to_event(row, payload=json.loads(row["payload"]))

    def table_name(self) -> str:
        return "agent_events"

    def close(self) -> None:
        with self._mutex:
            try:
                self._connection.close()
            except sqlite3.ProgrammingError:  # pragma: no cover - already closed
                pass

    def __enter__(self) -> SQLiteLedger:
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()


__all__ = [
    "DEFAULT_REPLAY_LIMIT",
    "MAX_PAYLOAD_BYTES",
    "MAX_REPLAY_LIMIT",
    "RUN_ERROR",
    "RUN_FINISHED",
    "RUN_STARTED",
    "TERMINAL_EVENT_TYPES",
    "ChainVerification",
    "EventLedger",
    "IdempotencyConflictError",
    "InMemoryLedger",
    "LedgerError",
    "LedgerEvent",
    "LedgerEventMeta",
    "LifecycleError",
    "ReplaySequenceError",
    "RunScope",
    "RunSummary",
    "SQLiteLedger",
    "ScopeMismatchError",
    "TerminalRunError",
    "advance_lifecycle",
    "canonical_payload",
    "canonical_payload_hash",
    "chain_hash",
]
