"""Shared fixtures: two scopes, two ledger backends, one signer, one hasher."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from agui_replay_ledger import (
    InMemoryLedger,
    LedgerEvent,
    ReferenceHasher,
    ReplayCursorSigner,
    RunScope,
    SQLiteLedger,
)

CURSOR_SECRET = "test-cursor-secret-0123456789abcdef"
RECEIPT_SECRET = "test-receipt-secret-0123456789abcdef"

TENANT = "tenant-alpha"
PRINCIPAL = "principal-1"
THREAD = "thread-9"
RUN = "run-42"


@pytest.fixture
def scope() -> RunScope:
    return RunScope.of(
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
    )


@pytest.fixture
def other_scope() -> RunScope:
    return RunScope.of(
        tenant_id="tenant-beta",
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
    )


@pytest.fixture
def signer() -> ReplayCursorSigner:
    return ReplayCursorSigner(CURSOR_SECRET, max_age_seconds=3600, clock_skew_seconds=5)


@pytest.fixture
def hasher() -> ReferenceHasher:
    return ReferenceHasher(RECEIPT_SECRET)


@pytest.fixture
def memory_ledger() -> Iterator[InMemoryLedger]:
    ledger = InMemoryLedger()
    yield ledger
    ledger.close()


@pytest.fixture
def sqlite_ledger(tmp_path) -> Iterator[SQLiteLedger]:
    ledger = SQLiteLedger(tmp_path / "ledger.sqlite3")
    yield ledger
    ledger.close()


@pytest.fixture(params=["memory", "sqlite"])
def ledger(request, tmp_path) -> Iterator[object]:
    """Every backend, for behaviour tests that must not depend on storage."""

    if request.param == "memory":
        instance = InMemoryLedger()
    else:
        instance = SQLiteLedger(tmp_path / f"ledger-{request.param}.sqlite3")
    yield instance
    instance.close()


@pytest.fixture(name="record_run")
def _record_run_fixture():
    """Expose :func:`record_run` as a fixture so tests need no imports."""

    return record_run


def record_run(ledger, scope: RunScope, *, terminal: bool = True) -> list[LedgerEvent]:
    """Append a small but complete agent run and return its events."""

    events = [
        ledger.append_run_started(scope=scope, event_id="ev-1", payload={"threadId": THREAD}),
        ledger.append(
            scope=scope,
            event_type="STEP_STARTED",
            event_id="ev-2",
            payload={"type": "STEP_STARTED", "stepName": "plan"},
        ),
        ledger.append(
            scope=scope,
            event_type="TEXT_MESSAGE_START",
            event_id="ev-3",
            payload={"type": "TEXT_MESSAGE_START", "messageId": "msg-1", "role": "assistant"},
        ),
        ledger.append(
            scope=scope,
            event_type="TEXT_MESSAGE_CONTENT",
            event_id="ev-4",
            payload={
                "type": "TEXT_MESSAGE_CONTENT",
                "messageId": "msg-1",
                "delta": "Checking the ledger.",
            },
        ),
        ledger.append(
            scope=scope,
            event_type="TEXT_MESSAGE_END",
            event_id="ev-5",
            payload={"type": "TEXT_MESSAGE_END", "messageId": "msg-1"},
        ),
        ledger.append(
            scope=scope,
            event_type="STEP_FINISHED",
            event_id="ev-6",
            payload={"type": "STEP_FINISHED", "stepName": "plan"},
        ),
    ]
    if terminal:
        events.append(
            ledger.append(
                scope=scope,
                event_type="RUN_FINISHED",
                event_id="ev-7",
                payload={"type": "RUN_FINISHED"},
                is_terminal=True,
                terminal_status="completed",
                terminal_reason="completed",
            )
        )
    return events
