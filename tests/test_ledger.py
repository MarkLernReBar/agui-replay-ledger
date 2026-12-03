"""Monotonic sequencing, idempotency, scope isolation, replay and chain."""

from __future__ import annotations

import sqlite3

import pytest

from agui_replay_ledger import (
    IdempotencyConflictError,
    InMemoryLedger,
    LedgerError,
    LifecycleError,
    ReplaySequenceError,
    RunScope,
    ScopeMismatchError,
    SQLiteLedger,
    TerminalRunError,
    canonical_payload_hash,
)


def test_append_assigns_monotonic_sequences(ledger, scope, record_run) -> None:
    events = record_run(ledger, scope)
    assert [event.sequence for event in events] == list(range(1, len(events) + 1))
    assert [event.event_id for event in events] == [f"ev-{index}" for index in range(1, 8)]
    assert ledger.latest_sequence(scope=scope) == len(events)


def test_first_event_is_sequence_one(ledger, scope) -> None:
    event = ledger.append_run_started(scope=scope, event_id="ev-1")
    assert event.sequence == 1
    assert event.chain_hash != ""


def test_payload_is_stored_canonically(ledger, scope) -> None:
    ledger.append_run_started(scope=scope, event_id="ev-1")
    stored = ledger.append(
        scope=scope,
        event_type="CUSTOM",
        event_id="ev-2",
        payload={"b": 1, "a": {"z": None, "y": [1, 2]}},
    )
    assert stored.payload == {"a": {"y": [1, 2], "z": None}, "b": 1}
    assert stored.payload_hash == canonical_payload_hash({"a": {"z": None, "y": [1, 2]}, "b": 1})


def test_idempotent_append_returns_the_existing_row(ledger, scope) -> None:
    first = ledger.append_run_started(scope=scope, event_id="ev-1")
    again = ledger.append_run_started(scope=scope, event_id="ev-1")
    assert again.sequence == first.sequence
    assert again.chain_hash == first.chain_hash
    assert ledger.latest_sequence(scope=scope) == 1


def test_idempotency_ignores_key_order(ledger, scope) -> None:
    ledger.append_run_started(scope=scope, event_id="ev-1")
    first = ledger.append(
        scope=scope,
        event_type="CUSTOM",
        event_id="ev-2",
        payload={"a": 1, "b": 2},
    )
    again = ledger.append(
        scope=scope,
        event_type="CUSTOM",
        event_id="ev-2",
        payload={"b": 2, "a": 1},
    )
    assert again.sequence == first.sequence


@pytest.mark.parametrize(
    "conflict",
    [
        {"event_type": "CUSTOM", "payload": {"x": 2}},
        {"event_type": "STEP_STARTED", "payload": {"x": 1}},
    ],
)
def test_reusing_an_id_with_different_content_conflicts(ledger, scope, conflict) -> None:
    ledger.append_run_started(scope=scope, event_id="ev-1")
    ledger.append(scope=scope, event_type="CUSTOM", event_id="ev-2", payload={"x": 1})
    with pytest.raises(IdempotencyConflictError):
        ledger.append(scope=scope, event_id="ev-2", **conflict)


def test_terminal_event_closes_the_run(ledger, scope, record_run) -> None:
    record_run(ledger, scope)
    with pytest.raises(TerminalRunError):
        ledger.append(scope=scope, event_type="CUSTOM", event_id="ev-8", payload={})


def test_terminal_event_cannot_be_idempotently_reopened(
    ledger, scope, record_run
) -> None:
    record_run(ledger, scope)
    # Re-appending the identical terminal event is still idempotent.
    same = ledger.append(
        scope=scope,
        event_type="RUN_FINISHED",
        event_id="ev-7",
        payload={"type": "RUN_FINISHED"},
        is_terminal=True,
        terminal_status="completed",
        terminal_reason="completed",
    )
    assert same.sequence == 7
    assert ledger.run_summary(scope=scope).terminal_count == 1


@pytest.mark.parametrize(
    ("event_type", "is_terminal", "terminal_status"),
    [
        ("RUN_FINISHED", False, None),
        ("RUN_ERROR", False, None),
        ("STEP_STARTED", True, "completed"),
    ],
)
def test_terminal_flags_are_validated(
    ledger, scope, event_type: str, is_terminal: bool, terminal_status
) -> None:
    ledger.append_run_started(scope=scope, event_id="ev-1")
    if event_type in {"RUN_FINISHED", "RUN_ERROR"}:
        with pytest.raises(LifecycleError):
            ledger.append(
                scope=scope,
                event_type=event_type,
                event_id="ev-2",
                payload={"type": event_type},
                is_terminal=is_terminal,
                terminal_status=terminal_status,
            )
    else:
        with pytest.raises(LifecycleError):
            ledger.append(
                scope=scope,
                event_type=event_type,
                event_id="ev-2",
                payload={"type": event_type, "stepName": "s"},
                is_terminal=is_terminal,
                terminal_status=terminal_status,
            )


def test_a_non_terminal_event_cannot_set_a_status(ledger, scope) -> None:
    with pytest.raises(LedgerError):
        ledger.append(
            scope=scope,
            event_type="CUSTOM",
            event_id="ev-1",
            payload={},
            terminal_status="completed",
        )


@pytest.mark.parametrize("terminal_status", [None, "", "bogus", 7])
def test_a_terminal_event_needs_a_known_status(ledger, scope, terminal_status) -> None:
    ledger.append_run_started(scope=scope, event_id="ev-1")
    with pytest.raises(LedgerError):
        ledger.append(
            scope=scope,
            event_type="RUN_FINISHED",
            event_id="ev-2",
            payload={"type": "RUN_FINISHED"},
            is_terminal=True,
            terminal_status=terminal_status,
        )


def test_run_error_must_settle_as_error(ledger, scope) -> None:
    ledger.append_run_started(scope=scope, event_id="ev-1")
    with pytest.raises(LifecycleError):
        ledger.append(
            scope=scope,
            event_type="RUN_ERROR",
            event_id="ev-2",
            payload={"type": "RUN_ERROR"},
            is_terminal=True,
            terminal_status="completed",
        )
    event = ledger.append(
        scope=scope,
        event_type="RUN_ERROR",
        event_id="ev-2",
        payload={"type": "RUN_ERROR"},
        is_terminal=True,
        terminal_status="error",
    )
    assert event.terminal_status == "error"


def test_lifecycle_must_start_with_run_started(ledger, scope) -> None:
    with pytest.raises(LifecycleError):
        ledger.append(
            scope=scope,
            event_type="STEP_STARTED",
            event_id="ev-1",
            payload={"type": "STEP_STARTED", "stepName": "plan"},
        )


def test_lifecycle_rejects_a_duplicate_start(ledger, scope) -> None:
    ledger.append_run_started(scope=scope, event_id="ev-1")
    with pytest.raises(LifecycleError):
        ledger.append_run_started(scope=scope, event_id="ev-2")


def test_lifecycle_requires_closed_messages_to_finish(ledger, scope) -> None:
    ledger.append_run_started(scope=scope, event_id="ev-1")
    ledger.append(
        scope=scope,
        event_type="TEXT_MESSAGE_START",
        event_id="ev-2",
        payload={"type": "TEXT_MESSAGE_START", "messageId": "msg-1"},
    )
    with pytest.raises(LifecycleError):
        ledger.append(
            scope=scope,
            event_type="RUN_FINISHED",
            event_id="ev-3",
            payload={"type": "RUN_FINISHED"},
            is_terminal=True,
            terminal_status="completed",
        )


def test_lifecycle_requires_closed_steps_to_finish(ledger, scope) -> None:
    ledger.append_run_started(scope=scope, event_id="ev-1")
    ledger.append(
        scope=scope,
        event_type="STEP_STARTED",
        event_id="ev-2",
        payload={"type": "STEP_STARTED", "stepName": "plan"},
    )
    with pytest.raises(LifecycleError):
        ledger.append(
            scope=scope,
            event_type="RUN_FINISHED",
            event_id="ev-3",
            payload={"type": "RUN_FINISHED"},
            is_terminal=True,
            terminal_status="completed",
        )


def test_tool_result_requires_a_closed_tool_call(ledger, scope) -> None:
    ledger.append_run_started(scope=scope, event_id="ev-1")
    ledger.append(
        scope=scope,
        event_type="TOOL_CALL_START",
        event_id="ev-2",
        payload={"type": "TOOL_CALL_START", "toolCallId": "call-1", "toolCallName": "search"},
    )
    with pytest.raises(LifecycleError):
        ledger.append(
            scope=scope,
            event_type="TOOL_CALL_RESULT",
            event_id="ev-3",
            payload={"type": "TOOL_CALL_RESULT", "toolCallId": "call-1", "content": "done"},
        )


def test_payload_type_must_match_the_event_type(ledger, scope) -> None:
    with pytest.raises(LifecycleError):
        ledger.append(
            scope=scope,
            event_type="RUN_STARTED",
            event_id="ev-1",
            payload={"type": "STEP_STARTED"},
        )


def test_append_requires_a_usable_payload(ledger, scope) -> None:
    with pytest.raises(LedgerError):
        ledger.append(
            scope=scope, event_type="CUSTOM", event_id="ev-1", payload=["not", "a", "map"]
        )
    with pytest.raises(LedgerError):
        ledger.append(
            scope=scope,
            event_type="CUSTOM",
            event_id="ev-1",
            payload={"x": object()},
        )


@pytest.mark.parametrize("event_id", ["", "   ", None, 5, "x" * 200])
def test_append_requires_a_usable_event_id(ledger, scope, event_id) -> None:
    with pytest.raises(LedgerError):
        ledger.append(scope=scope, event_type="CUSTOM", event_id=event_id, payload={})


def test_reads_are_isolated_by_every_scope_coordinate(ledger, scope, record_run) -> None:
    record_run(ledger, scope)
    for coordinate in ("tenant_id", "principal_id", "thread_id", "run_id"):
        values = scope.model_dump()
        values[coordinate] = "a-different-value"
        elsewhere = RunScope(**values)
        assert ledger.events(scope=elsewhere) == []
        assert ledger.metadata(scope=elsewhere) == []
        assert ledger.latest_sequence(scope=elsewhere) == 0
        assert ledger.get_event(scope=elsewhere, sequence=1) is None
        assert ledger.terminal_meta(scope=elsewhere) is None
        assert ledger.run_summary(scope=elsewhere).event_count == 0


def test_scope_may_be_a_mapping(ledger, scope) -> None:
    ledger.append_run_started(scope=scope.model_dump(), event_id="ev-1")
    assert ledger.latest_sequence(scope=scope.model_dump()) == 1


def test_replay_after_sequence(ledger, scope, record_run) -> None:
    record_run(ledger, scope)
    tail = ledger.events(scope=scope, after_sequence=5)
    assert [event.sequence for event in tail] == [6, 7]
    assert ledger.events(scope=scope, after_sequence=7) == []


def test_replay_paging(ledger, scope, record_run) -> None:
    record_run(ledger, scope)
    first = ledger.events(scope=scope, limit=3)
    second = ledger.events(scope=scope, after_sequence=3, limit=3)
    assert [event.sequence for event in first] == [1, 2, 3]
    assert [event.sequence for event in second] == [4, 5, 6]


@pytest.mark.parametrize(
    ("after_sequence", "limit"),
    [(-1, 10), (0, 0), (0, -5), (0, 1001)],
)
def test_replay_rejects_an_invalid_range(ledger, scope, after_sequence, limit) -> None:
    with pytest.raises(ReplaySequenceError):
        ledger.events(scope=scope, after_sequence=after_sequence, limit=limit)


@pytest.mark.parametrize("sequence", [0, -1, True, 1.5])
def test_get_event_rejects_a_bad_sequence(ledger, scope, sequence) -> None:
    with pytest.raises(ReplaySequenceError):
        ledger.get_event(scope=scope, sequence=sequence)


def test_resume_from_a_cursor(ledger, scope, signer, record_run) -> None:
    record_run(ledger, scope)
    token = signer.sign(
        tenant_id=scope.tenant_id,
        principal_id=scope.principal_id,
        thread_id=scope.thread_id,
        run_id=scope.run_id,
        sequence=4,
        event_id="ev-4",
    )
    cursor = signer.verify(
        token,
        tenant_id=scope.tenant_id,
        principal_id=scope.principal_id,
        thread_id=scope.thread_id,
        run_id=scope.run_id,
    )
    tail = ledger.replay_from_cursor(scope=scope, cursor=cursor)
    assert [event.sequence for event in tail] == [5, 6, 7]
    assert [event.event_id for event in tail] == ["ev-5", "ev-6", "ev-7"]


def test_cursor_replay_is_idempotent(ledger, scope, signer, record_run) -> None:
    record_run(ledger, scope)
    cursor = signer.verify(
        signer.sign(
            tenant_id=scope.tenant_id,
            principal_id=scope.principal_id,
            thread_id=scope.thread_id,
            run_id=scope.run_id,
            sequence=2,
            event_id="ev-2",
        ),
        tenant_id=scope.tenant_id,
        principal_id=scope.principal_id,
        thread_id=scope.thread_id,
        run_id=scope.run_id,
    )
    first = ledger.replay_from_cursor(scope=scope, cursor=cursor)
    second = ledger.replay_from_cursor(scope=scope, cursor=cursor)
    assert [event.sequence for event in first] == [event.sequence for event in second]


def test_cursor_replay_from_the_head_is_empty(ledger, scope, signer, record_run) -> None:
    record_run(ledger, scope)
    cursor = signer.verify(
        signer.sign(
            tenant_id=scope.tenant_id,
            principal_id=scope.principal_id,
            thread_id=scope.thread_id,
            run_id=scope.run_id,
            sequence=7,
            event_id="ev-7",
        ),
        tenant_id=scope.tenant_id,
        principal_id=scope.principal_id,
        thread_id=scope.thread_id,
        run_id=scope.run_id,
    )
    assert ledger.replay_from_cursor(scope=scope, cursor=cursor) == []


def test_cursor_replay_rejects_a_foreign_scope(
    ledger, scope, other_scope, signer, record_run
) -> None:
    record_run(ledger, scope)
    cursor = signer.verify(
        signer.sign(
            tenant_id=other_scope.tenant_id,
            principal_id=other_scope.principal_id,
            thread_id=other_scope.thread_id,
            run_id=other_scope.run_id,
            sequence=1,
            event_id="ev-1",
        ),
        tenant_id=other_scope.tenant_id,
        principal_id=other_scope.principal_id,
        thread_id=other_scope.thread_id,
        run_id=other_scope.run_id,
    )
    with pytest.raises(ScopeMismatchError):
        ledger.replay_from_cursor(scope=scope, cursor=cursor)


def test_cursor_replay_rejects_an_uncommitted_position(ledger, scope, signer) -> None:
    ledger.append_run_started(scope=scope, event_id="ev-1")
    ahead = signer.verify(
        signer.sign(
            tenant_id=scope.tenant_id,
            principal_id=scope.principal_id,
            thread_id=scope.thread_id,
            run_id=scope.run_id,
            sequence=5,
            event_id="ev-5",
        ),
        tenant_id=scope.tenant_id,
        principal_id=scope.principal_id,
        thread_id=scope.thread_id,
        run_id=scope.run_id,
    )
    with pytest.raises(ReplaySequenceError):
        ledger.replay_from_cursor(scope=scope, cursor=ahead)

    mismatched = signer.verify(
        signer.sign(
            tenant_id=scope.tenant_id,
            principal_id=scope.principal_id,
            thread_id=scope.thread_id,
            run_id=scope.run_id,
            sequence=1,
            event_id="ev-999",
        ),
        tenant_id=scope.tenant_id,
        principal_id=scope.principal_id,
        thread_id=scope.thread_id,
        run_id=scope.run_id,
    )
    with pytest.raises(ReplaySequenceError):
        ledger.replay_from_cursor(scope=scope, cursor=mismatched)


def test_cursor_replay_requires_a_cursor(ledger, scope) -> None:
    with pytest.raises(ReplaySequenceError):
        ledger.replay_from_cursor(scope=scope, cursor="not-a-cursor")


def test_run_summary_reports_the_run(ledger, scope, record_run) -> None:
    record_run(ledger, scope)
    summary = ledger.run_summary(scope=scope)
    assert summary.event_count == 7
    assert summary.latest_sequence == 7
    assert summary.terminal_count == 1
    assert summary.terminal_sequence == 7
    assert summary.terminal_status == "completed"
    assert summary.post_terminal_count == 0
    assert summary.event_type_counts["TEXT_MESSAGE_CONTENT"] == 1
    assert summary.status == "completed"
    assert summary.last_event_id == "ev-7"
    assert len(summary.head_chain_hash or "") == 64


def test_run_summary_of_an_unknown_scope(ledger, scope) -> None:
    summary = ledger.run_summary(scope=scope)
    assert summary.event_count == 0
    assert summary.latest_sequence == 0
    assert summary.terminal_sequence is None
    assert summary.head_chain_hash is None
    assert summary.status == "empty"


def test_run_summary_of_an_incomplete_run(ledger, scope, record_run) -> None:
    record_run(ledger, scope, terminal=False)
    summary = ledger.run_summary(scope=scope)
    assert summary.status == "running"
    assert summary.terminal_count == 0


def test_verify_chain_is_clean(ledger, scope, record_run) -> None:
    events = record_run(ledger, scope)
    verification = ledger.verify_chain(scope=scope)
    assert verification.ok
    assert verification.checked == len(events)
    assert verification.first_bad_sequence is None


def test_verify_chain_of_an_empty_run(ledger, scope) -> None:
    verification = ledger.verify_chain(scope=scope)
    assert verification.ok
    assert verification.checked == 0


def test_verify_chain_is_detected_after_an_out_of_band_write(tmp_path) -> None:
    """Simulate a writer that bypasses the API and the append-only triggers."""

    path = tmp_path / "tampered.sqlite3"
    with SQLiteLedger(path) as ledger:
        scope = RunScope.of(
            tenant_id="tenant-alpha",
            principal_id="principal-1",
            thread_id="thread-9",
            run_id="run-42",
        )
        for index in range(1, 4):
            ledger.append(
                scope=scope,
                event_type="RUN_STARTED" if index == 1 else "CUSTOM",
                event_id=f"ev-{index}",
                payload={"type": "RUN_STARTED" if index == 1 else "CUSTOM", "index": index},
            )
        assert ledger.verify_chain(scope=scope).ok

        connection = sqlite3.connect(path)
        connection.execute("DROP TRIGGER agent_events_no_update")
        connection.execute(
            "UPDATE agent_events SET payload_hash = ? WHERE sequence = 2",
            ("0" * 64,),
        )
        connection.commit()
        connection.close()

        verification = ledger.verify_chain(scope=scope)
        assert not verification.ok
        assert verification.first_bad_sequence == 2
        assert verification.reason == "chain hash mismatch"
        # The chain after the break is still reported as unverified.
        assert verification.checked == 1


def test_sqlite_triggers_block_update_and_delete(sqlite_ledger, scope) -> None:
    sqlite_ledger.append_run_started(scope=scope, event_id="ev-1")
    connection = sqlite3.connect(sqlite_ledger.path)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("UPDATE agent_events SET payload = '{}' WHERE sequence = 1")
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM agent_events WHERE sequence = 1")
    finally:
        connection.rollback()
        connection.close()
    assert sqlite_ledger.latest_sequence(scope=scope) == 1


def test_sqlite_content_is_readable_by_a_fresh_instance(tmp_path, scope, record_run) -> None:
    path = tmp_path / "persistent.sqlite3"
    with SQLiteLedger(path) as first:
        record_run(first, scope)
    with SQLiteLedger(path) as second:
        events = second.events(scope=scope)
        assert [event.sequence for event in events] == list(range(1, 8))
        assert events[3].payload["delta"] == "Checking the ledger."
        assert second.verify_chain(scope=scope).ok


def test_sqlite_creates_missing_parent_directories(tmp_path, scope) -> None:
    path = tmp_path / "nested" / "deeper" / "ledger.sqlite3"
    with SQLiteLedger(path) as ledger:
        ledger.append_run_started(scope=scope, event_id="ev-1")
    assert path.exists()


def test_sqlite_second_writer_extends_the_same_run(tmp_path, scope) -> None:
    path = tmp_path / "two-writers.sqlite3"
    with SQLiteLedger(path) as first, SQLiteLedger(path) as second:
        first.append_run_started(scope=scope, event_id="ev-1")
        event = second.append(
            scope=scope,
            event_type="CUSTOM",
            event_id="ev-2",
            payload={"type": "CUSTOM"},
        )
        assert event.sequence == 2
        assert first.latest_sequence(scope=scope) == 2


def test_backends_agree_on_a_run(tmp_path, scope, record_run) -> None:
    memory = InMemoryLedger()
    sqlite = SQLiteLedger(tmp_path / "agree.sqlite3")
    try:
        memory_events = record_run(memory, scope)
        sqlite_events = record_run(sqlite, scope)
        assert [event.model_dump() for event in memory_events] != []
        assert [event.sequence for event in memory_events] == [
            event.sequence for event in sqlite_events
        ]
        assert memory.verify_chain(scope=scope).ok
        assert sqlite.verify_chain(scope=scope).ok
        # Chain hashes are backend independent: they cover only sequence,
        # event id and payload hash, none of which depend on storage.
        assert memory_events[-1].chain_hash == sqlite_events[-1].chain_hash
        assert memory.run_summary(scope=scope).event_type_counts == (
            sqlite.run_summary(scope=scope).event_type_counts
        )
    finally:
        memory.close()
        sqlite.close()


def test_close_is_idempotent(tmp_path) -> None:
    ledger = SQLiteLedger(tmp_path / "close.sqlite3")
    ledger.close()
    ledger.close()
