#!/usr/bin/env python3
"""Executable proof of agui-replay-ledger.

Run it::

    PYTHONPATH=src python3 examples/demo.py

It records a multi-event agent run into a real SQLite ledger, mints a
scope-bound replay cursor mid-stream, resumes from that cursor, rejects a
cross-tenant and a tampered replay with the same non-enumerating error,
checks the three permission profiles, and prints a redacted audit receipt.

Every step asserts its own outcome; the script exits non-zero on the first
failure.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any

try:  # allow running from a plain checkout without an install
    from agui_replay_ledger import (
        CONTRACT_WORKSPACE_WRITE,
        READ_ONLY,
        WORKSPACE_WRITE,
        PermissionConfig,
        ReceiptProjector,
        ReferenceHasher,
        ReplayCursorError,
        ReplayCursorSigner,
        RunScope,
        ScopeMismatchError,
        SQLiteLedger,
        build_permission_rules,
        check_path,
        validate_permission_config,
    )
except ModuleNotFoundError:  # pragma: no cover - convenience path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from agui_replay_ledger import (  # type: ignore[no-redef]
        CONTRACT_WORKSPACE_WRITE,
        READ_ONLY,
        WORKSPACE_WRITE,
        PermissionConfig,
        ReceiptProjector,
        ReferenceHasher,
        ReplayCursorError,
        ReplayCursorSigner,
        RunScope,
        ScopeMismatchError,
        SQLiteLedger,
        build_permission_rules,
        check_path,
        validate_permission_config,
    )

CURSOR_SECRET = "demo-cursor-secret-0123456789abcdef"
RECEIPT_SECRET = "demo-receipt-secret-0123456789abcdef"
FAKE_CREDENTIAL = "credential-value-9f3a2b1c-not-real"
FAKE_BEARER = "Bearer example-token-abc123def456"

CHECKS = 0


def section(number: int, title: str) -> None:
    print(f"\n{'=' * 78}\n{number}. {title}\n{'=' * 78}")


def check(label: str) -> None:
    global CHECKS
    CHECKS += 1
    print(f"  ok  {label}")


def require(label: str, condition: Any) -> None:
    if not condition:
        print(f"\nFAIL: {label}")
        raise SystemExit(1)
    check(label)


def build_scope() -> RunScope:
    return RunScope.of(
        tenant_id="tenant-northwind",
        principal_id="principal-42",
        thread_id="thread-7",
        run_id="run-2026-04-01-0001",
    )


def record_run(ledger: SQLiteLedger, scope: RunScope) -> None:
    append = ledger.append
    append(
        scope=scope,
        event_type="RUN_STARTED",
        event_id="ev-01",
        payload={"type": "RUN_STARTED", "threadId": scope.thread_id},
    )
    append(
        scope=scope,
        event_type="STEP_STARTED",
        event_id="ev-02",
        payload={"type": "STEP_STARTED", "stepName": "gather-context"},
    )
    append(
        scope=scope,
        event_type="TOOL_CALL_START",
        event_id="ev-03",
        payload={
            "type": "TOOL_CALL_START",
            "toolCallId": "call-1",
            "toolCallName": "fetch_orders",
        },
    )
    append(
        scope=scope,
        event_type="TOOL_CALL_ARGS",
        event_id="ev-04",
        payload={
            "type": "TOOL_CALL_ARGS",
            "toolCallId": "call-1",
            # Secrets a real run might carry, to prove the receipt is redacted.
            "delta": json.dumps(
                {
                    "account": "NW-1042",
                    "api_key": FAKE_CREDENTIAL,
                    "headers": {"authorization": FAKE_BEARER},
                }
            ),
        },
    )
    append(
        scope=scope,
        event_type="TOOL_CALL_END",
        event_id="ev-05",
        payload={"type": "TOOL_CALL_END", "toolCallId": "call-1"},
    )
    append(
        scope=scope,
        event_type="TOOL_CALL_RESULT",
        event_id="ev-06",
        payload={
            "type": "TOOL_CALL_RESULT",
            "toolCallId": "call-1",
            "content": "3 open orders",
        },
    )
    append(
        scope=scope,
        event_type="TEXT_MESSAGE_START",
        event_id="ev-07",
        payload={
            "type": "TEXT_MESSAGE_START",
            "messageId": "msg-1",
            "role": "assistant",
        },
    )
    append(
        scope=scope,
        event_type="TEXT_MESSAGE_CONTENT",
        event_id="ev-08",
        payload={
            "type": "TEXT_MESSAGE_CONTENT",
            "messageId": "msg-1",
            "delta": "You have three open orders.",
        },
    )
    append(
        scope=scope,
        event_type="TEXT_MESSAGE_END",
        event_id="ev-09",
        payload={"type": "TEXT_MESSAGE_END", "messageId": "msg-1"},
    )
    append(
        scope=scope,
        event_type="STEP_FINISHED",
        event_id="ev-10",
        payload={"type": "STEP_FINISHED", "stepName": "gather-context"},
    )
    append(
        scope=scope,
        event_type="RUN_FINISHED",
        event_id="ev-11",
        payload={"type": "RUN_FINISHED"},
        is_terminal=True,
        terminal_status="completed",
        terminal_reason="completed",
    )


def main() -> int:
    scope = build_scope()
    signer = ReplayCursorSigner(CURSOR_SECRET, max_age_seconds=3600)
    hasher = ReferenceHasher(RECEIPT_SECRET)

    with tempfile.TemporaryDirectory(prefix="agui-replay-ledger-demo-") as workspace:
        database = Path(workspace) / "ledger.sqlite3"
        with SQLiteLedger(database) as ledger:
            section(1, "Record a multi-event agent run into a SQLite ledger")
            record_run(ledger, scope)
            summary = ledger.run_summary(scope=scope)
            print(f"  ledger file      : {database}")
            print(f"  events committed : {summary.event_count}")
            print(f"  latest sequence  : {summary.latest_sequence}")
            print(
                f"  terminal         : sequence {summary.terminal_sequence}"
                f" ({summary.terminal_status})"
            )
            print(f"  event types      : {json.dumps(summary.event_type_counts, sort_keys=True)}")
            require("eleven events committed", summary.event_count == 11)
            require(
                "sequences are monotonic 1..11",
                [event.sequence for event in ledger.events(scope=scope)] == list(range(1, 12)),
            )
            require("run settled as completed", summary.status == "completed")

            section(2, "Mint a scope-bound replay cursor mid-stream")
            anchor = ledger.get_event(scope=scope, sequence=7, event_id="ev-07")
            require("mid-stream anchor is committed", anchor is not None)
            token = signer.sign(
                tenant_id=scope.tenant_id,
                principal_id=scope.principal_id,
                thread_id=scope.thread_id,
                run_id=scope.run_id,
                sequence=anchor.sequence,
                event_id=anchor.event_id,
            )
            print(f"  cursor token     : {token}")
            print(f"  bound scope      : {scope.as_tuple()}")
            print(f"  bound position   : sequence {anchor.sequence}, event {anchor.event_id}")
            url_safe = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.")
            print(f"  token is URL-safe: {set(token) <= url_safe}")
            cursor = signer.verify(
                token,
                tenant_id=scope.tenant_id,
                principal_id=scope.principal_id,
                thread_id=scope.thread_id,
                run_id=scope.run_id,
            )
            require("cursor verifies inside its own scope", cursor.sequence == 7)

            section(3, "Resume from the cursor")
            resumed = ledger.replay_from_cursor(scope=scope, cursor=cursor)
            for event in resumed:
                print(f"  seq {event.sequence:>2}  {event.event_type:<22} {event.chain_hash[:12]}")
            require(
                "resume returns exactly the remaining events",
                [event.sequence for event in resumed] == [8, 9, 10, 11],
            )
            require(
                "resume is idempotent",
                [event.sequence for event in ledger.replay_from_cursor(scope=scope, cursor=cursor)]
                == [8, 9, 10, 11],
            )

            section(4, "Reject replays that must not succeed")
            failures: dict[str, str] = {}
            try:
                signer.verify(
                    token,
                    tenant_id="tenant-contoso",
                    principal_id=scope.principal_id,
                    thread_id=scope.thread_id,
                    run_id=scope.run_id,
                )
            except ReplayCursorError as exc:
                failures["cross-tenant"] = str(exc)
            tampered = token[:-2] + ("AA" if not token.endswith("AA") else "BB")
            try:
                signer.verify(
                    tampered,
                    tenant_id=scope.tenant_id,
                    principal_id=scope.principal_id,
                    thread_id=scope.thread_id,
                    run_id=scope.run_id,
                )
            except ReplayCursorError as exc:
                failures["tampered"] = str(exc)
            try:
                signer.verify(
                    "not-a-cursor",
                    tenant_id=scope.tenant_id,
                    principal_id=scope.principal_id,
                    thread_id=scope.thread_id,
                    run_id=scope.run_id,
                )
            except ReplayCursorError as exc:
                failures["malformed"] = str(exc)
            for label, message in failures.items():
                print(f"  {label:<14}: ReplayCursorError: {message}")
            require("all three replays failed", len(failures) == 3)
            require(
                "the failure text is identical and non-enumerating",
                len(set(failures.values())) == 1,
            )
            require(
                "the failure text reveals no identifiers",
                scope.run_id not in failures["cross-tenant"]
                and scope.tenant_id not in failures["cross-tenant"],
            )

            foreign_scope = RunScope.of(
                tenant_id="tenant-contoso",
                principal_id=scope.principal_id,
                thread_id=scope.thread_id,
                run_id=scope.run_id,
            )
            foreign_cursor = signer.verify(
                signer.sign(
                    tenant_id=foreign_scope.tenant_id,
                    principal_id=foreign_scope.principal_id,
                    thread_id=foreign_scope.thread_id,
                    run_id=foreign_scope.run_id,
                    sequence=1,
                    event_id="ev-01",
                ),
                tenant_id=foreign_scope.tenant_id,
                principal_id=foreign_scope.principal_id,
                thread_id=foreign_scope.thread_id,
                run_id=foreign_scope.run_id,
            )
            try:
                ledger.replay_from_cursor(scope=scope, cursor=foreign_cursor)
                raise SystemExit("FAIL: a foreign cursor was accepted")
            except ScopeMismatchError as exc:
                print(f"  ledger refuses a foreign cursor: {exc}")
                check("ledger refuses a foreign-scope cursor")
            require("a foreign scope sees no events", ledger.events(scope=foreign_scope) == [])

            section(5, "Validate the sandbox permission profiles")
            profiles = [READ_ONLY, WORKSPACE_WRITE, CONTRACT_WORKSPACE_WRITE]
            probe_paths = [
                "/workspace/src/app.py",
                "/workspace/.env",
                "/skills/one/SKILL.md",
                "/contracts/msa.pdf",
                "/etc/passwd",
            ]
            for profile in profiles:
                config = PermissionConfig(profile=profile)
                validation = validate_permission_config(config)
                rules = build_permission_rules(config)
                print(f"\n  profile {profile!r}: ok={validation.ok} rules={len(rules)}")
                print(f"    {'path':<26} {'read':<6} {'write':<6}")
                for path in probe_paths:
                    read = "allow" if check_path(rules, path, "read").allowed else "deny"
                    write = "allow" if check_path(rules, path, "write").allowed else "deny"
                    print(f"    {path:<26} {read:<6} {write:<6}")
                require(f"{profile} config is valid", validation.ok)

            read_only_rules = build_permission_rules(PermissionConfig(profile=READ_ONLY))
            require(
                "read_only allows reads and denies writes",
                check_path(read_only_rules, "/workspace/app.py", "read").allowed
                and not check_path(read_only_rules, "/workspace/app.py", "write").allowed,
            )
            workspace_rules = build_permission_rules(PermissionConfig(profile=WORKSPACE_WRITE))
            require(
                "workspace_write denies .env inside its own root",
                not check_path(workspace_rules, "/workspace/.env", "write").allowed,
            )
            require(
                "workspace_write denies paths outside its root",
                not check_path(workspace_rules, "/etc/passwd", "read").allowed,
            )
            contract_rules = build_permission_rules(
                PermissionConfig(profile=CONTRACT_WORKSPACE_WRITE)
            )
            require(
                "contract_workspace_write covers both roots",
                check_path(contract_rules, "/contracts/msa.pdf", "write").allowed
                and check_path(contract_rules, "/workspace/draft.md", "write").allowed,
            )
            broken = validate_permission_config(
                PermissionConfig(profile=WORKSPACE_WRITE, workspace_root="/**")
            )
            fallback = build_permission_rules(
                PermissionConfig(profile=WORKSPACE_WRITE, workspace_root="/**")
            )
            print(f"\n  too-broad workspace root -> issues: {list(broken.issues)}")
            require("a too-broad writable root is reported", not broken.ok)
            require(
                "an invalid config without require_profile falls back to read_only",
                check_path(fallback, "/workspace/app.py", "read").allowed
                and not check_path(fallback, "/workspace/app.py", "write").allowed,
            )

            section(6, "Project a redacted audit receipt")
            projector = ReceiptProjector(ledger, hasher=hasher)
            policy = projector.mint_policy_decision(
                scope=scope,
                tenant_active=True,
                principal_active=True,
                membership_active=True,
                run_membership_match=True,
                capability_active=True,
            )
            receipt = projector.project(
                scope=scope,
                runtime_identity={"provider": "anthropic", "model": "claude-sonnet-4"},
                receipt_refs={"context_profile": hasher.hash_ref("context-profile", "ctx-9")},
                pre_provider_policy=policy,
            )
            rendered = json.dumps(receipt.to_dict(), indent=2, sort_keys=True)
            print(rendered)
            require("receipt schema version", receipt.schema_version == "agui-run-receipt.v1")
            require("receipt status is completed", receipt.status == "completed")
            require("receipt chain is verified", receipt.ledger.chain_verified)
            require(
                "receipt carries no raw payload values",
                FAKE_CREDENTIAL not in rendered
                and FAKE_BEARER not in rendered
                and "api_key" not in rendered
                and "authorization" not in rendered,
            )
            require(
                "receipt carries no raw identifiers",
                scope.tenant_id not in rendered
                and scope.run_id not in rendered
                and scope.principal_id not in rendered,
            )
            require("receipt records the runtime", receipt.runtime.provider == "anthropic")
            require(
                "receipt records the pre-provider policy reference",
                receipt.receipts.pre_provider_policy == policy["decision_ref_hash"],
            )

            section(7, "Verify the tamper-evident chain")
            verification = ledger.verify_chain(scope=scope)
            print(f"  chain verified   : {verification.ok}")
            print(f"  rows checked     : {verification.checked}")
            print(f"  head chain hash  : {summary.head_chain_hash}")
            require("hash chain re-derives cleanly", verification.ok and verification.checked == 11)
            require("head chain hash is a sha-256", len(summary.head_chain_hash or "") == 64)

    print(f"\n{'=' * 78}\nALL {CHECKS} CHECKS PASSED\n{'=' * 78}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
