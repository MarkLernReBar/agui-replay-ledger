"""Receipt redaction, schema validation and reference hashing."""

from __future__ import annotations

import json

import pytest

from agui_replay_ledger import (
    RECEIPT_SCHEMA_VERSION,
    ReceiptError,
    ReceiptProjector,
    ReferenceHasher,
    RunReceipt,
    receipt_digest,
    redact_value,
    safe_json,
)
from agui_replay_ledger.receipts import PRE_PROVIDER_POLICY_SCHEMA, ReceiptConfigurationError

from .conftest import RECEIPT_SECRET, RUN, TENANT

# A fake credential used only to prove redaction. It matches no real key.
FAKE_CREDENTIAL = "credential-value-9f3a2b1c-not-real"
FAKE_BEARER = "Bearer example-token-abc123def456"
FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefgh"


@pytest.fixture
def projector(ledger, hasher) -> ReceiptProjector:
    return ReceiptProjector(ledger, hasher=hasher)


def _run_with_secrets(ledger, scope):
    ledger.append_run_started(scope=scope, event_id="ev-1")
    ledger.append(
        scope=scope,
        event_type="TOOL_CALL_START",
        event_id="ev-2",
        payload={
            "type": "TOOL_CALL_START",
            "toolCallId": "call-1",
            "toolCallName": "fetch",
            "args": {
                "api_key": FAKE_CREDENTIAL,
                "authorization": FAKE_BEARER,
                "nested": {"refresh_token": FAKE_JWT},
                "url": "https://example.invalid/data",
            },
        },
    )
    ledger.append(
        scope=scope,
        event_type="RUN_ERROR",
        event_id="ev-3",
        payload={"type": "RUN_ERROR", "message": f"upstream rejected {FAKE_CREDENTIAL}"},
        is_terminal=True,
        terminal_status="error",
        terminal_reason=f"provider said no: {FAKE_BEARER}",
    )


def test_receipt_schema_and_status(projector, scope, record_run) -> None:
    record_run(projector.ledger, scope)
    receipt = projector.project(scope=scope)
    assert isinstance(receipt, RunReceipt)
    assert receipt.schema_version == RECEIPT_SCHEMA_VERSION
    assert receipt.status == "completed"
    assert receipt.terminal.count == 1
    assert receipt.terminal.sequence == 7
    assert receipt.terminal.post_terminal_event_count == 0
    assert receipt.ledger.event_count == 7
    assert receipt.ledger.chain_verified
    assert receipt.ledger.chain_checked == 7
    assert receipt.ledger.event_type_counts["RUN_FINISHED"] == 1
    assert receipt.cancellation.requested is False
    assert receipt.cancellation.settled is False


def test_receipt_is_json_serializable_with_camel_case_aliases(projector, scope, record_run) -> None:
    record_run(projector.ledger, scope)
    payload = projector.project(scope=scope).to_dict()
    assert payload["schemaVersion"] == RECEIPT_SCHEMA_VERSION
    assert "lastCommittedSequence" in payload["terminal"]
    assert "chainVerified" in payload["ledger"]
    assert json.loads(json.dumps(payload)) == payload


def test_receipt_never_leaks_payload_values(projector, ledger, scope) -> None:
    _run_with_secrets(ledger, scope)
    rendered = projector.project(scope=scope).to_dict()
    text = json.dumps(rendered)
    assert FAKE_CREDENTIAL not in text
    assert FAKE_BEARER not in text
    assert FAKE_JWT not in text
    assert "api_key" not in text
    assert "authorization" not in text
    assert "refresh_token" not in text
    # The tool call and the failure are still visible as counts, not content.
    assert rendered["ledger"]["eventTypeCounts"]["TOOL_CALL_START"] == 1
    assert rendered["status"] == "error"


def test_receipt_hashes_identifiers(projector, ledger, scope) -> None:
    _run_with_secrets(ledger, scope)
    receipt = projector.project(scope=scope)
    text = json.dumps(receipt.to_dict())
    assert scope.tenant_id not in text
    assert scope.run_id not in text
    assert scope.principal_id not in text
    assert scope.thread_id not in text
    for ref in (
        receipt.correlation.tenant_ref_hash,
        receipt.correlation.principal_ref_hash,
        receipt.correlation.thread_ref_hash,
        receipt.correlation.run_ref_hash,
        receipt.correlation.event_ref_hash,
        receipt.correlation.ledger_receipt_ref_hash,
        receipt.correlation.readback_ref_hash,
        receipt.terminal.reason_hash,
        receipt.ledger.head_chain_hash,
    ):
        assert ref is not None
        assert len(ref) == 64
        assert set(ref) <= set("0123456789abcdef")


def test_receipt_references_are_stable_and_keyed(projector, ledger, scope) -> None:
    _run_with_secrets(ledger, scope)
    first = projector.project(scope=scope)
    second = projector.project(scope=scope)
    assert first.to_dict() == second.to_dict()
    assert receipt_digest(first) == receipt_digest(second)

    other_key = ReferenceHasher("a-totally-different-receipt-key-0123456789")
    other = ReceiptProjector(ledger, hasher=other_key).project(scope=scope)
    assert other.correlation.run_ref_hash != first.correlation.run_ref_hash


def test_receipt_of_an_empty_run(projector, scope) -> None:
    receipt = projector.project(scope=scope)
    assert receipt.status == "empty"
    assert receipt.ledger.event_count == 0
    assert receipt.ledger.head_chain_hash is None
    assert receipt.terminal.sequence is None
    assert receipt.correlation.ledger_receipt_ref_hash is None
    assert receipt.correlation.event_ref_hash is None


def test_receipt_records_cancellation(ledger, hasher, scope) -> None:
    ledger.append_run_started(scope=scope, event_id="ev-1")
    ledger.append(
        scope=scope,
        event_type="CANCELLATION_REQUESTED",
        event_id="ev-2",
        payload={"type": "CANCELLATION_REQUESTED", "reason": "user pressed stop"},
    )
    ledger.append(
        scope=scope,
        event_type="RUN_FINISHED",
        event_id="ev-3",
        payload={"type": "RUN_FINISHED"},
        is_terminal=True,
        terminal_status="cancelled",
        terminal_reason="cancelled by user",
    )
    receipt = ReceiptProjector(ledger, hasher=hasher).project(scope=scope)
    assert receipt.cancellation.requested
    assert receipt.cancellation.settled
    assert receipt.status == "cancelled"
    assert receipt.terminal.reason_hash is not None


def test_receipt_rejects_an_incomplete_scope(projector) -> None:
    with pytest.raises(ReceiptError):
        projector.project(scope={"tenant_id": TENANT, "run_id": RUN})


def test_receipt_refs_must_be_hash_shaped(projector, scope) -> None:
    with pytest.raises(ReceiptError):
        projector.project(scope=scope, receipt_refs={"provider": "raw-value"})
    with pytest.raises(ReceiptError):
        projector.project(scope=scope, receipt_refs={"surprise": "a" * 64})

    known = "a" * 64
    receipt = projector.project(
        scope=scope,
        receipt_refs={
            "provider": known,
            "context_profile": known,
            "parent_run_ref_hash": known,
        },
    )
    assert receipt.receipts.provider == known
    assert receipt.receipts.context_profile == known
    assert receipt.retry.parent_run_ref_hash == known
    assert receipt.receipts.knowledge is None


def test_receipt_refs_accept_explicit_none(projector, scope) -> None:
    receipt = projector.project(scope=scope, receipt_refs={"knowledge": None, "provider": ""})
    assert receipt.receipts.knowledge is None
    assert receipt.receipts.provider is None


def test_runtime_identity_is_allowlisted(projector, scope) -> None:
    allowed = projector.project(
        scope=scope,
        runtime_identity={"provider": "anthropic", "model": "claude-sonnet-4"},
    )
    assert allowed.runtime.provider == "anthropic"
    assert allowed.runtime.model == "claude-sonnet-4"

    refused = projector.project(
        scope=scope,
        runtime_identity={"provider": "not-a-provider", "model": "has spaces and /slashes/"},
    )
    assert refused.runtime.provider is None
    assert refused.runtime.model is None

    with pytest.raises(ReceiptError):
        projector.project(scope=scope, runtime_identity={"provider": "openai", "extra": "x"})


def test_pre_provider_policy_round_trip(projector, scope) -> None:
    decision = projector.mint_policy_decision(
        scope=scope,
        tenant_active=True,
        principal_active=True,
        membership_active=True,
        run_membership_match=True,
        capability_active=True,
    )
    assert decision["schema_version"] == PRE_PROVIDER_POLICY_SCHEMA
    receipt = projector.project(scope=scope, pre_provider_policy=decision)
    assert receipt.receipts.pre_provider_policy == decision["decision_ref_hash"]


@pytest.mark.parametrize(
    "mutation",
    [
        {"tenant_active": False},
        {"decision": "deny"},
        {"schema_version": "something-else.v9"},
        {"decision_point": "somewhere_else"},
        {"unexpected": True},
    ],
)
def test_pre_provider_policy_must_re_derive(projector, scope, mutation) -> None:
    decision = projector.mint_policy_decision(
        scope=scope,
        tenant_active=True,
        principal_active=True,
        membership_active=True,
        run_membership_match=True,
        capability_active=True,
    )
    decision.update(mutation)
    with pytest.raises(ReceiptError):
        projector.project(scope=scope, pre_provider_policy=decision)


def test_pre_provider_policy_hash_is_scope_bound(projector, scope, other_scope) -> None:
    decision = projector.mint_policy_decision(
        scope=scope,
        tenant_active=True,
        principal_active=True,
        membership_active=True,
        run_membership_match=True,
        capability_active=True,
    )
    with pytest.raises(ReceiptError):
        projector.project(scope=other_scope, pre_provider_policy=decision)


def test_policy_decision_guard_raises_for_a_bad_decision(projector, scope) -> None:
    decision = projector.mint_policy_decision(
        scope=scope,
        tenant_active=True,
        principal_active=True,
        membership_active=True,
        run_membership_match=True,
        capability_active=True,
    )
    projector.assert_policy_decision_holds(scope=scope, policy=decision)
    broken = {**decision, "capability_active": False}
    with pytest.raises(PermissionError):
        projector.assert_policy_decision_holds(scope=scope, policy=broken)


def test_reference_hasher_guards_its_key() -> None:
    with pytest.raises(ReceiptConfigurationError):
        ReferenceHasher("short")
    with pytest.raises(ReceiptConfigurationError):
        ReferenceHasher(RECEIPT_SECRET, salt=" ")


def test_reference_hasher_is_deterministic_and_kind_separated(hasher) -> None:
    assert hasher.hash_ref("run", TENANT, RUN) == hasher.hash_ref("run", TENANT, RUN)
    assert hasher.hash_ref("run", TENANT, RUN) != hasher.hash_ref("thread", TENANT, RUN)


def test_redact_value_scrubs_sensitive_keys() -> None:
    redacted = redact_value(
        {
            "api_key": FAKE_CREDENTIAL,
            "Authorization": FAKE_BEARER,
            "client_secret": FAKE_JWT,
            "safe": "keep me",
            "count": 3,
            "flag": True,
            "nothing": None,
        }
    )
    assert redacted["api_key"] == "[redacted]"
    assert redacted["Authorization"] == "[redacted]"
    assert redacted["client_secret"] == "[redacted]"
    assert redacted["safe"] == "keep me"
    assert redacted["count"] == 3
    assert redacted["flag"] is True
    assert redacted["nothing"] is None


def test_redact_value_scrubs_text_inside_safe_keys() -> None:
    redacted = redact_value({"note": f"call with {FAKE_BEARER} then {FAKE_JWT}"})
    assert "[redacted]" in redacted["note"]
    assert "example-token-abc123def456" not in redacted["note"]


def test_redact_value_scrubs_inline_assignments() -> None:
    redacted = redact_value({"log": "token=abcdef123456 password: hunter2"})
    assert "abcdef123456" not in redacted["log"]
    assert "hunter2" not in redacted["log"]


def test_redact_value_bounds_depth_and_breadth() -> None:
    deep: dict = {}
    node = deep
    for _ in range(12):
        child: dict = {}
        node["next"] = child
        node = child
    assert "[truncated]" in json.dumps(redact_value(deep))

    broad = redact_value({f"k{index}": index for index in range(100)})
    assert broad["[truncated]"] is True
    assert len(broad) == 41

    long_list = redact_value(list(range(100)))
    assert long_list[-1] == "[truncated]"
    assert len(long_list) == 41


def test_redact_value_handles_nested_json_strings() -> None:
    redacted = redact_value({"payload_json": json.dumps({"api_key": FAKE_CREDENTIAL})})
    assert FAKE_CREDENTIAL not in redacted["payload_json"]
    assert json.loads(redacted["payload_json"])["api_key"] == "[redacted]"


def test_redact_value_bounds_long_text() -> None:
    redacted = redact_value({"note": "x" * 5000})
    assert len(redacted["note"]) == 1000


def test_safe_json_is_deterministic() -> None:
    value = {"b": 2, "a": {"secret": FAKE_CREDENTIAL}}
    assert safe_json(value) == safe_json(value)
    assert FAKE_CREDENTIAL not in safe_json(value)
    assert json.loads(safe_json(value)) == json.loads(safe_json(value))
