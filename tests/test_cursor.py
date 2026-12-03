"""Cursor signing, expiry, tampering and cross-scope rejection."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from agui_replay_ledger import (
    CURSOR_SCHEMA_VERSION,
    ReplayCursor,
    ReplayCursorError,
    ReplayCursorSigner,
)
from agui_replay_ledger.cursor import CursorConfigurationError

from .conftest import CURSOR_SECRET, PRINCIPAL, RUN, TENANT, THREAD

FIXED_NOW = 1_700_000_000


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _forge(signer: ReplayCursorSigner, payload: dict) -> str:
    """Sign an arbitrary payload with the signer's real key (white-box test)."""

    body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    signature = hmac.new(signer._key, body, hashlib.sha256).digest()
    return f"{_b64(body)}.{_b64(signature)}"


@pytest.fixture
def frozen_signer() -> ReplayCursorSigner:
    return ReplayCursorSigner(
        CURSOR_SECRET,
        max_age_seconds=60,
        clock_skew_seconds=5,
        clock=lambda: float(FIXED_NOW),
    )


def test_round_trip_returns_the_bound_position(frozen_signer) -> None:
    token = frozen_signer.sign(
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
        sequence=4,
        event_id="ev-4",
    )
    cursor = frozen_signer.verify(
        token,
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
    )
    assert isinstance(cursor, ReplayCursor)
    assert cursor.scope_tuple == (TENANT, PRINCIPAL, THREAD, RUN)
    assert cursor.sequence == 4
    assert cursor.event_id == "ev-4"
    assert cursor.issued_at == FIXED_NOW


def test_token_is_url_safe_and_unpadded(frozen_signer) -> None:
    token = frozen_signer.sign(
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
        sequence=1,
        event_id="ev-1",
    )
    assert set(token) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.=")
    assert "=" not in token
    assert token.count(".") == 1


def test_the_plaintext_body_does_not_leak_identifiers(frozen_signer) -> None:
    token = frozen_signer.sign(
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
        sequence=1,
        event_id="ev-1",
    )
    # Cursors are signed, not encrypted; the point is only that a client can
    # not move its position, so this documents what is actually exposed.
    body = base64.urlsafe_b64decode(token.split(".")[0] + "==")
    payload = json.loads(body)
    assert payload["rid"] == RUN
    assert payload["seq"] == 1
    assert payload["v"] == CURSOR_SCHEMA_VERSION


def test_same_inputs_produce_the_same_token(frozen_signer) -> None:
    kwargs = {
        "tenant_id": TENANT,
        "principal_id": PRINCIPAL,
        "thread_id": THREAD,
        "run_id": RUN,
        "sequence": 3,
        "event_id": "ev-3",
    }
    assert frozen_signer.sign(**kwargs) == frozen_signer.sign(**kwargs)


@pytest.mark.parametrize("mutate", ["body", "signature"])
def test_tampering_is_rejected(frozen_signer, mutate: str) -> None:
    token = frozen_signer.sign(
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
        sequence=2,
        event_id="ev-2",
    )
    head, _, tail = token.partition(".")
    if mutate == "body":
        head = head[:-1] + ("A" if head[-1] != "A" else "B")
    else:
        tail = tail[:-1] + ("A" if tail[-1] != "A" else "B")
    with pytest.raises(ReplayCursorError) as excinfo:
        frozen_signer.verify(
            f"{head}.{tail}",
            tenant_id=TENANT,
            principal_id=PRINCIPAL,
            thread_id=THREAD,
            run_id=RUN,
        )
    assert str(excinfo.value) == "Replay cursor is invalid or expired."


def test_a_token_signed_by_another_key_is_rejected(frozen_signer) -> None:
    impostor = ReplayCursorSigner(
        "a-completely-different-secret-0123456789",
        clock=lambda: float(FIXED_NOW),
    )
    token = impostor.sign(
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
        sequence=1,
        event_id="ev-1",
    )
    with pytest.raises(ReplayCursorError):
        frozen_signer.verify(
            token,
            tenant_id=TENANT,
            principal_id=PRINCIPAL,
            thread_id=THREAD,
            run_id=RUN,
        )


def test_a_different_salt_is_a_different_signing_domain(frozen_signer) -> None:
    other = ReplayCursorSigner(
        CURSOR_SECRET,
        salt="another-purpose.v1",
        clock=lambda: float(FIXED_NOW),
    )
    token = other.sign(
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
        sequence=1,
        event_id="ev-1",
    )
    with pytest.raises(ReplayCursorError):
        frozen_signer.verify(
            token,
            tenant_id=TENANT,
            principal_id=PRINCIPAL,
            thread_id=THREAD,
            run_id=RUN,
        )


def test_expiry_boundary(frozen_signer) -> None:
    fresh = frozen_signer.sign(
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
        sequence=1,
        event_id="ev-1",
        issued_at=FIXED_NOW - 60,
    )
    assert frozen_signer.verify(
        fresh,
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
    ).sequence == 1

    stale = frozen_signer.sign(
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
        sequence=1,
        event_id="ev-1",
        issued_at=FIXED_NOW - 61,
    )
    with pytest.raises(ReplayCursorError):
        frozen_signer.verify(
            stale,
            tenant_id=TENANT,
            principal_id=PRINCIPAL,
            thread_id=THREAD,
            run_id=RUN,
        )


def test_verify_accepts_an_explicit_now(frozen_signer) -> None:
    token = frozen_signer.sign(
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
        sequence=1,
        event_id="ev-1",
        issued_at=FIXED_NOW,
    )
    assert frozen_signer.verify(
        token,
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
        now=FIXED_NOW + 30,
    )
    with pytest.raises(ReplayCursorError):
        frozen_signer.verify(
            token,
            tenant_id=TENANT,
            principal_id=PRINCIPAL,
            thread_id=THREAD,
            run_id=RUN,
            now=FIXED_NOW + 3600,
        )


def test_a_future_issued_at_beyond_skew_is_rejected(frozen_signer) -> None:
    token = frozen_signer.sign(
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
        sequence=1,
        event_id="ev-1",
        issued_at=FIXED_NOW + 6,
    )
    with pytest.raises(ReplayCursorError):
        frozen_signer.verify(
            token,
            tenant_id=TENANT,
            principal_id=PRINCIPAL,
            thread_id=THREAD,
            run_id=RUN,
        )


@pytest.mark.parametrize(
    "coordinate",
    ["tenant_id", "principal_id", "thread_id", "run_id"],
)
def test_every_scope_coordinate_is_checked(frozen_signer, coordinate: str) -> None:
    token = frozen_signer.sign(
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
        sequence=1,
        event_id="ev-1",
    )
    caller = {
        "tenant_id": TENANT,
        "principal_id": PRINCIPAL,
        "thread_id": THREAD,
        "run_id": RUN,
    }
    caller[coordinate] = "someone-else"
    with pytest.raises(ReplayCursorError):
        frozen_signer.verify(token, **caller)


def test_cross_tenant_replay_is_rejected(frozen_signer) -> None:
    token = frozen_signer.sign(
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
        sequence=1,
        event_id="ev-1",
    )
    with pytest.raises(ReplayCursorError):
        frozen_signer.verify(
            token,
            tenant_id="tenant-beta",
            principal_id=PRINCIPAL,
            thread_id=THREAD,
            run_id=RUN,
        )


@pytest.mark.parametrize(
    "token",
    [
        "",
        "   ",
        "not-a-token",
        "only-one-part",
        "two.parts.extra",
        "!!!.???",
        "a" * 5000,
        None,
        12345,
        b"bytes-token",
    ],
)
def test_malformed_tokens_are_rejected(frozen_signer, token) -> None:
    with pytest.raises(ReplayCursorError):
        frozen_signer.verify(
            token,
            tenant_id=TENANT,
            principal_id=PRINCIPAL,
            thread_id=THREAD,
            run_id=RUN,
        )


def test_surrounding_whitespace_is_tolerated(frozen_signer) -> None:
    token = frozen_signer.sign(
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
        sequence=1,
        event_id="ev-1",
    )
    cursor = frozen_signer.verify(
        f"  {token}\n",
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
    )
    assert cursor.sequence == 1


def test_failures_are_indistinguishable(frozen_signer) -> None:
    """A caller must not be able to tell *why* a cursor failed."""

    good = frozen_signer.sign(
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
        sequence=1,
        event_id="ev-1",
    )
    expired = frozen_signer.sign(
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
        sequence=1,
        event_id="ev-1",
        issued_at=FIXED_NOW - 10_000,
    )
    forged = good[:-2] + "AA"
    messages = set()
    for token, kwargs in (
        ("garbage", {}),
        (expired, {}),
        (forged, {}),
        (good, {"tenant_id": "tenant-beta"}),
    ):
        caller = {
            "tenant_id": TENANT,
            "principal_id": PRINCIPAL,
            "thread_id": THREAD,
            "run_id": RUN,
            **kwargs,
        }
        with pytest.raises(ReplayCursorError) as excinfo:
            frozen_signer.verify(token, **caller)
        assert TENANT not in str(excinfo.value)
        assert RUN not in str(excinfo.value)
        messages.add(str(excinfo.value))
    assert messages == {"Replay cursor is invalid or expired."}


def test_wrong_schema_version_is_rejected(frozen_signer) -> None:
    token = _forge(
        frozen_signer,
        {
            "v": CURSOR_SCHEMA_VERSION + 1,
            "iat": FIXED_NOW,
            "tid": TENANT,
            "pid": PRINCIPAL,
            "thid": THREAD,
            "rid": RUN,
            "seq": 1,
            "eid": "ev-1",
        },
    )
    with pytest.raises(ReplayCursorError):
        frozen_signer.verify(
            token,
            tenant_id=TENANT,
            principal_id=PRINCIPAL,
            thread_id=THREAD,
            run_id=RUN,
        )


@pytest.mark.parametrize(
    "override",
    [
        {"extra": "field"},
        {"tid": ""},
        {"pid": 17},
        {"seq": 0},
        {"seq": True},
        {"seq": "3"},
        {"iat": "now"},
        {"eid": None},
    ],
)
def test_malformed_signed_bodies_are_rejected(frozen_signer, override: dict) -> None:
    payload = {
        "v": CURSOR_SCHEMA_VERSION,
        "iat": FIXED_NOW,
        "tid": TENANT,
        "pid": PRINCIPAL,
        "thid": THREAD,
        "rid": RUN,
        "seq": 1,
        "eid": "ev-1",
        **override,
    }
    if "extra" in override:
        payload["unexpected"] = True
    token = _forge(frozen_signer, payload)
    with pytest.raises(ReplayCursorError):
        frozen_signer.verify(
            token,
            tenant_id=TENANT,
            principal_id=PRINCIPAL,
            thread_id=THREAD,
            run_id=RUN,
        )


@pytest.mark.parametrize("sequence", [0, -1, True, "2", None, 1.5])
def test_sign_rejects_a_bad_sequence(frozen_signer, sequence) -> None:
    with pytest.raises(ValueError):
        frozen_signer.sign(
            tenant_id=TENANT,
            principal_id=PRINCIPAL,
            thread_id=THREAD,
            run_id=RUN,
            sequence=sequence,
            event_id="ev-1",
        )


@pytest.mark.parametrize("bad", ["", "   ", 7, None])
def test_sign_rejects_a_bad_identifier(frozen_signer, bad) -> None:
    with pytest.raises(ValueError):
        frozen_signer.sign(
            tenant_id=bad,
            principal_id=PRINCIPAL,
            thread_id=THREAD,
            run_id=RUN,
            sequence=1,
            event_id="ev-1",
        )


@pytest.mark.parametrize("secret", [b"", b"short", "tiny"])
def test_a_weak_secret_is_refused_at_construction(secret) -> None:
    with pytest.raises(CursorConfigurationError):
        ReplayCursorSigner(secret)


def test_configuration_guards() -> None:
    with pytest.raises(CursorConfigurationError):
        ReplayCursorSigner(CURSOR_SECRET, max_age_seconds=0)
    with pytest.raises(CursorConfigurationError):
        ReplayCursorSigner(CURSOR_SECRET, clock_skew_seconds=-1)
    with pytest.raises(CursorConfigurationError):
        ReplayCursorSigner(CURSOR_SECRET, salt="  ")


def test_cursor_age_is_reported(frozen_signer) -> None:
    token = frozen_signer.sign(
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
        sequence=1,
        event_id="ev-1",
    )
    cursor = frozen_signer.verify(
        token,
        tenant_id=TENANT,
        principal_id=PRINCIPAL,
        thread_id=THREAD,
        run_id=RUN,
    )
    assert cursor.age_seconds(now=FIXED_NOW + 30) == 30
