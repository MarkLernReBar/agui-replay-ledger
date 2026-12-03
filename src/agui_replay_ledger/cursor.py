"""Opaque, timestamped, scope-bound replay cursors.

A streaming agent run is a sequence of events. A client that drops a
connection mid-stream needs a way to say *resume exactly where I was*, and
the server needs a way to trust that claim without keeping per-connection
state. That claim is the replay cursor.

A cursor travels to an untrusted client and comes back, so it must be four
things at once:

unforgeable
    The body is signed with HMAC-SHA256 under a key the server holds. A
    client can read its position but cannot move it, or point it at another
    run.
short-lived
    An issued-at timestamp is inside the signed body. A cursor older than
    ``max_age_seconds`` fails, so a leaked cursor is not a permanent key.
non-portable
    The signed body carries the full replay scope
    ``(tenant_id, principal_id, thread_id, run_id)``. Decoding requires the
    caller's own scope, and every coordinate must match.
non-enumerating
    Every failure - malformed, forged, expired, wrong scope, wrong schema -
    raises the same :class:`ReplayCursorError` with the same message. A
    caller learns "resume failed", never *which* coordinate was wrong or
    whether the run exists at all.

The token itself is URL-safe and can be sent as an SSE ``id:`` line or a
query parameter.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .scope import MAX_ID_LENGTH, validate_scope_id

CURSOR_SCHEMA_VERSION = 1
DEFAULT_CURSOR_MAX_AGE_SECONDS = 24 * 60 * 60
DEFAULT_CLOCK_SKEW_SECONDS = 60
MAX_CURSOR_LENGTH = 4096
MIN_SECRET_BYTES = 16
DEFAULT_CURSOR_SALT = "agui-replay-ledger.cursor.v1"

# Every rejection surfaces this exact text.
_GENERIC_FAILURE = "Replay cursor is invalid or expired."

_PAYLOAD_FIELDS = (
    "v",
    "iat",
    "tid",
    "pid",
    "thid",
    "rid",
    "seq",
    "eid",
)
_SCOPE_FIELDS = ("tid", "pid", "thid", "rid")


class ReplayCursorError(ValueError):
    """A deliberately non-enumerating public replay failure.

    The message never distinguishes tampering from expiry from a foreign
    scope, so the error itself cannot be used to probe for runs.
    """


class CursorConfigurationError(ValueError):
    """The signing key or clock is unusable. Raised at construction, not on decode."""


@dataclass(frozen=True, slots=True)
class ReplayCursor:
    """A verified, authenticated ledger position."""

    tenant_id: str
    principal_id: str
    thread_id: str
    run_id: str
    sequence: int
    event_id: str
    issued_at: int

    @property
    def scope_tuple(self) -> tuple[str, str, str, str]:
        return (self.tenant_id, self.principal_id, self.thread_id, self.run_id)

    def to_payload(self) -> dict[str, Any]:
        return {
            "v": CURSOR_SCHEMA_VERSION,
            "iat": self.issued_at,
            "tid": self.tenant_id,
            "pid": self.principal_id,
            "thid": self.thread_id,
            "rid": self.run_id,
            "seq": self.sequence,
            "eid": self.event_id,
        }

    def age_seconds(self, now: float | None = None) -> float:
        return float(now if now is not None else time.time()) - float(self.issued_at)


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes | None:
    if not value:
        return None
    padded = value + "=" * (-len(value) % 4)
    try:
        return base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return None


def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


class ReplayCursorSigner:
    """Mint and verify replay cursors for one ledger deployment.

    ``secret`` is any non-empty resource of at least
    :data:`MIN_SECRET_BYTES` bytes; a random 32-byte value is recommended.
    ``salt`` supplies domain separation when one secret serves several
    purposes.
    """

    def __init__(
        self,
        secret: bytes | str,
        *,
        salt: str = DEFAULT_CURSOR_SALT,
        max_age_seconds: int = DEFAULT_CURSOR_MAX_AGE_SECONDS,
        clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        raw = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
        if len(raw) < MIN_SECRET_BYTES:
            raise CursorConfigurationError(
                f"Replay cursor secret must be at least {MIN_SECRET_BYTES} bytes"
            )
        if not isinstance(salt, str) or not salt.strip():
            raise CursorConfigurationError("Replay cursor salt must be a non-empty string")
        if max_age_seconds <= 0:
            raise CursorConfigurationError("max_age_seconds must be positive")
        if clock_skew_seconds < 0:
            raise CursorConfigurationError("clock_skew_seconds must not be negative")
        self._key = hmac.new(
            raw,
            f"agui-replay-ledger:cursor:{salt}".encode(),
            hashlib.sha256,
        ).digest()
        self.salt = salt
        self.max_age_seconds = int(max_age_seconds)
        self.clock_skew_seconds = int(clock_skew_seconds)
        self._clock = clock or time.time

    # -- issuance ---------------------------------------------------------

    def sign(
        self,
        *,
        tenant_id: Any,
        principal_id: Any,
        thread_id: Any,
        run_id: Any,
        sequence: int,
        event_id: Any,
        issued_at: int | None = None,
    ) -> str:
        """Mint a URL-safe cursor for a committed ledger position.

        Raises ``ScopeError`` for unusable identifiers and ``ValueError`` for
        a non-positive sequence. These are programmer errors on the trusted
        side, so they are not disguised.
        """

        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence <= 0:
            raise ValueError("sequence must be a positive integer")
        issued = int(self._clock() if issued_at is None else issued_at)
        cursor = ReplayCursor(
            tenant_id=validate_scope_id(tenant_id, field="tenant_id"),
            principal_id=validate_scope_id(principal_id, field="principal_id"),
            thread_id=validate_scope_id(thread_id, field="thread_id"),
            run_id=validate_scope_id(run_id, field="run_id"),
            sequence=sequence,
            event_id=validate_scope_id(event_id, field="event_id"),
            issued_at=issued,
        )
        body = _canonical_bytes(cursor.to_payload())
        signature = hmac.new(self._key, body, hashlib.sha256).digest()
        return f"{_b64encode(body)}.{_b64encode(signature)}"

    # -- verification -----------------------------------------------------

    def verify(
        self,
        token: str,
        *,
        tenant_id: Any,
        principal_id: Any,
        thread_id: Any,
        run_id: Any,
        now: float | None = None,
    ) -> ReplayCursor:
        """Verify integrity, age and the complete authenticated scope.

        Any defect raises :class:`ReplayCursorError` with one message. The
        signature is checked with :func:`hmac.compare_digest` *before* the
        body is parsed, so a forged token never reaches the JSON decoder.
        """

        if not isinstance(token, str):
            raise ReplayCursorError(_GENERIC_FAILURE)
        candidate = token.strip()
        if not candidate or len(candidate) > MAX_CURSOR_LENGTH:
            raise ReplayCursorError(_GENERIC_FAILURE)
        parts = candidate.split(".")
        if len(parts) != 2:
            raise ReplayCursorError(_GENERIC_FAILURE)
        body = _b64decode(parts[0])
        signature = _b64decode(parts[1])
        if body is None or signature is None:
            raise ReplayCursorError(_GENERIC_FAILURE)
        expected = hmac.new(self._key, body, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, signature):
            raise ReplayCursorError(_GENERIC_FAILURE)
        cursor = self._parse_body(body)
        self._check_age(cursor.issued_at, now=now)
        self._check_scope(
            cursor,
            tenant_id=tenant_id,
            principal_id=principal_id,
            thread_id=thread_id,
            run_id=run_id,
        )
        return cursor

    def _parse_body(self, body: bytes) -> ReplayCursor:
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ReplayCursorError(_GENERIC_FAILURE) from None
        if not isinstance(payload, dict) or set(payload) != set(_PAYLOAD_FIELDS):
            raise ReplayCursorError(_GENERIC_FAILURE)
        if payload.get("v") != CURSOR_SCHEMA_VERSION:
            raise ReplayCursorError(_GENERIC_FAILURE)
        issued_at = payload.get("iat")
        if isinstance(issued_at, bool) or not isinstance(issued_at, int):
            raise ReplayCursorError(_GENERIC_FAILURE)
        sequence = payload.get("seq")
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence <= 0:
            raise ReplayCursorError(_GENERIC_FAILURE)
        ids: dict[str, str] = {}
        for field in _SCOPE_FIELDS:
            value = payload.get(field)
            if (
                not isinstance(value, str)
                or not value
                or len(value) > MAX_ID_LENGTH
                or value != value.strip()
            ):
                raise ReplayCursorError(_GENERIC_FAILURE)
            ids[field] = value
        event_id = payload.get("eid")
        if (
            not isinstance(event_id, str)
            or not event_id
            or len(event_id) > MAX_ID_LENGTH
            or event_id != event_id.strip()
        ):
            raise ReplayCursorError(_GENERIC_FAILURE)
        return ReplayCursor(
            tenant_id=ids["tid"],
            principal_id=ids["pid"],
            thread_id=ids["thid"],
            run_id=ids["rid"],
            sequence=sequence,
            event_id=event_id,
            issued_at=issued_at,
        )

    def _check_age(self, issued_at: int, *, now: float | None) -> None:
        current = float(now if now is not None else self._clock())
        if issued_at > current + self.clock_skew_seconds:
            raise ReplayCursorError(_GENERIC_FAILURE)
        if current - issued_at > self.max_age_seconds:
            raise ReplayCursorError(_GENERIC_FAILURE)

    def _check_scope(
        self,
        cursor: ReplayCursor,
        *,
        tenant_id: Any,
        principal_id: Any,
        thread_id: Any,
        run_id: Any,
    ) -> None:
        try:
            expected = (
                validate_scope_id(tenant_id, field="tenant_id"),
                validate_scope_id(principal_id, field="principal_id"),
                validate_scope_id(thread_id, field="thread_id"),
                validate_scope_id(run_id, field="run_id"),
            )
        except ValueError:
            raise ReplayCursorError(_GENERIC_FAILURE) from None
        if not hmac.compare_digest(
            "|".join(cursor.scope_tuple).encode("utf-8"),
            "|".join(expected).encode("utf-8"),
        ):
            raise ReplayCursorError(_GENERIC_FAILURE)


def sign_cursor(
    signer: ReplayCursorSigner,
    *,
    tenant_id: Any,
    principal_id: Any,
    thread_id: Any,
    run_id: Any,
    sequence: int,
    event_id: Any,
    issued_at: int | None = None,
) -> str:
    """Convenience wrapper around :meth:`ReplayCursorSigner.sign`."""

    return signer.sign(
        tenant_id=tenant_id,
        principal_id=principal_id,
        thread_id=thread_id,
        run_id=run_id,
        sequence=sequence,
        event_id=event_id,
        issued_at=issued_at,
    )


__all__ = [
    "CURSOR_SCHEMA_VERSION",
    "CursorConfigurationError",
    "DEFAULT_CLOCK_SKEW_SECONDS",
    "DEFAULT_CURSOR_MAX_AGE_SECONDS",
    "DEFAULT_CURSOR_SALT",
    "MAX_CURSOR_LENGTH",
    "MIN_SECRET_BYTES",
    "ReplayCursor",
    "ReplayCursorError",
    "ReplayCursorSigner",
    "sign_cursor",
]
