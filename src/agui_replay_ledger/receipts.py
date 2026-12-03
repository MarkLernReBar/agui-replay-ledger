"""Redacted, read-only run audit receipts.

A receipt answers "what happened in this run?" without becoming a second
copy of the transcript. It is deliberately a *projection*: it reads the
ledger's metadata - sequences, event types, hashes - and never the event
payloads, so a prompt, a tool argument or a credential cannot leak through
it.

Two mechanisms keep it redacted and verifiable:

keyed reference hashes
    Identifiers and free text are replaced by ``HMAC-SHA256`` references
    under a receipt key. A receipt can be joined to logs and traces by a
    stable reference without anyone reading the underlying value, and the
    same reference cannot be reproduced without the key.
allowlist projection
    Only named fields are copied into the receipt. Runtime identity must be
    on a provider allowlist and match a model shape. Pre-provider policy
    evidence must match a strict schema and re-derive its own reference
    hash. An unknown key is refused rather than ignored.

:func:`redact_value` and :func:`redact_text` are exported for callers that
need a bounded preview of a payload (for example a tool-args preview) - they
strip bearer tokens, key=value secrets and known token shapes, and bound
depth, breadth and length.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_camel

from .cursor import MIN_SECRET_BYTES
from .ledger import EventLedger, RunSummary
from .scope import RunScope

RECEIPT_SCHEMA_VERSION = "agui-run-receipt.v1"
PRE_PROVIDER_POLICY_SCHEMA = "agui.pre-provider-policy.v1"
PRE_PROVIDER_POLICY_DECISION_POINT = "worker_pre_provider"
DEFAULT_RECEIPT_SALT = "agui-replay-ledger.reference.v1"
CANCELLATION_REQUESTED_EVENT = "CANCELLATION_REQUESTED"

DEFAULT_PROVIDER_ALLOWLIST = frozenset(
    {"openai", "anthropic", "google", "mistral", "meta", "xai", "deepseek", "qwen", "amazon"}
)

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_MODEL_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")

PRE_PROVIDER_POLICY_KEYS = frozenset(
    {
        "schema_version",
        "decision",
        "decision_point",
        "tenant_active",
        "principal_active",
        "membership_active",
        "run_membership_match",
        "capability_active",
        "decision_ref_hash",
    }
)
_POLICY_TRUE_KEYS = (
    "tenant_active",
    "principal_active",
    "membership_active",
    "run_membership_match",
    "capability_active",
)
_ALLOWED_RECEIPT_REF_KEYS = frozenset(
    {"context_profile", "knowledge", "provider_resolution", "provider", "parent_run_ref_hash"}
)


class ReceiptError(ValueError):
    """The receipt inputs were not in the allowlisted, hashable shape."""


class ReceiptConfigurationError(ValueError):
    """The receipt signing key is unusable."""


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

_SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "cookie",
        "apikey",
        "password",
        "secret",
        "token",
        "accesstoken",
        "refreshtoken",
        "credentials",
        "clientsecret",
        "privatekey",
        "signingkey",
        "xapikey",
    }
)
_SENSITIVE_KEY_SUFFIXES = (
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "password",
    "privatekey",
    "secret",
    "signingkey",
    "token",
)
_MAX_REDACTION_DEPTH = 6
_MAX_REDACTION_ITEMS = 40
_MAX_REDACTION_SOURCE_CHARS = 20_000
_MAX_REDACTION_OUTPUT_CHARS = 1_000
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[a-z0-9._~+/=-]+")
_INLINE_SECRET_RE = re.compile(
    r"""(?ix)
    \b(
        api[-_\s]?key |
        access[-_\s]?token |
        refresh[-_\s]?token |
        client[-_\s]?secret |
        password |
        secret |
        token |
        authorization
    )\b
    (\s*[:=]\s*)
    (?!(?:bearer\b|\[redacted\]))
    (?:
        "(?:\\.|[^"\\])*" |
        '(?:\\.|[^'\\])*' |
        [^\s,;}\]]+
    )
    """
)
_TOKEN_SHAPE_RE = re.compile(
    r"""(?ix)
    (?:
        \bsk-[a-z0-9_-]{8,} |
        \bgh[pousr]_[a-z0-9_]{12,} |
        \bxox[a-z]-[a-z0-9-]{8,} |
        \beyj[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}
    )
    """
)


def _strip_markup(value: Any, *, limit: int) -> str:
    text = re.sub(r"<[^>]*>", "", str(value or ""))
    text = "".join(ch for ch in text if ch in "\n\t" or ord(ch) >= 32)
    return text.strip()[:limit]


def _normalized_key(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(value).strip().casefold())


def is_sensitive_key(value: Any) -> bool:
    """True when a mapping key names a credential-shaped field."""

    normalized = _normalized_key(value)
    return normalized in _SENSITIVE_KEYS or any(
        normalized.endswith(suffix) for suffix in _SENSITIVE_KEY_SUFFIXES
    )


def redact_text(value: Any, *, limit: int = _MAX_REDACTION_OUTPUT_CHARS) -> str:
    """Bound a free-text value and replace credential shapes with a marker."""

    source = str(value or "")[:_MAX_REDACTION_SOURCE_CHARS]
    source = _BEARER_RE.sub("Bearer [redacted]", source)
    source = _INLINE_SECRET_RE.sub(
        lambda match: f"{match.group(1)}{match.group(2)}[redacted]",
        source,
    )
    source = _TOKEN_SHAPE_RE.sub("[redacted]", source)
    return _strip_markup(source, limit=limit)


def redact_value(value: Any, *, depth: int = 0) -> Any:
    """Produce a bounded, JSON-safe preview of an arbitrary value.

    Sensitive keys become ``[redacted]``; strings are scrubbed and bounded;
    depth and breadth are capped so a hostile payload cannot blow up a
    receipt or a log line.
    """

    if depth > _MAX_REDACTION_DEPTH:
        return "[truncated]"
    if isinstance(value, Mapping):
        redacted: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= _MAX_REDACTION_ITEMS:
                redacted["[truncated]"] = True
                break
            redacted[str(key)[:100]] = (
                "[redacted]" if is_sensitive_key(key) else redact_value(item, depth=depth + 1)
            )
        return redacted
    if isinstance(value, (list, tuple)):
        items = [redact_value(item, depth=depth + 1) for item in list(value)[:_MAX_REDACTION_ITEMS]]
        if len(value) > _MAX_REDACTION_ITEMS:
            items.append("[truncated]")
        return items
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str) and len(value) <= _MAX_REDACTION_SOURCE_CHARS:
        try:
            nested = json.loads(value)
        except (TypeError, ValueError):
            nested = None
        if isinstance(nested, (Mapping, list)):
            return json.dumps(
                redact_value(nested, depth=depth + 1),
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
    return redact_text(value)


def safe_json(value: Any) -> str:
    """Serialize a value through :func:`redact_value` deterministically."""

    structured = value
    if isinstance(value, str):
        try:
            candidate = json.loads(value)
        except (TypeError, ValueError):
            candidate = None
        if isinstance(candidate, (Mapping, list)):
            structured = candidate
    return json.dumps(
        redact_value(structured),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


# ---------------------------------------------------------------------------
# Keyed references
# ---------------------------------------------------------------------------


class ReferenceHasher:
    """Produce stable, keyed references for receipts, logs and traces.

    References are one-way: the same inputs always produce the same 64-hex
    value for a holder of the key, and nothing can be recovered from the
    value itself.
    """

    def __init__(self, secret: bytes | str, *, salt: str = DEFAULT_RECEIPT_SALT) -> None:
        raw = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
        if len(raw) < MIN_SECRET_BYTES:
            raise ReceiptConfigurationError(
                f"Receipt reference secret must be at least {MIN_SECRET_BYTES} bytes"
            )
        if not isinstance(salt, str) or not salt.strip():
            raise ReceiptConfigurationError("Receipt salt must be a non-empty string")
        self._key = hmac.new(
            raw,
            f"agui-replay-ledger:reference:{salt}".encode(),
            hashlib.sha256,
        ).digest()

    def hash_ref(self, kind: str, *values: Any) -> str:
        message = json.dumps(
            [str(kind), *(str(value) for value in values)],
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()


def hash_or_none(hasher: ReferenceHasher, kind: str, *values: Any) -> str | None:
    """Hash a reference, or return ``None`` when a required value is missing."""

    if any(value is None or str(value).strip() == "" for value in values):
        return None
    return hasher.hash_ref(kind, *values)


# ---------------------------------------------------------------------------
# Receipt schema
# ---------------------------------------------------------------------------


class _ReceiptModel(BaseModel):
    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        alias_generator=to_camel,
        populate_by_name=True,
    )

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(by_alias=True, mode="json")


class TerminalReceipt(_ReceiptModel):
    count: int
    sequence: int | None
    last_committed_sequence: int
    post_terminal_event_count: int
    reason_hash: str | None


class LedgerReceipt(_ReceiptModel):
    event_count: int
    head_chain_hash: str | None
    chain_verified: bool
    chain_checked: int
    event_type_counts: dict[str, int]


class TimingReceipt(_ReceiptModel):
    first_event_at: str | None
    last_event_at: str | None


class CancellationReceipt(_ReceiptModel):
    requested: bool
    settled: bool


class RetryReceipt(_ReceiptModel):
    parent_run_ref_hash: str | None


class RuntimeReceipt(_ReceiptModel):
    provider: str | None
    model: str | None


class ReceiptRefs(_ReceiptModel):
    context_profile: str | None
    knowledge: str | None
    provider_resolution: str | None
    provider: str | None
    pre_provider_policy: str | None


class CorrelationReceipt(_ReceiptModel):
    tenant_ref_hash: str
    principal_ref_hash: str
    thread_ref_hash: str
    run_ref_hash: str
    event_ref_hash: str | None
    ledger_receipt_ref_hash: str | None
    readback_ref_hash: str | None


class RunReceipt(_ReceiptModel):
    schema_version: str
    status: str
    terminal: TerminalReceipt
    ledger: LedgerReceipt
    timings: TimingReceipt
    cancellation: CancellationReceipt
    retry: RetryReceipt
    runtime: RuntimeReceipt
    receipts: ReceiptRefs
    correlation: CorrelationReceipt


def receipt_digest(receipt: RunReceipt) -> str:
    """SHA-256 over the receipt's canonical JSON, for chaining or comparison."""

    encoded = json.dumps(
        receipt.to_dict(),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _iso(created_at: float | None) -> str | None:
    if created_at is None:
        return None
    return datetime.fromtimestamp(float(created_at), tz=UTC).isoformat()


def _as_scope(scope: RunScope | Mapping[str, Any]) -> RunScope:
    if isinstance(scope, RunScope):
        return scope
    try:
        return RunScope(**dict(scope))
    except (TypeError, ValueError) as exc:
        raise ReceiptError("A full (tenant, principal, thread, run) scope is required") from exc


def _require_hash_or_none(value: Any, *, field: str) -> str | None:
    if value is None or str(value).strip() == "":
        return None
    normalized = str(value).strip()
    if not _HASH_RE.fullmatch(normalized):
        raise ReceiptError(f"{field} must be a 64-character hex reference hash")
    return normalized


# ---------------------------------------------------------------------------
# Projector
# ---------------------------------------------------------------------------


class ReceiptProjector:
    """Project a redacted audit receipt from one ledger run."""

    def __init__(
        self,
        ledger: EventLedger,
        *,
        hasher: ReferenceHasher,
        provider_allowlist: frozenset[str] | set[str] | None = None,
    ) -> None:
        self._ledger = ledger
        self._hasher = hasher
        self._providers = frozenset(
            str(provider).strip().lower()
            for provider in (provider_allowlist or DEFAULT_PROVIDER_ALLOWLIST)
            if str(provider).strip()
        )

    @property
    def ledger(self) -> EventLedger:
        return self._ledger

    @property
    def hasher(self) -> ReferenceHasher:
        return self._hasher

    def project(
        self,
        *,
        scope: RunScope | Mapping[str, Any],
        runtime_identity: Mapping[str, Any] | None = None,
        receipt_refs: Mapping[str, Any] | None = None,
        pre_provider_policy: Mapping[str, Any] | None = None,
    ) -> RunReceipt:
        """Return an allowlisted receipt without reading event payload content."""

        resolved = _as_scope(scope)
        summary = self._ledger.run_summary(scope=resolved)
        chain = self._ledger.verify_chain(scope=resolved)
        terminal = self._ledger.terminal_meta(scope=resolved)

        refs = self._validated_refs(receipt_refs)
        runtime = self._runtime_identity(runtime_identity)
        policy_ref = self._validated_policy_ref(
            pre_provider_policy,
            scope=resolved,
        )

        run_ref = self._hasher.hash_ref("run", resolved.tenant_id, resolved.run_id)
        correlation = CorrelationReceipt(
            tenant_ref_hash=self._hasher.hash_ref("tenant", resolved.tenant_id),
            principal_ref_hash=self._hasher.hash_ref(
                "principal", resolved.tenant_id, resolved.principal_id
            ),
            thread_ref_hash=self._hasher.hash_ref(
                "thread", resolved.tenant_id, resolved.principal_id, resolved.thread_id
            ),
            run_ref_hash=run_ref,
            event_ref_hash=(
                self._hasher.hash_ref(
                    "terminal-event",
                    resolved.tenant_id,
                    resolved.run_id,
                    terminal.event_id,
                    terminal.payload_hash,
                )
                if terminal is not None
                else None
            ),
            ledger_receipt_ref_hash=(
                self._hasher.hash_ref(
                    "ledger-receipt",
                    resolved.tenant_id,
                    resolved.run_id,
                    summary.latest_sequence,
                    summary.head_chain_hash,
                )
                if summary.head_chain_hash
                else None
            ),
            readback_ref_hash=self._hasher.hash_ref(
                "readback",
                resolved.tenant_id,
                resolved.run_id,
                summary.latest_sequence,
                summary.status,
            ),
        )
        terminal_receipt = TerminalReceipt(
            count=summary.terminal_count,
            sequence=summary.terminal_sequence,
            last_committed_sequence=summary.latest_sequence,
            post_terminal_event_count=summary.post_terminal_count,
            reason_hash=hash_or_none(
                self._hasher,
                "terminal-reason",
                resolved.tenant_id,
                resolved.run_id,
                summary.terminal_reason,
            ),
        )
        receipt = RunReceipt(
            schema_version=RECEIPT_SCHEMA_VERSION,
            status=summary.status,
            terminal=terminal_receipt,
            ledger=self._ledger_receipt(summary, chain_verified=chain.ok, checked=chain.checked),
            timings=TimingReceipt(
                first_event_at=_iso(summary.first_created_at),
                last_event_at=_iso(summary.last_created_at),
            ),
            cancellation=CancellationReceipt(
                requested=(
                    summary.terminal_status == "cancelled"
                    or summary.event_type_counts.get(CANCELLATION_REQUESTED_EVENT, 0) > 0
                ),
                settled=summary.terminal_status == "cancelled",
            ),
            retry=RetryReceipt(parent_run_ref_hash=refs.pop("parent_run_ref_hash", None)),
            runtime=runtime,
            receipts=ReceiptRefs(
                context_profile=refs.pop("context_profile", None),
                knowledge=refs.pop("knowledge", None),
                provider_resolution=refs.pop("provider_resolution", None),
                provider=refs.pop("provider", None),
                pre_provider_policy=policy_ref,
            ),
            correlation=correlation,
        )
        return receipt

    # -- projection helpers ----------------------------------------------

    def _ledger_receipt(
        self, summary: RunSummary, *, chain_verified: bool, checked: int
    ) -> LedgerReceipt:
        return LedgerReceipt(
            event_count=summary.event_count,
            head_chain_hash=summary.head_chain_hash,
            chain_verified=chain_verified,
            chain_checked=checked,
            event_type_counts=dict(summary.event_type_counts),
        )

    def _validated_refs(self, receipt_refs: Mapping[str, Any] | None) -> dict[str, str | None]:
        if receipt_refs is None:
            return {}
        if not isinstance(receipt_refs, Mapping):
            raise ReceiptError("receipt_refs must be a mapping")
        unknown = set(receipt_refs) - _ALLOWED_RECEIPT_REF_KEYS
        if unknown:
            raise ReceiptError(
                "receipt_refs contains unknown keys: " + ", ".join(sorted(map(str, unknown)))
            )
        return {
            str(key): _require_hash_or_none(value, field=str(key))
            for key, value in receipt_refs.items()
        }

    def _runtime_identity(self, runtime_identity: Mapping[str, Any] | None) -> RuntimeReceipt:
        if runtime_identity is None:
            return RuntimeReceipt(provider=None, model=None)
        if not isinstance(runtime_identity, Mapping):
            raise ReceiptError("runtime_identity must be a mapping")
        unknown = set(runtime_identity) - {"provider", "model"}
        if unknown:
            raise ReceiptError(
                "runtime_identity contains unknown keys: "
                + ", ".join(sorted(map(str, unknown)))
            )
        provider = str(runtime_identity.get("provider") or "").strip().lower()
        model = str(runtime_identity.get("model") or "").strip()
        return RuntimeReceipt(
            provider=provider if provider in self._providers else None,
            model=model if _MODEL_RE.fullmatch(model) else None,
        )

    def _policy_ref(
        self, scope: RunScope, policy: Mapping[str, Any]
    ) -> str | None:
        expected = self._hasher.hash_ref(
            "pre-provider-policy",
            scope.tenant_id,
            scope.run_id,
            policy.get("schema_version"),
            policy.get("decision"),
            policy.get("decision_point"),
            *(policy.get(key) for key in _POLICY_TRUE_KEYS),
        )
        if policy.get("decision_ref_hash") != expected:
            return None
        return expected

    def _validated_policy_ref(
        self,
        pre_provider_policy: Mapping[str, Any] | None,
        *,
        scope: RunScope,
    ) -> str | None:
        if pre_provider_policy is None:
            return None
        if not isinstance(pre_provider_policy, Mapping):
            raise ReceiptError("pre_provider_policy must be a mapping")
        policy = dict(pre_provider_policy)
        if set(policy) != PRE_PROVIDER_POLICY_KEYS:
            raise ReceiptError(
                "pre_provider_policy must carry exactly: "
                + ", ".join(sorted(PRE_PROVIDER_POLICY_KEYS))
            )
        if (
            policy.get("schema_version") != PRE_PROVIDER_POLICY_SCHEMA
            or policy.get("decision") != "allow"
            or policy.get("decision_point") != PRE_PROVIDER_POLICY_DECISION_POINT
            or any(policy.get(key) is not True for key in _POLICY_TRUE_KEYS)
        ):
            raise ReceiptError("pre_provider_policy did not record a complete allow decision")
        ref = self._policy_ref(scope, policy)
        if ref is None:
            raise ReceiptError("pre_provider_policy reference hash does not re-derive")
        return ref

    # -- policy minting ---------------------------------------------------

    def mint_policy_decision(
        self,
        *,
        scope: RunScope | Mapping[str, Any],
        tenant_active: bool,
        principal_active: bool,
        membership_active: bool,
        run_membership_match: bool,
        capability_active: bool,
    ) -> dict[str, Any]:
        """Build a pre-provider policy decision whose reference hash re-derives.

        Callers mint this immediately before provider I/O, persist it beside
        the run, and hand it back to :meth:`project` for verification.
        """

        resolved = _as_scope(scope)
        decision: dict[str, Any] = {
            "schema_version": PRE_PROVIDER_POLICY_SCHEMA,
            "decision": "allow",
            "decision_point": PRE_PROVIDER_POLICY_DECISION_POINT,
            "tenant_active": bool(tenant_active),
            "principal_active": bool(principal_active),
            "membership_active": bool(membership_active),
            "run_membership_match": bool(run_membership_match),
            "capability_active": bool(capability_active),
        }
        decision["decision_ref_hash"] = self._hasher.hash_ref(
            "pre-provider-policy",
            resolved.tenant_id,
            resolved.run_id,
            decision["schema_version"],
            decision["decision"],
            decision["decision_point"],
            *(decision[key] for key in _POLICY_TRUE_KEYS),
        )
        return decision

    def assert_policy_decision_holds(
        self,
        *,
        scope: RunScope | Mapping[str, Any],
        policy: Mapping[str, Any],
    ) -> None:
        """Raise ``PermissionError`` when a persisted allow decision no longer holds."""

        try:
            ref = self._validated_policy_ref(policy, scope=_as_scope(scope))
        except ReceiptError as exc:
            raise PermissionError("pre-provider policy decision is invalid") from exc
        if ref is None:
            raise PermissionError("pre-provider policy decision is invalid")


__all__ = [
    "CANCELLATION_REQUESTED_EVENT",
    "DEFAULT_PROVIDER_ALLOWLIST",
    "DEFAULT_RECEIPT_SALT",
    "PRE_PROVIDER_POLICY_DECISION_POINT",
    "PRE_PROVIDER_POLICY_KEYS",
    "PRE_PROVIDER_POLICY_SCHEMA",
    "RECEIPT_SCHEMA_VERSION",
    "CancellationReceipt",
    "CorrelationReceipt",
    "LedgerReceipt",
    "ReceiptConfigurationError",
    "ReceiptError",
    "ReceiptProjector",
    "ReceiptRefs",
    "ReferenceHasher",
    "RetryReceipt",
    "RunReceipt",
    "RuntimeReceipt",
    "TerminalReceipt",
    "TimingReceipt",
    "hash_or_none",
    "is_sensitive_key",
    "receipt_digest",
    "redact_text",
    "redact_value",
    "safe_json",
]
