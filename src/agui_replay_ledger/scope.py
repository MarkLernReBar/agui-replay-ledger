"""The authenticated run scope shared by cursors, ledger and receipts.

Every public operation in this package is addressed by a full scope rather
than by a bare run id. A run id alone is not an authorization: the same
opaque id can exist in two tenants, or belong to a different person's
session. Four coordinates are checked on every read and every write:

``tenant_id``     the isolated account boundary,
``principal_id``  the acting person or membership inside that tenant,
``thread_id``     the conversation/session the run belongs to,
``run_id``        the single agent run.

The ledger stores all four on every row and filters on all four on every
query, so a mixed-up or hostile scope cannot enumerate someone else's
events.
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, ConfigDict, field_validator

MAX_ID_LENGTH = 160
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


class ScopeError(ValueError):
    """Base class for scope-shaped failures."""


def validate_scope_id(value: Any, *, field: str) -> str:
    """Return a safe scope identifier or raise ``ScopeError``.

    Identifiers stay opaque; this only rejects values that cannot be used as
    a stable database key: empty strings, control characters and absurd
    length.
    """

    if not isinstance(value, str):
        raise ScopeError(f"{field} must be a string")
    candidate = value.strip()
    if not candidate:
        raise ScopeError(f"{field} must not be empty")
    if len(candidate) > MAX_ID_LENGTH:
        raise ScopeError(f"{field} exceeds {MAX_ID_LENGTH} characters")
    if _CONTROL_RE.search(candidate):
        raise ScopeError(f"{field} contains control characters")
    return candidate


class RunScope(BaseModel):
    """An immutable, validated ``(tenant, principal, thread, run)`` address."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    principal_id: str
    thread_id: str
    run_id: str

    @field_validator("*")
    @classmethod
    def _check_ids(cls, value: Any, info: Any) -> str:
        return validate_scope_id(value, field=str(getattr(info, "field_name", "scope")))

    def as_tuple(self) -> tuple[str, str, str, str]:
        return (self.tenant_id, self.principal_id, self.thread_id, self.run_id)

    @classmethod
    def of(
        cls,
        *,
        tenant_id: Any,
        principal_id: Any,
        thread_id: Any,
        run_id: Any,
    ) -> RunScope:
        return cls(
            tenant_id=tenant_id,
            principal_id=principal_id,
            thread_id=thread_id,
            run_id=run_id,
        )

    def describe(self) -> dict[str, str]:
        """A log-safe description. Ids are opaque but not secret."""

        return {
            "tenant_id": self.tenant_id,
            "principal_id": self.principal_id,
            "thread_id": self.thread_id,
            "run_id": self.run_id,
        }


__all__ = ["MAX_ID_LENGTH", "RunScope", "ScopeError", "validate_scope_id"]
