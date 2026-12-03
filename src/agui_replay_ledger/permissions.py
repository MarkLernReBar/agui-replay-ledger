"""Standardized agent sandbox permission profiles.

An agent run that can touch a filesystem needs a permission answer that is
the same on every deployment and testable before a run starts. Three
profiles cover the common shapes:

``read_only``
    Reads are allowed; every write is denied.
``workspace_write``
    Read/write inside one narrowed workspace root (``/workspace/**`` by
    default) plus read-only approved skills; reads and writes outside are
    denied.
``contract_workspace_write``
    ``workspace_write`` plus a second narrowed root - ``/contracts/**`` by
    default - for a contract or artifact exchange directory.

Rules are evaluated in declaration order and the first match wins, which is
the order Deep Agents-style filesystem permission engines use. Approved
skill assets are guarded first, so a later writable root can never make them
writable. ``.env`` files are denied explicitly inside a writable workspace.

Path patterns are validated globs: absolute, no ``..``, no control
characters, and ``**`` crossing directory separators. Use
:func:`path_matches_glob` to check a concrete path and
:func:`check_path` to evaluate a rule list.
"""

from __future__ import annotations

import fnmatch
import os
import posixpath
import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, field_validator

PermissionMode = Literal["allow", "deny"]

READ = "read"
WRITE = "write"
FILESYSTEM_OPERATIONS: tuple[str, str] = (READ, WRITE)

ALLOW: PermissionMode = "allow"
DENY: PermissionMode = "deny"

READ_ONLY = "read_only"
WORKSPACE_WRITE = "workspace_write"
CONTRACT_WORKSPACE_WRITE = "contract_workspace_write"
SUPPORTED_PERMISSION_PROFILES = frozenset({READ_ONLY, WORKSPACE_WRITE, CONTRACT_WORKSPACE_WRITE})
WRITABLE_PROFILES = frozenset({WORKSPACE_WRITE, CONTRACT_WORKSPACE_WRITE})

APPROVED_SKILLS_ROOT = "/skills/**"
DEFAULT_WORKSPACE_ROOT = "/workspace/**"
DEFAULT_CONTRACT_ROOT = "/contracts/**"
DENIED_ENV_GLOBS: tuple[str, ...] = ("/workspace/.env", "/workspace/**/.env")


def denied_env_globs(roots: Sequence[str]) -> tuple[str, ...]:
    """Explicit ``.env`` denies for each writable root, pattern aside."""

    globs: list[str] = []
    for root in roots:
        stem = root[:-3] if root.endswith("/**") else root
        globs.append(f"{stem}/.env")
        globs.append(f"{stem}/**/.env")
    return tuple(globs)

MAX_GLOB_LENGTH = 256
ENV_PROFILE = "AGUI_AGENT_PERMISSION_PROFILE"
ENV_WORKSPACE_ROOT = "AGUI_AGENT_PERMISSION_WORKSPACE_ROOT"
ENV_CONTRACT_ROOT = "AGUI_AGENT_PERMISSION_CONTRACT_ROOT"
ENV_REQUIRE_PROFILE = "AGUI_AGENT_PERMISSION_REQUIRE_PROFILE"

PROFILE_DESCRIPTIONS: dict[str, str] = {
    READ_ONLY: "Reads allowed everywhere; all writes denied.",
    WORKSPACE_WRITE: (
        "Read/write inside the workspace root; skills read-only; everything else denied."
    ),
    CONTRACT_WORKSPACE_WRITE: (
        "Read/write inside the workspace and contract roots; skills read-only; "
        "everything else denied."
    ),
}

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_TRUTHY = frozenset({"1", "true", "yes", "on"})


class PathGlobError(ValueError):
    """A path pattern is not a valid sandbox glob."""


class PermissionConfigError(ValueError):
    """The configured permission profile cannot be used."""


class PermissionDeniedError(ValueError):
    """A path and operation are not permitted by the active rule list."""


def validate_path_glob(pattern: Any) -> str:
    """Return a normalized, safe path glob or raise :class:`PathGlobError`."""

    if not isinstance(pattern, str):
        raise PathGlobError("paths must be strings")
    candidate = pattern.strip()
    if candidate != pattern:
        raise PathGlobError("paths must not have leading or trailing whitespace")
    if not candidate:
        raise PathGlobError("paths must not be empty")
    if len(candidate) > MAX_GLOB_LENGTH:
        raise PathGlobError(f"paths must be at most {MAX_GLOB_LENGTH} characters")
    if not candidate.startswith("/"):
        raise PathGlobError("paths must be absolute")
    if _CONTROL_RE.search(candidate):
        raise PathGlobError("paths must not contain control characters")
    if "\\" in candidate:
        raise PathGlobError("paths must use forward slashes")
    if "//" in candidate:
        raise PathGlobError("paths must not contain empty segments")
    segments = candidate.split("/")[1:]
    if any(segment == ".." for segment in segments):
        raise PathGlobError("paths must not traverse upwards")
    if candidate.endswith("/") and candidate != "/":
        raise PathGlobError("paths must not end with a separator")
    return candidate


def normalize_path(path: Any) -> str:
    """Normalize a concrete path lexically before matching.

    ``..`` segments are resolved exactly as the filesystem would resolve
    them, so ``/workspace/../secret`` is checked as ``/secret`` and cannot
    escape a narrowed root by string surgery.
    """

    if not isinstance(path, str):
        raise PathGlobError("path must be a string")
    if _CONTROL_RE.search(path):
        raise PathGlobError("path must not contain control characters")
    if "\\" in path:
        raise PathGlobError("path must use forward slashes")
    candidate = path if path.startswith("/") else f"/{path}"
    normalized = posixpath.normpath(candidate)
    # POSIX preserves a leading double slash; collapse it so one path has one
    # canonical spelling.
    while normalized.startswith("//"):
        normalized = normalized[1:]
    return normalized


def path_matches_glob(path: str, pattern: str) -> bool:
    """Match a concrete path against a sandbox glob.

    ``*`` and ``?`` match inside one path segment; ``**`` matches zero or
    more segments. ``/workspace/**`` therefore matches ``/workspace`` itself
    and anything below it.
    """

    glob_segments = [segment for segment in validate_path_glob(pattern).split("/") if segment]
    path_segments = [segment for segment in normalize_path(path).split("/") if segment]
    return _match_segments(glob_segments, path_segments)


def _match_segments(glob_segments: Sequence[str], path_segments: Sequence[str]) -> bool:
    if not glob_segments:
        return not path_segments
    head, rest = glob_segments[0], glob_segments[1:]
    if head == "**":
        if _match_segments(rest, path_segments):
            return True
        return bool(path_segments) and _match_segments(glob_segments, path_segments[1:])
    if not path_segments:
        return False
    return fnmatch.fnmatchcase(path_segments[0], head) and _match_segments(
        rest, path_segments[1:]
    )


class PermissionRule(BaseModel):
    """One ordered filesystem rule."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    operations: tuple[str, ...]
    paths: tuple[str, ...]
    mode: PermissionMode

    @field_validator("operations")
    @classmethod
    def _check_operations(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            raise ValueError("a rule needs at least one operation")
        unknown = [operation for operation in value if operation not in FILESYSTEM_OPERATIONS]
        if unknown:
            raise ValueError(f"unsupported operations: {', '.join(sorted(unknown))}")
        # Keep a stable, canonical order so rule lists compare equal.
        return tuple(operation for operation in FILESYSTEM_OPERATIONS if operation in value)

    @field_validator("paths")
    @classmethod
    def _check_paths(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            raise ValueError("a rule needs at least one path")
        return tuple(validate_path_glob(path) for path in value)

    def matches(self, path: str, operation: str) -> bool:
        if operation not in self.operations:
            return False
        return any(path_matches_glob(path, pattern) for pattern in self.paths)

    def to_dict(self) -> dict[str, Any]:
        return {
            "operations": list(self.operations),
            "paths": list(self.paths),
            "mode": self.mode,
        }


class PermissionConfig(BaseModel):
    """The inputs that select and narrow a profile."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    profile: str = READ_ONLY
    workspace_root: str = DEFAULT_WORKSPACE_ROOT
    contract_root: str = DEFAULT_CONTRACT_ROOT
    approved_skills_root: str = APPROVED_SKILLS_ROOT
    require_profile: bool = False

    @field_validator("profile")
    @classmethod
    def _normalize_profile(cls, value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("profile must be a string")
        return value.strip().lower()

    @field_validator("workspace_root", "contract_root", "approved_skills_root")
    @classmethod
    def _check_globs(cls, value: Any) -> str:
        return validate_path_glob(value)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> PermissionConfig:
        """Build a config from ``AGUI_AGENT_PERMISSION_*`` environment values."""

        source = os.environ if env is None else env
        return cls(
            profile=str(source.get(ENV_PROFILE) or READ_ONLY),
            workspace_root=str(source.get(ENV_WORKSPACE_ROOT) or DEFAULT_WORKSPACE_ROOT),
            contract_root=str(source.get(ENV_CONTRACT_ROOT) or DEFAULT_CONTRACT_ROOT),
            require_profile=str(source.get(ENV_REQUIRE_PROFILE) or "").strip().lower()
            in _TRUTHY,
        )


class PermissionValidation(BaseModel):
    """The verdict for one permission configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ok: bool
    profile: str
    require_profile: bool
    issues: tuple[str, ...]
    warnings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "profile": self.profile,
            "require_profile": self.require_profile,
            "issues": list(self.issues),
            "warnings": list(self.warnings),
        }


class PathDecision(BaseModel):
    """The outcome of evaluating one path and operation against a rule list."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str
    operation: str
    allowed: bool
    mode: PermissionMode
    matched_rule_index: int | None
    default: bool = False

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


def validate_permission_config(config: PermissionConfig | None = None) -> PermissionValidation:
    """Check a configuration and return issues (errors) and warnings."""

    resolved = config or PermissionConfig()
    issues: list[str] = []
    warnings: list[str] = []

    if resolved.profile not in SUPPORTED_PERMISSION_PROFILES:
        issues.append(
            "profile must be one of: " + ", ".join(sorted(SUPPORTED_PERMISSION_PROFILES))
        )
    if resolved.require_profile and not resolved.profile:
        issues.append("require_profile is set but no profile is configured")
    if resolved.profile in WRITABLE_PROFILES:
        if resolved.workspace_root in {"/**", "/"}:
            issues.append("writable profiles require a narrowed workspace root")
    if resolved.profile == CONTRACT_WORKSPACE_WRITE:
        if resolved.contract_root in {"/**", "/"}:
            issues.append("the contract workspace profile requires a narrowed contract root")
        if resolved.contract_root == resolved.workspace_root:
            issues.append("contract root and workspace root must differ")
    if resolved.profile == READ_ONLY:
        warnings.append("filesystem writes are denied by the read_only profile")

    return PermissionValidation(
        ok=not issues,
        profile=resolved.profile,
        require_profile=resolved.require_profile,
        issues=tuple(issues),
        warnings=tuple(warnings),
    )


def _filesystem_rule(
    *, operations: Iterable[str], paths: Iterable[str], mode: PermissionMode
) -> PermissionRule:
    return PermissionRule(
        operations=tuple(operations),
        paths=tuple(paths),
        mode=mode,
    )


def _immutable_skill_rules(config: PermissionConfig) -> list[PermissionRule]:
    return [
        _filesystem_rule(
            operations=[WRITE],
            paths=[config.approved_skills_root],
            mode=DENY,
        ),
        _filesystem_rule(
            operations=[READ],
            paths=[config.approved_skills_root],
            mode=ALLOW,
        ),
    ]


def _read_only_rules(config: PermissionConfig) -> list[PermissionRule]:
    return [
        *_immutable_skill_rules(config),
        _filesystem_rule(operations=[READ], paths=["/**"], mode=ALLOW),
        _filesystem_rule(operations=[WRITE], paths=["/**"], mode=DENY),
    ]


def _workspace_write_rules(config: PermissionConfig) -> list[PermissionRule]:
    return [
        *_immutable_skill_rules(config),
        _filesystem_rule(
            operations=FILESYSTEM_OPERATIONS,
            paths=denied_env_globs([config.workspace_root]),
            mode=DENY,
        ),
        _filesystem_rule(
            operations=FILESYSTEM_OPERATIONS,
            paths=[config.workspace_root],
            mode=ALLOW,
        ),
        _filesystem_rule(operations=FILESYSTEM_OPERATIONS, paths=["/**"], mode=DENY),
    ]


def _contract_workspace_write_rules(config: PermissionConfig) -> list[PermissionRule]:
    return [
        *_immutable_skill_rules(config),
        _filesystem_rule(
            operations=FILESYSTEM_OPERATIONS,
            paths=denied_env_globs([config.workspace_root, config.contract_root]),
            mode=DENY,
        ),
        _filesystem_rule(
            operations=FILESYSTEM_OPERATIONS,
            paths=[config.contract_root, config.workspace_root],
            mode=ALLOW,
        ),
        _filesystem_rule(operations=FILESYSTEM_OPERATIONS, paths=["/**"], mode=DENY),
    ]


def build_permission_rules(
    config: PermissionConfig | None = None,
) -> tuple[PermissionRule, ...]:
    """Return the ordered rule list for a configuration.

    When the configuration is invalid and ``require_profile`` is false, the
    safe ``read_only`` profile is used instead. When ``require_profile`` is
    true, an invalid configuration raises :class:`PermissionConfigError`.
    """

    resolved = config or PermissionConfig()
    validation = validate_permission_config(resolved)
    if not validation.ok:
        if resolved.require_profile:
            raise PermissionConfigError("; ".join(validation.issues))
        return tuple(_read_only_rules(resolved.model_copy(update={"profile": READ_ONLY})))
    if resolved.profile == WORKSPACE_WRITE:
        return tuple(_workspace_write_rules(resolved))
    if resolved.profile == CONTRACT_WORKSPACE_WRITE:
        return tuple(_contract_workspace_write_rules(resolved))
    return tuple(_read_only_rules(resolved))


def check_path(
    rules: Sequence[PermissionRule],
    path: str,
    operation: str = READ,
) -> PathDecision:
    """Evaluate one path and operation in declaration order; first match wins."""

    if operation not in FILESYSTEM_OPERATIONS:
        raise PermissionDeniedError(f"unsupported filesystem operation: {operation}")
    normalized = normalize_path(path)
    for index, rule in enumerate(rules):
        if rule.matches(normalized, operation):
            return PathDecision(
                path=normalized,
                operation=operation,
                allowed=rule.mode == ALLOW,
                mode=rule.mode,
                matched_rule_index=index,
            )
    return PathDecision(
        path=normalized,
        operation=operation,
        allowed=False,
        mode=DENY,
        matched_rule_index=None,
        default=True,
    )


def assert_path_allowed(
    rules: Sequence[PermissionRule],
    path: str,
    operation: str = READ,
) -> None:
    """Raise :class:`PermissionDeniedError` unless the path is allowed."""

    decision = check_path(rules, path, operation)
    if not decision.allowed:
        raise PermissionDeniedError(f"{operation} is not permitted for {decision.path}")


def protect_approved_skills(
    rules: Sequence[PermissionRule],
    *,
    config: PermissionConfig | None = None,
) -> tuple[PermissionRule, ...]:
    """Prepend the immutable skill guard so it cannot be weakened later."""

    resolved = config or PermissionConfig()
    return tuple([*_immutable_skill_rules(resolved), *rules])


def scope_approved_skill_reads(
    rules: Sequence[PermissionRule],
    *,
    skill_sources: Sequence[str],
    config: PermissionConfig | None = None,
) -> tuple[PermissionRule, ...]:
    """Restrict reads to exactly the declared, approved skill sources.

    Any other path under the skills root is denied, including skills that
    exist but were not granted to this run.
    """

    resolved = config or PermissionConfig()
    readable = [
        f"{str(source).rstrip('/')}/**"
        for source in dict.fromkeys(skill_sources or [])
        if str(source).startswith("/skills/") and str(source).endswith("/")
    ]
    guards: list[PermissionRule] = [
        _filesystem_rule(
            operations=[WRITE],
            paths=[resolved.approved_skills_root],
            mode=DENY,
        )
    ]
    if readable:
        guards.append(
            _filesystem_rule(operations=[READ], paths=readable, mode=ALLOW)
        )
    guards.append(
        _filesystem_rule(operations=[READ], paths=[resolved.approved_skills_root], mode=DENY)
    )
    return tuple([*guards, *rules])


__all__ = [
    "ALLOW",
    "APPROVED_SKILLS_ROOT",
    "CONTRACT_WORKSPACE_WRITE",
    "DEFAULT_CONTRACT_ROOT",
    "DEFAULT_WORKSPACE_ROOT",
    "DENIED_ENV_GLOBS",
    "DENY",
    "ENV_CONTRACT_ROOT",
    "ENV_PROFILE",
    "ENV_REQUIRE_PROFILE",
    "ENV_WORKSPACE_ROOT",
    "FILESYSTEM_OPERATIONS",
    "PROFILE_DESCRIPTIONS",
    "READ",
    "READ_ONLY",
    "SUPPORTED_PERMISSION_PROFILES",
    "WORKSPACE_WRITE",
    "WRITE",
    "WRITABLE_PROFILES",
    "PathDecision",
    "PathGlobError",
    "PermissionConfig",
    "PermissionConfigError",
    "PermissionMode",
    "PermissionDeniedError",
    "PermissionRule",
    "PermissionValidation",
    "assert_path_allowed",
    "build_permission_rules",
    "check_path",
    "denied_env_globs",
    "normalize_path",
    "path_matches_glob",
    "protect_approved_skills",
    "scope_approved_skill_reads",
    "validate_path_glob",
    "validate_permission_config",
]
