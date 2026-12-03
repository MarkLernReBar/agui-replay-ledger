"""Permission profile and path-glob enforcement."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from agui_replay_ledger import (
    CONTRACT_WORKSPACE_WRITE,
    READ_ONLY,
    WORKSPACE_WRITE,
    PermissionConfig,
    PermissionConfigError,
    PermissionDeniedError,
    PermissionRule,
    assert_path_allowed,
    build_permission_rules,
    check_path,
    path_matches_glob,
    validate_path_glob,
    validate_permission_config,
)
from agui_replay_ledger.permissions import (
    ALLOW,
    DEFAULT_WORKSPACE_ROOT,
    DENIED_ENV_GLOBS,
    DENY,
    PathGlobError,
    denied_env_globs,
    normalize_path,
    protect_approved_skills,
    scope_approved_skill_reads,
)


def _allowed(rules, path: str, operation: str = "read") -> bool:
    return check_path(rules, path, operation).allowed


@pytest.mark.parametrize(
    "pattern",
    [
        "/",
        "/**",
        "/workspace",
        "/workspace/**",
        "/workspace/.env",
        "/workspace/**/.env",
        "/skills/**",
        "/a/*/b.txt",
    ],
)
def test_path_globs_are_accepted(pattern: str) -> None:
    assert validate_path_glob(pattern) == pattern


@pytest.mark.parametrize(
    "pattern",
    [
        "",
        "   ",
        "relative/path",
        "/../etc",
        "/workspace/../../etc/passwd",
        "/workspace//nested",
        "/workspace/",
        " /workspace/**",
        "/workspace/** ",
        "/workspace\\windows",
        "/work\x00space",
        "/work\nspace",
        "/" + "a" * 300,
        12,
        None,
    ],
)
def test_bad_path_globs_are_refused(pattern) -> None:
    with pytest.raises(PathGlobError):
        validate_path_glob(pattern)


@pytest.mark.parametrize(
    ("path", "pattern", "expected"),
    [
        ("/workspace", "/workspace/**", True),
        ("/workspace/a.txt", "/workspace/**", True),
        ("/workspace/deep/nested/a.txt", "/workspace/**", True),
        ("/workspaceX/a.txt", "/workspace/**", False),
        ("/other/workspace/a.txt", "/workspace/**", False),
        ("/workspace/a.txt", "/workspace/*.txt", True),
        ("/workspace/deep/a.txt", "/workspace/*.txt", False),
        ("/workspace/deep/a.txt", "/workspace/*/*.txt", True),
        ("/workspace/.env", "/workspace/**/.env", True),
        ("/workspace/.env", "/workspace/.env", True),
        ("/workspace/sub/.env", "/workspace/.env", False),
        ("/a/x/c", "/a/**/c", True),
        ("/a/x/y/c", "/a/**/c", True),
        ("/a/c", "/a/**/c", True),
        ("/a/x/y/d", "/a/**/c", False),
        ("/skills/one/SKILL.md", "/skills/**", True),
        ("/anything", "/**", True),
    ],
)
def test_glob_matching(path: str, pattern: str, expected: bool) -> None:
    assert path_matches_glob(path, pattern) is expected


def test_read_only_profile_allows_reads_and_denies_writes() -> None:
    rules = build_permission_rules(PermissionConfig(profile=READ_ONLY))
    assert _allowed(rules, "/workspace/notes.md", "read")
    assert _allowed(rules, "/etc/hosts", "read")
    assert not _allowed(rules, "/workspace/notes.md", "write")
    assert not _allowed(rules, "/etc/hosts", "write")
    assert not _allowed(rules, "/skills/one/SKILL.md", "write")
    assert _allowed(rules, "/skills/one/SKILL.md", "read")


def test_workspace_write_profile_is_narrowed() -> None:
    rules = build_permission_rules(
        PermissionConfig(profile=WORKSPACE_WRITE, workspace_root="/workspace/**")
    )
    assert _allowed(rules, "/workspace/a.txt", "write")
    assert _allowed(rules, "/workspace/deep/b.txt", "read")
    assert not _allowed(rules, "/workspace/.env", "write")
    assert not _allowed(rules, "/workspace/.env", "read")
    assert not _allowed(rules, "/workspace/sub/.env", "write")
    assert not _allowed(rules, "/etc/passwd", "write")
    assert not _allowed(rules, "/etc/passwd", "read")
    assert not _allowed(rules, "/skills/one/SKILL.md", "write")
    assert _allowed(rules, "/skills/one/SKILL.md", "read")


def test_workspace_write_profile_honours_a_custom_root() -> None:
    rules = build_permission_rules(
        PermissionConfig(profile=WORKSPACE_WRITE, workspace_root="/srv/agent/**")
    )
    assert _allowed(rules, "/srv/agent/out.txt", "write")
    assert not _allowed(rules, "/workspace/out.txt", "write")
    assert not _allowed(rules, "/srv/agent/../secret", "read")


def test_contract_workspace_profile_covers_both_roots() -> None:
    rules = build_permission_rules(PermissionConfig(profile=CONTRACT_WORKSPACE_WRITE))
    assert _allowed(rules, "/contracts/msa.pdf", "write")
    assert _allowed(rules, "/workspace/draft.md", "write")
    assert not _allowed(rules, "/etc/passwd", "write")
    assert not _allowed(rules, "/etc/passwd", "read")
    assert not _allowed(rules, "/contracts/.env", "write")


def test_first_match_wins() -> None:
    rules = build_permission_rules(
        PermissionConfig(profile=WORKSPACE_WRITE, workspace_root="/workspace/**")
    )
    decision = check_path(rules, "/workspace/.env", "write")
    assert decision.mode == DENY
    assert decision.matched_rule_index is not None
    assert not decision.default


def test_default_is_deny_without_a_matching_rule() -> None:
    decision = check_path([], "/workspace/a.txt", "write")
    assert not decision.allowed
    assert decision.default
    assert decision.matched_rule_index is None


def test_unknown_operations_are_refused() -> None:
    rules = build_permission_rules()
    with pytest.raises(PermissionDeniedError):
        check_path(rules, "/workspace/a.txt", "execute")


def test_assert_path_allowed_raises() -> None:
    rules = build_permission_rules(PermissionConfig(profile=READ_ONLY))
    assert_path_allowed(rules, "/workspace/a.txt", "read")
    with pytest.raises(PermissionDeniedError):
        assert_path_allowed(rules, "/workspace/a.txt", "write")


def test_validation_accepts_the_three_profiles() -> None:
    for profile in (READ_ONLY, WORKSPACE_WRITE, CONTRACT_WORKSPACE_WRITE):
        validation = validate_permission_config(PermissionConfig(profile=profile))
        assert validation.ok, validation.issues
        assert validation.profile == profile
    assert validate_permission_config(PermissionConfig(profile=READ_ONLY)).warnings == (
        "filesystem writes are denied by the read_only profile",
    )


def test_validation_flags_an_unknown_profile() -> None:
    validation = validate_permission_config(PermissionConfig(profile="root_write"))
    assert not validation.ok
    assert any("profile must be one of" in issue for issue in validation.issues)


def test_validation_flags_a_too_broad_writable_root() -> None:
    validation = validate_permission_config(
        PermissionConfig(profile=WORKSPACE_WRITE, workspace_root="/**")
    )
    assert not validation.ok
    assert any("narrowed workspace root" in issue for issue in validation.issues)


def test_validation_flags_a_too_broad_contract_root() -> None:
    validation = validate_permission_config(
        PermissionConfig(profile=CONTRACT_WORKSPACE_WRITE, contract_root="/**")
    )
    assert not validation.ok
    assert any("narrowed contract root" in issue for issue in validation.issues)


def test_validation_flags_identical_roots() -> None:
    validation = validate_permission_config(
        PermissionConfig(
            profile=CONTRACT_WORKSPACE_WRITE,
            workspace_root="/workspace/**",
            contract_root="/workspace/**",
        )
    )
    assert not validation.ok
    assert any("must differ" in issue for issue in validation.issues)


def test_an_invalid_config_without_require_falls_back_to_read_only() -> None:
    rules = build_permission_rules(
        PermissionConfig(profile="root_write", workspace_root="/**")
    )
    assert _allowed(rules, "/workspace/a.txt", "read")
    assert not _allowed(rules, "/workspace/a.txt", "write")


def test_an_invalid_config_with_require_profile_raises() -> None:
    with pytest.raises(PermissionConfigError):
        build_permission_rules(
            PermissionConfig(profile="root_write", require_profile=True)
        )


def test_require_profile_passes_for_a_valid_profile() -> None:
    rules = build_permission_rules(
        PermissionConfig(profile=WORKSPACE_WRITE, require_profile=True)
    )
    assert _allowed(rules, "/workspace/a.txt", "write")


def test_from_env_reads_the_documented_variables() -> None:
    config = PermissionConfig.from_env(
        {
            "AGUI_AGENT_PERMISSION_PROFILE": "WORKSPACE_WRITE",
            "AGUI_AGENT_PERMISSION_WORKSPACE_ROOT": "/srv/agent/**",
            "AGUI_AGENT_PERMISSION_CONTRACT_ROOT": "/srv/contracts/**",
            "AGUI_AGENT_PERMISSION_REQUIRE_PROFILE": "true",
        }
    )
    assert config.profile == WORKSPACE_WRITE
    assert config.workspace_root == "/srv/agent/**"
    assert config.contract_root == "/srv/contracts/**"
    assert config.require_profile is True


def test_from_env_defaults() -> None:
    config = PermissionConfig.from_env({})
    assert config.profile == READ_ONLY
    assert config.require_profile is False


def test_protect_approved_skills_puts_the_guard_first() -> None:
    rules = build_permission_rules(PermissionConfig(profile=WORKSPACE_WRITE))
    protected = protect_approved_skills(rules)
    assert protected[0].mode == DENY
    assert protected[0].operations == ("write",)
    assert not _allowed(protected, "/skills/one/SKILL.md", "write")


def test_scope_approved_skill_reads_narrows_skills() -> None:
    rules = scope_approved_skill_reads(
        build_permission_rules(PermissionConfig(profile=WORKSPACE_WRITE)),
        skill_sources=["/skills/approved-one/", "/not-skills/nope/", "/skills/missing"],
    )
    assert _allowed(rules, "/skills/approved-one/SKILL.md", "read")
    assert not _allowed(rules, "/skills/other/SKILL.md", "read")
    assert not _allowed(rules, "/skills/approved-one/SKILL.md", "write")
    assert not _allowed(rules, "/skills/approved-one/nested/SKILL.md", "write")
    # The helper narrows the skills subtree only; other rules still apply.
    assert _allowed(rules, "/workspace/notes.md", "write")
    assert not _allowed(rules, "/elsewhere/file.md", "read")


def test_denied_env_globs_are_derived_per_root() -> None:
    assert denied_env_globs(["/workspace/**"]) == (
        "/workspace/.env",
        "/workspace/**/.env",
    )
    assert denied_env_globs(["/srv/agent/**", "/srv/contracts/**"]) == (
        "/srv/agent/.env",
        "/srv/agent/**/.env",
        "/srv/contracts/.env",
        "/srv/contracts/**/.env",
    )
    assert DENIED_ENV_GLOBS == denied_env_globs([DEFAULT_WORKSPACE_ROOT])


def test_path_normalization_resolves_parent_segments() -> None:
    assert normalize_path("/workspace/../secret") == "/secret"
    assert normalize_path("/workspace//deep//a.txt") == "/workspace/deep/a.txt"
    assert normalize_path("/workspace/") == "/workspace"
    assert normalize_path("workspace/a.txt") == "/workspace/a.txt"
    assert normalize_path("//workspace/a.txt") == "/workspace/a.txt"
    assert normalize_path("/../etc/passwd") == "/etc/passwd"
    assert path_matches_glob("/workspace/../secret", "/workspace/**") is False


def test_a_rule_needs_a_usable_shape() -> None:
    with pytest.raises(ValidationError):
        PermissionRule(operations=(), paths=["/workspace/**"], mode=ALLOW)
    with pytest.raises(ValidationError):
        PermissionRule(operations=["execute"], paths=["/workspace/**"], mode=ALLOW)
    with pytest.raises(ValidationError):
        PermissionRule(operations=["read"], paths=[], mode=ALLOW)
    with pytest.raises(ValidationError):
        PermissionRule(operations=["read"], paths=["relative"], mode=ALLOW)


def test_rule_operations_are_canonical() -> None:
    rule = PermissionRule(
        operations=("write", "read"),
        paths=("/workspace/**",),
        mode=ALLOW,
    )
    assert rule.operations == ("read", "write")
    assert rule.to_dict() == {
        "operations": ["read", "write"],
        "paths": ["/workspace/**"],
        "mode": "allow",
    }


def test_config_rejects_an_invalid_glob() -> None:
    with pytest.raises(ValidationError):
        PermissionConfig(profile=WORKSPACE_WRITE, workspace_root="workspace/**")
