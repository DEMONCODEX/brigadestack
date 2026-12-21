"""Tests for the brigade.proof_policy.v1 policy loader, digests, locks, and gitignore rules."""

from __future__ import annotations

import copy
import json
import re
import subprocess
from pathlib import Path

import pytest

from brigade.install import build_gitignore_block
from brigade.proof import receipt as proof_receipt
from brigade.proof.policy import (
    PolicyGlobEscapeError,
    ProofPolicyError,
    _iter_repo_files,
    build_config_digest,
    check_policy,
    collect_glob_files,
    get_target,
    impl_digest,
    impl_files,
    load_policy,
    lock_violations,
    parse_policy_payload,
    policy_digest,
    policy_digests,
    policy_is_tracked,
    policy_lock_violations,
    policy_tracked_violations,
    spec_digest,
    spec_lock_violations,
    validate_policy_payload,
    git_identity,
)
from brigade.selection import Selection


def _valid_policy() -> dict:
    return {
        "schema": "brigade.proof_policy.v1",
        "schema_version": 1,
        "checker": {
            "name": "kani",
            "pinned_version": "0.61.0",
            "rust_toolchain_version": "1.86.0",
            "toolchain_file": "rust-toolchain.toml",
            "solver": "cadical",
            "default_unwind": None,
            "require_unwinding_assertions": True,
            "require_assertion_reach_checks": True,
            "required_flags": ["--exact"],
            "forbidden_flags": ["--no-unwinding-checks"],
            "allowed_unstable_flags": [],
        },
        "trust_boundary": "bounded_code",
        "trust_boundary_note": "Bounded Kani checks on real Rust code.",
        "spec_globs": ["proofs/**/*.rs"],
        "build_config_globs": ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/config.toml", "build.rs"],
        "impl_globs": ["src/**/*.rs"],
        "required_targets": [
            {
                "id": "t1",
                "harness": "h1",
                "package": "pkg",
                "spec_file": "proofs/h1.rs",
                "unwind_bound": {"mode": "explicit", "min": 1, "max": 4},
                "allowed_stubs": [],
                "allowed_assumptions": [],
            }
        ],
        "assumptions": {
            "allow_cfg_kani_in_impl": False,
            "allow_kani_assume_in_impl": False,
            "allow_unsafe_in_impl": False,
            "allow_should_panic": False,
            "allowed_stubs": [],
            "allowed_axioms": [],
        },
        "gate": {
            "require_clean_worktree": True,
            "clean_build_for_gate": False,
            "require_tracked_policy": True,
            "require_spec_lock_against_base": True,
        },
        "budgets": {
            "per_target_timeout_seconds": 180,
            "max_agent_attempts": 8,
            "max_agent_steps": 40,
            "max_wall_clock_seconds": 1800,
        },
    }


def _init_target(tmp_path: Path) -> Path:
    target = tmp_path / "ws"
    (target / "proofs").mkdir(parents=True)
    (target / "src").mkdir()
    (target / ".brigade").mkdir()
    (target / ".cargo").mkdir()
    (target / "proofs/h1.rs").write_text("// harness h1\n", encoding="utf-8")
    (target / "src/impl.rs").write_text("impl impl_fn;\n", encoding="utf-8")
    for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "build.rs"):
        (target / name).write_text(f"# {name}\n", encoding="utf-8")
    (target / ".cargo/config.toml").write_text("toolchain = '1'\n", encoding="utf-8")
    policy = _valid_policy()
    (target / ".brigade/proof-policy.json").write_text(
        json.dumps(policy, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return target


def _read_payload(target: Path) -> dict:
    return json.loads((target / ".brigade/proof-policy.json").read_text(encoding="utf-8"))


def _git(target: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=target, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _git_commit(target: Path) -> None:
    _git(target, "init", "-q")
    _git(target, "config", "user.email", "dev@example.invalid")
    _git(target, "config", "user.name", "Dev")
    _git(target, "add", "-A")
    _git(target, "commit", "-q", "-m", "base")


def test_load_valid_policy(tmp_path):
    target = _init_target(tmp_path)
    policy = load_policy(target)
    assert policy.schema == "brigade.proof_policy.v1"
    assert policy.schema_version == 1
    assert policy.checker.name == "kani"
    assert policy.checker.required_flags == ("--exact",)
    assert policy.trust_boundary == "bounded_code"
    assert [target.id for target in policy.required_targets] == ["t1"]
    assert policy.required_targets[0].unwind_bound.mode == "explicit"
    assert policy.path is not None
    assert policy.path == target / ".brigade/proof-policy.json"


def test_missing_required_fields(tmp_path):
    target = _init_target(tmp_path)
    payload = _read_payload(target)
    del payload["checker"]
    errors = validate_policy_payload(payload)
    assert any("missing required field: checker" in error for error in errors)


def test_unknown_field(tmp_path):
    target = _init_target(tmp_path)
    payload = _read_payload(target)
    payload["surprise"] = 1
    errors = validate_policy_payload(payload)
    assert "unknown field: surprise" in errors


def test_unknown_trust_boundary(tmp_path):
    target = _init_target(tmp_path)
    payload = _read_payload(target)
    payload["trust_boundary"] = "made_up"
    errors = validate_policy_payload(payload)
    assert any("trust_boundary must be one of" in error for error in errors)


@pytest.mark.parametrize("bad_glob", [["/abs/path"], ["../escape.rs"], ["**"]])
def test_unsafe_globs(tmp_path, bad_glob):
    target = _init_target(tmp_path)
    payload = _read_payload(target)
    payload["spec_globs"] = bad_glob
    errors = validate_policy_payload(payload)
    assert any("must be a relative, non-traversing glob" in error for error in errors)


def test_whole_repo_glob_rejected(tmp_path):
    target = _init_target(tmp_path)
    payload = _read_payload(target)
    payload["spec_globs"] = ["**/**"]
    errors = validate_policy_payload(payload)
    assert any("must not match the whole repository" in error for error in errors)


def test_backslash_globs_are_normalized(tmp_path):
    target = _init_target(tmp_path)
    payload = _read_payload(target)
    payload["spec_globs"] = ["proofs\\**\\*.rs"]
    assert validate_policy_payload(payload) == []
    policy = parse_policy_payload(payload)
    assert policy.spec_globs == ("proofs/**/*.rs",)


def test_empty_glob_is_rejected(tmp_path):
    target = _init_target(tmp_path)
    payload = _read_payload(target)
    payload["spec_globs"] = [""]
    errors = validate_policy_payload(payload)
    assert any("spec_globs[0] must be a non-empty string" in error for error in errors)


def test_symlink_escape(tmp_path):
    target = tmp_path / "ws"
    target.mkdir()
    outside = tmp_path / "outside.rs"
    outside.write_text("x", encoding="utf-8")
    (target / "escape.rs").symlink_to(outside)
    policy = _valid_policy()
    policy["spec_globs"] = ["escape.rs"]
    policy["required_targets"][0]["spec_file"] = "escape.rs"
    (target / ".brigade").mkdir()
    (target / ".brigade/proof-policy.json").write_text(json.dumps(policy), encoding="utf-8")
    with pytest.raises(PolicyGlobEscapeError):
        load_policy(target)


def test_deterministic_digests(tmp_path):
    target = _init_target(tmp_path)
    policy = load_policy(target)
    digests = policy_digests(target, policy)
    assert digests == policy_digests(target, policy)
    assert digests["policy_digest"] == "sha256:" + policy_digest(target)
    assert digests["spec_digest"] == "sha256:" + spec_digest(target, policy)
    reordered = _read_payload(target)
    reordered["spec_globs"] = ["proofs/h1.rs", "proofs/**/*.rs"]
    policy_reordered = parse_policy_payload(reordered)
    assert spec_digest(target, policy_reordered) == spec_digest(target, policy)
    impl_paths = [path.relative_to(target).as_posix() for path in impl_files(target, policy)]
    assert impl_paths == ["src/impl.rs"]
    config_paths = sorted(
        path.relative_to(target).as_posix() for path in collect_glob_files(policy.build_config_globs, target)
    )
    assert config_paths == sorted(["Cargo.lock", "Cargo.toml", "build.rs", "rust-toolchain.toml", ".cargo/config.toml"])


def test_policy_digests_keys_match_receipt_digest_input_keys(tmp_path):
    target = _init_target(tmp_path)
    policy = load_policy(target)
    digests = policy_digests(target, policy)
    assert list(digests) == list(proof_receipt.DIGEST_INPUT_KEYS)
    assert set(digests) == set(proof_receipt.DIGEST_INPUT_KEYS)
    assert digests["policy_digest"] == "sha256:" + policy_digest(target)
    assert digests["spec_digest"] == "sha256:" + spec_digest(target, policy)
    assert digests["build_config_digest"] == "sha256:" + build_config_digest(target, policy)
    assert digests["impl_digest"] == "sha256:" + impl_digest(target, policy)


def test_impl_edit_changes_impl_digest_only(tmp_path):
    target = _init_target(tmp_path)
    policy = load_policy(target)
    before = policy_digests(target, policy)
    (target / "src/impl.rs").write_text("impl impl_fn; // edited\n", encoding="utf-8")
    after = policy_digests(target, policy)
    assert after["impl_digest"] != before["impl_digest"]
    assert after["spec_digest"] == before["spec_digest"]
    assert after["build_config_digest"] == before["build_config_digest"]
    assert after["policy_digest"] == before["policy_digest"]


def test_locked_vs_impl_edits(tmp_path):
    target = _init_target(tmp_path)
    _git_commit(target)
    policy = load_policy(target)
    assert lock_violations(target, policy).ok is True
    (target / "proofs/h1.rs").write_text("// harness h1 edited\n", encoding="utf-8")
    result = lock_violations(target, policy)
    assert result.ok is False
    assert result.spec_violations
    assert not result.build_config_violations
    assert not result.policy_violations
    (target / "proofs/h1.rs").write_text("// harness h1\n", encoding="utf-8")
    (target / "Cargo.toml").write_text("edited\n", encoding="utf-8")
    result = lock_violations(target, policy)
    assert result.ok is False
    assert result.build_config_violations
    assert not result.spec_violations
    (target / "Cargo.toml").write_text("# Cargo.toml\n", encoding="utf-8")
    (target / "src/impl.rs").write_text("impl impl_fn; // edited\n", encoding="utf-8")
    result = lock_violations(target, policy)
    assert result.ok is True


@pytest.mark.parametrize(
    "rel_path",
    ["proofs/h1.rs", "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/config.toml", "build.rs"],
)
def test_locked_file_edit_triggers_lock_violation(tmp_path, rel_path):
    target = _init_target(tmp_path)
    _git_commit(target)
    policy = load_policy(target)
    (target / rel_path).write_text("edited\n", encoding="utf-8")
    result = lock_violations(target, policy)
    assert result.ok is False
    if rel_path == "proofs/h1.rs":
        assert result.spec_violations
        assert not result.build_config_violations
        assert not result.policy_violations
    else:
        assert not result.spec_violations
        assert result.build_config_violations
        assert not result.policy_violations


def test_policy_edit_is_a_policy_lock_violation(tmp_path):
    target = _init_target(tmp_path)
    _git_commit(target)
    policy = load_policy(target)
    payload = _read_payload(target)
    payload["trust_boundary_note"] = "edited note"
    (target / ".brigade/proof-policy.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    violations = policy_lock_violations(target, policy)
    assert violations
    result = lock_violations(target, policy)
    assert result.ok is False
    assert result.policy_violations


def test_untracked_policy(tmp_path):
    target = tmp_path / "ws"
    target.mkdir()
    policy = _valid_policy()
    (target / ".brigade").mkdir()
    (target / ".brigade/proof-policy.json").write_text(json.dumps(policy), encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=target, check=True)
    assert policy_is_tracked(target) is False
    loaded = load_policy(target)
    violations = policy_tracked_violations(target, loaded)
    assert violations
    problems = check_policy(target)
    assert any("not git-tracked" in problem for problem in problems)


def test_gitignore_block_contains_unignore():
    selection = Selection(depth="repo", harnesses=["claude"], owner="claude", includes=[])
    block = build_gitignore_block(selection)
    assert "!.brigade/proof-policy.json" in block
    assert ".brigade/proof/" in block


def test_optional_target_fields_accepted(tmp_path):
    target = _init_target(tmp_path)
    payload = _read_payload(target)
    payload["required_targets"][0]["unwind_bound"] = {"mode": "auto"}
    payload["required_targets"][0]["sanity"] = {"body_target": "src/impl.rs::f"}
    errors = validate_policy_payload(payload)
    assert errors == []
    policy = parse_policy_payload(payload)
    assert policy.required_targets[0].unwind_bound.mode == "auto"
    assert policy.required_targets[0].sanity == {"body_target": "src/impl.rs::f"}


def test_unknown_nested_field_rejected(tmp_path):
    target = _init_target(tmp_path)
    payload = _read_payload(target)
    payload["checker"]["surprise"] = 1
    errors = validate_policy_payload(payload)
    assert "unknown checker field: surprise" in errors


def test_required_targets_validation(tmp_path):
    target = _init_target(tmp_path)
    payload = _read_payload(target)
    payload["required_targets"][0].pop("harness")
    errors = validate_policy_payload(payload)
    assert any("required_targets[0].harness is required" in error for error in errors)
    payload = _read_payload(target)
    payload["required_targets"].append(copy.deepcopy(payload["required_targets"][0]))
    errors = validate_policy_payload(payload)
    assert any("id must be unique" in error for error in errors)
    payload = _read_payload(target)
    payload["required_targets"][0]["unwind_bound"] = {"mode": "sometimes"}
    errors = validate_policy_payload(payload)
    assert any("unwind_bound.mode must be one of" in error for error in errors)


# ---------------------------------------------------------------------------
# v1 invariants: checker.name kani, trust_boundary bounded_code, --exact
# ---------------------------------------------------------------------------


def test_checker_name_must_be_supported(tmp_path):
    target = _init_target(tmp_path)
    payload = _read_payload(target)
    payload["checker"]["name"] = "other"
    errors = validate_policy_payload(payload)
    assert any("checker.name must be one of" in error for error in errors)


def test_trust_boundary_must_be_bounded_code_for_kani(tmp_path):
    target = _init_target(tmp_path)
    payload = _read_payload(target)
    payload["trust_boundary"] = "abstract_model"
    errors = validate_policy_payload(payload)
    assert any("incompatible with checker 'kani'" in error for error in errors)


def test_required_flags_must_contain_exact(tmp_path):
    target = _init_target(tmp_path)
    payload = _read_payload(target)
    payload["checker"]["required_flags"] = ["--other"]
    errors = validate_policy_payload(payload)
    assert any("--exact" in error for error in errors)


def test_required_and_forbidden_flags_overlap_rejected(tmp_path):
    target = _init_target(tmp_path)
    payload = _read_payload(target)
    payload["checker"]["forbidden_flags"] = ["--exact"]
    errors = validate_policy_payload(payload)
    assert any("overlap" in error for error in errors)


@pytest.mark.parametrize(
    "bound",
    [
        {"mode": "explicit", "min": 0, "max": 4},
        {"mode": "explicit", "min": -1, "max": 4},
        {"mode": "explicit", "min": 5, "max": 4},
    ],
)
def test_unwind_bound_rejects_non_positive_and_min_gt_max(tmp_path, bound):
    target = _init_target(tmp_path)
    payload = _read_payload(target)
    payload["required_targets"][0]["unwind_bound"] = bound
    errors = validate_policy_payload(payload)
    assert any("positive integer" in error or "min must not exceed max" in error for error in errors)


# ---------------------------------------------------------------------------
# Closed identifier regexes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "bad_value", "message_part"),
    [
        ("id", "bad id", "must not contain whitespace"),
        ("id", "-bad", "must not start with '-'"),
        ("id", "a..b", "must not contain '..'"),
        ("id", "has/slash", "must be a closed identifier"),
        ("harness", "ledger/kani", "must be a closed identifier"),
        ("package", "pkg x", "must not contain whitespace"),
    ],
)
def test_target_identifier_regex_enforced(tmp_path, field, bad_value, message_part):
    target = _init_target(tmp_path)
    payload = _read_payload(target)
    payload["required_targets"][0][field] = bad_value
    errors = validate_policy_payload(payload)
    assert any(message_part in error for error in errors)


@pytest.mark.parametrize(
    ("field", "bad_value", "message_part"),
    [("name", "cargo", "checker.name must be one of"), ("solver", "cadical x", "must not contain whitespace")],
)
def test_checker_identifier_regex_enforced(tmp_path, field, bad_value, message_part):
    target = _init_target(tmp_path)
    payload = _read_payload(target)
    payload["checker"][field] = bad_value
    errors = validate_policy_payload(payload)
    assert any(message_part in error for error in errors)


# ---------------------------------------------------------------------------
# get_target
# ---------------------------------------------------------------------------


def test_get_target_returns_target_and_raises_on_unknown(tmp_path):
    target = _init_target(tmp_path)
    policy = load_policy(target)
    spec = get_target(policy, "t1")
    assert spec.id == "t1"
    assert spec.harness == "h1"
    with pytest.raises(ProofPolicyError):
        get_target(policy, "missing")


# ---------------------------------------------------------------------------
# File collection pruning and broken symlinks
# ---------------------------------------------------------------------------


def test_iter_repo_files_prunes_special_directories(tmp_path):
    target = tmp_path / "ws"
    target.mkdir()
    for rel in (
        ".git/config",
        "node_modules/pkg/index.js",
        "target/build/out.bin",
        ".brigade/proof/runs/r/receipt.json",
    ):
        path = target / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x", encoding="utf-8")
    (target / "keep.rs").write_text("x", encoding="utf-8")
    rels = [path.relative_to(target).as_posix() for path in _iter_repo_files(target)]
    assert rels == ["keep.rs"]


def test_collect_glob_files_ignores_pruned_directories(tmp_path):
    target = tmp_path / "ws"
    target.mkdir()
    for rel in (".git/evil.rs", "node_modules/evil.rs", "target/evil.rs", ".brigade/proof/runs/r/evil.rs"):
        path = target / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x", encoding="utf-8")
    (target / "root.rs").write_text("x", encoding="utf-8")
    matched = collect_glob_files(("*",), target)
    assert [path.name for path in matched] == ["root.rs"]


def test_broken_symlink_hash_raises_proof_policy_error(tmp_path):
    target = _init_target(tmp_path)
    policy = load_policy(target)
    (target / "proofs/broken.rs").symlink_to(target / "proofs/missing.rs")
    with pytest.raises(ProofPolicyError):
        spec_digest(target, policy)


# ---------------------------------------------------------------------------
# Lock checks: untracked / ignored / staged / renamed locked files
# ---------------------------------------------------------------------------


def test_lock_violation_on_untracked_locked_file(tmp_path):
    target = _init_target(tmp_path)
    _git_commit(target)
    policy = load_policy(target)
    (target / "proofs/extra.rs").write_text("// extra\n", encoding="utf-8")
    violations = spec_lock_violations(target, policy)
    assert violations


def test_lock_violation_on_ignored_locked_file(tmp_path):
    target = _init_target(tmp_path)
    _git_commit(target)
    policy = load_policy(target)
    (target / ".gitignore").write_text("proofs/ignored.rs\n", encoding="utf-8")
    (target / "proofs/ignored.rs").write_text("// ignored\n", encoding="utf-8")
    violations = spec_lock_violations(target, policy)
    assert violations


def test_lock_violation_on_staged_locked_file(tmp_path):
    target = _init_target(tmp_path)
    _git_commit(target)
    policy = load_policy(target)
    (target / "proofs/staged.rs").write_text("// staged\n", encoding="utf-8")
    subprocess.run(["git", "add", "proofs/staged.rs"], cwd=target, check=True)
    violations = spec_lock_violations(target, policy)
    assert violations


def test_lock_violation_on_renamed_locked_file(tmp_path):
    target = _init_target(tmp_path)
    _git_commit(target)
    policy = load_policy(target)
    _git(target, "mv", "proofs/h1.rs", "proofs/h1_moved.rs")
    violations = spec_lock_violations(target, policy)
    assert violations


def test_base_ref_starting_with_dash_rejected(tmp_path):
    target = _init_target(tmp_path)
    _git_commit(target)
    policy = load_policy(target)
    with pytest.raises(ProofPolicyError):
        lock_violations(target, policy, base_ref="--foo")


# ---------------------------------------------------------------------------
# Live git identity helper
# ---------------------------------------------------------------------------


def test_git_identity_returns_expected_keys(tmp_path):
    target = _init_target(tmp_path)
    _git_commit(target)
    identity = git_identity(target)
    assert set(identity) == {
        "head",
        "branch",
        "baseline_commit",
        "tree_fingerprint",
        "changes_patch_sha256",
        "dirty_paths",
    }
    assert identity["head"]
    assert identity["baseline_commit"] == identity["head"]
    assert identity["branch"] in (None, "master", "main")
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", identity["tree_fingerprint"])
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", identity["changes_patch_sha256"])
    assert identity["dirty_paths"] == []


def test_git_identity_reports_dirty_paths(tmp_path):
    target = _init_target(tmp_path)
    _git_commit(target)
    (target / "src/impl.rs").write_text("impl impl_fn; // dirty\n", encoding="utf-8")
    identity = git_identity(target)
    assert "src/impl.rs" in identity["dirty_paths"]


# ---------------------------------------------------------------------------
# Bootstrap and intentional re-pin lock modes
# ---------------------------------------------------------------------------


def _init_bootstrap_repo(tmp_path: Path) -> Path:
    """Create a repo whose base branch ('main') has Cargo.toml but no proof policy,
    and whose current feature branch ('feat') adds the policy + spec + toolchain."""
    root = tmp_path / "bootstrap_repo"
    root.mkdir()
    (root / "src").mkdir()
    (root / "Cargo.toml").write_text('[package]\nname = "demo"\n', encoding="utf-8")
    (root / "src/impl.rs").write_text("pub fn f(x: u32) -> u32 { x }\n", encoding="utf-8")
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.email", "tester@example.invalid")
    _git(root, "config", "user.name", "Tester")
    _git(root, "add", "-A")
    _git(root, "commit", "-m", "base without policy")
    _git(root, "checkout", "-b", "feat")
    (root / "proofs").mkdir()
    (root / "proofs/h1.rs").write_text("// harness h1\n", encoding="utf-8")
    (root / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.86.0"\n', encoding="utf-8")
    (root / ".brigade").mkdir()
    payload = _valid_policy()
    payload["build_config_globs"] = ["Cargo.toml", "rust-toolchain.toml"]
    (root / ".brigade/proof-policy.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    _git(root, "add", "-A")
    _git(root, "commit", "-m", "bootstrap proof policy")
    return root


def test_bootstrap_lock_succeeds_only_for_newly_added_committed_locked_files(tmp_path):
    root = _init_bootstrap_repo(tmp_path)
    policy = load_policy(root)

    # Strict mode still fails because locked files differ from main.
    strict = lock_violations(root, policy, base_ref="main")
    assert strict.ok is False
    assert strict.bootstrap is False
    assert strict.base_has_policy is False

    # Bootstrap mode succeeds when base lacks policy and all locked files are newly added & committed.
    boot = lock_violations(root, policy, base_ref="main", allow_bootstrap=True)
    assert boot.ok is True
    assert boot.mode == "bootstrap"
    assert boot.bootstrap is True
    assert boot.repin is False
    assert boot.base_has_policy is False
    changed_paths = {item["path"] for item in boot.changed_locked_files}
    assert ".brigade/proof-policy.json" in changed_paths
    assert "proofs/h1.rs" in changed_paths
    assert "rust-toolchain.toml" in changed_paths


def test_bootstrap_fails_when_preexisting_locked_file_is_modified(tmp_path):
    root = _init_bootstrap_repo(tmp_path)
    (root / "Cargo.toml").write_text('[package]\nname = "demo-modified"\n', encoding="utf-8")
    _git(root, "add", "Cargo.toml")
    _git(root, "commit", "-m", "modify preexisting Cargo.toml")
    policy = load_policy(root)

    boot = lock_violations(root, policy, base_ref="main", allow_bootstrap=True)
    assert boot.ok is False
    assert any("Cargo.toml" in item and "modified" in item for item in boot.build_config_violations)


def test_bootstrap_fails_when_newly_added_locked_file_is_uncommitted_or_untracked(tmp_path):
    root = _init_bootstrap_repo(tmp_path)
    (root / "proofs/untracked.rs").write_text("// untracked\n", encoding="utf-8")
    policy = load_policy(root)

    boot = lock_violations(root, policy, base_ref="main", allow_bootstrap=True)
    assert boot.ok is False
    assert any("proofs/untracked.rs" in item and "untracked" in item for item in boot.spec_violations)


def test_bootstrap_fails_when_impl_has_uncommitted_edits(tmp_path):
    root = _init_bootstrap_repo(tmp_path)
    (root / "src/impl.rs").write_text("pub fn f(x: u32) -> u32 { x + 1 }\n", encoding="utf-8")
    policy = load_policy(root)

    boot = lock_violations(root, policy, base_ref="main", allow_bootstrap=True)
    assert boot.ok is False
    assert any("dirty_worktree" in item and "src/impl.rs" in item for item in boot.policy_violations)


def test_bootstrap_refused_when_base_already_has_policy(tmp_path):
    target = _init_target(tmp_path)
    _git(target, "init", "-b", "main")
    _git(target, "config", "user.email", "tester@example.invalid")
    _git(target, "config", "user.name", "Tester")
    _git(target, "add", "-A")
    _git(target, "commit", "-m", "base with policy")
    _git(target, "checkout", "-b", "feat")
    (target / "proofs/h1.rs").write_text("// edited harness\n", encoding="utf-8")
    _git(target, "add", "-A")
    _git(target, "commit", "-m", "edit harness")
    policy = load_policy(target)

    boot = lock_violations(target, policy, base_ref="main", allow_bootstrap=True)
    assert boot.ok is False
    assert boot.bootstrap is False
    assert boot.base_has_policy is True
    assert any("bootstrap_not_allowed" in item for item in boot.policy_violations)
    assert boot.spec_violations


def test_repin_mode_allows_intentional_locked_changes_and_lists_them(tmp_path):
    target = _init_target(tmp_path)
    _git(target, "init", "-b", "main")
    _git(target, "config", "user.email", "tester@example.invalid")
    _git(target, "config", "user.name", "Tester")
    _git(target, "add", "-A")
    _git(target, "commit", "-m", "base with policy")
    _git(target, "checkout", "-b", "feat")
    (target / "proofs/h1.rs").write_text("// repinned harness\n", encoding="utf-8")
    _git(target, "add", "-A")
    _git(target, "commit", "-m", "repin harness")
    policy = load_policy(target)

    repinned = lock_violations(target, policy, base_ref="main", allow_repin=True)
    assert repinned.ok is True
    assert repinned.mode == "repin"
    assert repinned.repin is True
    assert repinned.bootstrap is False
    assert repinned.violations() == []
    assert {"kind": "spec", "path": "proofs/h1.rs", "change": "modified"} in repinned.changed_locked_files

    with pytest.raises(ProofPolicyError):
        lock_violations(target, policy, base_ref="main", allow_bootstrap=True, allow_repin=True)


def test_repin_reports_retired_locked_files_when_spec_globs_narrow(tmp_path):
    target = _init_target(tmp_path)
    _git(target, "init", "-b", "main")
    _git(target, "config", "user.email", "tester@example.invalid")
    _git(target, "config", "user.name", "Tester")
    _git(target, "add", "-A")
    _git(target, "commit", "-m", "base with policy")
    _git(target, "checkout", "-b", "feat")

    # Rename harness and narrow spec_globs to only match the replacement
    (target / "proofs/h1.rs").unlink()
    (target / "proofs/h2.rs").write_text("// new harness\n", encoding="utf-8")
    payload = _read_payload(target)
    payload["spec_globs"] = ["proofs/h2.rs"]
    payload["required_targets"][0]["spec_file"] = "proofs/h2.rs"
    (target / ".brigade/proof-policy.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    _git(target, "add", "-A")
    _git(target, "commit", "-m", "rename harness and narrow spec_globs")

    policy = load_policy(target)
    repinned = lock_violations(target, policy, base_ref="main", allow_repin=True)
    assert repinned.ok is True
    assert {"kind": "spec", "path": "proofs/h1.rs", "change": "deleted"} in repinned.changed_locked_files
    assert {"kind": "spec", "path": "proofs/h2.rs", "change": "added"} in repinned.changed_locked_files


# ---------------------------------------------------------------------------
# Scoped audit_allowances validation and matching
# ---------------------------------------------------------------------------


def test_audit_allowances_validation_and_matching(tmp_path):
    from brigade.proof.policy import matching_audit_allowance

    payload = _valid_policy()
    payload["assumptions"]["audit_allowances"] = [
        {
            "rule": "unsafe_in_impl",
            "paths": ["src/fsio.rs", "src/sys/*.rs"],
            "reason": "Pre-existing POSIX wrappers outside verified target.",
        }
    ]
    assert validate_policy_payload(payload) == []
    policy = parse_policy_payload(payload)
    assert len(policy.assumptions.audit_allowances) == 1
    assert matching_audit_allowance(policy, "unsafe_in_impl", "src/fsio.rs") is not None
    assert matching_audit_allowance(policy, "unsafe_in_impl", "src/sys/flock.rs") is not None
    assert matching_audit_allowance(policy, "unsafe_in_impl", "src/recall.rs") is None
    assert matching_audit_allowance(policy, "cfg_kani_in_impl", "src/fsio.rs") is None

    # Invalid rule rejected
    bad_rule = copy.deepcopy(payload)
    bad_rule["assumptions"]["audit_allowances"][0]["rule"] = "kani_any_in_impl"
    assert any("rule must be one of" in err for err in validate_policy_payload(bad_rule))

    # Traversal glob rejected
    bad_trav = copy.deepcopy(payload)
    bad_trav["assumptions"]["audit_allowances"][0]["paths"] = ["../escape.rs"]
    assert any("relative, non-traversing glob" in err for err in validate_policy_payload(bad_trav))

    # Whole-repo glob rejected
    bad_wide = copy.deepcopy(payload)
    bad_wide["assumptions"]["audit_allowances"][0]["paths"] = ["**/*.rs"]
    assert any("must not match the whole repository" in err for err in validate_policy_payload(bad_wide))

    # Unknown field rejected
    bad_key = copy.deepcopy(payload)
    bad_key["assumptions"]["audit_allowances"][0]["extra"] = True
    assert any("unknown assumptions.audit_allowances[0] field" in err for err in validate_policy_payload(bad_key))
