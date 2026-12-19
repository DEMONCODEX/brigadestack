"""Regression tests for red-team findings on the proof gate."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from brigade import cli
from brigade.proof import policy as proof_policy
from brigade.proof import receipt as proof_receipt
from brigade.proof.adapters import kani

from tests.test_proof_cli import _fake_check, _git, _policy_payload, _repo


def _write_repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "proofs").mkdir(parents=True)
    (root / "src").mkdir()
    (root / ".brigade").mkdir()
    (root / "proofs/balance.rs").write_text(
        "#[kani::proof]\n#[kani::unwind(6)]\nfn balance() { assert!(1 + 1 == 2); }\n", encoding="utf-8"
    )
    (root / "src/mod.rs").write_text("pub fn add(a: u32, b: u32) -> u32 { a + b }\n", encoding="utf-8")
    (root / "Cargo.toml").write_text("[package]\nname = 'ledger'\n", encoding="utf-8")
    (root / "Cargo.lock").write_text("# lock\n", encoding="utf-8")
    (root / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.86.0"\n', encoding="utf-8")
    (root / ".gitignore").write_text(".brigade/proof/\n", encoding="utf-8")
    (root / ".brigade/proof-policy.json").write_text(
        json.dumps(_policy_payload(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "dev@example.invalid")
    _git(root, "config", "user.name", "Dev")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "init")
    _git(root, "branch", "-M", "main")
    _git(root, "checkout", "-q", "-b", "feature")
    return root


def test_self_disabling_policy_edit_still_caught_by_policy_lock(tmp_path, monkeypatch, capsys):
    root = _write_repo(tmp_path)
    monkeypatch.setattr(kani, "check_target", _fake_check())
    assert cli.main(["proof", "check", "t1", "--target", str(root)]) == 0
    capsys.readouterr()
    payload = json.loads((root / ".brigade/proof-policy.json").read_text())
    payload["gate"]["require_spec_lock_against_base"] = False
    payload["gate"]["require_tracked_policy"] = False
    payload["gate"]["require_clean_worktree"] = False
    (root / ".brigade/proof-policy.json").write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    code = cli.main(["proof", "gate", "--target", str(root)])
    out = capsys.readouterr().out
    assert code == 1
    assert "policy_violation" in out or "lock_violation" in out


def test_policy_base_head_is_refused(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    monkeypatch.setattr(kani, "check_target", _fake_check())
    assert cli.main(["proof", "gate", "--target", str(root), "--policy-base", "HEAD"]) == 2
    assert "refusing --policy-base HEAD" in capsys.readouterr().err


def test_allow_dirty_is_dry_run_nonzero(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    monkeypatch.setattr(kani, "check_target", _fake_check())
    assert cli.main(["proof", "check", "t1", "--target", str(root)]) == 0
    capsys.readouterr()
    (root / "src/mod.rs").write_text("// dirty\n", encoding="utf-8")
    code = cli.main(["proof", "gate", "--target", str(root), "--allow-dirty"])
    out = capsys.readouterr().out
    assert code == 1
    # dirty impl also makes receipt stale; add clean check separate
    assert "GATE: FAIL" in out or "DRY-RUN" in out


def test_receipt_proved_requires_successful_harness_and_positive_checks(tmp_path):
    base = {
        "schema": "brigade.proof_receipt.v1",
        "schema_version": 1,
        "run_id": "r1",
        "target_id": "t1",
        "status": "PROVED",
        "started_at": "2026-12-19T00:00:00Z",
        "completed_at": "2026-12-19T00:01:00Z",
        "trust_boundary": "bounded_code",
        "digests_input": {
            "policy_digest": "sha256:" + "1" * 64,
            "spec_digest": "sha256:" + "2" * 64,
            "build_config_digest": "sha256:" + "3" * 64,
            "impl_digest": "sha256:" + "4" * 64,
        },
        "git": {"head": "a" * 40, "tree_fingerprint": "sha256:" + "5" * 64},
        "harness_result": "successful",
        "checks_summary": {"total": 1, "succeeded": 1, "failed": 0, "unreachable": 0, "undetermined": 0},
    }
    proof_receipt.validate(base)
    for mutate in (
        lambda d: d.pop("harness_result"),
        lambda d: d["checks_summary"].update(total=0, succeeded=0),
        lambda d: d["checks_summary"].update(failed=1),
    ):
        doc = json.loads(json.dumps(base))
        mutate(doc)
        with pytest.raises(proof_receipt.ProofReceiptError):
            proof_receipt.validate(doc)


def test_load_receipt_rejects_directory_run_id_mismatch(tmp_path):
    directory = proof_receipt.run_dir(tmp_path, "run-a")
    directory.mkdir(parents=True)
    payload = {
        "schema": "brigade.proof_receipt.v1",
        "schema_version": 1,
        "run_id": "run-b",
        "target_id": "t1",
        "status": "SPEC_CHALLENGE",
        "started_at": "2026-12-19T00:00:00Z",
        "completed_at": "2026-12-19T00:01:00Z",
        "trust_boundary": "bounded_code",
        "digests_input": {
            "policy_digest": "sha256:" + "1" * 64,
            "spec_digest": "sha256:" + "2" * 64,
            "build_config_digest": "sha256:" + "3" * 64,
            "impl_digest": "sha256:" + "4" * 64,
        },
        "git": {"head": "a" * 40, "tree_fingerprint": "sha256:" + "5" * 64},
    }
    (directory / "receipt.json").write_text(json.dumps(payload))
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.load_receipt(tmp_path, "run-a")


def test_build_config_coverage_and_kani_metadata_flags(tmp_path):
    root = _write_repo(tmp_path)
    policy = proof_policy.load_policy(root)
    (root / ".cargo").mkdir()
    (root / ".cargo/config.toml").write_text("[build]\nrustflags = []\n", encoding="utf-8")
    (root / "Cargo.toml").write_text(
        "[package]\nname = 'ledger'\n[package.metadata.kani.flags]\noutput-format = 'terse'\n", encoding="utf-8"
    )
    violations = proof_policy.build_config_coverage_violations(root, policy)
    assert any("build_config_uncovered: .cargo/config.toml" in v for v in violations)
    assert any("kani_metadata_flags_present: Cargo.toml" in v for v in violations)


def test_symlinked_directory_rejected(tmp_path):
    root = _write_repo(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "evil.rs").write_text("kani::assume(false);\n", encoding="utf-8")
    os.symlink(outside, root / "src" / "linked")
    with pytest.raises(proof_policy.ProofPolicyError):
        proof_policy.collect_glob_files(("src/**/*.rs",), root)


def test_impl_audit_evasions_detected(tmp_path):
    root = _write_repo(tmp_path)
    policy = proof_policy.load_policy(root)
    cases = [
        "#![cfg(kani)]\nfn x() {}\n",
        "#[cfg_attr(all(kani), inline)] fn x() {}\n",
        "fn x() { if cfg![kani] { return; } }\n",
        "fn x() { kani :: assume(false); }\n",
        "use kani::assume;\nfn x() { assume(false); }\n",
        '#[path = "../outside.rs"] mod outside;\n',
    ]
    for text in cases:
        (root / "src" / "mod.rs").write_text(text, encoding="utf-8")
        findings = kani.audit_impl_sources(root, policy)
        assert findings, f"expected finding for {text!r}"


def test_harness_region_prefers_proof_attribute_over_decoy(tmp_path):
    root = _write_repo(tmp_path)
    text = """mod decoy {
    fn balance() { kani::assume(false); }
}
mod real {
    #[kani::proof]
    #[kani::unwind(6)]
    fn balance() { let x = kani::any(); }
}
"""
    (root / "proofs/balance.rs").write_text(text, encoding="utf-8")
    policy = proof_policy.load_policy(root)
    findings = kani.audit_harness_for_kani_attrs(
        root / "proofs/balance.rs",
        rel_path="proofs/balance.rs",
        policy=policy,
        target_spec=policy.required_targets[0],
    )
    assert findings.observed_bounds
    assert findings.disallowed_bounds == []
    # decoy assume must not be attributed to the selected harness region
    assert findings.disallowed_assumptions == []
