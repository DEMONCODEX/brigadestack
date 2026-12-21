"""Tests for brigade proof CLI and SPEC_CHALLENGE flow."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from brigade import cli, localio
from brigade.proof import challenge as proof_challenge
from brigade.proof import policy as proof_policy
from brigade.proof import receipt as proof_receipt
from brigade.proof.adapters import kani


def _policy_payload() -> dict[str, Any]:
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
            "forbidden_flags": ["--no-unwinding-checks", "--cbmc-args"],
            "allowed_unstable_flags": [],
        },
        "trust_boundary": "bounded_code",
        "trust_boundary_note": "Bounded Kani checks on real Rust code.",
        "spec_globs": ["proofs/**/*.rs"],
        "build_config_globs": ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml"],
        "impl_globs": ["src/**/*.rs"],
        "required_targets": [
            {
                "id": "t1",
                "harness": "ledger::proofs::balance",
                "package": "ledger",
                "spec_file": "proofs/balance.rs",
                "unwind_bound": {"mode": "explicit", "min": 4, "max": 8},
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
            "per_target_timeout_seconds": 30,
            "max_agent_attempts": 8,
            "max_agent_steps": 40,
            "max_wall_clock_seconds": 1800,
        },
    }


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=root, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _repo(tmp_path: Path) -> Path:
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


def _fake_check(status: str = "PROVED", harness_result: str = "successful") -> Any:
    def fake(
        target_root: Path,
        policy: Any,
        target_spec: Any,
        *,
        timeout_seconds: int | None = None,
        clean: bool = False,
        runner: Any | None = None,
        log_dir: Path | None = None,
    ) -> kani.CheckTargetResult:
        stdout = "Checking harness ...\nSUMMARY:\n ** 0 of 12 failed\nVERIFICATION:- SUCCESSFUL\n"
        if log_dir is not None:
            log_dir.mkdir(parents=True, exist_ok=True)
            (log_dir / "01-cargo-kani.stdout.log").write_text(stdout, encoding="utf-8")
            (log_dir / "01-cargo-kani.stderr.log").write_text("", encoding="utf-8")
        return kani.CheckTargetResult(
            status=status,
            harness_result=harness_result,
            checks_summary=kani.ChecksSummary(total=12, succeeded=12),
            log_contents={
                "01-cargo-kani.stdout.log": stdout,
                "01-cargo-kani.stderr.log": "",
            },
            observed_bounds=[{"source": "attribute", "value": 6, "allowed": True, "location": "proofs/balance.rs:2"}],
            observed_assumptions=[],
            observed_stubs=[],
            observed_axioms=[],
            trust_boundary=policy.trust_boundary,
            duration_seconds=1.2,
            cache_mode="incremental",
            checker_info={"name": "kani", "pinned_version": "0.61.0", "flags": ["--exact"]},
            commands=[{"argv": ["cargo", "kani", "--exact"], "exit_code": 0, "duration_seconds": 1.2}],
        )

    return fake


def test_proof_check_and_gate_pass_with_bounded_banner(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    monkeypatch.setattr(kani, "check_target", _fake_check())
    code = cli.main(["proof", "check", "t1", "--target", str(root)])
    out = capsys.readouterr().out
    assert code == 0
    assert out.index("TRUST BOUNDARY: bounded_code") < out.index("STATUS: PROVED")
    assert out.index("ASSUMPTIONS:") < out.index("STATUS: PROVED")
    receipts = proof_receipt.list_run_ids(root)
    assert receipts
    assert cli.main(["proof", "gate", "--target", str(root)]) == 0
    gate_out = capsys.readouterr().out
    assert "TRUST BOUNDARY: bounded_code" in gate_out
    assert "STATUS: PROVED" in gate_out
    assert localio.canonical_json_digest(proof_receipt.load_receipt(root, receipts[0]), exclude_keys={"digests"})


def test_proof_receipt_verify_integration(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    monkeypatch.setattr(kani, "check_target", _fake_check())
    assert cli.main(["proof", "check", "t1", "--target", str(root)]) == 0
    capsys.readouterr()
    assert cli.main(["receipts", "verify", "--target", str(root)]) == 0


def test_proof_check_failure_exit_code_and_json(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    monkeypatch.setattr(kani, "check_target", _fake_check(status="UNPROVED", harness_result="failed"))
    code = cli.main(["proof", "check", "t1", "--target", str(root), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    assert payload["results"][0]["status"] == "UNPROVED"


def test_proof_check_missing_policy(tmp_path, capsys):
    root = tmp_path / "empty"
    root.mkdir()
    assert cli.main(["proof", "check", "--target", str(root)]) == 2
    assert "policy file not found" in capsys.readouterr().err


def test_proof_gate_fails_on_impl_edit_and_locked_edit(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    monkeypatch.setattr(kani, "check_target", _fake_check())
    assert cli.main(["proof", "check", "t1", "--target", str(root)]) == 0
    capsys.readouterr()
    (root / "src/mod.rs").write_text("pub fn add(a: u32, b: u32) -> u32 { a.wrapping_add(b) }\n", encoding="utf-8")
    code = cli.main(["proof", "gate", "--target", str(root)])
    out = capsys.readouterr().out
    assert code == 1
    assert "not_proved" not in out  # status is still PROVED; freshness catches stale impl digest
    assert "stale_receipt" in out or "dirty_worktree" in out
    # Reset impl and edit locked harness instead.
    (root / "src/mod.rs").write_text("pub fn add(a: u32, b: u32) -> u32 { a + b }\n", encoding="utf-8")
    (root / "proofs/balance.rs").write_text("#[kani::proof]\nfn balance() {}\n", encoding="utf-8")
    code2 = cli.main(["proof", "gate", "--target", str(root)])
    out2 = capsys.readouterr().out
    assert code2 == 1
    assert "spec_lock_violation" in out2


def test_proof_challenge_receipt_and_gate_block(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    harness_before = (root / "proofs/balance.rs").read_text(encoding="utf-8")
    code = cli.main(
        [
            "proof",
            "challenge",
            "t1",
            "--summary",
            "Harness rejects a valid zero transfer",
            "--witness-cmd",
            "python3 -c 'print(42)'",
            "--target",
            str(root),
        ]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "TRUST BOUNDARY: bounded_code" in out
    assert "STATUS: SPEC_CHALLENGE" in out
    assert (root / "proofs/balance.rs").read_text(encoding="utf-8") == harness_before
    runs = proof_receipt.list_run_ids(root)
    assert runs
    doc = proof_receipt.load_receipt(root, runs[-1])
    assert doc["status"] == "SPEC_CHALLENGE"
    assert doc["challenge"]["witness_exit_code"] == 0
    assert cli.main(["receipts", "verify", "--target", str(root)]) == 0
    capsys.readouterr()
    handoffs = sorted((root / ".codex" / "memory-handoffs").glob("*.md"))
    assert handoffs
    handoff_text = handoffs[-1].read_text(encoding="utf-8")
    assert proof_challenge.validate_proof_handoff_text(handoff_text) == []
    gate_code = cli.main(["proof", "gate", "--target", str(root)])
    gate_out = capsys.readouterr().out
    assert gate_code == 1
    assert "spec_challenge" in gate_out
    assert "re-pin" in gate_out


def test_proof_show_and_runs(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    monkeypatch.setattr(kani, "check_target", _fake_check())
    assert cli.main(["proof", "check", "t1", "--target", str(root)]) == 0
    capsys.readouterr()
    assert cli.main(["proof", "show", "latest", "--target", str(root)]) == 0
    assert "STATUS: PROVED" in capsys.readouterr().out
    assert cli.main(["proof", "runs", "--target", str(root), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["runs"][0]["target_id"] == "t1"


def test_proof_gate_markdown_and_verify_fresh(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    monkeypatch.setattr(kani, "check_target", _fake_check())
    code = cli.main(["proof", "gate", "--target", str(root), "--verify-fresh", "--format", "markdown"])
    out = capsys.readouterr().out
    assert code == 0
    assert out.index("Trust Boundary") < out.index("t1")
    assert "`bounded_code`" in out


def test_gate_markdown_formats_trust_boundary_note_bounds_stubs_and_failures(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    failed_code = cli.main(["proof", "gate", "--target", str(root), "--format", "markdown"])
    failed_out = capsys.readouterr().out
    assert failed_code == 1
    assert "### Failures" in failed_out
    assert "missing_receipt: t1" in failed_out
    assert "{'" not in failed_out
    assert failed_out.index("**Trust Boundary:**") < failed_out.index("| Target |")
    assert failed_out.index("**Trust Boundary Note:**") < failed_out.index("| Target |")
    assert "| Cache Mode |" in failed_out
    assert "axioms: none" in failed_out

    monkeypatch.setattr(kani, "check_target", _fake_check())
    assert cli.main(["proof", "check", "t1", "--target", str(root)]) == 0
    capsys.readouterr()
    code = cli.main(["proof", "gate", "--target", str(root), "--format", "markdown"])
    out = capsys.readouterr().out
    assert code == 0
    assert "**Trust Boundary Note:** Bounded Kani checks on real Rust code." in out
    assert "`kani`" in out
    assert "pinned `0.61.0`" in out
    assert "Rust `1.86.0`" in out
    assert "solver `cadical`" in out
    assert "incremental" in out
    assert "unwind 6 [attribute] at proofs/balance.rs:2" in out
    assert "{'" not in out


def test_gate_summary_out_writes_markdown_on_failure(tmp_path, capsys):
    root = _repo(tmp_path)
    summary_path = tmp_path / "summary" / "proof.md"
    code = cli.main(
        ["proof", "gate", "--target", str(root), "--format", "markdown", "--summary-out", str(summary_path)]
    )
    assert code == 1
    assert "missing_receipt: t1" in capsys.readouterr().out
    text = summary_path.read_text(encoding="utf-8")
    assert text.startswith("## Proof Gate\n")
    assert "**Trust Boundary:** `bounded_code`" in text
    assert "### Failures" in text
    assert "missing_receipt: t1" in text


def test_proof_ci_init_and_template_audit(tmp_path, capsys):
    target = tmp_path / "repo"
    target.mkdir()
    assert cli.main(["proof", "ci-init", "--target", str(target)]) == 0
    workflow = target / ".github" / "workflows" / "proof-gate.yml"
    text = workflow.read_text(encoding="utf-8")
    assert "fetch-depth: 0" in text
    assert "permissions:\n  contents: read\n" in text
    assert "pull_request_target" not in text
    assert "target/" not in text
    # Refuses overwrite without --force, preserves local edits.
    workflow.write_text("local edit\n", encoding="utf-8")
    assert cli.main(["proof", "ci-init", "--target", str(target)]) == 1
    assert "already exists" in capsys.readouterr().err
    assert workflow.read_text(encoding="utf-8") == "local edit\n"
    assert cli.main(["proof", "ci-init", "--target", str(target), "--force"]) == 0
    assert workflow.read_text(encoding="utf-8") == text
    # Reject a destination that escapes the target.
    assert cli.main(["proof", "ci-init", "--target", str(target), "--out", "../escape.yml"]) == 2


def test_proof_handoff_validator():
    payload = {
        "target_id": "t1",
        "repro_cmd": "brigade proof check t1 --target .",
        "failed_checks_or_goals": "assertion failed",
        "observed_bounds_and_assumptions": "unwind 6",
        "tried_fixes_and_failures": "tried x",
        "next_hypothesis": "try y",
    }
    assert proof_challenge.validate_proof_handoff(payload) == []
    del payload["next_hypothesis"]
    assert proof_challenge.validate_proof_handoff(payload) == ["missing proof handoff field: next_hypothesis"]
    text = "target_id: t1\nfailed_checks_or_goals: x\n"
    assert any("repro_cmd" in err for err in proof_challenge.validate_proof_handoff_text(text))


def _fake_finding_check(status="UNPROVED", harness_result="failed"):
    def fake(target_root, policy, target_spec, *, timeout_seconds=None, clean=False, runner=None, log_dir=None):
        stdout = "Check 1: x.assertion.1\n - Status: FAILED\n - Description: assertion failed\nSUMMARY:\n ** 1 of 1 failed\nVERIFICATION:- FAILED\n"
        if log_dir is not None:
            log_dir.mkdir(parents=True, exist_ok=True)
            (log_dir / "01-cargo-kani.stdout.log").write_text(stdout, encoding="utf-8")
            (log_dir / "01-cargo-kani.stderr.log").write_text("", encoding="utf-8")
        return kani.CheckTargetResult(
            status=status,
            harness_result=harness_result,
            checks_summary=kani.ChecksSummary(total=1, failed=1),
            failed_checks=[
                {
                    "id": "x.assertion.1",
                    "status": "failed",
                    "file": "src/mod.rs",
                    "line": 1,
                    "description": "assertion failed",
                }
            ],
            counterexamples=["trace"],
            trust_boundary=policy.trust_boundary,
            checker_info={"name": "kani", "flags": ["--exact"]},
            policy_violations=["impl_backdoor_finding: cfg_kani_in_impl: src/mod.rs:1"]
            if status == "POLICY_VIOLATION"
            else [],
            log_contents={"01-cargo-kani.stdout.log": stdout, "01-cargo-kani.stderr.log": ""},
        )

    return fake


def test_proof_check_writes_failed_and_policy_receipts(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    monkeypatch.setattr(kani, "check_target", _fake_finding_check())
    assert cli.main(["proof", "check", "t1", "--target", str(root)]) == 1
    capsys.readouterr()
    doc = proof_receipt.load_receipt(root, proof_receipt.list_run_ids(root)[-1])
    assert doc["status"] == "UNPROVED"
    assert doc["failed_checks"]
    assert cli.main(["proof", "gate", "--target", str(root)]) == 1
    capsys.readouterr()
    # New policy violation receipt also writes and verifies.
    monkeypatch.setattr(
        kani, "check_target", _fake_finding_check(status="POLICY_VIOLATION", harness_result="successful")
    )
    assert cli.main(["proof", "check", "t1", "--target", str(root)]) == 1
    capsys.readouterr()
    runs = proof_receipt.list_run_ids(root)
    latest = max(runs, key=lambda rid: proof_receipt.load_receipt(root, rid).get("started_at") or "")
    assert proof_receipt.load_receipt(root, latest)["status"] == "POLICY_VIOLATION"


def test_proof_challenge_json_is_clean(tmp_path, capsys):
    root = _repo(tmp_path)
    assert (
        cli.main(
            [
                "proof",
                "challenge",
                "t1",
                "--summary",
                "bad harness",
                "--witness-cmd",
                "python3 -c 'print(1)'",
                "--target",
                str(root),
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "SPEC_CHALLENGE"
    assert payload["receipt"].endswith("receipt.json")


def test_handoff_lint_rejects_incomplete_proof_stall(tmp_path):
    from brigade import handoff_cmd

    root = _repo(tmp_path)
    content = "\n".join(
        [
            "- target_id: t1",
            "- repro_cmd: brigade proof check t1 --target .",
            "- failed_checks_or_goals: assertion failed",
            "- observed_bounds_and_assumptions: unwind 6",
            "- tried_fixes_and_failures: tried x",
            "- next_hypothesis: try y",
        ]
    )
    assert (
        handoff_cmd.draft(
            target=root,
            title="Proof stall t1",
            summary="UNPROVED proof stall",
            content=content,
            action="no-card",
            draft_id="proof-stall-ok",
            json_output=True,
        )
        == 0
    )
    drafts = sorted((root / ".codex" / "memory-handoffs").glob("*proof-stall-ok*.md"))
    assert drafts
    path = drafts[0]
    assert cli.main(["handoff", "lint", str(path), "--target", str(root)]) == 0
    bad = path.read_text(encoding="utf-8").replace("- next_hypothesis: try y", "- next_hypothesis:")
    path.write_text(bad, encoding="utf-8")
    assert cli.main(["handoff", "lint", str(path), "--target", str(root)]) == 1


def _bootstrap_cli_repo(tmp_path: Path) -> Path:
    root = tmp_path / "boot_cli"
    root.mkdir()
    (root / "src").mkdir()
    (root / "Cargo.toml").write_text('[package]\nname = "demo"\n', encoding="utf-8")
    (root / "src/lib.rs").write_text("pub fn f(x: u32) -> u32 { x }\n", encoding="utf-8")
    (root / ".gitignore").write_text(".brigade/proof/\n", encoding="utf-8")
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.email", "tester@example.invalid")
    _git(root, "config", "user.name", "Tester")
    _git(root, "add", "-A")
    _git(root, "commit", "-m", "base without policy")
    _git(root, "checkout", "-b", "feat")
    (root / "proofs").mkdir()
    (root / "proofs/balance.rs").write_text("#[kani::proof]\n#[kani::unwind(6)]\nfn h() {}\n", encoding="utf-8")
    (root / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.86.0"\n', encoding="utf-8")
    (root / ".brigade").mkdir()
    (root / ".brigade/proof-policy.json").write_text(json.dumps(_policy_payload(), indent=2) + "\n", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-m", "bootstrap proof policy")
    return root


def test_cli_gate_bootstrap_success_and_failure_modes(tmp_path, monkeypatch, capsys):
    root = _bootstrap_cli_repo(tmp_path)
    monkeypatch.setattr(kani, "check_target", _fake_check())

    # 1. Check with --allow-bootstrap produces a PROVED receipt marked bootstrap=True
    code = cli.main(["proof", "check", "--target", str(root), "--policy-base", "main", "--allow-bootstrap", "--json"])
    assert code == 0
    check_out = json.loads(capsys.readouterr().out)
    assert check_out["results"][0]["status"] == "PROVED"
    assert check_out["results"][0]["bootstrap"] is True
    assert check_out["results"][0]["lock_mode"] == "bootstrap"
    doc = proof_receipt.load_receipt(root, check_out["results"][0]["run_id"])
    assert doc["bootstrap"] is True
    assert doc["lock_mode"] == "bootstrap"
    assert doc["changed_locked_files"]
    assert "--allow-bootstrap" in doc["repro_cmd"]
    assert "--policy-base" in doc["repro_cmd"]

    # 2. Gate with --allow-bootstrap passes in JSON, text, and markdown
    code = cli.main(["proof", "gate", "--target", str(root), "--policy-base", "main", "--allow-bootstrap", "--json"])
    assert code == 0
    gate_json = json.loads(capsys.readouterr().out)
    assert gate_json["status"] == "PASS"
    assert gate_json["bootstrap"] is True
    assert gate_json["lock_mode"] == "bootstrap"
    assert gate_json["changed_locked_files"]

    code = cli.main(["proof", "gate", "--target", str(root), "--policy-base", "main", "--allow-bootstrap"])
    assert code == 0
    gate_text = capsys.readouterr().out
    assert "LOCK MODE: bootstrap" in gate_text
    assert "GATE: PASS" in gate_text

    code = cli.main(
        ["proof", "gate", "--target", str(root), "--policy-base", "main", "--allow-bootstrap", "--format", "markdown"]
    )
    assert code == 0
    gate_md = capsys.readouterr().out
    assert "**Lock Mode:** `bootstrap`" in gate_md
    assert "### Changed Locked Files" in gate_md

    # 3. Combining --allow-bootstrap with --allow-dirty or --allow-repin fails with exit 2
    assert (
        cli.main(
            ["proof", "gate", "--target", str(root), "--policy-base", "main", "--allow-bootstrap", "--allow-dirty"]
        )
        == 2
    )
    capsys.readouterr()
    assert (
        cli.main(
            ["proof", "gate", "--target", str(root), "--policy-base", "main", "--allow-bootstrap", "--allow-repin"]
        )
        == 2
    )
    capsys.readouterr()

    # 4. Dirty worktree fails bootstrap
    (root / "src/lib.rs").write_text("pub fn f(x: u32) -> u32 { x + 1 }\n", encoding="utf-8")
    code = cli.main(["proof", "gate", "--target", str(root), "--policy-base", "main", "--allow-bootstrap", "--json"])
    assert code == 1
    assert any("dirty_worktree" in f for f in json.loads(capsys.readouterr().out)["failures"])
    (root / "src/lib.rs").write_text("pub fn f(x: u32) -> u32 { x }\n", encoding="utf-8")

    # 5. Malformed policy fails closed
    policy_file = root / ".brigade/proof-policy.json"
    saved = policy_file.read_text(encoding="utf-8")
    policy_file.write_text("{not valid json", encoding="utf-8")
    assert cli.main(["proof", "gate", "--target", str(root), "--policy-base", "main", "--allow-bootstrap"]) == 2
    capsys.readouterr()

    # 6. Symlinked policy fails closed
    outside = tmp_path / "external-policy.json"
    outside.write_text(saved, encoding="utf-8")
    policy_file.unlink()
    policy_file.symlink_to(outside)
    assert cli.main(["proof", "gate", "--target", str(root), "--policy-base", "main", "--allow-bootstrap"]) == 2
    capsys.readouterr()
    policy_file.unlink()
    policy_file.write_text(saved, encoding="utf-8")

    # 7. Untracked policy fails closed
    _git(root, "rm", "--cached", ".brigade/proof-policy.json")
    code = cli.main(["proof", "gate", "--target", str(root), "--policy-base", "main", "--allow-bootstrap", "--json"])
    assert code == 1
    untracked_failures = json.loads(capsys.readouterr().out)["failures"]
    assert any("untracked" in f or "not tracked" in f for f in untracked_failures)


def test_cli_gate_repin_flow_and_fail_closed_on_tampered_receipt(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    monkeypatch.setattr(kani, "check_target", _fake_check())

    # Edit locked harness on feature branch
    (root / "proofs/balance.rs").write_text(
        "#[kani::proof]\n#[kani::unwind(6)]\nfn h() { /* repinned */ }\n", encoding="utf-8"
    )
    _git(root, "add", "proofs/balance.rs")
    _git(root, "commit", "-m", "repin harness")

    # Existing-policy branch CANNOT use --allow-bootstrap
    code = cli.main(["proof", "gate", "--target", str(root), "--policy-base", "main", "--allow-bootstrap", "--json"])
    assert code == 1
    boot_report = json.loads(capsys.readouterr().out)
    assert boot_report["bootstrap"] is False
    assert any("bootstrap_not_allowed" in f for f in boot_report["failures"])

    # Intentional --allow-repin fails closed when receipts are missing
    code = cli.main(["proof", "gate", "--target", str(root), "--policy-base", "main", "--allow-repin", "--json"])
    assert code == 1
    missing_report = json.loads(capsys.readouterr().out)
    assert any("missing_receipt" in f for f in missing_report["failures"])

    # Run fresh check under --allow-repin -> gate --allow-repin passes and surfaces changed locked files
    code = cli.main(["proof", "check", "--target", str(root), "--policy-base", "main", "--allow-repin", "--json"])
    assert code == 0
    check_data = json.loads(capsys.readouterr().out)
    run_id = check_data["results"][0]["run_id"]
    assert check_data["results"][0]["repin"] is True
    repin_doc = proof_receipt.load_receipt(root, run_id)
    assert "--allow-repin" in repin_doc["repro_cmd"]
    assert "--policy-base" in repin_doc["repro_cmd"]

    code = cli.main(["proof", "gate", "--target", str(root), "--policy-base", "main", "--allow-repin", "--json"])
    assert code == 0
    repin_json = json.loads(capsys.readouterr().out)
    assert repin_json["status"] == "PASS"
    assert repin_json["repin"] is True
    assert repin_json["lock_mode"] == "repin"
    assert {"kind": "spec", "path": "proofs/balance.rs", "change": "modified"} in repin_json["changed_locked_files"]

    # Tampered receipt STILL fails closed under --allow-repin
    receipt_file = proof_receipt.receipt_path(root, run_id)
    tampered = json.loads(receipt_file.read_text(encoding="utf-8"))
    tampered["trust_boundary_note"] = "tampered"
    receipt_file.write_text(json.dumps(tampered, indent=2) + "\n", encoding="utf-8")
    code = cli.main(["proof", "gate", "--target", str(root), "--policy-base", "main", "--allow-repin", "--json"])
    assert code == 1
    tampered_report = json.loads(capsys.readouterr().out)
    assert any("receipt_invalid" in f for f in tampered_report["failures"])


def test_root_repo_proof_policy_contract():
    repo_root = Path(__file__).resolve().parents[1]
    policy = proof_policy.load_policy(repo_root)
    assert policy.checker.name == "kani"
    assert policy.impl_globs == ("engines/memory/src/**/*.rs",)
    assert policy.assumptions.allow_unsafe_in_impl is False
    assert len(policy.assumptions.audit_allowances) == 1
    allowance = policy.assumptions.audit_allowances[0]
    assert allowance.rule == "unsafe_in_impl"
    assert set(allowance.paths) == {"engines/memory/src/fsio.rs", "engines/memory/src/search_log.rs"}
    target_ids = {t.id for t in policy.required_targets}
    assert {
        "recall_limit_bounds",
        "recall_limit_monotonic",
        "recall_limit_fixed_points",
        "pytime_civil_days_roundtrip",
        "pytime_days_civil_roundtrip",
        "pytime_civil_days_next_day_step",
    } <= target_ids
