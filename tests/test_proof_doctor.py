"""Tests for the proof-engineering doctor and opt-in closeout integration."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from brigade import cli, work_cmd
from brigade.proof import doctor as proof_doctor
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


def _write_policy(root: Path) -> None:
    path = root / ".brigade" / "proof-policy.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_policy_payload(), indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _seed_files(root: Path) -> None:
    (root / "proofs").mkdir(parents=True, exist_ok=True)
    (root / "src").mkdir(exist_ok=True)
    (root / "proofs/balance.rs").write_text(
        "#[kani::proof]\n#[kani::unwind(6)]\nfn balance() { assert!(1 + 1 == 2); }\n", encoding="utf-8"
    )
    (root / "src/mod.rs").write_text("pub fn add(a: u32, b: u32) -> u32 { a + b }\n", encoding="utf-8")
    (root / "Cargo.toml").write_text("[package]\nname = 'ledger'\n", encoding="utf-8")
    (root / "Cargo.lock").write_text("# lock\n", encoding="utf-8")
    (root / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.86.0"\n', encoding="utf-8")


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    _seed_files(root)
    (root / ".gitignore").write_text(".brigade/proof/\n", encoding="utf-8")
    _write_policy(root)
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "dev@example.invalid")
    _git(root, "config", "user.name", "Dev")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "init")
    _git(root, "branch", "-M", "main")
    _git(root, "checkout", "-q", "-b", "feature")
    return root


def _write_receipt(
    root: Path,
    *,
    status: str = "PROVED",
    target_id: str = "t1",
    run_id: str = "20261219-120000-proof-kani-aaaaaa",
    started_at: str = "2026-12-19T12:00:00Z",
    harness_result: str = "successful",
) -> Path:
    policy = proof_policy.load_policy(root)
    digests = proof_policy.policy_digests(root, policy)
    git = proof_policy.git_identity(root)
    fields: dict[str, Any] = {
        "harness": "ledger::proofs::balance",
        "package": "ledger",
        "harness_result": harness_result,
        "started_at": started_at,
        "completed_at": started_at,
        "checks_summary": {"total": 1, "succeeded": 1, "failed": 0, "unreachable": 0, "undetermined": 0},
        "observed_bounds": [],
        "observed_stubs": [],
        "observed_assumptions": [],
        "observed_axioms": [],
    }
    doc = proof_receipt.build_receipt(
        fields,
        run_id=run_id,
        target_id=target_id,
        status=status,
        digests_input=digests,
        git=git,
        environ={},
    )
    directory = proof_receipt.run_dir(root, run_id)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "01-cargo-kani.stdout.log").write_text("VERIFICATION:- SUCCESSFUL\n", encoding="utf-8")
    (directory / "01-cargo-kani.stderr.log").write_text("", encoding="utf-8")
    return proof_receipt.write_receipt(root, doc)


def _run(capsys, args: list[str]) -> tuple[int, str, str]:
    code = cli.main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _doctor_json(capsys, root: Path, *extra: str) -> tuple[int, dict[str, Any]]:
    code, out, _err = _run(capsys, ["proof", "doctor", "--target", str(root), "--offline", "--json", *extra])
    return code, json.loads(out)


def _by_name(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {item["name"]: item for item in payload["checks"]}


def _ready_work_session(target: Path) -> None:
    task = {
        "id": "task-one",
        "text": "Ship feature",
        "source": "manual",
        "type": "feature",
        "priority": "normal",
        "acceptance": ["Tests pass."],
    }
    assert work_cmd.start(target=target, title="Ship feature", force=False, task_snapshot=task) == 0
    assert work_cmd.verify_run(target=target, commands=[[sys.executable, "-c", "print('ok')"]]) == 0
    assert work_cmd.end(target=target, note="done", handoff=False) == 0


def test_brigade_doctor_and_work_closeout_zero_noise_without_policy(tmp_path, capsys):
    root = tmp_path / "plain"
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "dev@example.invalid")
    _git(root, "config", "user.name", "Dev")
    _git(root, "commit", "-q", "--allow-empty", "-m", "init")

    _code, out, _err = _run(capsys, ["doctor", "--target", str(root), "--json"])
    payload = json.loads(out)
    assert not [check for check in payload["checks"] if check["name"].startswith("proof:")]

    assert work_cmd.doctor(target=root) in (0, 1)
    assert "proof:" not in capsys.readouterr().out

    _ready_work_session(root)
    capsys.readouterr()
    assert work_cmd.closeout(target=root, session_id="latest", json_output=True) == 0
    payload = json.loads(capsys.readouterr().out)
    assert "proof" not in payload
    assert "proof" not in json.loads(Path(payload["path"]).read_text())
    assert "proof:" not in Path(payload["path"]).with_name("closeout.md").read_text()


def test_proof_doctor_missing_policy_fails(tmp_path, capsys):
    root = tmp_path / "empty"
    root.mkdir()
    code, out, _err = _run(capsys, ["proof", "doctor", "--target", str(root)])
    assert code == 1
    assert "[FAIL] proof: policy" in out

    code, payload = _doctor_json(capsys, root)
    assert code == 1
    assert payload["policy_present"] is False
    assert payload["ready"] is False
    assert payload["summary"]["failed"] == 1
    assert _by_name(payload)["proof: policy"]["status"] == "FAIL"

    assert cli.main(["proof", "doctor", "--target", str(root / "missing")]) == 2


def test_proof_doctor_malformed_or_symlinked_policy_fails_closed(tmp_path, capsys):
    root = _repo(tmp_path)
    policy_path = root / ".brigade" / "proof-policy.json"
    policy_path.write_text("{", encoding="utf-8")

    code, out, _err = _run(capsys, ["proof", "doctor", "--target", str(root), "--offline"])
    assert code == 1
    assert "[FAIL] proof: policy" in out
    _code, doctor_out, _err = _run(capsys, ["doctor", "--target", str(root), "--json"])
    doctor_payload = json.loads(doctor_out)
    assert any(check["name"] == "proof: policy" and check["status"] == "FAIL" for check in doctor_payload["checks"])

    outside = tmp_path / "outside-policy.json"
    outside.write_text(json.dumps(_policy_payload()), encoding="utf-8")
    policy_path.unlink()
    policy_path.symlink_to(outside)

    code, out, _err = _run(capsys, ["proof", "doctor", "--target", str(root), "--offline"])
    assert code == 1
    assert "[FAIL] proof: policy" in out
    assert "symlink" in out
    _code, doctor_out, _err = _run(capsys, ["doctor", "--target", str(root), "--json"])
    doctor_payload = json.loads(doctor_out)
    assert any(check["name"] == "proof: policy" and check["status"] == "FAIL" for check in doctor_payload["checks"])


def test_proof_doctor_checks_locks_gitignore_toolchain_and_receipts(tmp_path, capsys):
    root = _repo(tmp_path)
    _write_receipt(root)

    code, payload = _doctor_json(capsys, root)
    assert code == 0
    assert payload["policy_present"] is True
    assert payload["ready"] is True
    assert payload["summary"] == {"total": 6, "ok": 6, "warn": 0, "manual": 0, "failed": 0}
    names = _by_name(payload)
    assert names["proof: policy"]["status"] == "OK"
    assert names["proof: policy tracked"]["status"] == "OK"
    assert names["proof: gitignore"]["status"] == "OK"
    assert names["proof: lock"]["status"] == "OK"
    assert names["proof: toolchain"]["status"] == "OK"
    assert names["proof: receipts"]["status"] == "OK"

    # A stale PROVED receipt is a warning, not a failure.
    (root / "src/mod.rs").write_text("pub fn add(a: u32, b: u32) -> u32 { a.wrapping_add(b) }\n", encoding="utf-8")
    code, payload = _doctor_json(capsys, root)
    assert code == 0
    assert _by_name(payload)["proof: receipts"]["status"] == "WARN"
    assert "stale" in _by_name(payload)["proof: receipts"]["detail"]
    (root / "src/mod.rs").write_text("pub fn add(a: u32, b: u32) -> u32 { a + b }\n", encoding="utf-8")

    # A SPEC_CHALLENGE receipt needs a human.
    _write_receipt(
        root,
        status="SPEC_CHALLENGE",
        run_id="20261219-130000-proof-kani-bbbbbb",
        started_at="2026-12-19T13:00:00Z",
    )
    code, payload = _doctor_json(capsys, root)
    assert code == 0
    assert _by_name(payload)["proof: receipts"]["status"] == "MANUAL"

    # A toolchain channel mismatch is a failure.
    (root / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.99.0"\n', encoding="utf-8")
    code, payload = _doctor_json(capsys, root)
    assert code == 1
    assert _by_name(payload)["proof: toolchain"]["status"] == "FAIL"
    (root / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.86.0"\n', encoding="utf-8")

    # A missing .brigade/proof ignore rule is a warning.
    (root / ".gitignore").write_text("", encoding="utf-8")
    code, payload = _doctor_json(capsys, root)
    assert code == 0
    assert _by_name(payload)["proof: gitignore"]["status"] == "WARN"
    (root / ".gitignore").write_text(".brigade/proof/\n", encoding="utf-8")

    # A corrupt newest receipt fails closed.
    corrupt_dir = proof_receipt.run_dir(root, "20261219-140000-proof-kani-cccccc")
    corrupt_dir.mkdir(parents=True)
    (corrupt_dir / "receipt.json").write_text("{not json", encoding="utf-8")
    code, payload = _doctor_json(capsys, root)
    assert code == 1
    assert _by_name(payload)["proof: receipts"]["status"] == "FAIL"


def test_proof_doctor_toolchain_probe_mismatch_and_missing_binary(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path)
    _write_receipt(root)
    monkeypatch.setattr(
        kani,
        "probe_kani_version",
        lambda target_root: kani.KaniVersionInfo(observed="cargo-kani 9.9.9", version="9.9.9"),
    )
    monkeypatch.setattr(
        kani,
        "probe_rustc_version",
        lambda target_root: kani.RustcVersionInfo(observed="rustc 1.86.0", version="1.86.0"),
    )
    code, out, _err = _run(capsys, ["proof", "doctor", "--target", str(root), "--json"])
    payload = json.loads(out)
    assert code == 1
    assert _by_name(payload)["proof: toolchain"]["status"] == "FAIL"
    assert "!= pinned" in _by_name(payload)["proof: toolchain"]["detail"]

    def unavailable(target_root: Path) -> Any:
        raise kani.KaniUnavailableError("cargo kani unavailable: not installed")

    monkeypatch.setattr(kani, "probe_kani_version", unavailable)
    monkeypatch.setattr(kani, "probe_rustc_version", unavailable)
    checks = proof_doctor.doctor_checks(root, probe_toolchain=True)
    toolchain = next(check for check in checks if check[1] == "proof: toolchain")
    assert toolchain[0] == "MANUAL"

    checks = proof_doctor.doctor_checks(root, probe_toolchain=False)
    toolchain = next(check for check in checks if check[1] == "proof: toolchain")
    assert toolchain[0] == "OK"


def test_work_closeout_blocks_until_fresh_proved_receipt(tmp_path, capsys):
    target = tmp_path / "workspace"
    target.mkdir()
    _seed_files(target)
    (target / ".gitignore").write_text(".brigade/\n", encoding="utf-8")
    _write_policy(target)
    _git(target, "init", "-q")
    _git(target, "config", "user.email", "dev@example.invalid")
    _git(target, "config", "user.name", "Dev")
    _git(target, "add", "-A")
    _git(target, "add", "-f", ".brigade/proof-policy.json")
    _git(target, "commit", "-q", "-m", "init")
    _git(target, "branch", "-M", "main")
    _git(target, "checkout", "-q", "-b", "feature")
    _ready_work_session(target)
    capsys.readouterr()

    assert work_cmd.closeout(target=target, session_id="latest", json_output=True) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["proof"]["status"] == "FAIL"
    assert any("missing receipt" in blocker for blocker in payload["blockers"])

    _write_receipt(
        target,
        status="SPEC_CHALLENGE",
        run_id="20261219-120000-proof-kani-aaaaaa",
        started_at="2026-12-19T12:00:00Z",
    )
    assert work_cmd.closeout(target=target, session_id="latest", json_output=True) == 1
    payload = json.loads(capsys.readouterr().out)
    assert any("SPEC_CHALLENGE" in blocker for blocker in payload["blockers"])

    _write_receipt(
        target,
        status="PROVED",
        run_id="20261219-130000-proof-kani-bbbbbb",
        started_at="2026-12-19T13:00:00Z",
    )
    assert work_cmd.closeout(target=target, session_id="latest", json_output=True) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ready"] is True
    assert payload["proof"]["status"] == "PASS"
    assert payload["proof"]["targets"][0]["fresh"] is True
    closeout_path = Path(payload["path"])
    assert "proof:" in closeout_path.with_name("closeout.md").read_text()
    assert json.loads(closeout_path.read_text())["proof"]["status"] == "PASS"


def test_proof_doctor_bootstrap_repin_and_audit_allowances(tmp_path, capsys):
    # 1. Bootstrap repo: base 'main' lacks .brigade/proof-policy.json
    root = tmp_path / "boot_doc"
    root.mkdir()
    (root / "src").mkdir()
    (root / "src/mod.rs").write_text("pub fn add(a: u32, b: u32) -> u32 { a + b }\n", encoding="utf-8")
    (root / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
    (root / ".gitignore").write_text(".brigade/proof/\n", encoding="utf-8")
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "dev@example.invalid")
    _git(root, "config", "user.name", "Dev")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "base without policy")
    _git(root, "branch", "-M", "main")
    _git(root, "checkout", "-q", "-b", "feature")
    (root / "proofs").mkdir()
    (root / "proofs/h.rs").write_text("#[kani::proof]\nfn h() {}\n", encoding="utf-8")
    (root / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.86.0"\n', encoding="utf-8")
    payload_dict = _policy_payload()
    payload_dict["assumptions"]["audit_allowances"] = [
        {
            "rule": "unsafe_in_impl",
            "paths": ["src/fsio.rs"],
            "reason": "Audited POSIX wrapper.",
        }
    ]
    (root / ".brigade").mkdir()
    (root / ".brigade/proof-policy.json").write_text(json.dumps(payload_dict, indent=2) + "\n", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "add policy")
    _write_receipt(root)

    # Strict doctor fails on lock because main lacks policy
    code, strict_out, _ = _run(
        capsys, ["proof", "doctor", "--target", str(root), "--policy-base", "main", "--offline", "--json"]
    )
    assert code == 1
    assert _by_name(json.loads(strict_out))["proof: lock"]["status"] == "FAIL"

    # Bootstrap doctor succeeds and surfaces audit-allowances
    code, boot_out, _ = _run(
        capsys,
        ["proof", "doctor", "--target", str(root), "--policy-base", "main", "--allow-bootstrap", "--offline", "--json"],
    )
    assert code == 0
    boot_payload = json.loads(boot_out)
    assert boot_payload["ready"] is True
    names = _by_name(boot_payload)
    assert names["proof: lock"]["status"] == "OK"
    assert "bootstrap against main" in names["proof: lock"]["detail"]
    assert names["proof: audit-allowances"]["status"] == "OK"
    assert "unsafe_in_impl" in names["proof: audit-allowances"]["detail"]
    assert "src/fsio.rs" in names["proof: audit-allowances"]["detail"]

    # Re-pin doctor marks proof: lock as MANUAL (human review required) and stays ready
    code, repin_out, _ = _run(
        capsys,
        ["proof", "doctor", "--target", str(root), "--policy-base", "main", "--allow-repin", "--offline", "--json"],
    )
    assert code == 0
    repin_payload = json.loads(repin_out)
    assert repin_payload["ready"] is True
    assert _by_name(repin_payload)["proof: lock"]["status"] == "MANUAL"
    assert "human review required" in _by_name(repin_payload)["proof: lock"]["detail"]

    # Mutually exclusive flags return exit 2
    code, _, err = _run(
        capsys,
        ["proof", "doctor", "--target", str(root), "--allow-bootstrap", "--allow-repin", "--offline"],
    )
    assert code == 2
    assert "mutually exclusive" in err
