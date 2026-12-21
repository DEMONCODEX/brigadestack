"""Hermetic unit and CLI tests for the Lean 4 proof checker adapter (Phase 5)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from brigade.cli import main as brigade_main
from brigade.proof import adapters, doctor, policy, receipt, sanity, summary
from brigade.proof.adapters import lean4

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "proof" / "lean4-ledger"

EXPECTED_SIG = (
    "∀ (s : Ledger.State) (amount : Nat), @Eq.{1} Nat (Ledger.total (Ledger.transfer s amount)) (Ledger.total s)"
)
EXPECTED_DIGEST = lean4.type_signature_digest(EXPECTED_SIG)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )


def _copy_fixture_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "lean4-ledger"
    shutil.copytree(FIXTURE_DIR, repo)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial lean4 fixture")
    _git(repo, "checkout", "-b", "feature/proof-test")
    return repo


def _audit_payload(
    *,
    module: str = "Proofs.Conservation",
    decl_name: str = "Ledger.transfer_preserves_total",
    exists: bool = True,
    type_pp: str = EXPECTED_SIG,
    axioms: list[str] | None = None,
    implemented_by: list[str] | None = None,
    extern: list[str] | None = None,
) -> str:
    doc = {
        "module": module,
        "declarations": [
            {
                "name": decl_name,
                "found": exists,
                "kind": "theorem",
                "type_expr": type_pp if exists else "",
                "axioms": ["propext", "Quot.sound"] if axioms is None else axioms,
                "implemented_by": implemented_by or [],
                "extern_decls": extern or [],
            }
        ],
    }
    return f"{lean4.AUDIT_JSON_SENTINEL}{json.dumps(doc, sort_keys=True)}\n"


def _make_fake_runner(
    *,
    lean_version: str = "Lean (version 4.14.0, x86_64-unknown-linux-gnu, commit deadbeef, Release)\n",
    lake_version: str = "Lake version 5.0.0-src+deadbeef (Lean version 4.14.0)\n",
    build_rc: int = 0,
    build_stdout: str = "Build completed successfully.\n",
    build_stderr: str = "",
    audit_rc: int = 0,
    audit_stdout: str | None = None,
    audit_stderr: str = "",
    recheck_available: bool = False,
    recheck_rc: int = 0,
    recheck_stdout: str = "",
    recheck_stderr: str = "",
    timeout_on: str | None = None,
    missing_binary: str | None = None,
) -> tuple[Any, list[list[str]]]:
    calls: list[list[str]] = []
    effective_audit_stdout = _audit_payload() if audit_stdout is None else audit_stdout

    def runner(argv: list[str], *, timeout: float, cwd: Path) -> subprocess.CompletedProcess[str]:
        calls.append(list(argv))
        if missing_binary and argv[0] == missing_binary:
            raise FileNotFoundError(missing_binary)
        if argv == ["lake", "env", "lean", "--version"]:
            return subprocess.CompletedProcess(argv, 0, lean_version, "")
        if argv == ["lake", "--version"]:
            return subprocess.CompletedProcess(argv, 0, lake_version, "")
        if argv[:2] == ["lake", "clean"]:
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[:2] == ["lake", "build"]:
            if timeout_on == "build":
                raise subprocess.TimeoutExpired(argv, timeout, output="building...", stderr="")
            return subprocess.CompletedProcess(argv, build_rc, build_stdout, build_stderr)
        if argv[:3] == ["lake", "env", "lean"]:
            if timeout_on == "audit":
                raise subprocess.TimeoutExpired(argv, timeout, output="", stderr="audit timeout")
            return subprocess.CompletedProcess(argv, audit_rc, effective_audit_stdout, audit_stderr)
        if argv[:3] == ["lake", "env", "lean4checker"]:
            if not recheck_available:
                return subprocess.CompletedProcess(argv, 127, "", "lean4checker: command not found\n")
            if "--help" in argv:
                return subprocess.CompletedProcess(argv, 0, "lean4checker usage\n", "")
            if timeout_on == "recheck":
                raise subprocess.TimeoutExpired(argv, timeout, output="", stderr="recheck timeout")
            return subprocess.CompletedProcess(argv, recheck_rc, recheck_stdout, recheck_stderr)
        raise AssertionError(f"unexpected argv: {argv}")

    return runner, calls


# ---------------------------------------------------------------------------
# Policy validation tests for Lean 4
# ---------------------------------------------------------------------------


def test_lean4_fixture_policy_loads_and_validates():
    loaded = policy.load_policy(FIXTURE_DIR)
    assert loaded.checker.name == "lean4"
    assert loaded.trust_boundary == "abstract_model"
    assert loaded.checker.pinned_version == "4.14.0"
    assert loaded.checker.toolchain_file == "lean-toolchain"
    assert loaded.checker.kernel_recheck.tool == "lean4checker"
    assert loaded.checker.kernel_recheck.required_for_gate is False
    assert len(loaded.required_targets) == 1
    target = loaded.required_targets[0]
    assert target.id == "ledger_conservation"
    assert target.module == "Proofs.Conservation"
    assert target.declarations == ("Ledger.transfer_preserves_total",)
    assert target.expected_type_digests == {"Ledger.transfer_preserves_total": EXPECTED_DIGEST}


def test_lean4_trust_boundary_accepts_abstract_model_and_deductive_code_rejects_bounded_code():
    raw = json.loads((FIXTURE_DIR / policy.POLICY_PATH_REL).read_text(encoding="utf-8"))
    for allowed in ("abstract_model", "deductive_code"):
        candidate = json.loads(json.dumps(raw))
        candidate["trust_boundary"] = allowed
        assert policy.validate_policy_payload(candidate) == []
    bad = json.loads(json.dumps(raw))
    bad["trust_boundary"] = "bounded_code"
    errors = policy.validate_policy_payload(bad)
    assert any("incompatible with checker 'lean4'" in err for err in errors)


def test_lean4_policy_rejects_bad_kernel_recheck_and_bad_digests():
    raw = json.loads((FIXTURE_DIR / policy.POLICY_PATH_REL).read_text(encoding="utf-8"))

    bad_kr = json.loads(json.dumps(raw))
    bad_kr["checker"]["kernel_recheck"] = {"tool": "other", "required_for_gate": "yes"}
    errs = policy.validate_policy_payload(bad_kr)
    assert any("kernel_recheck.tool" in e for e in errs)
    assert any("kernel_recheck.required_for_gate" in e for e in errs)

    bad_digest = json.loads(json.dumps(raw))
    bad_digest["required_targets"][0]["expected_type_digests"] = {
        "Ledger.unknown_decl": "sha256:0000",
    }
    errs = policy.validate_policy_payload(bad_digest)
    assert any("unknown declaration(s)" in e for e in errs)
    assert any("sha256:" in e for e in errs)


def test_lean4_build_config_coverage_detects_uncovered_files(tmp_path):
    repo = _copy_fixture_repo(tmp_path)
    (repo / "lakefile.toml").write_text('name = "lean4_ledger"\n', encoding="utf-8")
    loaded = policy.load_policy(repo)
    violations = policy.build_config_coverage_violations(repo, loaded)
    assert any("lakefile.toml" in v for v in violations)


def test_adapter_dispatch_returns_kani_and_lean4():
    assert adapters.get_adapter("kani").name == "kani"
    assert adapters.get_adapter("lean4").name == "lean4"
    with pytest.raises(ValueError):
        adapters.get_adapter("unknown")


# ---------------------------------------------------------------------------
# Hermetic adapter unit tests
# ---------------------------------------------------------------------------


def test_lean4_check_target_proved_happy_path(tmp_path):
    repo = _copy_fixture_repo(tmp_path)
    loaded = policy.load_policy(repo)
    spec = loaded.required_targets[0]
    run_dir = tmp_path / "run"
    runner, calls = _make_fake_runner()

    result = lean4.check_target(repo, loaded, spec, runner=runner, log_dir=run_dir)

    assert result.status == "PROVED"
    assert result.harness_result == "successful"
    assert result.trust_boundary == "abstract_model"
    assert result.observed_axioms == ["Quot.sound", "propext"]
    assert result.policy_violations == []
    assert (run_dir / "audit.lean").is_file()
    assert "audit.lean" in result.log_contents
    assert any(argv[:2] == ["lake", "build"] for argv in calls)
    assert any(argv[:3] == ["lake", "env", "lean"] for argv in calls)
    assert result.checker_info["kernel_recheck"]["status"] == "unavailable"


def test_lean4_check_target_clean_mode_runs_lake_clean(tmp_path):
    repo = _copy_fixture_repo(tmp_path)
    loaded = policy.load_policy(repo)
    spec = loaded.required_targets[0]
    runner, calls = _make_fake_runner()

    result = lean4.check_target(repo, loaded, spec, clean=True, runner=runner, log_dir=tmp_path / "run")

    assert result.status == "PROVED"
    assert result.cache_mode == "clean"
    assert ["lake", "clean"] in calls


def test_lean4_check_target_clean_failure_fails_closed(tmp_path):
    repo = _copy_fixture_repo(tmp_path)
    loaded = policy.load_policy(repo)
    spec = loaded.required_targets[0]
    base_runner, calls = _make_fake_runner()

    def failing_clean_runner(argv: list[str], *, timeout: float, cwd: Path) -> subprocess.CompletedProcess[str]:
        if argv[:2] == ["lake", "clean"]:
            calls.append(list(argv))
            return subprocess.CompletedProcess(argv, 1, "", "permission denied")
        return base_runner(argv, timeout=timeout, cwd=cwd)

    result = lean4.check_target(repo, loaded, spec, clean=True, runner=failing_clean_runner, log_dir=tmp_path / "run")

    assert result.status == "POLICY_VIOLATION"
    assert any("lake_clean_failed" in v for v in result.policy_violations)
    assert not any(argv[:2] == ["lake", "build"] for argv in calls)


def test_lean4_check_target_build_failure_maps_to_unproved(tmp_path):
    repo = _copy_fixture_repo(tmp_path)
    loaded = policy.load_policy(repo)
    spec = loaded.required_targets[0]
    runner, _ = _make_fake_runner(build_rc=1, build_stderr="error: Proofs/Conservation.lean:8:4: tactic failed\n")

    result = lean4.check_target(repo, loaded, spec, runner=runner, log_dir=tmp_path / "run")

    assert result.status == "UNPROVED"
    assert result.harness_result == "failed"
    assert result.failed_checks


def test_lean4_check_target_timeout_maps_to_timeout(tmp_path):
    repo = _copy_fixture_repo(tmp_path)
    loaded = policy.load_policy(repo)
    spec = loaded.required_targets[0]
    runner, _ = _make_fake_runner(timeout_on="build")

    result = lean4.check_target(repo, loaded, spec, runner=runner, log_dir=tmp_path / "run")

    assert result.status == "TIMEOUT"
    assert result.harness_result == "undetermined"


def test_lean4_check_target_enforces_shared_deadline_across_stages(tmp_path, monkeypatch):
    repo = _copy_fixture_repo(tmp_path)
    loaded = policy.load_policy(repo)
    spec = loaded.required_targets[0]
    base_runner, _ = _make_fake_runner()
    clock = [100.0]

    monkeypatch.setattr(lean4.time, "perf_counter", lambda: clock[0])

    def slow_stages_runner(argv: list[str], *, timeout: float, cwd: Path) -> subprocess.CompletedProcess[str]:
        res = base_runner(argv, timeout=timeout, cwd=cwd)
        if argv[:2] == ["lake", "build"]:
            clock[0] += 8.0
        elif argv[:3] == ["lake", "env", "lean"] and "--version" not in argv:
            clock[0] += 5.0
        return res

    result = lean4.check_target(
        repo, loaded, spec, timeout_seconds=10, runner=slow_stages_runner, log_dir=tmp_path / "run"
    )

    assert result.status == "TIMEOUT"
    assert result.harness_result == "undetermined"


def test_lean4_check_target_missing_binary_raises_unavailable(tmp_path):
    repo = _copy_fixture_repo(tmp_path)
    loaded = policy.load_policy(repo)
    spec = loaded.required_targets[0]
    runner, _ = _make_fake_runner(missing_binary="lake")

    with pytest.raises(adapters.CheckerUnavailableError):
        lean4.check_target(repo, loaded, spec, runner=runner, log_dir=tmp_path / "run")


@pytest.mark.parametrize(
    ("label", "audit_kwargs", "expected_code"),
    [
        ("sorryAx", {"axioms": ["propext", "sorryAx"]}, "disallowed_axiom: sorryAx"),
        ("macro_generated_sorry", {"axioms": ["sorryAx"]}, "disallowed_axiom: sorryAx"),
        ("native_decide_bool", {"axioms": ["propext", "Lean.ofReduceBool"]}, "disallowed_axiom: Lean.ofReduceBool"),
        ("native_decide_compiler", {"axioms": ["Lean.trustCompiler"]}, "disallowed_axiom: Lean.trustCompiler"),
        ("unlisted_axiom", {"axioms": ["propext", "Ledger.magicAxiom"]}, "disallowed_axiom: Ledger.magicAxiom"),
        ("missing_decl", {"exists": False}, "missing_required_declaration: Ledger.transfer_preserves_total"),
        (
            "type_digest_drift",
            {"type_pp": "∀ (s : Ledger.State), True"},
            "declaration_type_digest_mismatch: Ledger.transfer_preserves_total",
        ),
        (
            "implemented_by",
            {"implemented_by": ["Ledger.fastTransfer"]},
            "disallowed_implemented_by: Ledger.fastTransfer",
        ),
        ("extern", {"extern": ["Ledger.cTransfer"]}, "disallowed_extern: Ledger.cTransfer"),
    ],
)
def test_lean4_soundness_violations_force_policy_violation_even_when_lake_exits_0(
    tmp_path, label, audit_kwargs, expected_code
):
    repo = _copy_fixture_repo(tmp_path)
    loaded = policy.load_policy(repo)
    spec = loaded.required_targets[0]
    runner, _ = _make_fake_runner(build_rc=0, audit_stdout=_audit_payload(**audit_kwargs))

    result = lean4.check_target(repo, loaded, spec, runner=runner, log_dir=tmp_path / f"run-{label}")

    assert result.status == "POLICY_VIOLATION"
    assert any(expected_code in v for v in result.policy_violations), result.policy_violations


def test_lean4_source_backdoor_scan_catches_implemented_by_and_extern(tmp_path):
    repo = _copy_fixture_repo(tmp_path)
    (repo / "Proofs" / "Conservation.lean").write_text(
        '@[implemented_by fastFn]\ndef foo : Nat := 0\n@[extern "c_bar"]\nopaque bar : Nat\n',
        encoding="utf-8",
    )
    loaded = policy.load_policy(repo)
    spec = loaded.required_targets[0]
    runner, _ = _make_fake_runner()

    result = lean4.check_target(repo, loaded, spec, runner=runner, log_dir=tmp_path / "run")

    assert result.status == "POLICY_VIOLATION"
    assert any("implemented_by" in f for f in result.impl_backdoor_findings)
    assert any("extern" in f for f in result.impl_backdoor_findings)


def test_probe_lean_version_falls_back_when_lakefile_invalid(tmp_path):
    def fake_runner(argv: list[str], *, timeout: float, cwd: Path) -> subprocess.CompletedProcess[str]:
        if argv == ["lake", "env", "lean", "--version"]:
            return subprocess.CompletedProcess(argv, 1, "", "error: lakefile.lean:1:0: syntax error\n")
        if argv == ["lean", "--version"]:
            return subprocess.CompletedProcess(
                argv, 0, "Lean (version 4.14.0, x86_64-unknown-linux-gnu, commit deadbeef, Release)\n", ""
            )
        raise AssertionError(f"unexpected argv: {argv}")

    info = lean4.probe_lean_version(tmp_path, runner=fake_runner)
    assert info.version == "4.14.0"


def test_probe_lean4checker_treats_lean414_help_error_as_available(tmp_path):
    def fake_runner(argv: list[str], *, timeout: float, cwd: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 1, "", "error: could not find default module '--help'\n")

    info = lean4.probe_lean4checker(tmp_path, runner=fake_runner)
    assert info.available is True


def test_probe_lean4checker_detects_windows_missing_executable(tmp_path):
    def fake_runner(argv: list[str], *, timeout: float, cwd: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            argv, 1, "", "error: The system cannot find the file specified. (os error 2)\n"
        )

    info = lean4.probe_lean4checker(tmp_path, runner=fake_runner)
    assert info.available is False


def test_probe_lean4checker_detects_lake_could_not_execute_external_process(tmp_path):
    def fake_runner(argv: list[str], *, timeout: float, cwd: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 255, "", "could not execute external process 'lean4checker'\n")

    info = lean4.probe_lean4checker(tmp_path, runner=fake_runner)
    assert info.available is False


def test_lean4_kernel_recheck_required_for_gate_cases(tmp_path):
    repo = _copy_fixture_repo(tmp_path)
    policy_file = repo / policy.POLICY_PATH_REL
    raw = json.loads(policy_file.read_text(encoding="utf-8"))
    raw["checker"]["kernel_recheck"]["required_for_gate"] = True
    policy_file.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
    loaded = policy.load_policy(repo)
    spec = loaded.required_targets[0]

    # 1. Absent -> fail closed
    runner_absent, _ = _make_fake_runner(recheck_available=False)
    res_absent = lean4.check_target(repo, loaded, spec, runner=runner_absent, log_dir=tmp_path / "r1")
    assert res_absent.status == "POLICY_VIOLATION"
    assert any("kernel_recheck_unavailable" in v for v in res_absent.policy_violations)

    # 2. Non-zero -> fail closed
    runner_fail, _ = _make_fake_runner(recheck_available=True, recheck_rc=1, recheck_stderr="kernel mismatch\n")
    res_fail = lean4.check_target(repo, loaded, spec, runner=runner_fail, log_dir=tmp_path / "r2")
    assert res_fail.status == "POLICY_VIOLATION"
    assert any("kernel_recheck_failed" in v for v in res_fail.policy_violations)
    assert res_fail.checker_info["kernel_recheck"]["status"] == "fail"

    # 3. Zero -> PROVED with command/log evidence
    runner_ok, _ = _make_fake_runner(recheck_available=True, recheck_rc=0, recheck_stdout="ok\n")
    res_ok = lean4.check_target(repo, loaded, spec, runner=runner_ok, log_dir=tmp_path / "r3")
    assert res_ok.status == "PROVED"
    assert res_ok.checker_info["kernel_recheck"]["status"] == "pass"
    assert any(cmd.get("argv", [])[:3] == ["lake", "env", "lean4checker"] for cmd in res_ok.commands)


# ---------------------------------------------------------------------------
# End-to-end CLI, receipt sealing, doctor, gate, summary, and security tests
# ---------------------------------------------------------------------------


def test_cli_lean4_check_gate_summary_show_runs_challenge_and_sanity(tmp_path, monkeypatch, capsys):
    repo = _copy_fixture_repo(tmp_path)
    runner, _ = _make_fake_runner(recheck_available=True, recheck_rc=0)
    monkeypatch.setattr(lean4, "_run_cmd", runner)

    # 1. proof check
    rc = brigade_main(["proof", "check", "ledger_conservation", "--target", str(repo), "--clean", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert len(out["results"]) == 1
    assert out["results"][0]["status"] == "PROVED"
    run_id = out["results"][0]["run_id"]

    # Verify receipt includes audit.lean in digests.logs and passes verification
    loaded_receipt = receipt.load_receipt(repo, run_id)
    assert loaded_receipt["checker"]["name"] == "lean4"
    assert loaded_receipt["trust_boundary"] == "abstract_model"
    assert loaded_receipt["module"] == "Proofs.Conservation"
    assert "audit.lean" in loaded_receipt["digests"]["logs"]

    # 2. proof gate (text, json, markdown)
    rc = brigade_main(["proof", "gate", "--target", str(repo), "--policy-base", "main", "--format", "markdown"])
    assert rc == 0
    md = capsys.readouterr().out
    assert "## Proof Gate" in md
    assert "`abstract_model`" in md
    assert "`lean4`" in md
    assert "Kernel Recheck" in md
    assert "ledger_conservation" in md

    # 3. proof show & runs
    assert brigade_main(["proof", "show", run_id, "--target", str(repo)]) == 0
    capsys.readouterr()
    assert brigade_main(["proof", "runs", "--target", str(repo), "--json"]) == 0
    runs_out = json.loads(capsys.readouterr().out)
    assert any(r["run_id"] == run_id for r in runs_out["runs"])

    # 4. proof challenge
    rc = brigade_main(
        [
            "proof",
            "challenge",
            "ledger_conservation",
            "--target",
            str(repo),
            "--summary",
            "Spec transfer allows zero amount edge case",
            "--witness-cmd",
            "python3 -c 'print(1)'",
            "--json",
        ]
    )
    assert rc == 0
    ch_out = json.loads(capsys.readouterr().out)
    assert ch_out["status"] == "SPEC_CHALLENGE"

    # 5. proof sanity fails clearly on Lean 4 policies
    rc = brigade_main(["proof", "sanity", "--target", str(repo)])
    assert rc == 2
    err = capsys.readouterr().err
    assert "kani" in err.lower()
    with pytest.raises(policy.ProofPolicyError):
        sanity.run_target_sanity(repo, policy.load_policy(repo), policy.load_policy(repo).required_targets[0])


def test_doctor_lean4_warns_when_lean4checker_optional_and_fails_when_required(tmp_path, monkeypatch):
    repo = _copy_fixture_repo(tmp_path)
    runner, _ = _make_fake_runner(recheck_available=False)
    monkeypatch.setattr(lean4, "_run_cmd", runner)

    checks = doctor.doctor_checks(repo, policy_base="main", probe_toolchain=True)
    kr_checks = [c for c in checks if c[1] == "proof: kernel-recheck"]
    assert len(kr_checks) == 1
    assert kr_checks[0][0] == doctor.WARN

    # Now require kernel_recheck for gate
    policy_file = repo / policy.POLICY_PATH_REL
    raw = json.loads(policy_file.read_text(encoding="utf-8"))
    raw["checker"]["kernel_recheck"]["required_for_gate"] = True
    policy_file.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")

    checks_req = doctor.doctor_checks(repo, policy_base="main", probe_toolchain=True)
    kr_checks_req = [c for c in checks_req if c[1] == "proof: kernel-recheck"]
    assert kr_checks_req[0][0] == doctor.FAIL


@pytest.mark.parametrize(
    ("mutated_file", "new_content", "expected_failure_prefix"),
    [
        ("lakefile.lean", "-- tampered lakefile\n", "build_config_lock"),
        ("lean-toolchain", "leanprover/lean4:v4.15.0\n", "build_config_lock"),
        ("lake-manifest.json", '{"version": "1.1.0", "packages": ["tampered"]}\n', "build_config_lock"),
        ("Specs/Ledger.lean", "-- tampered spec\n", "spec_lock"),
    ],
)
def test_gate_rejects_locked_lean4_file_edits(
    tmp_path, monkeypatch, capsys, mutated_file, new_content, expected_failure_prefix
):
    repo = _copy_fixture_repo(tmp_path)
    runner, _ = _make_fake_runner()
    monkeypatch.setattr(lean4, "_run_cmd", runner)

    assert brigade_main(["proof", "check", "ledger_conservation", "--target", str(repo), "--clean"]) == 0
    capsys.readouterr()

    (repo / mutated_file).write_text(new_content, encoding="utf-8")
    _git(repo, "add", mutated_file)
    _git(repo, "commit", "-m", f"tamper {mutated_file}")

    rc = brigade_main(["proof", "gate", "--target", str(repo), "--policy-base", "main", "--json"])
    assert rc == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "FAIL"
    assert any(f.startswith(expected_failure_prefix) for f in report["failures"]), report["failures"]


def test_gate_rejects_dirty_worktree_and_tampered_audit_script(tmp_path, monkeypatch, capsys):
    repo = _copy_fixture_repo(tmp_path)
    runner, _ = _make_fake_runner()
    monkeypatch.setattr(lean4, "_run_cmd", runner)

    assert brigade_main(["proof", "check", "ledger_conservation", "--target", str(repo), "--clean", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    run_id = out["results"][0]["run_id"]

    # Dirty worktree fails gate
    (repo / "Proofs" / "Conservation.lean").write_text("-- dirty\n", encoding="utf-8")
    rc = brigade_main(["proof", "gate", "--target", str(repo), "--policy-base", "main", "--json"])
    assert rc == 1
    report = json.loads(capsys.readouterr().out)
    assert any("dirty_worktree" in f for f in report["failures"])

    # Restore clean worktree, then tamper with audit.lean in the sealed run dir
    _git(repo, "checkout", "--", "Proofs/Conservation.lean")
    audit_path = receipt.run_dir(repo, run_id) / "audit.lean"
    audit_path.write_text("-- tampered audit script\n", encoding="utf-8")
    with pytest.raises(receipt.ProofReceiptError):
        receipt.load_receipt(repo, run_id)

    rc = brigade_main(["proof", "gate", "--target", str(repo), "--policy-base", "main", "--json"])
    assert rc == 1
    report = json.loads(capsys.readouterr().out)
    assert any("receipt_invalid" in f for f in report["failures"]), report["failures"]

    # Tampered receipt JSON also fails gate
    receipt_file = receipt.receipt_path(repo, run_id)
    doc = json.loads(receipt_file.read_text(encoding="utf-8"))
    doc["status"] = "UNPROVED"
    receipt_file.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    with pytest.raises(receipt.ProofReceiptError):
        receipt.load_receipt(repo, run_id)
    rc = brigade_main(["proof", "gate", "--target", str(repo), "--policy-base", "main", "--json"])
    assert rc == 1


def test_gate_rejects_deleted_target(tmp_path, monkeypatch, capsys):
    repo = _copy_fixture_repo(tmp_path)
    runner, _ = _make_fake_runner()
    monkeypatch.setattr(lean4, "_run_cmd", runner)

    assert brigade_main(["proof", "check", "ledger_conservation", "--target", str(repo), "--clean"]) == 0
    capsys.readouterr()

    # Delete target from policy (triggers policy_lock failure)
    policy_file = repo / policy.POLICY_PATH_REL
    raw = json.loads(policy_file.read_text(encoding="utf-8"))
    raw["required_targets"] = []
    policy_file.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
    _git(repo, "add", policy.POLICY_PATH_REL)
    _git(repo, "commit", "-m", "delete target")

    rc = brigade_main(["proof", "gate", "--target", str(repo), "--policy-base", "main", "--json"])
    assert rc != 0


def test_summary_markdown_lean4_renders_cleanly():
    report = {
        "status": "PASS",
        "trust_boundary": "abstract_model",
        "trust_boundary_note": "Abstract model note.",
        "checker": {
            "name": "lean4",
            "pinned_version": "4.14.0",
            "kernel_recheck": {"tool": "lean4checker", "required_for_gate": False},
        },
        "policy_base": "main",
        "targets": [
            {
                "target_id": "ledger_conservation",
                "status": "PROVED",
                "fresh": True,
                "cache_mode": "clean",
                "harness_result": "proved",
                "kernel_recheck": {"status": "pass"},
                "observed_axioms": ["propext", "Quot.sound"],
                "observed_assumptions": [],
            }
        ],
        "failures": [],
    }
    md = summary.render_gate_markdown(report)
    assert "`lean4` · pinned `4.14.0` · kernel_recheck `lean4checker` (optional)" in md
    assert "| Target | Status | Fresh | Cache Mode | Result | Kernel Recheck | Axioms / Assumptions |" in md
    assert "axioms: propext; Quot.sound" in md


def test_lean4_audit_allowances_allow_only_scoped_path(tmp_path):
    repo = _copy_fixture_repo(tmp_path)
    (repo / "Impl").mkdir(exist_ok=True)
    (repo / "Impl/Legacy.lean").write_text('@[extern "c_fn"] opaque legacyFn : Nat -> Nat\n', encoding="utf-8")
    (repo / "Impl/Other.lean").write_text('@[extern "c_other"] opaque otherFn : Nat -> Nat\n', encoding="utf-8")
    raw = json.loads((repo / ".brigade/proof-policy.json").read_text(encoding="utf-8"))
    raw["impl_globs"] = ["Impl/**/*.lean"]
    raw["assumptions"]["audit_allowances"] = [
        {"rule": "extern_in_impl", "paths": ["Impl/Legacy.lean"], "reason": "Audited FFI shim."}
    ]
    pol = policy.parse_policy_payload(raw)
    findings, applied = lean4.audit_lean_sources_detailed(repo, pol)
    assert any("extern_in_impl: Impl/Other.lean:" in item for item in findings)
    assert not any("Impl/Legacy.lean" in item for item in findings)
    assert len(applied) == 1
    assert applied[0]["path"] == "Impl/Legacy.lean"
