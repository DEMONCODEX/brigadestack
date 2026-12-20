"""Tests for Phase 4.1 isolated Kani sanity checks (brigade proof sanity)."""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import pytest

from brigade import cli, localio
from brigade.proof import doctor as proof_doctor
from brigade.proof import policy as proof_policy
from brigade.proof import receipt as proof_receipt
from brigade.proof import sanity as proof_sanity
from brigade.proof.adapters import kani

PROVED_STDOUT = "Checking harness ledger::proofs::balance...\nSUMMARY:\n ** 0 of 6 failed\nVERIFICATION:- SUCCESSFUL\n"
FAILED_STDOUT = (
    "Checking harness ledger::proofs::balance...\n"
    "Check 1: ledger::proofs::balance.assertion.1\n"
    " - Status: FAILURE\n"
    ' - Description: "brigade_sanity_false_control"\n'
    "SUMMARY:\n"
    " ** 1 of 6 failed\n"
    "VERIFICATION:- FAILED\n"
)
ZERO_CHECKS_STDOUT = (
    "Checking harness ledger::proofs::balance...\nSUMMARY:\n ** 0 of 0 failed\nVERIFICATION:- SUCCESSFUL\n"
)
UNREACHABLE_STDOUT = (
    "Checking harness ledger::proofs::balance...\n"
    "Check 1: assertion.1\n"
    " - Status: UNREACHABLE\n"
    ' - Description: "postcondition"\n'
    "SUMMARY:\n"
    " ** 0 of 2 failed\n"
    "VERIFICATION:- SUCCESSFUL\n"
)
COMPILE_ERROR_STDERR = "error[E0425]: cannot find value `missing` in this scope\n"


def _policy_payload(
    *,
    sanity: dict[str, Any] | None = None,
    allow_should_panic: bool = False,
) -> dict[str, Any]:
    target: dict[str, Any] = {
        "id": "t1",
        "harness": "ledger::proofs::balance",
        "package": "ledger",
        "spec_file": "proofs/balance.rs",
        "unwind_bound": {"mode": "explicit", "min": 4, "max": 8},
        "allowed_stubs": [],
        "allowed_assumptions": [],
    }
    if sanity is not None:
        target["sanity"] = sanity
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
        "required_targets": [target],
        "assumptions": {
            "allow_cfg_kani_in_impl": False,
            "allow_kani_assume_in_impl": False,
            "allow_unsafe_in_impl": False,
            "allow_should_panic": allow_should_panic,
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


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=root,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return proc.stdout


def _repo(
    tmp_path: Path,
    *,
    sanity: dict[str, Any] | None = None,
    spec_text: str | None = None,
    impl_text: str | None = None,
    allow_should_panic: bool = False,
) -> Path:
    root = tmp_path / "repo"
    (root / "proofs").mkdir(parents=True)
    (root / "src" / "ledger").mkdir(parents=True)
    (root / ".brigade").mkdir()
    default_spec = (
        "#[kani::proof]\n"
        "#[kani::unwind(6)]\n"
        "fn balance() {\n"
        "    let mut acc = Account { balance: 10 };\n"
        "    if acc.balance == 0 { return; }\n"
        "    acc.debit(5);\n"
        "    assert!(acc.balance == 5);\n"
        "}\n"
    )
    default_impl = (
        "pub struct Account { pub balance: u32 }\n"
        "impl Account {\n"
        "    pub fn debit(&mut self, amount: u32) {\n"
        '        let _s = "} not a brace";\n'
        '        let _r = r#"} raw"#;\n'
        "        // } line comment\n"
        "        /* /* } nested */ */\n"
        "        if self.balance >= amount {\n"
        "            self.balance -= amount;\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    (root / "proofs/balance.rs").write_text(spec_text if spec_text is not None else default_spec, encoding="utf-8")
    (root / "src/ledger/mod.rs").write_text(impl_text if impl_text is not None else default_impl, encoding="utf-8")
    (root / "Cargo.toml").write_text("[package]\nname = 'ledger'\n", encoding="utf-8")
    (root / "Cargo.lock").write_text("# lock\n", encoding="utf-8")
    (root / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.86.0"\n', encoding="utf-8")
    (root / ".gitignore").write_text(".brigade/proof/\ntarget/\n", encoding="utf-8")
    (root / ".brigade/proof-policy.json").write_text(
        json.dumps(_policy_payload(sanity=sanity, allow_should_panic=allow_should_panic), indent=2, sort_keys=True)
        + "\n",
        encoding="utf-8",
    )
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "dev@example.invalid")
    _git(root, "config", "user.name", "Dev")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "init")
    _git(root, "branch", "-M", "main")
    _git(root, "checkout", "-q", "-b", "feature")
    return root


def _fake_runner(
    *,
    baseline: tuple[int, str, str] = (0, PROVED_STDOUT, ""),
    false_control: tuple[int, str, str] = (1, FAILED_STDOUT, ""),
    body_break: tuple[int, str, str] = (1, FAILED_STDOUT, ""),
    calls: list[dict[str, Any]] | None = None,
    raise_on_call: int | None = None,
) -> Any:
    verify_idx = 0

    def runner(argv: list[str], *, timeout: float = 30.0, cwd: Path | None = None, env: dict[str, str] | None = None):
        nonlocal verify_idx
        if argv == ["cargo", "kani", "--version"]:
            return subprocess.CompletedProcess(argv, 0, "cargo-kani 0.61.0\n", "")
        if argv == ["rustc", "--version"]:
            return subprocess.CompletedProcess(argv, 0, "rustc 1.86.0 (abc 2026-01-01)\n", "")
        verify_idx += 1
        spec_snapshot = ""
        impl_snapshot = ""
        if cwd is not None:
            cwd_path = Path(cwd)
            sp = cwd_path / "proofs/balance.rs"
            ip = cwd_path / "src/ledger/mod.rs"
            spec_snapshot = sp.read_text(encoding="utf-8") if sp.is_file() else ""
            impl_snapshot = ip.read_text(encoding="utf-8") if ip.is_file() else ""
        if calls is not None:
            calls.append(
                {
                    "argv": list(argv),
                    "cwd": cwd,
                    "env": dict(env) if env is not None else None,
                    "spec": spec_snapshot,
                    "impl": impl_snapshot,
                }
            )
        if raise_on_call is not None and verify_idx == raise_on_call:
            raise RuntimeError("boom mid-run")
        if verify_idx == 1:
            rc, out, err = baseline
        elif verify_idx == 2:
            rc, out, err = false_control
        else:
            rc, out, err = body_break
        return subprocess.CompletedProcess(argv, rc, out, err)

    return runner


# ---------------------------------------------------------------------------
# Policy parsing tests
# ---------------------------------------------------------------------------


def test_parse_target_sanity_valid_and_defaults():
    spec = proof_policy.TargetSpec(
        id="t1",
        harness="ledger::proofs::balance",
        package="ledger",
        spec_file="proofs/balance.rs",
        unwind_bound=proof_policy.UnwindBoundSpec(mode="auto"),
        allowed_stubs=(),
        allowed_assumptions=(),
        sanity=None,
    )
    assert proof_policy.parse_target_sanity(spec) == proof_policy.SanitySpec()

    spec_cfg = proof_policy.TargetSpec(
        id="t1",
        harness="ledger::proofs::balance",
        package="ledger",
        spec_file="proofs/balance.rs",
        unwind_bound=proof_policy.UnwindBoundSpec(mode="auto"),
        allowed_stubs=(),
        allowed_assumptions=(),
        sanity={
            "body_target": "src/ledger/mod.rs::Account::debit",
            "require_false_control": True,
            "require_body_break": False,
        },
    )
    parsed = proof_policy.parse_target_sanity(spec_cfg)
    assert parsed.body_target == "src/ledger/mod.rs::Account::debit"
    assert parsed.require_false_control is True
    assert parsed.require_body_break is False


@pytest.mark.parametrize(
    "bad_sanity",
    [
        {"unknown": 1},
        {"body_target": 123},
        {"body_target": "no_separator"},
        {"body_target": "../escape.rs::f"},
        {"body_target": "/abs/path.rs::f"},
        {"body_target": "src/*.rs::f"},
        {"body_target": "src/mod.rs::bad-name"},
        {"body_target": "src/mod.rs::"},
        {"require_false_control": "yes"},
        {"require_body_break": 1},
    ],
)
def test_parse_target_sanity_rejects_invalid(bad_sanity):
    spec = proof_policy.TargetSpec(
        id="t1",
        harness="ledger::proofs::balance",
        package="ledger",
        spec_file="proofs/balance.rs",
        unwind_bound=proof_policy.UnwindBoundSpec(mode="auto"),
        allowed_stubs=(),
        allowed_assumptions=(),
        sanity=bad_sanity,
    )
    with pytest.raises(proof_policy.ProofPolicyError):
        proof_policy.parse_target_sanity(spec)


# ---------------------------------------------------------------------------
# Core sanity behavior tests
# ---------------------------------------------------------------------------


def test_sanity_pass_all_checks_and_receipt_verifies(tmp_path, capsys):
    root = _repo(tmp_path, sanity={"body_target": "src/ledger/mod.rs::Account::debit"})
    policy = proof_policy.load_policy(root)
    spec = policy.required_targets[0]
    calls: list[dict[str, Any]] = []
    result = proof_sanity.run_target_sanity(root, policy, spec, runner=_fake_runner(calls=calls))

    assert result.status == "SANITY_PASS"
    assert result.sanity_failures == []
    assert len(calls) == 3
    # False control wrapped harness body in closure and asserted false.
    assert proof_sanity.FALSE_CONTROL_MARKER in calls[1]["spec"]
    assert "(|| {" in calls[1]["spec"]
    # Body break ran against restored harness and mutated Account::debit.
    assert proof_sanity.FALSE_CONTROL_MARKER not in calls[2]["spec"]
    assert proof_sanity.BODY_BREAK_MARKER in calls[2]["impl"]

    doc = proof_receipt.load_receipt(root, result.run_id)
    assert doc["receipt_kind"] == "sanity"
    assert doc["status"] == "SANITY_PASS"
    assert doc["sanity"]["isolated_workspace"] is True
    assert doc["sanity"]["isolation_mode"] == "filtered_temp_copy"
    assert doc["sanity"]["real_repo_tree_unchanged"] is True
    assert doc["sanity"]["reachability"]["status"] == "pass"
    assert doc["sanity"]["false_control"]["status"] == "pass"
    assert doc["sanity"]["body_break"]["status"] == "pass"
    assert doc["sanity"]["body_break"]["stdout_log"] == "03-body-break.stdout.log"

    assert cli.main(["receipts", "verify", "--target", str(root)]) == 0
    _ = capsys.readouterr()


def test_sanity_fails_when_false_control_passes_vacuous_assumes(tmp_path):
    root = _repo(tmp_path, sanity={"body_target": "src/ledger/mod.rs::Account::debit"})
    policy = proof_policy.load_policy(root)
    spec = policy.required_targets[0]
    result = proof_sanity.run_target_sanity(
        root,
        policy,
        spec,
        runner=_fake_runner(false_control=(0, PROVED_STDOUT, "")),
    )
    assert result.status == "SANITY_FAIL"
    assert "vacuous_assumptions_or_unreachable_control" in result.sanity_failures
    assert result.receipt["sanity"]["false_control"]["status"] == "fail"


def test_sanity_fails_when_false_control_undetermined(tmp_path):
    root = _repo(tmp_path, sanity={"body_target": "src/ledger/mod.rs::Account::debit"})
    policy = proof_policy.load_policy(root)
    spec = policy.required_targets[0]
    result = proof_sanity.run_target_sanity(
        root,
        policy,
        spec,
        runner=_fake_runner(false_control=(101, "", COMPILE_ERROR_STDERR)),
    )
    assert result.status == "SANITY_FAIL"
    assert "false_control_compile_error" in result.sanity_failures


@pytest.mark.parametrize("bad_stdout", [ZERO_CHECKS_STDOUT, UNREACHABLE_STDOUT])
def test_sanity_fails_on_zero_checks_or_unreachable_checks(tmp_path, bad_stdout):
    root = _repo(tmp_path, sanity={"body_target": "src/ledger/mod.rs::Account::debit"})
    policy = proof_policy.load_policy(root)
    spec = policy.required_targets[0]
    result = proof_sanity.run_target_sanity(
        root,
        policy,
        spec,
        runner=_fake_runner(baseline=(0, bad_stdout, "")),
    )
    assert result.status == "SANITY_FAIL"
    assert result.receipt["sanity"]["reachability"]["status"] == "fail"


def test_sanity_fails_when_body_break_survives(tmp_path):
    root = _repo(tmp_path, sanity={"body_target": "src/ledger/mod.rs::Account::debit"})
    policy = proof_policy.load_policy(root)
    spec = policy.required_targets[0]
    result = proof_sanity.run_target_sanity(
        root,
        policy,
        spec,
        runner=_fake_runner(body_break=(0, PROVED_STDOUT, "")),
    )
    assert result.status == "SANITY_FAIL"
    assert "body_break_mutation_survived" in result.sanity_failures
    assert result.receipt["sanity"]["body_break"]["status"] == "fail"


def test_sanity_fails_on_mutation_compile_error(tmp_path):
    root = _repo(tmp_path, sanity={"body_target": "src/ledger/mod.rs::Account::debit"})
    policy = proof_policy.load_policy(root)
    spec = policy.required_targets[0]
    result = proof_sanity.run_target_sanity(
        root,
        policy,
        spec,
        runner=_fake_runner(body_break=(101, "", COMPILE_ERROR_STDERR)),
    )
    assert result.status == "SANITY_FAIL"
    assert "body_break_compile_error" in result.sanity_failures
    assert result.receipt["sanity"]["body_break"]["status"] == "fail"


def test_sanity_should_panic_stripped_and_uses_loop_mutation(tmp_path):
    spec_text = (
        "#[kani::proof]\n"
        "#[kani::unwind(6)]\n"
        "#[kani::should_panic]\n"
        "fn balance() {\n"
        "    let mut acc = Account { balance: 10 };\n"
        "    acc.debit(5);\n"
        "}\n"
    )
    root = _repo(
        tmp_path,
        sanity={"body_target": "src/ledger/mod.rs::Account::debit"},
        spec_text=spec_text,
        allow_should_panic=True,
    )
    policy = proof_policy.load_policy(root)
    spec = policy.required_targets[0]
    calls: list[dict[str, Any]] = []
    result = proof_sanity.run_target_sanity(root, policy, spec, runner=_fake_runner(calls=calls))
    assert result.status == "SANITY_PASS"
    assert "should_panic" not in calls[1]["spec"]
    assert "loop {}" in calls[2]["impl"]
    assert result.receipt["sanity"]["body_break"]["mutation"] == "loop {}"


def test_sanity_rejects_body_target_outside_impl_or_in_spec(tmp_path):
    root = _repo(tmp_path, sanity={"body_target": "proofs/balance.rs::balance"})
    policy = proof_policy.load_policy(root)
    spec = policy.required_targets[0]
    result = proof_sanity.run_target_sanity(root, policy, spec, runner=_fake_runner())
    assert result.status == "POLICY_VIOLATION"
    assert "body_target_outside_impl_globs: proofs/balance.rs" in result.sanity_failures


def test_sanity_never_mutates_real_repo_or_target_dir(tmp_path):
    root = _repo(tmp_path, sanity={"body_target": "src/ledger/mod.rs::Account::debit"})
    (root / "target").mkdir()
    sentinel = root / "target" / "sentinel.txt"
    sentinel.write_text("keep-me\n", encoding="utf-8")
    dirty_file = root / "src/ledger/mod.rs"
    dirty_before = dirty_file.read_text(encoding="utf-8") + "// local dirty note\n"
    dirty_file.write_text(dirty_before, encoding="utf-8")
    status_before = _git(root, "status", "--porcelain")

    policy = proof_policy.load_policy(root)
    spec = policy.required_targets[0]
    calls: list[dict[str, Any]] = []
    before_tmp = set(Path(tempfile.gettempdir()).glob("brigade-proof-sanity-*"))

    with pytest.raises(RuntimeError, match="boom mid-run"):
        proof_sanity.run_target_sanity(
            root,
            policy,
            spec,
            runner=_fake_runner(calls=calls, raise_on_call=2),
        )

    after_tmp = set(Path(tempfile.gettempdir()).glob("brigade-proof-sanity-*"))
    assert after_tmp == before_tmp  # temp dir cleaned even on mid-run exception
    assert sentinel.read_text(encoding="utf-8") == "keep-me\n"
    assert dirty_file.read_text(encoding="utf-8") == dirty_before
    assert _git(root, "status", "--porcelain") == status_before
    # Runner ran inside isolated copy with CARGO_TARGET_DIR inside temp dir.
    for call in calls:
        assert call["cwd"] is not None
        assert call["cwd"].resolve() != root.resolve()
        assert not (call["cwd"] / "target").exists()
        assert call["env"] is not None
        cargo_target = Path(call["env"]["CARGO_TARGET_DIR"])
        assert cargo_target != root / "target"
        assert cargo_target.parent == call["cwd"].parent


def test_sanity_rejects_symlink_escape(tmp_path):
    root = _repo(tmp_path, sanity={"body_target": "src/ledger/mod.rs::Account::debit"})
    outside = tmp_path / "secret.txt"
    outside.write_text("secret\n", encoding="utf-8")
    policy = proof_policy.load_policy(root)
    spec = policy.required_targets[0]
    (root / "escape.txt").symlink_to(outside)
    called = False

    def spy_runner(argv, *, timeout=30.0, cwd=None, env=None):
        nonlocal called
        if argv == ["cargo", "kani", "--version"]:
            return subprocess.CompletedProcess(argv, 0, "cargo-kani 0.61.0\n", "")
        if argv == ["rustc", "--version"]:
            return subprocess.CompletedProcess(argv, 0, "rustc 1.86.0\n", "")
        called = True
        return subprocess.CompletedProcess(argv, 0, PROVED_STDOUT, "")

    with pytest.raises(proof_policy.PolicyGlobEscapeError):
        proof_sanity.copy_isolated_workspace(root, tmp_path / "iso")
    with pytest.raises(proof_policy.PolicyGlobEscapeError):
        proof_sanity.run_target_sanity(root, policy, spec, runner=spy_runner)
    assert called is False


def test_sanity_kani_unavailable_exits_2_without_temp_leak(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path, sanity={"body_target": "src/ledger/mod.rs::Account::debit"})
    before_tmp = set(Path(tempfile.gettempdir()).glob("brigade-proof-sanity-*"))

    def unavailable(target_root, *, runner=None):
        raise kani.KaniUnavailableError("cargo kani unavailable: missing")

    monkeypatch.setattr(kani, "probe_kani_version", unavailable)
    rc = cli.main(["proof", "sanity", "t1", "--target", str(root)])
    after_tmp = set(Path(tempfile.gettempdir()).glob("brigade-proof-sanity-*"))

    assert rc == 2
    assert after_tmp == before_tmp
    assert "cargo kani unavailable" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Gate / doctor / closeout isolation & receipt verification tests
# ---------------------------------------------------------------------------


def test_proof_gate_doctor_and_closeout_ignore_sanity_receipts(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path, sanity={"body_target": "src/ledger/mod.rs::Account::debit"})
    policy = proof_policy.load_policy(root)
    spec = policy.required_targets[0]
    digests = proof_policy.policy_digests(root, policy)
    git = proof_policy.git_identity(root)

    # Write a fresh PROVED check receipt (without receipt_kind -> defaults to 'check').
    check_doc = proof_receipt.build_receipt(
        {
            "started_at": "2026-12-19T10:00:00Z",
            "completed_at": "2026-12-19T10:00:05Z",
            "harness": spec.harness,
            "package": spec.package,
            "harness_result": "successful",
            "checks_summary": {"total": 6, "succeeded": 6, "failed": 0, "unreachable": 0, "undetermined": 0},
        },
        run_id="20261219-100000-proof-kani-aaa111",
        target_id=spec.id,
        status="PROVED",
        digests_input=digests,
        git=git,
    )
    proof_receipt.write_receipt(root, check_doc)

    # Later write a newer SANITY_PASS receipt for the same target_id.
    sanity_res = proof_sanity.run_target_sanity(root, policy, spec, runner=_fake_runner())
    assert sanity_res.status == "SANITY_PASS"

    # Gate still sees PROVED check receipt and passes.
    assert cli.main(["proof", "gate", "--target", str(root)]) == 0
    gate_out = capsys.readouterr().out
    assert "STATUS: PROVED" in gate_out
    assert "GATE: PASS" in gate_out

    # Doctor receipts check and work closeout evidence still see PROVED fresh.
    checks = proof_doctor.doctor_checks(root, probe_toolchain=False)
    receipts_check = next(item for item in checks if item[1] == "proof: receipts")
    assert receipts_check[0] == "OK"
    assert "PROVED fresh" in receipts_check[2]

    evidence = proof_doctor.closeout_evidence(root)
    assert evidence is not None
    assert evidence["status"] == "PASS"
    assert evidence["targets"][0]["status"] == "PROVED"

    # proof show and proof runs still expose the sanity receipt.
    assert cli.main(["proof", "show", sanity_res.run_id, "--target", str(root)]) == 0
    assert "STATUS: SANITY_PASS" in capsys.readouterr().out
    assert cli.main(["proof", "runs", "--target", str(root), "--json"]) == 0
    runs_payload = json.loads(capsys.readouterr().out)
    assert any(row["status"] == "SANITY_PASS" for row in runs_payload["runs"])


def test_receipts_verify_rejects_invalid_resealed_sanity_receipt(tmp_path, capsys):
    root = _repo(tmp_path, sanity={"body_target": "src/ledger/mod.rs::Account::debit"})
    policy = proof_policy.load_policy(root)
    spec = policy.required_targets[0]
    res = proof_sanity.run_target_sanity(root, policy, spec, runner=_fake_runner())

    tampered = json.loads(res.receipt_path.read_text(encoding="utf-8"))
    tampered["sanity_failures"] = ["sneaky_failure"]
    tampered["digests"]["receipt_sha256"] = localio.canonical_json_digest(tampered, exclude_keys={"digests"})
    localio.write_json(res.receipt_path, tampered)

    assert cli.main(["receipts", "verify", "--target", str(root), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert any(item["check"] == "schema_validation" and item["status"] == "MISMATCH" for item in payload["artifacts"])


# ---------------------------------------------------------------------------
# CLI argument, --strict, --body-target, and --keep-temp tests
# ---------------------------------------------------------------------------


def test_cli_sanity_validation_strict_and_keep_temp(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path, sanity=None)
    real_run = subprocess.run

    def dispatch_subproc(argv, **kwargs):
        if argv and argv[0] == "git":
            return real_run(argv, **kwargs)
        if argv == ["cargo", "kani", "--version"]:
            return subprocess.CompletedProcess(argv, 0, "cargo-kani 0.61.0\n", "")
        if argv == ["rustc", "--version"]:
            return subprocess.CompletedProcess(argv, 0, "rustc 1.86.0 (abc 2026-01-01)\n", "")
        cwd = kwargs.get("cwd")
        if cwd is not None:
            cwd_path = Path(cwd)
            spec = (cwd_path / "proofs/balance.rs").read_text(encoding="utf-8")
            impl = (cwd_path / "src/ledger/mod.rs").read_text(encoding="utf-8")
            if proof_sanity.FALSE_CONTROL_MARKER in spec or proof_sanity.BODY_BREAK_MARKER in impl:
                return subprocess.CompletedProcess(argv, 1, FAILED_STDOUT, "")
        return subprocess.CompletedProcess(argv, 0, PROVED_STDOUT, "")

    monkeypatch.setattr(subprocess, "run", dispatch_subproc)

    # --body-target without target_id is rejected (exit 2).
    assert (
        cli.main(["proof", "sanity", "--body-target", "src/ledger/mod.rs::Account::debit", "--target", str(root)]) == 2
    )
    assert "requires an explicit target_id" in capsys.readouterr().err

    # Invalid --body-target is rejected (exit 2).
    assert cli.main(["proof", "sanity", "t1", "--body-target", "../bad.rs::f", "--target", str(root)]) == 2
    _ = capsys.readouterr()

    # --strict fails when body_target is missing (exit 1, SANITY_FAIL).
    assert cli.main(["proof", "sanity", "t1", "--strict", "--target", str(root), "--json"]) == 1
    strict_payload = json.loads(capsys.readouterr().out)
    assert strict_payload["status"] == "SANITY_FAIL"
    assert "missing_body_target" in strict_payload["sanity_failures"]

    # Text output prints TRUST BOUNDARY and ASSUMPTIONS before STATUS, and --keep-temp prints path to stderr.
    rc = cli.main(
        [
            "proof",
            "sanity",
            "t1",
            "--body-target",
            "src/ledger/mod.rs::Account::debit",
            "--keep-temp",
            "--target",
            str(root),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.out.index("TRUST BOUNDARY:") < captured.out.index("STATUS: SANITY_PASS")
    assert captured.out.index("ASSUMPTIONS:") < captured.out.index("STATUS: SANITY_PASS")
    kept_lines = [line for line in captured.err.splitlines() if line.startswith("kept temp workspace: ")]
    assert len(kept_lines) == 1
    kept_path = Path(kept_lines[0].split(": ", 1)[1].strip())
    assert kept_path.is_dir()
    # Clean up the preserved temp dir after asserting it existed.
    import shutil

    shutil.rmtree(kept_path, ignore_errors=True)
