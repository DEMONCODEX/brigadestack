"""Hermetic tests for the Kani proof adapter."""

from __future__ import annotations

import copy
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from brigade.proof.adapters import kani
from brigade.proof.policy import parse_policy_payload

SUCCESS_OUTPUT = """Checking harness ledger::proofs::balance_never_underflows...
SUMMARY:
 ** 0 of 12 failed
VERIFICATION:- SUCCESSFUL
"""

FAIL_OUTPUT = """Checking harness ledger::proofs::balance_never_underflows...
Check 1: ledger::proofs::balance_never_underflows.assertion.1
\t - Status: FAILED
\t - Description: "assertion failed: amount <= balance"
\t - Location: src/ledger/mod.rs:42:5
Failed Checks: assertion failed: amount <= balance
Counterexample:
  start = 0
  amount = 1
SUMMARY:
 ** 1 of 12 failed
VERIFICATION:- FAILED
"""

UNDETERMINED_OUTPUT = """Checking harness ledger::proofs::balance_never_underflows...
SUMMARY:
 ** 0 of 12 failed (4 undetermined)
VERIFICATION:- UNDETERMINED
"""

UNWIND_OUTPUT = """Checking harness ledger::proofs::balance_never_underflows...
Failed Checks: unwinding assertion loop 0
SUMMARY:
 ** 1 of 12 failed
VERIFICATION:- FAILED
"""


def _payload() -> dict[str, Any]:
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
                "harness": "ledger::proofs::balance_never_underflows",
                "package": "ledger",
                "spec_file": "proofs/balance.rs",
                "unwind_bound": {"mode": "explicit", "min": 4, "max": 8},
                "allowed_stubs": [],
                "allowed_assumptions": ["proofs/balance.rs:amount <= 100"],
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


def _target(tmp_path: Path, *, harness: str | None = None, impl: str = "pub fn ok() {}\n") -> tuple[Path, Any]:
    root = tmp_path / "crate"
    (root / "proofs").mkdir(parents=True)
    (root / "src").mkdir()
    (root / ".brigade").mkdir()
    (root / "proofs/balance.rs").write_text(
        harness
        or """#[kani::proof]
#[kani::unwind(6)]
fn balance_never_underflows() {
    let amount: u32 = kani::any();
    kani::assume(amount <= 100);
    assert!(amount <= 100);
}
""",
        encoding="utf-8",
    )
    (root / "src/mod.rs").write_text(impl, encoding="utf-8")
    (root / "Cargo.toml").write_text("[package]\nname = 'ledger'\n", encoding="utf-8")
    (root / "Cargo.lock").write_text("# lock\n", encoding="utf-8")
    (root / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.86.0"\n', encoding="utf-8")
    payload = _payload()
    policy = parse_policy_payload(payload)
    return root, policy


class FakeRunner:
    def __init__(
        self,
        *,
        kani_output: str = SUCCESS_OUTPUT,
        kani_exit: int = 0,
        kani_version: str = "cargo-kani 0.61.0",
        rust_version: str = "rustc 1.86.0 (abc 2025-01-01)",
        timeout: bool = False,
        missing_kani: bool = False,
        missing_rust: bool = False,
    ) -> None:
        self.kani_output = kani_output
        self.kani_exit = kani_exit
        self.kani_version = kani_version
        self.rust_version = rust_version
        self.timeout = timeout
        self.missing_kani = missing_kani
        self.missing_rust = missing_rust
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], *, timeout: float, cwd: Path) -> Any:
        self.calls.append(list(argv))
        if argv == ["cargo", "kani", "--version"]:
            if self.missing_kani:
                raise FileNotFoundError("cargo-kani")
            return SimpleNamespace(returncode=0, stdout=self.kani_version + "\n", stderr="")
        if argv == ["rustc", "--version"]:
            if self.missing_rust:
                raise FileNotFoundError("rustc")
            return SimpleNamespace(returncode=0, stdout=self.rust_version + "\n", stderr="")
        if argv == ["cargo", "clean"]:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if "kani" in argv:
            if self.timeout:
                raise subprocess.TimeoutExpired(argv, timeout, output=b"partial", stderr=b"")
            return SimpleNamespace(returncode=self.kani_exit, stdout=self.kani_output, stderr="")
        raise AssertionError(f"unexpected argv: {argv}")


def test_probe_versions_and_toolchain_channel(tmp_path):
    root, _ = _target(tmp_path)
    runner = FakeRunner()
    kani_info = kani.probe_kani_version(root, runner=runner)
    rust_info = kani.probe_rustc_version(root, runner=runner)
    assert kani_info.version == "0.61.0"
    assert rust_info.version == "1.86.0"
    assert kani.read_toolchain_channel(root / "rust-toolchain.toml") == "1.86.0"


def test_probe_missing_binary_raises_unavailable(tmp_path):
    root, _ = _target(tmp_path)
    with pytest.raises(kani.KaniUnavailableError):
        kani.probe_kani_version(root, runner=FakeRunner(missing_kani=True))
    with pytest.raises(kani.KaniUnavailableError):
        kani.probe_rustc_version(root, runner=FakeRunner(missing_rust=True))


def test_validate_effective_flags(tmp_path):
    _, policy = _target(tmp_path)
    flags = ["cargo", "kani", "--exact", "--harness", "h", "--package", "p", "--solver", "cadical"]
    assert kani.validate_effective_flags(flags, policy) == []
    assert any(
        "forbidden_flag" in v
        for v in kani.validate_effective_flags([*flags, "--cbmc-args=--no-unwinding-assertions"], policy)
    )
    assert any("forbidden_flag" in v for v in kani.validate_effective_flags([*flags, "--no-unwinding-checks"], policy))
    assert any("unapproved_unstable_flag" in v for v in kani.validate_effective_flags([*flags, "-Zfoo"], policy))
    assert any("missing_required_flag: --exact" in v for v in kani.validate_effective_flags(["cargo", "kani"], policy))


def test_audit_harness_allows_pinned_bound_and_assumption(tmp_path):
    root, policy = _target(tmp_path)
    spec = policy.required_targets[0]
    findings = kani.audit_harness_for_kani_attrs(
        root / "proofs/balance.rs", rel_path="proofs/balance.rs", policy=policy, target_spec=spec
    )
    assert findings.disallowed_bounds == []
    assert findings.disallowed_stubs == []
    assert findings.disallowed_assumptions == []
    assert findings.observed_bounds[0]["value"] == 6
    assert findings.observed_assumptions[0]["expression"] == "amount <= 100"


def test_audit_harness_rejects_disallowed_attrs(tmp_path):
    harness = """#[kani::proof]
#[kani::unwind(2)]
#[kani::stub(real_dep, fake_dep)]
#[kani::should_panic]
fn balance_never_underflows() {
    let amount: u32 = kani::any();
    kani::assume(amount < 9999);
}
"""
    root, policy = _target(tmp_path, harness=harness)
    findings = kani.audit_harness_for_kani_attrs(
        root / "proofs/balance.rs",
        rel_path="proofs/balance.rs",
        policy=policy,
        target_spec=policy.required_targets[0],
    )
    assert any("disallowed_unwind_bound: 2" in item for item in findings.disallowed_bounds)
    assert any("disallowed_stub: real_dep -> fake_dep" in item for item in findings.disallowed_stubs)
    assert any("disallowed_assumption: amount < 9999" in item for item in findings.disallowed_assumptions)
    assert findings.unapproved_should_panic


def test_audit_impl_sources_detects_backdoors(tmp_path):
    impl = """#[cfg(kani)]
pub fn hidden() { kani::assume(true); let x = kani::any::<u32>(); unsafe { let _ = x; } }
"""
    root, policy = _target(tmp_path, impl=impl)
    findings = kani.audit_impl_sources(root, policy)
    assert any("cfg_kani_in_impl" in f for f in findings)
    assert any("kani_assume_in_impl" in f for f in findings)
    assert any("kani_any_in_impl" in f for f in findings)
    assert any("unsafe_in_impl" in f for f in findings)


def test_audit_impl_allows_cfg_kani_when_policy_allows(tmp_path):
    impl = "#[cfg(kani)]\npub fn ok() {}\n"
    root, policy = _target(tmp_path, impl=impl)
    payload = copy.deepcopy(_payload())
    payload["assumptions"]["allow_cfg_kani_in_impl"] = True
    # Keep the same target files; parse payload directly.
    target = payload["required_targets"][0]
    assert target["id"] == "t1"
    allowed_policy = parse_policy_payload(payload)
    assert not any("cfg_kani_in_impl" in f for f in kani.audit_impl_sources(root, allowed_policy))


def test_parse_kani_output_cases():
    ok = kani.parse_kani_output(SUCCESS_OUTPUT)
    assert ok["harness_result"] == "successful"
    assert ok["checks_summary"].total == 12
    assert ok["checks_summary"].failed == 0
    failed = kani.parse_kani_output(FAIL_OUTPUT)
    assert failed["harness_result"] == "failed"
    assert failed["failed_checks"][0]["line"] == 42
    assert failed["counterexamples"]
    undetermined = kani.parse_kani_output(UNDETERMINED_OUTPUT)
    assert undetermined["harness_result"] == "undetermined"
    assert undetermined["checks_summary"].undetermined == 4
    unwind = kani.parse_kani_output(UNWIND_OUTPUT)
    assert unwind["harness_result"] == "failed"
    assert unwind["unwinding_failure"] is True
    missing = kani.parse_kani_output("error: no harness matched the filter foo\n")
    assert missing["missing_harness"] is True


def test_check_target_proved_writes_logs_and_receipt_fields(tmp_path):
    root, policy = _target(tmp_path)
    runner = FakeRunner()
    log_dir = root / ".brigade/proof/runs/run1"
    result = kani.check_target(root, policy, policy.required_targets[0], runner=runner, log_dir=log_dir)
    assert result.status == "PROVED"
    assert result.harness_result == "successful"
    assert result.trust_boundary == "bounded_code"
    assert "01-cargo-kani.stdout.log" in result.log_contents
    assert (log_dir / "01-cargo-kani.stdout.log").is_file()
    assert (log_dir / "01-cargo-kani.stderr.log").is_file()
    fields = result.to_receipt_fields()
    assert fields["checks_summary"]["succeeded"] == 12
    assert fields["checker"]["name"] == "kani"
    kani_calls = [call for call in runner.calls if call[:2] == ["cargo", "kani"] and "--version" not in call]
    assert kani_calls and kani_calls[0][:7] == [
        "cargo",
        "kani",
        "--exact",
        "--harness",
        "ledger::proofs::balance_never_underflows",
        "--package",
        "ledger",
    ]
    assert "--unwind" not in kani_calls[0]
    assert kani_calls[0][-2:] == ["--solver", "cadical"]


def test_check_target_policy_violation_overrides_exit_zero(tmp_path):
    root, policy = _target(tmp_path)
    (root / "src/mod.rs").write_text("#[cfg(kani)]\npub fn hack() {}\n", encoding="utf-8")
    result = kani.check_target(root, policy, policy.required_targets[0], runner=FakeRunner())
    assert result.status == "POLICY_VIOLATION"
    assert result.impl_backdoor_findings
    assert result.policy_violations


def test_check_target_failed_and_unreachable_and_timeout(tmp_path):
    root, policy = _target(tmp_path)
    failed = kani.check_target(
        root, policy, policy.required_targets[0], runner=FakeRunner(kani_output=FAIL_OUTPUT, kani_exit=1)
    )
    assert failed.status == "UNPROVED"
    assert failed.harness_result == "failed"
    timed = kani.check_target(root, policy, policy.required_targets[0], runner=FakeRunner(timeout=True))
    assert timed.status == "TIMEOUT"
    bad_ver = kani.check_target(
        root,
        policy,
        policy.required_targets[0],
        runner=FakeRunner(kani_version="cargo-kani 0.60.0"),
    )
    assert bad_ver.status == "POLICY_VIOLATION"
    assert any("kani_version_mismatch" in item for item in bad_ver.policy_violations)


def test_check_target_missing_harness_and_clean(tmp_path):
    root, policy = _target(tmp_path)
    runner = FakeRunner(kani_output="error: no harness matched the filter nope\n", kani_exit=1)
    missing = kani.check_target(root, policy, policy.required_targets[0], runner=runner)
    assert missing.status == "POLICY_VIOLATION"
    assert missing.missing_targets
    clean_runner = FakeRunner()
    cleaned = kani.check_target(root, policy, policy.required_targets[0], clean=True, runner=clean_runner)
    assert cleaned.status == "PROVED"
    assert cleaned.cache_mode == "clean"
    assert ["cargo", "clean"] in clean_runner.calls
    assert cleaned.commands[0]["argv"] == ["cargo", "clean"]


def test_check_target_missing_binary_raises(tmp_path):
    root, policy = _target(tmp_path)
    with pytest.raises(kani.KaniUnavailableError):
        kani.check_target(root, policy, policy.required_targets[0], runner=FakeRunner(missing_kani=True))


def test_check_target_skips_execution_on_policy_violation(tmp_path):
    harness = """#[kani::proof]
#[kani::unwind(2)]
fn balance_never_underflows() {}
"""
    root, policy = _target(tmp_path, harness=harness)
    runner = FakeRunner()
    result = kani.check_target(root, policy, policy.required_targets[0], runner=runner)
    assert result.status == "POLICY_VIOLATION"
    assert not any("--harness" in " ".join(call) for call in runner.calls)
    assert result.disallowed_bounds


def test_check_target_clean_creates_clean_logs(tmp_path):
    root, policy = _target(tmp_path)
    log_dir = root / "logs"
    kani.check_target(root, policy, policy.required_targets[0], clean=True, runner=FakeRunner(), log_dir=log_dir)
    assert (log_dir / "00-cargo-clean.stdout.log").is_file()
    assert (log_dir / "00-cargo-clean.stderr.log").is_file()


def test_harness_scoping_and_assume_tail_and_string_url(tmp_path):
    harness = """#[kani::proof]
#[kani::unwind(6)]
fn balance_never_underflows() {
    let url = "https://example.invalid";
    kani::assume(false)
}

#[kani::proof]
#[kani::unwind(99)]
#[kani::stub(real_dep, fake_dep)]
fn other_harness() {
    kani::assume(false);
}
"""
    root, policy = _target(tmp_path, harness=harness)
    findings = kani.audit_harness_for_kani_attrs(
        root / "proofs/balance.rs",
        rel_path="proofs/balance.rs",
        policy=policy,
        target_spec=policy.required_targets[0],
    )
    # Only target harness's attributes/assumptions apply; the other harness has
    # invalid unwind/stub/assume that must not cross-contaminate this target.
    assert [b["value"] for b in findings.observed_bounds] == [6]
    assert findings.disallowed_bounds == []
    assert findings.disallowed_stubs == []
    # Tail expression assume without semicolon is still observed and rejected.
    assert findings.observed_assumptions
    assert any("false" in item["expression"] for item in findings.observed_assumptions)
    assert findings.disallowed_assumptions


def test_impl_url_string_does_not_hide_cfg_kani(tmp_path):
    impl = 'let _ = "https://"; #[cfg(kani)] fn bypass() {}\n'
    root, policy = _target(tmp_path, impl=impl)
    findings = kani.audit_impl_sources(root, policy)
    assert any("cfg_kani_in_impl" in item for item in findings)


def test_check_target_compile_error_stderr_only_is_unproved(tmp_path):
    root, policy = _target(tmp_path)
    result = kani.check_target(
        root,
        policy,
        policy.required_targets[0],
        runner=FakeRunner(kani_output="", kani_exit=101),
    )
    assert result.status == "UNPROVED"
    assert result.missing_targets == []


def test_check_target_missing_explicit_unwind_is_policy_violation(tmp_path):
    harness = """#[kani::proof]
fn balance_never_underflows() {}
"""
    root, policy = _target(tmp_path, harness=harness)
    result = kani.check_target(root, policy, policy.required_targets[0], runner=FakeRunner())
    assert result.status == "POLICY_VIOLATION"
    assert any("missing_unwind_bound" in item for item in result.disallowed_bounds)


def test_audit_impl_sources_scoped_allowance_allows_only_listed_paths(tmp_path):
    root, _base_policy = _target(tmp_path, impl="pub fn clean(x: u32) -> u32 { x }\n")
    (root / "src/fsio.rs").write_text("pub fn lock() { unsafe { let _ = 1; } }\n", encoding="utf-8")
    (root / "src/other.rs").write_text("pub fn other() { unsafe { let _ = 2; } }\n", encoding="utf-8")

    # Policy allowing unsafe ONLY in src/fsio.rs
    raw = _payload()
    raw["assumptions"]["audit_allowances"] = [
        {
            "rule": "unsafe_in_impl",
            "paths": ["src/fsio.rs"],
            "reason": "Audited POSIX flock wrapper.",
        }
    ]
    scoped_policy = parse_policy_payload(raw)

    # Disallowed path (src/other.rs) STILL fails!
    findings, applied = kani.audit_impl_sources_detailed(root, scoped_policy)
    assert any("unsafe_in_impl: src/other.rs:" in item for item in findings)
    assert not any("src/fsio.rs" in item for item in findings)
    assert len(applied) == 1
    assert applied[0]["rule"] == "unsafe_in_impl"
    assert applied[0]["path"] == "src/fsio.rs"
    assert applied[0]["reason"] == "Audited POSIX flock wrapper."

    # Remove disallowed unsafe -> check_target PROVED and records applied_audit_allowances on receipt
    (root / "src/other.rs").write_text("pub fn other() -> u32 { 2 }\n", encoding="utf-8")
    result = kani.check_target(root, scoped_policy, scoped_policy.required_targets[0], runner=FakeRunner())
    assert result.status == "PROVED"
    assert len(result.applied_audit_allowances) == 1
    fields = result.to_receipt_fields()
    assert fields["applied_audit_allowances"][0]["path"] == "src/fsio.rs"

    # Legacy policy without audit_allowances still flags src/fsio.rs
    legacy_policy = parse_policy_payload(_payload())
    legacy_findings = kani.audit_impl_sources(root, legacy_policy)
    assert any("unsafe_in_impl: src/fsio.rs:" in item for item in legacy_findings)


def test_audit_impl_sources_scoped_kani_assume_does_not_trip_kani_api_in_impl(tmp_path):
    root, _base_policy = _target(tmp_path, impl="pub fn clean(x: u32) -> u32 { x }\n")
    (root / "src/precond.rs").write_text("pub fn f(x: u32) { kani::assume(x > 0); }\n", encoding="utf-8")
    raw = _payload()
    raw["assumptions"]["audit_allowances"] = [
        {"rule": "kani_assume_in_impl", "paths": ["src/precond.rs"], "reason": "Audited invariant."}
    ]
    pol = parse_policy_payload(raw)
    findings, applied = kani.audit_impl_sources_detailed(root, pol)
    assert findings == []
    assert len(applied) == 1
    assert applied[0]["rule"] == "kani_assume_in_impl"
    # Non-assume Kani calls in the same file are still blocked
    (root / "src/precond.rs").write_text("pub fn f() -> u32 { kani::assume(true); kani::any() }\n", encoding="utf-8")
    findings2, _ = kani.audit_impl_sources_detailed(root, pol)
    assert any("kani_any_in_impl" in item for item in findings2)
    assert any("kani_api_in_impl" in item for item in findings2)
