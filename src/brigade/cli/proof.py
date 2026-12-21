"""brigade proof command group."""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from .. import outcome, outcome_cmd
from ..proof import adapters as proof_adapters
from ..proof import challenge as proof_challenge
from ..proof import doctor as proof_doctor
from ..proof import policy as proof_policy
from ..proof import receipt as proof_receipt
from ..proof import sanity as proof_sanity
from ..proof import summary as proof_summary


def register(sub: argparse._SubParsersAction) -> None:
    p_proof = sub.add_parser("proof", help="Run and gate proof-engineering checks (Kani and Lean 4).")
    proof_sub = p_proof.add_subparsers(dest="proof_command", metavar="<proof-command>")
    proof_sub.required = True

    p_check = proof_sub.add_parser("check", help="Run one proof target (or all required targets) and write a receipt.")
    p_check.add_argument("target_id", nargs="?", help="Required target/harness id. Omit to check all targets.")
    p_check.add_argument("--target", "-t", type=Path, default=Path("."), help="Repository/workspace path.")
    p_check.add_argument("--policy-base", default=None, help="Git base ref for locked spec/config comparison.")
    p_check.add_argument(
        "--allow-bootstrap",
        action="store_true",
        help="Allow first-time policy bootstrap when base ref lacks .brigade/proof-policy.json.",
    )
    p_check.add_argument(
        "--allow-repin",
        action="store_true",
        help="Explicitly allow intentional human re-pin of locked policy/spec/config files.",
    )
    p_check.add_argument("--timeout", type=int, default=None, help="Per-target timeout in seconds.")
    p_check.add_argument(
        "--clean", action="store_true", help="Run clean build (cargo clean / lake clean) before checking."
    )
    p_check.add_argument("--capture", default=None, help="Append outcome signal for this skill/card id.")
    p_check.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    p_check.set_defaults(func=dispatch)

    p_gate = proof_sub.add_parser("gate", help="Fail closed unless every required harness has a fresh PROVED receipt.")
    p_gate.add_argument("--target", "-t", type=Path, default=Path("."), help="Repository/workspace path.")
    p_gate.add_argument("--policy-base", default=None, help="Git base ref for locked spec/config comparison.")
    p_gate.add_argument(
        "--allow-bootstrap",
        action="store_true",
        help="Allow first-time policy bootstrap when base ref lacks .brigade/proof-policy.json.",
    )
    p_gate.add_argument(
        "--allow-repin",
        action="store_true",
        help="Explicitly allow intentional human re-pin of locked policy/spec/config files.",
    )
    p_gate.add_argument(
        "--verify-fresh", action="store_true", help="Run checks for all required targets before gating."
    )
    p_gate.add_argument("--allow-dirty", action="store_true", help="Allow a dirty worktree (local dry runs only).")
    p_gate.add_argument("--format", choices=("text", "markdown"), default="text", help="Output format.")
    p_gate.add_argument(
        "--summary-out",
        type=Path,
        default=None,
        help="Atomically write the markdown trust summary to PATH (e.g. GITHUB_STEP_SUMMARY).",
    )
    p_gate.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    p_gate.set_defaults(func=dispatch)

    p_show = proof_sub.add_parser("show", help="Show one proof receipt.")
    p_show.add_argument("run_id", nargs="?", default="latest", help="Run id, prefix, or 'latest'.")
    p_show.add_argument("--target", "-t", type=Path, default=Path("."), help="Repository/workspace path.")
    p_show.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    p_show.set_defaults(func=dispatch)

    p_runs = proof_sub.add_parser("runs", help="List local proof receipts.")
    p_runs.add_argument("--target", "-t", type=Path, default=Path("."), help="Repository/workspace path.")
    p_runs.add_argument("--limit", type=int, default=20, help="Maximum receipts to show.")
    p_runs.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    p_runs.set_defaults(func=dispatch)

    p_challenge = proof_sub.add_parser(
        "challenge", help="Record a SPEC_CHALLENGE receipt + handoff without editing locked harnesses."
    )
    p_challenge.add_argument("target_id", help="Required target id being challenged.")
    p_challenge.add_argument("--summary", required=True, help="Concise challenge summary / proposed spec issue.")
    p_challenge.add_argument(
        "--witness-cmd", required=True, help="Reproducible witness command (run with shell=False)."
    )
    p_challenge.add_argument("--target", "-t", type=Path, default=Path("."), help="Repository/workspace path.")
    p_challenge.add_argument("--timeout", type=int, default=120, help="Witness command timeout in seconds.")
    p_challenge.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    p_challenge.set_defaults(func=dispatch)

    p_doctor = proof_sub.add_parser("doctor", help="Check proof policy, locks, toolchain pins, and receipt freshness.")
    p_doctor.add_argument("--target", "-t", type=Path, default=Path("."), help="Repository/workspace path.")
    p_doctor.add_argument("--policy-base", default=None, help="Git base ref for locked spec/config comparison.")
    p_doctor.add_argument(
        "--allow-bootstrap",
        action="store_true",
        help="Validate first-time policy bootstrap when base ref lacks .brigade/proof-policy.json.",
    )
    p_doctor.add_argument(
        "--allow-repin",
        action="store_true",
        help="Validate intentional human re-pin of locked policy/spec/config files.",
    )
    p_doctor.add_argument(
        "--offline", action="store_true", help="Skip checker toolchain version probes (static toolchain check only)."
    )
    p_doctor.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    p_doctor.set_defaults(func=dispatch)

    p_ci_init = proof_sub.add_parser("ci-init", help="Install the proof-gate GitHub Actions workflow template.")
    p_ci_init.add_argument("--target", "-t", type=Path, default=Path("."), help="Repository/workspace path.")
    p_ci_init.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Workflow destination relative to target (default .github/workflows/proof-gate.yml).",
    )
    p_ci_init.add_argument("--force", action="store_true", help="Overwrite an existing workflow file.")
    p_ci_init.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    p_ci_init.set_defaults(func=dispatch)

    p_sanity = proof_sub.add_parser(
        "sanity", help="Run isolated reachability, false-control, and body-break sanity checks."
    )
    p_sanity.add_argument("target_id", nargs="?", help="Required target/harness id. Omit to check all targets.")
    p_sanity.add_argument("--target", "-t", type=Path, default=Path("."), help="Repository/workspace path.")
    p_sanity.add_argument(
        "--body-target",
        default=None,
        metavar="REL_PATH::FN",
        help="Override target.sanity.body_target for a single target run.",
    )
    p_sanity.add_argument("--timeout", type=int, default=None, help="Per-command timeout in seconds.")
    p_sanity.add_argument(
        "--strict", action="store_true", help="Fail with SANITY_FAIL if body_target is missing for any target."
    )
    p_sanity.add_argument(
        "--keep-temp", action="store_true", help="Keep the isolated temp workspace and print its path to stderr."
    )
    p_sanity.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    p_sanity.set_defaults(func=dispatch)


def dispatch(args: argparse.Namespace) -> int:
    if args.proof_command == "check":
        return _cmd_check(args)
    if args.proof_command == "gate":
        return _cmd_gate(args)
    if args.proof_command == "show":
        return _cmd_show(args)
    if args.proof_command == "runs":
        return _cmd_runs(args)
    if args.proof_command == "challenge":
        return _cmd_challenge(args)
    if args.proof_command == "doctor":
        return _cmd_doctor(args)
    if args.proof_command == "ci-init":
        return _cmd_ci_init(args)
    if args.proof_command == "sanity":
        return _cmd_sanity(args)
    args._brigade_parser.error(f"unknown proof command: {args.proof_command}")
    return 2


def _resolve_target(path: Path) -> Path | None:
    target = path.expanduser().resolve()
    if not target.is_dir():
        print(f"error: --target is not a directory: {target}", file=sys.stderr)
        return None
    return target


def _load_policy_or_error(target: Path) -> proof_policy.ProofPolicy | None:
    try:
        return proof_policy.load_policy(target)
    except proof_policy.ProofPolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return None


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _assumption_summary(doc: dict[str, Any]) -> str:
    raw_checker = doc.get("checker")
    checker: dict[str, Any] = raw_checker if isinstance(raw_checker, dict) else {}
    axioms = doc.get("observed_axioms") or []
    assumptions = doc.get("observed_assumptions") or []
    flags = [item for item in doc.get("disallowed_flags") or []]
    applied_allowances = doc.get("applied_audit_allowances") or []
    if checker.get("name") == "lean4":
        kr = checker.get("kernel_recheck")
        kr_status = kr.get("status") if isinstance(kr, dict) else "unknown"
        disallowed_ax = doc.get("disallowed_axioms") or []
        parts = [
            f"axioms={axioms or 'none'}",
            f"assumptions={assumptions or 'none'}",
            f"kernel_recheck={kr_status}",
            f"disallowed_axioms={disallowed_ax or 'none'}",
            f"violations={flags or 'none'}",
        ]
        if applied_allowances:
            parts.append(f"audit_allowances={applied_allowances}")
        return "; ".join(parts)
    bounds = doc.get("observed_bounds") or []
    stubs = doc.get("observed_stubs") or []
    raw_solver = checker.get("solver")
    solver: dict[str, Any] = raw_solver if isinstance(raw_solver, dict) else {}
    unwinding = checker.get("unwinding_assertions_enabled")
    reach = checker.get("assertion_reach_checks_enabled")
    parts = [
        f"bounds={bounds or 'none'}",
        f"stubs={stubs or 'none'}",
        f"assumptions={assumptions or 'none'}",
        f"axioms={axioms or 'none'}",
        f"solver={solver or 'unknown'}",
        f"unwinding_assertions={unwinding}",
        f"reach_checks={reach}",
        f"violations={flags or 'none'}",
    ]
    if applied_allowances:
        parts.append(f"audit_allowances={applied_allowances}")
    return "; ".join(parts)


def _resolve_policy_base(target: Path, explicit: str | None) -> str:
    return proof_doctor.resolve_policy_base(target, explicit)


def _lock_check_for_target(
    target: Path,
    policy: proof_policy.ProofPolicy,
    *,
    policy_base: str | None = None,
    allow_bootstrap: bool = False,
    allow_repin: bool = False,
) -> tuple[proof_policy.LockCheckResult | None, list[str]]:
    try:
        base = _resolve_policy_base(target, policy_base)
        lock = proof_policy.lock_violations(
            target,
            policy,
            base_ref=base,
            allow_bootstrap=allow_bootstrap,
            allow_repin=allow_repin,
        )
    except proof_policy.ProofPolicyError as exc:
        return None, [f"lock_check_failed: {exc}"]
    return lock, []


def _run_target_check(
    target: Path,
    policy: proof_policy.ProofPolicy,
    spec: proof_policy.TargetSpec,
    *,
    timeout: int | None = None,
    clean: bool = False,
    policy_base: str | None = None,
    allow_bootstrap: bool = False,
    allow_repin: bool = False,
) -> tuple[dict[str, Any], Path, int]:
    started_at = _now_iso()
    run_id = f"{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}-proof-{policy.checker.name}-{uuid4().hex[:6]}"
    run_dir = proof_receipt.run_dir(target, run_id)
    run_dir.mkdir(parents=True, exist_ok=True)
    digests_before = proof_policy.policy_digests(target, policy)
    git_before = proof_policy.git_identity(target)
    adapter = proof_adapters.get_adapter(policy.checker.name)
    result = adapter.check_target(
        target,
        policy,
        spec,
        timeout_seconds=timeout,
        clean=clean,
        log_dir=run_dir,
    )
    lock, lock_errors = _lock_check_for_target(
        target,
        policy,
        policy_base=policy_base,
        allow_bootstrap=allow_bootstrap,
        allow_repin=allow_repin,
    )
    spec_violations = list(lock.spec_violations) if lock is not None else []
    build_violations = list(lock.build_config_violations) if lock is not None else []
    policy_violations = (list(lock.policy_violations) if lock is not None else []) + lock_errors
    policy_violations.extend(proof_policy.build_config_coverage_violations(target, policy))
    payload = result.to_receipt_fields()
    payload["started_at"] = started_at
    payload["completed_at"] = _now_iso()
    if policy.checker.name == "lean4":
        payload["module"] = spec.module
        payload["declarations"] = list(spec.declarations)
    else:
        payload["harness"] = spec.harness
    payload["package"] = spec.package
    payload["trust_boundary"] = policy.trust_boundary
    payload["trust_boundary_note"] = policy.trust_boundary_note
    repro_cmd = ["brigade", "proof", "check", spec.id, "--target", "."]
    if policy_base:
        repro_cmd.extend(["--policy-base", policy_base])
    if allow_bootstrap:
        repro_cmd.append("--allow-bootstrap")
    elif allow_repin:
        repro_cmd.append("--allow-repin")
    payload["repro_cmd"] = repro_cmd
    if lock is not None and lock.bootstrap:
        payload["bootstrap"] = True
        payload["lock_mode"] = "bootstrap"
        if lock.changed_locked_files:
            payload["changed_locked_files"] = list(lock.changed_locked_files)
    elif lock is not None and lock.repin:
        payload["repin"] = True
        payload["lock_mode"] = "repin"
        if lock.changed_locked_files:
            payload["changed_locked_files"] = list(lock.changed_locked_files)
    spec_violations = list(payload.get("spec_lock_violations") or []) + spec_violations
    build_violations = list(payload.get("build_config_violations") or []) + build_violations
    policy_violations = list(payload.get("policy_violations") or []) + policy_violations
    payload["spec_lock_violations"] = spec_violations
    payload["build_config_violations"] = build_violations
    payload["policy_violations"] = policy_violations
    status = result.status
    if spec_violations or build_violations or policy_violations:
        status = "POLICY_VIOLATION"
        payload["status"] = status
    digests_input = proof_policy.policy_digests(target, policy)
    git = proof_policy.git_identity(target)
    if (
        digests_input != digests_before
        or git.get("head") != git_before.get("head")
        or git.get("tree_fingerprint") != git_before.get("tree_fingerprint")
    ):
        policy_violations.append("tree_changed_during_check")
        status = "POLICY_VIOLATION"
        payload["status"] = status
        payload["policy_violations"] = policy_violations
    doc = proof_receipt.build_receipt(
        payload,
        run_id=run_id,
        target_id=spec.id,
        status=status,
        digests_input=digests_input,
        git=git,
    )
    path = proof_receipt.write_receipt(target, doc)
    return doc, path, 0 if doc.get("status") == "PROVED" else 1


def _print_banner(doc: dict[str, Any]) -> None:
    print(f"TRUST BOUNDARY: {doc.get('trust_boundary', 'bounded_code')}")
    print(f"ASSUMPTIONS: {_assumption_summary(doc)}")
    print(f"STATUS: {doc.get('status')}")


def _capture_outcome(target: Path, artifact_id: str, doc: dict[str, Any], path: Path) -> None:
    signal = 1 if doc.get("status") == "PROVED" else -1
    try:
        record = outcome.OutcomeRecord(
            artifact_id=artifact_id,
            artifact_kind="skill",
            task_id=str(doc.get("target_id") or ""),
            source="proof",
            signal_value=signal,
            evidence_ref=str(path.relative_to(target)),
            ts=_now_iso(),
        )
        outcome_cmd.append_records(target, [record])
    except Exception as exc:  # capture should never hide the proof result
        print(f"warning: outcome capture failed: {exc}", file=sys.stderr)


def _cmd_check(args: argparse.Namespace) -> int:
    target = _resolve_target(args.target)
    if target is None:
        return 2
    if args.allow_bootstrap and args.allow_repin:
        print("error: --allow-bootstrap and --allow-repin are mutually exclusive", file=sys.stderr)
        return 2
    policy = _load_policy_or_error(target)
    if policy is None:
        return 2
    if args.timeout is not None and args.timeout < 1:
        print("error: --timeout must be >= 1", file=sys.stderr)
        return 2
    if args.target_id:
        try:
            targets = [proof_policy.get_target(policy, args.target_id)]
        except proof_policy.ProofPolicyError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        targets = list(policy.required_targets)
    if not targets:
        print("error: policy has no required_targets", file=sys.stderr)
        return 2
    results: list[dict[str, Any]] = []
    exit_code = 0
    for spec in targets:
        try:
            doc, path, code = _run_target_check(
                target,
                policy,
                spec,
                timeout=args.timeout,
                clean=args.clean,
                policy_base=args.policy_base,
                allow_bootstrap=args.allow_bootstrap,
                allow_repin=args.allow_repin,
            )
        except proof_adapters.CheckerUnavailableError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except (ValueError, proof_policy.ProofPolicyError, proof_receipt.ProofReceiptError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        exit_code = max(exit_code, code)
        if args.capture:
            _capture_outcome(target, args.capture, doc, path)
        result_view: dict[str, Any] = {
            "run_id": doc.get("run_id"),
            "target_id": doc.get("target_id"),
            "status": doc.get("status"),
            "harness_result": doc.get("harness_result"),
            "trust_boundary": doc.get("trust_boundary"),
            "receipt": str(path.relative_to(target)),
            "observed_bounds": doc.get("observed_bounds"),
            "observed_stubs": doc.get("observed_stubs"),
            "observed_assumptions": doc.get("observed_assumptions"),
            "observed_axioms": doc.get("observed_axioms"),
            "applied_audit_allowances": doc.get("applied_audit_allowances") or [],
            "policy_violations": doc.get("policy_violations"),
        }
        if doc.get("bootstrap"):
            result_view["bootstrap"] = True
            result_view["lock_mode"] = "bootstrap"
        elif doc.get("repin"):
            result_view["repin"] = True
            result_view["lock_mode"] = "repin"
        results.append(result_view)
        if not args.json:
            _print_banner(doc)
            if doc.get("bootstrap"):
                print("lock_mode: bootstrap")
            elif doc.get("repin"):
                print("lock_mode: repin (human review required)")
            print(f"proof run: {doc.get('run_id')}")
            target_label = doc.get("harness") or doc.get("module")
            print(f"target: {doc.get('target_id')} ({target_label})")
            print(f"receipt: {path.relative_to(target)}")
            if doc.get("failed_checks"):
                print(f"failed checks: {len(doc.get('failed_checks') or [])}")
            for field in ("spec_lock_violations", "build_config_violations", "policy_violations"):
                for violation in doc.get(field) or []:
                    print(f"violation: {violation}")
    if args.json:
        print(json.dumps({"target": str(target), "results": results}, indent=2, sort_keys=True))
    return exit_code


def _cmd_gate(args: argparse.Namespace) -> int:
    target = _resolve_target(args.target)
    if target is None:
        return 2
    if args.allow_bootstrap and args.allow_repin:
        print("error: --allow-bootstrap and --allow-repin are mutually exclusive", file=sys.stderr)
        return 2
    if args.allow_bootstrap and args.allow_dirty:
        print(
            "error: --allow-bootstrap requires a clean committed worktree (cannot combine with --allow-dirty)",
            file=sys.stderr,
        )
        return 2
    policy = _load_policy_or_error(target)
    if policy is None:
        return 2
    failures: list[str] = []
    failures.extend(proof_policy.policy_tracked_violations(target, policy))
    try:
        base_ref = _resolve_policy_base(target, args.policy_base)
    except proof_policy.ProofPolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    lock_mode = "strict"
    is_bootstrap = False
    is_repin = False
    changed_locked_files: list[dict[str, str]] = []
    try:
        lock = proof_policy.lock_violations(
            target,
            policy,
            base_ref=base_ref,
            allow_bootstrap=args.allow_bootstrap,
            allow_repin=args.allow_repin,
        )
        lock_mode = lock.mode
        is_bootstrap = lock.bootstrap
        is_repin = lock.repin
        changed_locked_files = list(lock.changed_locked_files)
        failures.extend(lock.violations())
    except proof_policy.ProofPolicyError as exc:
        failures.append(f"lock_check_failed: {exc}")
    failures.extend(proof_policy.build_config_coverage_violations(target, policy))
    git = proof_policy.git_identity(target)
    dirty = [path for path in (git.get("dirty_paths") or []) if not path.startswith(".brigade/")]
    dry_run_dirty = bool(args.allow_dirty and policy.gate.require_clean_worktree and dirty)
    if (policy.gate.require_clean_worktree or args.allow_bootstrap) and not args.allow_dirty and dirty:
        failures.append("dirty_worktree: " + ", ".join(dirty))
    if args.verify_fresh:
        if dirty and not args.allow_dirty:
            failures.append("verify_fresh_requires_clean_worktree")
        else:
            for spec in policy.required_targets:
                try:
                    _doc, _path, code = _run_target_check(
                        target,
                        policy,
                        spec,
                        clean=policy.gate.clean_build_for_gate,
                        policy_base=base_ref,
                        allow_bootstrap=args.allow_bootstrap,
                        allow_repin=args.allow_repin,
                    )
                except proof_adapters.CheckerUnavailableError as exc:
                    print(f"error: {exc}", file=sys.stderr)
                    return 2
                except (ValueError, proof_policy.ProofPolicyError, proof_receipt.ProofReceiptError) as exc:
                    print(f"error: {exc}", file=sys.stderr)
                    return 2
                if code != 0:
                    failures.append(f"fresh_check_failed: {spec.id}")
    digests = proof_policy.policy_digests(target, policy)
    git_after = proof_policy.git_identity(target)
    target_reports: list[dict[str, Any]] = []
    for spec in policy.required_targets:
        try:
            payload = proof_receipt.latest_receipt(target, target_id=spec.id, exclude_kinds=("sanity",))
        except proof_receipt.ProofReceiptError as exc:
            failures.append(f"receipt_invalid: {spec.id}: {exc}")
            target_reports.append({"target_id": spec.id, "status": "INVALID", "fresh": False, "harness_result": None})
            continue
        if payload is None:
            failures.append(f"missing_receipt: {spec.id}")
            target_reports.append({"target_id": spec.id, "status": "MISSING", "fresh": False, "harness_result": None})
            continue
        status = payload.get("status")
        if status != "PROVED":
            if status == "SPEC_CHALLENGE":
                failures.append(
                    f"spec_challenge: {spec.id} is in SPEC_CHALLENGE; human must review and re-pin the harness/policy"
                )
            else:
                failures.append(f"not_proved: {spec.id} status={status}")
        freshness = proof_receipt.evaluate_freshness(
            payload,
            current_digests=digests,
            current_git=git_after,
            target=target,
        )
        if not freshness["fresh"]:
            failures.append(f"stale_receipt: {spec.id}: {', '.join(freshness['stale_fields'])}")
        if policy.gate.clean_build_for_gate and payload.get("cache_mode") != "clean":
            failures.append(f"clean_build_required: {spec.id} receipt cache_mode={payload.get('cache_mode')}")
        raw_checker = payload.get("checker")
        checker: dict[str, Any] = raw_checker if isinstance(raw_checker, dict) else {}
        kernel_recheck = checker.get("kernel_recheck")
        if policy.checker.name == "lean4" and policy.checker.kernel_recheck.required_for_gate:
            if not isinstance(kernel_recheck, dict) or kernel_recheck.get("status") != "pass":
                failures.append(f"kernel_recheck_required: {spec.id}")
        target_reports.append(
            {
                "target_id": spec.id,
                "status": status,
                "fresh": freshness["fresh"],
                "harness_result": payload.get("harness_result"),
                "run_id": payload.get("run_id"),
                "stale_fields": freshness["stale_fields"],
                "cache_mode": payload.get("cache_mode"),
                "observed_bounds": payload.get("observed_bounds") or [],
                "observed_stubs": payload.get("observed_stubs") or [],
                "observed_assumptions": payload.get("observed_assumptions") or [],
                "observed_axioms": payload.get("observed_axioms") or [],
                "applied_audit_allowances": payload.get("applied_audit_allowances") or [],
                "unwinding_assertions_enabled": checker.get("unwinding_assertions_enabled"),
                "assertion_reach_checks_enabled": checker.get("assertion_reach_checks_enabled"),
                "kernel_recheck": kernel_recheck if isinstance(kernel_recheck, dict) else None,
            }
        )
    if dry_run_dirty and not failures:
        gate_status = "DRY_RUN_PASS"
    else:
        gate_status = "PASS" if not failures else "FAIL"
    if policy.checker.name == "lean4":
        checker_report: dict[str, Any] = {
            "name": policy.checker.name,
            "pinned_version": policy.checker.pinned_version,
            "toolchain_file": policy.checker.toolchain_file,
            "kernel_recheck": {
                "tool": policy.checker.kernel_recheck.tool,
                "required_for_gate": policy.checker.kernel_recheck.required_for_gate,
            },
        }
    else:
        checker_report = {
            "name": policy.checker.name,
            "pinned_version": policy.checker.pinned_version,
            "rust_toolchain_version": policy.checker.rust_toolchain_version,
            "solver": policy.checker.solver,
        }
    configured_allowances = proof_policy.serialize_audit_allowances(policy)
    report = {
        "target": str(target),
        "trust_boundary": policy.trust_boundary,
        "trust_boundary_note": policy.trust_boundary_note,
        "checker": checker_report,
        "status": gate_status,
        "failures": failures,
        "targets": target_reports,
        "policy_base": base_ref,
        "lock_mode": lock_mode,
        "bootstrap": is_bootstrap,
        "repin": is_repin,
        "changed_locked_files": changed_locked_files,
        "configured_audit_allowances": configured_allowances,
    }
    if args.summary_out is not None:
        try:
            proof_summary.write_gate_summary(args.summary_out, report)
        except OSError as exc:
            print(f"error: failed to write proof summary: {exc}", file=sys.stderr)
            return 2
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if gate_status == "PASS" else 1
    if args.format == "markdown":
        print(proof_summary.render_gate_markdown(report))
        return 0 if gate_status == "PASS" else 1
    print(f"TRUST BOUNDARY: {policy.trust_boundary}")
    print(f"ASSUMPTIONS: policy={policy.trust_boundary_note}")
    if is_bootstrap:
        print(
            f"LOCK MODE: bootstrap (base ref {base_ref} lacks {proof_policy.POLICY_PATH_REL}; "
            f"{len(changed_locked_files)} newly added locked file(s))"
        )
    elif is_repin:
        print(f"LOCK MODE: repin (intentional re-pin against {base_ref}; human review required)")
        for item in changed_locked_files:
            print(f"  locked {item['change']} ({item['kind']}): {item['path']}")
    if configured_allowances:
        rendered_allowances = "; ".join(
            f"{entry['rule']} -> {', '.join(entry['paths'])}" for entry in configured_allowances
        )
        print(f"AUDIT ALLOWANCES: {rendered_allowances}")
    for item in target_reports:
        print(f"- {item['target_id']}: {item.get('status')} fresh={item.get('fresh')}")
        print(
            "  "
            + _assumption_summary(
                {
                    "observed_bounds": item.get("observed_bounds") or [],
                    "observed_stubs": item.get("observed_stubs") or [],
                    "observed_assumptions": item.get("observed_assumptions") or [],
                    "observed_axioms": item.get("observed_axioms") or [],
                    "applied_audit_allowances": item.get("applied_audit_allowances") or [],
                    "checker": {
                        "name": policy.checker.name,
                        "unwinding_assertions_enabled": item.get("unwinding_assertions_enabled"),
                        "assertion_reach_checks_enabled": item.get("assertion_reach_checks_enabled"),
                        "kernel_recheck": item.get("kernel_recheck"),
                    },
                }
            )
        )
    if failures:
        print("GATE: FAIL")
        for failure in failures:
            print(f"  {failure}")
        return 1
    if dry_run_dirty:
        print("GATE: DRY-RUN PASS (not mergeable; dirty worktree)")
        return 1
    print("STATUS: PROVED")
    print("GATE: PASS")
    return 0


def _resolve_run_id(target: Path, requested: str) -> str | None:
    if requested == "latest":
        payload = proof_receipt.latest_receipt(target)
        return str(payload.get("run_id")) if payload else None
    run_ids = proof_receipt.list_run_ids(target)
    if requested in run_ids:
        return requested
    matches = [run_id for run_id in run_ids if run_id.startswith(requested)]
    if len(matches) == 1:
        return matches[0]
    return None


def _cmd_show(args: argparse.Namespace) -> int:
    target = _resolve_target(args.target)
    if target is None:
        return 2
    try:
        run_id = _resolve_run_id(target, args.run_id)
        if run_id is None:
            print(f"error: proof receipt not found: {args.run_id}", file=sys.stderr)
            return 1
        payload = proof_receipt.load_receipt(target, run_id)
    except proof_receipt.ProofReceiptError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    print(f"proof run: {payload.get('run_id')}")
    print(f"TRUST BOUNDARY: {payload.get('trust_boundary')}")
    print(f"ASSUMPTIONS: {_assumption_summary(payload)}")
    print(f"STATUS: {payload.get('status')}")
    print(f"target: {payload.get('target_id')}")
    print(f"harness_result: {payload.get('harness_result')}")
    print(f"receipt: {proof_receipt.receipt_path(target, run_id).relative_to(target)}")
    return 0


def _cmd_runs(args: argparse.Namespace) -> int:
    target = _resolve_target(args.target)
    if target is None:
        return 2
    if args.limit < 1:
        print("error: --limit must be >= 1", file=sys.stderr)
        return 2
    rows: list[dict[str, Any]] = []
    for path in proof_receipt.list_receipt_paths(target):
        try:
            payload = proof_receipt.load_receipt(target, path.parent.name)
        except proof_receipt.ProofReceiptError:
            continue
        rows.append(
            {
                "run_id": payload.get("run_id"),
                "target_id": payload.get("target_id"),
                "status": payload.get("status"),
                "trust_boundary": payload.get("trust_boundary"),
                "started_at": payload.get("started_at"),
                "completed_at": payload.get("completed_at"),
            }
        )
    rows.sort(key=lambda item: str(item.get("started_at") or item.get("run_id") or ""), reverse=True)
    rows = rows[: args.limit]
    if args.json:
        print(json.dumps({"target": str(target), "runs": rows}, indent=2, sort_keys=True))
        return 0
    if not rows:
        print("proof runs: none")
        return 0
    for row in rows:
        print(f"{row['run_id']}  {row['target_id']}  {row['status']}  boundary={row['trust_boundary']}")
    return 0


def _cmd_challenge(args: argparse.Namespace) -> int:
    target = _resolve_target(args.target)
    if target is None:
        return 2
    policy = _load_policy_or_error(target)
    if policy is None:
        return 2
    try:
        spec = proof_policy.get_target(policy, args.target_id)
        result = proof_challenge.create_challenge(
            target,
            policy=policy,
            target_spec=spec,
            summary=args.summary,
            witness_cmd=args.witness_cmd,
            timeout=args.timeout,
        )
    except proof_adapters.CheckerUnavailableError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (ValueError, proof_policy.ProofPolicyError, proof_receipt.ProofReceiptError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    doc = proof_receipt.load_receipt(target, result.run_id)
    if args.json:
        print(
            json.dumps(
                {
                    "run_id": result.run_id,
                    "target_id": args.target_id,
                    "status": result.status,
                    "witness_exit_code": result.witness_exit_code,
                    "receipt": str(result.receipt_path.relative_to(target)),
                    "handoff": str(result.handoff_path.relative_to(target)) if result.handoff_path else None,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0
    _print_banner(doc)
    print(f"proof run: {result.run_id}")
    print(f"target: {args.target_id}")
    print(f"witness_exit_code: {result.witness_exit_code}")
    print(f"receipt: {result.receipt_path.relative_to(target)}")
    if result.handoff_path is not None:
        print(f"handoff: {result.handoff_path.relative_to(target)}")
    return 0


def _cmd_ci_init(args: argparse.Namespace) -> int:
    target = _resolve_target(args.target)
    if target is None:
        return 2
    try:
        result = proof_summary.install_gate_workflow(target, out=args.out, force=args.force)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["written"] else 1
    destination = Path(result["path"])
    try:
        shown = destination.relative_to(target)
    except ValueError:
        shown = destination
    if not result["written"]:
        print(f"error: workflow already exists: {shown}", file=sys.stderr)
        return 1
    print(f"workflow: {shown} ({result['status']})")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    target = _resolve_target(args.target)
    if target is None:
        return 2
    if args.allow_bootstrap and args.allow_repin:
        print("error: --allow-bootstrap and --allow-repin are mutually exclusive", file=sys.stderr)
        return 2
    checks = proof_doctor.doctor_checks(
        target,
        policy_base=args.policy_base,
        probe_toolchain=not args.offline,
        allow_bootstrap=args.allow_bootstrap,
        allow_repin=args.allow_repin,
    )
    counts = {"OK": 0, "WARN": 0, "MANUAL": 0, "FAIL": 0}
    for status, _name, _detail in checks:
        counts[status] = counts.get(status, 0) + 1
    summary = {
        "total": len(checks),
        "ok": counts["OK"],
        "warn": counts["WARN"],
        "manual": counts["MANUAL"],
        "failed": counts["FAIL"],
    }
    ready = summary["failed"] == 0
    if args.json:
        print(
            json.dumps(
                {
                    "target": str(target),
                    "policy_present": proof_doctor.policy_present(target),
                    "checks": [{"status": status, "name": name, "detail": detail} for status, name, detail in checks],
                    "summary": summary,
                    "ready": ready,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0 if ready else 1
    for status, name, detail in checks:
        print(f"[{status}] {name}: {detail}")
    print(f"proof doctor: {summary['total']} checks, {summary['failed']} failed")
    return 0 if ready else 1


def _cmd_sanity(args: argparse.Namespace) -> int:
    target = _resolve_target(args.target)
    if target is None:
        return 2
    policy = _load_policy_or_error(target)
    if policy is None:
        return 2
    if policy.checker.name != "kani":
        print(
            f"error: brigade proof sanity is currently supported for 'kani' policies only "
            f"(policy checker is {policy.checker.name!r})",
            file=sys.stderr,
        )
        return 2
    if args.timeout is not None and args.timeout < 1:
        print("error: --timeout must be >= 1", file=sys.stderr)
        return 2
    if args.body_target is not None:
        if not args.target_id:
            print("error: --body-target requires an explicit target_id", file=sys.stderr)
            return 2
        try:
            proof_policy.parse_body_target(args.body_target)
        except proof_policy.ProofPolicyError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    if args.target_id:
        try:
            targets = [proof_policy.get_target(policy, args.target_id)]
        except proof_policy.ProofPolicyError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        targets = list(policy.required_targets)
    if not targets:
        print("error: policy has no required_targets", file=sys.stderr)
        return 2

    target_views: list[dict[str, Any]] = []
    all_failures: list[str] = []
    receipt_paths: list[str] = []
    exit_code = 0
    for spec in targets:
        try:
            result = proof_sanity.run_target_sanity(
                target,
                policy,
                spec,
                body_target_override=args.body_target,
                timeout_seconds=args.timeout,
                strict=args.strict,
                keep_temp=args.keep_temp,
            )
        except proof_adapters.CheckerUnavailableError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except (ValueError, proof_policy.ProofPolicyError, proof_receipt.ProofReceiptError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.keep_temp and result.temp_dir is not None:
            print(f"kept temp workspace: {result.temp_dir}", file=sys.stderr)
        rel_receipt = str(result.receipt_path.relative_to(target))
        receipt_paths.append(rel_receipt)
        all_failures.extend(result.sanity_failures)
        if result.status != "SANITY_PASS":
            exit_code = 1
        doc = result.receipt
        view = {
            "run_id": result.run_id,
            "target_id": result.target_id,
            "status": result.status,
            "receipt_kind": doc.get("receipt_kind"),
            "trust_boundary": doc.get("trust_boundary"),
            "receipt": rel_receipt,
            "sanity_failures": list(result.sanity_failures),
            "sanity": doc.get("sanity"),
        }
        target_views.append(view)
        if not args.json:
            _print_banner(doc)
            print(f"proof run: {result.run_id}")
            print(f"target: {result.target_id} ({doc.get('harness')})")
            print(f"receipt: {rel_receipt}")
            sanity_info = doc.get("sanity") or {}
            reach = sanity_info.get("reachability") or {}
            fc = sanity_info.get("false_control") or {}
            bb = sanity_info.get("body_break") or {}
            print(
                f"reachability: {reach.get('status')} "
                f"(total={reach.get('total_checks')}, unreachable={reach.get('unreachable')})"
            )
            print(f"false_control: {fc.get('status')} (observed={fc.get('observed_harness_result')})")
            print(
                f"body_break: {bb.get('status')} "
                f"(target={bb.get('body_target')}, observed={bb.get('observed_harness_result')})"
            )
            for failure in result.sanity_failures:
                print(f"sanity_failure: {failure}")
            for violation in doc.get("policy_violations") or []:
                print(f"violation: {violation}")
    if args.json:
        overall = "SANITY_PASS" if exit_code == 0 else "SANITY_FAIL"
        if any(view["status"] == "POLICY_VIOLATION" for view in target_views):
            overall = "POLICY_VIOLATION"
        elif any(view["status"] == "TIMEOUT" for view in target_views):
            overall = "TIMEOUT"
        print(
            json.dumps(
                {
                    "target": str(target),
                    "status": overall,
                    "targets": target_views,
                    "sanity_failures": all_failures,
                    "receipts": receipt_paths,
                },
                indent=2,
                sort_keys=True,
            )
        )
    return exit_code
