"""Proof-engineering doctor checks and work-closeout evidence.

The proof policy is opt-in: callers stay silent unless
``.brigade/proof-policy.json`` exists (or is a symlink, which must fail
closed). This module owns that decision so ``brigade doctor``,
``brigade work doctor``, and ``brigade work closeout`` stay zero-noise on
workspaces that never configured proof engineering.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .. import localio, runguard
from . import policy as proof_policy
from . import receipt as proof_receipt
from .adapters import kani, lean4

OK = "OK"
WARN = "WARN"
FAIL = "FAIL"
MANUAL = "MANUAL"

_STATUS_RANK = {OK: 0, WARN: 1, MANUAL: 2, FAIL: 3}

Check = tuple[str, str, str]

_VERSION_CORE_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?)")


def policy_present(target: Path) -> bool:
    """True when a proof policy exists or is symlinked (symlinks fail closed later)."""
    path = proof_policy.policy_path(target)
    return path.exists() or path.is_symlink()


def _version_core(value: str | None) -> str | None:
    if not value:
        return None
    match = _VERSION_CORE_RE.search(value)
    return match.group(1) if match else None


def _worst(current: str, candidate: str) -> str:
    return candidate if _STATUS_RANK[candidate] > _STATUS_RANK[current] else current


def resolve_policy_base(target: Path, explicit: str | None) -> str:
    """Resolve the trusted git base ref for lock comparisons."""
    if explicit:
        if explicit in {"HEAD", "@"}:
            raise proof_policy.ProofPolicyError("refusing --policy-base HEAD; use a trusted base branch/commit")
        return explicit
    candidates: list[str] = []
    sym = runguard._git(target, "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD")
    if sym.code == 0 and sym.stdout.strip():
        candidates.append(sym.stdout.strip().removeprefix("refs/remotes/"))
    candidates.extend(["origin/main", "origin/master"])
    current = runguard._git(target, "branch", "--show-current").stdout.strip()
    for local in ("main", "master"):
        if local != current:
            candidates.append(local)
    for ref in candidates:
        probe = runguard._git(target, "rev-parse", "--verify", "--quiet", ref)
        if probe.code == 0:
            return ref
    raise proof_policy.ProofPolicyError("no trusted policy base ref found; pass --policy-base <ref>")


def _load_policy_checked(target: Path) -> proof_policy.ProofPolicy:
    """Load the policy, refusing symlinks and paths that resolve outside target."""
    path = proof_policy.policy_path(target)
    if path.is_symlink():
        raise proof_policy.ProofPolicyError(f"policy file must not be a symlink: {path}")
    if not path.is_file():
        raise proof_policy.ProofPolicyError(f"policy file not found: {path}")
    try:
        path.resolve().relative_to(target.resolve())
    except ValueError as exc:
        raise proof_policy.ProofPolicyError(f"policy file resolves outside target: {path}") from exc
    return proof_policy.load_policy(target)


def _tracked_check(target: Path, policy: proof_policy.ProofPolicy) -> Check:
    policy_file = policy.path if policy.path is not None else proof_policy.policy_path(target)
    if proof_policy.policy_is_tracked(target, policy_file):
        return (OK, "proof: policy tracked", str(policy_file))
    if policy.gate.require_tracked_policy:
        return (FAIL, "proof: policy tracked", f"policy file is not git-tracked: {policy_file}")
    return (
        WARN,
        "proof: policy tracked",
        f"policy file is not git-tracked (require_tracked_policy is off): {policy_file}",
    )


def _gitignore_check(target: Path) -> Check:
    proofs_state = localio.check_git_ignored(target, target / ".brigade" / "proof")
    policy_state = localio.check_git_ignored(target, proof_policy.policy_path(target))
    if policy_state == "yes":
        return (
            FAIL,
            "proof: gitignore",
            f"{proof_policy.POLICY_PATH_REL} is git-ignored; the policy must be tracked, not ignored",
        )
    if proofs_state in ("yes", "outside-target"):
        return (OK, "proof: gitignore", f".brigade/proof is ignored ({proofs_state})")
    return (
        WARN,
        "proof: gitignore",
        f".brigade/proof is not git-ignored ({proofs_state}); receipt logs may be committed",
    )


def _lock_check(
    target: Path,
    policy: proof_policy.ProofPolicy,
    policy_base: str | None,
    *,
    allow_bootstrap: bool = False,
    allow_repin: bool = False,
) -> Check:
    try:
        base = resolve_policy_base(target, policy_base)
        lock = proof_policy.lock_violations(
            target,
            policy,
            base_ref=base,
            allow_bootstrap=allow_bootstrap,
            allow_repin=allow_repin,
        )
    except proof_policy.ProofPolicyError as exc:
        return (FAIL, "proof: lock", f"lock check failed: {exc}")
    violations = lock.violations()
    if violations:
        return (FAIL, "proof: lock", "; ".join(violations))
    if lock.bootstrap:
        try:
            dirty = runguard.dirty_paths(target)
        except runguard.RunGuardError as exc:
            return (FAIL, "proof: lock", f"bootstrap clean-worktree check failed: {exc}")
        if dirty:
            return (
                FAIL,
                "proof: lock",
                f"bootstrap requires a clean committed worktree ({len(dirty)} dirty path(s))",
            )
        return (
            OK,
            "proof: lock",
            f"bootstrap against {base} ({len(lock.changed_locked_files)} newly added locked file(s))",
        )
    if lock.repin:
        if lock.changed_locked_files:
            changed = ", ".join(f"{item['change']}:{item['path']}" for item in lock.changed_locked_files)
            return (
                MANUAL,
                "proof: lock",
                f"intentional re-pin against {base} (human review required): {changed}",
            )
        return (OK, "proof: lock", f"re-pin mode against {base} (no locked files changed)")
    return (OK, "proof: lock", f"locked spec/config/policy unchanged against {base}")


def _audit_allowances_check(policy: proof_policy.ProofPolicy) -> Check:
    parts: list[str] = []
    for entry in policy.assumptions.audit_allowances:
        paths = ", ".join(entry.paths)
        desc = f"{entry.rule} -> [{paths}]"
        if entry.reason:
            desc += f" ({entry.reason})"
        parts.append(desc)
    return (OK, "proof: audit-allowances", "; ".join(parts))


def _toolchain_check_lean4(target: Path, policy: proof_policy.ProofPolicy, *, probe: bool) -> Check:
    checker = policy.checker
    status = OK
    parts: list[str] = []
    toolchain_spec = lean4.read_lean_toolchain(target / checker.toolchain_file)
    if toolchain_spec is None:
        parts.append(f"toolchain file missing or unreadable: {checker.toolchain_file}")
        status = _worst(status, WARN)
    else:
        spec_core = _version_core(toolchain_spec)
        pinned_core = _version_core(checker.pinned_version)
        if spec_core is None:
            parts.append(f"toolchain {toolchain_spec} (cannot compare to pinned lean {checker.pinned_version})")
            status = _worst(status, WARN)
        elif pinned_core is not None and spec_core != pinned_core:
            parts.append(f"toolchain {toolchain_spec} != pinned lean {checker.pinned_version}")
            status = _worst(status, FAIL)
        else:
            parts.append(f"toolchain {toolchain_spec}")
    parts.append(f"lean pin {checker.pinned_version}")
    if probe:
        try:
            lean_info = lean4.probe_lean_version(target)
        except lean4.LeanUnavailableError as exc:
            parts.append(str(exc))
            status = _worst(status, MANUAL)
        else:
            observed = _version_core(lean_info.version or lean_info.observed)
            expected = _version_core(checker.pinned_version)
            if observed is None or expected is None:
                parts.append(f"lean {lean_info.observed} (cannot compare to pinned {checker.pinned_version})")
                status = _worst(status, WARN)
            elif observed != expected:
                parts.append(f"lean {lean_info.observed} != pinned {checker.pinned_version}")
                status = _worst(status, FAIL)
            else:
                parts.append(f"lean {lean_info.observed}")
        try:
            lake_info = lean4.probe_lake_version(target)
        except lean4.LeanUnavailableError as exc:
            parts.append(str(exc))
            status = _worst(status, MANUAL)
        else:
            parts.append(f"lake {lake_info.observed}")
    return (status, "proof: toolchain", "; ".join(parts))


def _kernel_recheck_check(target: Path, policy: proof_policy.ProofPolicy, *, probe: bool) -> Check:
    recheck = policy.checker.kernel_recheck
    if not probe:
        if recheck.required_for_gate:
            return (WARN, "proof: kernel-recheck", f"{recheck.tool} required for gate (offline; not probed)")
        return (OK, "proof: kernel-recheck", f"{recheck.tool} optional (offline; not probed)")
    info = lean4.probe_lean4checker(target)
    if info.available:
        return (OK, "proof: kernel-recheck", f"{recheck.tool} available ({info.detail})")
    if recheck.required_for_gate:
        return (FAIL, "proof: kernel-recheck", f"{recheck.tool} required for gate but unavailable: {info.detail}")
    return (
        WARN,
        "proof: kernel-recheck",
        f"{recheck.tool} unavailable (optional; kernel_recheck.required_for_gate is false): {info.detail}",
    )


def _toolchain_check(target: Path, policy: proof_policy.ProofPolicy, *, probe: bool) -> Check:
    if policy.checker.name == "lean4":
        return _toolchain_check_lean4(target, policy, probe=probe)
    checker = policy.checker
    status = OK
    parts: list[str] = []
    channel = kani.read_toolchain_channel(target / checker.toolchain_file)
    if channel is None:
        parts.append(f"toolchain file missing or unreadable: {checker.toolchain_file}")
        status = _worst(status, WARN)
    else:
        channel_core = _version_core(channel)
        pinned_core = _version_core(checker.rust_toolchain_version)
        if channel_core is None:
            parts.append(
                f"toolchain channel {channel} (cannot compare to pinned rust {checker.rust_toolchain_version})"
            )
            status = _worst(status, WARN)
        elif pinned_core is not None and channel_core != pinned_core:
            parts.append(f"toolchain channel {channel} != pinned rust {checker.rust_toolchain_version}")
            status = _worst(status, FAIL)
        else:
            parts.append(f"toolchain channel {channel}")
    parts.append(f"kani pin {checker.pinned_version}; rust pin {checker.rust_toolchain_version}")
    if probe:
        try:
            kani_info = kani.probe_kani_version(target)
        except kani.KaniUnavailableError as exc:
            parts.append(str(exc))
            status = _worst(status, MANUAL)
        else:
            observed = _version_core(kani_info.version or kani_info.observed)
            expected = _version_core(checker.pinned_version)
            if observed is None or expected is None:
                parts.append(f"kani {kani_info.observed} (cannot compare to pinned {checker.pinned_version})")
                status = _worst(status, WARN)
            elif observed != expected:
                parts.append(f"kani {kani_info.observed} != pinned {checker.pinned_version}")
                status = _worst(status, FAIL)
            else:
                parts.append(f"kani {kani_info.observed}")
        try:
            rustc_info = kani.probe_rustc_version(target)
        except kani.KaniUnavailableError as exc:
            parts.append(str(exc))
            status = _worst(status, MANUAL)
        else:
            observed = _version_core(rustc_info.version or rustc_info.observed)
            expected = _version_core(checker.rust_toolchain_version)
            if observed is None or expected is None:
                parts.append(f"rustc {rustc_info.observed} (cannot compare to pinned {checker.rust_toolchain_version})")
                status = _worst(status, WARN)
            elif observed != expected:
                parts.append(f"rustc {rustc_info.observed} != pinned {checker.rust_toolchain_version}")
                status = _worst(status, FAIL)
            else:
                parts.append(f"rustc {rustc_info.observed}")
    return (status, "proof: toolchain", "; ".join(parts))


def _receipts_check(target: Path, policy: proof_policy.ProofPolicy) -> Check:
    try:
        digests = proof_policy.policy_digests(target, policy)
        git = proof_policy.git_identity(target)
    except proof_policy.ProofPolicyError as exc:
        return (FAIL, "proof: receipts", f"cannot compute freshness inputs: {exc}")
    status = OK
    parts: list[str] = []
    for spec in policy.required_targets:
        try:
            payload = proof_receipt.latest_receipt(target, target_id=spec.id, exclude_kinds=("sanity",))
        except (proof_receipt.ProofReceiptError, OSError) as exc:
            parts.append(f"{spec.id}: corrupt receipt: {exc}")
            status = _worst(status, FAIL)
            continue
        if payload is None:
            parts.append(f"{spec.id}: missing receipt")
            status = _worst(status, WARN)
            continue
        receipt_status = payload.get("status")
        try:
            freshness = proof_receipt.evaluate_freshness(
                payload,
                current_digests=digests,
                current_git=git,
                target=target,
            )
        except OSError as exc:
            parts.append(f"{spec.id}: unreadable receipt evidence: {exc}")
            status = _worst(status, FAIL)
            continue
        if receipt_status == "SPEC_CHALLENGE":
            parts.append(f"{spec.id}: SPEC_CHALLENGE (human review required)")
            status = _worst(status, MANUAL)
        elif receipt_status == "PROVED" and freshness["fresh"]:
            parts.append(f"{spec.id}: PROVED fresh")
        elif receipt_status == "PROVED":
            parts.append(f"{spec.id}: stale PROVED ({', '.join(freshness['stale_fields'])})")
            status = _worst(status, WARN)
        else:
            parts.append(f"{spec.id}: {receipt_status}")
            status = _worst(status, FAIL)
    if not policy.required_targets:
        parts.append("no required targets")
    return (status, "proof: receipts", "; ".join(parts))


def doctor_checks(
    target: Path,
    *,
    policy_base: str | None = None,
    probe_toolchain: bool = True,
    allow_bootstrap: bool = False,
    allow_repin: bool = False,
) -> list[Check]:
    """Return proof-engineering checks as (status, name, detail) tuples.

    Callers that want zero noise without a proof policy gate on
    :func:`policy_present` first; this function always reports, failing
    closed when the policy is missing, malformed, or symlinked.
    """
    target = target.expanduser().resolve()
    try:
        policy = _load_policy_checked(target)
    except proof_policy.ProofPolicyError as exc:
        return [(FAIL, "proof: policy", str(exc))]
    checks: list[Check] = [
        (
            OK,
            "proof: policy",
            f"{proof_policy.policy_path(target)} ({len(policy.required_targets)} required target(s))",
        )
    ]
    checks.append(_tracked_check(target, policy))
    checks.append(_gitignore_check(target))
    checks.append(
        _lock_check(
            target,
            policy,
            policy_base,
            allow_bootstrap=allow_bootstrap,
            allow_repin=allow_repin,
        )
    )
    checks.append(_toolchain_check(target, policy, probe=probe_toolchain))
    if policy.checker.name == "lean4":
        checks.append(_kernel_recheck_check(target, policy, probe=probe_toolchain))
    if policy.assumptions.audit_allowances:
        checks.append(_audit_allowances_check(policy))
    checks.append(_receipts_check(target, policy))
    return checks


def closeout_evidence(target: Path, *, policy_base: str | None = None) -> dict[str, Any] | None:
    """Proof evidence for ``brigade work closeout``; None when no policy is present.

    When a policy exists (including as a symlink) the report fails closed:
    every required target needs a fresh, sealed PROVED receipt and there must
    be zero lock, tracked-policy, or build-config coverage violations.
    """
    target = target.expanduser().resolve()
    if not policy_present(target):
        return None
    try:
        policy = _load_policy_checked(target)
    except proof_policy.ProofPolicyError as exc:
        return {
            "status": "FAIL",
            "trust_boundary": "unknown",
            "targets": [],
            "blockers": [f"policy: {exc}"],
        }
    blockers: list[str] = []
    blockers.extend(proof_policy.policy_tracked_violations(target, policy))
    try:
        base = resolve_policy_base(target, policy_base)
        lock = proof_policy.lock_violations(target, policy, base_ref=base)
        blockers.extend(lock.violations())
    except proof_policy.ProofPolicyError as exc:
        blockers.append(f"lock_check_failed: {exc}")
    blockers.extend(proof_policy.build_config_coverage_violations(target, policy))
    digests: dict[str, Any] | None = None
    git: dict[str, Any] | None = None
    try:
        digests = proof_policy.policy_digests(target, policy)
        git = proof_policy.git_identity(target)
    except proof_policy.ProofPolicyError as exc:
        blockers.append(f"digest_check_failed: {exc}")
    targets: list[dict[str, Any]] = []
    for spec in policy.required_targets:
        entry: dict[str, Any] = {"target_id": spec.id, "status": None, "fresh": False, "run_id": None}
        targets.append(entry)
        try:
            payload = proof_receipt.latest_receipt(target, target_id=spec.id, exclude_kinds=("sanity",))
        except (proof_receipt.ProofReceiptError, OSError) as exc:
            entry["status"] = "INVALID"
            blockers.append(f"{spec.id}: corrupt receipt: {exc}")
            continue
        if payload is None:
            blockers.append(f"{spec.id}: missing receipt")
            continue
        entry["status"] = payload.get("status")
        entry["run_id"] = payload.get("run_id")
        if digests is None or git is None:
            blockers.append(f"{spec.id}: cannot evaluate freshness")
            continue
        try:
            freshness = proof_receipt.evaluate_freshness(
                payload,
                current_digests=digests,
                current_git=git,
                target=target,
            )
        except OSError as exc:
            blockers.append(f"{spec.id}: unreadable receipt evidence: {exc}")
            continue
        entry["fresh"] = freshness["fresh"]
        status = payload.get("status")
        if status == "SPEC_CHALLENGE":
            blockers.append(f"{spec.id}: SPEC_CHALLENGE requires human review")
        elif status != "PROVED":
            blockers.append(f"{spec.id}: status {status}")
        elif not freshness["fresh"]:
            blockers.append(f"{spec.id}: stale receipt ({', '.join(freshness['stale_fields'])})")
        elif policy.checker.name == "lean4" and policy.checker.kernel_recheck.required_for_gate:
            raw_checker = payload.get("checker")
            kr = raw_checker.get("kernel_recheck") if isinstance(raw_checker, dict) else None
            if not isinstance(kr, dict) or kr.get("status") != "pass":
                blockers.append(f"{spec.id}: kernel_recheck required for gate but receipt did not pass")
    return {
        "status": "PASS" if not blockers else "FAIL",
        "trust_boundary": policy.trust_boundary,
        "targets": targets,
        "blockers": blockers,
    }


def closeout_blockers(evidence: dict[str, Any]) -> list[str]:
    """Blocker lines from a closeout evidence payload, prefixed for the closeout."""
    proof = evidence.get("proof")
    if not isinstance(proof, dict):
        return []
    return [f"proof: {item}" for item in proof.get("blockers") or []]
