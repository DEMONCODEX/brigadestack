"""Shared proof checker adapter protocol and result types."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from ..policy import ProofPolicy, TargetSpec


class CheckerUnavailableError(RuntimeError):
    """An external proof checker binary is unavailable or failed to start."""


@dataclass
class ChecksSummary:
    total: int = 0
    succeeded: int = 0
    failed: int = 0
    unreachable: int = 0
    undetermined: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "total": self.total,
            "succeeded": self.succeeded,
            "failed": self.failed,
            "unreachable": self.unreachable,
            "undetermined": self.undetermined,
        }


@dataclass
class CheckTargetResult:
    status: str
    harness_result: str
    checks_summary: ChecksSummary
    failed_checks: list[dict[str, Any]] = field(default_factory=list)
    counterexamples: list[str] = field(default_factory=list)
    commands: list[dict[str, Any]] = field(default_factory=list)
    log_contents: dict[str, str] = field(default_factory=dict)
    logs: dict[str, str] = field(default_factory=dict)
    observed: dict[str, Any] = field(default_factory=dict)
    observed_bounds: list[dict[str, Any]] = field(default_factory=list)
    observed_stubs: list[dict[str, Any]] = field(default_factory=list)
    observed_assumptions: list[dict[str, Any]] = field(default_factory=list)
    observed_axioms: list[str] = field(default_factory=list)
    disallowed_bounds: list[str] = field(default_factory=list)
    disallowed_stubs: list[str] = field(default_factory=list)
    disallowed_assumptions: list[str] = field(default_factory=list)
    disallowed_flags: list[str] = field(default_factory=list)
    impl_backdoor_findings: list[str] = field(default_factory=list)
    missing_targets: list[str] = field(default_factory=list)
    spec_lock_violations: list[str] = field(default_factory=list)
    build_config_violations: list[str] = field(default_factory=list)
    policy_violations: list[str] = field(default_factory=list)
    trust_boundary: str = "bounded_code"
    duration_seconds: float = 0.0
    cache_mode: str = "incremental"
    checker_info: dict[str, Any] = field(default_factory=dict)
    applied_audit_allowances: list[dict[str, Any]] = field(default_factory=list)
    extra_fields: dict[str, Any] = field(default_factory=dict)

    def to_receipt_fields(self) -> dict[str, Any]:
        """Return checker-specific fields expected by ``brigade.proof_receipt.v1``."""
        fields: dict[str, Any] = {
            "harness_result": self.harness_result,
            "trust_boundary": self.trust_boundary,
            "checker": self.checker_info,
            "duration_seconds": self.duration_seconds,
            "cache_mode": self.cache_mode,
            "checks_summary": self.checks_summary.as_dict(),
            "observed_bounds": self.observed_bounds,
            "observed_stubs": self.observed_stubs,
            "observed_assumptions": self.observed_assumptions,
            "observed_axioms": self.observed_axioms,
            "failed_checks": self.failed_checks,
            "counterexamples": self.counterexamples,
            "disallowed_bounds": self.disallowed_bounds,
            "disallowed_stubs": self.disallowed_stubs,
            "disallowed_assumptions": self.disallowed_assumptions,
            "disallowed_flags": self.disallowed_flags,
            "impl_backdoor_findings": self.impl_backdoor_findings,
            "missing_targets": self.missing_targets,
            "spec_lock_violations": self.spec_lock_violations,
            "build_config_violations": self.build_config_violations,
            "policy_violations": self.policy_violations,
            "commands": self.commands,
        }
        if self.applied_audit_allowances:
            fields["applied_audit_allowances"] = self.applied_audit_allowances
        if self.extra_fields:
            fields.update(self.extra_fields)
        return fields


@runtime_checkable
class ProofAdapter(Protocol):
    """Minimal shared interface implemented by each proof checker adapter."""

    name: str

    def check_target(
        self,
        target_root: Path,
        policy: ProofPolicy,
        target_spec: TargetSpec,
        *,
        timeout_seconds: int | None = None,
        clean: bool = False,
        runner: Any | None = None,
        log_dir: Path | None = None,
    ) -> CheckTargetResult: ...
