"""SPEC_CHALLENGE receipts and structured proof-stall handoff validation."""

from __future__ import annotations

import contextlib
import io
import re
import shlex
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from .. import handoff_cmd
from . import policy as proof_policy
from . import receipt as proof_receipt

REQUIRED_STALL_FIELDS = (
    "target_id",
    "repro_cmd",
    "failed_checks_or_goals",
    "observed_bounds_and_assumptions",
    "tried_fixes_and_failures",
    "next_hypothesis",
)


@dataclass
class ChallengeResult:
    run_id: str
    receipt_path: Path
    handoff_path: Path | None
    status: str
    witness_exit_code: int
    stdout: str
    stderr: str


def validate_proof_handoff(payload: dict[str, Any]) -> list[str]:
    """Return missing/invalid required fields for an UNPROVED/TIMEOUT handoff."""
    errors: list[str] = []
    for field in REQUIRED_STALL_FIELDS:
        value = payload.get(field)
        if isinstance(value, str) and value.strip():
            continue
        if isinstance(value, (list, tuple)) and value and all(str(item).strip() for item in value):
            continue
        errors.append(f"missing proof handoff field: {field}")
    return errors


def validate_proof_handoff_text(text: str) -> list[str]:
    """Parse structured `field: value` lines and validate mandatory proof fields."""
    payload: dict[str, str] = {}
    for line in text.splitlines():
        match = re.match(r"^\s*(?:[-*]\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*?)\s*$", line)
        if match and match.group(1) in REQUIRED_STALL_FIELDS:
            payload.setdefault(match.group(1), match.group(2))
    return validate_proof_handoff(payload)


def _timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _run_witness(command: str, *, target: Path, timeout: int = 120) -> tuple[int, str, str]:
    argv = shlex.split(command)
    if not argv:
        raise ValueError("witness command is empty")
    try:
        result = subprocess.run(
            argv,
            cwd=str(target),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            shell=False,
            check=False,
            timeout=timeout,
        )
        return result.returncode, result.stdout or "", result.stderr or ""
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return 124, out, err or f"witness command timed out after {timeout}s"
    except FileNotFoundError as exc:
        return 127, "", str(exc)
    except OSError as exc:
        return 126, "", str(exc)


def create_challenge(
    target: Path,
    *,
    policy: proof_policy.ProofPolicy,
    target_spec: proof_policy.TargetSpec,
    summary: str,
    witness_cmd: str,
    timeout: int = 120,
    draft_handoff: bool = True,
) -> ChallengeResult:
    """Record a SPEC_CHALLENGE receipt and optional structured handoff."""
    target = target.expanduser().resolve()
    run_id = f"{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}-proof-challenge-{uuid4().hex[:6]}"
    run_dir = proof_receipt.run_dir(target, run_id)
    run_dir.mkdir(parents=True, exist_ok=True)
    started_at = _timestamp()
    started = time.perf_counter()
    exit_code, stdout, stderr = _run_witness(witness_cmd, target=target, timeout=timeout)
    duration = round(time.perf_counter() - started, 3)
    stdout_name = "01-witness.stdout.log"
    stderr_name = "01-witness.stderr.log"
    (run_dir / stdout_name).write_text(stdout, encoding="utf-8")
    (run_dir / stderr_name).write_text(stderr, encoding="utf-8")
    completed_at = _timestamp()
    digests_input = proof_policy.policy_digests(target, policy)
    git = proof_policy.git_identity(target)
    payload: dict[str, Any] = {
        "started_at": started_at,
        "completed_at": completed_at,
        "duration_seconds": duration,
        "package": target_spec.package,
        "harness_result": "undetermined",
        "trust_boundary": policy.trust_boundary,
        "trust_boundary_note": policy.trust_boundary_note,
        "checker": {
            "name": policy.checker.name,
            "pinned_version": policy.checker.pinned_version,
            "solver": {"name": policy.checker.solver or ("lean4-kernel" if policy.checker.name == "lean4" else "")},
            "flags": [],
            "introspection_method": "brigade.proof_challenge.v1",
        },
        "challenge": {
            "summary": summary,
            "witness_cmd": witness_cmd,
            "witness_argv": shlex.split(witness_cmd),
            "witness_exit_code": exit_code,
            "stdout_log": stdout_name,
            "stderr_log": stderr_name,
            "proposed_spec_delta": None,
        },
        "observed_bounds": [],
        "observed_stubs": [],
        "observed_assumptions": [],
        "observed_axioms": [],
        "failed_checks": [],
        "counterexamples": [],
        "disallowed_bounds": [],
        "disallowed_stubs": [],
        "disallowed_assumptions": [],
        "disallowed_flags": [],
        "impl_backdoor_findings": [],
        "missing_targets": [],
        "spec_lock_violations": [],
        "build_config_violations": [],
        "policy_violations": [],
        "commands": [
            {
                "argv": shlex.split(witness_cmd),
                "cwd": str(target),
                "exit_code": exit_code,
                "duration_seconds": duration,
                "stdout_log": stdout_name,
                "stderr_log": stderr_name,
            }
        ],
        "repro_cmd": [
            "brigade",
            "proof",
            "challenge",
            target_spec.id,
            "--summary",
            summary,
            "--witness-cmd",
            witness_cmd,
            "--target",
            ".",
        ],
    }
    if policy.checker.name == "lean4":
        payload["module"] = target_spec.module
        payload["declarations"] = list(target_spec.declarations)
    else:
        payload["harness"] = target_spec.harness
    doc = proof_receipt.build_receipt(
        payload,
        run_id=run_id,
        target_id=target_spec.id,
        status="SPEC_CHALLENGE",
        digests_input=digests_input,
        git=git,
    )
    path = proof_receipt.write_receipt(target, doc)
    handoff_path: Path | None = None
    if draft_handoff:
        content_lines = [
            f"- target_id: {target_spec.id}",
            f"- summary: {summary}",
            f'- repro_cmd: brigade proof challenge {target_spec.id} --summary "{summary}" --witness-cmd "{witness_cmd}" --target .',
            f"- witness_cmd: {witness_cmd}",
            f"- witness_exit_code: {exit_code}",
            f"- receipt: {path.relative_to(target).as_posix()}",
            "- failed_checks_or_goals: SPEC_CHALLENGE pending human spec/harness review",
            "- observed_bounds_and_assumptions: see proof receipt observed_* fields",
            "- tried_fixes_and_failures: agent stopped before editing locked harness",
            "- next_hypothesis: human review required to re-pin harness or policy",
        ]
        content = "\n".join(content_lines) + "\n"
        from ..selection import WRITER_INBOXES

        inbox_roots = [target / rel for rel in WRITER_INBOXES.values()]
        before = {path.resolve() for inbox in inbox_roots if inbox.is_dir() for path in inbox.glob("*.md")}
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink):
            rc = handoff_cmd.draft(
                target=target,
                title=f"SPEC_CHALLENGE: {target_spec.id}",
                summary=summary,
                content=content,
                handoff_type="workflow",
                action="no-card",
                fact=[f"Proof challenge recorded for {target_spec.id}."],
                evidence=[f"Proof receipt: {path.relative_to(target).as_posix()}"],
                draft_id=f"proof-challenge-{target_spec.id}-{run_id}",
                json_output=False,
            )
        if rc == 0:
            after = {path.resolve() for inbox in inbox_roots if inbox.is_dir() for path in inbox.glob("*.md")}
            candidates = after - before
            if candidates:
                handoff_path = sorted(candidates)[-1]
    return ChallengeResult(
        run_id=run_id,
        receipt_path=path,
        handoff_path=handoff_path,
        status="SPEC_CHALLENGE",
        witness_exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
    )
