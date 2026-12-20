"""Thin subprocess bridge to the Rust ``brigade-verify`` engine.

The work-verify cutover makes the Rust engine the authority for required-test
planning, command execution, gating verdicts, and reuse selection. This module
only locates and launches it; it never re-implements a decision.

Resolution order:

1. ``BRIGADE_VERIFY_BIN`` (invalid explicit overrides raise instead of
   silently falling back),
2. ``brigade-verify`` on ``PATH``,
3. ``target/{debug,release}/brigade-verify`` beside this Brigade source
   tree (a source checkout that just built the engine). The repository
   being verified is deliberately never searched: an untrusted worktree
   could plant an executable there.

Nothing is built on demand: a missing engine is a clear error naming the
build command.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
from pathlib import Path
from typing import Any, cast

ENGINE_NAME = "brigade-verify"
ENGINE_ENV = "BRIGADE_VERIFY_BIN"
_SOURCE_ROOT = Path(__file__).resolve().parents[3]
_PROFILES = ("debug", "release")
# Gate verdict exit codes that still print a complete JSON report.
_GATE_EXIT_CODES = frozenset({0, 4, 5})


class VerifyEngineError(RuntimeError):
    """The Rust engine is missing, failed, or returned an invalid report."""


def _executable_name() -> str:
    return f"{ENGINE_NAME}.exe" if os.name == "nt" else ENGINE_NAME


def resolve_engine(target: Path | None = None, *, env: dict[str, str] | None = None) -> Path | None:
    """Return the engine executable, or None when it cannot be found.

    ``target`` is accepted for call-site compatibility and is intentionally
    not searched for a binary.
    """
    del target
    environment = os.environ if env is None else env
    override = environment.get(ENGINE_ENV)
    if override is not None:
        candidate = Path(override).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
        raise VerifyEngineError(f"invalid explicit executable override for brigade-verify: {override}")
    found = shutil.which(ENGINE_NAME, path=environment.get("PATH"))
    if found:
        return Path(found)
    for profile in _PROFILES:
        candidate = _SOURCE_ROOT / "target" / profile / _executable_name()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def require_engine(target: Path) -> Path:
    engine = resolve_engine(target)
    if engine is None:
        raise VerifyEngineError(
            f"brigade-verify engine not found; build it with `cargo build -p brigade-verify-engine` or set {ENGINE_ENV}"
        )
    return engine


def _terminate(process: subprocess.Popen[str]) -> None:
    """Ask the engine to clean up its command tree, then force it.

    The engine installs a SIGTERM handler that kills the active command's
    process group before exiting, so SIGTERM first (with a short grace) is
    what prevents orphaned test processes. SIGKILL is the last resort.
    """
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except (OSError, ProcessLookupError):
            pass
        try:
            process.wait(timeout=2)
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (OSError, ProcessLookupError):
            pass
        return
    # Windows has no process group to signal: terminate the whole tree so a
    # .cmd shim (or the engine's own command) cannot leave a child holding
    # the stdout/stderr pipes open. The shared proc path uses taskkill /T /F
    # and falls back to the child handle.
    from .. import proc

    try:
        proc.terminate_process_tree(cast("subprocess.Popen[bytes]", process), terminate_grace=2.0, kill_grace=0.5)
    except KeyboardInterrupt:
        pass
    try:
        if process.poll() is None:
            process.kill()
    except (OSError, KeyboardInterrupt):
        pass


def run_engine(
    target: Path,
    args: list[str],
    *,
    input_text: str | None = None,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run the engine in its own process group and capture text output."""
    engine = require_engine(target)
    command = [str(engine), *args]
    process = subprocess.Popen(
        command,
        # Synthetic receipts may name a target that does not exist; policy
        # loading handles a missing repository itself (worktree fallback).
        cwd=target if Path(target).is_dir() else None,
        stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        start_new_session=os.name == "posix",
    )
    try:
        stdout, stderr = process.communicate(input_text, timeout=timeout)
    except subprocess.TimeoutExpired:
        _terminate(process)
        process.communicate()
        raise
    except BaseException:
        _terminate(process)
        process.communicate()
        raise
    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)


def _parse_json(result: subprocess.CompletedProcess[str], label: str) -> dict[str, Any]:
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        detail = (result.stderr or "").strip()
        raise VerifyEngineError(
            f"{label}: brigade-verify returned invalid JSON (exit {result.returncode}): {exc}"
            + (f": {detail}" if detail else "")
        ) from exc
    if not isinstance(payload, dict):
        raise VerifyEngineError(f"{label}: brigade-verify returned non-object JSON")
    return payload


def run_json(
    target: Path,
    args: list[str],
    *,
    input_payload: Any = None,
    allowed_exit_codes: frozenset[int] = frozenset({0}),
    timeout: float | None = None,
    label: str = "brigade-verify",
) -> dict[str, Any]:
    """Run the engine and parse one JSON object, refusing unexpected exits."""
    input_text = None if input_payload is None else json.dumps(input_payload)
    result = run_engine(target, args, input_text=input_text, timeout=timeout)
    if result.returncode not in allowed_exit_codes:
        detail = (result.stderr or result.stdout or "").strip()
        raise VerifyEngineError(
            f"{label}: brigade-verify exited {result.returncode}" + (f": {detail}" if detail else "")
        )
    return _parse_json(result, label)


def run_gate(target: Path, command: dict[str, Any], *, env: dict[str, str], timeout: int) -> dict[str, Any]:
    """Execute one command through ``gate run`` and return its gate report."""
    root = os.path.abspath(target)
    return run_json(
        target,
        [
            "gate",
            "run",
            "--root",
            root,
            "--timeout-s",
            str(timeout),
            "--command-json",
            json.dumps(command),
            "--env-file",
            "-",
        ],
        input_payload=env,
        allowed_exit_codes=_GATE_EXIT_CODES,
        timeout=float(timeout) + 30.0,
        label="work verify command",
    )


def plan_required(target: Path, *, worktree: bool) -> dict[str, Any]:
    """Ask the engine for the required-test plan (exit 1/3 still carry JSON)."""
    args = ["gate", "work", "required", "--root", os.path.abspath(target)]
    if worktree:
        args.append("--worktree")
    return run_json(
        target,
        args,
        allowed_exit_codes=frozenset({0, 1, 3}),
        # The engine owns per-Git/per-planner deadlines; this is only a
        # last-resort bound on a wedged process.
        timeout=600.0,
        label="work verify required",
    )


def stamp_gating(target: Path, receipt: dict[str, Any]) -> dict[str, Any]:
    """Compute the required-check gating stamp for one receipt."""
    return run_json(
        target,
        ["gate", "work", "stamp", "--root", os.path.abspath(target), "--receipt", "-"],
        input_payload=receipt,
        timeout=120.0,
        label="work verify gating",
    )


def policy_match(target: Path, receipt: dict[str, Any], current_tree: str | None) -> dict[str, Any] | None:
    """Return the reusable gating stamp for an already-selected receipt, if any."""
    args = ["gate", "work", "policy-match", "--root", os.path.abspath(target), "--receipt", "-"]
    if current_tree is not None:
        args.extend(["--tree", current_tree])
    result = run_engine(target, args, input_text=json.dumps(receipt), timeout=120.0)
    if result.returncode != 0:
        detail = (result.stderr or "").strip()
        raise VerifyEngineError(
            f"work verify policy match: brigade-verify exited {result.returncode}" + (f": {detail}" if detail else "")
        )
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise VerifyEngineError(f"work verify policy match: invalid JSON: {exc}") from exc
    if payload is None:
        return None
    if not isinstance(payload, dict):
        raise VerifyEngineError("work verify policy match: expected an object or null")
    return payload


def reuse_decision(target: Path, request: dict[str, Any]) -> dict[str, Any]:
    """Ask the engine which candidate receipt (if any) may be reused."""
    return run_json(
        target,
        ["gate", "work", "reuse", "--request", "-"],
        input_payload=request,
        timeout=120.0,
        label="work verify reuse",
    )


def _subproc_timeout(timeout_ms: int | None) -> float:
    """Hard subprocess bound: the engine's budget plus a small startup grace."""
    if timeout_ms is None:
        return 120.0
    return max(1.0, (timeout_ms / 1000.0) + 0.5)


def inspect_policy(target: Path, *, timeout_ms: int | None = None, display_target: str | None = None) -> dict[str, Any]:
    """Resolve the effective required-check policy in Rust."""
    args = ["gate", "work", "policy", "--root", os.path.abspath(target)]
    if timeout_ms is not None:
        args.extend(["--timeout-ms", str(max(0, timeout_ms))])
    if display_target is not None:
        args.extend(["--display-target", display_target])
    return run_json(target, args, timeout=_subproc_timeout(timeout_ms), label="work verify policy")


def evaluate_closeout(
    target: Path,
    receipt: dict[str, Any],
    *,
    current_tree: str | None = None,
    timeout_ms: int | None = None,
) -> dict[str, Any]:
    """Evaluate a saved receipt against the current closeout policy in Rust."""
    args = ["gate", "work", "closeout", "--root", os.path.abspath(target), "--receipt", "-"]
    if current_tree is not None:
        args.extend(["--tree", current_tree])
    if timeout_ms is not None:
        args.extend(["--timeout-ms", str(max(0, timeout_ms))])
    return run_json(
        target,
        args,
        input_payload=receipt,
        timeout=_subproc_timeout(timeout_ms),
        label="work verify closeout",
    )


def evaluate_stop(target: Path, request: dict[str, Any], *, timeout_ms: int | None = None) -> dict[str, Any]:
    """Evaluate Stop-gate receipt qualification and guidance in Rust."""
    return run_json(
        target,
        ["gate", "work", "stop-eval", "--request", "-"],
        input_payload=request,
        timeout=_subproc_timeout(timeout_ms),
        label="work verify stop-eval",
    )


def evaluate_push_check(target: Path, request: dict[str, Any], *, timeout_ms: int | None = None) -> dict[str, Any]:
    """Evaluate pre-push or single-ref verification verdicts in Rust."""
    return run_json(
        target,
        ["gate", "work", "push-check", "--request", "-"],
        input_payload=request,
        timeout=_subproc_timeout(timeout_ms),
        label="work verify push-check",
    )


def push_inventory(target: Path) -> dict[str, Any]:
    """Inventory local verification receipts for `push-gate prune` in Rust."""
    return run_json(
        target,
        ["gate", "work", "push-inventory", "--root", os.path.abspath(target)],
        timeout=120.0,
        label="work verify push-inventory",
    )


def engine_command_status(record: dict[str, Any]) -> str:
    """Map one Rust gate command report to the legacy receipt status vocabulary."""
    if record.get("busy"):
        return "busy"
    return {
        "passed": "completed",
        "timed_out": "timed_out",
        "failed": "failed",
        "spawn_error": "failed",
        "events_missing": "failed",
        "events_invalid": "failed",
    }.get(str(record.get("status")), "failed")


def select_reuse(
    target: Path,
    *,
    planned_argv: list[list[str]],
    planned_display: list[str],
    fingerprint: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
    """Read the bounded receipt history, then let the engine decide reuse.

    Python only performs I/O here: reading recent receipts and keeping the
    original candidate dict (the engine decision carries only its run id).
    """
    from . import verify_argv_files

    candidates = list(verify_argv_files._recent_receipts(target))
    if not candidates:
        return None, None, None
    decision = reuse_decision(
        target,
        {
            "root": str(target),
            "tree_fingerprint": fingerprint,
            "planned_display": planned_display,
            "commands": planned_argv,
            "candidates": candidates,
        },
    )
    reason = decision.get("reason") if isinstance(decision.get("reason"), str) else None
    gating = decision.get("gating")
    index = decision.get("candidate_index")
    if not isinstance(gating, dict) or type(index) is not int or not 0 <= index < len(candidates):
        return None, None, reason
    return candidates[index], gating, reason
