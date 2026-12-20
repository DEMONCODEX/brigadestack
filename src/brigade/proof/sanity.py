"""Isolated Kani sanity checks: reachability, false-control, and body-break mutation.

All mutations run strictly inside a filtered temporary copy of the repository
with ``CARGO_TARGET_DIR`` forced inside the temporary directory and a sanitized
environment. The real repository and its ``target/`` directory are never
modified; a pre/post tree fingerprint and policy-digest comparison fails closed
if anything in the real tree changed during execution.
"""

from __future__ import annotations

import inspect
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from . import policy as proof_policy
from . import receipt as proof_receipt
from .adapters import kani

SKIP_TOP_LEVEL_DIRS = frozenset({".git", "target", "node_modules", ".venv"})
FALSE_CONTROL_MARKER = "brigade_sanity_false_control"
BODY_BREAK_MARKER = "brigade_sanity_body_break"
_VERIFICATION_FAILED_RE = re.compile(r"VERIFICATION:\s*-?\s*FAILED", re.IGNORECASE)
_VERIFICATION_SUCCESS_RE = re.compile(r"VERIFICATION:\s*-?\s*SUCCESSFUL", re.IGNORECASE)


@dataclass(frozen=True)
class SanityTargetResult:
    run_id: str
    target_id: str
    status: str
    sanity_failures: list[str]
    receipt_path: Path
    receipt: dict[str, Any]
    temp_dir: Path | None = None


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _decode_timeout(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _runner_accepts_env(runner: Any) -> bool:
    try:
        sig = inspect.signature(runner)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD or param.name == "env":
            return True
    return False


def _make_env_runner(runner: Any | None, env: dict[str, str]) -> Any:
    if runner is None:

        def _default(argv: list[str], *, timeout: float = 30.0, cwd: Path | None = None) -> Any:
            return subprocess.run(
                argv,
                cwd=str(cwd) if cwd is not None else None,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
                timeout=timeout,
            )

        return _default
    accepts_env = _runner_accepts_env(runner)

    def _wrapped(argv: list[str], *, timeout: float = 30.0, cwd: Path | None = None) -> Any:
        if accepts_env:
            return runner(argv, timeout=timeout, cwd=cwd, env=dict(env))
        return runner(argv, timeout=timeout, cwd=cwd)

    return _wrapped


def _check_symlink_contained(link_path: Path, root: Path) -> Path:
    resolved = link_path.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        try:
            rel = link_path.relative_to(root).as_posix()
        except ValueError:
            rel = str(link_path)
        raise proof_policy.PolicyGlobEscapeError(f"symlink escapes target root: {rel}") from exc
    return resolved


def copy_isolated_workspace(target_root: Path, dest_root: Path) -> Path:
    """Copy regular repository files into ``dest_root`` without mutating ``target_root``.

    Skips top-level ``.git``, ``target``, ``node_modules``, ``.venv``, and
    ``.brigade/proof``. Walks with ``followlinks=False`` and raises
    ``PolicyGlobEscapeError`` if any remaining symlink resolves outside
    ``target_root``. Writes raw file bytes so no symlinks or hardlinks point
    back to the real repository.
    """
    root = target_root.resolve()
    dest = dest_root.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        if current == root:
            dirnames[:] = sorted(name for name in dirnames if name not in SKIP_TOP_LEVEL_DIRS)
        elif current == root / ".brigade":
            dirnames[:] = sorted(name for name in dirnames if name != "proof")
        else:
            dirnames[:] = sorted(dirnames)

        kept_dirs: list[str] = []
        for name in dirnames:
            candidate = current / name
            if candidate.is_symlink():
                _check_symlink_contained(candidate, root)
                continue
            kept_dirs.append(name)
        dirnames[:] = kept_dirs

        for name in sorted(filenames):
            src_file = current / name
            rel = src_file.relative_to(root)
            if src_file.is_symlink():
                resolved = _check_symlink_contained(src_file, root)
                if not resolved.is_file():
                    continue
                data_source = resolved
            else:
                try:
                    mode = src_file.lstat().st_mode
                except OSError:
                    continue
                if not stat.S_ISREG(mode):
                    continue
                data_source = src_file
            dst_file = dest / rel
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            dst_file.write_bytes(data_source.read_bytes())
            try:
                file_mode = stat.S_IMODE(data_source.stat().st_mode) & 0o777
                os.chmod(dst_file, file_mode)
            except OSError:
                pass
    return dest


# ---------------------------------------------------------------------------
# Rust source locating and mutation helpers (offsets match masked source 1:1)
# ---------------------------------------------------------------------------


def _find_matching_brace(cleaned: str, open_brace: int) -> int | None:
    depth = 0
    for cursor in range(open_brace, len(cleaned)):
        ch = cleaned[cursor]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return cursor
    return None


def _find_fn_body_span(cleaned: str, after_name: int) -> tuple[int, int] | None:
    paren_depth = 0
    bracket_depth = 0
    for cursor in range(after_name, len(cleaned)):
        ch = cleaned[cursor]
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif paren_depth == 0 and bracket_depth == 0:
            if ch == ";":
                return None
            if ch == "{":
                close_brace = _find_matching_brace(cleaned, cursor)
                if close_brace is None:
                    return None
                return cursor, close_brace
    return None


def _find_harness_span(cleaned: str, harness: str) -> tuple[int, int, int, int] | None:
    """Return ``(item_start, fn_start, open_brace, close_brace)`` for ``harness``."""
    name = harness.split("::")[-1]
    matches = list(re.finditer(r"\bfn\s+" + re.escape(name) + r"\b", cleaned))
    if not matches:
        return None
    chosen = matches[0]
    chosen_item_start = kani._item_start_before(cleaned, chosen.start())
    for candidate in matches:
        item_start = kani._item_start_before(cleaned, candidate.start())
        if "kani::proof" in cleaned[item_start : candidate.start()]:
            chosen = candidate
            chosen_item_start = item_start
            break
    span = _find_fn_body_span(cleaned, chosen.end())
    if span is None:
        return None
    open_brace, close_brace = span
    return chosen_item_start, chosen.start(), open_brace, close_brace


def _harness_has_should_panic(text: str, harness: str) -> bool:
    cleaned = kani._strip_rust_comments(text)
    span = _find_harness_span(cleaned, harness)
    if span is None:
        return False
    item_start, fn_start, _open_brace, _close_brace = span
    return kani._SHOULD_PANIC_RE.search(cleaned[item_start:fn_start]) is not None


def _inject_false_control(text: str, harness: str) -> tuple[str | None, str | None]:
    """Wrap the target harness body in a closure and append a false assertion.

    Strips ``#[kani::should_panic]`` on the harness item so the injected false
    assertion is evaluated as a verification failure rather than an expected
    panic. Using an immediately invoked closure guarantees early ``return``
    statements and tail expressions still reach the false-control assertion.
    """
    cleaned = kani._strip_rust_comments(text)
    span = _find_harness_span(cleaned, harness)
    if span is None:
        return None, f"false_control_harness_not_found: {harness}"
    item_start, fn_start, open_brace, close_brace = span
    inner = text[open_brace + 1 : close_brace]
    wrapped_body = (
        "{\n"
        "    let _brigade_sanity_res = (|| {\n"
        f"{inner}\n"
        "    })();\n"
        f'    assert!(false, "{FALSE_CONTROL_MARKER}");\n'
        "    _brigade_sanity_res\n"
        "}"
    )
    header = text[item_start:fn_start]
    cleaned_header = cleaned[item_start:fn_start]
    should_panic_spans = [(m.start(), m.end()) for m in kani._SHOULD_PANIC_RE.finditer(cleaned_header)]
    if should_panic_spans:
        header_chars = list(header)
        for start, end in should_panic_spans:
            for idx in range(start, end):
                if header_chars[idx] != "\n":
                    header_chars[idx] = " "
        header = "".join(header_chars)
    mutated = text[:item_start] + header + text[fn_start:open_brace] + wrapped_body + text[close_brace + 1 :]
    return mutated, None


def _enclosing_block_headers(cleaned: str, offset: int) -> list[str]:
    """Return header text for each enclosing ``{ ... }`` block around ``offset``."""
    stack: list[str] = []
    for idx in range(offset):
        ch = cleaned[idx]
        if ch == "{":
            # Scan backward to the prior delimiter for this block's header.
            cursor = idx - 1
            while cursor >= 0 and cleaned[cursor] not in "};":
                cursor -= 1
            stack.append(cleaned[cursor + 1 : idx])
        elif ch == "}" and stack:
            stack.pop()
    return stack


def _headers_match_qualifiers(headers: list[str], qualifiers: list[str]) -> bool:
    if not qualifiers:
        return True
    q_idx = 0
    for header in headers:
        if q_idx >= len(qualifiers):
            break
        qual = qualifiers[q_idx]
        if re.search(r"\b(?:impl|mod)\b[^\{;]*\b" + re.escape(qual) + r"\b", header):
            q_idx += 1
    return q_idx == len(qualifiers)


def _mutate_body_target(text: str, fn_path: str, *, should_panic: bool) -> tuple[str | None, str | None, str | None]:
    """Replace ``fn_path``'s body with a sentinel panic (or ``loop {}``)."""
    cleaned = kani._strip_rust_comments(text)
    parts = fn_path.split("::")
    short_name = parts[-1]
    qualifiers = parts[:-1]
    candidates: list[tuple[int, int]] = []
    for match in re.finditer(r"\bfn\s+" + re.escape(short_name) + r"\b", cleaned):
        span = _find_fn_body_span(cleaned, match.end())
        if span is None:
            continue
        if qualifiers:
            headers = _enclosing_block_headers(cleaned, match.start())
            if not _headers_match_qualifiers(headers, qualifiers):
                continue
        candidates.append(span)
    if not candidates:
        return None, None, f"body_break_target_not_found: {fn_path}"
    if len(candidates) > 1:
        return None, None, f"body_break_target_ambiguous: {fn_path} ({len(candidates)} matches)"
    open_brace, close_brace = candidates[0]
    if should_panic:
        mutation = "loop {}"
        replacement = "{ loop {} }"
    else:
        mutation = f'panic!("{BODY_BREAK_MARKER}")'
        replacement = f'{{ panic!("{BODY_BREAK_MARKER}"); }}'
    mutated = text[:open_brace] + replacement + text[close_brace + 1 :]
    return mutated, mutation, None


def _run_kani_once(
    iso_runner: Any,
    argv: list[str],
    *,
    cwd: Path,
    timeout: int,
    log_dir: Path,
    prefix: str,
) -> tuple[int | None, str, str, bool, dict[str, Any]]:
    started = time.perf_counter()
    timed_out = False
    try:
        result = iso_runner(argv, timeout=timeout, cwd=cwd)
        exit_code: int | None = int(result.returncode)
        stdout_text = result.stdout or ""
        stderr_text = result.stderr or ""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_code = None
        stdout_text = _decode_timeout(exc.stdout)
        stderr_text = _decode_timeout(exc.stderr) or f"verification timed out after {timeout}s"
    except FileNotFoundError as exc:
        raise kani.KaniUnavailableError(f"cargo kani unavailable: {exc}") from exc
    except OSError as exc:
        raise kani.KaniUnavailableError(f"cargo kani failed to start: {exc}") from exc
    duration = round(time.perf_counter() - started, 3)
    stdout_name = f"{prefix}.stdout.log"
    stderr_name = f"{prefix}.stderr.log"
    log_dir.mkdir(parents=True, exist_ok=True)
    (log_dir / stdout_name).write_text(stdout_text, encoding="utf-8")
    (log_dir / stderr_name).write_text(stderr_text, encoding="utf-8")
    cmd_entry = {
        "argv": list(argv),
        "cwd": str(cwd),
        "exit_code": exit_code if exit_code is not None else -1,
        "duration_seconds": duration,
        "stdout_log": stdout_name,
        "stderr_log": stderr_name,
    }
    return exit_code, stdout_text, stderr_text, timed_out, cmd_entry


def _body_target_policy_error(rel_path: str, policy: proof_policy.ProofPolicy) -> str | None:
    if not any(proof_policy.glob_matches(glob, rel_path) for glob in policy.impl_globs):
        return f"body_target_outside_impl_globs: {rel_path}"
    if any(proof_policy.glob_matches(glob, rel_path) for glob in policy.spec_globs):
        return f"body_target_in_spec_globs: {rel_path}"
    if any(proof_policy.glob_matches(glob, rel_path) for glob in policy.build_config_globs):
        return f"body_target_in_build_config_globs: {rel_path}"
    return None


def _real_repo_unchanged(
    git_before: dict[str, Any],
    git_after: dict[str, Any],
    digests_before: dict[str, str],
    digests_after: dict[str, str],
) -> bool:
    return (
        git_before.get("head") == git_after.get("head")
        and git_before.get("tree_fingerprint") == git_after.get("tree_fingerprint")
        and digests_before == digests_after
    )


def run_target_sanity(
    target_root: Path,
    policy: proof_policy.ProofPolicy,
    target_spec: proof_policy.TargetSpec,
    *,
    body_target_override: str | None = None,
    timeout_seconds: int | None = None,
    strict: bool = False,
    keep_temp: bool = False,
    runner: Any | None = None,
) -> SanityTargetResult:
    """Run isolated reachability, false-control, and body-break checks for one target."""
    if policy.checker.name != "kani":
        raise proof_policy.ProofPolicyError(
            f"proof sanity is currently supported for 'kani' policies only (policy checker is {policy.checker.name!r})"
        )
    root = target_root.expanduser().resolve()
    sanity_spec = proof_policy.parse_target_sanity(target_spec)
    effective_body_target: str | None = sanity_spec.body_target
    if body_target_override is not None:
        rel_path, fn_name = proof_policy.parse_body_target(body_target_override)
        effective_body_target = f"{rel_path}::{fn_name}"

    timeout = timeout_seconds if timeout_seconds is not None else policy.budgets.per_target_timeout_seconds
    if timeout < 1:
        raise ValueError("--timeout must be >= 1")

    # Probe toolchain BEFORE creating any temp dir or copying workspace.
    kani.probe_kani_version(root, runner=runner)
    kani.probe_rustc_version(root, runner=runner)

    digests_before = proof_policy.policy_digests(root, policy)
    git_before = proof_policy.git_identity(root)

    started_at = _now_iso()
    started = time.perf_counter()
    run_id = f"{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}-proof-sanity-{uuid4().hex[:6]}"
    run_dir = proof_receipt.run_dir(root, run_id)

    tmp_root = Path(tempfile.mkdtemp(prefix="brigade-proof-sanity-"))
    preserved_tmp: Path | None = tmp_root if keep_temp else None
    real_unchanged = True
    try:
        iso_repo = tmp_root / "repo"
        cargo_target_dir = tmp_root / "cargo-target"
        cargo_target_dir.mkdir(parents=True, exist_ok=True)
        copy_isolated_workspace(root, iso_repo)

        child_env = kani._sanitized_env()
        child_env["CARGO_TARGET_DIR"] = str(cargo_target_dir)
        iso_runner = _make_env_runner(runner, child_env)

        run_dir.mkdir(parents=True, exist_ok=True)
        sanity_failures: list[str] = []
        policy_violations: list[str] = []
        all_commands: list[dict[str, Any]] = []
        any_timeout = False

        # 1. Baseline reachability / non-vacuity check.
        baseline = kani.check_target(
            iso_repo,
            policy,
            target_spec,
            timeout_seconds=timeout,
            runner=iso_runner,
            log_dir=run_dir,
        )
        all_commands.extend(baseline.commands)
        policy_violations.extend(baseline.policy_violations)
        total_checks = baseline.checks_summary.total
        unreachable = baseline.checks_summary.unreachable
        reach_enabled = bool(baseline.checker_info.get("assertion_reach_checks_enabled"))
        reach_status = "pass"
        if baseline.status == "TIMEOUT":
            any_timeout = True
            reach_status = "fail"
            sanity_failures.append("baseline_timeout")
        elif baseline.status == "POLICY_VIOLATION":
            reach_status = "fail"
            sanity_failures.append("baseline_policy_violation")
        elif baseline.status != "PROVED":
            reach_status = "fail"
            sanity_failures.append(f"baseline_not_proved: {baseline.status}")
        elif total_checks <= 0:
            reach_status = "fail"
            sanity_failures.append("baseline_zero_checks")
        elif unreachable > 0:
            reach_status = "fail"
            sanity_failures.append(f"baseline_unreachable_checks: {unreachable}")
        elif not reach_enabled:
            reach_status = "fail"
            sanity_failures.append("assertion_reach_checks_disabled")

        argv = kani._build_argv(policy, target_spec)
        spec_file_path = iso_repo / target_spec.spec_file
        original_spec_bytes: bytes | None = None
        harness_should_panic = False
        if spec_file_path.is_file() and not spec_file_path.is_symlink():
            original_spec_bytes = spec_file_path.read_bytes()
            harness_should_panic = _harness_has_should_panic(
                original_spec_bytes.decode("utf-8", errors="replace"),
                target_spec.harness,
            )

        # 2. False-control probe.
        fc_status = "skipped"
        fc_observed: str | None = None
        fc_stdout_log: str | None = None
        can_mutate = baseline.status not in ("POLICY_VIOLATION", "TIMEOUT")
        if can_mutate and sanity_spec.require_false_control:
            if original_spec_bytes is None:
                fc_status = "fail"
                sanity_failures.append(f"false_control_spec_missing: {target_spec.spec_file}")
            else:
                orig_spec_text = original_spec_bytes.decode("utf-8")
                mutated_spec, err = _inject_false_control(orig_spec_text, target_spec.harness)
                if mutated_spec is None:
                    fc_status = "fail"
                    sanity_failures.append(err or "false_control_injection_failed")
                else:
                    try:
                        spec_file_path.write_text(mutated_spec, encoding="utf-8")
                        _fc_code, fc_out, fc_err, fc_timeout, fc_cmd = _run_kani_once(
                            iso_runner,
                            argv,
                            cwd=iso_repo,
                            timeout=timeout,
                            log_dir=run_dir,
                            prefix="02-false-control",
                        )
                    finally:
                        spec_file_path.write_bytes(original_spec_bytes)
                    all_commands.append(fc_cmd)
                    fc_stdout_log = fc_cmd["stdout_log"]
                    fc_parsed = kani.parse_kani_output(fc_out, fc_err)
                    fc_observed = str(fc_parsed["harness_result"])
                    fc_verified_failed = bool(_VERIFICATION_FAILED_RE.search(fc_out))
                    fc_unreachable = fc_parsed["checks_summary"].unreachable
                    if fc_timeout:
                        any_timeout = True
                        fc_status = "fail"
                        sanity_failures.append("false_control_timeout")
                    elif fc_observed == "failed" and fc_verified_failed and fc_unreachable == 0:
                        fc_status = "pass"
                    elif fc_observed == "successful" or fc_unreachable > 0 or _VERIFICATION_SUCCESS_RE.search(fc_out):
                        fc_status = "fail"
                        sanity_failures.append("vacuous_assumptions_or_unreachable_control")
                    else:
                        fc_status = "fail"
                        sanity_failures.append("false_control_compile_error")

        # 3. Body-break mutation check.
        bb_status = "skipped"
        bb_mutation: str | None = None
        bb_observed: str | None = None
        bb_stdout_log: str | None = None
        if effective_body_target is None:
            if strict:
                bb_status = "fail"
                sanity_failures.append("missing_body_target")
        elif can_mutate and (body_target_override is not None or sanity_spec.require_body_break):
            rel_path, fn_name = proof_policy.parse_body_target(effective_body_target)
            target_violation = _body_target_policy_error(rel_path, policy)
            if target_violation is not None:
                bb_status = "fail"
                policy_violations.append(target_violation)
                sanity_failures.append(target_violation)
            else:
                body_file = iso_repo / rel_path
                try:
                    body_file.resolve().relative_to(iso_repo.resolve())
                except ValueError:
                    body_file_ok = False
                else:
                    body_file_ok = body_file.is_file() and not body_file.is_symlink()
                if not body_file_ok:
                    bb_status = "fail"
                    sanity_failures.append(f"body_break_file_missing: {rel_path}")
                else:
                    original_body_bytes = body_file.read_bytes()
                    mutated_body, mutation_desc, err = _mutate_body_target(
                        original_body_bytes.decode("utf-8"),
                        fn_name,
                        should_panic=harness_should_panic,
                    )
                    bb_mutation = mutation_desc
                    if mutated_body is None:
                        bb_status = "fail"
                        sanity_failures.append(err or "body_break_mutation_failed")
                    else:
                        try:
                            body_file.write_text(mutated_body, encoding="utf-8")
                            _bb_code, bb_out, bb_err, bb_timeout, bb_cmd = _run_kani_once(
                                iso_runner,
                                argv,
                                cwd=iso_repo,
                                timeout=timeout,
                                log_dir=run_dir,
                                prefix="03-body-break",
                            )
                        finally:
                            body_file.write_bytes(original_body_bytes)
                        all_commands.append(bb_cmd)
                        bb_stdout_log = bb_cmd["stdout_log"]
                        bb_parsed = kani.parse_kani_output(bb_out, bb_err)
                        bb_observed = str(bb_parsed["harness_result"])
                        bb_verified_failed = bool(_VERIFICATION_FAILED_RE.search(bb_out))
                        if bb_timeout:
                            any_timeout = True
                            bb_status = "fail"
                            sanity_failures.append("body_break_timeout")
                        elif bb_observed == "failed" and bb_verified_failed:
                            bb_status = "pass"
                        elif bb_observed == "successful" or _VERIFICATION_SUCCESS_RE.search(bb_out):
                            bb_status = "fail"
                            sanity_failures.append("body_break_mutation_survived")
                        else:
                            bb_status = "fail"
                            sanity_failures.append("body_break_compile_error")

        digests_after = proof_policy.policy_digests(root, policy)
        git_after = proof_policy.git_identity(root)
        real_unchanged = _real_repo_unchanged(git_before, git_after, digests_before, digests_after)
        if not real_unchanged:
            policy_violations.append("real_repo_mutated_during_sanity")
            sanity_failures.append("real_repo_mutated_during_sanity")

        if policy_violations:
            status = "POLICY_VIOLATION"
        elif any_timeout:
            status = "TIMEOUT"
        elif sanity_failures:
            status = "SANITY_FAIL"
        else:
            status = "SANITY_PASS"

        repro_cmd = ["brigade", "proof", "sanity", target_spec.id, "--target", "."]
        if body_target_override is not None:
            repro_cmd.extend(["--body-target", body_target_override])
        if strict:
            repro_cmd.append("--strict")

        payload: dict[str, Any] = {
            "receipt_kind": "sanity",
            "started_at": started_at,
            "completed_at": _now_iso(),
            "duration_seconds": round(time.perf_counter() - started, 3),
            "harness": target_spec.harness,
            "package": target_spec.package,
            "harness_result": baseline.harness_result,
            "trust_boundary": policy.trust_boundary,
            "trust_boundary_note": policy.trust_boundary_note,
            "checker": baseline.checker_info,
            "cache_mode": baseline.cache_mode,
            "checks_summary": baseline.checks_summary.as_dict(),
            "observed_bounds": baseline.observed_bounds,
            "observed_stubs": baseline.observed_stubs,
            "observed_assumptions": baseline.observed_assumptions,
            "observed_axioms": baseline.observed_axioms,
            "failed_checks": baseline.failed_checks,
            "counterexamples": baseline.counterexamples,
            "disallowed_bounds": baseline.disallowed_bounds,
            "disallowed_stubs": baseline.disallowed_stubs,
            "disallowed_assumptions": baseline.disallowed_assumptions,
            "disallowed_flags": baseline.disallowed_flags,
            "impl_backdoor_findings": baseline.impl_backdoor_findings,
            "missing_targets": baseline.missing_targets,
            "spec_lock_violations": baseline.spec_lock_violations,
            "build_config_violations": baseline.build_config_violations,
            "policy_violations": policy_violations,
            "commands": all_commands,
            "repro_cmd": repro_cmd,
            "sanity_failures": sanity_failures,
            "sanity": {
                "isolated_workspace": True,
                "isolation_mode": "filtered_temp_copy",
                "real_repo_tree_unchanged": real_unchanged,
                "reachability": {
                    "status": reach_status,
                    "total_checks": total_checks,
                    "unreachable": unreachable,
                    "assertion_reach_checks_enabled": reach_enabled,
                },
                "false_control": {
                    "status": fc_status,
                    "expected": "failed",
                    "observed_harness_result": fc_observed,
                    "stdout_log": fc_stdout_log,
                },
                "body_break": {
                    "status": bb_status,
                    "body_target": effective_body_target,
                    "mutation": bb_mutation,
                    "expected": "failed",
                    "observed_harness_result": bb_observed,
                    "stdout_log": bb_stdout_log,
                },
            },
        }
        doc = proof_receipt.build_receipt(
            payload,
            run_id=run_id,
            target_id=target_spec.id,
            status=status,
            digests_input=digests_after,
            git=git_after,
        )
        receipt_path = proof_receipt.write_receipt(root, doc)
        return SanityTargetResult(
            run_id=run_id,
            target_id=target_spec.id,
            status=status,
            sanity_failures=sanity_failures,
            receipt_path=receipt_path,
            receipt=doc,
            temp_dir=preserved_tmp,
        )
    finally:
        if not keep_temp:
            shutil.rmtree(tmp_root, ignore_errors=True)
