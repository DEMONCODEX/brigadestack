"""Lean 4 checker adapter for Brigade's Proof Engineering pack.

Uses ``shell=False`` subprocess execution with a sanitized environment, builds
the target module via ``lake build <Module>``, runs a deterministic scratch
introspection script (``audit.lean``, saved in the run directory and hashed
into ``digests.logs``) via ``lake env lean``, enforces checker-native soundness
rules (rejecting ``sorryAx``, ``Lean.ofReduceBool``/``Lean.trustCompiler``
unless allowed, unlisted axioms, declaration type-signature drift,
``@[implemented_by]``, and ``@[extern]``), and optionally replays exported
``.olean`` files with ``lean4checker``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..policy import (
    LEAN_DECLARATION_RE,
    LEAN_MODULE_RE,
    ProofPolicy,
    TargetSpec,
    impl_files,
    matching_audit_allowance,
)
from .base import CheckerUnavailableError, ChecksSummary, CheckTargetResult

name = "lean4"

AUDIT_SCRIPT_NAME = "audit.lean"
AUDIT_JSON_SENTINEL = "BRIGADE_LEAN_AUDIT_JSON:"

ALWAYS_FORBIDDEN_AXIOMS = frozenset({"sorryAx"})
NATIVE_DECIDE_AXIOMS = frozenset({"Lean.ofReduceBool", "Lean.trustCompiler"})

_DANGEROUS_FLAGS = frozenset(
    {
        "--trust",
        "-t",
        "--plugin",
        "--load-dynlib",
        "--root",
    }
)
_SEMVER_RE = re.compile(r"(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)")
_SHORT_SEMVER_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?)")
_LEAN_ERROR_RE = re.compile(r"^([^\s:][^:\n]*):(\d+):(\d+):\s*error:\s*(.+)$")
_IMPLEMENTED_BY_RE = re.compile(r"@\[\s*(?:[^\]\n]*,\s*)?implemented_by\b")
_EXTERN_RE = re.compile(r"@\[\s*(?:[^\]\n]*,\s*)?extern\b")

__all__ = [
    "ALWAYS_FORBIDDEN_AXIOMS",
    "AUDIT_JSON_SENTINEL",
    "AUDIT_SCRIPT_NAME",
    "CheckerUnavailableError",
    "CheckTargetResult",
    "ChecksSummary",
    "LakeVersionInfo",
    "Lean4CheckerInfo",
    "LeanUnavailableError",
    "LeanVersionInfo",
    "NATIVE_DECIDE_AXIOMS",
    "audit_lean_sources",
    "audit_lean_sources_detailed",
    "check_target",
    "name",
    "normalize_type_signature",
    "parse_audit_output",
    "parse_lake_build_output",
    "probe_lake_version",
    "probe_lean4checker",
    "probe_lean_version",
    "read_lean_toolchain",
    "render_audit_script",
    "type_signature_digest",
    "validate_effective_flags",
]


class LeanUnavailableError(CheckerUnavailableError):
    """The lean or lake executable is unavailable."""


@dataclass(frozen=True)
class LeanVersionInfo:
    observed: str
    version: str | None = None
    pinned: str | None = None
    match: bool = False


@dataclass(frozen=True)
class LakeVersionInfo:
    observed: str
    version: str | None = None


@dataclass(frozen=True)
class Lean4CheckerInfo:
    available: bool
    detail: str = ""


def _version_core(value: str | None) -> str | None:
    if not value:
        return None
    match = _SEMVER_RE.search(value)
    if match:
        return match.group(1)
    short = _SHORT_SEMVER_RE.search(value)
    return short.group(1) if short else None


def _norm_pin(value: str | None) -> str | None:
    if not value:
        return None
    core = _version_core(value.strip())
    return core if core else value.strip().lstrip("v")


def _sanitized_env() -> dict[str, str]:
    blocked = {
        "LEAN_PATH",
        "LEAN_SRC_PATH",
        "LEAN_SYSROOT",
        "LEAN_OPTS",
        "LAKE_OPTS",
        "LAKE_OVERRIDE_LEAN",
        "ELAN_TOOLCHAIN",
        "LEAN_AR",
        "LEAN_CC",
    }
    return {key: value for key, value in os.environ.items() if key not in blocked}


def _run_cmd(argv: list[str], *, timeout: float = 30.0, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=str(cwd) if cwd is not None else None,
        env=_sanitized_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        shell=False,
        check=False,
        timeout=timeout,
    )


def _runner_call(argv: list[str], timeout: float, cwd: Path, runner: Any | None) -> Any:
    if runner is not None:
        return runner(argv, timeout=timeout, cwd=cwd)
    return _run_cmd(argv, timeout=timeout, cwd=cwd)


def _decode_timeout(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def read_lean_toolchain(path: Path) -> str | None:
    """Read the pinned Lean toolchain specifier from ``lean-toolchain``."""
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            return stripped
    return None


def probe_lean_version(target_root: Path, *, runner: Any | None = None) -> LeanVersionInfo:
    try:
        result = _runner_call(["lake", "env", "lean", "--version"], 30.0, target_root, runner)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise LeanUnavailableError(f"lean unavailable: {exc}") from exc
    if result.returncode != 0:
        # A broken lakefile.lean causes `lake env` to fail even when Lean is installed;
        # fall back to `lean --version` so `lake build` still runs and records a receipt.
        try:
            fallback = _runner_call(["lean", "--version"], 30.0, target_root, runner)
        except (OSError, subprocess.TimeoutExpired) as exc:
            detail = (result.stderr or result.stdout or "").strip()
            raise LeanUnavailableError(f"lean unavailable: {detail or exc}") from exc
        if fallback.returncode != 0:
            detail = (fallback.stderr or fallback.stdout or result.stderr or result.stdout or "").strip()
            raise LeanUnavailableError(f"lean unavailable: {detail or 'non-zero exit'}")
        result = fallback
    raw = (result.stdout or result.stderr or "").strip()
    lines = raw.splitlines()
    observed = lines[0].strip() if lines else ""
    return LeanVersionInfo(observed=observed, version=_version_core(observed))


def probe_lake_version(target_root: Path, *, runner: Any | None = None) -> LakeVersionInfo:
    try:
        result = _runner_call(["lake", "--version"], 30.0, target_root, runner)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise LeanUnavailableError(f"lake unavailable: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise LeanUnavailableError(f"lake unavailable: {detail or 'non-zero exit'}")
    raw = (result.stdout or result.stderr or "").strip()
    lines = raw.splitlines()
    observed = lines[0].strip() if lines else ""
    return LakeVersionInfo(observed=observed, version=_version_core(observed))


def _looks_unavailable(returncode: int, stdout: str, stderr: str) -> bool:
    if returncode == 127:
        return True
    combined = f"{stdout}\n{stderr}".lower()
    return any(
        needle in combined
        for needle in (
            "no such file or directory",
            "command not found",
            "unknown executable",
            "failed to execute",
            "could not execute external process",
            "execvp",
            "is not recognized as an internal or external command",
            "the system cannot find the file specified",
            "os error 2",
        )
    )


def probe_lean4checker(target_root: Path, *, runner: Any | None = None) -> Lean4CheckerInfo:
    try:
        result = _runner_call(["lake", "env", "lean4checker", "--help"], 30.0, target_root, runner)
    except FileNotFoundError as exc:
        return Lean4CheckerInfo(available=False, detail=str(exc))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return Lean4CheckerInfo(available=False, detail=str(exc))
    stdout = result.stdout or ""
    stderr = result.stderr or ""
    if result.returncode == 0:
        first = (stdout.strip() or stderr.strip() or "lean4checker available").splitlines()[0]
        return Lean4CheckerInfo(available=True, detail=first)
    if _looks_unavailable(int(result.returncode), stdout, stderr):
        detail = (stderr.strip() or stdout.strip() or "lean4checker not found").splitlines()[0]
        return Lean4CheckerInfo(available=False, detail=detail)
    # Lean 4.14's lean4checker does not implement --help (exits non-zero while
    # still having executed); any non-unavailable exit confirms the binary exists.
    first = (stderr.strip() or stdout.strip() or f"lean4checker present (exit {result.returncode})").splitlines()[0]
    return Lean4CheckerInfo(available=True, detail=first)


def validate_effective_flags(flags: list[str], policy: ProofPolicy) -> list[str]:
    """Return violation messages for missing required flags or forbidden/dangerous flags."""
    violations: list[str] = []
    checker = policy.checker
    flag_list = [str(item) for item in flags]
    for required in checker.required_flags:
        if required not in flag_list:
            violations.append(f"missing_required_flag: {required}")
    forbidden = set(checker.forbidden_flags) | set(_DANGEROUS_FLAGS)
    for flag in flag_list:
        if flag in forbidden:
            violations.append(f"forbidden_flag: {flag}")
            continue
        for bad in forbidden:
            if flag.startswith(f"{bad}="):
                violations.append(f"forbidden_flag: {flag}")
                break
    return violations


def normalize_type_signature(type_expr: str) -> str:
    """Canonicalize whitespace in a Lean type signature expression."""
    return " ".join(type_expr.split())


def type_signature_digest(type_expr: str) -> str:
    """Compute the pinned ``sha256:<hex>`` digest for a normalized Lean type signature."""
    normalized = normalize_type_signature(type_expr)
    return "sha256:" + hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _lean_name_literal(name_str: str) -> str:
    expr = "Name.anonymous"
    for seg in name_str.split("."):
        escaped = seg.replace("\\", "\\\\").replace('"', '\\"')
        expr = f'Name.str ({expr}) "{escaped}"'
    return expr


def render_audit_script(module: str, declarations: Sequence[str]) -> str:
    """Generate the deterministic ``audit.lean`` kernel introspection script."""
    if not LEAN_MODULE_RE.fullmatch(module):
        raise ValueError(f"invalid Lean module identifier: {module!r}")
    if not declarations:
        raise ValueError("declarations must be non-empty")
    for decl in declarations:
        if not LEAN_DECLARATION_RE.fullmatch(decl):
            raise ValueError(f"invalid Lean declaration identifier: {decl!r}")
    decl_entries = ", ".join(_lean_name_literal(decl) for decl in declarations)
    escaped_mod = module.replace("\\", "\\\\").replace('"', '\\"')
    return (
        "import Lean\n"
        f"import {module}\n"
        "\n"
        "open Lean Elab Command Meta\n"
        "\n"
        "private def _brigadeIsStdModule (modName : Name) : Bool :=\n"
        "  let root := modName.getRoot.toString\n"
        '  root == "Init" || root == "Std" || root == "Lean" || root == "Lake"\n'
        "\n"
        "private def _brigadeConstKind : ConstantInfo → String\n"
        '  | .axiomInfo _  => "axiom"\n'
        '  | .defnInfo _   => "def"\n'
        '  | .thmInfo _    => "theorem"\n'
        '  | .opaqueInfo _ => "opaque"\n'
        '  | .quotInfo _   => "quot"\n'
        '  | .inductInfo _ => "inductive"\n'
        '  | .ctorInfo _   => "ctor"\n'
        '  | .recInfo _    => "recursor"\n'
        "\n"
        "private partial def _brigadeCollectDeps (env : Environment) (start : Name) : Array Name :=\n"
        "  let rec go (queue : List Name) (visited : NameSet) (acc : Array Name) : Array Name :=\n"
        "    match queue with\n"
        "    | [] => acc\n"
        "    | n :: rest =>\n"
        "      if visited.contains n then\n"
        "        go rest visited acc\n"
        "      else\n"
        "        let visited := visited.insert n\n"
        "        let isStd :=\n"
        "          match env.getModuleIdxFor? n with\n"
        "          | some idx =>\n"
        "            if h : idx.toNat < env.header.moduleNames.size then\n"
        "              _brigadeIsStdModule env.header.moduleNames[idx.toNat]\n"
        "            else\n"
        "              false\n"
        "          | none => false\n"
        "        if isStd then\n"
        "          go rest visited acc\n"
        "        else\n"
        "          let acc := acc.push n\n"
        "          let next :=\n"
        "            match env.find? n with\n"
        "            | some ci => ci.getUsedConstantsAsSet.toList\n"
        "            | none => []\n"
        "          go (next ++ rest) visited acc\n"
        "  go [start] {} #[]\n"
        "\n"
        "#eval show CommandElabM Unit from do\n"
        "  let env ← getEnv\n"
        f"  let targets : List Name := [{decl_entries}]\n"
        "  let mut declJsons : Array Json := #[]\n"
        "  for target in targets do\n"
        "    match env.find? target with\n"
        "    | none =>\n"
        "      declJsons := declJsons.push (Json.mkObj [\n"
        '        ("name", Json.str target.toString),\n'
        '        ("found", Json.bool false),\n'
        '        ("kind", Json.str "missing"),\n'
        '        ("type_expr", Json.str ""),\n'
        '        ("axioms", Json.arr #[]),\n'
        '        ("implemented_by", Json.arr #[]),\n'
        '        ("extern_decls", Json.arr #[])\n'
        "      ])\n"
        "    | some ci =>\n"
        "      let axioms ← liftCoreM (Lean.collectAxioms target)\n"
        "      let sortedAxioms := (axioms.map (·.toString)).qsort (· < ·)\n"
        "      let typeStr ← liftTermElabM do\n"
        "        withOptions (fun o =>\n"
        "          ((o.setBool `pp.all true).setBool `pp.fullNames true).setBool `pp.universes true) do\n"
        "          return toString (← Meta.ppExpr ci.type)\n"
        "      let deps := _brigadeCollectDeps env target\n"
        "      let mut implBy : Array String := #[]\n"
        "      let mut externs : Array String := #[]\n"
        "      for dep in deps do\n"
        "        match Lean.Compiler.getImplementedBy? env dep with\n"
        '        | some implName => implBy := implBy.push s!"{dep} -> {implName}"\n'
        "        | none => pure ()\n"
        "        if Lean.isExtern env dep then\n"
        "          externs := externs.push dep.toString\n"
        "      let sortedImplBy := implBy.qsort (· < ·)\n"
        "      let sortedExterns := externs.qsort (· < ·)\n"
        "      declJsons := declJsons.push (Json.mkObj [\n"
        '        ("name", Json.str target.toString),\n'
        '        ("found", Json.bool true),\n'
        '        ("kind", Json.str (_brigadeConstKind ci)),\n'
        '        ("type_expr", Json.str typeStr),\n'
        '        ("axioms", Json.arr (sortedAxioms.map Json.str)),\n'
        '        ("implemented_by", Json.arr (sortedImplBy.map Json.str)),\n'
        '        ("extern_decls", Json.arr (sortedExterns.map Json.str))\n'
        "      ])\n"
        "  let payload := Json.mkObj [\n"
        f'    ("module", Json.str "{escaped_mod}"),\n'
        '    ("declarations", Json.arr declJsons)\n'
        "  ]\n"
        f'  IO.println ("{AUDIT_JSON_SENTINEL}" ++ payload.compress)\n'
    )


def parse_audit_output(stdout: str, stderr: str = "") -> dict[str, Any]:
    """Extract the machine-readable JSON emitted by ``audit.lean``."""
    for line in reversed(stdout.splitlines()):
        stripped = line.strip()
        if stripped.startswith(AUDIT_JSON_SENTINEL):
            raw_json = stripped[len(AUDIT_JSON_SENTINEL) :].strip()
            try:
                parsed = json.loads(raw_json)
            except json.JSONDecodeError as exc:
                raise ValueError(f"malformed audit.lean JSON output: {exc}") from exc
            if not isinstance(parsed, dict) or not isinstance(parsed.get("declarations"), list):
                raise ValueError("audit.lean JSON output missing 'declarations' array")
            return parsed
    detail = (stderr.strip() or stdout.strip() or "no audit output")[:300]
    raise ValueError(f"audit.lean did not emit {AUDIT_JSON_SENTINEL} payload ({detail})")


def parse_lake_build_output(stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    """Parse Lean compiler diagnostics from ``lake build`` output."""
    combined = "\n".join(part for part in (stdout, stderr) if part)
    failed: list[dict[str, Any]] = []
    for line in combined.splitlines():
        match = _LEAN_ERROR_RE.match(line.strip())
        if match:
            failed.append(
                {
                    "id": f"lean_error:{match.group(1)}:{match.group(2)}",
                    "status": "failed",
                    "file": match.group(1),
                    "line": int(match.group(2)),
                    "description": match.group(4).strip(),
                }
            )
    return failed


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _strip_lean_comments_and_strings(text: str) -> str:
    """Mask Lean line comments (``--``), nested block comments (``/- -/``), and strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "-" and i + 1 < n and text[i + 1] == "-":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "-":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "-":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif text[i] == "-" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
            continue
        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                if text[i] == '"':
                    out.append('"')
                    i += 1
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def audit_lean_sources_detailed(target_root: Path, policy: ProofPolicy) -> tuple[list[str], list[dict[str, Any]]]:
    """Secondary source audit over editable impl Lean files, returning ``(findings, applied_allowances)``."""
    findings: list[str] = []
    applied: list[dict[str, Any]] = []
    for path in impl_files(target_root, policy):
        if path.suffix != ".lean":
            continue
        rel = path.relative_to(target_root.resolve()).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            findings.append(f"impl_unreadable: {rel}: {exc}")
            continue
        cleaned = _strip_lean_comments_and_strings(text)
        for regex, label in (
            (_IMPLEMENTED_BY_RE, "implemented_by_in_impl"),
            (_EXTERN_RE, "extern_in_impl"),
        ):
            match = regex.search(cleaned)
            if match:
                line = _line_of(cleaned, match.start())
                allowance = matching_audit_allowance(policy, label, rel)
                if allowance is not None:
                    entry: dict[str, Any] = {
                        "rule": label,
                        "path": rel,
                        "location": f"{rel}:{line}",
                        "matched_paths": list(allowance.paths),
                    }
                    if allowance.reason:
                        entry["reason"] = allowance.reason
                    applied.append(entry)
                else:
                    findings.append(f"{label}: {rel}:{line}")
    return findings, applied


def audit_lean_sources(target_root: Path, policy: ProofPolicy) -> list[str]:
    """Secondary source audit over editable impl Lean files for ``@[implemented_by]`` / ``@[extern]``."""
    findings, _applied = audit_lean_sources_detailed(target_root, policy)
    return findings


def _write_log_pair(
    log_dir: Path | None,
    stdout_name: str,
    stderr_name: str,
    stdout_text: str,
    stderr_text: str,
    log_contents: dict[str, str],
) -> None:
    log_contents[stdout_name] = stdout_text
    log_contents[stderr_name] = stderr_text
    if log_dir is not None:
        log_dir.mkdir(parents=True, exist_ok=True)
        (log_dir / stdout_name).write_text(stdout_text, encoding="utf-8")
        (log_dir / stderr_name).write_text(stderr_text, encoding="utf-8")


def _build_lake_argv(policy: ProofPolicy, target_spec: TargetSpec) -> list[str]:
    argv = ["lake", "build", target_spec.module]
    for required in policy.checker.required_flags:
        if required not in argv:
            argv.append(required)
    return argv


def check_target(
    target_root: Path,
    policy: ProofPolicy,
    target_spec: TargetSpec,
    *,
    timeout_seconds: int | None = None,
    clean: bool = False,
    runner: Any | None = None,
    log_dir: Path | None = None,
) -> CheckTargetResult:
    """Build and audit one Lean 4 proof target under policy and return a normalized result."""
    started = time.perf_counter()
    timeout = timeout_seconds if timeout_seconds is not None else policy.budgets.per_target_timeout_seconds
    deadline = started + float(timeout)

    def _remaining_budget(argv: list[str]) -> float:
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(argv, timeout, output="", stderr=f"target timeout exceeded ({timeout}s)")
        return remaining

    if not LEAN_MODULE_RE.fullmatch(target_spec.module or ""):
        raise ValueError(f"invalid Lean module identifier: {target_spec.module!r}")
    if not target_spec.declarations:
        raise ValueError(f"target {target_spec.id!r} must declare at least one Lean declaration")

    policy_violations: list[str] = []
    disallowed_flags: list[str] = []
    disallowed_axioms: list[str] = []
    missing_targets: list[str] = []
    failed_checks: list[dict[str, Any]] = []
    observed_axioms_set: set[str] = set()
    observed_declarations: list[dict[str, Any]] = []

    build_argv = _build_lake_argv(policy, target_spec)
    flag_violations = validate_effective_flags(build_argv[2:], policy)
    for item in flag_violations:
        if item.startswith("forbidden_flag"):
            disallowed_flags.append(item)
        policy_violations.append(item)

    lean_info = probe_lean_version(target_root, runner=runner)
    lake_info = probe_lake_version(target_root, runner=runner)
    pinned_lean = _norm_pin(policy.checker.pinned_version)
    lean_match = bool(pinned_lean and lean_info.version == pinned_lean)
    if not lean_match:
        policy_violations.append(
            f"lean_version_mismatch: observed {lean_info.observed!r} version {lean_info.version!r}, "
            f"pinned {policy.checker.pinned_version!r}"
        )

    toolchain_rel = policy.checker.toolchain_file
    toolchain_path = target_root / toolchain_rel
    toolchain_spec = read_lean_toolchain(toolchain_path)
    if not toolchain_path.is_file():
        policy_violations.append(f"toolchain_file_missing: {toolchain_rel}")
    elif toolchain_spec is None:
        policy_violations.append(f"toolchain_channel_missing: {toolchain_rel}")
    elif pinned_lean and _norm_pin(toolchain_spec) != pinned_lean:
        policy_violations.append(
            f"toolchain_pin_mismatch: {toolchain_rel} channel {toolchain_spec!r}, "
            f"pinned {policy.checker.pinned_version!r}"
        )

    spec_path = Path(target_spec.spec_file)
    if spec_path.is_absolute() or ".." in spec_path.parts:
        policy_violations.append(f"invalid_spec_file: {target_spec.spec_file}")
    elif not (target_root / spec_path).is_file():
        policy_violations.append(f"spec_file_missing: {target_spec.spec_file}")

    impl_findings, applied_allowances = audit_lean_sources_detailed(target_root, policy)
    for finding in impl_findings:
        policy_violations.append(f"impl_backdoor_finding: {finding}")

    commands: list[dict[str, Any]] = []
    log_contents: dict[str, str] = {}
    timed_out = False
    build_exit: int | None = None
    audit_exit: int | None = None
    kernel_recheck_info: dict[str, Any] = {
        "tool": policy.checker.kernel_recheck.tool,
        "required_for_gate": policy.checker.kernel_recheck.required_for_gate,
        "status": "not_run",
    }

    if clean and not policy_violations:
        clean_started = time.perf_counter()
        try:
            clean_res = _runner_call(
                ["lake", "clean"], timeout=_remaining_budget(["lake", "clean"]), cwd=target_root, runner=runner
            )
            clean_exit: int | None = int(clean_res.returncode)
            clean_out = clean_res.stdout or ""
            clean_err = clean_res.stderr or ""
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            clean_exit = None
            clean_out = _decode_timeout(exc.stdout)
            clean_err = _decode_timeout(exc.stderr) or f"lake clean timed out after {timeout}s"
        except OSError as exc:
            clean_exit = 1
            clean_out = ""
            clean_err = str(exc)
        commands.append(
            {
                "argv": ["lake", "clean"],
                "cwd": str(target_root),
                "exit_code": clean_exit if clean_exit is not None else -1,
                "duration_seconds": round(time.perf_counter() - clean_started, 3),
                "stdout_log": "00-lake-clean.stdout.log",
                "stderr_log": "00-lake-clean.stderr.log",
            }
        )
        _write_log_pair(
            log_dir,
            "00-lake-clean.stdout.log",
            "00-lake-clean.stderr.log",
            clean_out,
            clean_err,
            log_contents,
        )
        if not timed_out and clean_exit != 0:
            policy_violations.append(f"lake_clean_failed: exit_code={clean_exit}")

    if not policy_violations and not timed_out:
        # 1. Build target module via `lake build <Module>`.
        build_started = time.perf_counter()
        build_out = ""
        build_err = ""
        try:
            build_res = _runner_call(build_argv, timeout=_remaining_budget(build_argv), cwd=target_root, runner=runner)
            build_exit = int(build_res.returncode)
            build_out = build_res.stdout or ""
            build_err = build_res.stderr or ""
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            build_exit = None
            build_out = _decode_timeout(exc.stdout)
            build_err = _decode_timeout(exc.stderr) or f"lake build timed out after {timeout}s"
        except FileNotFoundError as exc:
            raise LeanUnavailableError(f"lake unavailable: {exc}") from exc
        except OSError as exc:
            raise LeanUnavailableError(f"lake failed to start: {exc}") from exc
        commands.append(
            {
                "argv": build_argv,
                "cwd": str(target_root),
                "exit_code": build_exit if build_exit is not None else -1,
                "duration_seconds": round(time.perf_counter() - build_started, 3),
                "stdout_log": "01-lake-build.stdout.log",
                "stderr_log": "01-lake-build.stderr.log",
            }
        )
        _write_log_pair(
            log_dir,
            "01-lake-build.stdout.log",
            "01-lake-build.stderr.log",
            build_out,
            build_err,
            log_contents,
        )
        if not timed_out and build_exit != 0:
            parsed_errors = parse_lake_build_output(build_out, build_err)
            if parsed_errors:
                failed_checks.extend(parsed_errors)
            else:
                failed_checks.append(
                    {
                        "id": "lake_build_failed",
                        "status": "failed",
                        "file": target_spec.spec_file,
                        "line": 0,
                        "description": (build_err.strip() or build_out.strip() or f"lake build exited {build_exit}")[
                            :400
                        ],
                    }
                )

    # 2. Run deterministic `audit.lean` introspection script if `lake build` succeeded.
    audit_parsed: dict[str, Any] | None = None
    if not policy_violations and not timed_out and build_exit == 0:
        audit_source = render_audit_script(target_spec.module, target_spec.declarations)
        if log_dir is not None:
            log_dir.mkdir(parents=True, exist_ok=True)
            audit_script_path = log_dir / AUDIT_SCRIPT_NAME
            audit_script_path.write_text(audit_source, encoding="utf-8")
        else:
            audit_script_path = target_root / ".brigade" / "proof" / AUDIT_SCRIPT_NAME
        log_contents[AUDIT_SCRIPT_NAME] = audit_source
        audit_argv = ["lake", "env", "lean", str(audit_script_path)]
        audit_started = time.perf_counter()
        audit_out = ""
        audit_err = ""
        try:
            audit_res = _runner_call(audit_argv, timeout=_remaining_budget(audit_argv), cwd=target_root, runner=runner)
            audit_exit = int(audit_res.returncode)
            audit_out = audit_res.stdout or ""
            audit_err = audit_res.stderr or ""
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            audit_exit = None
            audit_out = _decode_timeout(exc.stdout)
            audit_err = _decode_timeout(exc.stderr) or f"audit.lean timed out after {timeout}s"
        except FileNotFoundError as exc:
            raise LeanUnavailableError(f"lake/lean unavailable: {exc}") from exc
        except OSError as exc:
            raise LeanUnavailableError(f"lake env lean failed to start: {exc}") from exc
        commands.append(
            {
                "argv": audit_argv,
                "cwd": str(target_root),
                "exit_code": audit_exit if audit_exit is not None else -1,
                "duration_seconds": round(time.perf_counter() - audit_started, 3),
                "stdout_log": "02-lean-audit.stdout.log",
                "stderr_log": "02-lean-audit.stderr.log",
            }
        )
        _write_log_pair(
            log_dir,
            "02-lean-audit.stdout.log",
            "02-lean-audit.stderr.log",
            audit_out,
            audit_err,
            log_contents,
        )
        if not timed_out:
            if audit_exit != 0:
                policy_violations.append(f"lean_audit_failed: exit_code={audit_exit}")
            else:
                try:
                    audit_parsed = parse_audit_output(audit_out, audit_err)
                except ValueError as exc:
                    policy_violations.append(f"lean_audit_parse_error: {exc}")

    # 3. Evaluate kernel introspection findings (existence, type digests, axioms, implemented_by, extern).
    allowed_axioms = set(policy.assumptions.allowed_axioms) | set(target_spec.allowed_axioms)
    expected_digests = target_spec.expected_type_digests or {}
    if audit_parsed is not None:
        by_name: dict[str, dict[str, Any]] = {}
        for entry in audit_parsed.get("declarations") or []:
            if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                by_name[entry["name"]] = entry
        for decl_name in target_spec.declarations:
            entry = by_name.get(decl_name)
            if entry is None or not entry.get("found"):
                missing_targets.append(decl_name)
                policy_violations.append(f"missing_required_declaration: {decl_name}")
                observed_declarations.append({"name": decl_name, "found": False})
                continue
            type_expr = str(entry.get("type_expr") or "")
            observed_digest = type_signature_digest(type_expr)
            expected_digest = expected_digests.get(decl_name)
            digest_match = expected_digest is not None and observed_digest == expected_digest
            if not digest_match:
                policy_violations.append(
                    f"declaration_type_digest_mismatch: {decl_name} observed={observed_digest} expected={expected_digest}"
                )
            raw_axioms = [str(ax) for ax in (entry.get("axioms") or []) if isinstance(ax, str)]
            for ax in raw_axioms:
                observed_axioms_set.add(ax)
                if ax in ALWAYS_FORBIDDEN_AXIOMS:
                    if ax not in disallowed_axioms:
                        disallowed_axioms.append(ax)
                    policy_violations.append(f"disallowed_axiom: {ax} ({decl_name})")
                elif ax in NATIVE_DECIDE_AXIOMS:
                    if not policy.assumptions.allow_native_decide:
                        if ax not in disallowed_axioms:
                            disallowed_axioms.append(ax)
                        policy_violations.append(f"disallowed_axiom: {ax} ({decl_name})")
                elif ax not in allowed_axioms:
                    if ax not in disallowed_axioms:
                        disallowed_axioms.append(ax)
                    policy_violations.append(f"disallowed_axiom: {ax} ({decl_name})")
            raw_impl_by = [str(x) for x in (entry.get("implemented_by") or []) if isinstance(x, str)]
            for item in raw_impl_by:
                finding = f"implemented_by: {item} ({decl_name})"
                if finding not in impl_findings:
                    impl_findings.append(finding)
                policy_violations.append(f"disallowed_implemented_by: {item} ({decl_name})")
            raw_externs = [str(x) for x in (entry.get("extern_decls") or []) if isinstance(x, str)]
            for item in raw_externs:
                finding = f"extern: {item} ({decl_name})"
                if finding not in impl_findings:
                    impl_findings.append(finding)
                policy_violations.append(f"disallowed_extern: {item} ({decl_name})")
            observed_declarations.append(
                {
                    "name": decl_name,
                    "found": True,
                    "kind": str(entry.get("kind") or "unknown"),
                    "type_digest": observed_digest,
                    "expected_type_digest": expected_digest,
                    "type_digest_match": digest_match,
                    "axioms": sorted(set(raw_axioms)),
                    "implemented_by": raw_impl_by,
                    "extern_decls": raw_externs,
                }
            )

    # 4. Optional `lean4checker` external kernel replay.
    if not policy_violations and not timed_out and build_exit == 0 and audit_exit == 0:
        required_for_gate = policy.checker.kernel_recheck.required_for_gate
        recheck_argv = ["lake", "env", policy.checker.kernel_recheck.tool, target_spec.module]
        should_run_recheck = required_for_gate
        if not should_run_recheck:
            probe = probe_lean4checker(target_root, runner=runner)
            if probe.available:
                should_run_recheck = True
            else:
                kernel_recheck_info = {
                    "tool": policy.checker.kernel_recheck.tool,
                    "required_for_gate": False,
                    "status": "unavailable",
                    "detail": probe.detail,
                }
        if should_run_recheck:
            rc_started = time.perf_counter()
            rc_out = ""
            rc_err = ""
            rc_exit: int | None = None
            rc_unavailable = False
            try:
                rc_res = _runner_call(
                    recheck_argv, timeout=_remaining_budget(recheck_argv), cwd=target_root, runner=runner
                )
                rc_exit = int(rc_res.returncode)
                rc_out = rc_res.stdout or ""
                rc_err = rc_res.stderr or ""
                if rc_exit != 0 and _looks_unavailable(rc_exit, rc_out, rc_err):
                    rc_unavailable = True
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                rc_exit = None
                rc_out = _decode_timeout(exc.stdout)
                rc_err = _decode_timeout(exc.stderr) or f"lean4checker timed out after {timeout}s"
            except FileNotFoundError as exc:
                rc_unavailable = True
                rc_exit = 127
                rc_err = str(exc)
            except OSError as exc:
                rc_unavailable = True
                rc_exit = 127
                rc_err = str(exc)
            commands.append(
                {
                    "argv": recheck_argv,
                    "cwd": str(target_root),
                    "exit_code": rc_exit if rc_exit is not None else -1,
                    "duration_seconds": round(time.perf_counter() - rc_started, 3),
                    "stdout_log": "03-lean4checker.stdout.log",
                    "stderr_log": "03-lean4checker.stderr.log",
                }
            )
            _write_log_pair(
                log_dir,
                "03-lean4checker.stdout.log",
                "03-lean4checker.stderr.log",
                rc_out,
                rc_err,
                log_contents,
            )
            if timed_out:
                kernel_recheck_info = {
                    "tool": policy.checker.kernel_recheck.tool,
                    "required_for_gate": required_for_gate,
                    "status": "timeout",
                    "exit_code": None,
                }
            elif rc_unavailable:
                kernel_recheck_info = {
                    "tool": policy.checker.kernel_recheck.tool,
                    "required_for_gate": required_for_gate,
                    "status": "unavailable",
                    "exit_code": rc_exit,
                    "detail": (rc_err.strip() or rc_out.strip() or "lean4checker not found")[:200],
                }
                if required_for_gate:
                    policy_violations.append(
                        f"kernel_recheck_unavailable: {policy.checker.kernel_recheck.tool} not found"
                    )
            elif rc_exit == 0:
                kernel_recheck_info = {
                    "tool": policy.checker.kernel_recheck.tool,
                    "required_for_gate": required_for_gate,
                    "status": "pass",
                    "exit_code": 0,
                }
            else:
                kernel_recheck_info = {
                    "tool": policy.checker.kernel_recheck.tool,
                    "required_for_gate": required_for_gate,
                    "status": "fail",
                    "exit_code": rc_exit,
                    "detail": (rc_err.strip() or rc_out.strip() or f"exit {rc_exit}")[:200],
                }
                policy_violations.append(f"kernel_recheck_failed: {policy.checker.kernel_recheck.tool} exit={rc_exit}")

    if not timed_out and time.perf_counter() > deadline:
        timed_out = True
    total_decls = len(target_spec.declarations)
    if timed_out:
        status = "TIMEOUT"
        harness_result = "undetermined"
        checks_summary = ChecksSummary(total=total_decls, undetermined=total_decls)
    elif policy_violations:
        status = "POLICY_VIOLATION"
        harness_result = "failed"
        succeeded_count = sum(
            1 for item in observed_declarations if item.get("found") and item.get("type_digest_match")
        )
        checks_summary = ChecksSummary(
            total=total_decls,
            succeeded=succeeded_count,
            failed=max(0, total_decls - succeeded_count),
        )
    elif build_exit == 0 and audit_exit == 0 and audit_parsed is not None and len(observed_declarations) == total_decls:
        status = "PROVED"
        harness_result = "successful"
        checks_summary = ChecksSummary(total=total_decls, succeeded=total_decls)
    else:
        status = "UNPROVED"
        harness_result = "failed"
        checks_summary = ChecksSummary(total=total_decls, failed=total_decls)

    checker_info: dict[str, Any] = {
        "name": "lean4",
        "pinned_version": policy.checker.pinned_version,
        "observed_version": lean_info.observed,
        "observed_lean_version": lean_info.version,
        "observed_lake_version": lake_info.observed,
        "toolchain_file": policy.checker.toolchain_file,
        "toolchain_spec": toolchain_spec,
        "solver": {"name": policy.checker.solver or "lean4-kernel"},
        "flags": build_argv[2:],
        "kernel_recheck": kernel_recheck_info,
        "introspection_method": "lean4.lake_build_and_kernel_audit.v1",
    }
    observed = {
        "module": target_spec.module,
        "declarations": observed_declarations,
        "axioms": sorted(observed_axioms_set),
        "kernel_recheck": kernel_recheck_info,
    }
    extra_fields: dict[str, Any] = {
        "module": target_spec.module,
        "declarations": list(target_spec.declarations),
        "observed_declarations": observed_declarations,
        "disallowed_axioms": disallowed_axioms,
    }
    return CheckTargetResult(
        status=status,
        harness_result=harness_result,
        checks_summary=checks_summary,
        failed_checks=failed_checks,
        counterexamples=[],
        commands=commands,
        log_contents=log_contents,
        logs={},
        observed=observed,
        observed_bounds=[],
        observed_stubs=[],
        observed_assumptions=[],
        observed_axioms=sorted(observed_axioms_set),
        disallowed_bounds=[],
        disallowed_stubs=[],
        disallowed_assumptions=[],
        disallowed_flags=disallowed_flags,
        impl_backdoor_findings=impl_findings,
        missing_targets=missing_targets,
        spec_lock_violations=[],
        build_config_violations=[],
        policy_violations=policy_violations,
        trust_boundary=policy.trust_boundary,
        duration_seconds=round(time.perf_counter() - started, 3),
        cache_mode="clean" if clean else "incremental",
        checker_info=checker_info,
        applied_audit_allowances=applied_allowances,
        extra_fields=extra_fields,
    )
