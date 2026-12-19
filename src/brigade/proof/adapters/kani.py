"""Rust + Kani checker adapter for Brigade's Proof Engineering pack.

Uses ``shell=False`` subprocess execution, parses Kani/CBMC output, audits
harness and implementation sources against the proof policy, and normalizes
results into a receipt-ready ``CheckTargetResult``.
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..policy import ProofPolicy, StubSpec, TargetSpec, impl_files

__all__ = [
    "CheckTargetResult",
    "ChecksSummary",
    "KaniAuditFindings",
    "KaniUnavailableError",
    "KaniVersionInfo",
    "RustcVersionInfo",
    "audit_harness_for_kani_attrs",
    "audit_impl_sources",
    "check_target",
    "parse_kani_output",
    "probe_kani_version",
    "probe_rustc_version",
    "validate_effective_flags",
]

_DANGEROUS_FLAGS = frozenset(
    {
        "--no-unwinding-checks",
        "--no-unwinding-assertions",
        "--no-default-checks",
        "--no-assertion-reach-checks",
        "--no-overflow-checks",
        "--no-memory-safety-checks",
        "--no-undefined-function-checks",
        "--cbmc-args",
    }
)
_SEMVER_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?)")
_HARNESS_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_:.-]*$")
_PACKAGE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")

_UNWIND_RE = re.compile(r"#\[\s*kani\s*::\s*unwind\(\s*([0-9][0-9_]*)\s*\)\s*\]")
_STUB_RE = re.compile(r"#\[\s*kani\s*::\s*(stub|stub_verified)\(\s*([^,\]]+?)\s*,\s*([^)\]]+?)\s*,?\s*\)\s*\]")
_SHOULD_PANIC_RE = re.compile(r"#\[\s*kani\s*::\s*should_panic(?:\s*\([^\]]*\))?\s*\]")
_CFG_KANI_RE = re.compile(
    r"("
    r"#!?\s*\[\s*cfg(?:_attr)?\s*\((?:[^\[\]]|\n)*?\bkani\b(?:[^\[\]]|\n)*?\)\s*\]"
    r"|cfg\s*!\s*[\(\[\{][^)\]\}]*\bkani\b[^)\]\}]*[\)\]\}]"
    r")"
)
_KANI_IMPORT_RE = re.compile(r"\buse\s+(?:::)?\s*kani\b")
_KANI_CALL_RE = re.compile(r"\bkani\s*::\s*(?:assume|any|stub|stub_verified|unwind|should_panic)\b")
_KANI_ANY_RE = re.compile(r"\bkani\s*::\s*any\s*[:(]")
_IMPL_ASSUME_RE = re.compile(r"\bkani\s*::\s*assume\s*\(")
_IMPL_STUB_RE = re.compile(r"#\[\s*kani\s*::\s*(?:stub|stub_verified)\b")
_IMPL_UNWIND_RE = re.compile(r"#\[\s*kani\s*::\s*unwind\b")
_IMPL_SHOULD_PANIC_RE = re.compile(r"#\[\s*kani\s*::\s*should_panic\b")
_KANI_PATH_INCLUDE_RE = re.compile(r"#!?\s*\[\s*path\s*=|\binclude\s*!\s*[\(\[\{]")
_UNSAFE_RE = re.compile(r"\bunsafe\b")
_ASSUME_RE = re.compile(r"\bkani\s*::\s*assume\s*\(")


class KaniUnavailableError(RuntimeError):
    """The cargo-kani (or rustc) executable is unavailable."""


@dataclass(frozen=True)
class KaniVersionInfo:
    observed: str
    version: str | None = None
    pinned: str | None = None
    match: bool = False


@dataclass(frozen=True)
class RustcVersionInfo:
    observed: str
    version: str | None = None
    pinned: str | None = None
    match: bool = False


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
class KaniAuditFindings:
    disallowed_bounds: list[str] = field(default_factory=list)
    disallowed_stubs: list[str] = field(default_factory=list)
    disallowed_assumptions: list[str] = field(default_factory=list)
    disallowed_cfg_kani: list[str] = field(default_factory=list)
    unapproved_should_panic: list[str] = field(default_factory=list)
    observed_bounds: list[dict[str, Any]] = field(default_factory=list)
    observed_stubs: list[dict[str, Any]] = field(default_factory=list)
    observed_assumptions: list[dict[str, Any]] = field(default_factory=list)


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

    def to_receipt_fields(self) -> dict[str, Any]:
        """Return checker-specific fields expected by ``brigade.proof_receipt.v1``."""
        return {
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


def _version_core(value: str) -> str | None:
    match = _SEMVER_RE.search(value)
    return match.group(1) if match else None


def _norm_pin(value: str | None) -> str | None:
    if not value:
        return None
    core = _version_core(value.strip())
    return core if core else value.strip().lstrip("v")


def _sanitized_env() -> dict[str, str]:
    blocked = {
        "KANIFLAGS",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTUP_TOOLCHAIN",
        "CARGO_HOME",
        "CARGO_BUILD_RUSTFLAGS",
    }
    env: dict[str, str] = {}
    for key, value in os.environ.items():
        if key in blocked or re.fullmatch(r"CARGO_TARGET_.*_RUSTFLAGS", key):
            continue
        env[key] = value
    return env


def _run_cmd(argv: list[str], *, timeout: float = 30.0, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=str(cwd) if cwd is not None else None,
        env=_sanitized_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
        timeout=timeout,
    )


def probe_kani_version(target_root: Path, *, runner: Any | None = None) -> KaniVersionInfo:
    try:
        result = _runner_call(["cargo", "kani", "--version"], 30.0, target_root, runner)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise KaniUnavailableError(f"cargo kani unavailable: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise KaniUnavailableError(f"cargo kani unavailable: {detail or 'non-zero exit'}")
    raw = (result.stdout or result.stderr or "").strip()
    lines = raw.splitlines()
    observed = lines[0].strip() if lines else ""
    return KaniVersionInfo(observed=observed, version=_version_core(observed))


def probe_rustc_version(target_root: Path, *, runner: Any | None = None) -> RustcVersionInfo:
    try:
        result = _runner_call(["rustc", "--version"], 30.0, target_root, runner)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise KaniUnavailableError(f"rustc unavailable: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise KaniUnavailableError(f"rustc unavailable: {detail or 'non-zero exit'}")
    raw = (result.stdout or "").strip()
    lines = raw.splitlines()
    observed = lines[0].strip() if lines else ""
    return RustcVersionInfo(observed=observed, version=_version_core(observed))


def read_toolchain_channel(path: Path) -> str | None:
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    try:
        import tomllib

        payload = tomllib.loads(text)
        channel = payload.get("toolchain", {}).get("channel")
        if isinstance(channel, str) and channel.strip():
            return channel.strip()
    except Exception:
        pass
    match = re.search(r'(?m)^\s*channel\s*=\s*["\']([^"\']+)["\']', text)
    return match.group(1).strip() if match else None


def _runner_call(argv: list[str], timeout: float, cwd: Path, runner: Any | None) -> Any:
    if runner is not None:
        return runner(argv, timeout=timeout, cwd=cwd)
    return _run_cmd(argv, timeout=timeout, cwd=cwd)


def validate_effective_flags(
    flags: list[str],
    policy: ProofPolicy,
    *,
    allowed_unstable_flags: tuple[str, ...] | None = None,
) -> list[str]:
    """Return violation messages for missing req flags, forbidden/dangerous flags."""
    violations: list[str] = []
    checker = policy.checker
    flag_list = [str(item) for item in flags]
    if "--exact" not in flag_list:
        violations.append("missing_required_flag: --exact")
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
        if flag == "-Z" or flag.startswith("-Z"):
            allowed = set(checker.allowed_unstable_flags)
            if allowed_unstable_flags is not None:
                allowed |= set(allowed_unstable_flags)
            if flag not in allowed:
                violations.append(f"unapproved_unstable_flag: {flag}")
    if "--cbmc-args" in flag_list:
        violations.append("forbidden_flag: --cbmc-args")
    for index, flag in enumerate(flag_list):
        if flag == "--cbmc-args":
            violations.append(
                f"forbidden_flag: --cbmc-args {flag_list[index + 1] if index + 1 < len(flag_list) else ''}".strip()
            )
    return violations


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _strip_rust_comments(text: str) -> str:
    """Mask Rust comments, string literals (including raw strings) and char literals.

    Newlines are preserved so regex offsets still map to original line numbers.
    """
    out: list[str] = []
    i = 0
    n = len(text)

    def emit_masked(segment: str) -> None:
        for char in segment:
            out.append("\n" if char == "\n" else " ")

    while i < n:
        ch = text[i]
        # Raw string literal: r"..." / r#"..."# / br#"..."# / cr#"..."#
        raw_match = re.match(r'(?:b|c)?r(#*)"', text[i:])
        if raw_match and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            hashes = raw_match.group(1)
            start = i
            i += raw_match.end()
            closer = '"' + hashes
            end_pos = text.find(closer, i)
            if end_pos < 0:
                end_pos = n
            emit_masked(text[start : end_pos + len(closer) if end_pos < n else n])
            i = end_pos + len(closer) if end_pos < n else n
            continue
        # Char/byte literal such as 'x', '\n', '"' (but not lifetimes like 'a)
        if ch == "'":
            char_match = re.match(r"'(?:\\.|[^\\'\n])'", text[i:])
            if char_match:
                emit_masked(char_match.group(0))
                i += char_match.end()
                continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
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


def _find_kani_assumes(text: str) -> list[tuple[str, int]]:
    """Return (expression, offset) for every balanced kani::assume(...) call."""
    results: list[tuple[str, int]] = []
    for match in _ASSUME_RE.finditer(text):
        open_paren = match.end() - 1
        depth = 1
        cursor = open_paren + 1
        while cursor < len(text) and depth:
            if text[cursor] == "(":
                depth += 1
            elif text[cursor] == ")":
                depth -= 1
            cursor += 1
        expression = " ".join(text[open_paren + 1 : cursor - 1].split())
        results.append((expression, match.start()))
    return results


def _item_start_before(text: str, fn_offset: int) -> int:
    cursor = fn_offset - 1
    braces = parens = brackets = 0
    start = 0
    while cursor >= 0:
        ch = text[cursor]
        if ch in "};" and braces == 0 and parens == 0 and brackets == 0:
            start = cursor + 1
            break
        if ch == "]":
            brackets += 1
        elif ch == "[":
            brackets = max(0, brackets - 1)
        elif ch == ")":
            parens += 1
        elif ch == "(":
            parens = max(0, parens - 1)
        elif ch == "}":
            braces += 1
        elif ch == "{":
            braces = max(0, braces - 1)
        cursor -= 1
    return start


def _mask_text(text: str) -> str:
    return "".join("\n" if ch == "\n" else " " for ch in text)


def _harness_region(text: str, harness: str) -> str:
    """Mask everything outside the target harness item (attrs + fn body).

    If multiple functions share the short name, prefer the one preceded by a
    `#[kani::proof]` attribute so decoy helper functions are not audited.
    """
    name = harness.split("::")[-1]
    matches = list(re.finditer(r"\bfn\s+" + re.escape(name) + r"\b", text))
    if not matches:
        return _mask_text(text)
    chosen = matches[0]
    for candidate in matches:
        item_start = _item_start_before(text, candidate.start())
        if "kani::proof" in text[item_start : candidate.start()]:
            chosen = candidate
            break
    start = _item_start_before(text, chosen.start())
    brace = text.find("{", chosen.end())
    if brace < 0:
        return _mask_text(text)
    depth = 0
    end = len(text)
    cursor = brace
    while cursor < len(text):
        if text[cursor] == "{":
            depth += 1
        elif text[cursor] == "}":
            depth -= 1
            if depth == 0:
                end = cursor + 1
                break
        cursor += 1
    return _mask_text(text[:start]) + text[start:end] + _mask_text(text[end:])


def _stub_allowed(stub: StubSpec | str, policy: ProofPolicy, target_spec: TargetSpec) -> bool:
    allowed = tuple(target_spec.allowed_stubs) + tuple(policy.assumptions.allowed_stubs)
    if isinstance(stub, StubSpec):
        original, replacement = stub.original, stub.replacement
    else:
        text = str(stub)
        if "->" in text:
            original, replacement = (part.strip() for part in text.split("->", 1))
        else:
            original, replacement = text.strip(), ""
    for entry in allowed:
        if isinstance(entry, StubSpec):
            if entry.original == original and entry.replacement == replacement:
                return True
        else:
            value = str(entry).strip()
            if value == f"{original}->{replacement}" or value == f"{original} -> {replacement}":
                return True
            if replacement and value in {f"{original},{replacement}", f"{original}:{replacement}"}:
                return True
    return False


def _assumption_allowed(expression: str, rel_path: str, line: int, allowed: tuple[str, ...]) -> bool:
    normalized_expr = " ".join(expression.split())
    candidates = {
        normalized_expr,
        " ".join(f"{rel_path}:{normalized_expr}".split()),
        " ".join(f"{rel_path}:{line}:{normalized_expr}".split()),
    }
    for entry in allowed:
        normalized = " ".join(str(entry).split())
        if normalized in candidates:
            return True
        if ":" in normalized:
            prefix, _, tail = normalized.partition(":")
            if prefix == rel_path and " ".join(tail.split()) == normalized_expr:
                return True
    return False


def audit_harness_for_kani_attrs(
    harness_path: Path,
    *,
    rel_path: str | None = None,
    policy: ProofPolicy | None = None,
    target_spec: TargetSpec | None = None,
) -> KaniAuditFindings:
    """Audit a Kani harness source against policy allowlists.

    When ``target_spec`` is given, only its harness function region is audited
    so multiple harnesses sharing one source file do not cross-contaminate.
    """
    findings = KaniAuditFindings()
    rel = rel_path or harness_path.name
    try:
        text = harness_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        findings.disallowed_assumptions.append(f"harness_unreadable: {rel}: {exc}")
        return findings
    cleaned = _strip_rust_comments(text)
    if target_spec is not None:
        cleaned = _harness_region(cleaned, target_spec.harness)

    for match in _UNWIND_RE.finditer(cleaned):
        value = int(match.group(1).replace("_", ""))
        line = _line_of(cleaned, match.start())
        location = f"{rel}:{line}"
        observed = {"source": "attribute", "value": value, "auto_unwind": False, "location": location}
        findings.observed_bounds.append(observed)
        allowed = False
        if target_spec is not None:
            bound = target_spec.unwind_bound
            if (
                bound.mode == "explicit"
                and (bound.min is None or value >= bound.min)
                and (bound.max is None or value <= bound.max)
            ):
                allowed = True
        observed["allowed"] = allowed
        if not allowed:
            findings.disallowed_bounds.append(f"disallowed_unwind_bound: {value} at {location}")
    if target_spec is not None and target_spec.unwind_bound.mode == "explicit" and not findings.observed_bounds:
        findings.disallowed_bounds.append(
            f"missing_unwind_bound: harness requires explicit #[kani::unwind(N)] within policy bounds ({rel})"
        )
    elif target_spec is not None and target_spec.unwind_bound.mode == "auto" and not findings.observed_bounds:
        findings.observed_bounds.append(
            {"source": "auto", "value": None, "auto_unwind": True, "location": rel, "allowed": True}
        )

    for match in _STUB_RE.finditer(cleaned):
        original = " ".join(match.group(2).split())
        replacement = " ".join(match.group(3).split())
        line = _line_of(cleaned, match.start())
        location = f"{rel}:{line}"
        stub_entry = {"kind": match.group(1), "original": original, "replacement": replacement, "location": location}
        allowed = False
        if policy is not None and target_spec is not None:
            allowed = _stub_allowed(StubSpec(original=original, replacement=replacement), policy, target_spec)
        stub_entry["allowed"] = allowed
        findings.observed_stubs.append(stub_entry)
        if not allowed:
            findings.disallowed_stubs.append(f"disallowed_stub: {original} -> {replacement} at {location}")

    for match in _SHOULD_PANIC_RE.finditer(cleaned):
        line = _line_of(cleaned, match.start())
        location = f"{rel}:{line}"
        allowed = bool(policy.assumptions.allow_should_panic) if policy is not None else False
        if not allowed:
            findings.unapproved_should_panic.append(f"unapproved_should_panic at {location}")

    for match in _KANI_PATH_INCLUDE_RE.finditer(cleaned):
        line = _line_of(cleaned, match.start())
        findings.disallowed_assumptions.append(f"path_or_include_in_spec: {rel}:{line}")

    for expression, offset in _find_kani_assumes(cleaned):
        line = _line_of(cleaned, offset)
        allowed = False
        if target_spec is not None:
            allowed = _assumption_allowed(expression, rel, line, target_spec.allowed_assumptions)
        entry = {
            "kind": "kani::assume",
            "expression": expression,
            "location": f"{rel}:{line}",
            "allowed": allowed,
        }
        findings.observed_assumptions.append(entry)
        if not allowed:
            findings.disallowed_assumptions.append(f"disallowed_assumption: {expression} at {rel}:{line}")
    return findings


def audit_impl_sources(target_root: Path, policy: ProofPolicy) -> list[str]:
    """Audit editable implementation files for Kani-only backdoors."""
    findings: list[str] = []
    for path in impl_files(target_root, policy):
        rel = path.relative_to(target_root.resolve()).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            findings.append(f"impl_unreadable: {rel}: {exc}")
            continue
        cleaned = _strip_rust_comments(text)
        if not policy.assumptions.allow_cfg_kani_in_impl:
            for match in _CFG_KANI_RE.finditer(cleaned):
                findings.append(f"cfg_kani_in_impl: {rel}:{_line_of(cleaned, match.start())}")
                break
        if not policy.assumptions.allow_kani_assume_in_impl:
            for match in _IMPL_ASSUME_RE.finditer(cleaned):
                findings.append(f"kani_assume_in_impl: {rel}:{_line_of(cleaned, match.start())}")
                break
        for regex, label in (
            (_KANI_ANY_RE, "kani_any_in_impl"),
            (_IMPL_STUB_RE, "kani_stub_in_impl"),
            (_IMPL_UNWIND_RE, "kani_unwind_in_impl"),
            (_IMPL_SHOULD_PANIC_RE, "kani_should_panic_in_impl"),
            (_KANI_IMPORT_RE, "kani_import_in_impl"),
            (_KANI_CALL_RE, "kani_api_in_impl"),
            (_KANI_PATH_INCLUDE_RE, "path_or_include_in_impl"),
        ):
            found = regex.search(cleaned)
            if found:
                findings.append(f"{label}: {rel}:{_line_of(cleaned, found.start())}")
        if not policy.assumptions.allow_unsafe_in_impl:
            unsafe_match = _UNSAFE_RE.search(cleaned)
            if unsafe_match:
                findings.append(f"unsafe_in_impl: {rel}:{_line_of(cleaned, unsafe_match.start())}")
    return findings


def _parse_summary(stdout: str) -> ChecksSummary:
    summary = ChecksSummary()
    match = re.search(
        r"\*\*\s+(\d+)\s+of\s+(\d+)\s+failed(?:\s*\((\d+)\s+undetermined\))?",
        stdout,
        re.IGNORECASE,
    )
    if match:
        failed = int(match.group(1))
        total = int(match.group(2))
        undetermined = int(match.group(3) or 0)
        unreachable = len(re.findall(r"status:\s*unreachable", stdout, re.IGNORECASE))
        succeeded = max(0, total - failed - undetermined - unreachable)
        summary = ChecksSummary(
            total=total,
            succeeded=succeeded,
            failed=failed,
            unreachable=unreachable,
            undetermined=undetermined,
        )
    else:
        passed_match = re.search(r"(\d+)\s+checks?\s+passed", stdout, re.IGNORECASE)
        if passed_match:
            count = int(passed_match.group(1))
            summary = ChecksSummary(total=count, succeeded=count)
    return summary


def _parse_failed_checks(stdout: str) -> tuple[list[dict[str, Any]], list[str], bool]:
    failed: list[dict[str, Any]] = []
    counterexamples: list[str] = []
    unwinding_failure = False
    lines = stdout.splitlines()
    index = 0
    while index < len(lines):
        stripped = lines[index].strip()
        header = re.match(r"^Check\s+(\d+):\s*(.+)$", stripped)
        if header:
            check_id = header.group(2).strip()
            entry: dict[str, Any] = {"id": check_id, "status": "failed", "file": "", "line": 0, "description": ""}
            cursor = index + 1
            while cursor < len(lines) and cursor <= index + 8 and lines[cursor].strip().startswith("-"):
                field = lines[cursor].strip().lstrip("-").strip()
                if field.lower().startswith("status:"):
                    entry["status"] = field.split(":", 1)[1].strip().lower()
                elif field.lower().startswith("description:"):
                    entry["description"] = field.split(":", 1)[1].strip().strip('"')
                elif field.lower().startswith("location:"):
                    loc = field.split(":", 1)[1].strip().strip('"').split(" in ")[0]
                    loc_match = re.match(r"^(.*):(\d+):(\d+)$", loc) or re.match(r"^(.*):(\d+)$", loc)
                    if loc_match:
                        entry["file"] = loc_match.group(1)
                        entry["line"] = int(loc_match.group(2))
                cursor += 1
            if entry["status"] in {"failed", "unreachable", "undetermined"}:
                failed.append(entry)
            if "unwinding assertion" in str(entry["description"]).lower():
                unwinding_failure = True
            index = cursor
            continue
        failure_line = re.match(r"^Failed Checks:\s*(.+)$", stripped)
        if failure_line:
            description = failure_line.group(1).strip()
            check_id = "failed_check"
            location_file = ""
            location_line = 0
            near = re.match(r'File:\s*"([^"]+)",\s*line\s+(\d+)', description)
            if near:
                location_file = near.group(1)
                location_line = int(near.group(2))
            if "unwinding assertion" in description.lower():
                unwinding_failure = True
            already = any(description == str(item.get("description") or "") for item in failed)
            if not already:
                failed.append(
                    {
                        "id": check_id,
                        "status": "failed",
                        "file": location_file,
                        "line": location_line,
                        "description": description,
                    }
                )
        if re.search(r"(?i)(counterexample|violation|trace)", stripped):
            snippet_lines = [lines[index]]
            for offset in range(1, 6):
                if index + offset >= len(lines) or not lines[index + offset].strip():
                    break
                snippet_lines.append(lines[index + offset])
            counterexamples.append("\n".join(snippet_lines))
        index += 1
    return failed, counterexamples, unwinding_failure


def parse_kani_output(stdout: str, stderr: str = "") -> dict[str, Any]:
    """Parse Kani/CBMC text output into normalized fields."""
    combined = "\n".join(part for part in (stdout, stderr) if part)
    missing = bool(
        re.search(
            r"(?i)(no harness matched|no harnesses matched|no proof harness|0 harnesses?(?: found| matched)?|no tests matched|did not find any harness)",
            combined,
        )
    )
    failed_checks, counterexamples, unwinding_failure = _parse_failed_checks(stdout)
    summary = _parse_summary(stdout)
    failed_pred = [item for item in failed_checks if item.get("status") == "failed"]
    unreachable_pred = [item for item in failed_checks if item.get("status") == "unreachable"]
    undetermined_pred = [item for item in failed_checks if item.get("status") == "undetermined"]
    summary.failed = max(summary.failed, len(failed_pred))
    summary.unreachable = max(summary.unreachable, len(unreachable_pred))
    summary.undetermined = max(summary.undetermined, len(undetermined_pred))
    if summary.total == 0 and failed_checks:
        summary.total = len(failed_checks)
    if unwinding_failure and summary.failed == 0:
        summary.failed = 1

    verification_success = bool(re.search(r"VERIFICATION:\s*-?\s*SUCCESSFUL", stdout, re.IGNORECASE))
    verification_failed = bool(re.search(r"VERIFICATION:\s*-?\s*FAILED", stdout, re.IGNORECASE))
    verification_undetermined = bool(re.search(r"(?i)VERIFICATION:\s*-?\s*(?:UNDETERMINED|UNKNOWN)", stdout)) or (
        summary.undetermined > 0 and not verification_success and not verification_failed
    )
    if missing:
        harness_result = "undetermined"
    elif verification_failed or summary.failed > 0 or summary.unreachable > 0 or unwinding_failure:
        harness_result = "failed"
    elif summary.undetermined > 0 or verification_undetermined:
        harness_result = "undetermined"
    elif verification_success and summary.failed == 0 and summary.unreachable == 0 and summary.undetermined == 0:
        harness_result = "successful"
    else:
        harness_result = "undetermined"

    solver_info: dict[str, Any] = {}
    solver_match = re.search(r"(?im)^(?:solver|solving with)[:\s]+([^\n]+)$", combined)
    if solver_match:
        solver_info["observed"] = solver_match.group(1).strip()
    for name in ("cadical", "kissat", "minisat", "z3", "bitwuzla", "cvc5"):
        if name in combined.lower():
            solver_info["name"] = name
            break
    version_match = re.search(r"(?i)(?:solver|version|solving with)[:=\s]+[^\n]*?(\d+\.\d+(?:\.\d+)?)", combined)
    if version_match:
        solver_info["version"] = version_match.group(1)
    checked_harnesses = re.findall(r"(?im)^\s*Checking harness\s+(.+?)\.\.\.", stdout)
    return {
        "harness_result": harness_result,
        "checks_summary": summary,
        "failed_checks": failed_checks,
        "counterexamples": counterexamples,
        "missing_harness": missing,
        "unwinding_failure": unwinding_failure,
        "solver_info": solver_info,
        "checked_harnesses": [item.strip() for item in checked_harnesses],
    }


def _build_argv(policy: ProofPolicy, target_spec: TargetSpec) -> list[str]:
    argv = [
        "cargo",
        "kani",
        "--exact",
        "--harness",
        target_spec.harness,
        "--package",
        target_spec.package,
        "--solver",
        policy.checker.solver,
    ]
    if policy.checker.default_unwind is not None:
        argv.extend(["--default-unwind", str(policy.checker.default_unwind)])
    for required in policy.checker.required_flags:
        if required not in argv:
            argv.append(required)
    return argv


def _write_logs(log_dir: Path | None, stdout_text: str, stderr_text: str) -> dict[str, str]:
    contents = {
        "01-cargo-kani.stdout.log": stdout_text,
        "01-cargo-kani.stderr.log": stderr_text,
    }
    if log_dir is not None:
        log_dir.mkdir(parents=True, exist_ok=True)
        (log_dir / "01-cargo-kani.stdout.log").write_text(stdout_text, encoding="utf-8")
        (log_dir / "01-cargo-kani.stderr.log").write_text(stderr_text, encoding="utf-8")
    return contents


def _decode_timeout(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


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
    """Run one Kani harness under policy and return a normalized result."""
    started = time.perf_counter()
    timeout = timeout_seconds if timeout_seconds is not None else policy.budgets.per_target_timeout_seconds
    if not _HARNESS_ID_RE.fullmatch(target_spec.harness or ""):
        raise ValueError(f"invalid harness identifier: {target_spec.harness!r}")
    if not _PACKAGE_RE.fullmatch(target_spec.package or ""):
        raise ValueError(f"invalid package identifier: {target_spec.package!r}")

    policy_violations: list[str] = []
    disallowed_flags: list[str] = []
    argv = _build_argv(policy, target_spec)
    flag_violations = validate_effective_flags(argv, policy)
    for item in flag_violations:
        if item.startswith("forbidden_flag") or item.startswith("unapproved_unstable_flag"):
            disallowed_flags.append(item)
        policy_violations.append(item)

    kani_info = probe_kani_version(target_root, runner=runner)
    rustc_info = probe_rustc_version(target_root, runner=runner)
    pinned_kani = _norm_pin(policy.checker.pinned_version)
    pinned_rust = _norm_pin(policy.checker.rust_toolchain_version)
    kani_match = bool(pinned_kani and kani_info.version == pinned_kani)
    rust_match = bool(pinned_rust and rustc_info.version == pinned_rust)
    if not kani_match:
        policy_violations.append(
            f"kani_version_mismatch: observed {kani_info.observed!r} version {kani_info.version!r}, pinned {policy.checker.pinned_version!r}"
        )
    if not rust_match:
        policy_violations.append(
            f"rust_version_mismatch: observed {rustc_info.observed!r} version {rustc_info.version!r}, pinned {policy.checker.rust_toolchain_version!r}"
        )
    toolchain_rel = policy.checker.toolchain_file
    toolchain_path = target_root / toolchain_rel
    channel = read_toolchain_channel(toolchain_path)
    if not toolchain_path.is_file():
        policy_violations.append(f"toolchain_file_missing: {toolchain_rel}")
    elif channel is None:
        policy_violations.append(f"toolchain_channel_missing: {toolchain_rel}")
    elif pinned_rust and _norm_pin(channel) != pinned_rust:
        policy_violations.append(
            f"toolchain_pin_mismatch: {toolchain_rel} channel {channel!r}, pinned {policy.checker.rust_toolchain_version!r}"
        )

    harness_errors: list[str] = []
    spec_path = Path(target_spec.spec_file)
    if spec_path.is_absolute() or ".." in spec_path.parts:
        harness_errors.append(f"invalid_spec_file: {target_spec.spec_file}")
        harness_audit = KaniAuditFindings()
    else:
        harness_file = target_root / spec_path
        if not harness_file.is_file():
            harness_errors.append(f"harness_file_missing: {target_spec.spec_file}")
            harness_audit = KaniAuditFindings()
        else:
            harness_audit = audit_harness_for_kani_attrs(
                harness_file,
                rel_path=spec_path.as_posix(),
                policy=policy,
                target_spec=target_spec,
            )
    impl_findings = audit_impl_sources(target_root, policy)

    disallowed_bounds = list(harness_audit.disallowed_bounds) + harness_errors
    disallowed_stubs = list(harness_audit.disallowed_stubs)
    disallowed_assumptions = list(harness_audit.disallowed_assumptions) + list(harness_audit.unapproved_should_panic)
    policy_violations.extend(harness_audit.disallowed_bounds)
    policy_violations.extend(harness_audit.disallowed_stubs)
    policy_violations.extend(harness_audit.disallowed_assumptions)
    policy_violations.extend(harness_audit.unapproved_should_panic)
    policy_violations.extend(harness_errors)
    for finding in impl_findings:
        policy_violations.append(f"impl_backdoor_finding: {finding}")

    commands: list[dict[str, Any]] = []
    stdout_text = ""
    stderr_text = ""
    exit_code: int | None = 0
    timed_out = False
    if clean:
        clean_started = time.perf_counter()
        try:
            clean_result = _runner_call(["cargo", "clean"], timeout=timeout, cwd=target_root, runner=runner)
            clean_exit = int(clean_result.returncode)
            clean_out = clean_result.stdout or ""
            clean_err = clean_result.stderr or ""
        except (OSError, subprocess.TimeoutExpired) as exc:
            clean_exit = 1
            clean_out = ""
            clean_err = str(exc)
        commands.append(
            {
                "argv": ["cargo", "clean"],
                "cwd": str(target_root),
                "exit_code": clean_exit,
                "duration_seconds": round(time.perf_counter() - clean_started, 3),
                "stdout_log": "00-cargo-clean.stdout.log",
                "stderr_log": "00-cargo-clean.stderr.log",
            }
        )
        if log_dir is not None:
            log_dir.mkdir(parents=True, exist_ok=True)
            (log_dir / "00-cargo-clean.stdout.log").write_text(clean_out, encoding="utf-8")
            (log_dir / "00-cargo-clean.stderr.log").write_text(clean_err, encoding="utf-8")

    if not policy_violations:
        cmd_started = time.perf_counter()
        try:
            result = _runner_call(argv, timeout=timeout, cwd=target_root, runner=runner)
            exit_code = int(result.returncode)
            stdout_text = result.stdout or ""
            stderr_text = result.stderr or ""
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            exit_code = None
            stdout_text = _decode_timeout(exc.stdout)
            stderr_text = _decode_timeout(exc.stderr) or f"verification timed out after {timeout}s"
        except FileNotFoundError as exc:
            raise KaniUnavailableError(f"cargo kani unavailable: {exc}") from exc
        except OSError as exc:
            raise KaniUnavailableError(f"cargo kani failed to start: {exc}") from exc
        duration = round(time.perf_counter() - cmd_started, 3)
        commands.append(
            {
                "argv": argv,
                "cwd": str(target_root),
                "exit_code": exit_code if exit_code is not None else -1,
                "duration_seconds": duration,
                "stdout_log": "01-cargo-kani.stdout.log",
                "stderr_log": "01-cargo-kani.stderr.log",
            }
        )
        log_contents = _write_logs(log_dir, stdout_text, stderr_text)
    else:
        duration = 0.0
        log_contents = {}

    parsed = parse_kani_output(stdout_text, stderr_text)
    checks_summary: ChecksSummary = parsed["checks_summary"]
    harness_result: str = parsed["harness_result"]
    missing_targets: list[str] = []
    if parsed["missing_harness"]:
        missing_targets.append(target_spec.harness)
        policy_violations.append(f"missing_required_harness: {target_spec.harness}")
    checked_harnesses = parsed.get("checked_harnesses") or []
    if checked_harnesses and target_spec.harness not in checked_harnesses:
        policy_violations.append(
            f"checked_harness_mismatch: expected {target_spec.harness!r}, Kani reported {checked_harnesses!r}"
        )
    if timed_out:
        harness_result = "undetermined"

    unwinding_assertions_enabled = not any(
        flag in argv for flag in ("--no-unwinding-checks", "--no-unwinding-assertions", "--cbmc-args")
    )
    reach_checks_enabled = "--no-assertion-reach-checks" not in argv
    if policy.checker.require_unwinding_assertions and not unwinding_assertions_enabled:
        policy_violations.append("unwinding_assertions_disabled")
    if policy.checker.require_assertion_reach_checks and not reach_checks_enabled:
        policy_violations.append("assertion_reach_checks_disabled")

    if timed_out:
        status = "TIMEOUT"
    elif policy_violations:
        status = "POLICY_VIOLATION"
    elif (
        exit_code == 0
        and harness_result == "successful"
        and checks_summary.total > 0
        and checks_summary.failed == 0
        and checks_summary.unreachable == 0
        and checks_summary.undetermined == 0
        and unwinding_assertions_enabled
        and reach_checks_enabled
    ):
        status = "PROVED"
    else:
        status = "UNPROVED"

    observed = {
        "harness_result": harness_result,
        "checks_summary": checks_summary.as_dict(),
        "failed_checks": parsed["failed_checks"],
        "counterexamples": parsed["counterexamples"],
        "solver": parsed["solver_info"],
        "unwinding_assertions_enabled": unwinding_assertions_enabled,
        "assertion_reach_checks_enabled": reach_checks_enabled,
    }
    checker_info = {
        "name": "kani",
        "pinned_version": policy.checker.pinned_version,
        "observed_version": kani_info.observed,
        "observed_kani_version": kani_info.version,
        "rust_toolchain_pinned": policy.checker.rust_toolchain_version,
        "rust_toolchain_observed": rustc_info.observed,
        "solver": {"name": policy.checker.solver, **parsed["solver_info"]},
        "flags": argv[2:],
        "unwinding_assertions_enabled": unwinding_assertions_enabled,
        "assertion_reach_checks_enabled": reach_checks_enabled,
        "introspection_method": "kani.native_output_and_source_audit.v1",
    }
    return CheckTargetResult(
        status=status,
        harness_result=harness_result,
        checks_summary=checks_summary,
        failed_checks=list(parsed["failed_checks"]),
        counterexamples=list(parsed["counterexamples"]),
        commands=commands,
        log_contents=log_contents,
        logs={},
        observed=observed,
        observed_bounds=list(harness_audit.observed_bounds),
        observed_stubs=list(harness_audit.observed_stubs),
        observed_assumptions=list(harness_audit.observed_assumptions),
        observed_axioms=[],
        disallowed_bounds=disallowed_bounds,
        disallowed_stubs=disallowed_stubs,
        disallowed_assumptions=disallowed_assumptions,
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
    )
