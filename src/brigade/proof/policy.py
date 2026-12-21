"""Proof policy schema, loader, digests, and lock validation for `.brigade/proof-policy.json`.

Implements the ``brigade.proof_policy.v1`` policy contract. The tracked policy
locks Kani proof harnesses (``spec_globs``) and Rust/Cargo/Kani build configs
(``build_config_globs``) while implementation sources under ``impl_globs``
stay editable. Glob handling reuses ``verify_manifest.validate_scope_globs``
semantics (relative, non-traversing, no whole-repo wildcards) plus symlink
escape rejection.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import localio, runguard, verify_manifest
from . import receipt

PROOF_POLICY_SCHEMA = "brigade.proof_policy.v1"
PROOF_POLICY_SCHEMA_VERSION = 1

POLICY_DIR_REL = ".brigade"
POLICY_PATH_REL = ".brigade/proof-policy.json"

PROOF_CHECKER_NAME = "kani"
PROOF_TRUST_BOUNDARY = "bounded_code"
SUPPORTED_CHECKERS = frozenset({"kani", "lean4"})
CHECKER_TRUST_BOUNDARIES: dict[str, frozenset[str]] = {
    "kani": frozenset({"bounded_code"}),
    "lean4": frozenset({"abstract_model", "deductive_code"}),
}
PROOF_REQUIRED_FLAGS = ("--exact",)
CLOSED_IDENTIFIER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
HARNESS_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*")
LEAN_MODULE_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
LEAN_DECLARATION_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_']*(?:\.[A-Za-z_][A-Za-z0-9_']*)*")
SHA256_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")

TRUST_BOUNDARIES = frozenset({"bounded_code", "abstract_model", "deductive_code", "verified_binary"})
UNWIND_BOUND_MODES = frozenset({"explicit", "auto"})
KERNEL_RECHECK_TOOLS = frozenset({"lean4checker"})

# Directory names that never contribute files to glob collection or digests.
_PRUNE_DIR_NAMES = frozenset(
    {
        ".git",
        ".lake",
        "target",
        "node_modules",
        ".venv",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        ".tox",
        ".idea",
        ".vscode",
    }
)

SCHEMA_FIELDS = (
    "schema",
    "schema_version",
    "checker",
    "trust_boundary",
    "trust_boundary_note",
    "spec_globs",
    "build_config_globs",
    "impl_globs",
    "required_targets",
    "assumptions",
    "gate",
    "budgets",
)
CHECKER_FIELDS = (
    "name",
    "pinned_version",
    "rust_toolchain_version",
    "toolchain_file",
    "solver",
    "default_unwind",
    "require_unwinding_assertions",
    "require_assertion_reach_checks",
    "required_flags",
    "forbidden_flags",
    "allowed_unstable_flags",
)
LEAN4_CHECKER_REQUIRED_FIELDS = (
    "name",
    "pinned_version",
    "toolchain_file",
)
LEAN4_CHECKER_OPTIONAL_FIELDS = (
    "kernel_recheck",
    "required_flags",
    "forbidden_flags",
    "solver",
)
KERNEL_RECHECK_FIELDS = ("tool", "required_for_gate")
TARGET_FIELDS = (
    "id",
    "harness",
    "package",
    "spec_file",
    "unwind_bound",
    "allowed_stubs",
    "allowed_assumptions",
)
TARGET_OPTIONAL_FIELDS = ("sanity",)
LEAN4_TARGET_REQUIRED_FIELDS = (
    "id",
    "module",
    "package",
    "spec_file",
    "declarations",
    "expected_type_digests",
)
LEAN4_TARGET_OPTIONAL_FIELDS = (
    "allowed_axioms",
    "allowed_assumptions",
)
SANITY_FIELDS = ("body_target", "require_false_control", "require_body_break")
UNWIND_BOUND_FIELDS = ("mode", "min", "max")
ASSUMPTIONS_FIELDS = (
    "allow_cfg_kani_in_impl",
    "allow_kani_assume_in_impl",
    "allow_unsafe_in_impl",
    "allow_should_panic",
    "allowed_stubs",
    "allowed_axioms",
)
ASSUMPTIONS_OPTIONAL_FIELDS = ("audit_allowances",)
LEAN4_ASSUMPTIONS_REQUIRED_FIELDS = ("allowed_axioms",)
LEAN4_ASSUMPTIONS_OPTIONAL_FIELDS = ("allow_native_decide", "audit_allowances")
AUDIT_ALLOWANCE_REQUIRED_FIELDS = ("rule", "paths")
AUDIT_ALLOWANCE_OPTIONAL_FIELDS = ("reason",)
KANI_AUDIT_ALLOWANCE_RULES = frozenset(
    {
        "unsafe_in_impl",
        "cfg_kani_in_impl",
        "kani_assume_in_impl",
        "path_or_include_in_impl",
    }
)
LEAN4_AUDIT_ALLOWANCE_RULES = frozenset(
    {
        "implemented_by_in_impl",
        "extern_in_impl",
    }
)
LOCK_MODES = frozenset({"strict", "bootstrap", "repin"})
GATE_FIELDS = (
    "require_clean_worktree",
    "clean_build_for_gate",
    "require_tracked_policy",
    "require_spec_lock_against_base",
)
BUDGET_FIELDS = (
    "per_target_timeout_seconds",
    "max_agent_attempts",
    "max_agent_steps",
    "max_wall_clock_seconds",
)


class ProofPolicyError(RuntimeError):
    """The policy payload is invalid or unusable."""


class PolicyGlobEscapeError(ProofPolicyError):
    """A glob-matched path resolves outside the target root."""


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class UnwindBoundSpec:
    mode: str
    min: int | None = None
    max: int | None = None


@dataclass(frozen=True)
class StubSpec:
    original: str
    replacement: str


@dataclass(frozen=True)
class SanitySpec:
    body_target: str | None = None
    require_false_control: bool = True
    require_body_break: bool = True


@dataclass(frozen=True)
class KernelRecheckSpec:
    tool: str = "lean4checker"
    required_for_gate: bool = False


@dataclass(frozen=True)
class TargetSpec:
    id: str
    harness: str = ""
    package: str = ""
    spec_file: str = ""
    unwind_bound: UnwindBoundSpec = UnwindBoundSpec(mode="auto")
    allowed_stubs: tuple[StubSpec | str, ...] = ()
    allowed_assumptions: tuple[str, ...] = ()
    sanity: dict[str, Any] | None = None
    module: str = ""
    declarations: tuple[str, ...] = ()
    expected_type_digests: dict[str, str] | None = None
    allowed_axioms: tuple[str, ...] = ()


@dataclass(frozen=True)
class CheckerSpec:
    name: str
    pinned_version: str
    rust_toolchain_version: str = ""
    toolchain_file: str = "rust-toolchain.toml"
    solver: str = ""
    default_unwind: int | None = None
    require_unwinding_assertions: bool = True
    require_assertion_reach_checks: bool = True
    required_flags: tuple[str, ...] = ()
    forbidden_flags: tuple[str, ...] = ()
    allowed_unstable_flags: tuple[str, ...] = ()
    kernel_recheck: KernelRecheckSpec = KernelRecheckSpec()


@dataclass(frozen=True)
class AuditAllowanceSpec:
    rule: str
    paths: tuple[str, ...]
    reason: str = ""


@dataclass(frozen=True)
class AssumptionsSpec:
    allow_cfg_kani_in_impl: bool = False
    allow_kani_assume_in_impl: bool = False
    allow_unsafe_in_impl: bool = False
    allow_should_panic: bool = False
    allowed_stubs: tuple[str, ...] = ()
    allowed_axioms: tuple[str, ...] = ()
    allow_native_decide: bool = False
    audit_allowances: tuple[AuditAllowanceSpec, ...] = ()


@dataclass(frozen=True)
class GateSpec:
    require_clean_worktree: bool
    clean_build_for_gate: bool
    require_tracked_policy: bool
    require_spec_lock_against_base: bool


@dataclass(frozen=True)
class BudgetsSpec:
    per_target_timeout_seconds: int
    max_agent_attempts: int
    max_agent_steps: int
    max_wall_clock_seconds: int


@dataclass(frozen=True)
class ProofPolicy:
    schema: str
    schema_version: int
    checker: CheckerSpec
    trust_boundary: str
    trust_boundary_note: str
    spec_globs: tuple[str, ...]
    build_config_globs: tuple[str, ...]
    impl_globs: tuple[str, ...]
    required_targets: tuple[TargetSpec, ...]
    assumptions: AssumptionsSpec
    gate: GateSpec
    budgets: BudgetsSpec
    path: Path | None = None


@dataclass(frozen=True)
class LockCheckResult:
    ok: bool
    spec_violations: list[str]
    build_config_violations: list[str]
    policy_violations: list[str]
    mode: str = "strict"
    bootstrap: bool = False
    repin: bool = False
    base_has_policy: bool = True
    changed_locked_files: list[dict[str, str]] = field(default_factory=list)

    def violations(self) -> list[str]:
        return [*self.spec_violations, *self.build_config_violations, *self.policy_violations]


# ---------------------------------------------------------------------------
# Glob matching and file collection
# ---------------------------------------------------------------------------


def _glob_matches_parts(pattern: tuple[str, ...], parts: tuple[str, ...]) -> bool:
    def match(pattern_index: int, parts_index: int) -> bool:
        if pattern_index == len(pattern):
            return parts_index == len(parts)
        part = pattern[pattern_index]
        if part == "**":
            for skip in range(parts_index, len(parts) + 1):
                if match(pattern_index + 1, skip):
                    return True
            return False
        if parts_index >= len(parts):
            return False
        if not fnmatch.fnmatchcase(parts[parts_index], part):
            return False
        return match(pattern_index + 1, parts_index + 1)

    return match(0, 0)


def glob_matches(glob: str, rel_path: str) -> bool:
    """Return True when rel_path (posix, relative) matches glob."""
    parts = tuple(rel_path.split("/")) if rel_path else ()
    return _glob_matches_parts(tuple(glob.split("/")), parts)


def _iter_repo_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        for name in list(dirnames):
            if (current / name).is_symlink():
                raise PolicyGlobEscapeError(
                    f"symlinked directory in repository tree: {(current / name).relative_to(root)}"
                )
        if current == root / ".brigade":
            # Runtime proof artifacts under .brigade/proof are not repo files.
            dirnames[:] = sorted(name for name in dirnames if name != "proof")
        if current == root:
            # Prune only top-level build/cache directories so nested source
            # directories with these names remain matchable by globs.
            dirnames[:] = sorted(name for name in dirnames if name not in _PRUNE_DIR_NAMES)
        else:
            dirnames[:] = sorted(dirnames)
        for name in sorted(filenames):
            files.append(Path(dirpath) / name)
    return files


def collect_glob_files(globs: tuple[str, ...] | list[str], target: Path) -> list[Path]:
    """Return sorted files under target matched by globs.

    Raises PolicyGlobEscapeError when a matched path resolves outside target.
    """
    root = target.resolve()
    matched: list[Path] = []
    for path in _iter_repo_files(root):
        rel = path.relative_to(root).as_posix()
        if any(glob_matches(glob, rel) for glob in globs):
            matched.append(path)
    result: list[Path] = []
    for path in sorted(matched, key=lambda item: item.as_posix()):
        try:
            path.resolve().relative_to(root)
        except ValueError:
            raise PolicyGlobEscapeError(f"glob matched path resolves outside target root: {path}") from None
        result.append(path)
    return result


# ---------------------------------------------------------------------------
# Payload validation
# ---------------------------------------------------------------------------


def _is_safe_rel_path(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    return verify_manifest.validate_scope_globs([_normalize_glob(value)]) is None


def _normalize_glob(value: str) -> str:
    """Normalize a glob/path string to posix separators."""
    return value.replace("\\", "/")


def _is_whole_repo_glob(glob: str) -> bool:
    """True when the glob can match repository-root files (whole-repo-ish)."""
    return glob.split("/")[0] == "**"


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) and item.strip() for item in value)


def _validate_str_list_field(value: Any, label: str, errors: list[str]) -> None:
    if not _is_str_list(value):
        errors.append(f"{label} must be an array of non-empty strings")


def _validate_glob_list(payload: dict[str, Any], key: str, errors: list[str]) -> tuple[str, ...]:
    value = payload.get(key)
    if not isinstance(value, list) or not value:
        errors.append(f"{key} must be a non-empty array")
        return ()
    globs: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str) or not item.strip():
            errors.append(f"{key}[{index}] must be a non-empty string")
            continue
        normalized = _normalize_glob(item)
        if verify_manifest.validate_scope_globs([normalized]) is not None:
            errors.append(f"{key}[{index}] must be a relative, non-traversing glob")
            continue
        if _is_whole_repo_glob(normalized):
            errors.append(f"{key}[{index}] must not match the whole repository")
            continue
        globs.append(normalized)
    return tuple(globs)


def _validate_kernel_recheck(raw: Any) -> list[str]:
    if not isinstance(raw, dict):
        return ["checker.kernel_recheck must be an object"]
    errors: list[str] = []
    for key in sorted(set(raw) - set(KERNEL_RECHECK_FIELDS)):
        errors.append(f"unknown checker.kernel_recheck field: {key}")
    if "tool" in raw:
        tool = raw["tool"]
        if not isinstance(tool, str) or tool not in KERNEL_RECHECK_TOOLS:
            errors.append(f"checker.kernel_recheck.tool must be one of {sorted(KERNEL_RECHECK_TOOLS)}")
    if "required_for_gate" in raw and not isinstance(raw["required_for_gate"], bool):
        errors.append("checker.kernel_recheck.required_for_gate must be a boolean")
    return errors


def _validate_checker_lean4(checker: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    allowed = set(LEAN4_CHECKER_REQUIRED_FIELDS) | set(LEAN4_CHECKER_OPTIONAL_FIELDS)
    for key in LEAN4_CHECKER_REQUIRED_FIELDS:
        if key not in checker:
            errors.append(f"checker.{key} is required")
    for key in sorted(set(checker) - allowed):
        errors.append(f"unknown checker field: {key}")
    for key in ("name", "pinned_version"):
        if key in checker and (not isinstance(checker[key], str) or not checker[key].strip()):
            errors.append(f"checker.{key} must be a non-empty string")
    if "name" in checker:
        _validate_identifier(checker["name"], "checker.name", errors)
    if "solver" in checker:
        _validate_identifier(checker["solver"], "checker.solver", errors)
    if "toolchain_file" in checker and not _is_safe_rel_path(checker.get("toolchain_file")):
        errors.append("checker.toolchain_file must be a relative, non-traversing path")
    if "kernel_recheck" in checker:
        errors.extend(_validate_kernel_recheck(checker["kernel_recheck"]))
    for key in ("required_flags", "forbidden_flags"):
        if key in checker:
            _validate_str_list_field(checker[key], f"checker.{key}", errors)
    required_flags = checker.get("required_flags")
    forbidden_flags = checker.get("forbidden_flags")
    if isinstance(required_flags, list) and isinstance(forbidden_flags, list):
        overlap = sorted({flag for flag in required_flags if flag in set(forbidden_flags)})
        if overlap:
            errors.append(f"checker.required_flags and forbidden_flags overlap: {overlap}")
    return errors


def _validate_checker(checker: dict[str, Any]) -> list[str]:
    if checker.get("name") == "lean4":
        return _validate_checker_lean4(checker)
    errors: list[str] = []
    for key in CHECKER_FIELDS:
        if key not in checker:
            errors.append(f"checker.{key} is required")
    for key in sorted(set(checker) - set(CHECKER_FIELDS)):
        errors.append(f"unknown checker field: {key}")
    for key in ("name", "pinned_version", "rust_toolchain_version", "solver"):
        if key in checker and (not isinstance(checker[key], str) or not checker[key].strip()):
            errors.append(f"checker.{key} must be a non-empty string")
    for key in ("name", "solver"):
        if key in checker:
            _validate_identifier(checker[key], f"checker.{key}", errors)
    if "toolchain_file" in checker and not _is_safe_rel_path(checker.get("toolchain_file")):
        errors.append("checker.toolchain_file must be a relative, non-traversing path")
    if "default_unwind" in checker:
        value = checker["default_unwind"]
        if value is not None and (not isinstance(value, int) or isinstance(value, bool) or value <= 0):
            errors.append("checker.default_unwind must be null or a positive integer")
    for key in ("require_unwinding_assertions", "require_assertion_reach_checks"):
        if key in checker and not isinstance(checker[key], bool):
            errors.append(f"checker.{key} must be a boolean")
    for key in ("required_flags", "forbidden_flags", "allowed_unstable_flags"):
        if key in checker:
            _validate_str_list_field(checker[key], f"checker.{key}", errors)
    required_flags = checker.get("required_flags")
    forbidden_flags = checker.get("forbidden_flags")
    if isinstance(required_flags, list) and "--exact" not in required_flags:
        errors.append("checker.required_flags must contain '--exact'")
    if isinstance(required_flags, list) and isinstance(forbidden_flags, list):
        overlap = sorted({flag for flag in required_flags if flag in set(forbidden_flags)})
        if overlap:
            errors.append(f"checker.required_flags and forbidden_flags overlap: {overlap}")
    return errors


def _validate_identifier(value: Any, label: str, errors: list[str]) -> None:
    """Enforce a closed identifier shape: no whitespace, leading dash, or '..'."""
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{label} must be a non-empty string")
        return
    if value != value.strip() or any(character.isspace() for character in value):
        errors.append(f"{label} must not contain whitespace")
    if value.startswith("-"):
        errors.append(f"{label} must not start with '-'")
    if ".." in value:
        errors.append(f"{label} must not contain '..'")
    pattern = HARNESS_IDENTIFIER_RE if label.endswith(".harness") else CLOSED_IDENTIFIER_RE
    if pattern.fullmatch(value) is None:
        errors.append(f"{label} must be a closed identifier: {value!r}")


def _validate_unwind_bound(raw: Any, label: str) -> list[str]:
    if not isinstance(raw, dict):
        return [f"{label} must be an object"]
    errors: list[str] = []
    if "mode" not in raw:
        errors.append(f"{label}.mode is required")
    for key in sorted(set(raw) - set(UNWIND_BOUND_FIELDS)):
        errors.append(f"unknown {label} field: {key}")
    mode = raw.get("mode")
    if mode not in UNWIND_BOUND_MODES:
        errors.append(f"{label}.mode must be one of {sorted(UNWIND_BOUND_MODES)}")
    if mode == "explicit":
        for key in ("min", "max"):
            if key not in raw or not isinstance(raw[key], int) or isinstance(raw[key], bool) or raw[key] < 1:
                errors.append(f"{label}.{key} must be a positive integer")
        if (
            isinstance(raw.get("min"), int)
            and not isinstance(raw["min"], bool)
            and isinstance(raw.get("max"), int)
            and not isinstance(raw["max"], bool)
            and raw["min"] > raw["max"]
        ):
            errors.append(f"{label}.min must not exceed max")
    elif mode == "auto" and ("min" in raw or "max" in raw):
        errors.append(f"{label}.min/max are not allowed when mode is 'auto'")
    return errors


def _validate_stub_entry(entry: Any, label: str) -> list[str]:
    if isinstance(entry, str):
        if not entry.strip():
            return [f"{label} must be a non-empty string"]
        return []
    if not isinstance(entry, dict):
        return [f"{label} must be a non-empty string or an object with original/replacement"]
    errors: list[str] = []
    for key in ("original", "replacement"):
        if key not in entry or not isinstance(entry[key], str) or not entry[key].strip():
            errors.append(f"{label}.{key} must be a non-empty string")
    for key in sorted(set(entry) - {"original", "replacement"}):
        errors.append(f"unknown {label} field: {key}")
    return errors


def _validate_target(item: Any, index: int, spec_globs: tuple[str, ...]) -> list[str]:
    if not isinstance(item, dict):
        return [f"required_targets[{index}] must be an object"]
    errors: list[str] = []
    label = f"required_targets[{index}]"
    for key in TARGET_FIELDS:
        if key not in item:
            errors.append(f"{label}.{key} is required")
    for key in sorted(set(item) - set(TARGET_FIELDS) - set(TARGET_OPTIONAL_FIELDS)):
        errors.append(f"unknown {label} field: {key}")
    if "sanity" in item and not isinstance(item["sanity"], dict):
        errors.append(f"{label}.sanity must be an object")
    for key in ("id", "harness", "package"):
        if key in item:
            if not isinstance(item[key], str) or not item[key].strip():
                errors.append(f"{label}.{key} must be a non-empty string")
            else:
                _validate_identifier(item[key], f"{label}.{key}", errors)
    if "spec_file" in item and not _is_safe_rel_path(item["spec_file"]):
        errors.append(f"{label}.spec_file must be a relative, non-traversing path")
    if "unwind_bound" in item:
        errors.extend(_validate_unwind_bound(item["unwind_bound"], f"{label}.unwind_bound"))
    if "allowed_stubs" in item:
        if not isinstance(item["allowed_stubs"], list):
            errors.append(f"{label}.allowed_stubs must be an array")
        else:
            for stub_index, stub in enumerate(item["allowed_stubs"]):
                errors.extend(_validate_stub_entry(stub, f"{label}.allowed_stubs[{stub_index}]"))
    if "allowed_assumptions" in item:
        value = item["allowed_assumptions"]
        if not isinstance(value, list) or not all(isinstance(entry, str) and entry.strip() for entry in value):
            errors.append(f"{label}.allowed_assumptions must be an array of non-empty strings")
    if isinstance(item.get("spec_file"), str) and spec_globs:
        spec_file_parts = tuple(_normalize_glob(item["spec_file"]).split("/"))
        if not any(_glob_matches_parts(tuple(glob.split("/")), spec_file_parts) for glob in spec_globs):
            errors.append(f"{label}.spec_file is not covered by any spec glob")
    return errors


def _validate_target_lean4(item: Any, index: int, spec_globs: tuple[str, ...]) -> list[str]:
    if not isinstance(item, dict):
        return [f"required_targets[{index}] must be an object"]
    errors: list[str] = []
    label = f"required_targets[{index}]"
    allowed = set(LEAN4_TARGET_REQUIRED_FIELDS) | set(LEAN4_TARGET_OPTIONAL_FIELDS)
    for key in LEAN4_TARGET_REQUIRED_FIELDS:
        if key not in item:
            errors.append(f"{label}.{key} is required")
    for key in sorted(set(item) - allowed):
        errors.append(f"unknown {label} field: {key}")
    for key in ("id", "package"):
        if key in item:
            if not isinstance(item[key], str) or not item[key].strip():
                errors.append(f"{label}.{key} must be a non-empty string")
            else:
                _validate_identifier(item[key], f"{label}.{key}", errors)
    if "module" in item:
        mod = item["module"]
        if not isinstance(mod, str) or not mod.strip() or LEAN_MODULE_RE.fullmatch(mod) is None:
            errors.append(f"{label}.module must be a valid Lean module identifier: {mod!r}")
    if "spec_file" in item and not _is_safe_rel_path(item["spec_file"]):
        errors.append(f"{label}.spec_file must be a relative, non-traversing path")
    if isinstance(item.get("spec_file"), str) and spec_globs:
        spec_file_parts = tuple(_normalize_glob(item["spec_file"]).split("/"))
        if not any(_glob_matches_parts(tuple(glob.split("/")), spec_file_parts) for glob in spec_globs):
            errors.append(f"{label}.spec_file is not covered by any spec glob")
    declarations = item.get("declarations")
    valid_decls: list[str] = []
    if "declarations" in item:
        if not isinstance(declarations, list) or not declarations:
            errors.append(f"{label}.declarations must be a non-empty array of Lean declaration names")
        else:
            seen_decls: set[str] = set()
            for decl_idx, decl in enumerate(declarations):
                if not isinstance(decl, str) or not decl.strip() or LEAN_DECLARATION_RE.fullmatch(decl) is None:
                    errors.append(f"{label}.declarations[{decl_idx}] must be a valid Lean declaration name: {decl!r}")
                else:
                    if decl in seen_decls:
                        errors.append(f"{label}.declarations[{decl_idx}] is duplicated: {decl!r}")
                    seen_decls.add(decl)
                    valid_decls.append(decl)
    if "expected_type_digests" in item:
        digests = item["expected_type_digests"]
        if not isinstance(digests, dict) or not digests:
            errors.append(f"{label}.expected_type_digests must be a non-empty object")
        else:
            for decl_name, digest_val in digests.items():
                if not isinstance(decl_name, str) or not decl_name.strip():
                    errors.append(f"{label}.expected_type_digests keys must be non-empty strings")
                elif not isinstance(digest_val, str) or SHA256_DIGEST_RE.fullmatch(digest_val) is None:
                    errors.append(
                        f"{label}.expected_type_digests[{decl_name!r}] must be a sha256:<64-hex> digest string"
                    )
            if valid_decls:
                missing_digests = [d for d in valid_decls if d not in digests]
                extra_digests = sorted(set(digests) - set(valid_decls))
                if missing_digests:
                    errors.append(
                        f"{label}.expected_type_digests missing digest(s) for declaration(s): {missing_digests}"
                    )
                if extra_digests:
                    errors.append(f"{label}.expected_type_digests has unknown declaration(s): {extra_digests}")
    for key in ("allowed_axioms", "allowed_assumptions"):
        if key in item:
            _validate_str_list_field(item[key], f"{label}.{key}", errors)
    return errors


def _validate_targets(targets: list[Any], spec_globs: tuple[str, ...], checker_name: str = "kani") -> list[str]:
    errors: list[str] = []
    seen_ids: set[str] = set()
    for index, item in enumerate(targets):
        if checker_name == "lean4":
            item_errors = _validate_target_lean4(item, index, spec_globs)
        else:
            item_errors = _validate_target(item, index, spec_globs)
        if isinstance(item, dict):
            target_id = item.get("id")
            if isinstance(target_id, str) and target_id.strip():
                if target_id in seen_ids:
                    item_errors.append(f"required_targets[{index}].id must be unique: {target_id}")
                seen_ids.add(target_id)
        errors.extend(item_errors)
    return errors


def _validate_audit_allowances(raw: Any, *, checker_name: str) -> list[str]:
    if not isinstance(raw, list):
        return ["assumptions.audit_allowances must be an array"]
    allowed_rules = LEAN4_AUDIT_ALLOWANCE_RULES if checker_name == "lean4" else KANI_AUDIT_ALLOWANCE_RULES
    allowed_keys = set(AUDIT_ALLOWANCE_REQUIRED_FIELDS) | set(AUDIT_ALLOWANCE_OPTIONAL_FIELDS)
    errors: list[str] = []
    for index, entry in enumerate(raw):
        label = f"assumptions.audit_allowances[{index}]"
        if not isinstance(entry, dict):
            errors.append(f"{label} must be an object")
            continue
        for key in AUDIT_ALLOWANCE_REQUIRED_FIELDS:
            if key not in entry:
                errors.append(f"{label}.{key} is required")
        for key in sorted(set(entry) - allowed_keys):
            errors.append(f"unknown {label} field: {key}")
        rule = entry.get("rule")
        if "rule" in entry and (not isinstance(rule, str) or rule not in allowed_rules):
            errors.append(f"{label}.rule must be one of {sorted(allowed_rules)}")
        if "paths" in entry:
            paths = entry["paths"]
            if not isinstance(paths, list) or not paths:
                errors.append(f"{label}.paths must be a non-empty array")
            else:
                for p_index, item in enumerate(paths):
                    if not isinstance(item, str) or not item.strip():
                        errors.append(f"{label}.paths[{p_index}] must be a non-empty string")
                        continue
                    normalized = _normalize_glob(item)
                    if verify_manifest.validate_scope_globs([normalized]) is not None:
                        errors.append(f"{label}.paths[{p_index}] must be a relative, non-traversing glob")
                        continue
                    if _is_whole_repo_glob(normalized):
                        errors.append(f"{label}.paths[{p_index}] must not match the whole repository")
        if "reason" in entry and (not isinstance(entry["reason"], str) or not entry["reason"].strip()):
            errors.append(f"{label}.reason must be a non-empty string")
    return errors


def _validate_assumptions_lean4(assumptions: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    allowed = set(LEAN4_ASSUMPTIONS_REQUIRED_FIELDS) | set(LEAN4_ASSUMPTIONS_OPTIONAL_FIELDS)
    for key in LEAN4_ASSUMPTIONS_REQUIRED_FIELDS:
        if key not in assumptions:
            errors.append(f"assumptions.{key} is required")
    for key in sorted(set(assumptions) - allowed):
        errors.append(f"unknown assumptions field: {key}")
    if "allowed_axioms" in assumptions:
        _validate_str_list_field(assumptions["allowed_axioms"], "assumptions.allowed_axioms", errors)
    if "allow_native_decide" in assumptions and not isinstance(assumptions["allow_native_decide"], bool):
        errors.append("assumptions.allow_native_decide must be a boolean")
    if "audit_allowances" in assumptions:
        errors.extend(_validate_audit_allowances(assumptions["audit_allowances"], checker_name="lean4"))
    return errors


def _validate_assumptions(assumptions: dict[str, Any], checker_name: str = "kani") -> list[str]:
    if checker_name == "lean4":
        return _validate_assumptions_lean4(assumptions)
    errors: list[str] = []
    allowed = set(ASSUMPTIONS_FIELDS) | set(ASSUMPTIONS_OPTIONAL_FIELDS)
    for key in ASSUMPTIONS_FIELDS:
        if key not in assumptions:
            errors.append(f"assumptions.{key} is required")
    for key in sorted(set(assumptions) - allowed):
        errors.append(f"unknown assumptions field: {key}")
    for key in ("allow_cfg_kani_in_impl", "allow_kani_assume_in_impl", "allow_unsafe_in_impl", "allow_should_panic"):
        if key in assumptions and not isinstance(assumptions[key], bool):
            errors.append(f"assumptions.{key} must be a boolean")
    for key in ("allowed_stubs", "allowed_axioms"):
        if key in assumptions:
            _validate_str_list_field(assumptions[key], f"assumptions.{key}", errors)
    if "audit_allowances" in assumptions:
        errors.extend(_validate_audit_allowances(assumptions["audit_allowances"], checker_name=checker_name))
    return errors


def _validate_gate(gate: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for key in GATE_FIELDS:
        if key not in gate:
            errors.append(f"gate.{key} is required")
    for key in sorted(set(gate) - set(GATE_FIELDS)):
        errors.append(f"unknown gate field: {key}")
    for key in GATE_FIELDS:
        if key in gate and not isinstance(gate[key], bool):
            errors.append(f"gate.{key} must be a boolean")
    return errors


def _validate_budgets(budgets: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for key in BUDGET_FIELDS:
        if key not in budgets:
            errors.append(f"budgets.{key} is required")
    for key in sorted(set(budgets) - set(BUDGET_FIELDS)):
        errors.append(f"unknown budgets field: {key}")
    for key in BUDGET_FIELDS:
        if key in budgets and (
            not isinstance(budgets[key], int) or isinstance(budgets[key], bool) or budgets[key] <= 0
        ):
            errors.append(f"budgets.{key} must be a positive integer")
    return errors


def validate_policy_payload(payload: dict[str, Any]) -> list[str]:
    """Return a list of validation errors; empty means the payload is valid."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["policy payload must be an object"]
    for key in SCHEMA_FIELDS:
        if key not in payload:
            errors.append(f"missing required field: {key}")
    for key in sorted(set(payload) - set(SCHEMA_FIELDS)):
        errors.append(f"unknown field: {key}")
    if payload.get("schema") != PROOF_POLICY_SCHEMA:
        errors.append(f"schema must be {PROOF_POLICY_SCHEMA!r}")
    version = payload.get("schema_version")
    if version != PROOF_POLICY_SCHEMA_VERSION or isinstance(version, bool):
        errors.append(f"schema_version must be {PROOF_POLICY_SCHEMA_VERSION}")
    checker = payload.get("checker")
    checker_name: str | None = None
    if not isinstance(checker, dict):
        errors.append("checker must be an object")
    else:
        raw_name = checker.get("name")
        checker_name = raw_name if isinstance(raw_name, str) else None
        errors.extend(_validate_checker(checker))
        if checker_name not in SUPPORTED_CHECKERS:
            errors.append(f"checker.name must be one of {sorted(SUPPORTED_CHECKERS)}")
    trust_boundary = payload.get("trust_boundary")
    if not isinstance(trust_boundary, str) or trust_boundary not in TRUST_BOUNDARIES:
        errors.append(f"trust_boundary must be one of {sorted(TRUST_BOUNDARIES)}")
    elif checker_name in CHECKER_TRUST_BOUNDARIES:
        allowed_boundaries = CHECKER_TRUST_BOUNDARIES[checker_name]
        if trust_boundary not in allowed_boundaries:
            errors.append(
                f"trust_boundary {trust_boundary!r} is incompatible with checker {checker_name!r} "
                f"(allowed: {sorted(allowed_boundaries)})"
            )
    note = payload.get("trust_boundary_note")
    if not isinstance(note, str) or not note.strip():
        errors.append("trust_boundary_note must be a non-empty string")
    glob_errors: list[str] = []
    spec_globs = _validate_glob_list(payload, "spec_globs", glob_errors)
    _validate_glob_list(payload, "build_config_globs", glob_errors)
    _validate_glob_list(payload, "impl_globs", glob_errors)
    errors.extend(glob_errors)
    targets_raw = payload.get("required_targets")
    if not isinstance(targets_raw, list) or not targets_raw:
        errors.append("required_targets must be a non-empty array")
    else:
        errors.extend(_validate_targets(targets_raw, spec_globs, checker_name=checker_name or "kani"))
    assumptions = payload.get("assumptions")
    if not isinstance(assumptions, dict):
        errors.append("assumptions must be an object")
    else:
        errors.extend(_validate_assumptions(assumptions, checker_name=checker_name or "kani"))
    gate = payload.get("gate")
    if not isinstance(gate, dict):
        errors.append("gate must be an object")
    else:
        errors.extend(_validate_gate(gate))
    budgets = payload.get("budgets")
    if not isinstance(budgets, dict):
        errors.append("budgets must be an object")
    else:
        errors.extend(_validate_budgets(budgets))
    return errors


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def _req_str(mapping: dict[str, Any], key: str) -> str:
    value = mapping[key]
    if not isinstance(value, str):
        raise ProofPolicyError(f"{key} must be a string")
    return value


def _req_bool(mapping: dict[str, Any], key: str) -> bool:
    value = mapping[key]
    if not isinstance(value, bool):
        raise ProofPolicyError(f"{key} must be a boolean")
    return value


def _req_int(mapping: dict[str, Any], key: str) -> int:
    value = mapping[key]
    if not isinstance(value, int) or isinstance(value, bool):
        raise ProofPolicyError(f"{key} must be an integer")
    return value


def _req_str_list(mapping: dict[str, Any], key: str) -> tuple[str, ...]:
    value = mapping[key]
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ProofPolicyError(f"{key} must be an array of strings")
    return tuple(value)


def _build_target(item: dict[str, Any], checker_name: str = "kani") -> TargetSpec:
    if checker_name == "lean4":
        digests = dict(item["expected_type_digests"])
        return TargetSpec(
            id=_req_str(item, "id"),
            package=_req_str(item, "package"),
            spec_file=_req_str(item, "spec_file"),
            module=_req_str(item, "module"),
            declarations=tuple(item["declarations"]),
            expected_type_digests=digests,
            allowed_axioms=tuple(item.get("allowed_axioms") or ()),
            allowed_assumptions=tuple(item.get("allowed_assumptions") or ()),
        )
    unwind_raw = item["unwind_bound"]
    if unwind_raw["mode"] == "explicit":
        unwind_bound = UnwindBoundSpec(mode="explicit", min=unwind_raw["min"], max=unwind_raw["max"])
    else:
        unwind_bound = UnwindBoundSpec(mode="auto")
    allowed_stubs: tuple[StubSpec | str, ...] = tuple(
        StubSpec(original=entry["original"], replacement=entry["replacement"]) if isinstance(entry, dict) else entry
        for entry in item["allowed_stubs"]
    )
    sanity = item.get("sanity")
    return TargetSpec(
        id=_req_str(item, "id"),
        harness=_req_str(item, "harness"),
        package=_req_str(item, "package"),
        spec_file=_req_str(item, "spec_file"),
        unwind_bound=unwind_bound,
        allowed_stubs=allowed_stubs,
        allowed_assumptions=tuple(item["allowed_assumptions"]),
        sanity=dict(sanity) if isinstance(sanity, dict) else None,
    )


def _build_policy(payload: dict[str, Any], path: Path | None) -> ProofPolicy:
    checker_raw = payload["checker"]
    checker_name = _req_str(checker_raw, "name")
    if checker_name == "lean4":
        kr_raw = checker_raw.get("kernel_recheck")
        kernel_recheck = KernelRecheckSpec(
            tool=str(kr_raw.get("tool", "lean4checker")) if isinstance(kr_raw, dict) else "lean4checker",
            required_for_gate=bool(kr_raw.get("required_for_gate", False)) if isinstance(kr_raw, dict) else False,
        )
        checker = CheckerSpec(
            name=checker_name,
            pinned_version=_req_str(checker_raw, "pinned_version"),
            toolchain_file=_req_str(checker_raw, "toolchain_file"),
            solver=str(checker_raw.get("solver", "lean4-kernel")),
            required_flags=tuple(checker_raw.get("required_flags") or ()),
            forbidden_flags=tuple(checker_raw.get("forbidden_flags") or ()),
            kernel_recheck=kernel_recheck,
        )
    else:
        checker = CheckerSpec(
            name=checker_name,
            pinned_version=_req_str(checker_raw, "pinned_version"),
            rust_toolchain_version=_req_str(checker_raw, "rust_toolchain_version"),
            toolchain_file=_req_str(checker_raw, "toolchain_file"),
            solver=_req_str(checker_raw, "solver"),
            default_unwind=checker_raw["default_unwind"],
            require_unwinding_assertions=_req_bool(checker_raw, "require_unwinding_assertions"),
            require_assertion_reach_checks=_req_bool(checker_raw, "require_assertion_reach_checks"),
            required_flags=_req_str_list(checker_raw, "required_flags"),
            forbidden_flags=_req_str_list(checker_raw, "forbidden_flags"),
            allowed_unstable_flags=_req_str_list(checker_raw, "allowed_unstable_flags"),
        )
    targets = tuple(_build_target(item, checker_name=checker_name) for item in payload["required_targets"])
    assumptions_raw = payload["assumptions"]
    audit_allowances = tuple(
        AuditAllowanceSpec(
            rule=_req_str(entry, "rule"),
            paths=tuple(_normalize_glob(path_glob) for path_glob in entry["paths"]),
            reason=str(entry.get("reason", "")).strip(),
        )
        for entry in (assumptions_raw.get("audit_allowances") or ())
    )
    if checker_name == "lean4":
        assumptions = AssumptionsSpec(
            allowed_axioms=tuple(assumptions_raw["allowed_axioms"]),
            allow_native_decide=bool(assumptions_raw.get("allow_native_decide", False)),
            audit_allowances=audit_allowances,
        )
    else:
        assumptions = AssumptionsSpec(
            allow_cfg_kani_in_impl=_req_bool(assumptions_raw, "allow_cfg_kani_in_impl"),
            allow_kani_assume_in_impl=_req_bool(assumptions_raw, "allow_kani_assume_in_impl"),
            allow_unsafe_in_impl=_req_bool(assumptions_raw, "allow_unsafe_in_impl"),
            allow_should_panic=_req_bool(assumptions_raw, "allow_should_panic"),
            allowed_stubs=tuple(assumptions_raw["allowed_stubs"]),
            allowed_axioms=tuple(assumptions_raw["allowed_axioms"]),
            audit_allowances=audit_allowances,
        )
    gate_raw = payload["gate"]
    gate = GateSpec(
        require_clean_worktree=_req_bool(gate_raw, "require_clean_worktree"),
        clean_build_for_gate=_req_bool(gate_raw, "clean_build_for_gate"),
        require_tracked_policy=_req_bool(gate_raw, "require_tracked_policy"),
        require_spec_lock_against_base=_req_bool(gate_raw, "require_spec_lock_against_base"),
    )
    budgets_raw = payload["budgets"]
    budgets = BudgetsSpec(
        per_target_timeout_seconds=_req_int(budgets_raw, "per_target_timeout_seconds"),
        max_agent_attempts=_req_int(budgets_raw, "max_agent_attempts"),
        max_agent_steps=_req_int(budgets_raw, "max_agent_steps"),
        max_wall_clock_seconds=_req_int(budgets_raw, "max_wall_clock_seconds"),
    )
    return ProofPolicy(
        schema=_req_str(payload, "schema"),
        schema_version=_req_int(payload, "schema_version"),
        checker=checker,
        trust_boundary=_req_str(payload, "trust_boundary"),
        trust_boundary_note=_req_str(payload, "trust_boundary_note"),
        spec_globs=tuple(_normalize_glob(glob) for glob in payload["spec_globs"]),
        build_config_globs=tuple(_normalize_glob(glob) for glob in payload["build_config_globs"]),
        impl_globs=tuple(_normalize_glob(glob) for glob in payload["impl_globs"]),
        required_targets=targets,
        assumptions=assumptions,
        gate=gate,
        budgets=budgets,
        path=path,
    )


def parse_policy_payload(payload: dict[str, Any], *, path: Path | None = None) -> ProofPolicy:
    """Parse and validate a policy payload; raise ProofPolicyError on any problem."""
    errors = validate_policy_payload(payload)
    if errors:
        raise ProofPolicyError("; ".join(errors))
    return _build_policy(payload, path)


def parse_body_target(value: Any) -> tuple[str, str]:
    """Validate and split ``rel_path::fn_name`` (supports ``Type::method``)."""
    if not isinstance(value, str) or not value.strip():
        raise ProofPolicyError("sanity.body_target must be a non-empty 'rel_path::fn_name' string")
    if value != value.strip() or any(ch.isspace() for ch in value):
        raise ProofPolicyError(f"sanity.body_target must not contain whitespace: {value!r}")
    rel_raw, sep, fn_name = value.partition("::")
    if not sep or not rel_raw or not fn_name:
        raise ProofPolicyError(f"sanity.body_target must use 'rel_path::fn_name' format: {value!r}")
    rel_path = _normalize_glob(rel_raw)
    if any(ch in rel_path for ch in "*?["):
        raise ProofPolicyError(f"sanity.body_target path must not contain glob wildcards: {rel_path!r}")
    if rel_path.endswith("/") or not _is_safe_rel_path(rel_path):
        raise ProofPolicyError(f"sanity.body_target path must be a safe relative path: {rel_raw!r}")
    if HARNESS_IDENTIFIER_RE.fullmatch(fn_name) is None:
        raise ProofPolicyError(f"sanity.body_target function name is invalid: {fn_name!r}")
    return rel_path, fn_name


def parse_target_sanity(spec: TargetSpec) -> SanitySpec:
    """Validate and normalize ``TargetSpec.sanity`` into a ``SanitySpec``."""
    raw = spec.sanity
    if raw is None:
        return SanitySpec()
    if not isinstance(raw, dict):
        raise ProofPolicyError(f"target {spec.id!r} sanity must be an object")
    unknown = sorted(set(raw) - set(SANITY_FIELDS))
    if unknown:
        raise ProofPolicyError(f"target {spec.id!r} sanity has unknown field(s): {', '.join(unknown)}")
    body_target: str | None = None
    if "body_target" in raw and raw["body_target"] is not None:
        rel_path, fn_name = parse_body_target(raw["body_target"])
        body_target = f"{rel_path}::{fn_name}"
    require_false_control = True
    if "require_false_control" in raw:
        val = raw["require_false_control"]
        if not isinstance(val, bool):
            raise ProofPolicyError(f"target {spec.id!r} sanity.require_false_control must be a boolean")
        require_false_control = val
    require_body_break = True
    if "require_body_break" in raw:
        val = raw["require_body_break"]
        if not isinstance(val, bool):
            raise ProofPolicyError(f"target {spec.id!r} sanity.require_body_break must be a boolean")
        require_body_break = val
    return SanitySpec(
        body_target=body_target,
        require_false_control=require_false_control,
        require_body_break=require_body_break,
    )


def get_target(policy: ProofPolicy, target_id: str) -> TargetSpec:
    """Return the required target with ``target_id``; raise when unknown."""
    for target in policy.required_targets:
        if target.id == target_id:
            return target
    raise ProofPolicyError(f"unknown required target id: {target_id!r}")


# ---------------------------------------------------------------------------
# Loading and tracked-policy checks
# ---------------------------------------------------------------------------


def policy_path(target: Path) -> Path:
    return target / POLICY_DIR_REL / "proof-policy.json"


def load_policy(target: Path) -> ProofPolicy:
    """Load and validate the policy at target/.brigade/proof-policy.json."""
    path = policy_path(target)
    if (target / POLICY_DIR_REL).is_symlink() or path.is_symlink():
        raise ProofPolicyError(f"policy file must not be a symlink: {path}")
    if not path.is_file():
        raise ProofPolicyError(f"policy file not found: {path}")
    payload = localio.read_json_dict(path)
    if payload is None:
        raise ProofPolicyError(f"policy file is not a JSON object: {path}")
    policy = parse_policy_payload(payload, path=path)
    for globs in (policy.spec_globs, policy.build_config_globs, policy.impl_globs):
        collect_glob_files(globs, target)
    return policy


def try_load_policy(target: Path) -> ProofPolicy | None:
    try:
        return load_policy(target)
    except ProofPolicyError:
        return None


def policy_is_tracked(target: Path, policy_file: Path | None = None) -> bool:
    path = policy_file if policy_file is not None else policy_path(target)
    try:
        relative = path.resolve().relative_to(target.resolve())
    except ValueError:
        return False
    result = runguard._git(target, "ls-files", "--error-unmatch", "--", relative.as_posix())
    return result.code == 0


def policy_tracked_violations(target: Path, policy: ProofPolicy) -> list[str]:
    policy_file = policy.path if policy.path is not None else policy_path(target)
    if policy.gate.require_tracked_policy and not policy_is_tracked(target, policy_file):
        return [f"policy file is not git-tracked: {policy_file}"]
    return []


def check_policy(target: Path) -> list[str]:
    """Return blocking policy problems for target (empty when healthy)."""
    path = policy_path(target)
    if not path.is_file():
        return [f"policy file not found: {path}"]
    try:
        policy = load_policy(target)
    except ProofPolicyError as exc:
        return [str(exc)]
    return policy_tracked_violations(target, policy)


# ---------------------------------------------------------------------------
# Digests
# ---------------------------------------------------------------------------


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise ProofPolicyError(f"cannot hash {path}: {exc}") from exc
    return digest.hexdigest()


def policy_digest(target: Path) -> str:
    path = policy_path(target)
    if not path.is_file():
        raise ProofPolicyError(f"policy file not found: {path}")
    return _sha256_file(path)


def _digest_paths(target: Path, paths: Iterable[Path]) -> str:
    root = target.resolve()
    entries: list[tuple[str, str]] = []
    for path in paths:
        rel = path.relative_to(root).as_posix()
        entries.append((rel, _sha256_file(path)))
    digest = hashlib.sha256()
    for rel, content_hash in sorted(entries):
        digest.update(rel.encode("utf-8"))
        digest.update(b"\x00")
        digest.update(content_hash.encode("ascii"))
        digest.update(b"\x00")
    return digest.hexdigest()


def spec_digest(target: Path, policy: ProofPolicy) -> str:
    return _digest_paths(target, collect_glob_files(policy.spec_globs, target))


def build_config_digest(target: Path, policy: ProofPolicy) -> str:
    return _digest_paths(target, collect_glob_files(policy.build_config_globs, target))


def impl_files(target: Path, policy: ProofPolicy) -> list[Path]:
    """Files matched by impl_globs minus spec_globs and build_config_globs."""
    locked = {
        *collect_glob_files(policy.spec_globs, target),
        *collect_glob_files(policy.build_config_globs, target),
    }
    impl = collect_glob_files(policy.impl_globs, target)
    return [path for path in impl if path not in locked]


def impl_digest(target: Path, policy: ProofPolicy) -> str:
    return _digest_paths(target, impl_files(target, policy))


def policy_digests(target: Path, policy: ProofPolicy) -> dict[str, str]:
    hex_values = {
        "policy_digest": policy_digest(target),
        "spec_digest": spec_digest(target, policy),
        "build_config_digest": build_config_digest(target, policy),
        "impl_digest": impl_digest(target, policy),
    }
    return {key: f"sha256:{hex_values[key]}" for key in receipt.DIGEST_INPUT_KEYS}


# ---------------------------------------------------------------------------
# Live git identity
# ---------------------------------------------------------------------------


def _git_output(target: Path, *args: str) -> str | None:
    result = runguard._git(target, *args, timeout=30.0)
    if result.code != 0:
        return None
    value = result.stdout.strip()
    return value or None


def _tree_fingerprint(target: Path) -> str | None:
    """Git tree object for the worktree using Brigade's evidence-excluding helper."""
    try:
        return localio.tree_fingerprint(target)
    except Exception:  # pragma: no cover - defensive
        return None


def git_identity(target: Path) -> dict[str, Any]:
    """Collect the live git identity for ``target``.

    Returns a dict with ``head``, ``branch``, ``baseline_commit``,
    ``tree_fingerprint``, ``changes_patch_sha256``, and ``dirty_paths``.
    Values that cannot be determined (for example outside a git worktree)
    are None (or an empty list for ``dirty_paths``).
    """
    head = _git_output(target, "rev-parse", "HEAD")
    branch = _git_output(target, "branch", "--show-current")
    baseline_commit = head
    tree_oid = None
    try:
        tree_oid = _tree_fingerprint(target)
    except Exception:  # pragma: no cover - defensive: never fail identity collection
        tree_oid = None
    tree_fingerprint: str | None = None
    if tree_oid:
        tree_fingerprint = "sha256:" + hashlib.sha256(tree_oid.encode("ascii")).hexdigest()
    changes_patch_sha256: str | None = None
    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            patch_path = Path(tmpdir) / "changes.patch"
            runguard.collect_changes_patch(target, patch_path)
            patch_bytes = patch_path.read_bytes()
            changes_patch_sha256 = "sha256:" + hashlib.sha256(patch_bytes).hexdigest()
    except (OSError, runguard.RunGuardError, RuntimeError):
        changes_patch_sha256 = None
    dirty: list[str] = []
    try:
        dirty = runguard.dirty_paths(target)
    except runguard.RunGuardError:
        dirty = []
    return {
        "head": head,
        "branch": branch,
        "baseline_commit": baseline_commit,
        "tree_fingerprint": tree_fingerprint,
        "changes_patch_sha256": changes_patch_sha256,
        "dirty_paths": dirty,
    }


# ---------------------------------------------------------------------------
# Git lock checks
# ---------------------------------------------------------------------------


def _resolve_base_ref(base_ref: str | None) -> str:
    if base_ref is None:
        return "HEAD"
    if base_ref.startswith("-"):
        raise ProofPolicyError(f"invalid base ref: {base_ref!r}")
    return base_ref


def _lock_path_kinds(path: str, policy: ProofPolicy) -> set[str]:
    kinds: set[str] = set()
    if path == POLICY_PATH_REL:
        kinds.add("policy")
    parts = tuple(path.split("/"))
    for glob in policy.spec_globs:
        if _glob_matches_parts(tuple(glob.split("/")), parts):
            kinds.add("spec")
    for glob in policy.build_config_globs:
        if _glob_matches_parts(tuple(glob.split("/")), parts):
            kinds.add("build_config")
    return kinds


def _base_blob_map(target: Path, base: str) -> dict[str, str]:
    result = runguard._git(target, "ls-tree", "-r", base, timeout=30.0)
    if result.code != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise ProofPolicyError(f"git ls-tree failed: {detail}")
    blobs: dict[str, str] = {}
    for line in result.stdout.splitlines():
        if not line:
            continue
        meta, separator, path = line.partition("\t")
        if not separator:
            continue
        fields = meta.split()
        if len(fields) >= 3 and fields[1] == "blob":
            blobs[path] = fields[2]
    return blobs


def _kind_globs(policy: ProofPolicy, kind: str) -> tuple[str, ...]:
    if kind == "policy":
        return (POLICY_PATH_REL,)
    if kind == "spec":
        return policy.spec_globs
    return policy.build_config_globs


def _current_locked_rel_paths(target: Path, policy: ProofPolicy, kind: str) -> set[str]:
    globs = _kind_globs(policy, kind)
    root = target.resolve()
    paths: set[str] = set()
    for path in _iter_repo_files(root):
        rel = path.relative_to(root).as_posix()
        if any(glob_matches(glob, rel) for glob in globs):
            paths.add(rel)
    return paths


def _worktree_blob_hash(target: Path, rel_path: str) -> str | None:
    result = runguard._git(target, "hash-object", "--", rel_path, timeout=30.0)
    if result.code != 0:
        return None
    value = result.stdout.strip()
    return value or None


def _lock_path_violations(
    target: Path,
    policy: ProofPolicy,
    base_ref: str | None,
    kind: str,
    description: str,
) -> list[str]:
    base = _resolve_base_ref(base_ref)
    base_blobs = _base_blob_map(target, base)
    locked: set[str] = set()
    for path in base_blobs:
        if kind in _lock_path_kinds(path, policy):
            locked.add(path)
    for path in _current_locked_rel_paths(target, policy, kind):
        locked.add(path)
    prefix = f"{kind}_lock_violation"
    violations: list[str] = []
    for path in sorted(locked):
        if not (target / path).is_file():
            violations.append(f"{prefix}: {path} missing from worktree")
            continue
        current_hash = _worktree_blob_hash(target, path)
        base_hash = base_blobs.get(path)
        if base_hash is None or current_hash is None or current_hash != base_hash:
            violations.append(f"{prefix}: {path} changed in {description}")
    return violations


def spec_lock_violations(target: Path, policy: ProofPolicy, base_ref: str | None = None) -> list[str]:
    return _lock_path_violations(target, policy, base_ref, "spec", "spec_globs")


def build_config_lock_violations(target: Path, policy: ProofPolicy, base_ref: str | None = None) -> list[str]:
    return _lock_path_violations(target, policy, base_ref, "build_config", "build_config_globs")


def policy_lock_violations(target: Path, policy: ProofPolicy, base_ref: str | None = None) -> list[str]:
    return _lock_path_violations(target, policy, base_ref, "policy", "the policy file")


def matching_audit_allowance(policy: ProofPolicy, rule: str, rel_path: str) -> AuditAllowanceSpec | None:
    """Return the first configured audit allowance matching ``rule`` and ``rel_path``."""
    normalized = _normalize_glob(rel_path)
    for entry in policy.assumptions.audit_allowances:
        if entry.rule != rule:
            continue
        if any(glob_matches(path_glob, normalized) for path_glob in entry.paths):
            return entry
    return None


def serialize_audit_allowances(policy: ProofPolicy) -> list[dict[str, Any]]:
    """Serialize configured audit allowances for reports and doctor output."""
    items: list[dict[str, Any]] = []
    for entry in policy.assumptions.audit_allowances:
        item: dict[str, Any] = {"rule": entry.rule, "paths": list(entry.paths)}
        if entry.reason:
            item["reason"] = entry.reason
        items.append(item)
    return items


def _path_is_tracked(target: Path, rel_path: str) -> bool:
    result = runguard._git(target, "ls-files", "--error-unmatch", "--", rel_path, timeout=30.0)
    return result.code == 0


def _base_has_policy(target: Path, base: str) -> bool:
    return POLICY_PATH_REL in _base_blob_map(target, base)


def base_has_policy(target: Path, base_ref: str | None = None) -> bool:
    """Return True when ``base_ref`` already contains ``.brigade/proof-policy.json``."""
    base = _resolve_base_ref(base_ref)
    return _base_has_policy(target, base)


def _load_base_policy(target: Path, base: str) -> ProofPolicy | None:
    result = runguard._git(target, "show", f"{base}:{POLICY_PATH_REL}", timeout=30.0)
    if result.code != 0 or not result.stdout:
        return None
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    try:
        return parse_policy_payload(payload)
    except (ProofPolicyError, TypeError, ValueError):
        return None


def _collect_lock_changes(
    target: Path,
    policy: ProofPolicy,
    base_blobs: dict[str, str],
    kind: str,
    *,
    base_policy: ProofPolicy | None = None,
) -> list[dict[str, str]]:
    locked: set[str] = set()
    for path in base_blobs:
        if kind in _lock_path_kinds(path, policy) or (
            base_policy is not None and kind in _lock_path_kinds(path, base_policy)
        ):
            locked.add(path)
    for path in _current_locked_rel_paths(target, policy, kind):
        locked.add(path)
    changes: list[dict[str, str]] = []
    for path in sorted(locked):
        if not (target / path).is_file():
            changes.append({"kind": kind, "path": path, "change": "deleted"})
            continue
        current_hash = _worktree_blob_hash(target, path)
        base_hash = base_blobs.get(path)
        if base_hash is None:
            changes.append({"kind": kind, "path": path, "change": "added"})
        elif current_hash is None or current_hash != base_hash:
            changes.append({"kind": kind, "path": path, "change": "modified"})
    return changes


def _strict_violations_from_changes(changes: list[dict[str, str]], kind: str, description: str) -> list[str]:
    prefix = f"{kind}_lock_violation"
    violations: list[str] = []
    for item in changes:
        path = item["path"]
        if item["change"] == "deleted":
            violations.append(f"{prefix}: {path} missing from worktree")
        else:
            violations.append(f"{prefix}: {path} changed in {description}")
    return violations


def lock_violations(
    target: Path,
    policy: ProofPolicy,
    base_ref: str | None = None,
    *,
    allow_bootstrap: bool = False,
    allow_repin: bool = False,
) -> LockCheckResult:
    if allow_bootstrap and allow_repin:
        raise ProofPolicyError("allow_bootstrap and allow_repin are mutually exclusive")
    base = _resolve_base_ref(base_ref)
    base_blobs = _base_blob_map(target, base)
    has_policy = POLICY_PATH_REL in base_blobs
    base_policy = _load_base_policy(target, base) if has_policy else None

    spec_changes = _collect_lock_changes(target, policy, base_blobs, "spec", base_policy=base_policy)
    build_changes = _collect_lock_changes(target, policy, base_blobs, "build_config", base_policy=base_policy)
    policy_changes = _collect_lock_changes(target, policy, base_blobs, "policy", base_policy=base_policy)
    all_changes = [*policy_changes, *spec_changes, *build_changes]

    if allow_repin:
        policy_issues = [
            f"policy_lock_violation: {item['path']} missing from worktree"
            for item in policy_changes
            if item["change"] == "deleted"
        ]
        return LockCheckResult(
            ok=not policy_issues,
            spec_violations=[],
            build_config_violations=[],
            policy_violations=policy_issues,
            mode="repin",
            bootstrap=False,
            repin=True,
            base_has_policy=has_policy,
            changed_locked_files=all_changes,
        )

    if allow_bootstrap:
        if has_policy:
            spec = _strict_violations_from_changes(spec_changes, "spec", "spec_globs")
            build_config = _strict_violations_from_changes(build_changes, "build_config", "build_config_globs")
            policy_issues = [
                f"bootstrap_not_allowed: base ref {base!r} already has {POLICY_PATH_REL}; "
                "intentional policy updates require maintainer review",
                *_strict_violations_from_changes(policy_changes, "policy", "the policy file"),
            ]
            return LockCheckResult(
                ok=False,
                spec_violations=spec,
                build_config_violations=build_config,
                policy_violations=policy_issues,
                mode="strict",
                bootstrap=False,
                repin=False,
                base_has_policy=True,
                changed_locked_files=all_changes,
            )
        head_blobs = _base_blob_map(target, "HEAD")
        by_kind: dict[str, list[str]] = {"policy": [], "spec": [], "build_config": []}
        descriptions = {
            "policy": "the policy file",
            "spec": "spec_globs",
            "build_config": "build_config_globs",
        }
        for kind, changes in (
            ("policy", policy_changes),
            ("spec", spec_changes),
            ("build_config", build_changes),
        ):
            prefix = f"{kind}_lock_violation"
            desc = descriptions[kind]
            for item in changes:
                path = item["path"]
                change = item["change"]
                if change == "deleted":
                    by_kind[kind].append(f"{prefix}: {path} missing from worktree")
                elif change == "modified":
                    by_kind[kind].append(
                        f"{prefix}: {path} modified in {desc} (bootstrap only allows newly added locked files)"
                    )
                else:
                    if not _path_is_tracked(target, path):
                        by_kind[kind].append(
                            f"{prefix}: {path} is untracked (bootstrap requires tracked committed locked files)"
                        )
                    else:
                        head_hash = head_blobs.get(path)
                        current_hash = _worktree_blob_hash(target, path)
                        if head_hash is None or current_hash is None or current_hash != head_hash:
                            by_kind[kind].append(
                                f"{prefix}: {path} is not committed cleanly in HEAD "
                                "(bootstrap requires a clean committed worktree)"
                            )
        dirty_paths = git_identity(target)["dirty_paths"]
        if dirty_paths:
            sample = ", ".join(dirty_paths[:5])
            by_kind["policy"].append(
                f"policy_lock_violation: dirty_worktree ({sample}) — bootstrap requires a clean committed worktree"
            )
        return LockCheckResult(
            ok=not (by_kind["spec"] or by_kind["build_config"] or by_kind["policy"]),
            spec_violations=by_kind["spec"],
            build_config_violations=by_kind["build_config"],
            policy_violations=by_kind["policy"],
            mode="bootstrap",
            bootstrap=True,
            repin=False,
            base_has_policy=False,
            changed_locked_files=all_changes,
        )

    spec = _strict_violations_from_changes(spec_changes, "spec", "spec_globs")
    build_config = _strict_violations_from_changes(build_changes, "build_config", "build_config_globs")
    policy_issues = _strict_violations_from_changes(policy_changes, "policy", "the policy file")
    return LockCheckResult(
        ok=not (spec or build_config or policy_issues),
        spec_violations=spec,
        build_config_violations=build_config,
        policy_violations=policy_issues,
        mode="strict",
        bootstrap=False,
        repin=False,
        base_has_policy=has_policy,
        changed_locked_files=all_changes,
    )


def build_config_coverage_violations(target: Path, policy: ProofPolicy) -> list[str]:
    """Fail closed when present build/toolchain files escape build_config_globs."""
    violations: list[str] = []
    if policy.checker.name == "lean4":
        candidates = [
            policy.checker.toolchain_file,
            "lean-toolchain",
            "lakefile.lean",
            "lakefile.toml",
            "lake-manifest.json",
        ]
    else:
        candidates = [
            policy.checker.toolchain_file,
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "rust-toolchain",
            ".cargo/config.toml",
            ".cargo/config",
            "build.rs",
        ]
    seen: set[str] = set()
    for rel in candidates:
        if not rel or rel in seen:
            continue
        seen.add(rel)
        if not (target / rel).is_file():
            continue
        if not any(glob_matches(glob, rel) for glob in policy.build_config_globs):
            violations.append(f"build_config_uncovered: {rel} is present but not matched by build_config_globs")
    if policy.checker.name != "kani":
        return violations
    for path in sorted(target.rglob("Cargo.toml")):
        try:
            rel = path.relative_to(target).as_posix()
        except ValueError:
            continue
        if any(part in _PRUNE_DIR_NAMES for part in Path(rel).parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if re.search(r"(?m)^\s*\[.*metadata\.kani\.flags\s*\]", text) or "metadata.kani.flags" in text:
            violations.append(f"kani_metadata_flags_present: {rel}")
    return violations
