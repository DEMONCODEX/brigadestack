#!/usr/bin/env python3
"""Opt-in, shadow-only budgeted diff-targeted mutation testing probe (Phase 3 of #3569).

Implements a standalone first slice of RFC 3.6 item 2 (budgeted diff-targeted
mutation testing) for Python changes using only the Python standard library:

- Parses unified diffs (``git diff --unified=0``) to identify changed lines in
  Python files while enforcing strict repo-relative path containment and
  refusing path traversal or symlink escapes.
- Generates deterministic, syntactically valid single-site mutations strictly
  on changed lines (comparison/operator flips, boundary shifts, boolean and
  constant literal tweaks, unary ``not`` removal), recording why unsafe or
  unparseable sites are skipped.
- Executes one candidate at a time inside an isolated temporary snapshot of the
  repository (never mutating the caller's source tree), cleans up reliably on
  timeout or failure, enforces fixed candidate / wall-clock / runner-time
  budgets, and classifies outcomes as ``killed``, ``survived``, ``unscored``,
  or ``error``. Budget-exhausted candidates are always ``unscored``, never
  ``passed``; malformed or unrunnable candidates are ``error``, never silently
  ``unscored``.

Limitation: prototype/probe only. Not wired into CI, required checks, or any
live verification gate, and no policy budgets are changed.
"""

from __future__ import annotations

import argparse
import ast
from collections.abc import Callable
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tokenize
from typing import Any

PLAN_SCHEMA = "brigade.verify_mutation_plan.v1"
REPORT_SCHEMA = "brigade.verify_mutation_report.v1"

DEFAULT_MAX_CANDIDATES = 20
DEFAULT_MAX_WALL_SECONDS = 60.0
DEFAULT_PER_CANDIDATE_TIMEOUT_SECONDS = 10.0

IGNORED_SNAPSHOT_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".brigade",
        "node_modules",
        "target",
    }
)

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_DIFF_GIT_RE = re.compile(r"^diff --git (.+?) (.+)$")

_COMPARE_MUTATIONS: dict[type[ast.cmpop], tuple[str, str, str]] = {
    ast.Lt: ("boundary_shift", "<", "<="),
    ast.LtE: ("boundary_shift", "<=", "<"),
    ast.Gt: ("boundary_shift", ">", ">="),
    ast.GtE: ("boundary_shift", ">=", ">"),
    ast.Eq: ("comparison_flip", "==", "!="),
    ast.NotEq: ("comparison_flip", "!=", "=="),
    ast.In: ("comparison_flip", "in", "not in"),
    ast.NotIn: ("comparison_flip", "not in", "in"),
    ast.Is: ("comparison_flip", "is", "is not"),
    ast.IsNot: ("comparison_flip", "is not", "is"),
}

_BINOP_MUTATIONS: dict[type[ast.operator], tuple[str, str, str]] = {
    ast.Add: ("arithmetic_flip", "+", "-"),
    ast.Sub: ("arithmetic_flip", "-", "+"),
    ast.Mult: ("arithmetic_flip", "*", "/"),
    ast.Div: ("arithmetic_flip", "/", "*"),
    ast.FloorDiv: ("arithmetic_flip", "//", "*"),
    ast.Mod: ("arithmetic_flip", "%", "*"),
}

_BOOLOP_MUTATIONS: dict[type[ast.boolop], tuple[str, str, str]] = {
    ast.And: ("boolean_op_flip", "and", "or"),
    ast.Or: ("boolean_op_flip", "or", "and"),
}

VALID_OUTCOMES = frozenset({"killed", "survived", "unscored", "error"})


class MutationProbeError(Exception):
    """Base error for mutation probe failures."""


class DiffParseError(MutationProbeError):
    """Raised when a unified diff cannot be parsed safely."""


class PathContainmentError(MutationProbeError):
    """Raised when a path escapes the repository root or uses an unsafe symlink."""


@dataclass(frozen=True)
class DiffFileChange:
    path: str
    changed_lines: tuple[int, ...]
    deleted: bool = False
    binary: bool = False


@dataclass(frozen=True)
class MutationCandidate:
    id: str
    path: str
    line: int
    col: int
    end_line: int
    end_col: int
    kind: str
    original: str
    replacement: str
    description: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "col": self.col,
            "description": self.description,
            "end_col": self.end_col,
            "end_line": self.end_line,
            "id": self.id,
            "kind": self.kind,
            "line": self.line,
            "original": self.original,
            "path": self.path,
            "replacement": self.replacement,
        }


@dataclass(frozen=True)
class SkippedEntry:
    path: str
    line: int | None
    reason: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "detail": self.detail,
            "line": self.line,
            "path": self.path,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class BudgetConfig:
    max_candidates: int | None = DEFAULT_MAX_CANDIDATES
    max_wall_seconds: float | None = DEFAULT_MAX_WALL_SECONDS
    max_runner_seconds: float | None = None
    per_candidate_timeout_seconds: float = DEFAULT_PER_CANDIDATE_TIMEOUT_SECONDS

    def validate(self) -> None:
        if self.max_candidates is not None and self.max_candidates < 0:
            raise ValueError("max_candidates must be >= 0")
        if self.max_wall_seconds is not None and self.max_wall_seconds < 0:
            raise ValueError("max_wall_seconds must be >= 0")
        if self.max_runner_seconds is not None and self.max_runner_seconds < 0:
            raise ValueError("max_runner_seconds must be >= 0")
        if self.per_candidate_timeout_seconds <= 0:
            raise ValueError("per_candidate_timeout_seconds must be > 0")

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_candidates": self.max_candidates,
            "max_runner_seconds": self.max_runner_seconds,
            "max_wall_seconds": self.max_wall_seconds,
            "per_candidate_timeout_seconds": self.per_candidate_timeout_seconds,
        }


def _unquote_git_path(raw: str) -> str:
    text = raw.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        inner = text[1:-1]
        out = bytearray()
        idx = 0
        while idx < len(inner):
            ch = inner[idx]
            if ch == "\\" and idx + 1 < len(inner):
                nxt = inner[idx + 1]
                if (
                    nxt in "01234567"
                    and idx + 3 < len(inner)
                    and all(c in "01234567" for c in inner[idx + 1 : idx + 4])
                ):
                    out.append(int(inner[idx + 1 : idx + 4], 8))
                    idx += 4
                    continue
                escapes = {"n": b"\n", "t": b"\t", "r": b"\r", '"': b'"', "\\": b"\\"}
                if nxt in escapes:
                    out.extend(escapes[nxt])
                    idx += 2
                    continue
            out.extend(ch.encode("utf-8"))
            idx += 1
        return out.decode("utf-8")
    return text


def _strip_diff_prefix(path_token: str, prefix: str) -> str:
    cleaned = _unquote_git_path(path_token)
    if cleaned == "/dev/null":
        return "/dev/null"
    if cleaned.startswith(prefix):
        return cleaned[len(prefix) :]
    return cleaned


def validate_repo_relative_path(rel_path: str) -> str:
    """Validate that ``rel_path`` is a normalized repo-relative POSIX path."""
    if not rel_path:
        raise PathContainmentError("empty path is not allowed")
    if "\x00" in rel_path:
        raise PathContainmentError(f"path contains NUL byte: {rel_path!r}")
    if "\\" in rel_path:
        raise PathContainmentError(f"path contains backslash: {rel_path!r}")
    if rel_path.startswith("/"):
        raise PathContainmentError(f"absolute path is not allowed: {rel_path!r}")
    parts = rel_path.split("/")
    if _DRIVE_PREFIX_RE.match(parts[0]):
        raise PathContainmentError(f"drive-prefixed path is not allowed: {rel_path!r}")
    if any(part in ("", ".", "..") for part in parts):
        raise PathContainmentError(f"non-normalized or escaping path segment: {rel_path!r}")
    return rel_path


def resolve_contained_path(repo_root: Path, rel_path: str) -> Path:
    """Resolve ``rel_path`` under ``repo_root`` while refusing symlinks and escapes."""
    normalized = validate_repo_relative_path(rel_path)
    root_resolved = repo_root.resolve()
    current = repo_root
    for part in normalized.split("/"):
        current = current / part
        if current.is_symlink():
            raise PathContainmentError(f"symlink component refused: {normalized!r} ({part!r})")
    resolved = current.resolve()
    if not resolved.is_relative_to(root_resolved):
        raise PathContainmentError(f"path escapes repository root: {normalized!r}")
    return resolved


def parse_unified_diff(diff_text: str) -> list[DiffFileChange]:
    """Parse ``git diff --unified=0`` (or general unified diff) into per-file changed lines."""
    normalized = diff_text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]

    file_changes: dict[str, set[int]] = {}
    file_deleted: dict[str, bool] = {}
    file_binary: dict[str, bool] = {}

    current_path: str | None = None
    in_hunk = False
    old_expected = 0
    new_expected = 0
    old_seen = 0
    new_seen = 0
    new_lineno = 0

    def finish_hunk() -> None:
        nonlocal in_hunk
        if in_hunk:
            if old_seen != old_expected or new_seen != new_expected:
                raise DiffParseError(
                    f"hunk line count mismatch for {current_path!r}: "
                    f"expected (-{old_expected}, +{new_expected}), saw (-{old_seen}, +{new_seen})"
                )
            in_hunk = False

    def register_path(rel_path: str) -> str:
        validated = validate_repo_relative_path(rel_path)
        file_changes.setdefault(validated, set())
        file_deleted.setdefault(validated, False)
        file_binary.setdefault(validated, False)
        return validated

    for idx, line in enumerate(lines, start=1):
        if line.startswith("diff --git "):
            finish_hunk()
            current_path = None
            match = _DIFF_GIT_RE.match(line)
            if not match:
                raise DiffParseError(f"malformed diff --git header at line {idx}: {line!r}")
            b_part = _strip_diff_prefix(match.group(2), "b/")
            if b_part != "/dev/null":
                current_path = register_path(b_part)
            continue

        if in_hunk:
            if line.startswith("+"):
                if current_path is None:
                    raise DiffParseError(f"hunk line without target file at line {idx}")
                file_changes[current_path].add(new_lineno)
                new_lineno += 1
                new_seen += 1
                if old_seen == old_expected and new_seen == new_expected:
                    in_hunk = False
                continue
            if line.startswith("-"):
                old_seen += 1
                if old_seen == old_expected and new_seen == new_expected:
                    in_hunk = False
                continue
            if line.startswith(" "):
                old_seen += 1
                new_seen += 1
                new_lineno += 1
                if old_seen == old_expected and new_seen == new_expected:
                    in_hunk = False
                continue
            if line.startswith("\\ No newline at end of file"):
                continue
            raise DiffParseError(f"unexpected line inside hunk at line {idx}: {line!r}")

        if line.startswith("--- "):
            continue

        if line.startswith("+++ "):
            raw_target = line[4:].split("\t", 1)[0]
            target = _strip_diff_prefix(raw_target, "b/")
            if target == "/dev/null":
                if current_path is not None:
                    file_deleted[current_path] = True
                current_path = None
            else:
                current_path = register_path(target)
                file_deleted[current_path] = False
            continue

        if line.startswith("Binary files ") or line == "GIT binary patch":
            if current_path is not None:
                file_binary[current_path] = True
            continue

        if line.startswith("@@ "):
            match = _HUNK_HEADER_RE.match(line)
            if not match:
                raise DiffParseError(f"malformed hunk header at line {idx}: {line!r}")
            old_expected = int(match.group(2)) if match.group(2) is not None else 1
            new_lineno = int(match.group(3))
            new_expected = int(match.group(4)) if match.group(4) is not None else 1
            old_seen = 0
            new_seen = 0
            in_hunk = old_expected > 0 or new_expected > 0
            if current_path is None and new_expected > 0:
                raise DiffParseError(f"hunk adding lines without target file at line {idx}")
            continue

    finish_hunk()

    result: list[DiffFileChange] = []
    for path in sorted(file_changes):
        result.append(
            DiffFileChange(
                path=path,
                changed_lines=tuple(sorted(file_changes[path])),
                deleted=file_deleted[path],
                binary=file_binary[path],
            )
        )
    return result


def _stable_candidate_id(
    path: str,
    line: int,
    col: int,
    end_line: int,
    end_col: int,
    kind: str,
    original: str,
    replacement: str,
) -> str:
    payload = json.dumps(
        [path, line, col, end_line, end_col, kind, original, replacement],
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()[:12]
    return f"mut-{digest}"


def _build_line_index(source: str) -> tuple[list[str], list[int]]:
    lines = source.splitlines(keepends=True)
    starts = [0]
    offset = 0
    for line in lines:
        starts.append(offset)
        offset += len(line)
    return lines, starts


def _byte_col_to_char_col(line_text: str, byte_col: int) -> int:
    raw = line_text.encode("utf-8")
    return len(raw[:byte_col].decode("utf-8"))


def _ast_pos_to_char_pos(lines: list[str], lineno: int, byte_col: int) -> tuple[int, int]:
    line_text = lines[lineno - 1]
    return (lineno, _byte_col_to_char_col(line_text, byte_col))


def _char_pos_to_offset(line_starts: list[int], lineno: int, char_col: int) -> int:
    return line_starts[lineno] + char_col


def _collect_docstring_nodes(tree: ast.AST) -> set[int]:
    docstring_ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.body and isinstance(node.body[0], ast.Expr):
                val = node.body[0].value
                if isinstance(val, ast.Constant) and isinstance(val.value, str):
                    docstring_ids.add(id(val))
                    docstring_ids.add(id(node.body[0]))
    return docstring_ids


def _collect_annotation_nodes(tree: ast.AST) -> set[int]:
    ann_ids: set[int] = set()

    def mark_subtree(expr: ast.AST | None) -> None:
        if expr is None:
            return
        for sub in ast.walk(expr):
            ann_ids.add(id(sub))

    for node in ast.walk(tree):
        if isinstance(node, ast.arg):
            mark_subtree(node.annotation)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            mark_subtree(node.returns)
        elif isinstance(node, ast.AnnAssign):
            mark_subtree(node.annotation)
    return ann_ids


def _tokens_between(
    tokens: list[tokenize.TokenInfo],
    start_pos: tuple[int, int],
    end_pos: tuple[int, int],
) -> list[tokenize.TokenInfo]:
    ignored = {
        tokenize.NL,
        tokenize.NEWLINE,
        tokenize.COMMENT,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.ENCODING,
        tokenize.ENDMARKER,
    }
    return [tok for tok in tokens if tok.type not in ignored and tok.start >= start_pos and tok.end <= end_pos]


def _find_operator_span(
    tokens: list[tokenize.TokenInfo],
    start_pos: tuple[int, int],
    end_pos: tuple[int, int],
    expected_text: str,
) -> tuple[tuple[int, int], tuple[int, int]] | None:
    between = _tokens_between(tokens, start_pos, end_pos)
    parts = expected_text.split(" ")
    if len(parts) == 1:
        for tok in between:
            if tok.string == parts[0]:
                return (tok.start, tok.end)
        return None
    for idx in range(len(between) - len(parts) + 1):
        window = between[idx : idx + len(parts)]
        if [tok.string for tok in window] == parts:
            return (window[0].start, window[-1].end)
    return None


def _apply_char_span(
    source: str,
    line_starts: list[int],
    start_pos: tuple[int, int],
    end_pos: tuple[int, int],
    replacement: str,
) -> str:
    start_off = _char_pos_to_offset(line_starts, start_pos[0], start_pos[1])
    end_off = _char_pos_to_offset(line_starts, end_pos[0], end_pos[1])
    return source[:start_off] + replacement + source[end_off:]


def _is_valid_python_syntax(source: str, filename: str) -> bool:
    try:
        ast.parse(source, filename=filename)
    except SyntaxError:
        return False
    return True


def _plan_file_mutations(
    rel_path: str,
    source: str,
    changed_lines: tuple[int, ...],
) -> tuple[list[MutationCandidate], list[SkippedEntry]]:
    skipped: list[SkippedEntry] = []
    changed_set = set(changed_lines)
    if not changed_set:
        return ([], skipped)

    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        skipped.append(
            SkippedEntry(
                path=rel_path,
                line=exc.lineno,
                reason="syntax_error",
                detail=str(exc.msg),
            )
        )
        return ([], skipped)

    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, IndentationError) as exc:
        skipped.append(
            SkippedEntry(
                path=rel_path,
                line=None,
                reason="tokenize_error",
                detail=str(exc),
            )
        )
        return ([], skipped)

    lines, line_starts = _build_line_index(source)
    docstring_ids = _collect_docstring_nodes(tree)
    annotation_ids = _collect_annotation_nodes(tree)

    candidates: list[MutationCandidate] = []
    seen_ids: set[str] = set()
    lines_with_candidates: set[int] = set()
    lines_with_docstring: set[int] = set()
    lines_with_annotation: set[int] = set()
    lines_with_invalid_mutation: set[int] = set()

    def try_add_candidate(
        start_pos: tuple[int, int],
        end_pos: tuple[int, int],
        kind: str,
        original: str,
        replacement: str,
    ) -> None:
        if start_pos[0] not in changed_set or end_pos[0] not in changed_set:
            return
        mutated = _apply_char_span(source, line_starts, start_pos, end_pos, replacement)
        if not _is_valid_python_syntax(mutated, rel_path):
            lines_with_invalid_mutation.add(start_pos[0])
            skipped.append(
                SkippedEntry(
                    path=rel_path,
                    line=start_pos[0],
                    reason="invalid_syntax_after_mutation",
                    detail=f"{kind}: {original!r} -> {replacement!r}",
                )
            )
            return
        cid = _stable_candidate_id(
            rel_path,
            start_pos[0],
            start_pos[1],
            end_pos[0],
            end_pos[1],
            kind,
            original,
            replacement,
        )
        if cid in seen_ids:
            return
        seen_ids.add(cid)
        lines_with_candidates.add(start_pos[0])
        candidates.append(
            MutationCandidate(
                id=cid,
                path=rel_path,
                line=start_pos[0],
                col=start_pos[1],
                end_line=end_pos[0],
                end_col=end_pos[1],
                kind=kind,
                original=original,
                replacement=replacement,
                description=f"{kind}: replace {original!r} with {replacement!r} at {rel_path}:{start_pos[0]}",
            )
        )

    for node in ast.walk(tree):
        node_lineno = getattr(node, "lineno", None)
        if node_lineno is None:
            continue
        if id(node) in docstring_ids:
            end_ln = getattr(node, "end_lineno", node_lineno) or node_lineno
            for ln in range(node_lineno, end_ln + 1):
                if ln in changed_set:
                    lines_with_docstring.add(ln)
            continue
        if id(node) in annotation_ids:
            end_ln = getattr(node, "end_lineno", node_lineno) or node_lineno
            for ln in range(node_lineno, end_ln + 1):
                if ln in changed_set:
                    lines_with_annotation.add(ln)
            continue

        if isinstance(node, ast.Compare):
            prev_expr: ast.expr = node.left
            for op, comp in zip(node.ops, node.comparators, strict=True):
                spec = _COMPARE_MUTATIONS.get(type(op))
                if (
                    spec is not None
                    and prev_expr.end_lineno is not None
                    and prev_expr.end_col_offset is not None
                    and comp.lineno is not None
                    and comp.col_offset is not None
                ):
                    start_bound = _ast_pos_to_char_pos(lines, prev_expr.end_lineno, prev_expr.end_col_offset)
                    end_bound = _ast_pos_to_char_pos(lines, comp.lineno, comp.col_offset)
                    span = _find_operator_span(tokens, start_bound, end_bound, spec[1])
                    if span is not None:
                        orig_start = _char_pos_to_offset(line_starts, span[0][0], span[0][1])
                        orig_end = _char_pos_to_offset(line_starts, span[1][0], span[1][1])
                        try_add_candidate(span[0], span[1], spec[0], source[orig_start:orig_end], spec[2])
                prev_expr = comp

        elif isinstance(node, ast.BinOp):
            spec = _BINOP_MUTATIONS.get(type(node.op))
            if (
                spec is not None
                and node.left.end_lineno is not None
                and node.left.end_col_offset is not None
                and node.right.lineno is not None
                and node.right.col_offset is not None
            ):
                start_bound = _ast_pos_to_char_pos(lines, node.left.end_lineno, node.left.end_col_offset)
                end_bound = _ast_pos_to_char_pos(lines, node.right.lineno, node.right.col_offset)
                span = _find_operator_span(tokens, start_bound, end_bound, spec[1])
                if span is not None:
                    try_add_candidate(span[0], span[1], spec[0], spec[1], spec[2])

        elif isinstance(node, ast.BoolOp):
            spec = _BOOLOP_MUTATIONS.get(type(node.op))
            if spec is not None:
                for left_val, right_val in zip(node.values, node.values[1:], strict=False):
                    if (
                        left_val.end_lineno is not None
                        and left_val.end_col_offset is not None
                        and right_val.lineno is not None
                        and right_val.col_offset is not None
                    ):
                        start_bound = _ast_pos_to_char_pos(lines, left_val.end_lineno, left_val.end_col_offset)
                        end_bound = _ast_pos_to_char_pos(lines, right_val.lineno, right_val.col_offset)
                        span = _find_operator_span(tokens, start_bound, end_bound, spec[1])
                        if span is not None:
                            try_add_candidate(span[0], span[1], spec[0], spec[1], spec[2])

        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            if (
                node.lineno is not None
                and node.col_offset is not None
                and node.operand.lineno is not None
                and node.operand.col_offset is not None
            ):
                start_bound = _ast_pos_to_char_pos(lines, node.lineno, node.col_offset)
                end_bound = _ast_pos_to_char_pos(lines, node.operand.lineno, node.operand.col_offset)
                span = _find_operator_span(tokens, start_bound, end_bound, "not")
                if span is not None and span[0][0] in changed_set:
                    tok_end_line, tok_end_col = span[1]
                    line_text = lines[tok_end_line - 1]
                    if tok_end_col < len(line_text) and line_text[tok_end_col] == " ":
                        end_pos = (tok_end_line, tok_end_col + 1)
                    else:
                        end_pos = (tok_end_line, tok_end_col)
                    orig_start = _char_pos_to_offset(line_starts, span[0][0], span[0][1])
                    orig_end = _char_pos_to_offset(line_starts, end_pos[0], end_pos[1])
                    original_slice = source[orig_start:orig_end]
                    try_add_candidate(span[0], end_pos, "unary_not_removal", original_slice, "")

        elif isinstance(node, ast.Constant):
            if node.end_lineno is None or node.end_col_offset is None:
                continue
            if node.lineno not in changed_set or node.end_lineno not in changed_set:
                continue
            start_pos = _ast_pos_to_char_pos(lines, node.lineno, node.col_offset)
            end_pos = _ast_pos_to_char_pos(lines, node.end_lineno, node.end_col_offset)
            orig_start = _char_pos_to_offset(line_starts, start_pos[0], start_pos[1])
            orig_end = _char_pos_to_offset(line_starts, end_pos[0], end_pos[1])
            original_text = source[orig_start:orig_end]
            if isinstance(node.value, bool):
                replacement = "False" if node.value else "True"
                if original_text in ("True", "False"):
                    try_add_candidate(start_pos, end_pos, "boolean_literal_flip", original_text, replacement)
            elif type(node.value) is int:
                if original_text.isdigit():
                    if node.value == 0:
                        replacement = "1"
                    elif node.value == 1:
                        replacement = "0"
                    else:
                        replacement = str(node.value + 1)
                    try_add_candidate(start_pos, end_pos, "numeric_boundary_shift", original_text, replacement)

    for ln in sorted(changed_set):
        if ln in lines_with_candidates or ln in lines_with_invalid_mutation:
            continue
        if ln < 1 or ln > len(lines):
            skipped.append(
                SkippedEntry(
                    path=rel_path,
                    line=ln,
                    reason="line_out_of_range",
                    detail=f"line {ln} exceeds file length {len(lines)}",
                )
            )
            continue
        stripped = lines[ln - 1].strip()
        if not stripped or stripped.startswith("#"):
            skipped.append(
                SkippedEntry(
                    path=rel_path,
                    line=ln,
                    reason="non_executable_line",
                    detail="blank or comment line",
                )
            )
        elif ln in lines_with_docstring:
            skipped.append(
                SkippedEntry(
                    path=rel_path,
                    line=ln,
                    reason="docstring",
                    detail="docstring literal skipped",
                )
            )
        elif ln in lines_with_annotation:
            skipped.append(
                SkippedEntry(
                    path=rel_path,
                    line=ln,
                    reason="type_annotation",
                    detail="type annotation skipped",
                )
            )
        else:
            skipped.append(
                SkippedEntry(
                    path=rel_path,
                    line=ln,
                    reason="no_supported_mutation_site",
                    detail="no supported mutation operator on changed line",
                )
            )

    candidates.sort(
        key=lambda c: (c.path, c.line, c.col, c.end_line, c.end_col, c.kind, c.original, c.replacement, c.id)
    )
    skipped.sort(key=lambda s: (s.path, -1 if s.line is None else s.line, s.reason, s.detail))
    return (candidates, skipped)


def build_mutation_plan(repo_root: Path, diff_text: str) -> dict[str, Any]:
    """Generate a deterministic candidate manifest from ``diff_text`` against ``repo_root``."""
    normalized_diff = diff_text.replace("\r\n", "\n").replace("\r", "\n")
    diff_sha256 = hashlib.sha256(normalized_diff.encode("utf-8")).hexdigest()
    changes = parse_unified_diff(diff_text)

    all_candidates: list[MutationCandidate] = []
    all_skipped: list[SkippedEntry] = []
    changed_files_summary: list[dict[str, Any]] = []
    file_digests: dict[str, str] = {}

    for change in changes:
        changed_files_summary.append(
            {
                "changed_lines": list(change.changed_lines),
                "path": change.path,
            }
        )
        if change.deleted:
            all_skipped.append(
                SkippedEntry(
                    path=change.path,
                    line=None,
                    reason="deleted_file",
                    detail="file deleted in diff",
                )
            )
            continue
        if change.binary:
            all_skipped.append(
                SkippedEntry(
                    path=change.path,
                    line=None,
                    reason="binary_file",
                    detail="binary file in diff",
                )
            )
            continue
        if not change.path.endswith(".py"):
            all_skipped.append(
                SkippedEntry(
                    path=change.path,
                    line=None,
                    reason="non_python_file",
                    detail="only Python (.py) files are targeted",
                )
            )
            continue

        resolved = resolve_contained_path(repo_root, change.path)
        if not resolved.exists() or not resolved.is_file():
            all_skipped.append(
                SkippedEntry(
                    path=change.path,
                    line=None,
                    reason="missing_file",
                    detail="target Python file not found in repository",
                )
            )
            continue

        try:
            raw_bytes = resolved.read_bytes()
            source = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            all_skipped.append(
                SkippedEntry(
                    path=change.path,
                    line=None,
                    reason="decode_error",
                    detail=str(exc),
                )
            )
            continue
        except OSError as exc:
            all_skipped.append(
                SkippedEntry(
                    path=change.path,
                    line=None,
                    reason="io_error",
                    detail=str(exc),
                )
            )
            continue

        file_digests[change.path] = hashlib.sha256(raw_bytes).hexdigest()
        file_candidates, file_skipped = _plan_file_mutations(change.path, source, change.changed_lines)
        all_candidates.extend(file_candidates)
        all_skipped.extend(file_skipped)

    all_candidates.sort(
        key=lambda c: (c.path, c.line, c.col, c.end_line, c.end_col, c.kind, c.original, c.replacement, c.id)
    )
    all_skipped.sort(key=lambda s: (s.path, -1 if s.line is None else s.line, s.reason, s.detail))

    return {
        "candidate_count": len(all_candidates),
        "candidates": [c.to_dict() for c in all_candidates],
        "changed_files": changed_files_summary,
        "diff_sha256": diff_sha256,
        "file_digests": dict(sorted(file_digests.items())),
        "gate_integrated": False,
        "mode": "shadow",
        "schema": PLAN_SCHEMA,
        "skipped": [s.to_dict() for s in all_skipped],
    }


def _copy_repo_snapshot(repo_root: Path, dest_dir: Path) -> None:
    """Copy ``repo_root`` into ``dest_dir`` without following escaping symlinks."""
    root_resolved = repo_root.resolve()
    dest_dir.mkdir(parents=True, exist_ok=True)
    for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(repo_root)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in IGNORED_SNAPSHOT_DIRS:
                continue
            src_sub = Path(dirpath) / dname
            if src_sub.is_symlink():
                continue
            kept_dirs.append(dname)
            (dest_dir / rel_dir / dname).mkdir(parents=True, exist_ok=True)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            src_file = Path(dirpath) / fname
            if src_file.is_symlink():
                try:
                    target = src_file.resolve()
                except OSError:
                    continue
                if not target.is_relative_to(root_resolved):
                    continue
                if target.is_file():
                    shutil.copy2(target, dest_dir / rel_dir / fname)
                continue
            if src_file.is_file():
                shutil.copy2(src_file, dest_dir / rel_dir / fname)


def _apply_candidate_to_source(source: str, candidate: dict[str, Any]) -> tuple[str | None, str | None]:
    """Validate and apply a candidate dict to ``source``. Returns ``(mutated, error_reason)``."""
    required = ("id", "path", "line", "col", "end_line", "end_col", "original", "replacement")
    for field in required:
        if field not in candidate:
            return (None, f"malformed_candidate: missing field {field!r}")

    line = candidate["line"]
    col = candidate["col"]
    end_line = candidate["end_line"]
    end_col = candidate["end_col"]
    original = candidate["original"]
    replacement = candidate["replacement"]
    path = candidate["path"]

    if (
        not isinstance(line, int)
        or not isinstance(col, int)
        or not isinstance(end_line, int)
        or not isinstance(end_col, int)
        or not isinstance(original, str)
        or not isinstance(replacement, str)
        or not isinstance(path, str)
    ):
        return (None, "malformed_candidate: invalid field types")

    if line < 1 or end_line < line or col < 0 or end_col < 0:
        return (None, "malformed_candidate: invalid line/column span")

    lines, line_starts = _build_line_index(source)
    if end_line > len(lines):
        return (None, f"malformed_candidate: end_line {end_line} out of range (file has {len(lines)} lines)")
    if col > len(lines[line - 1]) or end_col > len(lines[end_line - 1]):
        return (None, "malformed_candidate: column out of range")

    start_off = _char_pos_to_offset(line_starts, line, col)
    end_off = _char_pos_to_offset(line_starts, end_line, end_col)
    if end_off < start_off:
        return (None, "malformed_candidate: negative span")

    actual = source[start_off:end_off]
    if actual != original:
        return (None, f"malformed_candidate: expected {original!r} at span, found {actual!r}")

    mutated = source[:start_off] + replacement + source[end_off:]
    if not _is_valid_python_syntax(mutated, path):
        return (None, "malformed_candidate: mutated source has invalid syntax")
    return (mutated, None)


def _terminate_process_tree(proc: subprocess.Popen[str]) -> None:
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
    else:
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5.0,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        pass


def _build_subprocess_env(cwd: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    prepend: list[str] = []
    src_dir = cwd / "src"
    if src_dir.is_dir():
        prepend.append(str(src_dir))
    prepend.append(str(cwd))
    existing = env.get("PYTHONPATH", "")
    if existing:
        prepend.append(existing)
    env["PYTHONPATH"] = os.pathsep.join(prepend)
    return env


def _run_test_subprocess(
    test_argv: list[str],
    cwd: Path,
    timeout_seconds: float,
    clock: Callable[[], float],
) -> tuple[int | None, float, bool, str | None]:
    """Run ``test_argv`` in ``cwd``. Returns ``(exit_code, duration_s, timed_out, spawn_error)``."""
    env = _build_subprocess_env(cwd)
    started = clock()
    popen_kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "env": env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    else:
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

    try:
        proc = subprocess.Popen(test_argv, **popen_kwargs)
    except OSError as exc:
        return (None, max(0.0, clock() - started), False, f"runner_spawn_error: {exc}")

    try:
        proc.communicate(timeout=timeout_seconds)
        elapsed = max(0.0, clock() - started)
        return (proc.returncode, elapsed, False, None)
    except subprocess.TimeoutExpired:
        _terminate_process_tree(proc)
        elapsed = max(0.0, clock() - started)
        return (None, elapsed, True, None)


def _classify_exit_code(exit_code: int, pytest_mode: bool, *, baseline_passed: bool = False) -> tuple[str, str]:
    if exit_code == 0:
        return ("survived", "tests_passed_under_mutation")
    if pytest_mode:
        # Before a passing baseline, exit codes 2-5 indicate collection, internal, usage,
        # or empty-selection runner errors. Once the unmutated baseline has already passed,
        # exit 3 (internal error) and exit 5 (no tests collected) remain runner errors,
        # while import/collection failures (exit 2 on file selectors or exit 4 when a
        # nodeid fails to collect) mean the mutant broke the test suite (killed).
        error_codes = (3, 5) if baseline_passed else (2, 3, 4, 5)
        if exit_code in error_codes:
            return ("error", f"pytest_runner_error_exit_{exit_code}")
    return ("killed", f"tests_failed_exit_{exit_code}")


def run_mutation_probe(
    repo_root: Path,
    manifest: dict[str, Any],
    test_argv: list[str],
    *,
    budget: BudgetConfig | None = None,
    pytest_mode: bool = False,
    verify_baseline: bool = True,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Execute mutation candidates in an isolated snapshot under ``budget``."""
    if not test_argv:
        raise ValueError("test_argv must not be empty")
    cfg = budget or BudgetConfig()
    cfg.validate()

    raw_candidates = manifest.get("candidates")
    if not isinstance(raw_candidates, list):
        raise ValueError("manifest['candidates'] must be a list")
    raw_digests = manifest.get("file_digests")
    expected_digests: dict[str, str] = {}
    if isinstance(raw_digests, dict):
        expected_digests = {str(k): str(v) for k, v in raw_digests.items()}

    # Pre-validate path containment for every candidate against repo_root before copying.
    for cand in raw_candidates:
        if isinstance(cand, dict) and isinstance(cand.get("path"), str):
            resolve_contained_path(repo_root, cand["path"])

    run_started = clock()
    candidates_attempted = 0
    runner_seconds_used = 0.0
    budget_exhausted = False
    exhaustion_reason: str | None = None
    baseline_info: dict[str, Any] = {
        "checked": False,
        "duration_seconds": 0.0,
        "exit_code": None,
        "passed": None,
        "reason": "not_checked",
    }
    results: list[dict[str, Any]] = []

    def make_result(
        cand: dict[str, Any],
        outcome: str,
        reason: str,
        exit_code: int | None,
        duration_seconds: float,
    ) -> dict[str, Any]:
        assert outcome in VALID_OUTCOMES
        return {
            "description": str(cand.get("description", "")),
            "duration_seconds": round(duration_seconds, 6),
            "exit_code": exit_code,
            "id": str(cand.get("id", "")),
            "kind": str(cand.get("kind", "")),
            "line": cand.get("line") if isinstance(cand.get("line"), int) else -1,
            "original": str(cand.get("original", "")),
            "outcome": outcome,
            "path": str(cand.get("path", "")),
            "reason": reason,
            "replacement": str(cand.get("replacement", "")),
        }

    def check_pre_budget() -> str | None:
        if cfg.max_candidates is not None and candidates_attempted >= cfg.max_candidates:
            return "budget_exhausted_max_candidates"
        if cfg.max_wall_seconds is not None and (clock() - run_started) >= cfg.max_wall_seconds:
            return "budget_exhausted_wall_clock"
        if cfg.max_runner_seconds is not None and runner_seconds_used >= cfg.max_runner_seconds:
            return "budget_exhausted_runner_time"
        return None

    initial_exhaustion = check_pre_budget()
    if not raw_candidates or initial_exhaustion is not None:
        if initial_exhaustion is not None:
            budget_exhausted = True
            exhaustion_reason = initial_exhaustion
            for cand in raw_candidates:
                if not isinstance(cand, dict):
                    results.append(
                        make_result(
                            {},
                            "error",
                            "malformed_candidate: entry is not a JSON object",
                            None,
                            0.0,
                        )
                    )
                else:
                    results.append(make_result(cand, "unscored", initial_exhaustion, None, 0.0))
    else:
        with tempfile.TemporaryDirectory(prefix="brigade-mutation-probe-") as tmp_dir:
            snapshot_dir = Path(tmp_dir) / "snapshot"
            _copy_repo_snapshot(repo_root, snapshot_dir)
            original_cache: dict[str, bytes] = {}

            baseline_abort_outcome: str | None = None
            baseline_abort_reason: str | None = None
            if verify_baseline:
                base_timeout = cfg.per_candidate_timeout_seconds
                base_budget_reason: str | None = None
                if cfg.max_wall_seconds is not None:
                    rem_wall = cfg.max_wall_seconds - (clock() - run_started)
                    if rem_wall <= 0:
                        budget_exhausted = True
                        exhaustion_reason = "budget_exhausted_wall_clock"
                        baseline_abort_outcome = "unscored"
                        baseline_abort_reason = exhaustion_reason
                    elif rem_wall < base_timeout:
                        base_timeout = rem_wall
                        base_budget_reason = "budget_exhausted_wall_clock"
                if baseline_abort_outcome is None and cfg.max_runner_seconds is not None:
                    rem_runner = cfg.max_runner_seconds - runner_seconds_used
                    if rem_runner <= 0:
                        budget_exhausted = True
                        exhaustion_reason = "budget_exhausted_runner_time"
                        baseline_abort_outcome = "unscored"
                        baseline_abort_reason = exhaustion_reason
                    elif rem_runner < base_timeout:
                        base_timeout = rem_runner
                        base_budget_reason = "budget_exhausted_runner_time"

                if baseline_abort_outcome is None:
                    b_exit, b_dur, b_timed_out, b_spawn_err = _run_test_subprocess(
                        test_argv,
                        snapshot_dir,
                        base_timeout,
                        clock,
                    )
                    runner_seconds_used += b_dur
                    if b_spawn_err is not None:
                        baseline_info = {
                            "checked": True,
                            "duration_seconds": round(b_dur, 6),
                            "exit_code": None,
                            "passed": False,
                            "reason": b_spawn_err,
                        }
                        baseline_abort_outcome = "error"
                        baseline_abort_reason = b_spawn_err
                    elif b_timed_out:
                        if base_budget_reason is not None:
                            budget_exhausted = True
                            exhaustion_reason = base_budget_reason
                            baseline_info = {
                                "checked": True,
                                "duration_seconds": round(b_dur, 6),
                                "exit_code": None,
                                "passed": False,
                                "reason": base_budget_reason,
                            }
                            baseline_abort_outcome = "unscored"
                            baseline_abort_reason = base_budget_reason
                        else:
                            baseline_info = {
                                "checked": True,
                                "duration_seconds": round(b_dur, 6),
                                "exit_code": None,
                                "passed": False,
                                "reason": "baseline_timeout",
                            }
                            baseline_abort_outcome = "error"
                            baseline_abort_reason = "baseline_timeout"
                    elif b_exit == 0:
                        baseline_info = {
                            "checked": True,
                            "duration_seconds": round(b_dur, 6),
                            "exit_code": 0,
                            "passed": True,
                            "reason": "baseline_passed",
                        }
                    else:
                        if pytest_mode and b_exit in (2, 3, 4, 5):
                            fail_reason = f"pytest_runner_error_exit_{b_exit}"
                        else:
                            fail_reason = f"baseline_tests_failed_exit_{b_exit}"
                        baseline_info = {
                            "checked": True,
                            "duration_seconds": round(b_dur, 6),
                            "exit_code": b_exit,
                            "passed": False,
                            "reason": fail_reason,
                        }
                        baseline_abort_outcome = "error"
                        baseline_abort_reason = fail_reason

            for cand in raw_candidates:
                if not isinstance(cand, dict):
                    results.append(
                        make_result(
                            {},
                            "error",
                            "malformed_candidate: entry is not a JSON object",
                            None,
                            0.0,
                        )
                    )
                    continue

                if baseline_abort_outcome is not None:
                    results.append(
                        make_result(
                            cand,
                            baseline_abort_outcome,
                            baseline_abort_reason or "baseline_failed",
                            baseline_info["exit_code"],
                            0.0,
                        )
                    )
                    continue

                if budget_exhausted:
                    results.append(
                        make_result(
                            cand,
                            "unscored",
                            exhaustion_reason or "budget_exhausted",
                            None,
                            0.0,
                        )
                    )
                    continue

                pre_reason = check_pre_budget()
                if pre_reason is not None:
                    budget_exhausted = True
                    exhaustion_reason = pre_reason
                    results.append(make_result(cand, "unscored", pre_reason, None, 0.0))
                    continue

                cand_path = cand.get("path")
                if not isinstance(cand_path, str):
                    results.append(make_result(cand, "error", "malformed_candidate: missing path", None, 0.0))
                    continue

                target_file = resolve_contained_path(snapshot_dir, cand_path)
                if not target_file.exists() or not target_file.is_file():
                    results.append(make_result(cand, "error", "malformed_candidate: target file missing", None, 0.0))
                    continue

                if cand_path not in original_cache:
                    original_cache[cand_path] = target_file.read_bytes()

                expected_digest = expected_digests.get(cand_path)
                if expected_digest is not None:
                    actual_digest = hashlib.sha256(original_cache[cand_path]).hexdigest()
                    if actual_digest != expected_digest:
                        results.append(
                            make_result(
                                cand,
                                "error",
                                "stale_manifest: source file changed since plan",
                                None,
                                0.0,
                            )
                        )
                        continue

                try:
                    original_source = original_cache[cand_path].decode("utf-8")
                except UnicodeDecodeError as exc:
                    results.append(make_result(cand, "error", f"decode_error: {exc}", None, 0.0))
                    continue

                mutated_source, apply_error = _apply_candidate_to_source(original_source, cand)
                if apply_error is not None or mutated_source is None:
                    results.append(make_result(cand, "error", apply_error or "apply_failed", None, 0.0))
                    continue

                effective_timeout = cfg.per_candidate_timeout_seconds
                timeout_due_to_budget: str | None = None
                if cfg.max_wall_seconds is not None:
                    remaining_wall = cfg.max_wall_seconds - (clock() - run_started)
                    if remaining_wall <= 0:
                        budget_exhausted = True
                        exhaustion_reason = "budget_exhausted_wall_clock"
                        results.append(make_result(cand, "unscored", exhaustion_reason, None, 0.0))
                        continue
                    if remaining_wall < effective_timeout:
                        effective_timeout = remaining_wall
                        timeout_due_to_budget = "budget_exhausted_wall_clock"
                if cfg.max_runner_seconds is not None:
                    remaining_runner = cfg.max_runner_seconds - runner_seconds_used
                    if remaining_runner <= 0:
                        budget_exhausted = True
                        exhaustion_reason = "budget_exhausted_runner_time"
                        results.append(make_result(cand, "unscored", exhaustion_reason, None, 0.0))
                        continue
                    if remaining_runner < effective_timeout:
                        effective_timeout = remaining_runner
                        timeout_due_to_budget = "budget_exhausted_runner_time"

                candidates_attempted += 1
                try:
                    target_file.write_bytes(mutated_source.encode("utf-8"))
                    exit_code, duration_s, timed_out, spawn_error = _run_test_subprocess(
                        test_argv,
                        snapshot_dir,
                        effective_timeout,
                        clock,
                    )
                finally:
                    target_file.write_bytes(original_cache[cand_path])

                runner_seconds_used += duration_s

                if spawn_error is not None:
                    results.append(make_result(cand, "error", spawn_error, None, duration_s))
                elif timed_out:
                    if timeout_due_to_budget is not None:
                        budget_exhausted = True
                        exhaustion_reason = timeout_due_to_budget
                        results.append(make_result(cand, "unscored", timeout_due_to_budget, None, duration_s))
                    else:
                        results.append(make_result(cand, "error", "candidate_timeout", None, duration_s))
                elif exit_code is None:
                    results.append(make_result(cand, "error", "missing_exit_code", None, duration_s))
                else:
                    outcome, reason = _classify_exit_code(
                        exit_code,
                        pytest_mode,
                        baseline_passed=bool(baseline_info["passed"]),
                    )
                    results.append(make_result(cand, outcome, reason, exit_code, duration_s))

    wall_seconds_used = max(0.0, clock() - run_started)
    counts = {
        "error": sum(1 for r in results if r["outcome"] == "error"),
        "killed": sum(1 for r in results if r["outcome"] == "killed"),
        "survived": sum(1 for r in results if r["outcome"] == "survived"),
        "total": len(results),
        "unscored": sum(1 for r in results if r["outcome"] == "unscored"),
    }
    scored_total = counts["killed"] + counts["survived"]
    mutation_score_bps = round((counts["killed"] * 10000) / scored_total) if scored_total > 0 else None

    if counts["total"] == 0:
        status = "no_candidates"
    elif counts["unscored"] > 0:
        status = "unscored_budget_exhausted"
    elif counts["error"] > 0:
        status = "error"
    elif counts["survived"] > 0:
        status = "survived_mutants"
    else:
        status = "all_killed"

    return {
        "baseline": baseline_info,
        "budget": cfg.to_dict(),
        "budget_exhausted": budget_exhausted or counts["unscored"] > 0,
        "budget_used": {
            "candidates_attempted": candidates_attempted,
            "runner_seconds": round(runner_seconds_used, 6),
            "wall_seconds": round(wall_seconds_used, 6),
        },
        "counts": counts,
        "gate_integrated": False,
        "mode": "shadow",
        "mutation_score_bps": mutation_score_bps,
        "results": results,
        "schema": REPORT_SCHEMA,
        "skipped": list(manifest.get("skipped", [])),
        "status": status,
        "test_command": list(test_argv),
    }


def _read_git_diff(repo_root: Path, base_ref: str | None) -> str:
    cmd = ["git", "diff", "--unified=0"]
    if base_ref:
        cmd.append(base_ref)
    completed = subprocess.run(
        cmd,
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise DiffParseError(f"git diff failed (exit {completed.returncode}): {completed.stderr.strip()}")
    return completed.stdout


def _load_diff_from_args(args: argparse.Namespace, repo_root: Path) -> str:
    if args.diff_file:
        return Path(args.diff_file).read_text(encoding="utf-8")
    if args.diff_stdin:
        return sys.stdin.read()
    return _read_git_diff(repo_root, args.base_ref)


def _write_json_output(payload: dict[str, Any], output_path: str | None) -> None:
    rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if output_path:
        Path(output_path).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


def _is_pytest_command(test_argv: list[str]) -> bool:
    if not test_argv:
        return False
    exe_name = Path(test_argv[0]).name.lower()
    if exe_name in ("pytest", "pytest.exe", "py.test", "py.test.exe"):
        return True
    for idx, token in enumerate(test_argv[:-1]):
        if token == "-m" and test_argv[idx + 1] == "pytest":
            return True
    return False


def _resolve_test_argv(args: argparse.Namespace) -> tuple[list[str], bool]:
    sources = sum(bool(x) for x in (args.test_argv_json, args.test_cmd, args.nodeid))
    if sources != 1:
        raise ValueError("specify exactly one of --test-argv-json, --test-cmd, or --nodeid")
    if args.test_argv_json:
        parsed = json.loads(args.test_argv_json)
        if not isinstance(parsed, list) or not parsed or not all(isinstance(x, str) for x in parsed):
            raise ValueError("--test-argv-json must be a non-empty JSON list of strings")
        return (parsed, _is_pytest_command(parsed))
    if args.test_cmd:
        parsed_cmd = shlex.split(args.test_cmd)
        if not parsed_cmd:
            raise ValueError("--test-cmd must not be empty")
        return (parsed_cmd, _is_pytest_command(parsed_cmd))
    return ([sys.executable, "-m", "pytest", "-q", *args.nodeid], True)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verify_mutation_probe.py",
        description="Opt-in, shadow-only budgeted diff-targeted Python mutation probe (Phase 3 of #3569).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    plan_cmd = sub.add_parser("plan", help="Parse a unified diff and emit a deterministic candidate manifest JSON.")
    plan_cmd.add_argument("--repo-root", default=".", help="Path to the repository root (read-only).")
    diff_group = plan_cmd.add_mutually_exclusive_group()
    diff_group.add_argument("--diff-file", help="Path to a unified diff file (git diff --unified=0).")
    diff_group.add_argument("--diff-stdin", action="store_true", help="Read unified diff from stdin.")
    diff_group.add_argument("--base-ref", help="Git ref to diff against (default: working tree diff).")
    plan_cmd.add_argument("--output", help="Write JSON manifest to PATH instead of stdout.")

    run_cmd = sub.add_parser("run", help="Execute mutation candidates in an isolated snapshot under a fixed budget.")
    run_cmd.add_argument("--repo-root", default=".", help="Path to the repository root (read-only).")
    input_group = run_cmd.add_mutually_exclusive_group()
    input_group.add_argument("--manifest", help="Path to a candidate manifest JSON emitted by 'plan'.")
    input_group.add_argument("--diff-file", help="Path to a unified diff file (git diff --unified=0).")
    input_group.add_argument("--diff-stdin", action="store_true", help="Read unified diff from stdin.")
    input_group.add_argument("--base-ref", help="Git ref to diff against (default: working tree diff).")
    run_cmd.add_argument("--test-argv-json", help="Test command as a JSON array of argv strings.")
    run_cmd.add_argument("--test-cmd", help="Test command string parsed with shlex.split.")
    run_cmd.add_argument(
        "--nodeid",
        action="append",
        default=[],
        help="Pytest nodeid to run (repeatable); invokes 'python -m pytest -q <nodeids>'.",
    )
    run_cmd.add_argument(
        "--max-candidates",
        type=int,
        default=DEFAULT_MAX_CANDIDATES,
        help=f"Maximum mutation candidates to execute (default: {DEFAULT_MAX_CANDIDATES}).",
    )
    run_cmd.add_argument(
        "--max-wall-seconds",
        type=float,
        default=DEFAULT_MAX_WALL_SECONDS,
        help=f"Maximum total wall-clock seconds for the run (default: {DEFAULT_MAX_WALL_SECONDS}).",
    )
    run_cmd.add_argument(
        "--max-runner-seconds",
        type=float,
        default=None,
        help="Optional maximum cumulative subprocess execution seconds.",
    )
    run_cmd.add_argument(
        "--per-candidate-timeout-s",
        type=float,
        default=DEFAULT_PER_CANDIDATE_TIMEOUT_SECONDS,
        help=f"Per-candidate subprocess timeout in seconds (default: {DEFAULT_PER_CANDIDATE_TIMEOUT_SECONDS}).",
    )
    run_cmd.add_argument(
        "--skip-baseline-check",
        action="store_true",
        help="Skip verifying that the unmutated snapshot passes tests before mutating.",
    )
    run_cmd.add_argument("--output", help="Write JSON report to PATH instead of stdout.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root).resolve()

    try:
        if args.command == "plan":
            diff_text = _load_diff_from_args(args, repo_root)
            manifest = build_mutation_plan(repo_root, diff_text)
            _write_json_output(manifest, args.output)
            return 0

        if args.command == "run":
            test_argv, pytest_mode = _resolve_test_argv(args)
            if args.manifest:
                manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
            else:
                diff_text = _load_diff_from_args(args, repo_root)
                manifest = build_mutation_plan(repo_root, diff_text)
            budget = BudgetConfig(
                max_candidates=args.max_candidates,
                max_wall_seconds=args.max_wall_seconds,
                max_runner_seconds=args.max_runner_seconds,
                per_candidate_timeout_seconds=args.per_candidate_timeout_s,
            )
            report = run_mutation_probe(
                repo_root,
                manifest,
                test_argv,
                budget=budget,
                pytest_mode=pytest_mode,
                verify_baseline=not args.skip_baseline_check,
            )
            _write_json_output(report, args.output)
            return 0
    except (MutationProbeError, ValueError, OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
