"""Markdown trust summaries and CI workflow installation for the proof gate.

``render_gate_markdown`` turns the gate report dict into a human-readable
summary: the trust boundary and its note lead, checker pins/solver and the
policy base follow, then a per-target table and the failures. Evidence entries
(bounds, stubs, assumptions, axioms) are rendered as readable text instead of
Python ``dict``/``list`` reprs. ``write_gate_summary`` publishes the markdown
atomically so a failing gate can still write ``$GITHUB_STEP_SUMMARY``.

``install_gate_workflow`` copies the bundled ``templates/proof/proof-gate.yml``
GitHub Actions workflow into a target repository, refusing to overwrite an
existing workflow unless forced and never writing outside the target.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .. import localio, templates

GATE_WORKFLOW_REL = Path(".github") / "workflows" / "proof-gate.yml"
PROOF_TEMPLATE_REL = Path("proof") / "proof-gate.yml"

# Preferred display order for evidence mappings; unknown keys follow sorted.
_MAPPING_KEY_ORDER = (
    "kind",
    "source",
    "value",
    "auto_unwind",
    "original",
    "replacement",
    "expression",
    "location",
    "allowed",
)


# ---------------------------------------------------------------------------
# Markdown rendering
# ---------------------------------------------------------------------------


def _format_scalar(value: Any) -> str:
    """Render one report value without falling back to Python repr."""
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value or "-"
    if isinstance(value, Mapping):
        return _format_mapping(value)
    if isinstance(value, (list, tuple)):
        rendered = ", ".join(_format_scalar(item) for item in value)
        return rendered or "-"
    return str(value)


def _format_mapping(item: Mapping[str, Any]) -> str:
    keys = [key for key in _MAPPING_KEY_ORDER if key in item]
    keys.extend(sorted(str(key) for key in item if key not in _MAPPING_KEY_ORDER))
    return ", ".join(f"{key}={_format_scalar(item[key])}" for key in keys)


def _format_evidence_entry(kind: str, entry: Any) -> str:
    if isinstance(entry, str):
        return entry
    if not isinstance(entry, Mapping):
        return _format_scalar(entry)
    location = entry.get("location")
    suffix = f" at {location}" if isinstance(location, str) and location else ""
    if entry.get("allowed") is False:
        suffix += " (not allowed)"
    if kind == "bounds":
        head = "auto unwind" if entry.get("auto_unwind") else f"unwind {_format_scalar(entry.get('value'))}"
        source = entry.get("source")
        return f"{head} [{_format_scalar(source)}]{suffix}" if source else head + suffix
    if kind == "stubs":
        label = _format_scalar(entry.get("kind")) if entry.get("kind") else "stub"
        return f"{label}({_format_scalar(entry.get('original'))} -> {_format_scalar(entry.get('replacement'))}){suffix}"
    if kind == "assumptions":
        label = _format_scalar(entry.get("kind")) if entry.get("kind") else "assume"
        return f"{label}({_format_scalar(entry.get('expression'))}){suffix}"
    if kind == "audit_allowances":
        rule = _format_scalar(entry.get("rule"))
        loc = entry.get("location") or entry.get("path")
        base_text = f"{rule} at {loc}" if loc else rule
        reason = entry.get("reason")
        return f"{base_text} ({reason})" if isinstance(reason, str) and reason else base_text
    return _format_mapping(entry)


def _format_evidence(label: str, entries: Any, kind: str) -> str:
    if entries is None:
        items: Sequence[Any] = ()
    elif isinstance(entries, (list, tuple)):
        items = entries
    else:
        items = (entries,)
    if not items:
        return f"{label}: none"
    return f"{label}: " + "; ".join(_format_evidence_entry(kind, item) for item in items)


def _target_evidence(item: Mapping[str, Any]) -> str:
    parts = [
        _format_evidence("bounds", item.get("observed_bounds"), "bounds"),
        _format_evidence("stubs", item.get("observed_stubs"), "stubs"),
        _format_evidence("assumptions", item.get("observed_assumptions"), "assumptions"),
        _format_evidence("axioms", item.get("observed_axioms"), "axioms"),
    ]
    applied = item.get("applied_audit_allowances")
    if isinstance(applied, (list, tuple)) and applied:
        parts.append(_format_evidence("audit_allowances", applied, "audit_allowances"))
    return "<br>".join(parts)


def _cell(value: Any) -> str:
    """Escape one value for a markdown table cell."""
    text = _format_scalar(value)
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", "<br>")


def _yes_no(value: Any) -> str:
    if value is None:
        return "-"
    return "yes" if bool(value) else "no"


def _fresh_cell(item: Mapping[str, Any]) -> str:
    fresh = item.get("fresh")
    if fresh is None:
        return "-"
    if fresh:
        return "yes"
    stale = item.get("stale_fields")
    if isinstance(stale, (list, tuple)) and stale:
        return f"no ({_format_scalar(list(stale))})"
    return "no"


def _solver_name(solver: Any) -> str:
    if isinstance(solver, Mapping):
        name = solver.get("name")
        return _format_scalar(name) if name else _format_mapping(solver)
    return _format_scalar(solver)


def _target_evidence_lean4(item: Mapping[str, Any]) -> str:
    parts = [
        _format_evidence("axioms", item.get("observed_axioms"), "axioms"),
        _format_evidence("assumptions", item.get("observed_assumptions"), "assumptions"),
    ]
    applied = item.get("applied_audit_allowances")
    if isinstance(applied, (list, tuple)) and applied:
        parts.append(_format_evidence("audit_allowances", applied, "audit_allowances"))
    return "<br>".join(parts)


def _kernel_recheck_cell(item: Mapping[str, Any]) -> str:
    kr = item.get("kernel_recheck")
    if isinstance(kr, Mapping):
        status = kr.get("status")
        if status:
            return _format_scalar(status)
    return "-"


def _checker_line(checker: Mapping[str, Any]) -> str:
    name = _format_scalar(checker.get("name") or "kani")
    parts = [f"`{name}`"]
    pinned = checker.get("pinned_version")
    rust = checker.get("rust_toolchain_version")
    solver = checker.get("solver")
    kernel_recheck = checker.get("kernel_recheck")
    if pinned:
        parts.append(f"pinned `{_format_scalar(pinned)}`")
    if rust:
        parts.append(f"Rust `{_format_scalar(rust)}`")
    if solver and name != "lean4":
        parts.append(f"solver `{_solver_name(solver)}`")
    if isinstance(kernel_recheck, Mapping):
        tool = _format_scalar(kernel_recheck.get("tool") or "lean4checker")
        req = "required" if kernel_recheck.get("required_for_gate") else "optional"
        parts.append(f"kernel_recheck `{tool}` ({req})")
    return " · ".join(parts)


def _policy_base_line(policy_base: Any) -> str:
    if isinstance(policy_base, str) and policy_base:
        return f"`{policy_base}`"
    return "_not recorded_"


def _repro_for_failure(failure: str, target_ids: Sequence[str]) -> str | None:
    for target_id in target_ids:
        if target_id and target_id in failure:
            return f"brigade proof check {target_id} --target ."
    return None


def _lock_mode_lines(report: Mapping[str, Any]) -> list[str]:
    lines: list[str] = []
    if report.get("bootstrap"):
        lines.extend(
            [
                "**Lock Mode:** `bootstrap` (base ref lacks `.brigade/proof-policy.json`; "
                "all locked files newly added and verified)",
                "",
            ]
        )
    elif report.get("repin"):
        lines.extend(
            [
                "**Lock Mode:** `repin` (intentional re-pin; human review required for changed locked files)",
                "",
            ]
        )
    return lines


def _audit_allowance_lines(report: Mapping[str, Any]) -> list[str]:
    allowances = report.get("configured_audit_allowances")
    if not isinstance(allowances, (list, tuple)) or not allowances:
        return []
    rendered: list[str] = []
    for entry in allowances:
        if not isinstance(entry, Mapping):
            continue
        rule = _format_scalar(entry.get("rule"))
        paths = _format_scalar(entry.get("paths"))
        reason = entry.get("reason")
        text = f"`{rule}` on `{paths}`"
        if isinstance(reason, str) and reason:
            text += f" ({reason})"
        rendered.append(text)
    if not rendered:
        return []
    return [f"**Audit Allowances:** {'; '.join(rendered)}", ""]


def _changed_locked_lines(report: Mapping[str, Any]) -> list[str]:
    changed = report.get("changed_locked_files")
    if not isinstance(changed, (list, tuple)) or not changed:
        return []
    lines = ["", "### Changed Locked Files", ""]
    for item in changed:
        if not isinstance(item, Mapping):
            continue
        change = _format_scalar(item.get("change"))
        kind = _format_scalar(item.get("kind"))
        path = _format_scalar(item.get("path"))
        lines.append(f"- `{change}` (`{kind}`): `{path}`")
    return lines


def _failure_lines(report: Mapping[str, Any]) -> list[str]:
    raw_failures = report.get("failures") or []
    if not isinstance(raw_failures, (list, tuple)) or not raw_failures:
        return []
    target_ids = [
        str(item.get("target_id"))
        for item in report.get("targets") or []
        if isinstance(item, Mapping) and item.get("target_id")
    ]
    lines = ["", "### Failures", ""]
    for failure in raw_failures:
        text = _format_scalar(failure)
        repro = _repro_for_failure(text, target_ids)
        lines.append(f"- {text} (repro: `{repro}`)" if repro else f"- {text}")
    lines.extend(["", "Reproduce the full gate: `brigade proof gate --target . --verify-fresh --format markdown`"])
    return lines


def render_gate_markdown(report: Mapping[str, Any]) -> str:
    """Render a proof gate report as a polished markdown trust summary.

    Accepts both the current gate report and the extended report that adds
    ``trust_boundary_note``, ``checker``, per-target ``cache_mode`` and the
    observed axioms; missing fields degrade to ``-`` instead of raising so a
    failure report always renders.
    """
    checker = report.get("checker")
    checker_map: Mapping[str, Any] = checker if isinstance(checker, Mapping) else {}
    is_lean4 = checker_map.get("name") == "lean4"
    if is_lean4:
        header = "| Target | Status | Fresh | Cache Mode | Result | Kernel Recheck | Axioms / Assumptions |"
        sep = "| --- | --- | --- | --- | --- | --- | --- |"
        empty_row = "| _none_ | - | - | - | - | - | - |"
    else:
        header = (
            "| Target | Status | Fresh | Cache Mode | Harness Result | Unwinding | Reachability | "
            "Bounds / Stubs / Assumptions / Axioms |"
        )
        sep = "| --- | --- | --- | --- | --- | --- | --- | --- |"
        empty_row = "| _none_ | - | - | - | - | - | - | - |"
    lines = [
        "## Proof Gate",
        "",
        f"**Gate Status:** {_format_scalar(report.get('status'))}",
        "",
        f"**Trust Boundary:** `{_format_scalar(report.get('trust_boundary') or 'unknown')}`",
        "",
        f"**Trust Boundary Note:** {_format_scalar(report.get('trust_boundary_note') or 'not recorded')}",
        "",
        f"**Checker:** {_checker_line(checker_map)}",
        "",
        f"**Policy Base:** {_policy_base_line(report.get('policy_base'))}",
        "",
        *_lock_mode_lines(report),
        *_audit_allowance_lines(report),
        header,
        sep,
    ]
    targets = report.get("targets") or []
    rendered_targets = 0
    for item in targets:
        if not isinstance(item, Mapping):
            continue
        rendered_targets += 1
        if is_lean4:
            cells: tuple[Any, ...] = (
                item.get("target_id") or "unknown",
                item.get("status") or "MISSING",
                _fresh_cell(item),
                item.get("cache_mode"),
                item.get("harness_result"),
                _kernel_recheck_cell(item),
                _target_evidence_lean4(item),
            )
        else:
            cells = (
                item.get("target_id") or "unknown",
                item.get("status") or "MISSING",
                _fresh_cell(item),
                item.get("cache_mode"),
                item.get("harness_result"),
                _yes_no(item.get("unwinding_assertions_enabled")),
                _yes_no(item.get("assertion_reach_checks_enabled")),
                _target_evidence(item),
            )
        lines.append("| " + " | ".join(_cell(value) for value in cells) + " |")
    if not rendered_targets:
        lines.append(empty_row)
    lines.extend(_changed_locked_lines(report))
    lines.extend(_failure_lines(report))
    return "\n".join(lines) + "\n"


def write_gate_summary(path: Path | str, report: Mapping[str, Any]) -> Path:
    """Atomically write the rendered gate summary to path, creating parents.

    The markdown is rendered before the write, and the write is atomic, so a
    failing gate report (exit 1) still publishes a complete summary file.
    """
    destination = Path(path).expanduser()
    localio.write_text_atomic(destination, render_gate_markdown(report))
    return destination


# ---------------------------------------------------------------------------
# CI workflow installation
# ---------------------------------------------------------------------------


def gate_workflow_template_path() -> Path:
    """Return the packaged path of the proof-gate workflow template."""
    return templates.template_root() / PROOF_TEMPLATE_REL


def render_gate_workflow() -> str:
    """Return the workflow template text with canonical LF endings."""
    text = gate_workflow_template_path().read_text(encoding="utf-8")
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return normalized if normalized.endswith("\n") else normalized + "\n"


def _resolve_install_path(target: Path, out: Path | str | None) -> Path:
    if out is None:
        return (target / GATE_WORKFLOW_REL).resolve()
    candidate = Path(out).expanduser()
    if not candidate.is_absolute():
        candidate = target / candidate
    return candidate.resolve()


def install_gate_workflow(
    target: Path | str,
    *,
    out: Path | str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Install the proof-gate workflow into target.

    Returns ``{"path", "status", "written"}`` where status is ``created``,
    ``overwritten``, or ``exists`` (refused without ``force``). Raises
    ``ValueError`` when target is not a directory or the destination resolves
    outside it.
    """
    root = Path(target).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"target is not a directory: {root}")
    destination = _resolve_install_path(root, out)
    try:
        destination.relative_to(root)
    except ValueError:
        raise ValueError(f"refusing to write outside target: {destination}") from None
    text = render_gate_workflow()
    if destination.exists() or destination.is_symlink():
        if not force:
            return {"path": str(destination), "status": "exists", "written": False}
        localio.write_text_atomic(destination, text)
        return {"path": str(destination), "status": "overwritten", "written": True}
    try:
        localio.write_text_exclusive(destination, text)
    except FileExistsError:
        if not force:
            return {"path": str(destination), "status": "exists", "written": False}
        localio.write_text_atomic(destination, text)
        return {"path": str(destination), "status": "overwritten", "written": True}
    return {"path": str(destination), "status": "created", "written": True}
