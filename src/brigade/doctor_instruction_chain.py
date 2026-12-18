"""Doctor estimate of the Codex instruction chain (#1564)."""

from __future__ import annotations

import json
import shlex
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .codex_user_config import read_user_base_cap
from .station import CheckResult, DoctorContext

if TYPE_CHECKING:
    from .doctor import ScopedCheckResult

CHECK_NAME = "instruction-chain: codex"
_CODEX_CHAIN_VERSION = "0.160.0"
# Preview limitations present on every result; only the rest explain an outcome.
_CODEX_CHAIN_BASELINE_LIMITATIONS = frozenset(
    {
        "fresh_disk_only",
        "no_atomic_snapshot",
        "timestamp_granularity_limits_change_detection",
        "access_times_may_change",
        "thread_and_session_state_unknown",
        "global_not_requested",
    }
)


def station_checks(ctx: DoctorContext) -> list[CheckResult]:
    """Inspect the chain when Codex is selected for this doctor run."""
    if "codex" in ctx.harnesses:
        return [check_codex_instruction_chain(ctx.target, cwd=ctx.cwd)]
    return []


def print_condensed_footer(
    checks: Sequence[ScopedCheckResult], total: int, target: Path | None, cwd: Path | None, harness: str, operator: bool
) -> None:
    """Show a full-report hint with the same instruction scope when checks are hidden."""
    from .doctor import ACTIONABLE_STATUSES

    visible = len(checks)
    if visible == total:
        return
    actionable = sum(check[0] in ACTIONABLE_STATUSES for check in checks)
    shown = f"{visible} checks" if cwd is not None else f"{actionable} actionable checks"
    argv = ["brigade", "doctor", "--full"]
    if cwd is not None:
        argv.extend(["--harness", harness, "--target", str(target or Path(".")), f"--cwd={cwd}"])
        if operator:
            argv.append("--operator")
    hint = (
        f"run `{shlex.join(argv)}`"
        if all(arg.isprintable() and "`" not in arg for arg in argv)
        else "rerun with --full"
    )
    print(f"\nshowing {shown}; {hint} to show all checks")


def _bytes(value: int) -> str:
    whole, remainder = divmod(value, 1024)
    fraction = f"{remainder / 1024:.10f}"[1:].rstrip("0") if remainder else ""
    return f"{value:,} bytes ({whole:,}{fraction} KiB)"


def _present_home(home: Path | None) -> Path | None:
    if home is None:
        return None
    try:
        home.lstat()
    except FileNotFoundError:
        return None
    return home


def _file_details(rows: list[dict[str, Any]], advisory: int | None, *, include_scope: bool) -> list[str]:
    parts = []
    for row in rows:
        label = json.dumps(row["path"], ensure_ascii=True).replace("`", "\\u0060")
        scope = "user" if row["scope"] == "global" else "project"
        size, cumulative = row["size_bytes"], row["cumulative_selected_bytes"]
        description = f"{label} {_bytes(size)} {row['contribution']}"
        if cumulative is not None:
            description += f", cumulative {_bytes(cumulative)}"
        if row["consumed_raw_bytes"] is not None:
            description += f", consumed {_bytes(row['consumed_raw_bytes'])}"
        prefix_size = row.get("truncated_prefix_bytes")
        if prefix_size is not None and row["rendered_utf8_bytes"] == 0:
            description += f", retained whitespace prefix {_bytes(prefix_size)}"
        if advisory is not None:
            over = ", over advisory budget" if size > advisory else ""
            description += f" (Brigade advisory budget {_bytes(advisory)}{over})"
        parts.append(f"{scope} {description}" if include_scope else description)
    return parts


def check_codex_instruction_chain(target: Path, *, cwd: Path | None = None) -> CheckResult:
    """Estimate the chain under discovered user-base settings and stated assumptions.

    Configuration provenance does not establish effective settings or observed
    session consumption. The preview itself remains caller-supplied only.
    """
    from . import context_preview
    from .doctor import MANUAL, OK, WARN
    from .instruction_staleness import instruction_byte_budget

    explicit_cwd = cwd is not None
    try:
        working = Path.cwd() / cwd.expanduser() if cwd is not None else target
    except (OSError, RuntimeError, ValueError):
        return (MANUAL, CHECK_NAME, "not evaluated (cwd unavailable). Installed Codex version unverified.")
    # Preview normalizes paths lexically. A parent component could hide a
    # symlink from its descriptor-relative checks.
    if explicit_cwd and ".." in working.parts:
        return (
            MANUAL,
            CHECK_NAME,
            "not evaluated (cwd_parent_component_not_evaluated). Pass --cwd without '..' components.",
        )
    cap = read_user_base_cap(include_filenames=True)
    working_label = "target"
    if explicit_cwd:
        working_label = (
            json.dumps(working.relative_to(target).as_posix()).replace("`", "\\u0060")
            if working.is_relative_to(target)
            else "explicit (outside target)"
        )
    fallback_source = "default-assumption" if cap.fallback_filenames is None else "user-base-config"
    marker_source = "default-assumption" if cap.root_markers is None else "user-base-config"
    user_scope = "Codex home" if explicit_cwd else "none"
    over_ceiling = cap.value is not None and cap.value > context_preview.RESOURCE_MAX_BYTES
    assumptions = (
        f"estimate, not observed (codex {_CODEX_CHAIN_VERSION} contract; assumed trust=trusted, "
        f"read_access=full, cwd={working_label}, fallback source {fallback_source}, "
        f"root marker source {marker_source}, user scope={user_scope}); installed Codex version unverified; "
        "Fresh-disk chain estimate. Active session not observed. actual_session_observed: false; "
        "profile, project, system, managed, and launch-time overrides unresolved; "
        "config discovery uses the doctor's environment and launch directory, which may differ from a Codex session; "
        f"config source {cap.config_label}; cap source {cap.source}"
    )
    if cap.value is not None:
        label = "Configured user-base cap" if cap.source == "user-base-config" else "Assumed default cap"
        # Keep ordinary over-ceiling values exact, but bound decimal rendering
        # independently of the interpreter's configurable integer digit limit.
        rendered = _bytes(cap.value) if cap.value.bit_length() <= 64 else "above the Brigade resource ceiling"
        assumptions += f"; {label}: {rendered}"
    if over_ceiling:
        return (
            MANUAL,
            CHECK_NAME,
            f"not evaluated (project_resource_limit_not_evaluated); {assumptions}; "
            f"above the Brigade resource ceiling of {_bytes(context_preview.RESOURCE_MAX_BYTES)} "
            f"for instruction inspection. In {cap.config_label}, lower project_doc_max_bytes to "
            f"{context_preview.RESOURCE_MAX_BYTES:,} bytes or less, or remove the setting to use the default",
        )
    flags = f"--codex-version {_CODEX_CHAIN_VERSION} --trust trusted --read-access full --assume-codex-defaults"
    if cap.value is not None:
        flags += f" --project-doc-max-bytes {cap.value}"
    target_text = str(target)
    # Controls would reach the terminal and backticks would split agent command
    # extraction, so only display-safe targets are spelled out.
    if explicit_cwd or cap.fallback_filenames is not None or cap.root_markers is not None:
        remedy = (
            "re-check with the same target and cwd, effective settings, "
            "and an explicit Codex home and global safety limit to include user scope"
        )
    elif target_text.isprintable() and "`" not in target_text:
        quoted = shlex.quote(target_text)
        remedy = f"replace assumptions with effective settings for target {quoted} ({flags})"
    else:
        remedy = f"replace assumptions with effective settings for this target ({flags})"
    if not context_preview._POSIX_NOFOLLOW_SUPPORTED:
        remedy = "preview is unsupported on this platform (requires POSIX nofollow capabilities)"
    elif cap.value is None:
        remedy = "set a known effective project_doc_max_bytes cap in the Codex config"
    if cap.value is None:
        return (MANUAL, CHECK_NAME, f"not evaluated ({cap.reason}); {assumptions}; {remedy}")
    if cap.value == 0 and not explicit_cwd:
        return (
            WARN,
            CHECK_NAME,
            f"project instruction loading disabled under this cap; instruction files were not inspected; "
            f"{assumptions}; {remedy}",
        )
    try:
        codex_home = _present_home(cap.home) if explicit_cwd else None
        result = context_preview.preview(
            target=target,
            cwd=working,
            codex_version=_CODEX_CHAIN_VERSION,
            trust="trusted",
            read_access="full",
            assume_codex_defaults=True,
            project_doc_max_bytes=cap.value,
            fallback_filenames=cap.fallback_filenames,
            root_markers=cap.root_markers,
            codex_home=codex_home,
            global_max_bytes=context_preview.RESOURCE_MAX_BYTES if codex_home is not None else None,
        )
    except Exception as exc:  # noqa: BLE001 - doctor must stay advisory
        return (MANUAL, CHECK_NAME, f"not evaluated ({type(exc).__name__}); {assumptions}; {remedy}")
    reasons = [item for item in result["limitations"] if item not in _CODEX_CHAIN_BASELINE_LIMITATIONS]
    reason_text = ", ".join(reasons) or result["status"]
    if "posix_nofollow_required" in reasons:
        return (
            MANUAL,
            CHECK_NAME,
            f"not evaluated (reasons: {reason_text}); {assumptions}; "
            "preview is unsupported on this platform (requires POSIX nofollow capabilities)",
        )
    if result["status"] == "not_evaluated":
        return (MANUAL, CHECK_NAME, f"not evaluated (reasons: {reason_text}); {assumptions}; {remedy}")

    parts = [assumptions]
    try:
        advisory, advisory_source = instruction_byte_budget(target)
        parts.append(f"Brigade per-file advisory budget {_bytes(advisory)} from {advisory_source}")
    except (OSError, ValueError, RecursionError):
        advisory = None
        parts.append("Brigade advisory budget unknown (invalid or unreadable memory-care configuration)")

    rows = result["files"]
    totals = result["totals"]["project"]
    if explicit_cwd:
        user = result["totals"]["global"]
        parts.append(f"user inspection safety limit {_bytes(context_preview.RESOURCE_MAX_BYTES)} from Brigade")
        parts.append(
            f"user selected {_bytes(user['selected_bytes'])}, consumed {_bytes(user['consumed_raw_bytes'])}"
            if user["selected_bytes"] is not None
            else "user accounting not evaluated"
        )
        if not any(row["scope"] == "global" for row in rows) and user["selected_bytes"] == 0:
            parts.append("no user instruction files selected")
    prefix = "project " if explicit_cwd else ""
    if totals["selected_bytes"] is not None:
        parts.append(
            f"{prefix}selected {_bytes(totals['selected_bytes'])} / cap {_bytes(cap.value)}, "
            f"consumed {_bytes(totals['consumed_raw_bytes'])}"
        )
    else:
        parts.append("project accounting not evaluated")
    parts.extend(_file_details(rows, advisory, include_scope=explicit_cwd))
    if cap.value == 0:
        parts.append("project instruction loading disabled under this cap")
    elif not any(row["scope"] == "project" for row in rows) and totals["selected_bytes"] == 0:
        parts.append("no project instruction files selected")
    if reasons:
        parts.append(f"notes: {', '.join(reasons)}")
    parts.append("consumer cap is separate from Brigade advisory budgets")
    truncated = any(row["contribution"] in {"truncated", "cap_exhausted"} for row in rows)
    if result["status"] != "complete" or result["matches_codex"] is not True:
        return (MANUAL, CHECK_NAME, "; ".join([*parts, remedy]))
    if truncated:
        parts.append(
            "reduce startup instructions or increase project_doc_max_bytes if the full chain is necessary; "
            "configuration changes require a new run or restarted session"
        )
        parts.append(remedy)
    status = WARN if truncated or cap.value == 0 else MANUAL if advisory is None else OK
    return (status, CHECK_NAME, "; ".join(parts))
