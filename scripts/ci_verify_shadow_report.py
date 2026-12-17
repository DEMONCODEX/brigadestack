#!/usr/bin/env python3
"""Join nightly verify-engine artifacts into one shadow report (SHADOW MODE).

Phase 1D of #3569. The scheduled ``verify-shadow-nightly`` workflow runs the
full Python suite twice per shard with the RFC 3.3 plugin
(``ci_pytest_shard.py --verify-events-out``): an instrumentation-free
``--verify-outcomes-only`` pass (no ``sys.settrace``, no audit hook, no
touched/covered capture) for clean ground-truth outcomes, and a traced pass
for dynamic edges.
The report job measures the Rust engine against those separate artifacts:
``brigade-verify edges`` builds dynamic edges from the traced events,
``summarize`` folds the untraced outcome events into final outcomes, and
``plan --dynamic`` and ``shadow``/``evaluate`` compare the new planner with
the legacy selector and the clean ground-truth failures.

This script has two modes:

- ``prepare`` derives the plain-text inputs those CLI commands consume
  (``known.txt``, ``ground-truth.txt``, ``legacy.txt``) from the summarize
  JSON and the legacy ``ci_test_selection.py`` plan. The retry fold itself
  stays in the Rust engine; this script never re-aggregates events.
- ``report`` joins every artifact plus the recorded CLI exit codes into
  ``verify-shadow-report.json`` and a step-summary line. Like
  ``ci_shadow_report.py`` it never fails the workflow: every problem is
  recorded in the artifact as ``status: incomplete`` and the exit status
  is always 0. A measurement outcome (a shadow escape, a fail verdict)
  is data, not a job failure; the Python gate still decides. Only
  ``status: ok`` counts as a measurement day, so incomplete markers
  include: an outcome or traced-edge shard file with no usable event, a
  recorded infra-step failure, and a legacy selector error plan.

The clocks this starts: a run whose report has ``status: ok`` is one
measurement day. Verdict agreement is ``pass`` exactly when the
ground-truth failure list is empty; ``indeterminate`` verdicts are
counted separately and never as agreement. Escape rates come from the
Rust ``shadow`` report over the same ground truth.

Phase 2C keeps ``schema_version`` at 1 with additive fields.
``shadow.planned_count`` is the true TIA (non-canary) selection count;
``shadow.canary_count`` and ``shadow.selected_count`` (``planned_count +
canary_count``) are new. Consumers that compared ``shadow.planned_count``
with ``plan.selected_count`` should use ``shadow.selected_count`` for the
canary-inclusive total and the top-level ``selection`` block for rates.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
from pathlib import Path
from typing import Sequence

SCHEMA_VERSION = 1
EXPECTED_SHARDS = 6


def _load_json(path: Path | None, errors: list[str], label: str) -> dict:
    """Load a JSON object artifact, recording (not raising) any problem."""
    if path is None:
        errors.append(f"{label} missing")
        return {}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        errors.append(f"{label} unreadable: {type(exc).__name__}: {exc}")
        return {}
    if not isinstance(value, dict):
        errors.append(f"{label} is not a JSON object")
        return {}
    return value


def _str_list(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str) and item]


def _write_lines(path: Path, lines: Sequence[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")


def legacy_selected_files(legacy_plan: dict) -> set[str]:
    """Test files the legacy selector chose. Full mode selects every file."""
    selected = legacy_plan.get("selected")
    if isinstance(selected, dict):
        return set(selected)
    if isinstance(selected, list):
        return {item for item in selected if isinstance(item, str)}
    return set()


def nodeid_file(nodeid: str) -> str:
    """The test file part of a nodeid (everything before the first ``::``)."""
    return nodeid.split("::", 1)[0]


def known_nodeids(events_summary: dict) -> list[str]:
    """Known nodeids: terminal nodeids excluding skipped and conflicted ones.

    Skipped and conflicted nodeids are excluded from ``known``: a skipped
    test executed nothing, so it has no dynamic edge, and feeding it to
    the planner as known would select it as unobserved - which then
    forces every evaluate verdict indeterminate (a selected skip is
    never a pass), starving the agreement gate of non-indeterminate
    cases. Skips cannot be escapes (they are not failures), and a
    conflicted nodeid with an edge is still selectable dynamically,
    while any conflict in the evidence makes evaluate indeterminate
    regardless of selection.
    """
    excluded = set(_str_list(events_summary.get("skipped_nodeids"))) | set(
        _str_list(events_summary.get("conflicted_nodeids"))
    )
    known: list[str] = []
    seen: set[str] = set()
    for nodeid in _str_list(events_summary.get("terminal_nodeids")):
        if nodeid in excluded or nodeid in seen:
            continue
        seen.add(nodeid)
        known.append(nodeid)
    return known


def _rate(part: int, whole: int) -> float:
    return part / whole if whole > 0 else 0.0


def selection_breakdown(plan: dict, events_summary: dict) -> dict:
    """Per-run selection counts and rates for the Phase 2 gate.

    Entries whose ``sources`` are canary-only are counted separately from
    true TIA selections (an entry that also has a TIA source stays TIA):
    the excluding-canary rate measures the true TIA selection (the under-40%
    median gate), and the including-canary rate shows the canary's cost.
    Both numerators and the denominator use the known nodeids from the same
    nightly run, so the rates cannot exceed 1. Selected nodeids outside
    ``known`` (for example a skipped nodeid still carrying an edge) are
    counted in ``selected_outside_known_count`` instead of the gate rate.
    """
    selected = plan.get("selected") if isinstance(plan.get("selected"), list) else []
    known = known_nodeids(events_summary)
    known_set = set(known)
    selected_known: set[str] = set()
    tia_ids: set[str] = set()
    canary_only_ids: set[str] = set()
    outside_known: set[str] = set()
    for item in selected:
        sources: object = None
        if isinstance(item, str):
            if not item:
                continue
            nodeid = item
        elif isinstance(item, dict):
            nodeid = item.get("nodeid")
            if not isinstance(nodeid, str) or not nodeid:
                continue
            sources = item.get("sources")
        else:
            continue
        if nodeid not in known_set:
            outside_known.add(nodeid)
            continue
        selected_known.add(nodeid)
        canary_only = isinstance(sources, list) and bool(sources) and all(source == "canary" for source in sources)
        if canary_only:
            canary_only_ids.add(nodeid)
        else:
            # A TIA source on any duplicate entry keeps the nodeid as TIA,
            # regardless of duplicate order.
            tia_ids.add(nodeid)
    canary_only_ids -= tia_ids
    total = len(selected_known)
    canary = len(canary_only_ids)
    tia = total - canary
    return {
        "known_count": len(known),
        "selected_count": total,
        "selected_count_excluding_canary": tia,
        "canary_selected_count": canary,
        "selected_outside_known_count": len(outside_known),
        "selection_rate_excluding_canary": _rate(tia, len(known)),
        "selection_rate_including_canary": _rate(total, len(known)),
    }


def median_selection_rate(reports: Sequence[dict], *, include_canary: bool = False) -> float | None:
    """Median per-run selection rate across shadow reports (None if none).

    Only complete ``ok`` reports with a non-empty known set count: an
    incomplete or fallback error report carries zeroed selection fields and
    must not drag the median toward a false pass. ``include_canary`` selects
    the canary-inclusive rate; the default is the excluding-canary rate that
    the Phase 2 under-40% median gate measures.
    """
    key = "selection_rate_including_canary" if include_canary else "selection_rate_excluding_canary"
    rates: list[float] = []
    for report in reports:
        if not isinstance(report, dict) or report.get("status") != "ok":
            continue
        selection = report.get("selection")
        if not isinstance(selection, dict):
            continue
        known = selection.get("known_count")
        if not isinstance(known, int) or isinstance(known, bool) or known <= 0:
            continue
        value = selection.get(key)
        if (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(value)
            and 0.0 <= value <= 1.0
        ):
            rates.append(float(value))
    if not rates:
        return None
    rates.sort()
    middle = len(rates) // 2
    if len(rates) % 2:
        return rates[middle]
    return (rates[middle - 1] + rates[middle]) / 2


def prepare(events_summary: dict, legacy_plan: dict, out_dir: Path) -> dict:
    """Write known/ground-truth/legacy nodeid lists for the Rust CLI.

    Skipped and conflicted nodeids are excluded from ``known``; see
    :func:`known_nodeids`.
    """
    excluded = set(_str_list(events_summary.get("skipped_nodeids"))) | set(
        _str_list(events_summary.get("conflicted_nodeids"))
    )
    known = known_nodeids(events_summary)
    ground_truth = _str_list(events_summary.get("failed_nodeids"))
    legacy_files = legacy_selected_files(legacy_plan)
    legacy = [nodeid for nodeid in known if nodeid_file(nodeid) in legacy_files]
    _write_lines(out_dir / "known.txt", known)
    _write_lines(out_dir / "ground-truth.txt", ground_truth)
    _write_lines(out_dir / "legacy.txt", legacy)
    record = {
        "known_count": len(known),
        "excluded_count": len(excluded),
        "ground_truth_count": len(ground_truth),
        "legacy_count": len(legacy),
        "legacy_files": len(legacy_files),
        "legacy_mode": legacy_plan.get("mode", "unknown") if legacy_plan else "unknown",
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "prepare.json").write_text(json.dumps(record, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return record


def _count(payload: dict, key: str) -> int:
    value = payload.get(key)
    return len(value) if isinstance(value, list) else 0


def _agreement(verdict: str, ground_truth_failed: int) -> str:
    """agree / disagree / indeterminate for one nightly measurement."""
    if verdict not in ("pass", "fail"):
        return "indeterminate"
    return "agree" if (verdict == "pass") == (ground_truth_failed == 0) else "disagree"


def _codes(path: Path | None, errors: list[str]) -> dict[str, str]:
    codes: dict[str, str] = {}
    if path is None:
        errors.append("codes missing")
        return codes
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        errors.append(f"codes unreadable: {type(exc).__name__}: {exc}")
        return codes
    for line in text.splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            codes[key.strip()] = value.strip()
    return codes


# Exit codes that mean "this measurement step broke" rather than "this is
# the measured outcome". evaluate (0 pass / 4 fail / 5 indeterminate) and
# shadow (0 / 3 escape) carry outcomes in their exit codes by design.
_INFRA_CODE_KEYS = ("changed", "legacy_plan", "edges", "summarize", "prepare", "plan", "report")
_OUTCOME_CODES = {"evaluate": {"0", "4", "5"}, "shadow": {"0", "3"}}


def validate_codes(codes: dict[str, str]) -> list[str]:
    """Errors for recorded CLI failures; measurement outcomes pass through."""
    errors = []
    for key in _INFRA_CODE_KEYS:
        if key in codes and codes[key] != "0":
            errors.append(f"infra step {key} exited {codes[key]}")
    for key, allowed in _OUTCOME_CODES.items():
        if key in codes and codes[key] not in allowed:
            errors.append(f"step {key} exited {codes[key]} (not a measurement outcome)")
    return errors


def shard_evidence(events_dir: Path, *, label: str = "shard") -> dict:
    """Per-shard evidence check: every shard file must hold usable events.

    This is not aggregation (the Rust engine owns the retry fold): it only
    proves each shard file is present and holds at least one line that
    parses as a protocol object. A shard that crashed after the plugin
    truncated its output file leaves an empty file, which the old
    file-count check counted as a complete shard. ``label`` distinguishes
    outcome shards from traced-edge shards in errors.
    """
    errors: list[str] = []
    files = sorted(events_dir.glob("*.jsonl")) if events_dir.is_dir() else []
    usable = 0
    for path in files:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            errors.append(f"{label} events unreadable: {path.name}: {type(exc).__name__}")
            continue
        saw_event = False
        for line in lines:
            if not line.strip():
                continue
            try:
                value = json.loads(line.removeprefix("\ufeff"))
            except ValueError:
                continue
            if isinstance(value, dict) and ("event" in value or "outcome" in value):
                saw_event = True
                break
        if saw_event:
            usable += 1
        else:
            errors.append(f"{label} events hold no usable event: {path.name}")
    return {"found": len(files), "usable": usable, "errors": errors}


def build_report(
    *,
    events_summary: dict,
    edges: object,
    plan: dict,
    evaluate: dict,
    shadow: dict,
    legacy_plan: dict,
    codes: dict[str, str],
    shards_expected: int,
    shards_found: int,
    observe_result: str,
    input_errors: list[str],
    shard_evidence: dict | None = None,
    edge_evidence: dict | None = None,
) -> dict:
    errors = list(input_errors)
    errors.extend(validate_codes(codes))
    if legacy_plan.get("error"):
        errors.append(f"legacy selector error: {legacy_plan['error']}")
    shards_usable = shards_found
    if shard_evidence is not None:
        errors.extend(_str_list(shard_evidence.get("errors")))
        shards_found = shard_evidence.get("found", shards_found)
        shards_usable = shard_evidence.get("usable", shards_found)
    edge_shards = None
    if edge_evidence is not None:
        errors.extend(_str_list(edge_evidence.get("errors")))
        edge_found = edge_evidence.get("found", 0)
        edge_usable = edge_evidence.get("usable", edge_found)
        if edge_found != shards_expected:
            errors.append(f"expected {shards_expected} edge shard event files, found {edge_found}")
        edge_shards = {"expected": shards_expected, "found": edge_found, "usable": edge_usable}

    terminal = _str_list(events_summary.get("terminal_nodeids"))
    failed = _str_list(events_summary.get("failed_nodeids"))
    if events_summary and not terminal:
        errors.append("events summary holds no terminal nodeids")
    if shards_found != shards_expected:
        errors.append(f"expected {shards_expected} shard event files, found {shards_found}")

    verdict = evaluate.get("verdict") if isinstance(evaluate.get("verdict"), str) else ""
    if evaluate and not verdict:
        errors.append("evaluate report carries no verdict")
    agreement = _agreement(verdict, len(failed))

    selected = plan.get("selected") if isinstance(plan.get("selected"), list) else []
    legacy_files = legacy_selected_files(legacy_plan)
    selection = selection_breakdown(plan, events_summary)
    shadow_summary = None
    if shadow:
        escapes = _str_list(shadow.get("escapes"))
        canary_caught = _str_list(shadow.get("canary_caught"))
        # Canary-caught failures are TIA escapes: if an older or partial shadow
        # payload omitted one from escapes, surface it rather than masking it.
        added = [nodeid for nodeid in canary_caught if nodeid not in escapes]
        ground_truth_failed_count = shadow.get("ground_truth_failed_count", 0)
        escape_rate = shadow.get("escape_rate", 0.0)
        if added:
            escapes = sorted(set(escapes) | set(added))
            valid_failures = (
                isinstance(ground_truth_failed_count, int)
                and not isinstance(ground_truth_failed_count, bool)
                and ground_truth_failed_count >= len(escapes)
                and ground_truth_failed_count > 0
            )
            # With a missing or inconsistent failure count, report the
            # worst-case rate rather than masking known escapes as 0.0.
            escape_rate = len(escapes) / ground_truth_failed_count if valid_failures else (1.0 if escapes else 0.0)
        planned_count = shadow.get("planned_count", 0)
        canary_count = shadow.get("canary_count", 0)
        shadow_summary = {
            "planned_count": planned_count,
            "canary_count": canary_count,
            "selected_count": shadow.get(
                "selected_count",
                planned_count + canary_count if isinstance(planned_count, int) and isinstance(canary_count, int) else 0,
            ),
            "legacy_count": shadow.get("legacy_count", 0),
            "ground_truth_failed_count": ground_truth_failed_count,
            "escape_rate": escape_rate,
            "legacy_escape_rate": shadow.get("legacy_escape_rate", 0.0),
            "escapes": escapes,
            "canary_caught": canary_caught,
            "canary_caught_count": len(canary_caught),
            "canary_selected": _str_list(shadow.get("canary_selected")),
            "legacy_escapes": _str_list(shadow.get("legacy_escapes")),
        }

    report: dict = {
        "schema_version": SCHEMA_VERSION,
        "status": "incomplete" if errors else "ok",
        "errors": errors,
        "mode": "shadow",
        "shards": {
            "expected": shards_expected,
            "found": shards_found,
            "usable": shards_usable,
            "observe_result": observe_result,
        },
        "edge_shards": edge_shards,
        "events": {
            "terminal_count": len(terminal),
            "passed_count": _count(events_summary, "passed_nodeids"),
            "failed_count": len(failed),
            "error_count": _count(events_summary, "error_nodeids"),
            "skipped_count": _count(events_summary, "skipped_nodeids"),
            "conflicted_count": _count(events_summary, "conflicted_nodeids"),
            "recovered_on_retry_count": _count(events_summary, "recovered_on_retry_nodeids"),
            "failed_nodeids": failed,
            "conflicted_nodeids": _str_list(events_summary.get("conflicted_nodeids")),
        },
        "edges_count": len(edges) if isinstance(edges, list) else 0,
        "plan": {
            "selected_count": len(selected),
            "changed_files": _str_list(plan.get("changed_files")),
        },
        "selection": selection,
        "legacy": {
            "mode": legacy_plan.get("mode", "unknown") if legacy_plan else "unknown",
            "selected_files": len(legacy_files),
            "test_files_total": legacy_plan.get("test_files_total", 0) if legacy_plan else 0,
        },
        "evaluate": {
            "verdict": verdict or None,
            "selected_count": evaluate.get("selected_count", 0),
            "failed_count": _count(evaluate, "failed_nodeids"),
            "error_count": _count(evaluate, "error_nodeids"),
            "skipped_count": _count(evaluate, "skipped_nodeids"),
            "missing_count": _count(evaluate, "missing_nodeids"),
            "unexpected_failed_count": _count(evaluate, "unexpected_failed_nodeids"),
            "recovered_on_retry_count": _count(evaluate, "recovered_on_retry_nodeids"),
            "conflicted_count": _count(evaluate, "conflicted_nodeids"),
        },
        "agreement": {
            "verdict": verdict or None,
            "ground_truth_failed_count": len(failed),
            "result": agreement,
        },
        "shadow": shadow_summary,
        "codes": codes,
    }
    return report


def summary_lines(report: dict) -> list[str]:
    events = report["events"]
    ev = report["evaluate"]
    agreement = report["agreement"]
    lines = [
        "## brigade-verify nightly shadow (Phase 1D)",
        "",
        f"- status: {report['status']} (shards usable {report['shards'].get('usable', report['shards']['found'])}/{report['shards']['expected']}, "
        f"observe result: {report['shards']['observe_result']})",
        f"- events: terminal={events['terminal_count']} passed={events['passed_count']} "
        f"failed={events['failed_count']} skipped={events['skipped_count']} "
        f"conflicted={events['conflicted_count']} recovered_on_retry={events['recovered_on_retry_count']}",
        f"- edges: {report['edges_count']} dynamic nodeids; plan selected: {report['plan']['selected_count']} "
        f"of {len(report['plan']['changed_files'])} changed files",
        f"- evaluate verdict: {ev['verdict']} (selected={ev['selected_count']}, "
        f"missing={ev['missing_count']}, unexpected_failed={ev['unexpected_failed_count']})",
        f"- verdict agreement: {agreement['result']} (ground-truth failures={agreement['ground_truth_failed_count']})",
    ]
    selection = report.get("selection")
    if isinstance(selection, dict):
        lines.append(
            f"- selection: tia={selection['selected_count_excluding_canary']}/{selection['known_count']} "
            f"(rate excluding canary {selection['selection_rate_excluding_canary']}), "
            f"canary={selection['canary_selected_count']}, "
            f"including canary={selection['selected_count']} "
            f"(rate {selection['selection_rate_including_canary']}), "
            f"outside_known={selection.get('selected_outside_known_count', 0)}"
        )
    edge_shards = report.get("edge_shards")
    if isinstance(edge_shards, dict):
        lines.append(
            f"- edge shards: usable {edge_shards.get('usable', edge_shards.get('found', 0))}"
            f"/{edge_shards.get('expected', 0)} (traced dynamic edges)"
        )
    shadow = report["shadow"]
    if shadow is None:
        lines.append("- escapes: unavailable (no shadow report)")
    else:
        lines.append(
            f"- escapes: planned={len(shadow['escapes'])} (rate {shadow['escape_rate']}), "
            f"legacy={len(shadow['legacy_escapes'])} (rate {shadow['legacy_escape_rate']}), "
            f"canary_caught={len(shadow.get('canary_caught', []))}"
        )
    if report["errors"]:
        lines.append(f"- errors: {len(report['errors'])} (see verify-shadow-report.json)")
    return lines


def _stamp(report: dict) -> None:
    for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA"):
        report[key.removeprefix("GITHUB_").lower()] = os.environ.get(key, "")
    pull = re.fullmatch(r"refs/pull/(\d+)/merge", os.environ.get("GITHUB_REF", ""))
    report["pr_number"] = int(pull.group(1)) if pull else None


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)

    prep = sub.add_parser("prepare", help="derive known/ground-truth/legacy lists")
    prep.add_argument("--events-summary", type=Path, required=True)
    prep.add_argument("--legacy-plan", type=Path)
    prep.add_argument("--out-dir", type=Path, required=True)

    rep = sub.add_parser("report", help="join artifacts into the nightly report")
    rep.add_argument("--events-summary", type=Path, required=True)
    rep.add_argument("--edges", type=Path, required=True)
    rep.add_argument("--plan", type=Path, required=True)
    rep.add_argument("--evaluate", type=Path, required=True)
    rep.add_argument("--shadow", type=Path, required=True)
    rep.add_argument("--legacy-plan", type=Path)
    rep.add_argument("--codes", type=Path, required=True)
    rep.add_argument("--events-dir", type=Path)
    rep.add_argument("--edges-dir", type=Path, help="Directory of traced-edge shard JSONL files to validate")
    rep.add_argument("--shards-expected", type=int, default=EXPECTED_SHARDS)
    rep.add_argument("--shards-found", type=int, default=0)
    rep.add_argument("--observe-result", default="unknown")
    rep.add_argument("--output", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.mode == "prepare":
        # Never-fail contract covers this mode too: failures are recorded
        # in prepare.json when writable and always exit 0.
        try:
            errors: list[str] = []
            summary = _load_json(args.events_summary, errors, "events summary")
            legacy = _load_json(args.legacy_plan, errors, "legacy plan") if args.legacy_plan else {}
            record = prepare(summary, legacy, args.out_dir)
            record["errors"] = errors
            args.out_dir.mkdir(parents=True, exist_ok=True)
            (args.out_dir / "prepare.json").write_text(
                json.dumps(record, indent=1, sort_keys=True) + "\n", encoding="utf-8"
            )
            print(
                f"verify shadow prepare: known={record['known_count']} "
                f"ground_truth={record['ground_truth_count']} legacy={record['legacy_count']}"
            )
            return 0
        except Exception as exc:  # noqa: BLE001 - shadow reporting must never fail the workflow
            print(f"verify shadow prepare: failed: {type(exc).__name__}: {exc}")
            try:
                args.out_dir.mkdir(parents=True, exist_ok=True)
                (args.out_dir / "prepare.json").write_text(
                    json.dumps(
                        {
                            "known_count": 0,
                            "ground_truth_count": 0,
                            "legacy_count": 0,
                            "errors": [f"prepare failed: {type(exc).__name__}: {exc}"],
                        },
                        indent=1,
                        sort_keys=True,
                    )
                    + "\n",
                    encoding="utf-8",
                )
            except OSError:
                pass
            return 0

    try:
        errors = []
        summary = _load_json(args.events_summary, errors, "events summary")
        edges_path_errors: list[str] = []
        try:
            edges: object = json.loads(args.edges.read_text(encoding="utf-8")) if args.edges else None
        except (OSError, ValueError) as exc:
            edges_path_errors.append(f"edges unreadable: {type(exc).__name__}: {exc}")
            edges = None
        errors.extend(edges_path_errors)
        if edges is not None and not isinstance(edges, list):
            errors.append("edges is not a JSON array")
        plan = _load_json(args.plan, errors, "plan")
        evaluate = _load_json(args.evaluate, errors, "evaluate")
        shadow = _load_json(args.shadow, errors, "shadow")
        legacy = _load_json(args.legacy_plan, errors, "legacy plan") if args.legacy_plan else {}
        codes = _codes(args.codes, errors)
        evidence = shard_evidence(args.events_dir) if args.events_dir else None
        edge_evidence = shard_evidence(args.edges_dir, label="edge shard") if args.edges_dir else None
        report = build_report(
            events_summary=summary,
            edges=edges,
            plan=plan,
            evaluate=evaluate,
            shadow=shadow,
            legacy_plan=legacy,
            codes=codes,
            shards_expected=args.shards_expected,
            shards_found=args.shards_found,
            observe_result=args.observe_result,
            input_errors=errors,
            shard_evidence=evidence,
            edge_evidence=edge_evidence,
        )
    except Exception as exc:  # noqa: BLE001 - shadow reporting must never fail the workflow
        report = {
            "schema_version": SCHEMA_VERSION,
            "status": "error",
            "errors": [f"report failed: {type(exc).__name__}: {exc}"],
            "mode": "shadow",
            "shards": {"expected": EXPECTED_SHARDS, "found": 0, "usable": 0, "observe_result": "unknown"},
            "edge_shards": None,
            "events": {
                "terminal_count": 0,
                "passed_count": 0,
                "failed_count": 0,
                "error_count": 0,
                "skipped_count": 0,
                "conflicted_count": 0,
                "recovered_on_retry_count": 0,
                "failed_nodeids": [],
                "conflicted_nodeids": [],
            },
            "edges_count": 0,
            "plan": {"selected_count": 0, "changed_files": []},
            "selection": {
                "known_count": 0,
                "selected_count": 0,
                "selected_count_excluding_canary": 0,
                "canary_selected_count": 0,
                "selected_outside_known_count": 0,
                "selection_rate_excluding_canary": 0.0,
                "selection_rate_including_canary": 0.0,
            },
            "legacy": {},
            "evaluate": {
                "verdict": None,
                "selected_count": 0,
                "failed_count": 0,
                "error_count": 0,
                "skipped_count": 0,
                "missing_count": 0,
                "unexpected_failed_count": 0,
                "recovered_on_retry_count": 0,
                "conflicted_count": 0,
            },
            "agreement": {"verdict": None, "ground_truth_failed_count": 0, "result": "indeterminate"},
            "shadow": None,
            "codes": {},
        }
        _stamp(report)
        _write_report(args.output, report)
        for line in summary_lines(report):
            print(line)
        return 0

    _stamp(report)
    _write_report(args.output, report)
    lines = summary_lines(report)
    for line in lines:
        print(line)
    if summary_path := os.environ.get("GITHUB_STEP_SUMMARY"):
        try:
            with Path(summary_path).open("a", encoding="utf-8") as stream:
                stream.write("\n".join(lines) + "\n")
        except OSError as exc:
            print(f"warning: could not append step summary: {exc}")
    return 0


def _write_report(output: Path, report: dict) -> None:
    """Write the report artifact; a write failure warns but never raises."""
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"warning: could not write shadow report {output}: {exc}")


if __name__ == "__main__":
    raise SystemExit(main())
