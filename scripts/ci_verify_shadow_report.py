#!/usr/bin/env python3
"""Join nightly verify-engine artifacts into one shadow report (SHADOW MODE).

Phase 1D of #3569. The scheduled ``verify-shadow-nightly`` workflow runs the
full Python suite once per shard with the RFC 3.3 plugin
(``ci_pytest_shard.py --verify-events-out``), then measures the Rust engine
against that evidence: ``brigade-verify edges`` builds dynamic edges,
``summarize`` folds the merged events into final outcomes, ``plan
--dynamic`` and ``shadow``/``evaluate`` compare the new planner with the
legacy selector and the ground-truth failures.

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
  is data, not a job failure; the Python gate still decides.

The clocks this starts: a run whose report has ``status: ok`` is one
measurement day. Verdict agreement is ``pass`` exactly when the
ground-truth failure list is empty; ``indeterminate`` verdicts are
counted separately and never as agreement. Escape rates come from the
Rust ``shadow`` report over the same ground truth.
"""

from __future__ import annotations

import argparse
import json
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


def prepare(events_summary: dict, legacy_plan: dict, out_dir: Path) -> dict:
    """Write known/ground-truth/legacy nodeid lists for the Rust CLI."""
    known = _str_list(events_summary.get("terminal_nodeids"))
    ground_truth = _str_list(events_summary.get("failed_nodeids"))
    legacy_files = legacy_selected_files(legacy_plan)
    legacy = [nodeid for nodeid in known if nodeid_file(nodeid) in legacy_files]
    _write_lines(out_dir / "known.txt", known)
    _write_lines(out_dir / "ground-truth.txt", ground_truth)
    _write_lines(out_dir / "legacy.txt", legacy)
    record = {
        "known_count": len(known),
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
) -> dict:
    errors = list(input_errors)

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

    report: dict = {
        "schema_version": SCHEMA_VERSION,
        "status": "incomplete" if errors else "ok",
        "errors": errors,
        "mode": "shadow",
        "shards": {
            "expected": shards_expected,
            "found": shards_found,
            "observe_result": observe_result,
        },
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
        "shadow": {
            "planned_count": shadow.get("planned_count", 0),
            "legacy_count": shadow.get("legacy_count", 0),
            "ground_truth_failed_count": shadow.get("ground_truth_failed_count", 0),
            "escape_rate": shadow.get("escape_rate", 0.0),
            "legacy_escape_rate": shadow.get("legacy_escape_rate", 0.0),
            "escapes": _str_list(shadow.get("escapes")),
            "legacy_escapes": _str_list(shadow.get("legacy_escapes")),
        }
        if shadow
        else None,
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
        f"- status: {report['status']} (shards {report['shards']['found']}/{report['shards']['expected']}, "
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
    shadow = report["shadow"]
    if shadow is None:
        lines.append("- escapes: unavailable (no shadow report)")
    else:
        lines.append(
            f"- escapes: planned={len(shadow['escapes'])} (rate {shadow['escape_rate']}), "
            f"legacy={len(shadow['legacy_escapes'])} (rate {shadow['legacy_escape_rate']})"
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
    rep.add_argument("--shards-expected", type=int, default=EXPECTED_SHARDS)
    rep.add_argument("--shards-found", type=int, default=0)
    rep.add_argument("--observe-result", default="unknown")
    rep.add_argument("--output", type=Path, required=True)

    args = parser.parse_args(argv)
    try:
        if args.mode == "prepare":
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
        )
    except Exception as exc:  # noqa: BLE001 - shadow reporting must never fail the workflow
        report = {
            "schema_version": SCHEMA_VERSION,
            "status": "error",
            "errors": [f"report failed: {type(exc).__name__}: {exc}"],
            "mode": "shadow",
            "shards": {"expected": EXPECTED_SHARDS, "found": 0, "observe_result": "unknown"},
            "events": {},
            "edges_count": 0,
            "plan": {"selected_count": 0, "changed_files": []},
            "legacy": {},
            "evaluate": {"verdict": None},
            "agreement": {"verdict": None, "ground_truth_failed_count": 0, "result": "indeterminate"},
            "shadow": None,
            "codes": {},
        }
        for line in summary_lines(report) if report["events"] else []:
            print(line)
        print(f"verify shadow report: status=error ({report['errors'][0]})")
        _stamp(report)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        return 0

    _stamp(report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    lines = summary_lines(report)
    for line in lines:
        print(line)
    if summary_path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(summary_path).open("a", encoding="utf-8") as stream:
            stream.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
