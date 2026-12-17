"""Phase 1D: nightly verify shadow report helper (scripts/ci_verify_shadow_report.py).

The helper never re-aggregates events (the Rust engine owns the fold);
it derives the plain-text CLI inputs from the summarize JSON and joins
the nightly artifacts into one report. These tests pin the prepare
lists, the verdict-agreement rule, and the never-fail contract.
"""

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.ci_verify_shadow_report import (  # noqa: E402
    build_report,
    legacy_selected_files,
    main,
    median_selection_rate,
    prepare,
    selection_breakdown,
    shard_evidence,
    summary_lines,
    validate_codes,
)

SUMMARY = {
    "terminal_nodeids": [
        "tests/test_a.py::test_x",
        "tests/test_a.py::test_y",
        "tests/test_b.py::TestThing::test_z",
        "tests/test_b.py::test_skip",
    ],
    "passed_nodeids": ["tests/test_a.py::test_x", "tests/test_b.py::TestThing::test_z"],
    "failed_nodeids": ["tests/test_a.py::test_y"],
    "error_nodeids": [],
    "skipped_nodeids": ["tests/test_b.py::test_skip"],
    "conflicted_nodeids": [],
    "recovered_on_retry_nodeids": [],
}

LEGACY_PLAN = {
    "mode": "selective",
    "test_files_total": 2,
    "selected": {"tests/test_a.py": ["imports"], "tests/test_c.py": ["changed"]},
}


def _report(
    tmp_path,
    *,
    summary=None,
    verdict="fail",
    shadow=None,
    codes=None,
    errors=None,
    edge_evidence=None,
):
    return build_report(
        events_summary=SUMMARY if summary is None else summary,
        edges=[{"nodeid": "tests/test_a.py::test_x", "touched": ["src/foo.py"]}],
        plan={
            "changed_files": ["src/foo.py"],
            "selected": [{"nodeid": "tests/test_a.py::test_x"}],
        },
        evaluate={"verdict": verdict, "selected_count": 1, "failed_nodeids": ["x"]},
        shadow=shadow
        if shadow is not None
        else {
            "planned_count": 1,
            "legacy_count": 2,
            "ground_truth_failed_count": 1,
            "escape_rate": 0.0,
            "legacy_escape_rate": 0.0,
            "escapes": [],
            "legacy_escapes": [],
        },
        legacy_plan=LEGACY_PLAN,
        codes=codes if codes is not None else {"evaluate": "4", "shadow": "0"},
        shards_expected=6,
        shards_found=6,
        observe_result="success",
        input_errors=errors or [],
        edge_evidence=edge_evidence,
    )


def test_prepare_writes_known_ground_truth_and_legacy_lists(tmp_path):
    record = prepare(SUMMARY, LEGACY_PLAN, tmp_path)

    # The skipped nodeid is excluded from known: fed to the planner it
    # would be selected as unobserved and force every verdict
    # indeterminate, starving the agreement gate.
    assert (tmp_path / "known.txt").read_text().splitlines() == [
        "tests/test_a.py::test_x",
        "tests/test_a.py::test_y",
        "tests/test_b.py::TestThing::test_z",
    ]
    assert (tmp_path / "ground-truth.txt").read_text().splitlines() == ["tests/test_a.py::test_y"]
    # Legacy selection is file-level: known nodeids in selected files only.
    assert (tmp_path / "legacy.txt").read_text().splitlines() == [
        "tests/test_a.py::test_x",
        "tests/test_a.py::test_y",
    ]
    assert record["known_count"] == 3
    assert record["excluded_count"] == 1
    assert record["ground_truth_count"] == 1
    assert record["legacy_count"] == 2
    assert json.loads((tmp_path / "prepare.json").read_text())["legacy_mode"] == "selective"


def test_shard_evidence_requires_a_usable_event_per_file(tmp_path):
    events = tmp_path / "verify-events-in"
    events.mkdir()
    (events / "verify-events-0.jsonl").write_text(
        '{"event":"pass","nodeid":"tests/test_a.py::test_x","duration_s":1,"retry":0}\n',
        encoding="utf-8",
    )
    # A shard that crashed after truncating its output leaves this behind.
    (events / "verify-events-1.jsonl").write_text("", encoding="utf-8")
    (events / "verify-events-2.jsonl").write_text("not json\n", encoding="utf-8")
    (events / "verify-events-3.jsonl").write_text(
        '{"nodeid":"tests/test_a.py::test_y","outcome":"passed","duration_seconds":1}\n',
        encoding="utf-8",
    )

    evidence = shard_evidence(events)
    assert evidence["found"] == 4
    assert evidence["usable"] == 2
    assert len(evidence["errors"]) == 2
    assert any("shard events hold no usable event" in error for error in evidence["errors"])
    assert shard_evidence(tmp_path / "missing") == {"found": 0, "usable": 0, "errors": []}
    edge_errors = shard_evidence(events, label="edge shard")["errors"]
    assert any(error.startswith("edge shard events hold no usable event") for error in edge_errors)


def test_shard_evidence_accepts_outcome_only_events_without_touched_or_covered(tmp_path):
    events = tmp_path / "outcomes"
    events.mkdir()
    (events / "verify-outcomes-0.jsonl").write_text(
        '{"event":"meta","capture":false,"trace":false}\n'
        '{"event":"start","nodeid":"tests/test_a.py::test_x","retry":0}\n'
        '{"event":"pass","nodeid":"tests/test_a.py::test_x","duration_s":0.1,"retry":0}\n',
        encoding="utf-8",
    )
    assert shard_evidence(events) == {"found": 1, "usable": 1, "errors": []}


def test_report_requires_both_outcome_and_edge_shard_evidence_when_provided(tmp_path):
    report = _report(tmp_path, edge_evidence={"found": 6, "usable": 6, "errors": []})
    assert report["status"] == "ok"
    assert report["edge_shards"] == {"expected": 6, "found": 6, "usable": 6}
    assert any("edge shards: usable 6/6" in line for line in summary_lines(report))

    missing = _report(tmp_path, edge_evidence={"found": 5, "usable": 5, "errors": []})
    assert missing["status"] == "incomplete"
    assert "expected 6 edge shard event files, found 5" in missing["errors"]

    empty = _report(
        tmp_path,
        edge_evidence={
            "found": 6,
            "usable": 5,
            "errors": ["edge shard events hold no usable event: verify-edges-5.jsonl"],
        },
    )
    assert empty["status"] == "incomplete"
    assert any("edge shard events hold no usable event" in error for error in empty["errors"])


def test_validate_codes_distinguishes_infra_failures_from_outcomes():
    assert validate_codes({"edges": "0", "evaluate": "4", "shadow": "3"}) == []
    assert validate_codes({"evaluate": "5", "shadow": "0"}) == []
    errors = validate_codes({"plan": "101", "evaluate": "missing", "shadow": "1"})
    assert any("infra step plan" in error for error in errors)
    assert any("evaluate" in error for error in errors)
    assert any("shadow" in error for error in errors)


def test_report_infra_code_or_legacy_error_is_incomplete(tmp_path):
    report = _report(tmp_path, codes={"plan": "1", "evaluate": "4", "shadow": "0"})
    assert report["status"] == "incomplete"
    assert any("infra step plan" in error for error in report["errors"])

    legacy_error_plan = dict(LEGACY_PLAN, error="selector exploded")
    report = build_report(
        events_summary=SUMMARY,
        edges=[],
        plan={"changed_files": [], "selected": []},
        evaluate={"verdict": "fail", "selected_count": 0},
        shadow={"planned_count": 0, "legacy_count": 0},
        legacy_plan=legacy_error_plan,
        codes={"evaluate": "4", "shadow": "0"},
        shards_expected=6,
        shards_found=6,
        observe_result="success",
        input_errors=[],
    )
    assert report["status"] == "incomplete"
    assert any("legacy selector error" in error for error in report["errors"])


def test_report_empty_shard_file_is_incomplete_via_main(tmp_path):
    out = tmp_path / "verify-shadow-out"
    _write_json(out / "events-summary.json", SUMMARY)
    _write_json(out / "legacy-plan.json", LEGACY_PLAN)
    _write_json(out / "dynamic-edges.json", [])
    _write_json(out / "plan.json", {"changed_files": [], "selected": []})
    _write_json(out / "evaluate.json", {"verdict": "fail", "selected_count": 0})
    _write_json(out / "shadow.json", {"planned_count": 0, "legacy_count": 2})
    (out / "codes.txt").parent.mkdir(parents=True, exist_ok=True)
    (out / "codes.txt").write_text("shards_found=6\nevaluate=4\nshadow=0\n", encoding="utf-8")
    events = tmp_path / "verify-events-in"
    events.mkdir()
    for shard in range(5):
        (events / f"verify-events-{shard}.jsonl").write_text(
            '{"event":"pass","nodeid":"tests/test_a.py::test_x","duration_s":1,"retry":0}\n',
            encoding="utf-8",
        )
    (events / "verify-events-5.jsonl").write_text("", encoding="utf-8")

    rc = main(
        [
            "report",
            "--events-summary",
            str(out / "events-summary.json"),
            "--edges",
            str(out / "dynamic-edges.json"),
            "--plan",
            str(out / "plan.json"),
            "--evaluate",
            str(out / "evaluate.json"),
            "--shadow",
            str(out / "shadow.json"),
            "--legacy-plan",
            str(out / "legacy-plan.json"),
            "--codes",
            str(out / "codes.txt"),
            "--events-dir",
            str(events),
            "--output",
            str(out / "verify-shadow-report.json"),
        ]
    )
    assert rc == 0
    report = json.loads((out / "verify-shadow-report.json").read_text())
    assert report["status"] == "incomplete"
    assert report["shards"] == {"expected": 6, "found": 6, "usable": 5, "observe_result": "unknown"}
    assert any("no usable event" in error for error in report["errors"])


def test_main_prepare_write_failure_still_exits_zero(tmp_path):
    summary = _write_json(tmp_path / "events-summary.json", SUMMARY)
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("x", encoding="utf-8")
    rc = main(
        [
            "prepare",
            "--events-summary",
            str(summary),
            "--out-dir",
            str(blocker),
        ]
    )
    assert rc == 0


def test_main_report_output_write_failure_still_exits_zero(tmp_path):
    out = tmp_path / "verify-shadow-out"
    _write_json(out / "events-summary.json", SUMMARY)
    _write_json(out / "dynamic-edges.json", [])
    _write_json(out / "plan.json", {"changed_files": [], "selected": []})
    _write_json(out / "evaluate.json", {"verdict": "fail", "selected_count": 0})
    _write_json(out / "shadow.json", {"planned_count": 0, "legacy_count": 0})
    (out / "codes.txt").write_text("shards_found=6\n", encoding="utf-8")
    blocker = tmp_path / "blocked"
    blocker.write_text("x", encoding="utf-8")

    rc = main(
        [
            "report",
            "--events-summary",
            str(out / "events-summary.json"),
            "--edges",
            str(out / "dynamic-edges.json"),
            "--plan",
            str(out / "plan.json"),
            "--evaluate",
            str(out / "evaluate.json"),
            "--shadow",
            str(out / "shadow.json"),
            "--codes",
            str(out / "codes.txt"),
            "--output",
            str(blocker / "verify-shadow-report.json"),
        ]
    )
    assert rc == 0


def test_prepare_full_legacy_plan_selects_every_known_nodeid(tmp_path):
    full = {"mode": "full", "selected": {"tests/test_a.py": ["full"], "tests/test_b.py": ["full"]}}
    prepare(SUMMARY, full, tmp_path)
    # Full legacy mode selects every known nodeid - known still excludes
    # the skipped one, so skips are never legacy escapes either.
    assert (tmp_path / "legacy.txt").read_text().splitlines() == [
        "tests/test_a.py::test_x",
        "tests/test_a.py::test_y",
        "tests/test_b.py::TestThing::test_z",
    ]


def test_prepare_excludes_conflicted_from_known(tmp_path):
    summary = dict(
        SUMMARY,
        passed_nodeids=[],
        conflicted_nodeids=["tests/test_a.py::test_x"],
    )
    record = prepare(summary, LEGACY_PLAN, tmp_path)
    assert "tests/test_a.py::test_x" not in (tmp_path / "known.txt").read_text().splitlines()
    assert record["excluded_count"] == 2  # the skip plus the conflict


def test_prepare_empty_summary_writes_empty_lists(tmp_path):
    record = prepare({}, {}, tmp_path)
    assert record["known_count"] == 0
    assert (tmp_path / "known.txt").read_text() == ""
    assert (tmp_path / "ground-truth.txt").read_text() == ""


def test_legacy_selected_files_accepts_dict_and_list_shapes():
    assert legacy_selected_files({"selected": {"a.py": ["x"]}}) == {"a.py"}
    assert legacy_selected_files({"selected": ["a.py", "b.py"]}) == {"a.py", "b.py"}
    assert legacy_selected_files({}) == set()
    assert legacy_selected_files({"selected": 3}) == set()


def test_report_agreement_pass_only_when_no_ground_truth_failures(tmp_path):
    report = _report(tmp_path)
    assert report["status"] == "ok"
    # Verdict fail with one ground-truth failure agrees.
    assert report["agreement"] == {
        "verdict": "fail",
        "ground_truth_failed_count": 1,
        "result": "agree",
    }
    assert report["events"]["failed_nodeids"] == ["tests/test_a.py::test_y"]
    assert report["shadow"]["escape_rate"] == 0.0

    clean = dict(SUMMARY, failed_nodeids=[])
    report = _report(tmp_path, summary=clean, verdict="pass")
    assert report["agreement"]["result"] == "agree"

    # A pass while ground truth failed is a disagreement, never hidden.
    report = _report(tmp_path, verdict="pass")
    assert report["agreement"]["result"] == "disagree"

    # Indeterminate is its own bucket, never counted as agreement.
    report = _report(tmp_path, verdict="indeterminate")
    assert report["agreement"]["result"] == "indeterminate"


def test_report_marks_missing_shards_and_inputs_incomplete(tmp_path):
    report = _report(tmp_path, errors=["evaluate missing"])
    assert report["status"] == "incomplete"
    assert "evaluate missing" in report["errors"]

    report = build_report(
        events_summary=SUMMARY,
        edges=[],
        plan={},
        evaluate={},
        shadow={},
        legacy_plan={},
        codes={},
        shards_expected=6,
        shards_found=4,
        observe_result="failure",
        input_errors=[],
    )
    assert report["status"] == "incomplete"
    assert any("expected 6 shard" in error for error in report["errors"])
    assert report["shadow"] is None


def test_report_escapes_come_from_the_rust_shadow_report(tmp_path):
    shadow = {
        "planned_count": 3,
        "legacy_count": 9,
        "ground_truth_failed_count": 2,
        "escape_rate": 0.5,
        "legacy_escape_rate": 0.0,
        "escapes": ["tests/test_a.py::test_y"],
        "legacy_escapes": [],
    }
    report = _report(tmp_path, shadow=shadow)
    assert report["shadow"]["escapes"] == ["tests/test_a.py::test_y"]
    assert report["shadow"]["escape_rate"] == 0.5
    assert report["shadow"]["legacy_escape_rate"] == 0.0
    assert report["codes"] == {"evaluate": "4", "shadow": "0"}


def _report_with_plan(tmp_path, plan, shadow=None):
    return build_report(
        events_summary=SUMMARY,
        edges=[],
        plan=plan,
        evaluate={"verdict": "fail", "selected_count": plan["selected"].__len__()},
        shadow=shadow
        if shadow is not None
        else {
            "planned_count": 1,
            "canary_count": 1,
            "selected_count": 2,
            "legacy_count": 3,
            "ground_truth_failed_count": 1,
            "escape_rate": 1.0,
            "legacy_escape_rate": 0.0,
            "escapes": ["tests/test_a.py::test_y"],
            "canary_caught": ["tests/test_a.py::test_y"],
            "canary_selected": ["tests/test_a.py::test_y"],
            "legacy_escapes": [],
        },
        legacy_plan=LEGACY_PLAN,
        codes={"evaluate": "4", "shadow": "3"},
        shards_expected=6,
        shards_found=6,
        observe_result="success",
        input_errors=[],
    )


def test_report_selection_breakdown_separates_canary_from_tia_rate(tmp_path):
    plan = {
        "changed_files": ["src/foo.py"],
        "selected": [
            {"nodeid": "tests/test_a.py::test_x", "sources": ["dynamic"]},
            {"nodeid": "tests/test_a.py::test_y", "sources": ["canary"]},
        ],
    }
    report = _report_with_plan(tmp_path, plan)
    selection = report["selection"]
    assert selection["known_count"] == 3
    assert selection["selected_count"] == 2
    assert selection["selected_count_excluding_canary"] == 1
    assert selection["canary_selected_count"] == 1
    assert selection["selection_rate_excluding_canary"] == pytest.approx(1 / 3)
    assert selection["selection_rate_including_canary"] == pytest.approx(2 / 3)
    lines = summary_lines(report)
    assert any("rate excluding canary 0.333" in line for line in lines)
    assert any("canary=1" in line for line in lines)


def test_report_canary_caught_failure_is_reported_and_counted_as_tia_escape(tmp_path):
    plan = {
        "changed_files": ["src/foo.py"],
        "selected": [
            {"nodeid": "tests/test_a.py::test_x", "sources": ["dynamic"]},
            {"nodeid": "tests/test_a.py::test_y", "sources": ["canary"]},
        ],
    }
    report = _report_with_plan(tmp_path, plan)
    shadow = report["shadow"]
    assert shadow["planned_count"] == 1
    assert shadow["canary_count"] == 1
    assert shadow["selected_count"] == 2
    assert shadow["escapes"] == ["tests/test_a.py::test_y"]
    assert shadow["canary_caught"] == ["tests/test_a.py::test_y"]
    assert shadow["canary_caught_count"] == 1
    assert shadow["canary_selected"] == ["tests/test_a.py::test_y"]
    assert shadow["escape_rate"] == 1.0
    assert any("canary_caught=1" in line for line in summary_lines(report))


def test_report_defensively_surfaces_canary_caught_not_in_escapes(tmp_path):
    plan = {
        "changed_files": ["src/foo.py"],
        "selected": [{"nodeid": "tests/test_a.py::test_x", "sources": ["dynamic"]}],
    }
    shadow = {
        "planned_count": 1,
        "canary_count": 1,
        "selected_count": 2,
        "legacy_count": 3,
        "ground_truth_failed_count": 2,
        "escape_rate": 0.0,
        "legacy_escape_rate": 0.0,
        "escapes": [],
        "canary_caught": ["tests/test_a.py::test_y"],
        "legacy_escapes": [],
    }
    report = _report_with_plan(tmp_path, plan, shadow)
    assert report["shadow"]["escapes"] == ["tests/test_a.py::test_y"]
    assert report["shadow"]["escape_rate"] == 0.5


def test_report_true_tia_escape_stays_separate_from_canary(tmp_path):
    plan = {
        "changed_files": ["src/foo.py"],
        "selected": [{"nodeid": "tests/test_a.py::test_x", "sources": ["dynamic"]}],
    }
    shadow = {
        "planned_count": 1,
        "canary_count": 1,
        "selected_count": 2,
        "legacy_count": 3,
        "ground_truth_failed_count": 2,
        "escape_rate": 0.5,
        "legacy_escape_rate": 0.0,
        "escapes": ["tests/test_unknown.py::test_z"],
        "canary_caught": [],
        "canary_selected": ["tests/test_b.py::TestThing::test_z"],
        "legacy_escapes": [],
    }
    report = _report_with_plan(tmp_path, plan, shadow)
    assert report["shadow"]["escapes"] == ["tests/test_unknown.py::test_z"]
    assert report["shadow"]["canary_caught"] == []
    assert report["shadow"]["escape_rate"] == 0.5


def test_selection_breakdown_accepts_legacy_plan_fixture_without_sources():
    plan = {
        "changed_files": [],
        "selected": [{"nodeid": "tests/test_a.py::test_x"}],
    }
    selection = selection_breakdown(plan, SUMMARY)
    assert selection["selected_count"] == 1
    assert selection["canary_selected_count"] == 0
    assert selection["selected_count_excluding_canary"] == 1


def _selection_report(excluding, including, *, status="ok", known_count=3):
    return {
        "status": status,
        "selection": {
            "known_count": known_count,
            "selection_rate_excluding_canary": excluding,
            "selection_rate_including_canary": including,
        },
    }


def test_median_selection_rate_excludes_and_includes_canary():
    reports = [
        _selection_report(0.2, 0.3),
        _selection_report(0.4, 0.5),
        _selection_report(0.6, 0.7),
    ]
    assert median_selection_rate(reports) == pytest.approx(0.4)
    assert median_selection_rate(reports, include_canary=True) == pytest.approx(0.5)
    assert median_selection_rate([]) is None
    assert median_selection_rate([{"selection": None}]) is None


def test_median_selection_rate_ignores_incomplete_error_and_empty_known_reports():
    reports = [
        _selection_report(0.2, 0.3),
        _selection_report(0.4, 0.5),
        _selection_report(0.0, 0.0, status="incomplete"),
        _selection_report(0.0, 0.0, status="error"),
        _selection_report(0.0, 0.0, known_count=0),
    ]
    assert median_selection_rate(reports) == pytest.approx(0.3)
    assert median_selection_rate(reports, include_canary=True) == pytest.approx(0.4)


def test_selection_breakdown_counts_mixed_sources_as_tia_and_excludes_outside_known():
    plan = {
        "changed_files": ["src/foo.py"],
        "selected": [
            {"nodeid": "tests/test_a.py::test_x", "sources": ["dynamic", "canary"]},
            {"nodeid": "tests/test_a.py::test_y", "sources": ["canary"]},
            {"nodeid": "tests/test_b.py::test_skip", "sources": ["dynamic"]},
        ],
    }
    selection = selection_breakdown(plan, SUMMARY)
    assert selection["known_count"] == 3
    assert selection["selected_count"] == 2
    assert selection["selected_count_excluding_canary"] == 1
    assert selection["canary_selected_count"] == 1
    assert selection["selected_outside_known_count"] == 1
    assert selection["selection_rate_excluding_canary"] == pytest.approx(1 / 3)
    assert selection["selection_rate_including_canary"] == pytest.approx(2 / 3)


def test_report_legacy_shadow_payload_without_canary_fields_stays_compatible(tmp_path):
    plan = {
        "changed_files": ["src/foo.py"],
        "selected": [{"nodeid": "tests/test_a.py::test_x"}],
    }
    shadow = {
        "planned_count": 1,
        "legacy_count": 2,
        "ground_truth_failed_count": 3,
        "escape_rate": 0.0,
        "legacy_escape_rate": 0.0,
        "escapes": [],
        "legacy_escapes": [],
    }
    report = _report_with_plan(tmp_path, plan, shadow)
    assert report["shadow"]["planned_count"] == 1
    assert report["shadow"]["canary_count"] == 0
    assert report["shadow"]["selected_count"] == 1
    assert report["shadow"]["canary_caught"] == []
    assert report["shadow"]["canary_caught_count"] == 0
    assert report["shadow"]["canary_selected"] == []
    assert report["shadow"]["escape_rate"] == 0.0


def test_report_defensive_canary_escape_without_positive_failure_count_uses_worst_case_rate(tmp_path):
    plan = {"changed_files": ["src/foo.py"], "selected": []}
    shadow = {
        "planned_count": 0,
        "legacy_count": 0,
        "ground_truth_failed_count": 0,
        "escape_rate": 0.9,
        "legacy_escape_rate": 0.0,
        "escapes": [],
        "canary_caught": ["tests/test_a.py::test_y"],
        "legacy_escapes": [],
    }
    report = _report_with_plan(tmp_path, plan, shadow)
    assert report["shadow"]["escapes"] == ["tests/test_a.py::test_y"]
    assert report["shadow"]["escape_rate"] == 1.0


def test_report_defensive_canary_escape_with_inconsistent_failure_count_is_clamped(tmp_path):
    plan = {"changed_files": ["src/foo.py"], "selected": []}
    shadow = {
        "planned_count": 0,
        "legacy_count": 0,
        "ground_truth_failed_count": 2,
        "escape_rate": 0.9,
        "legacy_escape_rate": 0.0,
        "escapes": ["tests/test_b.py::test_z"],
        "canary_caught": ["tests/test_a.py::test_y", "tests/test_a.py::test_x"],
        "legacy_escapes": [],
    }
    report = _report_with_plan(tmp_path, plan, shadow)
    assert report["shadow"]["escapes"] == [
        "tests/test_a.py::test_x",
        "tests/test_a.py::test_y",
        "tests/test_b.py::test_z",
    ]
    assert report["shadow"]["escape_rate"] == 1.0


def test_selection_breakdown_deduplicates_selected_and_known_entries():
    plan = {
        "changed_files": ["src/foo.py"],
        "selected": [
            {"nodeid": "tests/test_a.py::test_x", "sources": ["dynamic"]},
            {"nodeid": "tests/test_a.py::test_x", "sources": ["dynamic"]},
            {"nodeid": "tests/test_a.py::test_y", "sources": ["canary"]},
            {"nodeid": "tests/test_a.py::test_y", "sources": ["dynamic"]},
        ],
    }
    summary = dict(SUMMARY, terminal_nodeids=SUMMARY["terminal_nodeids"] + ["tests/test_a.py::test_x"])
    selection = selection_breakdown(plan, summary)
    assert selection["known_count"] == 3
    assert selection["selected_count"] == 2
    assert selection["selected_count_excluding_canary"] == 2
    assert selection["canary_selected_count"] == 0
    assert selection["selection_rate_excluding_canary"] == pytest.approx(2 / 3)


def test_selection_breakdown_duplicate_tia_then_canary_stays_tia():
    plan = {
        "changed_files": ["src/foo.py"],
        "selected": [
            {"nodeid": "tests/test_a.py::test_x", "sources": ["dynamic"]},
            {"nodeid": "tests/test_a.py::test_x", "sources": ["canary"]},
            {"nodeid": "tests/test_a.py::test_y", "sources": ["dynamic"]},
            {"nodeid": "tests/test_a.py::test_y", "sources": ["canary"]},
        ],
    }
    selection = selection_breakdown(plan, SUMMARY)
    assert selection["known_count"] == 3
    assert selection["selected_count"] == 2
    assert selection["selected_count_excluding_canary"] == 2
    assert selection["canary_selected_count"] == 0
    assert selection["selection_rate_excluding_canary"] == pytest.approx(2 / 3)
    assert selection["selection_rate_including_canary"] == pytest.approx(2 / 3)


def test_median_selection_rate_ignores_non_finite_and_out_of_range_rates():
    reports = [
        _selection_report(0.2, 0.3),
        _selection_report(float("nan"), float("nan")),
        _selection_report(1.5, -0.1),
    ]
    reports[1]["selection"]["selection_rate_excluding_canary"] = float("nan")
    reports[2]["selection"]["selection_rate_excluding_canary"] = 1.5
    assert median_selection_rate(reports) == pytest.approx(0.2)
    assert median_selection_rate([_selection_report(1.2, 0.0)]) is None


def _write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def test_main_report_never_fails_on_garbage_inputs(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))
    out = tmp_path / "verify-shadow-out"
    out.mkdir()
    (out / "events-summary.json").write_text("{not json", encoding="utf-8")
    (out / "dynamic-edges.json").write_text("[]", encoding="utf-8")
    (out / "plan.json").write_text("{}", encoding="utf-8")
    (out / "evaluate.json").write_text("{}", encoding="utf-8")
    (out / "shadow.json").write_text("{}", encoding="utf-8")
    (out / "codes.txt").write_text("shards_found=0\nevaluate=missing\n", encoding="utf-8")

    rc = main(
        [
            "report",
            "--events-summary",
            str(out / "events-summary.json"),
            "--edges",
            str(out / "dynamic-edges.json"),
            "--plan",
            str(out / "plan.json"),
            "--evaluate",
            str(out / "evaluate.json"),
            "--shadow",
            str(out / "shadow.json"),
            "--codes",
            str(out / "codes.txt"),
            "--shards-found",
            "0",
            "--output",
            str(out / "verify-shadow-report.json"),
        ]
    )

    assert rc == 0
    report = json.loads((out / "verify-shadow-report.json").read_text())
    assert report["status"] == "incomplete"
    assert report["errors"]
    assert "verify nightly shadow" in (tmp_path / "summary.md").read_text()


def test_main_prepare_and_report_round_trip(tmp_path):
    out = tmp_path / "verify-shadow-out"
    _write_json(out / "events-summary.json", SUMMARY)
    _write_json(out / "legacy-plan.json", LEGACY_PLAN)
    _write_json(
        out / "dynamic-edges.json",
        [{"nodeid": "tests/test_a.py::test_x", "touched": ["src/foo.py"]}],
    )
    _write_json(out / "plan.json", {"changed_files": ["src/foo.py"], "selected": []})
    _write_json(out / "evaluate.json", {"verdict": "fail", "selected_count": 0})
    _write_json(out / "shadow.json", {"planned_count": 0, "legacy_count": 2})
    (out / "codes.txt").write_text("shards_found=6\nshadow=0\n", encoding="utf-8")

    assert (
        main(
            [
                "prepare",
                "--events-summary",
                str(out / "events-summary.json"),
                "--legacy-plan",
                str(out / "legacy-plan.json"),
                "--out-dir",
                str(out),
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "report",
                "--events-summary",
                str(out / "events-summary.json"),
                "--edges",
                str(out / "dynamic-edges.json"),
                "--plan",
                str(out / "plan.json"),
                "--evaluate",
                str(out / "evaluate.json"),
                "--shadow",
                str(out / "shadow.json"),
                "--legacy-plan",
                str(out / "legacy-plan.json"),
                "--codes",
                str(out / "codes.txt"),
                "--shards-found",
                "6",
                "--output",
                str(out / "verify-shadow-report.json"),
            ]
        )
        == 0
    )
    report = json.loads((out / "verify-shadow-report.json").read_text())
    assert report["status"] == "ok"
    assert report["agreement"]["result"] == "agree"
