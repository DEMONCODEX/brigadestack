import json
from pathlib import Path

import pytest

from scripts import ci_pytest_shard, ci_shard_plan

ROOT = Path(__file__).resolve().parents[1]


def _write_jsonl(path: Path, records: list[object]) -> Path:
    lines = [record if isinstance(record, str) else json.dumps(record) for record in records]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_lpt_balancing_is_deterministic_with_nodeid_tie_break():
    weights = {
        "tests/test_z.py::test_heavy_a": 10.0,
        "tests/test_a.py::test_heavy_b": 10.0,
        "tests/test_b.py::test_med_1": 6.0,
        "tests/test_c.py::test_med_2": 6.0,
        "tests/test_d.py::test_small_1": 4.0,
        "tests/test_e.py::test_small_2": 4.0,
    }
    first = ci_shard_plan.build_shard_plan(weights, shard_count=2)
    second = ci_shard_plan.build_shard_plan(dict(reversed(list(weights.items()))), shard_count=2)

    assert first == second
    assert first["schema"] == ci_pytest_shard.SHARD_PLAN_SCHEMA
    assert first["shard_count"] == 2
    # Equal-weight heavy tests break ties lexicographically by nodeid: test_a -> shard 0, test_z -> shard 1.
    assert first["assignments"]["tests/test_a.py::test_heavy_b"] == 0
    assert first["assignments"]["tests/test_z.py::test_heavy_a"] == 1
    assert first["summary"]["min_shard_seconds"] == pytest.approx(20.0)
    assert first["summary"]["max_shard_seconds"] == pytest.approx(20.0)
    assert first["summary"]["spread_seconds"] == pytest.approx(0.0)
    assert first["digest"] == ci_pytest_shard.compute_plan_digest(
        schema=first["schema"],
        shard_count=2,
        assignments=first["assignments"],
    )


def test_aggregation_handles_retries_duplicates_outliers_and_missing_durations(tmp_path):
    run1 = _write_jsonl(
        tmp_path / "run1.jsonl",
        [
            # Flaky test: attempt 1 failed quickly, attempt 2 passed in 4.0s -> prefer passing attempt 2.
            {"nodeid": "tests/t.py::test_flaky", "outcome": "failed", "attempt": 1, "duration_seconds": 0.2},
            {"nodeid": "tests/t.py::test_flaky", "outcome": "passed", "attempt": 2, "duration_seconds": 4.0},
            # Duplicate identical attempt within one file -> median of [2.0, 6.0] = 4.0.
            {"nodeid": "tests/t.py::test_dup", "outcome": "passed", "attempt": 1, "duration_seconds": 2.0},
            {"nodeid": "tests/t.py::test_dup", "outcome": "passed", "attempt": 1, "duration_seconds": 6.0},
            # Missing / invalid / negative durations clamp to 0.0.
            {"nodeid": "tests/t.py::test_missing", "outcome": "passed", "attempt": 1},
            {"nodeid": "tests/t.py::test_neg", "outcome": "passed", "attempt": 1, "duration_seconds": -3.5},
            # Non-terminal RFC events and malformed JSON lines are ignored cleanly.
            {"event": "start", "nodeid": "tests/t.py::test_rfc"},
            {"event": "pass", "nodeid": "tests/t.py::test_rfc", "duration_s": 1.5, "retry": 0},
            "not-json-at-all",
            {"nodeid": "", "duration_seconds": 99.0},
            # Outlier in run 1.
            {"nodeid": "tests/t.py::test_outlier", "outcome": "passed", "attempt": 1, "duration_seconds": 120.0},
        ],
    )
    run2 = _write_jsonl(
        tmp_path / "run2.jsonl",
        [
            {"nodeid": "tests/t.py::test_outlier", "outcome": "passed", "attempt": 1, "duration_seconds": 5.0},
        ],
    )
    run3 = _write_jsonl(
        tmp_path / "run3.jsonl",
        [
            {"nodeid": "tests/t.py::test_outlier", "outcome": "passed", "attempt": 1, "duration_seconds": 6.0},
        ],
    )

    agg = ci_shard_plan.aggregate_nodeid_durations([run1, run2, run3], outlier_cap_seconds=5.5)
    assert agg.weights["tests/t.py::test_flaky"] == pytest.approx(4.0)
    assert agg.weights["tests/t.py::test_dup"] == pytest.approx(4.0)
    assert agg.weights["tests/t.py::test_missing"] == pytest.approx(0.0)
    assert agg.weights["tests/t.py::test_neg"] == pytest.approx(0.0)
    assert agg.weights["tests/t.py::test_rfc"] == pytest.approx(1.5)
    # Median of [120.0, 5.0, 6.0] is 6.0, capped to 5.5 by outlier_cap_seconds.
    assert agg.weights["tests/t.py::test_outlier"] == pytest.approx(5.5)
    assert agg.capped_nodeids == 1
    assert agg.skipped_lines == 2
    assert agg.missing_duration_events == 2


def test_min_duration_omits_fast_nodeids_and_preseeds_hash_loads():
    weights = {
        "tests/t.py::test_slow_1": 10.0,
        "tests/t.py::test_slow_2": 10.0,
        "tests/t.py::test_fast_1": 0.2,
        "tests/t.py::test_fast_2": 0.3,
    }
    plan = ci_shard_plan.build_shard_plan(weights, shard_count=2, min_duration_seconds=0.5)
    assert set(plan["assignments"]) == {"tests/t.py::test_slow_1", "tests/t.py::test_slow_2"}
    assert plan["summary"]["pinned_nodeids"] == 2
    assert plan["summary"]["fallback_nodeids"] == 2
    assert plan["summary"]["total_estimated_seconds"] == pytest.approx(20.5)
    assert sum(shard["fallback_count"] for shard in plan["shards"]) == 2
    assert sum(shard["pinned_count"] for shard in plan["shards"]) == 2


def test_cli_generates_and_verifies_plan_from_directory(tmp_path):
    events_dir = tmp_path / "events"
    events_dir.mkdir()
    _write_jsonl(
        events_dir / "shard-0.jsonl",
        [
            {"nodeid": "tests/a.py::test_1", "outcome": "passed", "attempt": 1, "duration_seconds": 3.0},
            {"nodeid": "tests/a.py::test_2", "outcome": "passed", "attempt": 1, "duration_seconds": 1.0},
        ],
    )
    _write_jsonl(
        events_dir / "shard-1.jsonl",
        [
            {"nodeid": "tests/b.py::test_3", "outcome": "passed", "attempt": 1, "duration_seconds": 2.0},
            {"nodeid": "tests/b.py::test_4", "outcome": "passed", "attempt": 1, "duration_seconds": 2.0},
        ],
    )
    out = tmp_path / "plan.json"
    rc = ci_shard_plan.main(["--shard-count", "2", "--output", str(out), str(events_dir)])
    assert rc == 0
    assert out.is_file()

    verify_rc = ci_shard_plan.main(["--shard-count", "2", "--verify", str(out)])
    assert verify_rc == 0

    wrong_count_rc = ci_shard_plan.main(["--shard-count", "3", "--verify", str(out)])
    assert wrong_count_rc == 2


def test_exclude_regex_keeps_matching_nodeids_on_hash_fallback():
    weights = {
        "tests/test_keep.py::test_heavy": 5.0,
        "tests/test_skip.py::test_secret_param[token]": 4.0,
        "tests/test_other.py::test_medium": 3.0,
    }
    plan = ci_shard_plan.build_shard_plan(
        weights,
        shard_count=2,
        min_duration_seconds=0.5,
        exclude_patterns=[r"test_skip\.py::"],
    )
    assert "tests/test_skip.py::test_secret_param[token]" not in plan["assignments"]
    assert set(plan["assignments"]) == {
        "tests/test_keep.py::test_heavy",
        "tests/test_other.py::test_medium",
    }
    assert plan["summary"]["pinned_nodeids"] == 2
    assert plan["summary"]["fallback_nodeids"] == 1
    assert plan["summary"]["total_estimated_seconds"] == pytest.approx(12.0)


def test_checked_in_shard_plan_is_valid_for_six_shards():
    plan_path = ROOT / "scripts/ci_shard_plan.json"
    assert plan_path.is_file()
    loaded = ci_pytest_shard.load_shard_plan(plan_path, expected_shard_count=6)
    assert loaded.shard_count == 6
    assert len(loaded.assignments) > 0
