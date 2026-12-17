"""Tests for scripts/verify_latency_bench.py fixture execution and report parsing."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load_bench() -> ModuleType:
    path = ROOT / "scripts" / "verify_latency_bench.py"
    spec = importlib.util.spec_from_file_location("verify_latency_bench", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


bench = _load_bench()


def test_percentile_and_summarize_samples() -> None:
    assert bench.percentile([10.0, 20.0, 30.0, 40.0, 50.0], 50.0) == 30.0
    assert bench.percentile([10.0, 20.0, 30.0, 40.0, 50.0], 95.0) == 50.0
    assert bench.percentile([42.0], 50.0) == 42.0
    with pytest.raises(ValueError):
        bench.percentile([], 50.0)

    passing = bench.summarize_samples([12.0, 15.0, 18.0], target_ms=100.0)
    assert passing["count"] == 3
    assert passing["p50_ms"] == 15.0
    assert passing["p95_ms"] == 18.0
    assert passing["p50_pass"] is True
    assert passing["p95_pass"] is True
    assert passing["passed"] is True

    failing = bench.summarize_samples([20.0, 150.0], target_ms=100.0)
    assert failing["p50_pass"] is True
    assert failing["p95_pass"] is False
    assert failing["passed"] is False


def test_daemon_benchmark_skips_cleanly_when_binary_missing() -> None:
    result = bench.benchmark_daemon(verify_bin=None, mode="fixture", samples=2, warmup=0)
    assert result["status"] == "skipped"
    assert result["passed"] is None
    assert "not found" in result["reason"]


def test_find_verify_binary_resolves_relative_current_dir_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_bin = tmp_path / "brigade-verify"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    resolved = bench.find_verify_binary(Path("./brigade-verify"))
    assert resolved == fake_bin.resolve()
    assert resolved.is_absolute()


def test_fixture_dag_benchmark_produces_valid_report() -> None:
    result = bench.benchmark_verify_focused_dag(mode="fixture", samples=2, fixture_files=20)
    assert result["status"] == "ok"
    assert result["mode"] == "fixture"
    assert result["node_count"] == 6
    assert result["serial"]["count"] == 2
    assert result["dag_cold"]["count"] == 2
    assert result["dag_cached"]["count"] == 2
    assert result["dag_cached"]["cache_hits"] == 6
    assert result["dag_cached"]["cache_misses"] == 0
    assert result["speedup_cold_vs_serial"] > 0
    assert result["speedup_cached_vs_serial"] > 0


def test_cli_fixture_json_report_and_non_failing_mode(tmp_path: Path) -> None:
    out_path = tmp_path / "bench-report.json"
    completed = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/verify_latency_bench.py"),
            "--mode",
            "fixture",
            "--suite",
            "dag",
            "--dag-samples",
            "2",
            "--fixture-files",
            "15",
            "--json-out",
            str(out_path),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert out_path.is_file()
    report = json.loads(out_path.read_text(encoding="utf-8"))
    assert report["schema_version"] == 1
    assert report["mode"] == "fixture"
    assert report["suite"] == "dag"
    assert report["targets_ms"]["daemon_refresh_plan"] == 100.0
    assert report["targets_ms"]["dag_cached"] == 2000.0
    assert report["targets_ms"]["dag_cold"] == 6000.0
    assert report["verify_focused_dag"]["dag_cached"]["cache_hits"] == 6
    assert "verify-focused static checks" in completed.stdout


def test_cli_fail_on_target_miss_flag(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def _fake_run_benchmark(**_kwargs: object) -> dict[str, object]:
        return {
            "schema_version": 1,
            "generated_at_utc": "2026-12-17T00:00:00Z",
            "mode": "fixture",
            "suite": "daemon",
            "environment": {"platform": "test", "python": "3.11", "cpu_count": 4},
            "targets_ms": {"daemon_refresh_plan": 100.0, "dag_cached": 2000.0, "dag_cold": 6000.0},
            "daemon": {
                "status": "ok",
                "mode": "fixture",
                "transport": "stdio",
                "snapshot_files": 10,
                "last_hashed_in_scan": 1,
                "last_reused_in_scan": 9,
                "p50_ms": 120.0,
                "p95_ms": 150.0,
                "target_ms": 100.0,
                "passed": False,
            },
            "all_measured_targets_passed": False,
        }

    monkeypatch.setattr(bench, "run_benchmark", _fake_run_benchmark)
    out = tmp_path / "r.json"
    # Non-failing mode (default) returns 0 even when target misses
    assert bench.main(["--json-out", str(out)]) == 0
    # Strict mode returns 1
    assert bench.main(["--fail-on-target-miss", "--json-out", str(out)]) == 1


@pytest.mark.parametrize("transport", ["stdio", "tcp"])
def test_fixture_daemon_benchmark_when_binary_available(transport: str) -> None:
    verify_bin = bench.find_verify_binary()
    if verify_bin is None:
        pytest.skip("brigade-verify binary not built")
    result = bench.benchmark_daemon(
        verify_bin=verify_bin,
        mode="fixture",
        samples=3,
        warmup=1,
        fixture_files=40,
        transport=transport,
    )
    assert result["status"] == "ok"
    assert result["transport"] == transport
    assert result["count"] == 3
    assert result["last_hashed_in_scan"] == 1
    assert result["last_reused_in_scan"] >= 40
    assert result["p50_ms"] > 0
    assert result["p95_ms"] >= result["p50_ms"]
