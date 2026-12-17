import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from scripts import ci_pytest_shard
from tests._posix import requires_process_groups

ROOT = Path(__file__).resolve().parents[1]


def test_shard_assignment_is_stable_disjoint_and_exhaustive():
    nodeids = [f"tests/test_{number}.py::test_{number}" for number in range(200)]
    first = [
        [nodeid for nodeid in nodeids if ci_pytest_shard.shard_for_nodeid(nodeid, 4) == index] for index in range(4)
    ]
    second = [
        [nodeid for nodeid in nodeids if ci_pytest_shard.shard_for_nodeid(nodeid, 4) == index] for index in range(4)
    ]
    flattened = [nodeid for shard in first for nodeid in shard]
    assert first == second
    assert sorted(flattened) == sorted(nodeids)
    assert len(flattened) == len(set(flattened))
    assert all(first)


@pytest.mark.parametrize(("index", "count"), [(-1, 4), (4, 4), (0, 0)])
def test_shard_plugin_rejects_invalid_coordinates(index, count):
    with pytest.raises(ValueError, match="shard index"):
        ci_pytest_shard.ShardPlugin(index=index, count=count)


def test_main_forwards_verify_no_trace_to_shard_args(monkeypatch, tmp_path):
    recorded = {}

    def fake_main(args):
        recorded["args"] = args
        return 0

    monkeypatch.setattr(ci_pytest_shard.pytest, "main", fake_main)
    events = tmp_path / "outcomes.jsonl"
    result = ci_pytest_shard.main(
        [
            "--shard-index",
            "1",
            "--shard-count",
            "4",
            "--verify-events-out",
            str(events),
            "--verify-no-trace",
            "--",
            "-q",
        ]
    )
    assert result == 0
    assert f"--ci-verify-events-out={events.resolve()}" in recorded["args"]
    assert "--ci-verify-no-trace" in recorded["args"]

    recorded.clear()
    ci_pytest_shard.main(["--shard-index", "1", "--shard-count", "4", "--verify-events-out", str(events), "--", "-q"])
    assert "--ci-verify-no-trace" not in recorded["args"]
    assert "--ci-verify-outcomes-only" not in recorded["args"]

    recorded.clear()
    ci_pytest_shard.main(
        [
            "--shard-index",
            "1",
            "--shard-count",
            "4",
            "--verify-events-out",
            str(events),
            "--verify-outcomes-only",
            "--",
            "-q",
        ]
    )
    assert "--ci-verify-outcomes-only" in recorded["args"]
    assert "--ci-verify-no-trace" not in recorded["args"]


def test_main_loads_selector_as_plugin_and_forwards_pytest_arguments(monkeypatch, tmp_path):
    recorded = {}

    def fake_main(args):
        recorded["args"] = args
        return 17

    monkeypatch.setattr(ci_pytest_shard.pytest, "main", fake_main)
    result_json = tmp_path / "shard.json"
    result = ci_pytest_shard.main(
        ["--shard-index", "2", "--shard-count", "4", "--result-json", str(result_json), "--", "-q", "tests/x.py"]
    )
    assert result == 17
    assert recorded["args"] == [
        "-p",
        "ci_pytest_shard",
        "--ci-shard-index=2",
        "--ci-shard-count=4",
        f"--ci-shard-result-json={result_json.resolve()}",
        "-q",
        "tests/x.py",
    ]


@pytest.mark.parametrize("workers", [None, "2"])
def test_shard_runs_exactly_its_selection_serially_and_under_xdist(tmp_path, workers):
    if workers is not None:
        pytest.importorskip("xdist")
    suite = tmp_path / "test_probe.py"
    suite.write_text(
        "import os, pathlib, pytest\n"
        "@pytest.mark.parametrize('case', range(40))\n"
        "def test_case(case, request):\n"
        "    ran = pathlib.Path(os.environ['SHARD_PROBE_DIR'])\n"
        "    (ran / str(case)).write_text(request.node.nodeid)\n"
    )
    ran = tmp_path / "ran"
    ran.mkdir()
    result_json = tmp_path / "shard.json"
    command = [
        sys.executable,
        str(ROOT / "scripts/ci_pytest_shard.py"),
        "--shard-index",
        "1",
        "--shard-count",
        "4",
        "--result-json",
        str(result_json),
        "--",
        "-q",
        "-p",
        "no:cacheprovider",
        "--rootdir",
        str(tmp_path),
        "-c",
        str(tmp_path / "pytest.ini"),
        str(suite),
    ]
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    if workers is not None:
        command[command.index("--") + 1 : command.index("--") + 1] = ["-n", workers]
    result = subprocess.run(
        command,
        cwd=tmp_path,
        env=dict(os.environ, SHARD_PROBE_DIR=str(ran)),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    nodeids = [f"test_probe.py::test_case[{case}]" for case in range(40)]
    expected = {nodeid for nodeid in nodeids if ci_pytest_shard.shard_for_nodeid(nodeid, 4) == 1}
    executed = {path.read_text() for path in ran.iterdir()}
    assert executed == expected
    markers = [line for line in result.stdout.splitlines() if line.startswith("CI shard ")]
    assert markers == [f"CI shard 2/4: selected {len(expected)} of 40 tests"]
    summary = result.stdout.splitlines()[-1]
    assert result.stdout.index(markers[0]) < result.stdout.index(summary)
    recorded = json.loads(result_json.read_text())
    assert recorded["collected"] == 40
    assert recorded["selected"] == len(expected)
    assert recorded["counts"]["passed"] == len(expected)


def test_empty_shard_is_successful_after_nonempty_collection():
    plugin = ci_pytest_shard.ShardPlugin(index=0, count=4)
    plugin.collected = 3
    plugin.selected = 0
    session = SimpleNamespace(exitstatus=pytest.ExitCode.NO_TESTS_COLLECTED, config=SimpleNamespace())
    plugin.pytest_sessionfinish(session, pytest.ExitCode.NO_TESTS_COLLECTED)
    assert session.exitstatus == pytest.ExitCode.OK


# --- bounded retry of failed tests ---------------------------------------------------

PROBE_CONFTEST = """
import os, pathlib
RUNS = pathlib.Path(os.environ["RETRY_PROBE_DIR"])

def pytest_collection_modifyitems(items):
    if os.environ.get("RETRY_PROBE_VANISH") and (RUNS / "ran-once").exists():
        items[:] = [item for item in items if "vanish" not in item.name]
    if (RUNS / "first-done").exists():
        import pytest
        for item in items:
            if "xpass" in item.name:
                item.add_marker(pytest.mark.xfail(strict="strict" in item.name, reason="retry"))

def pytest_runtest_teardown(item):
    if os.environ.get("RETRY_PROBE_ERROR") and (RUNS / "first-done").exists():
        import pytest
        report = pytest.TestReport(item.nodeid, item.location, {}, "failed", "infra", "???")
        item.config.hook.pytest_runtest_logreport(report=report)

def pytest_sessionfinish(session):
    (RUNS / "first-done").touch()
"""


def _probe(tmp_path, body, *, conftest=PROBE_CONFTEST):
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    (tmp_path / "conftest.py").write_text(conftest)
    (tmp_path / "test_probe.py").write_text(
        "import os, pathlib, pytest\n"
        "RUNS = pathlib.Path(os.environ['RETRY_PROBE_DIR'])\n"
        "def attempt(name):\n"
        "    with open(RUNS / name, 'a') as handle:\n"
        "        handle.write('x')\n"
        "    return (RUNS / name).read_text().count('x')\n" + body
    )
    (tmp_path / "runs").mkdir(exist_ok=True)


def _run_retry(tmp_path, *pytest_args, workers=None, env=None, launcher=(), bare=False, event="pull_request"):
    report = tmp_path / ci_pytest_shard.REPORT_NAME
    summary = tmp_path / "summary.md"
    command = [
        sys.executable,
        str(ROOT / "scripts/ci_pytest_shard.py"),
        "--shard-index",
        "0",
        "--shard-count",
        "1",
        *(["--retry-report"] if bare else ["--retry-report", str(report)]),
        *launcher,
        "--",
        "-q",
        "-p",
        "no:cacheprovider",
        "--rootdir",
        str(tmp_path),
        "-c",
        str(tmp_path / "pytest.ini"),
    ]
    if workers is not None:
        command += ["-n", workers]
    command += [*pytest_args, str(tmp_path / "test_probe.py")]
    result = subprocess.run(
        command,
        cwd=tmp_path,
        env=dict(
            {
                key: value
                for key, value in os.environ.items()
                if key not in {"GITHUB_EVENT_NAME", ci_pytest_shard.SHARD_PLAN_ENV}
            },
            RETRY_PROBE_DIR=str(tmp_path / "runs"),
            GITHUB_STEP_SUMMARY=str(summary),
            **({} if event is None else {"GITHUB_EVENT_NAME": event}),
            **(env or {}),
        ),
        capture_output=True,
        text=True,
        timeout=120,
    )
    data = json.loads(report.read_text()) if report.is_file() else None
    return result, data, summary.read_text() if summary.exists() else ""


def _runs(tmp_path, name):
    path = tmp_path / "runs" / name
    return path.read_text().count("x") if path.exists() else 0


FLAKY = "def test_flaky():\n    assert attempt('flaky') > 1, 'first attempt fails'\n"


@pytest.mark.parametrize("workers", [None, "2"])
def test_retry_recovers_one_failure_and_preserves_first_run_artifacts(tmp_path, workers):
    if workers is not None:
        pytest.importorskip("xdist")
    _probe(tmp_path, FLAKY + "def test_ok():\n    pass\n")
    junit = tmp_path / "first.xml"
    result, report, summary = _run_retry(tmp_path, f"--junitxml={junit}", "-o", "junit_family=xunit1", workers=workers)
    assert result.returncode == 0, result.stdout + result.stderr
    assert report["status"] == "recovered"
    assert report["tests"][0]["nodeid"] == "test_probe.py::test_flaky"
    assert "first attempt fails" in report["tests"][0]["first_reason"]
    assert _runs(tmp_path, "flaky") == 2
    # The shadow JUnit file still describes the first run, including its failure.
    first = junit.read_text()
    assert 'failures="1"' in first and "first attempt fails" in first
    assert "## Pytest shard retries" in summary and "test\\_probe" in summary


def test_retry_keeps_original_coverage_data(tmp_path):
    pytest.importorskip("pytest_cov")
    _probe(tmp_path, FLAKY)
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg/__init__.py").write_text("VALUE = 1\n")
    coverage_file = tmp_path / ".cov.first"
    result, report, _ = _run_retry(
        tmp_path, f"--cov={tmp_path / 'pkg'}", "--cov-report=", env={"COVERAGE_FILE": str(coverage_file)}
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert report["status"] == "recovered"
    assert coverage_file.exists()
    assert [path.name for path in tmp_path.glob(".cov*")] == [".cov.first"]
    before = coverage_file.stat().st_mtime_ns
    assert before == coverage_file.stat().st_mtime_ns


def test_double_failure_keeps_failing_status_and_still_writes_the_report(tmp_path):
    _probe(tmp_path, "def test_always():\n    attempt('always')\n    assert False, 'still broken'\n")
    result, report, summary = _run_retry(tmp_path)
    assert result.returncode == 1
    assert _runs(tmp_path, "always") == 2
    assert report["status"] == "retry_failed"
    assert report["tests"][0]["retry_outcome"] == "failed"
    assert "still broken" in report["tests"][0]["first_reason"]
    assert "retry failed" in summary


@pytest.mark.parametrize(("count", "retried"), [(5, True), (6, False)])
def test_retry_is_capped_at_five_failures(tmp_path, count, retried):
    _probe(
        tmp_path,
        "@pytest.mark.parametrize('case', range(%d))\n"
        "def test_flaky(case):\n    assert attempt(f'flaky{case}') > 1\n" % count,
    )
    result, report, summary = _run_retry(tmp_path)
    if retried:
        assert result.returncode == 0, result.stdout + result.stderr
        assert report["status"] == "recovered" and len(report["tests"]) == 5
    else:
        assert result.returncode == 1
        assert report is None
        assert "too\\_many\\_failures" in summary and "6 failed in the first run" in summary
        assert summary.count("\n- ") == count
        assert all(_runs(tmp_path, f"flaky{case}") == 1 for case in range(count))


@pytest.mark.parametrize(
    ("second_run", "outcome"),
    [
        ("pytest.skip('gone on retry')", "skipped"),
        ("pytest.xfail('expected on retry')", "xfail"),
    ],
)
def test_retry_that_does_not_pass_is_not_green(tmp_path, second_run, outcome):
    _probe(
        tmp_path,
        f"def test_flaky():\n    if attempt('flaky') > 1:\n        {second_run}\n    assert False, 'first run fails'\n",
    )
    result, report, _ = _run_retry(tmp_path)
    assert result.returncode == 1
    assert report["status"] == "retry_failed"
    assert report["tests"][0]["retry_outcome"] == outcome


def test_retry_that_never_runs_the_test_is_not_green(tmp_path):
    _probe(
        tmp_path,
        "def test_vanish():\n    (RUNS / 'ran-once').write_text('x')\n    assert False\n",
    )
    result, report, _ = _run_retry(tmp_path, env={"RETRY_PROBE_VANISH": "1"})
    assert result.returncode == 1
    assert report["status"] == "retry_failed"
    assert report["tests"][0]["retry_outcome"] == "missing"


def test_retry_with_teardown_failure_is_not_green(tmp_path):
    _probe(
        tmp_path,
        "@pytest.fixture\n"
        "def noisy():\n"
        "    yield\n"
        "    if attempt('teardown') > 1:\n"
        "        raise RuntimeError('teardown broke')\n"
        "def test_flaky(noisy):\n"
        "    assert attempt('call') > 1\n",
    )
    result, report, _ = _run_retry(tmp_path)
    assert result.returncode == 1
    assert report["tests"][0]["retry_outcome"] == "failed"


def test_collection_error_blocks_retry(tmp_path):
    _probe(tmp_path, FLAKY)
    (tmp_path / "test_broken.py").write_text("raise RuntimeError('cannot import')\n")
    result, report, _ = _run_retry(tmp_path, "--continue-on-collection-errors", str(tmp_path / "test_broken.py"))
    assert result.returncode != 0
    assert report is None
    assert _runs(tmp_path, "flaky") == 1


def test_stop_after_first_failure_blocks_retry(tmp_path):
    _probe(tmp_path, FLAKY + "def test_never_reached():\n    pass\n")
    result, report, _ = _run_retry(tmp_path, "-x")
    assert result.returncode == 1
    assert report is None
    assert _runs(tmp_path, "flaky") == 1


def test_worker_crash_blocks_retry(tmp_path):
    pytest.importorskip("xdist")
    _probe(tmp_path, FLAKY + "def test_crash():\n    os._exit(3)\n")
    result, report, _ = _run_retry(tmp_path, workers="2")
    assert result.returncode != 0
    assert report is None
    assert _runs(tmp_path, "flaky") == 1


def test_clean_run_writes_no_report_and_no_summary(tmp_path):
    _probe(tmp_path, "def test_ok():\n    pass\n")
    result, report, summary = _run_retry(tmp_path)
    assert result.returncode == 0
    assert report is None
    assert summary == ""


def test_report_write_failure_is_not_green_after_recovery(tmp_path):
    _probe(tmp_path, FLAKY)
    (tmp_path / "pytest-retries.json").mkdir()
    result, _, _ = _run_retry(tmp_path)
    assert result.returncode == 1
    assert _runs(tmp_path, "flaky") == 2


def test_summary_and_report_neutralize_untrusted_text(tmp_path):
    _probe(
        tmp_path,
        "def test_hostile():\n"
        "    attempt('hostile')\n"
        "    raise AssertionError('<b>@octocat</b> \\x1b[31m| [x](http://example.test) ' + 'A' * 500 + '\\nsecond line')\n",
    )
    result, report, summary = _run_retry(tmp_path)
    assert result.returncode == 1
    reason = report["tests"][0]["first_reason"]
    assert len(reason) <= ci_pytest_shard.REASON_LIMIT
    assert "\x1b" not in reason and "second line" not in reason
    assert "\x1b" not in summary
    assert "<b>" not in summary and "@octocat" not in summary and "](http" not in summary
    assert summary.count("\n- ") == 1


def test_retry_report_defaults_to_the_shared_file_name(tmp_path):
    _probe(tmp_path, FLAKY)
    result, report, _ = _run_retry(tmp_path, bare=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert report["status"] == ci_pytest_shard.STATUS_RECOVERED


def test_retry_run_writes_neither_coverage_nor_junit_even_when_inherited(tmp_path):
    pytest.importorskip("pytest_cov")
    _probe(tmp_path, FLAKY)
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg/__init__.py").write_text("VALUE = 1\n")
    junit = tmp_path / "inherited.xml"
    coverage_file = tmp_path / ".cov.first"
    result, report, _ = _run_retry(
        tmp_path,
        env={
            "PYTEST_ADDOPTS": "--cov=pkg --cov-report= --cov-fail-under=1 --junitxml=inherited.xml",
            "COVERAGE_FILE": str(coverage_file),
        },
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert report["status"] == ci_pytest_shard.STATUS_RECOVERED
    assert 'failures="1"' in junit.read_text()
    assert [path.name for path in tmp_path.glob(".cov*")] == [".cov.first"]


def test_retry_timeout_is_internal_and_expiry_fails(tmp_path, monkeypatch):
    _probe(tmp_path, "def test_flaky():\n    import time\n    time.sleep(60)\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RETRY_PROBE_DIR", str(tmp_path / "runs"))
    args = ["-q", "-p", "no:cacheprovider", "--rootdir", str(tmp_path), "-c", str(tmp_path / "pytest.ini")]
    outcomes = ci_pytest_shard._run_retry(["test_probe.py::test_flaky"], args, tmp_path, timeout=2)
    assert outcomes == {"test_probe.py::test_flaky": ci_pytest_shard.OUTCOME_TIMEOUT}
    assert ci_pytest_shard.RETRY_TIMEOUT_SECONDS == 600


@pytest.mark.parametrize("flag", [["--retry-timeout", "5"], ["--retry-child", "x"]])
def test_retry_internals_are_not_command_line_options(flag):
    with pytest.raises(SystemExit):
        ci_pytest_shard.main(["--shard-index", "0", "--shard-count", "1", *flag, "--"])


def test_node_ids_reach_the_retry_as_exact_argv_without_a_shell(tmp_path):
    hostile = "case;touch pwned $(touch pwned2) *"
    _probe(
        tmp_path,
        f"@pytest.mark.parametrize('case', [{hostile!r}, 'other'])\n"
        "def test_flaky(case):\n"
        "    assert attempt('flaky' + str(case == 'other')) > 1\n",
    )
    result, report, _ = _run_retry(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    assert len(report["tests"]) == 2
    assert not (tmp_path / "pwned").exists() and not (tmp_path / "pwned2").exists()


def test_default_invocation_does_not_retry_or_write_a_report(tmp_path):
    _probe(tmp_path, FLAKY)
    command = [
        sys.executable,
        str(ROOT / "scripts/ci_pytest_shard.py"),
        "--shard-index",
        "0",
        "--shard-count",
        "1",
        "--",
        "-q",
        "-p",
        "no:cacheprovider",
        "--rootdir",
        str(tmp_path),
        "-c",
        str(tmp_path / "pytest.ini"),
        str(tmp_path / "test_probe.py"),
    ]
    result = subprocess.run(
        command,
        cwd=tmp_path,
        env=dict(os.environ, RETRY_PROBE_DIR=str(tmp_path / "runs")),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 1
    assert _runs(tmp_path, "flaky") == 1
    assert not list(tmp_path.glob("pytest-retries*"))


@pytest.mark.parametrize(
    ("event", "retries"),
    [
        ("pull_request", True),
        ("merge_group", True),
        ("push", False),
        ("workflow_dispatch", False),
        ("schedule", False),
        ("PULL_REQUEST", False),
        ("", False),
        (None, False),
    ],
)
def test_retry_needs_the_flag_and_an_accepted_event(tmp_path, event, retries):
    _probe(tmp_path, FLAKY)
    result, report, summary = _run_retry(tmp_path, event=event)
    if retries:
        assert result.returncode == 0, result.stdout + result.stderr
        assert report["status"] == ci_pytest_shard.STATUS_RECOVERED
        assert _runs(tmp_path, "flaky") == 2
    else:
        assert result.returncode == 1
        assert report is None and summary == ""
        assert _runs(tmp_path, "flaky") == 1


def test_accepted_event_without_the_flag_does_not_retry(tmp_path):
    _probe(tmp_path, FLAKY)
    command = [
        sys.executable,
        str(ROOT / "scripts/ci_pytest_shard.py"),
        "--shard-index",
        "0",
        "--shard-count",
        "1",
        "--",
        "-q",
        "-p",
        "no:cacheprovider",
        "--rootdir",
        str(tmp_path),
        "-c",
        str(tmp_path / "pytest.ini"),
        str(tmp_path / "test_probe.py"),
    ]
    env = dict(os.environ, RETRY_PROBE_DIR=str(tmp_path / "runs"), GITHUB_EVENT_NAME="pull_request")
    result = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
    assert result.returncode == 1
    assert _runs(tmp_path, "flaky") == 1
    assert not list(tmp_path.glob("pytest-retries*"))


def _outcomes(report):
    return {entry["nodeid"]: entry["retry_outcome"] for entry in report["tests"]}


def test_every_retry_outcome_is_reported_per_test_in_one_mixed_run(tmp_path):
    _probe(
        tmp_path,
        "def test_passes():\n    assert attempt('p') > 1\n"
        "def test_fails():\n    attempt('f')\n    assert False\n"
        "def test_skips():\n    if attempt('s') > 1:\n        pytest.skip('later')\n    assert False\n"
        "def test_xfails():\n    if attempt('x') > 1:\n        pytest.xfail('later')\n    assert False\n"
        "def test_xpasslax():\n    assert attempt('l') > 1\n",
    )
    result, report, summary = _run_retry(tmp_path)
    assert result.returncode == 1
    assert report["status"] == ci_pytest_shard.STATUS_RETRY_FAILED
    assert _outcomes(report) == {
        "test_probe.py::test_passes": ci_pytest_shard.OUTCOME_PASSED,
        "test_probe.py::test_fails": ci_pytest_shard.OUTCOME_FAILED,
        "test_probe.py::test_skips": ci_pytest_shard.OUTCOME_SKIPPED,
        "test_probe.py::test_xfails": ci_pytest_shard.OUTCOME_XFAIL,
        "test_probe.py::test_xpasslax": ci_pytest_shard.OUTCOME_XPASS,
    }
    assert summary.count("\n- ") == 5


def test_strict_xpass_missing_and_a_real_pass_are_told_apart(tmp_path):
    _probe(
        tmp_path,
        "def test_passes():\n    assert attempt('p') > 1\n"
        "def test_xpassstrict():\n    assert attempt('s') > 1\n"
        "def test_vanish():\n    (RUNS / 'ran-once').write_text('x')\n    assert False\n",
    )
    result, report, _ = _run_retry(tmp_path, env={"RETRY_PROBE_VANISH": "1"})
    assert result.returncode == 1
    assert _outcomes(report) == {
        "test_probe.py::test_passes": ci_pytest_shard.OUTCOME_PASSED,
        "test_probe.py::test_xpassstrict": ci_pytest_shard.OUTCOME_XPASS,
        "test_probe.py::test_vanish": ci_pytest_shard.OUTCOME_MISSING,
    }


def test_a_strict_xpass_in_the_first_run_is_retried_and_stays_xpass(tmp_path):
    _probe(tmp_path, "@pytest.mark.xfail(strict=True)\ndef test_surprise():\n    attempt('s')\n")
    result, report, _ = _run_retry(tmp_path)
    assert result.returncode == 1
    assert _runs(tmp_path, "s") == 2
    assert report["status"] == ci_pytest_shard.STATUS_RETRY_FAILED
    assert report["tests"][0]["retry_outcome"] == ci_pytest_shard.OUTCOME_XPASS
    assert "XPASS(strict)" in report["tests"][0]["first_reason"]


def test_infrastructure_trouble_in_the_retry_is_the_error_outcome(tmp_path):
    _probe(tmp_path, FLAKY)
    result, report, _ = _run_retry(tmp_path, env={"RETRY_PROBE_ERROR": "1"})
    assert result.returncode == 1
    assert report["status"] == ci_pytest_shard.STATUS_RETRY_FAILED
    assert report["tests"][0]["retry_outcome"] == ci_pytest_shard.OUTCOME_ERROR


def test_machine_readable_report_keeps_the_full_node_id(tmp_path):
    long_case = "c" * 400
    _probe(
        tmp_path,
        f"@pytest.mark.parametrize('case', [{long_case!r}], ids=[{long_case!r}])\ndef test_flaky(case):\n    assert attempt('flaky') > 1\n",
    )
    result, report, summary = _run_retry(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    assert report["tests"][0]["nodeid"] == f"test_probe.py::test_flaky[{long_case}]"
    assert long_case not in summary


def _is_retry_launch(command):
    """True for the launcher's own spawn of the retry: the retry child (Windows) or its
    supervisor (POSIX), never a helper such as taskkill."""
    return isinstance(command, list) and (
        ci_pytest_shard.RETRY_ENTRY in command or ci_pytest_shard._SUPERVISOR_ENTRY in command
    )


def test_timed_out_retry_reaps_the_child_process(tmp_path, monkeypatch):
    _probe(tmp_path, "def test_slow():\n    import time\n    time.sleep(60)\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RETRY_PROBE_DIR", str(tmp_path / "runs"))
    children = []
    popen = subprocess.Popen

    def record_child(*args, **kwargs):
        child = popen(*args, **kwargs)
        # Observe only the launch of the retry: on Windows every subprocess.run, taskkill
        # included, goes through Popen too.
        if _is_retry_launch(args[0]):
            children.append(child)
        return child

    monkeypatch.setattr(subprocess, "Popen", record_child)
    args = ["-q", "--rootdir", str(tmp_path), "-c", str(tmp_path / "pytest.ini")]
    outcomes = ci_pytest_shard._run_retry(["test_probe.py::test_slow"], args, tmp_path, timeout=2)

    assert outcomes == {"test_probe.py::test_slow": ci_pytest_shard.OUTCOME_TIMEOUT}
    [child] = children
    assert child.returncode is not None
    assert child.returncode != 0


# --- cancellation, cleanup and pipe release of the retry child ------------------------


# The retry attempt announces itself, parks a descendant that shares the output pipes, and
# waits to be cancelled (or, with RETRY_PROBE_LEAVE, exits and leaves the descendant behind).
HANG_BODY = """
def test_flaky():
    import subprocess, sys, time
    if attempt('flaky') == 1:
        assert False, 'first run fails'
    kid = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(300)', str(RUNS)])
    (RUNS / 'descendant').write_text(str(kid.pid))
    (RUNS / 'supervisor').write_text(str(os.getppid()))
    (RUNS / 'child').write_text(f'{os.getpid()} {os.getpgrp()} {os.getsid(0)}')
    (RUNS / 'ready').touch()
    if not os.environ.get('RETRY_PROBE_LEAVE'):
        time.sleep(300)
"""


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:
        # A killed orphan can linger as a zombie until its new parent reaps it.
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except (OSError, IndexError):
        return True


def _wait_until(predicate, what, seconds=60):
    deadline = time.monotonic() + seconds
    while not predicate():
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(0.05)


def _launch(tmp_path, *, extra_env=None, own_session=False):
    _probe(tmp_path, HANG_BODY)
    command = [
        sys.executable,
        str(ROOT / "scripts/ci_pytest_shard.py"),
        "--shard-index",
        "0",
        "--shard-count",
        "1",
        "--retry-report",
        str(tmp_path / ci_pytest_shard.REPORT_NAME),
        "--",
        "-q",
        "-s",
        "-p",
        "no:cacheprovider",
        "--rootdir",
        str(tmp_path),
        "-c",
        str(tmp_path / "pytest.ini"),
        str(tmp_path / "test_probe.py"),
    ]
    env = dict(
        {key: value for key, value in os.environ.items() if key != "GITHUB_EVENT_NAME"},
        RETRY_PROBE_DIR=str(tmp_path / "runs"),
        GITHUB_EVENT_NAME="pull_request",
        **(extra_env or {}),
    )
    return subprocess.Popen(
        command,
        cwd=tmp_path,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=own_session,
    )


def _pids(tmp_path):
    runs = tmp_path / "runs"
    child, group, session = (int(value) for value in (runs / "child").read_text().split())
    return child, group, session, int((runs / "descendant").read_text())


@requires_process_groups
@pytest.mark.parametrize("name", ["SIGTERM", "SIGINT", "SIGHUP"])
def test_signal_during_retry_kills_the_group_and_fails(tmp_path, name):
    signum = getattr(signal, name)
    launcher = _launch(tmp_path)
    try:
        _wait_until(lambda: (tmp_path / "runs" / "ready").exists(), "the retry to be running")
        child, group, session, descendant = _pids(tmp_path)
        # Its own session and group, apart from the launcher's.
        assert group == child == session != os.getpgid(launcher.pid)
        os.kill(launcher.pid, signum)
        output, _ = launcher.communicate(timeout=30)
    finally:
        if launcher.poll() is None:
            launcher.kill()
            launcher.communicate()
    assert launcher.returncode == 128 + signum
    _wait_until(lambda: not _alive(child) and not _alive(descendant), "the retry group to disappear", seconds=15)
    assert not (tmp_path / ci_pytest_shard.REPORT_NAME).exists()
    assert "CI retry: recovered" not in output


@requires_process_groups
def test_repeated_signals_still_finish_the_cleanup(tmp_path):
    launcher = _launch(tmp_path)
    try:
        _wait_until(lambda: (tmp_path / "runs" / "ready").exists(), "the retry to be running")
        child, _, _, descendant = _pids(tmp_path)
        for name in ("SIGTERM", "SIGINT", "SIGHUP", "SIGTERM"):
            os.kill(launcher.pid, getattr(signal, name))
        launcher.communicate(timeout=30)
    finally:
        if launcher.poll() is None:
            launcher.kill()
            launcher.communicate()
    # Python runs the handlers of simultaneously pending signals in signal-number order.
    assert launcher.returncode in {128 + signal.SIGHUP, 128 + signal.SIGINT, 128 + signal.SIGTERM}
    _wait_until(lambda: not _alive(child) and not _alive(descendant), "the retry group to disappear", seconds=15)


@requires_process_groups
def test_descendants_left_by_an_exited_retry_cannot_hold_the_output_open(tmp_path):
    launcher = _launch(tmp_path, extra_env={"RETRY_PROBE_LEAVE": "1"})
    started = time.monotonic()
    try:
        # The leader exits at once; the descendant sleeps 300 s on the inherited pipe. Output
        # reaches EOF, and the launcher exits, only if the group is killed.
        output, _ = launcher.communicate(timeout=60)
    finally:
        if launcher.poll() is None:
            launcher.kill()
            launcher.communicate()
    assert time.monotonic() - started < 60
    assert launcher.returncode == 0, output
    assert not _alive(int((tmp_path / "runs" / "descendant").read_text()))


@requires_process_groups
def test_exception_with_a_live_child_kills_and_reaps_it(tmp_path, monkeypatch):
    _probe(tmp_path, "def test_flaky():\n    import time\n    time.sleep(60)\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RETRY_PROBE_DIR", str(tmp_path / "runs"))
    children = []
    popen = subprocess.Popen

    def record_child(*args, **kwargs):
        child = popen(*args, **kwargs)
        children.append(child)
        original = child.wait

        def explode(timeout=None):
            if not children_exploded:
                children_exploded.append(True)
                raise RuntimeError("boom")
            return original(timeout=timeout)

        child.wait = explode
        return child

    children_exploded = []
    monkeypatch.setattr(subprocess, "Popen", record_child)
    args = ["-q", "--rootdir", str(tmp_path), "-c", str(tmp_path / "pytest.ini")]
    with pytest.raises(RuntimeError, match="boom"):
        ci_pytest_shard._run_retry(["test_probe.py::test_flaky"], args, tmp_path, timeout=30)
    [child] = children
    assert child.returncode is not None
    assert not _alive(child.pid)


@requires_process_groups
def test_signal_during_spawn_is_acted_on_once_the_child_exists(tmp_path, monkeypatch):
    _probe(tmp_path, "def test_flaky():\n    import time\n    time.sleep(60)\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RETRY_PROBE_DIR", str(tmp_path / "runs"))
    children = []
    popen = subprocess.Popen

    def spawn_then_signal(*args, **kwargs):
        # Handlers are already installed when the child is spawned; the signal lands before
        # _run_retry has even been handed the process.
        child = popen(*args, **kwargs)
        children.append(child)
        os.kill(os.getpid(), signal.SIGTERM)
        return child

    before = signal.getsignal(signal.SIGTERM)
    monkeypatch.setattr(subprocess, "Popen", spawn_then_signal)
    args = ["-q", "--rootdir", str(tmp_path), "-c", str(tmp_path / "pytest.ini")]
    with pytest.raises(SystemExit) as exited:
        ci_pytest_shard._run_retry(["test_probe.py::test_flaky"], args, tmp_path, timeout=30)
    assert exited.value.code == 128 + signal.SIGTERM
    [child] = children
    assert child.returncode is not None
    assert not _alive(child.pid)
    assert signal.getsignal(signal.SIGTERM) == before


@requires_process_groups
def test_repeated_signals_during_cleanup_do_not_interrupt_it(tmp_path, monkeypatch):
    _probe(tmp_path, "def test_flaky():\n    import time\n    time.sleep(60)\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RETRY_PROBE_DIR", str(tmp_path / "runs"))
    children = []
    popen = subprocess.Popen
    killpg = os.killpg

    def spawn(*args, **kwargs):
        child = popen(*args, **kwargs)
        children.append(child)
        os.kill(os.getpid(), signal.SIGTERM)
        return child

    def noisy_killpg(pgid, sig):
        os.kill(os.getpid(), signal.SIGINT)
        os.kill(os.getpid(), signal.SIGTERM)
        return killpg(pgid, sig)

    monkeypatch.setattr(subprocess, "Popen", spawn)
    monkeypatch.setattr(os, "killpg", noisy_killpg)
    args = ["-q", "--rootdir", str(tmp_path), "-c", str(tmp_path / "pytest.ini")]
    with pytest.raises(SystemExit) as exited:
        ci_pytest_shard._run_retry(["test_probe.py::test_flaky"], args, tmp_path, timeout=30)
    assert exited.value.code == 128 + signal.SIGTERM
    assert not _alive(children[0].pid)


@requires_process_groups
def test_handlers_are_installed_only_while_the_retry_runs_and_then_restored(tmp_path, monkeypatch):
    _probe(tmp_path, "def test_flaky():\n    pass\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RETRY_PROBE_DIR", str(tmp_path / "runs"))
    names = ["SIGINT", "SIGTERM", "SIGHUP"]
    sentinel = lambda signum, frame: None  # noqa: E731
    before = {name: signal.getsignal(getattr(signal, name)) for name in names}
    seen = {}
    popen = subprocess.Popen

    def look(*args, **kwargs):
        seen.update({name: signal.getsignal(getattr(signal, name)) for name in names})
        return popen(*args, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", look)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    signal.signal(signal.SIGINT, sentinel)
    try:
        args = ["-q", "--rootdir", str(tmp_path), "-c", str(tmp_path / "pytest.ini")]
        ci_pytest_shard._run_retry(["test_probe.py::test_flaky"], args, tmp_path, timeout=30)
        assert seen["SIGTERM"] != before["SIGTERM"] and callable(seen["SIGTERM"])
        assert seen["SIGINT"] not in (sentinel, signal.SIG_DFL)
        assert seen["SIGHUP"] == signal.SIG_IGN  # an ignored signal stays ignored
        assert signal.getsignal(signal.SIGINT) is sentinel
        assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
        assert signal.getsignal(signal.SIGTERM) == before["SIGTERM"]
    finally:
        for name in names:
            signal.signal(getattr(signal, name), before[name])


def test_retry_off_the_main_thread_runs_without_installing_handlers(tmp_path, monkeypatch):
    _probe(tmp_path, "def test_flaky():\n    pass\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RETRY_PROBE_DIR", str(tmp_path / "runs"))
    args = ["-q", "--rootdir", str(tmp_path), "-c", str(tmp_path / "pytest.ini")]
    found = {}
    thread = threading.Thread(
        target=lambda: found.update(
            ci_pytest_shard._run_retry(["test_probe.py::test_flaky"], args, tmp_path, timeout=60)
        )
    )
    thread.start()
    thread.join(90)
    assert found == {"test_probe.py::test_flaky": ci_pytest_shard.OUTCOME_PASSED}


class _FakeChild:
    pid = 4242

    def __init__(self, *, kill_error=None):
        self.calls = []
        self.kill_error = kill_error

    def kill(self):
        self.calls.append("kill")
        if self.kill_error:
            raise self.kill_error

    def wait(self, timeout=None):
        self.calls.append("wait")


def test_windows_cleanup_kills_the_process_tree_then_the_child(monkeypatch):
    monkeypatch.setattr(ci_pytest_shard, "_IS_WINDOWS", True)
    commands = []
    monkeypatch.setattr(ci_pytest_shard.subprocess, "run", lambda command, **kwargs: commands.append(command))
    child = _FakeChild()
    ci_pytest_shard._kill_tree(child)
    assert commands == [["taskkill", "/PID", "4242", "/T", "/F"]]
    assert child.calls == ["kill", "wait"]


def test_windows_cleanup_falls_back_to_killing_the_child_when_taskkill_is_unavailable(monkeypatch):
    monkeypatch.setattr(ci_pytest_shard, "_IS_WINDOWS", True)

    def missing(command, **kwargs):
        raise FileNotFoundError("taskkill")

    monkeypatch.setattr(ci_pytest_shard.subprocess, "run", missing)
    child = _FakeChild(kill_error=PermissionError("already gone"))
    ci_pytest_shard._kill_tree(child)
    assert child.calls == ["kill", "wait"]


def test_windows_child_gets_its_own_process_group_and_no_posix_session(monkeypatch, tmp_path):
    monkeypatch.setattr(ci_pytest_shard, "_IS_WINDOWS", True)
    monkeypatch.setattr(ci_pytest_shard.subprocess, "CREATE_NEW_PROCESS_GROUP", 512, raising=False)
    monkeypatch.setattr(ci_pytest_shard, "_kill_tree", lambda process: None)
    captured = {}

    class Stopped(Exception):
        pass

    def fake_popen(command, **kwargs):
        captured.update(kwargs)
        raise Stopped

    monkeypatch.setattr(ci_pytest_shard.subprocess, "Popen", fake_popen)
    with pytest.raises(Stopped):
        ci_pytest_shard._run_retry(["x.py::t"], [], tmp_path, timeout=1)
    assert captured["creationflags"] == 512
    assert "start_new_session" not in captured


# --- the POSIX supervisor: the retry group dies with the launcher, however it dies ----------

proc_only = pytest.mark.skipif(
    os.name == "nt" or not Path("/proc/self/fd").is_dir(), reason="needs POSIX process groups and /proc"
)

# A retry that parks a descendant (argv tagged with the run directory) and waits to be killed.
SLEEP_BODY = """
def test_hang():
    import subprocess, sys, time
    kid = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(300)', str(RUNS)])
    (RUNS / 'descendant').write_text(str(kid.pid))
    (RUNS / 'ready').touch()
    time.sleep(300)
"""
RETRY_ARGS = ("-q", "-p", "no:cacheprovider")


def _members(token, *, signum=None):
    """Live processes whose command line mentions `token`; optionally send them `signum`."""
    found = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            if token.encode() in (entry / "cmdline").read_bytes() and _alive(int(entry.name)):
                found.append(int(entry.name))
        except OSError:
            continue
    for pid in found if signum else []:
        try:
            os.kill(pid, signum)
        except OSError:
            pass
    return found


def _fd_targets(pid):
    targets = {}
    for entry in Path(f"/proc/{pid}/fd").iterdir():
        try:
            targets[int(entry.name)] = os.readlink(entry)
        except OSError:
            continue
    return targets


def _access_mode(pid, fd):
    flags = next(
        line for line in Path(f"/proc/{pid}/fdinfo/{fd}").read_text().splitlines() if line.startswith("flags:")
    )
    return int(flags.split()[1], 8) & os.O_ACCMODE


def _retry_args(tmp_path):
    return [*RETRY_ARGS, "--rootdir", str(tmp_path), "-c", str(tmp_path / "pytest.ini")]


def _driver(tmp_path, source):
    """Run `source` in a fresh interpreter, with the script's module imported as `shard`."""
    path = tmp_path / "driver.py"
    path.write_text(
        f"import sys\nsys.path.insert(0, {str(ROOT / 'scripts')!r})\nimport ci_pytest_shard as shard\n{source}"
    )
    return subprocess.Popen(
        [sys.executable, str(path)],
        cwd=tmp_path,
        env=dict(os.environ, RETRY_PROBE_DIR=str(tmp_path / "runs")),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


@requires_process_groups
@proc_only
def test_liveness_pipe_write_end_belongs_to_the_launcher_alone(tmp_path):
    launcher = _launch(tmp_path, own_session=True)
    try:
        _wait_until(lambda: (tmp_path / "runs" / "ready").exists(), "the retry to be running", seconds=30)
        child, group, _, descendant = _pids(tmp_path)
        supervisor = int((tmp_path / "runs" / "supervisor").read_text())
        argv = (Path("/proc") / str(supervisor) / "cmdline").read_bytes().split(b"\0")
        entry = argv.index(ci_pytest_shard._SUPERVISOR_ENTRY.encode())
        live_fd = int(argv[entry + 2])
        held = _fd_targets(supervisor)
        liveness = held[live_fd]
        assert liveness.startswith("pipe:")
        # The supervisor holds only the read end; the launcher holds the write end.
        assert [fd for fd, target in held.items() if target == liveness] == [live_fd]
        assert _access_mode(supervisor, live_fd) == os.O_RDONLY
        launcher_fds = [fd for fd, target in _fd_targets(launcher.pid).items() if target == liveness]
        assert [_access_mode(launcher.pid, fd) for fd in launcher_fds] == [os.O_WRONLY]
        # Pytest and its descendant inherited neither end, nor the status pipe: the only pipe
        # they hold is the launcher's own output pipe.
        output = _fd_targets(launcher.pid)[1]
        for pid in (child, descendant):
            pipes = {target for target in _fd_targets(pid).values() if target.startswith("pipe:")}
            assert liveness not in pipes
            assert pipes <= {output}
        # Three sessions: launcher, supervisor, retry group.
        assert len({os.getpgid(launcher.pid), os.getpgid(supervisor), group}) == 3
        assert os.getpgid(supervisor) == supervisor
    finally:
        _members(str(tmp_path), signum=signal.SIGKILL)
        launcher.kill()
        launcher.communicate()


@requires_process_groups
@proc_only
@pytest.mark.parametrize("target", ["pid", "group"])
def test_hard_killed_launcher_takes_the_whole_retry_group_with_it(tmp_path, target):
    launcher = _launch(tmp_path, own_session=True)
    try:
        _wait_until(lambda: (tmp_path / "runs" / "ready").exists(), "the retry to be running", seconds=30)
        child, group, _, descendant = _pids(tmp_path)
        supervisor = int((tmp_path / "runs" / "supervisor").read_text())
        assert {child, descendant, supervisor} <= set(_members(str(tmp_path)))
        started = time.monotonic()
        # Nothing can be caught or cleaned up by the launcher itself.
        if target == "pid":
            os.kill(launcher.pid, signal.SIGKILL)
        else:
            os.killpg(os.getpgid(launcher.pid), signal.SIGKILL)
        # The output pipe is held open by every member of the group, so EOF proves they are gone.
        output, _ = launcher.communicate(timeout=20)
        assert time.monotonic() - started < 20
    finally:
        _members(str(tmp_path), signum=signal.SIGKILL)
        launcher.kill()
        launcher.communicate()
    assert launcher.returncode == -signal.SIGKILL
    _wait_until(lambda: not _members(str(tmp_path)), "no live supervisor or group member", seconds=10)
    assert not (tmp_path / ci_pytest_shard.REPORT_NAME).exists()
    assert "CI retry: recovered" not in output


@requires_process_groups
@proc_only
def test_supervisor_whose_launcher_died_during_setup_starts_nothing(tmp_path):
    marker = tmp_path / "started"
    liveness_r, liveness_w = os.pipe()
    status_r, status_w = os.pipe()
    os.close(liveness_w)  # the launcher is already gone
    command = [sys.executable, "-c", f"open({str(marker)!r}, 'w')"]
    supervisor = subprocess.Popen(
        [
            sys.executable,
            "-c",
            ci_pytest_shard._SUPERVISOR_ENTRY,
            str(ROOT / "scripts"),
            str(liveness_r),
            str(status_w),
            *command,
        ],
        pass_fds=(liveness_r, status_w),
    )
    try:
        os.close(liveness_r)
        os.close(status_w)
        assert supervisor.wait(timeout=20) == 1
        assert not marker.exists()
        assert os.read(status_r, 64) == b""  # no group id was ever reported
    finally:
        if supervisor.poll() is None:
            supervisor.kill()
            supervisor.wait()
        os.close(status_r)


@requires_process_groups
@proc_only
@pytest.mark.parametrize("moment", ["while_starting", "while_waiting"])
def test_launcher_killed_during_setup_or_supervision_leaves_nothing_running(tmp_path, moment):
    _probe(tmp_path, SLEEP_BODY)
    patch = {
        # Right after the supervisor was started, before it reported anything.
        "while_starting": "shard._await_group = lambda *args: die()\n",
        # Once the retry is running (the pause lets it start), while the launcher waits for it.
        "while_waiting": "shard._wait_for_child = lambda *args: (time.sleep(1.5), die())\n",
    }[moment]
    driver = _driver(
        tmp_path,
        "import os, pathlib, signal, time\n"
        "def die():\n    os.kill(os.getpid(), signal.SIGKILL)\n"
        f"{patch}"
        f"shard._run_retry(['test_probe.py::test_hang'], {_retry_args(tmp_path)!r}, pathlib.Path({str(tmp_path)!r}), 60)\n",
    )
    try:
        assert driver.wait(timeout=30) == -signal.SIGKILL
        _wait_until(lambda: not _members(str(tmp_path)), "no live supervisor or group member", seconds=15)
    finally:
        _members(str(tmp_path), signum=signal.SIGKILL)
        if driver.poll() is None:
            driver.kill()
            driver.wait()


@requires_process_groups
@proc_only
@pytest.mark.parametrize("passes", [True, False])
def test_healthy_launcher_leaves_no_supervisor_or_group_member(tmp_path, passes):
    body = FLAKY if passes else "def test_always():\n    attempt('always')\n    assert False, 'still broken'\n"
    _probe(tmp_path, body)
    result, report, _ = _run_retry(tmp_path)
    assert result.returncode == (0 if passes else 1), result.stdout + result.stderr
    assert report["status"] == ("recovered" if passes else "retry_failed")
    # Checked at once, not after a grace period: the launcher reaps what it started.
    assert _members(str(tmp_path)) == []


@requires_process_groups
@proc_only
@pytest.mark.parametrize("timeout", [3, 0])
def test_timeout_covers_startup_and_cleans_up_supervisor_and_group(tmp_path, monkeypatch, timeout):
    _probe(tmp_path, SLEEP_BODY)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RETRY_PROBE_DIR", str(tmp_path / "runs"))
    started = time.monotonic()
    try:
        outcomes = ci_pytest_shard._run_retry(
            ["test_probe.py::test_hang"], _retry_args(tmp_path), tmp_path, timeout=timeout
        )
        elapsed = time.monotonic() - started
        assert outcomes == {"test_probe.py::test_hang": ci_pytest_shard.OUTCOME_TIMEOUT}
        # One cap over startup, supervision and retry, plus bounded cleanup.
        assert elapsed < timeout + 15
        _wait_until(lambda: not _members(str(tmp_path)), "no live supervisor or group member", seconds=10)
    finally:
        _members(str(tmp_path), signum=signal.SIGKILL)


@requires_process_groups
@proc_only
@pytest.mark.parametrize("failure", ["pipe", "spawn", "supervisor"])
def test_supervisor_startup_failure_fails_closed_without_a_retry(tmp_path, monkeypatch, failure):
    _probe(tmp_path, "def test_hang():\n    attempt('hang')\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RETRY_PROBE_DIR", str(tmp_path / "runs"))
    fds_before = set(_fd_targets(os.getpid()))
    if failure == "pipe":
        monkeypatch.setattr(ci_pytest_shard.os, "pipe", lambda: (_ for _ in ()).throw(OSError("no pipes")))
    elif failure == "spawn":

        def refuse(*args, **kwargs):
            raise OSError("cannot spawn")

        monkeypatch.setattr(subprocess, "Popen", refuse)
    else:
        # The supervisor starts, then dies before it reports a retry group.
        monkeypatch.setattr(ci_pytest_shard, "_SUPERVISOR_ENTRY", "raise SystemExit(3)")
    outcomes = ci_pytest_shard._run_retry(["test_probe.py::test_hang"], _retry_args(tmp_path), tmp_path, timeout=30)
    assert outcomes == {"test_probe.py::test_hang": ci_pytest_shard.OUTCOME_ERROR}
    assert _runs(tmp_path, "hang") == 0  # the test never ran
    assert set(_fd_targets(os.getpid())) <= fds_before  # no leaked pipe ends


@requires_process_groups
@proc_only
def test_startup_failure_keeps_the_failing_first_pass_and_its_evidence(tmp_path):
    _probe(tmp_path, FLAKY)
    report = tmp_path / ci_pytest_shard.REPORT_NAME
    driver = _driver(
        tmp_path,
        "import os\n"
        "def refuse(command, env):\n    raise OSError('no supervisor')\n"
        "shard._spawn_supervisor = refuse\n"
        "os.environ['GITHUB_EVENT_NAME'] = 'pull_request'\n"
        "raise SystemExit(shard.main(['--shard-index', '0', '--shard-count', '1', '--retry-report', "
        f"{str(report)!r}, '--', *{_retry_args(tmp_path)!r}, {str(tmp_path / 'test_probe.py')!r}]))\n",
    )
    assert driver.wait(timeout=60) == 1  # the first pass's own failing status
    assert _runs(tmp_path, "flaky") == 1  # never retried
    recorded = json.loads(report.read_text())
    assert recorded["status"] == "retry_failed"
    assert recorded["tests"][0]["nodeid"] == "test_probe.py::test_flaky"
    assert recorded["tests"][0]["retry_outcome"] == ci_pytest_shard.OUTCOME_ERROR
    assert "first attempt fails" in recorded["tests"][0]["first_reason"]


def test_retry_child_inherits_tracking_id_and_isolates_first_pass_coverage(tmp_path, monkeypatch):
    _probe(
        tmp_path,
        "def test_environment():\n"
        "    assert os.environ['RUNNER_TRACKING_ID'] == 'tracking-probe'\n"
        "    assert 'COV_CORE_SOURCE' not in os.environ\n"
        "    assert 'COVERAGE_PROCESS_START' not in os.environ\n"
        "    assert pathlib.Path(os.environ['COVERAGE_FILE']) == RUNS.parent / '.coverage.retry'\n",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RETRY_PROBE_DIR", str(tmp_path / "runs"))
    monkeypatch.setenv("RUNNER_TRACKING_ID", "tracking-probe")
    monkeypatch.setenv("COV_CORE_SOURCE", "first-pass-source")
    (tmp_path / ".coveragerc").write_text("[run]\nparallel = true\n")
    monkeypatch.setenv("COVERAGE_PROCESS_START", str(tmp_path / ".coveragerc"))
    monkeypatch.setenv("COVERAGE_FILE", str(tmp_path / ".coverage.first"))
    nodeid = "test_probe.py::test_environment"
    outcomes = ci_pytest_shard._run_retry([nodeid], _retry_args(tmp_path), tmp_path, timeout=30)
    assert outcomes == {nodeid: ci_pytest_shard.OUTCOME_PASSED}


def test_xdist_retry_keeps_subprocess_coverage_out_of_first_run_data(tmp_path, monkeypatch):
    pytest.importorskip("xdist")
    pytest.importorskip("pytest_cov")
    for key in ("COVERAGE_PROCESS_START", "COVERAGE_PROCESS_CONFIG"):
        monkeypatch.delenv(key, raising=False)
    _probe(
        tmp_path,
        "def test_coverage():\n"
        "    import measured\n"
        "    if attempt('coverage') == 1:\n"
        "        assert os.environ['COVERAGE_PROCESS_CONFIG']\n"
        "        pytest.fail('first run under subprocess coverage')\n"
        "    assert 'COVERAGE_PROCESS_CONFIG' not in os.environ\n",
    )
    (tmp_path / "measured.py").write_text("VALUE = 1\n")
    config = tmp_path / "coverage.ini"
    config.write_text("[run]\npatch = subprocess\n")
    data = tmp_path / ".cov.first"
    result, report, _ = _run_retry(
        tmp_path,
        "--cov=measured",
        f"--cov-config={config}",
        "--cov-report=",
        workers="2",
        env={"COVERAGE_FILE": str(data)},
    )
    assert data.is_file()
    assert sorted(tmp_path.glob(".cov.first.*")) == []
    assert result.returncode == 0, result.stdout + result.stderr
    assert report["status"] == "recovered"
    assert "first run under subprocess coverage" in report["tests"][0]["first_reason"]
    assert _runs(tmp_path, "coverage") == 2


# --- per-nodeid JSONL duration and retry-recovery telemetry --------------------------------


def _fake_report(nodeid, when, outcome, duration=0.0):
    return SimpleNamespace(
        nodeid=nodeid, when=when, outcome=outcome, duration=duration, longrepr="", passed=outcome == "passed"
    )


def _feed(recorder, nodeid, call_outcome, *, duration=0.25):
    recorder.pytest_runtest_logreport(_fake_report(nodeid, "setup", "passed", duration))
    recorder.pytest_runtest_logreport(_fake_report(nodeid, "call", call_outcome, duration))
    recorder.pytest_runtest_logreport(_fake_report(nodeid, "teardown", "passed", duration))


def _events(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def test_nodeid_event_recorder_records_pass_and_fail_with_summed_duration(tmp_path):
    path = tmp_path / "events.jsonl"
    recorder = ci_pytest_shard.NodeidEventRecorder(events_path=path, shard_index=1, shard_count=4)
    _feed(recorder, "test_probe.py::test_ok", "passed", duration=0.5)
    _feed(recorder, "test_probe.py::test_bad", "failed", duration=0.25)
    events = _events(path)
    assert events == [
        recorder.events[0],
        recorder.events[1],
    ]
    by_nodeid = {event["nodeid"]: event for event in events}
    assert by_nodeid["test_probe.py::test_ok"] == {
        "nodeid": "test_probe.py::test_ok",
        "outcome": "passed",
        "duration_seconds": 1.5,
        "shard_index": 1,
        "shard_count": 4,
        "attempt": 1,
        "recovered_on_retry": False,
    }
    assert by_nodeid["test_probe.py::test_bad"]["outcome"] == "failed"
    assert by_nodeid["test_probe.py::test_bad"]["duration_seconds"] == 0.75
    assert by_nodeid["test_probe.py::test_bad"]["recovered_on_retry"] is False


def test_nodeid_event_recorder_marks_only_a_passing_retry_as_recovered(tmp_path):
    path = tmp_path / "events.jsonl"
    recorder = ci_pytest_shard.NodeidEventRecorder(
        events_path=path,
        shard_index=2,
        shard_count=4,
        attempt=2,
        recovered_nodeids=frozenset({"test_probe.py::test_flaky"}),
    )
    _feed(recorder, "test_probe.py::test_flaky", "passed")
    _feed(recorder, "test_probe.py::test_other", "passed")
    events = _events(path)
    assert [event["recovered_on_retry"] for event in events] == [True, False]
    assert all(event["attempt"] == 2 for event in events)


def test_nodeid_event_recorder_flushes_a_test_that_never_reached_teardown(tmp_path):
    path = tmp_path / "events.jsonl"
    recorder = ci_pytest_shard.NodeidEventRecorder(events_path=path, attempt=1)
    recorder.expected.add("test_probe.py::test_lost")
    recorder.pytest_runtest_logreport(_fake_report("test_probe.py::test_lost", "call", "failed", 0.1))
    session = SimpleNamespace(config=SimpleNamespace())
    recorder.pytest_sessionfinish(session, 1)
    (event,) = _events(path)
    assert event["nodeid"] == "test_probe.py::test_lost"
    assert event["outcome"] == "failed"
    assert event["duration_seconds"] == 0.1


def test_nodeid_event_recorder_warns_instead_of_raising_when_telemetry_write_fails(monkeypatch, tmp_path, capsys):
    path = tmp_path / "events.jsonl"

    def failing_write(_path, _event):
        raise OSError("disk full")

    monkeypatch.setattr(ci_pytest_shard, "write_nodeid_event", failing_write)
    recorder = ci_pytest_shard.NodeidEventRecorder(events_path=path)
    _feed(recorder, "test_probe.py::test_ok", "passed")
    assert recorder.events[0]["nodeid"] == "test_probe.py::test_ok"
    err = capsys.readouterr().err
    assert "warning: failed to write nodeid telemetry event" in err
    assert "test_probe.py::test_ok" in err
    assert "disk full" in err


def test_main_forwards_the_nodeid_events_path_to_the_plugin(monkeypatch, tmp_path):
    recorded = {}

    def fake_main(args):
        recorded["args"] = args
        return 0

    monkeypatch.setattr(ci_pytest_shard.pytest, "main", fake_main)
    events = tmp_path / "events.jsonl"
    result = ci_pytest_shard.main(
        ["--shard-index", "0", "--shard-count", "1", "--nodeid-events-out", str(events), "--", "-q"]
    )
    assert result == 0
    assert f"--ci-nodeid-events-out={events.resolve()}" in recorded["args"]


def test_clean_run_writes_nodeid_events_and_no_retry_report(tmp_path):
    _probe(tmp_path, "def test_ok():\n    pass\ndef test_skip():\n    pytest.skip('later')\n")
    events_path = tmp_path / "events.jsonl"
    result, report, summary = _run_retry(tmp_path, launcher=["--nodeid-events-out", str(events_path)])
    assert result.returncode == 0, result.stdout + result.stderr
    assert report is None and summary == ""
    events = {event["nodeid"]: event for event in _events(events_path)}
    assert set(events) == {"test_probe.py::test_ok", "test_probe.py::test_skip"}
    assert events["test_probe.py::test_ok"]["outcome"] == "passed"
    assert events["test_probe.py::test_skip"]["outcome"] == "skipped"
    assert all(event["attempt"] == 1 and event["recovered_on_retry"] is False for event in events.values())
    assert all(event["shard_index"] == 0 and event["shard_count"] == 1 for event in events.values())
    assert all(
        isinstance(event["duration_seconds"], float) and event["duration_seconds"] >= 0 for event in events.values()
    )


def test_retry_recovered_failure_gets_a_failed_then_recovered_event_pair(tmp_path):
    _probe(tmp_path, FLAKY + "def test_ok():\n    pass\n")
    events_path = tmp_path / "events.jsonl"
    result, report, _ = _run_retry(tmp_path, launcher=["--nodeid-events-out", str(events_path)])
    assert result.returncode == 0, result.stdout + result.stderr
    assert report["status"] == "recovered"
    events = _events(events_path)
    flaky = [event for event in events if event["nodeid"] == "test_probe.py::test_flaky"]
    assert [(event["attempt"], event["outcome"], event["recovered_on_retry"]) for event in flaky] == [
        (1, "failed", False),
        (2, "passed", True),
    ]
    ok = [event for event in events if event["nodeid"] == "test_probe.py::test_ok"]
    assert [(event["attempt"], event["outcome"], event["recovered_on_retry"]) for event in ok] == [(1, "passed", False)]


def test_failed_retry_is_not_marked_recovered_in_nodeid_events(tmp_path):
    _probe(tmp_path, "def test_always():\n    attempt('always')\n    assert False\n")
    events_path = tmp_path / "events.jsonl"
    result, report, _ = _run_retry(tmp_path, launcher=["--nodeid-events-out", str(events_path)])
    assert result.returncode == 1
    assert report["status"] == "retry_failed"
    events = [event for event in _events(events_path) if event["nodeid"] == "test_probe.py::test_always"]
    assert [(event["attempt"], event["outcome"], event["recovered_on_retry"]) for event in events] == [
        (1, "failed", False),
        (2, "failed", False),
    ]


def test_nodeid_events_under_xdist_are_written_once_by_the_controller(tmp_path):
    pytest.importorskip("xdist")
    _probe(tmp_path, "def test_ok():\n    pass\ndef test_ok2():\n    pass\n")
    events_path = tmp_path / "events.jsonl"
    result, report, _ = _run_retry(tmp_path, workers="2", launcher=["--nodeid-events-out", str(events_path)])
    assert result.returncode == 0, result.stdout + result.stderr
    assert report is None
    events = _events(events_path)
    assert {event["nodeid"] for event in events} == {"test_probe.py::test_ok", "test_probe.py::test_ok2"}
    assert len(events) == 2


def test_cov_context_test_combines_and_reports_with_per_test_contexts(tmp_path):
    pytest.importorskip("pytest_cov")
    pytest.importorskip("coverage")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg/__init__.py").write_text("def f():\n    return 1\n\ndef g():\n    return 2\n")
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    (tmp_path / "test_a.py").write_text("from pkg import f\n\ndef test_f():\n    assert f() == 1\n")
    (tmp_path / "test_b.py").write_text("from pkg import g\n\ndef test_g():\n    assert g() == 2\n")
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    # Strip the outer pytest --cov session's coverage env vars: leaking COV_CORE_*/COVERAGE_*
    # would redirect this test's inner coverage data to the outer shard's datafile.
    clean_env = {key: value for key, value in os.environ.items() if not key.startswith(("COV_CORE_", "COVERAGE_"))}
    for shard, suite in enumerate(("test_a.py", "test_b.py")):
        env = {**clean_env, "COVERAGE_FILE": str(data_dir / f".coverage.3.12.{shard}")}
        run = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "-p",
                "no:cacheprovider",
                "--rootdir",
                str(tmp_path),
                "-c",
                str(tmp_path / "pytest.ini"),
                "--cov=pkg",
                "--cov-context=test",
                "--cov-report=",
                str(tmp_path / suite),
            ],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert run.returncode == 0, run.stdout + run.stderr
    combine_env = {**clean_env, "COVERAGE_FILE": str(tmp_path / ".coverage")}
    combine = subprocess.run(
        [sys.executable, "-m", "coverage", "combine", str(data_dir)],
        cwd=tmp_path,
        env=combine_env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert combine.returncode == 0, combine.stdout + combine.stderr
    report = subprocess.run(
        [sys.executable, "-m", "coverage", "report", "--fail-under=78"],
        cwd=tmp_path,
        env=combine_env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert report.returncode == 0, report.stdout + report.stderr
    normalized = report.stdout.replace("\\", "/")
    assert "pkg/__init__.py" in normalized and "100%" in normalized
    from coverage import CoverageData

    data = CoverageData(basename=str(tmp_path / ".coverage"))
    data.read()
    contexts = {
        context
        for measured in data.measured_files()
        for values in data.contexts_by_lineno(measured).values()
        for context in values
    }
    assert any(context.startswith("test_a.py::test_f|") for context in contexts)
    assert any(context.startswith("test_b.py::test_g|") for context in contexts)


# --- duration-weighted shard plan consumption ----------------------------------------


def _write_plan(path: Path, assignments: dict[str, int], *, shard_count: int) -> Path:
    schema = ci_pytest_shard.SHARD_PLAN_SCHEMA
    payload = {
        "schema": schema,
        "shard_count": shard_count,
        "digest": ci_pytest_shard.compute_plan_digest(
            schema=schema,
            shard_count=shard_count,
            assignments=assignments,
        ),
        "assignments": assignments,
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def test_main_forwards_shard_plan_from_cli_and_env_and_omits_when_unset(monkeypatch, tmp_path):
    recorded = {}

    def fake_main(args):
        recorded["args"] = args
        return 0

    monkeypatch.setattr(ci_pytest_shard.pytest, "main", fake_main)
    monkeypatch.delenv(ci_pytest_shard.SHARD_PLAN_ENV, raising=False)

    # Absent plan: byte-for-byte identical shard args to the hash-only path.
    assert ci_pytest_shard.main(["--shard-index", "0", "--shard-count", "4", "--", "-q"]) == 0
    assert recorded["args"] == ["-p", "ci_pytest_shard", "--ci-shard-index=0", "--ci-shard-count=4", "-q"]

    plan_env = _write_plan(tmp_path / "env_plan.json", {"tests/a.py::test_1": 1}, shard_count=4)
    plan_cli = _write_plan(tmp_path / "cli_plan.json", {"tests/a.py::test_1": 2}, shard_count=4)

    monkeypatch.setenv(ci_pytest_shard.SHARD_PLAN_ENV, str(plan_env))
    assert ci_pytest_shard.main(["--shard-index", "1", "--shard-count", "4", "--", "-q"]) == 0
    assert f"--ci-shard-plan={plan_env.resolve()}" in recorded["args"]

    # Explicit --shard-plan overrides BRIGADE_CI_SHARD_PLAN.
    assert (
        ci_pytest_shard.main(["--shard-index", "2", "--shard-count", "4", "--shard-plan", str(plan_cli), "--", "-q"])
        == 0
    )
    assert f"--ci-shard-plan={plan_cli.resolve()}" in recorded["args"]


@pytest.mark.parametrize(
    ("mutator", "match"),
    [
        (lambda _p, _d: None, "cannot read shard plan"),
        (lambda p, _d: p.write_text("{bad json", encoding="utf-8"), "invalid JSON"),
        (lambda p, d: p.write_text(json.dumps({**d, "schema": "other.v0"}), encoding="utf-8"), "unsupported"),
        (lambda p, d: p.write_text(json.dumps({**d, "shard_count": 3}), encoding="utf-8"), "expected 4"),
        (
            lambda p, d: p.write_text(json.dumps({**d, "assignments": {"tests/a.py::test_1": 9}}), encoding="utf-8"),
            "out-of-range",
        ),
        (
            lambda p, d: p.write_text(json.dumps({**d, "digest": "0" * 64}), encoding="utf-8"),
            "digest mismatch",
        ),
    ],
)
def test_load_shard_plan_refuses_malformed_plans(tmp_path, mutator, match):
    plan_path = tmp_path / "plan.json"
    base = {
        "schema": ci_pytest_shard.SHARD_PLAN_SCHEMA,
        "shard_count": 4,
        "assignments": {"tests/a.py::test_1": 1},
    }
    base["digest"] = ci_pytest_shard.compute_plan_digest(
        schema=base["schema"], shard_count=4, assignments=base["assignments"]
    )
    mutator(plan_path, base)
    with pytest.raises(ValueError, match=match):
        ci_pytest_shard.load_shard_plan(plan_path, expected_shard_count=4)


def test_main_exits_nonzero_on_invalid_shard_plan(tmp_path):
    bad_plan = tmp_path / "bad.json"
    bad_plan.write_text(json.dumps({"schema": "wrong"}), encoding="utf-8")
    with pytest.raises(SystemExit) as excinfo:
        ci_pytest_shard.main(["--shard-index", "0", "--shard-count", "4", "--shard-plan", str(bad_plan), "--", "-q"])
    assert excinfo.value.code == 2


@pytest.mark.parametrize("workers", [None, "2"])
def test_shard_plan_selects_pinned_and_falls_back_for_unknown_serially_and_under_xdist(tmp_path, workers):
    if workers is not None:
        pytest.importorskip("xdist")
    suite = tmp_path / "test_planned.py"
    suite.write_text(
        "import os, pathlib, pytest\n"
        "@pytest.mark.parametrize('case', range(20))\n"
        "def test_case(case, request):\n"
        "    ran = pathlib.Path(os.environ['SHARD_PROBE_DIR'])\n"
        "    (ran / str(case)).write_text(request.node.nodeid)\n"
    )
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    nodeids = [f"test_planned.py::test_case[{case}]" for case in range(20)]
    # Pin the first 10 nodeids deterministically to opposite shards from their hash,
    # leaving the remaining 10 unknown so they fall back to shard_for_nodeid.
    pinned = {nodeid: (ci_pytest_shard.shard_for_nodeid(nodeid, 4) + 1) % 4 for nodeid in nodeids[:10]}
    plan_path = _write_plan(tmp_path / "plan.json", pinned, shard_count=4)

    ran = tmp_path / "ran"
    ran.mkdir()
    result_json = tmp_path / "shard.json"
    command = [
        sys.executable,
        str(ROOT / "scripts/ci_pytest_shard.py"),
        "--shard-index",
        "1",
        "--shard-count",
        "4",
        "--shard-plan",
        str(plan_path),
        "--result-json",
        str(result_json),
        "--",
        "-q",
        "-p",
        "no:cacheprovider",
        "--rootdir",
        str(tmp_path),
        "-c",
        str(tmp_path / "pytest.ini"),
        str(suite),
    ]
    if workers is not None:
        command[command.index("--") + 1 : command.index("--") + 1] = ["-n", workers]
    result = subprocess.run(
        command,
        cwd=tmp_path,
        env=dict(os.environ, SHARD_PROBE_DIR=str(ran)),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    expected = {
        nodeid
        for nodeid in nodeids
        if (pinned[nodeid] if nodeid in pinned else ci_pytest_shard.shard_for_nodeid(nodeid, 4)) == 1
    }
    executed = {path.read_text() for path in ran.iterdir()}
    assert executed == expected
    recorded = json.loads(result_json.read_text())
    assert recorded["collected"] == 20
    assert recorded["selected"] == len(expected)
    assert recorded["plan_digest"] == ci_pytest_shard.load_shard_plan(plan_path, expected_shard_count=4).digest


def test_retry_child_receives_forwarded_shard_plan_env(tmp_path):
    plan_path = _write_plan(tmp_path / "plan.json", {"test_probe.py::test_flaky": 0}, shard_count=1)
    seen_env = tmp_path / "retry_plan_env.txt"
    _probe(
        tmp_path,
        "def test_flaky():\n"
        "    n = attempt('flaky')\n"
        "    if n > 1:\n"
        f"        pathlib.Path({str(seen_env)!r}).write_text(os.environ.get('BRIGADE_CI_SHARD_PLAN', ''))\n"
        "    assert n > 1, 'first attempt fails'\n",
    )
    result, report, _ = _run_retry(tmp_path, launcher=["--shard-plan", str(plan_path)])
    assert result.returncode == 0, result.stdout + result.stderr
    assert report["status"] == "recovered"
    assert seen_env.read_text() == str(plan_path.resolve())


def test_retry_env_clears_stale_shard_plan_when_no_plan_is_active(monkeypatch, tmp_path):
    monkeypatch.setenv(ci_pytest_shard.SHARD_PLAN_ENV, str(tmp_path / "stale.json"))
    env_without_plan = ci_pytest_shard._retry_env(tmp_path)
    assert ci_pytest_shard.SHARD_PLAN_ENV not in env_without_plan
    env_with_plan = ci_pytest_shard._retry_env(tmp_path, shard_plan=tmp_path / "active.json")
    assert env_with_plan[ci_pytest_shard.SHARD_PLAN_ENV] == str(tmp_path / "active.json")


def test_outer_shard_plan_env_does_not_leak_to_nested_launcher(tmp_path):
    outer_dir = tmp_path / "outer"
    inner_dir = tmp_path / "inner"
    outer_dir.mkdir()
    inner_dir.mkdir()
    (outer_dir / "pytest.ini").write_text("[pytest]\naddopts =\n")
    (inner_dir / "pytest.ini").write_text("[pytest]\naddopts =\n")
    (inner_dir / "test_inner.py").write_text("def test_ok():\n    assert True\n")
    _write_plan(outer_dir / "plan.json", {"test_outer.py::test_nested": 0}, shard_count=2)
    (outer_dir / "test_outer.py").write_text(
        "import os, subprocess, sys\n"
        f"LAUNCHER = {str(ROOT / 'scripts/ci_pytest_shard.py')!r}\n"
        f"INNER = {str(inner_dir)!r}\n"
        "def test_nested():\n"
        "    assert 'BRIGADE_CI_SHARD_PLAN' not in os.environ\n"
        "    res = subprocess.run(\n"
        "        [sys.executable, LAUNCHER, '--shard-index', '0', '--shard-count', '1', '--',\n"
        "         '-q', '-p', 'no:cacheprovider', '--rootdir', INNER, '-c', f'{INNER}/pytest.ini', f'{INNER}/test_inner.py'],\n"
        "        cwd=INNER, capture_output=True, text=True, timeout=60,\n"
        "    )\n"
        "    assert res.returncode == 0, res.stdout + res.stderr\n"
    )
    env = dict(os.environ, BRIGADE_CI_SHARD_PLAN="plan.json")
    res = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/ci_pytest_shard.py"),
            "--shard-index",
            "0",
            "--shard-count",
            "2",
            "--",
            "-q",
            "-p",
            "no:cacheprovider",
            "--rootdir",
            str(outer_dir),
            "-c",
            str(outer_dir / "pytest.ini"),
            str(outer_dir / "test_outer.py"),
        ],
        cwd=outer_dir,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert res.returncode == 0, res.stdout + res.stderr
