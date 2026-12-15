"""Phase 1C: the RFC 3.3 pytest plugin and its ci_pytest_shard forwarding.

The end-to-end contract these tests pin: a real pytest run under the plugin
produces a JSONL stream the Rust protocol reader accepts, with dynamic
edges (touched files) and covered line ranges per nodeid, and the legacy
nodeid-events path is untouched when the new flag is absent.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import brigade_verify_plugin as plugin  # noqa: E402
from scripts import ci_pytest_shard  # noqa: E402


def _lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _probe(tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("def f():\n    return 1\n\ndef g():\n    return 2\n")
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    (tmp_path / "test_probe.py").write_text(
        "import pytest\n"
        "from pkg import f\n\n"
        "def test_f():\n"
        "    assert f() == 1\n\n"
        "def test_skip():\n"
        "    pytest.skip('later')\n\n"
        "def test_fail():\n"
        "    assert f() == 99\n"
    )


def _run_plugin(tmp_path: Path, events: Path, *extra: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONPATH": str(ROOT / "scripts")}
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "brigade_verify_plugin",
            f"--brigade-verify-events-out={events}",
            "--rootdir",
            str(tmp_path),
            *extra,
            str(tmp_path / "test_probe.py"),
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_terminal_mapping_distinguishes_fail_error_skip_and_strict_xpass():
    t = plugin.terminal_for_phases
    passed = {"setup": "passed", "call": "passed", "teardown": "passed"}
    assert t(passed, {}) == ("pass", "")
    assert t({**passed, "call": "failed"}, {"call": "boom"}) == ("fail", "boom")
    assert t({**passed, "setup": "failed"}, {"setup": "nope"}) == ("error", "nope")
    assert t({**passed, "call": "xpassed_strict"}, {}) == ("error", "strict xpass")
    assert t({**passed, "call": "xpassed"}, {}) == ("pass", "")
    # pytest reports an expected failure as a skipped call with wasxfail;
    # _phase_outcome renders it "xfailed", which must map to skip (the Rust
    # evaluate core counts error as fail, so xfail-as-error would corrupt
    # every shadow verdict on suites containing xfail tests).
    assert t({**passed, "call": "xfailed"}, {"call": "known bug"}) == ("skip", "known bug")
    assert t({**passed, "call": "xfailed"}, {}) == ("skip", "expected failure (xfail)")
    assert t({**passed, "call": "skipped"}, {"call": "Skipped: no db"}) == ("skip", "Skipped: no db")
    assert t({"setup": "passed"}, {})[0] == "error"


def test_terminal_event_always_carries_duration_including_zero():
    # Regression (windows-affected-shard CI): a fast skip rounded to
    # duration 0.0 and the skip branch omitted duration_s entirely.
    skip_zero = plugin.make_terminal_event("t.py::test_s", "skip", "later", 0.0, 0)
    assert skip_zero["duration_s"] == 0.0
    assert skip_zero["reason"] == "later"
    skip_none = plugin.make_terminal_event("t.py::test_s", "skip", "", None, 0)
    assert skip_none["duration_s"] == 0.0
    assert skip_none["reason"] == "skipped"
    passed = plugin.make_terminal_event("t.py::test_p", "pass", "", -1.5, 2, shard="0/1")
    assert passed["duration_s"] == 0.0
    assert passed["retry"] == 2 and passed["shard"] == "0/1"
    assert "reason" not in passed


def test_covered_payload_compresses_consecutive_lines():
    covered = plugin.covered_payload({"b.py": {5, 6, 7, 9}, "a.py": {1}})
    assert covered == [["a.py", 1, 1], ["b.py", 5, 7], ["b.py", 9, 9]]


def test_repo_relative_drops_absolute_and_escaping_paths(tmp_path):
    root = tmp_path.resolve()
    inside = root / "src" / "foo.py"
    assert plugin._repo_relative(str(inside), root) == "src/foo.py"
    assert plugin._repo_relative("/etc/passwd", root) is None
    assert plugin._repo_relative(str(root.parent / "outside.py"), root) is None
    assert plugin._repo_relative(12345, root) is None  # fd, not a path


def test_plugin_run_emits_rfc_events_with_dynamic_edges(tmp_path):
    _probe(tmp_path)
    events = tmp_path / "events.jsonl"
    result = _run_plugin(tmp_path, events)
    assert result.returncode == 1, result.stdout + result.stderr  # test_fail fails on purpose
    rows = _lines(events)
    kinds = [row["event"] for row in rows]
    assert kinds[0] == "meta"
    assert "runner_version" in rows[0] and "env_fingerprint" in rows[0] and "pid" in rows[0]
    terminals = {row["nodeid"]: row for row in rows if row["event"] in ("pass", "fail", "error", "skip")}
    assert terminals["test_probe.py::test_f"]["event"] == "pass"
    assert terminals["test_probe.py::test_f"]["duration_s"] >= 0
    assert terminals["test_probe.py::test_f"]["retry"] == 0
    assert "pkg/__init__.py" in terminals["test_probe.py::test_f"]["touched"]
    covered = terminals["test_probe.py::test_f"]["covered"]
    assert ["pkg/__init__.py", 2, 2] in covered
    assert terminals["test_probe.py::test_skip"]["event"] == "skip"
    assert terminals["test_probe.py::test_skip"]["reason"]
    assert terminals["test_probe.py::test_fail"]["event"] == "fail"
    # Every path emitted is repo-relative (the Rust reader rejects the
    # whole batch otherwise).
    for row in terminals.values():
        for path in row.get("touched", []):
            assert not path.startswith("/") and ".." not in Path(path).parts
        for path, _start, _end in row.get("covered", []):
            assert not path.startswith("/") and ".." not in Path(path).parts
    starts = [row for row in rows if row["event"] == "start"]
    assert {row["nodeid"] for row in starts} == set(terminals)


def test_plugin_touched_includes_files_opened_by_the_test(tmp_path):
    _probe(tmp_path)
    (tmp_path / "data.txt").write_text("payload")
    (tmp_path / "test_probe.py").write_text("def test_reads():\n    assert open('data.txt').read() == 'payload'\n")
    events = tmp_path / "events.jsonl"
    result = _run_plugin(tmp_path, events)
    assert result.returncode == 0, result.stdout + result.stderr
    (terminal,) = [row for row in _lines(events) if row["event"] == "pass"]
    assert "data.txt" in terminal["touched"]


def test_plugin_attempt_two_marks_retry_lineage(tmp_path):
    _probe(tmp_path)
    events = tmp_path / "events.jsonl"
    result = _run_plugin(tmp_path, events, "--brigade-verify-attempt=2")
    assert result.returncode == 1
    for row in _lines(events):
        if row["event"] in ("pass", "fail", "skip", "start"):
            assert row["retry"] == 1


def test_plugin_under_xdist_merges_worker_parts_once(tmp_path):
    pytest.importorskip("xdist")
    _probe(tmp_path)
    events = tmp_path / "events.jsonl"
    result = _run_plugin(tmp_path, events, "-n", "2", "--dist=worksteal")
    assert result.returncode == 1, result.stdout + result.stderr
    rows = _lines(events)
    terminals = [row for row in rows if row["event"] in ("pass", "fail", "skip")]
    assert {row["nodeid"] for row in terminals} == {
        "test_probe.py::test_f",
        "test_probe.py::test_skip",
        "test_probe.py::test_fail",
    }
    assert len(terminals) == 3
    worker_ids = {row["worker_id"] for row in rows if row["event"] == "meta"}
    assert worker_ids and worker_ids <= {"gw0", "gw1"}
    assert not (tmp_path / "events.jsonl.parts").exists()


def test_ci_shard_forwards_verify_events_path_and_retry_env(monkeypatch, tmp_path):
    recorded = {}

    def fake_main(args):
        recorded["args"] = args
        return 0

    monkeypatch.setattr(ci_pytest_shard.pytest, "main", fake_main)
    events = tmp_path / "verify-events.jsonl"
    result = ci_pytest_shard.main(
        ["--shard-index", "1", "--shard-count", "4", "--verify-events-out", str(events), "--", "-q"]
    )
    assert result == 0
    assert f"--ci-verify-events-out={events.resolve()}" in recorded["args"]

    retry_env = ci_pytest_shard._retry_env(tmp_path, verify_events_out=events, shard_index=1, shard_count=4)
    assert retry_env[ci_pytest_shard.VERIFY_EVENTS_ENV] == str(events)
    assert retry_env[ci_pytest_shard.VERIFY_ATTEMPT_ENV] == "2"
    assert retry_env[ci_pytest_shard.VERIFY_SHARD_ENV] == "1/4"
    plain_env = ci_pytest_shard._retry_env(tmp_path)
    assert ci_pytest_shard.VERIFY_EVENTS_ENV not in plain_env


def test_ci_shard_verify_events_end_to_end_with_retry_lineage(tmp_path):
    _probe(tmp_path)
    events = tmp_path / "verify-events.jsonl"
    env = {key: value for key, value in os.environ.items() if not key.startswith(("COV_CORE_", "COVERAGE_"))}
    env["GITHUB_EVENT_NAME"] = "pull_request"
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "ci_pytest_shard.py"),
            "--retry-report",
            str(tmp_path / "retry.json"),
            "--verify-events-out",
            str(events),
            "--shard-index",
            "0",
            "--shard-count",
            "1",
            "--",
            "-q",
            str(tmp_path / "test_probe.py"),
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 1, result.stdout + result.stderr
    rows = _lines(events)
    terminals = [row for row in rows if row["event"] in ("pass", "fail", "error", "skip")]
    retries = {row["retry"] for row in terminals}
    # test_fail is not retry-recovered (it always fails); the retry child
    # still re-runs it at attempt 2, so both retry levels are present and
    # no terminal event lacks the RFC-required fields.
    assert retries == {0, 1}
    for row in terminals:
        assert "duration_s" in row and "retry" in row
        if row["event"] == "skip":
            assert row["reason"]
    assert "pkg/__init__.py" in next(row for row in terminals if row["nodeid"].endswith("test_f"))["touched"]


def test_plugin_maps_xfail_and_xpass_variants_in_a_real_run(tmp_path):
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    (tmp_path / "test_probe.py").write_text(
        "import pytest\n\n"
        "@pytest.mark.xfail(reason='known bug')\n"
        "def test_xf():\n    assert False\n\n"
        "@pytest.mark.xfail\n"
        "def test_lax_xpass():\n    pass\n\n"
        "@pytest.mark.xfail(strict=True)\n"
        "def test_strict_xpass():\n    pass\n"
    )
    events = tmp_path / "events.jsonl"
    result = _run_plugin(tmp_path, events)
    # Strict xpass fails the run; xfail and lax xpass do not.
    assert result.returncode == 1, result.stdout + result.stderr
    terminals = {row["nodeid"]: row for row in _lines(events) if row["event"] in ("pass", "fail", "error", "skip")}
    assert terminals["test_probe.py::test_xf"]["event"] == "skip"
    assert terminals["test_probe.py::test_xf"]["reason"]
    assert terminals["test_probe.py::test_lax_xpass"]["event"] == "pass"
    assert terminals["test_probe.py::test_strict_xpass"]["event"] == "error"


def test_plugin_touched_includes_files_opened_by_test_threads(tmp_path):
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    (tmp_path / "data.txt").write_text("payload")
    (tmp_path / "test_probe.py").write_text(
        "import threading\n\n"
        "def test_thread_reads():\n"
        "    seen = []\n"
        "    t = threading.Thread(target=lambda: seen.append(open('data.txt').read()))\n"
        "    t.start(); t.join()\n"
        "    assert seen == ['payload']\n"
    )
    events = tmp_path / "events.jsonl"
    result = _run_plugin(tmp_path, events)
    assert result.returncode == 0, result.stdout + result.stderr
    (terminal,) = [row for row in _lines(events) if row["event"] == "pass"]
    assert "data.txt" in terminal["touched"]


def test_plugin_never_attributes_itself_or_ci_shard_to_a_test(tmp_path):
    # Copy the harness modules inside the root, the exact layout the CI
    # forwarding uses (scripts/ in-tree), and assert neither is attributed.
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for name in ("brigade_verify_plugin.py", "ci_pytest_shard.py"):
        (scripts / name).write_text((ROOT / "scripts" / name).read_text(encoding="utf-8"))
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    (tmp_path / "test_probe.py").write_text("def test_ok():\n    pass\n")
    events = tmp_path / "events.jsonl"
    env = {**os.environ, "PYTHONPATH": str(scripts)}
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "brigade_verify_plugin",
            "-p",
            "ci_pytest_shard",
            f"--ci-nodeid-events-out={tmp_path / 'legacy.jsonl'}",
            f"--ci-verify-events-out={events}",
            "--ci-shard-index=0",
            "--ci-shard-count=1",
            "--rootdir",
            str(tmp_path),
            str(tmp_path / "test_probe.py"),
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    (terminal,) = [row for row in _lines(events) if row["event"] == "pass"]
    for harness in ("scripts/brigade_verify_plugin.py", "scripts/ci_pytest_shard.py"):
        assert harness not in terminal.get("touched", []), terminal
        assert all(row[0] != harness for row in terminal.get("covered", [])), terminal


def test_plugin_fresh_run_discards_stale_events_and_parts(tmp_path):
    _probe(tmp_path)
    events = tmp_path / "events.jsonl"
    events.write_text('{"event":"fail","nodeid":"stale.py::test_old","duration_s":1,"retry":0}\n')
    parts = tmp_path / "events.jsonl.parts"
    parts.mkdir()
    (parts / "gw9-999.jsonl").write_text('{"event":"pass","nodeid":"stale.py::test_part","duration_s":1,"retry":0}\n')
    result = _run_plugin(tmp_path, events)
    assert result.returncode == 1, result.stdout + result.stderr
    nodeids = {row.get("nodeid") for row in _lines(events)}
    assert "stale.py::test_old" not in nodeids and "stale.py::test_part" not in nodeids


def test_plugin_no_trace_mode_emits_touched_only(tmp_path):
    _probe(tmp_path)
    events = tmp_path / "events.jsonl"
    result = _run_plugin(tmp_path, events, "--brigade-verify-no-trace")
    assert result.returncode == 1, result.stdout + result.stderr
    rows = _lines(events)
    assert rows[0]["trace"] is False
    for row in rows:
        assert "covered" not in row


def test_plugin_survives_a_test_that_leaves_a_tracer_installed(tmp_path):
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    (tmp_path / "test_probe.py").write_text(
        "import sys\n\n"
        "def test_leaves_tracer():\n"
        "    sys.settrace(lambda frame, event, arg: None)\n\n"
        "def test_after():\n"
        "    assert True\n"
    )
    events = tmp_path / "events.jsonl"
    result = _run_plugin(tmp_path, events)
    # The leaked tracer disables line capture for later tests; the run and
    # the later test's terminal event still succeed (touched-only).
    assert result.returncode == 0, result.stdout + result.stderr
    terminals = {row["nodeid"]: row for row in _lines(events) if row["event"] == "pass"}
    assert set(terminals) == {"test_probe.py::test_leaves_tracer", "test_probe.py::test_after"}


def test_retry_env_carries_verify_root(monkeypatch, tmp_path):
    events = tmp_path / "verify.jsonl"
    root = tmp_path / "root"
    env = ci_pytest_shard._retry_env(tmp_path, verify_events_out=events, verify_root=root)
    assert env[ci_pytest_shard.VERIFY_ROOT_ENV] == str(root)
    monkeypatch.setenv(ci_pytest_shard.VERIFY_ROOT_ENV, str(root))
    plain = ci_pytest_shard._retry_env(tmp_path)
    assert ci_pytest_shard.VERIFY_ROOT_ENV not in plain
