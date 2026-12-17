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
import re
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


def _assert_safe_repo_relative(path: str) -> None:
    assert isinstance(path, str) and path
    assert not path.startswith(("/", "\\"))
    assert "\\" not in path and "\x00" not in path
    assert not re.match(r"^[A-Za-z]:", path)
    assert all(part not in ("", ".", "..") for part in path.split("/"))


def _write_hardening_probe(tmp_path: Path) -> None:
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    (tmp_path / "data.txt").write_text("payload")
    (tmp_path / "test_probe.py").write_text(
        "import os\n"
        "from pathlib import Path\n"
        "\n"
        "def test_outside_and_windows_shaped_paths(tmp_path):\n"
        "    outside = tmp_path / 'outside.txt'\n"
        "    outside.write_text('outside')\n"
        "    assert outside.read_text() == 'outside'\n"
        "    target = tmp_path / 'D:\\\\a\\\\_temp\\\\repo'\n"
        "    if os.name == 'posix':\n"
        "        target.mkdir()\n"
        "        flags = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0)\n"
        "        descriptor = os.open(target.parent.anchor, flags)\n"
        "        try:\n"
        "            for component in (*target.parent.parts[1:], target.name):\n"
        "                child = os.open(component, flags, dir_fd=descriptor)\n"
        "                os.close(descriptor)\n"
        "                descriptor = child\n"
        "        finally:\n"
        "            os.close(descriptor)\n"
        "    else:\n"
        "        assert target.name == 'repo'\n"
        "\n"
        "def test_reads_repo_data():\n"
        "    with open('data.txt', encoding='utf-8') as handle:\n"
        "        assert handle.read() == 'payload'\n"
    )


def _brigade_verify_binary() -> Path | None:
    configured = os.environ.get("BRIGADE_VERIFY_BIN")
    candidates: list[Path] = [Path(configured)] if configured else []
    exe = "brigade-verify.exe" if os.name == "nt" else "brigade-verify"
    candidates.extend([ROOT / "engines" / "verify" / "target" / profile / exe for profile in ("debug", "release")])
    return next((candidate for candidate in candidates if candidate.is_file()), None)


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


def test_repo_relative_rejects_windows_shaped_bare_and_escaping_paths(tmp_path, monkeypatch):
    root = (tmp_path / "repo").resolve()
    root.mkdir()
    monkeypatch.chdir(root)
    for bad in (
        "D:\\a\\_temp\\repo",
        "D:/a/_temp/repo",
        "D:relative",
        "/etc/passwd",
        "../outside.py",
        "popen-gw0",
        "pytest-0",
        "pytest-of-runner",
        "tmp",
        "test_windows_rendering_keeps_a0",
        "",
    ):
        assert plugin._repo_relative(bad, root) is None, bad
    for shape in ("D:\\a\\_temp\\repo", "D:/a/_temp/repo", "\\\\server\\share", "../x", "/x", "a//b"):
        assert not plugin._is_safe_relative_path(shape), shape
    # A relative path that genuinely exists under the repo root stays relative.
    (root / "data.txt").write_text("payload")
    assert plugin._repo_relative("data.txt", root) == "data.txt"
    (root / "src").mkdir()
    (root / "src" / "foo.py").write_text("x = 1\n")
    assert plugin._repo_relative("src/foo.py", root) == "src/foo.py"
    assert plugin._repo_relative(str(root / "src" / "foo.py"), root) == "src/foo.py"


def test_capture_rejects_host_shaped_paths_even_if_inserted_directly(tmp_path, monkeypatch):
    root = (tmp_path / "repo").resolve()
    root.mkdir()
    events = root / "events.jsonl"
    capture = plugin._Capture(root, events)
    monkeypatch.chdir(root)
    for bad in (
        "D:\\a\\_temp\\repo",
        "D:/a/_temp/repo",
        "popen-gw0",
        "pytest-0",
        "tmp",
        "../outside.py",
        "/etc/passwd",
        str(tmp_path / "outside.txt"),
    ):
        capture.note_open(bad)
    capture.note_line("D:\\a\\_temp\\repo\\test.py", 1)
    capture.note_line("popen-gw0/test.py", 2)
    assert capture.touched == set()
    assert capture.covered == {}
    capture.touched.add("D:\\a\\_temp\\repo")
    capture.covered["../popen-gw0/test.py"] = {1}
    assert capture.payload() == ([], [])
    (root / "pkg").mkdir()
    (root / "pkg" / "mod.py").write_text("x = 1\n")
    capture.note_open("pkg/mod.py")
    capture.note_line(str(root / "pkg" / "mod.py"), 1)
    touched, covered = capture.payload()
    assert touched == ["pkg/mod.py"]
    assert covered == [["pkg/mod.py", 1, 1]]


def test_audit_hook_drops_relative_dirfd_components_but_keeps_cwd_opens(tmp_path, monkeypatch):
    root = (tmp_path / "repo").resolve()
    root.mkdir()
    (root / "data.txt").write_text("payload")
    capture = plugin._Capture(root, root / "events.jsonl")
    monkeypatch.chdir(root)
    monkeypatch.setattr(plugin, "_ACTIVE_CAPTURES", {capture})
    # os.open audit events pass mode=None; a relative component may belong to
    # an arbitrary dir_fd (no-follow parent walk), not to the repo root.
    for component in ("popen-gw0", "pytest-0", "pytest-of-runner", "tmp", "D:\\a\\_temp\\repo"):
        plugin._audit_hook("open", (component, None, 128))
    assert capture.touched == set()
    # Built-in open passes a mode string: a real cwd-relative repo file stays.
    plugin._audit_hook("open", ("data.txt", "r", 0))
    assert capture.touched == {"data.txt"}
    outside = tmp_path / "outside.txt"
    outside.write_text("outside")
    plugin._audit_hook("open", (str(outside), "r", 0))
    plugin._audit_hook("open", (str(outside), None, 128))
    assert capture.touched == {"data.txt"}


def test_plugin_hardening_probe_emits_only_valid_repo_relative_paths(tmp_path):
    _write_hardening_probe(tmp_path)
    events = tmp_path / "events.jsonl"
    result = _run_plugin(tmp_path, events)
    assert result.returncode == 0, result.stdout + result.stderr
    terminals = {row["nodeid"]: row for row in _lines(events) if row["event"] == "pass"}
    assert set(terminals) == {
        "test_probe.py::test_outside_and_windows_shaped_paths",
        "test_probe.py::test_reads_repo_data",
    }
    for row in terminals.values():
        for path in row.get("touched", []):
            _assert_safe_repo_relative(path)
        for path, _start, _end in row.get("covered", []):
            _assert_safe_repo_relative(path)
    weird = terminals["test_probe.py::test_outside_and_windows_shaped_paths"]
    assert weird.get("touched") == ["test_probe.py"]
    for forbidden in (
        "popen-gw0",
        "pytest-0",
        "pytest-of-runner",
        "tmp",
        "test_windows_rendering_keeps_a0",
        "D:\\a\\_temp\\repo",
        "outside.txt",
    ):
        assert forbidden not in weird.get("touched", [])
    normal = terminals["test_probe.py::test_reads_repo_data"]
    assert "data.txt" in normal.get("touched", [])
    assert any(path == "test_probe.py" for path, _start, _end in normal.get("covered", []))


def test_plugin_hardening_probe_events_load_in_brigade_verify_edges_and_summarize(tmp_path):
    binary = _brigade_verify_binary()
    if binary is None:
        pytest.skip("brigade-verify binary not built")
    _write_hardening_probe(tmp_path)
    events = tmp_path / "events.jsonl"
    result = _run_plugin(tmp_path, events)
    assert result.returncode == 0, result.stdout + result.stderr
    edges = subprocess.run(
        [str(binary), "edges", "--events", str(events)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert edges.returncode == 0, edges.stderr
    edge_rows = json.loads(edges.stdout)
    by_node = {row["nodeid"]: row for row in edge_rows}
    assert "data.txt" in by_node["test_probe.py::test_reads_repo_data"]["touched"]
    for row in edge_rows:
        for path in row.get("touched", []):
            _assert_safe_repo_relative(path)
    summary = subprocess.run(
        [str(binary), "summarize", "--events", str(events)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert summary.returncode == 0, summary.stderr
    summary_rows = json.loads(summary.stdout)
    assert set(summary_rows["terminal_nodeids"]) == {
        "test_probe.py::test_outside_and_windows_shaped_paths",
        "test_probe.py::test_reads_repo_data",
    }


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


def test_plugin_outcomes_only_emits_outcomes_without_hooks_or_capture(tmp_path):
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    (tmp_path / "data.txt").write_text("payload")
    (tmp_path / "test_probe.py").write_text(
        "import os\n"
        "import sys\n"
        "import pytest\n"
        "import brigade_verify_plugin as plugin\n\n"
        "def test_passes_without_hooks():\n"
        "    with open('data.txt', encoding='utf-8') as handle:\n"
        "        assert handle.read() == 'payload'\n"
        "    assert plugin._AUDIT_REGISTERED is False\n"
        "    assert not plugin._ACTIVE_CAPTURES\n"
        "    assert sys.gettrace() is None\n\n"
        "def test_does_not_lstat_guarded_temp(tmp_path, monkeypatch):\n"
        "    real_lstat = os.lstat\n"
        "    def guarded(path, *args, **kwargs):\n"
        "        if str(path).endswith('.checkpoint.test.tmp'):\n"
        "            raise AssertionError('observer lstat on guarded temp path')\n"
        "        return real_lstat(path, *args, **kwargs)\n"
        "    monkeypatch.setattr(os, 'lstat', guarded)\n"
        "    (tmp_path / '.checkpoint.test.tmp').write_bytes(b'x')\n\n"
        "def test_fails():\n"
        "    assert False\n\n"
        "def test_skips():\n"
        "    pytest.skip('later')\n"
    )
    events = tmp_path / "events.jsonl"
    result = _run_plugin(tmp_path, events, "--brigade-verify-outcomes-only")
    assert result.returncode == 1, result.stdout + result.stderr
    rows = _lines(events)
    metas = [row for row in rows if row["event"] == "meta"]
    assert metas and all(row["capture"] is False and row["trace"] is False for row in metas)
    assert all("touched" not in row and "covered" not in row for row in rows)
    starts = {row["nodeid"] for row in rows if row["event"] == "start"}
    terminals = {row["nodeid"]: row for row in rows if row["event"] in ("pass", "fail", "error", "skip")}
    assert (
        starts
        == set(terminals)
        == {
            "test_probe.py::test_passes_without_hooks",
            "test_probe.py::test_does_not_lstat_guarded_temp",
            "test_probe.py::test_fails",
            "test_probe.py::test_skips",
        }
    )
    assert terminals["test_probe.py::test_passes_without_hooks"]["event"] == "pass"
    assert terminals["test_probe.py::test_passes_without_hooks"]["duration_s"] >= 0
    assert terminals["test_probe.py::test_does_not_lstat_guarded_temp"]["event"] == "pass"
    assert terminals["test_probe.py::test_fails"]["event"] == "fail"
    assert terminals["test_probe.py::test_skips"]["event"] == "skip"
    assert terminals["test_probe.py::test_skips"]["reason"]


def test_ci_shard_verify_outcomes_only_has_no_hooks_or_capture(tmp_path):
    _probe(tmp_path)
    events = tmp_path / "verify-outcomes.jsonl"
    env = {key: value for key, value in os.environ.items() if not key.startswith(("COV_CORE_", "COVERAGE_"))}
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "ci_pytest_shard.py"),
            "--verify-events-out",
            str(events),
            "--verify-outcomes-only",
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
    metas = [row for row in rows if row["event"] == "meta"]
    assert metas and all(row["capture"] is False and row["trace"] is False for row in metas)
    assert all("touched" not in row and "covered" not in row for row in rows)
    terminals = {row["nodeid"]: row for row in rows if row["event"] in ("pass", "fail", "error", "skip")}
    assert terminals["test_probe.py::test_f"]["event"] == "pass"
    assert terminals["test_probe.py::test_fail"]["event"] == "fail"
    assert terminals["test_probe.py::test_skip"]["event"] == "skip"


def test_ci_shard_verify_no_trace_emits_outcome_only_events(tmp_path):
    _probe(tmp_path)
    events = tmp_path / "verify-outcomes.jsonl"
    env = {key: value for key, value in os.environ.items() if not key.startswith(("COV_CORE_", "COVERAGE_"))}
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "ci_pytest_shard.py"),
            "--verify-events-out",
            str(events),
            "--verify-no-trace",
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
    metas = [row for row in rows if row["event"] == "meta"]
    assert metas and all(row["trace"] is False for row in metas)
    assert all("covered" not in row for row in rows)
    terminals = {row["nodeid"]: row for row in rows if row["event"] in ("pass", "fail", "error", "skip")}
    assert terminals["test_probe.py::test_f"]["event"] == "pass"
    assert terminals["test_probe.py::test_fail"]["event"] == "fail"
    assert terminals["test_probe.py::test_skip"]["event"] == "skip"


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
    assert ci_pytest_shard.VERIFY_NO_TRACE_ENV not in env
    no_trace_env = ci_pytest_shard._retry_env(
        tmp_path, verify_events_out=events, verify_root=root, verify_no_trace=True
    )
    assert no_trace_env[ci_pytest_shard.VERIFY_NO_TRACE_ENV] == "1"
    outcomes_only_env = ci_pytest_shard._retry_env(
        tmp_path, verify_events_out=events, verify_root=root, verify_outcomes_only=True
    )
    assert outcomes_only_env[ci_pytest_shard.VERIFY_OUTCOMES_ONLY_ENV] == "1"
    assert ci_pytest_shard.VERIFY_NO_TRACE_ENV not in outcomes_only_env
    monkeypatch.setenv(ci_pytest_shard.VERIFY_ROOT_ENV, str(root))
    plain = ci_pytest_shard._retry_env(tmp_path)
    assert ci_pytest_shard.VERIFY_ROOT_ENV not in plain
    assert ci_pytest_shard.VERIFY_NO_TRACE_ENV not in plain
    assert ci_pytest_shard.VERIFY_OUTCOMES_ONLY_ENV not in plain
