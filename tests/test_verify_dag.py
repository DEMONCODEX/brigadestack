"""Tests for scripts/verify_dag.py and opt-in DAG mode in scripts/verify_focused.py."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import time
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load_script(name: str) -> ModuleType:
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


verify_dag = _load_script("verify_dag")


def test_validate_dag_topological_order_and_errors() -> None:
    Node = verify_dag.CheckNode
    nodes = [
        Node(node_id="c", label="c", command=("true",), deps=("a", "b")),
        Node(node_id="a", label="a", command=("true",)),
        Node(node_id="b", label="b", command=("true",), deps=("a",)),
    ]
    assert verify_dag.validate_dag(nodes) == ["a", "b", "c"]

    with pytest.raises(ValueError, match="duplicate node_id"):
        verify_dag.validate_dag(
            [
                Node(node_id="a", label="a1", command=("true",)),
                Node(node_id="a", label="a2", command=("true",)),
            ]
        )

    with pytest.raises(ValueError, match="unknown node"):
        verify_dag.validate_dag([Node(node_id="a", label="a", command=("true",), deps=("missing",))])

    with pytest.raises(ValueError, match="cycle"):
        verify_dag.validate_dag([Node(node_id="a", label="a", command=("true",), deps=("a",))])

    with pytest.raises(ValueError, match="cycle"):
        verify_dag.validate_dag(
            [
                Node(node_id="a", label="a", command=("true",), deps=("b",)),
                Node(node_id="b", label="b", command=("true",), deps=("a",)),
            ]
        )


def test_dag_runs_independent_nodes_in_parallel(tmp_path: Path) -> None:
    markers = tmp_path / "markers"
    markers.mkdir()
    script = """
import pathlib, sys, time
m = pathlib.Path(sys.argv[1])
self_name, other_name = sys.argv[2], sys.argv[3]
(m / f"{self_name}.started").write_text("1")
deadline = time.monotonic() + 5.0
while not (m / f"{other_name}.started").exists():
    if time.monotonic() > deadline:
        sys.exit(3)
    time.sleep(0.02)
print(f"ok-{self_name}")
"""
    Node = verify_dag.CheckNode
    nodes = [
        Node(node_id="n1", label="node 1", command=(sys.executable, "-c", script, str(markers), "n1", "n2")),
        Node(node_id="n2", label="node 2", command=(sys.executable, "-c", script, str(markers), "n2", "n1")),
    ]
    report = verify_dag.run_dag(
        nodes,
        repo_root=tmp_path,
        use_cache=False,
        replay_output=False,
        install_signal_handlers=False,
    )
    assert report.status == "pass"
    assert report.exit_code == 0
    assert [n.node_id for n in report.nodes] == ["n1", "n2"]
    assert all(n.status == "pass" for n in report.nodes)


def test_dag_enforces_dependency_ordering_and_failure_propagation(tmp_path: Path) -> None:
    order_log = tmp_path / "order.log"
    record = """
import pathlib, sys
with pathlib.Path(sys.argv[1]).open("a") as f:
    f.write(sys.argv[2] + "\\n")
sys.exit(int(sys.argv[3]))
"""
    Node = verify_dag.CheckNode
    nodes = [
        Node(node_id="a", label="A", command=(sys.executable, "-c", record, str(order_log), "a", "0")),
        Node(node_id="b", label="B", command=(sys.executable, "-c", record, str(order_log), "b", "7"), deps=("a",)),
        Node(node_id="c", label="C", command=(sys.executable, "-c", record, str(order_log), "c", "0"), deps=("b",)),
        Node(node_id="d", label="D", command=(sys.executable, "-c", record, str(order_log), "d", "0"), deps=("a",)),
    ]
    report = verify_dag.run_dag(
        nodes,
        repo_root=tmp_path,
        use_cache=False,
        replay_output=False,
        install_signal_handlers=False,
    )
    assert report.status == "fail"
    assert report.exit_code == 7
    by_id = {n.node_id: n for n in report.nodes}
    assert by_id["a"].status == "pass"
    assert by_id["b"].status == "fail"
    assert by_id["b"].exit_code == 7
    assert by_id["c"].status == "skipped"
    assert by_id["c"].exit_code is None
    assert by_id["c"].skipped_due_to == ("b",)
    assert by_id["d"].status == "pass"

    lines = order_log.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "a"
    assert set(lines) == {"a", "b", "d"}
    assert "c" not in lines


def test_dag_missing_executable_reports_error(tmp_path: Path) -> None:
    Node = verify_dag.CheckNode
    nodes = [
        Node(node_id="bad", label="missing bin", command=(str(tmp_path / "does-not-exist"),)),
        Node(node_id="after", label="after", command=(sys.executable, "-c", "print('never')"), deps=("bad",)),
    ]
    report = verify_dag.run_dag(
        nodes,
        repo_root=tmp_path,
        use_cache=False,
        replay_output=False,
        install_signal_handlers=False,
    )
    assert report.status == "fail"
    assert report.exit_code == 127
    by_id = {n.node_id: n for n in report.nodes}
    assert by_id["bad"].status == "error"
    assert by_id["bad"].exit_code == 127
    assert by_id["after"].status == "skipped"
    assert by_id["after"].skipped_due_to == ("bad",)


def test_dag_timeout_kills_node_and_skips_dependents(tmp_path: Path) -> None:
    Node = verify_dag.CheckNode
    nodes = [
        Node(
            node_id="slow",
            label="slow node",
            command=(sys.executable, "-c", "import time; time.sleep(30)"),
            timeout_s=0.15,
        ),
        Node(
            node_id="downstream",
            label="downstream",
            command=(sys.executable, "-c", "print('never')"),
            deps=("slow",),
        ),
    ]
    report = verify_dag.run_dag(
        nodes,
        repo_root=tmp_path,
        use_cache=False,
        replay_output=False,
        install_signal_handlers=False,
    )
    assert report.status == "fail"
    assert report.exit_code == 124
    by_id = {n.node_id: n for n in report.nodes}
    assert by_id["slow"].status == "timeout"
    assert by_id["slow"].exit_code == 124
    assert by_id["downstream"].status == "skipped"
    assert by_id["downstream"].skipped_due_to == ("slow",)


def test_dag_fail_fast_returns_failure_exit_code_not_cancelled_sibling(tmp_path: Path) -> None:
    Node = verify_dag.CheckNode
    nodes = [
        Node(
            node_id="slow_sibling",
            label="slow sibling",
            command=(sys.executable, "-c", "import time; time.sleep(30)"),
        ),
        Node(
            node_id="fast_fail",
            label="fast fail",
            command=(sys.executable, "-c", "import sys, time; time.sleep(0.05); sys.exit(9)"),
        ),
    ]
    report = verify_dag.run_dag(
        nodes,
        repo_root=tmp_path,
        use_cache=False,
        fail_fast=True,
        replay_output=False,
        install_signal_handlers=False,
    )
    assert report.status == "fail"
    assert report.exit_code == 9
    by_id = {n.node_id: n for n in report.nodes}
    assert by_id["fast_fail"].status == "fail"
    assert by_id["slow_sibling"].status == "cancelled"


@pytest.mark.skipif(os.name != "posix", reason="POSIX signal cancellation test")
def test_dag_cancellation_stops_children_cleanly(tmp_path: Path) -> None:
    pid_file = tmp_path / "child.pid"
    started = tmp_path / "child.started"
    runner_script = f"""
import importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location("verify_dag", {str(ROOT / "scripts/verify_dag.py")!r})
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
child_code = (
    "import os, pathlib, time; "
    "pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid())); "
    "pathlib.Path({str(started)!r}).write_text('1'); "
    "time.sleep(30)"
)
nodes = [mod.CheckNode(node_id="sleeper", label="sleeper", command=(sys.executable, "-c", child_code))]
rep = mod.run_dag(nodes, repo_root=pathlib.Path({str(tmp_path)!r}), use_cache=False, replay_output=False)
sys.exit(rep.exit_code)
"""
    proc = subprocess.Popen(
        [sys.executable, "-c", runner_script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 10.0
    while not started.exists():
        assert time.monotonic() < deadline, "child did not start in time"
        time.sleep(0.02)
    child_pid = int(pid_file.read_text(encoding="utf-8").strip())
    proc.send_signal(signal.SIGTERM)
    returncode = proc.wait(timeout=10)
    assert returncode == 128 + signal.SIGTERM
    # Confirm child process was stopped and reaped.
    time.sleep(0.1)
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)


def test_dag_cache_hit_and_content_hash_invalidation_even_with_same_mtime(tmp_path: Path) -> None:
    target = tmp_path / "module.py"
    target.write_text("VALUE = 100\n", encoding="utf-8")
    counter = tmp_path / "runs.txt"
    cache_dir = tmp_path / "cache"

    cmd = (
        sys.executable,
        "-c",
        (
            f"import pathlib; p = pathlib.Path({str(counter)!r}); "
            f"n = int(p.read_text()) if p.exists() else 0; "
            f"p.write_text(str(n + 1)); "
            f"print(pathlib.Path({str(target)!r}).read_text().strip())"
        ),
    )
    Node = verify_dag.CheckNode
    nodes = [Node(node_id="check_mod", label="check mod", command=cmd, input_paths=("module.py",))]

    # First run: cache miss
    r1 = verify_dag.run_dag(
        nodes,
        repo_root=tmp_path,
        cache_dir=cache_dir,
        use_cache=True,
        replay_output=False,
        install_signal_handlers=False,
    )
    assert r1.status == "pass"
    assert r1.cache_hits == 0 and r1.cache_misses == 1
    assert counter.read_text() == "1"
    assert b"VALUE = 100" in r1.nodes[0].output

    # Second run unchanged: cache hit, command not executed again
    r2 = verify_dag.run_dag(
        nodes,
        repo_root=tmp_path,
        cache_dir=cache_dir,
        use_cache=True,
        replay_output=False,
        install_signal_handlers=False,
    )
    assert r2.status == "pass"
    assert r2.cache_hits == 1 and r2.cache_misses == 0
    assert r2.nodes[0].cached is True
    assert counter.read_text() == "1"
    assert r2.nodes[0].output == r1.nodes[0].output

    # Third run: same-size edit with preserved mtime MUST invalidate cache (content-hashed!)
    orig_stat = target.stat()
    target.write_text("VALUE = 200\n", encoding="utf-8")
    assert target.stat().st_size == orig_stat.st_size
    os.utime(target, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))

    r3 = verify_dag.run_dag(
        nodes,
        repo_root=tmp_path,
        cache_dir=cache_dir,
        use_cache=True,
        replay_output=False,
        install_signal_handlers=False,
    )
    assert r3.status == "pass"
    assert r3.cache_hits == 0 and r3.cache_misses == 1
    assert counter.read_text() == "2"
    assert b"VALUE = 200" in r3.nodes[0].output


def test_dag_cache_skips_failures_and_handles_corrupt_entries(tmp_path: Path) -> None:
    target = tmp_path / "f.py"
    target.write_text("x = 1\n", encoding="utf-8")
    cache_dir = tmp_path / "cache"
    Node = verify_dag.CheckNode

    failing = [
        Node(
            node_id="fail_node",
            label="fail",
            command=(sys.executable, "-c", "import sys; sys.exit(2)"),
            input_paths=("f.py",),
        )
    ]
    rf = verify_dag.run_dag(
        failing,
        repo_root=tmp_path,
        cache_dir=cache_dir,
        use_cache=True,
        replay_output=False,
        install_signal_handlers=False,
    )
    assert rf.exit_code == 2
    assert rf.cache_hits == 0
    # Nothing cached for failing node
    assert not list(cache_dir.glob("*.json")) if cache_dir.exists() else True

    passing = [
        Node(node_id="ok_node", label="ok", command=(sys.executable, "-c", "print('fresh')"), input_paths=("f.py",))
    ]
    r1 = verify_dag.run_dag(
        passing,
        repo_root=tmp_path,
        cache_dir=cache_dir,
        use_cache=True,
        replay_output=False,
        install_signal_handlers=False,
    )
    assert r1.status == "pass"
    cache_files = list(cache_dir.glob("*.json"))
    assert len(cache_files) == 1
    # Corrupt cache file -> must ignore cleanly and recompute
    cache_files[0].write_text("{not valid json", encoding="utf-8")
    r2 = verify_dag.run_dag(
        passing,
        repo_root=tmp_path,
        cache_dir=cache_dir,
        use_cache=True,
        replay_output=False,
        install_signal_handlers=False,
    )
    assert r2.status == "pass"
    assert r2.cache_hits == 0 and r2.cache_misses == 1


def test_dag_cache_skips_write_when_input_changes_during_execution(tmp_path: Path) -> None:
    target = tmp_path / "mutated.py"
    target.write_text("BROKEN = True\n", encoding="utf-8")
    cache_dir = tmp_path / "cache"
    Node = verify_dag.CheckNode
    # Command mutates its own watched input file during execution and exits 0.
    mutating = [
        Node(
            node_id="mutate_node",
            label="mutate",
            command=(
                sys.executable,
                "-c",
                f"import pathlib; pathlib.Path({str(target)!r}).write_text('BROKEN = False\\n')",
            ),
            input_paths=("mutated.py",),
        )
    ]
    r1 = verify_dag.run_dag(
        mutating,
        repo_root=tmp_path,
        cache_dir=cache_dir,
        use_cache=True,
        replay_output=False,
        install_signal_handlers=False,
    )
    assert r1.status == "pass"
    # Pre-run key must NOT be cached because the input changed mid-run.
    assert not list(cache_dir.glob("*.json")) if cache_dir.exists() else True


@pytest.mark.skipif(os.name == "nt", reason="POSIX fake tool stubs")
def test_verify_focused_opt_in_dag_flag_and_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tool_dir = tmp_path / "bin"
    tool_dir.mkdir()
    log_path = tmp_path / "tools.log"
    cache_dir = tmp_path / "dag-cache"
    report_path = tmp_path / "dag-report.json"

    stub = """#!/bin/sh
line=$(basename "$0")
for arg in "$@"; do line=$(printf '%s\\t%s' "$line" "$arg"); done
printf '%s\\n' "$line" >> "$VERIFY_LOG"
"""
    for name in ("ruff", "mypy", "python", "pytest"):
        path = tool_dir / name
        text = stub
        if name == "python":
            text += f'if [ "$1" = "scripts/verify_focused.py" ]; then exec {shlex.quote(sys.executable)} "$@"; fi\n'
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)

    monkeypatch.setenv("PY", str(tool_dir))
    monkeypatch.setenv("VERIFY_LOG", str(log_path))

    # First run via --dag flag: populates cache and runs selected pytest slice
    completed1 = subprocess.run(
        [
            str(ROOT / "scripts/verify-focused"),
            "--dag",
            "--dag-cache-dir",
            str(cache_dir),
            "--dag-report",
            str(report_path),
            "tests/test_verify_dag.py",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        env=os.environ.copy(),
    )
    assert completed1.returncode == 0, completed1.stdout + completed1.stderr
    report1 = json.loads(report_path.read_text(encoding="utf-8"))
    assert report1["status"] == "pass"
    assert report1["cache_hits"] == 0
    assert report1["cache_misses"] == 8
    assert log_path.read_text(encoding="utf-8").splitlines()[-1] == "pytest\t-q\ttests/test_verify_dag.py"

    # Second run via BRIGADE_VERIFY_DAG=1 env: all 8 static nodes hit cache
    env2 = os.environ.copy()
    env2["BRIGADE_VERIFY_DAG"] = "1"
    env2["BRIGADE_VERIFY_DAG_CACHE_DIR"] = str(cache_dir)
    env2["BRIGADE_VERIFY_DAG_REPORT"] = str(report_path)
    completed2 = subprocess.run(
        [str(ROOT / "scripts/verify-focused"), "tests/test_verify_dag.py"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        env=env2,
    )
    assert completed2.returncode == 0, completed2.stdout + completed2.stderr
    report2 = json.loads(report_path.read_text(encoding="utf-8"))
    assert report2["status"] == "pass"
    assert report2["cache_hits"] == 8
    assert report2["cache_misses"] == 0
    assert "[cached]" in completed2.stdout

    # --dag-static-only rejects trailing pytest args/separators and never runs pytest
    completed3 = subprocess.run(
        [str(ROOT / "scripts/verify-focused"), "--dag-static-only", "--"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        env=os.environ.copy(),
    )
    assert completed3.returncode == 2
    assert "does not accept pytest arguments" in completed3.stderr
