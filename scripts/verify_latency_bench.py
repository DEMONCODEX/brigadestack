#!/usr/bin/env python3
"""Reproducible latency benchmark for #3569 Phase 1 exit gates.

Measures:
1. Warm `brigade-verify serve` snapshot refresh + `plan` latency on a one-file
   edit (p50/p95 against the 100 ms Phase 1 exit-gate target).
2. `verify-focused` static-check DAG timings (cold parallel and cached warm)
   against the serial baseline (targets: < 2 s fully cached, < 6 s cold).

Defaults to isolated temporary fixtures and non-failing measurement mode (exit 0)
so noisy local timings never break CI. Pass `--mode repo` to benchmark against
this checkout, `--json-out PATH` to persist the machine-readable report, and
`--fail-on-target-miss` to enforce exit-gate thresholds.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import importlib.util
import json
import math
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from types import ModuleType
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DAEMON_TARGET_MS = 100.0
DAG_CACHED_TARGET_MS = 2000.0
DAG_COLD_TARGET_MS = 6000.0


def _load_verify_dag() -> ModuleType:
    module_path = Path(__file__).resolve().parent / "verify_dag.py"
    spec = importlib.util.spec_from_file_location("verify_dag", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {module_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def percentile(samples: list[float], pct: float) -> float:
    """Nearest-rank percentile over a non-empty list of floats."""
    if not samples:
        raise ValueError("samples must be non-empty")
    if pct <= 0:
        return min(samples)
    if pct >= 100:
        return max(samples)
    ordered = sorted(samples)
    rank = max(1, math.ceil((pct / 100.0) * len(ordered)))
    return ordered[min(rank - 1, len(ordered) - 1)]


def summarize_samples(samples_ms: list[float], target_ms: float | None = None) -> dict[str, Any]:
    if not samples_ms:
        return {
            "count": 0,
            "samples_ms": [],
            "min_ms": None,
            "p50_ms": None,
            "p95_ms": None,
            "max_ms": None,
            "mean_ms": None,
            "target_ms": target_ms,
            "passed": None,
        }
    p50 = percentile(samples_ms, 50.0)
    p95 = percentile(samples_ms, 95.0)
    summary: dict[str, Any] = {
        "count": len(samples_ms),
        "samples_ms": [round(val, 3) for val in samples_ms],
        "min_ms": round(min(samples_ms), 3),
        "p50_ms": round(p50, 3),
        "p95_ms": round(p95, 3),
        "max_ms": round(max(samples_ms), 3),
        "mean_ms": round(sum(samples_ms) / len(samples_ms), 3),
        "target_ms": target_ms,
    }
    if target_ms is not None:
        summary["p50_pass"] = p50 < target_ms
        summary["p95_pass"] = p95 < target_ms
        summary["passed"] = p95 < target_ms
    return summary


def find_verify_binary(explicit: Path | None = None) -> Path | None:
    if explicit is not None:
        return explicit if explicit.is_file() else None
    env_bin = os.environ.get("BRIGADE_VERIFY_BIN")
    if env_bin:
        candidate = Path(env_bin)
        if candidate.is_file():
            return candidate
    exe_name = "brigade-verify.exe" if os.name == "nt" else "brigade-verify"
    for rel in (
        Path("engines/verify/target/release") / exe_name,
        Path("engines/verify/target/debug") / exe_name,
    ):
        candidate = REPO_ROOT / rel
        if candidate.is_file():
            return candidate
    located = shutil.which("brigade-verify")
    return Path(located) if located else None


def _create_fixture_repo(root: Path, file_count: int) -> Path:
    """Populate a deterministic multi-file Python fixture tree and return the probe file."""
    src_dir = root / "src" / "pkg"
    tests_dir = root / "tests"
    src_dir.mkdir(parents=True, exist_ok=True)
    tests_dir.mkdir(parents=True, exist_ok=True)
    (root / "pyproject.toml").write_text('[project]\nname = "fixture"\nversion = "0.1.0"\n', encoding="utf-8")
    (src_dir / "__init__.py").write_text('"""Fixture package."""\n', encoding="utf-8")
    for idx in range(max(1, file_count)):
        bucket = src_dir / f"b{idx % 10}"
        bucket.mkdir(exist_ok=True)
        (bucket / f"mod_{idx:04d}.py").write_text(
            f"VALUE_{idx} = {idx}\n\ndef compute_{idx}(x: int) -> int:\n    return x + VALUE_{idx}\n",
            encoding="utf-8",
        )
    probe = src_dir / "probe_target.py"
    probe.write_text("PROBE_REV = 0\n", encoding="utf-8")
    (tests_dir / "test_probe.py").write_text(
        "from pkg.probe_target import PROBE_REV\n\ndef test_probe() -> None:\n    assert PROBE_REV >= 0\n",
        encoding="utf-8",
    )
    return probe


def _send_stdio_request(proc: subprocess.Popen[str], payload: dict[str, Any]) -> dict[str, Any]:
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(json.dumps(payload) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    if not line:
        stderr_tail = proc.stderr.read() if proc.stderr is not None else ""
        raise RuntimeError(f"daemon closed stdout unexpectedly: {stderr_tail.strip()}")
    return json.loads(line)


def _send_tcp_request(host: str, port: int, payload: dict[str, Any]) -> dict[str, Any]:
    with socket.create_connection((host, port), timeout=10.0) as sock:
        sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        chunks: list[bytes] = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
            if b"\n" in chunk:
                break
    raw = b"".join(chunks).splitlines()[0]
    return json.loads(raw.decode("utf-8"))


def benchmark_daemon(
    *,
    verify_bin: Path | None,
    mode: str,
    samples: int = 15,
    warmup: int = 2,
    fixture_files: int = 300,
    transport: str = "stdio",
    target_ms: float = DAEMON_TARGET_MS,
) -> dict[str, Any]:
    """Benchmark warm `brigade-verify serve` snapshot refresh + plan on a one-file edit."""
    if verify_bin is None or not verify_bin.is_file():
        return {
            "status": "skipped",
            "reason": "brigade-verify binary not found (build engines/verify or pass --verify-bin)",
            "target_ms": target_ms,
            "passed": None,
        }

    with tempfile.TemporaryDirectory(prefix="brigade-verify-bench-daemon-") as tmp:
        tmp_path = Path(tmp)
        db_path = tmp_path / "receipts.db"
        cleanup_probe = False
        if mode == "repo":
            root = REPO_ROOT
            probe_rel = f".verify_latency_probe_{os.getpid()}.py"
            probe_path = root / probe_rel
            probe_path.write_text("# ephemeral latency probe\nPROBE_REV = 0\n", encoding="utf-8")
            cleanup_probe = True
        else:
            root = tmp_path / "repo"
            probe_path = _create_fixture_repo(root, fixture_files)
            probe_rel = probe_path.relative_to(root).as_posix()

        cmd = [
            str(verify_bin),
            "serve",
            "--root",
            str(root),
            "--db",
            str(db_path),
            "--transport",
            transport,
            "--idle-timeout-secs",
            "0",
        ]
        if transport == "tcp":
            cmd.extend(["--bind", "127.0.0.1:0"])

        proc: subprocess.Popen[str] | None = None
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE if transport == "stdio" else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
            )
            host, port = "127.0.0.1", 0
            if transport == "tcp":
                assert proc.stderr is not None
                ready_line = proc.stderr.readline().strip()
                if "listening on " not in ready_line:
                    raise RuntimeError(f"daemon failed to bind tcp: {ready_line}")
                addr_token = ready_line.split("listening on ", 1)[1].split()[0]
                host, port_str = addr_token.rsplit(":", 1)
                port = int(port_str)

            def call(payload: dict[str, Any]) -> dict[str, Any]:
                if transport == "tcp":
                    return _send_tcp_request(host, port, payload)
                assert proc is not None
                return _send_stdio_request(proc, payload)

            initial_status = call({"op": "status"})
            if not initial_status.get("ok"):
                raise RuntimeError(f"daemon status failed: {initial_status}")

            plan_template: dict[str, Any] = {
                "op": "plan",
                "refresh": True,
                "dynamic_edges": [
                    {"nodeid": "tests/test_probe.py::test_probe", "files": [probe_rel]},
                    {"nodeid": "tests/test_other.py::test_other", "files": ["src/pkg/__init__.py"]},
                ],
                "known_nodeids": [
                    "tests/test_probe.py::test_probe",
                    "tests/test_other.py::test_other",
                ],
                "ownership": [],
            }

            samples_ms: list[float] = []
            last_selected: list[str] = []
            total_iters = warmup + samples
            for idx in range(1, total_iters + 1):
                probe_path.write_text(
                    f"# ephemeral latency probe\nPROBE_REV = {idx}\nPAD = {'x' * idx}\n", encoding="utf-8"
                )
                t0 = time.perf_counter()
                resp = call(plan_template)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                if not resp.get("ok"):
                    raise RuntimeError(f"daemon plan failed: {resp}")
                if idx > warmup:
                    samples_ms.append(elapsed_ms)
                    last_selected = list(resp.get("result", {}).get("selected_nodeids", []))

            final_status = call({"op": "status"})
            snapshot = final_status.get("result", {}).get("snapshot", {})
            try:
                call({"op": "shutdown"})
            except Exception:
                pass
            proc.wait(timeout=5)
        finally:
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            if cleanup_probe and probe_path.exists():
                probe_path.unlink()

    stats = summarize_samples(samples_ms, target_ms=target_ms)
    return {
        "status": "ok",
        "mode": mode,
        "transport": transport,
        "verify_bin": str(verify_bin),
        "snapshot_files": snapshot.get("files"),
        "last_hashed_in_scan": snapshot.get("hashed_in_scan"),
        "last_reused_in_scan": snapshot.get("reused_in_scan"),
        "selected_nodeids": last_selected,
        "warmup": warmup,
        **stats,
    }


def _fixture_dag_nodes(root: Path, verify_dag: ModuleType) -> list[Any]:
    """Create deterministic fixture DAG nodes representing the static-check wave."""
    nodes = []
    specs = (
        ("lint", "fixture lint", "src/pkg", 0.04),
        ("format", "fixture format", "src/pkg", 0.04),
        ("typecheck", "fixture typecheck", "src/pkg", 0.06),
        ("version_sync", "fixture version sync", "pyproject.toml", 0.02),
        ("snapshot", "fixture snapshot", "src/pkg/probe_target.py", 0.03),
        ("ratchet", "fixture ratchet", "tests", 0.03),
    )
    for node_id, label, input_path, sleep_s in specs:
        code = f"import time; time.sleep({sleep_s}); print('{node_id}: ok')"
        nodes.append(
            verify_dag.CheckNode(
                node_id=node_id,
                label=label,
                command=(sys.executable, "-c", code),
                input_paths=(input_path,),
            )
        )
    return nodes


def benchmark_verify_focused_dag(
    *,
    mode: str,
    samples: int = 3,
    fixture_files: int = 100,
    cached_target_ms: float = DAG_CACHED_TARGET_MS,
    cold_target_ms: float = DAG_COLD_TARGET_MS,
) -> dict[str, Any]:
    """Benchmark serial baseline vs cold parallel DAG vs cached warm DAG."""
    verify_dag = _load_verify_dag()
    with tempfile.TemporaryDirectory(prefix="brigade-verify-bench-dag-") as tmp:
        tmp_path = Path(tmp)
        cache_dir = tmp_path / "dag-cache"
        if mode == "repo":
            root = REPO_ROOT
            nodes = verify_dag.default_static_dag_nodes(root)
        else:
            root = tmp_path / "repo"
            _create_fixture_repo(root, fixture_files)
            nodes = _fixture_dag_nodes(root, verify_dag)

        # 1. Serial baseline (max_workers=1, no cache)
        serial_ms: list[float] = []
        for _ in range(samples):
            report = verify_dag.run_dag(
                nodes,
                repo_root=root,
                cache_dir=cache_dir,
                use_cache=False,
                max_workers=1,
                replay_output=False,
                install_signal_handlers=False,
            )
            if report.exit_code != 0:
                raise RuntimeError(f"serial baseline failed with exit {report.exit_code}")
            serial_ms.append(report.duration_s * 1000.0)

        # 2. Cold parallel DAG (no cache)
        cold_ms: list[float] = []
        for _ in range(samples):
            report = verify_dag.run_dag(
                nodes,
                repo_root=root,
                cache_dir=cache_dir,
                use_cache=False,
                max_workers=len(nodes),
                replay_output=False,
                install_signal_handlers=False,
            )
            if report.exit_code != 0:
                raise RuntimeError(f"cold DAG failed with exit {report.exit_code}")
            cold_ms.append(report.duration_s * 1000.0)

        # 3. Populate cache once, then measure warm cached DAG runs
        populate = verify_dag.run_dag(
            nodes,
            repo_root=root,
            cache_dir=cache_dir,
            use_cache=True,
            max_workers=len(nodes),
            replay_output=False,
            install_signal_handlers=False,
        )
        if populate.exit_code != 0:
            raise RuntimeError(f"DAG cache populate failed with exit {populate.exit_code}")

        cached_ms: list[float] = []
        cached_hits = 0
        cached_misses = 0
        for _ in range(samples):
            report = verify_dag.run_dag(
                nodes,
                repo_root=root,
                cache_dir=cache_dir,
                use_cache=True,
                max_workers=len(nodes),
                replay_output=False,
                install_signal_handlers=False,
            )
            if report.exit_code != 0:
                raise RuntimeError(f"cached DAG failed with exit {report.exit_code}")
            cached_ms.append(report.duration_s * 1000.0)
            cached_hits = report.cache_hits
            cached_misses = report.cache_misses

    serial_stats = summarize_samples(serial_ms)
    cold_stats = summarize_samples(cold_ms, target_ms=cold_target_ms)
    cached_stats = summarize_samples(cached_ms, target_ms=cached_target_ms)
    serial_p50 = serial_stats["p50_ms"] or 1.0
    cold_p50 = cold_stats["p50_ms"] or 1.0
    cached_p50 = cached_stats["p50_ms"] or 1.0

    return {
        "status": "ok",
        "mode": mode,
        "node_count": len(nodes),
        "serial": serial_stats,
        "dag_cold": cold_stats,
        "dag_cached": {
            **cached_stats,
            "cache_hits": cached_hits,
            "cache_misses": cached_misses,
        },
        "speedup_cold_vs_serial": round(serial_p50 / cold_p50, 2),
        "speedup_cached_vs_serial": round(serial_p50 / cached_p50, 2),
    }


def run_benchmark(
    *,
    mode: str = "fixture",
    suite: str = "all",
    verify_bin: Path | None = None,
    daemon_samples: int = 15,
    daemon_warmup: int = 2,
    dag_samples: int = 3,
    fixture_files: int = 300,
    transport: str = "stdio",
) -> dict[str, Any]:
    """Run selected latency benchmarks and return a machine-readable report."""
    report: dict[str, Any] = {
        "schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": mode,
        "suite": suite,
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "cpu_count": os.cpu_count(),
        },
        "targets_ms": {
            "daemon_refresh_plan": DAEMON_TARGET_MS,
            "dag_cached": DAG_CACHED_TARGET_MS,
            "dag_cold": DAG_COLD_TARGET_MS,
        },
    }
    if suite in ("all", "daemon"):
        resolved_bin = find_verify_binary(verify_bin)
        report["daemon"] = benchmark_daemon(
            verify_bin=resolved_bin,
            mode=mode,
            samples=daemon_samples,
            warmup=daemon_warmup,
            fixture_files=fixture_files,
            transport=transport,
        )
    if suite in ("all", "dag"):
        report["verify_focused_dag"] = benchmark_verify_focused_dag(
            mode=mode,
            samples=dag_samples,
            fixture_files=fixture_files,
        )

    checks: list[bool] = []
    daemon_res = report.get("daemon")
    if isinstance(daemon_res, dict) and daemon_res.get("passed") is not None:
        checks.append(bool(daemon_res["passed"]))
    dag_res = report.get("verify_focused_dag")
    if isinstance(dag_res, dict) and dag_res.get("status") == "ok":
        for key in ("dag_cold", "dag_cached"):
            val = dag_res.get(key, {}).get("passed")
            if val is not None:
                checks.append(bool(val))
    report["all_measured_targets_passed"] = all(checks) if checks else None
    return report


def format_summary(report: dict[str, Any]) -> str:
    lines = [
        f"Brigade verify latency benchmark (mode={report['mode']}, suite={report['suite']})",
        f"Environment: Python {report['environment']['python']}, CPUs={report['environment']['cpu_count']}, {report['environment']['platform']}",
    ]
    daemon = report.get("daemon")
    if isinstance(daemon, dict):
        if daemon.get("status") == "ok":
            verdict = "PASS" if daemon.get("passed") else "FAIL"
            lines.append(
                f"Daemon refresh+plan ({daemon['transport']}, {daemon.get('snapshot_files')} files): "
                f"p50={daemon['p50_ms']} ms, p95={daemon['p95_ms']} ms "
                f"(target < {daemon['target_ms']} ms -> {verdict}; "
                f"hashed={daemon.get('last_hashed_in_scan')}, reused={daemon.get('last_reused_in_scan')})"
            )
        else:
            lines.append(f"Daemon refresh+plan: SKIPPED ({daemon.get('reason')})")

    dag = report.get("verify_focused_dag")
    if isinstance(dag, dict) and dag.get("status") == "ok":
        serial = dag["serial"]
        cold = dag["dag_cold"]
        cached = dag["dag_cached"]
        lines.append(
            f"verify-focused static checks ({dag['node_count']} nodes):\n"
            f"  serial baseline: p50={serial['p50_ms']} ms, p95={serial['p95_ms']} ms\n"
            f"  dag cold:        p50={cold['p50_ms']} ms, p95={cold['p95_ms']} ms "
            f"(target < {cold['target_ms']} ms -> {'PASS' if cold['passed'] else 'FAIL'}, "
            f"{dag['speedup_cold_vs_serial']}x vs serial)\n"
            f"  dag cached:      p50={cached['p50_ms']} ms, p95={cached['p95_ms']} ms "
            f"(target < {cached['target_ms']} ms -> {'PASS' if cached['passed'] else 'FAIL'}, "
            f"hits={cached['cache_hits']}/{dag['node_count']}, {dag['speedup_cached_vs_serial']}x vs serial)"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure #3569 Phase 1 daemon and verify-focused DAG latency.")
    parser.add_argument(
        "--mode",
        choices=("fixture", "repo"),
        default="fixture",
        help="Run against isolated temp fixtures (default) or the current repo checkout.",
    )
    parser.add_argument(
        "--suite",
        choices=("all", "daemon", "dag"),
        default="all",
        help="Which benchmark suite to run (default: all).",
    )
    parser.add_argument("--verify-bin", type=Path, default=None, help="Path to brigade-verify binary.")
    parser.add_argument("--transport", choices=("stdio", "tcp"), default="stdio", help="Daemon IPC transport.")
    parser.add_argument("--daemon-samples", type=int, default=15, help="Measured one-file-edit daemon samples.")
    parser.add_argument("--daemon-warmup", type=int, default=2, help="Warmup daemon iterations before sampling.")
    parser.add_argument("--dag-samples", type=int, default=3, help="Measured samples per DAG mode.")
    parser.add_argument("--fixture-files", type=int, default=300, help="Files generated in fixture mode.")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON report to stdout.")
    parser.add_argument("--json-out", type=Path, default=None, help="Write JSON report to PATH.")
    parser.add_argument(
        "--fail-on-target-miss",
        action="store_true",
        help="Exit 1 if any measured target fails (default: non-failing measurement mode, exit 0).",
    )
    args = parser.parse_args(argv)

    if args.daemon_samples < 1 or args.dag_samples < 1 or args.daemon_warmup < 0:
        print("verify_latency_bench: sample counts must be positive (warmup >= 0)", file=sys.stderr)
        return 2

    report = run_benchmark(
        mode=args.mode,
        suite=args.suite,
        verify_bin=args.verify_bin,
        daemon_samples=args.daemon_samples,
        daemon_warmup=args.daemon_warmup,
        dag_samples=args.dag_samples,
        fixture_files=args.fixture_files,
        transport=args.transport,
    )
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_summary(report))

    if args.fail_on_target_miss and report.get("all_measured_targets_passed") is False:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
