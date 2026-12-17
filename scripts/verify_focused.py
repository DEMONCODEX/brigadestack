#!/usr/bin/env python3
"""Run the verify-focused static checks concurrently, then the selected tests.

The static checks only read the tree, so they overlap in one wave. Each
check's combined output is captured and replayed in a fixed declared order,
which keeps the output deterministic regardless of completion order. If any
check in the wave fails, the selected tests do not run and the exit code is
the first failing check's code in declared order (the size ratchet included).
The selected pytest run then inherits this process's stdio, with arguments
forwarded verbatim.

Cache safety: the two ruff checks get separate persistent cache directories
under the usual .ruff_cache root, so they cannot race on one cache while
warm caches still survive across runs. mypy keeps its default cache (one
mypy process), and the size ratchet is the only pytest in the wave, so no
other cache is shared concurrently.
"""

from __future__ import annotations

import importlib.util
import json
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parents[1]
USAGE = "usage: ./scripts/verify-focused <pytest-selector>..."
_TRUTHY = frozenset({"1", "true", "yes", "on"})


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUTHY


def _load_verify_dag() -> ModuleType:
    module_path = Path(__file__).resolve().parent / "verify_dag.py"
    spec = importlib.util.spec_from_file_location("verify_dag", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {module_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _parse_dag_options(arguments: list[str]) -> tuple[dict[str, object], list[str]]:
    """Strip leading opt-in --dag* flags; leave all other arguments verbatim for pytest."""
    enabled = _env_flag("BRIGADE_VERIFY_DAG")
    options: dict[str, object] = {
        "enabled": enabled,
        "no_cache": _env_flag("BRIGADE_VERIFY_DAG_NO_CACHE"),
        "cache_dir": os.environ.get("BRIGADE_VERIFY_DAG_CACHE_DIR") or None,
        "timeout": float(os.environ["BRIGADE_VERIFY_DAG_TIMEOUT"])
        if os.environ.get("BRIGADE_VERIFY_DAG_TIMEOUT")
        else None,
        "jobs": int(os.environ["BRIGADE_VERIFY_DAG_JOBS"]) if os.environ.get("BRIGADE_VERIFY_DAG_JOBS") else None,
        "report": os.environ.get("BRIGADE_VERIFY_DAG_REPORT") or None,
        "fail_fast": False,
        "static_only": False,
    }
    index = 0
    while index < len(arguments):
        token = arguments[index]
        if token == "--dag":
            options["enabled"] = True
            index += 1
        elif token == "--dag-no-cache":
            options["enabled"] = True
            options["no_cache"] = True
            index += 1
        elif token == "--dag-fail-fast":
            options["enabled"] = True
            options["fail_fast"] = True
            index += 1
        elif token == "--dag-static-only":
            options["enabled"] = True
            options["static_only"] = True
            index += 1
        elif token.startswith("--dag-cache-dir="):
            options["enabled"] = True
            options["cache_dir"] = token.split("=", 1)[1]
            index += 1
        elif token == "--dag-cache-dir":
            if index + 1 >= len(arguments):
                raise ValueError("--dag-cache-dir requires a path")
            options["enabled"] = True
            options["cache_dir"] = arguments[index + 1]
            index += 2
        elif token.startswith("--dag-timeout="):
            options["enabled"] = True
            options["timeout"] = float(token.split("=", 1)[1])
            index += 1
        elif token == "--dag-timeout":
            if index + 1 >= len(arguments):
                raise ValueError("--dag-timeout requires a number of seconds")
            options["enabled"] = True
            options["timeout"] = float(arguments[index + 1])
            index += 2
        elif token.startswith("--dag-jobs="):
            options["enabled"] = True
            options["jobs"] = int(token.split("=", 1)[1])
            index += 1
        elif token == "--dag-jobs":
            if index + 1 >= len(arguments):
                raise ValueError("--dag-jobs requires an integer")
            options["enabled"] = True
            options["jobs"] = int(arguments[index + 1])
            index += 2
        elif token.startswith("--dag-report="):
            options["enabled"] = True
            options["report"] = token.split("=", 1)[1]
            index += 1
        elif token == "--dag-report":
            if index + 1 >= len(arguments):
                raise ValueError("--dag-report requires a path")
            options["enabled"] = True
            options["report"] = arguments[index + 1]
            index += 2
        else:
            break
    return options, arguments[index:]


def static_checks() -> list[tuple[str, list[str]]]:
    tool_dir = Path(os.environ.get("PY", ".venv/bin"))
    ruff_cache = REPO_ROOT / ".ruff_cache" / "verify-focused"
    python = str(tool_dir / "python")
    return [
        (
            "ruff check .",
            [str(tool_dir / "ruff"), "check", ".", "--cache-dir", str(ruff_cache / "check")],
        ),
        (
            "ruff format --check .",
            [str(tool_dir / "ruff"), "format", "--check", ".", "--cache-dir", str(ruff_cache / "format")],
        ),
        ("mypy", [str(tool_dir / "mypy")]),
        ("version_sync.py --check", [python, "scripts/version_sync.py", "--check"]),
        ("managed_snapshot.py --check", [python, "scripts/managed_snapshot.py", "--check"]),
        ("template_profile_snapshot.py --check", [python, "scripts/template_profile_snapshot.py", "--check"]),
        ("shipped_file_history.py --check", [python, "scripts/shipped_file_history.py", "--check"]),
        (
            "pytest tests/test_module_size_ratchet.py",
            [str(tool_dir / "pytest"), "-q", "tests/test_module_size_ratchet.py"],
        ),
    ]


def stop_process_group(process: subprocess.Popen, *, kill: bool = False) -> None:
    try:
        if os.name == "posix":
            # Only signal the group while its leader is still unreaped. Once
            # wait() (or poll()) reaps the leader, its process-group id may be
            # reused by an unrelated group, so killpg could hit the wrong group.
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL if kill else signal.SIGTERM)
        elif process.poll() is None:
            if kill:
                process.kill()
            else:
                process.terminate()
    except ProcessLookupError:
        pass


def _exit_code(returncode: int) -> int:
    return 128 - returncode if returncode < 0 else returncode


class _Cancelled(Exception):
    def __init__(self, signum: int) -> None:
        super().__init__(signum)
        self.signum = signum


def run_static_wave(checks: list[tuple[str, list[str]]]) -> int:
    processes: dict[int, subprocess.Popen] = {}
    pending: set[subprocess.Popen] = set()
    results: dict[int, int] = {}
    logs: list[Path] = []
    previous_int = signal.getsignal(signal.SIGINT)
    previous_term = signal.getsignal(signal.SIGTERM)

    def cancel(signum, frame):
        raise _Cancelled(signum)

    signal.signal(signal.SIGINT, cancel)
    signal.signal(signal.SIGTERM, cancel)
    try:
        with tempfile.TemporaryDirectory(prefix="brigade-verify-focused-") as directory:
            work = Path(directory)
            for index, (_label, command) in enumerate(checks):
                log_path = work / f"check-{index}.log"
                logs.append(log_path)
                # Block cancellation signals until the child is registered in
                # pending, so _Cancelled cannot orphan a just-spawned leader
                # that the cleanup in finally would never see.
                blocked_signals = (
                    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
                    if hasattr(signal, "pthread_sigmask")
                    else None
                )
                try:
                    with log_path.open("w+b") as log:
                        process = subprocess.Popen(
                            command,
                            cwd=REPO_ROOT,
                            stdout=log,
                            stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL,
                            start_new_session=(os.name == "posix"),
                        )
                    processes[index] = process
                    pending.add(process)
                except OSError as exc:
                    with log_path.open("ab") as error_log:
                        error_log.write(f"{command[0]}: {exc}\n".encode())
                    results[index] = 127
                    continue
                finally:
                    if blocked_signals is not None:
                        signal.pthread_sigmask(signal.SIG_SETMASK, blocked_signals)
            for index, process in processes.items():
                status = process.wait()
                # The leader is reaped now; do not signal its former group id,
                # which may be reused. Discard it so later checks cannot see it.
                pending.discard(process)
                results[index] = _exit_code(status)
            for index, (label, _command) in enumerate(checks):
                print(f"\n==> {label}", flush=True)
                data = logs[index].read_bytes()
                if data:
                    sys.stdout.buffer.write(data)
                    if not data.endswith(b"\n"):
                        sys.stdout.buffer.write(b"\n")
                    sys.stdout.buffer.flush()
        for index in range(len(checks)):
            if results[index]:
                return results[index]
        return 0
    except _Cancelled as cancelled:
        return 128 + cancelled.signum
    finally:
        # A second cancellation must not interrupt bounded cleanup.
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        for process in pending:
            stop_process_group(process)
        for process in pending:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                # Still live and unreaped here, so signalling its group is safe.
                stop_process_group(process, kill=True)
                process.wait()
            # Once wait() has reaped the leader, do not signal its former
            # group id: it may be reused by an unrelated process group.
        signal.signal(signal.SIGINT, previous_int)
        signal.signal(signal.SIGTERM, previous_term)


def run_static_dag(options: dict[str, object]) -> int:
    verify_dag = _load_verify_dag()
    cache_dir_raw = options["cache_dir"]
    cache_dir = Path(str(cache_dir_raw)) if cache_dir_raw else None
    report = verify_dag.run_dag(
        verify_dag.default_static_dag_nodes(REPO_ROOT),
        repo_root=REPO_ROOT,
        cache_dir=cache_dir,
        use_cache=not bool(options["no_cache"]),
        max_workers=options["jobs"],
        default_timeout_s=options["timeout"],
        fail_fast=bool(options["fail_fast"]),
        replay_output=True,
    )
    report_path_raw = options["report"]
    if report_path_raw:
        report_path = Path(str(report_path_raw))
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report.to_json_dict(), indent=2) + "\n", encoding="utf-8")
    return int(report.exit_code)


def main(argv: list[str] | None = None) -> int:
    raw_arguments = sys.argv[1:] if argv is None else argv
    if not raw_arguments:
        print(USAGE, file=sys.stderr)
        return 2
    try:
        dag_options, arguments = _parse_dag_options(list(raw_arguments))
    except ValueError as exc:
        print(f"verify-focused: {exc}", file=sys.stderr)
        return 2
    if dag_options["static_only"] and arguments:
        print("verify-focused: --dag-static-only does not accept pytest arguments", file=sys.stderr)
        return 2
    if not arguments and not dag_options["static_only"]:
        print(USAGE, file=sys.stderr)
        return 2
    if dag_options["enabled"]:
        wave_status = run_static_dag(dag_options)
    else:
        wave_status = run_static_wave(static_checks())
    if wave_status:
        return wave_status
    if dag_options["static_only"]:
        return 0
    tool_dir = Path(os.environ.get("PY", ".venv/bin"))
    command = [str(tool_dir / "pytest"), "-q", *arguments]
    try:
        completed = subprocess.run(command, cwd=REPO_ROOT)
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        print(f"{command[0]}: {exc}", file=sys.stderr)
        return 127
    return _exit_code(completed.returncode)


if __name__ == "__main__":
    raise SystemExit(main())
