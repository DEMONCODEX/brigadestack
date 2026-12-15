#!/usr/bin/env python3
"""Pytest plugin emitting the RFC 3.3 per-nodeid JSONL protocol (Phase 1C).

Load with ``-p brigade_verify_plugin`` (this file's directory on ``sys.path``)
and ``--brigade-verify-events-out PATH``. Every executed nodeid produces a
``start`` event and one terminal event (``pass``/``fail``/``error``/``skip``)
carrying the retry lineage, the files the test opened (``touched``) and the
line ranges it executed (``covered``), plus one ``meta`` event per process.
``brigade-verify edges`` turns that stream into the dynamic edges the
incremental planner consumes; ``brigade-verify evaluate`` checks a plan
against it in shadow. The Python gate still decides: this plugin only
observes, and a failed event write warns on stderr instead of failing a test.

Capture, per test, in the process that runs the test (so xdist workers each
observe their own tests):

- ``touched``: paths opened during the test (a ``sys.addaudithook`` ``open``
  listener, active only while a test runs) plus the test file itself.
- ``covered``: executed ``.py`` lines under the repo root, via
  ``sys.settrace`` for the duration of the test protocol. Threads started by
  the test are traced too. Subprocesses are not traced.

Only repo-relative paths are ever emitted: the Rust reader rejects absolute
or escaping paths for the whole batch, so anything outside the root (or the
events file itself, or bytecode caches) is dropped here instead.

Do not combine this plugin with ``pytest-cov`` in the same run: the tracer
is for shadow observation runs, and an already-installed trace function
(coverage.py, a debugger) makes the plugin skip line capture for that test
rather than fight over ``sys.settrace``.

Under xdist each worker writes a part file next to the events path and the
controller merges the parts at session finish, so the merged file holds one
``meta`` per worker plus every worker's events. ``--brigade-verify-attempt``
is the 1-based attempt number of this run (retry children pass 2, which the
wire encodes as ``retry: 1``).

Limitations, stated honestly: tracing is per-process and main-thread driven
(threading.settrace covers new threads, not pre-existing pool threads);
files read by subprocesses the test spawns are not observed; a test that
installs its own trace function mid-run replaces ours until it restores it.
"""

from __future__ import annotations

from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import sys
import threading
import time
from typing import Any

import pytest

PLUGIN_NAME = "brigade-verify-events"
RUNNER_VERSION = f"brigade-verify-plugin/1 pytest={pytest.__version__}"
PHASES = ("setup", "call", "teardown")


def _is_xdist_worker(config: pytest.Config) -> bool:
    return hasattr(config, "workerinput")


def _worker_id(config: pytest.Config) -> str:
    workerinput = getattr(config, "workerinput", None) or {}
    workerid = workerinput.get("workerid") if isinstance(workerinput, dict) else None
    return str(workerid) if workerid else "main"


@lru_cache(maxsize=64)
def _resolved_root(root_text: str) -> str:
    return str(Path(root_text).resolve())


@lru_cache(maxsize=4096)
def _relative_cached(candidate_text: str, root_text: str) -> str | None:
    try:
        candidate = Path(candidate_text)
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        return candidate.resolve().relative_to(Path(root_text)).as_posix()
    except (OSError, RuntimeError, ValueError):
        return None


def _repo_relative(path: object, root: Path) -> str | None:
    """Repo-relative POSIX path for `path` under `root`, else None.

    Absolute and escaping paths return None on purpose: the Rust protocol
    reader rejects them for the whole batch, which would silently disable
    dynamic edges for every nodeid in the file.
    """
    if not isinstance(path, (str, os.PathLike)):
        return None
    text = os.fspath(path)
    if not os.path.isabs(text):
        # Resolve the cwd here, outside the cache, so a later chdir in the
        # same process cannot inherit a stale cached mapping.
        text = os.path.join(os.getcwd(), text)
    return _relative_cached(text, _resolved_root(str(root)))


def _compress_ranges(lines: set[int]) -> list[list[Any]]:
    """Collapse a set of line numbers into sorted [start, end] runs."""
    ranges: list[list[Any]] = []
    for line in sorted(lines):
        if ranges and ranges[-1][1] == line - 1:
            ranges[-1][1] = line
        else:
            ranges.append([line, line])
    return ranges


def covered_payload(covered: dict[str, set[int]]) -> list[list[Any]]:
    """[[path, start, end], ...] sorted by path then start, per RFC 3.3."""
    payload: list[list[Any]] = []
    for path in sorted(covered):
        for start, end in _compress_ranges(covered[path]):
            payload.append([path, start, end])
    return payload


def env_fingerprint() -> str:
    material = "|".join([sys.version.split()[0], platform.machine(), os.name, sys.implementation.name])
    return "sha256:" + hashlib.sha256(material.encode("utf-8")).hexdigest()


def _clean_reason(text: object, limit: int = 200) -> str:
    collapsed = " ".join(str(text or "").split())
    return collapsed if len(collapsed) <= limit else collapsed[: limit - 3] + "..."


def _report_reason(report: pytest.TestReport) -> str:
    longrepr = getattr(report, "longrepr", None)
    text = ""
    if isinstance(longrepr, tuple) and len(longrepr) == 3:
        text = str(longrepr[2] or "")
    if not text:
        text = str(longrepr or "")
    for line in text.splitlines():
        if line.strip():
            return _clean_reason(line)
    return ""


def _phase_outcome(report: pytest.TestReport) -> str:
    if hasattr(report, "wasxfail"):
        return "xpassed" if report.passed else "xfailed"
    if report.outcome == "failed" and "[XPASS(strict)]" in str(report.longrepr):
        return "xpassed_strict"
    return report.outcome


def terminal_for_phases(phases: dict[str, str], reasons: dict[str, str]) -> tuple[str, str]:
    """Map setup/call/teardown phase outcomes to (RFC event, reason).

    A failed call phase is ``fail``; a failed setup/teardown (or a strict
    xpass, which pytest reports as a failure with a distinguishable marker)
    is ``error``. Lax xpass arrives passed with ``wasxfail`` and is a pass.
    Anything incomplete is ``error``, never a guessed pass.
    """
    call = phases.get("call")
    if call == "failed":
        return "fail", reasons.get("call", "")
    for phase in ("setup", "teardown"):
        if phases.get(phase) in ("failed", "xpassed_strict"):
            return "error", reasons.get(phase, "") or f"{phase} failed"
    if call == "xpassed_strict":
        return "error", reasons.get("call", "") or "strict xpass"
    if "skipped" in phases.values():
        for phase in PHASES:
            if phases.get(phase) == "skipped":
                return "skip", reasons.get(phase, "") or f"skipped in {phase}"
    if phases.get("setup") == "passed" and call in ("passed", "xpassed") and phases.get("teardown") == "passed":
        return "pass", ""
    missing = [phase for phase in PHASES if phase not in phases]
    detail = f"incomplete report, missing: {','.join(missing)}" if missing else "incomplete outcome"
    return "error", detail


class _Capture:
    """Per-test observation state, filled by the tracer and the audit hook."""

    def __init__(self, root: Path, events_path: Path) -> None:
        self.root = root
        self.owner_thread = threading.get_ident()
        self.touched: set[str] = set()
        self.covered: dict[str, set[int]] = {}
        self._events_resolved = events_path.resolve()

    def note_open(self, raw_path: object) -> None:
        if threading.get_ident() != self.owner_thread:
            return
        rel = _repo_relative(raw_path, self.root)
        if rel is None or rel.endswith((".pyc", ".pyo")):
            return
        candidate = (self.root / rel).resolve()
        if candidate == self._events_resolved or ".parts" in candidate.parts:
            return
        self.touched.add(rel)

    def note_line(self, filename: str, lineno: int) -> None:
        rel = _repo_relative(filename, self.root)
        if rel is not None and rel.endswith(".py") and lineno > 0:
            self.covered.setdefault(rel, set()).add(lineno)

    def payload(self) -> tuple[list[str], list[list[Any]]]:
        covered = covered_payload(self.covered)
        touched = sorted(self.touched | {row[0] for row in covered})
        return touched, covered


# Audit hooks cannot be unregistered, so one process-wide hook dispatches to
# whichever capture is active on the calling thread. Registration is guarded
# so nested pytest runs in one process do not stack duplicate hooks.
_AUDIT_REGISTERED = False
_ACTIVE_CAPTURES: dict[int, _Capture] = {}


def _audit_hook(event: str, args: tuple[Any, ...]) -> None:
    if event != "open" or not args:
        return
    capture = _ACTIVE_CAPTURES.get(threading.get_ident())
    if capture is not None:
        capture.note_open(args[0])


def _ensure_audit_hook() -> None:
    global _AUDIT_REGISTERED
    if not _AUDIT_REGISTERED:
        sys.addaudithook(_audit_hook)
        _AUDIT_REGISTERED = True


class VerifyEventsPlugin:
    def __init__(
        self,
        *,
        events_path: Path,
        root: Path,
        attempt: int = 1,
        shard: str | None = None,
        trace: bool = True,
    ) -> None:
        if attempt < 1:
            raise ValueError("attempt must be >= 1")
        self.events_path = events_path
        self.root = root.resolve()
        self.attempt = attempt
        self.retry = attempt - 1
        self.shard = shard
        self.trace_enabled = trace
        self.phases: dict[str, dict[str, str]] = {}
        self.reasons: dict[str, dict[str, str]] = {}
        self._capture: _Capture | None = None
        self._previous_trace: Any = None
        self._meta_emitted = False
        _ensure_audit_hook()

    # -- output ----------------------------------------------------------

    def _part_path(self, config: pytest.Config) -> Path:
        worker = re.sub(r"[^A-Za-z0-9_.-]+", "_", _worker_id(config))
        parts_dir = self.events_path.parent / (self.events_path.name + ".parts")
        return parts_dir / f"{worker}-{os.getpid()}.jsonl"

    def _output_path(self, config: pytest.Config) -> Path:
        if _is_xdist_worker(config):
            return self._part_path(config)
        return self.events_path

    def _write(self, config: pytest.Config, event: dict[str, Any]) -> None:
        path = self._output_path(config)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(event, sort_keys=True) + "\n")
        except OSError as exc:
            # Observation is ancillary: a failed write must not fail a test.
            print(f"warning: failed to write brigade-verify event to {path}: {exc}", file=sys.stderr)

    def _base(self, config: pytest.Config, event: str, nodeid: str) -> dict[str, Any]:
        payload: dict[str, Any] = {"event": event, "nodeid": nodeid}
        if self.shard is not None:
            payload["shard"] = self.shard
        return payload

    def _emit_meta(self, config: pytest.Config, collected: int | None = None) -> None:
        if self._meta_emitted:
            return
        self._meta_emitted = True
        event: dict[str, Any] = {
            "event": "meta",
            "runner_version": RUNNER_VERSION,
            "env_fingerprint": env_fingerprint(),
            "pid": os.getpid(),
            "worker_id": _worker_id(config),
        }
        if collected is not None:
            event["collected"] = collected
        if self.shard is not None:
            event["shard"] = self.shard
        self._write(config, event)

    # -- tracing ----------------------------------------------------------

    def _global_tracer(self, frame: Any, event: str, arg: Any) -> Any:
        if self._capture is None:
            return None
        if event == "call":
            filename = frame.f_code.co_filename
            if _repo_relative(filename, self.root) is None:
                return None
        return self._local_tracer

    def _local_tracer(self, frame: Any, event: str, arg: Any) -> Any:
        if event == "line" and self._capture is not None:
            self._capture.note_line(frame.f_code.co_filename, frame.f_lineno)
        return self._local_tracer

    def _start_capture(self, item: pytest.Item) -> None:
        self._capture = _Capture(self.root, self.events_path)
        _ACTIVE_CAPTURES[threading.get_ident()] = self._capture
        path = getattr(item, "path", None)
        if path is not None:
            self._capture.note_open(str(path))
        if not self.trace_enabled or sys.gettrace() is not None:
            return
        self._previous_trace = sys.gettrace()
        sys.settrace(self._global_tracer)
        threading.settrace(self._global_tracer)

    def _stop_capture(self) -> _Capture | None:
        capture = self._capture
        self._capture = None
        _ACTIVE_CAPTURES.pop(threading.get_ident(), None)
        if sys.gettrace() == self._global_tracer:
            sys.settrace(self._previous_trace)
            threading.settrace(self._previous_trace)
        self._previous_trace = None
        return capture

    # -- pytest hooks ------------------------------------------------------

    def pytest_collection_finish(self, session: pytest.Session) -> None:
        # No "collected" count on meta: per-process counts do not sum to the
        # merged distinct-terminal count under xdist shards and retries,
        # and a wrong count makes evaluate indeterminate (RFC cross-check).
        # Collected-vs-terminal agreement is left to whole-run consumers.
        self._emit_meta(session.config)

    @pytest.hookimpl(wrapper=True)
    def pytest_runtest_protocol(self, item: pytest.Item, nextitem: pytest.Item | None):
        nodeid = item.nodeid
        self.phases[nodeid] = {}
        self.reasons[nodeid] = {}
        self._emit_meta(item.config)
        # Emit "start" before capture begins so the plugin does not record
        # its own write as touched/covered by the test.
        started = time.monotonic()
        start_event = self._base(item.config, "start", nodeid)
        start_event["retry"] = self.retry
        self._write(item.config, start_event)
        self._start_capture(item)
        try:
            outcome = yield
        finally:
            duration = round(max(0.0, time.monotonic() - started), 6)
            capture = self._stop_capture()
            phases = self.phases.pop(nodeid, {})
            reasons = self.reasons.pop(nodeid, {})
            kind, reason = terminal_for_phases(phases, reasons)
            event = self._base(item.config, kind, nodeid)
            event["retry"] = self.retry
            if kind == "skip":
                event["reason"] = reason or "skipped"
                if duration > 0:
                    event["duration_s"] = duration
            else:
                event["duration_s"] = duration
            if capture is not None:
                touched, covered = capture.payload()
                if touched:
                    event["touched"] = touched
                if covered:
                    event["covered"] = covered
            self._write(item.config, event)
        return outcome

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.when not in PHASES:
            return
        self.phases.setdefault(report.nodeid, {})[report.when] = _phase_outcome(report)
        if report.outcome != "passed":
            self.reasons.setdefault(report.nodeid, {})[report.when] = _report_reason(report)

    @pytest.hookimpl(trylast=True)
    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int) -> None:
        if _is_xdist_worker(session.config):
            return
        # Merge xdist worker parts (written next to the events path) into
        # the single file consumers upload/ingest.
        parts_dir = self.events_path.parent / (self.events_path.name + ".parts")
        try:
            parts = sorted(parts_dir.glob("*.jsonl")) if parts_dir.is_dir() else []
        except OSError:
            parts = []
        if not parts:
            return
        try:
            self.events_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.events_path, "a", encoding="utf-8") as out:
                for part in parts:
                    out.write(part.read_text(encoding="utf-8"))
                    part.unlink()
            parts_dir.rmdir()
        except OSError as exc:
            print(
                f"warning: failed to merge brigade-verify worker parts into {self.events_path}: {exc}", file=sys.stderr
            )


def make_plugin(
    events_path: Path,
    *,
    root: Path | None = None,
    attempt: int = 1,
    shard: str | None = None,
    trace: bool = True,
) -> VerifyEventsPlugin:
    return VerifyEventsPlugin(
        events_path=events_path,
        root=root or Path.cwd(),
        attempt=attempt,
        shard=shard,
        trace=trace,
    )


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("brigade-verify")
    group.addoption(
        "--brigade-verify-events-out", default=None, help="Write RFC 3.3 per-nodeid JSONL events to this file"
    )
    group.addoption(
        "--brigade-verify-root", default=None, help="Repo root for relativizing touched/covered paths (default: cwd)"
    )
    group.addoption(
        "--brigade-verify-attempt", type=int, default=1, help="1-based attempt number of this run (retry children: 2)"
    )
    group.addoption("--brigade-verify-shard", default=None, help="Optional shard label recorded on every event")
    group.addoption(
        "--brigade-verify-no-trace", action="store_true", help="Skip sys.settrace line capture; touched-only edges"
    )


def pytest_configure(config: pytest.Config) -> None:
    events_out = config.getoption("brigade_verify_events_out")
    if not events_out:
        return
    root = config.getoption("brigade_verify_root")
    root_path = Path(root) if root else Path(str(config.rootpath))
    plugin = make_plugin(
        Path(events_out),
        root=root_path,
        attempt=config.getoption("brigade_verify_attempt"),
        shard=config.getoption("brigade_verify_shard"),
        trace=not bool(config.getoption("brigade_verify_no_trace")),
    )
    config.pluginmanager.register(plugin, PLUGIN_NAME)
