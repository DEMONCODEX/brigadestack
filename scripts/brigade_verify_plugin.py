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

Only repo-relative POSIX paths are ever emitted: the Rust reader rejects
absolute, Windows-shaped, backslash-bearing, or escaping paths for the whole
batch, so anything outside the root or not genuinely under it (or the events
file itself, or bytecode caches) is dropped here instead. Relative ``os.open``
audit events are ignored because POSIX ``dir_fd`` opens present only a single
component of an arbitrary directory, not a cwd-relative path.

For nightly ground truth, outcomes-only mode (``capture=False``,
``--brigade-verify-outcomes-only``) emits ``meta``/``start``/terminal events
with no ``sys.settrace``, no ``sys.addaudithook`` registration, and no touched
or covered capture. This keeps the outcome stream free of observer side
effects (including path-resolution lstat calls from the audit hook) while
preserving the RFC 3.3 retry/skip/conflict semantics.

Do not combine this plugin with ``pytest-cov`` in the same run: the tracer
is for shadow observation runs, and an already-installed trace function
(coverage.py, a debugger) makes the plugin skip line capture for that test
rather than fight over ``sys.settrace``.

Under xdist each worker writes a part file next to the events path and the
controller merges the parts at session finish, so the merged file holds one
``meta`` per worker plus every worker's events. ``--brigade-verify-attempt``
is the 1-based attempt number of this run (retry children pass 2, which the
wire encodes as ``retry: 1``).

Limitations, stated honestly: tracing is per-process (threading.settrace
covers threads started during the test, not pre-existing pool threads, for
``covered``; ``touched`` opens are recorded from any thread while a test's
capture is active); files read by subprocesses the test spawns are not
observed; a test that installs its own trace function mid-run replaces ours
until it restores it, and a tracer left installed by an earlier test
disables line capture (with a warning) for later tests. The harness
modules themselves (this plugin, ``ci_pytest_shard.py``), ``site-packages``
trees and hidden top-level trees (``.venv``, ``.git``) are never attributed
to a test. A fresh attempt-1 run truncates its events file and clears
stale worker parts; attempt 2+ appends (the CI retry child).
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
from typing import Any, TypeGuard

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


_DRIVE_PREFIX = re.compile(r"^[A-Za-z]:")


def _is_safe_relative_path(rel: str) -> bool:
    """True only for a normalized repo-relative POSIX path.

    Rejects absolute/POSIX-rooted strings, backslashes, NUL, empty, dot, or
    dot-dot segments, and Windows drive-prefixed shapes. This is checked on
    the resolved result and again before recording or emitting a path, so a
    single host-shaped value can never make the Rust protocol reader reject
    the whole batch.
    """
    if not rel or "\x00" in rel or "\\" in rel or rel.startswith("/"):
        return False
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    return not _DRIVE_PREFIX.match(parts[0])


@lru_cache(maxsize=4096)
def _relative_cached(candidate_text: str, root_text: str) -> str | None:
    try:
        candidate = Path(candidate_text)
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        rel = candidate.resolve().relative_to(Path(root_text)).as_posix()
    except (OSError, RuntimeError, ValueError):
        return None
    return rel if _is_safe_relative_path(rel) else None


def _repo_relative(path: object, root: Path) -> str | None:
    """Repo-relative POSIX path for `path` under `root`, else None.

    Absolute and escaping paths return None on purpose: the Rust protocol
    reader rejects them for the whole batch, which would silently disable
    dynamic edges for every nodeid in the file. Relative inputs must exist
    at the path resolved against the current working directory; a relative
    string that names nothing there (for example a bare component from a
    ``dir_fd`` traversal or a Windows-shaped name on POSIX) is not a repo
    path and is dropped instead of being joined onto the checkout root.
    """
    if not isinstance(path, (str, os.PathLike)):
        return None
    try:
        text = os.fspath(path)
    except TypeError:
        return None
    if not isinstance(text, str) or not text or "\x00" in text:
        return None
    if not os.path.isabs(text):
        # Resolve the cwd here, outside the cache, so a later chdir in the
        # same process cannot inherit a stale cached mapping.
        joined = os.path.join(os.getcwd(), text)
        if not os.path.lexists(joined):
            return None
        text = joined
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
    An expected failure (``xfailed``, which pytest reports as a skipped
    call with ``wasxfail``) and a plain skip are ``skip``, matching the
    legacy telemetry mapper and the Rust reader. Anything incomplete is
    ``error``, never a guessed pass.
    """
    call = phases.get("call")
    if call == "failed":
        return "fail", reasons.get("call", "")
    for phase in ("setup", "teardown"):
        if phases.get(phase) in ("failed", "xpassed_strict"):
            return "error", reasons.get(phase, "") or f"{phase} failed"
    if call == "xpassed_strict":
        return "error", reasons.get("call", "") or "strict xpass"
    if "xfailed" in phases.values() or "skipped" in phases.values():
        for phase in PHASES:
            if phases.get(phase) == "xfailed":
                return "skip", reasons.get(phase, "") or "expected failure (xfail)"
            if phases.get(phase) == "skipped":
                return "skip", reasons.get(phase, "") or f"skipped in {phase}"
    if phases.get("setup") == "passed" and call in ("passed", "xpassed") and phases.get("teardown") == "passed":
        return "pass", ""
    missing = [phase for phase in PHASES if phase not in phases]
    detail = f"incomplete report, missing: {','.join(missing)}" if missing else "incomplete outcome"
    return "error", detail


def make_terminal_event(
    nodeid: str,
    kind: str,
    reason: str,
    duration_s: float | None,
    retry: int,
    *,
    touched: list[str] | None = None,
    covered: list[list[Any]] | None = None,
    shard: str | None = None,
) -> dict[str, Any]:
    """One RFC terminal event. ``duration_s`` is always present, including
    ``0.0``: a fast skip on a coarse timer rounds to exactly 0.0, and
    omitting the field there made terminal events shape-inconsistent for
    consumers (the Rust reader accepts a missing duration on skip, but
    downstream duration consumers should not have to special-case it).
    """
    event: dict[str, Any] = {"event": kind, "nodeid": nodeid}
    if shard is not None:
        event["shard"] = shard
    event["retry"] = retry
    event["duration_s"] = round(max(0.0, float(duration_s)), 6) if duration_s is not None else 0.0
    if kind == "skip":
        event["reason"] = reason or "skipped"
    if touched:
        event["touched"] = touched
    if covered:
        event["covered"] = covered
    return event


def _harness_files() -> tuple[Path, ...]:
    """Observation-harness modules whose own frames must never be attributed
    to the test under observation: this plugin and its CI-shard sibling,
    whose hooks run inside every test's capture window."""
    here = Path(__file__).resolve()
    return (here, (here.parent / "ci_pytest_shard.py").resolve())


def _is_excluded_rel(rel: str) -> bool:
    """Paths that are never a test's dynamic edge: vendored environments
    (``site-packages`` anywhere) and hidden top-level trees (``.venv``,
    ``.git``), whose contents would attribute every test to them."""
    parts = rel.split("/")
    return "site-packages" in parts or parts[0].startswith(".")


class _Capture:
    """Per-test observation state, filled by the tracer and the audit hook.

    The audit hook dispatches opens from *any* thread to the active
    capture: files a test's own threads open count as touched by that test,
    exactly as their executed lines count as covered. A long-lived thread
    from an earlier test that opens a file during a later test would be
    misattributed to the later one; pytest runs one test at a time per
    process, so the capture active at open time is the only candidate.
    """

    def __init__(self, root: Path, events_path: Path) -> None:
        self.root = root
        self.touched: set[str] = set()
        self.covered: dict[str, set[int]] = {}
        self._events_resolved = events_path.resolve()
        self._parts_dir_resolved = (events_path.parent / (events_path.name + ".parts")).resolve()
        self._harness_rel = {rel for rel in (_repo_relative(str(p), root) for p in _harness_files()) if rel is not None}

    def _acceptable(self, rel: str | None) -> TypeGuard[str]:
        return (
            rel is not None
            and _is_safe_relative_path(rel)
            and rel not in self._harness_rel
            and not _is_excluded_rel(rel)
        )

    def note_open(self, raw_path: object) -> None:
        rel = _repo_relative(raw_path, self.root)
        if not self._acceptable(rel) or rel.endswith((".pyc", ".pyo")):
            return
        candidate = (self.root / rel).resolve()
        if candidate == self._events_resolved or candidate.parent == self._parts_dir_resolved:
            return
        self.touched.add(rel)

    def note_line(self, filename: str, lineno: int) -> None:
        rel = _repo_relative(filename, self.root)
        if self._acceptable(rel) and rel.endswith(".py") and lineno > 0:
            self.covered.setdefault(rel, set()).add(lineno)

    def payload(self) -> tuple[list[str], list[list[Any]]]:
        covered = covered_payload({path: lines for path, lines in self.covered.items() if _is_safe_relative_path(path)})
        touched = sorted(path for path in (self.touched | {row[0] for row in covered}) if _is_safe_relative_path(path))
        return touched, covered


# Audit hooks cannot be unregistered, so one process-wide hook dispatches to
# every active capture (in practice one per process: pytest runs a single
# test at a time per worker). Registration is guarded so nested pytest runs
# in one process do not stack duplicate hooks.
_AUDIT_REGISTERED = False
_ACTIVE_CAPTURES: set[_Capture] = set()


def _audit_hook(event: str, args: tuple[Any, ...]) -> None:
    if event != "open" or not args:
        return
    raw_path = args[0]
    mode = args[1] if len(args) > 1 else None
    # Built-in/io.open audit events pass a mode string and their relative
    # paths are cwd-relative. os.open passes mode=None, and its relative path
    # may be a single component interpreted against an arbitrary dir_fd (for
    # example a no-follow parent walk); the audit event carries no dir_fd, so
    # such a component cannot be resolved safely against the repo root.
    if mode is None and isinstance(raw_path, (str, os.PathLike)):
        try:
            text = os.fspath(raw_path)
        except TypeError:
            text = None
        if isinstance(text, str) and text and not os.path.isabs(text):
            return
    for capture in tuple(_ACTIVE_CAPTURES):
        capture.note_open(raw_path)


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
        capture: bool = True,
    ) -> None:
        if attempt < 1:
            raise ValueError("attempt must be >= 1")
        self.events_path = events_path
        self.root = root.resolve()
        self.attempt = attempt
        self.retry = attempt - 1
        self.shard = shard
        self.capture_enabled = capture
        self.trace_enabled = trace and capture
        self.phases: dict[str, dict[str, str]] = {}
        self.reasons: dict[str, dict[str, str]] = {}
        self._capture: _Capture | None = None
        self._collecting = False
        self._previous_trace: Any = None
        self._previous_thread_trace: Any = None
        self._trace_active = False
        self._trace_warned = False
        self._meta_emitted = False
        self._reset_done = False
        if self.capture_enabled:
            _ensure_audit_hook()

    @property
    def trace_warned(self) -> bool:
        return self._trace_warned

    # -- output ----------------------------------------------------------

    def _part_path(self, config: pytest.Config) -> Path:
        worker = re.sub(r"[^A-Za-z0-9_.-]+", "_", _worker_id(config))
        parts_dir = self.events_path.parent / (self.events_path.name + ".parts")
        return parts_dir / f"{worker}-{os.getpid()}.jsonl"

    def _output_path(self, config: pytest.Config) -> Path:
        if _is_xdist_worker(config):
            return self._part_path(config)
        return self.events_path

    def _reset_once(self, config: pytest.Config) -> None:
        """Fresh attempt-1 runs own their output file.

        Truncates this process's output (the events file, or the worker's
        part file) and, on the controller, deletes stale worker parts from
        a killed earlier run. Attempt 2+ (the CI retry child) appends to
        the first attempt's file instead of truncating it. Without this,
        reusing a path merges yesterday's failures into today's evidence
        as same-retry conflicts.
        """
        if self._reset_done or self.attempt != 1:
            return
        self._reset_done = True
        target = self._output_path(config)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"")
        except OSError as exc:
            print(f"warning: failed to reset brigade-verify events file {target}: {exc}", file=sys.stderr)
            return
        if not _is_xdist_worker(config):
            parts_dir = self.events_path.parent / (self.events_path.name + ".parts")
            try:
                for stale in parts_dir.glob("*.jsonl"):
                    stale.unlink()
                parts_dir.rmdir()
            except OSError:
                pass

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
        self._reset_once(config)
        self._meta_emitted = True
        event: dict[str, Any] = {
            "event": "meta",
            "runner_version": RUNNER_VERSION,
            "env_fingerprint": env_fingerprint(),
            "pid": os.getpid(),
            "worker_id": _worker_id(config),
            # Observation honesty for whole-run consumers: capture=false means
            # this process emitted outcome-only events with no audit hook or
            # sys.settrace; trace=false means no line capture (no-trace or
            # outcomes-only mode, or another tracer owned sys.settrace). The
            # Rust reader ignores unknown meta fields today.
            "capture": self.capture_enabled,
            "trace": self.trace_enabled and sys.gettrace() is None,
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
        if not self.capture_enabled:
            return
        self._capture = _Capture(self.root, self.events_path)
        _ACTIVE_CAPTURES.add(self._capture)
        path = getattr(item, "path", None)
        if path is not None:
            self._capture.note_open(str(path))
        if not self.trace_enabled:
            return
        if sys.gettrace() is not None:
            # Another tracer (coverage.py, a debugger, a test that installed
            # its own) owns sys.settrace. Skip line capture for this test
            # and say so once, instead of silently emitting touched-only
            # evidence that looks like "tests cover nothing".
            if not self._trace_warned:
                self._trace_warned = True
                print(
                    "warning: brigade-verify covered capture disabled: another trace function is installed",
                    file=sys.stderr,
                )
            return
        self._previous_trace = sys.gettrace()
        self._previous_thread_trace = threading.gettrace() if hasattr(threading, "gettrace") else None
        sys.settrace(self._global_tracer)
        threading.settrace(self._global_tracer)
        self._trace_active = True

    def _stop_capture(self) -> _Capture | None:
        capture = self._capture
        self._capture = None
        if capture is not None:
            _ACTIVE_CAPTURES.discard(capture)
        if self._trace_active and sys.gettrace() == self._global_tracer:
            sys.settrace(self._previous_trace)
            threading.settrace(self._previous_thread_trace)
        self._trace_active = False
        self._previous_trace = None
        self._previous_thread_trace = None
        return capture

    # -- pytest hooks ------------------------------------------------------

    def pytest_sessionstart(self, session: pytest.Session) -> None:
        # Reset here, not at session finish: on the xdist controller this
        # runs before workers are brought up, so clearing stale part files
        # cannot delete parts this run has already produced (the
        # controller's collection_finish does not reliably fire under
        # xdist, and a finish-time reset would do exactly that).
        self._reset_once(session.config)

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
        self._collecting = True
        self._start_capture(item)
        try:
            outcome = yield
        finally:
            duration = round(max(0.0, time.monotonic() - started), 6)
            capture = self._stop_capture()
            self._collecting = False
            phases = self.phases.pop(nodeid, {})
            reasons = self.reasons.pop(nodeid, {})
            kind, reason = terminal_for_phases(phases, reasons)
            touched, covered = capture.payload() if capture is not None else ([], [])
            event = make_terminal_event(
                nodeid,
                kind,
                reason,
                duration,
                self.retry,
                touched=touched or None,
                covered=covered or None,
                shard=self.shard,
            )
            self._write(item.config, event)
        return outcome

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.when not in PHASES or not self._collecting:
            # Not inside an active test protocol means this process is not
            # running the test (the xdist controller receives every forwarded
            # report). Recording phases here would accumulate an entry per
            # nodeid for the whole run and never be read.
            return
        self.phases.setdefault(report.nodeid, {})[report.when] = _phase_outcome(report)
        wasxfail = getattr(report, "wasxfail", None)
        if wasxfail:
            self.reasons.setdefault(report.nodeid, {})[report.when] = _clean_reason(wasxfail)
        elif report.outcome != "passed":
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
    capture: bool = True,
) -> VerifyEventsPlugin:
    return VerifyEventsPlugin(
        events_path=events_path,
        root=root or Path.cwd(),
        attempt=attempt,
        shard=shard,
        trace=trace,
        capture=capture,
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
    group.addoption(
        "--brigade-verify-outcomes-only",
        action="store_true",
        help="Emit only start/terminal outcome events: no sys.settrace, no audit hook, no touched/covered capture",
    )


def pytest_configure(config: pytest.Config) -> None:
    events_out = config.getoption("brigade_verify_events_out")
    if not events_out:
        return
    root = config.getoption("brigade_verify_root")
    root_path = Path(root) if root else Path(str(config.rootpath))
    outcomes_only = bool(config.getoption("brigade_verify_outcomes_only"))
    no_trace = bool(config.getoption("brigade_verify_no_trace"))
    plugin = make_plugin(
        Path(events_out),
        root=root_path,
        attempt=config.getoption("brigade_verify_attempt"),
        shard=config.getoption("brigade_verify_shard"),
        trace=not (no_trace or outcomes_only),
        capture=not outcomes_only,
    )
    config.pluginmanager.register(plugin, PLUGIN_NAME)
