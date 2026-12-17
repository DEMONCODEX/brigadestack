#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import select
import signal
import string
import subprocess
import sys
import tempfile
import time
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import pytest

# main() loads this file as a `-p` plugin so pytest-xdist workers, which
# rebuild their config from the invocation arguments, select the same shard.
PLUGIN_MODULE = Path(__file__).stem
PLUGIN_NAME = "brigade-ci-shard"


SHARD_PLAN_SCHEMA = "brigade.ci_shard_plan.v1"
SHARD_PLAN_ENV = "BRIGADE_CI_SHARD_PLAN"


def shard_for_nodeid(nodeid: str, count: int) -> int:
    if count <= 0:
        raise ValueError("shard index requires a positive shard count")
    return int(hashlib.sha256(nodeid.encode("utf-8")).hexdigest(), 16) % count


def compute_plan_digest(*, schema: str, shard_count: int, assignments: Mapping[str, int]) -> str:
    payload = {
        "schema": schema,
        "shard_count": shard_count,
        "assignments": {nodeid: assignments[nodeid] for nodeid in sorted(assignments)},
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class ShardPlan:
    schema: str
    shard_count: int
    digest: str
    assignments: Mapping[str, int]
    path: Path


def load_shard_plan(path: Path | str, *, expected_shard_count: int) -> ShardPlan:
    if type(expected_shard_count) is not int or expected_shard_count <= 0:
        raise ValueError("expected shard count must be a positive integer")
    plan_path = Path(path)
    try:
        raw_text = plan_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"cannot read shard plan {plan_path}: {exc}") from exc
    try:
        data = json.loads(raw_text)
    except ValueError as exc:
        raise ValueError(f"invalid JSON in shard plan {plan_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"shard plan {plan_path} must be a JSON object")
    schema = data.get("schema")
    if schema != SHARD_PLAN_SCHEMA:
        raise ValueError(
            f"unsupported shard plan schema in {plan_path}: expected {SHARD_PLAN_SCHEMA!r}, got {schema!r}"
        )
    shard_count = data.get("shard_count")
    if type(shard_count) is not int or shard_count <= 0:
        raise ValueError(f"invalid shard_count in shard plan {plan_path}: {shard_count!r}")
    if shard_count != expected_shard_count:
        raise ValueError(f"shard plan {plan_path} has shard_count={shard_count}, expected {expected_shard_count}")
    raw_assignments = data.get("assignments")
    if not isinstance(raw_assignments, dict):
        raise ValueError(f"shard plan {plan_path} must contain an 'assignments' object")
    assignments: dict[str, int] = {}
    for nodeid, target in raw_assignments.items():
        if not isinstance(nodeid, str) or not nodeid:
            raise ValueError(f"shard plan {plan_path} contains an invalid nodeid key: {nodeid!r}")
        if type(target) is not int or target < 0 or target >= shard_count:
            raise ValueError(
                f"shard plan {plan_path} assigns {nodeid!r} to out-of-range shard {target!r} (count={shard_count})"
            )
        assignments[nodeid] = target
    digest = data.get("digest")
    if not isinstance(digest, str) or len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        raise ValueError(f"invalid digest in shard plan {plan_path}: {digest!r}")
    expected_digest = compute_plan_digest(schema=schema, shard_count=shard_count, assignments=assignments)
    if digest != expected_digest:
        raise ValueError(f"shard plan {plan_path} digest mismatch: recorded {digest}, computed {expected_digest}")
    return ShardPlan(
        schema=schema,
        shard_count=shard_count,
        digest=digest,
        assignments=assignments,
        path=plan_path.resolve(),
    )


def _is_xdist_worker(config: pytest.Config) -> bool:
    return hasattr(config, "workerinput")


class ShardPlugin:
    def __init__(
        self,
        *,
        index: int,
        count: int,
        result_path: Path | None = None,
        shard_plan: ShardPlan | None = None,
    ) -> None:
        if count <= 0 or index < 0 or index >= count:
            raise ValueError(f"shard index must satisfy 0 <= index < count (got index={index}, count={count})")
        if shard_plan is not None and shard_plan.shard_count != count:
            raise ValueError(f"shard plan count {shard_plan.shard_count} does not match shard count {count}")
        self.index = index
        self.count = count
        self.collected = 0
        self.selected = 0
        self.result_path = result_path
        self.shard_plan = shard_plan
        self.distributed = False

    def shard_for(self, nodeid: str) -> int:
        if self.shard_plan is not None:
            assigned = self.shard_plan.assignments.get(nodeid)
            if assigned is not None:
                return assigned
        return shard_for_nodeid(nodeid, self.count)

    def _write_marker(self, config: pytest.Config, *, newline: bool = False) -> None:
        reporter = config.pluginmanager.get_plugin("terminalreporter")
        if reporter is not None:
            if newline:
                # xdist leaves the cursor after the progress percentage.
                reporter.write("\n")
            reporter.write_line(
                f"CI shard {self.index + 1}/{self.count}: selected {self.selected} of {self.collected} tests"
            )

    def pytest_collection_modifyitems(self, config: pytest.Config, items: list[pytest.Item]) -> None:
        self.collected = len(items)
        selected = [item for item in items if self.shard_for(item.nodeid) == self.index]
        deselected = [item for item in items if self.shard_for(item.nodeid) != self.index]
        self.selected = len(selected)
        if deselected:
            config.hook.pytest_deselected(items=deselected)
        items[:] = selected
        if _is_xdist_worker(config):
            # Workers have no visible terminal; the controller reports for them.
            config.workeroutput["ci_shard"] = {"collected": self.collected, "selected": self.selected}  # type: ignore[attr-defined]
        else:
            self._write_marker(config)

    @pytest.hookimpl(optionalhook=True)
    def pytest_testnodedown(self, node, error) -> None:
        # Every worker collects and selects the same deterministic shard.
        counts = getattr(node, "workeroutput", {}).get("ci_shard")
        if counts and not self.distributed:
            self.distributed = True
            self.collected = counts["collected"]
            self.selected = counts["selected"]

    @pytest.hookimpl(trylast=True)
    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int) -> None:
        if _is_xdist_worker(session.config):
            return
        if self.distributed:
            # Emitted before the terminal summary, which runs after this hook.
            self._write_marker(session.config, newline=True)
        if self.collected > 0 and self.selected == 0 and exitstatus == pytest.ExitCode.NO_TESTS_COLLECTED:
            session.exitstatus = pytest.ExitCode.OK
        if self.result_path is not None:
            reporter = session.config.pluginmanager.get_plugin("terminalreporter")
            if reporter is not None:
                counts = {key: len(reports) for key, reports in reporter.stats.items()}
                payload: dict[str, Any] = {
                    "collected": self.collected,
                    "selected": self.selected,
                    "counts": counts,
                }
                if self.shard_plan is not None:
                    payload["plan_digest"] = self.shard_plan.digest
                self.result_path.write_text(json.dumps(payload), encoding="utf-8")


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup(PLUGIN_NAME)
    group.addoption("--ci-shard-index", type=int, default=None)
    group.addoption("--ci-shard-count", type=int, default=None)
    group.addoption("--ci-shard-plan", default=None)
    group.addoption("--ci-shard-result-json", default=None)
    group.addoption("--ci-nodeid-events-out", default=None)
    group.addoption("--ci-verify-events-out", default=None)
    group.addoption("--ci-verify-no-trace", action="store_true", default=False)
    group.addoption("--ci-verify-outcomes-only", action="store_true", default=False)


def pytest_configure(config: pytest.Config) -> None:
    index = config.getoption("ci_shard_index")
    count = config.getoption("ci_shard_count")
    events_out = config.getoption("ci_nodeid_events_out")
    if index is not None and count is not None:
        result_json = config.getoption("ci_shard_result_json")
        plan_opt = config.getoption("ci_shard_plan") or os.environ.get(SHARD_PLAN_ENV, "").strip() or None
        shard_plan: ShardPlan | None = None
        if plan_opt:
            try:
                shard_plan = load_shard_plan(plan_opt, expected_shard_count=count)
            except ValueError as exc:
                raise pytest.UsageError(str(exc)) from exc
        plugin = ShardPlugin(
            index=index,
            count=count,
            result_path=Path(result_json) if result_json else None,
            shard_plan=shard_plan,
        )
        config.pluginmanager.register(plugin, PLUGIN_NAME)
    if events_out:
        recorder = NodeidEventRecorder(
            events_path=Path(events_out),
            shard_index=index if index is not None else 0,
            shard_count=count if count is not None else 1,
            enabled=not _is_xdist_worker(config),
        )
        config.pluginmanager.register(recorder, f"{PLUGIN_NAME}-nodeid-events")
    verify_events_out = config.getoption("ci_verify_events_out")
    if verify_events_out:
        # Opt-in RFC 3.3 shadow events (Phase 1C). Registered here so xdist
        # workers, which rebuild config from the invocation arguments and
        # load this module with -p, register the same plugin and capture
        # touched/covered inside the worker that runs each test.
        try:
            import brigade_verify_plugin
        except ImportError as exc:
            raise pytest.UsageError(
                "brigade_verify_plugin is not importable; put scripts/ on sys.path (ci_pytest_shard.main does)"
            ) from exc
        shard_label = f"{index}/{count}" if index is not None and count is not None else None
        global _VERIFY_PLUGIN_ROOT
        _VERIFY_PLUGIN_ROOT = Path(str(config.rootpath))
        outcomes_only = bool(config.getoption("ci_verify_outcomes_only"))
        plugin = brigade_verify_plugin.make_plugin(
            Path(verify_events_out),
            root=_VERIFY_PLUGIN_ROOT,
            shard=shard_label,
            trace=not (bool(config.getoption("ci_verify_no_trace")) or outcomes_only),
            capture=not outcomes_only,
        )
        config.pluginmanager.register(plugin, f"{PLUGIN_NAME}-verify-events")


# --- Bounded retry of a few failed tests (opt in with --retry-report) -------------------

RETRY_LIMIT = 5
REASON_LIMIT = 200
NODEID_LIMIT = 300
SUMMARY_LIMIT = 20
RETRY_TIMEOUT_SECONDS = 600
RETRY_EVENTS = ("pull_request", "merge_group")
PHASES = ("setup", "call", "teardown")

# Every visible name lives here. The workflow can only repeat the report file name (the
# upload step's path) and the step and artifact names, which GitHub reads statically.
SUMMARY_HEADING = "Pytest shard retries"
REPORT_NAME = "pytest-retries.json"
STATUS_NO_FAILURES = "no_failures"
STATUS_RECOVERED = "recovered"
STATUS_RETRY_FAILED = "retry_failed"
STATUS_TOO_MANY = "too_many_failures"
STATUS_NOT_RETRYABLE = "not_retryable"
STATUS_REPORT_ERROR = "report_error"
OUTCOME_PASSED = "passed"
OUTCOME_FAILED = "failed"
OUTCOME_SKIPPED = "skipped"
OUTCOME_XFAIL = "xfail"
OUTCOME_XPASS = "xpass"
OUTCOME_MISSING = "missing"
OUTCOME_ERROR = "error"
OUTCOME_TIMEOUT = "timeout"
OUTCOME_NOT_RETRIED = "not_retried"


def _clean_text(text: object, limit: int) -> str:
    """Strip control and format characters, collapse whitespace, and bound the length."""
    chars = [" " if unicodedata.category(ch)[0] in "CZ" else ch for ch in str(text)]
    collapsed = " ".join("".join(chars).split())
    return collapsed if len(collapsed) <= limit else collapsed[: limit - 3] + "..."


def _first_line(report: Any) -> str:
    longrepr = getattr(report, "longrepr", None)
    crash = getattr(longrepr, "reprcrash", None)
    message = getattr(crash, "message", None)
    if not message and isinstance(longrepr, tuple) and len(longrepr) == 3:
        message = longrepr[2]
    text = str(message or longrepr or "")
    for line in text.splitlines():
        if line.strip():
            return _clean_text(line, REASON_LIMIT)
    return ""


def _markdown_text(text: str) -> str:
    out = []
    for ch in text:
        if ch in "<>&@":
            out.append(f"&#{ord(ch)};")
        elif ch in string.punctuation:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _report_phase_outcome(report: pytest.TestReport) -> str:
    if hasattr(report, "wasxfail"):
        return "xpassed" if report.passed else "xfailed"
    if report.outcome == "failed" and "[XPASS(strict)]" in str(report.longrepr):
        return "xpassed_strict"
    return report.outcome


class OutcomeRecorder:
    """Records per-test phase outcomes and anything that makes a run untrustworthy.

    Registered by object in the process that owns the reports (the pytest controller, so
    xdist workers forward their reports here). A recorded problem means the run is not a
    plain "some tests failed" run and must never be retried into a green.
    """

    def __init__(self, *, results_path: Path | None = None) -> None:
        self.results_path = results_path
        self.phases: dict[str, dict[str, str]] = {}
        self.reasons: dict[str, str] = {}
        self.expected: set[str] = set()
        self.problems: list[str] = []
        self.stopped = False

    def pytest_collection_finish(self, session: pytest.Session) -> None:
        self.expected.update(item.nodeid for item in session.items)

    @pytest.hookimpl(optionalhook=True)
    def pytest_xdist_node_collection_finished(self, node, ids) -> None:
        self.expected.update(ids)

    @pytest.hookimpl(optionalhook=True)
    def pytest_testnodedown(self, node, error) -> None:
        if error is not None:
            self.problems.append("worker went down with an error")

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        if report.failed:
            self.problems.append("collection error")

    def pytest_internalerror(self, excrepr, excinfo) -> None:
        self.problems.append("internal error")

    def pytest_keyboard_interrupt(self, excinfo) -> None:
        self.problems.append("interrupted")

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.when not in PHASES:
            # xdist reports a crashed worker's test with when="???".
            self.problems.append("worker or infrastructure report")
            return
        outcome = _report_phase_outcome(report)
        self.phases.setdefault(report.nodeid, {})[report.when] = outcome
        if outcome in ("failed", "xpassed_strict") and report.nodeid not in self.reasons:
            self.reasons[report.nodeid] = _first_line(report)

    @pytest.hookimpl(trylast=True)
    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int) -> None:
        if _is_xdist_worker(session.config):
            return
        if session.shouldstop or session.shouldfail:
            self.stopped = True
        if self.results_path is not None:
            self.results_path.write_text(
                json.dumps({"phases": self.phases, "problems": self.problems, "stopped": self.stopped}),
                encoding="utf-8",
            )

    def failed_nodeids(self) -> list[str]:
        return sorted(
            nodeid
            for nodeid, phases in self.phases.items()
            if any(v in ("failed", "xpassed_strict") for v in phases.values())
        )

    def incomplete(self) -> bool:
        """True when any selected test never reached teardown, so some tests did not run."""
        return self.stopped or any("teardown" not in self.phases.get(nodeid, {}) for nodeid in self.expected)

    def retryable(self, first_status: int) -> tuple[bool, str]:
        failed = self.failed_nodeids()
        if first_status != int(pytest.ExitCode.TESTS_FAILED) or not failed:
            return False, STATUS_NOT_RETRYABLE
        if self.problems or self.incomplete():
            return False, STATUS_NOT_RETRYABLE
        if len(failed) > RETRY_LIMIT:
            return False, STATUS_TOO_MANY
        return True, STATUS_RECOVERED


# Environment carried into the retry child so it appends attempt-2 events to the same file.
NODEID_EVENTS_ENV = "BRIGADE_NODEID_EVENTS_OUT"
NODEID_SHARD_INDEX_ENV = "BRIGADE_NODEID_SHARD_INDEX"
NODEID_SHARD_COUNT_ENV = "BRIGADE_NODEID_SHARD_COUNT"
VERIFY_EVENTS_ENV = "BRIGADE_VERIFY_EVENTS_OUT"
VERIFY_ATTEMPT_ENV = "BRIGADE_VERIFY_ATTEMPT"
VERIFY_SHARD_ENV = "BRIGADE_VERIFY_SHARD"
VERIFY_ROOT_ENV = "BRIGADE_VERIFY_ROOT"
VERIFY_NO_TRACE_ENV = "BRIGADE_VERIFY_NO_TRACE"
VERIFY_OUTCOMES_ONLY_ENV = "BRIGADE_VERIFY_OUTCOMES_ONLY"
# Set by pytest_configure from config.rootpath so the retry child registers
# the verify plugin with the same root the first run used, even when the
# process cwd differs from the rootdir.
_VERIFY_PLUGIN_ROOT: Path | None = None


def make_nodeid_event(
    nodeid: str,
    outcome: str,
    duration_seconds: float,
    *,
    shard_index: int,
    shard_count: int,
    attempt: int,
    recovered_on_retry: bool,
) -> dict[str, Any]:
    return {
        "nodeid": nodeid,
        "outcome": outcome,
        "duration_seconds": round(max(0.0, float(duration_seconds)), 6),
        "shard_index": shard_index,
        "shard_count": shard_count,
        "attempt": attempt,
        "recovered_on_retry": bool(recovered_on_retry),
    }


def _event_outcome(phases: dict[str, str]) -> str:
    values = [phases.get(phase) for phase in PHASES]
    if "failed" in values:
        return OUTCOME_FAILED
    if any(value in ("xpassed", "xpassed_strict") for value in values):
        return OUTCOME_XPASS
    if "xfailed" in values:
        return OUTCOME_XFAIL
    if "skipped" in values:
        return OUTCOME_SKIPPED
    if values == ["passed", "passed", "passed"]:
        return OUTCOME_PASSED
    return OUTCOME_ERROR


def write_nodeid_event(path: Path, event: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, sort_keys=True) + "\n")


class NodeidEventRecorder:
    """Writes one JSONL event per executed nodeid, at teardown (or session end if never reached).

    Registered in the controller, so xdist workers forward reports here and only the
    controller writes. The retry child registers a second recorder with attempt 2 appending
    to the same file; a passing retry event is marked recovered_on_retry.
    """

    def __init__(
        self,
        *,
        events_path: Path | None = None,
        shard_index: int = 0,
        shard_count: int = 1,
        attempt: int = 1,
        recovered_nodeids: frozenset[str] | None = None,
        enabled: bool = True,
    ) -> None:
        self.events_path = events_path
        self.shard_index = shard_index
        self.shard_count = shard_count
        self.attempt = attempt
        self.recovered_nodeids = recovered_nodeids
        self.enabled = enabled
        self.phases: dict[str, dict[str, str]] = {}
        self.durations: dict[str, float] = {}
        self.expected: set[str] = set()
        self.emitted: set[str] = set()
        self.events: list[dict[str, Any]] = []

    def pytest_collection_finish(self, session: pytest.Session) -> None:
        self.expected.update(item.nodeid for item in session.items)

    @pytest.hookimpl(optionalhook=True)
    def pytest_xdist_node_collection_finished(self, node, ids) -> None:
        self.expected.update(ids)

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if not self.enabled or report.when not in PHASES:
            return
        self.phases.setdefault(report.nodeid, {})[report.when] = _report_phase_outcome(report)
        try:
            self.durations[report.nodeid] = self.durations.get(report.nodeid, 0.0) + float(
                getattr(report, "duration", 0) or 0
            )
        except (TypeError, ValueError):
            pass
        if report.when == "teardown":
            self._emit(report.nodeid)

    def _emit(self, nodeid: str) -> None:
        if nodeid in self.emitted:
            return
        self.emitted.add(nodeid)
        outcome = _event_outcome(self.phases.get(nodeid, {}))
        recovered = bool(
            outcome == OUTCOME_PASSED
            and self.attempt > 1
            and (self.recovered_nodeids is None or nodeid in self.recovered_nodeids)
        )
        event = make_nodeid_event(
            nodeid,
            outcome,
            self.durations.get(nodeid, 0.0),
            shard_index=self.shard_index,
            shard_count=self.shard_count,
            attempt=self.attempt,
            recovered_on_retry=recovered,
        )
        self.events.append(event)
        if self.events_path is not None:
            try:
                write_nodeid_event(self.events_path, event)
            except OSError as exc:
                # Telemetry is ancillary: a failed write must not turn a green shard
                # into an internal pytest error.
                print(
                    f"warning: failed to write nodeid telemetry event for {nodeid} to {self.events_path}: {exc}",
                    file=sys.stderr,
                )

    @pytest.hookimpl(trylast=True)
    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int) -> None:
        if not self.enabled or _is_xdist_worker(session.config):
            return
        for nodeid in sorted((self.expected | set(self.phases)) - self.emitted):
            self._emit(nodeid)


def _retry_args(pytest_args: Sequence[str], positional: Sequence[str], scratch: Path) -> list[str]:
    """Rebuild the first run's arguments for a serial run that cannot clobber its artifacts.

    The first run alone supplies coverage, the coverage floor and the shadow JUnit file. Later
    options win, so these redirect or switch off everything the first run owns, including
    coverage switches that arrive through PYTEST_ADDOPTS.
    """
    args = list(pytest_args)
    for value in reversed(list(positional)):
        if value in args:
            del args[len(args) - 1 - args[::-1].index(value)]
    args.append(f"--junitxml={scratch / 'retry-junit.xml'}")
    if importlib.util.find_spec("pytest_cov") is not None:
        args.append("--no-cov")
    if importlib.util.find_spec("xdist") is not None:
        args.extend(["-n", "0"])
    return args


def _retry_env(
    scratch: Path,
    *,
    nodeid_events_out: Path | None = None,
    shard_index: int = 0,
    shard_count: int = 1,
    shard_plan: Path | None = None,
    verify_events_out: Path | None = None,
    verify_root: Path | None = None,
    verify_no_trace: bool = False,
    verify_outcomes_only: bool = False,
) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("COV_CORE_")}
    env.pop("COVERAGE_PROCESS_START", None)
    env.pop("COVERAGE_PROCESS_CONFIG", None)
    for key in (
        SHARD_PLAN_ENV,
        NODEID_EVENTS_ENV,
        NODEID_SHARD_INDEX_ENV,
        NODEID_SHARD_COUNT_ENV,
        VERIFY_EVENTS_ENV,
        VERIFY_ATTEMPT_ENV,
        VERIFY_SHARD_ENV,
        VERIFY_ROOT_ENV,
        VERIFY_NO_TRACE_ENV,
        VERIFY_OUTCOMES_ONLY_ENV,
    ):
        env.pop(key, None)
    if shard_plan is not None:
        env[SHARD_PLAN_ENV] = str(shard_plan)
    if nodeid_events_out is not None:
        env[NODEID_EVENTS_ENV] = str(nodeid_events_out)
        env[NODEID_SHARD_INDEX_ENV] = str(shard_index)
        env[NODEID_SHARD_COUNT_ENV] = str(shard_count)
    if verify_events_out is not None:
        env[VERIFY_EVENTS_ENV] = str(verify_events_out)
        env[VERIFY_ATTEMPT_ENV] = "2"
        env[VERIFY_SHARD_ENV] = f"{shard_index}/{shard_count}"
        if verify_root is not None:
            env[VERIFY_ROOT_ENV] = str(verify_root)
        if verify_no_trace:
            env[VERIFY_NO_TRACE_ENV] = "1"
        if verify_outcomes_only:
            env[VERIFY_OUTCOMES_ONLY_ENV] = "1"
    env["COVERAGE_FILE"] = str(scratch / ".coverage.retry")
    return env


# Fresh-process entry for the retry: an internal Python call, not a command line interface.
RETRY_ENTRY = (
    "import sys; sys.path.insert(0, sys.argv[1]); import ci_pytest_shard; "
    "raise SystemExit(ci_pytest_shard.run_retry_child(sys.argv[2], sys.argv[3:]))"
)


# Fresh-process entry for the POSIX supervisor that owns the retry process group.
_SUPERVISOR_ENTRY = (
    "import sys; sys.path.insert(0, sys.argv[1]); import ci_pytest_shard; "
    "raise SystemExit(ci_pytest_shard._run_supervisor(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4:]))"
)


_IS_WINDOWS = os.name == "nt"
_CANCEL_SIGNALS = ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK")
_POLL_SECONDS = 0.1
_REAP_SECONDS = 30
_GRACE_SECONDS = 5
_MAX_STATUS_BYTES = 64


class _Cancel:
    """First cancellation signal seen by the launcher. Handlers only record it."""

    def __init__(self) -> None:
        self.signum: int | None = None

    def __call__(self, signum: int, frame: object) -> None:
        if self.signum is None:
            self.signum = signum


def _install_cancel_handlers(cancel: _Cancel) -> list[tuple[int, Any]]:
    """Route cancellation signals to `cancel`; return what to put back afterwards.

    Installed before the child is spawned, so a signal during the spawn is recorded and acted
    on once the child exists. A signal the caller deliberately ignored stays ignored. Off the
    main thread (or where a signal does not exist) nothing is installed.
    """
    previous: list[tuple[int, Any]] = []
    for name in _CANCEL_SIGNALS:
        signum = getattr(signal, name, None)
        if signum is None:
            continue
        try:
            old = signal.signal(signum, cancel)
        except (ValueError, OSError):
            continue
        if old == signal.SIG_IGN:
            signal.signal(signum, signal.SIG_IGN)
            continue
        previous.append((signum, old))
    return previous


def _restore_handlers(previous: list[tuple[int, Any]]) -> None:
    for signum, old in previous:
        try:
            # None means the old handler was not installed from Python and cannot be restored.
            signal.signal(signum, signal.SIG_DFL if old is None else old)
        except (ValueError, OSError):
            pass


def _kill_tree(process: subprocess.Popen[bytes]) -> None:
    """Kill the retry child and everything it started, then reap the child.

    POSIX: SIGKILL to the child's own process group, which also reaches descendants that
    outlived it. Windows: `taskkill /T /F`, then a direct kill of the child. Idempotent.
    """
    if _IS_WINDOWS:
        try:
            subprocess.run(  # noqa: S603
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                capture_output=True,
                timeout=_REAP_SECONDS,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        try:
            process.kill()
        except OSError:
            pass
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            try:
                process.kill()
            except OSError:
                pass
    try:
        process.wait(timeout=_REAP_SECONDS)
    except subprocess.TimeoutExpired:
        pass


def _wait_for_child(process: subprocess.Popen[bytes], cancel: _Cancel, timeout: float) -> bool:
    """Wait for the child; return False on timeout or cancellation. Polls so signals are seen."""
    deadline = time.monotonic() + timeout
    while cancel.signum is None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        try:
            process.wait(timeout=min(_POLL_SECONDS, remaining))
            return True
        except subprocess.TimeoutExpired:
            continue
    return False


def _launcher_gone(fd: int, wait: float) -> bool:
    """Wait up to `wait` seconds; True once every write end of the liveness pipe is closed."""
    while True:
        try:
            ready, _, _ = select.select([fd], [], [], wait)
            if not ready:
                return False
            if not os.read(fd, 4096):
                return True
        except OSError:
            return True
        wait = 0


def _run_supervisor(liveness_fd: int, status_fd: int, command: list[str]) -> int:
    """POSIX supervisor: run `command` in its own group and kill that group if the launcher dies.

    The launcher alone holds the write end of the liveness pipe (it is not inheritable and only
    the read end is passed here), so EOF means the launcher is gone, however it died. The group
    is killed on every exit path of this function. Its leader's pid, which is the group id, goes
    to the launcher on the status pipe once the child exists.
    """
    stop: list[int] = []
    for name in ("SIGTERM", "SIGINT", "SIGHUP"):
        signal.signal(getattr(signal, name), lambda signum, frame: stop.append(signum))
    child: subprocess.Popen[bytes] | None = None
    try:
        if _launcher_gone(liveness_fd, 0):
            return 1  # the launcher died during setup: start nothing
        child = subprocess.Popen(command, start_new_session=True)  # noqa: S603
        try:
            os.write(status_fd, f"{child.pid}\n".encode())
        except OSError:
            return 1
        finally:
            os.close(status_fd)
        while child.poll() is None and not stop and not _launcher_gone(liveness_fd, _POLL_SECONDS):
            pass
        code = child.returncode
        return 1 if code is None else code if code >= 0 else 128 - code
    finally:
        if child is not None:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                child.wait(timeout=_REAP_SECONDS)
            except subprocess.TimeoutExpired:
                pass


class _StartupFailed(Exception):
    """The supervisor could not be started, so no retry ran."""


class _Supervised:
    """Launcher-side handles of the POSIX supervisor; `group` is the retry process group."""

    def __init__(self, process: subprocess.Popen[bytes], liveness_fd: int, status_fd: int) -> None:
        self.process = process
        self.liveness_fd: int | None = liveness_fd
        self.status_fd: int | None = status_fd
        self.group: int | None = None
        self._status = b""

    def poll_group(self, wait: float) -> None:
        """Read the status pipe for up to `wait` seconds. Raises _StartupFailed when the
        supervisor closed it, or wrote something else, without reporting a group id."""
        if self.group is not None or self.status_fd is None:
            return
        try:
            ready, _, _ = select.select([self.status_fd], [], [], max(wait, 0.0))
            if not ready:
                return
            chunk = os.read(self.status_fd, _MAX_STATUS_BYTES)
        except OSError as exc:
            raise _StartupFailed from exc
        self._status += chunk
        if chunk and b"\n" not in self._status and len(self._status) <= _MAX_STATUS_BYTES:
            return
        try:
            self.group = int(self._status.split()[0])
        except (IndexError, ValueError) as exc:
            raise _StartupFailed from exc
        if self.group <= 1:
            raise _StartupFailed

    def close_liveness(self) -> None:
        """Closing the only write end is what tells a live supervisor to clean up and exit."""
        fd, self.liveness_fd = self.liveness_fd, None
        if fd is not None:
            os.close(fd)

    def close(self) -> None:
        self.close_liveness()
        fd, self.status_fd = self.status_fd, None
        if fd is not None:
            os.close(fd)


def _await_group(supervised: _Supervised, deadline: float, cancel: _Cancel) -> bool:
    """Wait for the supervisor to report its retry group. False on cancellation or expiry."""
    while supervised.group is None:
        remaining = deadline - time.monotonic()
        if cancel.signum is not None or remaining <= 0:
            return False
        supervised.poll_group(min(_POLL_SECONDS, remaining))
    return True


def _spawn_supervisor(command: list[str], env: dict[str, str]) -> _Supervised:
    liveness_r = liveness_w = status_r = status_w = -1
    fds: list[int] = []
    try:
        liveness_r, liveness_w = os.pipe()
        fds += [liveness_r, liveness_w]
        status_r, status_w = os.pipe()
        fds += [status_r, status_w]
        process = subprocess.Popen(  # noqa: S603
            [
                sys.executable,
                "-c",
                _SUPERVISOR_ENTRY,
                str(Path(__file__).resolve().parent),
                str(liveness_r),
                str(status_w),
                *command,
            ],
            env=env,
            pass_fds=(liveness_r, status_w),
            start_new_session=True,
        )
    except BaseException:
        for fd in fds:
            os.close(fd)
        raise
    # The launcher keeps only the write end of liveness and the read end of status.
    os.close(liveness_r)
    os.close(status_w)
    return _Supervised(process, liveness_w, status_r)


def _stop_supervised(supervised: _Supervised) -> None:
    """Make sure neither the supervisor nor the retry group outlives the launcher's call."""
    process = supervised.process
    killed = False

    def kill_group() -> None:
        nonlocal killed
        try:
            supervised.poll_group(0)
        except _StartupFailed:
            pass
        # A supervisor that exited cleanly already killed its group; anything else may not have.
        dirty = process.poll() is None or process.returncode < 0
        if supervised.group is not None and dirty and not killed:
            killed = True
            try:
                os.killpg(supervised.group, signal.SIGKILL)
            except OSError:
                pass

    kill_group()
    supervised.close_liveness()
    try:
        process.wait(timeout=_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        _kill_tree(process)
    # The group id may have arrived only after the first look.
    kill_group()
    supervised.close()


def _run_retry(
    nodeids: list[str],
    retry_args: list[str],
    scratch: Path,
    timeout: float,
    *,
    nodeid_events_out: Path | None = None,
    shard_index: int = 0,
    shard_count: int = 1,
    shard_plan: Path | None = None,
    verify_events_out: Path | None = None,
    verify_root: Path | None = None,
    verify_no_trace: bool = False,
    verify_outcomes_only: bool = False,
) -> dict[str, str]:
    """Run exactly `nodeids` in a fresh pytest process; return an outcome for every one.

    `timeout` is one absolute cap over starting, supervising and running the retry. POSIX: a
    supervisor in its own session starts the pytest process in a further session and kills
    that group if it sees the launcher's liveness pipe close, which includes SIGKILL of the
    launcher. Windows: the child gets its own process group and `taskkill /T` removes it. The
    child always dies with this call: on completion, timeout, an exception, or
    SIGINT/SIGTERM/SIGHUP, in which case the launcher exits with 128 + the signal number.
    """
    deadline = time.monotonic() + timeout
    results = scratch / "retry-results.json"
    # Each node ID is its own argv item behind `--`; there is no shell and nothing is globbed.
    command = [
        sys.executable,
        "-c",
        RETRY_ENTRY,
        str(Path(__file__).resolve().parent),
        str(results),
        *retry_args,
        "--",
        *nodeids,
    ]
    outcomes = {nodeid: OUTCOME_MISSING for nodeid in nodeids}
    cancel = _Cancel()
    previous = _install_cancel_handlers(cancel)
    retry_env = _retry_env(
        scratch,
        nodeid_events_out=nodeid_events_out,
        shard_index=shard_index,
        shard_count=shard_count,
        shard_plan=shard_plan,
        verify_events_out=verify_events_out,
        verify_root=verify_root,
        verify_no_trace=verify_no_trace,
        verify_outcomes_only=verify_outcomes_only,
    )
    process: subprocess.Popen[bytes] | None = None
    supervised: _Supervised | None = None
    try:
        if _IS_WINDOWS:
            isolation = {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
            process = subprocess.Popen(command, env=retry_env, **isolation)  # noqa: S603
            finished = _wait_for_child(process, cancel, deadline - time.monotonic())
        else:
            try:
                supervised = _spawn_supervisor(command, retry_env)
                finished = _await_group(supervised, deadline, cancel)
            except (OSError, _StartupFailed):
                # Fail closed: no retry ran, so the first failing run stands.
                return {nodeid: OUTCOME_ERROR for nodeid in nodeids}
            if finished:
                finished = _wait_for_child(supervised.process, cancel, deadline - time.monotonic())
        if not finished:
            if cancel.signum is None:
                return {nodeid: OUTCOME_TIMEOUT for nodeid in nodeids}
            raise SystemExit(128 + cancel.signum)
        outcomes = _read_retry_outcomes(results, nodeids, outcomes)
    finally:
        # Also kills descendants that outlived the child and still hold the output pipes.
        if process is not None:
            _kill_tree(process)
        if supervised is not None:
            _stop_supervised(supervised)
        _restore_handlers(previous)
    if cancel.signum is not None:
        raise SystemExit(128 + cancel.signum)
    return outcomes


def _read_retry_outcomes(results: Path, nodeids: list[str], outcomes: dict[str, str]) -> dict[str, str]:
    try:
        recorded = json.loads(results.read_text(encoding="utf-8"))
        phases = recorded["phases"]
        clean = not recorded["problems"] and not recorded["stopped"]
    except (OSError, ValueError, KeyError, TypeError):
        return outcomes
    for nodeid in nodeids:
        seen = phases.get(nodeid)
        if not isinstance(seen, dict) or not any(phase in seen for phase in PHASES):
            continue
        values = [seen.get(phase) for phase in PHASES]
        if "failed" in values:
            outcomes[nodeid] = OUTCOME_FAILED
        elif values == ["passed", "passed", "passed"]:
            outcomes[nodeid] = OUTCOME_PASSED if clean else OUTCOME_ERROR
        elif any(value in ("xpassed", "xpassed_strict") for value in values):
            outcomes[nodeid] = OUTCOME_XPASS
        elif "xfailed" in values:
            outcomes[nodeid] = OUTCOME_XFAIL
        elif "skipped" in values:
            outcomes[nodeid] = OUTCOME_SKIPPED
    if set(phases) - set(nodeids):
        # Something other than the requested tests ran, so the match was not exact.
        outcomes = {nodeid: (OUTCOME_ERROR if value == OUTCOME_PASSED else value) for nodeid, value in outcomes.items()}
    return outcomes


def _write_report(path: Path, status: str, tests: list[dict[str, str]]) -> None:
    payload: dict[str, Any] = {"status": status, "tests": tests}
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _write_summary(status: str, shard: str, rows: list[dict[str, str]], failures: int) -> None:
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if not target:
        return
    title = _markdown_text(f"Shard {shard}: {status} ({failures} failed in the first run)")
    lines = [f"## {SUMMARY_HEADING}", "", title, ""]
    for row in rows[:SUMMARY_LIMIT]:
        nodeid = _markdown_text(_clean_text(row["nodeid"], NODEID_LIMIT))
        outcome = _markdown_text(row["retry_outcome"])
        reason = _markdown_text(row["first_reason"])
        lines.append(f"- {nodeid}: retry {outcome}. First failure: {reason}")
    if len(rows) > SUMMARY_LIMIT:
        lines.append(f"- and {len(rows) - SUMMARY_LIMIT} more")
    with open(target, "a", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def run_with_retry(
    pytest_args: list[str],
    shard_args: list[str],
    report_path: Path,
    shard: str,
    timeout: float = RETRY_TIMEOUT_SECONDS,
    *,
    nodeid_events_out: Path | None = None,
    shard_index: int = 0,
    shard_count: int = 1,
    shard_plan: Path | None = None,
    verify_events_out: Path | None = None,
    verify_no_trace: bool = False,
    verify_outcomes_only: bool = False,
) -> int:
    recorder = OutcomeRecorder()
    positional: list[str] = []

    class _Args:
        def pytest_configure(self, config: pytest.Config) -> None:
            positional.extend(str(arg) for arg in config.args)

    first_status = int(pytest.main([*shard_args, *pytest_args], plugins=[recorder, _Args()]))
    if first_status == 0:
        # A clean run produces no retry evidence at all, so nothing is uploaded.
        return 0
    failed = recorder.failed_nodeids()
    eligible, status = recorder.retryable(first_status)
    if eligible and any(nodeid.startswith("-") for nodeid in failed):
        eligible, status = False, STATUS_NOT_RETRYABLE
    outcomes: dict[str, str] = {}
    if eligible:
        print(f"CI retry: re-running {len(failed)} failed test(s) once in a fresh pytest process", flush=True)
        with tempfile.TemporaryDirectory(prefix="ci-pytest-retry-") as scratch_dir:
            scratch = Path(scratch_dir)
            outcomes = _run_retry(
                failed,
                _retry_args(pytest_args, positional, scratch),
                scratch,
                timeout,
                nodeid_events_out=nodeid_events_out,
                shard_index=shard_index,
                shard_count=shard_count,
                shard_plan=shard_plan,
                verify_events_out=verify_events_out,
                verify_root=_VERIFY_PLUGIN_ROOT,
                verify_no_trace=verify_no_trace,
                verify_outcomes_only=verify_outcomes_only,
            )
        passed = all(outcomes[nodeid] == OUTCOME_PASSED for nodeid in failed)
        status = STATUS_RECOVERED if passed else STATUS_RETRY_FAILED
    rows = [
        {
            "nodeid": nodeid,
            "first_reason": recorder.reasons.get(nodeid, ""),
            "retry_outcome": outcomes.get(nodeid, OUTCOME_NOT_RETRIED),
        }
        for nodeid in failed
    ]
    result = 0 if status == STATUS_RECOVERED else first_status
    try:
        # The upload keys on this file: written only when a test was retried (or to carry an error).
        if eligible:
            _write_report(report_path, status, rows)
        _write_summary(status, shard, rows, len(failed))
    except OSError as exc:
        print(f"warning: could not produce the retry report: {exc}", file=sys.stderr)
        result = first_status
        try:
            _write_report(report_path, STATUS_REPORT_ERROR, rows if eligible else [])
        except OSError as inner:
            print(f"warning: could not write the retry error evidence: {inner}", file=sys.stderr)
    print(f"CI retry: {status}", flush=True)
    return result


def run_retry_child(results_path: Path | str, pytest_args: list[str]) -> int:
    recorder = OutcomeRecorder(results_path=Path(results_path))
    plugins: list[Any] = [recorder]

    def _env_int(key: str, default: int) -> int:
        try:
            return int(os.environ.get(key, default))
        except (TypeError, ValueError):
            return default

    events_out = os.environ.get(NODEID_EVENTS_ENV)
    if events_out:
        plugins.append(
            NodeidEventRecorder(
                events_path=Path(events_out),
                shard_index=_env_int(NODEID_SHARD_INDEX_ENV, 0),
                shard_count=_env_int(NODEID_SHARD_COUNT_ENV, 1),
                attempt=2,
            )
        )
    verify_events_out = os.environ.get(VERIFY_EVENTS_ENV)
    if verify_events_out:
        import brigade_verify_plugin

        verify_root = os.environ.get(VERIFY_ROOT_ENV)
        outcomes_only = os.environ.get(VERIFY_OUTCOMES_ONLY_ENV) == "1"
        no_trace = os.environ.get(VERIFY_NO_TRACE_ENV) == "1"
        plugins.append(
            brigade_verify_plugin.make_plugin(
                Path(verify_events_out),
                root=Path(verify_root) if verify_root else None,
                attempt=_env_int(VERIFY_ATTEMPT_ENV, 2),
                shard=os.environ.get(VERIFY_SHARD_ENV) or None,
                trace=not (no_trace or outcomes_only),
                capture=not outcomes_only,
            )
        )
    return int(pytest.main(pytest_args, plugins=plugins))


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if "--" in arguments:
        separator = arguments.index("--")
        launcher_args = arguments[:separator]
        pytest_args = arguments[separator + 1 :]
    else:
        launcher_args = arguments
        pytest_args = []
    parser = argparse.ArgumentParser(description="Run one deterministic pytest shard")
    parser.add_argument("--shard-index", type=int, required=True)
    parser.add_argument("--shard-count", type=int, required=True)
    parser.add_argument(
        "--shard-plan",
        type=Path,
        default=None,
        help=f"Optional duration-weighted shard plan JSON (overrides {SHARD_PLAN_ENV})",
    )
    parser.add_argument("--result-json", type=Path, help="Write shard selection and pytest outcome counts")
    parser.add_argument(
        "--nodeid-events-out",
        type=Path,
        help="Append one JSONL event per executed nodeid (outcome, duration, shard, attempt, retry recovery)",
    )
    parser.add_argument(
        "--verify-events-out",
        type=Path,
        help="Write RFC 3.3 per-nodeid JSONL events (touched/covered dynamic edges) for brigade-verify in shadow",
    )
    parser.add_argument(
        "--verify-no-trace",
        action="store_true",
        help="Disable sys.settrace line tracing in verify events (touched-only edges)",
    )
    parser.add_argument(
        "--verify-outcomes-only",
        action="store_true",
        help="Emit only start/terminal outcome events with no sys.settrace, audit hook, or touched/covered capture",
    )
    parser.add_argument(
        "--retry-report",
        nargs="?",
        const=Path(REPORT_NAME),
        type=Path,
        help=f"Re-run 1-{RETRY_LIMIT} failed tests once in a fresh process; writes a JSON report (default {REPORT_NAME})"
        " only when a test was retried",
    )
    parsed = parser.parse_args(launcher_args)
    resolved_plan_path: Path | None = None
    raw_plan = (
        parsed.shard_plan if parsed.shard_plan is not None else (os.environ.get(SHARD_PLAN_ENV, "").strip() or None)
    )
    try:
        loaded_plan = (
            load_shard_plan(raw_plan, expected_shard_count=parsed.shard_count) if raw_plan is not None else None
        )
        ShardPlugin(index=parsed.shard_index, count=parsed.shard_count, shard_plan=loaded_plan)
    except ValueError as exc:
        parser.error(str(exc))
    if loaded_plan is not None:
        resolved_plan_path = loaded_plan.path
    # Popen xdist workers inherit this sys.path, so they can import the plugin too.
    plugin_dir = str(Path(__file__).resolve().parent)
    if plugin_dir not in sys.path:
        sys.path.insert(0, plugin_dir)
    shard_args = [
        "-p",
        PLUGIN_MODULE,
        f"--ci-shard-index={parsed.shard_index}",
        f"--ci-shard-count={parsed.shard_count}",
    ]
    if resolved_plan_path is not None:
        shard_args.append(f"--ci-shard-plan={resolved_plan_path}")
    if parsed.result_json is not None:
        shard_args.append(f"--ci-shard-result-json={parsed.result_json.resolve()}")
    nodeid_events_out = parsed.nodeid_events_out.resolve() if parsed.nodeid_events_out is not None else None
    if nodeid_events_out is not None:
        shard_args.append(f"--ci-nodeid-events-out={nodeid_events_out}")
    verify_events_out = parsed.verify_events_out.resolve() if parsed.verify_events_out is not None else None
    if verify_events_out is not None:
        shard_args.append(f"--ci-verify-events-out={verify_events_out}")
        if parsed.verify_no_trace and not parsed.verify_outcomes_only:
            shard_args.append("--ci-verify-no-trace")
        if parsed.verify_outcomes_only:
            shard_args.append("--ci-verify-outcomes-only")
    # The flag alone is not enough: only pull requests and the merge queue retry.
    # Strip SHARD_PLAN_ENV while pytest runs so nested test subprocesses that
    # invoke this launcher (e.g. single-shard probes in a tmp_path) do not
    # inherit the outer runner's plan; pytest/xdist workers receive the
    # resolved path via --ci-shard-plan and retry children via _retry_env.
    had_plan_env = SHARD_PLAN_ENV in os.environ
    saved_plan_env = os.environ.pop(SHARD_PLAN_ENV, None)
    try:
        if parsed.retry_report is not None and os.environ.get("GITHUB_EVENT_NAME") in RETRY_EVENTS:
            return run_with_retry(
                pytest_args,
                shard_args,
                parsed.retry_report.resolve(),
                f"{parsed.shard_index + 1}/{parsed.shard_count}",
                nodeid_events_out=nodeid_events_out,
                shard_index=parsed.shard_index,
                shard_count=parsed.shard_count,
                shard_plan=resolved_plan_path,
                verify_events_out=verify_events_out,
                verify_no_trace=parsed.verify_no_trace,
                verify_outcomes_only=parsed.verify_outcomes_only,
            )
        return int(pytest.main([*shard_args, *pytest_args]))
    finally:
        if had_plan_env and saved_plan_env is not None:
            os.environ[SHARD_PLAN_ENV] = saved_plan_env


if __name__ == "__main__":
    raise SystemExit(main())
