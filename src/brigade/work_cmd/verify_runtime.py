"""Private cancellation controller, child ownership, and console runtime for verification."""

from __future__ import annotations

import errno
import io
import os
import signal
import subprocess
import sys
import threading
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..verify_process import (  # noqa: F401  (re-exported for callers of this module)
    _ACTIVE_VERIFY_PROCESS,
    _VerifyProcessSignals,
    _verify_process_signals,
)

_VERIFY_CANCELED_RC = 130
_VERIFY_INTERRUPTED_COMMAND_STATUS = "interrupted"
_VERIFY_CANCELED_RECEIPT_STATUS = "canceled"


@dataclass(frozen=True)
class BatchReceipt:
    """Coordinator-supplied receipt destination and attempt identity."""

    root: Path
    attempt_id: str
    command_env: dict[str, str]


class _VerifySignalCancel(KeyboardInterrupt):
    def __init__(self, signum: int) -> None:
        self.signum = signum
        super().__init__(f"verification canceled by {signal.Signals(signum).name}")


class _VerifyCancellation:
    def __init__(self) -> None:
        self.received: int | None = None
        self.nested_signal: int | None = None
        self.raised = False
        self.deferred = 0
        self.interruption: dict[str, str] | None = None
        self.owned_receipt: tuple[Path, Path, dict[str, Any], Any] | None = None
        self.git_env: dict[str, str] | None = None

    def raise_if_pending(self) -> None:
        if self.received is not None and not self.raised and not self.deferred:
            self.raised = True
            if self.received == signal.SIGINT:
                raise KeyboardInterrupt
            raise _VerifySignalCancel(self.received)


_ACTIVE_VERIFY_CANCEL: ContextVar[_VerifyCancellation | None] = ContextVar("verify_cancellation", default=None)


def receipt_git_environment() -> dict[str, str] | None:
    state = _ACTIVE_VERIFY_CANCEL.get()
    return state.git_env if state is not None else None


@contextmanager
def _verify_cancellation_signals():
    parent = _ACTIVE_VERIFY_CANCEL.get()
    state = _VerifyCancellation()
    token = _ACTIVE_VERIFY_CANCEL.set(state)
    previous = {}

    def cancel(signum, _frame):
        # An outer run owns the installed handler, while a nested run owns its
        # own context. Threads never inherit either run's cancellation latch.
        active = _ACTIVE_VERIFY_CANCEL.get()
        if active is not None:
            if active.received is None:
                active.received = signum
            active.raise_if_pending()

    try:
        if os.name == "posix" and threading.current_thread() is threading.main_thread():
            for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
                disposition = signal.getsignal(signum)
                if (signum == signal.SIGINT and disposition is signal.default_int_handler) or (
                    signum != signal.SIGINT and disposition == signal.SIG_DFL
                ):
                    previous[signum] = disposition
                    signal.signal(signum, cancel)
        yield state
    finally:
        # Restoration must not deliver a new exception outside verify_run.
        state.raised = True
        owner = _ACTIVE_VERIFY_PROCESS.get()
        for signum, disposition in previous.items():
            if owner is None or state.received is None:
                signal.signal(signum, disposition)
        if owner is not None and state.received is not None:
            # A first signal can arrive after an earlier slot was restored.
            # Reclaim those slots too, without replacing a new custom handler.
            for signum, disposition in previous.items():
                if signal.getsignal(signum) == disposition:
                    signal.signal(signum, cancel)
                if signal.getsignal(signum) is cancel:
                    owner.handlers[signum] = (disposition, cancel)
        _ACTIVE_VERIFY_CANCEL.reset(token)
        if parent is not None and state.received is not None:
            # Provenance alone does not cancel the parent. Its terminal result
            # must explicitly propagate cancellation before it can retain.
            parent.nested_signal = state.received


@contextmanager
def _defer_verify_signal():
    state = _ACTIVE_VERIFY_CANCEL.get()
    released = False
    if state is not None:
        state.deferred += 1

    def release():
        nonlocal released
        if not released:
            released = True
            if state is not None:
                state.deferred -= 1

    try:
        yield release
    finally:
        release()


def _verify_signal_received() -> bool:
    state = _ACTIVE_VERIFY_CANCEL.get()
    return state is not None and state.received is not None


def _verify_interruption_record() -> dict[str, str]:
    state = _ACTIVE_VERIFY_CANCEL.get()
    if state is not None and state.interruption is not None:
        return state.interruption
    if state is not None and state.received is not None and state.received != signal.SIGINT:
        name = signal.Signals(state.received).name
        return {"kind": "signal", "signal": name, "detail": f"verification canceled by {name}"}
    return {"kind": "keyboard-interrupt", "detail": "verification canceled by user"}


def _sink_verify_console(stream) -> None:
    # Redirect the underlying descriptor too: a failed buffered write can be
    # retried during interpreter shutdown, which otherwise changes rc to 120.
    # This permanently sinks the descriptor for the entire process, including
    # programmatic callers. Native Windows console behavior remains unverified.
    with open(os.devnull, "w") as sink:
        try:
            os.dup2(sink.fileno(), stream.fileno())
        except (OSError, ValueError, AttributeError, io.UnsupportedOperation):
            if stream is sys.stdout:
                sys.stdout = open(os.devnull, "w")
            if stream is sys.stderr:
                sys.stderr = open(os.devnull, "w")


def _print_verify_console(*args, **kwargs) -> None:
    stream = kwargs.get("file", sys.stdout)
    try:
        print(*args, **{**kwargs, "flush": True})
    except OSError as exc:
        if exc.errno not in (errno.EIO, errno.EPIPE):
            raise
        _sink_verify_console(stream)


@contextmanager
def _verify_console_output():
    # Storage errors from capture/indexing propagate. Only their informational
    # output is buffered and sent through the console failure boundary.
    stdout, stderr = io.StringIO(), io.StringIO()
    try:
        with redirect_stdout(stdout), redirect_stderr(stderr):
            yield
    finally:
        _print_verify_console(stdout.getvalue(), end="", file=sys.stdout)
        _print_verify_console(stderr.getvalue(), end="", file=sys.stderr)


def _run_verify_child_process(
    execution_argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: int,
) -> tuple[str, int | None, str, str, dict[str, Any] | None]:
    """Execute one command through the Rust ``brigade-verify`` engine.

    Keeps the legacy receipt-writer prefix ``(status, exit_code, stdout,
    stderr)`` and adds the engine's parsed outcome counts, so the surrounding
    receipt/capture/cancellation lifecycle is unchanged but no Python code
    spawns, times out, parses, or judges the command.
    """
    from . import verify_engine

    try:
        report = verify_engine.run_gate(cwd, {"argv": execution_argv}, env=env, timeout=timeout)
    except KeyboardInterrupt:
        # The engine was terminated (SIGTERM, then SIGKILL) by run_engine;
        # record the command as interrupted so the receipt stays truthful.
        return _VERIFY_INTERRUPTED_COMMAND_STATUS, None, "", "", None
    except subprocess.TimeoutExpired:
        return "timed_out", None, "", "verification engine did not finish in time", None
    except verify_engine.VerifyEngineError as exc:
        return "failed", 127, "", str(exc), None
    record: dict[str, Any] = next(
        (item for item in report.get("commands") or [] if isinstance(item, dict)),
        {},
    )
    status = verify_engine.engine_command_status(record)
    raw_exit = record.get("exit_code")
    exit_code = raw_exit if type(raw_exit) is int else None
    raw_stdout = record.get("stdout")
    stdout = raw_stdout if isinstance(raw_stdout, str) else ""
    raw_stderr = record.get("stderr")
    stderr = raw_stderr if isinstance(raw_stderr, str) else ""
    if record.get("status") == "spawn_error":
        # Legacy receipt contract: a process that never started records 127
        # and the spawn error as its stderr evidence.
        exit_code = 127 if exit_code is None else exit_code
        if not stderr:
            error = record.get("error")
            stderr = error if isinstance(error, str) else "verification command failed to start"
    outcomes = record.get("test_outcomes")
    return status, exit_code, stdout, stderr, outcomes if isinstance(outcomes, dict) else None
