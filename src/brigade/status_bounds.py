"""Deadline-bounded status sections."""

from __future__ import annotations

import os
import re
import signal
import threading
import time
from pathlib import Path
from typing import Any

DEFAULT_STATUS_SECTION_TIMEOUT_SECONDS = 8


class _DailyStatusSectionTimeout(BaseException):
    """Section deadline expiry.

    Deliberately not an ``Exception``: providers commonly wrap their work in
    ``except Exception`` to stay fail-open, and that would swallow a one-shot
    SIGALRM deadline and let the section run unbounded.
    """

    def __init__(self, label: str):
        super().__init__(label)
        self.label = label


def _safe_text(target: Path, value: object) -> str:
    text = str(value or "")
    text = text.replace(str(target), "<target>")
    text = re.sub(r"/(?:tmp|home|Users|private|mnt|Volumes)/[A-Za-z0-9_.@/-]+", "<path>", text)
    text = re.sub(r"https?://[^\s`\"'<>]+", "<url>", text)
    text = re.sub(r"(?i)(token|secret|password|api[_-]?key)=\S+", r"\1=<redacted>", text)
    return text[:500]


def _status_section_timeout_seconds() -> int:
    raw = os.environ.get("BRIGADE_DAILY_STATUS_SECTION_TIMEOUT")
    if raw:
        try:
            return max(1, int(raw))
        except ValueError:
            return DEFAULT_STATUS_SECTION_TIMEOUT_SECONDS
    return DEFAULT_STATUS_SECTION_TIMEOUT_SECONDS


def _status_section_check(
    label: str,
    status: str,
    detail: str,
    elapsed_ms: int,
    *,
    prefix: str = "daily_status_section",
) -> dict[str, Any]:
    return {
        "status": status,
        "name": f"{prefix}:{label}",
        "detail": detail,
        "elapsed_ms": elapsed_ms,
    }


def _bounded_status_call(
    label: str,
    func,
    fallback: Any,
    *,
    timeout_seconds: float | None = None,
    check_prefix: str = "daily_status_section",
    raise_types: tuple[type[BaseException], ...] = (),
) -> tuple[Any, dict[str, Any]]:
    """Run one status section under a deadline and report a warn check on expiry.

    ``check_prefix`` names the owning surface so ``work brief`` can reuse this
    bound without claiming daily-status section names. ``raise_types`` names
    failures that must propagate instead of degrading, such as a corrupt task
    ledger that has to keep failing closed.
    """
    timeout = timeout_seconds or _status_section_timeout_seconds()
    start = time.monotonic()
    use_alarm = threading.current_thread() is threading.main_thread() and hasattr(signal, "SIGALRM")
    if not use_alarm:
        # Platforms without SIGALRM (notably Windows) bound the call with a
        # worker thread so a slow section still reports warn instead of
        # stalling the whole status run.
        return _thread_bounded_status_call(
            label,
            func,
            fallback,
            timeout=timeout,
            start=start,
            check_prefix=check_prefix,
            raise_types=raise_types,
        )
    previous_handler = None
    previous_timer = None
    previous_handler = signal.getsignal(signal.SIGALRM)
    previous_timer = signal.getitimer(signal.ITIMER_REAL)

    armed = True

    def _raise_timeout(_signum, _frame):
        if armed:
            raise _DailyStatusSectionTimeout(label)

    signal.signal(signal.SIGALRM, _raise_timeout)
    signal.setitimer(signal.ITIMER_REAL, timeout)
    try:
        try:
            result = func()
        finally:
            armed = False
        elapsed = int((time.monotonic() - start) * 1000)
        return result, _status_section_check(label, "ok", "completed", elapsed, prefix=check_prefix)
    except _DailyStatusSectionTimeout:
        elapsed = int((time.monotonic() - start) * 1000)
        return fallback, _status_section_check(
            label, "warn", f"timed out after {timeout:g}s", elapsed, prefix=check_prefix
        )
    except Exception as exc:
        if isinstance(exc, raise_types):
            raise
        elapsed = int((time.monotonic() - start) * 1000)
        return fallback, _status_section_check(
            label, "warn", _safe_text(Path("."), f"{type(exc).__name__}: {exc}"), elapsed, prefix=check_prefix
        )
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if previous_handler is not None:
            signal.signal(signal.SIGALRM, previous_handler)
        if previous_timer is not None and previous_timer[0] > 0:
            signal.setitimer(signal.ITIMER_REAL, previous_timer[0], previous_timer[1])


def _thread_bounded_status_call(
    label: str,
    func,
    fallback: Any,
    *,
    timeout: float,
    start: float,
    check_prefix: str = "daily_status_section",
    raise_types: tuple[type[BaseException], ...] = (),
) -> tuple[Any, dict[str, Any]]:
    """Run ``func`` in a worker thread and bound it with ``join(timeout)``."""
    outcomes: list[Any] = []
    errors: list[BaseException] = []

    def _run() -> None:
        try:
            outcomes.append(func())
        except BaseException as exc:  # noqa: BLE001 - re-reported below with its type name
            errors.append(exc)

    worker = threading.Thread(target=_run, name=f"brigade-bounded-section-{label}", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        elapsed = int((time.monotonic() - start) * 1000)
        return fallback, _status_section_check(
            label, "warn", f"timed out after {timeout:g}s", elapsed, prefix=check_prefix
        )
    if errors:
        exc = errors[0]
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise exc
        if isinstance(exc, raise_types):
            raise exc
        elapsed = int((time.monotonic() - start) * 1000)
        if isinstance(exc, _DailyStatusSectionTimeout):
            return fallback, _status_section_check(
                label, "warn", f"timed out after {timeout:g}s", elapsed, prefix=check_prefix
            )
        return fallback, _status_section_check(
            label, "warn", _safe_text(Path("."), f"{type(exc).__name__}: {exc}"), elapsed, prefix=check_prefix
        )
    elapsed = int((time.monotonic() - start) * 1000)
    return outcomes[0], _status_section_check(label, "ok", "completed", elapsed, prefix=check_prefix)
