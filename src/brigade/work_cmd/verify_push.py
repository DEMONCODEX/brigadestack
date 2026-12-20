"""Thin Python caller for Rust-authoritative pre-push verification checks."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path
from queue import Empty, Queue
from threading import Thread
from time import monotonic
from typing import Any

from .. import config
from . import push_gate_display, verify_engine
from .verify_push_input import INPUT_BYTES

_BUDGET_SECONDS = 2.0
_RECEIPT_LIMIT = 128
_TIMEOUT = "The push check reached its two-second time limit."
_MASKED_PASS = "newer_required_failure"
_AMBIGUOUS_INVOCATION = "required_check_invocation"


class _Timeout(Exception):
    pass


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise _Timeout(_TIMEOUT)
    return remaining


def _read_stdin(deadline: float) -> str:
    try:
        fd = sys.stdin.fileno()
    except io.UnsupportedOperation:
        return sys.stdin.read(INPUT_BYTES + 1)

    result: Queue[bytes | OSError] = Queue(maxsize=1)

    def read_fd() -> None:
        # Use the descriptor directly so a stalled pipe cannot hold Python's
        # buffered stdin lock during interpreter shutdown.
        data = bytearray()
        try:
            while len(data) <= INPUT_BYTES:
                chunk = os.read(fd, min(65536, INPUT_BYTES + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            result.put(bytes(data))
        except OSError as exc:
            result.put(exc)

    Thread(target=read_fd, daemon=True).start()
    try:
        data = result.get(timeout=_remaining(deadline))
    except Empty:
        raise _Timeout(_TIMEOUT) from None
    if isinstance(data, OSError):
        raise data
    return os.fsdecode(data)


def _archive_path(target: Path) -> str:
    try:
        _, archive = config.resolve_verify_archive(target)
    except (OSError, ValueError):
        archive = target / config.DEFAULT_VERIFY_ARCHIVE_DIR
    return str(archive)


def _check(
    target: Path,
    updates: list[tuple[str, str]],
    ref: str | None,
    deadline: float,
    *,
    details: bool = False,
    stdin_text: str | None = None,
) -> list[dict[str, Any]]:
    timeout_ms = max(0, int((deadline - monotonic()) * 1000))
    abs_target = Path(os.path.abspath(target))
    request: dict[str, Any] = {
        "target": str(abs_target),
        "updates": [{"ref": name, "tip": commit} for name, commit in updates],
        "details": details,
        "timeout_ms": timeout_ms,
        "archive_path": _archive_path(abs_target),
    }
    if ref is not None:
        request["ref_name"] = ref
    if stdin_text is not None:
        request["stdin_text"] = stdin_text
    report = verify_engine.evaluate_push_check(target, request, timeout_ms=timeout_ms)
    for line in report.get("diagnostics") or ():
        push_gate_display.diagnostic(line)
    if input_error := report.get("input_error"):
        raise ValueError(str(input_error))
    refs = report.get("refs")
    return list(refs) if isinstance(refs, list) else []


def push_check(*, target: Path, ref: str | None, json_output: bool) -> int:
    """Read Git pre-push updates or check a single local commit ref via Rust."""
    deadline = monotonic() + _BUDGET_SECONDS
    try:
        stdin_text = _read_stdin(deadline) if ref is None else None
        results = _check(target, [], ref, deadline, stdin_text=stdin_text)
    except ValueError as exc:
        push_gate_display.diagnostic(f"push-check: {exc}")
        return 2
    except subprocess.TimeoutExpired:
        results = [{"ref": ref, "status": "indeterminate", "reason": _TIMEOUT, "remedy": None}]
    except (OSError, _Timeout, verify_engine.VerifyEngineError) as exc:
        results = [{"ref": ref, "status": "indeterminate", "reason": str(exc), "remedy": None}]

    if json_output:
        print(json.dumps({"refs": results}))
    else:
        for result in results:
            if result["status"] == "not_applicable":
                continue
            name = result["ref"] or "push-check"
            print(push_gate_display.terminal_text(f"{name}: {result['status']}"))
            if result["reason"]:
                print(push_gate_display.terminal_text(result["reason"]))
            if result["remedy"]:
                for line in result["remedy"].split("\n"):
                    print(push_gate_display.terminal_text(line))

    statuses = {result["status"] for result in results}
    if statuses & {"missing_receipt", "rejected"}:
        return 1
    return 3 if statuses & {"base_predates_policy", "indeterminate"} else 0
