"""Thin Python adapter for Rust-authoritative required-check, Stop, and closeout policy."""

from __future__ import annotations

import os
from collections.abc import Iterable, Iterator, Mapping
from datetime import datetime
from functools import cached_property
from pathlib import Path
from time import monotonic
from typing import Any

from .. import localio, verify_manifest_git
from . import verify_engine

_DECLARATION_SCHEMA = "brigade.verify_required_check.v1"
_PLAN_SCHEMA_VERSION = 1
STOP_POLICY_BUDGET_SECONDS = 2.0
NO_DECLARATION_COMMAND = "<your test command>"
REQUIRED_TEST_FILES_PLACEHOLDER = "<test files from brigade work verify required --worktree --json>"
_CLOSEOUT_POLICY_BUDGET_MS = 60_000


def _command_span(command: str) -> str:
    longest = 0
    current = 0
    for ch in command:
        if ch == "`":
            current += 1
            longest = max(longest, current)
        else:
            current = 0
    fence = "`" * (longest + 1)
    if command.startswith("`") or command.endswith("`") or (command.startswith(" ") and command.endswith(" ")):
        return f"{fence} {command} {fence}"
    return f"{fence}{command}{fence}"


def _remaining_ms(deadline: float | None) -> int | None:
    if deadline is None:
        return None
    return max(0, int((deadline - monotonic()) * 1000))


def reuse_gating(
    target: Path,
    receipt: Mapping[str, Any],
    *,
    current_tree: str | None = None,
    facts: verify_manifest_git.VerifyGitFacts | None = None,
) -> dict[str, Any] | None:
    """Return the Rust engine's reusable stamp for an already-selected receipt."""
    del facts  # The engine resolves policy and tree itself.
    return verify_engine.policy_match(target, dict(receipt), current_tree)


def stamp_gating(
    target: Path, receipt: dict[str, Any], *, facts: verify_manifest_git.VerifyGitFacts | None = None
) -> None:
    """Record the Rust engine's verdict before the verify receipt is digested."""
    del facts  # The engine resolves the policy and tree itself.
    status = receipt.get("status")
    problem = (
        "not_completed"
        if status != "completed"
        else ("tree_changed_during_run" if receipt.get("tree_stable") is False else None)
    )
    previous = receipt.get("gating")
    if isinstance(previous, dict):
        # A canceled finalization can invalidate a verdict it already stamped.
        if problem:
            previous.update(eligible=False, reason=problem)
        return
    stamp = verify_engine.stamp_gating(target, receipt)
    inherited = receipt.get("inherited_test_env")
    if isinstance(inherited, dict) and "plan" not in stamp:
        # Preserve the legacy receipt shape when plan coverage is disabled.
        inherited.pop("py_set", None)
    receipt["gating"] = stamp


def receipt_counts_for_policy(
    target: Path, receipt: Mapping[str, Any], *, current_tree: str | None = None
) -> tuple[bool, str | None]:
    """Check a receipt against the current policy in Rust and explain a rejection."""
    decision = verify_engine.evaluate_closeout(
        target,
        dict(receipt),
        current_tree=current_tree,
        timeout_ms=_CLOSEOUT_POLICY_BUDGET_MS,
    )
    return bool(decision.get("eligible")), decision.get("explanation")


class StopGate:
    """Thin Stop-hook adapter sharing one Rust policy lookup across receipt checks."""

    def __init__(self, target: Path, *, deadline: float | None = None) -> None:
        self.target = target
        self.deadline = deadline
        self._last_ineligible: dict[str, Any] | None = None
        self._command: list[str] | str | None = None

    @cached_property
    def _policy_report(self) -> dict[str, Any]:
        return verify_engine.inspect_policy(
            self.target,
            timeout_ms=_remaining_ms(self.deadline),
            display_target=str(self.target),
        )

    @property
    def timed_out(self) -> bool:
        return bool(self._policy_report.get("timed_out"))

    @property
    def requires_plan(self) -> bool:
        return bool(self._policy_report.get("requires_plan"))

    @cached_property
    def current_tree(self) -> str | None:
        return localio.tree_fingerprint(self.target)

    def _run_stop_eval(
        self,
        *,
        receipts: list[dict[str, Any]] | None = None,
        started: datetime | None = None,
        fingerprint: str | None = None,
        replacement: str | None = None,
        since: object = None,
    ) -> dict[str, Any]:
        if self.deadline is not None and monotonic() >= self.deadline:
            # Never spawn a fresh engine after the Stop budget is already gone.
            return {
                "completed_at": None,
                "matched_index": None,
                "last_ineligible": self._last_ineligible,
                "command": self._command,
                "block_guidance": None,
            }
        request: dict[str, Any] = {
            "root": os.path.abspath(self.target),
            "display_target": str(self.target),
            "policy": self._policy_report["policy"],
            "receipts": receipts or [],
        }
        if self.requires_plan:
            request["current_tree"] = self.current_tree
        if started is not None:
            request["started_at"] = started.isoformat()
        if fingerprint is not None:
            request["session_fingerprint"] = fingerprint
        timeout_ms = _remaining_ms(self.deadline)
        if timeout_ms is not None:
            request["timeout_ms"] = timeout_ms
        if self._last_ineligible is not None:
            request["prior_last_ineligible"] = self._last_ineligible
        if replacement is not None:
            request["replacement"] = replacement
        if since is not None:
            request["since"] = since.isoformat() if isinstance(since, datetime) else str(since)
        report = verify_engine.evaluate_stop(self.target, request, timeout_ms=timeout_ms)
        self._last_ineligible = report.get("last_ineligible")
        self._command = report.get("command")
        return report

    def completion_in_window(
        self, receipt: Mapping[str, Any], started: datetime, fingerprint: str | None
    ) -> datetime | None:
        report = self._run_stop_eval(receipts=[dict(receipt)], started=started, fingerprint=fingerprint)
        return localio.parse_iso_datetime(report.get("completed_at"))

    def latest_completion(
        self, receipts: Iterable[dict[str, Any]], started: datetime, fingerprint: str | None
    ) -> Iterator[tuple[dict[str, Any], datetime]]:
        """Use the newest applicable receipt for an opted-in policy, as closeout does."""
        items = list(receipts)
        if not items:
            return
        report = self._run_stop_eval(receipts=items, started=started, fingerprint=fingerprint)
        index = report.get("matched_index")
        completed = localio.parse_iso_datetime(report.get("completed_at"))
        if type(index) is int and 0 <= index < len(items) and completed is not None:
            yield items[index], completed

    def command(self) -> list[str] | str:
        if self._command is not None:
            return self._command
        return self._policy_report["default_command"]

    def notice(self) -> str | None:
        notice = self._policy_report.get("notice")
        return notice if isinstance(notice, str) else None

    def block_guidance(self, replacement: str, since: object) -> str:
        report = self._run_stop_eval(replacement=replacement, since=since)
        guidance = report.get("block_guidance")
        if isinstance(guidance, str):
            return guidance
        cached = self.__dict__.get("_policy_report")
        policy = cached.get("policy") if isinstance(cached, dict) else None
        mode = policy.get("mode") if isinstance(policy, dict) else None
        if mode == "unresolved":
            error = policy.get("error") if isinstance(policy, dict) else None
            detail = (
                error if isinstance(error, str) and error else "The required check declaration could not be verified."
            )
            return f"{self.target}: {detail}"
        if isinstance(policy, dict) and policy.get("needs_plan_coverage") and policy.get("fallback_source") is not None:
            return f"{self.target}: The required-test plan needs a resolved Git base."
        message = f"{self.target}: run {_command_span(replacement)} in a POSIX shell."
        if mode == "audit_only":
            message += "\n  This repository declares no required check."
        return message
