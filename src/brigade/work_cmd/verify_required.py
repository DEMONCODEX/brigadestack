"""Plan the local tests required by a repository diff.

This is the thin CLI surface of the work-verify cutover: the Rust
``brigade-verify gate work required`` engine resolves the base, reads the
base-pinned ``verify/required-tests.json`` config, materializes and runs the
planner, validates its selection against the head tree, and writes the
``.brigade/work/verify-required/`` record. Python only translates arguments,
prints the engine payload, and maps its documented exit codes.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from .. import shell_quote
from . import verify_engine

CONFIG_PATH = "verify/required-tests.json"
PLAN_SCHEMA = "brigade.verify_required.v1"
PYTEST_OPTION_GUIDANCE = (
    "Put extra pytest options such as -p xdist -n 4 after the command prefix and before any separator or test path."
)
_MAX_HINT_CHARS = 4000


def _print_hint(payload: dict[str, Any]) -> None:
    argv = payload.get("run_argv")
    if not isinstance(argv, list) or not all(isinstance(arg, str) for arg in argv):
        return
    command = " ".join(shell_quote.quote_argument(arg, posix=True) for arg in argv)
    if len(command) > _MAX_HINT_CHARS:
        record = payload.get("record_path")
        print(f"The full command is long. See it in {record}." if record else "The full command is long.")
        return
    print(command)
    shell = "Git Bash" if shell_quote.is_windows() else "Bash"
    print(f"Run from the repository root in {shell}.")
    print(PYTEST_OPTION_GUIDANCE)


def _print_human(payload: dict[str, Any]) -> None:
    mode = payload.get("mode")
    if mode == "selective":
        _print_hint(payload)
    elif mode == "full":
        print(
            f"Required CI on head commit {payload.get('head_sha')} is the check. "
            "Do not run the full suite locally."
        )
    elif mode == "unconfigured":
        print(f"Required-test planning is not configured: {payload.get('reason')}")
    else:
        print(f"Required-test planning failed: {payload.get('reason')}. CI is required.")
    if payload.get("tree_id") is not None and not payload.get("covers_worktree"):
        print("Uncommitted changes are not covered by this plan.")
    if payload.get("base_source") == "no_remote":
        print(
            "The plan was computed from local HEAD because the repository has no remote. "
            "It is not an independent check."
        )


def required(*, target: Path, json_output: bool = False, worktree: bool = False) -> int:
    """Ask the Rust engine for the base-pinned required-test plan."""
    target = target.expanduser().resolve()
    if not target.is_dir():
        print(f"error: --target is not a directory: {target}", file=sys.stderr)
        return 2
    try:
        payload = verify_engine.plan_required(target, worktree=worktree)
    except verify_engine.VerifyEngineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if json_output:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        _print_human(payload)
    return {"error": 1, "unconfigured": 3}.get(str(payload.get("mode")), 0)
