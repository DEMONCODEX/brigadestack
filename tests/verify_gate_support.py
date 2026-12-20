"""Shared required-check plan helpers for push-gate tests.

These were previously imported from ``tests/test_verify_plan_coverage.py``.
The plan-coverage stamp itself is now Rust; this module only builds a
repository fixture with a base-pinned declaration and planner for tests that
exercise receipt identity and coverage through the push gate.
"""

from __future__ import annotations

import json

from tests.test_verify_gate import DECLARATION, _declaration
from tests.test_verify_required import commit, configure, pin_base, plan, planner, write

A, B, OTHER = "tests/test_a.py", "tests/test_b.py", "tests/test_other.py"


def _setup(target, *, flag=True, planner_body=None, selected=(A, B), mode="selective", **extras):
    declaration = json.loads(_declaration())
    if flag is not None:
        declaration["needs_plan_coverage"] = flag
    write(target, DECLARATION, json.dumps(declaration))
    for path in sorted({A, B, OTHER, *selected}):
        write(target, path, "")
    # The shared fixture helper also checks this path from the planner's repo.
    write(target, "tests/a.py", "")
    if mode != "unconfigured":
        configure(target)
        if planner_body is None:
            plan(target, list(selected), mode=mode, **extras)
        else:
            planner(target, planner_body)
    base = commit(target, "configure check and planner")
    pin_base(target, base)
    return base
