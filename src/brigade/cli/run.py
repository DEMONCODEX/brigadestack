"""`brigade run` command group: cloud dispatch registry and signed run approvals."""

from __future__ import annotations

import argparse
from pathlib import Path


def register(sub: argparse._SubParsersAction) -> None:
    p_run = sub.add_parser("run", help="Cloud dispatch registry and signed run approvals.")
    run_sub = p_run.add_subparsers(dest="run_subcommand", metavar="<run-command>")
    run_sub.required = True
    p_cloud = run_sub.add_parser("cloud", help="Cloud dispatch registry.")
    from .run_cloud import add_cloud_subcommands

    add_cloud_subcommands(p_cloud)

    p_approve = run_sub.add_parser("approve", help="Record a signed human approval for a run.")
    p_approve.add_argument("run_id", help="Run id under .brigade/runs.")
    p_approve.add_argument("--decision", choices=("allow", "deny", "hold"), required=True)
    p_approve.add_argument("--scope", choices=("run", "merge"), default="run")
    p_approve.add_argument(
        "--reason-code",
        choices=(
            "reviewed-diff",
            "reviewed-tests",
            "policy-exception",
            "rejected-change",
            "needs-rework",
            "other",
        ),
        default="other",
    )
    p_approve.add_argument("--reason", default="", help="Plain-text decision reason, at most 500 characters.")
    p_approve.add_argument("--key", type=Path, default=None, help="Path to the approver's SSH private key.")
    p_approve.add_argument("--principal", default=None, help="Expected allowed_signers principal.")
    p_approve.add_argument("--expires-in", default="24h", metavar="DURATION")
    p_approve.add_argument("--target", "-t", type=Path, default=Path("."))
    p_approve.set_defaults(func=dispatch)


def dispatch(args) -> int:
    from .. import approval

    return approval.approve_cli(
        target=args.target,
        run_id=args.run_id,
        decision=args.decision,
        scope=args.scope,
        reason_code=args.reason_code,
        reason=args.reason,
        key=args.key,
        principal=args.principal,
        expires_in=args.expires_in,
    )
