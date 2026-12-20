"""Static index of the top-level ``brigade`` commands.

``brigade.cli`` builds a command family's subparsers only when argv selects
that family. Every other family gets a placeholder subparser that carries the
same name, help line, and aliases, so ``brigade --help``, argparse's
"invalid choice" list, and shell lookups see the same top-level surface
without importing 60 command modules. Rows are in registration order, which is
also argparse's choice order.

``tests/test_cli_lazy_parser.py`` checks every row against the real
``register`` calls. When a family's top-level help or aliases change, update
the row here too.
"""

from __future__ import annotations

from typing import NamedTuple


class CommandEntry(NamedTuple):
    name: str
    # Module under ``brigade.cli`` that owns ``register(sub)`` and dispatch.
    module: str
    help: str
    aliases: tuple[str, ...] = ()


COMMANDS: tuple[CommandEntry, ...] = (
    CommandEntry("hub", "hub_connector", "Manage hub connectors."),
    CommandEntry("init", "init", "Materialize a selection into a target directory."),
    CommandEntry("doctor", "doctor", "Verify a target workspace (target-scoped checks only unless --operator)."),
    CommandEntry("version", "version", "Show Brigade version."),
    CommandEntry("status", "status", "Show which components are present and healthy."),
    CommandEntry("receipts", "receipts", "Verify local Brigade receipt digests."),
    CommandEntry("care", "care", "Install, audit, and remove operator-owned scheduled care entries."),
    CommandEntry("code", "code", "Run code graph commands through Brigade."),
    CommandEntry(
        "evidence", "evidence", "Inspect and query the evidence ledger: receipts, search, crawl and export plans."
    ),
    CommandEntry("search", "search", "Inspect and plan code graph + code-search station health."),
    CommandEntry("tokens", "tokens", "Inspect and plan Token Glace + usage-tracker station health."),
    CommandEntry("operator", "operator", "Plan and initialize safe local operator config."),
    CommandEntry("runbook", "runbook", "Plan, run, resume, and close out explicit local runbooks."),
    CommandEntry("handoff", "handoff", "Draft, lint and inspect memory handoffs."),
    CommandEntry("memory", "memory", "Inspect local memory maintenance workflows."),
    CommandEntry("work", "work", "Inspect and manage a daily Brigade work session."),
    CommandEntry("proof", "proof", "Run and gate proof-engineering checks (Kani and Lean 4)."),
    CommandEntry("outcome", "outcome", "Inspect the verified outcome ledger."),
    CommandEntry("run", "run", "Cloud dispatch registry and signed run approvals."),
    CommandEntry("node", "node", "Show or initialize this machine's Brigade node identity."),
    CommandEntry("fleet", "fleet", "Fleet sync: report run events to a central hub over Tailscale."),
    CommandEntry("guard", "guard", "Run the embedded content guard."),
    CommandEntry("security", "security", "Scan agent workspace security posture."),
    CommandEntry("handoff-template", "handoff_template", "Print the handoff TEMPLATE.md."),
    CommandEntry("ingest", "ingest", "Process writer memory-handoff inboxes into canonical memory."),
    CommandEntry("setup", "setup", "Install pinned native Brigade components."),
    CommandEntry("update", "update", "Update Brigade through an immutable stable or beta channel."),
    CommandEntry("completions", "completions", "Print a shell completion script (bash, zsh, or fish)."),
)

COMMANDS_BY_NAME: dict[str, CommandEntry] = {
    alias: entry for entry in COMMANDS for alias in (entry.name, *entry.aliases)
}
