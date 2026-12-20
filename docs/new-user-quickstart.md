# New User Quickstart

Brigade helps agents work autonomously across machines and cloud seats while the operator controls policy and scope. Verification receipts, run journals, and handoffs with evidence let the next agent check what happened. Brigade also serves memory and skills over MCP and syncs harness projections. Start by creating local config and handoff inboxes on a machine you control. Workspace, `--full`, and pack-based installs can also project portable tools or skills. Fleet services and remote work can be enabled separately.

The target can be a code repo, an OpenClaw or Hermes memory workspace, a VPS operator directory, or another local workspace you control. Repo installs are common, but they are not the only supported shape.

For the shortest path, see [`first-10-minutes.md`](first-10-minutes.md). This page keeps the fuller setup and troubleshooting detail.

Running interactive agents in Rex on Linux? See [Running Brigade with Rex](brigade-in-rex.md).
For Herdr and Agent Deck, see [Shared memory tested](shared-memory-hosts.md).

## The steps at a glance

The flow below shows the main steps on this page, from install to committing the repo-shareable files.

```mermaid
flowchart LR
    A["Install"] --> B["Preview:<br/>brigade operator quickstart<br/>--dry-run"]
    B --> C["Apply:<br/>brigade operator quickstart"]
    C --> D["Check:<br/>brigade operator doctor"]
    D --> E["Commit the<br/>repo-shareable files"]
    C -.->|"if it fails"| F["Collect the report:<br/>brigade operator quickstart<br/>--json"]
```

## Install

Brigade supports Linux, macOS, and Windows with Python 3.11 or newer. Follow the [per-OS install steps](../QUICKSTART.md#1-install) if `pipx` is not already available.

```bash
pipx install brigadestack
brigade setup
brigade --version
```

Open a new terminal after `pipx ensurepath`. On Windows, run the same commands in PowerShell and use `.\my-repo` when you want Windows-style relative paths. WSL is optional, not required.

## Preview A Setup

Run the quickstart in dry-run mode first:

```bash
brigade operator quickstart --target ./my-repo --harnesses codex --dry-run
```

For an OpenClaw or Hermes workspace, use workspace depth:

```bash
brigade operator quickstart --target ~/agent-workspace --depth workspace --harnesses openclaw,hermes --owner openclaw --dry-run
```

Use a comma-separated harness list if you use more than one agent surface:

```bash
brigade operator quickstart --target ./my-repo --harnesses codex,claude,opencode,antigravity,pi,cursor,aider,goose,continue,copilot,qwen,kimi,adal,openhands,grok,amp,crush,devin --dry-run
```

On Windows PowerShell with a development install (`python -m venv .venv`, `.\.venv\Scripts\Activate.ps1`, `pip install -e ".[dev]"`), you can preview against a disposable Git repo whose path contains a space by quoting the target:

```powershell
$target = Join-Path $env:TEMP ("brigade quickstart " + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $target -ErrorAction Stop | Out-Null
try {
    git init "$target" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "git init failed" }
    $report = brigade operator quickstart --target "$target" --harnesses codex --dry-run --json
    if ($LASTEXITCODE -ne 0) { throw "quickstart preview failed" }
    $report = $report | ConvertFrom-Json -ErrorAction Stop
    [PSCustomObject]@{
      dry_run     = $report.dry_run
      status      = $report.status
      has_brigade = Test-Path (Join-Path "$target" ".brigade")
      has_codex   = Test-Path (Join-Path "$target" ".codex")
    }
} finally {
    Remove-Item -LiteralPath $target -Recurse -Force
}
```

Expected preview summary (`dry_run: true`, `status: ok`, and neither directory created):

```text
dry_run status has_brigade has_codex
------- ------ ----------- ---------
   True ok           False     False
```

In raw JSON (`--json`), `"dry_run": true` and `"status": "ok"` appear at the top level and no `.brigade` or `.codex` folder is written to disk.

If the target already has a homegrown operator setup with scripts, handoff folders, crons, or process managers, inspect it first:

```bash
brigade operator adopt plan --target ~/agent-workspace --json
brigade operator adopt capture --target ~/agent-workspace --json
brigade operator adopt import-issues --target ~/agent-workspace --json
brigade operator migration status --target ~/agent-workspace --json
brigade operator migration doctor --target ~/agent-workspace --json
brigade operator migration consolidate --target ~/agent-workspace --surface shell_crontab --review-status needs-owner
brigade operator surfaces capture --target ~/agent-workspace --json
brigade operator surfaces doctor --target ~/agent-workspace --json
brigade operator surfaces review --target ~/agent-workspace --surface shell_crontab --status external-ok --all --reason reviewed-external-ownership
brigade operator surfaces reviews --target ~/agent-workspace --json
brigade operator surfaces import-issues --target ~/agent-workspace --json
```

The adoption plan is read-only. Capture writes a redacted local snapshot under `.brigade/operator/adoption/`, and import-issues routes the migration gaps into the work inbox. The migration commands roll adoption state, surface reviews, and pending migration work into one replacement-progress view; consolidate lets that rollup supersede tiny record-level imports. The surfaces commands keep redacted scheduler and process coverage under `.brigade/operator/surfaces/`, with count totals, status totals, ordinal labels, review decisions, and fingerprints. External schedulers and process managers are never stored with raw crontab lines, job names, process names, command paths, host details, or environment values.

## Apply The Setup

```bash
brigade operator quickstart --target ./my-repo --harnesses codex
brigade operator doctor --target ./my-repo --profile local-operator
```

After a successful install, quickstart also turns on extras and installs the care schedule, the same step `brigade init` runs, so the weekly outcome ratchet runs with no further command. Pass `--no-care` to skip it, for example for a throwaway target or in CI. The `care-schedule` step reports `installed`, `unsupported` (Windows), `skipped` or `failed`. A host with no scheduler never fails quickstart: the step names the command to run later.

Or apply an agent workspace setup:

```bash
brigade operator quickstart --target ~/agent-workspace --depth workspace --harnesses openclaw,hermes --owner openclaw
brigade operator doctor --target ~/agent-workspace --profile local-operator
```

Expected shape:

```text
status: ok
ready: yes
blocking_issues: 0
```

For a machine-readable first-run report:

```bash
brigade operator quickstart --target ./my-repo --harnesses codex --json
```

In a healthy run, the JSON has `status: "ok"` and `issue_report.status: "ok"`.

Quickstart runs these local-only steps:

- installs Brigade repo or workspace templates
- writes host-local `.brigade/` operator config
- scopes handoff source coverage to the selected writer harnesses and writes a local bootstrap handoff-ingest latest-run log
- scaffolds the local MCP catalog and dogfood/work-loop config
- imports built-in portable tools and skills for workspace installs, `--full`, or explicit pack installs
- projects harness-specific files such as Codex skills or Claude command docs
- verifies selected handoff writer inboxes
- prints next commands

It does not start daemons, install hooks, publish, push, tag, or mutate remotes.

After applying, quickstart reports the work mode. Fresh workspaces start in `off`, with optional receipts through `brigade work verify run`. To enable verification enforcement, run `brigade work mode set strict --target ./my-repo`.

## What To Commit

If the target is a git repo, commit repo-shareable source files only. Keep generated and local state ignored.

If the target is an operator workspace outside a git repo, treat the same split as a portability rule: durable memory and reviewed rules may be worth backing up or syncing, while `.brigade/` and harness projections are host-local state.

Usually safe to commit after review:

- `AGENTS.md`
- `MEMORY.md` and reviewed memory cards if this repo owns memory
- `rules/`
- `tools/`
- public docs
- the managed handoff template for each selected writer harness. Claude Code requires `.claude/memory-handoffs/TEMPLATE.md`, and `verify-harness` fails readiness when a global exclude hides it. Other writers use the matching `<inbox>/TEMPLATE.md`.

Handoff inboxes stay local except each inbox's managed `TEMPLATE.md`, which Brigade deliberately un-ignores so the handoff format travels with the repository. Session handoff files in those folders stay ignored. A `?? .claude/` or `?? .codex/` in `git status` is usually just that template file.

Usually local-only:

- `.brigade/`
- `.codex/` (except `.codex/memory-handoffs/TEMPLATE.md` when Codex is selected)
- `.claude/` (except `.claude/memory-handoffs/TEMPLATE.md` when Claude Code is selected)
- `.opencode/`
- `.antigravity/`
- `.pi/`
- `.cursor/`
- `.hermes/`
- `.devin/`
- `.openclaw/`
- `.mcp/`
- generated `scripts/` projections

To run a local Hub, see [Try the Fleet Hub on Linux](fleet-hub-linux-quickstart.md).

## Try A Disposable Memory Search

You can test `brigade memory search --target` locally with a single synthetic card—no Hub, network access, or model credentials needed:

```bash
tmp_dir="$(mktemp -d)"
mkdir -p "$tmp_dir/memory/cards"
cat <<'EOF' > "$tmp_dir/memory/cards/networking.md"
---
title: Networking
tags: ['vlan']
---
Check vlan trunking notes before changing switch ports.
EOF
brigade memory search vlan --target "$tmp_dir" --json
rm -rf "$tmp_dir"
```

Expected fields in the JSON output (`match_count: 1`, `title: "Networking"`):

```json
{
  "match_count": 1,
  "matches": [
    {
      "card_id": "networking",
      "path": "memory/cards/networking.md",
      "title": "Networking"
    }
  ],
  "query": "vlan"
}
```

## If Quickstart Fails

First collect the compact report:

```bash
brigade operator quickstart --target ./my-repo --harnesses codex --json
```

Copy the `issue_report` object into a GitHub issue after reviewing it. Do not paste tokens, private hostnames, private repo names, or unredacted absolute paths.

Useful follow-up commands:

```bash
brigade operator doctor --target ./my-repo --profile local-operator --json
brigade operator verify-harness --target ./my-repo --harness codex --json
brigade tools doctor --target ./my-repo --json
brigade skills doctor --target ./my-repo --json
brigade security scan --target ./my-repo --fail-on none --json
```

### Claude handoff template hidden by a global Git exclude

If Claude verification reports `ready: no` with `handoff_template_shadowed`, a
global `core.excludesFile` rule such as `.claude/` is hiding the managed
handoff template. Brigade does not edit global Git configuration.

**Fresh install:** `brigade init` (or `brigade operator quickstart`) writes the
managed gitignore block with parent-directory un-ignore rules so
`.claude/memory-handoffs/TEMPLATE.md` can be tracked while session handoffs stay
local.

**Upgrade / idempotent rerun:** Re-run `brigade init --target <path> --harnesses claude` with the
same harness selection. Brigade replaces only the managed brigade gitignore block
on every init; it does not overwrite existing `AGENTS.md`, `CLAUDE.md`, or other
installed manifest files unless you pass `--force`. User rules outside the
brigade markers are preserved.

**Manual recovery** when a parent `.claude/` rule lives outside the managed block
(or in a global excludes file Brigade cannot edit): diagnose with the exact
recovery command from verify-harness or quickstart `next_commands`:

Linux, macOS, or Git Bash:

```bash
git check-ignore -v .claude/memory-handoffs/TEMPLATE.md
```

Windows PowerShell (native paths; WSL optional):

```powershell
git check-ignore -v .\.claude\memory-handoffs\TEMPLATE.md
```

Then add narrow repo-local un-ignore rules to the target `.gitignore` (keep them
outside the managed Brigade block so re-init does not drop them):

```gitignore
!.claude/
.claude/*
!.claude/memory-handoffs/
.claude/memory-handoffs/*
!.claude/memory-handoffs/TEMPLATE.md
```

Re-run the `git check-ignore` command above until it no longer reports the
template as ignored by a parent `.claude/` rule, then:

Linux, macOS, or Git Bash:

```bash
brigade operator verify-harness --target ./my-repo --harness claude
```

Windows PowerShell:

```powershell
brigade operator verify-harness --target .\my-repo --harness claude
```

Codex-only onboarding keeps its warning-only contract: a shadowed Codex
template stays an advisory warning and does not block readiness.

Open a quickstart issue here:

```text
https://github.com/escoffier-labs/brigadestack/issues/new/choose
```

Use the "Quickstart setup problem" form. The more exact the command and redacted output are, the faster the fix can land.
