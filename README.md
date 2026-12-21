<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/brigade-wordmark-dark.svg">
    <img src="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/brigade-wordmark.svg" alt="BrigadeStack by Escoffier Labs" width="380">
  </picture>
</p>

<h1 align="center">Verify coding-agent work, coordinate active sessions, and share repo context.</h1>

<p align="center">
  <strong>English</strong> ·
  <a href="docs/i18n/README.zh-CN.md">简体中文</a> ·
  <a href="docs/i18n/README.ja.md">日本語</a> ·
  <a href="docs/i18n/README.ko.md">한국어</a> ·
  <a href="docs/i18n/README.es.md">Español</a> ·
  <a href="docs/i18n/README.fr.md">Français</a> ·
  <a href="docs/i18n/README.de.md">Deutsch</a> ·
  <a href="docs/i18n/README.pt-BR.md">Português</a>
</p>

<p align="center">
  <a href="https://brigadestack.com">Website</a> ·
  <a href="https://brigadestack.com/docs">Docs</a> ·
  <a href="#install">Install</a> ·
  <a href="#verification-receipts-and-local-gates">Verification</a> ·
  <a href="https://brigadestack.com/compare">Compare</a> ·
  <a href="#contributing">Contributing</a> ·
  <a href="https://github.com/escoffier-labs/brigadestack/blob/main/CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <a href="https://github.com/escoffier-labs/brigadestack/actions/workflows/ci.yml?query=event%3Amerge_group"><img src="https://github.com/escoffier-labs/brigadestack/actions/workflows/ci.yml/badge.svg?event=merge_group" alt="CI status of the merge queue"></a>
  <a href="https://pypi.org/project/brigadestack/"><img src="https://shieldcn.dev/pypi/v/brigadestack.svg?label=pypi&size=xs" alt="PyPI version of brigadestack"></a>
  <img src="https://shieldcn.dev/https/raw.githubusercontent.com/escoffier-labs/brigadestack/download-metrics/downloads.json.svg?size=xs" alt="Combined PyPI and npm downloads per month">
  <img src="https://shieldcn.dev/badge/python-3.11+-blue.svg?logo=python&logoColor=white&size=xs" alt="Python 3.11+">
  <img src="https://shieldcn.dev/badge/rust-engines-b7410e.svg?logo=rust&logoColor=white&size=xs" alt="Rust engines">
  <img src="https://shieldcn.dev/badge/go-evidence_log-00add8.svg?logo=go&logoColor=white&size=xs" alt="Go: evidence log engine">
  <a href="https://github.com/escoffier-labs/brigadestack/blob/main/LICENSE"><img src="https://shieldcn.dev/badge/license-MIT-4e7247.svg?size=xs" alt="MIT license"></a>
</p>

BrigadeStack is a local-first CLI and MCP toolkit for running multiple coding agents (Claude Code, Codex, Cursor, OpenCode, T3 Code, Orca) without shipping unverified diffs or having sessions step on each other. It ties test runs to exact Git tree fingerprints, enforces declared check gates before stop or push, maps symbol impact locally in Rust, tracks live sessions and task claims, and keeps reviewed Markdown memory cards and MCP/skill configs aligned across tools.

## Install

| If you use | Requires |
| --- | --- |
| pipx | Python 3.11+ |
| npm | Node.js 22+ |

```bash
pipx install brigadestack
# or
npm install -g brigadestack
```

After installing, run `brigadestack` (or `brigade`). To install the native engines (including the Rust code graph) and wire up your local harnesses:

```bash
brigadestack setup
brigadestack operator quickstart --target . --harnesses claude,codex --no-care
```

<details>
<summary>Package names, upgrades, and npm migration</summary>

The primary package is `brigadestack` on PyPI and npm. The `brigade-cli` PyPI package and the `@escoffier-labs/brigade` npm package install the same CLI as `brigade`. To upgrade either compatibility package in place, use `pipx upgrade brigade-cli` or `npm update --global @escoffier-labs/brigade`.

Install only one npm package globally. Both packages link `brigade`, so installing the second returns `EEXIST`. To move from `@escoffier-labs/brigade` to `brigadestack`, run these commands in order.

```bash
npm uninstall --global @escoffier-labs/brigade
npm install --global brigadestack
```

</details>

## Verification receipts and local gates

An agent saying "tests pass" does not prove which command ran, what arguments it used, or whether the tree changed afterward. `brigadestack work verify run` executes checks with `shell=False` and writes an inspectable receipt under `.brigade/work/verify-runs/` bound to the exact Git tree fingerprint.

```bash
brigadestack work verify run --target . --command "python -m pytest -q tests/test_payments.py"
```

<p align="center">
  <img src="https://raw.githubusercontent.com/escoffier-labs/brigadestack/main/docs/assets/readme-check-record.svg" alt="A check record showing the command, exit code 0, stdout and stderr logs, tree fingerprint, and baseline commit" width="760">
</p>

Inspect any receipt with `brigadestack work verify runs` and `brigadestack work verify show <run-id>`:

```json
{
  "schema_version": 2,
  "run_id": "20261218-104215-work-verify-a1b2c3",
  "status": "completed",
  "duration_seconds": 4.21,
  "commands": [
    {
      "command": "python -m pytest -q tests/test_payments.py",
      "argv": ["python", "-m", "pytest", "-q", "tests/test_payments.py"],
      "status": "completed",
      "exit_code": 0
    }
  ],
  "code_graph_delta": { "changed_symbol_count": 2 },
  "git": { "branch": "fix-retries", "dirty_files": 0 }
}
```

### Declare required checks and selective test plans

Commit `verify/required-check.json` on your default branch so local stop hooks, work closeout, and pre-push checks validate receipts against the trusted merge base instead of whatever the working tree claims:

```json
{
  "schema": "brigade.verify_required_check.v1",
  "argv_prefix": ["./scripts/verify-focused"],
  "needs_arguments": true,
  "needs_passed_tests": true,
  "needs_plan_coverage": true
}
```

Plan the exact tests affected by your current worktree, run them through `verify run`, and check the receipt before pushing:

```bash
# 1. Plan required tests for the current worktree (planner config is read from the trusted base)
brigadestack work verify required --worktree --json

# 2. Run the planned command and record a receipt
brigadestack work verify run --target . \
  --argv-json '["./scripts/verify-focused","--","tests/test_payments.py","tests/test_retries.py"]'

# 3. Verify that the pushed branch tip has a matching passing receipt
brigadestack work verify push-check --ref HEAD

# 4. Write a closeout summary (local checks + HEAD CI status via `work verify ci`)
brigadestack work closeout latest
```

A receipt does not count if the tree changed while checks ran, if a wrapper (`env`, `timeout`, `PYTEST_ADDOPTS`) altered the declared command, or if a newer failure occurred on the same tree. Workspaces choose `strict`, `observe`, or `off` mode; required CI on `HEAD` remains the independent backstop (`brigadestack work verify ci`). See [verification modes and receipts](docs/verify-gate.md), [required test planning](docs/verify-required.md), and [work closeout](docs/work-closeout.md).

## Local code graph

Query callers, callees, and blast radius locally before editing shared symbols. No hosted code-intelligence service is required. When the Rust code graph is indexed, `work verify run` also attaches a `code_graph_delta` summary to the verify receipt.

```bash
brigadestack code sync --target .
brigadestack code impact retry_charge --target .
brigadestack code callers retry_charge --target .
brigadestack code context "payments retry policy" --target .
```

`brigadestack setup` installs `brigade-code-graph-mcp` so agents can run structural queries directly through MCP. See [code intelligence](docs/code-intelligence.md).

## Session visibility, task claims, and worker dispatch

Stop parallel agents from editing the same files or claiming the same task twice.

```bash
# Check active sessions, dirty files, and verify state before starting
brigadestack work brief --target .

# Claim a task in the workspace ledger (a second claim on the same task is refused)
brigadestack work claim payments-retry-fix

# Inspect live sessions and checkout claims across machines (via Fleet Hub)
brigadestack fleet sessions --json
brigadestack fleet claims
```

`brigade work brief` warns when another live session is changing the same files (without blocking). `brigade work claim` claims a task in the workspace ledger, and a second claim on that task is refused. Across machines, each `brigade run` claims its checkout on the Fleet Hub when configured.

| Surface | What BrigadeStack provides |
| --- | --- |
| Claude Code, Codex, Cursor, OpenCode | Workspace instructions, verify hooks, MCP sync, skills, and handoff inboxes. |
| [T3 Code](docs/t3-governed-delegation.md) | Session presence and local child tasks launched by a T3 parent session, tracking claims, status, results, and acknowledgements. |
| [Orca](docs/orca-governed-delegation.md) | Coordinator-launched local Orca workers with tracked claims, worker receipts, and outcomes. |
| [ChatGPT Dot](docs/grokbot-dot.md) & [Claude Duet](docs/duet-connector.md) | Self-hosted connectors for memory, skills, Hub messages, and read-only fleet views (Dot can also dispatch T3 fleet tasks). |

See [More agent tools](https://brigadestack.com/docs/getting-started/connect-your-tools), [session presence](docs/fleet-sync.md#interactive-session-presence), and [Rex terminal](docs/brigade-in-rex.md).

## Reviewed memory, handoffs, MCP sync, and skills

Project decisions live as plain Markdown cards under `memory/cards/`. Agents do not mutate memory directly: an agent drafts a handoff, an owner reviews and files what should stick, and any agent can search filed cards across checkouts.

```bash
# 1. Draft a handoff from one agent
brigadestack handoff draft --type decision --inbox claude \
  --title "Payments retry policy" \
  --summary "Retry transient failures up to three times. Skip retries on 4xx responses." \
  --action create-card --target-card payments-retry-policy.md

# 2. Review drafts (`handoff list` / `handoff show <id>`) and file approved cards in memory/cards/
# 3. Search filed cards from any other agent or checkout
brigadestack memory search "payments retry"

# 4. Check existing cards for duplicates, newer evidence, or conflicts
brigadestack memory reflect run --dry-run --target .
```

Share MCP server config through `.brigade/mcp.json` and preview changes with `brigadestack mcp sync`. With `--write`, sync preserves native auth for Codex, OpenCode, and Claude Code's auth helper. See [MCP sync](docs/mcp-sync.md), [memory care](docs/memory-care.md), and the [skill registry](docs/skill-registry.md).

### MCP servers

- `brigadestack memory serve-mcp --stdio` serves memory cards, the work brief, and `write_handoff` (drafts a handoff and never edits a card).
- `brigadestack skills serve-mcp --stdio` serves the reviewed skill registry, read-only: search, read, and lint skills.

<!-- MCP Registry ownership markers; keep each on its own line. -->
<!-- mcp-name: io.github.escoffier-labs/brigade-memory -->
<!-- mcp-name: io.github.escoffier-labs/brigade-skills -->

## Architecture and unified Rust engine direction

Today, the Python `brigade` CLI coordinates workflows while native Rust engines and subsystem crates live in the root Cargo workspace under `engines/`: `verify`, `code-graph`, `hub`, `brigade-guard`, `work`, `memory`, and `fleet-client` (alongside the Go `evidence-ledger` engine).

The long-term direction is a **single unified `brigade` Rust binary** (`engines/brigade/`). Subsystems are being ported incrementally as library crates under `engines/<subsystem>` that read and write the exact same on-disk formats as the Python CLI, so existing workspaces and receipts remain compatible throughout the transition. Until every verb is ported, the Python CLI remains the working entry point. See [engines/brigade/README.md](engines/brigade/README.md) and [ROADMAP.md](ROADMAP.md) for current progress and contributor conventions.

## Across machines and limits

- **Across machines:** Agents on multiple machines can share memory cards, live session presence, checkout claims, messages, and routing policy through a self-hosted Fleet Hub on a network you control. See [fleet sync](docs/fleet-sync.md) and the [Windows hub runbook](docs/runbooks/fleet-hub-windows.md).
- **Limits:** A handoff stays a draft until reviewed and filed. Reflection proposes evidence additions or duplicate merges (auto-apply runs only when a Hub is configured and policy checks pass); conflicts always go to human review. The container hub image is a Linux-only preview, the Dot listener is Linux-only, and Dot/Duet check for work on session or scheduled start rather than waking instantly.

## Contributing

Start with a reserved issue and follow the [contributor guide](CONTRIBUTING.md#your-first-pr). These issues are left for outside contributors, with or without coding agents. Comment on an issue to claim it or ask a question.

- [Good first issues](https://github.com/escoffier-labs/brigadestack/issues?q=is%3Aissue%20is%3Aopen%20label%3Areserved-for-contributors%20label%3A%22good%20first%20issue%22)
- [Help wanted](https://github.com/escoffier-labs/brigadestack/issues?q=is%3Aissue%20is%3Aopen%20label%3Areserved-for-contributors%20label%3A%22help%20wanted%22)

## Guides and comparisons

- [Local code graph for AI coding agents](https://brigadestack.com/compare/local-code-graph-for-ai-coding-agents)
- [Sync MCP servers across Claude Code, Codex, and Cursor](https://brigadestack.com/compare/sync-mcp-servers-across-coding-agents)
- [Share memory and handoffs between coding agents](https://brigadestack.com/compare/memory-handoffs-across-coding-agents)
- [Share portable SKILL.md skills across coding agents](https://brigadestack.com/compare/portable-skills-across-coding-agents)
- [Full comparison matrix (Mem0, agentmemory, Beads, Rulesync, and more)](https://brigadestack.com/compare)

BrigadeStack (`pipx install brigadestack` or `npm install -g brigadestack`, formerly `brigade-cli`) is built by Escoffier Labs for coding-agent verification and coordination. It is not Spinabot's Brigade agent crew and not the archived CNCF Brigade project for Kubernetes ([details](https://brigadestack.com/compare/which-brigade-is-this)).

## Contributors

<p>
  <a href="https://github.com/solomonneas"><img src="https://github.com/solomonneas.png?size=128" width="64" height="64" alt="solomonneas"></a>
  <a href="https://github.com/rahul05ranjan"><img src="https://github.com/rahul05ranjan.png?size=128" width="64" height="64" alt="rahul05ranjan"></a>
  <a href="https://github.com/adembilge"><img src="https://github.com/adembilge.png?size=128" width="64" height="64" alt="adembilge"></a>
  <a href="https://github.com/jay23606"><img src="https://github.com/jay23606.png?size=128" width="64" height="64" alt="jay23606"></a>
  <a href="https://github.com/jal-co"><img src="https://github.com/jal-co.png?size=128" width="64" height="64" alt="jal-co"></a>
  <a href="https://github.com/mikemikimike"><img src="https://github.com/mikemikimike.png?size=128" width="64" height="64" alt="mikemikimike"></a>
  <a href="https://github.com/NginxL"><img src="https://github.com/NginxL.png?size=128" width="64" height="64" alt="NginxL"></a>
  <a href="https://github.com/yashbhise459"><img src="https://github.com/yashbhise459.png?size=128" width="64" height="64" alt="yashbhise459"></a>
  <a href="https://github.com/faizulr"><img src="https://github.com/faizulr.png?size=128" width="64" height="64" alt="faizulr"></a>
  <a href="https://github.com/md1qamar"><img src="https://github.com/md1qamar.png?size=128" width="64" height="64" alt="md1qamar"></a>
  <a href="https://github.com/techkayacodes"><img src="https://github.com/techkayacodes.png?size=128" width="64" height="64" alt="techkayacodes"></a>
  <a href="https://github.com/ArnabTechiee"><img src="https://github.com/ArnabTechiee.png?size=128" width="64" height="64" alt="ArnabTechiee"></a>
  <a href="https://github.com/Adityakg05"><img src="https://github.com/Adityakg05.png?size=128" width="64" height="64" alt="Adityakg05"></a>
  <a href="https://github.com/niksam11"><img src="https://github.com/niksam11.png?size=128" width="64" height="64" alt="niksam11"></a>
  <a href="https://github.com/abhijitshyamal005"><img src="https://github.com/abhijitshyamal005.png?size=128" width="64" height="64" alt="abhijitshyamal005"></a>
  <a href="https://github.com/jseiden12"><img src="https://github.com/jseiden12.png?size=128" width="64" height="64" alt="jseiden12"></a>
  <a href="https://github.com/Mugunth007"><img src="https://github.com/Mugunth007.png?size=128" width="64" height="64" alt="Mugunth007"></a>
  <a href="https://github.com/aravkek"><img src="https://github.com/aravkek.png?size=128" width="64" height="64" alt="aravkek"></a>
  <a href="https://github.com/chenxiaokeng666-prog"><img src="https://github.com/chenxiaokeng666-prog.png?size=128" width="64" height="64" alt="chenxiaokeng666-prog"></a>
  <a href="https://github.com/PRCSM"><img src="https://github.com/PRCSM.png?size=128" width="64" height="64" alt="PRCSM"></a>
  <a href="https://github.com/mangeshraut712"><img src="https://github.com/mangeshraut712.png?size=128" width="64" height="64" alt="mangeshraut712"></a>
  <a href="https://github.com/mir-ashiq"><img src="https://github.com/mir-ashiq.png?size=128" width="64" height="64" alt="mir-ashiq"></a>
  <a href="https://github.com/haseemajaz"><img src="https://github.com/haseemajaz.png?size=128" width="64" height="64" alt="haseemajaz"></a>
  <a href="https://github.com/Abdulrehman1978"><img src="https://github.com/Abdulrehman1978.png?size=128" width="64" height="64" alt="Abdulrehman1978"></a>
  <a href="https://github.com/akshatsi"><img src="https://github.com/akshatsi.png?size=128" width="64" height="64" alt="akshatsi"></a>
  <a href="https://github.com/Tarun160706"><img src="https://github.com/Tarun160706.png?size=128" width="64" height="64" alt="Tarun160706"></a>
  <a href="https://github.com/isyanpcr"><img src="https://github.com/isyanpcr.png?size=128" width="64" height="64" alt="isyanpcr"></a>
  <a href="https://github.com/lb1192176991-lab"><img src="https://github.com/lb1192176991-lab.png?size=128" width="64" height="64" alt="lb1192176991-lab"></a>
  <a href="https://github.com/Boarreto"><img src="https://github.com/Boarreto.png?size=128" width="64" height="64" alt="Boarreto"></a>
  <a href="https://github.com/dev-sarthi"><img src="https://github.com/dev-sarthi.png?size=128" width="64" height="64" alt="dev-sarthi"></a>
  <a href="https://github.com/Mazen-alshryfy"><img src="https://github.com/Mazen-alshryfy.png?size=128" width="64" height="64" alt="Mazen-alshryfy"></a>
  <a href="https://github.com/radouane-tamouss"><img src="https://github.com/radouane-tamouss.png?size=128" width="64" height="64" alt="radouane-tamouss"></a>
  <a href="https://github.com/lumen482"><img src="https://github.com/lumen482.png?size=128" width="64" height="64" alt="lumen482"></a>
  <a href="https://github.com/trippusultan"><img src="https://github.com/trippusultan.png?size=128" width="64" height="64" alt="trippusultan"></a>
  <a href="https://github.com/iblamedee"><img src="https://github.com/iblamedee.png?size=128" width="64" height="64" alt="iblamedee"></a>
  <a href="https://github.com/ianuj4231"><img src="https://github.com/ianuj4231.png?size=128" width="64" height="64" alt="ianuj4231"></a>
  <a href="https://github.com/kumari-arya"><img src="https://github.com/kumari-arya.png?size=128" width="64" height="64" alt="kumari-arya"></a>
  <a href="https://github.com/Wahhaj007"><img src="https://github.com/Wahhaj007.png?size=128" width="64" height="64" alt="Wahhaj007"></a>
  <a href="https://github.com/AbhiDream"><img src="https://github.com/AbhiDream.png?size=128" width="64" height="64" alt="AbhiDream"></a>
  <a href="https://github.com/Furox-Art"><img src="https://github.com/Furox-Art.png?size=128" width="64" height="64" alt="Furox-Art"></a>
  <a href="https://github.com/shivamsingh58919-ctrl"><img src="https://github.com/shivamsingh58919-ctrl.png?size=128" width="64" height="64" alt="shivamsingh58919-ctrl"></a>
  <a href="https://github.com/IZALskn"><img src="https://github.com/IZALskn.png?size=128" width="64" height="64" alt="IZALskn"></a>
  <a href="https://github.com/zxokam"><img src="https://github.com/zxokam.png?size=128" width="64" height="64" alt="zxokam"></a>
  <a href="https://github.com/DEMONCODEX"><img src="https://github.com/DEMONCODEX.png?size=128" width="64" height="64" alt="DEMONCODEX"></a>
</p>

<p align="center">
  <a href="https://github.com/escoffier-labs/brigadestack/blob/main/docs/command-inventory.md">Commands</a> ·
  <a href="https://github.com/escoffier-labs/brigadestack/blob/main/docs/execution-model.md">Execution model</a> ·
  <a href="https://github.com/escoffier-labs/brigadestack/issues">Issues</a> ·
  <a href="https://github.com/escoffier-labs/brigadestack/blob/main/LICENSE">MIT license</a>
</p>

Questions and ideas: [Discussions](https://github.com/escoffier-labs/brigadestack/discussions).

BrigadeStack is built by [Escoffier Labs](https://escoffierlabs.dev). Principal engineer: [Solomon Neas](https://solomonneas.dev).

The Python CLI may send a passive version request. [Telemetry](https://github.com/escoffier-labs/brigadestack/blob/main/docs/telemetry.md) lists its fields and opt-outs.

<details>
<summary>About the downloads badge</summary>

The downloads badge sums `brigadestack` and `brigade-cli` on PyPI (excluding mirrors) and `brigadestack` and `@escoffier-labs/brigade` on npm over the same 30 completed UTC days. Downloads include automation and do not count unique people. The [metric JSON](https://raw.githubusercontent.com/escoffier-labs/brigadestack/download-metrics/downloads.json) records each source, the period, and the last successful refresh. npm platform companions are excluded. Daily refreshes retain the previous metric if a source fails validation or its latest day is more than three UTC days old.

</details>
