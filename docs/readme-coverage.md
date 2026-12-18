# README coverage map

Migration date: 2026-08-13
README structure refreshed: 2026-12-18

The root README is a short landing page. Every topic that left the earlier README has a durable home below. The current README sections and the docs that go deeper are mapped after the topic table, and claims kept off the front page are listed at the end.

## Topic mapping

| Old README topic | Durable home |
| --- | --- |
| Kitchen scene / social banner / demo SVG (historical topic labels) | Kept as assets under `docs/assets/`. The README links none of them. Current project identity and description: [overview](overview.md#project-identity) |
| Badge row (CI, PyPI, downloads, Python, Rust, Go, license) | Restored below the README's primary links |
| "The loop" five-step circuit | [overview](overview.md#verified-work-loop) |
| Agent paste-ready install prompt | [agents guide](agents-guide.md#paste-ready-install-prompt), [agent-assisted setup](agent-assisted-setup.md#paste-ready-install-prompt) |
| Shell install (`pipx`, `uv tool`, `brigade setup`, quickstart) | [QUICKSTART.md](../QUICKSTART.md), [first 10 minutes](first-10-minutes.md) |
| User-scope Claude Code work hooks | [agents guide](agents-guide.md#claude-code-user-scope-work-hooks), [agent-assisted setup](agent-assisted-setup.md#claude-code-user-scope-work-hooks) |
| Update channels (stable vs beta) | [update channels](update-channels.md) |
| Best-effort update check and `BRIGADE_NO_UPDATE_CHECK=1` | [update channels](update-channels.md) |
| Operator doctor profile, `ready: yes`, and default local footprint | [first 10 minutes](first-10-minutes.md), [new-user quickstart](new-user-quickstart.md), [agents guide](agents-guide.md) |
| Homegrown setup adoption with `brigade operator adopt plan` | [agent-assisted setup](agent-assisted-setup.md#adapting-a-homegrown-setup), [technical guide](technical-guide.md) |
| Contributor first-PR path and local checks | [CONTRIBUTING.md](../CONTRIBUTING.md#your-first-pr) |
| Verify receipt example | [work closeout](work-closeout.md#abridged-receipt-example-schema_version-2) |
| Evidence log / receipt export | [evidence packages](evidence-package.md), [receipt schemas](receipt-schemas.md), [operator center](operator-center.md) |
| Code graph queries and impact | [code intelligence](code-intelligence.md) |
| Memory MCP tools and HTTP transport | [memory MCP tools](agent-plugin.md#tools), [MCP transports](technical-guide.md#streamable-http-for-the-mcp-servers). The uvx launch example left the README and has no durable home |
| Bug-report triage | [bug reports](technical-guide.md#bug-reports) |
| npm trial with npx and first-launch network access | [npm package notes](../npm/feasibility/README.md) |
| MCP sync walkthrough and per-tool table | [mcp-sync](mcp-sync.md) |
| Shared memory workflow diagram | [memory care](memory-care.md), [memory operations](memory-operations.md), assets under `docs/assets/` |
| Outcome rank / capture / reconcile / explain | [outcome scoring](outcome-scoring.md) |
| Optional components table (Pantry, Token Glace, Skillet, Bootstrap Doctor, notifications) | Left the README. Component descriptions are in the [overview](overview.md) and the [component contract](station-contract.md) |
| Short "why not something else" bullets | Left the README. Detailed tables are in [comparison](comparison.md). The README's Compare link opens the comparison page on the website |
| "What Brigade is not" / name collisions | Name collisions: [overview](overview.md#project-identity). The "not a daemon or runtime" part: [execution model](execution-model.md), which describes most commands as one-shot and long-running modes as started by the operator |
| "Why I built this" origin story | [overview](overview.md#why-this-exists), Cookbook link retained there |
| Public vs historical names | Current project identity: [overview](overview.md#project-identity). Old engine names: [overview](overview.md#ecosystem) |
| Harness matrix | [technical guide](technical-guide.md) |
| Brigadeclaw Q&A pointer | [https://brigade.tools/brigadeclaw](https://brigade.tools/brigadeclaw) (site). Not required on README |
| Docs index and license | Left the README as a section. The Docs link in the README's primary links and the MIT license link in the footer remain. The full list of pages is in [docs/README.md](README.md) |
| Project identity (GitHub, site, PyPI, command) | The README carries these in its primary links, badge row and install section. The full table is in [overview](overview.md#project-identity) |

## Current README sections

| README section | Docs that go deeper |
| --- | --- |
| Install | [QUICKSTART.md](../QUICKSTART.md), [first 10 minutes](first-10-minutes.md), [update channels](update-channels.md) |
| Verification receipts and local gates | [verify gate](verify-gate.md), [verify required](verify-required.md), [verify ci](verify-ci.md), [work closeout](work-closeout.md), [receipt schemas](receipt-schemas.md) |
| Local code graph | [code intelligence](code-intelligence.md), [wiring guide](wiring-code-graph-evidence.md) |
| Session visibility, task claims, and worker dispatch | [fleet sync](fleet-sync.md#interactive-session-presence), [claims](fleet-sync.md#phase-4-claims), [T3 governed delegation](t3-governed-delegation.md), [Orca governed delegation](orca-governed-delegation.md), [ChatGPT Dot](grokbot-dot.md), [Claude Duet](duet-connector.md), [Rex terminal](brigade-in-rex.md) |
| Reviewed memory, handoffs, MCP sync, and skills | [handoff promotion](handoff-promotion.md), [memory care](memory-care.md), [MCP sync](mcp-sync.md), [skill registry](skill-registry.md), [memory MCP tools](agent-plugin.md#tools) |
| Architecture and unified Rust engine direction | [engines/brigade/README.md](../engines/brigade/README.md), [ROADMAP.md](../ROADMAP.md), [Rust hub runbook](runbooks/fleet-hub-rust-engine.md) |
| Across machines and limits | [fleet sync](fleet-sync.md), [execution model](execution-model.md), [Windows hub runbook](runbooks/fleet-hub-windows.md), [container hub runbook](runbooks/fleet-hub-containers.md) |
| Contributing | [CONTRIBUTING.md](../CONTRIBUTING.md#your-first-pr) |
| Contributors | [CONTRIBUTING.md](../CONTRIBUTING.md) |

Localized copies of the root README live under `docs/i18n/README.<locale>.md` (`zh-CN`, `ja`, `ko`, `es`, `fr`, `de`, `pt-BR`), with the root `README.md` as the canonical English source.

## Kept off the front page

- Full-width hero illustrations, terminal demo recordings, and decorative graphics. The README keeps its compact wordmark, badge row, and one compact check-record diagram (`docs/assets/readme-check-record.svg`)
- Full receipt dumps and verbose YAML/TOML configuration files. Short CLI commands, an abridged `schema_version: 2` receipt example, and `verify/required-check.json` stay on the front page; full schemas live in [receipt schemas](receipt-schemas.md)
- Claims that memory learns or rewrites itself without review. Handoffs stay drafts until reviewed and filed, and reflection only proposes updates unless a configured Hub passes policy checks
- Framing Brigade as a required daemon, hosted memory service, distributed task database, or full autonomous fleet runtime
- Claiming every Brigade command writes a receipt
- One-checkout performance snapshots, source line numbers, and outcome scores that become stale as the repository changes
- The volatile memory-card count from the origin story

## Version labeling

The README describes the current release. The [CHANGELOG](../CHANGELOG.md) lists what each version added, and [update channels](update-channels.md) explains stable and beta installs. This map names no release version, so it does not go stale at a release.
