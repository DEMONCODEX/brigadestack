# BrigadeStack Roadmap

BrigadeStack is a personal experiment in local verification and coordination for coding-agent work. The operator has decided to gut non-core Python surfaces and move the kept core to Rust: the direction is one `brigade` binary in a unified Cargo workspace that reads and writes the existing on-disk formats. Verification receipts, local gates, work claims, reviewed memory and handoffs remain the core. This is not an external-adoption product, and removed Python surfaces are not compatibility commitments.

Reconciled **2026-12-19** against current source and linked project records. This file describes direction and acceptance boundaries. Issues and PRs own implementation detail. Historical completion records remain in the [roadmap archive](docs/roadmap-archive.md), and the parser-derived CLI surface lives in the [command inventory](docs/command-inventory.md).

## Vocabulary and compatibility

- **harness**: an AI agent program, such as Claude Code, Codex, OpenClaw or Hermes.
- **operator**: the human setting policy and authorizing work.
- **handoff / ingest**: a durable memory note, and the process that reviews and files it.
- **receipt / gate**: an audit record, and an operator-defined approval checkpoint.
- **engine**: Brigade Code Graph or Brigade Evidence, shipped under `engines/` and exposed through `brigade code` or `brigade evidence`.

The settled public name is **BrigadeStack**, with install slug **`brigadestack`**. Existing on-disk formats, `.brigade` workspaces and historical evidence remain readable and are not rewritten for the move. Kept commands keep their existing names and arguments while they port to Rust. Removed Python surfaces are gone. The GitHub repository is `escoffier-labs/brigadestack`.

Execution remains explicit: the operator sets policy and starts commands or services, agents carry out authorized work. See the [execution model](docs/execution-model.md).

## Where things stand

**v0.37.0** is the latest stable release, published 2026-12-10 ([release](https://github.com/escoffier-labs/brigadestack/releases/tag/v0.37.0)). Development after it on main (reconciled at `7a3f81b`) contains the merged Rust-cutover groundwork and the Python gut:

- **Rust workspace and CLI skeleton:** [#3644](https://github.com/escoffier-labs/brigadestack/pull/3644) unified the Rust workspace with one root `Cargo.lock` and added the `engines/brigade` crate (`brigade-cli`). The binary is a skeleton: `--help`, `--version` and `brigade version` work, and every other verb exits with code 3 until ported. The Python CLI remains the working entry point. See [engines/brigade/README.md](engines/brigade/README.md).
- **Non-core Python gutted:** [#3646](https://github.com/escoffier-labs/brigadestack/pull/3646) removed 209,647 lines (1,622 added across 561 files) and cut the command tree from 1,139 to 635 parser paths. `dot` was kept intact. `brigade run` now exposes only `run cloud` and `run approve`; task orchestration (`run "<task>"`, `run batch`, `work dispatch`, `work run`, `fleet campaign consume`) is removed.
- **Subsystem library crates:** [#3648](https://github.com/escoffier-labs/brigadestack/pull/3648) added `engines/fleet-client`, [#3652](https://github.com/escoffier-labs/brigadestack/pull/3652) added `engines/work`, and [#3653](https://github.com/escoffier-labs/brigadestack/pull/3653) added `engines/memory` as Rust library ports on the existing files and formats.
- **Hub toward Rust:** [#3642](https://github.com/escoffier-labs/brigadestack/pull/3642) moved pre-v51 schema migrations to Rust and tightened managed handoff; [#3645](https://github.com/escoffier-labs/brigadestack/pull/3645) added the offline ensure-schema CLI and wired backup staging to Rust. The Python hub server and some routes remain.
- **Verification:** [#3569](https://github.com/escoffier-labs/brigadestack/issues/3569) remains the verification plan of record. [engines/verify](engines/verify/README.md) is still shadow mode only; the Python gate still decides.
- **Research direction:** [#3643](https://github.com/escoffier-labs/brigadestack/pull/3643) records ambitious futures in the [research doc](docs/research/2026-12-17-brigadestack-ambitious-futures.md): a trust kernel, one Rust binary and daemon, a verification service, risk-priced evidence budgets and language packs. It is research only; its proposals are not adopted here.

Current kept top-level commands from #3646 are `version`, `init`, `doctor`, `status`, `work`, `handoff`, `ingest`, `memory`, `handoff-template`, `receipts`, `evidence`, `outcome`, `operator`, `care`, `runbook`, `code`, `search`, `tokens`, `security`, `guard`, `fleet`, `node`, `hub`, `run`, `setup`, `update`, `completions`, plus the `brigade-hook` entry point. The full kept list and removed surfaces are in [#3646](https://github.com/escoffier-labs/brigadestack/pull/3646).

## Now: Rust cutover in progress

These workstreams are in progress or not started yet; none is complete.

### Verify authority

- Make `engines/verify` execute, evaluate, receipt and decide the local gate.
- Make Python `work verify` a thin caller.
- Delete legacy Python verification modules, regex parsing and selectors in the same PR series.
- CI stays authoritative. No merge-on-attestation yet.

### CLI integration and switch

- Wire `engines/work`, `engines/memory` and `engines/fleet-client` into `engines/brigade`.
- Switch kept verbs to Rust and port hooks (`brigade-hook`) using the memory, work and fleet crates.
- Delete the Python implementation as each verb or hook flips.

### Hub cutover

- Finish native routes and delete the Python `fleet_hub*.py` server.
- Drop browser and admin routes. The [cutover runbook](docs/runbooks/fleet-hub-rust-engine.md) tracks rollout details.

### Cleanup

- Trim the 20 harness templates to the roughly 4 actually used.
- Remove residual Python libraries, tests, docs and CI once the kept verbs are wired.
- Decide whether to drop or port the Go evidence ledger, about 6% of the code.
- Collapse CI to a single Rust workflow with Rust workspace coverage (`#3656`, pending at reconciliation).

Keep existing on-disk formats through these steps. No event-log rewrite, no WASM or plugin ABI, no P2P, no TEE, and no tournaments or flight recorder for now.

## Next: capabilities after the core is authoritative

- **Open verification work ([#3569](https://github.com/escoffier-labs/brigadestack/issues/3569)):** the shadow planner, evaluator, runner protocol, hermetic substrate, Verifier Principal custody, local and Hub-shared CAS core and held-out, quarantine and changed-line signal cores are merged. What remains is making `engines/verify` authoritative for the local gate, deleting the legacy Python verification and selector paths, and promoting the remaining signals only after the RFC's measured gates pass. These are not done.
- **Language packs:** build the TypeScript runner and TIA language pack first, then Go and Rust packs, with Rune/Blood later as packs. No plugin ABI is assumed for this.
- **Risk-priced evidence budgets:** backtest the risk score and budget policy against merged changes and reverts before it can influence a gate.
- **Context-token budget:** measure injected bytes per session by source and set a default cap for agent-facing skills, hook output, MCP schemas and recall.
- **Language-history visualization and snapshots:** add history views and snapshots over existing language and evidence records.

## Later and non-goals

For the cutover, preserve existing on-disk formats and historical evidence, and keep kept commands compatible while they move to Rust. Removed Python surfaces are gone; no external-user compatibility guarantees are offered. New work stays local and explicit.

Decisions kept for now from the [research](docs/research/2026-12-17-brigadestack-ambitious-futures.md):

- No competing T3 manager and no second task database.
- No historical evidence re-baking and no silent service activation.
- No event-log rewrite and no CI demotion in the near term; required CI remains the suite authority.
- No WASM or plugin ABI, no P2P, no TEE, and no tournaments or flight recorder.
- No moonshot platforms.

The research proposals for a trust kernel, one resident daemon, a verification service and broader packs stay research until separately accepted and scheduled.

## How items move

Keep direction here and accountable acceptance in linked issues and PRs. `ROADMAP.md` is updated by PR alongside the issues and PRs it links. Archived history lives in [docs/roadmap-archive.md](docs/roadmap-archive.md). Keep the active queue limited to remaining work. A merged PR is source evidence; release, installation, deployment and end-to-end qualification require their own evidence.
