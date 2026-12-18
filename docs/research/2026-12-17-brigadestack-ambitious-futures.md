# Ambitious BrigadeStack futures beyond the roadmap

Status: research, 2026-12-17. No code changes. Research performed by Devin
Ultra (Devin Cloud, ultra mode; raw model not exposed) against `main` at
`4e38ebda4`. Nothing here is adopted. Every recommendation is a proposal for
the maintainer, and several deliberately contradict decisions recorded in
[ROADMAP.md](../../ROADMAP.md) and the verification epic #3569.

How to read the evidence labels:

- **Measured**: observed in this sprint on a Linux VM with the repository's
  own `.venv`. Commands are in [section 11](#11-evidence-appendix). One
  machine, small samples, no statistical claims.
- **Cited**: a number taken from a tracked doc or issue, with the source
  named. Not re-measured.
- **Inference**: a conclusion drawn from measured or cited facts.
- **Estimate**: a judgement with no measurement behind it. Treat as a
  hypothesis to test.

## 0. Executive synthesis

**Thesis.** Brigade's defensible product is trust in agent-written change:
who was allowed to do what, what actually ran, and who checked it. Everything
else it owns today (execution, dashboards, transcript parsing, catalogs,
installers, a 63-command CLI) is either owned better by native harnesses or is
supporting surface that costs more to maintain than it returns. The clean-sheet
Brigade is a small Rust kernel with one append-only log, a verification
service that speaks an open attestation format, and a scheduler that spends
verification and agent budget by risk. The roadmap is moving in this direction
one shadow slice at a time. The recommendation is to stop adding shadow twins
and start deleting.

| # | Recommendation | Payoff | Effort | Risk | Overturns |
|---|---|---|---|---|---|
| 1 | **One kernel.** Merge `engines/hub`, `engines/verify`, `engines/code-graph` and `engines/brigade-guard` into one Rust daemon plus one static `brigade` binary. Python becomes a compatibility shim. | Removes the Python/Rust dual-server path, cross-process WAL arbitration, and most of 245 subprocess call sites. Estimate: gate overhead excluding tests under 150 ms. | 4 to 6 months | High | Yes: "engines are shipped inside a Python CLI" (ROADMAP vocabulary) |
| 2 | **One log.** Replace about 58 `.brigade/` state families, 14 named SQLite files and the JSON work ledger with one hash-chained event log and derived SQLite projections. | One backup, one replication unit, one audit story, replay for free. | 3 to 5 months | High | Yes: the #846 R3 decision to keep the machine-local JSON ledger |
| 3 | **Verification as a service with an open receipt.** `verify(subject, policy) -> signed in-toto attestation`. Local gate, pre-push, CI and third-party harnesses are all clients. | One verdict path instead of four. Receipts become portable outside Brigade. | 2 to 4 months on top of the current engine | Medium | Partly: the bespoke receipt family in `verification-receipt-format.md` |
| 4 | **Demote CI to a verifier client, then stop re-running attested work.** Merge queue admits on attestations from a Verifier Principal, with a sampled audit lane. | Cited median merge-group cost is 127 runner-minutes and 14 wall-minutes. Target: under 40 and under 5. | 3 to 6 months | High | Yes: "required `ci-gate` on the head commit is the suite evidence" (AGENTS.md) |
| 5 | **Risk-priced evidence budgets.** Each change gets a verification budget from its blast radius, author track record and novelty. The engine buys the most discriminating evidence first. | Stops uniform verification. Cheap changes clear in seconds, risky ones get mutation, held-out and independent rerun. | 2 to 3 months | Medium | No, extends RFC section 3.6 |
| 6 | **Stop parsing transcripts.** Freeze the Go evidence-ledger session parsers and invert the dependency: harnesses push OpenTelemetry GenAI spans or ACP events to one ingest endpoint. | Ends a permanent chase of 8+ vendor formats. Removes Go from the toolchain if the ledger folds into the kernel (45k LOC). | 1 month to freeze, 3 to fold | Medium | Yes: #3266 |
| 7 | **Cut the product to twelve verbs.** Extract or delete Center, care, notifications, workflow mining, research, runbooks, repos, release, tools catalog, pantry and tokens. | Estimate: 150k to 200k Python LOC and a proportional share of 648k test LOC leave the core. | 2 months, mostly deletion | Medium (users) | Yes: ROADMAP "no blanket deletion" non-goal |
| 8 | **Scheduler that decides.** A DAG-aware, merge-queue-aware scheduler that places work by capability, trust, cost and predicted conflict, with a bounded exploration share. | Fewer conflicting branches, higher verified-change throughput per dollar. | 3 to 5 months | Medium | Yes: "a routing suggestion is never an admission control" (`outcome-scored-routing.md` section 6) |
| 9 | **Adapters as data plus WASM.** A language or harness is a manifest, tree-sitter queries, a runner-protocol shim and optionally a sandboxed WASM component. No core change. | New language in days. Third parties can extend without forking. | 2 to 3 months | Medium | Yes: "a new harness needs an approved issue" becomes a signing policy, not a code gate |
| 10 | **Two contrarian bets.** (a) Verification tournaments: run N cheap candidates and let the verifier pick. (b) Deterministic flight recorder: record agent and test execution so any receipt can be replayed bit for bit. | (a) trades tokens for wall time and quality. (b) turns "trust the receipt" into "re-derive the receipt". | (a) 6 weeks to test, (b) 6 to 12 months | High | (a) Yes: single-author lanes. (b) No |

Ranking logic: 3, 5 and 6 are cheap and reversible, start now. 1 and 2 are the
structural bets that make everything else cheaper and should be gated on two
experiments ([section 9](#9-twelve-month-transformation-roadmap)). 4 only
becomes safe after 3 and the escape-audit data exist. 7 can run in parallel
with all of them and has the best ratio of payoff to engineering.

## 1. What is already planned

This section is a map, not a review. The point is to make the delta visible.

### 1.1 Direction of record

- **Product boundary** ([ROADMAP.md](../../ROADMAP.md)): native harnesses own
  child execution, threads, worktrees and completion delivery where
  qualified. Brigade owns admission, claims, budgets, verification,
  provenance and policy. The roadmap explicitly does not authorize "a
  competing T3 manager, a second task database, silent service activation,
  blanket deletion, historical evidence re-baking, or org-wide product
  renaming".
- **Delegation** ([docs/execution-model.md](../execution-model.md)): five
  mechanisms hand work to another actor (T3-native child tasks, remote fleet
  requests, ledger tasks, run-lineage children, task batches). "Only the
  ledger, run-lineage, and batch rows are Brigade-owned today."
- **Hub** ([docs/phase-v2-hub-architecture.md](../phase-v2-hub-architecture.md),
  4,485 lines; epics #1121, #2592, #2046, closed design epic #2058):
  registration, heartbeat, claims, messages, memory, Worklore routes, with a
  native Rust hub (`engines/hub`, 113,742 Rust lines measured) taking over
  routes from the Python server. #3265 describes the current split: Rust
  serves health, metrics, registration, heartbeat, claims, messages and
  memory, and proxies `/policy`, placement, `/work/*` and browser routes to
  Python, with both servers sharing one WAL file.
- **Completion plan**
  ([docs/roadmap-completion-plan.md](../roadmap-completion-plan.md), 1,013
  lines): qualification of owned integration and Hub slices, workflow
  guidance adoption, release acceptance.
- **Memory**: BM25 card search since #2201 (cited: top-5 hit rate about 0.4
  to about 0.7 on a private gold set). Hybrid retrieval must beat BM25 on
  `memory_retrieval_eval` before it ships. #3264 proposes identifier-aware
  BM25F, thresholded RRF and Rust fast paths.
- **Work store** (#846, R1 to R3 characterization docs): decision of record
  is to keep the machine-local JSON ledger. SQLite remains a characterization
  adapter only. Dolt is neither selected nor banned.

### 1.2 Verification

- **Epics**: #2835 "make verification prove what ran, and stop duplicating CI
  locally" and #3569 "next-generation verification engine".
- **RFC**
  ([docs/proposals/verify-engine-architecture.md](../proposals/verify-engine-architecture.md)):
  seven changes. Rust engine and daemon, hermetic snapshot execution with a
  Verifier Principal, per-nodeid JSONL runner protocol, dynamic test impact
  analysis (TIA), per-nodeid content-addressed store (CAS), signal upgrades
  (diff coverage, mutation, quarantine, held-out), and a parallel DAG with CI
  restructuring. Its deletion map retires `verify_required.py`, the stdout
  regex parser, argv-prefix matching, the directory-of-receipts store,
  whole-tree reuse, `scripts/ci_test_selection.py`,
  `scripts/windows_affected_tests.py`, the serial focused checklist and the
  manual flake allowlist across Phases 1 to 3.
- **Delivery status** (`engines/verify/README.md`): "shadow mode only". The
  crate computes plans, ingests runner events, evaluates evidence, builds
  hermetic snapshots and a scrubbed environment, samples canaries, and has a
  local per-nodeid CAS, all without executing checks or serving a cache hit
  to a gate. The most recent merge on `main` (#3641) adds the Phase 3
  Hub-shared CAS and escape-audit core.
- **Companion proposals**:
  [held-out-checks.md](../proposals/held-out-checks.md),
  [independent-rerun.md](../proposals/independent-rerun.md),
  [verification-receipt-format.md](../proposals/verification-receipt-format.md),
  [outcome-scored-routing.md](../proposals/outcome-scored-routing.md) (four
  options from "record more" to "report plus suggestion", explicitly never an
  admission control), and the implemented
  [generated-patch-quarantine.md](../design/generated-patch-quarantine.md)
  (#507), which already refuses model confidence, lexical similarity and
  repeated sampling as promoting evidence.
- **Governance packaging**
  ([2026-09-02-ai-governance-standards-for-brigade.md](2026-09-02-ai-governance-standards-for-brigade.md)):
  already recommends public-key signatures, in-toto/DSSE envelopes, a
  distinct-signer approval record and a control crosswalk as additive slices.

### 1.3 Performance issues already filed

| Issue | Planned fix |
|---|---|
| #3262 hooks | Lazy per-event dispatch, drop the second interpreter on recall, lazy regex compile, overlap local and hub search. Cited baseline 207.5 ms import per hook event. Measured today: `brigade.claude_hooks.entry` imports in 13.6 ms and a `SessionStart` memory hook completes in 0.12 s, so at least the entry path has improved (inference: the lazy dispatch has landed in part). |
| #3263 verify and code graph | Skip graph delta on unchanged trees, parallel parse, incremental edge rebuild, multi-receipt reuse. |
| #3264 memory | BM25F, thresholded hybrid, ASCII fast path, SIMD-friendly dense scoring. |
| #3265 orchestration | Parallel and lazy batch worktrees, native Rust `/policy` and `/work` routes, hierarchical fair admission, dry-run overlays. |
| #3266 evidence | Add an Antigravity parser and refresh Codex, Claude, Hermes and Pi transcript fixtures. |

### 1.4 What the plan does not contain

Inference from the above. None of the tracked plans proposes: removing Python
as the primary runtime, a single store, deleting a product surface, a
scheduler that binds, a public verification protocol, admission to `main`
without re-running the suite in CI, a plugin ABI, or replay. Those are the
subject of the rest of this report.

## 2. Overhead diagnosis

### 2.1 Anatomy

| Hotspot | Number | Label | Cause | Section |
|---|---|---|---|---|
| Python source | 1,088 files, 493,514 lines under `src/` | Measured | Every feature is a CLI group with its own store, schema and doctor | 5 |
| Python tests | 1,091 files, 648,413 lines, 67,639 collected tests, 73.9 s to collect | Measured | 1.31 test lines per source line. Collection alone exceeds the RFC's whole focused-gate floor by 14x | 4, H1-4 |
| Rust engines | 273 files, 162,771 lines (hub 113,742, code-graph 27,805, verify 20,934, guard 356) | Measured | Hub is a reimplementation of a live Python server, so both exist | 4, H2-1 |
| Go engine | 135 files, 45,437 lines (evidence ledger), 452 Go tests | Measured | Third toolchain for one engine whose main job is parsing vendor transcripts | 4, H1-6 |
| Docs | 184 Markdown files, 61,884 lines under `docs/`. One architecture doc is 4,485 lines | Measured | Docs carry design history and acceptance records as well as reference | 5 |
| Schema families | 280 distinct `brigade.*.vN` schema ids in `src/brigade` | Measured | Each record family versions independently with its own compatibility rule | H2-2 |
| State families | about 58 distinct first-level directories under `.brigade/` referenced in source, 14 distinct `*.db`/`*.sqlite` names, `sqlite3.connect` in 13 modules | Measured (grep) | No shared store. Each feature owns files | H2-2 |
| Subprocess call sites | 245 `subprocess.run/Popen/check_*` sites in `src/brigade` | Measured | Git, engines and harness CLIs are all reached by spawn | H2-1 |
| Verify gate overhead | 31+ Git subprocesses, 3 to 4 whole-tree hashes, two 84.75 MB SQLite backups, 1.1 to 1.5 s AST plan, 5.1 to 5.3 s serial floor (mypy 4.17 s) per run | Cited (RFC section 1) | Stateless process recomputes everything | planned |
| `verify required --worktree` | 1.36 to 1.57 s, 114 MB RSS | Measured | Fresh AST walk in a fresh interpreter | planned, H1-3 |
| `import brigade.work_cmd.verification` | 194 ms cumulative | Measured | Eager import graph | planned |
| Hook event | 0.12 s, 28.6 MB RSS for one `SessionStart` memory hook | Measured | Interpreter start plus imports per event. At 50 tool calls a session this is about 6 s of serial latency (estimate) | H2-1 |
| CLI start | `brigade --version` 0.02 to 0.04 s, 11.5 MB. `import brigade.cli` 13.1 ms | Measured | Already lazy. Not a problem | none |
| Receipt reuse | 1.7% local hit rate | Cited (RFC) | Whole-tree key | planned |
| CI per merge | Nov window: median 14.1 wall-minutes and 127.2 runner-minutes over 46 successful merge-group runs. One December merge-group run sampled in this sprint: 59 jobs, 160.2 runner-minutes. Four runs on 2026-12-17: 13.2 to 16.2 wall-minutes | Cited (`docs/adaptive-ci/after-ci-2026-11-13.md`) and measured (API) | Three toolchains, two Python versions, Windows, containers. Runner cost rose about 26% since November while wall time held (inference from one sample, weak) | H2-3, H3-3 |
| CI critical path | `hub-rust` median 812 s in the November window | Cited | Hub compile and test. Phase 0B split it | planned |
| CI definition | 19 workflow files. `ci.yml` is 1,729 lines | Measured | Selection logic lives in YAML plus scripts | H3-3 |
| CLI surface | 46 default top-level commands plus 17 behind `brigade extras on` | Measured (`brigade --help`) | Feature accretion. The extras switch already admits the problem | H1-5, 5 |
| Agent-facing text | 70,247 bytes of `SKILL.md` across templates and the plugin. Largest three: 10,020, 9,427 and 8,805 bytes | Measured | About 17.5k tokens if all loaded at 4 bytes per token (estimate). No budget is enforced | H1-2 |
| Harness templates | 20 directories under `src/brigade/templates/harnesses` | Measured | One projection per harness, each tested | H2-6 |
| Rust dependencies | `Cargo.lock` packages: hub 174, code-graph 163, verify 99, guard 24 | Measured | Separate workspaces, separate lockfiles, separate builds | H2-1 |
| Churn | 3,578 commits total, 780 in the last 30 days. 57 open issues, 6 open PRs | Measured | 26 commits a day. Any per-merge cost is multiplied by this | all |

### 2.2 What the anatomy says

1. **Startup is not the problem. Per-operation recomputation is.** The CLI
   shell is fast. The cost sits in operations that rebuild state from disk in
   a new process: the verify plan, the graph delta, the receipt scans, each
   hook. The RFC's daemon fixes this for verification only. Hooks, claims,
   memory recall and placement each still pay it separately. One resident
   process fixes all of them at once.
2. **The codebase is paying for two of several things.** A Python hub and a
   Rust hub. A Python verification pipeline (cited 24.6k lines) and a Rust
   verification engine (20,934 lines) in shadow. A JSON ledger and a SQLite
   characterization adapter. File-level selectors and nodeid TIA. Each pair
   has a planned retirement, but the retirement is always the last phase.
   Inference: shadow-first delivery has been safe and has roughly doubled the
   surface under test in each area it touched.
3. **Tests outweigh code and nobody prices them.** 648k test lines and 74 s of
   collection are the largest fixed cost in the tree. TIA reduces what runs.
   It does not reduce what must be maintained, collected, sharded and kept
   green on Windows.
4. **CI cost scales with merges, and merges scale with agents.** At 26 commits
   a day and 127 to 160 runner-minutes per merge-group run, the queue alone
   is roughly 55 to 70 runner-hours a day before PR runs (estimate from the
   two figures above). An agent-native repository will merge more, not less.
   Per-merge suite re-execution is the wrong asymptote.
5. **Breadth is the main maintenance multiplier.** `center_cmd` (12,841
   lines), `repos_cmd` (8,328), `skills_cmd` (8,285), `tools_cmd` (7,104),
   `phases_cmd` (6,181), `daily_cmd` (5,117), `research` plus
   `research_cmd.py` (about 8,900), `release_cmd` (3,792) total about 60k lines of
   Python before their tests, and none of them is on the admission, claim or
   verification path (measured sizes, inference on path membership from
   `docs/overview.md`).

## 3. Clean-sheet BrigadeStack

### 3.1 What it is

A trust kernel for agent-written change. One sentence for a user: "Brigade
decides which agent may touch what, proves what was checked, and tells the
merge queue whether to believe it."

It is not an agent runner, a dashboard, a session archive, a skills
marketplace or an installer framework.

### 3.2 Components

```mermaid
flowchart LR
    subgraph Harnesses
      H1[T3 / Claude Code / Codex / Devin / Cursor / Orca]
    end
    subgraph Kernel[brigaded: one Rust process]
      A[Admission and leases]
      S[Scheduler]
      V[Verifier]
      G[Code graph and TIA]
      M[Memory]
      L[(Event log + projections)]
      P[Plugin host: WASM + runner protocol]
    end
    H1 -- MCP / ACP / A2A / hooks --> A
    H1 -- OTel GenAI spans --> L
    A --> L
    S --> L
    V --> L
    G --> V
    P --> G
    P --> V
    V -- in-toto attestation --> Q[Merge queue / CI / auditors]
    O[Operator: CLI, chat, phone] -- signed approvals --> A
    L -- replicate --> R[Peer kernels over Tailscale]
```

| Component | Owns | Does not own |
|---|---|---|
| Admission and leases | Identity, capability tokens, path and resource leases with fencing, budgets, operator approvals | Launching agents, worktrees, threads |
| Scheduler | Task DAG, placement decisions, conflict prediction, merge-queue ordering hints, speculative lanes | Executing tasks |
| Verifier | Hermetic observed execution, TIA selection, CAS, evidence budgets, signing | Test frameworks, CI YAML |
| Code graph | Symbols, edges, impact, observed test closures | Editor features |
| Memory | Handoffs, cards, recall, verification of memory | Chat history archives |
| Event log | Every admitted fact, hash-chained, replicated | Feature-specific files |
| Plugin host | Language adapters, harness adapters, policy packs | Anything with ambient authority |

### 3.3 Data model

Five record kinds, one log:

- **Principal**: human, agent seat, verifier, node. Keys held outside
  worktrees.
- **Intent**: a unit of requested work with scope (paths, symbols),
  dependencies, risk class and budget.
- **Lease**: a time-bounded, fenced capability on a scope, granted to a
  principal for an intent.
- **Evidence**: an observation with custody class (self-reported, observed,
  independent, held-out), subject digest and cost.
- **Decision**: admit, deny, approve, merge-eligible, each citing the
  evidence and policy digest it relied on.

Everything that exists today (receipts, journals, claims, handoffs, outcome
rows, run lineage, scorecards) is one of these five or a projection over
them. The 280 schema ids collapse to a versioned envelope plus a small number
of payload schemas.

### 3.4 Protocol boundaries

- **Inbound from harnesses**: MCP for tool calls into Brigade (already the
  pattern), ACP where an editor or client drives an agent session, A2A where
  a remote agent is addressed as a peer, OpenTelemetry GenAI spans for
  telemetry. Brigade defines none of these and parses no private transcript
  format.
- **Outbound to the world**: in-toto statements in DSSE envelopes, using the
  existing test-result predicate where it fits and one Brigade predicate for
  admission decisions.
- **Internal**: one runner protocol (the RFC's per-nodeid JSONL, kept) and
  one plugin interface (WASM component model, with subprocess as the
  fallback).

### 3.5 Storage

One append-only, hash-chained segment log per node. SQLite files are derived
projections that can be deleted and rebuilt. A content-addressed blob store
holds large payloads (logs, coverage, snapshots). Backup is "copy the log and
the blobs". Replication is "ship log segments". This is the opposite of the
#846 conclusion, and [H2-2](#h2-2-one-event-log-theme-overhead-orchestration)
explains why the question should be reopened and what would close it again.

### 3.6 Languages and deployment

- Rust for the kernel and CLI. One Cargo workspace, one lockfile, one binary
  with subcommands (`brigade`, `brigade daemon`, `brigade hook`).
- Python remains as a thin package that ships the binary in a platform wheel
  and re-exports the entry points, the way other Rust-backed Python tools
  ship. npm does the same.
- No Go. The evidence ledger either folds into the kernel as an ingest
  module or is extracted as a separate optional project.
- TypeScript only for a small read-only web view generated from projections,
  if one is kept at all.
- Topology: every node runs the same binary. A node is standalone by
  default. A fleet is nodes replicating logs, with exactly one lease
  authority per repository. The Hub stops being a distinct server product
  and becomes a role.

### 3.7 Operator experience

Twelve verbs: `init`, `status`, `doctor`, `work`, `verify`, `handoff`,
`memory`, `fleet`, `approve`, `policy`, `plugin`, `export`. Approvals arrive
where the operator is (terminal, chat, phone) as signed capability grants. No
dashboard to host.

### 3.8 Keep, abandon, rewrite

| Keep (strengths) | Abandon (assumptions) |
|---|---|
| Operator policy as the root of authority | Python as the primary runtime |
| Receipts that bind subject, command and outcome | One file family per feature |
| Claims with leases and fencing | Parsing harness transcripts |
| Durable handoffs and reviewed memory | Brigade-hosted dashboard |
| Verifier Principal and custody classes | CI re-execution as the only trusted suite evidence |
| Fail-closed defaults and non-promoting signals | Shadow twins without a deletion date |
| Explicit native-harness boundary | A CLI group per idea |
| Stdlib-only install promise (as "one binary, no runtime deps") | Advisory-only routing |

| Big rewrite (incrementalism is wrong here) | Surgical rewrite | Leave alone |
|---|---|---|
| Storage: many stores cannot be migrated to one log file by file without a long dual-write period. Pick a cutover per record kind | Hooks: move the entry point to the binary, keep the hook contract | Code graph extraction |
| Python hub: finish the Rust cutover and delete, do not keep proxying | `work verify`: thin client to the engine | Memory verifier principal design |
| CI selection: replace YAML and scripts with engine plans in one step per job family | Fleet client | Guard rule packs |

## 4. Opportunity portfolio

Format for every idea: problem and evidence, why the plan does not cover it,
proposal, first experiment, target, effort and risk, kill criteria.

### Horizon 1: 0 to 2 months

#### H1-1 Overhead ledger and budgets (theme: overhead)

- **Problem and evidence.** The numbers in section 2 exist only in issues and
  one-off docs. #3262 cited 207.5 ms per hook import. Today the entry import
  is 13.6 ms, and no tracked artifact says when or why. CI timing has a
  report script, local overhead has none.
- **Why the plan does not solve it.** The RFC defines rollout gates for
  verification only. Nothing tracks hook latency, context tokens, install
  size or orchestration latency over time.
- **Proposal.** Add one benchmark harness that emits the KPI set in
  [section 9.4](#94-kpi-set) as JSON on every merge to `main`, stored as an
  artifact and charted. Add budgets that fail a PR when a KPI regresses by
  more than a set percentage. Delete nothing.
- **First experiment.** Run the appendix commands 30 times each on the CI
  runner class and publish variance. If variance exceeds 20% the budgets are
  noise.
- **Target.** Ten KPIs with a trailing 30-day chart and a regression budget.
- **Effort and risk.** 1 to 2 weeks. Low. Risk is flaky budgets.
- **Kill criteria.** Coefficient of variation above 20% on hosted runners
  after pinning, with no cheap fix.

#### H1-2 Context-token budget for agent-facing text (theme: overhead, product)

- **Problem and evidence.** 70,247 bytes of `SKILL.md`, a 2,917-line hook
  runtime that injects recall and reminders, and MCP tool descriptions all
  consume the agent's context. Tokens are the dominant marginal cost of an
  agent session and nothing in the repository measures what Brigade adds.
- **Why the plan does not solve it.** #3262 targets hook latency, not
  payload size. Workflow guidance adoption in the completion plan adds text.
- **Proposal.** Measure injected bytes per session by source (skills loaded,
  hook output, MCP schema, recall). Set a default budget, for example 2% of a
  200k window. Rewrite the three largest skills as a short decision table
  plus on-demand `brigade help <topic>` retrieval. Make recall return ranked
  snippets under a byte cap.
- **First experiment.** Replay 20 recorded sessions with and without Brigade
  projection and report tokens added and task outcome.
- **Target.** Under 4k tokens of standing Brigade context per session
  (estimate of current: 6k to 18k depending on harness), with no drop in
  verify-pass rate.
- **Effort and risk.** 2 to 3 weeks. Low.
- **Kill criteria.** Shortened skills lower first-attempt verify-pass rate
  by more than 3 points on the replay set.

#### H1-3 Deletion-coupled delivery (theme: verification, gutting)

- **Problem and evidence.** `engines/verify` is 20,934 lines in shadow while
  the cited 24.6k lines of Python verification still decide every gate. The
  Rust hub proxies cold routes to a Python server that still exists. The
  SQLite work-store adapter exists for characterization only.
- **Why the plan does not solve it.** The RFC has a deletion map, but each
  deletion is tied to a phase gate that can slip without consequence.
- **Proposal.** A rule: a shadow implementation may live for at most 60 days
  or two releases. On expiry it either becomes authoritative, with the legacy
  path deleted in the same PR series, or it is removed. Apply immediately to
  the JSONL parser versus the stdout regex parser, the indexed receipt store
  versus the directory store, and the Rust `/policy` and `/work` routes.
- **First experiment.** Cut over receipt storage and outcome parsing for one
  repository (this one) behind the existing opt-in and delete the regex
  parser on a branch. Count net lines and test time removed.
- **Target.** Net negative Python line count in `work_cmd/` within 60 days.
  At least 8k lines removed (estimate).
- **Effort and risk.** 4 to 6 weeks. Medium: cutover bugs on the gate path.
- **Kill criteria.** Shadow disagreement rate above 0.5% of receipts after
  two weeks, with causes that are not fixable in the engine.

#### H1-4 Test-suite diet driven by evidence (theme: overhead, verification)

- **Problem and evidence.** 67,639 tests, 648,413 lines, 73.9 s collection
  (measured). Phase 0C already records per-nodeid durations and flake
  retries.
- **Why the plan does not solve it.** TIA selects a subset to run. It never
  asks whether a test should exist. Maintenance, collection and the full
  suite on merge all still scale with the total.
- **Proposal.** Use three signals to rank tests for removal or merging:
  observed closure overlap (two tests with the same closure and the same
  history are one test), mutation uniqueness on a sample (a test that kills
  no mutant another test misses is redundant), and never-failed age. Delete
  or parametrize the bottom. Add a collection cache keyed by test file
  digest so unchanged files are not re-imported to collect.
- **First experiment.** On `tests/` for one subsystem (`work_cmd`), compute
  closure-duplicate clusters from existing nodeid events and mutation
  uniqueness on 200 sampled mutants.
- **Target.** 25% fewer tests and under 20 s collection with no loss in
  sampled mutation score.
- **Effort and risk.** 3 to 5 weeks. Medium: deleting a test that was the
  only guard for an untested mutation class.
- **Kill criteria.** Fewer than 10% of tests fall into duplicate clusters,
  or sampled mutation score drops by more than 1 point after removal.

#### H1-5 Twelve-verb CLI (theme: features/gutting, product)

- **Problem and evidence.** 46 default plus 17 extras top-level commands.
  `docs/command-inventory.md` is 1,064 lines. `src/brigade/cli/` alone is
  22,621 lines of argument wiring.
- **Why the plan does not solve it.** `brigade extras` hides commands, it
  does not remove their code, tests or docs.
- **Proposal.** Publish the target verb set in section 3.7. Move `tokens`,
  `search`, `profiles`, `components`, `projection`, `reconfigure`, `model`,
  `route`, `governance`, `bug`, `scrub`, `handoff-template`, `roster`,
  `node`, `hub` under existing verbs or into extras. Announce a two-release
  deprecation with a shim that prints the new spelling.
- **First experiment.** Ask the three known operator installs for shell
  history counts per top-level command over 30 days (operator-provided,
  nothing collected automatically).
- **Target.** 12 default verbs. Help output under 25 lines.
- **Effort and risk.** 2 weeks for the map and shims. Low technical, medium
  user friction.
- **Kill criteria.** Usage data shows more than 20 commands with weekly use.

#### H1-6 Freeze transcript parsing and publish an ingest contract (theme: features/gutting, orchestration)

- **Problem and evidence.** The evidence ledger (45,437 Go lines) parses
  local histories for Codex, Claude, Pi, OpenClaw, OpenCode, Hermes, Cursor
  and Grok (#3266). #3266 exists because upstream formats changed again and
  a ninth harness appeared.
- **Why the plan does not solve it.** The plan is to add the parser.
- **Proposal.** Do not merge new private-format parsers. Publish one ingest
  contract: OpenTelemetry GenAI agent spans plus a small Brigade attribute
  set (principal, intent id, lease id). Provide a hook-based emitter for the
  harnesses Brigade already projects into. Keep existing parsers frozen as
  best-effort importers for history.
- **First experiment.** Emit spans from the Claude Code hook package for one
  week and compare session coverage against the transcript parser on the
  same sessions.
- **Target.** At least 95% of tool-call events captured by push, zero parser
  changes for two harness releases.
- **Effort and risk.** 3 to 4 weeks. Medium: some harnesses expose no hook
  or exporter, so coverage for those drops to the frozen parser.
- **Kill criteria.** Fewer than three of the supported harnesses can emit
  events without a transcript read.

#### H1-7 Receipts as in-toto attestations, not a new family (theme: verification)

- **Problem and evidence.** `verification-receipt-format.md` designs a
  Brigade receipt. The governance research already recommends DSSE and
  in-toto. An in-toto test-result predicate exists upstream.
- **Why the plan does not solve it.** Export is planned as an additive
  slice beside the native receipt. That keeps two formats.
- **Proposal.** Make the DSSE-wrapped in-toto statement the stored receipt.
  Brigade-specific fields (custody class, plan digest, policy generation)
  live in one predicate. Verification of a receipt is then standard tooling
  plus one policy check.
- **First experiment.** Round-trip 1,000 existing receipts into statements
  and back. Report which fields have no home.
- **Target.** One receipt format on disk. Verifiable with an off-the-shelf
  in-toto verifier.
- **Effort and risk.** 3 weeks. Low. Dependency: Verifier Principal key
  custody (planned).
- **Kill criteria.** More than five required fields cannot be expressed
  without abusing the predicate.

#### H1-8 Conflict prediction before dispatch (theme: orchestration)

- **Problem and evidence.** Claims serialize declared paths. Agents rarely
  know their full write set in advance, and semantic conflicts (two changes
  to a function and its caller) do not share a path. Merge-queue references
  appear in only three non-test Python modules (measured by grep), none in
  the scheduler path.
- **Why the plan does not solve it.** #3265 improves admission fairness and
  worktree creation. It does not predict overlap.
- **Proposal.** At admission, expand the declared scope through the code
  graph (callers, callees, observed test closure) into a predicted touch
  set. Compare with live leases and with PRs in the merge queue. Return one
  of: admit, admit with rebase-after hint, delay behind intent X.
- **First experiment.** Backtest on the last 500 merged PRs: for PRs that
  were open concurrently, did the predicted touch sets intersect when a
  conflict or a merge-queue ejection actually happened?
- **Target.** Recall above 70% on real conflicts at a false-delay rate under
  10%.
- **Effort and risk.** 3 to 4 weeks for the backtest. Low.
- **Kill criteria.** Precision under 30% at 70% recall. Then path leases are
  good enough.

### Horizon 2: 2 to 6 months

#### H2-1 One kernel, one binary (theme: overhead, languages)

- **Problem and evidence.** Four Rust crates with separate lockfiles (174,
  163, 99 and 24 packages), one Go module, and a Python CLI that reaches them
  through 245 spawn sites. `engines/hub` already depends on
  `brigade-verify-engine` and optionally `brigade-guard` (`Cargo.toml`), so
  the merge has started by accident. The dual-server Hub shares a WAL file
  across processes with an arbiter (#3265).
- **Why the plan does not solve it.** The RFC adds a verification daemon.
  The Hub plan moves routes. Neither proposes one process, and neither moves
  the CLI or hooks out of Python.
- **Proposal.** One Cargo workspace. One `brigaded` that hosts hub role,
  verifier, graph, guard and memory in-process with a single writer. One
  `brigade` client binary that talks to it over a Unix socket and falls back
  to in-process mode when no daemon runs. `brigade hook` is a subcommand of
  the same binary. The Python package keeps `brigade` and `brigade-hook`
  entry points that exec the binary.
- **First experiment.** Port only `brigade-hook` for the three hottest
  events to the binary with a daemon round trip. Measure p50 and p95 against
  the Python path.
- **Target.** Hook p95 under 15 ms (from 120 ms measured). Verify overhead
  excluding tests under 150 ms. One lockfile.
- **Effort and risk.** 4 to 6 months for full cutover. High: Windows
  service lifecycle, upgrade while running, and the size of the Python
  surface that must be ported or dropped (which is why H1-5 and section 5
  come first).
- **Kill criteria.** The hook experiment shows less than a 3x p95
  improvement, or daemon lifecycle on Windows cannot be made reliable in the
  cold-start gate.

#### H2-2 One event log (theme: overhead, orchestration)

- **Problem and evidence.** About 58 state families, 14 database names, 280
  schema ids, two 84.75 MB backups per verify run (cited). The #846 series
  compared JSON, SQLite and Dolt for the work ledger only and kept JSON.
- **Why the plan does not solve it.** #846 asked "which backend for this
  ledger". The question that matters is "why are there fifty ledgers".
  Answering per store will always favour the status quo, because each store
  alone is small.
- **Proposal.** A segment log of typed, hash-chained events with the five
  record kinds in section 3.3. Projections are rebuilt from the log. Cut
  over by record kind: leases and claims first (they already have fencing
  and revisions), then evidence, then intents. Old directories become
  read-only imports.
- **First experiment.** Implement claims on the log in a branch and rerun
  the #846 harness (`scripts/measure_work_store.py`) plus a crash-injection
  test. Compare p50/p99 claim latency and recovery.
- **Target.** Claim p99 no worse than the JSON ledger at 10x the item count,
  zero lost acknowledged writes under kill -9, backup size equal to log size.
- **Effort and risk.** 3 to 5 months. High: migration and the temptation to
  dual-write forever.
- **Kill criteria.** The experiment loses to the JSON ledger on p99 at
  realistic sizes, or migration of receipts needs a lossy projection that
  breaks receipt digest verification.

#### H2-3 Verification as a service (theme: verification)

- **Problem and evidence.** Four places decide whether a change is verified:
  the local gate, the pre-push hook, required CI, and the memory or outcome
  scorecard path. Each has its own selection (file-level planner, CI
  selection scripts, Windows affected tests).
- **Why the plan does not solve it.** The RFC builds the engine and
  restructures CI to use TIA, but the interface is a Brigade CLI in a
  Brigade repo. Other harnesses and CI systems cannot ask for a verdict.
- **Proposal.** A small API: `plan(subject, base, policy)`,
  `run(plan) -> stream of events`, `attest(run) -> statement`,
  `check(subject, policy) -> decision`. Exposed over the daemon socket, over
  MCP for agents, and as a GitHub check for the merge queue. CI jobs become
  `brigade verify run --plan` invocations with remote cache access.
- **First experiment.** Make the `ci-gate` job obtain its test list from
  `plan` and publish an attestation, in parallel with the current path, for
  two weeks.
- **Target.** One selection implementation. Local and CI agree on plan
  digest for the same subject in 99% of runs.
- **Effort and risk.** 2 to 4 months. Medium.
- **Kill criteria.** Plan digests diverge between local and CI for
  environmental reasons that cannot be normalized.

#### H2-4 Risk-priced evidence budgets (theme: verification)

- **Problem and evidence.** Every change pays the same floor (cited 5.1 to
  5.3 s focused, 14 minutes CI) regardless of risk. The RFC lists mutation,
  held-out and independent rerun as signals but not how to choose among
  them.
- **Why the plan does not solve it.** Signals are specified as gates or
  data, not as purchases under a budget.
- **Proposal.** Score each change: blast radius from the graph, novelty
  (files with little history), author seat track record from the outcome
  ledger, protected paths, and size. Map score to a budget in CPU-seconds
  and custody requirements. The engine orders evidence by expected
  discrimination per second: impacted tests, then changed-line mutation on a
  sample, then held-out checks, then an independent rerun on another
  principal. Record why each was bought or skipped.
- **First experiment.** Retrospective on the last 1,000 merged PRs and known
  reverts: would the budgeted policy have run the test that failed later?
- **Target.** Median verification cost down 50% with no increase in escapes
  on the backtest. Top-decile-risk changes get at least one independent
  evidence item.
- **Effort and risk.** 2 to 3 months. Medium: a risk model that agents learn
  to game (splitting changes). Counter: budget by intent, not by commit.
- **Kill criteria.** Risk score has no measurable relation to revert or
  escape history (AUC under 0.6).

#### H2-5 A scheduler that binds (theme: orchestration)

- **Problem and evidence.** Placement answers "reserve nothing and expire
  within minutes". `outcome-scored-routing.md` stops at advice. The operator
  or a conductor agent does the scheduling by hand.
- **Why the plan does not solve it.** The proposal's strongest option is
  "report plus suggestion".
- **Proposal.** Intents form a DAG with declared dependencies and predicted
  touch sets (H1-8). The scheduler assigns ready intents to seats under hard
  constraints (policy, quota, capability, lease availability), then by
  expected cost per verified change. A fixed share (for example 10%) is
  routed without the score so the data stays unbiased, as the proposal
  already notes is necessary. Thin data means no score. Human approval nodes
  are first-class DAG vertices. The operator can pin or veto any placement.
- **First experiment.** Shadow scheduling for two weeks: log what the
  scheduler would have chosen beside what the conductor chose, then compare
  verified-change rate and cost by cohort.
- **Target.** 15% lower cost per verified change or 20% shorter intent lead
  time in an A/B over 200 intents.
- **Effort and risk.** 3 to 5 months. Medium: feedback loops, and trust in a
  score built on forgeable local evidence. Only Verifier Principal evidence
  may feed the score.
- **Kill criteria.** No significant difference in the A/B, or operators
  override more than 30% of placements.

#### H2-6 Adapter plugins: language and harness as data (theme: languages/extensibility)

- **Problem and evidence.** Code graph extractors are compiled in for Astro,
  Go, JS/TS, Python and Rust. TIA and the runner protocol exist for pytest.
  There are 20 harness template directories, and AGENTS.md requires an
  approved issue for a new harness.
- **Why the plan does not solve it.** The RFC mentions other runners but
  defines no extension boundary.
- **Proposal.** Section 6.3. A language pack is a manifest, tree-sitter
  grammar and queries, a runner shim that speaks the JSONL protocol, and a
  coverage-to-closure mapper. A harness pack is a manifest of projection
  targets, hook bindings and an event emitter. Packs are signed, versioned
  against the protocol, and run without ambient authority.
- **First experiment.** Build the TypeScript (vitest) pack entirely outside
  the core and measure days to first green TIA selection on a real repo.
- **Target.** New language pack in under 5 working days by someone who did
  not write the core. Zero core diffs.
- **Effort and risk.** 2 to 3 months. Medium: WASM toolchain friction for
  tree-sitter and coverage tooling.
- **Kill criteria.** The pack needs more than three core changes, or WASM
  overhead makes indexing more than 2x slower than native.

#### H2-7 Verification tournaments (theme: orchestration, verification; contrarian)

- **Problem and evidence.** The implemented patch quarantine cites repair
  research where the best configuration fixed 12.89% of 1,559 bugs, and it
  correctly refuses repeated sampling as evidence. It does not use sampling
  as search.
- **Why the plan does not solve it.** One intent maps to one lane. Failure
  costs a full retry cycle.
- **Proposal.** For intents under a size and risk threshold, launch N cheap
  candidates in parallel on isolated worktrees (native harness owns the
  worktrees). The verifier ranks by held-out checks and mutation score on
  changed lines, never by model confidence or agreement. The winner goes to
  review, the rest are discarded with their evidence kept. Stop early when a
  candidate clears the budgeted evidence.
- **First experiment.** 50 real backlog issues, N=3 with a cheaper model
  versus N=1 with the default. Compare wall time to first verified change,
  total token cost, and reviewer acceptance.
- **Target.** 30% shorter time to verified change at no more than 1.5x token
  cost, or equal time at lower cost.
- **Why it is worth testing.** If verification is cheap and trustworthy,
  generation becomes a commodity that can be parallelized. This is the
  clearest way the verifier investment creates product value beyond gating.
- **Effort and risk.** 6 weeks to test. High: cost blowout, and reviewers
  seeing only winners.
- **Kill criteria.** Token cost above 2x with less than 15% time gain.

#### H2-8 Approvals as signed capabilities (theme: product/UX, orchestration)

- **Problem and evidence.** The governance research identifies a missing
  "explicit human-approval record with a distinct signer". Approval today is
  spread across labels (`workflow-change-approved`), gates and Center.
- **Why the plan does not solve it.** The crosswalk slice records approvals.
  It does not make approval the mechanism.
- **Proposal.** An approval is a signed, scoped, expiring capability issued
  by an operator principal: "seat X may merge intent Y at subject digest Z".
  Requests reach the operator through any channel (terminal, chat, phone
  push). The kernel checks the signature. Labels and dashboard buttons
  become optional front ends.
- **First experiment.** Replace `workflow-change-approved` for this
  repository with a signed approval checked by the workflow guard, in
  parallel with the label, for two weeks.
- **Target.** Every protected action cites an approval id with a signer
  distinct from the author. Median approval latency under 5 minutes.
- **Effort and risk.** 6 to 8 weeks. Medium: key management for humans.
- **Kill criteria.** Operators fall back to the label more than half the
  time.

#### H2-9 Python as a shim (theme: languages, overhead)

- **Problem and evidence.** `pyproject.toml` promises zero dependencies and
  ships 493k lines of Python. Peak RSS for a planning command is 114 MB.
- **Why the plan does not solve it.** No plan removes Python from the hot
  path beyond verification.
- **Proposal.** After H2-1's hook experiment, ship platform wheels that
  contain the binary. Keep Python modules only for surfaces not yet ported,
  loaded lazily. Set a line budget that declines each release.
- **First experiment.** Build a wheel containing the existing `brigade-hub`
  binary and measure install size and time on the cold-start gate.
- **Target.** Python under 60k lines in 12 months. Install under 40 MB.
- **Effort and risk.** Tracks H2-1 and section 5. Medium: platforms without
  a prebuilt wheel.
- **Kill criteria.** More than 5% of cold-start installs land on a platform
  with no wheel.

### Horizon 3: 6 to 18 months

#### H3-1 Deterministic flight recorder (theme: verification; contrarian)

- **Problem and evidence.** A receipt asserts that something ran. The RFC's
  hermetic snapshot and non-hermetic detector narrow the gap but a verdict
  still cannot be re-derived later without trusting the verifier.
- **Why the plan does not solve it.** Hermeticity is enforced by environment
  scrubbing and read-only snapshots, not by recording.
- **Proposal.** Run verification inside a sandbox that records every
  external input (file reads by digest, clock, randomness, network) so the
  run can be replayed exactly. Start at the cheap end: Linux namespaces with
  a syscall filter and a recorded input manifest. Only later consider a
  deterministic hypervisor of the kind used for simulation testing. An
  auditor replays a sample of receipts and compares result digests.
- **First experiment.** Record and replay the focused gate for this
  repository 100 times. Report replay divergence rate and overhead.
- **Target.** Divergence under 0.1%, overhead under 20%, for the Python
  suite on Linux.
- **Why it is worth testing.** It converts independence from "a second
  principal ran it again at full cost" to "anyone can replay a sample at low
  cost", which is what makes CI elimination defensible.
- **Effort and risk.** 6 to 12 months. High: Windows and macOS have no
  equivalent cheap mechanism.
- **Kill criteria.** Overhead above 50% or divergence above 1% after one
  quarter.

#### H3-2 Change contracts and generated held-out oracles (theme: verification)

- **Problem and evidence.** The author supplies the tests.
  `held-out-checks.md` proposes checks the author cannot see. Someone still
  has to write them.
- **Why the plan does not solve it.** Held-out checks are hand-authored and
  static.
- **Proposal.** The intent carries a short contract: behaviours that must
  hold, behaviours that must not change. A separate principal (different
  model, no access to the diff) generates property-based and differential
  tests from the contract and the base tree. Those run as held-out evidence.
  The LLM writes checks, it never judges results. Generated checks are kept
  only if they pass on base and kill at least one mutant, which follows the
  mutation-guided generation approach published by Meta. Differential
  testing against the base build covers "must not change".
- **First experiment.** 100 historical bug-fix PRs: generate held-out checks
  from the issue text and base tree only. How many fail on the buggy parent
  and pass on the fix?
- **Target.** At least 30% of fixes get a discriminating held-out check, with
  under 2% false failures on correct changes.
- **Effort and risk.** 4 to 8 months. High: flaky or wrong generated checks
  blocking good changes. Mitigation: advisory until the false-failure rate
  is measured.
- **Kill criteria.** False-failure rate above 5% or discrimination below 15%.

#### H3-3 Merge on attestation (theme: verification, overhead; contrarian)

- **Problem and evidence.** 127 to 160 runner-minutes per merge-group run.
  #2835's title already says "stop duplicating CI locally". The mirror image
  is to stop duplicating local in CI.
- **Why the plan does not solve it.** The RFC keeps required CI as the suite
  authority and makes it faster with TIA.
- **Proposal.** When a subject has an attestation from a Verifier Principal
  on hermetic, replayable execution with the base-pinned plan, the merge
  queue accepts it. CI runs three things only: an audit lane that fully
  re-executes a random sample (start at 20%, adapt to observed escape rate),
  platform lanes with no local verifier (Windows), and a full suite on a
  schedule against `main`. Use a remote-execution style CAS so the audit
  lane reuses results it can trust.
- **First experiment.** Shadow for 30 days: for every merge, record whether
  the attestation verdict matched CI. Publish the confusion matrix.
- **Target.** Under 40 runner-minutes median per merge. Escape rate
  (attested pass, later failure attributable to the change) under 0.2%.
- **Effort and risk.** 3 to 6 months after H2-3 and the Verifier Principal.
  High: a compromised verifier host merges bad code. Mitigations: sampled
  audit, independent principal, replay.
- **Kill criteria.** Shadow disagreement above 0.5%, or any disagreement
  traced to verifier custody failure.

#### H3-4 Local-first fleet with a single lease authority (theme: orchestration)

- **Problem and evidence.** The Hub is a server product with its own
  container build (cited: arm64 container job, median 157 s), upgrade skill
  (7,810 bytes of `fleet-hub-upgrade` guidance) and browser routes. A node
  without the Hub loses fleet features.
- **Why the plan does not solve it.** The plan finishes the Rust Hub.
- **Proposal.** Every node keeps the full log for its repositories and
  replicates segments to peers over the existing Tailscale transport.
  Memory, evidence and messages are append-only and merge without
  coordination. Leases are the one thing that needs linearizability, so one
  node per repository holds the lease-authority role with fenced failover.
  "Hub" becomes a role flag on the same binary.
- **First experiment.** Three nodes, partition tests: memory and evidence
  converge after heal, and no two nodes ever hold the same lease (checked
  with a linearizability checker over the recorded history).
- **Target.** Zero dual grants in 10,000 partition trials. Offline node keeps
  full local function.
- **Effort and risk.** 6 to 9 months. High: distributed systems bugs. Do not
  invent consensus. Use a single authority with fencing, which the current
  claim model already has.
- **Kill criteria.** Any dual grant that fencing does not neutralize.

#### H3-5 Publish the trust layer as a standard (theme: product)

- **Problem and evidence.** A2A and ACP standardize how agents talk. In-toto
  standardizes build and test attestations. Nothing standard says "this
  agent was authorized for this scope, and this independent evidence
  supports the change". Brigade has working versions of all the parts.
- **Why the plan does not solve it.** The roadmap's discoverability work is
  marketing. The receipts are Brigade-internal.
- **Proposal.** Publish the admission-decision predicate, the custody class
  vocabulary and a conformance suite. Ship a GitHub check and a small
  verifier library that validate attestations without installing Brigade.
  Brigade becomes the reference implementation.
- **First experiment.** Get one external harness or CI vendor to emit or
  consume the predicate.
- **Target.** Two independent implementations within 12 months.
- **Effort and risk.** 2 months of spec work, then ongoing. Medium: nobody
  adopts it.
- **Kill criteria.** No external implementer after two serious attempts.

#### H3-6 Hardware-attested verifier (theme: verification; low priority)

- **Problem and evidence.** The Verifier Principal is an OS user or Hub
  credential on a machine the operator controls. For cross-company trust
  that may not be enough.
- **Proposal.** Run the verifier in a confidential VM and bind the signing
  key to the measured image. Skeptical view: this only matters once someone
  outside the operator's organization consumes attestations (H3-5), and
  replay (H3-1) gives most of the benefit without hardware.
- **First experiment.** A written threat model listing an attack that
  replay plus sampled audit does not catch and a TEE does.
- **Kill criteria.** No such attack with a credible adversary. Then do not
  build it.

### Portfolio ranking

| Rank | Idea | Why here |
|---|---|---|
| 1 | H1-3 Deletion-coupled delivery | Costs nothing new, stops the doubling |
| 2 | H2-3 Verification service | Unlocks 4, 5, CI demotion and the standard |
| 3 | H1-5 plus section 5 gut list | Shrinks every later rewrite |
| 4 | H2-4 Evidence budgets | Biggest verification efficiency gain per engineering month |
| 5 | H2-1 One kernel | Structural overhead fix, gated on one experiment |
| 6 | H1-8 then H2-5 Scheduler | Orchestration value that native harnesses do not provide |
| 7 | H1-6 Freeze parsers | Removes a permanent tax |
| 8 | H2-2 One log | High value, highest migration risk |
| 9 | H3-3 Merge on attestation | The payoff of the verification work, needs data first |
| 10 | H2-7 Tournaments | Cheap test of a large upside |

## 5. Gut list and consolidation plan

Lines are measured package sizes in `src/brigade` excluding tests. "Extract"
means move to a separate optional repository or plugin with its own release,
not delete the capability.

| Surface | Size | Verdict | Reasoning | Compatibility and migration |
|---|---|---|---|---|
| `center_cmd` (dashboard) | 12,841 | **Extract, then freeze** | A hosted UI is the most expensive surface to keep secure and the one native harnesses and GitHub already provide. Read-only views can be generated from projections | Keep JSON contracts. Ship as a plugin for two releases, then community-maintained |
| `care`, notifications, `daily_cmd` | 5,117+ | **Merge into one scheduler hook** | Three ways to run something on a timer | One `brigade schedule` under `work`. Existing care entries migrate by a one-shot rewrite |
| Workflow mining, `learn`, `friction`, `dogfood` | not sized individually | **Delete from core** | Already behind extras. Insight features with no gate dependency | Export data once to JSON. Announce one release ahead |
| `research`, `research_cmd.py`, `runbook` | about 8,900 | **Extract** | Useful agent skills, not kernel functions | Become a skill pack |
| `repos_cmd`, `projects`, `release_cmd`, `roadmap` | 12,120+ | **Extract** | Maintainer tooling for this repository presented as product | Move to `scripts/` or a maintainer plugin |
| `tools_cmd`, `skills_cmd`, `mcp` sync, `profiles`, `components`, `harness`, `projection` | 15,389+ | **Merge into `plugin`** | Five catalogs and three install paths for "put files in a harness config" | One manifest format (H2-6). Old catalogs readable for two releases |
| `tokens`, `search`, `pantry` stations | not sized | **Delete from core** | Health checks for other products | Document the station manifest so they self-register |
| Evidence ledger session parsers (Go) | 45,437 total | **Freeze** | H1-6 | Keep importing history. No new formats |
| Python hub server | part of `fleet_hub*.py` | **Delete after Rust cutover** | Two servers on one WAL | Version gate in `fleet serve`. One release of overlap |
| `verify_required.py`, CI selection scripts, regex parser | per RFC deletion map | **Delete on a date** | H1-3 | Already planned. Add the date |
| SQLite work-store characterization adapter | `scripts/measure_work_store.py` | **Keep as the benchmark, delete as an adapter** | It was never production | None |
| `aboyeur` and `run` cross-model orchestration | 7,194 | **Freeze, re-evaluate** | Brigade-owned execution contradicts the native-harness boundary. Tournaments (H2-7) would use native lanes | Keep for harnesses with no native delegation. No new features |
| `dot` | 11,643 | **Unverified, needs owner input** | Not read deeply enough in this sprint to judge | None proposed |
| Hooks (`claude_hooks`) | 10,840 | **Keep, port** | On every agent action. Core to admission and evidence | Same contract, new binary |
| `guard` and `security_cmd` | 10,887 | **Keep, make rule packs plugins** | Direct trust value | Rule packs versioned separately |
| `handoff_cmd`, memory | 4,947+ | **Keep** | Durable memory is a differentiator | None |
| Docs | 61,884 lines | **Split** | Reference (generated from the CLI and schemas), guides (short), and an archive for design history | Keep URLs with redirects in the docs index |
| 20 harness templates | 1.2 MB | **Tier** | Tier 1 tested in CI (the three or four with real use), the rest community packs | Packs keep working, lose CI guarantees |

What not to gut: receipts and their digest verification, claims and fencing,
the Verifier Principal, handoffs and memory review, the content guard, the
workflow guard, the cold-start gate. These are the product.

Sequencing rule: extract before porting. Every line removed from the Python
core before H2-1 is a line that never needs a Rust equivalent.

## 6. Language and ecosystem strategy

### 6.1 Implementation stack

| Option | For | Against | Verdict |
|---|---|---|---|
| Stay Python-first with native sidecars | No migration | Per-process recompute, three toolchains, dual implementations (section 2.2) | Reject as the end state |
| **Rust core, Python and npm shims** | 163k Rust lines and the team's hot paths already exist. Single static binary. Strong fit for daemon, hashing, SQLite, sandboxing, WASM hosting | Slower iteration on policy-heavy code. Compile times (hub job median 812 s cited) | **Recommend** |
| Go core | Fast builds, simple concurrency, evidence ledger exists | Would discard the larger Rust investment. Weaker WASM host story | Reject |
| TypeScript core | Ecosystem proximity to harnesses | Runtime dependency, weaker sandboxing and hashing performance | Reject for core. Acceptable for a generated web view |

Rewrites that are justified: hooks, CLI client, fleet client, verify
front end, hub cold routes. Rewrites that are not: anything on the gut list
(extract instead), the code graph (already Rust), guard rule content (data).
Policy logic that changes weekly should be data (declarative rules evaluated
by the kernel), not Rust code, to keep iteration speed.

Build-time mitigation: one workspace with shared dependencies, a cached
`cargo nextest` partition per crate, and crate boundaries that keep the hub
HTTP stack out of the CLI client's dependency graph.

### 6.2 Target-language roadmap

Ranked by expected share of agent-written change and by availability of
structured runner output and coverage. Ranking is an estimate; no usage data
was available.

| Rank | Ecosystem | Graph | Runner and TIA | Why |
|---|---|---|---|---|
| 1 | TypeScript/JavaScript (vitest, jest, node test runner) | Exists | New | Largest agent-coding volume. JSON reporters and V8 coverage are mature |
| 2 | Go (`go test -json`) | Exists | New | Structured output and built-in coverage. Package-level caching already content-addressed |
| 3 | Rust (`cargo nextest`) | Exists | New | Brigade's own code. Dogfooding the kernel |
| 4 | Java/Kotlin (JUnit, Gradle) | New | New | Enterprise demand. Heavy build graph makes TIA valuable |
| 5 | C# (.NET test) | New | New | Enterprise, good tooling |
| 6 | Swift, Ruby, PHP, C/C++ | New | New | Via packs from the community once the ABI is stable |

For the graph, prefer consuming SCIP indexes where a maintained indexer
exists and falling back to tree-sitter queries. That gives precise
cross-file references without Brigade owning a type checker per language.

### 6.3 Plugin architecture

Three extension kinds, in increasing power:

1. **Declarative packs** (no code): tree-sitter queries, file-to-test
   conventions, harness projection manifests, guard rules, policy rules.
   Reviewed as data.
2. **Protocol shims** (subprocess): a test runner wrapper that emits the
   per-nodeid JSONL protocol, or a harness event emitter. Runs inside the
   verifier's sandbox with the scrubbed environment. No access to keys.
3. **WASM components**: parsers, coverage mappers, custom risk scorers. Run
   in the kernel with explicit capabilities (read these paths, no network,
   fuel and memory limits).

Rules:

- Every pack declares the protocol versions it speaks. The kernel supports
  the current and previous major.
- Packs are content-addressed and signed. Policy names which signers are
  trusted for which kind. A pack that can influence a verdict needs an
  operator-trusted signer.
- A pack's digest is part of every receipt it touched, so changing a pack
  invalidates cached evidence that depended on it.
- A conformance suite per kind is the acceptance test. This replaces "a new
  harness needs an approved issue" with "a new harness pack passes
  conformance and is signed by someone the operator trusts".

## 7. Orchestration 2030

**What Brigade stops owning.** Launching agents, worktrees, threads,
completion notifications, PR creation, session UI, model selection inside a
harness, transcript storage. Native harnesses do these and change them
monthly.

**What Brigade owns more deeply.**

- **Authority.** Capability tokens that say which principal may do what to
  which scope until when. Every harness action that matters presents one.
  Leases with fencing are the existing seed.
- **The intent graph.** A durable DAG of intents across harnesses and
  machines, with dependencies, predicted touch sets, approvals as vertices
  and evidence attached. This is the "second task database" the roadmap
  refuses, reframed: not a competing tracker, but the only place where work
  from different harnesses is comparable.
- **Economic placement.** Cost, latency, trust and capability per seat,
  learned from verifier evidence only, with exploration.
- **Merge choreography.** Order intents to minimize rebase and queue
  ejections. Batch compatible changes. Hold conflicting ones before agents
  spend tokens on them.
- **Recovery.** Every lease has an owner heartbeat and a fenced takeover
  path. An intent whose agent dies returns to ready with its evidence and
  handoff attached.
- **Human boundaries.** Approval is a typed vertex with a signer, a scope
  and a timeout policy, deliverable on any channel.

**Topology.** Local-first kernels, replicated logs, one lease authority per
repository. Hierarchy is recursion: a conductor holds a lease on a subtree
of the intent graph and can sub-lease within its budget, which gives the
token-lending admission in #3265 a general form.

**Protocols.** MCP for tool access into the kernel. ACP for clients that
drive agents. A2A for remote agents as peers, with Brigade leases carried as
task metadata. OpenTelemetry for all telemetry. Brigade defines one thing of
its own: the admission and evidence predicates.

**Speculation.** Tournaments for small intents (H2-7). Hedged execution for
latency-critical ones: start a second seat if the first exceeds its p90, as
long as the budget allows and the lease model gives both disjoint worktrees.

## 8. Verification 2030

**Principles.**

1. Evidence has a custody class and a cost. Policy states what classes a
   change needs. The engine buys the cheapest sufficient set.
2. The author never supplies the verdict, the plan or the key.
3. LLMs may generate checks and explain failures. They never decide pass or
   fail and never count as evidence. The patch quarantine's non-promoting
   list is the right precedent.
4. Any verdict can be re-derived by replay, at least on a sample.
5. A verified result is computed once per content digest, anywhere.

**Evidence ladder**, cheapest first:

| Rung | Mechanism | Cost | Status |
|---|---|---|---|
| 1 | Static checks, cached per file digest | ms | Planned (DAG nodes) |
| 2 | Impacted tests by observed closure | seconds | Planned (TIA) |
| 3 | Changed-line coverage | free with 2 | Shadow |
| 4 | Changed-line mutation sample | tens of seconds | Listed in RFC, no budget model |
| 5 | Differential run against base (behaviour unchanged where the contract says so) | seconds to minutes | New |
| 6 | Generated property and held-out checks from the intent contract | minutes, mostly offline | New (H3-2) |
| 7 | Independent rerun on another principal, or replay audit | full cost on a sample | Proposed, replay is new |
| 8 | Fuzzing on changed parsers and codecs | budgeted background | New, only for tagged scopes |
| 9 | Symbolic or formal checks | high | Only for small, stable, critical modules such as fencing and digest code. Do not generalize |

**What to delete or collapse.** File-level selectors, CI selection scripts
and Windows affected-test logic into the engine plan (planned, needs dates).
The local gate, pre-push gate and CI gate into one `check` call. The four
receipt-like families into one attestation. Whole-suite reruns on merge into
sampled audit. The manual flake allowlist into quarantine with an SLO
(planned).

**What not to do.** Do not pursue TEEs before there is an external consumer.
Do not use LLM review as a gate. Do not build a general symbolic execution
capability. Do not make mutation testing a blanket gate: sample it on changed
lines under a budget.

**Economics.** Track cost per verified change and escapes per thousand
merges as the two headline numbers. Every rung must show that it lowers
escapes per unit cost on backtests before it becomes default.

## 9. Twelve-month transformation roadmap

### 9.1 Tracks

| Track | Months 0 to 2 | Months 2 to 6 | Months 6 to 12 |
|---|---|---|---|
| A. Measure and delete | H1-1, H1-3, H1-5, gut list extractions | Python line budget declining each release | Python under 60k lines |
| B. Verification | H1-7, H1-4, finish engine cutover | H2-3 service, H2-4 budgets, shadow for H3-3 | H3-3 merge on attestation, H3-2 advisory |
| C. Kernel | Hook port experiment | H2-1 workspace merge, H2-9 wheels, H2-2 claims on log | Remaining record kinds on log, daemon default |
| D. Orchestration | H1-8 backtest, H1-6 freeze | H2-5 shadow then bounded binding, H2-8 approvals, H2-7 test | H3-4 partition tests, tournaments if they pass |
| E. Ecosystem | Pack manifest draft | H2-6 with TypeScript pack, then Go | H3-5 predicate and conformance suite |

### 9.2 Decision gates

| Gate | When | Evidence required | If it fails |
|---|---|---|---|
| G1 Kernel | Month 2 | Hook port shows at least 3x p95 gain and works on Windows | Keep Python hooks, limit Rust to engines, drop H2-9 |
| G2 Log | Month 4 | Claims on log match JSON ledger p99 and survive crash injection | Keep per-store files, pursue only backup reduction |
| G3 Service | Month 5 | Local and CI plan digests agree 99% | Keep CI selection separate, do not attempt H3-3 |
| G4 Binding scheduler | Month 6 | Shadow shows a cost or lead-time gain | Stay advisory (current proposal option C) |
| G5 Attested merge | Month 9 | 30-day shadow disagreement under 0.5%, escape audit in place | CI stays authoritative, keep TIA gains only |
| G6 Standard | Month 12 | One external implementer | Keep predicates internal |

### 9.3 Guardrails

- No new shadow implementation without a dated deletion of its twin.
- No new top-level command. New capability goes under one of the twelve
  verbs or into a pack.
- No new on-disk state family. New records go through the event envelope
  even before the log exists.
- Trust invariants are tested as properties, not examples: no dual lease, no
  author-written verdict, no cache hit across differing closure digests.
- Every removal ships with a one-release shim and an export path.
- The cold-start gate stays required for every release throughout.

### 9.4 KPI set

| KPI | Baseline | 12-month target |
|---|---|---|
| Hook p95 latency | 120 ms (measured, n=1) | under 15 ms |
| Verify overhead excluding test time | 5.1 to 5.3 s floor (cited) | under 150 ms warm |
| `verify required` wall and RSS | 1.4 s, 114 MB (measured) | under 50 ms, under 30 MB |
| Receipt or result reuse rate | 1.7% (cited) | over 60% of nodeids |
| CI runner-minutes per merge | 127 median (cited), 160 (one sample) | under 40 |
| CI wall-minutes per merge | 14.1 median (cited) | under 5 |
| Test collection time | 73.9 s (measured) | under 20 s |
| Selection recall (failing test selected) | not measured | over 99.5% with canary audit |
| Escape rate per 1,000 merges | not measured | measured, then halved |
| Cost per verified change (tokens plus compute) | not measured | measured, then down 30% |
| Standing context tokens per session | not measured (estimate 6k to 18k) | under 4k |
| Python lines in core | 493,514 | under 60,000 |
| Default top-level commands | 46 | 12 |
| State families under `.brigade/` | about 58 | under 10 |
| Install size | not measured | under 40 MB |
| Admission latency p95 | not measured | under 20 ms local |
| Operator interventions per 100 intents | not measured | measured, then down 50% |

## 10. Open questions, uncertainties and cheap experiments

### 10.1 Could not verify

- **Real usage of any CLI surface.** There is no telemetry, correctly. Every
  gut verdict rests on code size, coupling and roadmap text. Shell-history
  counts from real operators would change several verdicts.
- **Install size and binary sizes.** No wheel or release binary was built.
- **`dot`, Worklore and Ops Deck value.** Read only at heading level.
- **Hook latency distribution.** One sample of one event. #3262's cited
  207.5 ms and today's 13.6 ms entry import were measured differently and
  are not directly comparable.
- **CI cost trend.** One December merge-group run versus a November median
  is not a trend.
- **Hub production load.** No traces. The single-writer daemon claim is an
  inference from #3265.
- **External sources.** A2A, ACP, in-toto test-result predicate and Testmon
  pages were read at summary level. The Bazel remote execution API, SCIP,
  OpenTelemetry GenAI agent spans, Jujutsu concurrency, Extism,
  Antithesis and the Meta papers on predictive test selection and
  mutation-guided test generation were located and are cited as pointers,
  not as verified support for specific numbers.
- **Windows.** Nothing in this report was measured on Windows, and several
  proposals (daemon, sandbox, replay) are hardest there.

### 10.2 What would change the recommendations

| If this turns out true | Then |
|---|---|
| Hook port gains less than 3x | Drop "one binary". Keep Python CLI, keep Rust for engines only |
| Operators use Center daily | Keep it in core as a read-only projection viewer, still drop write paths |
| Shadow TIA recall is below 99% after tuning | Merge on attestation is off the table. CI stays authoritative |
| Harness vendors do not expose events | Transcript parsing stays, but as packs outside core |
| The JSON ledger beats the log at 10x scale | #846 stands. Consolidate backups only |
| Risk score does not predict escapes | Uniform verification with TIA is the ceiling. Drop H2-4 |
| A native harness ships cross-harness leases and attestations | Brigade becomes a policy and conformance layer on top of it. Stop building the scheduler |
| Token prices fall an order of magnitude | Tournaments become default and context budgets matter less |

### 10.3 Cheapest experiments, in order

1. Hook port for three events (2 weeks). Decides G1.
2. Conflict-prediction backtest on 500 PRs (2 weeks). Decides whether the
   scheduler has an edge.
3. Risk-score backtest against reverts (2 weeks). Decides H2-4.
4. Closure-duplicate and mutation-uniqueness scan of one test subsystem
   (2 weeks). Decides H1-4.
5. Claims on a log with the #846 harness (3 weeks). Decides G2.
6. Receipt round-trip into in-toto (1 week). Decides H1-7.
7. Tournament pilot on 50 issues (6 weeks, mostly waiting). Decides H2-7.

## 11. Evidence appendix

### 11.1 Repository sources

- [ROADMAP.md](../../ROADMAP.md), [AGENTS.md](../../AGENTS.md),
  [CONTRIBUTING.md](../../CONTRIBUTING.md)
- [docs/phase-v2-hub-architecture.md](../phase-v2-hub-architecture.md),
  [docs/roadmap-completion-plan.md](../roadmap-completion-plan.md),
  [docs/execution-model.md](../execution-model.md),
  [docs/overview.md](../overview.md),
  [docs/command-inventory.md](../command-inventory.md)
- [docs/proposals/verify-engine-architecture.md](../proposals/verify-engine-architecture.md),
  [held-out-checks.md](../proposals/held-out-checks.md),
  [independent-rerun.md](../proposals/independent-rerun.md),
  [verification-receipt-format.md](../proposals/verification-receipt-format.md),
  [outcome-scored-routing.md](../proposals/outcome-scored-routing.md),
  [docs/design/generated-patch-quarantine.md](../design/generated-patch-quarantine.md)
- [issue-846 R1](issue-846-work-store-characterization-r1.md),
  [R2](issue-846-work-store-characterization-r2.md),
  [R3](issue-846-work-store-characterization-r3.md)
- [docs/adaptive-ci/after-ci-2026-11-13.md](../adaptive-ci/after-ci-2026-11-13.md)
- [2026-09-02-ai-governance-standards-for-brigade.md](2026-09-02-ai-governance-standards-for-brigade.md)
- `engines/verify/README.md`, `engines/hub/Cargo.toml`, `pyproject.toml`,
  `.github/workflows/ci.yml`
- Issues: #3569, #2835, #2592, #1121, #2046, #2058 (closed), #3262, #3263,
  #3264, #3265, #3266, #846. Most recent merge read: #3641.

### 11.2 External sources

- [A2A protocol specification](https://a2a-protocol.org/latest/specification/)
- [Agent Client Protocol schema](https://agentclientprotocol.com/protocol/v1/schema)
- [in-toto test-result predicate](https://github.com/in-toto/attestation/blob/main/spec/predicates/test-result.md)
- [Testmon: determining affected tests](https://www.testmon.org/blog/determining-affected-tests/)
- [Predictive Test Selection (Meta)](https://arxiv.org/abs/1810.05286)
- [Mutation-Guided LLM-based Test Generation at Meta](https://arxiv.org/abs/2501.12862)
- [Bazel remote execution API](https://github.com/bazelbuild/remote-apis/blob/main/build/bazel/remote/execution/v2/remote_execution.proto)
- [Sourcegraph precise code navigation (SCIP)](https://sourcegraph.com/docs/code-navigation/precise-code-navigation)
- [OpenTelemetry GenAI agent spans](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/gen-ai-agent-spans.md)
- [Jujutsu concurrency design](https://docs.jj-vcs.dev/latest/technical/concurrency/)
- [Antithesis: deterministic hypervisor](https://antithesis.com/blog/deterministic_hypervisor/)

### 11.3 Measurement commands

Run from the repository root with the project virtualenv. `git ls-files` is
used so untracked caches are excluded.

```bash
# Lines by area
for p in 'src/*.py' 'tests/*.py' 'scripts/*.py' 'engines/*.rs' 'engines/*.go' 'docs/*.md'; do
  echo "$p $(git ls-files "$p" | wc -l) $(git ls-files "$p" | xargs cat | wc -l)"
done
for e in hub verify code-graph brigade-guard evidence-ledger; do
  echo "$e $(git ls-files "engines/$e" | grep -E '\.(rs|go)$' | xargs cat | wc -l)"
done

# Startup, hook and planning cost
/usr/bin/time -f "%e s %M KB" .venv/bin/brigade --version
echo '{}' | /usr/bin/time -f "%e s %M KB" .venv/bin/brigade-hook --event SessionStart --package memory
/usr/bin/time -f "%e s %M KB" .venv/bin/brigade work verify required --worktree --json
.venv/bin/python -X importtime -c 'import brigade.cli' 2>&1 | tail -1
.venv/bin/python -X importtime -c 'import brigade.claude_hooks.entry' 2>&1 | tail -1
.venv/bin/python -X importtime -c 'import brigade.work_cmd.verification' 2>&1 | tail -1

# Test collection
time .venv/bin/python -m pytest --collect-only -q | tail -1

# Surface counts
.venv/bin/brigade --help
grep -rE 'subprocess\.(run|Popen|check_output|check_call)' src/brigade --include='*.py' | wc -l
grep -rlE 'sqlite3\.connect' src/brigade --include='*.py' | wc -l
grep -rhoE '[a-z_-]+\.(db|sqlite3?)\b' src/brigade --include='*.py' | sort -u | wc -l
grep -rhoE '"brigade\.[a-z0-9_.-]+\.v[0-9]+"' src/brigade --include='*.py' | sort -u | wc -l
grep -rhoE '"\.brigade/[a-z_/-]+' src/brigade --include='*.py' | sed 's|"\.brigade/||' | awk -F/ '{print $1}' | sort -u | wc -l
find src/brigade/templates plugins -name SKILL.md | xargs wc -c | tail -1
for e in hub verify code-graph brigade-guard; do grep -c '^name = ' engines/$e/Cargo.lock; done

# Churn and CI
git rev-list --count HEAD; git rev-list --count --since='30 days ago' HEAD
gh api 'repos/escoffier-labs/brigadestack/actions/runs?event=merge_group&status=success&per_page=8' \
  --jq '.workflow_runs[] | [.name,.run_started_at,.updated_at] | @tsv'
# Per-run job count and runner minutes: sum (completed_at - started_at) over
# gh api repos/escoffier-labs/brigadestack/actions/runs/<run-id>/jobs --paginate
```
