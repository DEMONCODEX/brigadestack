# Brigade Verify Engine (`engines/verify`)

Phase 1A-1E, Phase 2A, Phase 2B, Phase 2C, Phase 3A, and Phase 3B of epic #3569 plus the first
real Rust gate execution core: a shadow-mode incremental test planner, SQLite
receipt index, structured per-nodeid JSONL protocol ingestion, shared verdict
core in Rust, the Python pytest plugin that emits the protocol with dynamic
`touched`/`covered` edges, the `brigade-verify serve` daemon holding a
stat-cached snapshot, the hermetic snapshot substrate (read-only snapshot
materialization, base-pinned control directory, scrubbed environment), Verifier
Principal custody with Ed25519 receipt signing and generation-bound policy
publication, deterministic TIA canary guardrails with shadow cutover-readiness
metrics, the Phase 3A local per-nodeid content-addressed cache core, the Phase
3B changed-line coverage signal, and the opt-in `gate` command runner alongside
`engines/hub/` and `engines/code-graph/`. Design source:
`docs/proposals/verify-engine-architecture.md` (RFC sections 3.1, 3.2, 3.3, 3.4,
the threat model in section 4, and the Phase 1/2 gates in section 6).

## Status: shadow mode plus the work-verify gate cutover

This crate computes plans, ingests runner events into dynamic edges, and
evaluates evidence against a plan. The shadow commands remain shadow:
Phase 2A adds hermetic snapshot materialization and a scrubbed-environment
builder, still without executing checks. Phase 2C adds deterministic canary
sampling and canary-aware escape and selection-rate accounting, still
shadow/opt-in only. Phase 3A adds a local per-nodeid CAS store and pure key
computation, still shadow/opt-in only and never serving a cache hit to a
gate. Phase 3B adds a changed-line coverage report that is data only and
enforced by no gate.

The `gate` subcommands are the first real execution core: `gate run`
executes only explicit argv commands supplied by the caller (never through
a shell, never a daemon), applies the Phase 2A scrubbed environment and
per-command timeouts, ingests per-nodeid JSONL through the shared parser,
evaluates fail-closed through the shared `evaluate` core, and can store a
`gate_<verdict>` receipt in the existing receipt index. It does not yet
run commands inside a materialized hermetic snapshot, enforce base-pinned
control files, serve CAS hits, write CAS entries, or replace any Python
selector.

The `gate work` subcommands are the production cutover of the Python
work-verify gate. `gate work required` is the base-pinned required-test
planner (config and planner files read from the resolved base, head or
working-tree snapshot materialized, planner output validated against the
head tree, `.brigade/work/verify-required/` record written). `gate work
stamp` computes the required-check gating verdict for a receipt, including
plan coverage, and `gate work reuse` decides whether an older passing
receipt may be reused. `gate work run` combines those decisions with
execution. `gate work policy`, `gate work closeout`, and `gate work stop-eval`
decide Stop-gate and closeout policy outcomes over saved receipts and
declarations. `gate work push-check` and `gate work push-inventory` decide
pre-push / `push-check` / push-gate hook verdicts and receipt inventory from
`.brigade/work/verify-runs/`, preserving legacy and current receipt
compatibility, scan caps, and fail-closed timeout/malformed handling. The
Python `brigade work verify required`, `run`, `push-check`, push-gate hook,
Stop-gate, and closeout verification paths are thin callers of this surface;
they keep receipt/identity/capture/code-graph/hook-logging plumbing, not
verification policy decisions.

CI selection scripts (`scripts/ci_*`) and the hermetic snapshot execution path
remain unchanged for now.


## What Phase 1A delivers

- **Incremental planner** (`src/planner.rs`): pure `plan(input) -> Plan`
  unioning, in RFC 3.4 authority order:
  1. dynamic coverage edges (`nodeid -> touched files`),
  2. static edges (`nodeid -> files`), including file-level attribution
     from a `brigade-code-graph affected` report mapped onto nodeids by
     file part,
  3. explicit path ownership rules (changed prefix selects owning nodeids),
  4. unobserved known nodeids (always selected; bias toward selecting),
  plus nodeids living in a changed test file. Output is deterministic:
  sorted nodeids, sorted matched files, per-nodeid selection sources.
- **SQLite receipt index** (`src/receipt_index.rs`): WAL-mode store, schema
  versioned in a `meta` table, one row per receipt, indexed by head
  commit. Payloads are validated JSON at write time.
- **Shadow comparison** (`src/shadow.rs`): given the planned selection, a
  legacy selection, and ground-truth failures from a full/nightly run,
  reports escapes (failures outside a selection) and escape rates for both
  selectors, plus the symmetric difference of the selections.

## What Phase 1B adds

- **JSONL runner protocol** (`src/protocol.rs`, RFC 3.3): strict parsing of
  per-nodeid events into one normalized batch. Two wire shapes parse:
  the RFC shape (`{"event": "pass", "nodeid": ..., "duration_s": ...,
  "touched": [...], "covered": [[path, start, end]], "retry": N}` with the
  closed vocabulary `start`/`pass`/`fail`/`error`/`skip`/`meta`) and the
  legacy CI telemetry shape `scripts/ci_pytest_shard.py` already writes
  (`{"nodeid": ..., "outcome": "passed", "duration_seconds": ...,
  "attempt": N, "recovered_on_retry": bool}`), so today's CI artifacts feed
  the engine without a runner change. Unknown events/outcomes, missing
  required fields, and invalid ranges fail loudly with file and line.
  Aggregation folds retry lineage to a final outcome per nodeid (highest
  retry wins; a same-retry conflict at any level is flagged and excluded
  from verdict buckets, never guessed by line order) and unions
  `touched` plus covered paths into dynamic edges for the planner.
  `touched`/`covered` paths must be repo-relative; absolute or escaping
  paths are rejected with file and line instead of silently disabling
  selection. Legacy `xpass` maps to skip (indeterminate), because the
  writer cannot distinguish strict from lax xpass. A leading UTF-8 BOM
  is stripped.
- **Shared evaluate core, shadow mode** (`src/evaluate.rs`, RFC 3.1):
  `evaluate(plan, evidence) -> verdict` is pure and total. Any final
  fail/error in the evidence is `fail`; otherwise missing, skipped, or
  conflicted selected nodeids, an empty selection, empty evidence, or a
  `meta.collected` count disagreeing with the distinct terminal nodeids
  are `indeterminate`, never `pass`; otherwise `pass`, with
  recovered-on-retry passes recorded rather than hidden. The CLI computes
  this verdict for comparison; the Python gate still decides.
- **Edge export and verdict receipts**: `brigade-verify edges` prints the
  dynamic edges a JSONL batch supports, in the exact format
  `plan --dynamic` consumes, closing the nightly-observe-then-plan loop.
  `brigade-verify evaluate` can store verdict plus edges as a receipt in
  the SQLite index (`--db/--id/--head`), keyed by head commit like every
  other receipt.

## What Phase 1C adds

- **Python pytest plugin** (`scripts/brigade_verify_plugin.py`): emits the
  RFC 3.3 shape (`start`/`pass`/`fail`/`error`/`skip`/`meta`) with retry
  lineage, `touched` files (opened during the test, via an audit hook, from
  any thread while the test's capture is active; covered files are unioned
  into `touched` downstream) and `covered` line ranges (via `sys.settrace`
  for the test protocol, including threads started during the test;
  subprocesses are not traced). The harness modules themselves,
  `site-packages` trees and hidden top-level trees (`.venv`, `.git`) are
  never attributed to a test. Load it with
  `-p brigade_verify_plugin --brigade-verify-events-out PATH` and optional
  `--brigade-verify-root`, `--brigade-verify-attempt N`,
  `--brigade-verify-shard LABEL`, `--brigade-verify-no-trace`. Only
  repo-relative paths are emitted, because the Rust reader rejects
  absolute/escaping paths for a whole batch. Under xdist each worker
  writes a part file and the controller merges them at session finish, so
  one file carries every worker's events. Do not combine the tracer with
  `pytest-cov` in the same run; when another trace function is installed
  the plugin skips line capture for that test (one stderr warning, and the
  `meta` event records `"trace": false`) instead of fighting over
  `sys.settrace`. A fresh attempt-1 run truncates its events file and
  clears stale worker parts; attempt 2+ appends.
  The `meta` event deliberately carries no `collected` count: per-process
  counts do not sum to the merged distinct-terminal count across xdist
  shards and retries, and a wrong count would make `evaluate`
  indeterminate for a healthy run.
- **CI shard forwarding** (`scripts/ci_pytest_shard.py`):
  `--verify-events-out PATH` on the launcher registers the plugin for the
  shard (and, through the same `-p` module, in xdist workers) and carries
  attempt 2 lineage into the bounded retry child (including the first
  run's rootpath), so a recovered failure is `fail` (retry 0) then `pass`
  (retry 1) in one merged stream the Rust aggregator folds into a recorded
  recovery. Legacy `--nodeid-events-out` behavior is unchanged when the
  new flag is absent. Per-test tracing stays off the PR critical path:
  the only workflow that enables it is the scheduled nightly shadow job
  below, which measures its cost on the full suite.
- **End-to-end coverage**: `tests/test_brigade_verify_plugin.py` (plugin
  run, xdist merge, CI forwarding, retry lineage) and Rust
  `engines/verify/tests/phase1c.rs` (real pytest subprocess, then
  `edges`/`plan --dynamic`/`evaluate` over its output).

## What Phase 1D adds

- **Nightly shadow measurement**
  (`.github/workflows/verify-shadow-nightly.yml`, scheduled and manual
  dispatch only, never on PRs): each of six shards runs the full suite
  twice with `ci_pytest_shard.py --verify-events-out` (no coverage flags;
  the plugin tracer must not fight pytest-cov). The first pass uses
  `--verify-outcomes-only` to emit only `meta`/`start`/terminal events with
  no `sys.settrace`, no `sys.addaudithook` registration, and no
  touched/covered capture, so neither tracing overhead nor audit-hook
  path-resolution side effects can disturb timing/race assertions; its
  `verify-outcomes-*` artifacts feed `summarize`, `evaluate`, and the
  report's ground truth. The second pass keeps default line tracing and the
  audit hook to collect real per-nodeid `touched`/`covered` dynamic edges
  in `verify-edges-*`; those artifacts feed only `brigade-verify edges` and
  never ground truth or evaluate verdicts. A report job builds
  `brigade-verify`, merges the two artifact sets,
  validates both six-shard sets, and runs `edges`, `summarize`,
  `plan --dynamic`, `shadow`, and `evaluate` for the `HEAD^1..HEAD`
  change against the clean ground-truth failures. CLI exit codes (escape,
  fail verdict, indeterminate) are recorded as data; nothing in this
  workflow blocks or gates anything.
- **`summarize` subcommand**: prints final per-nodeid outcomes
  (terminal/passed/failed/error/skipped/conflicted/recovered lists)
  after the same retry fold `evaluate` uses, so nightly reporting
  derives its known-nodeid and ground-truth failure lists from the
  engine instead of re-implementing the fold in Python. Like
  `evaluate`, a conflicted nodeid lands in no outcome bucket; the one
  deliberate exception is the ground-truth failure list, where a
  conflicted nodeid whose deterministic outcome is fail/error stays,
  because it may have failed.
- **Report helper** (`scripts/ci_verify_shadow_report.py`): `prepare`
  writes the known/ground-truth/legacy nodeid lists (legacy expanded
  from the `ci_test_selection.py` file-level plan). Skipped and
  conflicted nodeids are excluded from `known`: a skipped test has no
  dynamic edge, so the planner would select it as unobserved and every
  verdict would be indeterminate, starving the agreement gate.
  `report` joins
  edges, plan, evaluate, shadow, and the recorded exit codes into
  `verify-shadow-report.json` plus a step summary. Verdict agreement
  is `pass` exactly when ground-truth failures are empty;
  `indeterminate` verdicts count separately, never as agreement.
  Incomplete evidence is recorded as `status: incomplete`: that
  includes a shard event file holding no usable event in either the
  outcome shard directory or the traced-edge shard directory (a crashed
  shard leaves an empty file, which a file count alone would pass), a
  missing edge shard directory entry, a recorded infra-step failure in
  `codes.txt` (the `evaluate`/`shadow` outcome codes are measurement data,
  not failures), and a legacy selector error plan. The helper never fails
  the workflow, in either
  mode, including on its own write failures. The uploaded `verify-shadow-report`
  artifact (30-day retention) is the measurement record: each complete
  nightly run is one day toward the 7-day verdict-agreement gate and
  the 14-day escape-rate gate.

## What Phase 1E adds

- **Daemon** (`brigade-verify serve`, `src/server.rs`): a long-lived,
  read-only shadow server. It never runs tests and never writes
  receipts (the receipt index is opened through SQLite's read-only
  flag); killing it degrades to the one-shot CLI with identical
  verdicts, only slower. Transports are std-only so they behave
  identically on Windows and Linux: loopback TCP (default
  `--bind 127.0.0.1:0`, with the bound address printed to stderr;
  non-loopback binds are refused) and stdio (newline JSON on
  stdin/stdout, ready line on stderr only so stdout is pure
  protocol). Each TCP connection is served on its own thread, so a
  stalled client blocks neither other clients nor shutdown. One
  request per line, one response per line:
  `{"ok":true,"result":...}` or `{"ok":false,"error":"..."}`.
  Malformed requests are error responses, never a dead daemon.
- **Stat-cached snapshot** (`src/snapshot.rs`): the daemon indexes each
  file's repo-relative path, size, mtime, and a content fingerprint
  (FNV-1a-64 change detector, not a cryptographic digest) once, then
  refreshes by re-statting the tree and re-reading only files whose
  size, mtime, or (on Unix) ctime changed; a read that fails is
  retried next refresh rather than cached as a hit, and unreadable
  subtrees keep their previous entries and are reported in
  `scan_errors` instead of masquerading as mass removals. Each
  refresh reports the sorted added/removed/modified delta, how many
  files it hashed versus reused, and a combined snapshot id. As with
  any stat cache, a same-size edit preserving mtime and ctime can be
  missed; the fingerprint is an invalidation signal, not proof of
  content. Symlinked directories are never
  followed, symlinked files are never read through, and `.git`,
  `.brigade`, `.venv`, `__pycache__`, `node_modules`, and `target`
  are skipped.
- **Daemon ops**: `status`/`ping` (uptime, snapshot summary, last
  refresh delta), `refresh` (rescan; returns the delta), `plan`, and
  `evaluate` (planner inputs inline; `evaluate` takes the JSONL event
  stream as an `events` string). `plan`/`evaluate` may omit
  `changed_files`, in which case the delta from the most recent
  refresh is used, and `"refresh":true` rescans first. `receipt`
  supports read-only `get`/`list`/`count` against the SQLite index;
  an absent index reads as empty instead of being created by a query.
- **Lifecycle**: `{"op":"shutdown"}` replies and the daemon exits 0;
  stdio exits 0 on stdin EOF; both transports exit 0 after
  `--idle-timeout-secs` (default 300, 0 disables) without a request.
  Request lines are capped at 16 MiB, enforced as bytes arrive on TCP.
  `brigade-verify call --addr 127.0.0.1:PORT --request-json '{...}'`
  is the one-shot client for the TCP transport.
- **End-to-end coverage**: Rust unit tests for the snapshot cache and
  request handling, plus `engines/verify/tests/phase1e.rs` driving the
  real binary over loopback TCP and stdio (refresh delta feeding a
  plan, evaluate, receipt reads, the `call` client, clean shutdown,
  and idle-timeout exit) on both Windows and Linux.

## What Phase 2A adds

- **Hermetic snapshot materialization** (`src/hermetic.rs`):
  `brigade-verify snapshot` builds `<out>/tree/` (read-only subject
  snapshot), `<out>/control/` (read-only policy and check definitions),
  and `<out>/manifest.json`. Without `--commit`, the subject snapshot
  comes from the stat-cached working-tree scan, dirty files included
  and recorded as `tree_kind: snapshot`; with `--commit <tree-ish>` it
  comes from the committed tree (`git ls-tree -l` sizes gate every
  read, then blobs stream through one `git cat-file --batch` process
  fed by a writer thread so large trees cannot deadlock on pipe
  buffers). The manifest records the snapshot SHA-256 digest over
  canonical lines for every materialized file, link, skipped entry,
  and control record, every skipped entry with its reason, and the
  scrubbed environment with its fingerprint. Paths are validated
  repo-relative (no escapes, Windows reserved or trailing-dot/space
  segments, or case-insensitive collisions); in-tree symlinks are
  materialized only when their target stays inside the snapshot
  (lexically, then by canonicalization after all entries land),
  escaping links, gitlinks, and files over 64 MiB are recorded in
  `skipped`, and both trees plus `manifest.json` are sealed read-only.
  Sealing protects file contents on both platforms and denies
  directory writes on Unix; on Windows the readonly directory
  attribute does not stop entry creation inside a directory, so
  directory membership there rests on engine custody of the output
  root (which must sit outside the subject root). Sealing is a
  cooperative boundary on a single-user host: the owner can always
  chmod, which is exactly the RFC section 4 residual risk Phase 2B
  custody exists to close.
- **Base-pinned control directory**: control files (default
  `verify/required-check.json`, more via repeatable `--control-file`)
  are read from the resolved base - merge base with the fetched
  default branch (`refs/remotes/origin/HEAD`, then `origin/main`, then
  `origin/master`, or `--default-ref`, which must itself be a
  remote-tracking ref so a local ref cannot manufacture base custody
  over subject content) - and written under `control/`
  with their SHA-256 (matching the Python gate's `declaration_sha256`
  rule). Copies inside `tree/` are subject files and are never
  consulted for policy or executed as definitions. When no merge base
  resolves (shallow clones, orphan branches), the fallback chain is
  fetched default-branch tip, then local `HEAD`, then the working
  tree, advancing when the primary control file is absent at a
  candidate exactly as the Python gate does; the source is recorded
  as `fallback_source` and the manifest's `custody_class` is
  downgraded (`base_pinned`, `fallback_default_branch_tip`,
  `fallback_head`, `fallback_worktree`, `none`) instead of silently
  counting the same. A repository with no remote resolves to its own
  HEAD (`fallback_source: no_remote`) at `fallback_head` custody.
- **Scrubbed execution environment** (`build_scrubbed_env` /
  `brigade-verify scrubbed-env`): an explicit allowlist replaces
  caller-environment inheritance, so `PYTEST_ADDOPTS`,
  `PYTEST_PLUGINS`, and `PYTHONPATH` cannot leak into a verdict. The
  fixed keys are `PATH` (only `--path-entry` directories, or platform
  system dirs), `LANG`/`LC_ALL=C.UTF-8`, `TZ=UTC`, `PYTHONHASHSEED`
  (default `0`), `PYTHONNOUSERSITE=1`, and
  `PYTHONDONTWRITEBYTECODE=1`, plus `SystemRoot` on Windows and the
  scratch directory as `HOME` (Unix) or `USERPROFILE` (Windows) and
  `TEMP`/`TMP`/`TMPDIR` when `--scratch-dir` is given. There is no
  API to add arbitrary variables. The interpreter (`--interpreter`)
  is pinned by SHA-256 of its resolved bytes (symlinks followed, so
  `python3 -> python3.12` still pins content) and each PATH directory
  by SHA-256 of its sorted immediate entry names; the combined
  fingerprint is deterministic and recorded
  in the manifest for receipt metadata. `ScrubbedEnv::apply` clears a
  child `Command`'s environment and sets exactly the allowlist: that
  is the runner-ready boundary later Phase 2 slices call. Phase 2A
  executes nothing.
- **Coverage**: Rust unit tests (custody ordering, hostile path
  validation, env scrubbing, symlink-aware pins, SHA-256 vectors in
  `src/sha256.rs`) plus `engines/verify/tests/phase2a.rs` over real
  git histories on Windows and Linux (base-pinned control vs hostile
  subject copy, read-only seal and platform directory guarantee,
  merge-base-missing fallback advancing tip to HEAD to worktree,
  `--default-ref` custody manufacture refusal, subdirectory roots,
  gitlinks, oversized blobs, an 800-file batch regression, executable
  control mode, committed symlinks, dirty working-tree snapshot,
  no-remote resolution, traversal rejection, CLI determinism, and a
  sentinel-labelled child-process environment).

## What Phase 2B adds

- **Verifier Principal custody** (`src/custody.rs`): a host-level Verifier
  Principal identity distinct from the working agent, mirroring the Hub
  memory verifier (`engines/hub/src/memory/verifier.rs`). Enrollment,
  revocation, and policy publication are principal-side admin actions
  only: the library requires an explicit `PrincipalSideAttestation` and
  the CLI requires `--i-am-the-verifier-principal`. Principal records in
  the receipt store are never deleted; revocation tombstones the record
  (`active` to `revoked`) in both the receipt store and the custody
  ledger, and a tombstoned id cannot be re-enrolled. Every custody copy
  (secret key file, ledger record, receipt-store record) must match the
  principal record - key id, public key, and status - or signing and
  verification refuse with a mismatch error.
- **Ed25519 key custody and signing** (`src/custody.rs`, `ed25519-dalek`
  plus OS randomness from `getrandom`): signing keys live in a custody
  directory under the principal's home (`~/.brigade-verifier` by
  default), never inside the agent worktree and never under `.brigade/`;
  in-worktree or `.brigade/` custody paths are refused. Secret files are
  `0600` on Unix (and loose permissions are refused at load) and
  readonly-protected on Windows. On Windows the custody directory
  itself relies on user-profile ACLs, which std cannot verify; the
  explicit check is a refusal of the shared `PUBLIC` profile tree and of
  case-variant `.brigade/` paths, not a DACL verification (documented
  residual, below). `sign-receipt`
  signs a domain-separated canonical payload covering the receipt fields,
  the payload SHA-256, signer, key id, generation, and policy digest;
  `verify-receipt` refuses unsigned, tampered, revoked-signer,
  key-mismatched, and future-generation envelopes. The read-only `serve`
  daemon is unchanged and gains no custody or write surface; custody is
  CLI/library only.
- **Generation-bound policy publication** (`src/receipt_index.rs`): the
  receipt store `meta` table durably records a monotonic generation, the
  caller policy digest, and the SHA-256 publication digest over the
  canonical (generation, policy digest, active principal set). The
  custody ledger (`custody.json` beside the keys) carries the same
  generation and digest, and every custody operation cross-checks both
  stores. Advancing the generation is explicit (`principal publish`
  with `--expected-generation`, or any enroll/revoke); a policy write
  whose expected generation is not current is held (refused), never
  applied as current. A receipt signed under a superseded generation
  still verifies but is flagged `stale_generation`. Restoring either
  store alone cannot resurrect a revoked verifier: generation or digest
  disagreement holds signing and custody-aware verification until a
  principal-side `principal resync` consciously rewrites the ledger from
  the receipt store. Resync recomputes the store publication digest from
  its own records before trusting it, and refuses to roll the ledger
  back to an older generation unless `--accept-rollback` is passed
  explicitly, so a store restored to a pre-revocation snapshot cannot
  resurrect a revoked verifier through the repair path by default. The
  ledger is replaced atomically (temp file plus rename); resync also
  requires `--accept-rollback` to rebuild a missing or unreadable
  ledger (a damaged file is kept beside it as `custody.json.corrupt`).
  Worktree containment is checked against the resolved repository root
  (walking up to `.git`), not the caller's cwd subtree. `verify-receipt`
  uses the default custody directory when present for the cross-store
  check, and warns on stderr when only the receipt store is available. Existing receipt databases migrate additively on
  writable open (new `verifier_principals` table plus meta keys); old
  receipts stay readable and a pre-2B database reads as generation 0
  with no published policy.
- **Honest single-user-host limit**: where the agent and the Verifier
  Principal run as the same OS user (the common local case), custody
  separation is procedural, not cryptographic - the same account that can
  be refused by path checks can also read the key file directly. This
  slice does not claim OS account separation. The RFC custody classes
  (`verifier-same-account` and friends) are how a later cutover records
  that limit in receipts.
- **Coverage**: Rust unit tests in `src/custody.rs` (round-trip,
  tamper/unsigned refusal, in-worktree and `.brigade/` refusal, tombstone
  revocation, stale-generation flagging, stale-write refusal, ledger-
  restore refusal, key-record mismatch, Unix `0600` plus loose-mode
  refusal, Windows readonly secret) and `engines/verify/tests/phase2b.rs`
  (CLI lifecycle, receipt-DB-restore resurrection refusal, additive v1
  migration). Phase 2B is opt-in/shadow: the Python gate still decides
  and nothing is cut over.

## What Phase 2C adds

- **Deterministic canary sampling** (`src/planner.rs`, RFC 3.4 guardrail c):
  `plan_with_canary(input, &CanaryConfig)` samples unselected known nodeids
  with a stable SHA-256 threshold over `seed + NUL + nodeid` (first 64 digest
  bits modulo 10_000 compared with the basis-point rate), so results are
  identical across processes, platforms, and hash iteration orders. The CLI
  `plan`, `shadow`, and `evaluate` surfaces default to 100 bps (1%);
  `--canary-bps 0` explicitly disables sampling and `--canary-bps 10000`
  samples every unselected known nodeid. `--canary-seed` overrides the seed;
  by default the seed is derived from `brigade-verify-canary-v1` plus the
  normalized, sorted changed files, so the same changed set and seed are
  reproducible; pass an explicit seed (for example a run id or date) when a
  nightly should rotate its sample. Canary selections carry the distinct
  `canary` source, have no matched files, and are applied only after required
  selections: dynamic, static, ownership, changed-file, and unobserved/new
  nodeids are never displaced or double-counted. `plan(input)` remains the
  no-canary library helper, so the `brigade-verify serve` daemon stays
  TIA-only and unchanged in this slice (sibling Phase 2B owns `server.rs`);
  `plan_with_canary` is the opt-in surface. Library callers passing a `bps`
  above 10000 sample all unselected known nodeids (matching `canary_sampled`);
  the CLI rejects `--canary-bps > 10000` as a usage error. `plan`, `shadow`,
  and `evaluate` all default to 100 bps; `evaluate` therefore evaluates the
  canary-inclusive plan by default (a failing canary-selected nodeid makes
  the verdict fail). Stored shadow receipts keep the existing `selected`
  nodeid list and add `selected_sources` (`nodeid` plus `sources`) so canary
  and TIA provenance remains auditable. Pass `--canary-bps 0` for a true
  TIA-only evaluate or receipt.
- **Canary-aware escape accounting** (`src/shadow.rs`,
  `scripts/ci_verify_shadow_report.py`): `compare_with_canary` takes true TIA
  selection and canary-only selection separately. A failure caught only by
  the canary is still counted in `escapes` (a TIA escape) and is also listed
  in `canary_caught`; canary selections are reported separately in
  `canary_selected` with `planned_count` (TIA), `canary_count`, and
  `selected_count` (inclusive). The shadow report helper preserves existing
  fields and defensively adds any `canary_caught` missing from `escapes`, so
  canary coverage can never mask an escape as TIA selection. In
  `compare_with_canary`, `only_in_planned`/`only_in_legacy` compare the total
  selection (TIA plus canary) with legacy; `compare()` with no canary is
  unchanged. The nightly report's `schema_version` stays 1 because these
  fields are additive: `shadow.planned_count` now counts true TIA-only
  selection, while `shadow.canary_count` and `shadow.selected_count`
  (`planned_count + canary_count`) are new. Consumers that compared
  `shadow.planned_count` with `plan.selected_count` should use
  `shadow.selected_count` for the canary-inclusive total and the top-level
  `selection` block for rates.
- **Selection-rate metrics** (`scripts/ci_verify_shadow_report.py`): every
  shadow report JSON carries a `selection` block with `known_count`,
  `selected_count`, `selected_count_excluding_canary`,
  `canary_selected_count`, `selected_outside_known_count`,
  `selection_rate_excluding_canary` (the Phase 2 under-40% median gate
  input), and `selection_rate_including_canary`; the step summary prints the
  same breakdown and `canary_caught` count. Numerators and denominator use
  the same run's known nodeids (excluding skipped and conflicted), deduplicated,
  so rates never exceed 1.0; selected nodeids outside `known` are counted
  separately in `selected_outside_known_count` (note `plan.selected_count` is
  the raw plan list while `selection.selected_count` counts known nodeids).
  Mixed-source entries that include a TIA source stay TIA, matching
  `compare_with_canary`. The helper stays non-failing in every mode; a
  defensive `canary_caught` entry missing from `escapes` is added back and
  the escape rate is recomputed (worst-case 1.0 if the failure count is
  missing or inconsistent). `median_selection_rate(reports)` computes the
  median across complete (`status == "ok"`) nightly report artifacts with a
  non-empty known set and finite in-range rates, ignoring incomplete and
  fallback error reports.
- **Coverage**: Rust unit tests (fixed SHA-256 canary vector, seed
  derivation, disable/full-rate required-selection preservation, canary
  caught vs true TIA escape cases) and `engines/verify/tests/phase2c.rs`
  driving the real CLI on Windows and Linux; Python tests for the canary and
  selection fields in `tests/test_ci_verify_shadow_report.py`. No gate,
  selector, workflow, custody, or signing behavior changes in this slice.

## What Phase 3A adds

- **Pure per-nodeid CAS key (`src/cas.rs`)**: `cas_key(input)` computes the
  RFC 3.5 tuple over `(nodeid, closure_hash, env_fingerprint,
  engine_version, plugin_version)`. The closure hash is SHA-256 over the
  sorted `(path, content_hash)` pairs of the observed dynamic closure
  (`touched` plus covered paths) plus the nodeid's own test file, derived
  from the `path::test` prefix and included automatically. Changing a
  touched file or the test invalidates the key; changing an unrelated file
  in `file_hashes` does not. `env_fingerprint` is the Phase 2A
  `ScrubbedEnv::digest` (`CasKeyInput::with_current_versions` wires the
  current engine and plugin identifiers), and engine and plugin versions
  are explicit identifiers in the key, not an opaque blob. Paths are
  validated repo-relative and normalized; deterministic key output is
  exposed as `CasKey` including the sorted closure set.
- **Local indexed SQLite CAS store (`CasStore`, dedicated
  `.brigade/verify/cas.db` by default)**: WAL-mode store with its own
  `cas_meta`/`cas_entries` schema version (`CAS_SCHEMA_VERSION = 1`), busy
  timeout, and indexed `nodeid` plus primary `key_hex`. Supports `put`,
  `put_with_custody`, `get`, `lookup` (compute key from input, then get),
  `stats`, and read-only `open_read_only`; foreign schema versions are
  refused. Each row stores the result payload (`events_jsonl`, outcome,
  log digests), the sorted closure files, the hermetic proof, and optional
  custody metadata. The store is additive when pointed at a file that
  already carries receipt tables and opens cleanly alongside
  `ReceiptIndex`; re-putting a key replaces the row.
- **Hermetic-only writes**: `put` recomputes the key and derives a
  `HermeticProof` from the supplied Phase 2A `HermeticManifest`, refusing
  unless `tree_kind == snapshot`, custody is base-pinned (`MergeBase`
  source, `BasePinned` class, not downgraded), at least one control file
  came from the base with a digest and none from a fallback source, and
  the scrubbed env fingerprint recomputes from the manifest's own `env`,
  `path_pins`, and `interpreter_pin` fields and matches the key's
  environment. Every closure file must also appear in `manifest.files`
  with the same content digest, so a valid manifest from one snapshot
  cannot be paired with hashes from another. A non-hermetic request,
  closure/manifest hash mismatch, malformed result JSONL, nodeid mismatch
  inside the event stream, outcome that disagrees with the folded event
  stream, invalid log digest, or env mismatch returns an error and writes
  no row; the CLI validates before opening the store so a refused put
  creates no store file. The RFC 3.5 key tuple intentionally does not
  include control-file or snapshot digests; those live in the proof and
  should be revisited before any hit-serving cutover.
- **Custody metadata hooks (RFC 3.5)**: entries optionally carry a
  `CasCustodyStamp` with `principal_id`, `key_id`, `generation`, and
  `policy_digest` (the signing key id and policy generation, so a later
  Hub-side verifier can validate without trusting the submitting host).
  `put_with_custody` requires the stamp and validates it against the
  Phase 2B receipt index: active principal listed in the published active
  set, matching key id, current published generation, and matching policy
  digest; a missing stamp, revoked or unlisted principal, wrong key id,
  stale or future generation, or policy mismatch refuses the write and
  stores nothing. Plain `put` refuses a request that carries a stamp (no
  unvalidated custody claim is stored), and an unsigned request can never
  replace an existing custody-stamped entry. `validate_entry_custody`
  re-checks a stored entry (including its hermetic proof, env match,
  recomputed key, and event/outcome fold) and refuses unsigned or tampered
  metadata. Local shadow puts without a stamp remain allowed and make no
  custody claim; the stamp is metadata validated against the index, not a
  cryptographic signature, so signed Hub-side CAS entries and gate serving
  remain later Phase 3 work.
- **Read integrity**: every stored row carries a deterministic SHA-256
  entry digest, and `get`/`lookup` recompute the key and closure hash from
  stored fields, revalidate the hermetic proof, env match, and event
  stream fold, and compare the digest before returning an entry. Corrupted
  or directly edited rows fail hard rather than returning a hit; the
  digest catches corruption and naive edits, while cryptographic
  authenticity waits on signed entries.
- **Opt-in CLI surface (`brigade-verify cas`)**: `put --request-file PATH`
  (with optional `--custody-db` for the stamp check), `get --key-hex`,
  `lookup --input-file`, and `stats`. Get/lookup/stats open the store
  read-only and do not create it when absent. No existing command changes
  behavior, the `serve` daemon stays read-only and untouched, and no
  Python gate, selector, workflow, or cache-hit path changes.
- **Coverage**: Rust unit tests in `src/cas.rs` (closure invalidation
  semantics for touched/test/unrelated/covered files, env and version key
  changes, invalid input refusal, put/get/lookup/stats and payload
  round-trip, non-hermetic refusal writing nothing, custody stamp
  validation including revoked/tampered/unsigned refusal, reopen and
  foreign schema refusal, additive coexistence with receipt tables, and
  scrubbed-env fingerprint wiring) plus `engines/verify/tests/phase3a.rs`
  driving the real CLI on Windows and Linux.

## What Phase 3B adds

- **Unified diff parser (`src/changed_lines.rs`)**: `parse_unified_diff`
  reads `git diff --unified=0 <base> <head>` output (default `a/` and `b/`
  prefixes) and collects added/modified line numbers on the new-file side
  from hunk headers and `+` lines. It handles multiple hunks, zero-context
  hunks, context lines, renames and copies (reported with `old_path`),
  quoted C-escaped paths, mode changes, binary markers (`Binary files ...
  differ` and `GIT binary patch`, listed under `binary_files`), `\ No
  newline at end of file`, CRLF line endings, and a UTF-8 BOM. Deleted
  files are listed under `deleted_files` and removed lines are ignored.
  Pure renames/copies without hunks contribute no changed lines. Hunk
  counts are checked exactly: a hunk that ends early, runs long, overlaps
  or precedes the previous hunk on either the old or new side, has a
  malformed or empty header, or is truncated at end of input is refused, as
  is a file section with `---`/`+++` headers but no hunk. Combined (`diff --cc`) diffs,
  unknown headers, preamble text, duplicate file sections, `--no-prefix`
  output, and absolute or escaping paths are also refused. An empty diff is
  valid and has no changed lines.
- **Covered-range union**: `CoveredUnion` accepts RFC 3.3
  `NodeEvent.covered` ranges from any number of parsed event streams
  (shards, retries, reruns), normalizes paths, deduplicates, and merges
  overlapping or adjacent ranges per path. The result does not depend on
  input order.
- **Executable-line rule (`v1`)**: only `.py`, `.rs`, and `.go` files are
  measured; every other changed text file is listed under
  `unmeasured_files` with its changed line numbers and never counts. In a
  measured file a changed line is non-executable when, after trimming
  whitespace, it is empty, is a line comment (`#` for Python, `//` for Rust
  and Go, including doc comments), or consists only of the characters
  `{}()[],;:`. Every other changed line is executable, including block
  comments, docstrings, decorators, attributes, and keyword-only lines such
  as `else:`. The rule can therefore under-report coverage for lines no
  tracer marks as executed, but it never counts an uncovered line as
  covered. The rule identifier is echoed as `executable_rule` in every
  report.
- **Report**: per file, `changed_lines`, `executable_lines`,
  `covered_lines`, `rate_bps`, `coverage_observed` (whether any covered
  range exists for the path), sorted `uncovered_lines`, sorted
  `non_executable_lines`, and the matching `waiver`. Overall `gated`
  totals (non-waived measured files) drive the status and `all_measured`
  totals include waived files. Rates are integer basis points rounded down,
  `null` when there are no executable lines. `unused_waivers` lists policy
  patterns that matched no changed file, and `coverage` counts the event
  streams and ranges consumed. The CLI adds `diff.sha256` over the raw diff
  bytes plus optional caller-supplied `--base`/`--head` labels, and
  `policy.path`, `policy.sha256`, and `policy.authority` when a policy is
  given. Output is pretty JSON with a fixed field order and sorted lists.
- **Policy and waivers**: an optional policy JSON file
  (`{"schema": "brigade.verify-changed-lines-policy.v1", "threshold_bps":
  8000, "waivers": [{"path": "src/x.py", "reason": "..."}, {"prefix":
  "engines/gen/", "reason": "..."}]}`) is validated strictly: unknown or
  duplicate fields, a wrong schema, a threshold outside 0-10000, a waiver
  without exactly one of `path`/`prefix`, an empty reason, glob characters,
  a prefix without a trailing `/`, a non-canonical, absolute, or escaping
  path, and duplicate patterns are all refused. An exact `path` beats a
  `prefix`, and the longest prefix wins. A waiver only removes the file
  from the `gated` totals; its changed and uncovered lines stay in `files`
  and `all_measured`. The engine records the policy digest with
  `authority: "caller_supplied"` and does not resolve or trust any policy
  location itself; a caller that wants base-pinned provenance passes the
  policy file materialized from the Phase 2A base-pinned control
  directory.
- **Threshold and statuses**: the floor defaults to the RFC 3.6 proposal
  of 8000 bps (80%). Precedence is `--threshold-bps`, then the policy
  `threshold_bps`, then the default, echoed as `threshold_source`
  (`cli`, `policy`, `default`). A rate equal to the threshold passes.

  | Status | Meaning | Exit |
  | --- | --- | --- |
  | `pass` | gated rate is at or above the threshold | 0 |
  | `below_threshold` | gated rate is below the threshold | 6 |
  | `no_changed_lines` | no executable changed lines in measured files | 7 |
  | `all_waived` | every executable changed line is in a waived file | 7 |
  | (error) | invalid diff, events, policy, or threshold; no report printed | 1 |
  | (usage) | clap argument error | 2 |

  Exit codes 3, 4, and 5 stay reserved for `shadow` and `evaluate`.
- **Opt-in CLI (`brigade-verify changed-lines`)**: `--diff PATH` (`-` for
  stdin), repeatable `--events PATH`, optional `--policy PATH`,
  `--threshold-bps N`, and `--base`/`--head` labels. All inputs are
  validated before anything is printed. No existing command, the Python
  gate, `verify/required-check.json`, selectors, or workflows change, and
  nothing reads the status as a gate.
- **Limitations**: the diff must already be computed between a resolved
  base and head (the engine does not run git). Line attribution is only as
  good as the tracer's `covered` ranges, which the Python plugin emits for
  Python files; Rust and Go changed lines stay uncovered until a runner
  emits ranges for them. Languages outside the measured set are reported
  but not scored. The rule does not parse multi-line strings or block
  comments. Mutation scoring, flake quarantine, and held-out checks from
  RFC 3.6 remain later Phase 3 slices.
- **Coverage**: Rust unit tests in `src/changed_lines.rs` (multi-hunk and
  zero-context parsing, CRLF/BOM equivalence, renames, copies, deletions,
  binary markers, quoted paths, malformed diff refusal, range union across
  shards and retries, the executable-line rule, threshold boundaries,
  waiver precedence and preserved reporting, invalid policy refusal, empty
  input, and deterministic JSON) plus `engines/verify/tests/phase3b.rs`
  driving the real CLI on Windows and Linux (file and stdin input, exit
  codes, waivers, threshold override, and refusal without output).

## Gate execution core (`src/gate.rs`, `brigade-verify gate`)

- **Plan input and gate plans**: `gate plan` prints a
  `brigade.verify_gate_plan.v1` document containing the computed plan
  (same planner/canary semantics as `plan`) and command specs. `gate run`
  accepts that document, existing `brigade-verify plan` JSON output
  (`changed_files`, `selected` strings or selection objects,
  `source_counts`), or raw planner-input JSON (`changed_files`,
  `dynamic_edges`/`dynamic`, `static_edges`/`static`,
  `static_affected_files`, `known_nodeids`/`known`, `ownership`, canary
  settings; raw input defaults to the planner's 100 bps canary and accepts
  `"canary": null`). A schema-bearing gate plan must include `"plan"`;
  empty objects, unknown keys, and unrecognized JSON shapes are rejected
  instead of defaulting to an empty plan. `--derive-static-imports`
  optionally adds simple line-based Python import edges for the test files
  named by known nodeids; it is a helper, not a Python AST or code-graph
  replacement. `--plan` is mutually exclusive with planner flags,
  including an explicit `--canary-bps`.
- **Direct execution**: commands are argv arrays (or `CommandSpec`
  objects with `id`, `argv`, `nodeids`, `timeout_s`, repo-relative `cwd`),
  executed directly without a shell, with stdin closed, per-run scratch
  `HOME`/`TEMP` for the child, the Phase 2A scrubbed environment, and a
  per-command or default timeout that kills the whole process group on
  Unix. Output is captured with a 64 KiB bound per stream, stripped of
  ANSI/control sequences, and secret-looking argv values are redacted from
  the report and captured output. Output-pipe read failures or descendants
  holding the pipes open past the grace period mark the command failed,
  never passed. Unknown command-spec fields (such as `env` or `shell`) are
  refused. `{events}` in argv resolves to a per-command JSONL events path.
  The report `env_fingerprint` and CAS keys are computed from the
  configured `EnvSpec` (honoring a caller `scratch_dir`), not from the
  random per-run tempdir, so identical inputs produce stable fingerprints.
- **Fail-closed verdict**: commands with `{events}` are expected to write
  valid per-nodeid JSONL; missing or malformed events, skipped/conflicted/
  missing selected nodeids, and empty plans/commands yield
  `indeterminate` (exit 5). Any non-zero exit, spawn error, or timeout
  yields `fail` (exit 4), even if events claim a pass. Commands with no
  events are command-level evidence only: they pass when the plan is
  empty, and never fabricate per-nodeid passes for a non-empty selection.
  Selected nodeids and event evidence always go through the existing
  `parse_batch` + `evaluate` semantics. Empty command lists are
  `indeterminate` (`no_commands`).
- **Receipts and CAS metadata**: `--db/--id/--head` store the gate report
  through the existing SQLite receipt index with status `gate_<verdict>`
  and payload `mode: "gate"`, schema, reasons, event verdict, selection,
  sanitized command reports, dynamic edges, env fingerprint, and CAS keys.
  Existing shadow receipts and formats are unchanged. CAS keys are computed
  best-effort with the existing `cas_key` tuple for selected/observed
  nodeids whose closure files exist under the root, using an unambiguous
  `runner_version` from batch meta events when present; nothing is written
  to or served from a CAS store. `--id`/`--head` pairing and non-empty
  values are validated before any command executes, so a bad invocation
  never runs commands. Forwarded SIGINT/SIGTERM/SIGHUP first kill the active
  command's process group and descendants, then re-deliver the signal, so a
  canceled gate leaves no test tree behind. Exit codes are 0 pass, 4 fail, 5
  indeterminate, 1 invalid input/receipt error, 2 clap usage.
- **Work-verify cutover (`gate work`)**: `gate work required` resolves the
  base and runs the repository planner with the same materialization,
  restricted environment, validation and record format as the Python
  planner it replaces (exit 0 planned, 1 error, 3 unconfigured). The
  planner process group is killed on timeout and after exit, so planner
  descendants cannot outlive a plan or hold its output pipes open. `gate work
  stamp` reads a receipt JSON and prints the required-check stamp
  (`mode`, `eligible`, `reason`, declaration digest, base, fallback source,
  and the plan when coverage applies). `gate work reuse` takes candidate
  receipts newest first and returns the index of a reusable one plus its
  gating stamp. `gate work run` ties reuse, execution and stamping together
  for one work-verify run. Python keeps the receipt directory, identity,
  capture/outcome, code-graph delta, and signing; it no longer decides
  whether a command passed, what pytest printed, or whether a plan was
  covered.

## What Phase 3C adds

- **Flake quarantine SLO core (`src/quarantine.rs`, RFC 3.3 / 3.6 item 3)**:
  opt-in, shadow-only tracking of intermittent nodeids derived from parsed
  RFC 3.3 retry lineage (and legacy `recovered_on_retry` telemetry). A
  non-conflicted nodeid is classified as `intermittent` when its final outcome
  is `pass` with an earlier `fail`/`error` retry or `recovered_on_retry: true`,
  or when its retry lineage contains both a `pass` and a `fail`/`error` across
  different retries (`skip` followed by `pass` is a clean pass; same-retry
  conflicts are recorded as `conflicted`).
- **Additive schema-versioned SQLite store (`.brigade/verify/quarantine.db`
  by default)**: WAL-mode store (`QUARANTINE_SCHEMA_VERSION = 1`) with
  `quarantine_meta`, `quarantine_ingests`, `quarantine_nodeids`, and
  append-only `quarantine_history` tables that can also coexist additively in
  an existing receipt or CAS SQLite database. Multi-stream ingests are
  transactional and idempotent by `run_id` (or stream-order-independent content
  SHA-256 when `--run-id` is omitted); conflicting content for an existing
  `run_id` is refused and rolled back. History is never deleted.
- **Lifecycle, clean streak, and SLO reporting**: intermittent failures
  transition a nodeid from `observed` to `quarantined` once
  `intermittent_threshold` (default `1`) is reached. A quarantined nodeid still
  runs; its failures are recorded for SLO/reporting and marked `non_blocking`
  while its pass results do not restore gate eligibility until
  `clean_streak_to_release` consecutive clean passes (default `50`) or an
  explicit `release` command. Any failure or intermittent run resets the clean
  streak to `0`. Quarantines older than `stale_after_days` (default `30`,
  strictly `> 30 * 86400` s) are flagged stale with `action: "fix_or_delete"`.
  `status` reports totals, distinct nodeids, quarantined share in basis points
  and percent (`null` when suite size is zero), budget compliance (default
  `200` bps = `2%`), and sorted stale/quarantined lists.
- **Opt-in CLI (`brigade-verify quarantine`)**: `update`, `status`, `release`,
  and `list`. `status` and `list` open read-only and do not create an absent
  store; `update` validates policy and parses all event streams before opening
  the store. Existing commands, the daemon, Python gates, selectors, and
  workflows are unchanged.

## CLI

```text
brigade-verify plan \
  --changed src/brigade/foo.py,tests/test_foo.py \
  --dynamic dynamic-edges.json \
  --static-affected code-graph-affected.json \
  --known known-nodeids.txt \
  --ownership ownership.json \
  --canary-bps 100 --canary-seed <optional-seed>
  # --canary-bps defaults to 100 (1% of unselected known nodeids);
  # 0 disables canary sampling, 10000 samples all unselected known nodeids

brigade-verify shadow <same plan flags> \
  --legacy legacy-selection.txt \
  --ground-truth nightly-failures.txt
  # exit 3 iff the new planner escaped a ground-truth failure (including
  # failures caught only by the canary; see canary_caught in the report)
  # (2 is clap's usage-error code and is never produced for an escape)

brigade-verify receipt --db .brigade/verify/receipts.db put \
  --id plan-1 --head <sha> --status planned --payload-file plan.json
brigade-verify receipt --db .brigade/verify/receipts.db get --id plan-1
brigade-verify receipt --db .brigade/verify/receipts.db list --head <sha>

brigade-verify edges --events run-events.jsonl > dynamic-edges.json

brigade-verify summarize --events run-events.jsonl
  # final terminal/passed/failed/error/skipped/conflicted nodeids;
  # the nightly job derives known.txt and ground-truth.txt from this

brigade-verify evaluate <same plan flags> \
  --events run-events.jsonl \
  --db .brigade/verify/receipts.db --id eval-<sha>-<run> --head <sha>
  # stored receipts carry status shadow_<verdict> and mode "shadow"
  # in the payload, so they can never be mistaken for gate receipts
  # exit 0 pass, 4 fail, 5 indeterminate (shadow measurement only;
  # the Python gate still decides in Phase 1)

brigade-verify gate plan \
  --changed src/pkg/foo.py --known known-nodeids.txt --canary-bps 0 \
  --root . --derive-static-imports \
  --command-json '{"id":"pytest","argv":["python3","-m","pytest","{events}","--brigade-verify-events-out"]}'
  # prints a brigade.verify_gate_plan.v1 document for gate run --plan

brigade-verify gate run --root . \
  --changed src/pkg/foo.py --known known-nodeids.txt --canary-bps 0 \
  --command-json '{"id":"pytest","argv":["sh","run.sh","{events}"],"timeout_s":600}' \
  --db .brigade/verify/receipts.db --id gate-<sha>-<run> --head <sha>
  # explicit argv execution only (no shell); scrubbed env, timeout,
  # bounded/sanitized output; events via {events} placeholder; commands
  # without events are command-level evidence only
  # exit 0 pass, 4 fail, 5 indeterminate, 1 input/receipt error;
  # receipts use status gate_<verdict> and payload mode "gate"

brigade-verify gate run --plan gate-plan.json --root . --timeout-s 900 \
  --path-entry /usr/bin --pythonhashseed 0

brigade-verify gate work required --root . [--worktree]
  # base-pinned required-test plan; exit 0 planned, 1 error, 3 unconfigured

brigade-verify gate work stamp --root . --receipt receipt.json
  # required-check gating stamp for one receipt (plans coverage itself)

brigade-verify gate work reuse --request reuse-request.json
  # candidate_index/receipt/gating for the first reusable receipt

brigade-verify gate work run --request work-run.json
  # reuse decision, execution, gating stamp, and receipt-shaped commands

brigade-verify serve --root . --db .brigade/verify/receipts.db \
  --bind 127.0.0.1:0 --idle-timeout-secs 300
  # stderr prints the bound address, e.g.
  # "brigade-verify serve listening on 127.0.0.1:51234 transport=tcp"

brigade-verify serve --transport stdio --root .
  # newline-delimited JSON requests on stdin, responses on stdout

brigade-verify call --addr 127.0.0.1:51234 --request-json '{"op":"status"}'
brigade-verify call --addr 127.0.0.1:51234 --request-json '{"op":"shutdown"}'

brigade-verify snapshot --root . --out /tmp/verify-snap --commit HEAD \
  --control-file verify/required-check.json \
  --interpreter /usr/bin/python3 --path-entry /usr/bin
  # prints the manifest; tree/ and control/ are sealed read-only and
  # <out>/manifest.json records digests, custody, and the env fingerprint

brigade-verify snapshot --root . --out /tmp/verify-snap
  # omit --commit to snapshot the working tree (tree_kind: snapshot)

brigade-verify scrubbed-env --path-entry /usr/bin --pythonhashseed 0
  # prints {vars, digest, interpreter_pin, path_pins}; caller variables
  # such as PYTEST_ADDOPTS and PYTHONPATH are never included

brigade-verify principal --db .brigade/verify/receipts.db \
  --custody-dir ~/.brigade-verifier enroll \
  --principal-id verifier-a --actor admin --i-am-the-verifier-principal \
  --policy-digest <sha256>
  # principal-side only; generates the Ed25519 key under the custody dir
  # (never in the worktree) and publishes generation 1

brigade-verify sign-receipt --db .brigade/verify/receipts.db \
  --custody-dir ~/.brigade-verifier --principal-id verifier-a \
  --id r1 --head <sha> --status pass --payload-json '{"verdict":"pass"}' --store
  # prints the signed envelope; --store keeps it as the receipt payload

brigade-verify verify-receipt --db .brigade/verify/receipts.db \
  --custody-dir ~/.brigade-verifier --id r1
  # exit 0 current, or a stale_generation flag when the signing generation
  # was superseded; unsigned/tampered/revoked receipts exit non-zero

brigade-verify principal --db .brigade/verify/receipts.db \
  --custody-dir ~/.brigade-verifier publish --policy-digest <sha256> \
  --expected-generation 1 --actor admin --i-am-the-verifier-principal

brigade-verify principal --db .brigade/verify/receipts.db \
  --custody-dir ~/.brigade-verifier revoke --principal-id verifier-a \
  --actor admin --i-am-the-verifier-principal

brigade-verify cas --db .brigade/verify/cas.db put \
  --request-file cas-put-request.json
  # request JSON: key_input (nodeid, observed_files, file_hashes,
  # env_fingerprint, engine_version, plugin_version), result (events_jsonl,
  # outcome, log_digests), HermeticManifest; refuses non-hermetic writes

brigade-verify cas --db .brigade/verify/cas.db put \
  --request-file cas-put-request.json --custody-db .brigade/verify/receipts.db
  # requires a CasCustodyStamp in the request and validates principal,
  # key id, current generation, and policy digest against the receipt index

brigade-verify cas --db .brigade/verify/cas.db get --key-hex <sha256>
brigade-verify cas --db .brigade/verify/cas.db lookup --input-file cas-key-input.json
brigade-verify cas --db .brigade/verify/cas.db stats
  # read commands open read-only and print null/zero stats if absent

brigade-verify cas --db .brigade/verify/cas.db export-bundle \
  --custody-db .brigade/verify/receipts.db --principal-id verifier-1 \
  --out-file cas-bundle.json
brigade-verify cas --db .brigade/verify/cas.db verify-bundle \
  --bundle-file cas-bundle.json --custody-db .brigade/verify/receipts.db
brigade-verify cas --db .brigade/verify/cas.db import-bundle \
  --bundle-file cas-bundle.json --custody-db .brigade/verify/receipts.db
brigade-verify cas --db .brigade/verify/cas.db audit-escapes \
  --hits-file cas-hits.json --rerun-jsonl fresh-outcomes.jsonl \
  --apply-purge --out-file escape-audit.json
brigade-verify cas --db .brigade/verify/cas.db volatile-list
brigade-verify cas --db .brigade/verify/cas.db volatile-clear --nodeid tests/test_a.py::test_one
  # opt-in shadow only; escape audit exits non-zero on escapes or incomplete evidence

git diff --unified=0 <base> <head> | brigade-verify changed-lines --diff - \
  --events shard0.jsonl --events shard1.jsonl \
  --policy changed-lines-policy.json --threshold-bps 8000 \
  --base <base-sha> --head <head-sha>
  # shadow signal only; exit 0 pass, 6 below_threshold,
  # 7 no_changed_lines/all_waived, 1 invalid input

brigade-verify quarantine --db .brigade/verify/quarantine.db update \
  --events shard0.jsonl --events shard1.jsonl --run-id run-123
brigade-verify quarantine --db .brigade/verify/quarantine.db status
brigade-verify quarantine --db .brigade/verify/quarantine.db list --state quarantined --stale-only
brigade-verify quarantine --db .brigade/verify/quarantine.db release \
  --nodeid tests/test_foo.py::test_bar --reason "fixed race" --actor maintainer
  # shadow/opt-in only; status/list open read-only and do not create an absent DB

brigade-verify held-out --store-dir ~/.brigade-verifier/held-out seal \
  --source-dir /path/to/held-out-checks --set-id acceptance --version v1 \
  --owner reviewer
  # seals a held-out check set under Verifier Principal custody (outside
  # worktree, never under .brigade/, 0700/0600 on Unix, readonly on Windows)

brigade-verify held-out --store-dir ~/.brigade-verifier/held-out inject \
  --snapshot-dir /tmp/snap-2a --out /tmp/review-snap \
  --set-id acceptance --version v1
  # verifies the Phase 2A snapshot and writes a read-only review snapshot
  # with held-out files under control/held-out/; prints redacted summary

brigade-verify held-out --store-dir ~/.brigade-verifier/held-out record \
  --db .brigade/verify/receipts.db --custody-dir ~/.brigade-verifier \
  --principal-id verifier-a --input-file held-out-run.json --store
  # signs the third closeout fact (fact_kind: held_out_check) with Phase 2B
  # Ed25519 custody; per-case details stay in the principal store only

brigade-verify held-out verify --db .brigade/verify/receipts.db \
  --custody-dir ~/.brigade-verifier --id ho-run-1
  # verifies signature and redaction (author view); add --with-principal-detail
  # and --store-dir for principal-side audit of withheld per-case details

brigade-verify held-out --store-dir ~/.brigade-verifier/held-out status
  # validates store custody/permissions and sealed set integrity
```

`--events` is repeatable and files merge in order, so per-shard JSONL
artifacts from one run evaluate as one batch. RFC events require
`duration_s` on terminal pass/fail/error and `reason` on skip; legacy
telemetry events require `nodeid` and a known `outcome`.

### Input formats

- Dynamic/static edges JSON: an array, or `{"edges": [...]}`, of
  `{"nodeid": "...", "touched": ["path", ...]}` (`"files"` also accepted).
- Code-graph affected JSON: the `brigade-code-graph affected` report;
  only `affected_tests[].file_path` is read.
- Known/legacy/ground-truth/changed files: one entry per line, blank lines
  and `#` comments ignored.
- Ownership JSON: `[{"prefix": "engines/", "nodeids": [...],
  "nodeid_prefixes": [...]}]`.

Paths are normalized (forward slashes, lexical collapsing of `//`, `.`,
and resolvable `..`) before any comparison, on both the changed side and
the edge side. Inputs must be repo-relative: absolute paths are kept
absolute by normalization and will not match repo-relative edges.

## What remains after Phase 1E

- Letting the nightly measurement clocks run: 7 consecutive complete
  nightly reports for the Phase 1 verdict-agreement gate (100% agreement
  on non-indeterminate cases, every disagreement triaged on the epic),
  then 14 consecutive days for the Phase 2 escape-rate gate. Legacy
  selectors keep deciding until those gates pass.
- The TIA cutover and Python gate integration (RFC Phase 2, later
  slices). Phase 2A ships the hermetic snapshot substrate and env
  scrubbing; Phase 2B ships Verifier Principal custody, Ed25519 signing,
  and generation-bound publication - all in shadow/opt-in mode only. The
  custody surface executes no checks, signs no gate receipts by default,
  and retires no selector.
- Phase 3A ships the local per-nodeid CAS core, pure key computation, and
  hermetic-only local store in shadow/opt-in mode; it never serves a hit
  to a gate. Signed Hub-side CAS entries, cache-hit serving and escape
  audits, and mutation/quarantine signals remain later Phase 3 slices (RFC
  Phase 3). Phase 3B ships the changed-line coverage signal as a report
  only; wiring it into any gate is later work.
- Retiring the five legacy selectors after the escape-rate gate passes
  (post-gate Phase 1F). This slice adds path-filtered `verify-engine-*` CI
  jobs (MSRV check, build/test on Linux, test on Windows) to `.github/workflows/ci.yml`
  and the scheduled-only `verify-shadow-nightly` workflow; neither
  retires a selector.
- A per-nodeid static-edge exporter in `engines/code-graph` would remove
  the file-part mapping approximation used for its `affected` report.

## Phase 1 latency exit-gate tooling (opt-in DAG + benchmark)

- **Opt-in cached static-check DAG** (`scripts/verify_dag.py`, wired into
  `scripts/verify_focused.py` behind `--dag` or `BRIGADE_VERIFY_DAG=1`):
  executes the static checks (`ruff check`, `ruff format --check`, `mypy`,
  snapshot checks, module size ratchet) as a validated DAG with dependency
  ordering, bounded concurrency (`--dag-jobs`), per-node timeouts
  (`--dag-timeout`), process-group cancellation, deterministic output replay,
  optional JSON reporting (`--dag-report PATH`), and SHA-256 input-closure
  caching under `.brigade/verify-dag-cache` (never trusting mtime alone;
  disable with `--dag-no-cache` or `BRIGADE_VERIFY_DAG_NO_CACHE=1`). Default
  `./scripts/verify-focused` behavior without the flag/env is unchanged.
- **Reproducible latency benchmark** (`scripts/verify_latency_bench.py`):
  measures warm `brigade-verify serve` snapshot refresh + `plan` on a
  one-file edit (p50/p95 against the 100 ms Phase 1 target) and
  `verify-focused` static-check serial vs cold DAG vs cached DAG timings
  (against the < 6 s cold / < 2 s cached targets). Defaults to isolated
  temporary fixtures (`--mode fixture`) and non-failing measurement mode
  (exit 0); pass `--mode repo` to measure this checkout, `--json-out PATH`
  for a machine-readable report, and `--fail-on-target-miss` to exit 1 on a
  missed threshold.

## Build and test

```text
cargo test --manifest-path engines/verify/Cargo.toml --locked
cargo clippy --manifest-path engines/verify/Cargo.toml --all-targets -- -D warnings
```
