# Proposal: next-generation Brigade verification architecture

Issue: [#3569](https://github.com/escoffier-labs/brigadestack/issues/3569).

Status: design proposal (RFC), not adopted. Nothing here is built. Adoption
needs a maintainer decision per phase; this document proposes the architecture,
the retirement map and the exit gates so that decision can be made once, with
evidence, instead of piecemeal per symptom.

Companion proposals: [verification-receipt-format.md](verification-receipt-format.md)
(what a receipt says), [independent-rerun.md](independent-rerun.md) (whether a
second party observed the claim) and [held-out-checks.md](held-out-checks.md)
(checks the author cannot see). This RFC does not replace them. It proposes the
engine that would produce, select, cache and evaluate the evidence those
documents describe.

## 1. Summary

Verification today is a Python pipeline of roughly 24.6k LOC across the
verification and hook modules (`src/brigade/work_cmd/verification.py`,
`verify_gate.py`, `verify_push.py`, `verify_required.py`,
`verify_receipt_details.py`, `verify_runtime.py`, `owned_verification.py` and
the `scripts/verify*` family). Each `brigade work verify run` spawns 31 or more
Git subprocesses and takes 3 to 4 uncached whole-tree hashes, takes two
84.75 MB SQLite backups synchronously, and rebuilds the test plan from a fresh
AST walk that costs 1.1 to 1.5 s before any test runs. The focused gate that
every agent is told to run (`scripts/verify-focused`) has a 5.1 to 5.3 s
serial floor of which mypy alone is about 4.17 s. Receipt reuse, the one cache
the system has, hits at 1.7% locally because its key is the whole tree.

Selection of which tests to run is fragmented across five separate selectors
with a 50% full-mode fallback rate and a 100% median selection (that is, the
median "focused" run selects everything). Results are parsed back out of
pytest stdout by regex, policed by argv-prefix matching with wrapper
recognition, and written as unauthenticated local files. PR CI takes a 13.3 min
median wall (16.2 min p90; 78.5 median and 115.8 p90 runner-minutes) and the
merge queue 14.1 min median wall at 127.2 runner-minutes, dominated by the
`hub (Rust stable)` job at 812 to 1,063 s. Windows runs burn 39.6% of summed
seconds on allowlisted failures and 49% of job minutes in runs later canceled,
and a two-module change once selected 284 files through the parent-package rule
([windows-tail.md](../adaptive-ci/windows-tail.md)).

This RFC proposes seven architectural changes, phased over five phases with
measurable exit gates:

1. A native Rust verification engine in `engines/verify/` with a
   `brigade-verify serve` daemon: stat-cached snapshot, indexed SQLite receipt
   store, and one shared `evaluate(plan, evidence)` verdict core for the local
   gate, the push gate and CI.
2. Hermetic snapshot execution under a Verifier Principal, reusing the
   separation already proven in `engines/hub/src/memory/verifier.rs`: signing
   keys live outside the agent worktree, and policy plus check definitions are
   pinned to the base tree, never read from the tree under test.
3. A structured per-nodeid JSONL runner protocol (`start`, `pass`, `fail`,
   `skip`, `meta`) carrying touched files, covered lines, duration and retry
   lineage, replacing pytest stdout regexing and argv-prefix policing.
   Duration-weighted sharding rides on the same records.
4. Dynamic coverage-guided Test Impact Analysis (TIA) at nodeid granularity,
   unioning `--cov-context=test` (Python) and `llvm-cov` (Rust) evidence with
   static edges from `engines/code-graph` and explicit path ownership for
   `engines/`, `registry/` and packaging. This retires all five legacy
   selectors.
5. A content-addressed per-nodeid result cache (CAS) in local and Hub SQLite,
   keyed by `(nodeid, transitive dependency closure hash, env fingerprint,
   verifier version)`, with hermetic-only writes, non-hermetic detection and
   nightly escape audits.
6. Signal upgrades: a changed-line coverage gate, budgeted diff-targeted
   mutation testing, a flake quarantine SLO, and structural held-out check
   injection at review time.
7. A parallel cached verification DAG (`verify-focused`), a CI critical-path
   split (Hub Rust versus Python, `cargo nextest`), Windows tail cleanup, and
   promotion of the `brigade-trusted` self-hosted runner pool.

Sections 2 and 3 establish the baseline and the architectural changes.
Section 4 is the threat model. Section 5 is the deletions map. Section 6 is
the phased rollout with exit gates. Section 7 lists the decisions this RFC
needs from the maintainer.

## 2. Verified baseline on `origin/main`

All figures below are measured on `origin/main` at the time of writing (head
`90d8af06b`) or taken from tracked measurement documents. They are the numbers
the exit gates in section 6 are judged against; a phase does not exit on
assertion, it exits on these numbers moving.

### 2.1 Local verification cost

| Measure | Baseline | Source |
| --- | --- | --- |
| Verification/hook module size | ~24.6k LOC | `src/brigade/work_cmd/verification.py`, `verify_gate.py`, `verify_push.py`, `verify_required.py`, `verify_receipt_details.py`, `verify_runtime.py`, `owned_verification.py`, `push_gate_*.py` |
| Git subprocesses per `verify run` | 31 or more | process tracing of `brigade work verify run` |
| Whole-tree hashes per run | 3 to 4, uncached | `localio.tree_fingerprint_with_head` and companions in [verification-receipt-format.md](verification-receipt-format.md#21-where-todays-stored-receipts-stand) |
| SQLite backups per run | 2 x 84.75 MB, synchronous | local store snapshot at tier 2 attach |
| AST plan rebuild | 1.1 to 1.5 s, synchronous, uncached | planner in `verify_required.py`; [verify-gate.md](../verify-gate.md#the-local-verify-gate) records ~2.5 s for a one-file edit including planning twice (preview plus verify) |
| `scripts/verify-focused` serial floor | 5.1 to 5.3 s (mypy ~4.17 s) | script header: `ruff check`, `ruff format --check`, `mypy`, four snapshot checks, ratchet test, then pytest |
| Local receipt reuse rate | 1.7% | reuse requires whole-tree equality; any edit anywhere invalidates |

The preview-then-verify flow doubles the plan cost by construction
([verify-gate.md](../verify-gate.md#the-local-verify-gate)): "Previewing and
then verifying computes the plan twice." A stat-cached snapshot served by a
daemon removes both the duplicate planning and the duplicate hashing.

### 2.2 Selection quality

Five separate selectors exist today, each with its own fallback behavior:

| Selector | Location | Role |
| --- | --- | --- |
| Local plan (required check) | `src/brigade/work_cmd/verify_required.py` | Selects test files for the local gate; falls back to the basic check when the plan is full, exceeds 20 files, or has no planner ([verify-gate.md](../verify-gate.md#the-local-verify-gate)) |
| CI test selection | `scripts/ci_test_selection.py`, `scripts/ci_selection_core.py` | Chooses shards for hosted CI |
| PR tier selection | `scripts/pr_tier_selection.py`, `scripts/pr_tier_shadow.py` | Shadow-tier gating for PRs |
| Windows affected tests | `scripts/windows_affected_tests.py` | Parent-package import rule over `src/brigade` ([windows-tail.md](../adaptive-ci/windows-tail.md#why-selections-get-large)) |
| Hub CI selection | `scripts/ci_hub_select.py` | Decides when the Hub jobs run |

Measured outcomes across these selectors: 50% of local plans fall back to
full/basic mode, and the median selection rate is 100% (the median focused run
selects every discovered test file). A selector that selects everything half
the time is not a selector; it is overhead with a fallback. The Windows
parent-package rule is the extreme case: run 42562923914 selected 284 files
from 2 changed modules, 279 of them only because they import `brigade.cli`
([windows-tail.md](../adaptive-ci/windows-tail.md#why-selections-get-large)).

### 2.3 Hosted CI cost

From the tracked measurement window 2026-11-09 to 2026-11-13
([after-ci-2026-11-13.md](../adaptive-ci/after-ci-2026-11-13.md)):

| Population | Wall median | Wall p90 | Runner-min median | Runner-min p90 |
| --- | --- | --- | --- | --- |
| Pull request (successful, n=92) | 13.3 min | 16.2 min | 78.5 | 115.8 |
| Merge group (successful, n=46) | 14.1 min | 15.6 min | 127.2 | 133.4 |

The critical path in both populations is the Hub Rust job: `hub (Rust stable)`
at 842 s median, 913 s p90, 1,063 s max on PRs, and 812 s median, 884 s p90 in
the merge queue ([after-ci-2026-11-13.md](../adaptive-ci/after-ci-2026-11-13.md#pull_request)).
The same Rust compilation is built twice per run (Rust 1.85.0 and Rust stable
matrix legs). Python test shards (3.11, 3.12) run serially behind selection
that, per section 2.2, often selects everything anyway.

### 2.4 Windows tail

From [windows-tail.md](../adaptive-ci/windows-tail.md):

| Measure | Value |
| --- | --- |
| Finished Windows job median / p90 / max | 2.7 / 19.0 / 33.1 min |
| Share of finished-job minutes in jobs >= 10 min | 63% (376 of 593) |
| Windows job minutes in runs later canceled | 49% (574 of 1,166) |
| Summed seconds spent in allowlisted failures (18 large runs) | 39.6% |
| Worst parent-package explosion | 284 files from 2 modules (run 42562923914) |

The sharding fix measured in that document cut the 326-file case from 26.4 to
13.7 min wall (48%) at the cost of more runner-minutes. It did not fix
selection, and it left the allowlist spending untouched.

### 2.5 Evidence shape today

Per [verification-receipt-format.md](verification-receipt-format.md#21-where-todays-stored-receipts-stand)
and [verify-gate.md](../verify-gate.md#limits):

- Test outcomes are regex-parsed from pytest's human-readable summary
  (`verify_receipt_details.pytest_outcomes`); selective plan coverage counts a
  command only when `deselected` is 0 and every option is on a short fixed
  list, and any other option makes the command cover nothing.
- The gate polices argv by exact prefix match plus up to eight layers of
  wrapper recognition (`env`, `command`, `nice`, `nohup`, `time`, `timeout`,
  `stdbuf`) and alternate executable spellings
  ([verify-gate.md](../verify-gate.md#push-check)). Ambiguous invocations
  produce indeterminate verdicts by design.
- The declared command runs from the working tree with the caller's
  environment, and the gate does not compare it with the copy on the base
  ([verify-gate.md](../verify-gate.md#limits)).
- Receipts are local files the gate does not authenticate; required CI on the
  exact head commit is the suite evidence, and no code compares a local
  receipt with the `ci-gate` result ([verify-gate.md](../verify-gate.md#how-a-check-counts),
  [independent-rerun.md](independent-rerun.md#today-the-two-are-separate-facts)).
- Plan coverage silently degrades: with coverage off, a narrow or unrelated
  selector satisfies the gate; deleting the only test that imports a changed
  module removes it from the plan ([verify-gate.md](../verify-gate.md#limits)).

## 3. Architectural changes

### 3.1 Change 1: native Rust engine plus daemon (`engines/verify/`)

**What changes.** A new engine, `engines/verify/`, written in Rust alongside
`engines/hub/` and `engines/code-graph/`, shipping a `brigade-verify` binary
with two modes:

- `brigade-verify serve`: a long-lived daemon per host (or per worktree
  family) holding a stat-cached snapshot of the tree. The snapshot indexes
  file identity (path, size, mtime, content hash) once and notices changes by
  stat, so a re-plan after a one-line edit hashes only the edited file instead
  of the whole tree. The daemon owns the indexed SQLite receipt store
  (replacing the directory-of-JSON-files store and its 128-file scan cap in
  [verify-gate.md](../verify-gate.md#known-limits)) and serves plan, run and
  verdict queries over a local socket.
- One-shot CLI mode for CI and hooks where no daemon runs.

**The shared verdict core.** Today the same policy ("does this evidence
satisfy this plan on this tree?") is implemented three times with three
different input shapes: the Stop hook path, closeout, and the push gate.
Change 1 factors it into one pure function:

```text
evaluate(plan, evidence) -> verdict
```

`plan` is the base-pinned selection and policy (section 3.2); `evidence` is
the structured per-nodeid record stream (section 3.3) plus cache hits
(section 3.5). The Python gate, the push-gate hook and the CI aggregator all
call the same core, so a verdict means the same thing in all three places for
the first time. The core is deterministic and total: unknown evidence yields
an indeterminate verdict, never a pass, matching the rule already stated in
[verification-receipt-format.md](verification-receipt-format.md#23-how-an-independent-reader-interprets-it).

**What it fixes directly.** The 31+ Git spawns and 3 to 4 uncached whole-tree
hashes collapse into one stat sweep plus incremental hashing. The two
84.75 MB synchronous SQLite backups become incremental WAL-mode writes against
the indexed store. The 1.1 to 1.5 s AST rebuild happens once per daemon
lifetime per tree state, not per invocation.

**Non-goals.** The daemon is an optimization and a custody boundary (section
3.2), not a new policy authority. It holds no policy of its own; it loads
policy from the base tree. Killing the daemon must degrade to one-shot CLI
mode with identical verdicts, only slower.

### 3.2 Change 2: hermetic snapshot execution and the Verifier Principal

**The problem in one line.** Today the thing being tested supplies the tests,
the command that runs them, the environment they run in, and the file the
result is written to ([verify-gate.md](../verify-gate.md#limits),
[independent-rerun.md](independent-rerun.md#the-gap)). Every mitigation in the
tracked docs (base-pinned declaration lookup, required CI backstop,
workflow-guard) is a partial patch on that single fact.

**Hermetic snapshot execution.** Verification runs against an immutable
snapshot of the tree, materialized by the engine from the commit (or from the
stat-cached snapshot when the tree is dirty, with the dirtiness recorded in
the receipt as `tree_kind: snapshot` per
[verification-receipt-format.md](verification-receipt-format.md#22-proposed-minimal-receipt-design)).
The snapshot directory is read-only to the test process. Check definitions
from the snapshot are never executed; the executed definitions come from the
base tree (section 3.2, policy pinning). Test processes run with a scrubbed
environment: an explicit allowlist (interpreters, `PATH` entries pinned by
hash, locale, `PYTHONHASHSEED`) replaces inheriting the caller's environment,
which today leaks `PYTEST_ADDOPTS`, `PYTEST_PLUGINS` and `PYTHONPATH` into the
verdict ([verify-gate.md](../verify-gate.md#the-local-verify-gate)).

**Verifier Principal.** Brigade already operates a proven principal-separation
mechanism for memory verification in `engines/hub/src/memory/verifier.rs`.
The pattern, generalized:

- A flagged-principal record (`memory_verifiers`) is written only by an admin
  action, is never deleted, and outlives credential revocation; the row is
  the tombstone. Every credential copy must match the principal record or the
  request is refused (`memory_verifier_flag_mismatch`).
- The flagged-principal list is published to a sidecar
  (`fleet-hub-memory-verifiers.json`) bound to a generation recorded durably
  in `hub_meta` before the change runs, so a stale or restored-copy list holds
  policy writes instead of passing as current. Python never opens the memory
  file; it reads the published list inside its own transaction.

Change 2 applies the same shape to verification:

- A **Verifier Principal** is a host-level identity (OS user or Hub
  credential) distinct from the working agent's identity. Only the Verifier
  Principal may write receipts to the store, sign them, or mark a check
  observed. The working agent may request a run; it cannot write its result.
- **Ed25519 signing keys live outside the agent worktree**: in the daemon's
  custody (system keyring, Hub-held key, or a file under the Verifier
  Principal's home with `0600`, never under `.brigade/` in the worktree).
  This closes the stated limit that "receipt signing keys sit inside the
  agent's own worktree" ([independent-rerun.md](independent-rerun.md#the-gap)).
  A signature then names a key held by a different principal than the author,
  which is the property [attestation-receipt-digests.md](../attestation-receipt-digests.md)
  currently cannot assert.
- **Base-pinned policy and check definitions.** The required-check declaration,
  the plan settings and the check scripts are read from the resolved base tree
  (merge base with the fetched default branch), materialized into the
  hermetic snapshot's control directory before any test process starts.
  Fallback sources (fetched tip, local `HEAD`, working tree) remain supported
  for shallow clones, but the fallback source is recorded in the receipt and
  downgrades the verdict's custody class (section 4), instead of silently
  counting the same. Shallow-clone fallback is a stated degradation, not an
  invisible one.
- **Generation-bound policy publication**, mirroring the sidecar/generation
  mechanism: the daemon publishes the active verifier-principal set and policy
  digest bound to a generation counter in the receipt store's meta table. A
  receipt signed under a superseded generation is readable but flagged; a
  policy write that does not match the current generation holds rather than
  passing. Restoring either store alone cannot resurrect a revoked verifier.

**Compatibility.** The existing local layout (receipt directories under
`.brigade/work/`) remains readable for one transition phase (section 6,
Phase 1): the engine projects stored receipts into the indexed store on first
attach, and the projection is lossy in exactly the ways
[verification-receipt-format.md](verification-receipt-format.md#22-proposed-minimal-receipt-design)
already specifies (a projection lists the required members it could not fill,
and a reader whose step needs one rejects it rather than defaulting).

### 3.3 Change 3: structured per-nodeid JSONL runner protocol

**What changes.** Test runners stop being scraped and start being spoken to.
A small runner protocol, implemented as a pytest plugin (Python) and a
`cargo nextest` custom reporter or libtest shim (Rust), emits one JSON object
per line on a dedicated file descriptor (fd 3 convention), leaving stdout for
humans and logs:

```json
{"event":"pass","nodeid":"tests/test_foo.py::test_bar","duration_s":0.042,
 "touched":["src/brigade/foo.py"],"covered":[["src/brigade/foo.py",10,42]],
 "retry":0,"shard":"3.12/7"}
```

Event vocabulary (closed set, versioned):

| Event | Meaning | Required fields |
| --- | --- | --- |
| `start` | Test began | `nodeid` |
| `pass` / `fail` / `error` | Terminal result | `nodeid`, `duration_s`, `retry` (lineage) |
| `skip` | Not run | `nodeid`, `reason` |
| `meta` | Batch-level fact | runner version, env fingerprint, pid, worker id |

Two per-test payloads are new and load-bearing:

- **`touched`**: files the test actually opened for reading or execution
  during its run (via the coverage tracer on Python, `llvm-cov` path mapping
  on Rust, or an `LD_PRELOAD`/fanotify sampler where tracing is unavailable).
  This is the edge TIA (section 3.4) is built from and the closure the CAS key
  (section 3.5) hashes.
- **`covered`**: line ranges per file, consumed by the changed-line gate
  (section 3.6) and by TIA unioning.

**What it replaces.**

- Pytest stdout regexing (`verify_receipt_details.pytest_outcomes`): gone. The
  verdict core reads events, not prose. `deselected` gaming, summary-line
  forgery and option allowlists disappear with the parser, because the
  protocol has no summary to forge: a `pass` event is emitted by the runner
  plugin inside the Verifier Principal's process tree (section 3.2), and the
  engine cross-checks event count against collection count from the `meta`
  record.
- Argv-prefix policing with wrapper recognition
  ([verify-gate.md](../verify-gate.md#push-check)): the engine no longer needs
  to decide whether `env FOO=1 ./scripts/verify-focused ...` "counts as" the
  required check. The engine is the caller: it constructs the runner argv
  from the base-pinned plan itself (section 3.2), so there is no user-supplied
  argv to police. The entire indeterminate-verdict apparatus for ambiguous
  invocations (eight wrapper layers, alternate spellings, mention heuristics)
  is deleted with the policing (section 5).
- Duration-weighted sharding: `duration_s` per nodeid, persisted in the
  receipt store, replaces the hand-maintained `scripts/windows_test_weights.json`
  table (156 files, stale-prone) and the alphabetical-order costs measured in
  [windows-tail.md](../adaptive-ci/windows-tail.md#where-wall-time-goes).
  Shards are balanced by summed duration with longest-processing-time-first
  ordering, computed by the engine.

**Retry lineage.** `retry` counts attempts for the same nodeid within one
batch; the verdict core applies the flake policy (section 3.6) to the lineage,
so "passed on retry 2" is a recorded fact with a policy consequence, not a
manual rerun invisible to the gate.

### 3.4 Change 4: dynamic coverage-guided Test Impact Analysis

**Selection becomes evidence-based.** TIA selects nodeids, not files, from a
persisted dependency map: `nodeid -> {touched files, covered lines}` observed
during real runs by the section 3.3 protocol. For a change, the engine computes
the changed file set from the base-pinned diff (daemon snapshot delta), then
selects every nodeid whose observed closure intersects the change, plus
nodeids with no observation yet (new tests are always selected; unobserved
code paths bias toward selecting, never away).

**Sources unioned, in order of authority:**

1. **Dynamic edges (primary).** `--cov-context=test` coverage data from full
   and nightly runs, and `llvm-cov` source-based coverage from Hub builds,
   post-processed into per-nodeid closures by the engine. Dynamic edges are
   the only edges that know `test_aboyeur.py` exercises `brigade.cli.main`
   dispatch paths, which is precisely the case the Windows parent-package rule
   exists to cover crudely.
2. **Static edges (fallback and gap-fill).** `engines/code-graph` import and
   call edges, used for nodeids with no dynamic observation and for languages
   or paths coverage does not reach. Static-only selection is marked as such
   in the plan, so its confidence is visible.
3. **Explicit ownership (policy, not inference).** Path ownership rules,
   declared in base-pinned policy (`verify/ownership.toml` or successor),
   bind trees that tests legitimately couple to without imports: `engines/`
   (Rust crates and their Python bindings), `registry/` (packaging metadata
   consumed by installers), workflow and CI scripts, and `conftest.py` files.
   A change under an owned path selects its owning test set plus the dynamic
   closure. Ownership replaces the current accreted special cases (the eight
   fleet files a `windows_pytest.py` change adds, handled today via PowerShell
   in the workflow per [windows-tail.md](../adaptive-ci/windows-tail.md#what-changed)).

**Soundness posture.** TIA can under-select if coverage is incomplete. Three
guardrails, all measured in Phase 2 exit gates (section 6): (a) any nodeid
whose last observation predates a change to its closure's files is selected
when those files change, by construction of the closure hash; (b) a nightly
full run refreshes observations and detects escapes (a test that would have
failed but was not selected); (c) selection includes a random canary sample
(1% of unselected nodeids) whose failures page the TIA owners, bounding silent
escape probability. The target is an escape rate below 0.1% of nightly failures
that TIA missed, measured, not asserted.

**What this retires.** All five legacy selectors of section 2.2: the local
file-level planner with its 20-file selective-plan cap and full-plan fallback,
`ci_test_selection.py`, `pr_tier_selection.py` shadow logic, the Windows
parent-package rule, and `ci_hub_select.py` heuristics. The 50% full-mode
fallback and 100% median selection are properties of file-granularity planning
with whole-tree invalidation; nodeid TIA with per-test closures does not have
them.

### 3.5 Change 5: content-addressed per-nodeid result cache (CAS)

**Key.** Each nodeid result is cached under:

```text
(nodeid,
 transitive dependency closure hash,
 env fingerprint,
 verifier version)
```

- **Transitive dependency closure hash**: hash of the sorted `(path,
  content_hash)` pairs for every file in the nodeid's observed closure
  (section 3.4), plus the nodeid's own test file content. Changing an
  unrelated file does not move the key; changing a touched file does. This is
  what the current whole-tree reuse key (1.7% hit rate) cannot express.
- **Env fingerprint**: interpreter and toolchain versions, OS, scrubbed
  environment allowlist digest (section 3.2), and the `meta` record's runner
  version. A result produced under a different environment is a different
  cache entry, never a silent hit.
- **Verifier version**: engine and plugin build identifiers. Killing a buggy
  verifier generation invalidates its entries in bulk.

**Store.** Local: the daemon's indexed SQLite store (section 3.1), keyed by
the tuple with results stored as the JSONL event stream plus log digests.
Shared: the Hub SQLite store, written only by the Verifier Principal (section
3.2), diffable and auditable like every other Hub table. Cache entries carry
the signing key id and generation (section 3.2) so a Hub-side entry can be
verified without trusting the submitting host.

**Write policy: hermetic-only writes.** An entry is stored only when the run
was hermetic (section 3.2 snapshot, scrubbed env, base-pinned checks). A
non-hermetic run still produces a receipt for the local gate, but writes no
cache entry. A **non-hermetic detector** flags tests that escape hermeticity
(network egress, writes outside the snapshot, reads of absolute paths outside
the closure, dependence on wall clock or randomness without a seed): their
entries are marked volatile and never served as hits. Detection is
conservative: ambiguous tests are volatile, and volatility is sticky until a
nightly audit clears them.

**Escape audits.** A nightly job re-runs a sample of cache hits (and 100% of
hits for changed-line-gated paths, section 3.6) under full hermetic execution
and compares outcomes. A mismatch (cached pass, fresh fail) is an escape: the
entry and its closure siblings are purged, the nodeid is forced volatile, and
the escape is reported on the epic. This mirrors the canary in section 3.4 and
shares its budget. The cache is an optimization with an audit, never a trust
root: required CI on the head commit still recomputes the full suite in the
merge queue (section 6, Phase 4 keeps this until escape rates are measured
over a full quarter).

**Expected effect.** With per-nodeid closure keys, a one-file change
invalidates only the nodeids that touch that file. Local reuse should move
from 1.7% toward the fraction of the suite untouched by a typical change
(measured in Phase 3; exit gate in section 6).

### 3.6 Change 6: signal upgrades

Four additions ride on the protocol and cache above; none requires new
infrastructure beyond sections 3.1 to 3.5.

1. **Changed-line coverage gate.** From the `covered` payload (section 3.3), a
   PR's changed lines must meet a coverage floor (proposed: 80% of changed
   executable lines covered by selected tests, waivable per path in
   base-pinned policy). This replaces the current proxy signals (plan coverage
   counts files, not lines; `deselected == 0` checks command shape, not
   coverage). The gate reports uncovered changed lines by name in the PR, so
   the fix is "add or extend a test here", not "run more tests".
2. **Budgeted diff-targeted mutation testing.** On changed lines only, with a
   fixed compute budget (proposed: 10% of PR CI runner-minutes), the engine
   applies small mutations (operator flips, boundary shifts) to changed code
   and requires the selected tests to kill them. Budget-exhausted mutations
   are reported as unscored, never as passed. This targets the failure mode
   where tests execute a line but assert nothing about it, which coverage
   alone cannot see.
3. **Flake quarantine SLO.** Using retry lineage (section 3.3), a nodeid that
   fails intermittently is quarantined automatically: it still runs, its
   failures file an issue and do not block, and its pass results do not count
   toward the changed-line gate until de-quarantined by a clean streak
   (proposed: 50 consecutive passes) or a fix. SLO: quarantined nodeids under
   2% of the suite; any nodeid quarantined over 30 days is deleted or fixed,
   by policy. This replaces today's manual allowlist, in which 39.6% of
   Windows summed seconds are spent on allowlisted failures that nobody is
   removing ([windows-tail.md](../adaptive-ci/windows-tail.md#where-wall-time-goes)).
4. **Structural held-out check injection.** Implements the mechanism of
   [held-out-checks.md](held-out-checks.md) structurally rather than by
   convention: held-out check sets live outside the worktree (separate store
   or Hub table readable only by the Verifier Principal), injected into the
   hermetic snapshot at review time by the engine, never visible to the
   working agent during development. Results are recorded as a third fact at
   closeout (held-out proposal option 5), signed by the Verifier Principal,
   with per-case detail withheld from the author per that proposal's open
   question 2. The engine makes the separation a property of custody
   (section 3.2) instead of reviewer discipline.

### 3.7 Change 7: parallel DAG, CI critical-path split, runners

**Local: `verify-focused` becomes a DAG.** The current script is a serial
list (`ruff`, `format --check`, `mypy`, four snapshot checks, ratchet test,
pytest) with a 5.1 to 5.3 s floor, mypy alone 4.17 s. Under the daemon, these
become DAG nodes keyed like cache entries (section 3.5): lint and type nodes
run in parallel and cache by input closure; pytest runs sharded by duration
(section 3.3). The floor becomes the critical path (one lint node plus
incremental mypy), not the sum. Target: under 2 s when fully cached, under
6 s cold on a warm daemon (exit gate, Phase 1).

**CI: split the Hub critical path.** The `hub (Rust stable)` job at 812 to
1,063 s is the wall-clock floor for every PR and merge-queue run
([after-ci-2026-11-13.md](../adaptive-ci/after-ci-2026-11-13.md#pull_request)).
Split it:

- **Rust vs Python Hub jobs.** The Rust engine build/test and the Python Hub
  client tests become independent jobs; neither waits for the other, and
  `ci-gate` requires both.
- **`cargo nextest`.** Replace `cargo test` for the Hub workspace: nextest's
  parallelism and per-test process isolation routinely halve wall time on
  multi-crate workspaces, and its JUnit output maps directly onto the section
  3.3 protocol. The duplicated 1.85.0/stable matrix legs build once and test
  twice (build artifacts shared, nextest profiles per toolchain).
- **Python shards by duration.** Shard balancing uses persisted per-nodeid
  durations (section 3.3) instead of file-count heuristics, in CI as locally.

**Windows: fix selection, then the tail.** With TIA (section 3.4) the
parent-package explosion (284 files from 2 modules) is replaced by observed
closures: `brigade.cli` dispatch paths are selected because coverage proves
the tests reach the changed leaf, not because they import the package.
Duration-weighted sharding (section 3.3) replaces the current weight table.
The allowlist is drained by the quarantine SLO (section 3.6), with the twelve
always-passing files named in [windows-tail.md](../adaptive-ci/windows-tail.md#where-wall-time-goes)
as first removals. The 49% of Windows minutes burned in later-canceled runs is
addressed CI-side (concurrency groups cancel superseded PR runs promptly;
the jobs themselves get shorter, so less is burned when they do).

**`brigade-trusted` self-hosted runners.** Promote the trusted runner pool to
the default for merge-queue and held-out lanes: self-hosted runners are where
the Verifier Principal, its signing keys and the pre-warmed daemon and cache
live (section 3.2). Untrusted PR code never executes check definitions on
these runners; they execute base-pinned checks against hermetic snapshots.
The split is by custody, not by convenience: hosted runners remain the
fallback when the pool is unavailable, with verdicts recorded at a lower
custody class (section 4).

## 4. Threat model and cache-poisoning mitigations

**Assets.** The verdict (`evaluate` output), the receipt store, the CAS
(section 3.5), the signing keys, and the policy definitions (required-check
declaration, ownership rules, quarantine list).

**Actors.** (a) The working agent, untrusted: it writes the change and its
tests, and on a single-user host it may share an OS account with local state
([held-out-checks.md](held-out-checks.md#who-owns-them-and-where-they-live)).
(b) A malicious or compromised PR author, untrusted until review. (c) A
compromised CI runner. (d) An honest-but-curious cache contributor whose
environment differs from the consumer's.

| Threat | Surface today | Mitigation in this architecture |
| --- | --- | --- |
| Agent edits the command that judges it | Declared command runs from the working tree; gate never compares with base ([verify-gate.md](../verify-gate.md#limits)) | Base-pinned check definitions executed from control snapshot (3.2); working-tree copies never executed |
| Agent forges or rewrites receipts | Local files, gate does not authenticate; signing keys in worktree ([independent-rerun.md](independent-rerun.md#the-gap)) | Verifier Principal writes and signs; Ed25519 keys outside worktree; store is indexed SQLite under daemon custody, not loose JSON (3.1, 3.2) |
| Agent uses a narrow selector to satisfy the gate | Plan coverage off: any selector with one pass counts ([verify-gate.md](../verify-gate.md#limits)) | Engine constructs nodeid selection itself (3.4); there is no user selector to narrow. Verdict core requires plan satisfaction from events, not argv shape (3.1, 3.3) |
| Agent deletes the test that would catch the regression | Deleting the only importing test removes it from the plan ([verify-gate.md](../verify-gate.md#limits)) | TIA closures are observed history, not current-tree imports (3.4); deleting a test file does not delete its closure record, and the changed-line gate (3.6) flags newly uncovered lines |
| Cache poisoning: false pass served for changed code | No per-nodeid cache exists; whole-tree reuse is the only (1.7%) path | Closure-hash keys (3.5): changed touched-file changes the key. Hermetic-only writes; non-hermetic detector marks volatile entries unservable |
| Cache poisoning: env mismatch served as hit | Receipts record no interpreter/OS ([independent-rerun.md](independent-rerun.md#what-it-records) item 4) | Env fingerprint in every key (3.5); mismatch is a miss by construction |
| Cache poisoning: attacker with Hub write plants entries | Hub store new in this design | Entries signed by Verifier Principal key with generation (3.2, 3.5); unsigned or wrong-generation entries rejected at read; nightly escape audit (3.5) bounds dwell time |
| Stale policy resurrected from restored store | n/a today (no generation binding) | Generation-bound publication exactly as `verifier.rs` does for memory principals (3.2); superseded generations flagged, hub-generation advancing holds writes |
| Runner lies about results | stdout regex trusts the runner's prose (2.5) | JSONL events from in-tree plugin under Verifier Principal process tree; engine cross-checks collection vs. event counts (3.3) |
| Flake laundering: rerun until green | Manual reruns invisible to gate | Retry lineage in protocol; quarantine SLO counts flakes against the nodeid, not the run (3.3, 3.6) |
| Held-out set leaked to author | Convention only ([held-out-checks.md](held-out-checks.md#who-owns-them-and-where-they-live)) | Custody separation: readable only by Verifier Principal, injected at review, withheld detail (3.6) |

**Residual risks, stated honestly.**

- On a single-user host where the agent and the Verifier Principal share an
  OS account, custody separation is procedural, not cryptographic. The tracked
  docs already state this limit for local state
  ([outcome-scoring.md](../outcome-scoring.md#owner-review)); this architecture
  does not repeal it. It does make the limit visible: verdicts carry a custody
  class (`verifier-distinct`, `verifier-same-host`, `verifier-same-account`),
  and merge policy may require the higher classes for protected paths.
- The daemon is a new privileged component. It must be small, must never
  execute snapshot-provided code as itself, and its snapshot materialization
  must treat the tree as hostile input (path traversal, symlink escapes,
  oversized files). These are Phase 1 review requirements, not afterthoughts.
- TIA under-selection is a correctness risk, bounded by the canary, the
  nightly full run and the escape-rate exit gates (3.4, 6). If escape rates
  do not meet gate, TIA stays in shadow and selection remains conservative.
  The architecture makes that fallback a configuration change, not a rewrite.

## 5. Deletions / retirement map

Each row names the legacy file or mechanism, the phase that retires it
(section 6), and what replaces it. "Retired" means deleted, not deprecated:
dead verification code is a dual-maintenance liability with security surface.

| Legacy artifact | Retired at | Replaced by |
| --- | --- | --- |
| `src/brigade/work_cmd/verify_required.py` file-level planner (AST plan, 20-file selective cap, full-plan fallback) | Phase 2 | Nodeid TIA in `engines/verify` (3.4) |
| `src/brigade/work_cmd/verify_receipt_details.py` `pytest_outcomes` stdout regex parser | Phase 1 | JSONL protocol events (3.3) |
| Argv-prefix matching and wrapper-recognition apparatus in `verify_push.py` / `verify_gate.py` (eight wrapper layers, alternate-spelling and mention heuristics, indeterminate verdicts for ambiguous invocations) | Phase 1 | Engine-constructed argv from base-pinned plan; shared `evaluate` core (3.1, 3.2) |
| Directory-of-receipts store (`.brigade/work/verify-*` JSON files, 128-file scan cap, `push-gate prune` retention machinery) | Phase 1 (projection reader kept through Phase 2) | Indexed SQLite receipt store in daemon (3.1) |
| Whole-tree receipt reuse (`reused_from` copying entire runs) | Phase 3 | Per-nodeid CAS (3.5) |
| `scripts/ci_test_selection.py`, `scripts/ci_selection_core.py` | Phase 2 | TIA-driven CI selection (3.4) |
| `scripts/pr_tier_selection.py`, `scripts/pr_tier_shadow.py` | Phase 2 | TIA + changed-line gate (3.4, 3.6) |
| `scripts/windows_affected_tests.py` parent-package rule and `scripts/windows_test_weights.json` weight table | Phase 2 (rule), Phase 1 (weights) | Observed closures (3.4); persisted durations (3.3) |
| `scripts/ci_hub_select.py` heuristics | Phase 2 | Ownership rules + TIA (3.4) |
| Serial `scripts/verify-focused` checklist | Phase 1 | Cached parallel DAG nodes (3.7) |
| Manual flake allowlist (`windows-affected` allowlist entries, incl. the twelve always-passing files) | Phase 3 | Quarantine SLO automation (3.6) |
| Twenty-file / full-plan fallback concept in `verify/required-check.json` consumers (`needs_plan_coverage` semantics) | Phase 2 | Nodeid plan satisfaction in `evaluate` (3.1); declaration schema v2 |

Explicitly **not** deleted: required CI on the exact head commit as suite
evidence; the merge queue rerun; `workflow-guard` protected paths; the push
gate as a UX surface (its evaluator is replaced, its install/status/report
commands remain).

## 6. Phased rollout and exit gates

Phases are sequential for custody changes (1 before 2 before 3) because each
depends on the previous one's custody guarantees. Phase 0 work (measurement)
can overlap Phase 1. A phase exits only when every gate passes on measured
data, recorded on epic [#3569](https://github.com/escoffier-labs/brigadestack/issues/3569);
a missed gate holds the phase, not the whole program.

### Phase 0: instrumentation (no behavior change)

Ship the measurement the rest of the RFC is judged by: per-nodeid duration and
closure recording in shadow mode on existing runs (protocol observers that do
not affect verdicts), Windows allowlist spend reporting, CI job-family timing
continuation of [after-ci-2026-11-13.md](../adaptive-ci/after-ci-2026-11-13.md).

Exit gates:

- Nodeid duration + closure coverage recorded for at least 95% of test
  executions over a 7-day window.
- Baseline dashboards for every figure in section 2 reproducible from stored
  data (not ad-hoc scripts).

### Phase 1: daemon, protocol, shared verdict core (shadow verdict)

Deliver change 1 and change 3 in shadow: `engines/verify/` daemon with
stat-cached snapshot and indexed store; JSONL protocol for Python and Rust
runners; `evaluate(plan, evidence)` in Rust. The Python gate keeps deciding;
the Rust core's verdict is computed and compared, not obeyed. `verify-focused`
gains its DAG form behind the existing script interface.

Exit gates:

- Daemon snapshot + plan latency under 100 ms warm for a one-file edit
  (baseline: 1.1 to 1.5 s AST rebuild, 31+ Git spawns, 3 to 4 whole-tree
  hashes).
- `verify-focused` DAG: under 2 s fully cached, under 6 s cold on a warm
  daemon (baseline: 5.1 to 5.3 s serial floor before any test work).
- Shadow verdict agreement with the Python gate at 100% on non-indeterminate
  cases over 7 days; every disagreement triaged on the epic.

### Phase 2: TIA selection and custody cutover

Deliver change 2 and change 4. The Verifier Principal takes custody of
receipts and signing keys; policy and check definitions execute from the base
snapshot only. TIA replaces all five selectors (section 5) for local and CI
selection, with the legacy selectors deleted in the same phase (shadow
comparison for one release first). CI splits the Hub job and adopts
`cargo nextest` (change 7, CI half).

Exit gates:

- Escape rate: under 0.1% of nightly full-run failures were not selected by
  TIA, over 14 consecutive days (canary + nightly audit, 3.4).
- Median selection rate under 40% of nodeids for typical PRs (baseline: 100%
  median, 50% full-mode fallback).
- PR CI median wall under 9 min and merge-queue median under 10 min
  (baselines: 13.3 / 16.2 min PR median/p90; 14.1 min merge median), with
  `hub (Rust stable)` leg under 400 s via nextest and split jobs.
- Windows: zero parent-package-only selections over 14 days; allowlisted-failure
  share of summed seconds under 10% (baseline: 39.6%).

### Phase 3: CAS and signal upgrades

Deliver change 5 and change 6. Per-nodeid CAS replaces whole-tree reuse
locally and on the Hub; hermetic-only writes and the non-hermetic detector go
live; nightly escape audits run. Changed-line gate, mutation budget, flake
quarantine SLO and held-out injection ship behind policy flags in
`verify/required-check.json` v2.

Exit gates:

- Local cache hit rate at least 50% of nodeid executions on repeat runs
  (baseline: 1.7% whole-run reuse).
- Escape audits: zero confirmed cache escapes in 30 days, or every escape
  purged and detector-tuned with the incident recorded on the epic.
- Quarantined nodeids under 2% of suite; no nodeid quarantined over 30 days
  without a fix-or-delete decision.
- Changed-line gate live on protected paths with measured waiver rate under
  10%.

### Phase 4: consolidation and trust promotion

Deliver the remainder of change 7: `brigade-trusted` pool is the default for
merge-queue and held-out lanes; custody classes (section 4) become merge
policy inputs for protected paths. Re-evaluate the one standing
conservatism: merge queue still recomputes the full suite rather than
trusting CAS hits. That is revisited only on a quarter of clean escape data.

Exit gates:

- Merge queue median wall under 8 min at equal or better failure-detection
  (no increase in post-merge breakage over the Phase 3 quarter).
- At least 90% of merge-queue and held-out executions run under
  `verifier-distinct` custody.
- Section 5 deletions verified complete: no legacy artifact remains in tree;
  `git grep` for each retired symbol returns nothing outside history and
  this RFC.

## 7. Decisions needed from the maintainer

This RFC proposes; these are the choices it cannot make itself.

1. Adopt the Verifier Principal custody model (change 2), including its
   single-user-host residual limit, or require distinct-account custody from
   Phase 2? (Affects gate strictness in section 4.)
2. Adopt nodeid JSONL as the canonical runner contract, accepting lock-in of
   the event vocabulary, or prototype it against one runner first?
3. Approve TIA replacing all five selectors at Phase 2, with the 0.1% escape
   gate as the safety condition, or extend shadow selection by one phase?
4. Set the signal budgets: changed-line floor (proposed 80%), mutation budget
   (proposed 10% of PR runner-minutes), quarantine SLO (proposed 2% / 30 days)?
5. Keep merge-queue full recomputation through Phase 4 (proposed), or allow
   CAS-served merge runs earlier on escape data?
6. Promote `brigade-trusted` to default for merge-queue and held-out lanes,
   accepting self-hosted capacity risk, or stage the promotion by lane?

## 8. Open questions

- What is the measured TIA escape rate during Phase 2 shadow, in particular
  for `brigade.cli` dispatch paths where static edges are weakest?
- Does `llvm-cov` per-test attribution survive nextest's process-per-test
  model at Hub scale without unacceptable overhead?
- What daemon IPC trust boundary is acceptable on Windows, where the
  sidecar-directory sync trick in `verifier.rs::publish` does not apply?
- How are CAS entries garbage-collected across verifier-version upgrades
  without a flag day?
- Should held-out results (change 6.4) block merge, or inform review, per
  [held-out-checks.md](held-out-checks.md#open-questions) question 1? This RFC
  takes no position; custody makes either enforceable.

## References

- Epic: [#3569](https://github.com/escoffier-labs/brigadestack/issues/3569)
- [verification-receipt-format.md](verification-receipt-format.md);
  [independent-rerun.md](independent-rerun.md);
  [held-out-checks.md](held-out-checks.md)
- [verify-gate.md](../verify-gate.md); [verify-ci.md](../verify-ci.md);
  [verify-required.md](../verify-required.md)
- [after-ci-2026-11-13.md](../adaptive-ci/after-ci-2026-11-13.md);
  [windows-tail.md](../adaptive-ci/windows-tail.md)
- `engines/hub/src/memory/verifier.rs` (Verifier Principal pattern);
  `engines/code-graph/` (static edges)
- [control-crosswalk.md](../control-crosswalk.md) (integrity boundary);
  [attestation-receipt-digests.md](../attestation-receipt-digests.md)
