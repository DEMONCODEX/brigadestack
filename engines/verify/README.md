# Brigade Verify Engine (`engines/verify`)

Phase 1A of epic #3569: a shadow-mode incremental test planner and SQLite
receipt index in Rust, alongside `engines/hub/` and `engines/code-graph/`.
Design source: `docs/proposals/verify-engine-architecture.md` (RFC sections
3.1, 3.4, and the Phase 1 gate in section 6).

## Status: shadow mode only

This crate computes plans and compares them against ground truth. It does
not run tests, does not produce verdicts, and does not replace any legacy
selector. The Python gate keeps deciding until the RFC Phase 1/2 exit gates
pass on measured data. Retiring the five legacy selectors is later work,
gated on the escape-rate measurements this crate exists to produce.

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

## CLI

```text
brigade-verify plan \
  --changed src/brigade/foo.py,tests/test_foo.py \
  --dynamic dynamic-edges.json \
  --static-affected code-graph-affected.json \
  --known known-nodeids.txt \
  --ownership ownership.json

brigade-verify shadow <same plan flags> \
  --legacy legacy-selection.txt \
  --ground-truth nightly-failures.txt
  # exit 3 iff the new planner escaped a ground-truth failure
  # (2 is clap's usage-error code and is never produced for an escape)

brigade-verify receipt --db .brigade/verify/receipts.db put \
  --id plan-1 --head <sha> --status planned --payload-file plan.json
brigade-verify receipt --db .brigade/verify/receipts.db get --id plan-1
brigade-verify receipt --db .brigade/verify/receipts.db list --head <sha>
```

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

## What remains after Phase 1A

- Daemon (`brigade-verify serve`) with stat-cached snapshot (RFC Phase 1/4).
- Structured per-nodeid JSONL runner protocol and the shared `evaluate`
  verdict core (RFC Phase 1); this crate has no verdict path at all.
- Hermetic snapshot execution and Verifier Principal signing (RFC Phase 2).
- Per-nodeid CAS result cache and changed-line/mutation/quarantine signals
  (RFC Phase 3).
- Wiring shadow runs into nightly CI so escape rates are measured over
  14 consecutive days, then retiring the five legacy selectors (RFC
  Phase 2 exit gate). This slice adds path-filtered `verify-engine-*` CI
  jobs (MSRV check, build/test on Linux, test on Windows) to `.github/workflows/ci.yml`;
  nightly shadow measurement is the follow-up.
- A per-nodeid static-edge exporter in `engines/code-graph` would remove
  the file-part mapping approximation used for its `affected` report.

## Build and test

```text
cargo test --manifest-path engines/verify/Cargo.toml --locked
cargo clippy --manifest-path engines/verify/Cargo.toml --all-targets -- -D warnings
```
