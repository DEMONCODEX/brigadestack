# Proof Engineering pack

Brigade's Proof Engineering pack is an optional high-assurance layer around external
proof checkers. Brigade does not prove programs itself; it locks claims and build
configuration, records checker-native receipts, gates stale or policy-violating
results, and gives agents a disciplined loop for proof work.

The first supported checker is **Rust + Kani** (bounded model checking, trust
boundary `bounded_code`). Lean 4 is planned as a second checker; Rattle/AnTT
remains an optional future adapter and is not a core dependency.

## Quick start

1. Commit a tracked `.brigade/proof-policy.json` in a Rust repo. It pins:

   - checker name/version, Rust toolchain and `rust-toolchain.toml`;
   - locked `spec_globs` (proof harness files) and `build_config_globs`
     (`Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/config.toml`, `build.rs`);
   - editable `impl_globs`;
   - `required_targets` (harness IDs, package, spec file, unwind bounds, allowed
     stubs/assumptions);
   - required/forbidden Kani flags and budget limits.

   `.brigade/proof-policy.json` must be Git-tracked. `.brigade/proof/` is local
   runtime evidence and stays ignored.

2. Install the skill for your harnesses:

   ```bash
   brigade skills install proof-engineer --target all
   ```

3. Check one harness (or omit the target ID to check all required harnesses):

   ```bash
   brigade proof check balance_never_underflows --target .
   ```

   The receipt is written under `.brigade/proof/runs/<run-id>/receipt.json`
   with SHA-256 digests and an optional local HMAC signature. Output prints
   `TRUST BOUNDARY:` and `ASSUMPTIONS:` before `STATUS:`.

4. Inspect results and health:

   ```bash
   brigade proof show latest --target .
   brigade proof runs --target . --json
   brigade proof doctor --target .
   brigade receipts verify --target .
   ```

   `proof doctor` checks policy validity/tracking, gitignore hygiene, locked
   spec/build-config/policy files against a trusted base ref, toolchain pins
   (use `--offline` to skip version probes), and receipt freshness. When a proof
   policy is present, `brigade doctor`, `brigade work doctor`, and
   `brigade work closeout` surface the same findings; workspaces without a
   policy see no extra checks or closeout blockers.

5. Gate a PR or closeout:

   ```bash
   brigade proof gate --target .
   brigade proof gate --target . --verify-fresh --format markdown
   brigade proof gate --target . --format markdown --summary-out "$GITHUB_STEP_SUMMARY"
   ```

   `--summary-out` atomically writes the markdown trust summary even when the
   gate fails. Install the safe GitHub Actions PR gate template (read-only
   permissions, full-history checkout, no Cargo `target/` cache):

   ```bash
   brigade proof ci-init --target .
   ```

   The gate fails closed unless every required target has a fresh `PROVED`
   receipt matching the current Git tree, policy/spec/build-config/impl digests,
   and receipt integrity. Editing a locked harness or config is a
   `POLICY_VIOLATION`. Editing implementation code invalidates prior receipts
   until the target is checked again.

6. Run isolated sanity checks (reachability/non-vacuity, false-control probe,
   and optional body-break mutation):

   ```bash
   brigade proof sanity balance_never_underflows --target .
   brigade proof sanity --target . --strict
   brigade proof sanity balance_never_underflows --body-target src/ledger/mod.rs::Account::debit --target .
   ```

   `proof sanity` copies the repository to a filtered temporary directory
   (skipping top-level `.git`, `target`, `.brigade/proof`, `node_modules`, and
   `.venv`, rejecting symlinks that escape the repo root, and forcing
   `CARGO_TARGET_DIR` inside the temp directory) so the real working tree and
   Cargo build directory are never mutated. It probes `cargo kani` and `rustc`
   first so missing toolchains exit `2` before copying.

   Each target runs up to three checks: baseline reachability/non-vacuity
   (`PROVED`, non-zero checks, zero unreachable, reach checks enabled), a
   false-control probe (injecting `assert!(false, ...)` via a closure wrap and
   requiring `VERIFICATION:- FAILED`), and body-break mutation when
   `sanity.body_target` or `--body-target` is set (replacing the implementation
   body with a sentinel panic, or `loop {}` for `#[kani::should_panic]`
   harnesses, and requiring `VERIFICATION:- FAILED`). Use `--strict` to turn a
   missing `body_target` into `SANITY_FAIL`, and `--keep-temp` to preserve the
   temp directory for inspection (its path is printed to stderr).

   Sanity runs write sealed receipts with `receipt_kind: "sanity"` and status
   `SANITY_PASS` / `SANITY_FAIL` (or `TIMEOUT` / `POLICY_VIOLATION`).
   `brigade proof gate`, `brigade proof doctor`, and `brigade work closeout`
   ignore `sanity` receipts so a `SANITY_PASS` never shadows a `PROVED` check
   receipt; `brigade proof show`, `brigade proof runs`, and
   `brigade receipts verify` still inspect and verify them.

7. Challenge a broken or overly restrictive locked harness instead of editing it:

   ```bash
   brigade proof challenge balance_never_underflows \
     --summary "Harness rejects a valid zero-fee transfer" \
     --witness-cmd "cargo test --lib test_zero_fee_transfer" \
     --target .
   ```

   This records a `SPEC_CHALLENGE` receipt (witness output logs included), drafts
   a structured handoff, leaves locked files untouched, and blocks the gate
   until a human reviews and re-pins the policy/harness.

## Lean 4 adapter (deductive theorem proving)

Brigade also supports Lean 4 (`checker.name: "lean4"`) through the same
`brigade proof check`, `brigade proof gate`, `brigade proof doctor`,
`brigade proof show/runs`, and `brigade proof challenge` commands using
additive fields in `.brigade/proof-policy.json` and `brigade.proof_receipt.v1`.

### Policy shape for Lean 4

- `checker.name`: `"lean4"` with `pinned_version` (for example `"4.14.0"`),
  `toolchain_file` (`"lean-toolchain"`), and optional
  `kernel_recheck: {"tool": "lean4checker", "required_for_gate": false}`.
- `trust_boundary`: `"abstract_model"` or `"deductive_code"` (`"bounded_code"`
  is reserved for Kani).
- Locked files: `spec_globs` (for example `Specs/**/*.lean`) and
  `build_config_globs` (`lean-toolchain`, `lakefile.lean`, `lakefile.toml`,
  `lake-manifest.json`). Editable files: `impl_globs` (for example
  `Proofs/**/*.lean`).
- Each target in `required_targets` specifies `module`, `declarations`,
  `expected_type_digests` (mapping each declaration name to the SHA-256 of its
  normalized pretty-printed Lean type signature), and optional `allowed_axioms`.
- `assumptions` specifies `allowed_axioms` (typically `["propext",
  "Classical.choice", "Quot.sound"]`) and optional `allow_native_decide`
  (default `false`).

### Kernel-native soundness enforcement

`brigade proof check` runs `lake build <Module>` (with `shell=False`, sanitized
environment, and timeout; preceded by `lake clean` when `--clean` or
`clean_build_for_gate` is set), then writes a deterministic `audit.lean`
introspection script into the run directory (hashed into `digests.logs`) and
runs `lake env lean <audit.lean>`.

Even when `lake build` exits `0`, the adapter forces `POLICY_VIOLATION` on:

- missing required declarations or normalized declaration type-signature digest
  drift (catching imported non-spec definition drift);
- `sorryAx` (including macro-generated `sorry`);
- `Lean.ofReduceBool` or `Lean.trustCompiler` (`native_decide`) unless
  `assumptions.allow_native_decide: true`;
- any transitive axiom reported by `Lean.collectAxioms` outside
  `allowed_axioms`;
- `@[implemented_by]` or `@[extern]` declarations in transitive dependencies
  (checked via Lean kernel metadata plus secondary source scanning);
- pinned Lean / `lean-toolchain` version mismatch.

### Optional external kernel replay (`lean4checker`)

When `checker.kernel_recheck.required_for_gate` is `false` (default),
`brigade proof doctor` warns if `lean4checker` is absent and `proof gate` does
not fail solely because it is absent. When `required_for_gate` is `true`,
`proof check`, `proof doctor`, and `proof gate` fail closed unless
`lake env lean4checker <Module>` succeeds with exit `0`, recording its command
and logs in the sealed receipt.

`brigade proof sanity` is currently Kani-only and exits `2` with an explicit
error on Lean 4 policies.

## Policy bootstrap and intentional re-pin

By default, `brigade proof check`, `brigade proof gate`, and `brigade proof doctor`
enforce strict locks against `--policy-base`: any edit to `.brigade/proof-policy.json`,
`spec_globs`, or `build_config_globs` fails closed as a `POLICY_VIOLATION`.

Two explicit, review-gated lock modes handle first-time adoption and intentional
human re-pins without weakening strict checks on normal PRs:

- **First-time bootstrap (`--allow-bootstrap`)**: permitted *only* when the base
  ref lacks `.brigade/proof-policy.json`. Requires a clean committed worktree
  (`--allow-dirty` is rejected), a tracked non-symlinked `.brigade/proof-policy.json`,
  and that every locked file differing from `--policy-base` is newly added and
  committed (pre-existing base locked files such as `Cargo.toml` must not be
  modified or deleted). If the base ref already has `.brigade/proof-policy.json`,
  `--allow-bootstrap` fails closed with `bootstrap_not_allowed`. Passing runs
  record `bootstrap: true`, `lock_mode: "bootstrap"`, and `changed_locked_files`
  on receipts and gate reports.
- **Intentional human re-pin (`--allow-repin`)**: opt-in flag for maintainer-reviewed
  policy, harness, or build-config updates when the base ref already has a policy.
  Never a default, mutually exclusive with `--allow-bootstrap`, still fails closed
  on missing, stale, tampered, or non-`PROVED` receipts, marks `proof doctor`'s
  lock check as `MANUAL` (human review required), and surfaces every changed
  locked file in receipts, JSON/text output, and Markdown gate summaries.

The workflow template generated by `brigade proof ci-init`
(`src/brigade/templates/proof/proof-gate.yml`) checks whether
`origin/${BASE_REF}:.brigade/proof-policy.json` exists via `git cat-file -e` and
passes `--allow-bootstrap` *only* when the base branch lacks a policy. Once the
base branch has a tracked policy, CI stays strict unless an admin or maintain
applies the `proof-repin-approved` label to the current PR head. Approval is
bound to that fresh `labeled` event: the workflow checks the actor's repository
role before enabling `--allow-repin`, and any later push (`synchronize`) or
removal of the `proof-repin-approved` label reruns the strict gate. Unrelated
label changes on the same head preserve a live maintainer approval by
re-deriving it from the PR timeline bound to the current commit. To re-approve
a new head, remove and re-apply the label after review. Locally, maintainers can run
`brigade proof check --policy-base origin/main --allow-repin` and
`brigade proof gate --policy-base origin/main --allow-repin` during review.

## Path-scoped audit allowances (`assumptions.audit_allowances`)

Policies can keep broad `impl_globs` (for example `engines/memory/src/**/*.rs`)
while explicitly allowing pre-existing audited findings on specific paths via
additive `assumptions.audit_allowances` entries (compatible with `schema_version: 1`):

```json
"assumptions": {
  "allow_unsafe_in_impl": false,
  "audit_allowances": [
    {
      "rule": "unsafe_in_impl",
      "paths": ["engines/memory/src/fsio.rs", "engines/memory/src/search_log.rs"],
      "reason": "Pre-existing POSIX wrappers outside verified targets."
    }
  ]
}
```

- Supported Kani rules: `unsafe_in_impl`, `cfg_kani_in_impl`,
  `kani_assume_in_impl`, `path_or_include_in_impl`.
- Supported Lean 4 rules: `implemented_by_in_impl`, `extern_in_impl`.
- Default remains fail closed: any matching finding outside the listed `paths`
  still forces `POLICY_VIOLATION`. Traversal globs (`..`), absolute paths, and
  whole-repository wildcards (`**/*`, `**/*.rs`, `*`) are rejected at policy load.
- Configured allowances are surfaced in `brigade proof doctor` (`proof: audit-allowances`)
  and gate reports; applied allowances are recorded with file/line location and
  reason in sealed receipts (`applied_audit_allowances`) and Markdown summaries.

## Repository dogfood pilot

This repository tracks `.brigade/proof-policy.json` for two Rust kernel pilots
in the `brigade-memory` crate with broad `impl_globs` (`engines/memory/src/**/*.rs`)
and path-scoped `unsafe_in_impl` allowances restricted to the pre-existing POSIX
wrappers in `engines/memory/src/fsio.rs` and `engines/memory/src/search_log.rs`:

1. **`engines/memory/src/recall.rs::clamp_limit`** (`recall_limit_bounds`,
   `recall_limit_monotonic`, `recall_limit_fixed_points`): bounds, monotonicity,
   and fixed-point/idempotence over arbitrary `usize` inputs.
2. **`engines/memory/src/pytime.rs` calendar math**
   (`pytime_civil_days_roundtrip`, `pytime_days_civil_roundtrip`,
   `pytime_civil_days_next_day_step`): proleptic Gregorian calendar bijection and
   strict `+1` next-day adjacency across leap years, century/400-year boundaries,
   month/year rollovers, and negative/positive eras (`-4000-01-01..=9999-12-31`,
   including the full ISO-8601 range) for `days_from_civil`, `civil_from_days`,
   and `days_in_month`.

The policy locks `engines/memory/src/kani_proofs.rs`, the root/crate manifests,
Cargo lock/config, and `proof-rust-toolchain.toml`.

```bash
brigade proof check --target .
brigade proof sanity --target .
brigade proof gate --target . --policy-base origin/main
brigade proof doctor --target .
```

`brigade proof ci-init --target .` installs the safe PR workflow template
(`.github/workflows/proof-gate.yml`), which automatically enables
`--allow-bootstrap` on first-time policy adoption and stays strict thereafter.

## Honest trust boundary

- **Kani (`bounded_code`):** bounded model checking. `PROVED` means Kani found
  no failed/undetermined/unreachable check within the declared unwind bounds,
  stubs, assumptions, and solver result, with required checks enabled. It is not
  a proof about unbounded inputs, production I/O, or runtime behavior beyond
  those assumptions.
- **Lean 4 (`abstract_model`):** deductive proof over a Lean 4 mathematical or
  state-machine model. `PROVED` means the Lean kernel checked the required
  declarations with pinned type signatures and only allowlisted axioms, with no
  `sorryAx`, `@[implemented_by]`, or `@[extern]`. It does **not** verify
  separate Rust/C/Go production code or compiler lowering.
- **Lean 4 (`deductive_code`):** deductive proof over Lean 4 code that is
  itself the executed implementation (or verified extraction boundary). Still
  excludes unverified FFI/runtime/OS layers outside the Lean kernel.

Receipts surface observed bounds, stubs, assumptions, axioms, and any policy
violations.

## Agent protocol

The bundled `proof-engineer` skill enforces:

- edit only `impl_globs`, never `spec_globs`, `build_config_globs`, or the policy;
- never add `#[cfg(kani)]`, `kani::assume`, `kani::any`, `#[kani::stub]`,
  reduced `#[kani::unwind]` bounds, permissive flags, `sorry`, `native_decide`,
  custom axioms, `@[implemented_by]`, or `@[extern]` to force a pass;
- verify through `brigade proof check`, respect budgets, stop on caps;
- emit `SPEC_CHALLENGE` with witness evidence when a harness or spec looks wrong;
- on `UNPROVED`/`TIMEOUT`, emit a structured handoff with `target_id`,
  `repro_cmd`, `failed_checks_or_goals`, `observed_bounds_and_assumptions`,
  `tried_fixes_and_failures`, and `next_hypothesis`.

## Limits

- No custom proof assistant or kernel inside Brigade; no Rattle/AnTT in core.
- `brigade proof sanity` is currently Kani-only; Lean 4 policies fail clearly
  rather than running Kani mutation probes.
- Weakening a satisfied postcondition and still passing is valid mathematical
  behavior; postcondition weakening is prevented by `spec_globs` locking,
  declaration type-signature digest pinning, and human diff review.
- Bounded checks can still be vacuous or disconnected; treat specs as review
  artifacts and surface assumptions loudly.
