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

## Honest trust boundary

Kani is bounded model checking. In the default `bounded_code` tier, `PROVED`
means Kani found no failed/undetermined/unreachable check within the declared
unwind bounds, stubs, assumptions, and solver result, with required checks
enabled. It is not a proof about unbounded inputs, production I/O or runtime
environment beyond those assumptions. Receipts surface observed bounds, stubs,
assumptions and any policy violations.

## Agent protocol

The bundled `proof-engineer` skill enforces:

- edit only `impl_globs`, never `spec_globs`, `build_config_globs`, or the policy;
- never add `#[cfg(kani)]`, `kani::assume`, `kani::any`, `#[kani::stub]`,
  reduced `#[kani::unwind]` bounds, or permissive flags to force a pass;
- verify through `brigade proof check`, respect budgets, stop on caps;
- emit `SPEC_CHALLENGE` with witness evidence when a harness looks wrong;
- on `UNPROVED`/`TIMEOUT`, emit a structured handoff with `target_id`,
  `repro_cmd`, `failed_checks_or_goals`, `observed_bounds_and_assumptions`,
  `tried_fixes_and_failures`, and `next_hypothesis`.

## Limits of v1

- No custom proof assistant or kernel inside Brigade.
- No Lean 4 adapter yet; no Rattle/AnTT in core.
- Weakening a satisfied postcondition and still passing is valid mathematical
  behavior; postcondition weakening is prevented by `spec_globs` locking and
  human diff review, not mutation testing.
- Bounded checks can still be vacuous or disconnected; treat specs as review
  artifacts and surface assumptions loudly.
