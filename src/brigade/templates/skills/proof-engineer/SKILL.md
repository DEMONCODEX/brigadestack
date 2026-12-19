---
name: proof-engineer
description: Use when verifying Rust code with Kani bounded model checking in a Brigade proof-policy repo - routes every proof claim through `brigade proof check` so a signed proof receipt exists, blocks harness/spec tampering and `cfg(kani)` shortcuts, and forces a structured handoff on stalls. Triggers on editing Rust under a proof policy, running `brigade proof check`, challenging a locked harness (`SPEC_CHALLENGE`), or hitting an `UNPROVED` / `TIMEOUT` stall.
---

# proof-engineer

A green checker exit code is not a proof receipt, and a proof receipt is only honest inside its declared trust boundary. This skill is the disciplined loop for Kani proof work: edit only implementation Rust, verify through Brigade so the result is bound to the live Git tree, policy, spec, build config, and implementation digests, challenge a locked harness with witness evidence instead of editing it, and preserve counterexamples and tried fixes in a structured handoff when a target stalls.

**Core principle:** the model never grades its own proof. Only a Brigade proof receipt (`brigade.proof_receipt.v1`) with a matching `producer_run_id` counts as verification. In the default `bounded_code` tier, `PROVED` means no counterexample was found within the declared unwind bounds, stubs, and assumptions, with unwinding assertions enabled - it does not mean bug-free, unbounded, or solver/compiler-trusted. Read the loud `TRUST BOUNDARY:` and `ASSUMPTIONS:` banner before the status, every time.

## When this applies

The repo is a proof-policy repo: a Git-tracked `.brigade/proof-policy.json` exists, or `brigade proof check --target .` runs against one. Install this skill across harnesses with `brigade skills install proof-engineer --target all` (or `--target <harness>`). If there is no `.brigade/proof-policy.json`, this skill does not apply and `brigade proof` stays inert - do not invent a policy, a harness, or flags to make one.

## The loop

### 1. Start: read the locked contract before editing

At the start of a work session, before deciding what to do:

```bash
brigade work brief --target .        # pending work, imports, warnings, suggested next command
```

Then read `.brigade/proof-policy.json` and note, for the target you will touch: its `id` and harness, `spec_globs`, `build_config_globs`, `impl_globs`, allowed unwind bounds / stubs / assumptions, trust boundary, and `budgets` (`per_target_timeout_seconds`, `max_agent_attempts`, `max_agent_steps`, `max_wall_clock_seconds`).

### 2. Edit only implementation code

Edit only implementation files under `impl_globs` (for example, `src/**/*.rs` excluding `spec_globs`). Never edit files matching `spec_globs`, `build_config_globs`, or `.brigade/proof-policy.json` - locked Kani harnesses/contracts, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/config.toml`, `build.rs`, and the policy itself change only in an explicit human-reviewed commit that re-pins the policy. Any such edit is a `POLICY_VIOLATION` and invalidates prior receipts, even if the checker exits 0.

### 3. Verify THROUGH Brigade, not raw

When you would run Kani to confirm a change, run it through Brigade so it records a signed receipt bound to the current tree:

```bash
brigade proof check <TARGET_ID> --target .    # e.g. brigade proof check balance_never_underflows --target .
```

This invokes the pinned checker (`cargo kani --exact --harness <HARNESS>` with `shell=False`), audits bounds/stubs/assumptions/flags and `impl_globs` backdoors, parses checker-native results, and writes a receipt under `.brigade/proof/runs/<run-id>/receipt.json`. Running `cargo kani` raw produces no receipt and no policy enforcement, so a raw green run is not a verification claim. Before opening a PR or closing out, the strict gate is `brigade proof gate --target .`; it fails closed on missing, stale, dirty, or policy-violating receipts.

A receipt is only fresh when `git.head`, `git.tree_fingerprint`, `policy_digest`, `spec_digest`, `build_config_digest`, and `impl_digest` all match the live repo. Any later edit to a harness, implementation file, Cargo/toolchain config, or policy immediately invalidates it - re-run `brigade proof check`, do not reuse the old verdict.

### 4. Challenge a locked spec instead of editing it (`SPEC_CHALLENGE`)

Stop editing implementation code when you have concrete witness evidence that a locked harness or contract is wrong, contradictory, overly restrictive, vacuous, or unachievable under its pinned bound - for example, a valid input triggers a contradictory harness assertion, or a required bound is too small for the real algorithm. Do not add `kani::assume` workarounds, do not weaken a postcondition, and do not burn attempts retrying implementation edits against a broken spec.

Run the challenge flow, with a reproducible witness command as evidence:

```bash
brigade proof challenge <TARGET_ID> \
  --summary "Harness rejects a valid zero-fee transfer due to a strict > 0 postcondition" \
  --witness-cmd "cargo test --lib test_zero_fee_transfer" \
  --target .
```

`brigade proof challenge` records a `SPEC_CHALLENGE` receipt (witness command, exit code, stdout/stderr logs, proposed spec delta) and drafts a structured handoff without mutating any locked harness or config file. `SPEC_CHALLENGE` never counts as `PROVED` in `brigade proof gate`. A human reviews the challenge, updates the harness and `.brigade/proof-policy.json` in an explicit commit, and re-opens the task.

### 5. Hand off a stall instead of forcing a green (`UNPROVED` / `TIMEOUT`)

Respect the policy's budgets: `budgets.max_agent_attempts`, `budgets.max_agent_steps`, and `budgets.max_wall_clock_seconds` (and the per-target timeout). Stop cleanly on cap. On a stall - `UNPROVED` or `TIMEOUT`, an unwinding-assertion failure, or an undetermined solver result - never commit a shortcut to look done. Emit a structured handoff via `brigade handoff draft --type workflow` (targeting `.claude/memory-handoffs/` or the active harness inbox), referencing the failing proof receipt, with these mandatory fields inside `Suggested document content` / `Evidence`:

- `target_id` - the proof target / harness id that stalled
- `repro_cmd` - the exact `brigade proof check <TARGET_ID> --target .` command that reproduces the stall
- `failed_checks_or_goals` - exact failed Kani check IDs, file:line, and counterexample trace snippet (or open goals in a later checker)
- `observed_bounds_and_assumptions` - active unwind bound, unwinding-assertion status, solver, stubs, and assumptions
- `tried_fixes_and_failures` - ordered list of attempted implementation fixes and their exact resulting failures/counterexamples
- `next_hypothesis` - the specific next root-cause hypothesis or invariant fix for the next session

## Rules

1. Never edit files matching `spec_globs`, `build_config_globs`, or `.brigade/proof-policy.json`. Edit only implementation files under `impl_globs`.
2. Never add `#[cfg(kani)]` branches (including `cfg_attr(kani, ...)` / `cfg!(kani)` bypasses in implementation code), `kani::assume`, `kani::any`, `#[kani::stub]` / `#[kani::stub_verified]`, `#[kani::unwind]` reductions, or permissive flags to make a harness pass. Forbidden permissive flags include `--no-unwinding-checks`, `--no-default-checks`, `--no-assertion-reach-checks`, `--no-overflow-checks`, `--no-memory-safety-checks`, `--no-undefined-function-checks`, and arbitrary `--cbmc-args` unless the policy explicitly allowlists them. Unapproved bounds, stubs, assumptions, and flags are `POLICY_VIOLATION` even when the checker exits 0.
3. Respect the policy's budgets (`budgets.max_agent_attempts`, `budgets.max_agent_steps`, `budgets.max_wall_clock_seconds`, and `budgets.per_target_timeout_seconds`). Stop cleanly on cap and hand off; do not loop on a bad spec.
4. When a locked harness looks wrong, contradictory, or unachievable under its pinned bound, stop editing implementation code and run `brigade proof challenge <TARGET_ID> --summary ... --witness-cmd ... --target .` with concrete witness evidence. Never edit the locked harness to unblock yourself.
5. On stall (`UNPROVED` or `TIMEOUT`), emit a structured handoff via `brigade handoff draft --type workflow` containing `target_id`, `repro_cmd`, `failed_checks_or_goals`, `observed_bounds_and_assumptions`, `tried_fixes_and_failures`, and `next_hypothesis`, referencing the failing proof receipt.
6. Every verification claim must have a Brigade proof receipt with matching `producer_run_id` from `brigade proof check --target .`. Never claim `PROVED` from a raw `cargo kani` run, a stale receipt, or a receipt whose digests no longer match the live tree.
7. Report the trust boundary loudly: name the tier (default `bounded_code`) and the active bounds, stubs, assumptions, solver, and unwinding-assertion status before reporting any `PROVED` status.

## Common mistakes

- Editing a locked harness, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/config.toml`, `build.rs`, or `.brigade/proof-policy.json` so the check passes - a `POLICY_VIOLATION`, however green the exit code.
- Smuggling `#[cfg(kani)]`, `kani::assume`, an unapproved `#[kani::stub]`, a reduced `#[kani::unwind]` bound, or `--no-unwinding-checks` / `--cbmc-args` into implementation code or flags to force a pass.
- Running `cargo kani` raw and reporting success without a Brigade receipt, or reusing a receipt after editing implementation code (`impl_digest` no longer matches).
- Reading `PROVED` without its `bounded_code` trust boundary, unwind bounds, stubs, and assumptions - within those bounds is the whole claim.
- Burning attempts past `budgets.max_agent_attempts` / `max_agent_steps` / `max_wall_clock_seconds` on a contradictory harness instead of filing a `SPEC_CHALLENGE` with a witness.
- Stalling with `UNPROVED` or `TIMEOUT` and writing a prose-only handoff that drops `failed_checks_or_goals`, `observed_bounds_and_assumptions`, `tried_fixes_and_failures`, or `next_hypothesis`, so the next session restarts from scratch.
