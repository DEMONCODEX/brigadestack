# Budgeted diff-targeted mutation probe (Phase 3 of #3569)

`scripts/verify_mutation_probe.py` is an opt-in, shadow-only first slice of the
budgeted diff-targeted mutation testing signal proposed in
[docs/proposals/verify-engine-architecture.md](proposals/verify-engine-architecture.md)
(section 3.6 item 2, Phase 3).

> **Limitation:** Prototype/probe only. This script is strictly opt-in and
> shadow-only. It is not wired into CI, required checks, push gates, or any
> selector, and no policy budgets have been changed.

## Flow

```mermaid
flowchart TD
    D["Unified diff (git diff --unified=0)"] --> P["Parse hunks + enforce path containment"]
    P --> G["AST + token scan on changed .py lines"]
    G --> M["Deterministic candidate manifest (plan)"]
    M --> S["Copy repo to isolated temp snapshot"]
    S --> B{"Within budget?<br/>(max candidates / wall / runner time)"}
    B -->|no| U["Classify remaining as unscored (never passed)"]
    B -->|yes| A["Apply 1 candidate to snapshot + run tests"]
    A --> O["Classify: killed / survived / error"]
    O --> R["Restore snapshot file + repeat"]
    R --> B
    U --> C["Clean up temp snapshot + emit JSON report"]
```

## Commands

The script uses only the Python standard library and exposes two subcommands:

### 1. Plan candidates (`plan`)

Parses a unified diff (`--diff-file`, `--diff-stdin`, or `git diff --unified=0`
against `--base-ref` / working tree) and emits a deterministic JSON manifest
(`brigade.verify_mutation_plan.v1`):

```bash
python3 scripts/verify_mutation_probe.py plan \
  --repo-root . \
  --diff-file change.diff \
  --output manifest.json
```

Each candidate carries a stable `id` (`mut-<12 hex>`), repo-relative `path`,
1-based `line` / `end_line`, 0-based `col` / `end_col`, mutation `kind`,
`original` and `replacement` text, and a human-readable `description`.

Supported single-site mutations on changed Python lines:

- **Boundary shifts (`boundary_shift`)**: `<` <-> `<=`, `>` <-> `>=`.
- **Comparison flips (`comparison_flip`)**: `==` <-> `!=`, `in` <-> `not in`, `is` <-> `is not`.
- **Boolean operator flips (`boolean_op_flip`)**: `and` <-> `or`.
- **Boolean literal flips (`boolean_literal_flip`)**: `True` <-> `False`.
- **Unary `not` removal (`unary_not_removal`)**: `not x` -> `x`.
- **Arithmetic flips (`arithmetic_flip`)**: `+` <-> `-`, `*` <-> `/`, `//` -> `*`, `%` -> `*`.
- **Numeric boundary shifts (`numeric_boundary_shift`)**: `0` -> `1`, `1` -> `0`, `n` -> `n + 1`.

Every candidate is syntax-checked with `ast.parse` before emission. Unsafe or
unparseable sites (syntax errors, non-Python files, binary/deleted files,
docstrings, type annotations, blank/comment lines, and lines with no supported
operator) are skipped and recorded in `skipped` with a machine-readable reason.

### 2. Run under a fixed budget (`run`)

Executes candidates one at a time inside an isolated temporary snapshot copy of
`--repo-root` (the caller's source tree is never modified) and emits a JSON
report (`brigade.verify_mutation_report.v1`):

```bash
python3 scripts/verify_mutation_probe.py run \
  --repo-root . \
  --manifest manifest.json \
  --nodeid tests/test_example.py::test_behavior \
  --max-candidates 20 \
  --max-wall-seconds 60 \
  --per-candidate-timeout-s 10
```

Test execution accepts exactly one of:

- `--test-argv-json '["python3", "-m", "pytest", "-q", "tests/test_example.py"]'`
- `--test-cmd "pytest -q tests/test_example.py"`
- `--nodeid tests/test_example.py::test_behavior` (repeatable)

## Outcome semantics and budgets

Each candidate is classified into one of four outcomes:

- `killed`: the test command failed under the mutation.
- `survived`: the test command exited 0 despite the mutation.
- `unscored`: the candidate was not scored because a fixed budget was exhausted
  (`--max-candidates`, `--max-wall-seconds`, or `--max-runner-seconds`).
  Budget-exhausted candidates are always reported as `unscored`, never `passed`.
- `error`: the candidate was malformed or unrunnable (for example span mismatch,
  invalid syntax, runner spawn error, pytest runner error, or per-candidate
  timeout while budget remains), never silently marked `unscored`.

The report includes `counts`, `budget`, `budget_used` (`candidates_attempted`,
`wall_seconds`, `runner_seconds`), `budget_exhausted`, `mutation_score_bps`
(basis points over `killed + survived`, or `null` when none were scored), and a
top-level `status` (`all_killed`, `survived_mutants`,
`unscored_budget_exhausted`, `error`, or `no_candidates`).

## Isolation and path containment

- All diff and manifest paths must be normalized repo-relative POSIX paths.
  Absolute paths, backslashes, Windows drive prefixes, NUL bytes, `.` / `..`
  segments, and symlink components or symlink escapes are refused with exit
  code 2 (`PathContainmentError`).
- The source repository is read-only during `plan` and `run`. Mutations are
  applied only inside a temporary directory copy, the mutated file is restored
  after each candidate in a `finally` block, timed-out test process groups are
  terminated, and the temporary snapshot directory is always removed on exit.
