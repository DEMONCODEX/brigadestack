# brigade-work

Rust library for the daily `brigade work` core: the task ledger, readiness,
claims, the brief's work-loop data, and the verified outcome ledger.

It reads and writes the same files, in the same formats, as the Python CLI, so
both can operate on one workspace with no migration. The Python CLI remains the
working CLI; `engines/brigade` wires this crate in later. There is no binary.

## Module map

| Rust | Python source | What it covers |
| --- | --- | --- |
| `workspace` | `work_cmd/helpers.py`, `work_cmd/constants.py`, `outcome_cmd.py` path helpers | Target resolution, every path below, lock deadlines, `CLAIM_STALE_HOURS`, exit code 13 |
| `ledger` | `work_cmd/ledger/locking.py` (`_read_task_ledger`, `_write_task_ledger`), `work_cmd/edges.py` | `tasks.json` read/validate/write, edge normalization, readiness, blockers, cycles, orphans, close side effects, `LedgerSession` (locked read-modify-write) |
| `claims` | `work_cmd/claiming.py`, `locking.py` (`_claim_task`, `_release_tasks`, `_reassign_task`) | `claim_task`, `release_tasks`, `reassign_task`, guards, fencing, stale-claim listing |
| `plans` | `work_cmd/ledger/tasks_plans.py`, `queries_handoffs.py` (`_unresolved_plan_decisions`) | Read side of the plan-decision start gate and the `plan_receipt` binding check |
| `brief` | `work_cmd/session/briefing.py`, `session/lifecycle.py` (`_resolve_next_task`), `helpers.py` session readers | `build_brief`: sessions, pending/ready tasks, readiness, next task, claim health, outcome summary |
| `outcome` | `outcome_cmd.py` (`load_records`, `append_records`, validation, tail recovery), `outcome.py` (`OutcomeRecord`), `localio.py` | `records.jsonl` load, validate, locked digest-chained append; `status.json` read |
| `lock` | `runguard.py`, `runguard_gate.py`, `runguard_release.py`, `locking.py` (`_task_ledger_lock`) | The `tasks.json.lock` directory lock, stale-owner recovery, fenced release |
| `fsio` | `localio.py` (`write_json_atomic`) | Temp file, fsync, rename, parent-directory fsync |
| `json` | `json.dumps` / `json.loads` | Byte-identical rendering and Python value semantics (see below) |
| `clock`, `ids`, `error` | `helpers._now`, `generate_claim_id`, the `as_dict()` error payloads | UTC ISO timestamps, `claim-<uuid4 hex>`, `WorkError` with `reason` and `exit_code` |

Entry points and their argument structs: `claim_task(&Workspace, &ClaimArgs)`,
`release_tasks(.., &ReleaseArgs)`, `reassign_task(.., &ReassignArgs)`,
`build_brief(.., &BriefArgs)`, `append_records(.., &[OutcomeRecord])`,
`load_records`, `validate_ledger`, `Ledger::read`, `resolve_readiness`.
Outputs have a `to_json()` that produces the Python payload keys.

## Paths and formats

| Path | Format | Access |
| --- | --- | --- |
| `.brigade/work/tasks.json` | Version 2 object, `tasks` and `edges`; `indent=2`, sorted keys, trailing newline | read, write |
| `.brigade/work/tasks.json.lock/` | Directory with `pid` and `owner.json` | create, remove |
| `.brigade/work/current` | Active session directory name | read |
| `.brigade/work/<session>/session.json` | Session record | read |
| `.brigade/work/plans/<task>-<kind>.json` | `brigade.plan-receipt.v1` | read |
| `memory/outcome/records.jsonl` | One sorted-key JSON object per line with `schema_version`, `prev_digest`, `digest` | read, append |
| `memory/outcome/.records.lock` | `flock` target holding one NUL byte | lock |
| `memory/outcome/status.json` | `artifacts` map | read |

`Workspace` also names `.brigade/work/closeouts/` and
`.brigade/work/verify-runs/`; nothing here reads or writes inside them. The
daily loop's core state is JSON and JSONL only; no SQLite file is involved.

State handling:

- **Empty:** a missing `tasks.json` reads as `{"version": 2, "tasks": [], "edges": []}`; a missing `records.jsonl` reads as no records. Reading creates nothing.
- **Legacy:** a ledger with no `version` or version 1 is accepted and written back as version 2 with `edges`. Flat `claim_id`/`claimed_at` fields are honored and replaced by the nested `claim` on the next mutation. Outcome rows without a `digest` are passed over by chain validation.
- **Corrupt or partial:** invalid JSON, a non-object root, and a non-integer or non-positive version fail with `corrupt_ledger` / `unsupported_ledger_version` (exit 2). Nothing is rewritten.
- **Newer:** a version above 2 fails with `unsupported_ledger_version`.
- **Outcome ledger:** an append refuses a ledger with a bad digest, a broken chain, a blank line, or a non-object row. An interrupted trailing row is truncated, or finalized when it is complete, signed, and linked.

Fields this crate does not interpret are preserved on rewrite, including
integers of any size and non-finite floats.

## Invariants kept from Python

- Every ledger mutation holds `tasks.json.lock` across read, check, and write. The lock is the same directory protocol Python uses, so the two exclude each other. Waiting is bounded (30 s; 5 s when `BRIGADE_SCANNER_RUN_ID` is set) and ends in a timeout error, never a write.
- A lock whose recorded owner process is dead is recovered under the sibling `flock` gate and re-checked before removal. A lock is released only if it is still the directory this holder published.
- Claim is `pending` to `in_progress` only for a ready task that passes the plan-decision gate. The same `claim_id` is idempotent; any other is refused with `already_claimed` (exit 13).
- `item_revision` increases by one on every claim, release, and reassign.
- `--if-actor` / `--if-status` guards and claim-id fencing are evaluated under the lock; a mismatch is exit 13 and writes nothing. Empty filters fail closed.
- Ledger writes replace the file atomically after fsync; a failed write removes its temp file and leaves the old ledger.
- Outcome appends hold the `.records.lock` `flock`, validate the existing chain first, and fsync. Durability is per row, not per batch, as in Python.

## Not ported

Left to the Python CLI or other lanes on purpose:

- Verification planning and execution (`work verify *`, receipts, verify runs): the verify lane.
- Writing closeouts and scoring outcomes: `closeout.json`, `outcome record/decide/reconcile/repair/doctor/backfill`, scorecards, ratchet, and writing `status.json`. This crate provides only the ledger read/append primitive those use.
- Task and edge authoring: `task add/edit/done/dismiss`, `task edge add/remove`, plan and decision writing (`task plan`, `task decide`). Task completion is therefore still Python's; `ledger::close_side_effects` is available for it.
- Session lifecycle: `work start/end/note/run/resume`, handoff drafting, git snapshots. Sessions are read for the brief only.
- Brief sections from other subsystems: dogfood, git state, plan coverage, imports and inbox hygiene, scanner health and sweeps, code graph, memory and security health, cloud lanes, and text rendering. `build_brief` returns the work-loop keys plus a `claims` section; with no startable or pending task it falls back to the default review prompt without consulting dogfood runs.
- `parallel_safe` readiness partitioning.
- Dispatch, campaign, scanner, and import surfaces, and `bd` sync.
- Lock recovery details that only apply to run directories (run journals, `--recover`). A stale ledger lock that names a run directory is refused, not discarded.
- Non-POSIX locking. Stale-lock recovery and the outcome lock return an explicit unsupported error off Unix.

## Tests

`cargo test --locked -p brigade-work`

- `src/**` unit tests: JSON, clock, lock protocol.
- `tests/work_core.rs`: temp-workspace integration tests.
- `tests/python_compat.rs` with `tests/pycompat.py`: drives the real Python modules against the same workspace in both directions, checks the cross-language lock, and compares JSON bytes and digests. Uses `BRIGADE_PYTHON` or the repository `.venv`; reports itself skipped when neither can `import brigade`. Set `BRIGADE_WORK_REQUIRE_PYTHON=1` to fail instead.
