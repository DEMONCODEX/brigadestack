"""Python side of the brigade-work compatibility tests (driven by python_compat.rs).

Each command acts on a workspace through the real `brigade` Python modules and
prints one JSON document describing what it did or saw.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import sys
import time
from pathlib import Path

from brigade import localio, outcome as core, outcome_cmd
from brigade.work_cmd import claiming, edges as edges_mod, helpers
from brigade.work_cmd.ledger import locking, queries_handoffs, tasks_plans


def _record(artifact_id: str, signal: int, **extra) -> core.OutcomeRecord:
    return core.OutcomeRecord(
        artifact_id=artifact_id,
        artifact_kind="card",
        task_id="task-1",
        source="verify",
        signal_value=signal,
        evidence_ref=".brigade/work/verify-runs/r1/receipt.json",
        ts="2026-01-01T00:00:00+00:00",
        **extra,
    )


def _readiness(target: Path) -> dict:
    return edges_mod.resolve_readiness(locking._read_task_ledger(target)).as_dict(explain=True)


def _ids(tasks) -> list:
    return [task.get("id") for task in tasks]


def seed(target: Path) -> dict:
    """Create a workspace the way Python does: tasks, edges, a claim, outcome rows."""
    names = ["Set up crate", "Port ledger — naïve café ☕", "Port claims", "Write docs", "Parent epic", "Child step"]
    with locking._task_ledger_lock(target):
        ledger = locking._read_task_ledger(target)
        tasks = [tasks_plans._make_task(name, priority="high" if index == 2 else "normal") for index, name in enumerate(names)]
        for index, task in enumerate(tasks):
            # Distinct, ordered timestamps so readiness order does not depend on the clock.
            task["created_at"] = task["updated_at"] = f"2026-01-0{index + 1}T00:00:00+00:00"
        tasks[1]["metadata"] = {"seat_class": "judgment", "spend_by": "2026-02-01", "ratio": 0.1, "big": 2**70}
        ledger["tasks"].extend(tasks)
        ids = [task["id"] for task in tasks]
        edges_mod.add_edge_to_ledger(ledger, source=ids[0], target=ids[1], edge_type="blocks")
        edges_mod.add_edge_to_ledger(ledger, source=ids[4], target=ids[5], edge_type="parent-child")
        edges_mod.add_edge_to_ledger(ledger, source=ids[0], target=ids[3], edge_type="discovered-from")
        ledger["edges"].append({"source": "ghost-task", "target": ids[3], "type": "blocks", "id": "edge-ghost"})
        locking._write_task_ledger(target, ledger)
    claimed = locking._claim_task(target, ids[0], actor="py-actor", claim_id="claim-from-python")
    outcome_cmd.append_records(
        target,
        [
            _record("card-py-1", 1),
            _record("card-py-2", -1, content_fingerprint="ab" * 32, context={"harness": "codex", "ratio": 0.25}),
        ],
    )
    return {
        "ids": ids,
        "claim": claimed["claim"],
        "readiness": _readiness(target),
        "pending": _ids(queries_handoffs._pending_tasks(target)),
        "ready": _ids(queries_handoffs._ready_tasks(target)),
        "startable": _ids(queries_handoffs._startable_tasks(target)),
        "stale": claiming.list_stale_claims(locking._read_task_ledger(target), stale_after_hours=0.0),
        "outcome_digest": outcome_cmd._validate_completed_ledger(outcome_cmd._records_path(target)),
    }


def check(target: Path, rust_task: str, rust_claim_id: str, released_task: str) -> dict:
    """Read and mutate state that Rust wrote, with the Python core."""
    ledger = locking._read_task_ledger(target)
    by_id = {task["id"]: task for task in ledger["tasks"]}
    rust_record = claiming.claim_record(by_id[rust_task])
    retry = locking._claim_task(target, rust_task, actor="rust-actor", claim_id=rust_claim_id)
    try:
        locking._claim_task(target, rust_task, actor="py-actor", claim_id="claim-other")
        conflict = None
    except claiming.ClaimError as exc:
        conflict = exc.as_dict()
    reclaimed = locking._claim_task(target, released_task, actor="py-actor", claim_id="claim-python-2")
    released = locking._release_tasks(target, claim_ids=[rust_claim_id])
    records_path = outcome_cmd._records_path(target)
    digest_before = outcome_cmd._validate_completed_ledger(records_path)
    records = outcome_cmd.load_records(target)
    outcome_cmd.append_records(target, [_record("card-py-3", 1)])
    return {
        "version": ledger["version"],
        "rust_record": rust_record,
        "retry": retry,
        "conflict": conflict,
        "reclaimed": reclaimed,
        "released": released,
        "released_task_revision": by_id[released_task].get("item_revision"),
        "readiness": _readiness(target),
        "outcome_digest_before": digest_before,
        "outcome_digest_after": outcome_cmd._validate_completed_ledger(records_path),
        "records": [dataclasses.asdict(record) for record in records],
    }


def hold_lock(target: Path, seconds: float) -> dict:
    with locking._task_ledger_lock(target):
        print("locked", flush=True)
        time.sleep(seconds)
    return {"released": True}


def try_claim(target: Path, task_id: str, deadline: float) -> dict:
    locking.TASK_LEDGER_LOCK_DEADLINE_SECONDS = deadline
    try:
        return {"claimed": locking._claim_task(target, task_id, actor="py-actor", claim_id="claim-py-wait")}
    except locking.TaskLedgerLockTimeout as exc:
        return {"timeout": str(exc)}


def dumps(path: Path) -> dict:
    """Python's renderings of one document, for byte-for-byte comparison."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    return {
        "pretty": json.dumps(payload, indent=2, sort_keys=True),
        "line": json.dumps(payload, sort_keys=True),
        "compact": json.dumps(payload, sort_keys=True, separators=(",", ":")),
        "digest": localio.canonical_json_digest(payload, exclude_keys={"digest"}),
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "now_shape": helpers._now().isoformat(),
    }


def main(argv: list[str]) -> int:
    command, target = argv[1], Path(argv[2]).resolve()
    if command == "seed":
        result = seed(target)
    elif command == "check":
        result = check(target, argv[3], argv[4], argv[5])
    elif command == "hold-lock":
        result = hold_lock(target, float(argv[3]))
    elif command == "try-claim":
        result = try_claim(target, argv[3], float(argv[4]))
    elif command == "dumps":
        result = dumps(target)
    else:
        raise SystemExit(f"unknown command: {command}")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
