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
from datetime import datetime, timezone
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


def corpus(out: Path) -> dict:
    """Floats and timestamps with Python's own renderings and parses."""
    import random
    import struct

    rng = random.Random(3643)
    floats = [0.50000762939453125, 1.0000152587890625, 5e-324, 2.2250738585072014e-308, 1e23, 9007199254740993.0]
    for _ in range(4000):
        value = struct.unpack("<d", struct.pack("<Q", rng.getrandbits(64)))[0]
        if value == value and abs(value) != float("inf"):
            floats.append(value)
    for _ in range(8000):
        # Few significant bits: these land exactly halfway between decimal candidates.
        floats.append(rng.choice([1, -1]) * rng.getrandbits(rng.randint(1, 53)) / 2.0 ** rng.randint(0, 80))
        floats.append((1 + rng.getrandbits(8)) / 2.0 ** 4 + 2.0 ** -rng.randint(10, 50))
    (out / "floats.json").write_text(json.dumps(floats), encoding="utf-8")

    stamps = [
        "2026-02-01", "20260201", "2026-W05-7", "2026W057", "2026W05", "2026-W05", "2026-02-01T", "2026-02-01X00:00",
        "2026-12-18T11", "2026-12-18T1142", "2026-12-18T114200", "2026-12-18T11:42:00,5", "2026-12-18 11:42:00.1234567",
        "20261218T114200Z", "2026-12-18T11:42:00+0530", "2026-12-18T11:42:00-05", "2026-12-18T11:42:00+05:30:15.25",
        "2026-12-18T11:42:00+24:00", "2026-12-18T11:42:00+23:59", "2026-12-18T24:00:00", "2026-12-18T11:60", "2026-02-30",
        "2026-13-01", "2026-W53-1", "2020-W53-7", "2026-W00-1", "2026-W05-8", "2026-W05-0", "2026W5", "2026020", "202602",
        "2026-2-1", "2026-02-01T11:42:00+", "2026-02-01T11:42:00+5", "2026-02-01T11:4", "2026-02-01T11:42:00.", "",
        "yesterday", "2026-02-01T11:42:00.12x", "2026-02-01T11:42:00Z", "2026-02-01Z", "0001-01-01", "9999-12-31T23:59:59",
        "2026-02-01T11-42", "2026-W05-1T10", "2026W051T10", "2026-W051", "2026W05-1", "20260201T1", "2026-02-0111:42",
        "2026-02-01é11:42", "٢٠٢٦-02-01", "2026-02-01T11:42:00+00:00:00.000001", "2026-02-01T11.5", "2026-02-01T11:42.5",
    ]
    alphabet = "0123456789-:TWZ+., "
    for _ in range(6000):
        base = rng.choice(stamps[:20])
        chars = list(base)
        for _ in range(rng.randint(0, 2)):
            action = rng.randint(0, 2)
            index = rng.randrange(len(chars) + 1)
            if action == 0 and index < len(chars):
                chars[index] = rng.choice(alphabet)
            elif action == 1 and index < len(chars):
                del chars[index]
            else:
                chars.insert(index, rng.choice(alphabet))
        stamps.append("".join(chars))
    parsed = []
    for stamp in stamps:
        try:
            value = localio.parse_iso_datetime(stamp)
        except OverflowError:
            # Not a deadline either side can use; Python raises here and Rust need not agree.
            continue
        micros = None
        if value is not None:
            delta = value - datetime(1970, 1, 1, tzinfo=timezone.utc)
            micros = (delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds
        parsed.append([stamp, micros])
    (out / "stamps.json").write_text(json.dumps(parsed), encoding="utf-8")
    return {"floats": len(floats), "stamps": len(parsed)}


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
    elif command == "corpus":
        result = corpus(target)
    elif command == "dumps":
        result = dumps(target)
    else:
        raise SystemExit(f"unknown command: {command}")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
