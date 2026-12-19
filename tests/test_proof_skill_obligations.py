"""Proof receipts satisfy the proof-engineer check obligation."""

from __future__ import annotations

import json
from pathlib import Path

from brigade import skill_obligations


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")


def _write_proof_receipt(
    target: Path,
    run_id: str,
    *,
    status: str = "PROVED",
    producer_run_id: str | None = "run-123",
) -> None:
    payload: dict = {
        "schema": "brigade.proof_receipt.v1",
        "schema_version": 1,
        "run_id": run_id,
        "target_id": "balance_never_underflows",
        "status": status,
        "started_at": "2026-12-19T00:00:00Z",
        "completed_at": "2026-12-19T00:01:00Z",
        "commands": [],
    }
    if producer_run_id is not None:
        payload["producer_run_id"] = producer_run_id
    _write_json(target / ".brigade" / "proof" / "runs" / run_id / "receipt.json", payload)


def _obligation():
    obligations, errors = skill_obligations.parse_obligations(
        {
            "obligations": [
                {
                    "id": "proof-check-through-brigade",
                    "kind": "check",
                    "required": True,
                    "description": "proof receipt required",
                }
            ]
        }
    )
    assert errors == []
    return obligations[0]


def test_collect_includes_proof_receipts_and_matches_proved(tmp_path):
    _write_proof_receipt(tmp_path, "proof-1", status="PROVED", producer_run_id="run-123")
    evidence = skill_obligations.collect_receipt_evidence(tmp_path, audited_run_id="run-123")
    assert len(evidence["attributed"]["check"]) == 1
    match = skill_obligations.match_obligation(_obligation(), evidence["attributed"], target=tmp_path)
    assert match is not None
    assert match["run_id"] == "proof-1"
    assert match["target_id"] == "balance_never_underflows"


def test_proof_receipt_non_proved_does_not_satisfy(tmp_path):
    _write_proof_receipt(tmp_path, "proof-2", status="UNPROVED", producer_run_id="run-123")
    evidence = skill_obligations.collect_receipt_evidence(tmp_path, audited_run_id="run-123")
    assert skill_obligations.match_obligation(_obligation(), evidence["attributed"], target=tmp_path) is None


def test_proof_receipt_foreign_or_unattributed_does_not_satisfy(tmp_path):
    _write_proof_receipt(tmp_path, "proof-3", status="PROVED", producer_run_id="other-run")
    _write_proof_receipt(tmp_path, "proof-4", status="PROVED", producer_run_id=None)
    evidence = skill_obligations.collect_receipt_evidence(tmp_path, audited_run_id="run-123")
    assert evidence["attributed"]["check"] == []
    assert len(evidence["unattributed"]) == 1
    assert skill_obligations.match_obligation(_obligation(), evidence["attributed"], target=tmp_path) is None


def test_work_verify_receipt_cannot_satisfy_proof_obligation(tmp_path):
    _write_json(
        tmp_path / ".brigade" / "work" / "verify-runs" / "verify-1" / "receipt.json",
        {
            "run_id": "verify-1",
            "status": "completed",
            "producer_run_id": "run-123",
            "commands": [{"status": "completed", "exit_code": 0}],
        },
    )
    evidence = skill_obligations.collect_receipt_evidence(tmp_path, audited_run_id="run-123")
    assert skill_obligations.match_obligation(_obligation(), evidence["attributed"], target=tmp_path) is None
