# tests/test_research_claim_audit.py
"""Claim-level support audits (#938): validation, derivation, persistence, resume, show."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from brigade.research import claim_audit as claim_audit_mod
from brigade.research import registry
from brigade.research.types import Finding

from brigade.research.types import SourceEnvelope

FIXTURE_SOURCE_ID = SourceEnvelope.build(
    origin="web",
    provider="fixture-web",
    uri="https://example.test/fact",
    content="Verified fact",
    trust="web",
    acquired_at="2026-08-13T12:00:00+00:00",
).source_id

CITE = f"[source:{FIXTURE_SOURCE_ID}]"
REPORT = f"Answer {CITE}"
OTHER_SOURCE = "src-2222222222222222"


def _finding(source_id: str = FIXTURE_SOURCE_ID, evidence: str = "Verified fact") -> Finding:
    from brigade.research.provenance import stamp_finding

    return stamp_finding(_raw_finding(source_id, evidence), run_id="claim-audit-test")


def _raw_finding(source_id: str, evidence: str) -> Finding:
    return Finding(
        source_ids=(source_id,),
        title="Fact",
        summary="Verified fact",
        evidence=evidence,
        trust="web",
        extraction_lane="luna",
        extracted_at="2026-08-13T12:00:00+00:00",
    )


def _review(
    claims: list[dict[str, object]] | object,
    *,
    accepted: bool = True,
    detail: str = "ok",
) -> str:
    payload: dict[str, object] = {"accepted": accepted, "detail": detail, "rejected_claims": []}
    if claims is not None:
        payload["claims"] = claims
    return json.dumps(payload)


# --- parse / derive -----------------------------------------------------------


def test_backed_claim_binds_span_digest_and_finding_fingerprint() -> None:
    finding = _finding()
    records = claim_audit_mod.parse_claim_records(
        [{"span": [0, 6], "source_ids": [FIXTURE_SOURCE_ID], "result": "backed", "explanation": "yes"}],
        report=REPORT,
        findings=(finding,),
    )
    assert len(records) == 1
    record = records[0]
    assert record.claim_id == "c1"
    assert record.text_digest == claim_audit_mod.text_digest("Answer")
    assert record.finding_fingerprints == (claim_audit_mod.finding_fingerprint(finding),)
    audit = claim_audit_mod.derive_claim_audit(
        report=REPORT,
        synthesis_attempt_id="s1",
        reviewer_seat="luna",
        review_attempt_id="r1",
        reviewer_accepted=True,
        claims=records,
    )
    assert audit.accepted is True
    assert audit.report_digest == claim_audit_mod.text_digest(REPORT)
    assert audit.counts["backed"] == 1 and audit.counts["total"] == 1


@pytest.mark.parametrize(
    ("claims", "kind"),
    [
        ("not-a-list", "malformed"),
        (["string"], "malformed"),
        ([{"span": [0, 6], "source_ids": [OTHER_SOURCE], "result": "backed"}], "unknown-id"),
        ([{"span": [0, 999], "source_ids": [FIXTURE_SOURCE_ID], "result": "backed"}], "bad-span"),
        ([{"span": [6, 6], "source_ids": [FIXTURE_SOURCE_ID], "result": "backed"}], "bad-span"),
        ([{"span": ["0", 6], "source_ids": [FIXTURE_SOURCE_ID], "result": "backed"}], "bad-span"),
        ([{"span": [0, 6], "source_ids": [FIXTURE_SOURCE_ID], "result": "maybe"}], "bad-result"),
        ([{"span": [0, 6], "source_ids": [], "result": "backed"}], "malformed"),
        ([{"span": [0, 6], "source_ids": [FIXTURE_SOURCE_ID], "result": "disputed"}], "malformed"),
        (
            [{"span": [0, 6], "source_ids": [FIXTURE_SOURCE_ID], "result": "backed", "explanation": "x" * 501}],
            "oversized",
        ),
        ([{"span": [0, 6], "source_ids": [FIXTURE_SOURCE_ID] * 21, "result": "backed"}], "oversized"),
        ([{"span": [0, 6], "source_ids": [FIXTURE_SOURCE_ID], "result": "backed"}] * 201, "oversized"),
        (
            [
                {"claim_id": "dup", "span": [0, 6], "source_ids": [FIXTURE_SOURCE_ID], "result": "backed"},
                {"claim_id": "dup", "span": [0, 6], "source_ids": [FIXTURE_SOURCE_ID], "result": "backed"},
            ],
            "malformed",
        ),
    ],
)
def test_parse_rejects_invalid_records(claims: object, kind: str) -> None:
    with pytest.raises(claim_audit_mod.ClaimAuditError) as caught:
        claim_audit_mod.parse_claim_records(claims, report=REPORT, findings=(_finding(),))
    assert caught.value.kind == kind


def test_acceptance_is_derived_not_copied_from_reviewer() -> None:
    records = claim_audit_mod.parse_claim_records(
        [
            {
                "span": [0, 6],
                "source_ids": [FIXTURE_SOURCE_ID],
                "result": "disputed",
                "conflicting_source_ids": [FIXTURE_SOURCE_ID],
            }
        ],
        report=REPORT,
        findings=(_finding(),),
    )
    audit = claim_audit_mod.derive_claim_audit(
        report=REPORT,
        synthesis_attempt_id="s1",
        reviewer_seat="luna",
        review_attempt_id="r1",
        reviewer_accepted=True,
        claims=records,
    )
    assert audit.reviewer_accepted is True
    assert audit.accepted is False
    assert audit.counts["disputed"] == 1
    assert "c1:disputed" in audit.detail


def test_insufficient_requires_stated_limitation_adjacent_to_claim() -> None:
    report = f"Answer {CITE}. Evidence for this is limited to one source."
    limit_start = report.index("Evidence")
    base = {"span": [0, 6], "source_ids": [FIXTURE_SOURCE_ID], "result": "insufficient"}
    findings = (_finding(),)
    stated = claim_audit_mod.parse_claim_records(
        [{**base, "limitation_span": [limit_start, len(report)]}], report=report, findings=findings
    )
    unstated = claim_audit_mod.parse_claim_records([base], report=report, findings=findings)
    kwargs = dict(
        report=report, synthesis_attempt_id="s1", reviewer_seat="luna", review_attempt_id="r1", reviewer_accepted=True
    )
    ok = claim_audit_mod.derive_claim_audit(claims=stated, **kwargs)
    bad = claim_audit_mod.derive_claim_audit(claims=unstated, **kwargs)
    assert ok.accepted is True
    assert ok.exceptions[0]["reason"] == "insufficient-with-stated-limit"
    assert ok.exceptions[0]["claim_id"] == "c1"
    assert bad.accepted is False
    assert bad.counts["unstated_insufficient"] == 1


def test_limitation_far_from_claim_does_not_count() -> None:
    filler = "x" * (claim_audit_mod.LIMITATION_PROXIMITY_CHARS + 50)
    report = f"Answer {CITE}. {filler} Evidence is limited."
    limit_start = report.index("Evidence")
    records = claim_audit_mod.parse_claim_records(
        [
            {
                "span": [0, 6],
                "source_ids": [FIXTURE_SOURCE_ID],
                "result": "insufficient",
                "limitation_span": [limit_start, len(report)],
            }
        ],
        report=report,
        findings=(_finding(),),
    )
    assert records[0].limitation_stated is False


def test_payload_round_trip_and_schema() -> None:
    records = claim_audit_mod.parse_claim_records(
        [
            {
                "span": [0, 6],
                "source_ids": [FIXTURE_SOURCE_ID],
                "result": "disputed",
                "conflicting_source_ids": [FIXTURE_SOURCE_ID],
                "explanation": "both sides",
            }
        ],
        report=REPORT,
        findings=(_finding(),),
    )
    audit = claim_audit_mod.derive_claim_audit(
        report=REPORT,
        synthesis_attempt_id="s1",
        reviewer_seat="luna",
        review_attempt_id="r1",
        reviewer_accepted=False,
        claims=records,
    )
    payload = claim_audit_mod.to_payload(audit)
    assert payload["schema"] == "brigade.research.claim-audit.v1"
    assert payload["schema_version"] == 1
    serialized = json.loads(json.dumps(payload))
    assert serialized["claims"][0]["conflicting_finding_fingerprints"] == list(
        records[0].conflicting_finding_fingerprints
    )
    assert serialized["claims"][0]["span"] == [0, 6]
    assert claim_audit_mod.from_payload(serialized) == audit
    with pytest.raises(ValueError):
        claim_audit_mod.from_payload({**payload, "schema": "brigade.research.claim-audit.v0"})
    with pytest.raises(ValueError):
        claim_audit_mod.from_payload({**payload, "claims": [{"span": [0, 1], "result": "nope"}]})


def test_summary_line_handles_unavailable() -> None:
    assert claim_audit_mod.summary_line(None) == "claim_audit: unavailable"
    assert claim_audit_mod.summary_counts(None) is None


# --- engine -------------------------------------------------------------------


# --- registry / resume_state / show ------------------------------------------


def _seed_completed(tmp_path: Path, *, with_claim_audit: bool, stale: bool = False) -> str:
    from tests.test_research_cmd import seed_cancelled_run_after_accepted_review

    run_id = seed_cancelled_run_after_accepted_review(tmp_path, claim_audit=with_claim_audit)
    if stale:
        # Rewrite the synthesis attempt so the persisted records no longer bind.
        sidecar = registry.read_research(tmp_path, run_id)
        phases = dict(sidecar["phases"])
        phases["synthesis"] = {**phases["synthesis"], "attempt_id": "luna:synthesis-2"}
        registry.update_research(tmp_path, run_id, phases=phases)
    return run_id


def test_registry_round_trips_claim_audit_with_digest_verification(tmp_path: Path) -> None:
    run_id = registry.create_run(tmp_path, question="q", run_id="claim-rt", caps={})
    audit = claim_audit_mod.derive_claim_audit(
        report=REPORT,
        synthesis_attempt_id="s1",
        reviewer_seat="luna",
        review_attempt_id="r1",
        reviewer_accepted=True,
        claims=(),
    )
    ref = registry.write_claim_audit(tmp_path, run_id, audit)
    assert ref["path"] == registry.CLAIM_AUDIT_ARTIFACT
    loaded = registry.read_verified_artifact(tmp_path, run_id, ref)
    assert loaded == audit
    path = registry.standard_run_dir(tmp_path, run_id) / registry.CLAIM_AUDIT_ARTIFACT
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["schema"] == "brigade.research.claim-audit.v1"
    path.write_text(json.dumps({**payload, "accepted": False}), encoding="utf-8")
    assert registry.read_verified_artifact(tmp_path, run_id, ref) is None
