import json

import pytest

from brigade import localio, receipt_signing, receipts_cmd
from brigade.proof import receipt as proof_receipt

DIGESTS = {
    "policy_digest": "sha256:" + "1" * 64,
    "spec_digest": "sha256:" + "2" * 64,
    "build_config_digest": "sha256:" + "3" * 64,
    "impl_digest": "sha256:" + "4" * 64,
}
GIT = {
    "head": "a" * 40,
    "branch": "main",
    "baseline_commit": "a" * 40,
    "tree_fingerprint": "sha256:" + "5" * 64,
    "changes_patch_sha256": "sha256:" + "6" * 64,
    "dirty_paths": [],
}
RUN_ID = "20261218-190500-proof-kani-a1b2c3"
STDOUT_LOG = "01-cargo-kani.stdout.log"
STDERR_LOG = "01-cargo-kani.stderr.log"


@pytest.fixture(autouse=True)
def _isolated_signing_key(monkeypatch):
    monkeypatch.delenv("BRIGADE_RECEIPT_SIGNING_KEY_FILE", raising=False)


def _fields(**overrides):
    fields = {
        "harness": "ledger::kani_proofs::balance_never_underflows",
        "package": "ledger-core",
        "harness_result": "successful",
        "started_at": "2026-12-18T19:05:00Z",
        "completed_at": "2026-12-18T19:05:19Z",
        "duration_seconds": 19.42,
        "observed_bounds": [],
        "disallowed_bounds": [],
        "checks_summary": {"total": 1, "succeeded": 1, "failed": 0, "unreachable": 0, "undetermined": 0},
    }
    fields.update(overrides)
    return fields


def _build(target, *, run_id=RUN_ID, status="PROVED", target_id="balance_never_underflows", env=None, **overrides):
    return proof_receipt.build_receipt(
        _fields(**overrides),
        run_id=run_id,
        target_id=target_id,
        status=status,
        digests_input=DIGESTS,
        git=GIT,
        environ={} if env is None else env,
    )


def _write(
    target,
    *,
    run_id=RUN_ID,
    status="PROVED",
    target_id="balance_never_underflows",
    logs=None,
    env=None,
    **overrides,
):
    directory = proof_receipt.run_dir(target, run_id)
    directory.mkdir(parents=True, exist_ok=True)
    entries = logs if logs is not None else {STDOUT_LOG: "VERIFICATION:- SUCCESSFUL\n", STDERR_LOG: ""}
    for name, text in entries.items():
        (directory / name).write_text(text)
    doc = _build(target, run_id=run_id, status=status, target_id=target_id, env=env, **overrides)
    return proof_receipt.write_receipt(target, doc)


def test_write_and_load_receipt_round_trip(tmp_path):
    path = _write(tmp_path)

    assert path == tmp_path / ".brigade" / "proof" / "runs" / RUN_ID / "receipt.json"
    loaded = proof_receipt.load_receipt(tmp_path, RUN_ID)
    assert loaded["schema"] == "brigade.proof_receipt.v1"
    assert loaded["schema_version"] == 1
    assert loaded["run_id"] == RUN_ID
    assert loaded["target_id"] == "balance_never_underflows"
    assert loaded["status"] == "PROVED"
    assert loaded["trust_boundary"] == "bounded_code"
    assert loaded["harness_result"] == "successful"
    digests = loaded["digests"]
    assert digests["algorithm"] == "sha256"
    assert digests["logs"] == {
        STDOUT_LOG: localio.file_sha256(path.parent / STDOUT_LOG),
        STDERR_LOG: localio.file_sha256(path.parent / STDERR_LOG),
    }
    assert digests["receipt_sha256"] == localio.canonical_json_digest(loaded, exclude_keys={"digests"})
    assert path.read_text() == json.dumps(json.loads(path.read_text()), indent=2, sort_keys=True) + "\n"


def test_producer_run_id_stamped_only_when_env_present(monkeypatch):
    monkeypatch.setenv("BRIGADE_RUN_ID", "20261218-190000-run-xyz")
    signed = proof_receipt.build_receipt(
        _fields(),
        run_id=RUN_ID,
        target_id="balance_never_underflows",
        status="PROVED",
        digests_input=DIGESTS,
        git=GIT,
    )
    assert signed["producer_run_id"] == "20261218-190000-run-xyz"

    monkeypatch.delenv("BRIGADE_RUN_ID")
    plain = proof_receipt.build_receipt(
        _fields(),
        run_id=RUN_ID,
        target_id="balance_never_underflows",
        status="PROVED",
        digests_input=DIGESTS,
        git=GIT,
    )
    assert "producer_run_id" not in plain


def test_validate_rejects_invalid_envelopes(tmp_path):
    doc = _build(tmp_path)
    mutations = [
        lambda payload: payload.update(schema="brigade.work_verify_receipt"),
        lambda payload: payload.update(schema_version=2),
        lambda payload: payload.update(run_id="../escape"),
        lambda payload: payload.update(target_id=""),
        lambda payload: payload.update(status="PASSED"),
        lambda payload: payload.update(trust_boundary="magic"),
        lambda payload: payload.update(harness_result="maybe"),
        lambda payload: payload.pop("digests_input"),
        lambda payload: payload["digests_input"].pop("impl_digest"),
        lambda payload: payload.pop("git"),
        lambda payload: payload["git"].pop("tree_fingerprint"),
    ]
    for mutate in mutations:
        payload = json.loads(json.dumps(doc))
        mutate(payload)
        with pytest.raises(proof_receipt.ProofReceiptError):
            proof_receipt.validate(payload)


def test_load_receipt_fails_closed_on_invalid_or_missing_receipt(tmp_path):
    path = _write(tmp_path, status="UNPROVED")
    tampered = json.loads(path.read_text())
    tampered["status"] = "PASSED"
    localio.write_json(path, tampered)
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.load_receipt(tmp_path, RUN_ID)

    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.load_receipt(tmp_path, "20261218-190000-proof-kani-missing")


def test_freshness_is_true_for_matching_state(tmp_path):
    path = _write(tmp_path)
    payload = json.loads(path.read_text())

    assert proof_receipt.evaluate_freshness(payload, current_digests=dict(DIGESTS), current_git=dict(GIT)) == {
        "fresh": True,
        "stale_fields": [],
    }
    assert proof_receipt.is_fresh(payload, current_digests=DIGESTS, current_git=GIT)


@pytest.mark.parametrize("key", sorted(proof_receipt.DIGEST_INPUT_KEYS))
def test_freshness_detects_stale_digest(tmp_path, key):
    path = _write(tmp_path)
    payload = json.loads(path.read_text())
    current_digests = dict(DIGESTS)
    current_digests[key] = "sha256:" + "f" * 64

    result = proof_receipt.evaluate_freshness(payload, current_digests=current_digests, current_git=dict(GIT))

    assert result["fresh"] is False
    assert result["stale_fields"] == [f"digests_input.{key}"]


@pytest.mark.parametrize("key", sorted(proof_receipt.GIT_FRESHNESS_KEYS))
def test_freshness_detects_stale_git_identity(tmp_path, key):
    path = _write(tmp_path)
    payload = json.loads(path.read_text())
    current_git = dict(GIT)
    current_git[key] = "sha256:" + "e" * 64 if key == "tree_fingerprint" else "b" * 40

    result = proof_receipt.evaluate_freshness(payload, current_digests=dict(DIGESTS), current_git=current_git)

    assert result["fresh"] is False
    assert result["stale_fields"] == [f"git.{key}"]


def test_freshness_fails_closed_when_current_state_is_unavailable(tmp_path):
    path = _write(tmp_path)
    payload = json.loads(path.read_text())

    result = proof_receipt.evaluate_freshness(payload, current_digests={}, current_git={})

    assert result["fresh"] is False
    expected = {f"digests_input.{key}" for key in proof_receipt.DIGEST_INPUT_KEYS}
    expected |= {f"git.{key}" for key in proof_receipt.GIT_FRESHNESS_KEYS}
    assert set(result["stale_fields"]) == expected


def test_freshness_detects_tampered_receipt_field(tmp_path):
    path = _write(tmp_path, status="UNPROVED")
    payload = json.loads(path.read_text())
    payload["status"] = "PROVED"

    result = proof_receipt.evaluate_freshness(payload, current_digests=dict(DIGESTS), current_git=dict(GIT))

    assert result["fresh"] is False
    assert result["stale_fields"] == ["digests.receipt_sha256"]


def test_receipts_verify_accepts_intact_proof_receipt(tmp_path, capsys):
    _write(tmp_path)

    assert receipts_cmd.verify(target=tmp_path, json_output=True) == 0
    payload = json.loads(capsys.readouterr().out)

    assert payload["summary"]["mismatch"] == 0
    assert payload["summary"]["missing"] == 0
    assert payload["summary"]["legacy"] == 0
    assert all(item["status"] == "OK" for item in payload["artifacts"])
    assert "proof-receipt" in {item["artifact_type"] for item in payload["artifacts"]}
    assert "proof-log" in {item["artifact_type"] for item in payload["artifacts"]}


def test_receipts_verify_flags_tampered_proof_field(tmp_path, capsys):
    path = _write(tmp_path, status="UNPROVED")
    tampered = json.loads(path.read_text())
    tampered["status"] = "PROVED"
    localio.write_json(path, tampered)

    assert receipts_cmd.verify(target=tmp_path, json_output=True) == 1
    payload = json.loads(capsys.readouterr().out)

    assert payload["summary"]["mismatch"] == 1
    problem = [item for item in payload["artifacts"] if item["status"] == "MISMATCH"][0]
    assert problem["artifact_type"] == "proof-receipt"
    assert problem["check"] == "receipt_sha256"


def test_receipts_verify_flags_tampered_proof_log(tmp_path, capsys):
    path = _write(tmp_path)
    log_path = path.parent / STDOUT_LOG
    log_path.write_text(log_path.read_text() + "tampered evidence\n")

    assert receipts_cmd.verify(target=tmp_path, json_output=True) == 1
    payload = json.loads(capsys.readouterr().out)

    assert payload["summary"]["mismatch"] == 1
    problem = [item for item in payload["artifacts"] if item["status"] == "MISMATCH"][0]
    assert problem["artifact_type"] == "proof-log"
    assert problem["artifact_id"].endswith(STDOUT_LOG)
    assert problem["check"] == "log_sha256"


def test_receipts_verify_reports_missing_when_proof_log_is_deleted(tmp_path, capsys):
    path = _write(tmp_path)
    (path.parent / STDERR_LOG).unlink()

    assert receipts_cmd.verify(target=tmp_path, json_output=True) == 1
    payload = json.loads(capsys.readouterr().out)

    assert payload["summary"]["missing"] == 1
    problem = [item for item in payload["artifacts"] if item["status"] == "MISSING"][0]
    assert problem["artifact_type"] == "proof-log"
    assert problem["artifact_id"].endswith(STDERR_LOG)


def test_receipts_verify_signed_proof_receipt_reports_signed_ok(tmp_path, capsys):
    receipt_signing.generate_key(tmp_path)
    path = _write(tmp_path, status="UNPROVED")
    sealed = json.loads(path.read_text())
    assert isinstance(sealed["digests"].get("signature"), str)
    assert sealed["digests"]["key_id"]

    assert receipts_cmd.verify(target=tmp_path, json_output=True) == 0
    payload = json.loads(capsys.readouterr().out)

    signed = [item for item in payload["artifacts"] if item["status"] == "SIGNED-OK"]
    assert len(signed) == 1
    assert signed[0]["artifact_type"] == "proof-receipt"
    assert signed[0]["check"] == "digest_signature"


def test_receipts_verify_signature_mismatch_when_tampered_and_resealed(tmp_path, capsys):
    receipt_signing.generate_key(tmp_path)
    path = _write(tmp_path, status="UNPROVED")
    tampered = json.loads(path.read_text())
    tampered["status"] = "PROVED"
    tampered["digests"]["receipt_sha256"] = localio.canonical_json_digest(tampered, exclude_keys={"digests"})
    localio.write_json(path, tampered)

    assert receipts_cmd.verify(target=tmp_path, json_output=True) == 1
    payload = json.loads(capsys.readouterr().out)

    assert payload["summary"]["mismatch"] == 1
    problem = [item for item in payload["artifacts"] if item["status"] == "SIGNATURE-MISMATCH"][0]
    assert problem["artifact_type"] == "proof-receipt"
    assert problem["check"] == "digest_signature"


def test_proof_receipt_is_unsigned_without_a_local_key(tmp_path):
    path = _write(tmp_path)

    assert "signature" not in json.loads(path.read_text())["digests"]
    assert "key_id" not in json.loads(path.read_text())["digests"]


def test_list_and_latest_helpers(tmp_path):
    _write(
        tmp_path,
        run_id="20261218-190000-proof-kani-older",
        target_id="alpha",
        started_at="2026-12-18T19:00:00Z",
        completed_at="2026-12-18T19:00:10Z",
    )
    _write(
        tmp_path,
        run_id="20261218-190300-proof-kani-beta",
        target_id="beta",
        started_at="2026-12-18T19:03:00Z",
        completed_at="2026-12-18T19:03:10Z",
    )
    _write(
        tmp_path,
        run_id="20261218-190500-proof-kani-newest",
        target_id="alpha",
        started_at="2026-12-18T19:05:00Z",
        completed_at="2026-12-18T19:05:19Z",
    )

    assert proof_receipt.list_run_ids(tmp_path) == [
        "20261218-190000-proof-kani-older",
        "20261218-190300-proof-kani-beta",
        "20261218-190500-proof-kani-newest",
    ]
    assert proof_receipt.latest_receipt_path(tmp_path).parent.name == "20261218-190500-proof-kani-newest"
    assert (
        proof_receipt.latest_receipt_path(tmp_path, target_id="beta").parent.name == "20261218-190300-proof-kani-beta"
    )
    latest = proof_receipt.latest_receipt(tmp_path, target_id="alpha")
    assert latest["run_id"] == "20261218-190500-proof-kani-newest"
    assert latest["target_id"] == "alpha"


def test_list_helpers_are_empty_without_proof_runs(tmp_path):
    assert proof_receipt.list_receipt_paths(tmp_path) == []
    assert proof_receipt.list_run_ids(tmp_path) == []
    assert proof_receipt.latest_receipt_path(tmp_path) is None
    assert proof_receipt.latest_receipt(tmp_path) is None


# ---------------------------------------------------------------------------
# Strict envelope validation additions
# ---------------------------------------------------------------------------


def test_build_receipt_allows_pre_seal_validation(tmp_path):
    doc = _build(tmp_path)
    assert "digests" not in doc
    proof_receipt.validate(doc)
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.validate(doc, sealed=True)


def test_validate_rejects_proved_with_failed_harness_result(tmp_path):
    with pytest.raises(proof_receipt.ProofReceiptError):
        _build(tmp_path, status="PROVED", harness_result="failed")


def test_validate_rejects_proved_with_undetermined_harness_result(tmp_path):
    with pytest.raises(proof_receipt.ProofReceiptError):
        _build(tmp_path, status="PROVED", harness_result="undetermined")


@pytest.mark.parametrize(
    "field",
    [
        "failed_checks",
        "counterexamples",
        "disallowed_bounds",
        "disallowed_stubs",
        "disallowed_assumptions",
        "disallowed_flags",
        "impl_backdoor_findings",
        "missing_targets",
        "spec_lock_violations",
        "build_config_violations",
        "policy_violations",
    ],
)
def test_validate_rejects_non_empty_enforcement_lists(tmp_path, field):
    doc = _build(tmp_path)
    doc[field] = ["finding"]
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.validate(doc)


def test_validate_rejects_non_zero_unreachable_checks(tmp_path):
    doc = _build(tmp_path)
    doc["checks_summary"] = {"total": 2, "succeeded": 0, "failed": 0, "unreachable": 1, "undetermined": 1}
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.validate(doc)


def test_validate_rejects_missing_started_at_or_completed_at(tmp_path):
    doc = _build(tmp_path)
    doc.pop("started_at")
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.validate(doc)
    doc = _build(tmp_path)
    doc.pop("completed_at")
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.validate(doc)


def test_validate_rejects_wrong_digests_input_keys(tmp_path):
    doc = _build(tmp_path)
    doc["digests_input"].pop("impl_digest")
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.validate(doc)
    doc = _build(tmp_path)
    doc["digests_input"]["extra_digest"] = "sha256:" + "0" * 64
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.validate(doc)


def test_validate_rejects_bad_digest_input_format(tmp_path):
    doc = _build(tmp_path)
    doc["digests_input"]["impl_digest"] = "not-a-digest"
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.validate(doc)


def test_validate_rejects_missing_git_head_or_tree_fingerprint(tmp_path):
    doc = _build(tmp_path)
    doc["git"].pop("head")
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.validate(doc)
    doc = _build(tmp_path)
    doc["git"].pop("tree_fingerprint")
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.validate(doc)


def test_validate_rejects_whitespace_only_required_strings(tmp_path):
    doc = _build(tmp_path)
    doc["target_id"] = "   "
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.validate(doc)


# ---------------------------------------------------------------------------
# Sealed integrity on load
# ---------------------------------------------------------------------------


def test_load_receipt_fails_on_tampered_log(tmp_path):
    path = _write(tmp_path)
    log_path = path.parent / STDOUT_LOG
    log_path.write_text(log_path.read_text() + "tampered\n", encoding="utf-8")
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.load_receipt(tmp_path, RUN_ID)


def test_load_receipt_fails_on_missing_log(tmp_path):
    path = _write(tmp_path)
    (path.parent / STDERR_LOG).unlink()
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.load_receipt(tmp_path, RUN_ID)


def test_load_receipt_fails_on_symlink_log(tmp_path):
    path = _write(tmp_path)
    log_path = path.parent / STDERR_LOG
    target = log_path.resolve()
    log_path.unlink()
    log_path.symlink_to(target)
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.load_receipt(tmp_path, RUN_ID)


def test_load_receipt_fails_on_unsigned_receipt_when_key_configured(tmp_path):
    _write(tmp_path)
    receipt_signing.generate_key(tmp_path)
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.load_receipt(tmp_path, RUN_ID)


def test_load_receipt_fails_on_signature_mismatch(tmp_path):
    receipt_signing.generate_key(tmp_path)
    path = _write(tmp_path)
    payload = json.loads(path.read_text())
    payload["digests"]["signature"] = "0" * 64
    localio.write_json(path, payload)
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.load_receipt(tmp_path, RUN_ID)


def test_load_receipt_fails_on_missing_key_for_signed_receipt(tmp_path, monkeypatch):
    receipt_signing.generate_key(tmp_path)
    path = _write(tmp_path)
    payload = json.loads(path.read_text())
    assert "signature" in payload["digests"]
    monkeypatch.setenv("BRIGADE_RECEIPT_SIGNING_KEY_FILE", str(tmp_path / "missing-key"))
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.load_receipt(tmp_path, RUN_ID)


# ---------------------------------------------------------------------------
# Freshness with on-disk integrity verification
# ---------------------------------------------------------------------------


def test_evaluate_freshness_with_target_detects_log_tamper(tmp_path):
    path = _write(tmp_path)
    payload = json.loads(path.read_text())
    log_path = path.parent / STDOUT_LOG
    log_path.write_text(log_path.read_text() + "tampered\n", encoding="utf-8")
    result = proof_receipt.evaluate_freshness(
        payload,
        current_digests=dict(DIGESTS),
        current_git=dict(GIT),
        target=tmp_path,
    )
    assert result["fresh"] is False
    assert "digests.integrity" in result["stale_fields"]


def test_evaluate_freshness_with_target_accepts_intact_receipt(tmp_path):
    path = _write(tmp_path)
    payload = json.loads(path.read_text())
    result = proof_receipt.evaluate_freshness(
        payload,
        current_digests=dict(DIGESTS),
        current_git=dict(GIT),
        target=tmp_path,
    )
    assert result == {"fresh": True, "stale_fields": []}


# ---------------------------------------------------------------------------
# latest_receipt fails closed on a corrupt newest receipt
# ---------------------------------------------------------------------------


def test_latest_receipt_fails_closed_on_corrupt_newest(tmp_path):
    _write(
        tmp_path,
        run_id="20261218-190000-proof-kani-older",
        target_id="alpha",
        started_at="2026-12-18T19:00:00Z",
        completed_at="2026-12-18T19:00:10Z",
    )
    newest = _write(
        tmp_path,
        run_id="20261218-190500-proof-kani-newest",
        target_id="alpha",
        started_at="2026-12-18T19:05:00Z",
        completed_at="2026-12-18T19:05:19Z",
    )
    newest.write_text("not json", encoding="utf-8")
    with pytest.raises(proof_receipt.ProofReceiptError):
        proof_receipt.latest_receipt(tmp_path, target_id="alpha")


def test_validate_accepts_non_proved_findings(tmp_path):
    doc = _build(tmp_path)
    doc["status"] = "UNPROVED"
    doc["harness_result"] = "failed"
    doc["failed_checks"] = [{"id": "check1", "status": "failed"}]
    doc["counterexamples"] = ["trace"]
    doc["checks_summary"] = {"total": 1, "succeeded": 0, "failed": 1, "unreachable": 0, "undetermined": 0}
    proof_receipt.validate(doc)


def test_receipts_verify_rejects_proof_receipt_missing_digests(tmp_path):
    target = tmp_path / "repo"
    run_dir = target / ".brigade/proof/runs/run1"
    run_dir.mkdir(parents=True)
    (run_dir / "receipt.json").write_text(
        json.dumps({"schema": "brigade.proof_receipt.v1", "run_id": "run1", "status": "PROVED"}) + "\n",
        encoding="utf-8",
    )
    payload = receipts_cmd.verify_payload(target)
    assert payload["summary"]["mismatch"] >= 1
    assert payload["summary"]["legacy"] == 0
