"""Exercise the trusted draft, content-policy ingest, and read-only CLI together."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from brigade import causal_receipt, cli, handoff_origin, memory_care_journal as journal, receipt_signing, runs_cmd
from brigade.handoff_cmd import drafts
from tests.test_ingest_content_policy import CARD, CARD_PATH, run_ingest
from tests.test_runs_cmd import _write_checkpointed_parent_run

RUN = "20260817-120000-parent-aaaaaa"
OTHER = "20260817-120001-other-bbbbbb"
CARD_REL = Path(CARD_PATH)
BEFORE_STATE = Path(".brigade/memory-care/before-state")


def _run(target, run_id, *, plan=False):
    directory = target / ".brigade/runs" / run_id
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "run.json"
    doc = {causal_receipt.ARTIFACT_FIELD: causal_receipt.recorded_run(run_id=run_id)}
    if plan:
        receipt = causal_receipt.recorded_plan(run_id=run_id)
        (directory / "plan.json").write_text(json.dumps({causal_receipt.ARTIFACT_FIELD: receipt}))
        doc[causal_receipt.ARTIFACT_FIELD] = causal_receipt.recorded_run(
            run_id=run_id, plan_digest=causal_receipt.receipt_digest(receipt)
        )
    path.write_text(json.dumps(doc))
    return path


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.delenv("BRIGADE_RUN_ID", raising=False)
    receipt_signing.generate_key(tmp_path)
    _run(tmp_path, RUN, plan=True)
    _run(tmp_path, OTHER, plan=True)
    return tmp_path


def _draft(target, *, parent=None, update=False, name="policy.md", change="A durable fact."):
    return Path(
        drafts.build_draft(
            target=target,
            title=f"Record {name} {change}",
            summary="A durable fact.",
            content=CARD.replace("card-policy", f"card-{Path(name).stem}").replace("A durable fact.", change),
            fact=["A recorded fact."],
            evidence=["A recorded observation."],
            action="update-card" if update else "create-card",
            inbox=".claude/memory-handoffs",
            target_card=name,
            causal_parent=parent,
        )["path"]
    )


def _snapshot(target):
    return {
        path.relative_to(target).as_posix(): (
            path.stat().st_ino,
            path.stat().st_mtime_ns,
            path.stat().st_mode,
            path.read_bytes() if path.is_file() else None,
        )
        for path in target.rglob("*")
    }


def _preview(target, capsys, subject=f"run:{RUN}"):
    capsys.readouterr()
    before = _snapshot(target)
    assert cli.main(["memory", "care", "rollback-preview", subject, "--target", str(target), "--json"]) == 0
    output = capsys.readouterr().out
    assert _snapshot(target) == before
    assert str(target) not in output
    assert "A durable fact." not in output
    return json.loads(output)


def test_before_state_binds_exact_bytes_to_pending_decision_and_deduplicates(workspace, monkeypatch):
    dest = workspace / CARD_REL
    dest.parent.mkdir(parents=True)
    before = CARD.replace("A durable fact.", "Un café.").replace("\n", "\r\n").encode()
    digest = hashlib.sha256(before).hexdigest()
    capture = workspace / BEFORE_STATE / f"{digest}.bin"
    execute = journal.kernel.execute

    def check_pending(plan, *, target):
        record = target / journal.JOURNAL_REL / plan.operation_id / "decision.json"
        data = json.loads(record.read_bytes())
        assert data["status"] == "pending"
        assert data["before_state"] == {"sha256": digest, "size_bytes": len(before)}
        assert capture.read_bytes() == dest.read_bytes() == before
        decision = journal.load(target, plan.operation_id)
        assert journal.before_bytes(target, decision, CARD_PATH) == before
        return execute(plan, target=target)

    monkeypatch.setattr(journal.kernel, "execute", check_pending)
    dest.write_bytes(before)
    _draft(workspace, parent=f"run:{RUN}", update=True)
    assert run_ingest(workspace).promoted == 1
    first = capture.stat()
    dest.write_bytes(before)
    _draft(workspace, parent=f"run:{OTHER}", update=True, change="A separate observation.")
    assert run_ingest(workspace).promoted == 1
    assert list(capture.parent.iterdir()) == [capture]
    assert os.path.samestat(first, capture.stat())
    assert capture.stat().st_mtime_ns == first.st_mtime_ns
    if os.name == "posix":
        assert capture.stat().st_mode & 0o077 == capture.parent.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("existing", [False, True], ids=["create", "empty"])
def test_before_state_distinguishes_absence_from_empty_bytes(workspace, existing):
    dest = workspace / CARD_REL
    if existing:
        dest.parent.mkdir(parents=True)
        dest.write_bytes(b"")
    _draft(workspace, parent=f"run:{RUN}", update=existing)
    assert run_ingest(workspace).promoted == 1
    (record,) = (workspace / journal.JOURNAL_REL).glob("*/decision.json")
    data = json.loads(record.read_bytes())
    assert data["before_absent"] == [not existing]
    if existing:
        digest = hashlib.sha256(b"").hexdigest()
        assert data["before_state"] == {"sha256": digest, "size_bytes": 0}
        assert (workspace / BEFORE_STATE / f"{digest}.bin").read_bytes() == b""
    else:
        assert data["before_state"] == {"absent": True}
        assert not (workspace / BEFORE_STATE).exists()


@pytest.mark.parametrize("problem", ["corrupt", "unavailable"])
def test_before_state_failure_refuses_card_write(workspace, problem):
    dest = workspace / CARD_REL
    dest.parent.mkdir(parents=True)
    before = CARD.encode()
    dest.write_bytes(before)
    _draft(workspace, parent=f"run:{RUN}", update=True)
    digest = hashlib.sha256(before).hexdigest()
    capture = workspace / BEFORE_STATE / f"{digest}.bin"
    capture.parent.mkdir(parents=True, mode=0o700)
    if problem == "corrupt":
        capture.write_bytes(b"bad!" + before[4:])
        capture.chmod(0o600)
    else:
        capture.mkdir()
    stats = run_ingest(workspace)
    assert stats.inboxed == stats.failed == 1
    assert stats.promoted == 0
    assert dest.read_bytes() == before
    assert not list((workspace / journal.JOURNAL_REL).glob("*/decision.json"))
    if problem == "corrupt":
        assert capture.read_bytes() == b"bad!" + before[4:]


def test_before_state_interruption_preserves_pending_decision_and_reuses_capture(workspace, monkeypatch):
    dest = workspace / CARD_REL
    dest.parent.mkdir(parents=True)
    before = CARD.encode()
    dest.write_bytes(before)
    _draft(workspace, parent=f"run:{RUN}", update=True)

    class Interrupted(BaseException):
        pass

    def interrupt(*args, **kwargs):
        raise Interrupted

    with monkeypatch.context() as patch:
        patch.setattr(journal.kernel, "execute", interrupt)
        with pytest.raises(Interrupted):
            run_ingest(workspace)
    assert dest.read_bytes() == before
    (record,) = (workspace / journal.JOURNAL_REL).glob("*/decision.json")
    pending = json.loads(record.read_bytes())
    assert pending["status"] == "pending"
    (capture,) = (workspace / BEFORE_STATE).iterdir()
    assert pending["before_state"]["sha256"] == capture.stem
    assert capture.read_bytes() == before
    first = capture.stat()

    assert run_ingest(workspace).promoted == 0
    assert dest.read_bytes() == before
    _draft(workspace, parent=f"run:{OTHER}", update=True, change="A separate observation.")
    assert run_ingest(workspace).promoted == 1
    assert os.path.samestat(first, capture.stat())
    assert json.loads(record.read_bytes()) == pending


def test_before_state_checks_newly_published_bytes(workspace, monkeypatch):
    dest = workspace / CARD_REL
    dest.parent.mkdir(parents=True)
    before = CARD.encode()
    dest.write_bytes(before)
    _draft(workspace, parent=f"run:{RUN}", update=True)
    publish = journal._publish_capture

    def corrupt(parent, name, content):
        publish(parent, name, b"z" + content[1:])

    monkeypatch.setattr(journal, "_publish_capture", corrupt)
    stats = run_ingest(workspace)
    assert stats.inboxed == stats.failed == 1
    assert stats.promoted == 0
    assert dest.read_bytes() == before
    assert not list((workspace / journal.JOURNAL_REL).glob("*/decision.json"))


def test_before_state_does_not_mark_workspace_as_reflect_folder(workspace):
    from brigade import memory_verify_run

    dest = workspace / CARD_REL
    dest.parent.mkdir(parents=True)
    dest.write_bytes(CARD.encode())
    _draft(workspace, parent=f"run:{RUN}", update=True)
    assert run_ingest(workspace).promoted == 1
    assert (workspace / BEFORE_STATE).is_dir()
    assert not memory_verify_run.reflect_folder(workspace)
    assert memory_verify_run.install_refusal(workspace) != memory_verify_run.REFLECT_REFUSAL

    (workspace / memory_verify_run.REFLECT_FOLDER).mkdir(parents=True)
    assert memory_verify_run.install_refusal(workspace) == memory_verify_run.REFLECT_REFUSAL
    with pytest.raises(memory_verify_run.VerifyRunError, match="must not be the reflect job"):
        memory_verify_run._run(workspace, {}, dry_run=True, list_ids=False, now=0, commits=None)


@pytest.mark.parametrize("budget", ["entries", "bytes"])
def test_before_state_capacity_counts_orphans_and_allows_reuse(workspace, monkeypatch, capsys, budget):
    from tests.test_ingest_content_policy import review_reason

    dest = workspace / CARD_REL
    dest.parent.mkdir(parents=True)
    before = CARD.encode()
    orphan = before.replace(b"A durable fact.", b"An orphan fact.")
    dest.write_bytes(before)
    _draft(workspace, parent=f"run:{RUN}", update=True)
    assert run_ingest(workspace).promoted == 1
    captures = workspace / BEFORE_STATE
    first = captures / f"{hashlib.sha256(before).hexdigest()}.bin"

    dest.write_bytes(orphan)
    _draft(workspace, parent=f"run:{OTHER}", update=True, change="Another fact.")
    assert run_ingest(workspace).promoted == 1
    orphan_blob = captures / f"{hashlib.sha256(orphan).hexdigest()}.bin"
    orphan_stage = captures / f".{orphan_blob.name}.{'f' * 32}.tmp"
    orphan_blob.rename(orphan_stage)

    if budget == "entries":
        monkeypatch.setattr(journal, "_BEFORE_STATE_MAX_ENTRIES", 2)
    else:
        # The new capture would fit beside the final blob alone, but not with the staging orphan.
        monkeypatch.setattr(journal, "_BEFORE_STATE_MAX_BYTES", len(before) + len(orphan))
    original = first.stat()
    dest.write_bytes(before)
    _draft(workspace, parent=f"run:{RUN}", update=True, change="Reuse the first bytes.")
    assert run_ingest(workspace).promoted == 1
    assert os.path.samestat(original, first.stat())

    new = b"x"
    dest.write_bytes(new)
    _draft(workspace, parent=f"run:{RUN}", update=True, change="A new capture.")
    stats = run_ingest(workspace)
    assert stats.promoted == 0 and stats.inboxed == stats.failed == 1
    assert "before-state capture store is at capacity" in capsys.readouterr().err
    assert review_reason(workspace) == "reason: content-policy-error"
    assert dest.read_bytes() == new
    assert set(captures.iterdir()) == {first, orphan_stage}
    assert len(list((workspace / journal.JOURNAL_REL).glob("*/decision.json"))) == 3


def test_before_state_admission_and_publication_hold_the_proposal_lock(workspace, monkeypatch):
    dest = workspace / CARD_REL
    dest.parent.mkdir(parents=True)
    dest.write_bytes(CARD.encode())
    _draft(workspace, parent=f"run:{RUN}", update=True)
    path = workspace / ".brigade/memory/proposals/proposal.lock"
    probe = """
import sys
from pathlib import Path
from brigade.inbox_lock import InboxLockTimeout, held_file_lock

try:
    with held_file_lock(Path(sys.argv[1]), deadline_seconds=0.05):
        pass
except InboxLockTimeout:
    sys.exit(3)
"""

    def child_exit_code():
        return subprocess.run([sys.executable, "-c", probe, str(path)], timeout=10, check=False).returncode

    observed = []
    inventory = journal._capture_inventory
    publish = journal._publish_capture

    def check_inventory(parent):
        observed.append(("inventory", child_exit_code()))
        return inventory(parent)

    def check_publication(parent, name, data):
        observed.append(("publication", child_exit_code()))
        return publish(parent, name, data)

    monkeypatch.setattr(journal, "_capture_inventory", check_inventory)
    monkeypatch.setattr(journal, "_publish_capture", check_publication)
    assert run_ingest(workspace).promoted == 1
    assert observed == [("inventory", 3), ("publication", 3)]
    assert child_exit_code() == 0


@pytest.mark.skipif(os.name != "posix", reason="POSIX publication uses a link and unlink fallback")
@pytest.mark.parametrize("alias_kind", ["matching-stage", "wrong-stage", "outside-store"])
def test_before_state_handles_interrupted_publication_pair(workspace, monkeypatch, alias_kind):
    dest = workspace / CARD_REL
    dest.parent.mkdir(parents=True)
    before = CARD.encode()
    dest.write_bytes(before)
    _draft(workspace, parent=f"run:{RUN}", update=True)
    assert run_ingest(workspace).promoted == 1
    captures = workspace / BEFORE_STATE
    final = captures / f"{hashlib.sha256(before).hexdigest()}.bin"
    stage = {
        "matching-stage": captures / f".{final.name}.{'a' * 32}.tmp",
        "wrong-stage": captures / f".{'0' * 64}.bin.{'a' * 32}.tmp",
        "outside-store": workspace / "external-link.bin",
    }[alias_kind]
    os.link(final, stage)
    monkeypatch.setattr(journal, "_BEFORE_STATE_MAX_ENTRIES", 2)

    dest.write_bytes(before)
    _draft(workspace, parent=f"run:{OTHER}", update=True, change="Reuse the interrupted capture.")
    stats = run_ingest(workspace)
    if alias_kind != "matching-stage":
        assert stats.promoted == 0 and stats.inboxed == stats.failed == 1
        assert dest.read_bytes() == before
        return

    assert stats.promoted == 1
    assert final.stat().st_nlink == 2
    assert set(captures.iterdir()) == {final, stage}
    after = dest.read_bytes()
    _draft(workspace, parent=f"run:{RUN}", update=True, change="Capture different bytes.")
    assert run_ingest(workspace).promoted == 0
    assert dest.read_bytes() == after

    monkeypatch.setattr(journal, "_BEFORE_STATE_MAX_ENTRIES", 4)
    _draft(workspace, parent=f"run:{OTHER}", update=True, change="Retry with capture capacity.")
    assert run_ingest(workspace).promoted == 1
    assert (captures / f"{hashlib.sha256(after).hexdigest()}.bin").read_bytes() == after


def test_before_state_unsafe_inventory_refuses_digest_reuse(workspace):
    dest = workspace / CARD_REL
    dest.parent.mkdir(parents=True)
    before = CARD.encode()
    dest.write_bytes(before)
    _draft(workspace, parent=f"run:{RUN}", update=True)
    assert run_ingest(workspace).promoted == 1
    captures = workspace / BEFORE_STATE
    (captures / f"{'a' * 64}.bin").mkdir()
    dest.write_bytes(before)
    _draft(workspace, parent=f"run:{RUN}", update=True, change="Would reuse the capture.")
    stats = run_ingest(workspace)
    assert stats.promoted == 0 and stats.inboxed == stats.failed == 1
    assert dest.read_bytes() == before
    assert len(list((workspace / journal.JOURNAL_REL).glob("*/decision.json"))) == 1


def test_before_state_dry_run_writes_nothing(workspace):
    from brigade import ingest

    dest = workspace / CARD_REL
    dest.parent.mkdir(parents=True)
    dest.write_bytes(CARD.encode())
    _draft(workspace, parent=f"run:{RUN}", update=True)
    before = _snapshot(workspace)
    stats = ingest.IngestStats()
    assert ingest.ingest_into(source=workspace, owner=workspace, stats=stats, dry_run=True, promote_cards=True) == 0
    assert stats.promoted == 1
    assert _snapshot(workspace) == before


def test_bound_publications_and_later_drift(workspace, capsys):
    path = _draft(workspace, parent=f"run:{RUN}")
    verified = handoff_origin.verify_handoff(workspace, path, path.read_bytes())
    receipt = json.loads(causal_receipt.handoff_sidecar_path(path).read_bytes())
    assert verified is not None
    assert verified.causal_receipt_digest == causal_receipt.receipt_digest(receipt)
    assert run_ingest(workspace).promoted == 1
    assert not path.exists()
    causal_receipt.handoff_sidecar_path(path).unlink()
    _draft(workspace, parent=f"run:{RUN}", update=True, change="A second observation.")
    assert run_ingest(workspace).promoted == 1
    _draft(workspace, parent=f"run:{OTHER}", update=True, change="A separate observation.")
    assert run_ingest(workspace).promoted == 1
    _draft(workspace, parent=f"run:{OTHER}", name="separate.md", change="Another subject.")
    assert run_ingest(workspace).promoted == 1
    (workspace / CARD_REL).write_bytes(b"")

    result = _preview(workspace, capsys)
    (path_report,) = result["paths"]
    assert path_report["path_id"] == hashlib.sha256(CARD_PATH.encode()).hexdigest()
    first, second = path_report["writes"]
    assert first["before_sha256"] is None
    assert second["before_sha256"] == first["after_sha256"]
    assert all(row["attribution"] == "attributable" for row in (first, second))
    assert path_report["live"] == "drift"
    assert path_report["live_sha256"] == hashlib.sha256(b"").hexdigest()
    (later,) = path_report["later_writes"]
    assert later["attribution"] == "unrelated"
    assert later["before_sha256"] == second["after_sha256"]
    assert "policy.md" not in json.dumps(result)
    assert _preview(workspace, capsys, f"plan:{RUN}")["paths"] == result["paths"]


@pytest.mark.parametrize(
    "rewrite",
    [
        "wrong",
        "missing",
        "malformed",
        "surrogate",
        pytest.param("linked", marks=pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")),
        "parent-missing",
        pytest.param("parent-linked", marks=pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")),
        "unbound",
    ],
)
def test_uncertain_attribution_keeps_filing(workspace, capsys, rewrite):
    path = _draft(workspace, parent=None if rewrite == "unbound" else f"run:{RUN}")
    sidecar = causal_receipt.handoff_sidecar_path(path)
    if rewrite == "wrong":
        parent = causal_receipt.recorded_run(run_id=OTHER)
        wrong = causal_receipt.recorded_handoff(
            handoff_id=path.stem,
            parent_kind="run",
            parent_id=OTHER,
            parent_digest=causal_receipt.receipt_digest(parent),
        )
        assert not causal_receipt.validate_receipt(wrong)
        sidecar.write_text(json.dumps(wrong))
    elif rewrite == "missing":
        sidecar.unlink()
    elif rewrite == "malformed":
        sidecar.write_text('{"parents":[{"kind":[] }]}')
    elif rewrite == "surrogate":
        sidecar.write_bytes(b'{"subject":"\\ud800"}')
    elif rewrite == "linked":
        outside = sidecar.with_name("other.json")
        sidecar.rename(outside)
        sidecar.symlink_to(outside)
    elif rewrite in {"parent-missing", "parent-linked"}:
        parent = workspace / ".brigade/runs" / RUN / "run.json"
        if rewrite == "parent-missing":
            parent.unlink()
        else:
            moved = parent.with_suffix(".previous")
            parent.rename(moved)
            parent.symlink_to(moved)

    assert run_ingest(workspace).promoted == 1
    result = _preview(workspace, capsys)
    assert result["paths"] == []
    assert result["coverage"]["unknown_decisions"] == 1
    (record,) = (workspace / journal.JOURNAL_REL).glob("*/decision.json")
    data = json.loads(record.read_bytes())
    assert "handoff_receipt" not in data
    assert "before_state" not in data
    assert not (workspace / BEFORE_STATE).exists()


def test_missing_ancestor_after_archive_is_unknown(workspace, capsys):
    _draft(workspace, parent=f"run:{RUN}")
    assert run_ingest(workspace).promoted == 1
    (workspace / ".brigade/runs" / RUN / "plan.json").unlink()
    report = _preview(workspace, capsys, f"plan:{RUN}")
    assert report["coverage"]["unknown_decisions"] == 1
    assert report["paths"] == []
    assert _preview(workspace, capsys)["paths"][0]["writes"][0]["attribution"] == "attributable"


def test_explicit_run_child_shares_derivation(workspace, capsys):
    parent = workspace / ".brigade/runs" / RUN
    receipt = causal_receipt.recorded_run(run_id=RUN)
    events = _write_checkpointed_parent_run(workspace, parent, extra={causal_receipt.ARTIFACT_FIELD: receipt})
    assert runs_cmd.child(RUN, events[-1].event_id, cwd=workspace) == 0
    (child,) = set(parent.parent.iterdir()) - {parent, parent.parent / OTHER}
    _draft(workspace, parent=f"run:{RUN}")
    assert run_ingest(workspace).promoted == 1
    result = _preview(workspace, capsys, f"run:{child.name}")
    assert result["paths"][0]["writes"][0]["attribution"] == "shared_derivation"
    assert not _preview(workspace, capsys, f"run:{OTHER}")["paths"]
    assert _preview(workspace, capsys)["paths"][0]["writes"][0]["attribution"] == "attributable"
    (parent / "events/lifecycle.jsonl").unlink()
    result = _preview(workspace, capsys, f"run:{child.name}")
    assert not result["paths"]
    assert result["coverage"]["unknown_decisions"] == 1


def test_preview_does_not_initialize(tmp_path, capsys, monkeypatch):
    from brigade import update_notify

    def unexpectedly_called(*args, **kwargs):
        pytest.fail("read-only preview ran a global side effect")

    monkeypatch.setattr(update_notify, "maybe_notify", unexpectedly_called)
    result = _preview(tmp_path, capsys)
    assert result["paths"] == []
    assert "journal_missing" in result["coverage"]["gaps"]
    assert cli.main(["memory", "care", "rollback-preview", "run:../bad", "--target", str(tmp_path)]) == 2
    assert list(tmp_path.iterdir()) == []


def test_same_name_draft_replacement_cannot_reuse_bound_stamp(workspace, monkeypatch, capsys):
    frozen = drafts.time.gmtime()
    monkeypatch.setattr(drafts.time, "gmtime", lambda *args: frozen)
    path = _draft(workspace, parent=f"run:{RUN}")
    original_stamp = handoff_origin.stamp_path(workspace, path).read_bytes()
    original = path.read_bytes()
    replacement = path.with_suffix(".replacement")
    replacement.write_bytes(original)
    replacement.replace(path)
    assert handoff_origin.stamp_path(workspace, path).read_bytes() == original_stamp
    assert handoff_origin.verify_handoff(workspace, path, original) is None
    assert run_ingest(workspace).inboxed == 1
    assert _preview(workspace, capsys)["paths"] == []


def test_later_journal_deletion_and_missing_preimage(workspace, capsys):
    _draft(workspace, parent=f"run:{RUN}")
    assert run_ingest(workspace).promoted == 1
    dest = workspace / CARD_REL
    dest.write_bytes(b"")
    decision = journal.commit(
        workspace,
        kind="undo",
        reason="local journaled write",
        card_id=None,
        changes=[journal.Change(CARD_PATH, b"", None)],
    )
    path_report = _preview(workspace, capsys)["paths"][0]
    assert path_report["live"] == "matches_journal"
    assert path_report["live_sha256"] is None
    (later,) = path_report["later_writes"]
    assert later["attribution"] == "outside_coverage"
    assert later["before_sha256"] == hashlib.sha256(b"").hexdigest()
    assert later["after_sha256"] is None

    (workspace / journal.JOURNAL_REL / decision.decision_id / "before/0.bin").unlink()
    result = _preview(workspace, capsys)
    assert "before_image_unavailable" in result["coverage"]["gaps"]
    assert result["paths"][0]["later_writes"][0]["before_unknown"] is True


def test_preview_reports_a_truncated_journal(workspace, monkeypatch, capsys):
    from brigade import memory_rollback_preview

    _draft(workspace, parent=f"run:{RUN}")
    assert run_ingest(workspace).promoted == 1
    monkeypatch.setattr(memory_rollback_preview, "MAX_DECISIONS", 0)
    result = _preview(workspace, capsys)
    assert result["paths"] == []
    assert "journal_truncated" in result["coverage"]["gaps"]


def test_cli_selects_parent_without_accepting_a_digest(workspace, capsys):
    assert (
        cli.main(
            [
                "handoff",
                "draft",
                "--target",
                str(workspace),
                "--title",
                "Record policy",
                "--summary",
                "A durable fact.",
                "--content",
                CARD,
                "--fact",
                "A recorded fact.",
                "--evidence",
                "A recorded observation.",
                "--inbox",
                ".claude/memory-handoffs",
                "--action",
                "create-card",
                "--target-card",
                "policy.md",
                "--causal-parent",
                f"run:{RUN}",
            ]
        )
        == 0
    )
    assert run_ingest(workspace).promoted == 1
    assert _preview(workspace, capsys)["paths"][0]["writes"][0]["attribution"] == "attributable"


def test_bound_worker_still_requires_review(workspace, monkeypatch, capsys):
    monkeypatch.setenv("BRIGADE_RUN_ID", "test-run")
    path = _draft(workspace, parent=f"run:{RUN}")
    verified = handoff_origin.verify_handoff(workspace, path, path.read_bytes())
    assert verified is not None and verified.causal_receipt_digest is not None
    assert run_ingest(workspace).inboxed == 1
    assert not (workspace / CARD_REL).exists()
    assert _preview(workspace, capsys)["paths"] == []
