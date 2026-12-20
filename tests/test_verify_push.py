"""Check pushed branch tips against worktree-local verification receipts."""

from __future__ import annotations

import ast
import io
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

import pytest

from brigade import code_graph_delta, localio, receipt_signing
from brigade.cli import main
from brigade.work_cmd import push_gate_hook, verification, verify_engine, verify_gate, verify_push, verify_runtime

from tests.test_pre_push_hook import HELPER_TIMEOUT_SECONDS, _hook_shell
from tests.test_verify_gate import DECLARATION, PREFIX, SELECTOR, _declaration, _git
from tests.test_verify_required import configure, plan, write

EXTRA_SELECTOR = "tests/test_other.py"


# These tests exercise verdicts. The dedicated deadline tests restore the product budget.
@pytest.fixture(autouse=True)
def verdict_budget(monkeypatch):
    monkeypatch.setattr(verify_push, "_BUDGET_SECONDS", 30.0)


def _commit(target, message="fixture change"):
    _git(target, "add", ".")
    _git(target, "commit", "--allow-empty", "-m", message)
    return _git(target, "rev-parse", "HEAD")


def _declare(target, *, coverage=False, malformed=False, prefix=None):
    path = target / DECLARATION
    path.parent.mkdir(exist_ok=True)
    data = json.loads(_declaration())
    data["needs_plan_coverage"] = coverage
    if prefix is not None:
        data["argv_prefix"] = prefix
    path.write_text("{" if malformed else json.dumps(data), encoding="utf-8")


@pytest.fixture
def push_repo(tmp_path):
    _git(tmp_path, "init", "-b", "main")
    _git(tmp_path, "config", "user.name", "Test")
    _git(tmp_path, "config", "user.email", "test@example.invalid")
    _git(tmp_path, "remote", "add", "origin", str(tmp_path / "unused-remote"))
    (tmp_path / ".gitignore").write_text(".brigade/\n", encoding="utf-8")
    (tmp_path / "src.py").write_text("value = 1\n", encoding="utf-8")
    base = _commit(tmp_path)
    _git(tmp_path, "update-ref", "refs/remotes/origin/main", base)
    return tmp_path


def _policy(target, **kwargs):
    _declare(target, **kwargs)
    base = _commit(target, "add required check")
    _git(target, "update-ref", "refs/remotes/origin/main", base)
    return base


def _tree(target):
    return _git(target, "rev-parse", "HEAD^{tree}")


def _receipt(
    target,
    tree,
    *,
    second=1,
    status="completed",
    plan=None,
    argv=None,
    passed=1,
    command_status=None,
    failed=0,
    errors=0,
    deselected=None,
    started_at=None,
    extra_commands=(),
    tree_stable=True,
):
    receipt = {
        "status": status,
        "started_at": started_at if started_at is not None else f"2026-01-01T12:00:{second:02d}+00:00",
        "tree_stable": tree_stable,
        "tree_fingerprint": tree,
        "commands": [
            {
                "argv": [*PREFIX, SELECTOR] if argv is None else argv,
                "test_outcomes": {
                    "passed": passed,
                    "failed": failed,
                    "errors": errors,
                    "no_tests_ran": passed == failed == errors == 0,
                    **({"deselected": deselected} if deselected is not None else {}),
                },
                **({"status": command_status} if command_status else {}),
            },
            *extra_commands,
        ],
    }
    verify_gate.stamp_gating(target, receipt)
    if plan is not None:
        eligible = not plan["missing_files"]
        receipt["gating"]["eligible"] = eligible
        receipt["gating"]["reason"] = "passed_required_check" if eligible else "plan_files_missing"
        receipt["gating"]["plan"] = plan
    path = target / ".brigade" / "work" / "verify-runs" / f"20260101-1200{second:02d}-work-verify-ffff00"
    path.mkdir(parents=True)
    receipt_path = path / "receipt.json"
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    return receipt_path


def _check(target, capsys, *options):
    code = main(["work", "verify", "push-check", "--target", str(target), "--json", *options])
    output = capsys.readouterr()
    return code, json.loads(output.out)["refs"]


def _single(target, capsys):
    code, [result] = _check(target, capsys, "--ref", "HEAD")
    return code, result


def _line(commit, ref, remote=None):
    return f"refs/heads/local {commit} {ref} {remote or '0' * len(commit)}"


def test_verify_then_commit(push_repo, capsys):
    _policy(push_repo)
    (push_repo / "src.py").write_text("value = 2\n", encoding="utf-8")
    verified_tree = localio.tree_fingerprint(push_repo)
    _receipt(push_repo, verified_tree)
    _commit(push_repo)
    assert _tree(push_repo) == verified_tree
    assert _single(push_repo, capsys) == (0, {"ref": "HEAD", "status": "ok", "reason": None, "remedy": None})


@pytest.mark.parametrize("legacy", [True, False], ids=["legacy-receipt", "bounded-writer"])
def test_writer_graph_output_preserves_exact_tree_evidence(push_repo, capsys, monkeypatch, legacy):
    write(push_repo, "tests/a.py", "")
    write(push_repo, SELECTOR, "")
    configure(push_repo)
    plan(push_repo, [SELECTOR])
    base = _policy(push_repo, coverage=True)
    argv = [*PREFIX, SELECTOR]
    key = b"k" * 32
    monkeypatch.setattr(receipt_signing, "load_key", lambda _: (key, receipt_signing.key_id(key)))
    monkeypatch.setattr(verification, "_active_work_session_id", lambda _: "fixture-session")
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)
    monkeypatch.delenv("PYTHONPATH", raising=False)
    monkeypatch.delenv("PY", raising=False)
    monkeypatch.setattr(verify_push, "_BUDGET_SECONDS", 2.0)
    monkeypatch.setattr(code_graph_delta, "capture_before", lambda *args, **kwargs: {})
    monkeypatch.setattr(
        verify_runtime,
        "_run_verify_child_process",
        lambda *args, **kwargs: (
            "completed",
            0,
            "1 passed in 0.01s\n",
            "",
            {"passed": 1, "failed": 0, "errors": 0, "no_tests_ran": False, "deselected": 0},
        ),
    )
    # The deployed writer duplicated the escaped diff stream in its signed receipt and sidecar.
    output = '{"path":"src.py","operation":"change","name":"\\u00e9"}\n' * 315_000

    def graph(_target, run_dir, *_args, **_kwargs):
        commands = {"diff": {"stdout": output, "stderr": "", "returncode": 0}}
        delta = code_graph_delta._write_and_compact(run_dir, {"ok": True, "status": "ok", "commands": commands})
        if legacy:
            delta["commands"] = commands
        return delta

    # Verify the pinned base first, then write evidence for a distinct exact tree.
    monkeypatch.setattr(code_graph_delta, "capture_after_and_diff", lambda *args, **kwargs: {})
    assert verification.verify_run(target=push_repo, commands=[argv], reuse=False) == 0
    monkeypatch.setattr(code_graph_delta, "capture_after_and_diff", graph)
    write(push_repo, "src.py", "value = 2\n")
    assert verification.verify_run(target=push_repo, commands=[argv], reuse=False) == 0
    capsys.readouterr()
    root = push_repo / ".brigade" / "work" / "verify-runs"
    (path,) = [path for path in root.glob("*/receipt.json") if (path.parent / code_graph_delta.SIDECAR_NAME).is_file()]
    receipt = json.loads(path.read_bytes())
    assert receipt["gating"]["plan"]["base_commit"] == base
    assert receipt["gating"]["plan"]["missing_files"] == []
    assert receipt["gating"]["eligible"] is True
    assert receipt["planned_commands"] == [shlex.join(argv)]
    assert receipt["producer_work_session_id"] == "fixture-session"
    if legacy:
        assert path.stat().st_size > 18_000_000
    else:
        assert path.stat().st_size < 4 * 1024 * 1024
        assert receipt["code_graph_delta"]["commands"]["diff"] == {
            "stderr": "",
            "stdout_in_sidecar": True,
            "returncode": 0,
        }
    sidecar = path.parent / code_graph_delta.SIDECAR_NAME
    assert json.loads(sidecar.read_bytes())["commands"]["diff"]["stdout"] == output
    assert receipt["digests"]["logs"][sidecar.name] == localio.file_sha256(sidecar)
    digest = localio.canonical_json_digest(receipt, exclude_keys={"digests"})
    assert receipt["digests"]["receipt_sha256"] == digest
    assert receipt["digests"]["signature"] == receipt_signing.sign(digest, key)
    before = localio.file_sha256(path)
    _commit(push_repo)
    assert _tree(push_repo) == receipt["tree_fingerprint"]
    _code, _result = _single(push_repo, capsys)
    assert _result["status"] == "ok", _result
    code, [result] = _check(push_repo, capsys, "--ref", base)
    assert (code, result["status"]) == (0, "ok")
    assert localio.file_sha256(path) == before


def test_commit_changes_verified_tree(push_repo, capsys):
    _policy(push_repo)
    _receipt(push_repo, _tree(push_repo))
    (push_repo / "src.py").write_text("value = 2\n", encoding="utf-8")
    _commit(push_repo)
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (1, "missing_receipt")
    assert verify_gate.REQUIRED_TEST_FILES_PLACEHOLDER in result["remedy"]
    assert "brigade work verify required --worktree" in result["remedy"]


@pytest.mark.parametrize("committed_receipt", [True, False])
def test_dirty_worktree(push_repo, capsys, committed_receipt):
    _policy(push_repo)
    committed = _tree(push_repo)
    (push_repo / "src.py").write_text("value = 2\n", encoding="utf-8")
    _receipt(push_repo, committed if committed_receipt else localio.tree_fingerprint(push_repo))
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == ((0, "ok") if committed_receipt else (1, "missing_receipt"))


@pytest.mark.parametrize("status", ["busy", "running", "canceled"])
def test_unfinished_receipt_is_indeterminate(push_repo, capsys, status):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree, status=status)
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (3, "indeterminate")
    _receipt(push_repo, tree, second=2)
    assert _single(push_repo, capsys)[0] == 0


@pytest.mark.parametrize("passing_second", [1, 2])
def test_accepts_required_check_with_an_unrelated_run(push_repo, capsys, passing_second):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree, second=passing_second)
    _receipt(push_repo, tree, second=3 - passing_second, argv=["git", "status"])
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (0, "ok")


@pytest.mark.parametrize(("failure_second", "expected"), [(1, (0, "ok")), (2, (1, "rejected"))])
def test_latest_required_failure_or_pass_governs(push_repo, capsys, failure_second, expected):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree, second=3 - failure_second)
    _receipt(push_repo, tree, second=failure_second, status="failed", command_status="failed")
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == expected
    if code:
        assert result["reason"] == (
            "The most recent run of the required check did not complete successfully. An earlier run had passed."
        )


@pytest.mark.parametrize("command_status", ["failed", "timed_out"])
@pytest.mark.parametrize(("failure_second", "expected"), [(1, (0, "ok")), (2, (1, "rejected"))])
def test_unstable_required_failure_governs_when_newer(push_repo, capsys, command_status, failure_second, expected):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree, second=3 - failure_second)
    _receipt(push_repo, tree, second=failure_second, status="failed", command_status=command_status, tree_stable=False)
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == expected
    if code:
        assert "An earlier run had passed" in result["reason"]


@pytest.mark.parametrize("status", ["failed", "timed_out"])
def test_legacy_multi_command_failure_masks_an_older_pass(push_repo, capsys, status):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree)
    _receipt(push_repo, tree, second=2, status=status, extra_commands=[{"argv": ["git", "status"]}])
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (1, "rejected")
    assert "An earlier run had passed" in result["reason"]


@pytest.mark.parametrize("different_policy", [False, True], ids=["lint-fail-pass", "policy-changed"])
def test_newest_lint_does_not_hide_failure_before_pass(push_repo, capsys, different_policy):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree)
    failure_path = _receipt(push_repo, tree, second=2, status="failed", command_status="failed")
    if different_policy:
        receipt = json.loads(failure_path.read_text(encoding="utf-8"))
        receipt["gating"]["declaration_sha256"] = "f" * 64
        failure_path.write_text(json.dumps(receipt), encoding="utf-8")
    _receipt(push_repo, tree, second=3, argv=["git", "status"])
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (1, "rejected")
    assert "An earlier run had passed" in result["reason"]


@pytest.mark.parametrize(
    ("later", "expected"),
    [
        pytest.param({"status": "failed", "command_status": "failed", "passed": 0}, "rejected", id="no-tests"),
        pytest.param(
            {"status": "failed", "command_status": "timed_out", "passed": 0}, "rejected", id="timed-out-no-tests"
        ),
        pytest.param({"status": "rejected", "command_status": "rejected"}, "rejected", id="rejected"),
        pytest.param({"status": "canceled", "command_status": "failed"}, "rejected", id="canceled-after-failure"),
        pytest.param({"status": "failed", "command_status": "failed", "argv": PREFIX}, "rejected", id="no-selector"),
        pytest.param(
            {
                "status": "failed",
                "command_status": "completed",
                "extra_commands": [{"argv": ["git", "status"], "status": "failed"}],
            },
            "rejected",
            id="ineligible-multi-command-run",
        ),
        pytest.param({"status": "failed", "argv": ["git", "status"]}, "ok", id="unrelated-run"),
        pytest.param({"status": "running"}, "indeterminate", id="running"),
        pytest.param({"status": "canceled", "command_status": "interrupted"}, "indeterminate", id="interrupted"),
        pytest.param({"status": "busy", "command_status": "busy"}, "indeterminate", id="busy"),
        pytest.param(
            {"status": "rejected", "argv": ["git", "status"], "extra_commands": [{"status": "rejected"}]},
            "indeterminate",
            id="rejected-with-no-argv",
        ),
        *[
            pytest.param({"command_status": status}, "indeterminate", id=status)
            for status in ("killed", "error", "cancelled", "skipped", "unknown")
        ],
    ],
)
def test_newer_receipt_outcome_governs_unless_unrelated(push_repo, capsys, later, expected):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree)
    _receipt(push_repo, tree, second=2, **later)
    _, result = _single(push_repo, capsys)
    assert result["status"] == expected, result


@pytest.mark.parametrize(
    ("newer", "older_pass", "expected"),
    [
        ("refused", True, "ok"),
        ("refused", False, "missing_receipt"),
        ("ambiguous", True, "indeterminate"),
        ("required", True, "rejected"),
    ],
)
def test_intake_refusal_has_no_tree_evidence(push_repo, capsys, newer, older_pass, expected):
    _policy(push_repo)
    tree = _tree(push_repo)
    if older_pass:
        _receipt(push_repo, tree)
    wrapped = ["env", *PREFIX, SELECTOR]
    path = _receipt(
        push_repo, tree, second=2, status="failed", argv=wrapped if newer == "ambiguous" else None, passed=0
    )
    if newer == "refused":
        receipt = json.loads(path.read_text(encoding="utf-8"))
        command = shlex.join(wrapped) + " && git status"
        receipt.update(
            status="rejected",
            planned_commands=[command],
            commands=[{"status": "rejected", "exit_code": 2, "command": command, "test_outcomes": None}],
        )
        path.write_text(json.dumps(receipt), encoding="utf-8")
    assert _single(push_repo, capsys)[1]["status"] == expected


def test_writer_intake_refusal_is_ignored_for_the_pushed_tree(push_repo, capsys):
    _policy(push_repo)
    tree = _tree(push_repo)
    older = _receipt(push_repo, tree)
    assert (
        verification.verify_run(
            target=push_repo,
            commands=["./missing-verifier-tool"],
            code_graph_timeout=0.1,
            reuse=False,
        )
        == 2
    )
    capsys.readouterr()
    root = push_repo / ".brigade" / "work" / "verify-runs"
    (written,) = set(root.glob("*/receipt.json")) - {older}
    receipt = json.loads(written.read_text(encoding="utf-8"))
    assert receipt["status"] == "rejected"
    assert [record.get("status") for record in receipt["commands"]] == ["rejected"]
    assert all(record.get("exit_code") == 2 and "argv" not in record for record in receipt["commands"])
    assert len(receipt["planned_commands"]) == len(receipt["commands"])
    assert receipt["tree_fingerprint"] == tree
    assert _single(push_repo, capsys) == (0, {"ref": "HEAD", "status": "ok", "reason": None, "remedy": None})


@pytest.mark.parametrize(
    ("directory_name", "started_at", "reason"),
    [
        (None, None, None),
        ("backup-old", None, "start timestamp"),
        (None, "2026-01-01T12:00:03+00:00", "start timestamp"),
        ("20990101-120002-work-verify-ffff00", "2099-01-01T12:00:02Z", "start timestamp in the future"),
    ],
    ids=["well-formed", "invalid-directory-name", "mismatched-start-time", "future-start-time"],
)
def test_refused_receipt_is_ignored_only_when_well_formed(push_repo, capsys, directory_name, started_at, reason):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree)
    path = _receipt(push_repo, tree, second=2, started_at=started_at)
    receipt = json.loads(path.read_text(encoding="utf-8"))
    receipt.update(status="rejected", commands=[{"status": "rejected", "exit_code": 2, "test_outcomes": None}])
    path.write_text(json.dumps(receipt), encoding="utf-8")
    if directory_name is not None:
        path.parent.rename(path.parent.with_name(directory_name))
    code, result = _single(push_repo, capsys)
    if reason is None:
        assert (code, result["status"]) == (0, "ok")
    else:
        assert (code, result["status"]) == (3, "indeterminate")
        assert reason in result["reason"]


@pytest.mark.parametrize("status", ["failed", "rejected"])
def test_sole_unsuccessful_receipt_reports_not_completed(push_repo, capsys, status):
    _policy(push_repo)
    _receipt(push_repo, _tree(push_repo), status=status, command_status=status)
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (1, "rejected")
    assert result["reason"].startswith(("The selected run", "The most recent run"))
    assert result["reason"].endswith("of the required check did not complete successfully.")


def test_eligible_receipt_for_another_tree_is_missing(push_repo, capsys):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, "f" * len(tree))
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (1, "missing_receipt")
    assert result["reason"] == "No local verification receipt matches this tree."


def test_empty_receipt_directory_is_missing(push_repo, capsys):
    _policy(push_repo)
    (push_repo / ".brigade" / "work" / "verify-runs").mkdir(parents=True)
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (1, "missing_receipt")


@pytest.mark.parametrize("outcome", [{"failed": 1}, {"errors": 1}, {"command_status": "timed_out"}])
def test_required_failure_uses_recorded_outcomes_and_timeout(push_repo, capsys, outcome):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree)
    status = "failed" if outcome.get("command_status") else "completed"
    _receipt(push_repo, tree, second=2, status=status, passed=int("command_status" in outcome), **outcome)
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (1, "rejected")
    assert "An earlier run had passed" in result["reason"]


@pytest.mark.parametrize("failure_is_newer", [False, True])
def test_same_second_pass_and_failure_follow_start_time(push_repo, capsys, failure_is_newer):
    _policy(push_repo)
    tree = _tree(push_repo)
    passed = "2026-01-01T12:00:01Z"
    fractional = "2026-01-01T12:00:01.500000+00:00"
    _receipt(push_repo, tree, started_at=passed if failure_is_newer else fractional)
    _receipt(
        push_repo,
        tree,
        second=2,
        started_at=fractional if failure_is_newer else passed,
        status="failed",
        command_status="failed",
    )
    root = push_repo / ".brigade" / "work" / "verify-runs"
    failed_run = root / "20260101-120002-work-verify-ffff00"
    failed_run.rename(root / "20260101-120001-work-verify-aaaa00")
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == ((1, "rejected") if failure_is_newer else (0, "ok"))


@pytest.mark.parametrize("timestamp", [None, "invalid", "2026-01-01T12:00:01.000000+00:00"])
def test_unordered_same_second_pass_and_failure_are_indeterminate(push_repo, capsys, timestamp):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree, started_at="2026-01-01T12:00:01Z")
    failed = _receipt(push_repo, tree, second=2, status="failed", command_status="failed")
    receipt = json.loads(failed.read_text(encoding="utf-8"))
    if timestamp is None:
        del receipt["started_at"]
    else:
        receipt["started_at"] = timestamp
    failed.write_text(json.dumps(receipt), encoding="utf-8")
    failed.parent.rename(failed.parent.with_name("20260101-120001-work-verify-aaaa00"))
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (3, "indeterminate")
    assert "order" in result["reason"] or "timestamp" in result["reason"]


@pytest.mark.parametrize(
    ("argv", "passed", "reason"),
    [
        (["git", "status"], 1, "did not run the required check"),
        ([*PREFIX, SELECTOR], 0, "passed no tests"),
    ],
)
def test_rejects_ineligible_command(push_repo, capsys, argv, passed, reason):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree, argv=argv, passed=passed)
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (1, "rejected")
    assert reason in result["reason"]
    assert json.dumps([*PREFIX, verify_gate.REQUIRED_TEST_FILES_PLACEHOLDER]) in result["remedy"]


def test_rejection_prefers_latest_required_check(push_repo, capsys):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree, status="rejected")
    _receipt(push_repo, tree, second=2, passed=0)
    _receipt(push_repo, tree, second=3, argv=["git", "status"])
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (1, "rejected")
    assert result["reason"].startswith("The most recent run of the required check passed no tests")


@pytest.mark.parametrize(
    ("older", "expected"),
    [
        ("2026-01-01T12:00:01Z", (1, "rejected")),
        ("invalid", (3, "indeterminate")),
        ("0001-01-01T00:00:00+01:00", (3, "indeterminate")),
    ],
)
def test_rejection_checks_parsed_start_times(push_repo, capsys, older, expected):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree, started_at=older, argv=PREFIX)
    _receipt(push_repo, tree, second=2, passed=0)
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == expected
    if expected[1] == "rejected":
        assert "passed no tests" in result["reason"]


def test_updates_check_only_distinct_tip_trees(push_repo, capsys, monkeypatch):
    base = _policy(push_repo)
    (push_repo / "src.py").write_text("value = 2\n", encoding="utf-8")
    _commit(push_repo, "unverified intermediate")
    (push_repo / "src.py").write_text("value = 3\n", encoding="utf-8")
    tip = _commit(push_repo, "verified tip")
    tree = _tree(push_repo)
    _receipt(push_repo, tree)
    same_tree = _commit(push_repo, "same tree, different commit")
    (push_repo / "src.py").write_text("value = 4\n", encoding="utf-8")
    other = _commit(push_repo, "unverified tip")
    monkeypatch.setattr(
        sys,
        "stdin",
        io.StringIO(
            "\n".join(
                [
                    _line(tip, "refs/heads/first", base),
                    _line(same_tree, "refs/heads/second"),
                    _line(other, "refs/heads/other"),
                    _line("0" * len(tip), "refs/heads/deleted", tip),
                    _line(tip, "refs/tags/release"),
                    _line(tip, "refs/heads/no-op", tip),
                ]
            )
        ),
    )
    code, results = _check(push_repo, capsys)
    assert code == 1
    assert [(item["ref"], item["status"]) for item in results] == [
        ("refs/heads/first", "ok"),
        ("refs/heads/second", "ok"),
        ("refs/heads/other", "missing_receipt"),
    ]


def test_no_declaration(push_repo, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO("invalid pre-push input"))
    assert main(["work", "verify", "push-check", "--ref", "main", "--target", str(push_repo)]) == 0
    assert capsys.readouterr().out == ""
    assert _single(push_repo, capsys)[1]["status"] == "not_applicable"


def test_base_predates_policy(push_repo, monkeypatch, capsys):
    old = _git(push_repo, "rev-parse", "HEAD")
    _policy(push_repo)
    monkeypatch.setattr(sys, "stdin", io.StringIO(_line(old, "refs/heads/behind")))
    code, [result] = _check(push_repo, capsys)
    assert (code, result["status"]) == (3, "base_predates_policy")
    assert "Update the branch" in result["reason"]


def test_malformed_declaration(push_repo, capsys):
    _policy(push_repo, malformed=True)
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (3, "indeterminate")
    assert DECLARATION in result["reason"]


def test_slow_git_shares_the_deadline(push_repo, capsys, monkeypatch):
    real_eval = verify_push.verify_engine.evaluate_push_check
    monkeypatch.setattr(
        verify_push.verify_engine,
        "evaluate_push_check",
        lambda target, req, **kw: real_eval(target, {**req, "timeout_ms": 0}, **kw),
    )
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (3, "indeterminate")
    assert "two-second time limit" in result["reason"]


@pytest.mark.parametrize(("missing", "prior_pass"), [([], False), ([EXTRA_SELECTOR], False), ([EXTRA_SELECTOR], True)])
def test_plan_snapshot_and_remedy(push_repo, capsys, missing, prior_pass):
    base = _policy(push_repo, coverage=True)
    files = [SELECTOR, EXTRA_SELECTOR]
    plan = {
        "schema_version": 1,
        "snapshot_tree": _tree(push_repo),
        "base_commit": base,
        "mode": "selective",
        "missing_files": missing,
        "required_files": files,
        "run_argv": [*PREFIX, *files],
    }
    if prior_pass:
        _receipt(push_repo, _tree(push_repo), plan={**plan, "missing_files": []})
    _receipt(
        push_repo,
        _tree(push_repo),
        second=2,
        plan=plan,
    )
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == ((1, "rejected") if missing else (0, "ok"))
    if missing:
        assert EXTRA_SELECTOR in result["reason"]
        assert json.dumps([*PREFIX, *files]) in result["remedy"]
        assert "--worktree" not in result["remedy"]


def _merged_push(push_repo, plan_base):
    """Push a topic merged with an advanced main; return the pushed tree."""
    _declare(push_repo, coverage=True)
    ancestor = _commit(push_repo, "first policy base")
    _git(push_repo, "checkout", "-b", "topic")
    (push_repo / "src.py").write_text("value = 2\n", encoding="utf-8")
    if plan_base == "uncovered":
        (push_repo / "extra.py").write_text("", encoding="utf-8")
    _commit(push_repo, "branch change")
    _git(push_repo, "checkout", "main")
    (push_repo / "main.py").write_text("", encoding="utf-8")
    push_base = _commit(push_repo, "advance main")
    _git(push_repo, "update-ref", "refs/remotes/origin/main", push_base)
    _git(push_repo, "checkout", "topic")
    _git(push_repo, "merge", "--no-edit", "main")
    tree = _tree(push_repo)
    base = _git(push_repo, "rev-parse", "HEAD^1") if plan_base == "diverged" else ancestor
    _receipt(
        push_repo,
        tree,
        plan={
            "schema_version": 1,
            "base_commit": base,
            "snapshot_tree": tree,
            "mode": "selective",
            "required_files": [SELECTOR],
            "missing_files": [],
            "run_argv": [*PREFIX, SELECTOR],
        },
        deselected=0,
    )
    return tree


@pytest.mark.parametrize(
    ("plan_base", "message"),
    [("older", "older base"), ("uncovered", "older base"), ("diverged", "different base")],
)
def test_merge_of_default_branch_rejects_a_receipt_from_another_plan_base(push_repo, capsys, plan_base, message):
    _merged_push(push_repo, plan_base)
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (1, "rejected"), result
    assert message in result["reason"] and "Run it again after the merge" in result["reason"]
    assert "brigade work verify run" in result["remedy"]
    assert json.dumps([*PREFIX, SELECTOR]) in result["remedy"]


@pytest.mark.parametrize("module", [verify_push, push_gate_hook], ids=["verify_push", "push_gate_hook"])
def test_push_gate_modules_do_not_import_the_planner(module):
    source = Path(module.__file__)
    for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        names = [alias.name for alias in node.names]
        if isinstance(node, ast.ImportFrom) and node.module:
            names.append(node.module)
        assert not {"verify_required", "plan_snapshot"}.intersection(
            part for name in names for part in name.split(".")
        ), f"{source.name}:{node.lineno} imports the test planner"


@pytest.mark.parametrize("case", ["merge", "pass", "missing"])
def test_push_check_never_starts_the_planner(push_repo, capsys, monkeypatch, case):
    def unexpected(*args, **kwargs):
        pytest.fail("push-check started the test planner")

    monkeypatch.setattr(verify_engine, "plan_required", unexpected)
    if case == "merge":
        _merged_push(push_repo, "older")
        expected = (1, "rejected")
    elif case == "pass":
        _policy(push_repo)
        _receipt(push_repo, _tree(push_repo))
        expected = (0, "ok")
    else:
        _policy(push_repo)
        expected = (1, "missing_receipt")
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == expected, result


def test_only_offline_git_is_called(push_repo, capsys, monkeypatch):
    _policy(push_repo)
    _receipt(push_repo, _tree(push_repo))

    def unexpected(*args, **kwargs):
        pytest.fail("push-check attempted to snapshot, plan or run a test")

    monkeypatch.setattr(localio, "tree_fingerprint", unexpected)
    monkeypatch.setattr(verify_engine, "plan_required", unexpected)
    monkeypatch.setattr(verify_runtime, "_run_verify_child_process", unexpected)
    assert _single(push_repo, capsys)[0] == 0


@pytest.mark.parametrize(("matches_tree", "passing"), [(False, False), (True, False), (True, True)])
def test_bounded_scan_reports_indeterminate(push_repo, capsys, matches_tree, passing):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree)
    _receipt(
        push_repo, tree if matches_tree else "f" * len(tree), second=2, argv=None if passing else ["git", "status"]
    )
    root = push_repo / ".brigade" / "work" / "verify-runs"
    for i in range(verify_push._RECEIPT_LIMIT):
        run = root / f"20260101-120000-work-verify-{i:06x}"
        run.mkdir(parents=True, exist_ok=True)
        (run / "receipt.json").write_text("{}", encoding="utf-8")
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (3, "indeterminate")
    assert "scan reached its limit" in result["reason"]


def test_scan_cap_does_not_decide_using_partial_second(push_repo, capsys):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree)
    _receipt(push_repo, tree, second=2, status="failed")
    root = push_repo / ".brigade" / "work" / "verify-runs"
    (root / "20260101-120002-work-verify-ffff00").rename(root / "20260101-120001-work-verify-aaaa00")
    for i in range(verify_push._RECEIPT_LIMIT):
        run = root / f"20260101-120001-work-verify-{i:06x}"
        run.mkdir(parents=True, exist_ok=True)
        (run / "receipt.json").write_text("{}", encoding="utf-8")
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (3, "indeterminate")


@pytest.mark.parametrize("newer", [False, True])
@pytest.mark.parametrize("content", [b"{", b"[]", b'{"commands": [null]}', b"[" * 2000])
def test_malformed_receipt_only_blocks_when_it_could_decide(push_repo, capsys, newer, content):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree, second=1 if newer else 2)
    broken = _receipt(push_repo, tree, second=2 if newer else 1)
    broken.write_bytes(content)
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == ((3, "indeterminate") if newer else (0, "ok"))
    if newer:
        assert "malformed" in result["reason"] and result["remedy"].startswith("mv -- ")


def test_run_directory_without_receipt_is_not_evidence(push_repo, capsys, monkeypatch):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree)
    _receipt(push_repo, tree, second=2).unlink()
    monkeypatch.setattr(verify_push, "_RECEIPT_LIMIT", 1)
    assert _single(push_repo, capsys)[0] == 0


@pytest.mark.parametrize(
    "name",
    ["000-old-name", "20260101-120000-work-verify-abcdef", "20990101-120002-work-verify-abcdef"],
)
def test_invalid_name_of_matching_receipt_is_indeterminate(push_repo, capsys, name):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree)
    suspect = _receipt(push_repo, tree, second=2)
    suspect.parent.rename(suspect.parent.with_name(name))
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (3, "indeterminate")
    assert "timestamp" in result["reason"]


def test_future_timestamp_agreeing_with_name_is_indeterminate(push_repo, capsys):
    _policy(push_repo)
    future = _receipt(push_repo, _tree(push_repo), started_at="2099-01-01T12:00:01Z")
    future.parent.rename(future.parent.with_name("20990101-120001-work-verify-abcdef"))
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (3, "indeterminate")
    assert "future" in result["reason"]


def test_symlinked_run_directory_is_indeterminate(push_repo, capsys):
    _policy(push_repo)
    run = _receipt(push_repo, _tree(push_repo)).parent
    run.with_name("20260101-120002-work-verify-abcdef").symlink_to(run, target_is_directory=True)
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (3, "indeterminate")
    assert "symbolic link" in result["reason"]


@pytest.mark.parametrize("snapshot_matches", [False, True])
def test_tree_and_plan_snapshot_must_both_match(push_repo, capsys, snapshot_matches):
    base = _policy(push_repo, coverage=True)
    tree = _tree(push_repo)
    other = "f" * len(tree)
    _receipt(
        push_repo,
        other if snapshot_matches else tree,
        plan={
            "schema_version": 1,
            "snapshot_tree": tree if snapshot_matches else other,
            "base_commit": base,
            "mode": "selective",
            "missing_files": [],
            "required_files": [SELECTOR],
            "run_argv": [*PREFIX, SELECTOR],
        },
    )
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (1, "missing_receipt")


@pytest.mark.parametrize("count", [True, False, -1, 1.5, "1", None])
def test_invalid_outcome_count_is_malformed(push_repo, capsys, count):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree)
    path = _receipt(push_repo, tree, second=2)
    receipt = json.loads(path.read_text())
    receipt["commands"][0]["test_outcomes"]["deselected"] = count
    path.write_text(json.dumps(receipt), encoding="utf-8")
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (3, "indeterminate")
    assert "malformed" in result["reason"]


def test_invalid_input_is_usage_error(push_repo, capsys, monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO("invalid pre-push input"))
    assert main(["work", "verify", "push-check", "--target", str(push_repo)]) == 2
    assert "four fields" in capsys.readouterr().err


@pytest.mark.parametrize("problem", ["symlink", "malformed", "bad-name", "mismatch", "future"])
def test_exact_store_remedy_restores_verdict(push_repo, capsys, monkeypatch, problem):
    _policy(push_repo)
    tree = _tree(push_repo)
    good = _receipt(push_repo, tree)
    if problem == "symlink":
        offending = good.parent.with_name("20260101-120002-work-verify-abc123")
        offending.symlink_to(good.parent, target_is_directory=True)
    else:
        bad = _receipt(push_repo, tree, second=2, started_at="2099-01-01T12:00:02Z" if problem == "future" else None)
        if problem == "malformed":
            bad.write_text("{", encoding="utf-8")
            offending = bad
        else:
            name = {
                "bad-name": "backup-old",
                "mismatch": "20260101-120000-work-verify-abc123",
                "future": "20990101-120002-work-verify-abc123",
            }[problem]
            offending = bad.parent.with_name(name)
            bad.parent.rename(offending)
    sandbox = push_repo / "scratch folder"
    sandbox.mkdir()
    monkeypatch.setenv("TMPDIR", sandbox.as_posix())
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (3, "indeterminate")
    assert repr(str(offending)) in result["reason"] and result["remedy"].startswith("mv -- ")
    subprocess.run([_hook_shell(), "-c", result["remedy"]], cwd=push_repo, check=True, timeout=HELPER_TIMEOUT_SECONDS)
    assert not offending.exists()
    assert _single(push_repo, capsys)[0] == 0


def test_cap_remedy_uses_configured_archive_and_restores_verdict(push_repo, capsys, monkeypatch):
    _policy(push_repo)
    tree = _tree(push_repo)
    old = _receipt(push_repo, tree)
    _receipt(push_repo, tree, second=2)
    gate_config = push_repo / ".brigade" / "config.json"
    gate_config.write_text(
        '{"version": 1, "depth": "workspace", "harnesses": ["codex"], '
        '"verify_runs_keep": 1, "verify_archive_dir": ".brigade/custom-archive"}',
        encoding="utf-8",
    )
    old_time = time.time() - 120
    os.utime(old, (old_time, old_time))
    os.utime(old.parent, (old_time, old_time))
    root = push_repo / ".brigade" / "work" / "verify-runs"
    old_bytes = old.read_bytes()
    for i in range(verify_push._RECEIPT_LIMIT):
        run = root / f"20260101-120001-work-verify-{i:06x}"
        run.mkdir(parents=True, exist_ok=True)
        rec = run / "receipt.json"
        rec.write_bytes(old_bytes)
        os.utime(rec, (old_time, old_time))
        os.utime(run, (old_time, old_time))
    code, result = _single(push_repo, capsys)
    assert (code, result["status"]) == (3, "indeterminate")
    assert all(
        value in result["reason"]
        for value in ("verify_runs_keep", repr(str(gate_config)), "custom-archive", repr(str(old.parent.parent)))
    )
    archive = push_repo / ".brigade" / "custom-archive"
    if sys.platform == "win32":
        archive.write_text("fixture archive path conflict", encoding="utf-8")
    else:
        archive.mkdir(mode=0o500)
    assert main(shlex.split(result["remedy"])[1:]) == 1
    failure = capsys.readouterr().err
    assert repr(str(archive)) in failure and "Could not write" in failure
    assert old.is_file()
    if sys.platform == "win32":
        archive.unlink()
    else:
        assert "no write permissions" in failure
        archive.chmod(0o700)
    assert main(shlex.split(result["remedy"])[1:]) == 0
    assert (archive / old.parent.name / "receipt.json").is_file()
    assert f"Pruned {verify_push._RECEIPT_LIMIT + 1} local verify run(s)." in capsys.readouterr().out
    assert _single(push_repo, capsys)[0] == 0


def test_stray_malformed_receipt_warns_without_masking_pass(push_repo, capsys):
    _policy(push_repo)
    receipt = _receipt(push_repo, _tree(push_repo))
    stray = receipt.parent.with_name("backup-old")
    stray.mkdir()
    (stray / "receipt.json").write_text("{", encoding="utf-8")
    code = main(["work", "verify", "push-check", "--target", str(push_repo), "--ref", "HEAD", "--json"])
    output = capsys.readouterr()
    assert (code, json.loads(output.out)["refs"][0]["status"]) == (0, "ok")
    assert "ignoring malformed receipt in a non-run directory" in output.err and repr(str(stray)) in output.err
    assert stray.is_dir()


@pytest.mark.parametrize(
    ("recorded", "overall_status", "plan", "expected"),
    [
        (["git", "status"], "failed", ["git status", shlex.join([*PREFIX, SELECTOR])], "indeterminate"),
        ([*PREFIX, SELECTOR], "completed", [shlex.join([*PREFIX, SELECTOR])] * 2, "indeterminate"),
        ([*PREFIX, SELECTOR], "completed", ["git status"], "indeterminate"),
        (["git", "status"], "completed", ["'unmatched"], "indeterminate"),
        (["git", "status"], "completed", [None], "indeterminate"),
        ([*PREFIX, "tests/has a space.py"], "completed", [shlex.join([*PREFIX, "tests/has a space.py"])], "ok"),
        ([*PREFIX, SELECTOR], "completed", ["PY=.venv/bin " + shlex.join([*PREFIX, SELECTOR])], "indeterminate"),
        (["env", *PREFIX, SELECTOR], "completed", [shlex.join([*PREFIX, SELECTOR])], "indeterminate"),
        ([*PREFIX, SELECTOR], "completed", [shlex.join(["env", *PREFIX, EXTRA_SELECTOR])], "indeterminate"),
        (["git", "status"], "completed", [shlex.join(["env", *PREFIX, SELECTOR])], "indeterminate"),
    ],
)
def test_planned_command_agreement(push_repo, capsys, recorded, overall_status, plan, expected):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree)
    path = _receipt(push_repo, tree, second=2, status=overall_status, argv=recorded, command_status="completed")
    receipt = json.loads(path.read_text(encoding="utf-8"))
    receipt["planned_commands"] = plan
    path.write_text(json.dumps(receipt), encoding="utf-8")
    assert _single(push_repo, capsys)[1]["status"] == expected


def test_writer_bookkeeping_failure_before_required_command_is_indeterminate(push_repo, monkeypatch, capsys):
    from pathlib import Path

    from brigade.work_cmd import verification

    _policy(push_repo)
    older = _receipt(push_repo, _tree(push_repo))
    write_text = Path.write_text

    def fail_command_log(path, *args, **kwargs):
        if path.name == "command-1-stdout.log":
            raise OSError("fixture: command log write failed")
        return write_text(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "write_text", fail_command_log)
        assert (
            verification.verify_run(
                target=push_repo,
                commands=[["git", "status"], [*PREFIX, SELECTOR]],
                code_graph_timeout=0.1,
                reuse=False,
            )
            == 1
        )
    capsys.readouterr()
    (newer,) = set(older.parent.parent.glob("*/receipt.json")) - {older}
    receipt = json.loads(newer.read_text(encoding="utf-8"))
    assert receipt["status"] == "failed" and receipt["bookkeeping_error"] is True
    assert receipt["planned_commands"] == ["git status", shlex.join([*PREFIX, SELECTOR])]
    assert [record["argv"] for record in receipt["commands"]] == [["git", "status"]]
    code, verdict = _single(push_repo, capsys)
    assert (code, verdict["status"]) == (3, "indeterminate")
    assert "planned commands and recorded results" in verdict["reason"]


IDENTITY_WRAPPERS = [
    ("env",),
    ("env", "-i"),
    ("env", "-u", "SETTING"),
    ("env", "SETTING=example"),
    ("env", "--"),
    ("env", "-i", "-u", "SETTING"),
    ("command", "-p", "--"),
    ("nice", "-n", "5"),
    ("nohup", "--"),
    ("time", "-f", "%e"),
    ("timeout", "-k", "1s", "10s"),
    ("stdbuf", "-oL", "-e", "L"),
]


@pytest.mark.parametrize("limit", ["length", "tokens", "commands"])
def test_planned_command_limits_bound_parser_work(push_repo, capsys, monkeypatch, limit):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree)
    path = _receipt(push_repo, tree, second=2)
    receipt = json.loads(path.read_text(encoding="utf-8"))
    planned = {
        "length": ["x"],
        "tokens": ["x " * 1025],
        "commands": ["git status"] * 65,
    }[limit]
    receipt["planned_commands"] = planned
    if limit == "length":
        planned[0] *= 4 * 1024 * 1024 - len(json.dumps(receipt).encode("utf-8")) + 1
    raw = json.dumps(receipt).encode("utf-8")
    path.write_bytes(raw)
    if limit == "length":
        assert len(raw) == 4 * 1024 * 1024
    assert _single(push_repo, capsys)[1]["status"] == "indeterminate"


@pytest.mark.parametrize(("status", "expected"), [("completed", "ok"), ("failed", "indeterminate")])
def test_opaque_plan_with_leading_assignment(push_repo, capsys, status, expected):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree)
    argv = ["uv", "run", *PREFIX, SELECTOR]
    path = _receipt(push_repo, tree, second=2, argv=argv, status=status)
    receipt = json.loads(path.read_bytes())
    receipt["planned_commands"] = ["SETTING=yes " + shlex.join(argv)]
    path.write_text(json.dumps(receipt), encoding="utf-8")
    assert _single(push_repo, capsys)[1]["status"] == expected


def test_unfinished_plan_lists_only_unrelated_commands(push_repo, capsys):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree)
    path = _receipt(push_repo, tree, second=2, argv=["git", "status"], status="running")
    receipt = json.loads(path.read_bytes())
    receipt.update(commands=[], planned_commands=["git status", "ruff check ."])
    path.write_text(json.dumps(receipt), encoding="utf-8")
    assert _single(push_repo, capsys)[1]["status"] == "ok"


@pytest.mark.parametrize(
    ("wrapper", "status", "older_pass", "expected"),
    [
        ([], "completed", False, "rejected"),
        (["env"], "completed", False, "rejected"),
        ([], "failed", True, "rejected"),
        (["env"], "failed", True, "indeterminate"),
        (["uv", "run"], "failed", True, "indeterminate"),
    ],
)
def test_required_check_without_gating_stamp(push_repo, capsys, wrapper, status, older_pass, expected):
    _policy(push_repo)
    tree = _tree(push_repo)
    if older_pass:
        _receipt(push_repo, tree)
    path = _receipt(push_repo, tree, second=2, argv=[*wrapper, *PREFIX, SELECTOR], status=status)
    receipt = json.loads(path.read_bytes())
    del receipt["gating"]
    path.write_text(json.dumps(receipt), encoding="utf-8")
    verdict = _single(push_repo, capsys)[1]
    assert verdict["status"] == expected
    if status == "completed" and not wrapper:
        assert "no required-check verdict" in verdict["reason"]


@pytest.mark.parametrize(("selectors", "reason"), [([], "no_selector"), ([SELECTOR], "no_tests_passed")])
def test_wrapped_run_cannot_supply_argv_or_test_outcomes(push_repo, capsys, selectors, reason):
    _policy(push_repo)
    tree = _tree(push_repo)
    path = _receipt(
        push_repo,
        tree,
        argv=[*PREFIX, *selectors],
        passed=0,
        extra_commands=[
            {
                "argv": ["env", *PREFIX, SELECTOR],
                "status": "completed",
                "test_outcomes": {"passed": 1, "failed": 0, "errors": 0, "no_tests_ran": False},
            },
        ],
    )
    assert json.loads(path.read_bytes())["gating"]["reason"] == reason
    assert _single(push_repo, capsys)[1]["status"] == "rejected"


CHECK_ENV_NAMES = (
    "PY",
    "PATH",
    "LD_PRELOAD",
    "DYLD_INSERT_LIBRARIES",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTEST_ADDOPTS",
    "PYTEST_PLUGINS",
    "NODE_OPTIONS",
    "EXAMPLE_SETTING",
)


def _classify_fixture(commands, *, mode=None, inherited=None, windows=False, prefix=PREFIX, status="completed"):
    from unittest.mock import patch

    tree = "a" * 40
    base = "b" * 40
    policy = verify_gate._GatePolicy(
        "required_check",
        "declared",
        argv_prefix=tuple(prefix),
        needs_arguments=True,
        needs_passed_tests=True,
        needs_plan_coverage=mode is not None,
        base_commit=base,
    )
    data = {
        "status": status,
        "tree_stable": True,
        "tree_fingerprint": tree,
        "commands": [
            {
                "argv": argv,
                "env": env,
                "status": status,
                "test_outcomes": {"passed": 1, "failed": 0, "errors": 0, "no_tests_ran": False, "deselected": 0},
            }
            for argv, env in commands
        ],
    }
    if inherited is not None:
        data["inherited_test_env"] = inherited
    files = [SELECTOR, EXTRA_SELECTOR]
    file_entries = {name: (b"100644", b"oid") for name in files}
    eligible, reason = verify_gate._required_check_verdict(data, policy)
    stamp = data["gating"] = policy.stamp(eligible, reason)
    if mode is not None:
        missing = (
            sorted(set(files) - verify_gate._covered_files(data, policy, file_entries)) if mode == "selective" else []
        )
        stamp["plan"] = {
            "schema_version": verify_gate._PLAN_SCHEMA_VERSION,
            "mode": mode,
            "required_files": files,
            "missing_files": missing,
            "snapshot_tree": tree,
            "base_commit": base,
        }
        if missing:
            stamp.update(eligible=False, reason="plan_files_missing")
    # Simulate only the explicit platform argument, keeping the host's Path implementation intact.
    identity = verify_push._required_identity

    def simulated(argv, prefix, **kwargs):
        return identity(argv, prefix, **{**kwargs, "windows": windows})

    with patch.object(verify_push, "_required_identity", simulated):
        return verify_push._classify_receipt(policy, list(prefix), tree, data, time.monotonic() + 30)


@pytest.mark.parametrize("option", ["--version", "--help", "-h", "--collect-only", "--co"])
def test_read_only_required_program_does_not_mask_pass(push_repo, capsys, option):
    _declare(push_repo)
    path = push_repo / DECLARATION
    declaration = json.loads(path.read_bytes())
    declaration["argv_prefix"] = ["pytest", "-q"]
    path.write_text(json.dumps(declaration), encoding="utf-8")
    base = _commit(push_repo)
    _git(push_repo, "update-ref", "refs/remotes/origin/main", base)
    tree = _tree(push_repo)
    _receipt(push_repo, tree, argv=["pytest", "-q", SELECTOR])
    _receipt(push_repo, tree, second=2, argv=["pytest", option], status="failed")
    assert _single(push_repo, capsys)[1]["status"] == "ok"


@pytest.mark.parametrize("name", ["PY", "EXAMPLE_SETTING"])
def test_writer_strips_leading_assignment_but_push_uses_recorded_name(push_repo, capsys, name):
    (push_repo / "focused.py").write_text("print('1 passed in 0.01s')\n", encoding="utf-8")
    _policy(push_repo)
    assert (
        main(
            [
                "work",
                "verify",
                "run",
                "--target",
                str(push_repo),
                "--no-reuse",
                "--json",
                "--command",
                f"{name}=example " + shlex.join([*PREFIX, SELECTOR]),
            ]
        )
        == 0
    )
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["commands"][0]["argv"] == [*PREFIX, SELECTOR]
    assert receipt["commands"][0]["env"] == [name]
    assert receipt["gating"]["eligible"]
    _, result = _single(push_repo, capsys)
    assert result["status"] == "rejected"
    assert f"with {name} set in front" in result["reason"]


ENV_PREFIX_MESSAGE = (
    "A run with PATH set in front of the required check does not count. "
    "Run the required check again without the environment prefix."
)
SENTINEL_ENV_VALUE = "fixture_assignment_value"


@pytest.mark.parametrize(
    ("status", "expected", "message"),
    [
        ("completed", "rejected", ENV_PREFIX_MESSAGE),
        (
            "failed",
            "indeterminate",
            "A run with EXAMPLE_A, EXAMPLE_B, EXAMPLE_C, EXAMPLE_D and 2 more set in front of the required check "
            "does not count. Run the required check again without the environment prefix.",
        ),
        ("running", "indeterminate", ENV_PREFIX_MESSAGE),
    ],
)
def test_environment_prefix_diagnostic_selects_newest_relevant_receipt(push_repo, capsys, status, expected, message):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree, argv=["OLDER_SETTING=example", *PREFIX, SELECTOR])
    names = ["PATH"] if status != "failed" else [f"EXAMPLE_{suffix}" for suffix in "FEDCBA"]
    argv = ["env", *[f"{name}={SENTINEL_ENV_VALUE}" for name in names], *PREFIX, SELECTOR]
    path = _receipt(push_repo, tree, second=2, status=status, argv=argv)
    receipt = json.loads(path.read_bytes())
    if status == "running":
        receipt.update(commands=[], planned_commands=[shlex.join(argv)])
    path.write_text(json.dumps(receipt), encoding="utf-8")
    _receipt(push_repo, tree, second=3, argv=["git", "status"])
    code, verdict = _single(push_repo, capsys)
    assert (code, verdict["status"]) == ((1 if status == "completed" else 3), expected)
    assert verdict["reason"] == message
    assert " --no-reuse" in verdict["remedy"]
    assert SENTINEL_ENV_VALUE not in json.dumps(verdict)
    assert "OLDER_SETTING" not in json.dumps(verdict)


def test_other_indeterminate_reason_does_not_name_unrelated_environment(push_repo, capsys):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree, argv=["PATH=example", *PREFIX, SELECTOR])
    _receipt(push_repo, tree, second=2, argv=["bash", "-c", shlex.join([*PREFIX, SELECTOR])], status="failed")
    _, verdict = _single(push_repo, capsys)
    assert verdict["status"] == "indeterminate"
    assert verdict["reason"] == "The most recent possible run of the required check has an inconclusive status."


@pytest.mark.parametrize("failed", [False, True])
def test_ambiguous_push_check_remedy_uses_exact_saved_policy_command(push_repo, capsys, failed):
    from brigade.work_cmd.push_gate_display import shell_arg

    base = _policy(push_repo, coverage=True)
    tree = _tree(push_repo)
    argv = [*PREFIX, SELECTOR, EXTRA_SELECTOR]
    plan = {
        "schema_version": 1,
        "snapshot_tree": tree,
        "base_commit": base,
        "mode": "selective",
        "missing_files": [EXTRA_SELECTOR],
        "required_files": [SELECTOR, EXTRA_SELECTOR],
        "run_argv": argv,
    }
    _receipt(push_repo, tree, argv=["env", *argv], plan=plan, status="failed" if failed else "completed")
    code, verdict = _single(push_repo, capsys)
    assert (code, verdict["status"]) == ((3, "indeterminate") if failed else (1, "rejected"))
    assert verdict["reason"] == (
        "A run of the required check through env does not count. Run the required check again as declared."
    )
    assert verdict["remedy"] == (
        f"brigade work verify run --target {shell_arg(str(push_repo))} "
        f"--argv-json {shell_arg(json.dumps(argv))} --no-reuse"
    )


def test_push_check_prints_environment_diagnostic_before_remedy(push_repo, capsys):
    _policy(push_repo)
    _receipt(push_repo, _tree(push_repo), argv=[f"PATH={SENTINEL_ENV_VALUE}", *PREFIX, SELECTOR])
    assert main(["work", "verify", "push-check", "--target", str(push_repo), "--ref", "HEAD"]) == 1
    output = capsys.readouterr()
    _, message, remedy, *_ = output.out.splitlines()
    assert message == ENV_PREFIX_MESSAGE
    assert remedy.startswith("brigade work verify run ") and remedy.endswith(" --no-reuse")
    assert SENTINEL_ENV_VALUE not in output.out + output.err


def test_environment_diagnostic_explains_why_newer_completed_run_did_not_clear_failure(push_repo, capsys):
    _policy(push_repo)
    tree = _tree(push_repo)
    _receipt(push_repo, tree)
    _receipt(push_repo, tree, second=2, status="failed")
    _receipt(push_repo, tree, second=3, argv=["PATH=example", *PREFIX, SELECTOR])
    _, verdict = _single(push_repo, capsys)
    assert verdict["status"] == "rejected"
    assert verdict["reason"] == ENV_PREFIX_MESSAGE


SAME_NAME_SPELLINGS = [
    pytest.param(
        "pytest", r"C:\example\tools\pytest.exe" if os.name == "nt" else "/example/tools/pytest", id="absolute"
    ),
    pytest.param("pytest", "./pytest", id="dot-path"),
    pytest.param("pytest", "other/pytest", id="other-directory"),
    pytest.param("pytest", ".venv/Scripts/pytest.exe" if os.name == "nt" else ".venv/bin/pytest", id="virtual-env"),
    pytest.param("./scripts/verify-focused", "./other/verify-focused", id="declared-path"),
]
SPELLING_WRAPPERS = [
    pytest.param((), id="direct"),
    pytest.param(("env",), id="env"),
    pytest.param(("timeout", "10s"), id="timeout"),
]


@pytest.mark.parametrize(("program", "alternate"), SAME_NAME_SPELLINGS)
@pytest.mark.parametrize("wrapper", SPELLING_WRAPPERS)
@pytest.mark.parametrize(
    ("status", "older_pass", "expected"),
    [
        ("completed", False, "rejected"),
        ("completed", True, "ok"),
        ("failed", True, "indeterminate"),
        ("running", True, "indeterminate"),
    ],
)
def test_same_name_spelling_verdict(push_repo, capsys, program, alternate, wrapper, status, older_pass, expected):
    _policy(push_repo, prefix=[program, "-q"])
    tree = _tree(push_repo)
    if older_pass:
        _receipt(push_repo, tree, argv=[program, "-q", SELECTOR])
    argv = [*wrapper, alternate, "-q", SELECTOR]
    path = _receipt(push_repo, tree, second=2, argv=argv, status=status)
    receipt = json.loads(path.read_bytes())
    receipt["planned_commands"] = [shlex.join(argv)]
    path.write_text(json.dumps(receipt), encoding="utf-8")
    assert _single(push_repo, capsys)[1]["status"] == expected


@pytest.mark.parametrize("form", ["leading", "wrapped", "recorded"])
@pytest.mark.parametrize(
    ("status", "older_pass", "expected"),
    [("completed", False, "rejected"), ("completed", True, "ok"), ("failed", True, "indeterminate")],
)
def test_python_tool_selector_is_named_in_environment_diagnostic(push_repo, capsys, form, status, older_pass, expected):
    _policy(push_repo)
    tree = _tree(push_repo)
    if older_pass:
        _receipt(push_repo, tree)
    argv = [*PREFIX, SELECTOR]
    if form != "recorded":
        argv[:0] = ["PY=example"] if form == "leading" else ["env", "PY=example"]
    path = _receipt(push_repo, tree, second=2, argv=argv, status=status)
    if form == "recorded":
        receipt = json.loads(path.read_bytes())
        receipt["commands"][0]["env"] = ["PY"]
        path.write_text(json.dumps(receipt), encoding="utf-8")
    _, result = _single(push_repo, capsys)
    assert result["status"] == expected
    if expected != "ok":
        assert result["reason"] == ENV_PREFIX_MESSAGE.replace("PATH", "PY")
        assert "example" not in result["reason"]
