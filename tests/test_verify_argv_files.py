"""Reuse must bind file arguments that Git's tree fingerprint cannot see."""

import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from uuid import UUID

import pytest

from brigade.work_cmd import verification

PYTHON_PROGRAM = os.path.basename(sys.executable)


@pytest.fixture
def verify_target(tmp_path, monkeypatch):
    target = tmp_path / "checkout"
    target.mkdir()
    (target / ".gitignore").write_text(".brigade/\n")
    subprocess.run(["git", "init", "-q", str(target)], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(target),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "--allow-empty",
            "-qm",
            "init",
        ],
        check=True,
    )
    monkeypatch.setenv("PATH", os.path.dirname(sys.executable) + os.pathsep + os.environ.get("PATH", ""))
    monkeypatch.setenv("BRIGADE_CODE_GRAPH_BIN", str(tmp_path / "missing-graph"))
    return target


def run_script(target, script):
    assert verification.verify_run(target=target, commands=[[PYTHON_PROGRAM, str(script)]], timeout=30) == 0
    return verification._verify_receipts(target)[0]


@pytest.mark.parametrize("ignored", [False, True], ids=["out_of_tree", "gitignored"])
def test_changed_script_executes_again(verify_target, tmp_path, ignored):
    script = (verify_target if ignored else tmp_path) / "verify.py"
    if ignored:
        (verify_target / ".gitignore").write_text(".brigade/\nverify.py\n")
    script.write_text("print('before')\n")
    first = run_script(verify_target, script)
    script.write_text("print('after')\n")
    second = run_script(verify_target, script)
    assert first["tree_fingerprint"] == second["tree_fingerprint"]
    assert "reused_from" not in second
    assert second["commands"][0]["stdout_summary"] == "after"


def test_unchanged_out_of_tree_script_reuses(verify_target, tmp_path, capsys):
    script = tmp_path / "verify.py"
    script.write_text("print('unchanged')\n")
    first = run_script(verify_target, script)
    second = run_script(verify_target, script)
    third = run_script(verify_target, script)
    assert second["reused_from"] == first["run_id"]
    assert third["reused_from"] == second["run_id"]
    assert "--no-reuse" in capsys.readouterr().out


def test_legacy_receipt_cannot_reuse_external_file(verify_target, tmp_path):
    script = tmp_path / "verify.py"
    script.write_text("print('ok')\n")
    first = run_script(verify_target, script)
    receipt_path = verification.helpers._verify_runs_root(verify_target) / first["run_id"] / "receipt.json"
    first.pop("argv_file_hashes", None)
    receipt_path.write_text(json.dumps(first))
    assert "reused_from" not in run_script(verify_target, script)


@pytest.mark.parametrize(
    ("kind", "json_output"),
    [("directory", False), ("oversized", False), ("oversized", True), ("unreadable", False)],
)
def test_unhashable_argument_disables_reuse(verify_target, tmp_path, monkeypatch, capsys, kind, json_output):
    from pathlib import Path

    from brigade.work_cmd import verify_argv_files

    script = tmp_path / "verify.py"
    script.write_text("print('ok')\n")
    argument = tmp_path / "input"
    if kind == "directory":
        argument.mkdir()
    else:
        argument.write_bytes(b"abc")
    if kind == "oversized":
        # Hashing and its size cap live in the Rust engine now; exceed the
        # real cap instead of patching a Python constant.
        argument.write_bytes(b"a" * (verify_argv_files.MAX_ARGV_FILE_BYTES + 1))
    if kind == "unreadable":
        original = Path.open

        def denied(path, *args, **kwargs):
            if path == argument:
                raise PermissionError("test unreadable input")
            return original(path, *args, **kwargs)

        monkeypatch.setattr(Path, "open", denied)
    commands = [[PYTHON_PROGRAM, str(script), str(argument)]]
    assert verification.verify_run(target=verify_target, commands=commands) == 0
    capsys.readouterr()
    assert verification.verify_run(target=verify_target, commands=commands, json_output=json_output) == 0
    output = capsys.readouterr()
    receipt = verification._verify_receipts(verify_target)[0]
    if json_output:
        assert json.loads(output.out)["reuse_skipped"] == "argv_file_too_large"
    assert "reused_from" not in receipt
    if kind == "oversized":
        assert receipt["reuse_skipped"] == "argv_file_too_large"
    else:
        assert "reuse_skipped" not in receipt
    assert ("argv_file_too_large" in output.err) == (kind == "oversized")


@pytest.mark.skipif(sys.platform == "win32", reason="executable shebang requires POSIX")
def test_changed_explicit_script_path_executes_again(verify_target, tmp_path, monkeypatch):
    script = tmp_path / "verify-probe"
    script.write_text(f"#!{sys.executable}\nprint('before')\n")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ.get("PATH", ""))
    commands = [[str(script)]]
    assert verification.verify_run(target=verify_target, commands=commands) == 0
    script.write_text(f"#!{sys.executable}\nprint('after')\n")
    assert verification.verify_run(target=verify_target, commands=commands) == 0
    receipt = verification._verify_receipts(verify_target)[0]
    assert "reused_from" not in receipt
    assert receipt["commands"][0]["stdout_summary"] == "after"


@pytest.mark.parametrize("argument", [".", "tests/"])
def test_in_tree_directory_reuses(verify_target, tmp_path, argument):
    (verify_target / "tests").mkdir()
    script = tmp_path / "verify.py"
    script.write_text("print('ok')\n")
    commands = [[PYTHON_PROGRAM, str(script), argument]]
    assert verification.verify_run(target=verify_target, commands=commands) == 0
    first = verification._verify_receipts(verify_target)[0]
    assert verification.verify_run(target=verify_target, commands=commands) == 0
    assert verification._verify_receipts(verify_target)[0]["reused_from"] == first["run_id"]


@pytest.mark.parametrize("kind", ["external", "ignored", "symlink_external"])
def test_uncovered_directory_does_not_reuse(verify_target, tmp_path, kind):
    directory = tmp_path / "inputs" if kind != "ignored" else verify_target / "inputs"
    directory.mkdir()
    if kind == "ignored":
        (verify_target / ".gitignore").write_text(".brigade/\ninputs/\n")
    if kind == "symlink_external":
        link = verify_target / "linked"
        link.symlink_to(directory, target_is_directory=True)
        directory = link
    script = tmp_path / "verify.py"
    script.write_text("print('ok')\n")
    commands = [[PYTHON_PROGRAM, str(script), str(directory)]]
    assert verification.verify_run(target=verify_target, commands=commands) == 0
    assert verification.verify_run(target=verify_target, commands=commands) == 0
    assert "reused_from" not in verification._verify_receipts(verify_target)[0]


@pytest.mark.skipif(sys.platform == "win32", reason="executable shebang requires POSIX")
def test_oversized_bare_program_reuses(verify_target, tmp_path, monkeypatch):
    from brigade.work_cmd import verify_argv_files

    script = tmp_path / "verify-probe"
    script.write_text(f"#!{sys.executable}\nprint('ok')\n")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ.get("PATH", ""))
    monkeypatch.setattr(verify_argv_files, "MAX_ARGV_FILE_BYTES", 2)
    commands = [[script.name]]
    assert verification.verify_run(target=verify_target, commands=commands) == 0
    first = verification._verify_receipts(verify_target)[0]
    assert verification.verify_run(target=verify_target, commands=commands) == 0
    assert verification._verify_receipts(verify_target)[0]["reused_from"] == first["run_id"]


@pytest.mark.parametrize("command", [["missing-verify-probe"], "MODE=test missing-verify-probe"])
def test_missing_bare_program_does_not_block_reuse(verify_target, monkeypatch, command):
    import shutil

    from brigade.work_cmd import verify_argv_files

    monkeypatch.setattr(shutil, "which", lambda *args, **kwargs: None)
    latest = {
        "status": "completed",
        "tree_fingerprint": "unchanged",
        "planned_commands": ["probe"],
        "commands": [{"status": "completed", "exit_code": 0}],
        "argv_file_hashes": {},
    }
    assert verify_argv_files.reusable_receipt(verify_target, [command], ["probe"], "unchanged", latest) == (True, None)


def test_directory_ignore_check_failure_disables_reuse(verify_target, monkeypatch):
    from brigade import localio
    from brigade.work_cmd import verify_argv_files

    monkeypatch.setattr(localio.subprocess, "run", lambda *args, **kwargs: subprocess.CompletedProcess(args, 128))
    assert verify_argv_files.argv_file_hashes(verify_target, [[PYTHON_PROGRAM, "."]]) == (None, None)


@pytest.mark.parametrize("prior_reuse", [False, True], ids=["executed-pass", "skip-reused-receipt"])
def test_interleaved_pytest_reuses_executed_source(verify_target, monkeypatch, prior_reuse):
    from brigade import install_provenance

    (verify_target / "test_probe.py").write_text("def test_probe():\n    assert True\n")
    pytest_command = [sys.executable, "-B", "-m", "pytest", "-q", "test_probe.py"]
    ruff_command = [sys.executable, "-m", "ruff", "check", "test_probe.py"]
    original_build = {"version": "0.0.1", "source": "vcs", "source_commit": "a" * 40}
    monkeypatch.setattr(install_provenance, "_provenance", original_build)
    assert verification.verify_run(target=verify_target, commands=[pytest_command]) == 0
    source = verification._latest_verify_receipt(verify_target)
    if prior_reuse:
        assert verification.verify_run(target=verify_target, commands=[pytest_command]) == 0
        assert verification._latest_verify_receipt(verify_target)["reused_from"] == source["run_id"]

    monkeypatch.setattr(
        install_provenance, "_provenance", {"version": "0.0.2", "source": "vcs", "source_commit": "b" * 40}
    )
    assert verification.verify_run(target=verify_target, commands=[ruff_command]) == 0
    assert verification.verify_run(target=verify_target, commands=[pytest_command]) == 0
    reused = verification._latest_verify_receipt(verify_target)
    assert reused["reused_from"] == source["run_id"]
    assert reused["commands"] == source["commands"]
    assert reused["gating"] == source["gating"]
    assert reused["brigade_install"] == source["brigade_install"] == original_build


@pytest.mark.parametrize(
    ("status", "command_record"),
    [
        ("failed", {"status": "failed", "exit_code": 1, "argv": ["true"]}),
        ("canceled", {"status": "interrupted", "exit_code": 130, "argv": ["true"]}),
        ("failed", {"status": "timed_out", "exit_code": 124, "argv": ["true"]}),
        ("rejected", {"status": "rejected", "exit_code": 2, "argv": ["true"]}),
        ("rejected", {"status": "rejected", "exit_code": 2}),
    ],
    ids=["failure", "cancellation", "timeout", "rejection", "intake-refusal"],
)
def test_interleaved_terminal_run_blocks_older_pass(verify_target, status, command_record):
    command = ["true"]
    assert verification.verify_run(target=verify_target, commands=[command]) == 0
    source = verification._latest_verify_receipt(verify_target)
    started = verification.helpers._now()
    run_id = f"{started:%Y%m%d-%H%M%S}-work-verify-123456"
    directory = verification.helpers._verify_runs_root(verify_target) / run_id
    directory.mkdir()
    (directory / "receipt.json").write_text(
        json.dumps(
            {
                **source,
                "run_id": run_id,
                "path": str(directory),
                "started_at": started.isoformat(),
                "status": status,
                "commands": [{"command": "true", **command_record}],
            }
        )
    )
    assert verification.verify_run(target=verify_target, commands=[["echo", "interleaved"]]) == 0
    assert verification.verify_run(target=verify_target, commands=[command]) == 0
    assert "reused_from" not in verification._latest_verify_receipt(verify_target)


def test_interleaved_reuse_preserves_raw_command_rejection(verify_target):
    assert verification.verify_run(target=verify_target, commands=[["echo", "a;b"]]) == 0
    assert verification.verify_run(target=verify_target, commands=[["true"]]) == 0

    assert verification.verify_run(target=verify_target, commands=["echo 'a;b'"]) == 2
    receipt = verification._latest_verify_receipt(verify_target)
    assert receipt["status"] == "rejected"
    assert "reused_from" not in receipt


def test_interleaved_reuse_respects_receipt_scan_bound(verify_target, monkeypatch):
    from brigade.work_cmd import verify_argv_files

    monkeypatch.setattr(verify_argv_files, "MAX_REUSE_RECEIPTS", 2)
    command = ["true"]
    assert verification.verify_run(target=verify_target, commands=[command]) == 0
    assert verification.verify_run(target=verify_target, commands=[["echo", "one"]]) == 0
    assert verification.verify_run(target=verify_target, commands=[["echo", "two"]]) == 0
    assert verification.verify_run(target=verify_target, commands=[command]) == 0
    assert "reused_from" not in verification._latest_verify_receipt(verify_target)


@pytest.mark.parametrize("broken_json", ['{"status":"failed",', '{"status":"failed"}'])
@pytest.mark.parametrize(
    ("bad_second", "pass_second", "newest_unrelated", "expect_reuse"),
    [(2, 1, True, False), (1, 1, True, False), (1, 2, False, True)],
    ids=["intervening-unreadable", "same-second-unreadable", "newest-pass"],
)
def test_unreadable_receipt_limits_reuse(
    verify_target, monkeypatch, bad_second, pass_second, newest_unrelated, expect_reuse, broken_json
):
    command = ["true"]
    with monkeypatch.context() as clock:
        clock.setattr(
            verification.helpers, "_now", lambda: datetime(2026, 1, 1, 0, 0, pass_second, tzinfo=timezone.utc)
        )
        clock.setattr(verification, "uuid4", lambda: UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"))
        assert verification.verify_run(target=verify_target, commands=[command]) == 0
    source = verification._latest_verify_receipt(verify_target)
    root = verification.helpers._verify_runs_root(verify_target)
    broken = root / f"20260101-00000{bad_second}-work-verify-000000"
    broken.mkdir()
    (broken / "receipt.json").write_text(broken_json)
    if newest_unrelated:
        assert verification.verify_run(target=verify_target, commands=[["echo", "unrelated"]]) == 0
    assert verification.verify_run(target=verify_target, commands=[command]) == 0
    result = verification._latest_verify_receipt(verify_target)
    assert result.get("reused_from") == (source["run_id"] if expect_reuse else None)


@pytest.mark.parametrize("complete", [False, True], ids=["partial-legacy", "complete-legacy"])
def test_partially_identified_receipt_blocks_interleaved_reuse(verify_target, complete):
    command = ["true"]
    assert verification.verify_run(target=verify_target, commands=[command]) == 0
    source = verification._latest_verify_receipt(verify_target)
    started = verification.helpers._now()
    run_id = f"{started:%Y%m%d-%H%M%S}-work-verify-123456"
    broken = verification.helpers._verify_runs_root(verify_target) / run_id
    broken.mkdir()
    records = [{"command": "echo unrelated"}]
    if not complete:
        records.append({"status": "failed", "exit_code": 1})
    (broken / "receipt.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "started_at": started.isoformat(),
                "tree_fingerprint": source["tree_fingerprint"],
                "status": "failed",
                "commands": records,
            }
        )
    )

    assert verification.verify_run(target=verify_target, commands=[command]) == 0
    result = verification._latest_verify_receipt(verify_target)
    assert result.get("reused_from") == (source["run_id"] if complete else None)


@pytest.mark.parametrize("legacy", [True, False], ids=["legacy-name", "cutoff-second"])
def test_ambiguous_receipt_window_executes(verify_target, monkeypatch, legacy):
    from brigade.work_cmd import verify_argv_files

    monkeypatch.setattr(verify_argv_files, "MAX_REUSE_RECEIPTS", 2)
    command = ["true"]
    assert verification.verify_run(target=verify_target, commands=[command]) == 0
    source = verification._latest_verify_receipt(verify_target)
    root = verification.helpers._verify_runs_root(verify_target)
    prefix, suffix = source["run_id"].rsplit("-", 1)
    for index in (1, 2):
        name = "legacy" if legacy and index == 1 else f"{prefix}-{int(suffix, 16) ^ index:06x}"
        directory = root / name
        directory.mkdir()
        (directory / "receipt.json").write_text(json.dumps({**source, "started_at": "2000-01-01"}))
    assert verification.verify_run(target=verify_target, commands=[command]) == 0
    assert "reused_from" not in verification._latest_verify_receipt(verify_target)
