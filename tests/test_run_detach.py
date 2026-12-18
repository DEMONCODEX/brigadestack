import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from brigade import aboyeur, proc, run_checkpoint, run_journal
from brigade import roster as roster_mod
from brigade import runguard
from tests._child_publish import process_is_running, wait_for_text
from tests._posix import requires_process_groups


_pid_is_running = process_is_running


def _expected_detach_mode() -> str:
    if os.name == "nt":
        return proc.DETACH_MODE_WINDOWS_JOB_BREAKAWAY
    return proc.DETACH_MODE_POSIX_SESSION


def _write_roster(target: Path) -> None:
    config_dir = target / ".brigade"
    config_dir.mkdir()
    (config_dir / "roster.toml").write_text(
        """
orchestrator = "chef"

[agents.chef]
cli = "codex"
role = "plan"

[agents.coder]
cli = "codex"
role = "code"
"""
    )


def _minimal_roster() -> roster_mod.Roster:
    return roster_mod.Roster(
        orchestrator="chef",
        agents={"chef": roster_mod.Agent("chef", "codex", "plan")},
    )


def _journal_path(run_dir: Path) -> Path:
    return run_dir / "events" / "lifecycle.jsonl"


@pytest.fixture
def lifecycle_enabled(monkeypatch):
    monkeypatch.setenv("BRIGADE_LIFECYCLE_JOURNAL", "1")
    yield
    monkeypatch.delenv("BRIGADE_LIFECYCLE_JOURNAL", raising=False)


def test_detach_lifecycle_parent_child_pre_lock_writes_request_not_journal(lifecycle_enabled, tmp_path):
    """Detached parent/child split: request before lock, journal only after lock."""
    repo = tmp_path / "workspace"
    repo.mkdir()
    _write_roster(repo)
    roster = _minimal_roster()
    run_dir = repo / ".brigade" / "runs" / "20260728-170000-detach01"
    run_dir.mkdir(parents=True)

    # Detached parent pre-lock bootstrap.
    aboyeur.record_run_start(
        run_dir,
        task="do work",
        cwd=repo,
        roster=roster,
        read_only=False,
        lock_workspace=repo,
    )
    parent_meta = json.loads((run_dir / "run.json").read_text())
    assert parent_meta["lifecycle_journal_requested"] is True
    assert not (run_dir / "events").exists()

    # Detached child pre-lock bootstrap before runguard.run_lock.
    aboyeur.record_run_start(
        run_dir,
        task="do work",
        cwd=repo,
        roster=roster,
        read_only=False,
        lock_workspace=repo,
    )
    child_pre_meta = json.loads((run_dir / "run.json").read_text())
    assert child_pre_meta["lifecycle_journal_requested"] is True
    assert not (run_dir / "events").exists()

    # Child in-lock start activates journaling, checkpoints, then appends run.created.
    with runguard.run_lock(repo, run_dir=run_dir):
        aboyeur.record_run_start(
            run_dir,
            task="do work",
            cwd=repo,
            roster=roster,
            read_only=False,
            lock_workspace=repo,
        )

    assert _journal_path(run_dir).is_file()
    journal_events = run_journal.read_journal(_journal_path(run_dir)).events
    assert [event.sequence for event in journal_events] == [1, 2]
    assert [event.event_type for event in journal_events] == [
        run_checkpoint.CHECKPOINT_EVENT_TYPE,
        "run.created",
    ]


def test_detached_launch_kwargs_do_not_rely_on_start_new_session_on_windows(monkeypatch):
    """Windows silently drops start_new_session, so detach must use creation flags."""

    monkeypatch.setattr(os, "name", "nt")
    kwargs = proc.detached_launch_kwargs()

    assert "start_new_session" not in kwargs
    flags = kwargs["creationflags"]
    assert flags & proc._WINDOWS_DETACHED_PROCESS
    assert flags & proc._WINDOWS_NEW_PROCESS_GROUP
    assert flags & proc._WINDOWS_CREATE_BREAKAWAY_FROM_JOB

    without_breakaway = proc.detached_launch_kwargs(job_breakaway=False)["creationflags"]
    assert not without_breakaway & proc._WINDOWS_CREATE_BREAKAWAY_FROM_JOB
    assert without_breakaway & proc._WINDOWS_DETACHED_PROCESS


def test_detached_launch_kwargs_keep_posix_new_session(monkeypatch):
    monkeypatch.setattr(os, "name", "posix")

    assert proc.detached_launch_kwargs() == {"start_new_session": True}
    assert proc.detached_launch_kwargs(job_breakaway=False) == {"start_new_session": True}


def test_spawn_detached_refuses_when_the_job_forbids_breakaway(monkeypatch):
    monkeypatch.setattr(os, "name", "nt")
    attempts = []

    class FakeProcess:
        pid = 99

    def fake_popen(argv, **kwargs):
        attempts.append(kwargs["creationflags"])
        if kwargs["creationflags"] & proc._WINDOWS_CREATE_BREAKAWAY_FROM_JOB:
            error = OSError(5, "Access is denied")
            error.winerror = proc._WINDOWS_BREAKAWAY_DENIED_WINERROR
            raise error
        return FakeProcess()

    with pytest.raises(proc.DetachedLaunchError, match="breakaway"):
        proc.spawn_detached(["child"], popen=fake_popen)

    assert len(attempts) == 1


def test_spawn_detached_propagates_non_breakaway_spawn_failures(monkeypatch):
    monkeypatch.setattr(os, "name", "nt")

    def fake_popen(argv, **kwargs):
        error = OSError(2, "The system cannot find the file specified")
        error.winerror = 2
        raise error

    with pytest.raises(OSError) as excinfo:
        proc.spawn_detached(["child"], popen=fake_popen)

    assert excinfo.value.winerror == 2


_SURVIVOR_CHILD = """
import json
import sys
import time
from pathlib import Path

from brigade import aboyeur

output_dir = Path(sys.argv[1])
(output_dir / "run.json").write_text(json.dumps({"status": "started"}) + "\\n")
(output_dir / "child-alive").write_text("1")
deadline = time.monotonic() + 30
while time.monotonic() < deadline:
    if not (output_dir / "parent-alive").exists():
        break
    time.sleep(0.05)
aboyeur.record_run_termination(
    output_dir,
    status="failed",
    failure_phase=None,
    failure_kind="session-teardown",
    detail="parent session ended",
)
"""

_SURVIVOR_PARENT = """
import os
import sys
import time
from pathlib import Path

from brigade import proc

output_dir = Path(sys.argv[1])
child_script = sys.argv[2]
child, mode = proc.spawn_detached([sys.executable, child_script, str(output_dir)])


def publish(name, text):
    # Rename into place so the test never reads a created-but-empty file.
    tmp = output_dir / (name + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, output_dir / name)


publish("detach-mode", mode)
publish("child.pid", str(child.pid))
time.sleep(300)
"""


@requires_process_groups
@pytest.mark.skipif(os.name != "posix", reason="POSIX session teardown semantics")
def test_spawn_detached_child_survives_parent_session_exit(tmp_path):
    """The detached child must reach a terminal receipt after its parent's session dies.

    Killing the parent's whole process group is what an SSH disconnect does.
    A child launched without its own session dies with that signal; a detached
    one keeps running and finishes writing run.json.
    """

    output_dir = tmp_path / "run"
    output_dir.mkdir()
    (output_dir / "parent-alive").write_text("1")
    child_script = tmp_path / "survivor_child.py"
    child_script.write_text(_SURVIVOR_CHILD)
    parent_script = tmp_path / "survivor_parent.py"
    parent_script.write_text(_SURVIVOR_PARENT)

    parent = subprocess.Popen(
        [sys.executable, str(parent_script), str(output_dir), str(child_script)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not (output_dir / "child-alive").exists():
            if parent.poll() is not None:
                raise AssertionError(f"parent exited early: {parent.stderr.read().decode()}")
            time.sleep(0.05)
        assert (output_dir / "child-alive").exists(), "detached child never started"
        # The parent publishes these after spawn_detached returns, which can
        # be after the child's own child-alive marker: wait for the content.
        child_pid_text = wait_for_text(output_dir / "child.pid", timeout=30)
        assert child_pid_text is not None, "parent never published the child pid"
        child_pid = int(child_pid_text)
        assert wait_for_text(output_dir / "detach-mode", timeout=30) == proc.DETACH_MODE_POSIX_SESSION
        assert os.getpgid(child_pid) != os.getpgid(parent.pid)

        # Tear down the parent's session the way an SSH disconnect does.
        os.killpg(os.getpgid(parent.pid), signal.SIGKILL)
        parent.wait(timeout=30)
        (output_dir / "parent-alive").unlink()

        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                payload = json.loads((output_dir / "run.json").read_text())
            except ValueError:
                # The child rewrites run.json in place; a read can land mid-write.
                payload = {}
            if payload.get("finished_at"):
                break
            time.sleep(0.05)
        else:
            raise AssertionError("detached child never reached a terminal run receipt")

        assert payload["status"] == "failed"
        assert payload["failure"]["kind"] == "session-teardown"

        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and _pid_is_running(child_pid):
            time.sleep(0.05)
        assert not _pid_is_running(child_pid), "detached child never exited on its own"
    finally:
        if parent.poll() is None:
            parent.kill()
            parent.wait(timeout=30)
        if parent.stderr is not None:
            parent.stderr.close()
