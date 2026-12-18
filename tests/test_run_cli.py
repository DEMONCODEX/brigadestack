import json
from pathlib import Path

import pytest

from brigade import cli
from brigade import proc


@pytest.fixture(autouse=True)
def _isolate_run_preference_home(tmp_path, monkeypatch):
    home = tmp_path / "brigade-home"
    home.mkdir(exist_ok=True)
    monkeypatch.setenv("BRIGADE_HOME", str(home))


def test_run_cli_rejects_invalid_sandbox(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["run", "x", "--sandbox", "none"])

    assert exc.value.code == 2
    assert "invalid choice" in capsys.readouterr().err


def _git(repo, *args):
    result = proc.run(["git", *args], cwd=repo)
    assert result.code == 0, result.stderr
    return result


def _git_repo_with_roster(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test User")
    (repo / "tracked.txt").write_text("base\n")
    (repo / ".brigade").mkdir()
    (repo / ".brigade" / "roster.toml").write_text(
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
    _git(repo, "add", "tracked.txt", ".brigade/roster.toml")
    _git(repo, "commit", "-m", "initial")
    return repo


def _write_successful_worktree_run(output_dir: Path, cwd: Path, *, final: str = "done") -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "run.json").write_text(
        json.dumps(
            {
                "schema": "brigade.run.v1",
                "task": "x",
                "cwd": str(cwd),
                "status": "artifact-collection",
                "started_at": "2026-07-09T12:00:00Z",
                "artifacts": str(output_dir),
            }
        )
        + "\n"
    )
    (output_dir / "final.txt").write_text(final + "\n")


def _write_terminal_failed_worktree_run(
    output_dir: Path,
    cwd: Path,
    *,
    final: str = "provider diagnostic",
    phase: str = "dispatch",
    kind: str = "provider-error",
    detail: str = "provider inference failed",
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "run.json").write_text(
        json.dumps(
            {
                "schema": "brigade.run.v1",
                "task": "x",
                "cwd": str(cwd),
                "status": "failed",
                "started_at": "2026-07-09T12:00:00Z",
                "finished_at": "2026-07-09T12:00:01Z",
                "duration_seconds": 1,
                "artifacts": str(output_dir),
                "error": detail,
                "failure_phase": phase,
                "failure": {
                    "phase": phase,
                    "kind": kind,
                    "detail": detail,
                },
            }
        )
        + "\n"
    )
    (output_dir / "final.txt").write_text(final + "\n")


def _worker_roster_toml() -> str:
    return """
orchestrator = "chef"

[agents.chef]
cli = "codex"
role = "plan"

[agents.coder]
cli = "codex"
role = "code"
"""
