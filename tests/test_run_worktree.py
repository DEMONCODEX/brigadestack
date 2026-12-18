"""Tests for Brigade worktree lifecycle (issue #1376)."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from brigade import (
    proc,
    runguard,
)


def _git(repo: Path, *args: str) -> proc.Result:
    result = proc.run(["git", *args], cwd=repo)
    assert result.code == 0, result.stderr
    return result


def _git_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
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


def _checkout_path(tmp_path: Path, repo: Path, output_dir: Path) -> Path:
    return (tmp_path / "home" / ".cache" / "brigade" / "worktrees" / f"{repo.name}-{output_dir.name}").resolve()


def _age_directory(path: Path, days: int) -> None:
    old = time.time() - days * 86400
    os.utime(path, (old, old))


@pytest.mark.parametrize("dispatched", [False, True])
def test_rmtree_fallback_prunes_git_registration(tmp_path, monkeypatch, dispatched):
    repo = _git_repo(tmp_path)
    checkout = tmp_path / "checkout"
    runguard.create_detached_worktree(repo, checkout)
    run = proc.run

    def refuse_git_remove(argv, **kwargs):
        if argv[:3] == ["git", "worktree", "remove"]:
            return proc.Result(1, "", "simulated Git removal refusal")
        return run(argv, **kwargs)

    monkeypatch.setattr(proc, "run", refuse_git_remove)
    remove = runguard.remove_worktree if dispatched else runguard.discard_incomplete_worktree
    remove(repo, checkout)
    assert not checkout.exists()
    assert str(checkout) not in _git(repo, "worktree", "list", "--porcelain").stdout


class TestRunsPruneWorktrees:
    def _create_brigade_worktree(self, repo: Path, root: Path, name: str) -> Path:
        path = root / f"{repo.name}-{name}"
        runguard.create_detached_worktree(repo, path)
        return path.resolve()

    def _setup(self, tmp_path, monkeypatch):
        repo = _git_repo(tmp_path)
        home = tmp_path / "home"
        root = home / ".cache" / "brigade" / "worktrees"
        root.mkdir(parents=True)
        monkeypatch.setattr(Path, "home", lambda: home)
        return repo, home, root
