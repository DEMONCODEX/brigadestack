"""Thin-caller tests for ``brigade work verify required``.

The planner itself is Rust (`engines/verify/src/work_plan.rs`, covered by
`cargo test -p brigade-verify-engine`). These tests pin the Python seam: argv
translation, JSON/human rendering, exit-code mapping, and refusal when the
engine is missing or returns garbage.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from brigade import cli
from brigade.work_cmd import verify_engine, verify_required

PLAN = {
    "schema": "brigade.verify_required.v1",
    "base": "a" * 40,
    "base_source": "default_branch",
    "base_trusted": True,
    "head_sha": "b" * 40,
    "tree_id": "c" * 40,
    "covers_worktree": True,
    "planned_at": "2026-01-01T00:00:00Z",
    "record_path": None,
    "mode": "selective",
    "local_requirement": "tests",
    "tests": ["tests/a.py"],
    "run_argv": ["focused", "tests/a.py"],
    "reasons": [],
    "planner_digest": "d" * 64,
    "reason": "planner selected repository test files",
}


def _engine(tmp_path: Path, monkeypatch, body: str) -> Path:
    script = tmp_path / "brigade-verify"
    script.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setenv(verify_engine.ENGINE_ENV, str(script))
    return script


def _run(capsys, *args: str, status: int = 0) -> tuple[int, str, str]:
    code = cli.main(["work", "verify", "required", *args])
    out, err = capsys.readouterr()
    assert code == status
    return code, out, err


def test_required_delegates_worktree_flag_and_prints_json(tmp_path, monkeypatch, capsys):
    log = tmp_path / "argv.json"
    _engine(
        tmp_path,
        monkeypatch,
        "import json, os, sys\n"
        f"open({str(log)!r}, 'w').write(json.dumps(sys.argv[1:]))\n"
        f"print(json.dumps({PLAN!r}))\n",
    )
    target = tmp_path / "repo"
    target.mkdir()
    _, out, _ = _run(capsys, "--target", str(target), "--worktree", "--json")
    assert json.loads(out) == PLAN
    assert json.loads(log.read_text()) == [
        "gate",
        "work",
        "required",
        "--root",
        str(target.resolve()),
        "--worktree",
    ]


def test_required_maps_unconfigured_and_error_modes(tmp_path, monkeypatch, capsys):
    for mode, status in (("unconfigured", 3), ("error", 1), ("full", 0)):
        payload = {**PLAN, "mode": mode, "tests": [], "run_argv": []}
        _engine(tmp_path, monkeypatch, f"import json\nprint(json.dumps({payload!r}))\n")
        _run(capsys, "--target", str(tmp_path), "--json", status=status)


def test_required_human_output_prints_quoted_command(tmp_path, monkeypatch, capsys):
    _engine(tmp_path, monkeypatch, f"import json\nprint(json.dumps({PLAN!r}))\n")
    _, out, _ = _run(capsys, "--target", str(tmp_path))
    lines = out.splitlines()
    assert lines[0] == "focused tests/a.py"
    assert "Run from the repository root" in lines[1]
    assert "after the command prefix" in lines[2]


def test_required_human_output_for_full_plan(tmp_path, monkeypatch, capsys):
    payload = {**PLAN, "mode": "full", "tests": [], "run_argv": [], "head_sha": "e" * 40}
    _engine(tmp_path, monkeypatch, f"import json\nprint(json.dumps({payload!r}))\n")
    _, out, _ = _run(capsys, "--target", str(tmp_path))
    assert f"Required CI on head commit {'e' * 40} is the check" in out


def test_required_missing_engine_is_a_clear_error(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(verify_engine.ENGINE_ENV, raising=False)
    monkeypatch.setattr(verify_engine.shutil, "which", lambda *args, **kwargs: None)
    monkeypatch.setattr(verify_engine, "_SOURCE_ROOT", tmp_path / "no-source")
    _, _, err = _run(capsys, "--target", str(tmp_path), "--json", status=2)
    assert "brigade-verify engine not found" in err


def test_required_invalid_engine_output_is_an_error(tmp_path, monkeypatch, capsys):
    _engine(tmp_path, monkeypatch, "print('not json')\n")
    _, _, err = _run(capsys, "--target", str(tmp_path), "--json", status=2)
    assert "invalid JSON" in err


def test_required_invalid_target_is_usage_error(tmp_path, capsys):
    _run(capsys, "--target", str(tmp_path / "missing"), "--json", status=2)


@pytest.mark.skipif(
    verify_engine.resolve_engine(Path.cwd()) is None,
    reason="brigade-verify binary is not built in this environment",
)
def test_required_real_engine_reports_unconfigured_repository(tmp_path, capsys):
    import subprocess

    subprocess.run(["git", "init", "-q", "-b", "main", str(tmp_path)], check=True)
    (tmp_path / "README.md").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "-A"], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(tmp_path),
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@example.invalid",
            "commit",
            "-qm",
            "initial",
        ],
        check=True,
    )
    _, out, _ = _run(capsys, "--target", str(tmp_path), "--json", status=3)
    payload = json.loads(out)
    assert payload["mode"] == "unconfigured"
    assert payload["local_requirement"] == "unknown"
    assert verify_required.PYTEST_OPTION_GUIDANCE


# Shared fixture helpers for other verify tests (push gate setup). The planner
# itself is Rust; these only materialize a repository the engine can plan.
def git(repo: Path, *args: str) -> str:
    import subprocess

    result = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True)
    return result.stdout.strip()


def write(repo: Path, name: str, text: str) -> None:
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def commit(repo: Path, message: str) -> str:
    git(repo, "add", "--all")
    git(repo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", message)
    return git(repo, "rev-parse", "HEAD")


def configure(repo: Path, **overrides) -> None:
    config = {
        "schema": "brigade.verify_required_config.v1",
        "planner_files": ["planner.py"],
        "planner_argv": [
            "{python}",
            "{planner_dir}/planner.py",
            "--output",
            "{output}",
        ],
        "mode_key": "mode",
        "selected_key": "selected",
        "run_argv": ["focused", "{tests}"],
        **overrides,
    }
    write(repo, verify_required.CONFIG_PATH, json.dumps(config))


def planner(repo: Path, body: str) -> None:
    write(
        repo,
        "planner.py",
        "import json, pathlib, sys\n"
        "arg = lambda name: sys.argv[sys.argv.index('--' + name) + 1]\n"
        "out = pathlib.Path(arg('output'))\n" + body + "\n",
    )


def plan(repo: Path, selected, *, mode="selective", **extra) -> None:
    payload = dict(mode=mode, selected=selected, **extra)
    planner(repo, f"out.write_text(json.dumps({payload!r}))")


def pin_base(target: Path, base: str) -> None:
    git(target, "remote", "add", "origin", "unused.git")
    git(target, "update-ref", "refs/remotes/origin/main", base)
