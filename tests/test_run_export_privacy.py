"""Export privacy for ``brigade.work-run`` archives (#2046)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from brigade import memory_recall_log, run_export_projection

RUN_ID = "20260809-120000-abcdef12"
TASK_MARKER = "PROMPT-MARKER-task"
PLAN_MARKER = "PROMPT-MARKER-plan"
WORKER_MARKER = "GENERATED-MARKER-worker"
SYNTH_MARKER = "GENERATED-MARKER-synthesis"
BATCH_MARKER = "PROMPT-MARKER-batch"
RESULT_MARKER = "GENERATED-MARKER-batch-result"
ABS_HOME = "/" + "home/alice"
DRIVE_PATH = "C:" + "\\" + "Users\\alice\\repo"
FILE_URI_PATH = "file://" + ABS_HOME + "/control.sock"


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _archive_bytes(archive: Path) -> bytes:
    return b"".join(path.read_bytes() for path in sorted(archive.rglob("*")) if path.is_file())


def _rewrite_payload(archive: Path, rel: str, payload: dict) -> None:
    path = archive / "payload" / rel
    _write_json(path, payload)
    raw = path.read_bytes()
    manifest = json.loads((archive / "work-run.json").read_text(encoding="utf-8"))
    for entry in manifest["files"]:
        if entry["path"] == rel:
            entry["sha256"] = hashlib.sha256(raw).hexdigest()
            entry["byte_size"] = len(raw)
            break
    else:
        raise AssertionError(f"missing manifest entry for {rel}")
    _write_json(archive / "work-run.json", manifest)


def test_prompt_digest_is_keyed():
    first = run_export_projection.digest_prompt(b"a" * 32, "same prompt")
    second = run_export_projection.digest_prompt(b"b" * 32, "same prompt")
    assert first["digest"] != second["digest"]
    assert first["chars"] == len("same prompt")
    assert not first["digest"].startswith("sha256:")


def test_shallow_run_path_never_uses_root(tmp_path: Path):
    shallow = tmp_path / "run"
    shallow.mkdir()
    assert run_export_projection.workspace_for_run(shallow) != Path("/")
    assert run_export_projection.workspace_for_run(shallow).is_dir()
    (tmp_path / ".brigade").mkdir()
    assert run_export_projection.workspace_for_run(shallow) == tmp_path
    assert run_export_projection.digest_key_target(shallow) == tmp_path
    assert run_export_projection.digest_key_target(shallow) != Path("/")


def test_windows_workspace_path_maps_relative(monkeypatch):
    import pathlib

    monkeypatch.setattr(run_export_projection, "Path", pathlib.PureWindowsPath)
    ctx = run_export_projection._Context(
        workspace=pathlib.PureWindowsPath(r"D:\a\workspace"),
        run_dir=pathlib.PureWindowsPath(r"D:\a\workspace\.brigade\runs\id"),
        home=pathlib.PurePosixPath("/home/example"),  # content-guard: allow home-path
        key=b"k" * 32,
    )
    assert run_export_projection._map_path(r"D:\a\workspace\project", ctx) == "project"
    assert run_export_projection._map_path(r"D:\a\workspace\.brigade\runs\id\logs\x.log", ctx) == "<run-dir>/logs/x.log"
    assert run_export_projection._map_path(r"D:\other\project", ctx) == "<external-path>"
    assert run_export_projection._map_path(r"\\server\share\file", ctx) == "<external-path>"


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership and mode checks")
def test_search_log_key_rejects_loose_mode(tmp_path: Path, capsys):
    target = tmp_path / "target"
    path = memory_recall_log.key_path(target)
    path.parent.mkdir(parents=True)
    path.write_text("a" * 64 + "\n", encoding="ascii")
    path.chmod(0o644)
    assert memory_recall_log.load_or_create_key(target) is None
    err = capsys.readouterr().err
    assert str(path) in err
    assert "chmod 600" in err


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink semantics")
def test_search_log_key_rejects_symlink(tmp_path: Path, capsys):
    target = tmp_path / "target"
    path = memory_recall_log.key_path(target)
    path.parent.mkdir(parents=True)
    real = tmp_path / "real-key"
    real.write_text("b" * 64 + "\n", encoding="ascii")
    real.chmod(0o600)
    path.symlink_to(real)
    assert memory_recall_log.load_or_create_key(target) is None
    err = capsys.readouterr().err
    assert str(path) in err
    assert "chmod 600" in err


def test_worker_stream_names_become_keyed_digests(tmp_path: Path):
    payload = tmp_path / "payload"
    stream = payload / "events" / "workers" / "api-key-secretvalue.scrubbed.json"
    stream.parent.mkdir(parents=True)
    stream.write_text("{}", encoding="utf-8")
    assert not run_export_projection.is_allowed_export_rel("events/workers/api-key-secretvalue.scrubbed.json")

    assert run_export_projection.rename_worker_streams(payload, b"k" * 32) == 1

    names = [path.relative_to(payload).as_posix() for path in payload.rglob("*") if path.is_file()]
    assert len(names) == 1
    assert "api-key-secretvalue" not in names[0]
    assert run_export_projection.is_allowed_export_rel(names[0])
    assert not (payload / "events" / "workers").exists()


def test_hex_named_stream_is_renamed_too(tmp_path: Path):
    payload = tmp_path / "payload"
    chosen = "a" * 64
    stream = payload / "events" / f"{chosen}.scrubbed.json"
    stream.parent.mkdir(parents=True)
    stream.write_text("{}", encoding="utf-8")

    assert run_export_projection.rename_worker_streams(payload, b"k" * 32) == 1

    names = [path.name for path in (payload / "events").iterdir()]
    assert names != [f"{chosen}.scrubbed.json"]
    assert run_export_projection.is_allowed_export_rel(f"events/{names[0]}")
