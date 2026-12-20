"""Repo fleet config, repo selection and action-queue paths shared by fleet and receipts."""

from __future__ import annotations

import shutil
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import work_cmd
from .install import apply_gitignore
from .localio import read_json_dict as _read_json
from .render import emit
from .selection import Selection

CONFIG_REL_PATH = ".brigade/repos.toml"


ACTION_STATUSES = {"pending", "active", "done", "deferred", "archived"}


@dataclass(frozen=True)
class RepoEntry:
    repo_id: str
    label: str
    path: Path
    enabled: bool = True
    expect_brigade: bool = False
    expect_publish_guard: bool = False
    health_commands: tuple[SweepCommand, ...] = ()


@dataclass(frozen=True)
class SweepCommand:
    label: str
    argv: list[str]
    timeout: int = 120
    builtin: bool = False


def config_path(target: Path) -> Path:
    return target / CONFIG_REL_PATH


def _format_default_config() -> str:
    return """# Local-only repository fleet config.
# Keep exact private repository names, owner names, hostnames, and private paths out of committed files.

[[repo]]
id = "current"
label = "current repo"
path = "."
enabled = true
expect_brigade = true
expect_publish_guard = false
"""


def _health_command_from_raw(raw: object, repo_id: str, index: int) -> tuple[SweepCommand | None, str | None]:
    if not isinstance(raw, dict):
        return None, f"repo {repo_id}: health command {index} must be a table"
    label = str(raw.get("label") or f"health-{index}").strip()
    if not label:
        return None, f"repo {repo_id}: health command {index} label is required"
    timeout_raw = raw.get("timeout", 120)
    timeout = int(timeout_raw) if isinstance(timeout_raw, int) and timeout_raw > 0 else 120
    enabled = bool(raw.get("enabled", True))
    if not enabled:
        return None, None
    argv: list[str] | None = None
    command = raw.get("command")
    if isinstance(command, str) and command.strip():
        argv, error = work_cmd._scanner_argv(command)
        if error:
            return None, f"repo {repo_id}: health command {label}: {error}"
    else:
        raw_argv = raw.get("argv")
        if isinstance(raw_argv, list) and all(isinstance(part, str) and part.strip() for part in raw_argv):
            argv = [str(part) for part in raw_argv]
            blocker = work_cmd.config._scanner_argv_blocker(argv)
            if blocker is not None:
                return None, f"repo {repo_id}: health command {label}: {blocker}"
            if Path(argv[0]).name != "brigade" and "/" not in argv[0] and shutil.which(argv[0]) is None:
                return None, f"repo {repo_id}: health command {label}: scanner command is not resolvable: {argv[0]}"
        else:
            return None, f"repo {repo_id}: health command {label}: command or argv is required"
    return SweepCommand(label, argv or [], timeout), None


def _health_commands(raw_entry: dict[str, Any], repo_id: str) -> tuple[tuple[SweepCommand, ...], list[str]]:
    raw_commands = raw_entry.get("health_command") or raw_entry.get("health_commands") or []
    if not isinstance(raw_commands, list):
        return (), [f"repo {repo_id}: health_commands must be a list"]
    commands: list[SweepCommand] = []
    errors: list[str] = []
    for index, raw in enumerate(raw_commands, start=1):
        command, error = _health_command_from_raw(raw, repo_id, index)
        if error:
            errors.append(error)
        if command is not None:
            commands.append(command)
    return tuple(commands), errors


def _load_config(target: Path) -> tuple[list[RepoEntry], list[str], bool]:
    path = config_path(target)
    if not path.is_file():
        return [], [f"missing config: {path}"], False
    try:
        data = tomllib.loads(path.read_text())
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return [], [f"invalid config: {exc}"], True
    raw_entries = data.get("repo")
    if not isinstance(raw_entries, list):
        return [], ["missing [[repo]] entries"], True
    entries: list[RepoEntry] = []
    errors: list[str] = []
    seen: set[str] = set()
    for index, raw in enumerate(raw_entries, start=1):
        if not isinstance(raw, dict):
            errors.append(f"repo {index}: entry must be a table")
            continue
        repo_id = str(raw.get("id") or "").strip()
        label = str(raw.get("label") or repo_id).strip()
        path_value = str(raw.get("path") or "").strip()
        if not repo_id:
            errors.append(f"repo {index}: id is required")
            continue
        if repo_id in seen:
            errors.append(f"repo {index}: duplicate id {repo_id}")
            continue
        seen.add(repo_id)
        if not path_value:
            errors.append(f"repo {repo_id}: path is required")
            continue
        health_commands, health_errors = _health_commands(raw, repo_id)
        errors.extend(health_errors)
        repo_path = (target / path_value).expanduser().resolve()
        entries.append(
            RepoEntry(
                repo_id=repo_id,
                label=label or repo_id,
                path=repo_path,
                enabled=bool(raw.get("enabled", True)),
                expect_brigade=bool(raw.get("expect_brigade", False)),
                expect_publish_guard=bool(raw.get("expect_publish_guard", False)),
                health_commands=health_commands,
            )
        )
    return entries, errors, True


def _safe_text(
    value: object, repo_path: Path | None = None, repo_id: str | None = None, label: str | None = None
) -> str:
    text = str(value or "")
    replacements = []
    if repo_path is not None:
        replacements.append(str(repo_path))
    for private in replacements:
        if private:
            text = text.replace(private, str(label or repo_id or "repo"))
    return text


def init(*, target: Path, force: bool = False, update_gitignore: bool = True, json_output: bool = False) -> int:
    target = target.expanduser().resolve()
    if not target.is_dir():
        print(f"error: --target is not a directory: {target}", file=sys.stderr)
        return 2
    path = config_path(target)
    if path.exists() and not force:
        print(f"error: repo fleet config already exists: {path}", file=sys.stderr)
        return 2
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_format_default_config())
    gitignore = "skipped"
    if update_gitignore:
        gitignore = apply_gitignore(target, Selection(depth="repo", harnesses=["codex"], owner="codex", includes=[]))
    payload = {"target": str(target), "config_path": str(path), "gitignore": gitignore, "repo_count": 1}
    text_lines = [f"repos_config: {path}", f"gitignore: {gitignore}", "next_command: brigade repos scan"]
    return emit(payload, json_output, text_lines, 0)


def _sweeps_root(target: Path) -> Path:
    return target / ".brigade" / "repos" / "sweeps"


def _sweep_json_path(path: Path) -> Path:
    return path / "sweep.json" if path.is_dir() else path


def _read_sweep(path: Path) -> dict[str, Any] | None:
    payload = _read_json(_sweep_json_path(path))
    if payload is not None:
        payload.pop("path", None)
        payload.setdefault("path_label", _sweep_json_path(path).parent.name)
    return payload


def _list_or_empty(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _list_sweep_dirs_newest_first(target: Path) -> list[Path]:
    root = _sweeps_root(target)
    if not root.is_dir():
        return []
    dirs = [child for child in root.iterdir() if child.is_dir()]
    dirs.sort(key=lambda path: path.name, reverse=True)
    return dirs


def _sweeps(target: Path) -> list[dict[str, Any]]:
    sweeps: list[dict[str, Any]] = []
    for child in _list_sweep_dirs_newest_first(target):
        payload = _read_sweep(child)
        if payload is not None:
            sweeps.append(payload)
    sweeps.sort(key=lambda item: str(item.get("started_at") or item.get("sweep_id") or ""), reverse=True)
    return sweeps


def _latest_sweep_for_repo(target: Path, repo_id: str) -> dict[str, Any] | None:
    for sweep in _sweeps(target):
        for result in _list_or_empty(sweep.get("repos")):
            if isinstance(result, dict) and result.get("repo_id") == repo_id and result.get("status") == "completed":
                return sweep
    return None


def _select_sweep_entries(
    target: Path,
    *,
    repo_ids: list[str] | None = None,
    include_disabled: bool = False,
    stale_only: bool = False,
    force: bool = False,
) -> tuple[list[RepoEntry], list[str], bool]:
    entries, errors, config_loaded = _load_config(target)
    wanted = set(repo_ids or [])
    selected: list[RepoEntry] = []
    for entry in entries:
        if wanted and entry.repo_id not in wanted:
            continue
        if not entry.enabled and not include_disabled:
            continue
        if stale_only and not force and _latest_sweep_for_repo(target, entry.repo_id) is not None:
            continue
        selected.append(entry)
    missing = sorted(wanted - {entry.repo_id for entry in entries})
    errors.extend(f"repo not found: {repo_id}" for repo_id in missing)
    return selected, errors, config_loaded


def _actions_root(target: Path) -> Path:
    return target / ".brigade" / "repos" / "actions"


def _actions_path(target: Path) -> Path:
    return _actions_root(target) / "actions.json"
