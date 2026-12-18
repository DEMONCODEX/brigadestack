"""Dogfood Brigade against a trusted workspace with a safe default roster."""

from __future__ import annotations

import tomllib

import ast
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import toml_format
from . import agents
from .roster import Agent, Roster
from .selection import WRITER_INBOXES

DEFAULT_TASK = "Review this repo and recommend the next implementation slice."
DEFAULT_TIMEOUT_SECONDS = 600.0
CONFIG_REL_PATH = ".brigade/dogfood.toml"
DEFAULT_AGENT_CLI = "codex"
DEFAULT_HANDOFF_INBOX_REL_PATH = ".codex/memory-handoffs"
NEXT_LABELS = (
    "next practical slice",
    "smallest follow-up slice",
    "next implementation slice",
    "recommended next slice",
    "next step",
)


@dataclass(frozen=True)
class DogfoodConfig:
    target: Path | None = None
    artifacts_dir: Path | None = None
    agent_cli: str = DEFAULT_AGENT_CLI
    handoff: bool = True
    handoff_inbox: Path | None = None
    inspect: bool = True
    native_read_only_sandbox: bool = False
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS


def _dogfood_roster(timeout_seconds: float, agent_cli: str = DEFAULT_AGENT_CLI) -> Roster:
    return Roster(
        orchestrator="orchestrator",
        agents={
            "orchestrator": Agent(
                "orchestrator",
                agent_cli,
                "Plan one small read-only review task and synthesize a concise final answer.",
                timeout_seconds=timeout_seconds,
            ),
            "reviewer": Agent(
                "reviewer",
                agent_cli,
                "Inspect the target repo in read-only mode and recommend the next practical implementation slice.",
                timeout_seconds=timeout_seconds,
            ),
        },
        max_workers=1,
        allow_models=(agent_cli,),
        timeout_seconds=timeout_seconds,
    )


def _parse_toml_value(raw: str) -> object:
    value = raw.strip()
    if value == "true":
        return True
    if value == "false":
        return False
    if len(value) >= 2 and value[0] == value[-1] == "'" and "'" not in value[1:-1]:
        # TOML literal strings have no escapes; literal_eval would turn the
        # separators in a Windows path such as D:\a\b into control bytes.
        return value[1:-1]
    try:
        return ast.literal_eval(value)
    except (SyntaxError, ValueError):
        try:
            return float(value)
        except ValueError:
            return value


def _read_toml_object(path: Path) -> dict[str, object]:
    text = path.read_text()
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        # Older dogfood configs also accepted unquoted strings and Python values.
        pass
    data: dict[str, object] = {}
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if "=" not in line:
            raise ValueError(f"invalid dogfood config line {line_number}: expected key = value")
        key, raw_value = line.split("=", 1)
        key = key.strip()
        if not key:
            raise ValueError(f"invalid dogfood config line {line_number}: empty key")
        data[key] = _parse_toml_value(raw_value)
    return data


def _as_path(value: object, field: str, base: Path) -> Path | None:
    if value in (None, ""):
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string path")
    path = Path(value).expanduser()
    return path if path.is_absolute() else base / path


def _as_bool(value: object, field: str) -> bool:
    if isinstance(value, bool):
        return value
    raise ValueError(f"{field} must be true or false")


def _as_positive_float(value: object, field: str) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
        return float(value)
    raise ValueError(f"{field} must be a positive number")


def _as_agent_cli(value: object, field: str = "agent_cli") -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    cli_ref = value.strip()
    if not agents.is_known(cli_ref):
        raise ValueError(f"{field} is unknown: {cli_ref!r}")
    return cli_ref


def config_path(target: Path) -> Path:
    return target / CONFIG_REL_PATH


def default_handoff_inbox(target: Path, agent_cli: str = DEFAULT_AGENT_CLI) -> Path:
    return target / WRITER_INBOXES.get(agent_cli, DEFAULT_HANDOFF_INBOX_REL_PATH)


def load_config(target: Path) -> DogfoodConfig | None:
    target = target.expanduser().resolve()
    path = config_path(target)
    if not path.is_file():
        return None

    data = _read_toml_object(path)
    return DogfoodConfig(
        target=_as_path(data.get("target"), "target", target),
        artifacts_dir=_as_path(data.get("artifacts_dir"), "artifacts_dir", target),
        agent_cli=_as_agent_cli(data.get("agent_cli", DEFAULT_AGENT_CLI)),
        handoff=_as_bool(data.get("handoff", True), "handoff"),
        handoff_inbox=_as_path(data.get("handoff_inbox"), "handoff_inbox", target),
        inspect=_as_bool(data.get("inspect", True), "inspect"),
        native_read_only_sandbox=_as_bool(
            data.get("native_read_only_sandbox", False),
            "native_read_only_sandbox",
        ),
        timeout_seconds=_as_positive_float(data.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS), "timeout_seconds"),
    )


def _latest_run(runs_dir: Path) -> tuple[Path, dict[str, Any]] | None:
    if not runs_dir.is_dir():
        return None
    latest: tuple[Path, dict[str, Any]] | None = None
    latest_key = ""
    for child in runs_dir.iterdir():
        if not child.is_dir():
            continue
        try:
            payload = json.loads((child / "run.json").read_text())
        except (OSError, json.JSONDecodeError, RecursionError):
            continue
        if not isinstance(payload, dict):
            continue
        key = str(payload.get("started_at") or child.name)
        if latest is None or key > latest_key:
            latest = (child, payload)
            latest_key = key
    return latest


def _setting_line(label: str, value: object) -> None:
    print(f"{label}: {value}")


def _load_effective_paths(target: Path) -> tuple[Path, Path, DogfoodConfig | None]:
    target = target.expanduser().resolve()
    if not target.is_dir():
        raise FileNotFoundError(f"--target is not a directory: {target}")
    cfg = load_config(target)
    effective_target = cfg.target if cfg and cfg.target is not None else target
    effective_target = effective_target.expanduser().resolve()
    if not effective_target.is_dir():
        raise FileNotFoundError(f"configured target is not a directory: {effective_target}")
    artifacts_dir = (
        cfg.artifacts_dir if cfg and cfg.artifacts_dir is not None else effective_target / ".brigade" / "runs"
    )
    return effective_target, artifacts_dir, cfg


def _read_run_json(run_dir: Path) -> dict[str, Any] | None:
    try:
        payload = json.loads((run_dir / "run.json").read_text())
    except (OSError, json.JSONDecodeError, RecursionError):
        return None
    return payload if isinstance(payload, dict) else None


def _read_final(run_dir: Path) -> str:
    try:
        return (run_dir / "final.txt").read_text().strip()
    except OSError:
        return ""


def _read_summary(run_dir: Path) -> str:
    try:
        return (run_dir / "summary.md").read_text().strip()
    except OSError:
        return ""


def _clean_next_candidate(line: str) -> str:
    cleaned = line.strip()
    cleaned = re.sub(r"^\s{0,3}#{1,6}\s+", "", cleaned)
    cleaned = re.sub(r"^\s{0,3}[-*+]\s+", "", cleaned)
    cleaned = cleaned.strip().strip("*").strip()
    return cleaned


def _collect_next_block(lines: list[str], start: int) -> str | None:
    collected: list[str] = []
    for follow in lines[start:]:
        follow_stripped = follow.strip()
        if not follow_stripped:
            if collected:
                break
            continue
        if collected and re.match(r"^\s{0,3}#{1,6}\s+", follow_stripped):
            break
        if collected and follow_stripped.endswith(":") and not follow_stripped.startswith(("-", "*", "+")):
            break
        collected.append(follow_stripped)
    rendered = "\n".join(item for item in collected if item).strip()
    if _clean_next_candidate(rendered).lower() in {"(none extracted)", "none", "n/a"}:
        return None
    return rendered or None


def extract_next_step(final_text: str) -> str | None:
    lines = final_text.splitlines()
    for index, line in enumerate(lines):
        stripped = _clean_next_candidate(line)
        lowered = stripped.lower()
        if lowered == "next":
            return _collect_next_block(lines, index + 1)
        for label in NEXT_LABELS:
            if not lowered.startswith(label):
                continue
            _, _, after = stripped.partition(":")
            if after.strip():
                return after.strip()
            return _collect_next_block(lines, index + 1)
    return None


def extract_next_step_from_run(run_dir: Path) -> tuple[str | None, str | None]:
    final_next = extract_next_step(_read_final(run_dir))
    if final_next:
        return final_next, "final"
    summary_next = extract_next_step(_read_summary(run_dir))
    if summary_next:
        return summary_next, "summary"
    return None, None


def init(
    *,
    target: Path,
    artifacts_dir: Path | None = None,
    handoff_inbox: Path | None = None,
    agent_cli: str = DEFAULT_AGENT_CLI,
    force: bool = False,
    handoff: bool = True,
    inspect: bool = True,
    native_read_only_sandbox: bool = False,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
) -> int:
    if timeout_seconds <= 0:
        print("error: --timeout-seconds must be positive", file=sys.stderr)
        return 2
    try:
        chosen_agent_cli = _as_agent_cli(agent_cli)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    target = target.expanduser().resolve()
    if not target.is_dir():
        print(f"error: --target is not a directory: {target}", file=sys.stderr)
        return 2

    path = config_path(target)
    if path.exists() and not force:
        print(f"error: dogfood config already exists at {path}; leaving it unchanged", file=sys.stderr)
        return 2

    chosen_artifacts_dir = artifacts_dir.expanduser() if artifacts_dir is not None else target / ".brigade" / "runs"
    chosen_handoff_inbox = (
        handoff_inbox.expanduser() if handoff_inbox is not None else default_handoff_inbox(target, chosen_agent_cli)
    )
    payload = {
        "target": str(target),
        "artifacts_dir": str(chosen_artifacts_dir),
        "agent_cli": chosen_agent_cli,
        "handoff": handoff,
        "handoff_inbox": str(chosen_handoff_inbox),
        "inspect": inspect,
        "native_read_only_sandbox": native_read_only_sandbox,
        "timeout_seconds": timeout_seconds,
    }
    body = "\n".join(f"{key} = {toml_format.format_toml_value(value)}" for key, value in payload.items()) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    print(f"wrote {path}")
    return 0
