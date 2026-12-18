"""Generate and check docs/command-inventory.md from the CLI parser."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any


OK = "ok"


WARN = "warn"


DOC_COMMAND_TOP_LEVELS = {
    "add",
    "center",
    "chat",
    "context",
    "doctor",
    "dogfood",
    "handoff",
    "handoff-template",
    "harness",
    "ingest",
    "init",
    "learn",
    "memory",
    "projects",
    "reconfigure",
    "release",
    "repos",
    "roadmap",
    "roster",
    "run",
    "runs",
    "scrub",
    "security",
    "status",
    "tools",
    "work",
}


COMMAND_INVENTORY_RELATIVE_PATH = Path("docs") / "command-inventory.md"


COMMAND_DEPRECATIONS: tuple[tuple[str, str], ...] = ()


# Every deprecated path is also an alias, so the parser and the inventory agree
# after normalization (the inventory lists deprecated paths only as markers).
COMMAND_ALIASES: tuple[tuple[str, str], ...] = (
    ("brigade run-cloud", "brigade run cloud"),
    ("brigade import", "brigade work import"),
    *COMMAND_DEPRECATIONS,
)


def _public_doc_paths(target: Path) -> list[Path]:
    paths = [target / "README.md", target / "ROADMAP.md", target / "CHANGELOG.md"]
    docs = target / "docs"
    if docs.is_dir():
        paths.extend(sorted(path for path in docs.glob("*.md") if path.is_file()))
    return [path for path in paths if path.is_file()]


def _command_inventory_path(target: Path) -> Path:
    return target / COMMAND_INVENTORY_RELATIVE_PATH


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""


def _commands_from_text(text: str) -> set[str]:
    commands: set[str] = set()
    command_re = re.compile(r"\bbrigade\b(?P<tail>\s+[^\n`]*)")

    def is_rejected_design_section(headings: list[str]) -> bool:
        """Return whether headings frame commands as rejected design ideas."""
        for heading in headings:
            if not heading:
                continue
            lowered = heading.casefold()
            if any(marker in lowered for marker in ("considered and cut", "rejected", "discarded")):
                return True
            if re.match(r"alternative\s+[a-z](?:\s*[—\-–:]|\b)", lowered) and not any(
                marker in lowered for marker in ("recommended", "selected", "chosen")
            ):
                return True
        return False

    def add_command(raw_command: str, *, require_known_head: bool = False) -> None:
        # Ignore prose captured between accidental backticks. Real invocations
        # start with `brigade` after optional prompt/punctuation.
        leading = raw_command.lstrip(" `'\"$")
        if not leading.startswith("brigade"):
            return
        match = command_re.search(raw_command)
        if not match:
            return
        words: list[str] = []
        for raw in match.group("tail").split():
            word = raw.strip("`'\"(),.:;")
            if not word or word == "brigade" or word.startswith("-") or "<" in word or ">" in word:
                break
            if not re.fullmatch(r"[a-z0-9_-]+", word):
                break
            words.append(word)
            if len(words) >= 5:
                break
        if words:
            if require_known_head and words[0] not in DOC_COMMAND_TOP_LEVELS:
                return
            commands.add(" ".join(["brigade", *words]))

    in_fence = False
    headings: list[str] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        heading_match = re.match(r"^(#{1,6})\s+(.+)$", stripped)
        if heading_match and not in_fence:
            level = len(heading_match.group(1))
            while len(headings) < level - 1:
                headings.append("")
            headings[level - 1 :] = [heading_match.group(2).strip()]
        rejected_design = is_rejected_design_section(headings)
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if rejected_design:
            continue
        if in_fence:
            if stripped.startswith("brigade "):
                add_command(stripped, require_known_head=True)
            else:
                for match in re.finditer(r"`([^\n`]*\bbrigade\b[^\n`]*)`", raw_line):
                    add_command(match.group(1), require_known_head=True)
        else:
            for match in re.finditer(r"`([^\n`]*\bbrigade\b[^\n`]*)`", raw_line):
                add_command(match.group(1))
    return commands


def _documented_brigade_commands(target: Path) -> list[str]:
    commands: set[str] = set()
    for path in _public_doc_paths(target):
        commands.update(_commands_from_text(_read_text(path)))
    return sorted(commands)


def _cli_command_paths() -> list[str]:
    from . import cli

    parser = cli._build_parser()
    commands: set[str] = set()

    def walk(prefix: list[str], parser_obj: argparse.ArgumentParser) -> None:
        subparsers = [action for action in parser_obj._actions if isinstance(action, argparse._SubParsersAction)]
        if prefix and parser_obj.get_default("_brigade_command_contract_leaf"):
            commands.add(" ".join(["brigade", *prefix]))
        if prefix and parser_obj.get_default("_brigade_legacy_plan"):
            commands.add(" ".join(["brigade", *prefix, "plan"]))
        if not subparsers and prefix:
            commands.add(" ".join(["brigade", *prefix]))
            return
        for action in subparsers:
            for name, subparser in action.choices.items():
                walk([*prefix, str(name)], subparser)

    walk([], parser)
    return sorted(commands)


def _cli_command_prefixes(commands: list[str]) -> set[str]:
    prefixes: set[str] = set()
    for command in commands:
        parts = command.split()
        for index in range(2, len(parts) + 1):
            prefixes.add(" ".join(parts[:index]))
    return prefixes


def _apply_command_alias(command: str) -> str:
    """Rewrite documented/parser aliases to their canonical command path."""
    for source, dest in COMMAND_ALIASES:
        if command == source or command.startswith(f"{source} "):
            return dest + command[len(source) :]
    return command


def _command_deprecation(command: str) -> dict[str, str] | None:
    """Return generated deprecation metadata for one parser command path."""
    for source, replacement in COMMAND_DEPRECATIONS:
        if command == source or command.startswith(f"{source} "):
            return {
                "path": command,
                "replacement": replacement + command[len(source) :],
            }
    return None


def _normalize_documented_command(command: str, known_prefixes: set[str]) -> str:
    aliased = _apply_command_alias(command)
    for source in (command, aliased):
        parts = source.split()
        for length in range(len(parts), 1, -1):
            candidate = " ".join(parts[:length])
            if candidate in known_prefixes:
                return candidate
    return aliased


def command_contract_payload(target: Path) -> dict[str, Any]:
    target = target.expanduser().resolve()
    documented = _documented_brigade_commands(target)
    cli_commands = _cli_command_paths()
    deprecated_paths = [item for command in cli_commands if (item := _command_deprecation(command)) is not None]
    cli_prefixes = _cli_command_prefixes(cli_commands)
    normalized_documented = sorted({_normalize_documented_command(command, cli_prefixes) for command in documented})
    top_level_names = sorted({command.split()[1] for command in cli_commands if len(command.split()) > 1})
    groups: list[dict[str, Any]] = []
    missing_groups: list[str] = []
    for name in top_level_names:
        command = f"brigade {name}"
        documented_paths = [item for item in normalized_documented if item == command or item.startswith(f"{command} ")]
        documented_group = command in normalized_documented or bool(documented_paths)
        if not documented_group:
            missing_groups.append(command)
        groups.append(
            {
                "command": command,
                "documented": documented_group,
                "documented_paths": documented_paths,
                "cli_path_count": sum(1 for item in cli_commands if item == command or item.startswith(f"{command} ")),
            }
        )
    expected_inventory = _command_inventory_markdown(
        groups=groups,
        cli_commands=cli_commands,
    )
    inventory_path = _command_inventory_path(target)
    existing_inventory = _read_text(inventory_path) if inventory_path.is_file() else ""
    inventory_current = existing_inventory == expected_inventory
    checks: list[dict[str, Any]] = [
        {
            "status": WARN if missing_groups else OK,
            "name": "roadmap_command_group_missing_docs",
            "detail": f"{len(missing_groups)} top-level command group(s) missing public docs"
            if missing_groups
            else "none",
            "commands": missing_groups,
        },
        {
            "status": OK if inventory_current else WARN,
            "name": "roadmap_command_inventory_current",
            "detail": f"{COMMAND_INVENTORY_RELATIVE_PATH.as_posix()} is current"
            if inventory_current
            else f"{COMMAND_INVENTORY_RELATIVE_PATH.as_posix()} missing or stale",
            "path": COMMAND_INVENTORY_RELATIVE_PATH.as_posix(),
        },
    ]
    issues = [check for check in checks if check["status"] != OK]
    return {
        "target": str(target),
        "documented_commands": documented,
        "normalized_documented_commands": normalized_documented,
        "cli_commands": cli_commands,
        "deprecated_paths": deprecated_paths,
        "groups": groups,
        "group_count": len(groups),
        "inventory_path": str(inventory_path),
        "inventory_relative_path": COMMAND_INVENTORY_RELATIVE_PATH.as_posix(),
        "inventory_exists": inventory_path.is_file(),
        "inventory_current": inventory_current,
        "expected_inventory": expected_inventory,
        "checks": checks,
        "issues": issues,
        "issue_count": len(issues),
        "top_issue": issues[0] if issues else None,
    }


def _deprecation_marker(command: str) -> str:
    """Return the rendered inventory marker for a deprecated command path."""
    deprecation = _command_deprecation(command)
    if deprecation is None:
        return ""
    return f" (deprecated; use `{deprecation['replacement']}`)"


def _command_inventory_markdown(*, groups: list[dict[str, Any]], cli_commands: list[str]) -> str:
    from .cli._common import COMMAND_GROUPS

    lines = [
        "# Brigade Command Inventory",
        "",
        "This file is generated from the Brigade CLI parser.",
        "",
        "![Command inventory is generated from the CLI parser](assets/command-inventory-flow.svg)",
        "",
        "Regenerate with:",
        "",
        "```bash",
        "python -m brigade.command_inventory --write",
        "```",
        "",
        "## Help groups",
        "",
        "These groups follow the order in `brigade --help`.",
        "",
    ]
    for title, names in COMMAND_GROUPS:
        commands = ", ".join(f"`{name}`" for name in names)
        lines.append(f"- **{title}**: {commands}")
    lines.extend(["", "## Command Groups", ""])
    for group in groups:
        command = str(group["command"])
        marker = _deprecation_marker(command)
        lines.append(f"- `{group['command']}`{marker}: {group['cli_path_count']} command path(s)")
    lines.extend(["", "## Commands", ""])
    for command in cli_commands:
        lines.append(f"- `{command}`{_deprecation_marker(command)}")
    lines.append("")
    return "\n".join(lines)


def commands(
    *, target: Path, json_output: bool = False, write_inventory: bool = False, check_inventory: bool = False
) -> int:
    payload = command_contract_payload(target)
    if write_inventory:
        inventory_path = Path(payload["inventory_path"])
        inventory_path.parent.mkdir(parents=True, exist_ok=True)
        inventory_path.write_text(payload["expected_inventory"])
        payload = command_contract_payload(target)
    if json_output:
        output_payload = dict(payload)
        output_payload.pop("expected_inventory", None)
        print(json.dumps(output_payload, indent=2, sort_keys=True))
        return 1 if check_inventory and not payload["inventory_current"] else 0
    print(f"command inventory: {payload['target']}")
    print(f"groups: {payload['group_count']}")
    print(f"inventory: {payload['inventory_relative_path']} ({'current' if payload['inventory_current'] else 'stale'})")
    for group in payload["groups"]:
        status = OK if group["documented"] else WARN
        print(f"[{status}] {group['command']}: {group['cli_path_count']} CLI path(s)")
    for check in payload["checks"]:
        if check["status"] != OK:
            print(f"[{check['status']}] {check['name']}: {check['detail']}")
    return 1 if check_inventory and not payload["inventory_current"] else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m brigade.command_inventory")
    parser.add_argument("--target", default=".")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--write", action="store_true", help="Write docs/command-inventory.md from the CLI parser.")
    parser.add_argument("--check", action="store_true", help="Fail when docs/command-inventory.md is missing or stale.")
    args = parser.parse_args(argv)
    return commands(
        target=Path(args.target), json_output=args.json, write_inventory=args.write, check_inventory=args.check
    )


if __name__ == "__main__":
    sys.exit(main())
