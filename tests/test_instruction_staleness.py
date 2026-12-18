"""Scheduled detection of stale instructions and review of its findings."""

import json
import shutil
import subprocess
import sys
from itertools import permutations

import pytest

from brigade import instruction_staleness
from tests._home import set_home


@pytest.mark.parametrize(
    "modules",
    list(
        permutations(
            ("brigade.fleet_session_root", "brigade.instruction_staleness", "brigade.work_cmd.session.briefing")
        )
    ),
)
def test_staleness_and_session_modules_import_in_any_order(modules):
    imports = "\n".join(f"import {module}" for module in modules)
    result = subprocess.run([sys.executable, "-c", imports], capture_output=True, text=True, timeout=30, check=False)
    assert result.returncode == 0, result.stderr


def _write(root, name, contents):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contents, encoding="utf-8")
    return path


def _seed(tmp_path, monkeypatch):
    target = tmp_path / "workspace"
    home = tmp_path / "home"
    home.mkdir()
    set_home(monkeypatch, home)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.setenv("BRIGADE_EXTRAS", "1")
    _write(
        target,
        "roster.json",
        json.dumps({"retired_models": [{"provider": "example", "family": "example-v1", "match_kind": "family"}]}),
    )
    _write(
        target,
        ".brigade/memory-care.toml",
        """
[instruction_staleness]
byte_budget = 60
roster_file = "roster.json"
rules_roots = ["rules", "missing"]
""",
    )
    return target, home


def test_scanner_finds_names_and_budgets_only_the_instruction_chain(tmp_path, monkeypatch):
    target, home = _seed(tmp_path, monkeypatch)
    _write(home, ".openclaw/workspace/SOUL.md", "x" * 61)
    _write(target, "AGENTS.md", "Use example/example-v1-dated. Ignore example-v10.")
    _write(target, ".claude/skills/sample/SKILL.md", "Use GraphTrail.")
    _write(target, ".pi/skills/sample/SKILL.md", "Use example-v1.")
    _write(target, "rules/current.md", "GraphTrailX " + "x" * 100)
    _write(target, "memory/cards/old.md", "Use example-v1.")
    _write(target, "memory/cards/current.md", "Use example-v10.")

    report = instruction_staleness.scan(target)
    assert report["roster"] == "file"
    assert report["skipped_files"] == 0
    assert {(row["path"], row["kind"], row["detail"]) for row in report["findings"]} == {
        ("~/.openclaw/workspace/SOUL.md", "over-budget", "61 / 60 bytes"),
        ("AGENTS.md", "retired-model", "example-v1"),
        (".claude/skills/sample/SKILL.md", "retired-tool", "graphtrail"),
        (".pi/skills/sample/SKILL.md", "retired-model", "example-v1"),
        ("memory/cards/old.md", "retired-model", "example-v1"),
    }


def test_configured_roots_and_unavailable_roster(tmp_path, monkeypatch):
    target, _home = _seed(tmp_path, monkeypatch)
    work = tmp_path / "other-workspace"
    _write(work, "CLAUDE.md", "x" * 61)
    _write(target, "home/AGENTS.md", "x" * 61)
    _write(target, "AGENTS.md", "x" * 61)
    _write(target, "policies/current.md", "Use fleet keys.")
    _write(target, "local-skills/sample/SKILL.md", "Use fleet keys.")
    _write(target, "cards/sample.md", "Use fleet keys.")
    config = target / ".brigade/memory-care.toml"
    config.write_text(
        f"""
[instruction_staleness]
byte_budget = 60
home_root = "home"
workspace_roots = [{json.dumps(str(work))}]
rules_roots = ["policies"]
skill_roots = ["local-skills"]
card_roots = ["cards"]
roster_file = "missing.json"
""",
        encoding="utf-8",
    )
    result = instruction_staleness.scan(target)
    assert result["roster"] == "unavailable"
    assert result["skipped_files"] == 0
    assert {row["path"] for row in result["findings"]} == {
        "<root-1>/CLAUDE.md",
        "home/AGENTS.md",
        "policies/current.md",
        "local-skills/sample/SKILL.md",
        "cards/sample.md",
    }
    assert instruction_staleness.report_payload(result) == result
    assert not (target / ".brigade/skills").exists()


@pytest.mark.parametrize("binary_suffix", [b"\x00", b"\xff"])
def test_binary_markdown_is_skipped(tmp_path, monkeypatch, binary_suffix):
    target, _home = _seed(tmp_path, monkeypatch)
    path = _write(target, "rules/binary.md", "")
    path.write_bytes(b"Use example-v1." + binary_suffix)
    result = instruction_staleness.scan(target, file_proposals=True)
    assert result["skipped_files"] == 1
    assert result["findings"] == []
    assert not (target / ".brigade/skills/inbox").exists()


def test_copying_the_workspace_keeps_cleanup_proposal_identity(tmp_path, monkeypatch):
    target, _home = _seed(tmp_path, monkeypatch)
    _write(target, "AGENTS.md", "Use example-v1.")
    first = instruction_staleness.scan(target, file_proposals=True)
    copy = tmp_path / "relocated"
    shutil.copytree(target, copy)
    second = instruction_staleness.scan(copy, file_proposals=True)
    assert second["counts"] == {"filed": 0, "existing": 1, "failed": 0}
    assert second["findings"][0]["proposal_id"] == first["findings"][0]["proposal_id"]


def test_nested_target_scans_inherited_instructions_within_repository(tmp_path, monkeypatch):
    target, _home = _seed(tmp_path, monkeypatch)
    (target / ".git").mkdir()
    nested = target / "project" / "nested"
    _write(nested, "roster.json", (target / "roster.json").read_text())
    _write(nested, ".brigade/memory-care.toml", (target / ".brigade/memory-care.toml").read_text())
    _write(target, "AGENTS.md", "Use example-v1.")
    _write(target, "project/CLAUDE.md", "x" * 61)
    _write(tmp_path, "CLAUDE.md", "Use example-v1.")
    result = instruction_staleness.scan(nested)
    assert {(row["path"].split("/", 1)[1], row["kind"]) for row in result["findings"]} == {
        ("AGENTS.md", "retired-model"),
        ("project/CLAUDE.md", "over-budget"),
    }


def test_public_instruction_discovery_and_retired_names_reuse_scanner_contract(tmp_path, monkeypatch):
    target, home = _seed(tmp_path, monkeypatch)
    (target / ".git").mkdir()
    nested = target / "project" / "nested"
    nested.mkdir(parents=True)
    root_instruction = _write(target, "AGENTS.md", "root")
    override = _write(target, "project/AGENTS.override.md", "override")

    files, roots = instruction_staleness.instruction_files((nested,), home)
    models, tools, source = instruction_staleness.retired_names(target)

    assert {root_instruction, override} <= files
    assert roots == (target,)
    assert models == {"example-v1"}
    assert tools == set(
        json.loads((instruction_staleness.template_root() / "memory-care/retired-tools.json").read_bytes())
    )
    assert source == "file"


def test_card_roots_inherit_memory_care_and_support_scan_override(tmp_path, monkeypatch):
    target, _home = _seed(tmp_path, monkeypatch)
    config = target / ".brigade/memory-care.toml"
    config.write_text('card_roots = ["care-cards"]\n' + config.read_text(), encoding="utf-8")
    _write(target, "memory/cards/default.md", "Use example-v1.")
    _write(target, "care-cards/care.md", "Use example-v1.")
    _write(target, "scan-cards/scan.md", "Use example-v1.")
    assert [row["path"] for row in instruction_staleness.scan(target)["findings"]] == ["care-cards/care.md"]
    with config.open("a", encoding="utf-8") as stream:
        stream.write('card_roots = ["scan-cards"]\n')
    assert [row["path"] for row in instruction_staleness.scan(target)["findings"]] == ["scan-cards/scan.md"]
