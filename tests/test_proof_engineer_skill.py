"""Contract tests for the bundled proof-engineer skill (P2.1 skill slice).

Ships as a bundled registry skill at
``src/brigade/templates/skills/proof-engineer/`` (SKILL.md + skill.json +
CHANGELOG.md), installed via ``brigade skills install proof-engineer
--target all``. These
tests pin the metadata schema, the declared obligations, strict lint
validity, and the hard behavioural rules from the Kani-first epic: never
edit locked spec/build-config/policy files, never add Kani shortcuts or
permissive flags, respect policy budgets, challenge a locked spec with a
witness, and hand off stalls with structured proof state.
"""

from __future__ import annotations

import json
from pathlib import Path

from brigade import agent_skill_format, skill_obligations, skills_cmd
from brigade.templates import template_root

PROOF_ENGINEER = "proof-engineer"

EXPECTED_OBLIGATIONS = {
    "proof-check-through-brigade": "check",
    "proof-stall-or-challenge-handoff": "handoff",
}

HANDOFF_FIELDS = (
    "target_id",
    "repro_cmd",
    "failed_checks_or_goals",
    "observed_bounds_and_assumptions",
    "tried_fixes_and_failures",
    "next_hypothesis",
)

# Locked files, editable surface, forbidden shortcuts/flags, and budgets the
# skill must name verbatim so an agent cannot "miss" the rule.
HARD_RULE_TOKENS = (
    "spec_globs",
    "build_config_globs",
    ".brigade/proof-policy.json",
    "impl_globs",
    "#[cfg(kani)]",
    "kani::assume",
    "#[kani::stub]",
    "#[kani::unwind]",
    "unwind",
    "--no-unwinding-checks",
    "--no-default-checks",
    "--no-assertion-reach-checks",
    "--no-overflow-checks",
    "--no-memory-safety-checks",
    "--no-undefined-function-checks",
    "--cbmc-args",
    "budgets.max_agent_attempts",
    "budgets.max_agent_steps",
    "budgets.max_wall_clock_seconds",
    "brigade proof check",
    "brigade proof gate",
    "producer_run_id",
    "bounded_code",
)


def _bundled_skill_dir(skill_id: str = PROOF_ENGINEER) -> Path:
    return template_root() / "skills" / skill_id


def _skill_text() -> str:
    path = _bundled_skill_dir() / "SKILL.md"
    assert path.is_file(), "missing bundled SKILL.md for proof-engineer"
    return path.read_text(encoding="utf-8")


def _skill_metadata() -> dict:
    path = _bundled_skill_dir() / "skill.json"
    assert path.is_file(), "missing bundled skill.json for proof-engineer"
    return json.loads(path.read_text(encoding="utf-8"))


def test_proof_engineer_is_present_with_brigade_work_style_metadata():
    source = _bundled_skill_dir()
    assert (source / "SKILL.md").is_file()
    assert (source / "skill.json").is_file()
    # CHANGELOG.md must live inside the skill dir so it travels with the
    # copytree registry import/install, like the other bundled skills.
    changelog = source / "CHANGELOG.md"
    assert changelog.is_file()
    changelog_text = changelog.read_text(encoding="utf-8")
    assert "## 0.1.0" in changelog_text

    metadata = _skill_metadata()
    # Same schema shape as templates/skills/brigade-work/skill.json.
    assert metadata.get("id") == PROOF_ENGINEER
    assert metadata.get("title") == PROOF_ENGINEER
    assert metadata.get("version") == "0.1.0"
    assert isinstance(metadata.get("description"), str) and metadata["description"]
    assert "Kani" in metadata["description"]
    # The CLI lint defaults to strict mode; declare the canonical invocation
    # (as in the other bundled skills) plus the explicit strict form.
    assert metadata.get("tests") == [
        f"brigade skills lint {PROOF_ENGINEER}",
        f"brigade skills lint {PROOF_ENGINEER} --mode strict",
    ]
    # Templates must not pre-approve their own trust (per-workspace review).
    assert "trust_level" not in metadata


def test_proof_engineer_obligations_are_check_and_handoff_required():
    metadata = _skill_metadata()

    obligations, errors = skill_obligations.parse_obligations(metadata)
    assert errors == []
    by_id = {obligation.id: obligation for obligation in obligations}
    assert set(by_id) == set(EXPECTED_OBLIGATIONS)
    for obligation_id, expected_kind in EXPECTED_OBLIGATIONS.items():
        obligation = by_id[obligation_id]
        assert obligation.kind == expected_kind
        assert obligation.kind in skill_obligations.OBLIGATION_KINDS
        assert obligation.required is True
        assert obligation.description

    # Raw JSON must carry the same contract (kind + required:true per entry).
    raw = {entry["id"]: entry for entry in metadata["obligations"]}
    assert set(raw) == set(EXPECTED_OBLIGATIONS)
    for obligation_id, expected_kind in EXPECTED_OBLIGATIONS.items():
        entry = raw[obligation_id]
        assert entry["kind"] == expected_kind
        assert entry["required"] is True
        assert isinstance(entry["description"], str) and entry["description"]


def test_proof_engineer_lint_strict_passes_via_skills_cmd(tmp_path, capsys):
    source = _bundled_skill_dir()

    format_result = agent_skill_format.validate(source, mode="strict")
    assert format_result.errors == ()
    assert format_result.fields["name"] == PROOF_ENGINEER
    description = format_result.fields["description"]
    assert isinstance(description, str) and "Kani" in description
    assert "brigade proof check" in description

    # Canonical bundled source, as in test_skill_templates_metadata.
    assert skills_cmd.lint(target=tmp_path, skill=PROOF_ENGINEER, mode="strict", json_output=True) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["valid"] is True
    assert payload["errors"] == []
    assert payload["skill_id"] == PROOF_ENGINEER
    assert payload["source"]["kind"] == "brigade-bundle"
    assert payload["source"]["identity"] == f"brigade://bundled-skills/{PROOF_ENGINEER}"
    assert payload["agent_skills"]["mode"] == "strict"

    # Lint by path (the CLI form in the P2.1 acceptance criteria) also passes.
    assert skills_cmd.lint(target=tmp_path, skill=str(source), mode="strict", json_output=True) == 0
    path_payload = json.loads(capsys.readouterr().out)
    assert path_payload["valid"] is True
    assert path_payload["errors"] == []
    assert path_payload["skill_id"] == PROOF_ENGINEER


def test_proof_engineer_compatibility_reports_bundled_skill(tmp_path, capsys):
    assert skills_cmd.compatibility(target=tmp_path, skill=PROOF_ENGINEER, json_output=True) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["valid"] is True
    assert payload["skill_id"] == PROOF_ENGINEER
    assert payload["version"] == "0.1.0"
    assert payload["source"]["kind"] == "brigade-bundle"
    assert payload["source"]["identity"] == f"brigade://bundled-skills/{PROOF_ENGINEER}"
    assert payload["source"]["reviewed"] is True
    assert payload["changelog"]["present"] is True
    assert "0.1.0" in payload["changelog"]["headings"]

    by_id = {row["id"]: row for row in payload["adapters"]}
    assert by_id
    for harness in ("codex", "claude"):
        adapter = by_id[harness]
        assert adapter["supported"] is True
        assert adapter["installed"] is False
        assert adapter["render_valid"] is True
        assert adapter["render_errors"] == []


def test_proof_engineer_install_all_into_temp_workspace(tmp_path, capsys):
    assert skills_cmd.install(workspace=tmp_path, skill=PROOF_ENGINEER, harness="all", json_output=True) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["installed"] is True
    receipt = payload["receipt"]
    assert receipt["skill_id"] == PROOF_ENGINEER
    assert receipt["target"] == "all"
    assert "codex" in receipt["targets"]
    assert "claude" in receipt["targets"]
    assert receipt["receipts"]
    by_target = {row["target"]: row for row in receipt["receipts"]}
    assert "codex" in by_target
    for row in receipt["receipts"]:
        installed_dir = Path(row["installed_dir"])
        assert (installed_dir / "SKILL.md").is_file()
        assert (installed_dir / "CHANGELOG.md").is_file()
    assert (tmp_path / ".codex" / "skills" / PROOF_ENGINEER / "SKILL.md").is_file()
    assert (tmp_path / ".codex" / "skills" / PROOF_ENGINEER / "CHANGELOG.md").is_file()
    assert (tmp_path / ".claude" / "skills" / PROOF_ENGINEER / "SKILL.md").is_file()

    # Compatibility now reports the fresh install instead of a missing one.
    assert skills_cmd.compatibility(target=tmp_path, skill=PROOF_ENGINEER, json_output=True) == 0
    compatibility = json.loads(capsys.readouterr().out)
    codex = next(row for row in compatibility["adapters"] if row["id"] == "codex")
    assert codex["installed"] is True
    assert codex["installed_version"] == "0.1.0"
    assert codex["render_valid"] is True


def test_proof_engineer_skill_states_hard_rules():
    text = _skill_text()
    for token in HARD_RULE_TOKENS:
        assert token in text, f"SKILL.md must name hard-rule token {token!r}"
    # Never-edit / never-add phrasing, not merely a passing mention.
    lowered = text.casefold()
    assert "never edit" in lowered
    assert "never add" in lowered
    assert "implement" in lowered


def test_proof_engineer_spec_challenge_flow_uses_witness():
    text = _skill_text()
    assert "SPEC_CHALLENGE" in text
    assert "brigade proof challenge" in text
    assert "--witness-cmd" in text
    assert "--summary" in text
    assert "witness" in text.casefold()
    # Challenge instead of editing the locked harness / adding assumes.
    assert "stop editing implementation" in text.casefold()


def test_proof_engineer_stall_handoff_fields_are_mandatory():
    text = _skill_text()
    assert "UNPROVED" in text
    assert "TIMEOUT" in text
    assert "brigade handoff draft" in text
    for field in HANDOFF_FIELDS:
        assert field in text, f"stall handoff must require field {field!r}"
    # The handoff obligation description repeats the same field contract.
    metadata = _skill_metadata()
    handoff = next(o for o in metadata["obligations"] if o["id"] == "proof-stall-or-challenge-handoff")
    for field in HANDOFF_FIELDS:
        assert field in handoff["description"]
