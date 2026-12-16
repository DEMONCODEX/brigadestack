"""Executable checks for repository policy rules that agent instructions no longer restate.

Each test enforces a repository invariant mechanically in CI and focused runs so
agent-facing instructions only have to carry irreducible judgment calls.
"""

from __future__ import annotations

import ast
import collections
import json
import re
import tomllib
from pathlib import Path

from brigade import cli, doctor
from brigade.selection import KNOWN_DEPTHS, KNOWN_HARNESSES, KNOWN_INCLUDES, WRITER_INBOXES

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "brigade"
TEMPLATES_ROOT = SRC_ROOT / "templates"

# Optional subpackages permitted to import non-stdlib extras (connector / research / evals).

# Pre-existing non-refusal occurrences of chmod +x / --no-verify (platform-gated example, docstring, git invocation).
_ALLOWED_BYPASS_LITERAL_SITES = frozenset(
    {
        ("src/brigade/work_cmd/verification.py", "chmod +x"),
        ("src/brigade/memory_doctor/git.py", "--no-verify"),
        ("src/brigade/run_batch_artifacts.py", "--no-verify"),
    }
)

# Monotonically decreasing ratchet for pre-existing refusal copy naming --force (found during ablation audit).
# New refusal/error copy must never recommend destructive or gate-bypassing flags.
_BYPASS_REMEDIATION_PATTERN = re.compile(
    r"(?:rerun|retry|re-run|pass|use|add)\b[^\n]{0,35}"
    r"(?:--force|--allow-[a-z-]+|--operator-confirm|--approved|--no-verify|chmod\s+\+x)",
    re.IGNORECASE,
)
_LEGACY_BYPASS_REMEDIATION_BASELINE: dict[str, int] = {
    "src/brigade/agent_change.py": 2,
    "src/brigade/attestation_cmd.py": 2,
    "src/brigade/cli/fleet_projects.py": 1,
    "src/brigade/cli/receipts.py": 1,
    "src/brigade/commit_linkage.py": 2,
    "src/brigade/evidence_package.py": 1,
    "src/brigade/fleet_claim_release.py": 8,
    "src/brigade/projection/kernel.py": 1,
}

# Monotonically decreasing ratchet for pre-existing json.loads(read_text()) handlers omitting UnicodeDecodeError.
# New JSON file readers must catch UnicodeError/UnicodeDecodeError alongside json.JSONDecodeError.
_LEGACY_JSON_UNICODE_BASELINE: dict[str, int] = {
    "src/brigade/aboyeur/artifacts.py": 9,
    "src/brigade/aboyeur/briefs.py": 1,
    "src/brigade/aboyeur/orchestrator.py": 4,
    "src/brigade/aboyeur/prompts.py": 1,
    "src/brigade/aboyeur/run_io.py": 1,
    "src/brigade/causal_receipt.py": 1,
    "src/brigade/center_cmd/agent_activity.py": 1,
    "src/brigade/chat_cmd.py": 2,
    "src/brigade/claude_hooks/install_cmd.py": 1,
    "src/brigade/cli/run.py": 1,
    "src/brigade/component_manifest.py": 1,
    "src/brigade/doctor.py": 5,
    "src/brigade/dogfood_cmd.py": 2,
    "src/brigade/fleet_command_deck.py": 1,
    "src/brigade/fleet_project_board_collect.py": 2,
    "src/brigade/friction_cmd.py": 2,
    "src/brigade/handoff_cmd/issue_ops.py": 1,
    "src/brigade/handoff_cmd/sources.py": 1,
    "src/brigade/hermes_adapter.py": 1,
    "src/brigade/managed_snapshot.py": 2,
    "src/brigade/memory_cmd.py": 1,
    "src/brigade/memory_operations.py": 2,
    "src/brigade/model_trials.py": 3,
    "src/brigade/notifications_cmd.py": 1,
    "src/brigade/operator_cmd/adoption.py": 1,
    "src/brigade/operator_cmd/surfaces.py": 2,
    "src/brigade/outcome_cmd.py": 2,
    "src/brigade/receipts_cmd.py": 1,
    "src/brigade/research_cmd.py": 8,
    "src/brigade/route_policy.py": 3,
    "src/brigade/run_budget.py": 1,
    "src/brigade/run_control.py": 2,
    "src/brigade/run_resume.py": 1,
    "src/brigade/runbook_cmd.py": 2,
    "src/brigade/runguard.py": 1,
    "src/brigade/runs_cmd.py": 1,
    "src/brigade/scorecard.py": 1,
    "src/brigade/scrub.py": 1,
    "src/brigade/security_cmd/enrichment.py": 2,
    "src/brigade/skills_cmd/registry.py": 1,
    "src/brigade/telemetry_export.py": 1,
    "src/brigade/template_profiles.py": 2,
    "src/brigade/tools_cmd/calls.py": 1,
    "src/brigade/tools_cmd/checkpoint_store.py": 1,
    "src/brigade/tools_cmd/helpers.py": 1,
    "src/brigade/tools_cmd/runs.py": 1,
    "src/brigade/verify_trial.py": 1,
    "src/brigade/work_cmd/campaign.py": 2,
    "src/brigade/work_cmd/config.py": 2,
    "src/brigade/work_cmd/footprint.py": 1,
    "src/brigade/work_cmd/helpers.py": 1,
    "src/brigade/work_cmd/imports.py": 2,
    "src/brigade/work_cmd/ledger/tasks_plans.py": 2,
    "src/brigade/work_cmd/reviews.py": 2,
    "src/brigade/work_cmd/scanner_health.py": 1,
    "src/brigade/work_cmd/services.py": 1,
    "src/brigade/work_cmd/session/lifecycle.py": 2,
    "src/brigade/work_cmd/session/task_ops.py": 1,
    "src/brigade/work_cmd/sweeps.py": 1,
    "src/brigade/work_cmd/verification.py": 1,
    "src/brigade/workflow_cmd.py": 1,
}


def test_cli_entrypoint_and_library_api_contract() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    scripts = pyproject["project"]["scripts"]
    assert scripts["brigade"] == "brigade.cli:process_main"
    assert scripts["brigadestack"] == "brigade.cli:process_main"
    assert callable(cli.process_main)
    assert callable(cli.main)
    assert cli.process_main is not cli.main


def test_harness_depth_include_manifest_and_docs_parity() -> None:
    harness_manifests = sorted((TEMPLATES_ROOT / "harnesses").glob("*.json"))
    manifest_harnesses = [p.stem for p in harness_manifests]
    assert sorted(KNOWN_HARNESSES) == manifest_harnesses

    writers_from_manifests: list[str] = []
    for manifest_path in harness_manifests:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        role = data.get("role")
        assert role in {"writer", "reader"}, f"{manifest_path.name}: unexpected role {role!r}"
        if role == "writer":
            writers_from_manifests.append(manifest_path.stem)
        for entry in data.get("files", ()):
            src_rel = entry.get("src") if isinstance(entry, dict) else None
            if src_rel:
                assert (TEMPLATES_ROOT / src_rel).is_file(), f"{manifest_path.name}: missing template {src_rel}"
    assert sorted(WRITER_INBOXES) == sorted(writers_from_manifests)

    manifest_depths = sorted(p.stem for p in (TEMPLATES_ROOT / "depth").glob("*.json"))
    assert sorted(KNOWN_DEPTHS) == manifest_depths
    parser = cli._build_parser()
    init_choices: list[str] = []
    for action in parser._actions:
        if getattr(action, "choices", None) and isinstance(action.choices, dict) and "init" in action.choices:
            init_parser = action.choices["init"]
            for sub_action in init_parser._actions:
                if "--depth" in getattr(sub_action, "option_strings", ()):
                    init_choices = list(sub_action.choices or ())
    assert sorted(init_choices) == manifest_depths

    manifest_includes = sorted(p.stem for p in (TEMPLATES_ROOT / "includes").glob("*.json"))
    assert sorted(KNOWN_INCLUDES) == manifest_includes

    overview = (REPO_ROOT / "docs" / "overview.md").read_text(encoding="utf-8").lower()
    tech_guide = (REPO_ROOT / "docs" / "technical-guide.md").read_text(encoding="utf-8").lower()
    for harness in KNOWN_HARNESSES:
        assert harness in overview, f"harness {harness!r} missing from docs/overview.md"
        assert harness in tech_guide, f"harness {harness!r} missing from docs/technical-guide.md"


def test_refusal_copy_forbids_bypass_and_host_specific_tokens() -> None:
    forbidden = ("chmod +x", "--no-verify", "--operator-confirm")
    violations: list[str] = []
    for path in sorted(SRC_ROOT.rglob("*.py")):
        rel = path.relative_to(REPO_ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
                continue
            for token in forbidden:
                if token in node.value and (rel, token) not in _ALLOWED_BYPASS_LITERAL_SITES:
                    if node.value.strip() == token or node.value.lstrip().startswith(f"{token} "):
                        continue
                    violations.append(f"{rel}:{node.lineno} contains {token!r}: {node.value[:80]!r}")
    assert not violations, "Disallowed refusal/host-specific tokens in src/brigade:\n" + "\n".join(violations)


def test_refusal_remediation_bypass_ratchet() -> None:
    """Zero new CLI refusal strings may recommend --force or other bypass flags."""
    counts: collections.Counter[str] = collections.Counter()
    samples: dict[str, list[str]] = collections.defaultdict(list)
    for path in sorted(SRC_ROOT.rglob("*.py")):
        rel = path.relative_to(REPO_ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and "\n" not in node.value:
                if _BYPASS_REMEDIATION_PATTERN.search(node.value):
                    counts[rel] += 1
                    samples[rel].append(f"L{node.lineno}: {node.value[:90]!r}")

    regressions = [
        f"{rel}: {count} > baseline {_LEGACY_BYPASS_REMEDIATION_BASELINE.get(rel, 0)} ({'; '.join(samples[rel])})"
        for rel, count in sorted(counts.items())
        if count > _LEGACY_BYPASS_REMEDIATION_BASELINE.get(rel, 0)
    ]
    assert not regressions, "New bypass-flag remediation copy introduced:\n" + "\n".join(regressions)


def test_json_read_text_unicode_error_ratchet() -> None:
    """New json.loads(path.read_text()) handlers must also catch UnicodeDecodeError / UnicodeError."""
    counts: collections.Counter[str] = collections.Counter()
    for path in sorted(SRC_ROOT.rglob("*.py")):
        rel = path.relative_to(REPO_ROOT).as_posix()
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=rel)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Try):
                continue
            segment = ast.get_source_segment(source, node) or ""
            if "read_text(" not in segment or "json.loads(" not in segment:
                continue
            caught: set[str] = set()
            for handler in node.handlers:
                if handler.type is None:
                    caught.add("BaseException")
                elif isinstance(handler.type, ast.Tuple):
                    for elt in handler.type.elts:
                        caught.add(ast.unparse(elt))
                else:
                    caught.add(ast.unparse(handler.type))
            if any("JSONDecodeError" in item for item in caught) and not any(
                token in item
                for item in caught
                for token in ("UnicodeDecodeError", "UnicodeError", "ValueError", "Exception", "BaseException")
            ):
                counts[rel] += 1

    regressions = [
        f"{rel}: {count} > baseline {_LEGACY_JSON_UNICODE_BASELINE.get(rel, 0)}"
        for rel, count in sorted(counts.items())
        if count > _LEGACY_JSON_UNICODE_BASELINE.get(rel, 0)
    ]
    assert not regressions, "New json.loads(read_text()) try/except omits UnicodeDecodeError:\n" + "\n".join(
        regressions
    )


def test_gitignore_protects_scratch_and_local_state() -> None:
    root_ignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
    for pattern in ("/docs/plans/", "/docs/specs/", ".brigade/"):
        assert pattern in root_ignore, f"root .gitignore missing {pattern!r}"

    el_ignore = (REPO_ROOT / "engines" / "evidence-ledger" / ".gitignore").read_text(encoding="utf-8")
    for pattern in ("*.db", "exports/", "/memory/", ".brigade/"):
        assert pattern in el_ignore, f"engines/evidence-ledger/.gitignore missing {pattern!r}"


def test_agents_md_passes_doctor_quality_check() -> None:
    """The trimmed root AGENTS.md must still satisfy `brigade doctor`'s agents-quality check."""
    checks = doctor._check_agents_quality(REPO_ROOT)
    assert checks and checks[0][0] == doctor.OK, f"AGENTS.md failed doctor quality check: {checks}"
