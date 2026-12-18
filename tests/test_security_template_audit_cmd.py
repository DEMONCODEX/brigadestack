import json
from pathlib import Path

from brigade import cli


def test_security_template_audit_covers_templates_docs_and_allowlisted_examples(tmp_path, capsys):
    workspace = tmp_path / "src" / "brigade" / "templates" / "workspace"
    harness = tmp_path / "src" / "brigade" / "templates" / "codex" / "skills" / "demo"
    docs = tmp_path / "docs"
    workspace.mkdir(parents=True)
    harness.mkdir(parents=True)
    docs.mkdir()
    (workspace / "AGENTS.md").write_text("Use <repo-path> and https://example.com/callback.\n")
    (harness / "SKILL.md").write_text("Set TOKEN=<token> and endpoint http://local" + "host:11434.\n")
    (docs / "template.md").write_text("Reference {{PROJECT_NAME}} and $SAFE_ENV_LABEL only.\n")

    assert cli.main(["security", "template-audit", "--target", str(tmp_path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["finding_count"] == 0
    assert {
        Path("src/brigade/templates/workspace/AGENTS.md"),
        Path("src/brigade/templates/codex/skills/demo/SKILL.md"),
        Path("docs/template.md"),
    } <= {Path(name) for name in payload["scanned_files"]}
