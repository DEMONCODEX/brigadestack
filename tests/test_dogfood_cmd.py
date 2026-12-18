import json

import pytest

from brigade import dogfood_cmd


@pytest.mark.parametrize(
    "text",
    [
        "target = 'C:\\agent\\build\\task'\n",
        'target = "C:\\\\agent\\\\build\\\\task"\n',
    ],
)
def test_dogfood_config_reads_windows_paths_without_python_escape_rules(tmp_path, text):
    path = tmp_path / "dogfood.toml"
    path.write_text(text)
    assert dogfood_cmd._read_toml_object(path)["target"] == r"C:\agent\build\task"


def test_dogfood_config_keeps_legacy_unquoted_values(tmp_path):
    path = tmp_path / "dogfood.toml"
    path.write_text("agent_cli = codex\nhandoff = false\ntimeout_seconds = 12\n")
    assert dogfood_cmd._read_toml_object(path) == {"agent_cli": "codex", "handoff": False, "timeout_seconds": 12}


def _write_json(path, payload):
    path.write_text(json.dumps(payload, indent=2) + "\n")


def test_dogfood_init_writes_local_config(tmp_path, capsys):
    assert (
        dogfood_cmd.init(
            target=tmp_path,
            artifacts_dir=tmp_path / "artifacts",
            handoff_inbox=tmp_path / "handoffs",
            handoff=False,
            inspect=False,
            timeout_seconds=12,
        )
        == 0
    )

    config = tmp_path / ".brigade" / "dogfood.toml"
    assert config.is_file()
    loaded = dogfood_cmd.load_config(tmp_path)
    assert loaded is not None
    assert loaded.target == tmp_path.resolve()
    assert loaded.artifacts_dir == tmp_path / "artifacts"
    assert loaded.agent_cli == "codex"
    assert loaded.handoff is False
    assert loaded.handoff_inbox == tmp_path / "handoffs"
    assert loaded.inspect is False
    assert loaded.timeout_seconds == 12
    assert f"wrote {config}" in capsys.readouterr().out


def test_dogfood_init_defaults_handoff_inbox_to_codex_writer(tmp_path):
    assert dogfood_cmd.init(target=tmp_path) == 0

    loaded = dogfood_cmd.load_config(tmp_path)
    assert loaded is not None
    assert loaded.handoff_inbox == tmp_path / ".codex" / "memory-handoffs"


def test_dogfood_init_defaults_handoff_inbox_to_selected_writer(tmp_path):
    assert dogfood_cmd.init(target=tmp_path, agent_cli="antigravity") == 0

    loaded = dogfood_cmd.load_config(tmp_path)
    assert loaded is not None
    assert loaded.agent_cli == "antigravity"
    assert loaded.handoff_inbox == tmp_path / ".antigravity" / "memory-handoffs"


def test_dogfood_init_defaults_handoff_inbox_to_pi_writer(tmp_path):
    assert dogfood_cmd.init(target=tmp_path, agent_cli="pi") == 0

    loaded = dogfood_cmd.load_config(tmp_path)
    assert loaded is not None
    assert loaded.agent_cli == "pi"
    assert loaded.handoff_inbox == tmp_path / ".pi" / "memory-handoffs"


def test_dogfood_init_defaults_handoff_inbox_to_cursor_writer(tmp_path):
    assert dogfood_cmd.init(target=tmp_path, agent_cli="cursor") == 0

    loaded = dogfood_cmd.load_config(tmp_path)
    assert loaded is not None
    assert loaded.agent_cli == "cursor"
    assert loaded.handoff_inbox == tmp_path / ".cursor" / "memory-handoffs"


def test_dogfood_init_refuses_existing_without_force(tmp_path, capsys):
    assert dogfood_cmd.init(target=tmp_path) == 0
    assert dogfood_cmd.init(target=tmp_path) == 2
    assert "already exists" in capsys.readouterr().err


def test_dogfood_extracts_next_from_markdown_heading(tmp_path):
    run_dir = tmp_path / ".brigade" / "runs" / "latest"
    run_dir.mkdir(parents=True)
    (run_dir / "final.txt").write_text("Result.\n\n## Next\n\n- Build the brief.\n- Run it.\n\n## Notes\n")

    next_step, source = dogfood_cmd.extract_next_step_from_run(run_dir)

    assert source == "final"
    assert next_step == "- Build the brief.\n- Run it."


def test_dogfood_extracts_next_from_summary_when_final_has_no_label(tmp_path):
    run_dir = tmp_path / ".brigade" / "runs" / "latest"
    run_dir.mkdir(parents=True)
    (run_dir / "final.txt").write_text("No recommendation here.\n")
    (run_dir / "summary.md").write_text("# Summary\n\n## Next\n\nBuild the morning brief.\n\n## Final\n")

    next_step, source = dogfood_cmd.extract_next_step_from_run(run_dir)

    assert source == "summary"
    assert next_step == "Build the morning brief."


def test_dogfood_config_reads_written_windows_paths_verbatim():
    windows_path = "D:\\a\\_temp\\brigade-temp\\target"
    written = dogfood_cmd.toml_format.format_toml_value(windows_path)
    assert dogfood_cmd._parse_toml_value(written) == windows_path
    assert dogfood_cmd._parse_toml_value('"D:\\\\a"') == "D:\\a"
