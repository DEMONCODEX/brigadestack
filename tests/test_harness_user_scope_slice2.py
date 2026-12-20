"""Issue #438 slice 2: OpenClaw/Kimi/Grok/Cursor/OpenCode user-scope harness profiles."""

from __future__ import annotations

import json
from pathlib import Path


from brigade import harness_profiles, mcp_cmd, skills_cmd
from tests._home import set_home

# Per-harness native user surfaces (relative to the temporary home).
SURFACES = {
    "openclaw": {
        "instruction": ".openclaw/workspace/AGENTS.md",
        "skills": ".openclaw/skills",
        "state": ".openclaw/brigade/install-state.json",
        "receipt": ".openclaw/brigade/profile-receipt.json",
        "mcp_config": ".openclaw/openclaw.json",
        "mcp_target": "openclaw",
    },
    "kimi": {
        "instruction": ".kimi-code/AGENTS.md",
        "skills": ".kimi-code/skills",
        "state": ".kimi-code/brigade/install-state.json",
        "receipt": ".kimi-code/brigade/profile-receipt.json",
        "mcp_config": ".kimi-code/mcp.json",
        "mcp_target": "kimi",
    },
    "grok": {
        "instruction": ".grok/AGENTS.md",
        "skills": ".grok/skills",
        "state": ".grok/brigade/install-state.json",
        "receipt": ".grok/brigade/profile-receipt.json",
        "mcp_config": ".grok/config.toml",
        "mcp_target": "grok",
    },
    "cursor": {
        "instruction": ".cursor/plugins/local/brigade-loop/rules/brigade-loop.mdc",
        "skills": ".cursor/skills",
        "state": ".cursor/brigade/install-state.json",
        "receipt": ".cursor/brigade/profile-receipt.json",
        "mcp_config": ".cursor/mcp.json",
        "mcp_target": "cursor",
    },
    "opencode": {
        "instruction": ".config/opencode/AGENTS.md",
        "skills": ".config/opencode/skills",
        "state": ".config/opencode/brigade/install-state.json",
        "receipt": ".config/opencode/brigade/profile-receipt.json",
        "mcp_config": ".config/opencode/opencode.json",
        "mcp_target": "opencode",
    },
    "devin": {
        "instruction": ".config/devin/AGENTS.md",
        "skills": ".config/devin/skills",
        "state": ".config/devin/brigade/install-state.json",
        "receipt": ".config/devin/brigade/profile-receipt.json",
        "mcp_config": ".config/devin/mcp_config.json",
        "mcp_target": "devin",
    },
}

SLICE2_HARNESSES = tuple(SURFACES)
# Harnesses whose instruction surface is a marked block inside a user-owned AGENTS.md.
MARKED_BLOCK_HARNESSES = ("openclaw", "kimi", "grok", "opencode", "devin")


def _use_home(monkeypatch, tmp_path: Path) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    set_home(monkeypatch, str(home))
    # Keep Devin's Windows %APPDATA%/devin surface under the temporary home and aligned
    # with the .config-based fixture paths used across platforms.
    monkeypatch.setenv("APPDATA", str(home / ".config"))
    # Harness CLI calls must not spawn the detached update-notify cache writer.
    monkeypatch.setenv("BRIGADE_NO_UPDATE_CHECK", "1")
    return home


def _workspace(tmp_path: Path) -> Path:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    return workspace


def _sync_base(workspace: Path, target: str) -> list[str]:
    return ["harness", "sync", "--target", target, "--scope", "user", "--workspace", str(workspace)]


def _uninstall_base(workspace: Path, target: str) -> list[str]:
    return ["harness", "uninstall", "--target", target, "--scope", "user", "--workspace", str(workspace)]


def _doctor_base(workspace: Path, target: str) -> list[str]:
    return ["harness", "doctor", "--target", target, "--scope", "user", "--workspace", str(workspace)]


def _file_snapshot(root: Path) -> dict[Path, bytes]:
    return {path.relative_to(root): path.read_bytes() for path in root.rglob("*") if path.is_file()}


def _add_reviewed_skill(workspace: Path, name: str = "reviewed") -> None:
    source = workspace / "sources" / name
    source.mkdir(parents=True)
    (source / "SKILL.md").write_text(f"# {name.title()}\n\nUse this skill.\n")
    (source / "skill.json").write_text(
        json.dumps(
            {
                "id": name,
                "title": name.title(),
                "version": "1.0.0",
                "required_tools": [],
                "required_mcp_servers": [],
                "supported_harnesses": list(harness_profiles.USER_SCOPE_HARNESS_IDS),
                "trust_level": "workspace",
                "tests": [],
            }
        )
    )
    assert skills_cmd.import_skill(target=workspace, source=source, json_output=True) == 0


def _workspace_with_stdio_server(tmp_path: Path, capsys, targets: list[str]) -> Path:
    workspace = _workspace(tmp_path)
    mcp_cmd.init(target=workspace, json_output=True)
    capsys.readouterr()
    mcp_cmd.add(
        target=workspace,
        name="brigade",
        command="brigade",
        args=["memory", "serve-mcp", "--stdio", "--target", "."],
        timeout=60,
        targets=targets,
        json_output=True,
    )
    capsys.readouterr()
    return workspace


def test_target_all_resolves_all_eight_user_scope_harnesses(tmp_path):
    home, workspace = tmp_path / "home", tmp_path / "workspace"
    workspace.mkdir()
    profiles = harness_profiles.resolve_user_profiles(harness="all", home=home, workspace=workspace)
    assert tuple(profile.harness for profile in profiles) == (
        "claude",
        "codex",
        "openclaw",
        "kimi",
        "grok",
        "cursor",
        "opencode",
        "devin",
    )


def test_kimi_capability_probe_selects_surface_by_install(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    legacy_home = tmp_path / "legacy"
    profile = harness_profiles.resolve_user_profiles(harness="kimi", home=legacy_home, workspace=workspace)[0]
    assert profile.user_root == legacy_home / ".kimi-code"
    assert profile.mcp_path == legacy_home / ".kimi-code" / "mcp.json"

    newer_home = tmp_path / "newer"
    (newer_home / ".kimi").mkdir(parents=True)
    profile = harness_profiles.resolve_user_profiles(harness="kimi", home=newer_home, workspace=workspace)[0]
    assert profile.user_root == newer_home / ".kimi"
    assert profile.instruction_path == newer_home / ".kimi" / "AGENTS.md"
    assert profile.mcp_path == newer_home / ".kimi" / "mcp.json"

    both_home = tmp_path / "both"
    (both_home / ".kimi").mkdir(parents=True)
    (both_home / ".kimi-code").mkdir()
    profile = harness_profiles.resolve_user_profiles(harness="kimi", home=both_home, workspace=workspace)[0]
    assert profile.user_root == both_home / ".kimi"
