"""Devin CLI local harness integration: template, profile, MCP adapters, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from brigade import cli, harness_profiles, mcp_adapters as A, mcp_cmd, selection
from brigade.install import build_gitignore_block, install_selection, resolve_manifests
from brigade.mcp_adapters import CanonicalServer
from brigade.selection import Selection
from tests._home import set_home


def _use_home(monkeypatch, tmp_path: Path) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    set_home(monkeypatch, str(home))
    # Isolate %APPDATA% on Windows and keep the fixture's .config-based assertions
    # identical across platforms; explicit Windows-path tests cover %APPDATA%/devin.
    monkeypatch.setenv("APPDATA", str(home / ".config"))
    monkeypatch.setenv("BRIGADE_NO_UPDATE_CHECK", "1")
    return home


def _workspace(tmp_path: Path) -> Path:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    return workspace


def _stdio(name: str = "github") -> CanonicalServer:
    return CanonicalServer(
        name=name,
        transport="stdio",
        command="npx",
        args=("-y", "@mcp/server-github"),
        env={"GITHUB_TOKEN": {"ref": "GITHUB_TOKEN"}},
        timeout=60,
    )


def _remote(transport: str = "http") -> CanonicalServer:
    return CanonicalServer(
        name="docs",
        transport=transport,
        url="https://mcp.example.com/v1",
        headers={"Authorization": {"ref": "DOCS_TOKEN"}},
        timeout=30,
    )


def test_devin_template_manifest_and_install(tmp_path):
    sel = Selection(depth="repo", harnesses=["devin"], owner="devin", includes=[])
    files, dirs, _notes = resolve_manifests(sel)
    assert {"src": "devin/memory-handoffs/TEMPLATE.md", "dst": ".devin/memory-handoffs/TEMPLATE.md"} in files
    assert ".devin/memory-handoffs/processed" in dirs
    assert selection.KNOWN_HARNESSES[-1] == "devin"
    assert selection.WRITER_INBOXES["devin"] == ".devin/memory-handoffs"

    assert install_selection(tmp_path, sel) == 0
    template = tmp_path / ".devin" / "memory-handoffs" / "TEMPLATE.md"
    assert template.is_file()
    assert template.read_text(encoding="utf-8").startswith("# Memory Handoff")
    assert (tmp_path / ".devin" / "memory-handoffs" / "processed").is_dir()
    block = build_gitignore_block(sel)
    assert ".devin/memory-handoffs/*" in block
    assert "!.devin/memory-handoffs/TEMPLATE.md" in block


def test_handoff_draft_recognizes_devin_inbox_alias(tmp_path):
    rc = cli.main(
        [
            "handoff",
            "draft",
            "--target",
            str(tmp_path),
            "--inbox",
            "devin",
            "--title",
            "Devin handoff wiring",
            "--summary",
            "Devin CLI can write local Brigade handoff drafts.",
            "--content",
            "### Devin handoff wiring\n\nDevin uses the shared Memory Handoff format.",
            "--json",
        ]
    )
    assert rc == 0
    drafts = sorted((tmp_path / ".devin" / "memory-handoffs").glob("*.md"))
    assert len(drafts) == 1
    assert "Devin handoff wiring" in drafts[0].read_text(encoding="utf-8")


def test_devin_profile_paths_linux_and_windows(tmp_path, monkeypatch):
    home = tmp_path / "home"
    workspace = _workspace(tmp_path)
    monkeypatch.setenv("APPDATA", str(home / ".config"))

    assert harness_profiles.devin_config_root(home, os_name="posix", platform="linux") == home / ".config" / "devin"
    assert (
        harness_profiles.devin_config_root(home, os_name="posix", platform="win32", appdata=str(tmp_path / "Roaming"))
        == tmp_path / "Roaming" / "devin"
    )
    assert (
        harness_profiles.devin_config_root(home, os_name="nt", platform="linux", appdata="")
        == home / "AppData" / "Roaming" / "devin"
    )

    profiles = harness_profiles.resolve_user_profiles(harness="devin", home=home, workspace=workspace)
    assert len(profiles) == 1
    profile = profiles[0]
    assert profile.harness == "devin"
    assert profile.user_root == home / ".config" / "devin"
    assert profile.instruction_path == home / ".config" / "devin" / "AGENTS.md"
    assert profile.skills_root == home / ".config" / "devin" / "skills"
    assert profile.mcp_harness == "devin-user"
    assert profile.mcp_path == home / ".config" / "devin" / "mcp_config.json"
    assert profile.instruction_mode == "marked-block"
    assert "Devin" in profile.reload_hint
    assert "devin" in harness_profiles.USER_SCOPE_TARGETS
    assert "devin" in harness_profiles.USER_SCOPE_HARNESS_IDS


def test_devin_adapters_registered_with_expected_paths(tmp_path, monkeypatch):
    for name, path, user_scope in (
        ("devin", ".devin/mcp_config.json", False),
        ("devin-user", "~/.config/devin/mcp_config.json", True),
    ):
        adapter = A.ADAPTERS[name]
        assert adapter.path == path
        assert adapter.user_scope is user_scope
        assert adapter.fmt == "json"
        assert adapter.top_key == "mcpServers"
        assert adapter.supports_remote is True
        assert adapter.env_style == "expand-env"
        assert name in A.MCP_TARGETS
    assert A.resolve_path(A.ADAPTERS["devin"], tmp_path) == tmp_path / ".devin" / "mcp_config.json"

    root = tmp_path / "AppData" / "Roaming" / "devin"
    monkeypatch.setattr(harness_profiles, "devin_config_root", lambda _home: root)
    assert A.resolve_path(A.ADAPTERS["devin-user"], tmp_path) == root / "mcp_config.json"


def test_devin_user_path_uses_appdata_on_windows(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setattr(harness_profiles.sys, "platform", "win32")
    monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))
    assert A.resolve_path(A.ADAPTERS["devin-user"], tmp_path) == tmp_path / "Roaming" / "devin" / "mcp_config.json"


def test_devin_stdio_and_remote_projection_roundtrip():
    adapter = A.ADAPTERS["devin"]
    stdio = _stdio()
    projected = adapter.to_provider(stdio)
    assert projected == {
        "command": "npx",
        "args": ["-y", "@mcp/server-github"],
        "env": {"GITHUB_TOKEN": "${env:GITHUB_TOKEN}"},
    }
    assert "timeout" not in projected and "type" not in projected
    back, warnings = adapter.from_provider("github", projected)
    assert warnings == []
    assert back.command == "npx" and back.args == ("-y", "@mcp/server-github")
    assert back.env == stdio.env and back.timeout is None
    assert adapter.to_provider(back) == projected

    for transport in ("http", "sse"):
        remote = CanonicalServer(
            name="docs",
            transport=transport,
            url="https://mcp.example.com/v1",
            headers={"Authorization": {"ref": "TOKEN"}, "X-Plain": {"literal": "plain"}},
        )
        projected = adapter.to_provider(remote)
        assert projected == {
            "url": "https://mcp.example.com/v1",
            "transport": transport,
            "headers": {"Authorization": "${env:TOKEN}", "X-Plain": "plain"},
        }
        back, warnings = adapter.from_provider("docs", projected)
        assert warnings == []
        assert back.transport == transport and back.url == remote.url and back.headers == remote.headers
        assert adapter.to_provider(back) == projected

    back, _ = adapter.from_provider("x", {"url": "http://127.0.0.1:8000/mcp", "transport": "stdio"})
    assert back.transport == "http" and back.url == "http://127.0.0.1:8000/mcp"


def test_devin_import_recognizes_refs_and_demotes_literal_secrets():
    adapter = A.ADAPTERS["devin"]
    raw = {
        "command": "node",
        "env": {
            "API_KEY": "fake-secret-value",
            "LEGACY": "${LEGACY_TOKEN}",
            "MODERN": "${env:MODERN_TOKEN}",
        },
    }
    server, demoted = adapter.from_provider("x", raw)
    assert demoted == ["API_KEY"]
    assert server.env == {
        "API_KEY": {"ref": "API_KEY"},
        "LEGACY": {"ref": "LEGACY_TOKEN"},
        "MODERN": {"ref": "MODERN_TOKEN"},
    }
    assert "fake-secret-value" not in json.dumps(A.server_to_dict(server))

    kept, demoted = adapter.from_provider("x", raw, keep_secrets=True)
    assert demoted == []
    assert kept.env["API_KEY"] == {"literal": "fake-secret-value"}


def test_devin_write_merges_and_preserves_unrelated_keys():
    adapter = A.ADAPTERS["devin"]
    existing = {
        "theme": "dark",
        "extra": {"nested": [1, 2]},
        "mcpServers": {
            "foreign": {"command": "keep-me", "disabled": True, "disabledTools": ["foreign-tool"]},
            "github": {
                "command": "old-command",
                "args": ["old-arg"],
                "disabled": True,
                "disabledTools": ["noisy-tool"],
                "timeout": 99,
            },
        },
    }
    projected = {"github": adapter.to_provider(_stdio())}
    text = adapter.write_file(json.dumps(existing), projected, set())
    doc = json.loads(text)
    assert doc["theme"] == "dark"
    assert doc["extra"] == existing["extra"]
    assert doc["mcpServers"]["foreign"] == existing["mcpServers"]["foreign"]
    github = doc["mcpServers"]["github"]
    assert github["command"] == "npx"
    assert github["args"] == ["-y", "@mcp/server-github"]
    assert github["env"] == {"GITHUB_TOKEN": "${env:GITHUB_TOKEN}"}
    assert github["disabled"] is True
    assert github["disabledTools"] == ["noisy-tool"]
    assert github["timeout"] == 99
    live = adapter.read_file(text)["github"]
    assert {key: live[key] for key in projected["github"]} == projected["github"]
    assert live["disabled"] is True and live["disabledTools"] == ["noisy-tool"]
    assert "timeout" not in live

    assert adapter.write_file(text, projected, set()) == text
    pruned = json.loads(adapter.write_file(text, {}, {"github"}))
    assert "github" not in pruned["mcpServers"]
    assert pruned["mcpServers"]["foreign"] == existing["mcpServers"]["foreign"]
    assert pruned["theme"] == "dark" and pruned["extra"] == existing["extra"]


def test_devin_oauth_fields_are_origin_bound():
    from brigade import mcp_native_auth

    adapter = A.ADAPTERS["devin"]
    old = {
        "url": "https://mcp.example.com/v1",
        "transport": "http",
        "oauthClientId": "fake-client-id",
        "oauthClientSecret": "${env:OAUTH_SECRET}",
        "oauthResource": "https://mcp.example.com/resource",
        "oauthScopes": ["read"],
        "disabled": True,
        "disabledTools": ["noisy-tool"],
    }
    projected = {
        "docs": {
            "url": "https://mcp.example.com/v2",
            "transport": "sse",
        }
    }
    doc = json.loads(adapter.write_file(json.dumps({"mcpServers": {"docs": old}}), projected, set()))
    entry = doc["mcpServers"]["docs"]
    assert entry["url"] == "https://mcp.example.com/v2"
    assert entry["transport"] == "sse"
    assert entry["oauthClientId"] == old["oauthClientId"]
    assert entry["oauthClientSecret"] == old["oauthClientSecret"]
    assert entry["oauthResource"] == old["oauthResource"]
    assert entry["oauthScopes"] == old["oauthScopes"]
    assert entry["disabled"] is True
    assert entry["disabledTools"] == ["noisy-tool"]

    moved = {"docs": {"url": "https://other.example.com/v2", "transport": "http"}}
    with pytest.raises(mcp_native_auth.NativeAuthEndpointChanged) as info:
        adapter.write_file(json.dumps({"mcpServers": {"docs": old}}), moved, set())
    assert info.value.fields["reason"] == "native_auth_origin_changed"
    assert "OAUTH_SECRET" not in str(info.value)

    stdio = {"docs": adapter.to_provider(_stdio("docs"))}
    with pytest.raises(mcp_native_auth.NativeAuthEndpointChanged) as info:
        adapter.write_file(json.dumps({"mcpServers": {"docs": old}}), stdio, set())
    assert info.value.fields["reason"] == "native_auth_transport_changed"

    with_headers = {
        "docs": {
            "url": "https://mcp.example.com/v2",
            "transport": "http",
            "headers": {"Authorization": "${env:TOKEN}"},
        }
    }
    with pytest.raises(mcp_native_auth.NativeAuthSourceCollision):
        adapter.write_file(json.dumps({"mcpServers": {"docs": old}}), with_headers, set())


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   ",
        'not json {"token": "FAKE_SECRET"}',
        "[]",
        '{"mcpServers": []}',
        '{"mcpServers": {"broken": "FAKE_SECRET"}}',
    ],
)
def test_devin_write_refuses_invalid_shapes_without_leaking_input(text):
    with pytest.raises(ValueError) as info:
        A.ADAPTERS["devin"].write_file(text, {"docs": A.ADAPTERS["devin"].to_provider(_remote())}, set())
    message = str(info.value)
    assert "refusing to overwrite" in message
    assert "FAKE_SECRET" not in message
    assert "not json" not in message


def test_devin_user_target_alias():
    server = CanonicalServer(name="docs", transport="http", url="https://x.example/mcp", targets=("devin",))
    assert mcp_cmd._server_targets_harness(server, "devin-user")
    assert not mcp_cmd._server_targets_harness(server, "codex")


def test_mcp_plan_sync_and_doctor_devin_project(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(mcp_cmd, "_configured_harnesses", lambda _target: {"devin"})
    assert mcp_cmd.init(target=tmp_path, json_output=True) == 0
    mcp_cmd._write_canonical(tmp_path, {"github": _stdio(), "docs": _remote()})
    path = tmp_path / ".devin" / "mcp_config.json"
    path.parent.mkdir()
    path.write_text(
        json.dumps(
            {
                "theme": "dark",
                "mcpServers": {
                    "foreign": {"command": "keep-me"},
                    "github": {
                        "command": "npx",
                        "args": ["-y", "@mcp/server-github"],
                        "env": {"GITHUB_TOKEN": "${env:GITHUB_TOKEN}"},
                        "disabled": True,
                        "disabledTools": ["noisy-tool"],
                    },
                },
            }
        )
    )
    capsys.readouterr()

    assert mcp_cmd.plan(target=tmp_path, harness="devin", json_output=True) == 0
    planned = json.loads(capsys.readouterr().out)
    assert planned["harnesses"] == ["devin"]
    assert planned["destination_files"] == [str(path)]
    items = {item["server"]: item for item in planned["items"]}
    assert items["github"]["status"] == "current"
    assert items["docs"]["status"] == "missing"

    assert mcp_cmd.sync(target=tmp_path, harness="devin", write=True, json_output=True) == 0
    doc = json.loads(path.read_text())
    assert doc["theme"] == "dark"
    assert doc["mcpServers"]["foreign"] == {"command": "keep-me"}
    assert doc["mcpServers"]["github"]["disabled"] is True
    assert doc["mcpServers"]["github"]["disabledTools"] == ["noisy-tool"]
    assert doc["mcpServers"]["docs"] == {
        "url": "https://mcp.example.com/v1",
        "transport": "http",
        "headers": {"Authorization": "${env:DOCS_TOKEN}"},
    }
    capsys.readouterr()
    assert mcp_cmd.sync(target=tmp_path, harness="devin", write=True, json_output=True) == 0
    repeated = json.loads(capsys.readouterr().out)
    assert repeated["terminal_state"] == "unchanged"
    assert repeated["fidelity"]["targets"][0]["state"] == "unevaluated"

    assert mcp_cmd.doctor(target=tmp_path, json_output=True) == 0
    doctor = json.loads(capsys.readouterr().out)
    assert doctor["valid"] is True
    assert doctor["unsupported_harnesses"] == []


def test_mcp_sync_devin_user_scope_uses_user_config(tmp_path, monkeypatch, capsys):
    home = _use_home(monkeypatch, tmp_path)
    assert mcp_cmd.init(target=tmp_path, json_output=True) == 0
    mcp_cmd._write_canonical(tmp_path, {"docs": _remote(transport="sse")})
    capsys.readouterr()

    assert mcp_cmd.sync(target=tmp_path, harness="devin-user", user_scope=True, write=True, json_output=True) == 0
    path = home / ".config" / "devin" / "mcp_config.json"
    assert path.is_file()
    doc = json.loads(path.read_text())
    assert doc["mcpServers"]["docs"] == {
        "url": "https://mcp.example.com/v1",
        "transport": "sse",
        "headers": {"Authorization": "${env:DOCS_TOKEN}"},
    }
    capsys.readouterr()
    assert mcp_cmd.plan(target=tmp_path, harness="devin-user", user_scope=True, json_output=True) == 0
    planned = json.loads(capsys.readouterr().out)
    assert planned["harnesses"] == ["devin-user"]
    assert planned["destination_files"] == [str(path)]


def test_mcp_devin_prune_blocks_entry_with_preserved_fields(tmp_path, monkeypatch, capsys):
    from brigade import mcp_native_auth

    monkeypatch.setattr(mcp_cmd, "_configured_harnesses", lambda _target: {"devin"})
    assert mcp_cmd.init(target=tmp_path, json_output=True) == 0
    mcp_cmd._write_canonical(tmp_path, {"docs": _remote()})
    capsys.readouterr()
    assert mcp_cmd.sync(target=tmp_path, harness="devin", write=True, json_output=True) == 0
    capsys.readouterr()

    path = tmp_path / ".devin" / "mcp_config.json"
    doc = json.loads(path.read_text())
    doc["mcpServers"]["docs"]["oauthClientId"] = "fake-client-id"
    doc["mcpServers"]["docs"]["disabledTools"] = ["noisy-tool"]
    path.write_text(json.dumps(doc, indent=2) + "\n")

    mcp_cmd._write_canonical(tmp_path, {})
    capsys.readouterr()
    assert mcp_cmd.sync(target=tmp_path, harness="devin", prune=True, write=True, json_output=True) == 1
    payload = json.loads(capsys.readouterr().out)
    row = next(item for item in payload["items"] if item["server"] == "docs")
    assert (row["status"], row["action"], row["reason"]) == (
        "conflicted",
        "conflict",
        mcp_native_auth.REMOVAL_BLOCKED,
    )
    live = json.loads(path.read_text())["mcpServers"]["docs"]
    assert live["oauthClientId"] == "fake-client-id"
    assert live["disabledTools"] == ["noisy-tool"]


def test_harness_uninstall_blocks_devin_entry_with_preserved_fields(tmp_path, monkeypatch, capsys):
    from brigade import harness_profile_cmd, mcp_native_auth

    home = _use_home(monkeypatch, tmp_path)
    workspace = _workspace(tmp_path)
    assert mcp_cmd.init(target=workspace, json_output=True) == 0
    assert (
        mcp_cmd.add(
            target=workspace,
            name="brigade",
            command="brigade",
            args=["memory", "serve-mcp", "--stdio", "--target", "."],
            timeout=60,
            targets=["devin"],
            json_output=True,
        )
        == 0
    )
    capsys.readouterr()
    assert (
        harness_profile_cmd.sync(
            harness="devin",
            workspace=workspace,
            home=home,
            write=True,
            allow_global_stdio=True,
            json_output=True,
        )
        == 0
    )
    capsys.readouterr()

    config = home / ".config" / "devin" / "mcp_config.json"
    doc = json.loads(config.read_text())
    doc["mcpServers"]["brigade"]["disabledTools"] = ["noisy-tool"]
    config.write_text(json.dumps(doc, indent=2) + "\n")

    capsys.readouterr()
    assert (
        harness_profile_cmd.uninstall(harness="devin", workspace=workspace, home=home, write=True, json_output=True)
        == 1
    )
    payload = json.loads(capsys.readouterr().out)
    result = payload["results"][0]
    assert result["status"] == "incomplete" and result["incomplete"] is True
    rows = {item["name"]: item for item in result["items"] if item.get("surface") == "mcp" and item.get("name")}
    assert (rows["brigade"]["status"], rows["brigade"]["reason"]) == ("blocked", mcp_native_auth.REMOVAL_BLOCKED)
    live = json.loads(config.read_text())["mcpServers"]["brigade"]
    assert live["disabledTools"] == ["noisy-tool"]


def test_mcp_devin_malformed_native_refuses_without_secret_leak(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(mcp_cmd, "_configured_harnesses", lambda _target: {"devin"})
    assert mcp_cmd.init(target=tmp_path, json_output=True) == 0
    mcp_cmd._write_canonical(tmp_path, {"docs": _remote()})
    path = tmp_path / ".devin" / "mcp_config.json"
    path.parent.mkdir()
    secret = "FAKE_SECRET_123"
    path.write_text('{"mcpServers": {"broken": "' + secret + '"}}')
    before = path.read_bytes()
    capsys.readouterr()

    for call in ("plan", "sync"):
        fn = getattr(mcp_cmd, call)
        assert fn(target=tmp_path, json_output=True) == 2
        payload = json.loads(capsys.readouterr().out)
        assert payload["errors"] == [f"{path}: native_config_malformed"]
        assert secret not in json.dumps(payload)
        assert path.read_bytes() == before

    assert mcp_cmd.doctor(target=tmp_path, json_output=True) == 1
    doctor = json.loads(capsys.readouterr().out)
    assert doctor["valid"] is False
    assert secret not in json.dumps(doctor)
    assert path.read_bytes() == before
