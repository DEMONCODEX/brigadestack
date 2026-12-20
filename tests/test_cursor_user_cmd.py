import io
import json
import sys
from pathlib import Path


from brigade import cli, cursor_user_cmd, fleet_client


def _wire_cursor_workspace(path: Path) -> Path:
    brigade = path / ".brigade"
    brigade.mkdir(parents=True, exist_ok=True)
    (brigade / "config.json").write_text(
        json.dumps({"version": 1, "depth": "repo", "harnesses": ["cursor"], "owner": "cursor"}),
        encoding="utf-8",
    )
    return path


def _use_home(monkeypatch, home: Path) -> None:
    monkeypatch.setattr(cursor_user_cmd, "_home_dir", lambda: home)


_MANAGED_CURSOR_HOOK = "exec brigade work presence-hook --harness cursor --stdin --context cursor-work-loop"
_CURSOR_HOOK_EVENTS = ("sessionStart", "postToolUse", "sessionEnd")
_PLANTED_SECRETS = {
    "prompt": "PLANTED_PROMPT_DO_NOT_LEAK",
    "transcript": "PLANTED_TRANSCRIPT_DO_NOT_LEAK",
    "user_email": "planted-user@example.com",
    "tool_output": "PLANTED_TOOL_OUTPUT_DO_NOT_LEAK",
    "credential": "PLANTED_CREDENTIAL_DO_NOT_LEAK",
}


def test_cursor_hook_text_is_the_presence_adapter():
    text = cursor_user_cmd._hook_text()
    assert text.startswith("#!/bin/sh\n")
    assert text.splitlines()[-1] == _MANAGED_CURSOR_HOOK
    assert cursor_user_cmd._hook_entry() == {"command": _MANAGED_CURSOR_HOOK}
    assert "hooks/brigade-session-start" not in cursor_user_cmd._hook_entry()["command"]


def test_cursor_presence_hook_prints_context_and_drops_planted_fields(tmp_path, monkeypatch, capsys):
    snapshots = []
    logs = []
    monkeypatch.setenv("BRIGADE_FLEET_HUB_URL", "http://127.0.0.1:3774")
    monkeypatch.setattr(fleet_client, "upsert_session", lambda snap: snapshots.append(snap) or True)
    monkeypatch.setattr(fleet_client, "end_session", lambda snap: snapshots.append(snap) or True)

    def fake_log(*args, **kwargs):
        logs.append((args, kwargs))

    monkeypatch.setattr("brigade.fleet_session_presence._log_presence", fake_log, raising=False)

    workspace = _wire_cursor_workspace(tmp_path)
    planted = {
        "conversation_id": "conv-1",
        "session_id": "sess-1",
        "hook_event_name": "sessionStart",
        "workspace_roots": [str(workspace)],
        **_PLANTED_SECRETS,
        "node_id": "planted-node",
        "repo_identity": "evil.com/stolen",
        "dirty_paths": ["secret.diff"],
        "checkout_path": "/stolen/checkout",
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(planted)))
    argv = ["work", "presence-hook", "--harness", "cursor", "--stdin", "--context", "cursor-work-loop"]
    assert cli.main(argv) == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert "additional_context" in payload
    blob = " ".join(
        [
            captured.out,
            captured.err,
            json.dumps(argv),
            json.dumps([snap.__dict__ for snap in snapshots], default=str),
            repr(logs),
        ]
    )
    for secret in _PLANTED_SECRETS.values():
        assert secret not in blob
    assert snapshots
    assert snapshots[0].harness == "cursor"
    assert snapshots[0].session_id == "sess-1"
    assert snapshots[0].repo_identity != "evil.com/stolen"
    assert snapshots[0].checkout_path != "/stolen/checkout"
    assert "secret.diff" not in snapshots[0].dirty_paths


def test_cursor_presence_hook_prints_empty_object_for_refresh_and_end(tmp_path, monkeypatch, capsys):
    workspace = _wire_cursor_workspace(tmp_path)
    calls = []
    monkeypatch.setenv("BRIGADE_FLEET_HUB_URL", "http://127.0.0.1:3774")
    monkeypatch.setattr(fleet_client, "upsert_session", lambda snap: calls.append(("upsert", snap)) or True)
    monkeypatch.setattr(fleet_client, "end_session", lambda snap: calls.append(("end", snap)) or True)
    for event, extra in (("postToolUse", {"tool_name": "Write"}), ("sessionEnd", {})):
        monkeypatch.setattr(
            sys,
            "stdin",
            io.StringIO(
                json.dumps(
                    {
                        "conversation_id": "conv-1",
                        "session_id": "sess-1",
                        "hook_event_name": event,
                        "workspace_roots": [str(workspace)],
                        **extra,
                    }
                )
            ),
        )
        assert (
            cli.main(["work", "presence-hook", "--harness", "cursor", "--stdin", "--context", "cursor-work-loop"]) == 0
        )
        assert json.loads(capsys.readouterr().out) == {}
    assert [item[0] for item in calls] == ["upsert", "end"]


def test_cursor_presence_hook_skips_publish_when_workspace_missing(tmp_path, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(fleet_client, "upsert_session", lambda snap: calls.append(snap) or True)
    monkeypatch.setattr(
        sys,
        "stdin",
        io.StringIO(json.dumps({"hook_event_name": "sessionStart", "conversation_id": "conv-1"})),
    )
    assert cli.main(["work", "presence-hook", "--harness", "cursor", "--stdin", "--context", "cursor-work-loop"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert "additional_context" in payload
    assert calls == []


def test_user_cursor_hook_skips_project_selected_for_another_harness(tmp_path, monkeypatch, capsys):
    workspace = _wire_cursor_workspace(tmp_path)
    config = workspace / ".brigade" / "config.json"
    config.write_text(json.dumps({"version": 1, "depth": "repo", "harnesses": ["codex"], "owner": "codex"}))
    calls = []
    monkeypatch.setenv("BRIGADE_FLEET_HUB_URL", "http://127.0.0.1:3774")
    monkeypatch.setattr(fleet_client, "upsert_session", lambda snap: calls.append(snap) or True)
    monkeypatch.setattr(
        sys,
        "stdin",
        io.StringIO(
            json.dumps(
                {
                    "conversation_id": "conv-1",
                    "hook_event_name": "sessionStart",
                    "workspace_roots": [str(workspace)],
                }
            )
        ),
    )

    assert cli.main(["work", "presence-hook", "--harness", "cursor", "--stdin", "--context", "cursor-work-loop"]) == 0
    capsys.readouterr()
    assert calls == []


def test_user_cursor_hook_does_not_suppress_legacy_project_entry(tmp_path, monkeypatch, capsys):
    workspace = _wire_cursor_workspace(tmp_path)
    hooks_path = workspace / ".cursor" / "hooks.json"
    hooks_path.parent.mkdir()
    hooks_path.write_text(json.dumps({"version": 1, "hooks": {"sessionStart": [cursor_user_cmd._hook_entry()]}}))
    calls = []
    monkeypatch.setenv("BRIGADE_FLEET_HUB_URL", "http://127.0.0.1:3774")
    monkeypatch.setattr(fleet_client, "upsert_session", lambda snap: calls.append(snap) or True)
    monkeypatch.setattr(
        sys,
        "stdin",
        io.StringIO(
            json.dumps(
                {
                    "conversation_id": "conv-1",
                    "hook_event_name": "sessionStart",
                    "workspace_roots": [str(workspace)],
                }
            )
        ),
    )

    assert cli.main(["work", "presence-hook", "--harness", "cursor", "--stdin", "--context", "cursor-work-loop"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert len(calls) == 1
    assert "additional_context" in output


def test_cursor_project_and_user_hooks_publish_once_when_both_scopes_are_installed(tmp_path, monkeypatch, capsys):
    workspace = _wire_cursor_workspace(tmp_path)
    managed_project_hook = {
        "command": "exec brigade work presence-hook --harness cursor --stdin --context cursor-work-loop-project"
    }
    hooks_path = workspace / ".cursor" / "hooks.json"
    hooks_path.parent.mkdir()
    hooks_path.write_text(
        json.dumps({"version": 1, "hooks": {event: [managed_project_hook] for event in _CURSOR_HOOK_EVENTS}})
    )
    calls = []
    monkeypatch.setenv("BRIGADE_FLEET_HUB_URL", "http://127.0.0.1:3774")
    monkeypatch.setattr(fleet_client, "upsert_session", lambda snap: calls.append(("upsert", snap)) or True)
    monkeypatch.setattr(fleet_client, "end_session", lambda snap: calls.append(("end", snap)) or True)

    for event in _CURSOR_HOOK_EVENTS:
        payload = {
            "conversation_id": "conv-1",
            "hook_event_name": event,
            "workspace_roots": [str(workspace)],
            **({"tool_name": "Write"} if event == "postToolUse" else {}),
        }
        for scope in ("project", "user"):
            monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
            assert (
                cli.main(
                    [
                        "work",
                        "presence-hook",
                        "--harness",
                        "cursor",
                        "--stdin",
                        "--context",
                        "cursor-work-loop-project" if scope == "project" else "cursor-work-loop",
                    ]
                )
                == 0
            )
            output = json.loads(capsys.readouterr().out)
            if event == "sessionStart" and scope == "project":
                assert "additional_context" in output
            else:
                assert output == {}
    assert [kind for kind, _snap in calls] == ["upsert", "upsert", "end"]
    assert len(calls) == len(_CURSOR_HOOK_EVENTS)


def test_cursor_presence_fails_open_on_unwired_workspace_and_operator_home(tmp_path, monkeypatch, capsys):
    calls = []
    git_calls = []
    monkeypatch.setattr(fleet_client, "upsert_session", lambda snap: calls.append(snap) or True)
    real_run = __import__("subprocess").run

    def counted(cmd, *args, **kwargs):
        git_calls.append(list(cmd))
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr("subprocess.run", counted)
    home = _wire_cursor_workspace(tmp_path / "home")
    nested_home = home / "nested"
    nested_home.mkdir()
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home.resolve()))
    unwired = tmp_path / "unwired"
    unwired.mkdir()
    for workspace in (unwired, home, nested_home):
        git_calls.clear()
        monkeypatch.setattr(
            sys,
            "stdin",
            io.StringIO(
                json.dumps(
                    {
                        "conversation_id": "conv-1",
                        "session_id": "sess-1",
                        "hook_event_name": "sessionStart",
                        "workspace_roots": [str(workspace)],
                    }
                )
            ),
        )
        assert (
            cli.main(["work", "presence-hook", "--harness", "cursor", "--stdin", "--context", "cursor-work-loop"]) == 0
        )
        payload = json.loads(capsys.readouterr().out)
        assert "additional_context" in payload
        assert calls == []
        assert git_calls == []


def test_cursor_post_tool_use_skips_non_write_and_publishes_writes(tmp_path, monkeypatch, capsys):
    workspace = _wire_cursor_workspace(tmp_path)
    subprocess = __import__("subprocess")
    subprocess.run(["git", "init"], cwd=workspace, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=workspace, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Example Dev"], cwd=workspace, check=True, capture_output=True)
    (workspace / "README.md").write_text("ok\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=workspace, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=workspace, check=True, capture_output=True)
    calls = []
    monkeypatch.setenv("BRIGADE_FLEET_HUB_URL", "http://127.0.0.1:3774")
    monkeypatch.setattr(fleet_client, "upsert_session", lambda snap: calls.append(snap) or True)

    def run_hook(tool_name: str) -> None:
        monkeypatch.setattr(
            sys,
            "stdin",
            io.StringIO(
                json.dumps(
                    {
                        "conversation_id": "conv-1",
                        "session_id": "sess-1",
                        "hook_event_name": "postToolUse",
                        "tool_name": tool_name,
                        "workspace_roots": [str(workspace)],
                    }
                )
            ),
        )
        assert (
            cli.main(["work", "presence-hook", "--harness", "cursor", "--stdin", "--context", "cursor-work-loop"]) == 0
        )
        assert json.loads(capsys.readouterr().out) == {}

    run_hook("Read")
    assert calls == []
    run_hook("Write")
    assert len(calls) == 1
    run_hook("Write")
    assert len(calls) == 2
