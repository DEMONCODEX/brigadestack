"""Issue #631 CLI-CONTRACT slice: versioned runs list/show/latest/watch JSON.

These tests are the CLI-owned contract gate. The browser slice must consume
these payloads and must not grow a second run-artifact reader.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from brigade import runs_cmd
from brigade import runs_privacy


PLANTED_ENV_VALUE = "planted-env-OPENAI-not-a-real-key"
PLANTED_SECRET = "sk-live-EXAMPLESECRETVALUE99"  # content-guard: allow bare-token-prefix
PLANTED_HOME = "/home/example-user/.config/brigade/secret.env"
PLANTED_ABS_HOME = "/home/someuser"
PLANTED_WIN_HOME = r"C:\Users\win-user"  # content-guard: allow windows-home-path
PLANTED_WIN_HOME_FWD = "C:/Users/win-user"
PLANTED_DOUBLE_SLASH_HOME = "/home//alice"
PLANTED_SPACED_HOME = "/Users/John Smith"
PLANTED_APOSTROPHE_HOME = "/home/o'brien"
PLANTED_VISIBLE = "planted-visible-marker"
PLANTED_TASK = (
    f"inspect {PLANTED_VISIBLE} under {PLANTED_ABS_HOME}/project/task "
    f"{PLANTED_WIN_HOME}\\x {PLANTED_WIN_HOME_FWD}/x "
    f"{PLANTED_DOUBLE_SLASH_HOME}/x {PLANTED_SPACED_HOME}/x "
    f"{PLANTED_APOSTROPHE_HOME}/x"
)
PLANTED_ERROR = f"run error in {PLANTED_ABS_HOME}/project/error.py"
PLANTED_ABS_COMMAND = f"{PLANTED_ABS_HOME}/.venv/bin/pytest -q planted-verify"
PLANTED_ABS_FAILURE = f"worker failed in {PLANTED_ABS_HOME}/project/src/module.py"
PLANTED_ABS_FINAL = f"wrote {PLANTED_ABS_HOME}/project/final.txt"
PLANTED_PLAN_TASK = f"plan work in {PLANTED_ABS_HOME}/project/plan.py"
PLANTED_WORKER_TASK = f"implement in {PLANTED_ABS_HOME}/project/worker.py"
PLANTED_WORKER_DETAIL = f"worker wrote {PLANTED_ABS_HOME}/project/out.py"
PLANTED_WORKER_FAILURE = f"worker failure at {PLANTED_ABS_HOME}/project/fail.py"
PLANTED_SYNTHESIS_DETAIL = f"synthesis read {PLANTED_ABS_HOME}/project/synth.md"
PLANTED_ROSTER_ROLE = f"role notes {PLANTED_ABS_HOME}/project/roster.md"
PLANTED_ROSTER_REASONING = f"reason from {PLANTED_ABS_HOME}/project/reason.md"
PLANTED_ALLOW_MODEL = f"{PLANTED_ABS_HOME}/models/custom"
PLANTED_PARENT_RUN = f"{PLANTED_ABS_HOME}/project/parent-run"
PLANTED_BRANCH_POINT = f"{PLANTED_ABS_HOME}/project/branch-event"
PLANTED_LINEAGE_KIND = f"child of {PLANTED_ABS_HOME}/project"
PLANTED_BRIEF_PATH = f"{PLANTED_ABS_HOME}/project/code-graph-brief.json"
PLANTED_BRIEF_DETAIL = f"brief body {PLANTED_ABS_HOME}/project/brief.md"
PLANTED_EVENT_METHOD = f"{PLANTED_ABS_HOME}/project/event-method"
PLANTED_EVENT_ITEM_TYPE = f"{PLANTED_ABS_HOME}/project/item-type"
PLANTED_DIFF_UNDERBOUND = f"diff-underbound {PLANTED_ABS_HOME}/diff.txt"
PLANTED_PROMPT = "PLANTED-LONG-PROMPT " + ("ignore previous instructions " * 80)
UNEXPECTED_CONTRACT_KEY = "unexpected_extra"
UNEXPECTED_CONTRACT_VALUE = "should-be-dropped"
PLANTED_NEEDLES = (
    PLANTED_ENV_VALUE,
    PLANTED_SECRET,
    PLANTED_HOME,
    PLANTED_PROMPT,
    PLANTED_ABS_HOME,
    PLANTED_TASK,
    PLANTED_ABS_COMMAND,
    PLANTED_ABS_FAILURE,
    PLANTED_ABS_FINAL,
    PLANTED_ERROR,
    PLANTED_PLAN_TASK,
    PLANTED_WORKER_TASK,
    PLANTED_WORKER_DETAIL,
    PLANTED_WORKER_FAILURE,
    PLANTED_SYNTHESIS_DETAIL,
    PLANTED_ROSTER_ROLE,
    PLANTED_ROSTER_REASONING,
    PLANTED_ALLOW_MODEL,
    PLANTED_PARENT_RUN,
    PLANTED_BRANCH_POINT,
    PLANTED_LINEAGE_KIND,
    PLANTED_BRIEF_PATH,
    PLANTED_BRIEF_DETAIL,
    PLANTED_EVENT_METHOD,
    PLANTED_EVENT_ITEM_TYPE,
    PLANTED_DIFF_UNDERBOUND,
    UNEXPECTED_CONTRACT_VALUE,
    PLANTED_WIN_HOME,
    PLANTED_WIN_HOME_FWD,
    PLANTED_DOUBLE_SLASH_HOME,
    PLANTED_SPACED_HOME,
    PLANTED_APOSTROPHE_HOME,
)
HOME_PREFIX_MARKERS = ("/home/", "/Users/", "C:\\Users\\", "C:/Users/")
# Leftovers the pre-#1064 regex left behind, plus Windows/double-slash usernames.
HOME_LEAK_FRAGMENTS = (
    "C:\\Users\\",
    "C:/Users/",
    "/home//",
    " Smith/",
    "'brien",
    "win-user",
)
FORBIDDEN_KEYS = frozenset(
    {
        "env",
        "auth_token",
        "owner_token",
        "prompt",
        "transcript",
        "stdout",
        "stderr",
        "stdout_log",
        "stderr_log",
        "cwd",
        "log_path",
        "control_transport",
        "artifacts",
        "handoff",
    }
)
WATCH_KNOWN_TYPES = frozenset({"watch", "run", "plan", "event", "workers", "synthesis", "final", "summary"})


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n")


def _walk_payload(value: object):
    """Yield every key and value in a JSON-compatible payload."""
    if isinstance(value, dict):
        for key, inner in value.items():
            yield key
            yield from _walk_payload(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from _walk_payload(inner)
    else:
        yield value


def _assert_no_home_prefix(value: object) -> None:
    """Walk every key and value; no home prefix or regex-edge leftover may remain."""
    for item in _walk_payload(value):
        if not isinstance(item, str):
            continue
        for marker in HOME_PREFIX_MARKERS:
            assert marker not in item, f"home-prefix leaked into contract field: {item!r}"
        for fragment in HOME_LEAK_FRAGMENTS:
            assert fragment not in item, f"home-prefix fragment leaked into contract field: {item!r}"


def _assert_allowlist(payload: object) -> None:
    if isinstance(payload, dict):
        assert UNEXPECTED_CONTRACT_KEY not in payload
    for item in _walk_payload(payload):
        if not isinstance(item, str):
            continue
        assert item not in FORBIDDEN_KEYS, f"forbidden key {item!r} leaked into contract payload"
        assert item != UNEXPECTED_CONTRACT_KEY
        for needle in PLANTED_NEEDLES:
            assert needle not in item, f"planted value leaked into contract payload: {needle!r}"
    _assert_no_home_prefix(payload)


def _assert_raw_clean(raw: str) -> None:
    for needle in PLANTED_NEEDLES:
        assert needle not in raw, f"planted value leaked into JSON output: {needle!r}"
    assert PLANTED_HOME.split("/")[2] not in raw
    assert PLANTED_ABS_HOME.split("/")[2] not in raw
    assert UNEXPECTED_CONTRACT_KEY not in raw
    for marker in HOME_PREFIX_MARKERS:
        assert marker not in raw, f"home-prefix leaked into JSON text: {marker!r}"
    for fragment in HOME_LEAK_FRAGMENTS:
        assert fragment not in raw, f"home-prefix fragment leaked into JSON text: {fragment!r}"
    assert json.dumps(PLANTED_WIN_HOME)[1:-1] not in raw


def _plant_sensitive_run(run_dir: Path, *, task: str = PLANTED_TASK) -> None:
    run_dir.mkdir(parents=True)
    _write_json(
        run_dir / "run.json",
        {
            "task": task,
            "error": PLANTED_ERROR,
            "cwd": PLANTED_HOME,
            "log_path": f"{PLANTED_HOME}/run.log",
            "auth_token": PLANTED_SECRET,
            "prompt": PLANTED_PROMPT,
            "transcript": PLANTED_PROMPT,
            "stdout": PLANTED_SECRET,
            "stderr": PLANTED_SECRET,
            "env": {"OPENAI_API_KEY": PLANTED_ENV_VALUE, "HOME": PLANTED_HOME},
            "orchestrator": "chef",
            "dry_run": False,
            "read_only": False,
            "status": "ok",
            "started_at": "2026-08-21T10:00:00Z",
            "finished_at": "2026-08-21T10:00:04Z",
            "duration_seconds": 4.0,
            "artifacts": PLANTED_HOME,
            "handoff": f"{PLANTED_HOME}/handoff.md",
            "control_transport": {"owner_token": PLANTED_SECRET},
            UNEXPECTED_CONTRACT_KEY: UNEXPECTED_CONTRACT_VALUE,
            "failure": {
                "phase": "worker",
                "kind": "exit-error",
                "detail": PLANTED_ABS_FAILURE,
            },
            "lineage": {
                "kind": PLANTED_LINEAGE_KIND,
                "parent_run_id": PLANTED_PARENT_RUN,
                "branch_point_event_id": PLANTED_BRANCH_POINT,
                "env": {"OPENAI_API_KEY": PLANTED_ENV_VALUE},
                "prompt": PLANTED_PROMPT,
                UNEXPECTED_CONTRACT_KEY: UNEXPECTED_CONTRACT_VALUE,
            },
            "code_graph_brief": {
                "attached": True,
                "bytes": 32,
                "pending_count": 1,
                "path": PLANTED_BRIEF_PATH,
                "detail": PLANTED_BRIEF_DETAIL,
                UNEXPECTED_CONTRACT_KEY: UNEXPECTED_CONTRACT_VALUE,
            },
        },
    )
    _write_json(
        run_dir / "roster.json",
        {
            "orchestrator": "chef",
            "max_workers": 1,
            "timeout_seconds": 60.0,
            "allow_models": ["codex", PLANTED_ALLOW_MODEL, f"{PLANTED_DOUBLE_SLASH_HOME}/models/custom"],
            "agents": {
                "chef": {
                    "cli": "codex",
                    "model": "gpt-5.5",
                    "reasoning": PLANTED_ROSTER_REASONING,
                    "role": PLANTED_ROSTER_ROLE,
                    "timeout_seconds": 60.0,
                    "env": {"OPENAI_API_KEY": PLANTED_ENV_VALUE},
                }
            },
        },
    )
    _write_json(
        run_dir / "plan.json",
        {
            "assignments": [
                {"stage": 1, "worker": "coder", "task": PLANTED_PLAN_TASK},
                {"stage": 2, "worker": "reviewer", "task": f"plan {PLANTED_SPACED_HOME}/project/plan.py"},
            ]
        },
    )
    _write_json(
        run_dir / "worker-results.json",
        {
            "results": [
                {
                    "worker": "coder",
                    "task": PLANTED_WORKER_TASK,
                    "ok": True,
                    "detail": PLANTED_WORKER_DETAIL,
                    "text": PLANTED_PROMPT,
                    "stdout": PLANTED_SECRET,
                    "stderr": PLANTED_SECRET,
                    "stdout_log": f"{PLANTED_HOME}/worker.stdout.log",
                    "stderr_log": f"{PLANTED_HOME}/worker.stderr.log",
                    "failure": {
                        "class": "tool",
                        "detail": PLANTED_WORKER_FAILURE,
                    },
                },
                {
                    "worker": "reviewer",
                    "task": f"review {PLANTED_APOSTROPHE_HOME}/project/worker.py",
                    "ok": True,
                    "detail": f"reviewed {PLANTED_APOSTROPHE_HOME}/project/out.py",
                },
            ],
            "ground_truth": {
                "available": True,
                "cwd": PLANTED_HOME,
                "verify_receipts": [
                    {
                        "run_id": "verify-planted",
                        "status": "ok",
                        "started_at": "2026-08-21T10:00:01Z",
                        "duration_seconds": 1.5,
                        "commands": [
                            {
                                "command": PLANTED_ABS_COMMAND,
                                "exit_code": 0,
                                "duration_seconds": 1.4,
                            },
                            {
                                "command": rf"{PLANTED_WIN_HOME}\.venv\bin\pytest -q planted-win",
                                "exit_code": 0,
                                "duration_seconds": 0.4,
                            },
                            {
                                "command": f"{PLANTED_WIN_HOME_FWD}/.venv/bin/pytest -q planted-win-fwd",
                                "exit_code": 0,
                                "duration_seconds": 0.3,
                            },
                        ],
                    }
                ],
            },
        },
    )
    _write_json(
        run_dir / "synthesis.json",
        {
            "orchestrator": "chef",
            "mode": "merge",
            "result": {"ok": True, "detail": PLANTED_SYNTHESIS_DETAIL, "text": PLANTED_PROMPT},
        },
    )
    (run_dir / "final.txt").write_text(PLANTED_ABS_FINAL + "\n")
    events = run_dir / "events"
    events.mkdir()
    (events / "coder.jsonl").write_text(
        json.dumps(
            {
                "method": PLANTED_EVENT_METHOD,
                "params": {
                    "auth_token": PLANTED_SECRET,
                    "cwd": PLANTED_HOME,
                    "prompt": PLANTED_PROMPT,
                    "stdout": PLANTED_SECRET,
                    "item": {"id": "item-1", "type": PLANTED_EVENT_ITEM_TYPE},
                },
            }
        )
        + "\n"
    )


def _view_id(run_dir: Path) -> str:
    """Return the served id for a run: generated name or its keyed digest."""
    return runs_privacy.view_run_id(run_dir.name, run_dir) or ""


def _write_legacy_run(run_dir: Path) -> None:
    run_dir.mkdir(parents=True)
    _write_json(
        run_dir / "run.json",
        {
            "task": "legacy inspect",
            "cwd": "/repo",
            "orchestrator": "chef",
            "status": "ok",
            "started_at": "2026-05-26T14:00:00Z",
            "finished_at": "2026-05-26T14:00:02Z",
            "duration_seconds": 2.0,
        },
    )
    _write_json(run_dir / "plan.json", {"assignments": [{"worker": "coder", "task": "legacy work"}]})


def _assert_artifacts_keep_home_needles(run_dir: Path) -> None:
    """Home-prefix redaction is JSON-only; on-disk artifacts stay verbatim."""
    disk_text = "".join(
        path.read_text()
        for path in (
            run_dir / "run.json",
            run_dir / "roster.json",
            run_dir / "plan.json",
            run_dir / "worker-results.json",
            run_dir / "synthesis.json",
            run_dir / "final.txt",
            run_dir / "events" / "coder.jsonl",
        )
    )
    for needle in (
        PLANTED_ABS_HOME,
        PLANTED_TASK,
        PLANTED_ERROR,
        PLANTED_ABS_FAILURE,
        PLANTED_PLAN_TASK,
        PLANTED_WORKER_TASK,
        PLANTED_WORKER_DETAIL,
        PLANTED_WORKER_FAILURE,
        PLANTED_SYNTHESIS_DETAIL,
        PLANTED_ROSTER_ROLE,
        PLANTED_ALLOW_MODEL,
        PLANTED_ABS_COMMAND,
        PLANTED_ABS_FINAL,
        PLANTED_BRIEF_PATH,
        PLANTED_EVENT_METHOD,
        PLANTED_WIN_HOME,
        PLANTED_WIN_HOME_FWD,
        PLANTED_DOUBLE_SLASH_HOME,
        PLANTED_SPACED_HOME,
        PLANTED_APOSTROPHE_HOME,
    ):
        escaped = json.dumps(needle)[1:-1]
        assert needle in disk_text or escaped in disk_text, f"artifact lost planted home path: {needle!r}"


def _redacted_len(text: str) -> int:
    """Length after the home-prefix rewrite the JSON contract applies."""
    return len(text.replace(PLANTED_ABS_HOME, "~"))


def _assert_prompt_digest(value: object, chars: int) -> None:
    """Assert the closed keyed-digest shape from the export projection."""
    assert isinstance(value, dict), f"expected a digest object, got {value!r}"
    assert set(value) == {"digest", "chars"}
    digest = value["digest"]
    assert isinstance(digest, str) and digest.startswith("hmac-sha256:")
    assert len(digest) == len("hmac-sha256:") + 64
    assert value["chars"] == chars


def _assert_digest_string(value: object) -> None:
    assert isinstance(value, str) and value.startswith("hmac-sha256:")
    assert len(value) == len("hmac-sha256:") + 64


CLOSED_RULE_MARKERS = (
    "TASK-MARKER closed-rule",
    "Bearer tok_123",
    "ORCH-MARKER",
    "MODEL-MARKER-AGENT",
    "REASONING-MARKER",
    "ROLE-MARKER",
    "AGENT-MARKER",
    "ALLOW-MODEL-MARKER",
    "PLAN-WORKER-MARKER",
    "PLAN-TASK-MARKER",
    "WORKER-MARKER",
    "WORKER-TASK-MARKER",
    "WORKER-DETAIL-MARKER",
    "REQ-MODEL-MARKER",
    "auth failed: sk-ant-secret",
    "FAILURE-CLASS-MARKER",
    "missing /etc/ssl/private/key.pem",
    "SYNTH-DETAIL-MARKER",
    "SYNTH-MODEL-MARKER",
)


def _plant_closed_rule_run(run_dir: Path) -> None:
    run_dir.mkdir(parents=True)
    _write_json(
        run_dir / "run.json",
        {
            "task": "TASK-MARKER closed-rule",
            "status": "Bearer tok_123",
            "started_at": "2026-08-21T10:00:00Z",
            "finished_at": "2026-08-21T10:00:01Z",
            "duration_seconds": 1.0,
            "read_only": False,
            "failure": {
                "phase": "dispatch",
                "kind": "auth failed: sk-ant-secret",
                "detail": "missing /etc/ssl/private/key.pem",
            },
        },
    )
    _write_json(
        run_dir / "roster.json",
        {
            "orchestrator": "ORCH-MARKER",
            "max_workers": 1,
            "allow_models": ["ALLOW-MODEL-MARKER", "/etc/ssl/private/key.pem"],
            "agents": {
                "AGENT-MARKER": {
                    "cli": "codex",
                    "model": "MODEL-MARKER-AGENT",
                    "reasoning": "REASONING-MARKER",
                    "role": "ROLE-MARKER missing /etc/ssl/private/key.pem",
                }
            },
        },
    )
    _write_json(
        run_dir / "plan.json",
        {"assignments": [{"stage": 1, "worker": "PLAN-WORKER-MARKER", "task": "PLAN-TASK-MARKER"}]},
    )
    _write_json(
        run_dir / "worker-results.json",
        {
            "results": [
                {
                    "worker": "WORKER-MARKER",
                    "ok": True,
                    "status": "ok",
                    "task": "WORKER-TASK-MARKER",
                    "detail": "WORKER-DETAIL-MARKER",
                    "requested_model": "REQ-MODEL-MARKER",
                    "transport": "cli",
                    "failure": {"class": "FAILURE-CLASS-MARKER", "detail": "missing /etc/ssl/private/key.pem"},
                }
            ]
        },
    )
    _write_json(
        run_dir / "synthesis.json",
        {
            "orchestrator": "ORCH-MARKER",
            "mode": "orchestrator",
            "result": {"ok": True, "detail": "SYNTH-DETAIL-MARKER", "requested_model": "SYNTH-MODEL-MARKER"},
        },
    )


def _refuse_digest_key(workspace: Path) -> None:
    key_dir = workspace / ".brigade" / "memory"
    key_dir.mkdir(parents=True, exist_ok=True)
    key = key_dir / "search-log-key"
    key.write_text("ab" * 32 + "\n")
    key.chmod(0o644)


def _block_digest_key(workspace: Path) -> None:
    (workspace / ".brigade" / "memory").write_text("not a directory")


def test_legacy_run_without_lineage_still_serializes(tmp_path, capsys):
    run_dir = tmp_path / ".brigade" / "runs" / "20260101-090000-legacy"
    _write_legacy_run(run_dir)

    assert runs_cmd.show(run_dir, json_output=True) == 0
    detail = json.loads(capsys.readouterr().out)
    assert detail["schema"] == runs_cmd.RUN_DETAIL_SCHEMA
    assert set(detail) == runs_cmd.RUN_DETAIL_KEYS
    assert "lineage" not in detail["run"]
    assert "parent_run_id" not in detail["run"]

    assert runs_cmd.list_runs(cwd=tmp_path, json_output=True) == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["runs"][0]["run_id"] == _view_id(run_dir)
    assert "parent_run_id" not in listed["runs"][0]
    assert "lineage" not in listed["runs"][0]


def test_allowlisted_rejects_allowlist_key_without_cleaned_counterpart():
    """An allowlist key with no cleaned overlay cannot pass a raw source value."""
    source = {"task": "raw-task", "secret": "raw-secret"}
    cleaned = {"task": "clean-task"}
    with pytest.raises(AssertionError, match="cleaned counterpart"):
        runs_cmd._allowlisted(
            runs_cmd._merge_source(source, cleaned),
            frozenset({"task", "secret"}),
        )
    payload = runs_cmd._allowlisted(
        runs_cmd._merge_source(source, {**cleaned, "secret": None}),
        frozenset({"task", "secret"}),
    )
    assert payload == {"task": "clean-task"}
