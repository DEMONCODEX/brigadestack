"""Tracker and CLI contracts for the devin-cloud provider. No test reaches the real Devin API."""

from __future__ import annotations

import io
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from brigade import cli, cloud_tracker, cursor_cloud, devin_cloud, fleet_client
from brigade.cli import run_cloud

NOW = datetime(2026, 8, 12, 20, 0, 0, tzinfo=timezone.utc)
_SID = "devin-0123456789abcdef0123456789abcdef"
_BARE = _SID.removeprefix("devin-")
_KEY = "cog_fake-devin-key-deadbeef"
_ORG = "org-abc123def456"
_PR = "https://github.com/owner/repo/pull/42"
_REAL_OBSERVE_GITHUB = cloud_tracker.observe_github


@pytest.fixture(autouse=True)
def _no_live_providers(monkeypatch):
    for key in ("CURSOR_API_KEY", "CURSOR_CLOUD_API_KEY", "BG_AGENT_API_KEY", "DEVIN_API_KEY", "DEVIN_ORG_ID"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.delenv("DEVIN_API_BASE_URL", raising=False)

    def no_network(*args, **kwargs):
        raise AssertionError("unexpected Devin HTTP request")

    monkeypatch.setattr(devin_cloud, "_default_opener", no_network)
    monkeypatch.setattr(cloud_tracker, "observe_github", lambda *a, **k: {"branches": [], "prs": []})


def _configure(monkeypatch) -> None:
    monkeypatch.setenv("DEVIN_API_KEY", _KEY)
    monkeypatch.setenv("DEVIN_ORG_ID", _ORG)


def _observed(state: str | None, *, pulls: list[dict[str, Any]] | None = None, **extra: Any):
    row = {
        "session_id": _SID,
        "state": state,
        "devin_status": extra.pop("devin_status", "running"),
        "status_detail": extra.pop("status_detail", None),
        "session_url": f"https://app.devin.ai/sessions/{_BARE}",
        "pull_requests": pulls or [],
        "pr_url": (pulls or [{}])[0].get("url"),
        **extra,
    }
    return {"devin-cloud": cloud_tracker.ProviderObservation(True, True, None, {_SID: row}, complete=True)}


def _github_pr(state: str = "OPEN", url: str = _PR, head: str = "devin/1700000000-fix") -> dict[str, Any]:
    return {"branches": [{"name": head}], "prs": [{"head": head, "state": state, "url": url, "number": 42}]}


class TestRegistry:
    def test_register_normalizes_session_url_and_is_idempotent(self, tmp_path: Path):
        entry = cloud_tracker.register(
            tmp_path, provider="devin-cloud", task_id=f"https://app.devin.ai/sessions/{_BARE}", label="adopted"
        )
        assert entry["task_id"] == _SID
        assert entry["session_url"] == f"https://app.devin.ai/sessions/{_BARE}"
        again = cloud_tracker.register(tmp_path, provider="devin-cloud", task_id=_SID, label="again")
        assert again["id"] == entry["id"]
        assert len(cloud_tracker.load_registry(tmp_path)["entries"]) == 1

    def test_register_binds_repo(self, tmp_path: Path):
        entry = cloud_tracker.register(
            tmp_path, provider="devin-cloud", task_id=_SID, label="x", repo="https://github.com/owner/repo"
        )
        assert entry["repo"] == "owner/repo"
        assert "routine_id" not in entry and entry["source"] == "dispatch"

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"task_id": "../../etc"},
            {"task_id": "devin-zz-not-valid!"},
            {"task_id": _SID, "session_id": "devin-ffffffffffffffffffffffffffffffff"},
            {"task_id": _SID, "repo": "gitlab.com/o/r"},
            {"task_id": _SID, "routine_id": "trig_1"},
            {"task_id": _SID, "pr": "1"},
        ],
    )
    def test_register_rejects_unsafe_identity(self, tmp_path: Path, kwargs):
        with pytest.raises(ValueError):
            cloud_tracker.register(tmp_path, provider="devin-cloud", label="x", **kwargs)
        assert cloud_tracker.load_registry(tmp_path)["entries"] == []

    def test_devin_launch_metadata_requires_devin_provider(self, tmp_path: Path):
        with pytest.raises(ValueError):
            cloud_tracker.register(tmp_path, provider="cursor-cloud", task_id="a", label="x", devin_launch={})

    def test_adopt_by_session_id_or_branch(self, tmp_path: Path):
        entry = cloud_tracker.adopt(tmp_path, provider="devin-cloud", session_id=_BARE, task_id=None, branch=None)
        assert entry["task_id"] == _SID
        by_branch = cloud_tracker.adopt(tmp_path, provider="devin-cloud", branch="devin/1700-fix")
        assert by_branch["source"] == "adopt-branch" and by_branch["task_id"] is None


class TestStatus:
    def test_finished_session_with_matched_pr_is_ready_and_branch_not_orphaned(self, tmp_path: Path):
        cloud_tracker.register(tmp_path, provider="devin-cloud", task_id=_SID, label="x", repo="owner/repo")
        payload = cloud_tracker.status_payload(
            tmp_path,
            now=NOW,
            github=_github_pr(),
            provider_observations=_observed(
                "finished", pulls=[{"url": _PR, "state": "open"}], status_detail="finished"
            ),
        )
        [row] = payload["entries"]
        assert row["provider"] == "devin-cloud"
        assert row["classification"] == "ready-to-land"
        assert row["branch"] == "devin/1700000000-fix"
        assert row["pr_url"] == _PR and row["pr"]["url"] == _PR
        assert row["session_url"] == f"https://app.devin.ai/sessions/{_BARE}"
        assert row["status_detail"] == "finished"
        assert payload["sources"]["devin-cloud"]["wired"] is True

    def test_merged_pr_lands_session(self, tmp_path: Path):
        cloud_tracker.register(tmp_path, provider="devin-cloud", task_id=_SID, label="x")
        payload = cloud_tracker.status_payload(
            tmp_path,
            now=NOW,
            github=_github_pr("MERGED"),
            provider_observations=_observed("finished", pulls=[{"url": _PR, "state": "merged"}]),
        )
        assert payload["entries"][0]["classification"] == "landed"

    def test_pr_outside_bound_repo_is_not_trusted(self, tmp_path: Path):
        other = "https://github.com/evil/repo/pull/42"
        cloud_tracker.register(tmp_path, provider="devin-cloud", task_id=_SID, label="x", repo="owner/repo")
        payload = cloud_tracker.status_payload(
            tmp_path,
            now=NOW,
            github=_github_pr("MERGED", url=other),
            provider_observations=_observed("finished", pulls=[{"url": other, "state": "merged"}]),
        )
        row = next(r for r in payload["entries"] if r["provider"] == "devin-cloud" and r["task_id"] == _SID)
        assert row["classification"] != "landed"
        assert row["pr_url"] is None

    def test_bound_repo_branch_in_another_repo_is_not_evidence(self, tmp_path: Path):
        cloud_tracker.register(
            tmp_path, provider="devin-cloud", task_id=_SID, label="x", repo="owner/repo", branch="devin/1700000000-fix"
        )
        foreign = {
            "repo": "other/repo",
            "branches": [{"name": "devin/1700000000-fix"}],
            "prs": [],
            "branches_complete": True,
        }
        payload = cloud_tracker.status_payload(
            tmp_path, now=NOW, github=foreign, provider_observations=_observed("running")
        )
        row = payload["entries"][0]
        assert row["evidence"]["github"]["branch_exists"] is None

    def test_saved_secondary_pr_merge_lands_without_provider_key(self, tmp_path: Path):
        second = "https://github.com/owner/repo/pull/43"
        cloud_tracker.register(tmp_path, provider="devin-cloud", task_id=_SID, label="x", repo="owner/repo")
        registry = cloud_tracker.load_registry(tmp_path)
        registry["entries"][0]["pr_urls"] = [_PR, second]
        cloud_tracker.save_registry(tmp_path, registry)
        github = {
            "repo": "owner/repo",
            "branches": [],
            "prs": [
                {"head": "devin/1-a", "state": "CLOSED", "url": _PR, "number": 42},
                {"head": "devin/1-b", "state": "MERGED", "url": second, "number": 43},
            ],
        }
        row = cloud_tracker.status_payload(tmp_path, now=NOW, github=github)["entries"][0]
        assert row["classification"] == "landed"

    def test_unwired_devin_row_stays_pending(self, tmp_path: Path):
        cloud_tracker.register(tmp_path, provider="devin-cloud", task_id=_SID, label="x")
        payload = cloud_tracker.status_payload(tmp_path, now=NOW)
        row = payload["entries"][0]
        assert row["classification"] == "pending"
        assert row["evidence"]["provider"] == "unwired"
        assert payload["sources"]["devin-cloud"]["detail"].startswith("no DEVIN_API_KEY")

    def test_unregistered_devin_branch_is_an_orphan(self, tmp_path: Path):
        payload = cloud_tracker.status_payload(
            tmp_path, now=NOW, github={"branches": [{"name": "devin/9-x"}], "prs": []}
        )
        [row] = payload["entries"]
        assert row["provider"] == "devin-cloud" and row["classification"] == "orphaned"

    def test_existing_providers_status_is_unchanged_by_devin(self, tmp_path: Path):
        cloud_tracker.register(tmp_path, provider="cursor-cloud", task_id="agent-1", label="c")
        payload = cloud_tracker.status_payload(
            tmp_path, now=NOW, provider_tasks={"agent-1": {"state": "running"}}, cursor_wired=True
        )
        assert payload["entries"][0]["classification"] == "pending"
        assert payload["sources"]["cursor-cloud"]["wired"] is True
        assert "session_url" not in payload["entries"][0]


class TestObservationAndSync:
    def test_observe_provider_unconfigured_makes_no_request(self, tmp_path: Path):
        cloud_tracker.register(tmp_path, provider="devin-cloud", task_id=_SID, label="x")
        observation = cloud_tracker.observe_provider("devin-cloud", tmp_path)
        assert observation == cloud_tracker.ProviderObservation(False, False, "unconfigured", {})

    def test_observe_provider_details_includes_devin(self, tmp_path: Path, monkeypatch):
        monkeypatch.setattr(
            cloud_tracker,
            "_cursor_cloud_observation",
            lambda *a, **k: cloud_tracker.ProviderObservation(False, False, "unconfigured", {}),
        )
        observations, _ = cloud_tracker.observe_provider_details(tmp_path)
        assert set(observations) == {"cursor-cloud", "claude-cloud", "devin-cloud"}
        assert observations["devin-cloud"].reason == "unconfigured"

    def test_observe_provider_reads_only_registered_sessions(self, tmp_path: Path, monkeypatch):
        _configure(monkeypatch)
        cloud_tracker.register(tmp_path, provider="devin-cloud", task_id=_SID, label="x")
        cloud_tracker.register(tmp_path, provider="cursor-cloud", task_id="agent-1", label="c")
        seen: list[list[str]] = []

        def fake_observe(session_ids, **kwargs):
            seen.append(list(session_ids))
            return cloud_tracker.ProviderObservation(True, True, None, {}, complete=True)

        monkeypatch.setattr(devin_cloud, "observe", fake_observe)
        cloud_tracker.observe_provider("devin-cloud", tmp_path)
        assert seen == [[_SID]]

    def test_sync_renews_active_and_records_inventory(self, tmp_path: Path, monkeypatch):
        cloud_tracker.register(tmp_path, provider="devin-cloud", task_id=_SID, label="x", lease_holder="fence")
        calls: list[dict[str, Any]] = []
        monkeypatch.setattr(
            fleet_client,
            "renew_cloud",
            lambda lease_id, **kwargs: (
                calls.append({"lease_id": lease_id, **kwargs}) or fleet_client.CloudDecision(True, "ok")
            ),
        )
        payload = cloud_tracker.sync_payload(
            tmp_path,
            now=NOW,
            github={"branches": [], "prs": []},
            provider_observations=_observed("running", pulls=[{"url": _PR, "state": "open"}]),
            hub_leases=[{"lease_id": "lease-d", "provider_task_id": _SID}],
        )
        assert payload["counts"]["renewed"] == 1
        assert calls[0]["holder"] == "fence"
        entry = cloud_tracker.load_registry(tmp_path)["entries"][0]
        assert entry["last_seen_at"] and entry["pr_url"] == _PR
        assert payload["prs"] == [{"task_id": _SID, "pr_url": _PR}]

    @pytest.mark.parametrize("state", ["finished", "error", "failed", "interrupted"])
    def test_sync_releases_terminal_session_lease(self, tmp_path: Path, monkeypatch, state):
        cloud_tracker.register(tmp_path, provider="devin-cloud", task_id=_SID, label="x", lease_holder="fence")
        released: list[str] = []
        monkeypatch.setattr(
            fleet_client,
            "release_cloud",
            lambda lease_id, **kwargs: released.append(lease_id) or fleet_client.CloudDecision(True, "ok"),
        )
        payload = cloud_tracker.sync_payload(
            tmp_path,
            now=NOW,
            github={"branches": [], "prs": []},
            provider_observations=_observed(state),
            hub_leases=[{"lease_id": "lease-d", "provider_task_id": _SID}],
        )
        assert released == ["lease-d"] and payload["counts"]["released"] == 1


def _prompt_file(tmp_path: Path, text: str = "secret devin prompt") -> Path:
    path = tmp_path / "prompt.txt"
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    return path


def _launch_argv(tmp_path: Path, *extra: str, provider: str = "devin-cloud") -> list[str]:
    return [
        "run",
        "cloud",
        "launch",
        "--target",
        str(tmp_path),
        "--provider",
        provider,
        "--repo",
        "owner/repo",
        "--label",
        "devin-cli",
        "--prompt-file",
        str(_prompt_file(tmp_path)),
        "--json",
        *extra,
    ]


class TestCli:
    @pytest.fixture(autouse=True)
    def _portable_prompt_reader(self, monkeypatch):
        # The real reader fails closed without O_NOFOLLOW (Windows); it is covered in test_cloud_tracker.py.
        if not getattr(os, "O_NOFOLLOW", 0):
            monkeypatch.setattr(run_cloud, "_read_prompt_file", lambda path: path.read_text(encoding="utf-8"))

    def test_launch_devin_passes_options_and_omits_prompt_and_holder(self, tmp_path: Path, capsys, monkeypatch):
        _configure(monkeypatch)
        captured: dict[str, Any] = {}

        def fake_launch(config, **kwargs):
            captured["config"] = config
            captured.update(kwargs)
            return devin_cloud.LaunchResult(
                ok=True,
                agent_id=_SID,
                reason="ok",
                session_url=f"https://app.devin.ai/sessions/{_BARE}",
                launch_tag="brigade-launch-0123456789abcdef",
            )

        monkeypatch.setattr(devin_cloud, "launch_session", fake_launch)
        argv = _launch_argv(
            tmp_path, "--devin-title", "Fix it", "--devin-tag", "team-a", "--devin-tag", "x", "--max-acu-limit", "7"
        )
        assert cli.main(argv) == 0
        out = capsys.readouterr()
        payload = json.loads(out.out)
        assert payload["ok"] is True and payload["provider"] == "devin-cloud"
        assert payload["task_id"] == _SID and payload["run_id"] is None
        assert payload["session_url"] == f"https://app.devin.ai/sessions/{_BARE}"
        assert payload["launch_tag"] == "brigade-launch-0123456789abcdef"
        assert "secret devin prompt" not in out.out + out.err
        assert _KEY not in out.out + out.err and "holder" not in payload
        assert captured["config"].org_id == _ORG
        assert captured["prompt"] == "secret devin prompt"
        assert captured["title"] == "Fix it" and captured["tags"] == ["team-a", "x"]
        assert captured["max_acu_limit"] == 7 and captured["register_target"] == tmp_path

    def test_launch_devin_missing_env_makes_zero_provider_calls(self, tmp_path: Path, capsys, monkeypatch):
        calls: list[Any] = []
        monkeypatch.setattr(devin_cloud, "launch_session", lambda *a, **k: calls.append(a))
        assert cli.main(_launch_argv(tmp_path)) == 2
        payload = json.loads(capsys.readouterr().out)
        assert payload["reason"] == "missing-key" and payload["prompt_hash"].startswith("sha256:")
        assert calls == []

    @pytest.mark.parametrize(
        ("result", "expected"),
        [
            (
                devin_cloud.LaunchResult(ok=False, reason="uncertain", launch_tag="brigade-launch-0123456789abcdef"),
                ["launch_tag=brigade-launch-0123456789abcdef"],
            ),
            (
                devin_cloud.LaunchResult(
                    ok=False,
                    reason="bind-failed",
                    agent_id=_SID,
                    session_url=f"https://app.devin.ai/sessions/{_BARE}",
                    launch_tag="brigade-launch-0123456789abcdef",
                ),
                [
                    f"task_id={_SID}",
                    f"session_url=https://app.devin.ai/sessions/{_BARE}",
                    "launch_tag=brigade-launch-0123456789abcdef",
                ],
            ),
            (
                devin_cloud.LaunchResult(
                    ok=False, reason="tracking-failed", agent_id=_SID, launch_tag="brigade-launch-0123456789abcdef"
                ),
                [f"task_id={_SID}", "launch_tag=brigade-launch-0123456789abcdef"],
            ),
        ],
    )
    def test_launch_devin_text_failure_keeps_adoption_handles(
        self, tmp_path: Path, capsys, monkeypatch, result, expected
    ):
        _configure(monkeypatch)
        monkeypatch.setattr(devin_cloud, "launch_session", lambda config, **kwargs: result)
        assert cli.main(_launch_argv(tmp_path)[:-1]) == 1
        out = capsys.readouterr()
        lines = out.err.splitlines()
        assert lines[0] == f"error: {result.reason}"
        assert lines[-1].split() == expected
        assert "secret devin prompt" not in out.out + out.err and _KEY not in out.out + out.err

    def test_launch_devin_text_success_prints_session_url(self, tmp_path: Path, capsys, monkeypatch):
        _configure(monkeypatch)
        result = devin_cloud.LaunchResult(
            ok=True, agent_id=_SID, reason="ok", session_url=f"https://app.devin.ai/sessions/{_BARE}"
        )
        monkeypatch.setattr(devin_cloud, "launch_session", lambda config, **kwargs: result)
        assert cli.main(_launch_argv(tmp_path)[:-1]) == 0
        assert (
            capsys.readouterr().out.strip()
            == f"launched devin-cloud task={_SID} url=https://app.devin.ai/sessions/{_BARE}"
        )

    def test_launch_devin_rejects_a_tenth_user_tag(self, tmp_path: Path, capsys, monkeypatch):
        _configure(monkeypatch)
        calls: list[Any] = []
        monkeypatch.setattr(devin_cloud, "launch_session", lambda *a, **k: calls.append(a))
        tags = [arg for i in range(10) for arg in ("--devin-tag", f"t{i}")]
        assert cli.main(_launch_argv(tmp_path, *tags)) == 2
        assert json.loads(capsys.readouterr().out)["reason"] == "bad-tag" and calls == []

    def test_launch_devin_bad_config_is_reported(self, tmp_path: Path, capsys, monkeypatch):
        monkeypatch.setenv("DEVIN_API_KEY", _KEY)
        monkeypatch.setenv("DEVIN_ORG_ID", "nope")
        assert cli.main(_launch_argv(tmp_path)) == 2
        assert json.loads(capsys.readouterr().out)["reason"] == "bad-config"

    @pytest.mark.parametrize(
        ("extra", "reason"),
        [
            (("--devin-tag", "bad tag"), "bad-tag"),
            (("--max-acu-limit", "0"), "bad-max-acu-limit"),
            (("--devin-title", "x" * 121), "bad-title"),
            (("--auto-create-pr",), "unsupported-flag"),
            (("--branch", "main"), "unsupported-flag"),
        ],
    )
    def test_launch_devin_rejects_bad_options_before_reading_prompt(
        self, tmp_path: Path, capsys, monkeypatch, extra, reason
    ):
        _configure(monkeypatch)
        monkeypatch.setattr(
            "brigade.cli.run_cloud._read_prompt_file", lambda path: (_ for _ in ()).throw(AssertionError("read"))
        )
        assert cli.main(_launch_argv(tmp_path, *extra)) == 2
        assert json.loads(capsys.readouterr().out)["reason"] == reason

    def test_cursor_launch_rejects_devin_only_flags(self, tmp_path: Path, capsys, monkeypatch):
        monkeypatch.setenv("CURSOR_API_KEY", "cursor-key")
        calls: list[Any] = []
        monkeypatch.setattr(cursor_cloud, "launch_agent", lambda *a, **k: calls.append(a))
        assert cli.main(_launch_argv(tmp_path, "--max-acu-limit", "3", provider="cursor-cloud")) == 2
        assert json.loads(capsys.readouterr().out)["reason"] == "unsupported-flag"
        assert calls == []

    def test_register_and_adopt_devin_cli(self, tmp_path: Path, capsys):
        argv = ["run", "cloud", "register", "--target", str(tmp_path), "--provider", "devin-cloud"]
        assert cli.main([*argv, "--task-id", _BARE, "--label", "x", "--artifact-kind", "branch", "--json"]) == 0
        entry = json.loads(capsys.readouterr().out)
        assert entry["task_id"] == _SID and entry["expected_artifact"] == {"kind": "branch", "pattern": "devin/*"}
        adopt = ["run", "cloud", "adopt", "--target", str(tmp_path), "--provider", "devin-cloud"]
        assert cli.main([*adopt, "--task-id", "../bad", "--json"]) == 2
        assert "Devin task id" in capsys.readouterr().err

    def test_doctor_unconfigured_is_clean_and_makes_no_request(self, tmp_path: Path, capsys):
        rc = cli.main(["run", "cloud", "doctor", "--target", str(tmp_path), "--provider", "devin-cloud", "--json"])
        payload = json.loads(capsys.readouterr().out)
        assert rc == 1
        assert payload == {
            "ok": False,
            "provider": "devin-cloud",
            "configured": False,
            "reachable": False,
            "reason": "unconfigured",
        }

    def test_doctor_configured_probes_self_without_creating_sessions(self, tmp_path: Path, capsys, monkeypatch):
        _configure(monkeypatch)
        requests: list[Any] = []

        def opener(request, timeout=None):
            from unittest.mock import MagicMock

            requests.append(request)
            response = MagicMock()
            response.read.side_effect = io.BytesIO(
                json.dumps({"principal_type": "service_user", "org_id": _ORG}).encode()
            ).read
            return response

        monkeypatch.setattr(devin_cloud, "_default_opener", opener)
        rc = cli.main(["run", "cloud", "doctor", "--target", str(tmp_path), "--provider", "devin-cloud", "--json"])
        payload = json.loads(capsys.readouterr().out)
        assert rc == 0 and payload["ok"] is True and payload["configured"] is True
        assert [(r.get_method(), r.full_url) for r in requests] == [("GET", "https://api.devin.ai/v3/self")]

    def test_doctor_auth_failure_is_sanitized(self, tmp_path: Path, capsys, monkeypatch):
        from urllib import error as urllib_error

        _configure(monkeypatch)

        def opener(request, timeout=None):
            raise urllib_error.HTTPError(request.full_url, 401, "unauthorized", {}, None)

        monkeypatch.setattr(devin_cloud, "_default_opener", opener)
        rc = cli.main(["run", "cloud", "doctor", "--target", str(tmp_path), "--provider", "devin-cloud", "--json"])
        out = capsys.readouterr().out
        assert rc == 1 and json.loads(out)["reason"] == "auth-failure"
        assert _KEY not in out

    def test_canary_lists_registered_sessions(self, tmp_path: Path, capsys, monkeypatch):
        _configure(monkeypatch)
        monkeypatch.setattr(
            devin_cloud,
            "observe",
            lambda ids, **kwargs: cloud_tracker.ProviderObservation(
                True, True, None, {_SID: {"session_id": _SID, "state": "running"}}, complete=True
            ),
        )
        rc = cli.main(["run", "cloud", "canary", "--target", str(tmp_path), "--provider", "devin-cloud", "--json"])
        payload = json.loads(capsys.readouterr().out)
        assert rc == 0 and payload["task_count"] == 1 and payload["apply"] is False

    def test_canary_with_empty_registry_probes_credentials(self, tmp_path: Path, capsys, monkeypatch):
        _configure(monkeypatch)
        calls: list[dict[str, Any]] = []

        def fake_observe(ids, **kwargs):
            calls.append(kwargs)
            return cloud_tracker.ProviderObservation(True, False, "auth-failure", {}, complete=False)

        monkeypatch.setattr(devin_cloud, "observe", fake_observe)
        rc = cli.main(["run", "cloud", "canary", "--target", str(tmp_path), "--provider", "devin-cloud", "--json"])
        assert rc == 1 and json.loads(capsys.readouterr().out)["ok"] is False
        assert calls and calls[0].get("check_credentials") is True


def test_same_branch_pr_in_other_repo_does_not_land_bound_session(tmp_path: Path):
    cloud_tracker.register(
        tmp_path, provider="devin-cloud", task_id=_SID, label="x", repo="owner/repo", branch="devin/1-fix"
    )
    payload = cloud_tracker.status_payload(
        tmp_path,
        now=NOW,
        github=_github_pr("MERGED", url="https://github.com/other/repo/pull/42", head="devin/1-fix"),
        provider_observations=_observed("finished"),
    )
    row = next(r for r in payload["entries"] if r.get("task_id") == _SID)
    assert row["classification"] != "landed" and row["pr"] is None


def test_doctor_ignores_registered_inventory(tmp_path: Path, capsys, monkeypatch):
    _configure(monkeypatch)
    for index in range(3):
        cloud_tracker.register(tmp_path, provider="devin-cloud", task_id=f"devin-{index:032x}", label="x")
    probes: list[Any] = []

    def fake_observe(session_ids, **kwargs):
        probes.append((list(session_ids), kwargs))
        return cloud_tracker.ProviderObservation(True, True, None, {}, complete=True)

    monkeypatch.setattr(devin_cloud, "observe", fake_observe)
    rc = cli.main(["run", "cloud", "doctor", "--target", str(tmp_path), "--provider", "devin-cloud", "--json"])
    assert rc == 0 and json.loads(capsys.readouterr().out)["ok"] is True
    assert probes == [([], {"check_credentials": True})]


def test_register_devin_with_session_id_only(tmp_path: Path, capsys):
    argv = ["run", "cloud", "register", "--target", str(tmp_path), "--provider", "devin-cloud"]
    assert cli.main([*argv, "--session-id", f"https://app.devin.ai/sessions/{_BARE}", "--label", "x", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["task_id"] == _SID
    cursor = ["run", "cloud", "register", "--target", str(tmp_path), "--provider", "cursor-cloud"]
    assert cli.main([*cursor, "--session-id", "s-1", "--label", "x"]) == 2


def test_observe_github_keeps_trusted_devin_prs_with_any_head(tmp_path: Path, monkeypatch):
    entry = cloud_tracker.register(tmp_path, provider="devin-cloud", task_id=_SID, label="x", repo="owner/repo")
    registry = cloud_tracker.load_registry(tmp_path)
    registry["entries"][0]["pr_urls"] = ["https://github.com/owner/repo/pull/7"]
    cloud_tracker.save_registry(tmp_path, registry)
    assert entry["provider"] == "devin-cloud"

    def read(command, **kwargs):
        if command[1:3] == ["repo", "view"]:
            return 0, '{"nameWithOwner": "owner/repo"}', ""
        endpoint = command[-1]
        if "/branches?" in endpoint:
            return 0, "[]", ""
        if "state=open" in endpoint:
            rows = [
                {
                    "head": {"ref": "feature/renamed"},
                    "number": 7,
                    "state": "open",
                    "html_url": "https://github.com/owner/repo/pull/7",
                },
                {
                    "head": {"ref": "feature/unrelated"},
                    "number": 8,
                    "state": "open",
                    "html_url": "https://github.com/owner/repo/pull/8",
                },
            ]
            return 0, json.dumps(rows), ""
        return 0, "[]", ""

    monkeypatch.setattr(cloud_tracker, "_run_text", read)
    prs = _REAL_OBSERVE_GITHUB(tmp_path)["prs"]
    assert [row["url"] for row in prs] == ["https://github.com/owner/repo/pull/7"]
