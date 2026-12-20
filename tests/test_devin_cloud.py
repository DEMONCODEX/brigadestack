"""Tests for the Devin Cloud v3 session adapter. No test reaches the real Devin API."""

from __future__ import annotations

import errno
import io
import json
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock
from urllib import error as urllib_error

import pytest

from brigade import cloud_tracker, devin_cloud, fleet_client

_KEY = "cog_fake-devin-key-deadbeef"
_ORG = "org-abc123def456"
_SID = "devin-0123456789abcdef0123456789abcdef"
_BARE = _SID.removeprefix("devin-")
_PROMPT = "private devin prompt text"


def _config(base_url: str = "https://api.devin.ai") -> devin_cloud.DevinConfig:
    return devin_cloud.DevinConfig(api_key=_KEY, org_id=_ORG, base_url=base_url)


def _session(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "session_id": _SID,
        "url": f"https://app.devin.ai/sessions/{_BARE}",
        "status": "running",
        "status_detail": "working",
        "tags": [],
        "org_id": _ORG,
        "created_at": 1700000000,
        "updated_at": 1700000100,
        "acus_consumed": 1.5,
        "pull_requests": [],
    }
    body.update(overrides)
    return body


def _raw_response(data: bytes) -> MagicMock:
    response = MagicMock()
    response.read.side_effect = io.BytesIO(data).read
    return response


def _json_response(body: object) -> MagicMock:
    return _raw_response(json.dumps(body).encode("utf-8"))


_SELF = {"principal_type": "service_user", "org_id": _ORG, "service_user_id": "su-1", "service_user_name": "brigade"}


def _http_error(code: int, body: str = '{"detail": "echo private devin prompt text cog_fake"}'):
    err = urllib_error.HTTPError("https://api.devin.ai/v3", code, "err", {}, None)
    err.read = lambda *a: body.encode()  # type: ignore[method-assign]
    return err


class FakeOpener:
    def __init__(self, responses: list[Any]):
        self.responses = list(responses)
        self.calls: list[Any] = []

    def __call__(self, request, timeout=None):
        self.calls.append(request)
        response = self.responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response


def _grant_lease(monkeypatch) -> dict[str, list[Any]]:
    calls: dict[str, list[Any]] = {"admit": [], "bind": [], "release": []}

    def admit(*args, **kwargs):
        calls["admit"].append((args, kwargs))
        return fleet_client.CloudDecision(True, "ok", lease={"lease_id": "lease-1"}, holder="holder-1")

    def bind(*args, **kwargs):
        calls["bind"].append((args, kwargs))
        return fleet_client.CloudDecision(True, "ok")

    def release(*args, **kwargs):
        calls["release"].append((args, kwargs))
        return fleet_client.CloudDecision(True, "ok")

    monkeypatch.setattr(fleet_client, "admit_cloud", admit)
    monkeypatch.setattr(fleet_client, "bind_cloud", bind)
    monkeypatch.setattr(fleet_client, "release_cloud", release)
    return calls


class TestConfig:
    def test_unset_credentials_are_unconfigured(self):
        assert devin_cloud.load_config({}) is None
        assert devin_cloud.load_config({"DEVIN_API_KEY": _KEY}) is None
        assert devin_cloud.load_config({"DEVIN_ORG_ID": _ORG}) is None
        assert devin_cloud.configured({}) is False

    def test_valid_config_defaults_base_url_and_hides_key_in_repr(self):
        config = devin_cloud.load_config({"DEVIN_API_KEY": _KEY, "DEVIN_ORG_ID": _ORG})
        assert config == devin_cloud.DevinConfig(api_key=_KEY, org_id=_ORG, base_url="https://api.devin.ai")
        assert _KEY not in repr(config)

    @pytest.mark.parametrize(
        ("base", "expected"),
        [
            ("https://api.devin.ai/", "https://api.devin.ai"),
            ("http://127.0.0.1:8123", "http://127.0.0.1:8123"),
            ("http://localhost:9", "http://localhost:9"),
        ],
    )
    def test_base_url_override(self, base, expected):
        env = {"DEVIN_API_KEY": _KEY, "DEVIN_ORG_ID": _ORG, "DEVIN_API_BASE_URL": base}
        assert devin_cloud.load_config(env).base_url == expected

    @pytest.mark.parametrize(
        "env",
        [
            {"DEVIN_API_KEY": _KEY, "DEVIN_ORG_ID": "abc123"},
            {"DEVIN_API_KEY": _KEY, "DEVIN_ORG_ID": "org-../x"},
            {"DEVIN_API_KEY": "has space", "DEVIN_ORG_ID": _ORG},
            {"DEVIN_API_KEY": _KEY, "DEVIN_ORG_ID": _ORG, "DEVIN_API_BASE_URL": "http://api.devin.ai"},
            {"DEVIN_API_KEY": _KEY, "DEVIN_ORG_ID": _ORG, "DEVIN_API_BASE_URL": "https://u:p" + "@" + "api.devin.ai"},
            {"DEVIN_API_KEY": _KEY, "DEVIN_ORG_ID": _ORG, "DEVIN_API_BASE_URL": "https://api.devin.ai/v3"},
            {"DEVIN_API_KEY": _KEY, "DEVIN_ORG_ID": _ORG, "DEVIN_API_BASE_URL": "ftp://api.devin.ai"},
        ],
    )
    def test_malformed_config_raises_sanitized_bad_config(self, env):
        with pytest.raises(devin_cloud.DevinCloudError) as exc_info:
            devin_cloud.load_config(env)
        assert exc_info.value.reason == "bad-config"
        assert _KEY not in str(exc_info.value)


class TestValidation:
    @pytest.mark.parametrize(
        "raw", [_SID, _BARE, f"https://app.devin.ai/sessions/{_BARE}", f"https://app.devin.ai/sessions/{_SID}/"]
    )
    def test_session_id_forms_normalize(self, raw):
        assert devin_cloud.normalize_session_id(raw) == _SID

    @pytest.mark.parametrize(
        "raw",
        [
            None,
            "",
            "devin-",
            "devin-../../x",
            "abc",
            f"https://evil.example/sessions/{_BARE}",
            f"http://app.devin.ai/sessions/{_BARE}",
            "DEVIN-UPPER123",
        ],
    )
    def test_unsafe_session_ids_rejected(self, raw):
        assert devin_cloud.normalize_session_id(raw) is None

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("owner/repo", "owner/repo"),
            ("https://github.com/owner/repo", "owner/repo"),
            ("https://github.com/o/r/", "o/r"),
        ],
    )
    def test_repo_forms(self, raw, expected):
        assert devin_cloud.normalize_repo(raw) == expected

    @pytest.mark.parametrize(
        "raw",
        [
            "http://github.com/o/r",
            "https://gitlab.com/o/r",
            "o/r/x",
            "o",
            "../r",
            "o/r.git",
            "https://github.com/o/r?x=1",
            None,
        ],
    )
    def test_unsafe_repos_rejected(self, raw):
        assert devin_cloud.normalize_repo(raw) is None

    def test_pr_url_must_be_canonical_and_bound(self):
        good = "https://github.com/owner/repo/pull/12"
        assert devin_cloud.safe_pr_url(good) == good
        assert devin_cloud.safe_pr_url(good, repo="owner/repo") == good
        assert devin_cloud.safe_pr_url(good, repo="other/repo") is None
        for bad in (
            "http://github.com/owner/repo/pull/12",
            "https://github.com.evil/owner/repo/pull/12",
            "https://github.com/owner/repo/pull/12?token=x",
            "https://github.com/owner/repo/pull/0",
            "https://s3.amazonaws.com/presigned?X-Amz-Signature=abc",
        ):
            assert devin_cloud.safe_pr_url(bad) is None

    def test_launch_input_bounds(self):
        with pytest.raises(ValueError, match="bad-title"):
            devin_cloud.validate_title("x" * 121)
        with pytest.raises(ValueError, match="bad-title"):
            devin_cloud.validate_title("line\nbreak")
        with pytest.raises(ValueError, match="bad-tag"):
            devin_cloud.validate_tags(["bad tag"])
        with pytest.raises(ValueError, match="bad-tag"):
            devin_cloud.validate_tags([f"t{i}" for i in range(11)])
        assert len(devin_cloud.validate_tags([f"t{i}" for i in range(10)])) == 10
        with pytest.raises(ValueError, match="bad-tag"):
            devin_cloud.validate_tags([f"t{i}" for i in range(10)], user=True)
        with pytest.raises(ValueError, match="bad-tag"):
            devin_cloud.validate_tags(["brigade-launch-0123456789abcdef"], user=True)
        for bad in (0, -1, True, 10_001, "5"):
            with pytest.raises(ValueError, match="bad-max-acu-limit"):
                devin_cloud.validate_max_acu_limit(bad)
        with pytest.raises(ValueError, match="bad-prompt"):
            devin_cloud.build_create_body(prompt="   ", repo="o/r")
        with pytest.raises(ValueError, match="bad-prompt"):
            devin_cloud.build_create_body(prompt="x" * (64 * 1024 + 1), repo="o/r")


class TestStates:
    @pytest.mark.parametrize(
        ("status", "detail", "state", "active", "terminal"),
        [
            ("new", None, "creating", True, False),
            ("claimed", None, "claimed", True, False),
            ("resuming", None, "running", True, False),
            ("running", "working", "running", True, False),
            ("running", "waiting_for_user", "running", True, False),
            ("running", "finished", "finished", False, True),
            ("exit", None, "finished", False, True),
            ("error", None, "error", False, True),
            ("suspended", "inactivity", "interrupted", False, True),
            ("suspended", "out_of_credits", "failed", False, True),
            ("suspended", "error", "error", False, True),
            ("mystery", None, None, False, False),
            (None, None, None, False, False),
        ],
    )
    def test_status_normalization(self, status, detail, state, active, terminal):
        normalized = devin_cloud.normalize_state(status, detail)
        assert normalized == state
        assert devin_cloud.is_active_state(normalized) is active
        assert devin_cloud.is_terminal_state(normalized) is terminal
        assert cloud_tracker.is_active_state(normalized) is active
        assert cloud_tracker.is_terminal_state(normalized) is terminal


class TestReads:
    def test_get_session_sends_bearer_and_sanitizes(self):
        opener = FakeOpener(
            [
                _json_response(
                    _session(
                        status="exit",
                        title="private title",
                        structured_output={"secret": "x"},
                        pull_requests=[
                            {"pr_url": "https://github.com/owner/repo/pull/7", "pr_state": "open"},
                            {"pr_url": "https://evil.example/owner/repo/pull/8", "pr_state": "open"},
                            "junk",
                        ],
                    )
                )
            ]
        )
        row = devin_cloud.get_session(_config(), _BARE, opener=opener)
        request = opener.calls[0]
        assert request.full_url == f"https://api.devin.ai/v3/organizations/{_ORG}/sessions/{_SID}"
        assert request.get_header("Authorization") == f"Bearer {_KEY}"
        assert row["session_id"] == _SID
        assert row["state"] == "finished"
        assert row["session_url"] == f"https://app.devin.ai/sessions/{_BARE}"
        assert row["pull_requests"] == [{"url": "https://github.com/owner/repo/pull/7", "state": "open"}]
        assert row["pr_url"] == "https://github.com/owner/repo/pull/7"
        assert "private title" not in json.dumps(row)
        assert "structured_output" not in row

    def test_untrusted_session_url_is_dropped(self):
        opener = FakeOpener([_json_response(_session(url="https://evil.example/sessions/x?sig=abc"))])
        assert devin_cloud.get_session(_config(), _SID, opener=opener)["session_url"] is None

    @pytest.mark.parametrize(
        "body", [b"not json", b"[1, 2]", json.dumps({"status": "running"}).encode(), b"x" * (256 * 1024 + 1)]
    )
    def test_malformed_or_missing_responses_raise_bad_response(self, body):
        with pytest.raises(devin_cloud.DevinCloudError) as exc_info:
            devin_cloud.get_session(_config(), _SID, opener=FakeOpener([_raw_response(body)]))
        assert exc_info.value.reason == "bad-response"
        assert exc_info.value.__cause__ is None
        if body == b"not json":
            assert exc_info.value.__suppress_context__

    def test_slow_drip_response_obeys_the_total_deadline(self, monkeypatch):
        clock = [1000.0]
        monkeypatch.setattr(devin_cloud.time, "monotonic", lambda: clock[0])
        response = MagicMock()

        def drip(size):
            clock[0] += 4.0
            return b" "

        response.read.side_effect = drip
        with pytest.raises(devin_cloud.DevinCloudError) as exc_info:
            devin_cloud.get_session(_config(), _SID, deadline=10.0, opener=FakeOpener([response]))
        assert exc_info.value.reason == "transport-failure"
        assert response.read.call_count == 3

    @pytest.mark.parametrize("stage", ["headers", "body"])
    def test_real_slow_trickle_server_obeys_the_total_deadline(self, stage):
        stop = threading.Event()

        class SlowHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def _trickle(self, data: bytes) -> None:
                for byte in data:
                    if stop.wait(0.2):
                        return
                    self.wfile.write(bytes([byte]))
                    self.wfile.flush()

            def do_GET(self):  # noqa: N802
                try:
                    self.wfile.write(b"HTTP/1.1 200 OK\r\n")
                    self.wfile.flush()
                    headers = b"Content-Type: application/json\r\nContent-Length: 32\r\n\r\n"
                    if stage == "headers":
                        self._trickle(headers)
                    else:
                        self.wfile.write(headers)
                        self.wfile.flush()
                        self._trickle(b" " * 32)
                except OSError:
                    return

        server = ThreadingHTTPServer(("127.0.0.1", 0), SlowHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        deadline = 0.35
        started = time.monotonic()
        try:
            with pytest.raises(devin_cloud.DevinCloudError) as exc_info:
                devin_cloud.get_session(_config(base), _SID, deadline=deadline)
            elapsed = time.monotonic() - started
        finally:
            stop.set()
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        assert exc_info.value.reason == "transport-failure"
        assert deadline * 0.6 <= elapsed < 3.0

    def test_mismatched_session_id_is_rejected(self):
        other = _session(session_id="devin-ffffffffffffffffffffffffffffffff")
        with pytest.raises(devin_cloud.DevinCloudError):
            devin_cloud.get_session(_config(), _SID, opener=FakeOpener([_json_response(other)]))

    @pytest.mark.parametrize(
        ("code", "reason"),
        [
            (401, "auth-failure"),
            (403, "auth-failure"),
            (404, "not-found"),
            (429, "rate-limited"),
            (500, "provider-error"),
        ],
    )
    def test_http_errors_are_sanitized(self, code, reason):
        with pytest.raises(devin_cloud.DevinCloudError) as exc_info:
            devin_cloud.get_session(_config(), _SID, opener=FakeOpener([_http_error(code)]))
        assert exc_info.value.reason == reason
        text = str(exc_info.value) + repr(exc_info.value.__cause__) + repr(exc_info.value.__context__)
        for secret in (_KEY, "Bearer", "private devin prompt", "detail"):
            assert secret not in text

    def test_transport_error_is_sanitized(self):
        with pytest.raises(devin_cloud.DevinCloudError) as exc_info:
            devin_cloud.get_session(_config(), _SID, opener=FakeOpener([urllib_error.URLError("dns cog_fake")]))
        assert exc_info.value.reason == "transport-failure"
        assert "cog_fake" not in str(exc_info.value)

    def test_invalid_session_id_makes_no_request(self):
        opener = FakeOpener([])
        with pytest.raises(devin_cloud.DevinCloudError) as exc_info:
            devin_cloud.get_session(_config(), "../../self", opener=opener)
        assert exc_info.value.reason == "bad-session-id"
        assert opener.calls == []


class TestLaunch:
    def test_launch_posts_payload_binds_and_registers_without_prompt(self, tmp_path: Path, monkeypatch):
        calls = _grant_lease(monkeypatch)
        opener = FakeOpener(
            [
                _json_response(
                    {"session_id": _SID, "url": f"https://app.devin.ai/sessions/{_BARE}", "is_new_session": True}
                )
            ]
        )
        result = devin_cloud.launch_session(
            _config(),
            repo="https://github.com/owner/repo",
            prompt=_PROMPT,
            title="Fix flaky test",
            tags=["team-a", "team-a"],
            max_acu_limit=5,
            opener=opener,
            register_target=tmp_path,
            label="devin-launch",
        )
        assert result.ok and result.reason == "ok"
        assert result.agent_id == _SID
        assert result.session_url == f"https://app.devin.ai/sessions/{_BARE}"
        request = opener.calls[0]
        assert request.full_url == f"https://api.devin.ai/v3/organizations/{_ORG}/sessions"
        assert request.get_method() == "POST"
        body = json.loads(request.data)
        assert body["prompt"] == _PROMPT
        assert body["repos"] == ["owner/repo"]
        assert body["title"] == "Fix flaky test"
        assert body["max_acu_limit"] == 5
        assert body["tags"][0] == "team-a" and body["tags"][1] == result.launch_tag
        assert result.launch_tag.startswith("brigade-launch-") and len(body["tags"]) == 2
        assert "idempotent" not in body
        admit_args, admit_kwargs = calls["admit"][0]
        assert admit_args == ("devin-cloud",)
        assert admit_kwargs["repo"] == "https://github.com/owner/repo"
        assert _PROMPT not in json.dumps(admit_kwargs)
        assert calls["bind"][0][1]["provider_task_id"] == _SID
        assert calls["bind"][0][1]["ttl_seconds"] == fleet_client.CLOUD_BOUND_TTL_SECONDS
        assert calls["release"] == []
        raw_registry = cloud_tracker.registry_path(tmp_path).read_text(encoding="utf-8")
        assert _PROMPT not in raw_registry and _KEY not in raw_registry
        entry = cloud_tracker.load_registry(tmp_path)["entries"][0]
        assert entry["provider"] == "devin-cloud"
        assert entry["task_id"] == _SID
        assert entry["repo"] == "owner/repo"
        assert entry["launch_tag"] == result.launch_tag
        assert entry["lease_holder"] == "holder-1"
        assert entry["prompt_hash"] == cloud_tracker.prompt_hash(_PROMPT)
        assert _PROMPT not in repr(result)

    def test_launch_without_options_sends_prompt_repos_and_launch_tag_only(self, monkeypatch):
        _grant_lease(monkeypatch)
        opener = FakeOpener([_json_response({"session_id": _SID, "url": "https://evil.example/x"})])
        result = devin_cloud.launch_session(_config(), repo="owner/repo", prompt=_PROMPT, opener=opener)
        assert result.ok and result.session_url is None
        assert set(json.loads(opener.calls[0].data)) == {"prompt", "repos", "tags"}

    @pytest.mark.parametrize(
        ("kwargs", "reason"),
        [
            ({"repo": "gitlab.com/o/r"}, "bad-repo"),
            ({"title": "x" * 200}, "bad-title"),
            ({"tags": ["no spaces allowed"]}, "bad-tag"),
            ({"max_acu_limit": 0}, "bad-max-acu-limit"),
            ({"prompt": ""}, "bad-prompt"),
        ],
    )
    def test_invalid_inputs_make_no_hub_or_provider_call(self, monkeypatch, kwargs, reason):
        calls = _grant_lease(monkeypatch)
        opener = FakeOpener([])
        launch = {"repo": "owner/repo", "prompt": _PROMPT, **kwargs}
        result = devin_cloud.launch_session(_config(), opener=opener, **launch)
        assert result == devin_cloud.LaunchResult(ok=False, reason=reason)
        assert calls["admit"] == [] and opener.calls == []

    def test_admission_denial_makes_zero_provider_calls(self, monkeypatch):
        monkeypatch.setattr(fleet_client, "admit_cloud", lambda *a, **k: fleet_client.CloudDecision(False, "refused"))
        opener = FakeOpener([])
        result = devin_cloud.launch_session(_config(), repo="owner/repo", prompt=_PROMPT, opener=opener)
        assert result.reason == "refused" and opener.calls == []

    @pytest.mark.parametrize("code", [400, 401, 422, 429, 500])
    def test_http_refusal_releases_unbound_lease(self, monkeypatch, code):
        calls = _grant_lease(monkeypatch)
        result = devin_cloud.launch_session(
            _config(), repo="owner/repo", prompt=_PROMPT, opener=FakeOpener([_http_error(code)])
        )
        assert result.ok is False and result.reason == "submit-failed"
        assert calls["release"][0][1]["state"] == "submit-failed"
        assert calls["bind"] == []
        assert _PROMPT not in repr(result) and _KEY not in repr(result)

    @pytest.mark.parametrize(
        "response",
        [urllib_error.URLError("timeout"), TimeoutError(), OSError("reset"), "malformed", {"url": "x"}],
    )
    def test_ambiguous_outcome_holds_lease_and_reports_launch_tag(self, monkeypatch, response):
        calls = _grant_lease(monkeypatch)
        if response == "malformed":
            response = _raw_response(b"<html>")
        elif isinstance(response, dict):
            response = _json_response(response)
        result = devin_cloud.launch_session(_config(), repo="owner/repo", prompt=_PROMPT, opener=FakeOpener([response]))
        assert result.reason == "uncertain"
        assert result.launch_tag and result.launch_tag.startswith("brigade-launch-")
        assert calls["release"] == [] and calls["bind"] == []

    def test_bind_failure_keeps_lease_and_reports_session(self, monkeypatch):
        calls = _grant_lease(monkeypatch)
        monkeypatch.setattr(fleet_client, "bind_cloud", lambda *a, **k: fleet_client.CloudDecision(False, "refused"))
        result = devin_cloud.launch_session(
            _config(),
            repo="owner/repo",
            prompt=_PROMPT,
            opener=FakeOpener([_json_response({"session_id": _SID, "url": ""})]),
        )
        assert result.reason == "bind-failed" and result.agent_id == _SID
        assert calls["release"] == []


class TestLifecycleHelpers:
    def test_send_message_posts_bounded_message(self):
        opener = FakeOpener([_json_response(_session(status="resuming"))])
        row = devin_cloud.send_message(_config(), _SID, "please rebase", opener=opener)
        assert opener.calls[0].full_url.endswith(f"/sessions/{_SID}/messages")
        assert json.loads(opener.calls[0].data) == {"message": "please rebase"}
        assert row["state"] == "running"

    def test_send_message_rejects_empty_or_oversized_without_echo(self):
        opener = FakeOpener([])
        for message in ("", "x" * (16 * 1024 + 1)):
            with pytest.raises(devin_cloud.DevinCloudError) as exc_info:
                devin_cloud.send_message(_config(), _SID, message, opener=opener)
            assert exc_info.value.reason == "bad-message"
            assert "xxxx" not in str(exc_info.value)
        assert opener.calls == []

    def test_send_message_error_hides_message(self):
        with pytest.raises(devin_cloud.DevinCloudError) as exc_info:
            devin_cloud.send_message(_config(), _SID, "private follow-up", opener=FakeOpener([_http_error(409)]))
        assert "private follow-up" not in str(exc_info.value)

    @pytest.mark.parametrize(
        "payload", [_session(session_id="devin-ffffffffffffffffffffffffffffffff"), {"session_id": "../x"}]
    )
    def test_lifecycle_helpers_reject_another_session(self, payload):
        for call in (
            lambda opener: devin_cloud.send_message(_config(), _SID, "hi", opener=opener),
            lambda opener: devin_cloud.archive_session(_config(), _SID, opener=opener),
        ):
            with pytest.raises(devin_cloud.DevinCloudError) as exc_info:
                call(FakeOpener([_json_response(payload)]))
            assert exc_info.value.reason == "bad-response"

    def test_archive_session(self):
        opener = FakeOpener(
            [_json_response(_session(status="suspended", status_detail="user_request", is_archived=True))]
        )
        row = devin_cloud.archive_session(_config(), _SID, opener=opener)
        assert opener.calls[0].full_url.endswith(f"/sessions/{_SID}/archive")
        assert opener.calls[0].get_method() == "POST"
        assert row["is_archived"] is True and row["state"] == "interrupted"


class TestObserve:
    def test_unconfigured_makes_no_request(self, monkeypatch):
        monkeypatch.delenv("DEVIN_API_KEY", raising=False)
        monkeypatch.delenv("DEVIN_ORG_ID", raising=False)
        opener = FakeOpener([])
        observation = devin_cloud.observe([_SID], opener=opener)
        assert observation == devin_cloud.ProviderObservation(False, False, "unconfigured", {})
        assert opener.calls == []

    def test_bad_config_reports_reason(self, monkeypatch):
        monkeypatch.setenv("DEVIN_API_KEY", _KEY)
        monkeypatch.setenv("DEVIN_ORG_ID", "not-an-org")
        observation = devin_cloud.observe([_SID], opener=FakeOpener([]))
        assert observation.reason == "bad-config" and observation.configured is False

    def test_no_registered_sessions_makes_no_request(self):
        opener = FakeOpener([])
        observation = devin_cloud.observe([], config=_config(), opener=opener)
        assert observation == devin_cloud.ProviderObservation(True, True, None, {}, complete=True)
        assert opener.calls == []

    def test_registered_sessions_are_read_and_404_counts_as_absent(self):
        gone = "devin-ffffffffffffffffffffffffffffffff"
        opener = FakeOpener([_json_response(_session()), _http_error(404)])
        observation = devin_cloud.observe([_SID, gone, _SID, "../bad"], config=_config(), opener=opener)
        assert set(observation.tasks) == {_SID}
        assert observation.complete is True and observation.reason is None
        assert len(opener.calls) == 2

    def test_auth_failure_is_unreachable(self):
        observation = devin_cloud.observe([_SID], config=_config(), opener=FakeOpener([_http_error(401)]))
        assert (observation.configured, observation.reachable, observation.reason) == (True, False, "auth-failure")

    def test_partial_failure_is_incomplete(self):
        other = "devin-ffffffffffffffffffffffffffffffff"
        opener = FakeOpener([_json_response(_session()), _http_error(500)])
        observation = devin_cloud.observe([_SID, other], config=_config(), opener=opener)
        assert set(observation.tasks) == {_SID}
        assert observation.complete is False and observation.reason == "provider-error"

    def test_probe_checks_self_and_org(self):
        opener = FakeOpener([_json_response(_SELF)])
        observation = devin_cloud.observe([], config=_config(), check_credentials=True, opener=opener)
        assert observation.reason is None and opener.calls[0].full_url == "https://api.devin.ai/v3/self"
        assert opener.calls[0].get_method() == "GET"
        mismatch = FakeOpener([_json_response({**_SELF, "org_id": "org-other"})])
        assert (
            devin_cloud.observe([], config=_config(), check_credentials=True, opener=mismatch).reason == "org-mismatch"
        )

    @pytest.mark.parametrize(
        ("payload", "reason"),
        [
            ({"principal_type": "service_user"}, "org-mismatch"),
            ({"principal_type": "service_user", "org_id": None}, "org-mismatch"),
            ({"principal_type": "service_user", "org_id": ""}, "org-mismatch"),
            ({"principal_type": "pat_user", "org_id": _ORG}, "org-mismatch"),
            ({"principal_type": "pat_user", "devin_sessions_org_id": None}, "org-mismatch"),
            ({"principal_type": "pat_user", "devin_sessions_org_id": _ORG}, None),
            ({"org_id": _ORG}, "bad-response"),
            ({}, "bad-response"),
            ({"principal_type": "devin_brain", "org_id": _ORG}, "bad-response"),
        ],
    )
    def test_probe_requires_an_exact_org_for_the_principal(self, payload, reason):
        assert devin_cloud.probe(_config(), opener=FakeOpener([_json_response(payload)])) == reason


class _FakeDevinHandler(BaseHTTPRequestHandler):
    requests: list[dict[str, Any]] = []

    def log_message(self, *args):  # noqa: D401 - silence test server logs
        return

    def _reply(self, code: int, body: object) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        type(self).requests.append({"method": "GET", "path": self.path, "auth": self.headers.get("Authorization")})
        if self.path == "/v3/self":
            self._reply(200, _SELF)
        elif self.path == f"/v3/organizations/{_ORG}/sessions/{_SID}":
            self._reply(200, _session(status="running", status_detail="finished"))
        else:
            self._reply(404, {"detail": "nope"})

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        type(self).requests.append({"method": "POST", "path": self.path, "body": body})
        if body.get("prompt") == "reject me":
            self._reply(422, {"detail": f"bad prompt: {body['prompt']}"})
        else:
            self._reply(200, {"session_id": _SID, "url": f"https://app.devin.ai/sessions/{_BARE}"})


@pytest.fixture
def fake_devin(monkeypatch):
    _FakeDevinHandler.requests = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeDevinHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    monkeypatch.setenv("DEVIN_API_KEY", _KEY)
    monkeypatch.setenv("DEVIN_ORG_ID", _ORG)
    monkeypatch.setenv("DEVIN_API_BASE_URL", base)
    try:
        yield _FakeDevinHandler.requests
    finally:
        server.shutdown()
        server.server_close()


def test_fake_server_round_trip_through_real_urllib(fake_devin, monkeypatch, tmp_path: Path):
    _grant_lease(monkeypatch)
    config = devin_cloud.load_config()
    assert devin_cloud.probe(config) is None
    result = devin_cloud.launch_session(
        config, repo="owner/repo", prompt=_PROMPT, register_target=tmp_path, label="srv"
    )
    assert result.ok and result.agent_id == _SID
    observation = cloud_tracker.observe_provider("devin-cloud", tmp_path)
    assert observation.tasks[_SID]["state"] == "finished"
    assert fake_devin[0]["auth"] == f"Bearer {_KEY}"
    assert fake_devin[1]["body"]["prompt"] == _PROMPT


def test_fake_server_rejection_is_sanitized(fake_devin, monkeypatch):
    calls = _grant_lease(monkeypatch)
    result = devin_cloud.launch_session(devin_cloud.load_config(), repo="owner/repo", prompt="reject me")
    assert result.reason == "submit-failed" and calls["release"]
    assert "reject me" not in repr(result)


def test_socket_creation_failure_falls_through_to_next_address(fake_devin, monkeypatch):
    config = devin_cloud.load_config()
    port = urllib.parse.urlsplit(config.base_url).port
    assert port is not None
    infos = [
        (socket.AF_INET6, socket.SOCK_STREAM, 0, "", ("::1", port, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", port)),
    ]
    real_socket = socket.socket
    families: list[int] = []

    def fake_socket(family, *args, **kwargs):
        families.append(family)
        if family == socket.AF_INET6:
            raise OSError(errno.EAFNOSUPPORT, "address family not supported")
        return real_socket(family, *args, **kwargs)

    with monkeypatch.context() as patcher:
        patcher.setattr(devin_cloud, "_lookup", lambda *args, **kwargs: infos)
        patcher.setattr(devin_cloud.socket, "socket", fake_socket)
        row = devin_cloud.get_session(config, _SID, deadline=2.0)
    assert row["session_id"] == _SID
    assert families[:2] == [socket.AF_INET6, socket.AF_INET]


def test_truncated_create_response_holds_lease(monkeypatch):
    import http.client

    calls = _grant_lease(monkeypatch)
    response = MagicMock()
    response.read.side_effect = http.client.IncompleteRead(b'{"session_id"', 40)
    result = devin_cloud.launch_session(_config(), repo="owner/repo", prompt=_PROMPT, opener=FakeOpener([response]))
    assert result.reason == "uncertain"
    assert calls["release"] == []


def test_real_same_origin_redirect_keeps_bearer():
    seen: list[tuple[str, str | None]] = []
    session_path = f"/v3/organizations/{_ORG}/sessions/{_SID}"

    class RedirectHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):  # noqa: N802
            seen.append((self.path, self.headers.get("Authorization")))
            if self.path == session_path:
                self.send_response(302)
                self.send_header("Location", "/moved")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif self.path == "/moved":
                body = json.dumps(_session()).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        row = devin_cloud.get_session(_config(base), _SID, deadline=2.0)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert row["session_id"] == _SID
    assert seen == [(session_path, f"Bearer {_KEY}"), ("/moved", f"Bearer {_KEY}")]


def test_real_cross_origin_redirect_is_not_followed():
    evil_seen: list[str] = []

    class EvilHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):  # noqa: N802
            evil_seen.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    class RedirectHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):  # noqa: N802
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{evil_port}/steal")
            self.send_header("Content-Length", "0")
            self.end_headers()

    evil = ThreadingHTTPServer(("127.0.0.1", 0), EvilHandler)
    evil_port = evil.server_address[1]
    evil_thread = threading.Thread(target=evil.serve_forever, daemon=True)
    evil_thread.start()
    redirect = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    redirect_thread = threading.Thread(target=redirect.serve_forever, daemon=True)
    redirect_thread.start()
    base = f"http://127.0.0.1:{redirect.server_address[1]}"
    try:
        with pytest.raises(devin_cloud.DevinCloudError) as exc_info:
            devin_cloud.get_session(_config(base), _SID, deadline=2.0)
    finally:
        redirect.shutdown()
        redirect.server_close()
        redirect_thread.join(timeout=5)
        evil.shutdown()
        evil.server_close()
        evil_thread.join(timeout=5)
    assert exc_info.value.reason == "provider-error"
    assert evil_seen == []
