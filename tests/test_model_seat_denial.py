"""Offline local worker model-seat denials, distinct from cloud admission."""

import pytest

from brigade import fleet_client, fleet_client_cloud

NODE = "11111111-1111-4111-8111-111111111111"
SEAT = "cursor_grok"
MODEL = "cursor-grok-4.6-high-fast"
PRIVATE_RESPONSE = "private-response-must-not-appear\nBearer fake-secret"


@pytest.fixture
def offline_client(monkeypatch):
    monkeypatch.setattr(
        fleet_client_cloud,
        "load_fleet_config",
        lambda: {"hub_url": "https://hub.example.invalid", "token": "fake-node-token"},
    )
    monkeypatch.setattr(fleet_client_cloud, "resolve_node_id", lambda: NODE)
    # Run the offline transport directly, without network or deadline workers.
    monkeypatch.setattr(fleet_client_cloud, "_run_with_deadline", lambda fn, **kwargs: fn())


@pytest.mark.parametrize(
    ("status", "payload", "expected"),
    [
        (409, {"acquired": False, "reason_code": "seat-disabled", "error": PRIVATE_RESPONSE}, "seat-disabled"),
        (409, {"acquired": False, "error": "model policy capacity is exhausted"}, "seat-capacity-exhausted"),
        (409, {"acquired": False, "error": "model policy denied lease"}, "refused"),
        (409, {"acquired": False, "reason_code": PRIVATE_RESPONSE, "error": PRIVATE_RESPONSE}, "refused"),
        (409, {"acquired": False, "reason_code": ["seat-disabled"]}, "refused"),
        (409, {"acquired": False, "reason_code": "provider-disabled"}, "refused"),
        (409, [], "malformed-response"),
        (409, {}, "malformed-response"),
        (200, {"acquired": "true", "error": PRIVATE_RESPONSE}, "malformed-response"),
        (401, {"reason_code": "seat-disabled", "error": PRIVATE_RESPONSE}, "auth-failed"),
        (403, [], "auth-failed"),
        (500, {"acquired": False, "reason_code": "seat-disabled"}, "refused"),
    ],
)
def test_model_lease_denial_parser_is_bounded_and_fails_closed(offline_client, monkeypatch, status, payload, expected):
    monkeypatch.setattr(fleet_client_cloud, "_post_model_policy_blocking", lambda *args, **kwargs: (status, payload))
    decision = fleet_client.acquire_model_lease(SEAT, "cursor", MODEL, lease_id="fake-lease", holder="fake-holder")
    assert decision.granted is False
    assert decision.reason == expected
    assert decision.lease_id == "fake-lease" and decision.holder == "fake-holder"


@pytest.mark.parametrize("action,key", [("acquire", "acquired"), ("release", "released")])
def test_model_lease_success_and_release_semantics_are_unchanged(offline_client, monkeypatch, action, key):
    monkeypatch.setattr(
        fleet_client_cloud,
        "_post_model_policy_blocking",
        lambda *args, **kwargs: (200, {key: True, "reason_code": "seat-disabled", "error": PRIVATE_RESPONSE}),
    )
    decision = fleet_client_cloud._model_lease_op(action, lease_id="fake-lease", holder="fake-holder")
    assert decision.granted is True and decision.reason == "ok"
