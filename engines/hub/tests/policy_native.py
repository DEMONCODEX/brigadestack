"""Native GET /policy, /policy/status and /policy/inventory preserve Python bytes."""

import copy
import hashlib
import http.client
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "registry/skills/verify-brigade"))
sys.path.insert(0, str(ROOT / "src"))
import hub_contract as hc  # noqa: E402

from brigade import (  # noqa: E402
    fleet_hub,
    fleet_hub_policy,
    fleet_model_inventory,
    fleet_model_roster,
    fleet_policy,
    fleet_t3_health,
)

BINARY = Path(
    os.environ.get("BRIGADE_HUB_BINARY", ROOT / "engines/hub/target/debug/brigade-hub")
)
START = 1767225600  # 2026-01-01T00:00:00+00:00


def iso(offset: int) -> str:
    from datetime import datetime, timezone

    return datetime.fromtimestamp(START + offset, tz=timezone.utc).isoformat()


def context_hash(label: str) -> str:
    return "sha256:" + hashlib.sha256(label.encode()).hexdigest()


def policy_document() -> dict:
    return {
        "schema": fleet_policy.POLICY_SCHEMA,
        "defaults": {
            "roles": {"impl": "seat-alpha"},
            "data": {"allow_training": False},
        },
        "machines": {
            "worker-a": {"os": "linux", "node_id": "node-a", "concurrency": 2},
            "worker-b": {"os": "linux", "node_id": "node-b", "concurrency": 1},
            "worker-c": {"os": "linux", "node_id": "node-c", "concurrency": 1},
            "worker-d": {
                "os": "linux",
                "node_id": "node-d",
                "concurrency": 1,
                "enabled": False,
            },
            "worker-e": {"os": "linux", "node_id": "node-e", "concurrency": 3},
            "worker-f": {"os": "linux", "node_id": "node-f", "concurrency": 1},
        },
        "seats": {
            "seat-alpha": {"provider": "provider-a", "model": "model-a-1"},
            "seat-beta": {"provider": "provider-b", "model": "model-b-1"},
        },
        "consumers": {
            "t3-fleet": {"reload": "refreshable"},
            "brigade-run": {"reload": "restart-required"},
        },
        "repositories": {"repo/public": {"privacy": "public"}},
        "routing": {
            "enabled": True,
            "telemetry_ttl_seconds": 300,
            "quota_pools": {
                "pool-a": {
                    "account_id": "acct-a",
                    "provider": "provider-a",
                    "windows": {"weekly": {"unit": "requests", "limit": 100}},
                },
                "pool-b": {
                    "account_id": "acct-b",
                    "provider": "provider-b",
                    "windows": {"weekly": {"unit": "requests", "limit": 50}},
                },
            },
            "inventory_collectors": {
                "agy-a": {
                    "node_id": "node-a",
                    "source": "cli:agy",
                    "provider": "provider-a",
                    "harness": "agy",
                    "account_id": "acct-generic",
                },
                "browser-b": {
                    "node_id": "node-a",
                    "source": "manual:browser",
                    "provider": "provider-b",
                    "harness": "browser",
                    "account_id": "acct-browser",
                },
                "agy-d": {
                    "node_id": "node-a",
                    "source": "cli:agy",
                    "provider": "provider-d",
                    "harness": "d-harness",
                    "account_id": "acct-d",
                },
            },
        },
    }


def seed_db(path: Path) -> dict:
    conn = fleet_hub.init_db(path)
    try:
        tokens = {}
        for node in ("node-a", "node-b", "node-revoked"):
            _, token = fleet_hub.add_node(conn, node, node)
            tokens[node] = token
        # Seed revision 2 directly: parse_document's quota window is not yet
        # idempotent through pin_violations, and this fixture only needs the
        # stored document read paths exercise.
        parsed_document = fleet_policy.parse_document(policy_document())
        rendered = fleet_model_roster.canonical_json(parsed_document)
        conn.execute(
            "INSERT INTO fleet_policy_revisions (revision, schema, digest, document, actor, reason, "
            "created_at, parent_revision) VALUES (2, ?, ?, ?, ?, ?, ?, 1)",
            (
                fleet_policy.POLICY_SCHEMA,
                "sha256:" + hashlib.sha256(rendered.encode("ascii")).hexdigest(),
                rendered,
                "fixture",
                "install policy",
                iso(0),
            ),
        )
        conn.execute(
            "UPDATE fleet_policy_meta SET current_revision=2, updated_at=? WHERE singleton=1",
            (iso(0),),
        )
        current = fleet_hub_policy.current_policy(conn)
        assert current["revision"] == 2

        def pending(session_id: str, consumer: str, node: str, label: str) -> dict:
            return fleet_hub_policy.record_pending_policy(
                conn,
                session_id=session_id,
                consumer=consumer,
                node_id=node,
                repo_identity="repo/public",
                origin=consumer,
                revision=current["revision"],
                digest=current["digest"],
                overrides={},
                override_reason=None,
                effective={"model": "model-a-1"},
                sources={"source": label},
                selected={},
                context_hash=context_hash(label),
            )

        loaded = pending("session-01", "t3-fleet", "node-a", "loaded-1")
        fleet_hub_policy.record_acknowledged_policy(
            conn,
            loaded,
            node_id="node-a",
            expected_context_hash=context_hash("loaded-1"),
            loaded_at="2025-12-31T23:00:00+00:00",
        )
        pending("session-01", "t3-fleet", "node-a", "pending-1")

        current_pending = pending("session-03", "t3-fleet", "node-a", "current-3")
        fleet_hub_policy.record_acknowledged_policy(
            conn,
            current_pending,
            node_id="node-a",
            expected_context_hash=context_hash("current-3"),
            loaded_at="2025-12-31T23:30:00+00:00",
        )
        old_revision = conn.execute(
            "SELECT revision, digest FROM fleet_policy_revisions WHERE revision=1"
        ).fetchone()
        conn.execute(
            "INSERT INTO fleet_policy_sessions (session_id, consumer, owner_node, repo_identity, "
            "revision, digest, source, loaded_at, refresh_state, refresh_requested_at, "
            "refresh_updated_at, refresh_detail, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "legacy-session",
                "brigade-run",
                "node-b",
                "repo/public",
                old_revision[0],
                old_revision[1],
                "resolve",
                "2025-12-31T22:00:00+00:00",
                "failed",
                "2025-12-31T22:30:00+00:00",
                None,
                "refresh failed",
                "2025-12-31T22:30:00+00:00",
            ),
        )

        # Claims + fences: one active claim owned by node-a.
        conn.execute(
            "INSERT INTO claim_fences (target, generation) VALUES (?, 1)",
            ("repo/claimed@checkout",),
        )
        conn.execute(
            "INSERT INTO claims (target, owner_node, owner_conductor, harness, role, job, session, "
            "holder_token, acquired_at, renewed_at, ttl_seconds, expires_at, lock_token, "
            "lock_acquired_at, lock_run_dir) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "repo/claimed@checkout",
                "node-a",
                None,
                "codex",
                None,
                None,
                "session-claim-1",
                "holder",
                iso(-60),
                iso(-60),
                3600,
                START + 3600,
                None,
                None,
                "/runs/run-claim-1",
            ),
        )

        # Reservations occupy machine slots.
        for row in (
            (
                "res-1",
                "decision-1",
                "session-claim-1",
                "worker-a",
                "seat-alpha",
                "node-a",
                "node-a",
                "active",
                1,
                iso(3600),
                iso(-120),
                iso(-120),
            ),
            (
                "res-expired",
                "decision-old",
                "session-expired",
                "worker-b",
                "seat-beta",
                "node-b",
                "node-b",
                "active",
                1,
                iso(-10),
                iso(-120),
                iso(-120),
            ),
        ):
            conn.execute(
                "INSERT INTO fleet_reservations (reservation_id, decision_id, session_id, machine, seat, "
                "node_id, origin_node, state, accepted, expires_at, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                row,
            )

        # Telemetry rows.
        def telemetry(
            node: str,
            machine: str,
            observed: int,
            ttl: int,
            status: str,
            load: float,
            running: dict,
            usable: list,
            credential: str,
        ) -> None:
            conn.execute(
                "INSERT INTO fleet_machine_telemetry (node_id, machine, observed_at, ttl_seconds, "
                "status, load, running, active_claims, usable_seats, credential_state, observed_id, "
                "updated_at, memory_pressure, swap_pressure) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    node,
                    machine,
                    iso(observed),
                    ttl,
                    status,
                    load,
                    json.dumps(running),
                    "[]",
                    json.dumps(usable),
                    credential,
                    f"obs-{node}",
                    iso(observed),
                    None,
                    None,
                ),
            )

        telemetry(
            "node-a",
            "worker-a",
            -10,
            300,
            "available",
            0.5,
            {"session_ids": ["session-claim-1"], "run_ids": ["run-x"]},
            ["seat-alpha"],
            "ok",
        )
        telemetry(
            "node-b",
            "worker-b",
            -5,
            60,
            "busy",
            1.0,
            {"session_ids": [], "run_ids": []},
            ["seat-alpha", "seat-beta"],
            "stale",
        )
        telemetry(
            "node-c",
            "worker-c",
            -1000,
            300,
            "available",
            0.0,
            {"session_ids": [], "run_ids": []},
            ["seat-alpha"],
            "ok",
        )
        telemetry(
            "node-e",
            "worker-e",
            -10,
            300,
            "available",
            0.25,
            {"session_ids": [], "run_ids": []},
            ["seat-alpha"],
            "ok",
        )
        telemetry(
            "node-f",
            "worker-f",
            -10,
            300,
            "available",
            0.1,
            {"session_ids": [], "run_ids": []},
            ["seat-alpha"],
            "ok",
        )

        # Optional T3 health table.
        fleet_t3_health.ensure_schema(conn)
        for node, offset in (
            ("node-a", -10),
            ("node-b", -500),
            ("node-c", -10),
            ("node-f", -500),
        ):
            conn.execute(
                "INSERT INTO fleet_t3_observations (node_id, last_success_at, last_attempt_at, "
                "updated_at, memory_used) VALUES (?,?,?,?,?)",
                (node, iso(offset), iso(offset), iso(offset), None),
            )

        # Route decisions (one selected, one denied/pending autotick).
        decisions = [
            (
                "decision-1",
                "key-1",
                "digest-1",
                3,
                2,
                current["digest"],
                "node-a",
                "node-a",
                "session-claim-1",
                "t3-fleet",
                "repo/public",
                "general",
                "work-1",
                "worker-a",
                "seat-alpha",
                "res-1",
                "ranked",
                None,
                "{}",
                json.dumps(
                    {
                        "schema": "brigade.fleet_route.v1",
                        "decision_id": "decision-1",
                        "policy_version": 2,
                        "digest": current["digest"],
                        "selected": {"machine": "worker-a", "seat": "seat-alpha"},
                        "reason": "ranked",
                        "candidates": [
                            {
                                "machine": "worker-a",
                                "seat": "seat-alpha",
                                "eligible": True,
                                "reason": None,
                            }
                        ],
                        "work_id": "work-1",
                    }
                ),
                iso(-30),
            ),
            (
                "decision-2",
                "key-2",
                "digest-2",
                7,
                2,
                current["digest"],
                "node-a",
                "node-a",
                "session-denied",
                "t3-fleet",
                "repo/public",
                "general",
                None,
                None,
                None,
                None,
                "no-eligible-machine",
                "override note",
                "{}",
                json.dumps(
                    {
                        "decision_id": "decision-2",
                        "selected": None,
                        "reason": "no-eligible-machine",
                        "candidates": [],
                    }
                ),
                iso(-10),
            ),
        ]
        conn.executemany(
            "INSERT INTO fleet_route_decisions (decision_id, request_key, request_digest, "
            "admission_generation, policy_version, policy_digest, origin, origin_node, session_id, "
            "consumer, repo_identity, workload, work_id, selected_machine, selected_seat, "
            "reservation_id, reason, override_reason, request_document, document, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            decisions,
        )

        # Quota observation for pool-a.
        observation = {
            "observation_id": "quota-obs-1",
            "account_id": "acct-a",
            "pool_id": "pool-a",
            "provider": "provider-a",
            "source": "crossusage-probe",
            "source_ref": "fixture",
            "collected_at": iso(-30),
            "provider_time": None,
            "expires_at": iso(21600),
            "status": "current",
            "windows": [
                {
                    "window_id": "weekly",
                    "label": "Weekly",
                    "used": 10,
                    "limit": 100,
                    "unit": "requests",
                    "resets_at": None,
                    "period_duration_ms": None,
                }
            ],
            "reason": None,
            "overrides_observation_id": None,
        }
        conn.execute(
            "INSERT INTO fleet_quota_observations (observation_id, account_id, pool_id, provider, "
            "source, source_ref, collected_at, provider_time, expires_at, status, digest, document, "
            "raw, overrides_observation_id, reason, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "quota-obs-1",
                "acct-a",
                "pool-a",
                "provider-a",
                "crossusage-probe",
                "fixture",
                iso(-30),
                None,
                iso(21600),
                "current",
                "sha256:" + "0" * 64,
                fleet_model_roster.canonical_json(observation),
                fleet_model_roster.canonical_json(observation),
                None,
                None,
                iso(-20),
            ),
        )

        # Inventory projections and aliases.
        fleet_model_inventory.ensure_schema(conn)

        def models(entries: list) -> str:
            return json.dumps(entries, sort_keys=True)

        projections = [
            (
                "provider-a",
                "agy",
                "acct-generic",
                "obs-pa",
                "cli:agy",
                "complete",
                "ok",
                iso(-60),
                iso(21600),
                models(
                    [
                        {
                            "model_id": "model-a-1",
                            "native_id": "model-a-1",
                            "state": "available",
                        },
                        {
                            "model_id": "model-a-2",
                            "native_id": "model-a-2",
                            "state": "retired",
                        },
                        {
                            "model_id": "model-a-3",
                            "native_id": "model-a-3",
                            "state": "blocked",
                        },
                    ]
                ),
                None,
                "cli_probe",
                iso(-60),
            ),
            (
                "provider-b",
                "browser",
                "acct-browser",
                "obs-pb",
                "manual:browser",
                "complete",
                "ok",
                iso(-60),
                iso(21600),
                models(
                    [
                        {
                            "model_id": "model-b-1",
                            "native_id": "model-b-1",
                            "state": "available",
                        }
                    ]
                ),
                None,
                "manual_browser",
                iso(-60),
            ),
            (
                "provider-c",
                "h1",
                "c1",
                "obs-pc1",
                "cli:agy",
                "complete",
                "ok",
                iso(-60),
                iso(21600),
                models([{"model_id": "model-c-1", "state": "available"}]),
                None,
                "cli_probe",
                iso(-60),
            ),
            (
                "provider-c",
                "h2",
                "c2",
                "obs-pc2",
                "cli:agy",
                "complete",
                "ok",
                iso(-60),
                iso(21600),
                models([{"model_id": "model-c-2", "state": "available"}]),
                None,
                "cli_probe",
                iso(-60),
            ),
            (
                "provider-d",
                "other-harness",
                "acct-other",
                "obs-pd",
                "cli:agy",
                "complete",
                "ok",
                iso(-60),
                iso(21600),
                models([{"model_id": "model-d-1", "state": "available"}]),
                None,
                "cli_probe",
                iso(-60),
            ),
            (
                "provider-e",
                "agy",
                "acct-e",
                "obs-pe",
                "cli:agy",
                "complete",
                "error",
                iso(-60),
                iso(21600),
                "[]",
                "probe-timed-out",
                "cli_probe",
                iso(-60),
            ),
            (
                "provider-f",
                "agy",
                "acct-f",
                "obs-pf",
                "cli:agy",
                "complete",
                "ok",
                iso(-600),
                iso(-60),
                models([{"model_id": "model-f-1", "state": "available"}]),
                None,
                "cli_probe",
                iso(-600),
            ),
            (
                "provider-g",
                "agy",
                "acct-g",
                "obs-pg",
                "cli:agy",
                "partial",
                "ok",
                iso(-60),
                iso(21600),
                models([{"model_id": "model-g-1", "state": "available"}]),
                None,
                "cli_probe",
                iso(-60),
            ),
        ]
        conn.executemany(
            "INSERT INTO fleet_model_inventory_projections (provider, harness, account_id, "
            "observation_id, source, scope, status, captured_at, expires_at, models_json, "
            "error_reason, evidence_type, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            projections,
        )
        conn.execute(
            "INSERT INTO fleet_model_inventory_aliases (provider, canonical_model, native_model, created_at) "
            "VALUES ('provider-a','model-a-alias','model-a-1',?)",
            (iso(-60),),
        )
        # Revoke one node after capturing its token.
        fleet_hub.revoke_node(conn, "node-revoked")
        conn.commit()
        return {
            "node-a": tokens["node-a"],
            "node-b": tokens["node-b"],
            "revoked": tokens["node-revoked"],
        }
    finally:
        conn.close()


def send(hub, method, path, token=None, body=None):
    origin = urlsplit(hub.url)
    connection = http.client.HTTPConnection(origin.hostname, origin.port, timeout=30)
    try:
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        connection.request(
            method,
            path,
            body=json.dumps(body).encode() if body is not None else None,
            headers=headers,
        )
        received = connection.getresponse()
        data = received.read()
        return SimpleNamespace(
            status=received.status,
            body=data,
            headers={k.lower(): v for k, v in received.getheaders()},
        )
    finally:
        connection.close()


def send_raw(hub, method, path, token=None, data=b"", headers=None):
    """Send exact request bytes (for malformed-body parity cases)."""
    origin = urlsplit(hub.url)
    connection = http.client.HTTPConnection(origin.hostname, origin.port, timeout=30)
    try:
        request_headers = {"Content-Type": "application/json"}
        if token is not None:
            request_headers["Authorization"] = "Bearer " + token
        if headers:
            request_headers.update(headers)
        connection.request(method, path, body=data, headers=request_headers)
        received = connection.getresponse()
        response_body = received.read()
        return SimpleNamespace(
            status=received.status,
            body=response_body,
            headers={k.lower(): v for k, v in received.getheaders()},
        )
    finally:
        connection.close()


class PolicyReads(unittest.TestCase):
    def test_python_byte_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            clock = work / "clock"
            clock.write_text(str(START), encoding="utf-8")
            template = work / "template.db"
            tokens = seed_db(template)
            hubs = []
            try:
                for native in (False, True):
                    state = work / ("native" if native else "proxy")
                    state.mkdir()
                    shutil.copyfile(template, state / "hub.db")
                    for suffix in ("-wal", "-shm"):
                        extra = Path(str(template) + suffix)
                        if extra.exists():
                            shutil.copyfile(extra, Path(str(state / "hub.db") + suffix))
                    template_text = (
                        f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}} "
                        f"--test-clock-file {clock}"
                    )
                    template_text += (
                        " --route-mode policy=native"
                        if native
                        else " --route-mode policy=proxy"
                    )
                    overrides = None
                    if os.environ.get("BRIGADE_HUB_PYTHON"):
                        overrides = {
                            "BRIGADE_HUB_PYTHON": os.environ["BRIGADE_HUB_PYTHON"]
                        }
                    hubs.append(
                        hc.launch_hub(
                            template_text,
                            brigade=[sys.executable, "-m", "brigade"],
                            state_dir=state,
                            startup_timeout=30,
                            env_overrides=overrides,
                        )
                    )

                def compare(path: str, who):
                    responses = []
                    for hub in hubs:
                        token = {
                            "admin": hub.admin_token,
                            "node-a": tokens["node-a"],
                            "node-b": tokens["node-b"],
                            "revoked": tokens["revoked"],
                            "bogus": "not-a-real-token",
                            "none": None,
                        }[who]
                        responses.append(send(hub, "GET", path, token))
                    case = (path, who)
                    self.assertEqual(
                        responses[0].status,
                        responses[1].status,
                        (case, responses[0].body, responses[1].body),
                    )
                    self.assertEqual(responses[0].body, responses[1].body, case)
                    for header in (
                        "content-type",
                        "cache-control",
                        "referrer-policy",
                    ):
                        self.assertEqual(
                            responses[0].headers.get(header),
                            responses[1].headers.get(header),
                            case,
                        )
                    return responses[1]

                # GET /policy: document, history, validation, auth.
                for who in ("admin", "node-a", "node-b", "revoked", "bogus", "none"):
                    compare("/policy", who)
                    compare("/policy/status", who)
                    compare("/policy/inventory", who)
                compare("/policy?history=1", "admin")
                compare("/policy?history=TRUE&limit=1", "node-a")
                compare("/policy?history=0&limit=999", "admin")
                compare("/policy?limit=abc", "admin")
                compare("/policy?limit=", "admin")
                compare("/policy?limit=%2B2", "admin")
                compare("/policy?history=yes&limit=2", "admin")
                compare("/policy?history=1&limit=501", "admin")
                compare("/policy?history=1&limit=0", "admin")
                compare("/policy/status?all=1", "admin")
                compare("/policy/inventory?ignored=1", "node-a")

                def compare_post(path, who, body):
                    responses = []
                    token_map = {
                        "admin": hubs[0].admin_token,
                        "node-a": tokens["node-a"],
                        "node-b": tokens["node-b"],
                        "revoked": tokens["revoked"],
                        "bogus": "not-a-real-token",
                        "none": None,
                    }
                    for hub in hubs:
                        token = hub.admin_token if who == "admin" else token_map[who]
                        responses.append(send(hub, "POST", path, token, body))
                    case = (path, who, body)
                    self.assertEqual(
                        responses[0].status,
                        responses[1].status,
                        (case, responses[0].body, responses[1].body),
                    )
                    self.assertEqual(responses[0].body, responses[1].body, case)
                    for header in (
                        "content-type",
                        "cache-control",
                        "referrer-policy",
                    ):
                        self.assertEqual(
                            responses[0].headers.get(header),
                            responses[1].headers.get(header),
                            case,
                        )
                    return responses[1]

                def compare_post_raw(path, who, data):
                    responses = []
                    for hub in hubs:
                        token = (
                            hub.admin_token
                            if who == "admin"
                            else tokens["node-a"]
                            if who == "node-a"
                            else None
                        )
                        responses.append(send_raw(hub, "POST", path, token, data))
                    case = (path, who, data)
                    self.assertEqual(
                        responses[0].status,
                        responses[1].status,
                        (case, responses[0].body, responses[1].body),
                    )
                    self.assertEqual(responses[0].body, responses[1].body, case)
                    return responses[1]

                # POST /policy auth ladder, invalid actions and body parsing.
                for who in ("admin", "node-a", "node-b", "revoked", "bogus", "none"):
                    compare_post("/policy", who, {"action": "bogus"})
                compare_post("/policy", "none", {"action": "preview"})
                compare_post("/policy", "node-a", {"action": "preview"})
                compare_post("/policy", "node-a", {"action": "save", "document": {}})
                compare_post("/policy", "admin", {"action": "resolve"})
                compare_post("/policy", "admin", {"action": " resolve "})
                compare_post(
                    "/policy", "node-a", {"action": "resolve", "node_id": "node-b"}
                )
                compare_post(
                    "/policy", "node-a", {"action": "resolve", "node_id": "node-a"}
                )
                compare_post("/policy?token=1", "admin", {"action": "preview"})
                for data in (
                    b"{",
                    b"null",
                    b"[]",
                    b"5",
                    b"",
                    b'{"action":"save","action":}',
                    b'{"action":"preview","document":NaN}',
                ):
                    compare_post_raw("/policy", "admin", data)
                for body in (
                    {},
                    {"action": None},
                    {"action": 5},
                    {"action": "   "},
                    {"action": "x" * 300},
                    {"action": "preview\x01"},
                    {"action": "bogus"},
                ):
                    compare_post("/policy", "admin", body)
                # Unported actions stay on the Python upstream but keep the
                # same bytes and change no state.
                compare_post(
                    "/policy",
                    "admin",
                    {
                        "action": "refresh",
                        "consumer": "t3-fleet",
                        "session_id": "missing",
                    },
                )
                compare_post(
                    "/policy",
                    "node-a",
                    {"action": "resolve", "consumer": "t3-fleet"},
                )
                compare("/policy", "admin")

                # Request logs classify every policy route as the policy family
                # with stable route labels (POST /policy included).
                for hub in hubs:
                    lines = [
                        json.loads(line)
                        for line in hub.log.read_text().splitlines()
                        if line.startswith("{") and '"event":"request"' in line
                    ]
                    seen = {
                        (line["method"], line["route"]): line["family"]
                        for line in lines
                    }
                    for route in ("/policy", "/policy/status", "/policy/inventory"):
                        self.assertEqual(seen.get(("GET", route)), "policy", route)
                    self.assertEqual(seen.get(("POST", "/policy")), "policy")
                    post_lines = [
                        line
                        for line in lines
                        if line["method"] == "POST" and line["route"] == "/policy"
                    ]
                    self.assertTrue(post_lines)
                    self.assertTrue(
                        all(line["family"] == "policy" for line in post_lines)
                    )
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)


def _token_for(hub, tokens, who):
    if who == "admin":
        return hub.admin_token
    if who in ("node-a", "node-b", "revoked"):
        return tokens[who]
    if who == "bogus":
        return "not-a-real-token"
    return None


def launch_policy_pair(work, template, clock, *, allow_admin_writes=False):
    """Launch proxy and native hubs from one copied template, proxy first."""
    hubs, states = [], []
    overrides = None
    if os.environ.get("BRIGADE_HUB_PYTHON"):
        overrides = {"BRIGADE_HUB_PYTHON": os.environ["BRIGADE_HUB_PYTHON"]}
    for native in (False, True):
        state = work / ("native-write" if native else "proxy-write")
        state.mkdir()
        shutil.copyfile(template, state / "hub.db")
        for suffix in ("-wal", "-shm"):
            extra = Path(str(template) + suffix)
            if extra.exists():
                shutil.copyfile(extra, Path(str(state / "hub.db") + suffix))
        template_text = (
            f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}} "
            f"--test-clock-file {clock}"
        )
        template_text += (
            " --route-mode policy=native" if native else " --route-mode policy=proxy"
        )
        if allow_admin_writes:
            template_text += " --allow-admin-writes"
        hubs.append(
            hc.launch_hub(
                template_text,
                brigade=[sys.executable, "-m", "brigade"],
                state_dir=state,
                startup_timeout=30,
                env_overrides=overrides,
            )
        )
        states.append(state)
    return hubs, states


def fresh_write_template(path):
    conn = fleet_hub.init_db(path)
    try:
        tokens = {}
        for node in ("node-a", "node-b", "node-revoked"):
            _, token = fleet_hub.add_node(conn, node, node)
            tokens[node] = token
        fleet_hub.revoke_node(conn, "node-revoked")
        # One idle session (swept by save) and one inside retention (kept).
        for session_id, stamp in (
            ("old-session", "2020-01-01T00:00:00+00:00"),
            ("recent-session", "2025-12-31T00:00:00+00:00"),
        ):
            conn.execute(
                "INSERT INTO fleet_policy_sessions (session_id, consumer, owner_node, repo_identity, "
                "revision, digest, source, loaded_at, refresh_state, updated_at) "
                "VALUES (?, 't3-fleet', 'node-a', 'repo/public', 1, 'sha256:x', 'startup', ?, 'none', ?)",
                (session_id, stamp, stamp),
            )
        conn.commit()
        return tokens
    finally:
        conn.close()


class PolicyAdminWrites(unittest.TestCase):
    def _document(self, *, impl="seat-alpha", model="model-a-1", pinned=False):
        return {
            "schema": fleet_policy.POLICY_SCHEMA,
            "defaults": {
                "roles": {"impl": impl},
                "data": {"allow_training": False},
            },
            "machines": {
                "worker-a": {"os": "linux", "node_id": "node-a", "concurrency": 2},
            },
            "seats": {
                "seat-alpha": {
                    "provider": "provider-a",
                    "model": model,
                    "pinned": pinned,
                },
                "seat-beta": {"provider": "provider-b", "model": "model-b-1"},
            },
            "consumers": {"t3-fleet": {"reload": "refreshable"}},
            "repositories": {"repo/public": {"privacy": "public"}},
        }

    def _compare(
        self,
        hubs,
        tokens,
        method,
        path,
        who,
        body=None,
        raw_data=None,
    ):
        responses = []
        for hub in hubs:
            token = _token_for(hub, tokens, who)
            if raw_data is not None:
                responses.append(send_raw(hub, method, path, token, raw_data))
            else:
                responses.append(send(hub, method, path, token, body))
        case = (method, path, who, body if raw_data is None else raw_data)
        self.assertEqual(
            responses[0].status,
            responses[1].status,
            (case, responses[0].body, responses[1].body),
        )
        self.assertEqual(responses[0].body, responses[1].body, case)
        for header in ("content-type", "cache-control", "referrer-policy"):
            self.assertEqual(
                responses[0].headers.get(header),
                responses[1].headers.get(header),
                case,
            )
        return responses[1]

    def _payload(self, response):
        return json.loads(response.body) if response.body else {}

    def test_admin_writes_byte_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            clock = work / "clock"
            clock.write_text(str(START), encoding="utf-8")
            template = work / "template.db"
            tokens = fresh_write_template(template)
            hubs, states = launch_policy_pair(work, template, clock)
            try:
                first = self._document()
                # Preview, conflict, invalid document and field validation.
                preview = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "preview",
                        "document": first,
                        "expected_version": 1,
                        "reason": "first",
                    },
                )
                payload = self._payload(preview)
                self.assertEqual(preview.status, 200)
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["current_revision"], 1)
                self.assertEqual(payload["next_revision"], 2)
                self.assertTrue(payload["digest"].startswith("sha256:"))

                conflict = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "preview",
                        "document": first,
                        "expected_version": 0,
                        "reason": "stale",
                    },
                )
                payload = self._payload(conflict)
                self.assertFalse(payload["ok"])
                self.assertEqual(
                    payload["errors"][0]["code"], "policy_revision_conflict"
                )

                invalid = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "preview",
                        "document": {"schema": "x"},
                        "expected_version": 1,
                        "reason": "bad",
                    },
                )
                self.assertEqual(
                    self._payload(invalid)["errors"][0]["code"], "invalid_document"
                )
                for body in (
                    {"action": "preview", "document": first, "reason": "x"},
                    {
                        "action": "preview",
                        "document": first,
                        "expected_version": True,
                        "reason": "x",
                    },
                    {
                        "action": "preview",
                        "document": first,
                        "expected_version": 1,
                        "reason": "",
                    },
                    {
                        "action": "preview",
                        "document": first,
                        "expected_version": 1,
                        "reason": "a\u0080b",
                    },
                ):
                    self._compare(hubs, tokens, "POST", "/policy", "admin", body)

                # Save happy path, history and idle-session sweep parity.
                saved = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "document": first,
                        "expected_version": 1,
                        "reason": " install ",
                    },
                )
                payload = self._payload(saved)
                self.assertEqual(saved.status, 200)
                self.assertEqual(payload["revision"], 2)
                self.assertEqual(payload["parent_revision"], 1)
                self.assertEqual(payload["actor"], "admin")
                self.assertEqual(payload["reason"], "install")
                self.assertEqual(payload["created_at"], iso(0))
                self.assertEqual(
                    payload["document"]["schema"], fleet_policy.POLICY_SCHEMA
                )
                self.assertEqual(
                    payload["digest"], fleet_policy.document_digest(payload["document"])
                )
                self._compare(hubs, tokens, "GET", "/policy", "admin")
                self._compare(hubs, tokens, "GET", "/policy?history=1", "admin")
                session_rows = []
                for state in states:
                    connection = sqlite3.connect(
                        f"file:{state / 'hub.db'}?mode=ro", uri=True
                    )
                    try:
                        rows = connection.execute(
                            "SELECT session_id FROM fleet_policy_sessions ORDER BY session_id"
                        ).fetchall()
                    finally:
                        connection.close()
                    session_rows.append([row[0] for row in rows])
                self.assertEqual(session_rows[0], ["recent-session"])
                self.assertEqual(session_rows[1], ["recent-session"])

                # Save refusals: CAS, invalid document, memory precheck, missing fields.
                stale = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "document": self._document(impl="seat-beta"),
                        "expected_version": 1,
                        "reason": "stale",
                    },
                )
                self.assertEqual(stale.status, 409)
                self.assertEqual(
                    self._payload(stale)["error"]["code"], "revision-conflict"
                )
                broken = self._document()
                broken["seats"]["seat-alpha"]["speed"] = "fast"
                bad_doc = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "document": broken,
                        "expected_version": 2,
                        "reason": "broken",
                    },
                )
                self.assertEqual(bad_doc.status, 400)
                self.assertEqual(
                    self._payload(bad_doc)["error"]["code"], "invalid-request"
                )
                memory = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {"action": "save", "document": {"memory": {"auto_apply": True}}},
                )
                self.assertEqual(memory.status, 422)
                self.assertEqual(
                    self._payload(memory)["error"]["code"], "invalid-memory-policy"
                )
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "expected_version": 2,
                        "reason": "missing document",
                    },
                )

                # Pins: change refused, explicit unpin allowed, then model change.
                pinned = self._document(pinned=True)
                pinned_saved = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "document": pinned,
                        "expected_version": 2,
                        "reason": "pin",
                    },
                )
                self.assertEqual(self._payload(pinned_saved)["revision"], 3)
                changed_pinned = copy.deepcopy(pinned)
                changed_pinned["seats"]["seat-alpha"]["model"] = "model-a-9"
                refused = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "document": changed_pinned,
                        "expected_version": 3,
                        "reason": "move pinned",
                    },
                )
                self.assertEqual(refused.status, 400)
                self.assertIn(
                    "pinned-seat-change",
                    self._payload(refused)["error"]["message"],
                )
                unpinned = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "document": first,
                        "expected_version": 3,
                        "reason": "unpin",
                    },
                )
                self.assertEqual(self._payload(unpinned)["revision"], 4)
                changed = self._document(model="model-a-9")
                moved = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "document": changed,
                        "expected_version": 4,
                        "reason": "change",
                    },
                )
                self.assertEqual(self._payload(moved)["revision"], 5)

                # Rollback happy path, fallback field, unknown and CAS failures.
                rolled = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "rollback",
                        "revision": 2,
                        "expected_version": 5,
                        "reason": "undo",
                    },
                )
                payload = self._payload(rolled)
                self.assertEqual(rolled.status, 200)
                self.assertEqual(payload["revision"], 6)
                self.assertEqual(payload["parent_revision"], 5)
                self.assertEqual(payload["rolled_back_from"], 5)
                self.assertEqual(payload["restored_revision"], 2)
                self.assertEqual(
                    payload["document"]["seats"]["seat-alpha"]["model"], "model-a-1"
                )
                unknown = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "rollback",
                        "revision": 99,
                        "expected_version": 6,
                        "reason": "x",
                    },
                )
                self.assertEqual(unknown.status, 400)
                self.assertEqual(
                    self._payload(unknown)["error"]["message"],
                    "fleet policy revision 99 does not exist",
                )
                rolled_conflict = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "rollback",
                        "revision": 2,
                        "expected_version": 5,
                        "reason": "x",
                    },
                )
                self.assertEqual(rolled_conflict.status, 409)
                self.assertEqual(
                    self._payload(rolled_conflict)["error"]["code"], "revision-conflict"
                )
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {"action": "rollback", "expected_version": 6, "reason": "x"},
                )
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "rollback",
                        "revision": True,
                        "expected_version": 6,
                        "reason": "x",
                    },
                )
                fallback = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "rollback",
                        "revision": 0,
                        "to_revision": 2,
                        "expected_version": 6,
                        "reason": "fallback",
                    },
                )
                self.assertEqual(self._payload(fallback)["revision"], 7)
                self.assertEqual(self._payload(fallback)["restored_revision"], 2)

                # Preview scope includes the surviving session.
                scoped = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "preview",
                        "document": self._document(impl="seat-beta"),
                        "expected_version": 7,
                        "reason": "switch impl",
                    },
                )
                payload = self._payload(scoped)
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["affected"]["sessions"], ["recent-session"])
                self._compare(hubs, tokens, "GET", "/policy", "admin")
                self._compare(hubs, tokens, "GET", "/policy?history=1", "admin")
                # Unported shared action still proxies with identical bytes.
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "refresh",
                        "consumer": "t3-fleet",
                        "session_id": "missing",
                    },
                )
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)

    def test_rollback_pin_and_change_refused_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            clock = work / "clock"
            clock.write_text(str(START), encoding="utf-8")
            template = work / "template.db"
            conn = fleet_hub.init_db(template)
            try:
                tokens = {}
                for node in ("node-a", "node-b", "node-revoked"):
                    _, token = fleet_hub.add_node(conn, node, node)
                    tokens[node] = token
                fleet_hub.revoke_node(conn, "node-revoked")
                unpinned_doc = self._document(model="model-a-1")
                pinned_doc = self._document(model="model-a-9", pinned=True)

                def insert_revision(revision, document, parent):
                    parsed = fleet_policy.parse_document(document)
                    rendered = fleet_model_roster.canonical_json(parsed)
                    digest = (
                        "sha256:" + hashlib.sha256(rendered.encode("ascii")).hexdigest()
                    )
                    conn.execute(
                        "INSERT INTO fleet_policy_revisions (revision, schema, digest, document, "
                        "actor, reason, created_at, parent_revision) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            revision,
                            fleet_policy.POLICY_SCHEMA,
                            digest,
                            rendered,
                            "fixture",
                            "install policy",
                            iso(0),
                            parent,
                        ),
                    )

                insert_revision(2, unpinned_doc, 1)
                insert_revision(3, pinned_doc, 2)
                conn.execute(
                    "UPDATE fleet_policy_meta SET current_revision=3, updated_at=? WHERE singleton=1",
                    (iso(0),),
                )
                conn.commit()
            finally:
                conn.close()
            hubs, _states = launch_policy_pair(work, template, clock)
            try:
                refused = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "rollback",
                        "revision": 2,
                        "expected_version": 3,
                        "reason": "undo",
                    },
                )
                self.assertEqual(refused.status, 400)
                self.assertIn(
                    "unpin-and-change",
                    self._payload(refused)["error"]["message"],
                )
                self._compare(hubs, tokens, "GET", "/policy", "admin")
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)

    def test_allow_admin_writes_node_action_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            clock = work / "clock"
            clock.write_text(str(START), encoding="utf-8")
            template = work / "template.db"
            tokens = fresh_write_template(template)
            hubs, _states = launch_policy_pair(
                work, template, clock, allow_admin_writes=True
            )
            try:
                resolve = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {"action": "resolve"},
                )
                self.assertEqual(resolve.status, 403)
                self.assertIn(
                    "enroll this node with 'brigade fleet nodes add'",
                    self._payload(resolve)["error"]["message"],
                )
                document = self._document()
                preview = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "preview",
                        "document": document,
                        "expected_version": 1,
                        "reason": "first",
                    },
                )
                self.assertEqual(preview.status, 200)
                self.assertTrue(self._payload(preview)["ok"])
                saved = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "document": document,
                        "expected_version": 1,
                        "reason": "first",
                    },
                )
                self.assertEqual(self._payload(saved)["revision"], 2)
                node_resolve = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {"action": "resolve", "consumer": "t3-fleet"},
                )
                self.assertEqual(node_resolve.status, 400)
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {"action": "save", "document": document},
                )
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "refresh",
                        "consumer": "t3-fleet",
                        "session_id": "missing",
                    },
                )
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)


if __name__ == "__main__":
    unittest.main()
