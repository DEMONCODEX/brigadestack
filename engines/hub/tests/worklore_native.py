# Native Worklore routes preserve Python bytes for the ported reads and writes.
# Synthetic rejection fixtures retain a public example private path.

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar
from urllib.parse import quote, urlsplit

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "registry/skills/verify-brigade"))
sys.path.insert(0, str(ROOT / "src"))
import hub_contract as hc

from brigade import (
    fleet_hub,
    worklore_campaigns,
    worklore_edges,
    worklore_required_checks,
)

BINARY = Path(os.environ.get("BRIGADE_HUB_BINARY", ROOT / "engines/hub/target/debug/brigade-hub"))
START = 1767225600  # 2026-01-01T00:00:00+00:00
FUTURE = "2026-06-01T00:00:00+00:00"
PAST = "2025-12-31T00:00:00+00:00"

NODE_TOKENS = {
    "node-a": "fixture-node-a-token",
    "node-b": "fixture-node-b-token",
    "revoked": "fixture-revoked-token",
    "reserved": "fixture-reserved-admin-token",
}


def iso(seconds: int) -> str:
    from datetime import datetime, timezone

    return datetime.fromtimestamp(START + seconds, tz=timezone.utc).isoformat()


def insert_item(conn, work_id, **fields):
    values = {
        "work_id": work_id,
        "title": work_id,
        "description": "desc",
        "kind": "repo",
        "scope": None,
        "status": "captured",
        "priority": "normal",
        "burn_eligible": 0,
        "burn_rank": 1000,
        "token_appetite": "medium",
        "execution_mode": "agent",
        "acceptance_json": '["acceptance"]',
        "blocker": None,
        "review_after": None,
        "spend_by": None,
        "ready_at": None,
        "attempt_count": 0,
        "version": 1,
        "created_at": iso(1),
        "updated_at": iso(1),
        "archived_at": None,
    }
    values.update(fields)
    columns = ", ".join(values)
    placeholders = ", ".join("?" for _ in values)
    conn.execute(
        f"INSERT INTO work_items ({columns}) VALUES ({placeholders})",
        tuple(values.values()),
    )


def insert_event(
    conn,
    work_id,
    event_id,
    event_type,
    seq,
    *,
    occurred_at=None,
    detail=None,
    actor_type="operator",
    actor_id="admin",
    node_id=None,
    run_id=None,
    from_status=None,
    to_status=None,
):
    stamp = occurred_at or iso(1)
    conn.execute(
        "INSERT INTO work_events (work_id, event_id, event_type, from_status, to_status, "
        "actor_type, actor_id, node_id, run_id, detail_json, occurred_at, received_at, seq) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            work_id,
            event_id,
            event_type,
            from_status,
            to_status,
            actor_type,
            actor_id,
            node_id,
            run_id,
            json.dumps(detail if detail is not None else {}),
            stamp,
            stamp,
            seq,
        ),
    )


def insert_link(
    conn,
    link_id,
    work_id,
    link_type="url",
    *,
    external_key=None,
    display_ref=None,
    url=None,
    external_state=None,
    external_updated_at=None,
    source_policy="eligible",
    source_acceptance=None,
    synced_at=None,
    stale_at=None,
    adapter_id=None,
    owner_node=None,
    source_version=None,
):
    conn.execute(
        "INSERT INTO work_links (link_id, work_id, link_type, external_key, display_ref, url, "
        "external_state, external_updated_at, source_policy, source_acceptance_json, synced_at, "
        "stale_at, adapter_id, owner_node, source_version) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            link_id,
            work_id,
            link_type,
            external_key or f"key-{link_id}",
            display_ref if display_ref is not None else f"ref-{link_id}",
            url,
            external_state,
            external_updated_at,
            source_policy,
            json.dumps(source_acceptance or []),
            synced_at or iso(1),
            stale_at,
            adapter_id,
            owner_node,
            source_version,
        ),
    )


def ownership_snapshot(**overrides):
    snapshot = {
        "state": "unowned",
        "generation": 0,
        "revision": 0,
        "owner_node": None,
        "offered_to": None,
        "holder_hash": None,
        "granted_by": None,
        "authorization_ref": None,
        "exclusions": [],
        "attempt_budget": None,
        "repo_identity": None,
        "write_scope": [],
        "source_revision": None,
        "next_action": None,
        "evidence_refs": [],
        "last_report": None,
        "last_seq": None,
        "updated_at": None,
        "liveness": "unknown",
        "conflict_check": "not-performed",
    }
    snapshot.update(overrides)
    return snapshot


def seed_nodes(conn):
    for node_id in ("node-a", "node-b"):
        conn.execute(
            "INSERT INTO nodes (node_id, token_sha256, label, created_at, revoked_at) VALUES (?,?,?,?,NULL)",
            (node_id, hashlib.sha256(NODE_TOKENS[node_id].encode()).hexdigest(), node_id, iso(0)),
        )
    conn.execute(
        "INSERT INTO nodes (node_id, token_sha256, label, created_at, revoked_at) VALUES (?,?,?,?,?)",
        (
            "node-revoked",
            hashlib.sha256(NODE_TOKENS["revoked"].encode()).hexdigest(),
            "revoked",
            iso(0),
            iso(1),
        ),
    )
    # A node row whose id is the reserved admin actor id: auth finds it, and
    # Worklore dispatch refuses it with 403 for non-admin callers.
    conn.execute(
        "INSERT INTO nodes (node_id, token_sha256, label, created_at, revoked_at) VALUES (?,?,?,?,NULL)",
        (
            "admin",
            hashlib.sha256(NODE_TOKENS["reserved"].encode()).hexdigest(),
            "reserved",
            iso(0),
        ),
    )


def seed_empty(path: Path):
    conn = fleet_hub.init_db(path)
    try:
        seed_nodes(conn)
        conn.commit()
    finally:
        conn.close()
    return dict(NODE_TOKENS)


def seed_populated(path: Path):
    conn = fleet_hub.init_db(path)
    try:
        seed_nodes(conn)
        seq = 1
        # Items in created_at order, covering list filters, links, events,
        # burn exclusions, ready scoping and campaign membership.
        insert_item(
            conn,
            "wl-01-ready",
            title="Ready native",
            description="café 🎉",
            status="ready",
            burn_eligible=1,
            burn_rank=5,
            acceptance_json='["done", "café"]',
            ready_at=iso(0),
            created_at=iso(1),
            updated_at=iso(1),
        )
        insert_item(
            conn,
            "wl-02-imported",
            title="Imported github work",
            description="",
            status="ready",
            burn_eligible=1,
            burn_rank=2,
            acceptance_json="[]",
            spend_by="2026-02-01T00:00:00+00:00",
            ready_at=iso(0),
            created_at=iso(2),
            updated_at=iso(2),
        )
        insert_item(
            conn,
            "wl-03-claimed",
            title="Claimed item",
            status="claimed",
            burn_eligible=1,
            burn_rank=1,
            acceptance_json='["x"]',
            ready_at=iso(0),
            attempt_count=1,
            version=3,
            created_at=iso(3),
            updated_at=iso(3),
        )
        insert_item(
            conn,
            "wl-04-blocked",
            title="Blocked item",
            status="ready",
            burn_eligible=1,
            burn_rank=3,
            acceptance_json='["x"]',
            blocker="waiting on input",
            ready_at=iso(0),
            created_at=iso(4),
            updated_at=iso(4),
        )
        insert_item(
            conn,
            "wl-05-manual",
            title="Manual item",
            status="ready",
            burn_eligible=1,
            burn_rank=4,
            execution_mode="manual",
            acceptance_json='["x"]',
            ready_at=iso(0),
            created_at=iso(5),
            updated_at=iso(5),
        )
        insert_item(
            conn,
            "wl-06-noacc",
            title="No acceptance",
            status="ready",
            burn_eligible=1,
            burn_rank=6,
            acceptance_json="[]",
            ready_at=iso(0),
            created_at=iso(6),
            updated_at=iso(6),
        )
        insert_item(
            conn,
            "wl-07-stale",
            title="Stale source",
            status="ready",
            burn_eligible=1,
            burn_rank=7,
            acceptance_json='["x"]',
            ready_at=iso(0),
            created_at=iso(7),
            updated_at=iso(7),
        )
        insert_item(
            conn,
            "wl-08-closed",
            title="Closed source",
            status="ready",
            burn_eligible=1,
            burn_rank=8,
            acceptance_json='["x"]',
            ready_at=iso(0),
            created_at=iso(8),
            updated_at=iso(8),
        )
        insert_item(
            conn,
            "wl-09-owned",
            title="Owned elsewhere",
            status="ready",
            burn_eligible=1,
            burn_rank=9,
            acceptance_json='["x"]',
            ready_at=iso(0),
            created_at=iso(9),
            updated_at=iso(9),
        )
        insert_item(
            conn,
            "wl-10-offered",
            title="Offered to node-a",
            status="ready",
            burn_eligible=1,
            burn_rank=10,
            acceptance_json='["x"]',
            ready_at=iso(0),
            created_at=iso(10),
            updated_at=iso(10),
        )
        insert_item(
            conn,
            "wl-11-review",
            title="Review later",
            status="ready",
            burn_eligible=1,
            burn_rank=11,
            acceptance_json='["x"]',
            review_after=FUTURE,
            ready_at=iso(0),
            created_at=iso(11),
            updated_at=iso(11),
        )
        insert_item(
            conn,
            "wl-12-attempt",
            title="Attempt limit",
            status="ready",
            burn_eligible=1,
            burn_rank=12,
            acceptance_json='["x"]',
            attempt_count=2,
            ready_at=iso(0),
            created_at=iso(12),
            updated_at=iso(12),
        )
        insert_item(
            conn,
            "wl-13-links",
            title='Quote " slash \\ unicode é 🎉',
            description="line\nbreak\ttab",
            scope="scope-a",
            priority="high",
            acceptance_json='["one", "two \\"quoted\\""]',
            created_at=iso(13),
            updated_at=iso(13),
        )
        insert_item(
            conn,
            "wl-14-events",
            title="Event history",
            created_at=iso(14),
            updated_at=iso(14),
        )

        # Links: source links, stale/closed source policies, link paging.
        insert_link(
            conn,
            "ln-02-github",
            "wl-02-imported",
            "github",
            external_key="owner/repo#2",
            display_ref="owner/repo#2",
            url="https://github.com/owner/repo/pull/2",
            external_state="open",
            external_updated_at="2026-01-01T00:00:00Z",
            source_policy="eligible",
            source_acceptance=["source done", "café"],
            synced_at=iso(2),
        )
        insert_link(
            conn,
            "ln-07-github",
            "wl-07-stale",
            "github",
            external_key="owner/repo#7",
            display_ref="owner/repo#7",
            source_policy="eligible",
            source_acceptance=["stale source"],
            synced_at=iso(7),
            stale_at=iso(7),
        )
        insert_link(
            conn,
            "ln-08-github-closed",
            "wl-08-closed",
            "github",
            external_key="owner/repo#8",
            display_ref="owner/repo#8",
            source_policy="closed",
            source_acceptance=["closed source"],
            synced_at=iso(8),
        )
        insert_link(
            conn,
            "ln-08-github-eligible",
            "wl-08-closed",
            "github",
            external_key="owner/repo#8b",
            display_ref="owner/repo#8b",
            source_policy="eligible",
            source_acceptance=["eligible source"],
            synced_at=iso(8),
        )
        insert_link(
            conn,
            "ln-13-url",
            "wl-13-links",
            "url",
            external_key="https://example.test/a",
            display_ref="example a",
            url="https://example.test/a",
            source_policy="eligible",
            synced_at=iso(13),
            stale_at=None,
        )
        insert_link(
            conn,
            "ln-13-brigade-a",
            "wl-13-links",
            "brigade",
            external_key="brigade-13-a",
            display_ref="brigade a",
            source_policy="eligible",
            source_acceptance=["brigade done"],
            synced_at=iso(13),
            stale_at=None,
        )
        insert_link(
            conn,
            "ln-13-brigade-b",
            "wl-13-links",
            "brigade",
            external_key="brigade-13-b",
            display_ref="brigade b",
            external_state="running",
            external_updated_at="2026-01-01T00:00:00Z",
            source_policy="eligible",
            source_acceptance=["brigade done b"],
            synced_at=iso(14),
            stale_at=None,
        )
        insert_link(
            conn,
            "ln-13-github",
            "wl-13-links",
            "github",
            external_key="owner/repo#13",
            display_ref="owner/repo#13",
            url="https://github.com/owner/repo/pull/13",
            external_state="closed",
            external_updated_at="2026-01-02T00:00:00Z",
            source_policy="eligible",
            source_acceptance=["github done"],
            synced_at=iso(15),
            stale_at=None,
        )

        # Campaign 1: captured with an authorization offer and four members.
        insert_item(
            conn,
            "wl-15-campaign",
            title="Campaign One",
            description="campaign spec",
            kind="fleet",
            status="captured",
            priority="high",
            execution_mode="manual",
            acceptance_json='["all done"]',
            created_at=iso(15),
            updated_at=iso(15),
        )
        conn.execute(
            "INSERT INTO work_campaigns (campaign_key, work_id, created_at, created_by) VALUES (?,?,?,?)",
            ("camp-1", "wl-15-campaign", iso(15), "admin"),
        )
        spec = worklore_campaigns.spec_fingerprint("campaign spec", ["all done"])
        offer = {
            "allowed_nodes": ["node-a"],
            "per_node_concurrency": 1,
            "attempt_budget": {"cap": 2, "source_ref": "budget-ref"},
            "authorization_ref": "auth-ref",
            "exclusions": ["owner/excluded"],
            "lease_seconds": 300,
        }
        insert_event(
            conn,
            "wl-15-campaign",
            "evt-camp-offer",
            "campaign-offered",
            seq,
            occurred_at=iso(15),
            detail={"offer": offer},
        )
        seq += 1

        def campaign_member(repo, work_id, status, override="", stored=None, **fields):
            insert_item(
                conn,
                work_id,
                title=f"Campaign One [{repo}]",
                description=override,
                kind="repo",
                status=status,
                execution_mode="agent",
                acceptance_json='["all done"]',
                created_at=iso(15),
                updated_at=iso(15),
                **fields,
            )
            conn.execute(
                "INSERT INTO work_campaign_members (campaign_key, repo, work_id, override, "
                "spec_fingerprint, created_at) VALUES (?,?,?,?,?,?)",
                (
                    "camp-1",
                    repo,
                    work_id,
                    override,
                    stored or worklore_campaigns.member_fingerprint(spec, override),
                    iso(15),
                ),
            )

        campaign_member("owner/alpha", "wl-15-m1", "ready", burn_eligible=1, burn_rank=20)
        campaign_member("owner/beta", "wl-15-m2", "ready", burn_eligible=1, burn_rank=21)
        campaign_member("owner/drift", "wl-15-m3", "captured", stored="0" * 64)
        campaign_member(
            "owner/excluded",
            "wl-15-m4",
            "ready",
            burn_eligible=1,
            burn_rank=22,
        )

        # Campaign 2: completed with one completed member.
        insert_item(
            conn,
            "wl-18-campaign-done",
            title="Campaign Done",
            description="done spec",
            kind="fleet",
            status="completed",
            acceptance_json='["finished"]',
            created_at=iso(18),
            updated_at=iso(18),
        )
        conn.execute(
            "INSERT INTO work_campaigns (campaign_key, work_id, created_at, created_by) VALUES (?,?,?,?)",
            ("camp-2", "wl-18-campaign-done", iso(18), "admin"),
        )
        spec_done = worklore_campaigns.spec_fingerprint("done spec", ["finished"])
        insert_item(
            conn,
            "wl-18-m1",
            title="Campaign Done [owner/done]",
            description="",
            kind="repo",
            status="completed",
            execution_mode="agent",
            acceptance_json='["finished"]',
            burn_eligible=0,
            created_at=iso(18),
            updated_at=iso(18),
        )
        conn.execute(
            "INSERT INTO work_campaign_members (campaign_key, repo, work_id, override, "
            "spec_fingerprint, created_at) VALUES (?,?,?,?,?,?)",
            (
                "camp-2",
                "owner/done",
                "wl-18-m1",
                "",
                worklore_campaigns.member_fingerprint(spec_done, ""),
                iso(18),
            ),
        )

        # Ownership snapshots (stored as immutable ownership events).
        offered = ownership_snapshot(
            state="offered",
            offered_to="node-a",
            granted_by={"actor_id": "admin", "actor_type": "operator"},
            exclusions=[],
            authorization_ref="auth-ref",
            attempt_budget={"cap": 2, "source_ref": "budget-ref"},
            last_seq=seq,
            updated_at=iso(10),
        )
        insert_event(
            conn,
            "wl-10-offered",
            "own-offered-10",
            "ownership-offered",
            seq,
            detail={"action": "offer", "authority": {}, "ownership": offered},
        )
        seq += 1
        owned = ownership_snapshot(
            state="owned",
            generation=1,
            revision=1,
            owner_node="node-b",
            holder_hash="a" * 64,
            last_seq=seq,
            updated_at=iso(9),
        )
        insert_event(
            conn,
            "wl-09-owned",
            "own-owned-09",
            "ownership-accepted",
            seq,
            detail={"action": "accept", "authority": {}, "ownership": owned},
        )
        seq += 1
        member_owned = ownership_snapshot(
            state="owned",
            generation=1,
            revision=1,
            owner_node="node-a",
            holder_hash="b" * 64,
            next_action={"kind": "await-checks", "resume_condition": "checks green"},
            repo_identity="owner/beta",
            write_scope=["src"],
            source_revision="c" * 40,
            evidence_refs=[],
            campaign_key="camp-1",
            campaign_repo="owner/beta",
            campaign_offer_event="evt-camp-offer",
            expires_at=FUTURE,
            last_seq=seq,
            updated_at=iso(15),
        )
        insert_event(
            conn,
            "wl-15-m2",
            "own-taken-m2",
            "ownership-taken",
            seq,
            detail={"action": "take", "authority": {}, "ownership": member_owned},
        )
        seq += 1

        # Events for wl-14-events: 24 visible events including timestamp ties
        # and one hidden external-ownership event in the middle.
        for index in range(1, 26):
            occurred = iso(20 + (index // 3))
            event_type = "updated" if index % 2 else "comment"
            if index == 12:
                insert_event(
                    conn,
                    "wl-14-events",
                    f"evt-14-hidden-{index:02d}",
                    "external-ownership-admitted",
                    seq,
                    occurred_at=occurred,
                    detail={"hidden": True},
                )
            else:
                insert_event(
                    conn,
                    "wl-14-events",
                    f"evt-14-{index:02d}",
                    event_type,
                    seq,
                    occurred_at=occurred,
                    detail={
                        "index": index,
                        "text": f"event {index} café 🎉",
                        "nested": {"b": 2, "a": [1, 2.5, None, True]},
                    },
                    from_status="captured",
                    to_status="captured",
                )
            seq += 1
        for work_id, created in (
            ("wl-01-ready", iso(1)),
            ("wl-02-imported", iso(2)),
            ("wl-13-links", iso(13)),
            ("wl-15-m1", iso(15)),
        ):
            insert_event(
                conn,
                work_id,
                f"evt-created-{work_id}",
                "created",
                seq,
                occurred_at=created,
                detail={},
                from_status=None,
                to_status="captured",
            )
            seq += 1

        # 51 links on one item to exercise list projection truncation.
        insert_item(
            conn,
            "wl-16-many-links",
            title="Many links",
            created_at=iso(19),
            updated_at=iso(19),
        )
        for index in range(51):
            insert_link(
                conn,
                f"ln-16-{index:03d}",
                "wl-16-many-links",
                "url",
                external_key=f"https://example.test/many/{index:03d}",
                display_ref=f"many {index}",
                url=f"https://example.test/many/{index:03d}",
                source_policy="eligible",
                synced_at=iso(19),
                stale_at=None,
            )

        # Work edges: dependency graph for ready/burn. blocked-source is a
        # captured item; blocks edge hides the ready target, parent-child
        # hides the parent and propagates blockers.
        insert_item(
            conn,
            "wl-20-blocker",
            title="Blocker source",
            status="captured",
            created_at=iso(20),
            updated_at=iso(20),
        )
        insert_item(
            conn,
            "wl-21-blocked-ready",
            title="Blocked by dependency",
            status="ready",
            burn_eligible=1,
            burn_rank=30,
            acceptance_json='["x"]',
            ready_at=iso(0),
            created_at=iso(21),
            updated_at=iso(21),
        )
        insert_item(
            conn,
            "wl-22-parent",
            title="Parent ready item",
            status="ready",
            burn_eligible=1,
            burn_rank=31,
            acceptance_json='["x"]',
            ready_at=iso(0),
            created_at=iso(22),
            updated_at=iso(22),
        )
        insert_item(
            conn,
            "wl-23-child",
            title="Child ready item",
            status="ready",
            burn_eligible=1,
            burn_rank=32,
            acceptance_json='["x"]',
            ready_at=iso(0),
            created_at=iso(23),
            updated_at=iso(23),
        )
        insert_item(
            conn,
            "wl-24-cycle-a",
            title="Cycle A",
            status="ready",
            burn_eligible=1,
            burn_rank=33,
            acceptance_json='["x"]',
            ready_at=iso(0),
            created_at=iso(24),
            updated_at=iso(24),
        )
        insert_item(
            conn,
            "wl-25-cycle-b",
            title="Cycle B",
            status="ready",
            burn_eligible=1,
            burn_rank=34,
            acceptance_json='["x"]',
            ready_at=iso(0),
            created_at=iso(25),
            updated_at=iso(25),
        )
        worklore_edges.ensure_schema(conn)
        conn.execute(
            "INSERT INTO work_edges (edge_id, source_work_id, target_work_id, edge_type, created_at) "
            "VALUES (?,?,?,?,?)",
            ("wle-1", "wl-20-blocker", "wl-21-blocked-ready", "blocks", iso(20)),
        )
        conn.execute(
            "INSERT INTO work_edges (edge_id, source_work_id, target_work_id, edge_type, created_at) "
            "VALUES (?,?,?,?,?)",
            ("wle-2", "wl-22-parent", "wl-23-child", "parent-child", iso(22)),
        )
        conn.execute(
            "INSERT INTO work_edges (edge_id, source_work_id, target_work_id, edge_type, created_at) "
            "VALUES (?,?,?,?,?)",
            ("wle-3", "wl-24-cycle-a", "wl-25-cycle-b", "blocks", iso(24)),
        )
        conn.execute(
            "INSERT INTO work_edges (edge_id, source_work_id, target_work_id, edge_type, created_at) "
            "VALUES (?,?,?,?,?)",
            ("wle-4", "wl-25-cycle-b", "wl-24-cycle-a", "blocks", iso(25)),
        )
        conn.commit()
        return {
            "node-a": NODE_TOKENS["node-a"],
            "node-b": NODE_TOKENS["node-b"],
            "revoked": NODE_TOKENS["revoked"],
            "reserved": NODE_TOKENS["reserved"],
        }
    finally:
        conn.close()


def seed_timestamps(path: Path):
    """Fixture exercising Python fromisoformat forms in burn, ready and campaigns."""
    conn = fleet_hub.init_db(path)
    try:
        seed_nodes(conn)
        seq = 1
        review_forms = [
            ("wl-ts-basic-past", "20250101"),
            ("wl-ts-week-past", "2025-W01-3"),
            ("wl-ts-hour-past", "2025-01-01T12"),
            ("wl-ts-basicdt-past", "20250101T120000"),
            ("wl-ts-frac-past", "2025-01-01T12:00:00.123456789"),
            ("wl-ts-offset-past", "2025-01-01T12:00:00+02:30"),
            ("wl-ts-equal", "20260101"),
            ("wl-ts-basic-future", "20260102"),
            ("wl-ts-week-future", "2026-W01-5"),
            ("wl-ts-hour-future", "2026-01-02T00"),
            ("wl-ts-basicdt-future", "20260102T000000"),
            ("wl-ts-invalid-cal", "2025-02-30"),
            ("wl-ts-lower-z", "2025-01-01T12:00:00z"),
        ]
        for rank, (work_id, review_after) in enumerate(review_forms, start=1):
            insert_item(
                conn,
                work_id,
                title=work_id,
                status="ready",
                burn_eligible=1,
                burn_rank=rank,
                acceptance_json='["x"]',
                review_after=review_after,
                ready_at=iso(0),
                created_at=iso(rank),
                updated_at=iso(rank),
            )

        # Campaign with members whose review_after and ownership expires_at
        # values use the same Python timestamp forms.
        insert_item(
            conn,
            "wl-ts-camp",
            title="Timestamp Campaign",
            description="ts spec",
            kind="fleet",
            status="captured",
            execution_mode="manual",
            acceptance_json='["ts done"]',
            created_at=iso(0),
            updated_at=iso(0),
        )
        conn.execute(
            "INSERT INTO work_campaigns (campaign_key, work_id, created_at, created_by) VALUES (?,?,?,?)",
            ("camp-ts", "wl-ts-camp", iso(0), "admin"),
        )
        spec = worklore_campaigns.spec_fingerprint("ts spec", ["ts done"])
        offer = {
            "allowed_nodes": ["node-a", "node-b"],
            "per_node_concurrency": 5,
            "attempt_budget": {"cap": 2, "source_ref": "budget-ref"},
            "authorization_ref": "auth-ref",
            "exclusions": [],
            "lease_seconds": 300,
        }
        insert_event(
            conn,
            "wl-ts-camp",
            "evt-ts-offer",
            "campaign-offered",
            seq,
            occurred_at=iso(0),
            detail={"offer": offer},
        )
        seq += 1

        def member(repo, work_id, review_after=None, *, expires_at=None, status="ready"):
            insert_item(
                conn,
                work_id,
                title=f"Timestamp Campaign [{repo}]",
                description="",
                kind="repo",
                status=status,
                burn_eligible=1,
                burn_rank=100,
                execution_mode="agent",
                acceptance_json='["ts done"]',
                review_after=review_after,
                created_at=iso(0),
                updated_at=iso(0),
            )
            conn.execute(
                "INSERT INTO work_campaign_members (campaign_key, repo, work_id, override, "
                "spec_fingerprint, created_at) VALUES (?,?,?,?,?,?)",
                (
                    "camp-ts",
                    repo,
                    work_id,
                    "",
                    worklore_campaigns.member_fingerprint(spec, ""),
                    iso(0),
                ),
            )
            if expires_at is not None:
                nonlocal seq
                owned = ownership_snapshot(
                    state="owned",
                    generation=1,
                    revision=1,
                    owner_node="node-b",
                    holder_hash="c" * 64,
                    campaign_key="camp-ts",
                    campaign_repo=repo,
                    campaign_offer_event="evt-ts-offer",
                    expires_at=expires_at,
                    last_seq=seq,
                    updated_at=iso(0),
                )
                insert_event(
                    conn,
                    work_id,
                    f"own-taken-{work_id}",
                    "ownership-taken",
                    seq,
                    occurred_at=iso(0),
                    detail={"action": "take", "authority": {}, "ownership": owned},
                )
                seq += 1

        member("owner/ts-basic-past", "wl-ts-m-basic-past", "20250101")
        member("owner/ts-week-past", "wl-ts-m-week-past", "2025-W01-3")
        member("owner/ts-equal", "wl-ts-m-equal", "20260101")
        member("owner/ts-week-future", "wl-ts-m-week-future", "2026-W01-5")
        member("owner/ts-hour-future", "wl-ts-m-hour-future", "2026-01-02T00")
        member("owner/ts-invalid", "wl-ts-m-invalid", "2025-02-30")
        member("owner/ts-lower-z", "wl-ts-m-lower-z", "2025-01-01T12:00:00z")
        member("owner/ts-exp-basic", "wl-ts-m-exp-basic", expires_at="20250101T120000+0000")
        member("owner/ts-exp-hour", "wl-ts-m-exp-hour", expires_at="2025-01-01T12+00")
        member("owner/ts-exp-week", "wl-ts-m-exp-week", expires_at="2025-W01-3T12:00:00Z")
        member("owner/ts-exp-naive", "wl-ts-m-exp-naive", expires_at="20250101")
        member("owner/ts-exp-invalid", "wl-ts-m-exp-invalid", expires_at="2025-02-30T00:00:00+00:00")
        member("owner/ts-exp-lower-z", "wl-ts-m-exp-lower-z", expires_at="2025-01-01T12:00:00z")
        conn.commit()
        return {
            "node-a": NODE_TOKENS["node-a"],
            "node-b": NODE_TOKENS["node-b"],
            "revoked": NODE_TOKENS["revoked"],
            "reserved": NODE_TOKENS["reserved"],
        }
    finally:
        conn.close()


def seed_timestamp_c_forms(path: Path):
    """Fixture for CPython C fromisoformat-only timestamp shapes.

    The parity harness clock wrapper forces Python's pure-Python _pydatetime,
    which lacks these C-parser forms; this fixture uses far past/future years
    so it can run both hubs on the normal production C datetime path.
    """
    conn = fleet_hub.init_db(path)
    try:
        seed_nodes(conn)
        seq = 1
        past_forms = [
            ("wl-tsc-space-z", "2000-01-01T12:00:00 Z"),
            ("wl-tsc-hour-space-z", "2000-01-01T12 Z"),
            ("wl-tsc-hour-space-offset", "2000-01-01T12 +02:00"),
            ("wl-tsc-basic-short-z", "20000101T120Z"),
            ("wl-tsc-sep-short-z", "2000-01-01T120Z"),
            ("wl-tsc-colon-frac", "2000-01-01T12:34:56:123456"),
            ("wl-tsc-colon-frac-offset", "2000-01-01T12:34:56:123456+02:30"),
            ("wl-tsc-multi-frac-z", "2000-01-01T12:00:00.123456.789Z"),
        ]
        future_forms = [
            ("wl-tsc-future-space-z", "9000-01-01T12:00:00 Z"),
            ("wl-tsc-future-short-z", "9000-01-01T120Z"),
            ("wl-tsc-future-colon-frac", "9000-01-01T12:34:56:123456"),
            ("wl-tsc-future-multi-frac-z", "9000-01-01T12:00:00.123456.789Z"),
        ]
        invalid_forms = [
            ("wl-tsc-invalid-multi-no-tz", "2000-01-01T12:00:00.123456.789"),
            ("wl-tsc-invalid-double-space", "2000-01-01T12  Z"),
        ]
        for rank, (work_id, review_after) in enumerate(
            past_forms + future_forms + invalid_forms, start=1
        ):
            insert_item(
                conn,
                work_id,
                title=work_id,
                status="ready",
                burn_eligible=1,
                burn_rank=rank,
                acceptance_json='["x"]',
                review_after=review_after,
                ready_at=iso(0),
                created_at=iso(rank),
                updated_at=iso(rank),
            )

        insert_item(
            conn,
            "wl-tsc-camp",
            title="C Timestamp Campaign",
            description="tsc spec",
            kind="fleet",
            status="captured",
            execution_mode="manual",
            acceptance_json='["tsc done"]',
            created_at=iso(0),
            updated_at=iso(0),
        )
        conn.execute(
            "INSERT INTO work_campaigns (campaign_key, work_id, created_at, created_by) VALUES (?,?,?,?)",
            ("camp-tsc", "wl-tsc-camp", iso(0), "admin"),
        )
        spec = worklore_campaigns.spec_fingerprint("tsc spec", ["tsc done"])
        offer = {
            "allowed_nodes": ["node-a", "node-b"],
            "per_node_concurrency": 5,
            "attempt_budget": {"cap": 2, "source_ref": "budget-ref"},
            "authorization_ref": "auth-ref",
            "exclusions": [],
            "lease_seconds": 300,
        }
        insert_event(
            conn,
            "wl-tsc-camp",
            "evt-tsc-offer",
            "campaign-offered",
            seq,
            occurred_at=iso(0),
            detail={"offer": offer},
        )
        seq += 1

        def member(repo, work_id, review_after=None, *, expires_at=None):
            insert_item(
                conn,
                work_id,
                title=f"C Timestamp Campaign [{repo}]",
                description="",
                kind="repo",
                status="ready",
                burn_eligible=1,
                burn_rank=100,
                execution_mode="agent",
                acceptance_json='["tsc done"]',
                review_after=review_after,
                created_at=iso(0),
                updated_at=iso(0),
            )
            conn.execute(
                "INSERT INTO work_campaign_members (campaign_key, repo, work_id, override, "
                "spec_fingerprint, created_at) VALUES (?,?,?,?,?,?)",
                (
                    "camp-tsc",
                    repo,
                    work_id,
                    "",
                    worklore_campaigns.member_fingerprint(spec, ""),
                    iso(0),
                ),
            )
            if expires_at is not None:
                nonlocal seq
                owned = ownership_snapshot(
                    state="owned",
                    generation=1,
                    revision=1,
                    owner_node="node-b",
                    holder_hash="d" * 64,
                    campaign_key="camp-tsc",
                    campaign_repo=repo,
                    campaign_offer_event="evt-tsc-offer",
                    expires_at=expires_at,
                    last_seq=seq,
                    updated_at=iso(0),
                )
                insert_event(
                    conn,
                    work_id,
                    f"own-taken-{work_id}",
                    "ownership-taken",
                    seq,
                    occurred_at=iso(0),
                    detail={"action": "take", "authority": {}, "ownership": owned},
                )
                seq += 1

        member("owner/tsc-m-basic-short-z", "wl-tsc-m-basic-short-z", "20000101T120Z")
        member("owner/tsc-m-colon-frac", "wl-tsc-m-colon-frac", "2000-01-01T12:34:56:123456")
        member(
            "owner/tsc-m-multi-frac-z",
            "wl-tsc-m-multi-frac-z",
            "2000-01-01T12:00:00.123456.789Z",
        )
        member("owner/tsc-m-future-space-z", "wl-tsc-m-future-space-z", "9000-01-01T12:00:00 Z")
        member("owner/tsc-m-future-short-z", "wl-tsc-m-future-short-z", "9000-01-01T120Z")
        member("owner/tsc-m-exp-space-z", "wl-tsc-m-exp-space-z", expires_at="2000-01-01T12:00:00 Z")
        member(
            "owner/tsc-m-exp-colon-frac",
            "wl-tsc-m-exp-colon-frac",
            expires_at="2000-01-01T12:34:56:123456+00:00",
        )
        member(
            "owner/tsc-m-exp-multi-frac-z",
            "wl-tsc-m-exp-multi-frac-z",
            expires_at="2000-01-01T12:00:00.123456.789Z",
        )
        member("owner/tsc-m-exp-short-z", "wl-tsc-m-exp-short-z", expires_at="2000-01-01T120Z")
        member(
            "owner/tsc-m-exp-future-space-z",
            "wl-tsc-m-exp-future-space-z",
            expires_at="9000-01-01T12:00:00 Z",
        )
        member(
            "owner/tsc-m-exp-future-colon-frac",
            "wl-tsc-m-exp-future-colon-frac",
            expires_at="9000-01-01T12:34:56:123456+00:00",
        )
        conn.commit()
        return {
            "node-a": NODE_TOKENS["node-a"],
            "node-b": NODE_TOKENS["node-b"],
            "revoked": NODE_TOKENS["revoked"],
            "reserved": NODE_TOKENS["reserved"],
        }
    finally:
        conn.close()


def seed_writable(path: Path):
    """Populated fixture without the pre-seeded dependency cycle so edge writes
    can be exercised while read/projection breadth stays available."""
    tokens = seed_populated(path)
    connection = sqlite3.connect(path)
    try:
        connection.execute("DELETE FROM work_edges WHERE edge_id IN ('wle-3', 'wle-4')")
        connection.commit()
    finally:
        connection.close()
    return tokens



PHASE2_NONCE = "A" * 43
PHASE2_HOLDER_HASH = hashlib.sha256(
    base64.urlsafe_b64decode(PHASE2_NONCE + "=")
).hexdigest()
PHASE2_OTHER_NONCE = base64.urlsafe_b64encode(b"\x01" * 32).decode().rstrip("=")


def seed_phase2(path: Path):
    """Phase-2 lifecycle fixture: fleet-run events, link ceilings, adapter-owned
    links, campaign grants and attempt ceiling rows."""
    tokens = seed_writable(path)
    conn = sqlite3.connect(path)
    try:
        seq = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM work_events").fetchone()[0] + 1
        for node_id, run_id in (
            ("node-a", "run-1"),
            ("node-b", "run-2"),
            ("node-b", "run-4"),
            ("node-b", "run-4-new"),
            ("node-b", "run-4-m2"),
            ("node-b", "run-m1"),
            ("node-b", "run-hist"),
            ("node-b", PHASE2_NONCE),
            ("node-a", "run-new"),
            ("node-a", "run-trim"),
            ("node-a", "run-ceil"),
        ):
            conn.execute(
                "INSERT INTO events (node_id, run_id, sequence, digest, state, ts, received_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (node_id, run_id, 1, f"digest-{node_id}-{run_id}", "done", iso(1), iso(1)),
            )

        insert_item(
            conn,
            "wl-30-fleet",
            title="Fleet run retention",
            status="ready",
            acceptance_json='["x"]',
            ready_at=iso(0),
            created_at=iso(30),
            updated_at=iso(30),
        )
        for index in range(51):
            insert_link(
                conn,
                f"ln-fleet-{index:03d}",
                "wl-30-fleet",
                "fleet-run",
                external_key=f"node-a/old-{index:03d}",
                display_ref=f"node-a/old-{index:03d}",
                source_policy="eligible",
                synced_at=iso(30),
                stale_at=None,
            )

        insert_item(
            conn,
            "wl-31-full-links",
            title="Full links",
            created_at=iso(31),
            updated_at=iso(31),
        )
        for index in range(200):
            insert_link(
                conn,
                f"ln-full-{index:03d}",
                "wl-31-full-links",
                "url",
                external_key=f"https://example.test/full/{index:03d}",
                display_ref=f"full {index}",
                url=f"https://example.test/full/{index:03d}",
                source_policy="eligible",
                synced_at=iso(31),
                stale_at=None,
            )

        insert_item(
            conn,
            "wl-32-owned",
            title="Adapter owned link",
            created_at=iso(32),
            updated_at=iso(32),
        )
        insert_link(
            conn,
            "ln-32-github",
            "wl-32-owned",
            "github",
            external_key="owner/repo#32",
            display_ref="owner/repo#32",
            source_policy="closed",
            source_acceptance=["closed"],
            synced_at=iso(32),
            adapter_id="github:owner",
            owner_node="node-b",
        )
        conn.execute(
            "UPDATE work_links SET adapter_id = ?, owner_node = ? WHERE link_id = 'ln-02-github'",
            ("github:owner", "node-a"),
        )

        # Campaign whose only member is terminal: its campaign item can complete.
        insert_item(
            conn,
            "wl-33-camp",
            title="Camp Ready",
            description="ready spec",
            kind="fleet",
            status="ready",
            execution_mode="manual",
            acceptance_json='["x"]',
            ready_at=iso(33),
            created_at=iso(33),
            updated_at=iso(33),
        )
        conn.execute(
            "INSERT INTO work_campaigns (campaign_key, work_id, created_at, created_by) VALUES (?,?,?,?)",
            ("camp-3", "wl-33-camp", iso(33), "admin"),
        )
        spec3 = worklore_campaigns.spec_fingerprint("ready spec", ["x"])
        insert_item(
            conn,
            "wl-33-m1",
            title="Camp Ready [owner/ready]",
            description="",
            kind="repo",
            status="completed",
            execution_mode="agent",
            acceptance_json='["x"]',
            burn_eligible=0,
            created_at=iso(33),
            updated_at=iso(33),
        )
        conn.execute(
            "INSERT INTO work_campaign_members (campaign_key, repo, work_id, override, "
            "spec_fingerprint, created_at) VALUES (?,?,?,?,?,?)",
            ("camp-3", "owner/ready", "wl-33-m1", "", worklore_campaigns.member_fingerprint(spec3, ""), iso(33)),
        )

        insert_item(
            conn,
            "wl-34-attempt",
            title="Attempt target",
            status="ready",
            acceptance_json='["x"]',
            ready_at=iso(0),
            created_at=iso(34),
            updated_at=iso(34),
        )

        insert_item(
            conn,
            "wl-35-ceiling",
            title="Attempt ceiling",
            status="ready",
            acceptance_json='["x"]',
            ready_at=iso(0),
            created_at=iso(35),
            updated_at=iso(35),
        )
        for _ in range(100):
            insert_event(
                conn,
                "wl-35-ceiling",
                f"evt-ceiling-{seq:04d}",
                "attempt-started",
                seq,
                occurred_at=iso(35),
                detail={"action": "started"},
            )
            seq += 1

        insert_item(
            conn,
            "wl-40-camp",
            title="Camp Four",
            description="camp four spec",
            kind="fleet",
            status="captured",
            execution_mode="manual",
            acceptance_json='["x"]',
            created_at=iso(40),
            updated_at=iso(40),
        )
        conn.execute(
            "INSERT INTO work_campaigns (campaign_key, work_id, created_at, created_by) VALUES (?,?,?,?)",
            ("camp-4", "wl-40-camp", iso(40), "admin"),
        )
        offer4 = {
            "allowed_nodes": ["node-b"],
            "per_node_concurrency": 2,
            "attempt_budget": {"cap": 2, "source_ref": "budget-4"},
            "authorization_ref": "auth-4",
            "exclusions": ["owner/excluded"],
            "lease_seconds": 300,
        }
        insert_event(
            conn,
            "wl-40-camp",
            "evt-camp4-offer",
            "campaign-offered",
            seq,
            occurred_at=iso(40),
            detail={"offer": offer4},
        )
        seq += 1
        spec4 = worklore_campaigns.spec_fingerprint("camp four spec", ["x"])
        insert_item(
            conn,
            "wl-40-m1",
            title="Camp Four [owner/m4]",
            description="",
            kind="repo",
            status="ready",
            execution_mode="agent",
            acceptance_json='["x"]',
            burn_eligible=1,
            burn_rank=40,
            ready_at=iso(0),
            created_at=iso(40),
            updated_at=iso(40),
        )
        conn.execute(
            "INSERT INTO work_campaign_members (campaign_key, repo, work_id, override, "
            "spec_fingerprint, created_at) VALUES (?,?,?,?,?,?)",
            ("camp-4", "owner/m4", "wl-40-m1", "", worklore_campaigns.member_fingerprint(spec4, ""), iso(40)),
        )
        owned4 = ownership_snapshot(
            state="owned",
            generation=1,
            revision=1,
            owner_node="node-b",
            holder_hash=PHASE2_HOLDER_HASH,
            campaign_key="camp-4",
            campaign_repo="owner/m4",
            campaign_offer_event="evt-camp4-offer",
            expires_at=FUTURE,
            last_seq=seq,
            updated_at=iso(40),
        )
        insert_event(
            conn,
            "wl-40-m1",
            "own-taken-m4",
            "ownership-taken",
            seq,
            occurred_at=iso(40),
            detail={"action": "take", "authority": {}, "ownership": owned4},
        )
        seq += 1
        insert_link(
            conn,
            "ln-m4-fleet",
            "wl-40-m1",
            "fleet-run",
            external_key="node-b/run-4",
            display_ref="node-b/run-4",
            source_policy="eligible",
            synced_at=iso(40),
            stale_at=None,
        )
        insert_event(
            conn,
            "wl-40-m1",
            "evt-exec-m4",
            "execution-linked",
            seq,
            occurred_at=iso(40),
            detail={
                "external_key": "node-b/run-4",
                "campaign_grant": {
                    "generation": 1,
                    "holder_hash": PHASE2_HOLDER_HASH,
                    "campaign_offer_event": "evt-camp4-offer",
                },
            },
            node_id="node-b",
            run_id="run-4",
        )
        seq += 1
        insert_event(
            conn,
            "wl-40-m1",
            "evt-exec-hist",
            "execution-linked",
            seq,
            occurred_at=iso(40),
            detail={"external_key": "node-b/run-hist"},
            node_id="node-b",
            run_id="run-hist",
        )
        seq += 1
        insert_item(
            conn,
            "wl-40-m2",
            title="Camp Four [owner/m2]",
            description="",
            kind="repo",
            status="ready",
            execution_mode="agent",
            acceptance_json='["x"]',
            burn_eligible=1,
            burn_rank=41,
            ready_at=iso(0),
            created_at=iso(40),
            updated_at=iso(40),
        )
        conn.execute(
            "INSERT INTO work_campaign_members (campaign_key, repo, work_id, override, "
            "spec_fingerprint, created_at) VALUES (?,?,?,?,?,?)",
            ("camp-4", "owner/m2", "wl-40-m2", "", worklore_campaigns.member_fingerprint(spec4, ""), iso(40)),
        )
        owned_m2 = ownership_snapshot(
            state="owned",
            generation=1,
            revision=1,
            owner_node="node-b",
            holder_hash=PHASE2_HOLDER_HASH,
            campaign_key="camp-4",
            campaign_repo="owner/m2",
            campaign_offer_event="evt-camp4-offer",
            expires_at=FUTURE,
            last_seq=seq,
            updated_at=iso(40),
        )
        insert_event(
            conn,
            "wl-40-m2",
            "own-taken-m4-2",
            "ownership-taken",
            seq,
            occurred_at=iso(40),
            detail={"action": "take", "authority": {}, "ownership": owned_m2},
        )
        seq += 1
        insert_link(
            conn,
            "ln-m4-2-fleet",
            "wl-40-m2",
            "fleet-run",
            external_key="node-b/run-4-m2",
            display_ref="node-b/run-4-m2",
            source_policy="eligible",
            synced_at=iso(40),
            stale_at=None,
        )
        insert_event(
            conn,
            "wl-40-m2",
            "evt-exec-m4-2",
            "execution-linked",
            seq,
            occurred_at=iso(40),
            detail={
                "external_key": "node-b/run-4-m2",
                "campaign_grant": {
                    "generation": 2,
                    "holder_hash": PHASE2_HOLDER_HASH,
                    "campaign_offer_event": "evt-camp4-offer",
                },
            },
            node_id="node-b",
            run_id="run-4-m2",
        )
        seq += 1
        conn.commit()
        return tokens
    finally:
        conn.close()



PHASE3_NONCE = base64.urlsafe_b64encode(b"c" * 32).decode().rstrip("=")
PHASE3_HOLDER_HASH = hashlib.sha256(
    base64.urlsafe_b64decode(PHASE3_NONCE + "=")
).hexdigest()


def seed_phase3(path: Path):
    """Phase-3 verification fixture: liveness facts, ownership checkpoints and
    reports, prepared handoff context, PR links/graphs and required-check
    observation events."""
    tokens = seed_phase2(path)
    conn = sqlite3.connect(path)
    try:
        seq = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM work_events").fetchone()[0] + 1

        def next_seq():
            nonlocal seq
            value = seq
            seq += 1
            return value

        def ownership_event(work_id, event_id, event_type, snapshot):
            insert_event(
                conn,
                work_id,
                event_id,
                event_type,
                next_seq(),
                occurred_at=iso(0),
                detail={"action": "accept", "authority": {}, "ownership": snapshot},
            )

        def owned_snapshot(work_id, **overrides):
            snapshot = ownership_snapshot(
                state="owned",
                generation=1,
                revision=2,
                owner_node="node-a",
                holder_hash=PHASE3_HOLDER_HASH,
                last_seq=seq,
                updated_at=iso(-600),
            )
            snapshot.update(overrides)
            return snapshot

        def add_session(
            node,
            session_id,
            repo,
            *,
            state="active",
            heartbeat=None,
            ended_at=None,
            expires_at=START + 900,
            cloud=None,
        ):
            heartbeat = iso(0) if heartbeat is None else heartbeat
            conn.execute(
                "INSERT INTO interactive_sessions (node_id, harness, session_id, repo_identity, "
                "identity_scope, repo_label, checkout_path, branch, dirty_paths_json, "
                "dirty_truncated, state, started_at, heartbeat_at, ended_at, ttl_seconds, "
                "expires_at, cloud_context_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    node,
                    "claude",
                    session_id,
                    repo,
                    "node",
                    repo.rsplit("/", 1)[-1],
                    "/tmp/work",
                    None,
                    "[]",
                    0,
                    state,
                    heartbeat,
                    heartbeat,
                    ended_at,
                    900,
                    expires_at,
                    json.dumps(cloud) if cloud is not None else None,
                ),
            )

        def add_claim(node, target, *, renewed=None, acquired=None, expires_at=START + 900):
            renewed = iso(-5) if renewed is None else renewed
            acquired = iso(-5) if acquired is None else acquired
            conn.execute(
                "INSERT INTO claim_fences (target, generation) VALUES (?, 1)", (target,)
            )
            conn.execute(
                "INSERT INTO claims (target, owner_node, holder_token, acquired_at, renewed_at, "
                "ttl_seconds, expires_at) VALUES (?,?,?,?,?,?,?)",
                (target, node, "fixture-holder-token", acquired, renewed, 900, expires_at),
            )

        def add_run(node, run, state="run.completed", ts=None):
            ts = iso(-5) if ts is None else ts
            conn.execute(
                "INSERT INTO events (node_id, run_id, sequence, digest, state, ts, received_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (node, run, 1, f"digest-{node}-{run}", state, ts, ts),
            )

        # Effective acceptance source link for prepared handoff tests.
        insert_item(
            conn,
            "wl-50-live",
            title="Prepared live owner",
            description="checkpointed work",
            status="ready",
            acceptance_json='["own done"]',
            ready_at=iso(0),
            version=4,
            created_at=iso(50),
            updated_at=iso(50),
        )
        insert_link(
            conn,
            "ln-50-source",
            "wl-50-live",
            "brigade",
            external_key="brigade-50",
            display_ref="brigade 50",
            source_policy="eligible",
            source_acceptance=["source criterion"],
            synced_at=iso(0),
            stale_at=None,
        )
        # Shape produced by fleet_dot.validate_ownership_report for the report
        # envelope, with the stored reporter attribution appended.
        stored_report = {
            "version": 1,
            "provider": "dot",
            "agent_label": "worker-a",
            "sequence": 91,
            "source": "explicit-metadata",
            "source_scope": "explicit-session",
            "coverage": "explicitly-reported-sessions",
            "observed_at": iso(0),
            "session_id": "session-a",
            "repo_identity": "github.com/example/project",
            "progress": "Checking fixture café 🎉",
            "evidence_refs": ["receipt-a", "https://example.com/check/1"],
            "evidence_verification": "reported-unverified",
            "provider_lifecycle": "unobserved",
            "reporter_node": "node-a",
        }
        live_snapshot = owned_snapshot(
            "wl-50-live",
            revision=3,
            repo_identity="example/project",
            write_scope=["src"],
            source_revision="a" * 40,
            next_action={"kind": "verify", "resume_condition": ""},
            evidence_refs=[],
            conflict_check="path-admission",
            last_report=stored_report,
        )
        live_snapshot["last_seq"] = seq
        ownership_event("wl-50-live", "own-live-50", "ownership-accepted", live_snapshot)
        add_session("node-a", "sess-live", "Example/Project", heartbeat=iso(0))
        add_claim("node-a", "example/project@worktree", renewed=iso(-5), acquired=iso(-5))
        for run, stamp in (("run-50", iso(-10)), ("run-51", iso(-10))):
            insert_event(
                conn,
                "wl-50-live",
                f"exec-{run}",
                "execution-linked",
                next_seq(),
                occurred_at=stamp,
                detail={"external_key": f"node-a/{run}"},
                node_id="node-a",
                run_id=run,
            )
        insert_event(
            conn,
            "wl-50-live",
            "exec-run-50-repeat",
            "execution-linked",
            next_seq(),
            occurred_at=iso(-10),
            detail={"external_key": "node-a/run-50"},
            node_id="node-a",
            run_id="run-50",
        )
        add_run("node-a", "run-50", state="run.failed", ts=iso(-10))

        # Idle owner: counted ended session after ownership update.
        insert_item(
            conn,
            "wl-51-idle",
            title="Idle owner",
            status="ready",
            acceptance_json='["x"]',
            created_at=iso(51),
            updated_at=iso(51),
        )
        idle_snapshot = owned_snapshot(
            "wl-51-idle",
            repo_identity="example/idle",
            updated_at=iso(-600),
        )
        idle_snapshot["last_seq"] = seq
        ownership_event("wl-51-idle", "own-idle-51", "ownership-accepted", idle_snapshot)
        add_session(
            "node-a",
            "sess-idle",
            "example/idle",
            state="ended",
            heartbeat=iso(-10),
            ended_at=iso(0),
        )

        # Terminal execution: linked run after generation start ended.
        insert_item(
            conn,
            "wl-52-terminal",
            title="Terminal execution",
            status="ready",
            acceptance_json='["x"]',
            created_at=iso(52),
            updated_at=iso(52),
        )
        terminal_snapshot = owned_snapshot(
            "wl-52-terminal",
            owner_node="node-b",
            repo_identity="example/terminal",
        )
        terminal_snapshot["last_seq"] = seq
        ownership_event("wl-52-terminal", "own-term-52", "ownership-accepted", terminal_snapshot)
        insert_event(
            conn,
            "wl-52-terminal",
            "exec-term-52",
            "execution-linked",
            next_seq(),
            occurred_at=iso(-5),
            detail={"external_key": "node-b/run-term"},
            node_id="node-b",
            run_id="run-term",
        )
        add_run("node-b", "run-term", state="run.completed", ts=iso(-5))

        # Lapsed campaign lease: expires wins even over a live session.
        insert_item(
            conn,
            "wl-53-lease",
            title="Lapsed lease",
            status="ready",
            acceptance_json='["x"]',
            created_at=iso(53),
            updated_at=iso(53),
        )
        lease_snapshot = owned_snapshot(
            "wl-53-lease",
            repo_identity="example/lease",
            expires_at="2025-12-31T23:00:00+00:00",
        )
        lease_snapshot["last_seq"] = seq
        ownership_event("wl-53-lease", "own-lease-53", "ownership-accepted", lease_snapshot)
        add_session("node-a", "sess-lease", "example/lease", heartbeat=iso(-10))

        # No repository identity: no session/claim/run facts are scoped.
        insert_item(
            conn,
            "wl-54-unknown",
            title="Unknown liveness",
            status="ready",
            acceptance_json='["x"]',
            created_at=iso(54),
            updated_at=iso(54),
        )
        unknown_snapshot = owned_snapshot("wl-54-unknown")
        unknown_snapshot["last_seq"] = seq
        ownership_event("wl-54-unknown", "own-unknown-54", "ownership-accepted", unknown_snapshot)

        # Finished v2 cloud report is not a live session; heartbeat still freshness.
        insert_item(
            conn,
            "wl-59-cloud",
            title="Finished cloud session",
            status="ready",
            acceptance_json='["x"]',
            created_at=iso(59),
            updated_at=iso(59),
        )
        cloud_snapshot = owned_snapshot("wl-59-cloud", repo_identity="example/cloud")
        cloud_snapshot["last_seq"] = seq
        ownership_event("wl-59-cloud", "own-cloud-59", "ownership-accepted", cloud_snapshot)
        add_session(
            "node-a",
            "sess-cloud",
            "example/cloud",
            heartbeat=iso(-10),
            cloud={"version": 2, "reported_state": "completed"},
        )

        # External ownership history refuses the whole item family.
        insert_item(
            conn,
            "wl-56-external",
            title="External history",
            created_at=iso(56),
            updated_at=iso(56),
        )
        insert_event(
            conn,
            "wl-56-external",
            "ext-56",
            "external-ownership-admitted",
            next_seq(),
            occurred_at=iso(0),
            detail={"external_ownership_version": 1},
        )

        # Terminal item with an owner reads unknown liveness.
        insert_item(
            conn,
            "wl-57-done",
            title="Terminal owned item",
            status="completed",
            acceptance_json='["x"]',
            created_at=iso(57),
            updated_at=iso(57),
        )
        done_snapshot = owned_snapshot("wl-57-done", repo_identity="example/project")
        done_snapshot["last_seq"] = seq
        ownership_event("wl-57-done", "own-done-57", "ownership-accepted", done_snapshot)

        # Prepared-handoff invalid stored states.
        insert_item(
            conn,
            "wl-60-bad-title",
            title="x" * 241,
            created_at=iso(60),
            updated_at=iso(60),
        )
        insert_item(
            conn,
            "wl-61-bad-snapshot",
            title="Bad snapshot",
            created_at=iso(61),
            updated_at=iso(61),
        )
        ownership_event(
            "wl-61-bad-snapshot", "own-bad-61", "ownership-accepted", {"state": "owned"}
        )
        insert_item(
            conn,
            "wl-62-bad-report",
            title="Bad report",
            created_at=iso(62),
            updated_at=iso(62),
        )
        bad_report_snapshot = owned_snapshot("wl-62-bad-report", last_report={"provider": "invalid"})
        bad_report_snapshot["last_seq"] = seq
        ownership_event(
            "wl-62-bad-report", "own-bad-report-62", "ownership-accepted", bad_report_snapshot
        )
        insert_item(
            conn,
            "wl-63-bad-checkpoint",
            title="Bad checkpoint",
            created_at=iso(63),
            updated_at=iso(63),
        )
        bad_checkpoint_snapshot = owned_snapshot(
            "wl-63-bad-checkpoint",
            repo_identity="example/project",
            write_scope=["src", "src"],
            source_revision="a" * 40,
            next_action={"kind": "verify", "resume_condition": ""},
            evidence_refs=[],
            conflict_check="path-admission",
        )
        bad_checkpoint_snapshot["last_seq"] = seq
        ownership_event(
            "wl-63-bad-checkpoint", "own-bad-checkpoint-63", "ownership-accepted", bad_checkpoint_snapshot
        )
        insert_item(
            conn,
            "wl-64-bad-time",
            title="Bad timestamp",
            created_at=iso(64),
            updated_at=iso(64),
        )
        bad_time_snapshot = owned_snapshot("wl-64-bad-time", updated_at="not-a-timestamp")
        bad_time_snapshot["last_seq"] = seq
        ownership_event("wl-64-bad-time", "own-bad-time-64", "ownership-accepted", bad_time_snapshot)
        insert_item(
            conn,
            "wl-65-bad-runref",
            title="Bad run ref",
            created_at=iso(65),
            updated_at=iso(65),
        )
        insert_event(
            conn,
            "wl-65-bad-runref",
            "exec-bad-65",
            "execution-linked",
            next_seq(),
            occurred_at=iso(0),
            detail={},
            node_id="admin",
            run_id="run-bad",
        )

        # Prepared-handoff fleet_dot / private-path parity edges.
        def handoff_edge_item(work_id, *, title=None, progress="edge", evidence_refs=()):
            insert_item(
                conn,
                work_id,
                title=title or work_id,
                status="ready",
                acceptance_json='["x"]',
                created_at=iso(67),
                updated_at=iso(67),
            )
            report = {
                **stored_report,
                "progress": progress,
                "evidence_refs": list(evidence_refs),
            }
            snapshot = owned_snapshot(
                work_id,
                repo_identity="example/project",
                write_scope=["src"],
                source_revision="a" * 40,
                next_action={"kind": "verify", "resume_condition": ""},
                evidence_refs=[],
                conflict_check="path-admission",
                last_report=report,
            )
            snapshot["last_seq"] = seq
            ownership_event(
                work_id,
                f"own-{work_id}",
                "ownership-accepted",
                snapshot,
            )

        handoff_edge_item(
            "wl-67-v4-global",
            progress="public v4 evidence",
            evidence_refs=[
                "https://192.0.0.9/x",
                "https://192.0.0.10/x",
                "https://192.88.99.0/x",
                "https://192.88.99.1/x",
                "https://192.88.99.255/x",
            ],
        )
        handoff_edge_item(
            "wl-67-v6-global",
            progress="public v6 evidence",
            evidence_refs=[
                "https://[::ffff:8.8.8.8]/x",
                "https://[2001:4860:4860::8888]/x",
                "https://[64:ff9b::1]/x",
                "https://[2001:3::1]/x",
            ],
        )
        # Python 3.12.4+ (CVE-2024-4032 follow-up) delegates IPv4-mapped IPv6
        # to the IPv4 policy and adds 3fff::/20 to private networks. Only
        # include these fixtures where the running oracle has that patched
        # semantics (CI's 3.12.16 does; older 3.12.3 dev hosts do not).
        modern_v6_policy = not ipaddress.ip_address("::ffff:100.64.0.1").is_global
        if modern_v6_policy:
            handoff_edge_item(
                "wl-67-v6-mapped-shared",
                progress="mapped shared",
                evidence_refs=["https://[::ffff:100.64.0.1]/x"],
            )
            handoff_edge_item(
                "wl-67-v6-mapped-mcast",
                progress="mapped multicast",
                evidence_refs=["https://[::ffff:224.0.0.1]/x"],
            )
            handoff_edge_item(
                "wl-69-v6-rfc9637",
                progress="rfc9637 documentation range",
                evidence_refs=["https://[3fff::1]/x"],
            )
        handoff_edge_item("wl-67-secret-benign", progress="tokenizer ready")
        for work_id, url, ip_rule in (
            ("wl-68-v4-0008", "https://192.0.0.8/x", "private-ipv4"),
            ("wl-68-v4-0011", "https://192.0.0.11/x", "private-ipv4"),
            ("wl-68-v4-doc", "https://192.0.2.1/x", "private-ipv4"),
            ("wl-68-v4-multicast", "https://224.0.0.1/x", "private-ipv4"),
            ("wl-68-v4-broadcast", "https://255.255.255.255/x", "private-ipv4"),
            ("wl-69-v6-mapped-loop", "https://[::ffff:127.0.0.1]/x", None),  # content-guard: allow loopback-ipv4
            ("wl-69-v6-mapped-10", "https://[::ffff:10.0.0.1]/x", None),  # content-guard: allow private-ipv4
            ("wl-69-v6-mapped-192", "https://[::ffff:192.168.1.1]/x", None),  # content-guard: allow private-ipv4
            ("wl-69-v6-mapped-08", "https://[::ffff:192.0.0.8]/x", None),
            ("wl-69-v6-discard", "https://[100::1]/x", None),
            ("wl-69-v6-teredo", "https://[2001::1]/x", None),
            ("wl-69-v6-bench", "https://[2001:2::1]/x", None),
            ("wl-69-v6-6to4", "https://[2002:7f00:1::]/x", None),
            ("wl-69-v6-doc", "https://[2001:db8::1]/x", None),
            ("wl-69-v6-ula", "https://[fc00::1]/x", None),
            ("wl-69-v6-link", "https://[fe80::1]/x", None),
            ("wl-69-v6-mcast", "https://[ff02::1]/x", None),
            ("wl-69-v6-translate1", "https://[64:ff9b:1::1]/x", None),
            ("wl-69-v6-loop", "https://[::1]/x", None),
            ("wl-69-v6-unspec", "https://[::]/x", None),
        ):
            # content-guard allow-marker is attached for the IPv4 literal rows.
            if ip_rule:
                # content-guard: allow private-ipv4
                handoff_edge_item(
                    work_id, progress=f"reject {work_id}", evidence_refs=[url]
                )
            else:
                handoff_edge_item(
                    work_id, progress=f"reject {work_id}", evidence_refs=[url]
                )
        for work_id, progress in (
            ("wl-67-secret-mysecret", "mysecret=abc"),
            ("wl-67-secret-token", "my token: short"),
            ("wl-67-secret-xsecret", "xsecret=abc"),
            ("wl-67-secret-dotless", "ap\u0131_key: x"),
            ("wl-67-secret-dotted", "ap\u0130_key: x"),
            ("wl-67-secret-dotlesskey", "ap\u0131key=x"),
            ("wl-67-secret-longs", "\u017fecret=x"),
            ("wl-67-secret-kelvin", "api_\u212aey=x"),
            ("wl-67-secret-bearer", "Bearer abc"),
            ("wl-67-secret-cookie", "cookie: x"),
            ("wl-67-secret-authz", "author\u0131zation: x"),
            ("wl-67-secret-nbsp", "token\u00a0: x"),
        ):
            handoff_edge_item(work_id, progress=progress)
        handoff_edge_item(
            "wl-67-private-title",
            title="ab:/home/alice",  # content-guard: allow home-path
        )
        handoff_edge_item(
            "wl-67-private-progress",
            progress="ab:/home/alice",  # content-guard: allow home-path
        )
        handoff_edge_item(
            "wl-67-port-leading-zero",
            progress="leading zero port",
            evidence_refs=["https://example.com:000443/x"],
        )
        handoff_edge_item(
            "wl-67-port-many-zero",
            progress="many leading zeros port",
            evidence_refs=["https://example.com:" + "0" * 200 + "443/x"],
        )
        handoff_edge_item(
            "wl-67-port-empty",
            progress="empty port",
            evidence_refs=["https://example.com:/x"],
        )
        handoff_edge_item(
            "wl-67-port-explicit",
            progress="explicit 443 port",
            evidence_refs=[
                "https://example.com:443/x",
                "https://[::ffff:192.0.0.9]:000443/x",
            ],
        )
        for work_id, url in (
            ("wl-68-port-65535", "https://example.com:65535/x"),
            ("wl-68-port-65536", "https://example.com:65536/x"),
            ("wl-68-port-overflow", "https://example.com:999999999999999999999/x"),
            ("wl-68-port-alpha", "https://example.com:44x/x"),
        ):
            handoff_edge_item(
                work_id,
                progress=f"reject {work_id}",
                evidence_refs=[url],
            )

        insert_item(
            conn,
            "wl-66-many-runs",
            title="Many runs",
            created_at=iso(66),
            updated_at=iso(66),
        )
        for index in range(51):
            insert_event(
                conn,
                "wl-66-many-runs",
                f"exec-many-66-{index:02d}",
                "execution-linked",
                next_seq(),
                occurred_at=iso(0),
                detail={"index": index},
                node_id="node-a",
                run_id=f"run-many-{index:02d}",
            )

        # Verification graph and observation fixtures.
        def checks_item(work_id, *, owner="node-a", status="ready", links=None, owned=True):
            insert_item(
                conn,
                work_id,
                title=work_id,
                status=status,
                acceptance_json='["x"]',
                version=1,
                created_at=iso(70),
                updated_at=iso(70),
            )
            if links is None:
                links = []
            for index, link in enumerate(links):
                if isinstance(link, str):
                    link = {"url": link}
                insert_link(
                    conn,
                    link.get("link_id") or f"ln-{work_id}-{index}",
                    work_id,
                    link.get("link_type", "url"),
                    external_key=link.get("url") or f"key-{work_id}-{index}",
                    display_ref=f"ref-{work_id}-{index}",
                    url=link.get("url"),
                    source_policy=link.get("source_policy", "eligible"),
                    source_acceptance=link.get("source_acceptance", []),
                    synced_at=iso(0),
                    stale_at=link.get("stale_at"),
                )
            if owned:
                snapshot = owned_snapshot(
                    work_id,
                    repo_identity="example/checks",
                    updated_at=iso(-10),
                )
                snapshot["last_seq"] = seq
                ownership_event(work_id, f"own-{work_id}", "ownership-accepted", snapshot)

        checks_item("wl-70-checks", links=["https://github.com/Owner/Repo/pull/70"])
        checks_item("wl-71-pred", links=["https://github.com/Owner/Repo/pull/71"], owned=False)
        conn.execute(
            "INSERT INTO work_edges (edge_id, source_work_id, target_work_id, edge_type, created_at) "
            "VALUES (?,?,?,?,?)",
            ("wle-p3-70", "wl-71-pred", "wl-70-checks", "blocks", iso(0)),
        )

        def insert_observation(work_id, event_id, detail):
            insert_event(
                conn,
                work_id,
                event_id,
                "required-checks-observed",
                next_seq(),
                occurred_at=detail.get("observed_at", iso(0)),
                detail=detail,
                actor_type="operator",
                actor_id="admin",
                node_id=None,
            )

        proof = {
            "app_id": 1,
            "workflow_id": 2,
            "check_run_id": 3,
            "run_id": 4,
            "run_attempt": 1,
            "job_id": 5,
            "context": "ci",
            "workflow_path": ".github/workflows/ci.yml",
            "workflow_blob": "1" * 40,
            "actions_commit_sha": "2" * 40,
            "actions_tree_sha": "3" * 40,
        }
        preview_state, preview_active, preview_binding = worklore_required_checks._snapshot(
            conn, "wl-70-checks", iso(0)
        )
        assert preview_active
        subject70 = {
            "repository": "owner/repo",
            "pr_number": 70,
            "target_branch": "main",
            "target_base_sha": "b" * 40,
            "head_sha": "c" * 40,
            "pr_head_tree_sha": "d" * 40,
            "predecessors": [
                {
                    "work_id": "wl-71-pred",
                    "repository": "owner/repo",
                    "pr_number": 71,
                    "merge_sha": "e" * 40,
                }
            ],
        }
        body70 = {
            "binding": worklore_required_checks._digest([preview_state, None]),
            "observed_at": iso(0),
            "subject": subject70,
            "checks": [proof],
            "waiting_reason": None,
        }
        fingerprint70 = worklore_required_checks._digest(body70)
        insert_observation(
            "wl-70-checks",
            "checks-p3-70",
            {
                **body70,
                "state": preview_state,
                "fingerprint": fingerprint70,
                "item_version": preview_binding["version"],
                "ownership_revision": preview_binding["ownership_revision"],
                "ownership_generation": preview_binding["ownership_generation"],
            },
        )

        checks_item("wl-80-wait", links=["https://github.com/Owner/Repo/pull/80"])
        state80, _, _ = worklore_required_checks._snapshot(conn, "wl-80-wait", iso(0))
        insert_observation(
            "wl-80-wait",
            "checks-p3-80",
            {
                "binding": worklore_required_checks._digest([state80, None]),
                "observed_at": iso(0),
                "subject": None,
                "checks": [],
                "waiting_reason": "candidate-changed",
                "state": state80,
                "fingerprint": "a" * 64,
            },
        )

        checks_item("wl-81-stale", links=["https://github.com/Owner/Repo/pull/81"])
        state81, _, _ = worklore_required_checks._snapshot(conn, "wl-81-stale", iso(0))
        insert_observation(
            "wl-81-stale",
            "checks-p3-81",
            {
                "binding": worklore_required_checks._digest([state81, None]),
                "observed_at": iso(-400),
                "subject": None,
                "checks": [],
                "waiting_reason": None,
                "state": state81,
                "fingerprint": "b" * 64,
            },
        )

        checks_item("wl-82-mismatch", links=["https://github.com/Owner/Repo/pull/82"])
        insert_observation(
            "wl-82-mismatch",
            "checks-p3-82",
            {
                "binding": "c" * 64,
                "observed_at": iso(0),
                "subject": None,
                "checks": [],
                "waiting_reason": None,
                "state": "d" * 64,
                "fingerprint": "e" * 64,
            },
        )

        checks_item("wl-83-current", links=["https://github.com/Owner/Repo/pull/83"])
        state83, _, _ = worklore_required_checks._snapshot(conn, "wl-83-current", iso(0))
        subject83 = {
            "repository": "owner/repo",
            "pr_number": 83,
            "target_branch": "main",
            "target_base_sha": "b" * 40,
            "head_sha": "c" * 40,
            "pr_head_tree_sha": "d" * 40,
            "predecessors": [],
        }
        insert_observation(
            "wl-83-current",
            "checks-p3-83",
            {
                "binding": worklore_required_checks._digest([state83, None]),
                "observed_at": iso(0),
                "subject": subject83,
                "checks": [proof],
                "waiting_reason": None,
                "state": state83,
                "fingerprint": "f" * 64,
            },
        )

        checks_item("wl-84-not-linked", links=[])
        checks_item(
            "wl-85-terminal",
            status="completed",
            links=["https://github.com/Owner/Repo/pull/85"],
        )
        checks_item(
            "wl-86-unowned",
            links=["https://github.com/Owner/Repo/pull/86"],
            owned=False,
        )
        checks_item(
            "wl-87-stale-link",
            links=[
                {
                    "url": "https://github.com/Owner/Repo/pull/87",
                    "stale_at": iso(0),
                }
            ],
        )
        checks_item(
            "wl-88-multi",
            links=[
                "https://github.com/Owner/Repo/pull/88",
                "https://github.com/Owner/Repo/pull/881",
            ],
        )
        checks_item(
            "wl-89-bad-url",
            links=[
                {
                    "url": "https://github.com/Owner/Repo/pull/0",
                    "link_id": "ln-89-zero",
                },
                {
                    "url": None,
                    "link_id": "ln-89-none",
                },
            ],
        )

        checks_item("wl-90-parent", links=["https://github.com/Owner/Repo/pull/90"], owned=False)
        checks_item("wl-91-mid", links=["https://github.com/Owner/Repo/pull/91"], owned=False)
        checks_item("wl-92-target", links=["https://github.com/Owner/Repo/pull/92"])
        conn.execute(
            "INSERT INTO work_edges (edge_id, source_work_id, target_work_id, edge_type, created_at) "
            "VALUES (?,?,?,?,?)",
            ("wle-p3-90b", "wl-91-mid", "wl-92-target", "parent-child", iso(0)),
        )
        conn.execute(
            "INSERT INTO work_edges (edge_id, source_work_id, target_work_id, edge_type, created_at) "
            "VALUES (?,?,?,?,?)",
            ("wle-p3-90a", "wl-90-parent", "wl-91-mid", "blocks", iso(0)),
        )
        checks_item("wl-93-bad-edge", links=["https://github.com/Owner/Repo/pull/93"])
        conn.execute(
            "INSERT INTO work_edges (edge_id, source_work_id, target_work_id, edge_type, created_at) "
            "VALUES (?,?,?,?,?)",
            ("wle-p3-93", "wl-90-parent", "wl-93-bad-edge", "weird", iso(0)),
        )
        checks_item("wl-96-nopr", links=[], owned=False)
        checks_item("wl-95-missing-pred", links=["https://github.com/Owner/Repo/pull/95"])
        conn.execute(
            "INSERT INTO work_edges (edge_id, source_work_id, target_work_id, edge_type, created_at) "
            "VALUES (?,?,?,?,?)",
            ("wle-p3-95", "wl-96-nopr", "wl-95-missing-pred", "blocks", iso(0)),
        )
        checks_item("wl-97-big-owner", links=[], owned=False)
        big_owner_snapshot = owned_snapshot(
            "wl-97-big-owner",
            owner_node=10**20,
            repo_identity="example/checks",
            updated_at=iso(-10),
        )
        big_owner_snapshot["last_seq"] = seq
        ownership_event(
            "wl-97-big-owner",
            "own-big-owner-97",
            "ownership-accepted",
            big_owner_snapshot,
        )
        conn.commit()
        return tokens
    finally:
        conn.close()

def seed_phase4(path: Path):
    """Phase-4 verification mutation fixture: phase-3 observations plus a
    capacity-exhausted observation item and a second current item."""
    tokens = seed_phase3(path)
    conn = sqlite3.connect(path)
    try:
        seq = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM work_events").fetchone()[0] + 1

        def next_seq():
            nonlocal seq
            value = seq
            seq += 1
            return value

        def owned_item(work_id, pr_number):
            insert_item(
                conn,
                work_id,
                title=work_id,
                status="ready",
                acceptance_json='["x"]',
                version=1,
                created_at=iso(99),
                updated_at=iso(99),
            )
            url = f"https://github.com/Owner/Repo/pull/{pr_number}"
            insert_link(
                conn,
                f"ln-{work_id}",
                work_id,
                "url",
                external_key=url,
                display_ref=f"ref-{work_id}",
                url=url,
                source_policy="eligible",
                source_acceptance=[],
                synced_at=iso(0),
                stale_at=None,
            )
            snapshot = ownership_snapshot(
                state="owned",
                generation=1,
                revision=2,
                owner_node="node-a",
                holder_hash=PHASE3_HOLDER_HASH,
                repo_identity="example/checks",
                updated_at=iso(-10),
                last_seq=seq,
            )
            insert_event(
                conn,
                work_id,
                f"own-{work_id}",
                "ownership-accepted",
                next_seq(),
                occurred_at=iso(0),
                detail={"action": "accept", "authority": {}, "ownership": snapshot},
            )

        proof = {
            "app_id": 1,
            "workflow_id": 2,
            "check_run_id": 3,
            "run_id": 4,
            "run_attempt": 1,
            "job_id": 5,
            "context": "ci",
            "workflow_path": ".github/workflows/ci.yml",
            "workflow_blob": "1" * 40,
            "actions_commit_sha": "2" * 40,
            "actions_tree_sha": "3" * 40,
        }

        def current_item(work_id, pr_number):
            owned_item(work_id, pr_number)
            state, _, binding = worklore_required_checks._snapshot(conn, work_id, iso(0))
            subject = {
                "repository": "owner/repo",
                "pr_number": pr_number,
                "target_branch": "main",
                "target_base_sha": "b" * 40,
                "head_sha": "c" * 40,
                "pr_head_tree_sha": "d" * 40,
                "predecessors": [],
            }
            body = {
                "binding": worklore_required_checks._digest([state, None]),
                "observed_at": iso(0),
                "subject": subject,
                "checks": [proof],
                "waiting_reason": None,
            }
            fingerprint = worklore_required_checks._digest(body)
            insert_event(
                conn,
                work_id,
                f"checks-p3-{pr_number}",
                "required-checks-observed",
                next_seq(),
                occurred_at=iso(0),
                detail={
                    **body,
                    "state": state,
                    "fingerprint": fingerprint,
                    "item_version": binding["version"],
                    "ownership_revision": binding["ownership_revision"],
                    "ownership_generation": binding["ownership_generation"],
                },
            )

        current_item("wl-99-current", 99)

        owned_item("wl-98-full", 98)
        for index in range(200):
            insert_event(
                conn,
                "wl-98-full",
                f"checks-p4-full-{index:03d}",
                "required-checks-observed",
                next_seq(),
                occurred_at=iso(-400),
                detail={
                    "binding": "0" * 64,
                    "observed_at": iso(-400),
                    "subject": None,
                    "checks": [],
                    "waiting_reason": "candidate-changed",
                    "state": "stale",
                    "fingerprint": "0" * 64,
                },
            )
        conn.commit()
        return tokens
    finally:
        conn.close()


def seed_phase5(path: Path):
    """Phase-5 ownership fixture: clean ownership history with deterministic scope
    reservations and a campaign grant so native actions and path admission have
    fixed identities to match against the Python upstream."""
    tokens = seed_writable(path)
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "DELETE FROM work_events WHERE event_type LIKE 'ownership-%' "
            "OR event_type LIKE 'external-ownership-%'"
        )
        seq = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM work_events").fetchone()[0] + 1
        nonce_b = PHASE2_OTHER_NONCE
        digest_a = hashlib.sha256(base64.urlsafe_b64decode(PHASE2_NONCE + "=")).hexdigest()
        digest_b = hashlib.sha256(base64.urlsafe_b64decode(nonce_b + "=")).hexdigest()
        for work_id, owner, digest, scope in (
            ("wl-5-scope-a", "node-a", digest_a, ["src/held"]),
            ("wl-5-scope-b", "node-b", digest_b, [f"docs/{nonce_b}/x"]),
        ):
            insert_item(
                conn,
                work_id,
                title=f"Scope fixture {work_id}",
                status="ready",
                created_at=iso(5),
                updated_at=iso(5),
            )
            snapshot = ownership_snapshot(
                state="owned",
                generation=1,
                revision=2,
                owner_node=owner,
                holder_hash=digest,
                repo_identity="example/project",
                write_scope=scope,
                last_seq=seq,
                updated_at=iso(5),
            )
            insert_event(
                conn,
                work_id,
                f"own-5-{work_id}",
                "ownership-checkpoint",
                seq,
                occurred_at=iso(5),
                node_id=owner,
                detail={"action": "checkpoint", "authority": {}, "ownership": snapshot},
            )
            seq += 1
        spec = worklore_campaigns.spec_fingerprint("camp spec", ["x"])
        insert_item(
            conn,
            "wl-5-camp",
            title="Camp Five",
            description="camp spec",
            kind="fleet",
            status="ready",
            acceptance_json='["x"]',
            created_at=iso(5),
            updated_at=iso(5),
        )
        conn.execute(
            "INSERT INTO work_campaigns (campaign_key, work_id, created_at, created_by) "
            "VALUES (?,?,?,?)",
            ("camp-5", "wl-5-camp", iso(5), "admin"),
        )
        offer = {
            "allowed_nodes": ["node-a", "node-b"],
            "per_node_concurrency": 1,
            "attempt_budget": {"cap": 2, "source_ref": "budget-1"},
            "authorization_ref": "grant-1",
            "exclusions": ["acme/excluded"],
            "lease_seconds": 60,
        }
        insert_event(
            conn,
            "wl-5-camp",
            "evt-5-offer",
            "campaign-offered",
            seq,
            occurred_at=iso(5),
            detail={"offer": offer},
        )
        seq += 1
        for index, repo in enumerate(("acme/one", "acme/two", "acme/excluded"), 1):
            work_id = f"wl-5-m{index}"
            insert_item(
                conn,
                work_id,
                title=f"Camp Member {repo}",
                description="",
                kind="repo",
                status="ready",
                execution_mode="agent",
                acceptance_json='["x"]',
                created_at=iso(5),
                updated_at=iso(5),
            )
            conn.execute(
                "INSERT INTO work_campaign_members (campaign_key, repo, work_id, override, "
                "spec_fingerprint, created_at) VALUES (?,?,?,?,?,?)",
                (
                    "camp-5",
                    repo,
                    work_id,
                    "",
                    worklore_campaigns.member_fingerprint(spec, ""),
                    iso(5),
                ),
            )
        conn.commit()
        return tokens
    finally:
        conn.close()


def send(hub, method, path, token=None, body=None, headers=None, raw=None):
    origin = urlsplit(hub.url)
    connection = http.client.HTTPConnection(origin.hostname, origin.port, timeout=30)
    try:
        request_headers = {"Content-Type": "application/json"}
        if token is not None:
            request_headers["Authorization"] = "Bearer " + token
        if headers:
            request_headers.update(headers)
        if raw is not None:
            payload = raw
        elif body is not None:
            payload = json.dumps(body).encode()
        else:
            payload = None
        connection.request(
            method,
            path,
            body=payload,
            headers=request_headers,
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


def send_raw(hub, method, path, token=None, headers=None, body=b""):
    """Send one raw HTTP/1.1 request and decode the response like http.client."""
    origin = urlsplit(hub.url)
    connection = socket.create_connection((origin.hostname, origin.port), timeout=30)
    try:
        lines = [
            f"{method} {path} HTTP/1.1",
            f"Host: {origin.hostname}:{origin.port}",
            "Connection: close",
        ]
        if token is not None:
            lines.append("Authorization: Bearer " + token)
        if headers:
            lines.extend(headers)
        payload = ("\r\n".join(lines) + "\r\n\r\n").encode() + body
        connection.sendall(payload)
        connection.settimeout(30)
        response = http.client.HTTPResponse(connection)
        response.begin()
        data = response.read()
        result = SimpleNamespace(
            status=response.status,
            body=data,
            headers={k.lower(): v for k, v in response.getheaders()},
        )
        response.close()
        return result
    finally:
        connection.close()


def launch_pair(
    work: Path,
    template: Path,
    clock: Path | None,
    *,
    env_overrides=None,
):
    hubs, states = [], []
    overrides = {}
    if os.environ.get("BRIGADE_HUB_PYTHON"):
        overrides["BRIGADE_HUB_PYTHON"] = os.environ["BRIGADE_HUB_PYTHON"]
    if env_overrides:
        overrides.update(env_overrides)
    clock_arg = f" --test-clock-file {clock}" if clock is not None else ""
    for native in (False, True):
        state = work / ("native" if native else "proxy")
        state.mkdir()
        shutil.copyfile(template, state / "hub.db")
        for suffix in ("-wal", "-shm"):
            extra = Path(str(template) + suffix)
            if extra.exists():
                shutil.copyfile(extra, Path(str(state / "hub.db") + suffix))
        command = (
            f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}}"
            f"{clock_arg} --route-mode work=" + ("native" if native else "proxy")
        )
        hubs.append(
            hc.launch_hub(
                command,
                brigade=[sys.executable, "-m", "brigade"],
                state_dir=state,
                startup_timeout=30,
                env_overrides=overrides,
            )
        )
        states.append(state)
    return hubs, states


def token_for(hub, tokens, who):
    if who == "admin":
        return hub.admin_token
    if who in tokens:
        return tokens[who]
    if who == "bogus":
        return "not-a-real-token"
    return None


class WorkloreParity(unittest.TestCase):
    maxDiff = None

    def compare(self, hubs, tokens, method, path, who="admin", body=None, headers=None):
        responses = []
        for hub in hubs:
            responses.append(send(hub, method, path, token_for(hub, tokens, who), body, headers))
        case = (method, path, who, body, headers)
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
                (case, header),
            )
        return responses[1]

    def run_fixture(self, work: Path, seed, *, env_overrides=None, gate=True, use_clock=True):
        work.mkdir(parents=True, exist_ok=True)
        clock = work / "clock"
        if use_clock:
            clock.write_text(str(START), encoding="utf-8")
        template = work / "template.db"
        tokens = seed(template)
        overrides = dict(env_overrides or {})
        if gate:
            overrides.setdefault("BRIGADE_WORKLORE_ENABLED", "1")
        hubs, _ = launch_pair(
            work, template, clock if use_clock else None, env_overrides=overrides
        )
        return tokens, hubs

    def test_reads_byte_parity_populated(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(work, seed_populated)
            try:

                def compare(*args, **kw):
                    return self.compare(hubs, tokens, *args, **kw)

                # Auth ladder: every GET read route across callers.
                routes = [
                    "/work/items",
                    "/work/events",
                    "/work/campaigns",
                    "/work/campaigns/camp-1",
                    "/work/campaigns/camp-2",
                    "/work/campaigns/missing",
                    "/work/campaigns/latest",
                    "/work/campaigns/bad%20key",
                    "/work/queue/burn",
                    "/work/queue/ready",
                    "/work/items/wl-01-ready",
                    "/work/items/wl-02-imported",
                    "/work/items/wl-08-closed",
                    "/work/items/wl-13-links",
                    "/work/items/wl-14-events",
                    "/work/items/wl-15-m1",
                    "/work/items/wl-15-m2",
                    "/work/items/wl-15-campaign",
                    "/work/items/wl-16-many-links",
                    "/work/items/missing",
                    "/work/items/wl-14-events/events",
                    "/work/items/missing/events",
                    "/work/items/wl-01-ready/prepared-handoff",
                    "/work/items/wl-01-ready/merge-completion",
                    "/work/items/wl-01-ready/required-checks",
                    "/work/items/wl-01-ready/ownership",
                    "/work/unknown",
                    "/work",
                ]
                for route in routes:
                    for who in (
                        "admin",
                        "node-a",
                        "node-b",
                        "revoked",
                        "reserved",
                        "bogus",
                        "none",
                    ):
                        compare("GET", route, who)

                # Extra empty path segments follow Python's Worklore parser.
                for path in [
                    "/work//items?limit=1",
                    "/work/items//wl-01-ready",
                    "/work/campaigns//camp-1",
                    "/work/queue//ready?limit=1",
                ]:
                    compare("GET", path, "admin")
                compare("GET", "/work/items?token=fixture", "admin")
                compare("POST", "/work/items?token=fixture", "admin", {"title": "x", "kind": "repo"})
                compare("GET", "/work/items/wl-01-ready/attempts", "admin")
                compare("GET", "/work/imports", "admin")

                # Query filters, pagination, validation.
                for query in [
                    "status=ready",
                    "status=claimed",
                    "status=bogus",
                    "status=",
                    "kind=fleet",
                    "kind=idea",
                    "kind=bogus",
                    "source=github",
                    "source=brigade",
                    "source=native",
                    "source=bogus",
                    "burn_eligible=true",
                    "burn_eligible=false",
                    "burn_eligible=TRUE",
                    "burn_eligible=0",
                    "burn_eligible=yes",
                    "burn_eligible=",
                    "limit=1",
                    "limit=2",
                    "limit=0",
                    "limit=101",
                    "limit=99999999999",
                    "limit=abc",
                    "limit=",
                    "limit=%2B2",
                    "limit=050",
                    "limit=%D9%A1",
                    "limit=%EF%BC%91",
                    "limit=%C2%B2",
                    "cursor=invalid",
                    "cursor=",
                    "cursor=" + "A" * 600,
                    "unknown=1",
                    "unknown=1&status=ready",
                    "status=ready&unknown=1",
                    "limit=1&limit=2",
                    "status=ready&limit=2&cursor=bad",
                ]:
                    compare("GET", f"/work/items?{query}")
                long_cursor = "A" * 600
                for query in [
                    f"limit=0&cursor={long_cursor}",
                    f"status=bogus&cursor={long_cursor}",
                    "cursor=&limit=0",
                    "limit=99999999999&cursor=bad",
                ]:
                    compare("GET", f"/work/items?{query}")
                    compare("GET", f"/work/events?{query}")
                    compare("GET", f"/work/items/missing/events?{query}")
                for query in [
                    f"links_limit=0&links_cursor={long_cursor}",
                    "links_cursor=&links_limit=0",
                    "links_limit=99999999999&links_cursor=bad",
                ]:
                    compare("GET", f"/work/items/wl-13-links?{query}")
                for query in [
                    "limit=1",
                    "limit=50",
                    "limit=51",
                    "limit=0",
                    "limit=abc",
                    "limit=%D9%A1",
                    "limit=%EF%BC%91",
                    "limit=%C2%B2",
                    "unknown=1",
                ]:
                    compare("GET", f"/work/campaigns?{query}")
                compare("GET", "/work/campaigns/camp-1?x=1")
                compare("GET", "/work/campaigns/%63amp-1")
                compare("GET", "/work/campaigns/%ff")
                for query in [
                    "work_id=wl-14-events",
                    "work_id=missing",
                    "work_id=",
                    "work_id=%20",
                    "work_id=" + "a" * 257,
                    "work_id=%2Fhome%2Falice%2Fsecret",
                    "work_id=ghp_" + "a" * 20,
                    "event_type=created",
                    "event_type=updated",
                    "event_type=external-ownership-admitted",
                    "event_type=",
                    "event_type=bad%01type",
                    "limit=2",
                    "limit=0",
                    "limit=%D9%A1",
                    "limit=%EF%BC%91",
                    "limit=%C2%B2",
                    "unknown=1",
                ]:
                    compare("GET", f"/work/events?{query}")
                def pem(label):
                    return "-----BEGIN " + label + "PRIVATE KEY-----"

                for credential in [
                    pem(""),
                    pem("RSA "),
                    pem("ENCRYPTED "),
                    "token:\u00a0" + "a" * 16,
                    "token\u00a0:" + "a" * 16,
                    "\u017fecret:" + "a" * 16,
                    "\u017fecret:" + "\u017f" * 16,
                    "secret:" + "\u212a" * 16,
                    "api_\u212aey:" + "a" * 16,
                    "to\u212aen:" + "a" * 16,
                    "ap\u0130_key:" + "a" * 16,
                    "ap\u0131_key:" + "a" * 16,
                ]:
                    encoded = quote(credential, safe="")
                    for field in ("work_id", "event_type"):
                        response = compare("GET", f"/work/events?{field}={encoded}")
                        self.assertEqual(response.status, 400, (field, credential))
                        self.assertEqual(json.loads(response.body)["code"], "private-data")
                for allowed in [
                    "\u00e9AKIA" + "A" * 16,
                    "\u00e9sk-" + "a" * 20,
                    "AKIA" + "A" * 16 + "\u00e9",
                    "AKIA" + "A" * 16 + "\u0662",
                    "AKIA" + "A" * 16 + "\u00b2",
                    "token\u00e9:" + "a" * 16,
                ]:
                    encoded = quote(allowed, safe="")
                    for field in ("work_id", "event_type"):
                        response = compare("GET", f"/work/events?{field}={encoded}")
                        self.assertEqual(response.status, 200, (field, allowed))
                for query in [
                    "limit=1",
                    "limit=2",
                    "limit=101",
                    "limit=abc",
                    "limit=%D9%A1",
                    "limit=%EF%BC%91",
                    "limit=%C2%B2",
                    "unknown=1",
                ]:
                    compare("GET", f"/work/queue/burn?{query}")
                    compare("GET", f"/work/queue/ready?{query}")
                for query in [
                    "links_limit=1",
                    "links_limit=2",
                    "links_limit=0",
                    "links_limit=abc",
                    "links_limit=99999999999",
                    "links_limit=%D9%A1",
                    "links_limit=%EF%BC%91",
                    "links_limit=%C2%B2",
                    "links_cursor=invalid",
                    "links_cursor=",
                    "unknown=1",
                ]:
                    compare("GET", f"/work/items/wl-13-links?{query}")
                for query in [
                    "limit=1",
                    "limit=2",
                    "limit=0",
                    "limit=%D9%A1",
                    "limit=%EF%BC%91",
                    "limit=%C2%B2",
                    "cursor=invalid",
                    "unknown=1",
                ]:
                    compare("GET", f"/work/items/wl-14-events/events?{query}")

                # Follow real cursors across pages for each paginated route.
                def follow(path, max_pages=100, who="admin", cursor_key="cursor"):
                    cursor = None
                    for _ in range(max_pages):
                        sep = "&" if "?" in path else "?"
                        full = path if cursor is None else f"{path}{sep}{cursor_key}={cursor}"
                        response = compare("GET", full, who)
                        payload = json.loads(response.body)
                        cursor = payload.get("next_cursor")
                        if cursor is None and "links_next_cursor" in payload:
                            cursor = payload["links_next_cursor"]
                        if not cursor:
                            return
                    self.fail(f"cursor loop for {path}")

                follow("/work/items?limit=2")
                follow("/work/items?status=ready&limit=1")
                follow("/work/events?limit=2")
                follow("/work/events?work_id=wl-14-events&limit=2")
                follow("/work/events?work_id=wl-14-events&event_type=updated&limit=1")
                follow("/work/queue/burn?limit=2")
                follow("/work/queue/burn?limit=2", who="node-a")
                follow("/work/queue/burn?limit=2", who="node-b")
                follow("/work/queue/ready?limit=1")
                follow("/work/queue/ready?limit=2", who="node-a")
                follow("/work/queue/ready?limit=2", who="node-b")
                follow("/work/items/wl-13-links?links_limit=1", cursor_key="links_cursor")
                follow("/work/items/wl-16-many-links", cursor_key="links_cursor")
                follow("/work/items/wl-14-events/events?limit=2")

                # Reserved / bogus cursors with valid base64 JSON shapes.
                import base64

                def cursor_of(payload):
                    raw = json.dumps(payload, separators=(",", ":")).encode()
                    return base64.urlsafe_b64encode(raw).decode().rstrip("=")

                bad_cursors = [
                    cursor_of({"kind": "items", "values": {"created_at": "x", "work_id": "y"}}),
                    cursor_of({"kind": "wrong", "values": {}}),
                    cursor_of({"kind": "events", "values": {"occurred_at": "x", "seq": "abc"}}),
                    cursor_of(
                        {"kind": "burn", "values": {"burn_rank": "x", "spend_by": "", "ready_at": "", "work_id": ""}}
                    ),
                ]
                for value in bad_cursors:
                    compare("GET", f"/work/items?cursor={value}")
                    compare("GET", f"/work/events?cursor={value}")
                    compare("GET", f"/work/queue/burn?cursor={value}")
                    compare("GET", f"/work/items/wl-14-events/events?cursor={value}")
                    compare("GET", f"/work/items/wl-13-links?links_cursor={value}")

                # Python non-strict base64 padding/whitespace and Unicode seq
                # digit cursor parity.
                items_cursor = json.loads(compare("GET", "/work/items?limit=1").body)["next_cursor"]
                burned_cursor = json.loads(compare("GET", "/work/queue/burn?limit=1").body)["next_cursor"]
                for base, route in (
                    (items_cursor, "/work/items?cursor="),
                    (burned_cursor, "/work/queue/burn?cursor="),
                ):
                    for variant in (
                        base,
                        base + "=",
                        base + "==",
                        base[:4] + " " + base[4:],
                        base[:4] + "\n" + base[4:],
                        base[:4] + "\r\n" + base[4:],
                    ):
                        compare("GET", route + quote(variant, safe=""))
                events_filter_cursor = cursor_of(
                    {"kind": "events", "values": {"occurred_at": "x", "seq": "1"}}
                )
                self.assertEqual(len(events_filter_cursor), 75)
                for variant in (
                    events_filter_cursor,
                    "==" + events_filter_cursor,
                    events_filter_cursor[:1] + "==" + events_filter_cursor[1:],
                    events_filter_cursor[:4] + "==" + events_filter_cursor[4:],
                    events_filter_cursor[:10] + "!!" + events_filter_cursor[10:],
                    events_filter_cursor + "!!",
                    events_filter_cursor + "==!!",
                ):
                    response = compare(
                        "GET", f"/work/events?cursor={quote(variant, safe='')}"
                    )
                    self.assertEqual(response.status, 200, variant)
                response = compare(
                    "GET",
                    f"/work/events?cursor={quote('=' + events_filter_cursor, safe='')}",
                )
                self.assertEqual(response.status, 400)
                for seq in ("\u0661", "\u0662\u0665", "\u00b2"):
                    event_cursor = cursor_of(
                        {"kind": "events", "values": {"occurred_at": "2026-01-01T00:00:01+00:00", "seq": seq}}
                    )
                    item_event_cursor = cursor_of({"kind": "item-events", "values": {"seq": seq}})
                    burn_cursor = cursor_of(
                        {
                            "kind": "burn",
                            "values": {"burn_rank": seq, "spend_by": "", "ready_at": "", "work_id": ""},
                        }
                    )
                    compare("GET", f"/work/events?cursor={event_cursor}")
                    compare("GET", f"/work/events?work_id=wl-14-events&cursor={event_cursor}")
                    compare("GET", f"/work/items/wl-14-events/events?cursor={item_event_cursor}")
                    compare("GET", f"/work/queue/burn?cursor={burn_cursor}")

                # Unported mutation proxy parity (invalid creates and a
                # deterministic PATCH of an existing item).
                compare("POST", "/work/items", "admin", {"title": "x"})
                compare("POST", "/work/items", "node-a", {"title": "x", "kind": "bogus"})
                compare("POST", "/work/items", "bogus", {"title": "x", "kind": "repo"})
                compare("POST", "/work/imports", "node-a", {"adapter_id": "bad"})
                compare("POST", "/work/edges", "admin", {"source": "wl-01-ready"})
                compare(
                    "POST",
                    "/work/items",
                    "admin",
                    {"title": "bad", "kind": "repo", "unknown": 1},
                )
                compare(
                    "PATCH",
                    "/work/items/wl-03-claimed",
                    "admin",
                    {"title": "Patched title", "kind": "repo"},
                    {"If-Match": "not-a-number"},
                )
                compare(
                    "PATCH",
                    "/work/items/wl-03-claimed",
                    "admin",
                    {"title": "Patched title"},
                    {"If-Match": "3"},
                )
                compare("PATCH", "/work/items/wl-03-claimed", "node-a", {"title": "x"}, {"If-Match": "3"})
                compare("DELETE", "/work/items/missing/links/x", "admin")
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)

    def test_timestamp_forms_burn_ready_campaign_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(work, seed_timestamps)
            try:
                for who in ("admin", "node-a", "node-b"):
                    for route in (
                        "/work/queue/burn?limit=100",
                        "/work/queue/ready?limit=100",
                    ):
                        compare_response = self.compare(hubs, tokens, "GET", route, who)
                        self.assertEqual(compare_response.status, 200)
                for route in (
                    "/work/campaigns",
                    "/work/campaigns/camp-ts",
                ):
                    response = self.compare(hubs, tokens, "GET", route, "admin")
                    self.assertEqual(response.status, 200)
                # The Python oracle treats basic ISO dates as past, so these
                # items are admitted to burn.
                burn = json.loads(self.compare(hubs, tokens, "GET", "/work/queue/burn?limit=100", "admin").body)
                burn_ids = {item["work_id"] for item in burn["items"]}
                for work_id in (
                    "wl-ts-basic-past",
                    "wl-ts-week-past",
                    "wl-ts-hour-past",
                    "wl-ts-basicdt-past",
                    "wl-ts-equal",
                    "wl-ts-m-basic-past",
                    "wl-ts-m-week-past",
                    "wl-ts-m-equal",
                    "wl-ts-m-exp-basic",
                    "wl-ts-m-exp-hour",
                    "wl-ts-m-exp-week",
                ):
                    self.assertIn(work_id, burn_ids)
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)

    def test_timestamp_c_parser_forms_parity(self):
        from datetime import datetime, timedelta, timezone

        from brigade import worklore_validate

        oracle = {
            "2000-01-01T12:00:00 Z": 946728000000000,
            "2000-01-01T12 Z": 946728000000000,
            "2000-01-01T12 +02:00": 946720800000000,
            "20000101T120Z": 946728000000000,
            "2000-01-01T120Z": 946728000000000,
            "2000-01-01T12:34:56:123456": 946730096123456,
            "2000-01-01T12:34:56:123456+02:30": 946721096123456,
            "2000-01-01T12:00:00.123456.789Z": 946728000123456,
        }
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        for raw, expected in oracle.items():
            parsed = worklore_validate.as_datetime(raw).astimezone(timezone.utc)
            micros = (parsed - epoch) // timedelta(microseconds=1)
            self.assertEqual(micros, expected, raw)
        for raw in (
            "2000-01-01T12:00:00.123456.789",
            "2000-01-01T12  Z",
        ):
            with self.assertRaises(ValueError, msg=raw):
                worklore_validate.as_datetime(raw)

        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(work, seed_timestamp_c_forms, use_clock=False)
            try:
                for who in ("admin", "node-a", "node-b"):
                    for route in (
                        "/work/queue/burn?limit=100",
                        "/work/queue/ready?limit=100",
                    ):
                        response = self.compare(hubs, tokens, "GET", route, who)
                        self.assertEqual(response.status, 200)
                for route in (
                    "/work/campaigns",
                    "/work/campaigns/camp-tsc",
                ):
                    response = self.compare(hubs, tokens, "GET", route, "admin")
                    self.assertEqual(response.status, 200)
                burn = json.loads(
                    self.compare(hubs, tokens, "GET", "/work/queue/burn?limit=100", "admin").body
                )
                burn_ids = {item["work_id"] for item in burn["items"]}
                for work_id in (
                    "wl-tsc-space-z",
                    "wl-tsc-hour-space-z",
                    "wl-tsc-hour-space-offset",
                    "wl-tsc-basic-short-z",
                    "wl-tsc-sep-short-z",
                    "wl-tsc-colon-frac",
                    "wl-tsc-colon-frac-offset",
                    "wl-tsc-multi-frac-z",
                    "wl-tsc-m-basic-short-z",
                    "wl-tsc-m-colon-frac",
                    "wl-tsc-m-multi-frac-z",
                    "wl-tsc-m-exp-space-z",
                    "wl-tsc-m-exp-colon-frac",
                    "wl-tsc-m-exp-multi-frac-z",
                    "wl-tsc-m-exp-short-z",
                ):
                    self.assertIn(work_id, burn_ids)
                for work_id in (
                    "wl-tsc-future-space-z",
                    "wl-tsc-future-short-z",
                    "wl-tsc-future-colon-frac",
                    "wl-tsc-future-multi-frac-z",
                    "wl-tsc-invalid-multi-no-tz",
                    "wl-tsc-invalid-double-space",
                    "wl-tsc-m-future-space-z",
                    "wl-tsc-m-future-short-z",
                ):
                    self.assertNotIn(work_id, burn_ids)
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)

    def test_empty_fixture_and_request_log_labels(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(work, seed_empty)
            try:
                for path in [
                    "/work",
                    "/work/items",
                    "/work/events",
                    "/work/campaigns",
                    "/work/queue/burn",
                    "/work/queue/burn?limit=1",
                    "/work/queue/ready",
                    "/work/campaigns/missing",
                    "/work/items/missing",
                    "/work/items/missing/events",
                ]:
                    for who in ("admin", "node-a", "revoked", "bogus", "none"):
                        self.compare(hubs, tokens, "GET", path, who)
                # Mutation proxy parity on an empty fixture.
                self.compare(hubs, tokens, "POST", "/work/imports", "node-a", {"adapter_id": "bad"})
                # Request logs classify /work paths as the work family with
                # stable route labels in both proxy and native modes.
                for hub in hubs:
                    lines = [
                        json.loads(line)
                        for line in hub.log.read_text().splitlines()
                        if line.startswith("{") and '"event":"request"' in line
                    ]
                    work_lines = [line for line in lines if line.get("route", "").startswith("/work")]
                    self.assertTrue(work_lines)
                    self.assertTrue(all(line["family"] == "work" for line in work_lines))
                    seen = {(line["method"], line["route"]) for line in work_lines}
                    for method, route in (
                        ("GET", "/work/items"),
                        ("GET", "/work/events"),
                        ("GET", "/work/campaigns"),
                        ("GET", "/work/campaigns/:key"),
                        ("GET", "/work/queue/burn"),
                        ("GET", "/work/queue/ready"),
                        ("GET", "/work/items/:id"),
                        ("GET", "/work/items/:id/events"),
                        ("POST", "/work/imports"),
                    ):
                        self.assertIn((method, route), seen, (hub, route, seen))
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)

    def test_workspace_gate_off_and_fleet_config(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            # Disabled gate returns the Python 404 for every /work request.
            tokens, hubs = self.run_fixture(work / "off", seed_populated, gate=False)
            try:
                for path in [
                    "/work",
                    "/work/items",
                    "/work/queue/ready",
                    "/work/items/wl-01-ready",
                    "/work/items/wl-01-ready/prepared-handoff",
                ]:
                    for who in ("admin", "node-a", "bogus", "none"):
                        response = self.compare(hubs, tokens, "GET", path, who)
                        self.assertEqual(response.status, 404)
                        self.assertEqual(response.body, b'{"error": "not found"}')
                self.compare(hubs, tokens, "POST", "/work/items", "admin", {"title": "x", "kind": "repo"})
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)

            # Config gate: [fleet.worklore] enabled = true through BRIGADE_HOME.
            home = work / "config-home"
            home.mkdir(parents=True)
            (home / "fleet.toml").write_text("[fleet.worklore]\nenabled = true\n", encoding="utf-8")
            tokens, hubs = self.run_fixture(
                work / "config",
                seed_populated,
                gate=False,
                env_overrides={"BRIGADE_HOME": str(home)},
            )
            try:
                response = self.compare(hubs, tokens, "GET", "/work/items?limit=2", "admin")
                self.assertEqual(response.status, 200)
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)

            tokens, hubs = self.run_fixture(
                work / "env-off",
                seed_populated,
                gate=False,
                env_overrides={
                    "BRIGADE_HOME": str(home),
                    "BRIGADE_WORKLORE_ENABLED": "off",
                },
            )
            try:
                response = self.compare(hubs, tokens, "GET", "/work/items", "admin")
                self.assertEqual(response.status, 404)
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)


class HubIdMap:
    """Maps per-hub minted ids to shared labels for byte and row comparison."""

    RANDOM = re.compile(r"(wl|wle|evt|lnk)-[0-9a-f]{24}")

    def __init__(self):
        self.maps = {"wl": {}, "wle": {}, "evt": {}, "lnk": {}}
        self.counts = {"wl": 0, "wle": 0, "evt": 0, "lnk": 0}

    def label(self, prefix, value):
        table = self.maps[prefix]
        if value not in table:
            self.counts[prefix] += 1
            table[value] = f"<{prefix}-{self.counts[prefix]}>"
        return table[value]

    def normalize(self, value):
        if isinstance(value, str):
            match = self.RANDOM.fullmatch(value)
            if match:
                return self.label(match.group(1), value)
            return value
        if isinstance(value, dict):
            return {key: self.normalize(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.normalize(item) for item in value]
        return value

    def mask_bytes(self, data):
        out = data
        pairs = []
        for table in self.maps.values():
            pairs.extend(table.items())
        for value, label in sorted(pairs, key=lambda pair: len(pair[0]), reverse=True):
            out = out.replace(value.encode(), label.encode())
        return out


class MutationPair:
    def __init__(self, testcase, hubs, tokens):
        self.testcase = testcase
        self.hubs = hubs
        self.tokens = tokens
        self.ids = [HubIdMap(), HubIdMap()]

    def compare(self, method, path, who="admin", body=None, headers=None, raw=None, path_for=None):
        paths = [path_for(i) if callable(path_for) else path for i in range(2)]
        responses = [
            send(hub, method, paths[i], token_for(hub, self.tokens, who), body, headers, raw)
            for i, hub in enumerate(self.hubs)
        ]
        masked = []
        parsed = []
        for i, response in enumerate(responses):
            try:
                value = json.loads(response.body)
            except ValueError:
                value = None
            if value is not None:
                self.ids[i].normalize(value)
                masked.append(self.ids[i].mask_bytes(response.body))
                parsed.append(self.ids[i].normalize(value))
            else:
                masked.append(response.body)
                parsed.append(None)
        case = (method, paths[0], who, body, headers, raw)
        self.testcase.assertEqual(
            responses[0].status,
            responses[1].status,
            (case, responses[0].body, responses[1].body),
        )
        self.testcase.assertEqual(masked[0], masked[1], case)
        for header in ("content-type", "cache-control", "referrer-policy"):
            self.testcase.assertEqual(
                responses[0].headers.get(header),
                responses[1].headers.get(header),
                (case, header),
            )
        return responses[1], parsed[0]

    def learn_events(self):
        for i, hub in enumerate(self.hubs):
            connection = sqlite3.connect(f"file:{Path(hub.state_dir) / 'hub.db'}?mode=ro", uri=True)
            try:
                for (event_id,) in connection.execute(
                    "SELECT event_id FROM work_events ORDER BY seq"
                ):
                    if HubIdMap.RANDOM.fullmatch(event_id or ""):
                        self.ids[i].label("evt", event_id)
            finally:
                connection.close()

    def snapshot(self):
        self.learn_events()
        snapshots = []
        for i, hub in enumerate(self.hubs):
            ids = self.ids[i]
            connection = sqlite3.connect(f"file:{Path(hub.state_dir) / 'hub.db'}?mode=ro", uri=True)
            try:
                def work_id(value, ids=ids):
                    if (
                        isinstance(value, str)
                        and value.startswith("wl-")
                        and HubIdMap.RANDOM.fullmatch(value)
                    ):
                        return ids.maps["wl"].get(value) or ids.label("wl", value)
                    return value

                items = []
                for row in connection.execute(
                    "SELECT work_id, title, description, kind, scope, status, priority, "
                    "burn_eligible, burn_rank, token_appetite, execution_mode, acceptance_json, "
                    "blocker, review_after, spend_by, ready_at, attempt_count, version, "
                    "created_at, updated_at, archived_at FROM work_items"
                ):
                    items.append((work_id(row[0]),) + tuple(row[1:]))
                events = []
                for row in connection.execute(
                    "SELECT seq, work_id, event_id, event_type, from_status, to_status, "
                    "actor_type, actor_id, node_id, run_id, detail_json, occurred_at, received_at "
                    "FROM work_events ORDER BY seq"
                ):
                    event_id = row[2]
                    if isinstance(event_id, str) and HubIdMap.RANDOM.fullmatch(event_id):
                        event_id = ids.label("evt", event_id)
                    events.append(
                        (row[0], work_id(row[1]), event_id) + tuple(row[3:])
                    )
                edges = []
                for row in connection.execute(
                    "SELECT edge_id, source_work_id, target_work_id, edge_type, created_at "
                    "FROM work_edges"
                ):
                    source, target, edge_type = work_id(row[1]), work_id(row[2]), row[3]
                    edge_id = row[0]
                    if isinstance(edge_id, str) and HubIdMap.RANDOM.fullmatch(edge_id):
                        edge_id = ids.maps["wle"].get(edge_id) or (
                            f"<wle-rel:{source}|{target}|{edge_type}>"
                        )
                    edges.append((edge_id, source, target, edge_type, row[4]))
                create_keys = []
                for row in connection.execute(
                    "SELECT actor_id, idempotency_key, fingerprint, work_id, received_at "
                    "FROM work_create_keys"
                ):
                    create_keys.append(
                        (row[0], row[1], row[2], work_id(row[3]), row[4])
                    )
                links = []
                for row in connection.execute(
                    "SELECT link_id, work_id, link_type, external_key, display_ref, url, "
                    "external_state, external_updated_at, source_policy, source_acceptance_json, "
                    "synced_at, stale_at, adapter_id, owner_node, source_version FROM work_links"
                ):
                    link_id = row[0]
                    if isinstance(link_id, str) and HubIdMap.RANDOM.fullmatch(link_id):
                        link_id = ids.label("lnk", link_id)
                    links.append((link_id, work_id(row[1])) + tuple(row[2:]))
                campaigns = []
                for row in connection.execute(
                    "SELECT campaign_key, work_id, created_at, created_by FROM work_campaigns"
                ):
                    campaigns.append((row[0], work_id(row[1]), row[2], row[3]))
                campaign_members = []
                for row in connection.execute(
                    "SELECT campaign_key, repo, work_id, override, spec_fingerprint, created_at "
                    "FROM work_campaign_members"
                ):
                    campaign_members.append(
                        (row[0], row[1], work_id(row[2]), row[3], row[4], row[5])
                    )
                import_keys = []
                for row in connection.execute(
                    "SELECT adapter_id, idempotency_key, fingerprint, created, updated, "
                    "unchanged, refused, received_at, owner_node FROM work_import_keys"
                ):
                    import_keys.append(tuple(row))
                sync_cursors = []
                for row in connection.execute(
                    "SELECT adapter_id, source_type, owner_node, cursor, last_success_at, "
                    "last_error_code, updated_at FROM work_sync_cursors"
                ):
                    sync_cursors.append(tuple(row))
                snapshots.append(
                    {
                        "items": sorted(items, key=lambda row: tuple(str(v) for v in row)),
                        "events": events,
                        "edges": sorted(edges, key=lambda row: tuple(str(v) for v in row)),
                        "create_keys": sorted(
                            create_keys, key=lambda row: tuple(str(v) for v in row)
                        ),
                        "links": sorted(links, key=lambda row: tuple(str(v) for v in row)),
                        "campaigns": sorted(
                            campaigns, key=lambda row: tuple(str(v) for v in row)
                        ),
                        "campaign_members": sorted(
                            campaign_members, key=lambda row: tuple(str(v) for v in row)
                        ),
                        "import_keys": sorted(
                            import_keys, key=lambda row: tuple(str(v) for v in row)
                        ),
                        "sync_cursors": sorted(
                            sync_cursors, key=lambda row: tuple(str(v) for v in row)
                        ),
                    }
                )
            finally:
                connection.close()
        self.testcase.assertEqual(snapshots[0], snapshots[1])
        return snapshots[1]


class WorkloreMutationParity(unittest.TestCase):
    maxDiff = None

    def run_fixture(self, work, seed, *, env_overrides=None, gate=True):
        work.mkdir(parents=True, exist_ok=True)
        clock = work / "clock"
        clock.write_text(str(START), encoding="utf-8")
        template = work / "template.db"
        tokens = seed(template)
        overrides = dict(env_overrides or {})
        if gate:
            overrides.setdefault("BRIGADE_WORKLORE_ENABLED", "1")
        hubs, _ = launch_pair(work, template, clock, env_overrides=overrides)
        return tokens, hubs

    def stop(self, hubs):
        for hub in hubs:
            hc.stop_hub(hub)

    def test_auth_gate_body_bounds_and_unported_proxy_parity(self):
        # Operator-node env makes node-a an operator and leaves node-b a plain node.
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(
                work, seed_writable, env_overrides={"BRIGADE_WORKLORE_OPERATOR_NODES": "node-a"}
            )
            try:
                pair = MutationPair(self, hubs, tokens)
                valid = {"title": "Auth item", "kind": "repo"}
                # Auth ladder across admin, operator node, plain node, revoked,
                # reserved actor id, bogus and missing tokens.
                for who, expected in (
                    ("admin", 201),
                    ("node-a", 201),
                    ("node-b", 403),
                    ("revoked", 401),
                    ("reserved", 403),
                    ("bogus", 401),
                    ("none", 401),
                ):
                    response, _ = pair.compare("POST", "/work/items", who, valid)
                    self.assertEqual(response.status, expected, who)

                # Auth ladder across the other ported mutation routes.
                for method, path, auth_body, authorized_status in (
                    ("PATCH", "/work/items/wl-14-events", {"title": "Auth patch"}, 400),
                    (
                        "POST",
                        "/work/items/wl-01-ready/transitions",
                        {"to_status": "ready", "extra": 1},
                        400,
                    ),
                    ("POST", "/work/edges", {"source": "wl-01-ready"}, 400),
                    ("DELETE", "/work/edges/missing", None, 404),
                    ("POST", "/work/campaigns", {"campaign_key": "auth"}, 400),
                ):
                    for who, expected in (
                        ("admin", authorized_status),
                        ("node-a", authorized_status),
                        ("node-b", 403),
                        ("revoked", 401),
                        ("reserved", 403),
                        ("bogus", 401),
                        ("none", 401),
                    ):
                        response, _ = pair.compare(method, path, who, auth_body)
                        self.assertEqual(response.status, expected, (method, path, who))

                # Malformed bodies and validation errors, in Python's order.
                bodies = [
                    {},
                    {"title": "t"},
                    {"kind": "repo"},
                    {"title": "t", "kind": "repo", "bogus": 1},
                    {"title": 1, "kind": "repo"},
                    {"title": "a\nb", "kind": "repo"},
                    {"title": "t" * 241, "kind": "repo"},
                    {"title": "t", "kind": "nope"},
                    {"title": "t", "kind": "repo", "priority": "now"},
                    {"title": "t", "kind": "repo", "burn_eligible": 2},
                    {"title": "t", "kind": "repo", "burn_eligible": "1"},
                    {"title": "t", "kind": "repo", "burn_rank": True},
                    {"title": "t", "kind": "repo", "burn_rank": -1},
                    {"title": "t", "kind": "repo", "burn_rank": 10001},
                    {"title": "t", "kind": "repo", "burn_rank": 1.5},
                    {"title": "t", "kind": "repo", "token_appetite": "huge"},
                    {"title": "t", "kind": "repo", "execution_mode": "auto"},
                    {"title": "t", "kind": "repo", "description": 3},
                    {"title": "t", "kind": "repo", "description": "line\nbreak"},
                    {"title": "t", "kind": "repo", "description": None},
                    {"title": "t", "kind": "repo", "scope": "s" * 129},
                    {"title": "t", "kind": "repo", "acceptance": "x"},
                    {"title": "t", "kind": "repo", "acceptance": [""]},
                    {"title": "t", "kind": "repo", "acceptance": ["   "]},
                    {"title": "t", "kind": "repo", "acceptance": ["x"] * 21},
                    {"title": "t", "kind": "repo", "acceptance": [1]},
                    {"title": "t", "kind": "repo", "blocker": "x" * 2001},
                    {"title": "t", "kind": "repo", "review_after": "tomorrow"},
                    {"title": "t", "kind": "repo", "review_after": "2026-02-30T00:00:00Z"},
                    {"title": "t", "kind": "repo", "review_after": "x" * 65},
                    {"title": "t", "kind": "repo", "review_after": "2026-02-01T00:00:00"},
                    {"title": "t", "kind": "repo", "spend_by": 5},
                    {"title": "/home/alice/secret", "kind": "repo"},  # content-guard: allow home-path
                    {"title": "t", "kind": "repo", "description": "ghp_aaaaaaaaaaaaaaaa"},
                    {"title": "t", "kind": "repo", "description": "token:\u00a0" + "a" * 16},
                ]
                for body in bodies:
                    pair.compare("POST", "/work/items", "admin", body)

                raw_cases = [
                    (b"{", None),
                    (b"[]", None),
                    (b"null", None),
                    (b'"x"', None),
                    (b"[" * 33 + b"]" * 33, None),
                    (json.dumps({"title": "t", "kind": "repo", "x": [0] * 1001}).encode(), None),
                    (b"", None),
                    (b"x" * 262145, None),
                ]
                for raw, _ in raw_cases:
                    pair.compare("POST", "/work/items", "admin", raw=raw)
                # Missing Content-Length on POST is Python's framing refusal;
                # http.client sends CL 0 for a bodyless POST, which is "missing body".
                pair.compare("POST", "/work/items", "admin")
                # Raw framing checks: no Content-Length, and chunked
                # Transfer-Encoding (which Python refuses before reading).
                for label, extra_headers, raw_body, expected_body in (
                    (
                        "missing-cl",
                        [],
                        b"",
                        b'{"error": "bad Content-Length or Transfer-Encoding"}',
                    ),
                    (
                        "te-chunked",
                        ["Transfer-Encoding: chunked"],
                        b"2\r\n{}\r\n0\r\n\r\n",
                        b'{"error":"bad Content-Length or Transfer-Encoding"}',
                    ),
                ):
                    raw_responses = [
                        send_raw(hub, "POST", "/work/items", hub.admin_token, extra_headers, raw_body)
                        for hub in hubs
                    ]
                    for response in raw_responses:
                        self.assertEqual(response.status, 400, label)
                        self.assertEqual(response.body, expected_body, label)
                    self.assertEqual(raw_responses[0].body, raw_responses[1].body, label)
                    for header in ("content-type", "cache-control", "referrer-policy"):
                        self.assertEqual(
                            raw_responses[0].headers.get(header),
                            raw_responses[1].headers.get(header),
                            (label, header),
                        )

                # Idempotency-Key header validation and replay.
                for key, expected in (
                    ("", 201),
                    ("key-1", 201),
                    ("k" * 257, 400),
                    ("/home/alice/key", 400),  # content-guard: allow home-path
                ):
                    response, _ = pair.compare(
                        "POST",
                        "/work/items",
                        "admin",
                        {"title": "idem", "kind": "repo"},
                        {"Idempotency-Key": key},
                    )
                    self.assertEqual(response.status, expected, key)
                # Replay returns the stored item and an actor-scoped key.
                same = {"title": "idem", "kind": "repo"}
                pair.compare("POST", "/work/items", "admin", same, {"Idempotency-Key": "key-1"})
                conflict, _ = pair.compare(
                    "POST",
                    "/work/items",
                    "admin",
                    {"title": "changed", "kind": "repo"},
                    {"Idempotency-Key": "key-1"},
                )
                self.assertEqual(conflict.status, 409)
                self.assertEqual(json.loads(conflict.body)["code"], "import-conflict")
                pair.compare(
                    "POST", "/work/items", "node-a", same, {"Idempotency-Key": "key-1"}
                )

                # Unported imports stay on Python with identical bytes and no
                # partial native handling; ported ownership/verification
                # refusals remain byte-identical to the Python upstream.
                unported = [
                    ("POST", "/work/imports", {"adapter_id": "bad"}),
                    ("POST", "/work/items/wl-01-ready/ownership", {"action": "nope"}),
                    ("POST", "/work/items/wl-01-ready/merge-completion", {}),
                    ("POST", "/work/items/wl-01-ready/required-checks", {}),
                    ("POST", "/work/items/wl-01-ready/required-checks/compare", {}),
                    ("POST", "/work/unknown", {}),
                    ("POST", "/work/imports/extra", {}),
                    ("PUT", "/work/items/wl-01-ready", {}),
                ]
                for method, path, body in unported:
                    pair.compare(method, path, "admin", body)
                    pair.compare(method, path, "node-b", body)
                pair.snapshot()
            finally:
                self.stop(hubs)

        # Disabled gate answers Python's 404 for mutations before auth or body.
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(work / "off", seed_writable, gate=False)
            try:
                pair = MutationPair(self, hubs, tokens)
                for who in ("admin", "node-a", "bogus", "none"):
                    response, _ = pair.compare("POST", "/work/items", who, {"title": "x", "kind": "repo"})
                    self.assertEqual(response.status, 404)
                    self.assertEqual(response.body, b'{"error": "not found"}')
                pair.compare("DELETE", "/work/edges/missing", "admin")
            finally:
                self.stop(hubs)

    def test_item_create_patch_transition_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(
                work, seed_writable, env_overrides={"BRIGADE_WORKLORE_OPERATOR_NODES": "node-a"}
            )
            try:
                pair = MutationPair(self, hubs, tokens)
                # Minimal and fully specified creates.
                _, created_min = pair.compare(
                    "POST", "/work/items", "admin", {"title": "Alpha", "kind": "repo"}
                )
                self.assertEqual(created_min["item"]["status"], "captured")
                self.assertEqual(created_min["item"]["priority"], "normal")
                self.assertEqual(created_min["item"]["execution_mode"], "manual")
                self.assertEqual(created_min["item"]["created_at"], iso(0))
                self.assertEqual(created_min["item"]["updated_at"], iso(0))
                _, created_full = pair.compare(
                    "POST",
                    "/work/items",
                    "admin",
                    {
                        "title": "Caf\u00e9 \U0001f389",
                        "kind": "research",
                        "description": "caf\u00e9 description",
                        "scope": "scope-z",
                        "priority": "high",
                        "burn_eligible": True,
                        "burn_rank": 7,
                        "token_appetite": "large",
                        "execution_mode": "agent-with-review",
                        "acceptance": ["one", "two"],
                        "blocker": "waiting",
                        "review_after": "2026-03-01T00:00:00Z",
                        "spend_by": "2026-02-01T12:00:00+02:00",
                    },
                )
                self.assertEqual(created_full["item"]["burn_eligible"], True)
                pair.compare(
                    "POST",
                    "/work/items",
                    "node-a",
                    {
                        "title": "Float flag",
                        "kind": "fleet",
                        "burn_eligible": 1.0,
                        "burn_rank": 0,
                        "acceptance": [],
                    },
                )
                # Patch a fixed seeded item: happy path, CAS, headers, validation.
                pair.compare(
                    "PATCH",
                    "/work/items/wl-14-events",
                    "admin",
                    {
                        "title": "Patched",
                        "priority": "urgent",
                        "acceptance": ["ok"],
                        "burn_eligible": True,
                    },
                    {"If-Match": "1"},
                )
                pair.compare(
                    "PATCH",
                    "/work/items/wl-13-links",
                    "node-a",
                    {"description": "patched by operator", "scope": None},
                    {"If-Match": "1"},
                )
                for headers, who, path, body in (
                    (None, "admin", "/work/items/wl-14-events", {"title": "x"}),
                    ({"If-Match": ""}, "admin", "/work/items/wl-14-events", {"title": "x"}),
                    ({"If-Match": "abc"}, "admin", "/work/items/wl-14-events", {"title": "x"}),
                    ({"If-Match": "12345678901"}, "admin", "/work/items/wl-14-events", {"title": "x"}),
                    ({"If-Match": "\u00b2"}, "admin", "/work/items/wl-14-events", {"title": "x"}),
                    ({"If-Match": "1"}, "admin", "/work/items/wl-14-events", {"title": "x"}),
                    ({"If-Match": "2"}, "node-b", "/work/items/wl-14-events", {"title": "x"}),
                    ({"If-Match": "2"}, "admin", "/work/items/missing", {"title": "x"}),
                    ({"If-Match": "2"}, "admin", "/work/items/wl-14-events", {"kind": "repo"}),
                    ({"If-Match": "2"}, "admin", "/work/items/wl-14-events", {"bogus": 1}),
                    ({"If-Match": "2"}, "admin", "/work/items/wl-14-events", {"title": "a\nb"}),
                    (
                        {"If-Match": "2"},
                        "admin",
                        "/work/items/wl-14-events",
                        {"description": "/home/alice/file"},  # content-guard: allow home-path
                    ),
                ):
                    pair.compare("PATCH", path, who, body, headers)
                pair.compare(
                    "PATCH",
                    "/work/items/wl-14-events",
                    "admin",
                    {"description": None, "acceptance": None, "scope": ""},
                    {"If-Match": "2"},
                )
                # Patch a created item by its learned id per hub.
                created_label = created_min["item"]["work_id"]
                pair.compare(
                    "PATCH",
                    "",
                    "admin",
                    {"scope": "from-created"},
                    {"If-Match": "1"},
                    path_for=lambda i: "/work/items/"
                    + next(
                        actual
                        for actual, label in pair.ids[i].maps["wl"].items()
                        if label == created_label
                    ),
                )

                # Transitions: full lifecycle, validation, acceptance and CAS.
                for to_status, version in (
                    ("defining", 1),
                    ("ready", 2),
                    ("claimed", 3),
                    ("running", 4),
                    ("verifying", 5),
                    ("completed", 6),
                    ("archived", 7),
                ):
                    pair.compare(
                        "POST",
                        "/work/items/wl-14-events/transitions",
                        "admin",
                        {"to_status": to_status},
                        {"If-Match": str(version)},
                    )
                transition_cases = [
                    ("/work/items/wl-14-events/transitions", "admin", {"to_status": "ready"}, {"If-Match": "8"}),
                    ("/work/items/wl-14-events/transitions", "admin", {"to_status": "ready"}, {"If-Match": "7"}),
                    ("/work/items/wl-14-events/transitions", "admin", {"to_status": "ready"}, None),
                    ("/work/items/wl-14-events/transitions", "admin", {"to_status": "ready", "extra": 1}, None),
                    ("/work/items/wl-14-events/transitions", "admin", {}, {"If-Match": "8"}),
                    ("/work/items/wl-14-events/transitions", "admin", {"to_status": None}, {"If-Match": "8"}),
                    ("/work/items/wl-14-events/transitions", "admin", {"to_status": 0}, {"If-Match": "8"}),
                    ("/work/items/wl-14-events/transitions", "admin", {"to_status": 5}, {"If-Match": "8"}),
                    ("/work/items/wl-14-events/transitions", "admin", {"to_status": "ready"}, {"If-Match": "\u00b2"}),
                    ("/work/items/wl-14-events/transitions", "node-b", {"to_status": "ready"}, {"If-Match": "8"}),
                    ("/work/items/wl-14-events/transitions", "admin", {"to_status": "ready"}, {"If-Match": "1"}),
                    ("/work/items/missing/transitions", "admin", {"to_status": "ready"}, {"If-Match": "1"}),
                ]
                for path, who, body, headers in transition_cases:
                    pair.compare("POST", path, who, body, headers)
                # Acceptance required on deferred -> ready, then legal cancellation.
                pair.compare(
                    "POST",
                    "/work/items/wl-06-noacc/transitions",
                    "admin",
                    {"to_status": "deferred"},
                    {"If-Match": "1"},
                )
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-06-noacc/transitions",
                    "admin",
                    {"to_status": "ready"},
                    {"If-Match": "2"},
                )
                self.assertEqual(response.status, 400)
                self.assertEqual(json.loads(response.body)["code"], "acceptance-required")
                pair.compare(
                    "POST",
                    "/work/items/wl-06-noacc/transitions",
                    "admin",
                    {"to_status": "canceled"},
                    {"If-Match": "2"},
                )
                pair.compare(
                    "POST",
                    "/work/items/wl-06-noacc/transitions",
                    "admin",
                    {"to_status": "archived"},
                    {"If-Match": "3"},
                )
                # Transition with operator node token.
                pair.compare(
                    "POST",
                    "/work/items/wl-02-imported/transitions",
                    "node-a",
                    {"to_status": "deferred"},
                    {"If-Match": "1"},
                )
                # Graph claim gate: blocks edge holds target open-blocked, then
                # canceling the blocker lets the claim through.
                pair.compare(
                    "POST",
                    "/work/edges",
                    "admin",
                    {"source": "wl-01-ready", "target": "wl-12-attempt", "type": "blocks"},
                )
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-12-attempt/transitions",
                    "admin",
                    {"to_status": "claimed"},
                    {"If-Match": "1"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(json.loads(response.body)["code"], "open-blockers")
                pair.compare(
                    "POST",
                    "/work/items/wl-01-ready/transitions",
                    "admin",
                    {"to_status": "canceled"},
                    {"If-Match": "1"},
                )
                pair.compare(
                    "POST",
                    "/work/items/wl-12-attempt/transitions",
                    "admin",
                    {"to_status": "claimed"},
                    {"If-Match": "1"},
                )
                # Parent-child edge always makes the child non-startable.
                pair.compare(
                    "POST",
                    "/work/edges",
                    "admin",
                    {"source": "wl-05-manual", "target": "wl-04-blocked", "type": "parent-child"},
                )
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-05-manual/transitions",
                    "admin",
                    {"to_status": "claimed"},
                    {"If-Match": "1"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(json.loads(response.body)["code"], "parent-not-startable")

                # GET detail and events reflect native writes byte for byte.
                pair.learn_events()
                pair.compare("GET", "/work/items/wl-14-events", "admin")
                pair.compare("GET", "/work/items/wl-06-noacc", "admin")
                pair.compare("GET", "/work/items/wl-14-events/events", "admin")
                pair.snapshot()
            finally:
                self.stop(hubs)

    def test_number_lexeme_and_big_integer_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(
                work, seed_writable, env_overrides={"BRIGADE_WORKLORE_OPERATOR_NODES": "node-a"}
            )
            try:
                pair = MutationPair(self, hubs, tokens)
                # Python json.loads('-0') is int 0, so this create succeeds.
                response, parsed = pair.compare(
                    "POST",
                    "/work/items",
                    "admin",
                    raw=b'{"title":"Neg zero","kind":"repo","burn_rank":-0}',
                )
                self.assertEqual(response.status, 201)
                self.assertEqual(parsed["item"]["burn_rank"], 0)
                # Integer literals beyond u64/i64 stay integers, not floats.
                for literal in ("100000000000000000000", "-100000000000000000000"):
                    raw = (
                        '{"title":"Huge","kind":"repo","burn_rank":' + literal + "}"
                    ).encode()
                    response, parsed = pair.compare("POST", "/work/items", "admin", raw=raw)
                    self.assertEqual(response.status, 400, literal)
                    self.assertEqual(parsed["code"], "field-bound")
                    self.assertEqual(parsed["error"], "burn_rank must be 0 to 10000")
                # Patch keeps the same integer lexeme semantics and messages.
                response, parsed = pair.compare(
                    "PATCH",
                    "/work/items/wl-14-events",
                    "admin",
                    raw=b'{"burn_rank":-0}',
                    headers={"If-Match": "1"},
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["item"]["burn_rank"], 0)
                self.assertEqual(parsed["item"]["version"], 2)
                for literal in (
                    "100000000000000000000",
                    "-100000000000000000000",
                ):
                    raw = ("{\"burn_rank\":" + literal + "}").encode()
                    response, parsed = pair.compare(
                        "PATCH",
                        "/work/items/wl-14-events",
                        "admin",
                        raw=raw,
                        headers={"If-Match": "2"},
                    )
                    self.assertEqual(response.status, 400, literal)
                    self.assertEqual(parsed["code"], "field-bound")
                    self.assertEqual(parsed["error"], "burn_rank must be 0 to 10000")
                response, parsed = pair.compare(
                    "PATCH",
                    "/work/items/wl-14-events",
                    "admin",
                    raw=b'{"burn_rank":-0.0}',
                    headers={"If-Match": "2"},
                )
                self.assertEqual(response.status, 400)
                self.assertEqual(parsed["error"], "burn_rank must be an integer")
                # Invalid transitions render Python int() as a decimal string.
                for literal, rendered in (
                    ("100000000000000000000", "100000000000000000000"),
                    ("-100000000000000000000", "-100000000000000000000"),
                    ("-0", ""),
                ):
                    raw = ('{"to_status":' + literal + "}").encode()
                    response, parsed = pair.compare(
                        "POST",
                        "/work/items/wl-14-events/transitions",
                        "admin",
                        raw=raw,
                        headers={"If-Match": "2"},
                    )
                    self.assertEqual(response.status, 400, literal)
                    self.assertEqual(parsed["code"], "invalid-transition")
                    self.assertEqual(
                        parsed["error"],
                        f"cannot transition from captured to {rendered}",
                    )
                pair.snapshot()
            finally:
                self.stop(hubs)

    def test_edge_writes_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(
                work, seed_writable, env_overrides={"BRIGADE_WORKLORE_OPERATOR_NODES": "node-a"}
            )
            try:
                pair = MutationPair(self, hubs, tokens)
                first, _ = pair.compare(
                    "POST",
                    "/work/edges",
                    "admin",
                    {"source": "wl-01-ready", "target": "wl-05-manual", "type": "blocks"},
                )
                self.assertEqual(first.status, 201)
                edge_ids = [next(iter(pair.ids[i].maps["wle"].keys())) for i in range(2)]
                duplicate, _ = pair.compare(
                    "POST",
                    "/work/edges",
                    "node-a",
                    {"source": "wl-01-ready", "target": "wl-05-manual", "type": "blocks"},
                )
                self.assertEqual(duplicate.status, 200)
                self.assertFalse(json.loads(duplicate.body)["created"])
                error_cases = [
                    ("admin", {"source": "wl-01-ready", "target": "wl-01-ready", "type": "blocks"}, 409),
                    ("admin", {"source": "missing", "target": "wl-01-ready", "type": "blocks"}, 404),
                    ("admin", {"source": "wl-01-ready", "target": "missing", "type": "blocks"}, 404),
                    ("admin", {"source": "wl-01-ready", "target": "wl-05-manual", "type": "discovered-from"}, 400),
                    ("admin", {"source": "wl-01-ready", "target": "wl-05-manual"}, 400),
                    ("admin", {"source": 1, "target": "wl-05-manual", "type": "blocks"}, 400),
                    ("admin", {"source": "wl-01-ready", "target": "wl-05-manual", "type": "blocks", "extra": 1}, 400),
                    ("node-b", {"source": "wl-01-ready", "target": "wl-06-noacc", "type": "blocks"}, 403),
                    ("admin", {"source": "wl-05-manual", "target": "wl-01-ready", "type": "blocks"}, 409),
                ]
                for who, body, expected in error_cases:
                    response, _ = pair.compare("POST", "/work/edges", who, body)
                    self.assertEqual(response.status, expected, body)
                # Batch: existing duplicate, new, duplicate in batch, parent-child.
                batch_body = {
                    "edges": [
                        {"source": "wl-01-ready", "target": "wl-05-manual", "type": "blocks"},
                        {"source": "wl-02-imported", "target": "wl-04-blocked", "type": "blocks"},
                        {"source": "wl-02-imported", "target": "wl-04-blocked", "type": "blocks"},
                        {"source": "wl-03-claimed", "target": "wl-06-noacc", "type": "parent-child"},
                    ]
                }
                batch, _ = pair.compare("POST", "/work/edges", "admin", batch_body)
                self.assertEqual(batch.status, 200)
                self.assertEqual(json.loads(batch.body), {"created": 2, "unchanged": 2})
                # Atomic batch failure leaves no partial edge behind.
                failed, _ = pair.compare(
                    "POST",
                    "/work/edges",
                    "admin",
                    {
                        "edges": [
                            {"source": "wl-06-noacc", "target": "wl-05-manual", "type": "blocks"},
                            {"source": "wl-06-noacc", "target": "missing", "type": "blocks"},
                        ]
                    },
                )
                self.assertEqual(failed.status, 404)
                for body in (
                    {"edges": "x"},
                    {"edges": [1]},
                    {"edges": [{"source": "a", "target": "b", "type": "blocks", "extra": 1}]},
                    {"edges": [{"source": "a", "target": "b"}]},
                    {"edges": [{"source": "a", "target": "b", "type": "nope"}]},
                    {"edges": [{"source": "wl-01-ready", "target": "wl-01-ready", "type": "blocks"}]},
                    {"edges": [{"source": "wl-01-ready", "target": "wl-02-imported", "type": "blocks"}]},
                    {"edges": [], "extra": 1},
                ):
                    pair.compare("POST", "/work/edges", "admin", body)
                response, _ = pair.compare(
                    "POST",
                    "/work/edges",
                    "admin",
                    {"edges": [{"source": "a", "target": "b", "type": "blocks"}] * 1001},
                )
                self.assertEqual(response.status, 400)
                # DELETE with percent-encoded id, then missing.
                response, _ = pair.compare(
                    "DELETE",
                    "",
                    "admin",
                    path_for=lambda i: "/work/edges/" + quote(edge_ids[i], safe=""),
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(json.loads(response.body)["edge"]["source"], "wl-01-ready")
                pair.compare("DELETE", "/work/edges/missing", "admin")
                pair.compare("DELETE", "/work/edges/missing", "node-b")
                pair.compare(
                    "DELETE",
                    "/work/edges/missing",
                    "admin",
                    body={"not": "object skip"},
                )
                pair.compare("DELETE", "/work/edges/missing", "admin", raw=b"[]")
                pair.snapshot()
            finally:
                self.stop(hubs)

    def test_campaign_create_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(
                work, seed_writable, env_overrides={"BRIGADE_WORKLORE_OPERATOR_NODES": "node-a"}
            )
            try:
                pair = MutationPair(self, hubs, tokens)
                offer = {
                    "allowed_nodes": ["node-b", "node-a"],
                    "per_node_concurrency": 2,
                    "attempt_budget": {"cap": 3, "source_ref": "budget-1"},
                    "authorization_ref": "auth-1",
                    "exclusions": ["github.com/Owner/Excluded"],
                    "lease_seconds": 120,
                }
                body = {
                    "campaign_key": "camp-new",
                    "title": "Camp New",
                    "description": "shared spec",
                    "acceptance": ["done"],
                    "priority": "high",
                    "members": [
                        {"repo": "github.com/Owner/Repo", "override": "override-a"},
                        {"repo": "Owner/Other"},
                    ],
                    "offer": offer,
                }
                response, _ = pair.compare("POST", "/work/campaigns", "admin", body)
                self.assertEqual(response.status, 201)
                payload = json.loads(response.body)
                self.assertTrue(payload["created"])
                self.assertEqual(payload["added"], ["owner/repo", "owner/other"])
                self.assertEqual(payload["campaign"]["offer"]["allowed_nodes"], ["node-a", "node-b"])
                self.assertEqual(payload["campaign"]["offer"]["lease_seconds"], 120)
                self.assertEqual(payload["campaign"]["summary"]["total"], 2)
                self.assertEqual(payload["campaign"]["summary"]["unowned"], 2)
                # Re-create with same spec adds only the missing member, after
                # normalizing repository identity and keeping the stored title.
                response, _ = pair.compare(
                    "POST",
                    "/work/campaigns",
                    "node-a",
                    {
                        "campaign_key": "camp-new",
                        "title": "Ignored title",
                        "description": "shared spec",
                        "acceptance": ["done"],
                        "members": [
                            {"repo": "OWNER/REPO", "override": "override-a"},
                            {"repo": "owner/third"},
                        ],
                    },
                )
                payload = json.loads(response.body)
                self.assertEqual(response.status, 200)
                self.assertFalse(payload["created"])
                self.assertEqual(payload["added"], ["owner/third"])
                self.assertEqual(payload["existing"], ["owner/repo"])
                self.assertEqual(payload["campaign"]["title"], "Camp New")
                # Override conflict on an existing member is reported, not raised.
                response, _ = pair.compare(
                    "POST",
                    "/work/campaigns",
                    "admin",
                    {
                        "campaign_key": "camp-new",
                        "title": "Camp New",
                        "description": "shared spec",
                        "acceptance": ["done"],
                        "members": [{"repo": "owner/repo", "override": "different"}],
                    },
                )
                self.assertEqual(json.loads(response.body)["override_conflicts"], ["owner/repo"])
                # Spec change, immutable offer, and closed campaign refusals.
                spec_changed, _ = pair.compare(
                    "POST",
                    "/work/campaigns",
                    "admin",
                    {
                        "campaign_key": "camp-new",
                        "title": "Camp New",
                        "description": "changed spec",
                        "acceptance": ["done"],
                        "members": [{"repo": "owner/repo"}],
                    },
                )
                self.assertEqual(spec_changed.status, 409)
                self.assertEqual(json.loads(spec_changed.body)["code"], "campaign-spec-changed")
                offer_conflict, _ = pair.compare(
                    "POST",
                    "/work/campaigns",
                    "admin",
                    {**body, "offer": {**offer, "per_node_concurrency": 1}},
                )
                self.assertEqual(offer_conflict.status, 409)
                self.assertEqual(json.loads(offer_conflict.body)["code"], "campaign-offer-conflict")
                closed, _ = pair.compare(
                    "POST",
                    "/work/campaigns",
                    "admin",
                    {
                        "campaign_key": "camp-2",
                        "title": "Done",
                        "description": "done spec",
                        "acceptance": ["finished"],
                        "members": [{"repo": "owner/extra"}],
                    },
                )
                self.assertEqual(closed.status, 409)
                self.assertEqual(json.loads(closed.body)["code"], "campaign-closed")
                # Existing seeded campaign re-create reads member ownership,
                # drift, exclusions and links in the summary.
                same_offer = {
                    "allowed_nodes": ["node-a"],
                    "per_node_concurrency": 1,
                    "attempt_budget": {"cap": 2, "source_ref": "budget-ref"},
                    "authorization_ref": "auth-ref",
                    "exclusions": ["owner/excluded"],
                    "lease_seconds": 300,
                }
                response, _ = pair.compare(
                    "POST",
                    "/work/campaigns",
                    "admin",
                    {
                        "campaign_key": "camp-1",
                        "title": "Campaign One",
                        "description": "campaign spec",
                        "acceptance": ["all done"],
                        "members": [{"repo": "owner/alpha"}, {"repo": "owner/new"}],
                        "offer": same_offer,
                    },
                )
                self.assertEqual(response.status, 200)
                payload = json.loads(response.body)
                self.assertEqual(payload["added"], ["owner/new"])
                self.assertEqual(
                    payload["existing"], ["owner/alpha"]
                )
                self.assertGreaterEqual(payload["campaign"]["summary"]["total"], 5)
                # Validation ladder.
                invalid_bodies = [
                    {},
                    {"campaign_key": "k", "title": "t"},
                    {"campaign_key": "k", "title": "t", "members": [], "extra": 1},
                    {"campaign_key": "latest", "title": "t", "members": [{"repo": "a/b"}]},
                    {"campaign_key": "bad key", "title": "t", "members": [{"repo": "a/b"}]},
                    {"campaign_key": 1, "title": "t", "members": [{"repo": "a/b"}]},
                    {"campaign_key": "k1", "title": "", "members": [{"repo": "a/b"}]},
                    {"campaign_key": "k1", "title": "t", "members": "x"},
                    {"campaign_key": "k1", "title": "t", "members": []},
                    {"campaign_key": "k1", "title": "t", "members": [1]},
                    {"campaign_key": "k1", "title": "t", "members": [{"repo": "a/b", "x": 1}]},
                    {"campaign_key": "k1", "title": "t", "members": [{}]},
                    {"campaign_key": "k1", "title": "t", "members": [{"repo": "nope"}]},
                    {"campaign_key": "k1", "title": "t", "members": [{"repo": "a/../b"}]},
                    {"campaign_key": "k1", "title": "t", "members": [{"repo": "a/b"}, {"repo": "A/B"}]},
                    {"campaign_key": "k1", "title": "t", "members": [{"repo": "a/b", "override": 1}]},
                    {"campaign_key": "k1", "title": "t", "members": [{"repo": "a/b"}], "acceptance": []},
                    {"campaign_key": "k1", "title": "t", "members": [{"repo": "a/b"}], "priority": "now"},
                    {"campaign_key": "k1", "title": "t", "members": [{"repo": "a/b"}], "offer": None},
                    {"campaign_key": "k1", "title": "t", "members": [{"repo": "a/b"}], "offer": {}},
                    {"campaign_key": "k1", "title": "t", "members": [{"repo": "a/b"}], "offer": {
                        "allowed_nodes": [], "per_node_concurrency": 1,
                        "attempt_budget": {"cap": 1, "source_ref": "r"},
                        "authorization_ref": "a", "exclusions": []}},
                    {"campaign_key": "k1", "title": "t", "members": [{"repo": "a/b"}], "offer": {
                        "allowed_nodes": ["node-a"], "per_node_concurrency": 33,
                        "attempt_budget": {"cap": 1, "source_ref": "r"},
                        "authorization_ref": "a", "exclusions": []}},
                    {"campaign_key": "k1", "title": "t", "members": [{"repo": "a/b"}], "offer": {
                        "allowed_nodes": ["node-a"], "per_node_concurrency": 1,
                        "attempt_budget": {"cap": 1, "source_ref": "r"},
                        "authorization_ref": "a", "exclusions": ["x/y", "X/Y"]}},
                    {"campaign_key": "k1", "title": "t", "members": [{"repo": "a/b"}], "offer": {
                        "allowed_nodes": ["node-a"], "per_node_concurrency": 1,
                        "attempt_budget": {"cap": 1, "source_ref": "r"},
                        "authorization_ref": "a", "exclusions": [], "extra": 1}},
                ]
                def offer_body(**overrides):
                    campaign_offer = {
                        "allowed_nodes": ["node-a"],
                        "per_node_concurrency": 1,
                        "attempt_budget": {"cap": 2, "source_ref": "budget-ref"},
                        "authorization_ref": "auth-ref",
                        "exclusions": [],
                    }
                    campaign_offer.update(overrides)
                    return {
                        "campaign_key": "k1",
                        "title": "t",
                        "members": [{"repo": "a/b"}],
                        "offer": campaign_offer,
                    }

                invalid_bodies.extend(
                    [
                        offer_body(allowed_nodes=["/etc/passwd"]),
                        offer_body(allowed_nodes=["   "]),
                        offer_body(allowed_nodes=["\u2028"]),
                        offer_body(allowed_nodes=["C:\\foo"]),
                        offer_body(allowed_nodes=["\\\\server\\share"]),
                        offer_body(allowed_nodes=["/home/alice"]),  # content-guard: allow home-path
                        offer_body(allowed_nodes=["bad node"]),
                        offer_body(authorization_ref="/etc/passwd"),
                        offer_body(authorization_ref="C:\\foo"),
                        offer_body(authorization_ref="   "),
                        offer_body(authorization_ref="owner/repo"),
                        offer_body(attempt_budget={"cap": 2, "source_ref": "/etc/passwd"}),
                        offer_body(attempt_budget={"cap": 2, "source_ref": "C:\\foo"}),
                        offer_body(attempt_budget={"cap": 2, "source_ref": "   "}),
                        offer_body(attempt_budget={"cap": 2, "source_ref": "\u2029"}),
                        # Multi-error ordering: nodes -> budget object ->
                        # exclusions -> concurrency -> cap -> source_ref ->
                        # authorization_ref -> lease_seconds.
                        offer_body(per_node_concurrency=0, exclusions="bad"),
                        offer_body(per_node_concurrency=33, exclusions=["x/y", "X/Y"]),
                        offer_body(per_node_concurrency=0, attempt_budget="bad"),
                        offer_body(
                            per_node_concurrency=0,
                            attempt_budget={"cap": 1, "source_ref": "/etc/passwd"},
                        ),
                        offer_body(
                            attempt_budget={"cap": 0, "source_ref": "/etc/passwd"},
                            exclusions="bad",
                        ),
                        offer_body(attempt_budget={"cap": 0, "source_ref": "/etc/passwd"}),
                        offer_body(
                            attempt_budget={"cap": 1, "source_ref": "/etc/passwd"},
                            authorization_ref="   ",
                        ),
                        offer_body(authorization_ref="   ", lease_seconds=0),
                        offer_body(
                            per_node_concurrency=0,
                            attempt_budget={"cap": 1, "source_ref": "budget-ref"},
                            authorization_ref="/etc/passwd",
                        ),
                        offer_body(
                            attempt_budget={
                                "cap": 1,
                                "source_ref": "budget-ref",
                                "extra": 1,
                            },
                            exclusions="bad",
                        ),
                        offer_body(attempt_budget={"cap": 1}, exclusions="bad"),
                        offer_body(allowed_nodes=["bad node"], attempt_budget="bad"),
                        offer_body(allowed_nodes=["/etc/passwd"], attempt_budget="bad"),
                        offer_body(exclusions=["a/b", "A/B"], attempt_budget="bad"),
                        offer_body(exclusions=["/etc/passwd"]),
                        offer_body(per_node_concurrency=10**20),
                        offer_body(attempt_budget={"cap": 10**20, "source_ref": "budget-ref"}),
                        offer_body(lease_seconds=-(10**20)),
                    ]
                )
                for invalid in invalid_bodies:
                    pair.compare("POST", "/work/campaigns", "admin", invalid)
                raw_neg_zero = (
                    b'{"campaign_key":"k1","title":"t","members":[{"repo":"a/b"}],'
                    b'"offer":{"allowed_nodes":["node-a"],"per_node_concurrency":-0,'
                    b'"attempt_budget":{"cap":1,"source_ref":"budget-ref"},'
                    b'"authorization_ref":"auth-ref","exclusions":[]}}'
                )
                pair.compare("POST", "/work/campaigns", "admin", raw=raw_neg_zero)
                pair.compare("POST", "/work/campaigns", "node-b", body)
                pair.snapshot()
                pair.compare("GET", "/work/campaigns/camp-new", "admin")
                pair.compare("GET", "/work/campaigns/camp-1", "admin")
                pair.compare("GET", "/work/campaigns", "admin")
            finally:
                self.stop(hubs)

    def test_attempts_phase2_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(
                work, seed_phase2, env_overrides={"BRIGADE_WORKLORE_OPERATOR_NODES": "node-a"}
            )
            try:
                pair = MutationPair(self, hubs, tokens)

                # Auth ladder: attempts are node-addressable except reset.
                for who, expected in (
                    ("admin", 400),
                    ("node-a", 400),
                    ("node-b", 400),
                    ("revoked", 401),
                    ("reserved", 403),
                    ("bogus", 401),
                    ("none", 401),
                ):
                    response, _ = pair.compare(
                        "POST",
                        "/work/items/wl-34-attempt/attempts",
                        who,
                        {"action": "nope"},
                        {"If-Match": "1"},
                    )
                    self.assertEqual(response.status, expected, who)
                # Reset needs admin or operator; plain nodes are refused.
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-05-manual/attempts",
                    "admin",
                    {"action": "reset"},
                    {"If-Match": "1"},
                )
                self.assertEqual(response.status, 200)
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-05-manual/attempts",
                    "node-a",
                    {"action": "reset"},
                    {"If-Match": "2"},
                )
                self.assertEqual(response.status, 200)
                for who, expected in (
                    ("node-b", 403),
                    ("revoked", 401),
                    ("reserved", 403),
                    ("bogus", 401),
                    ("none", 401),
                ):
                    response, _ = pair.compare(
                        "POST",
                        "/work/items/wl-05-manual/attempts",
                        who,
                        {"action": "reset"},
                        {"If-Match": "3"},
                    )
                    self.assertEqual(response.status, expected, who)
                # Reset permission is checked after body shape but before If-Match.
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-05-manual/attempts",
                    "node-b",
                    {"action": "reset", "extra": 1},
                    {"If-Match": "3"},
                )
                self.assertEqual(response.status, 400)
                self.assertEqual(parsed["code"], "unknown-field")
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-05-manual/attempts",
                    "node-b",
                    {"action": "reset"},
                )
                self.assertEqual(response.status, 403)
                self.assertEqual(parsed["code"], "forbidden")

                # Link an owned fleet-run for node-a through the execution route.
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-34-attempt/execution",
                    "admin",
                    {"node_id": "node-a", "run_id": "run-1"},
                )
                self.assertEqual(response.status, 201)
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-34-attempt/execution",
                    "admin",
                    {"node_id": "node-b", "run_id": "run-2"},
                )
                self.assertEqual(response.status, 201)

                # Admin lifecycle: started, failed, idempotent retry, reset.
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-34-attempt/attempts",
                    "admin",
                    {"action": "started"},
                    {"If-Match": "1"},
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["item"]["version"], 2)
                self.assertEqual(parsed["item"]["attempt_count"], 0)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-34-attempt/attempts",
                    "admin",
                    {"action": "failed", "run_id": "run-x"},
                    {"If-Match": "2"},
                )
                self.assertEqual(parsed["item"]["version"], 3)
                self.assertEqual(parsed["item"]["attempt_count"], 1)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-34-attempt/attempts",
                    "admin",
                    {"action": "failed", "run_id": "run-x"},
                    {"If-Match": "3"},
                )
                self.assertEqual(parsed["item"]["version"], 3)
                self.assertEqual(parsed["item"]["attempt_count"], 1)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-34-attempt/attempts",
                    "admin",
                    {"action": "reset", "run_id": 5},
                    {"If-Match": "3"},
                )
                self.assertEqual(parsed["item"]["version"], 4)
                self.assertEqual(parsed["item"]["attempt_count"], 0)

                error_cases = [
                    ("admin", "wl-34-attempt", {"action": "nope"}, {"If-Match": "4"}, 400),
                    (
                        "admin",
                        "wl-34-attempt",
                        {"action": "failed", "run_id": ""},
                        {"If-Match": "4"},
                        400,
                    ),
                    (
                        "admin",
                        "wl-34-attempt",
                        {"action": "failed", "run_id": 5},
                        {"If-Match": "4"},
                        400,
                    ),
                    (
                        "admin",
                        "wl-34-attempt",
                        {"action": "failed", "run_id": "x" * 129},
                        {"If-Match": "4"},
                        400,
                    ),
                    (
                        "admin",
                        "wl-34-attempt",
                        {"action": "failed", "run_id": "/home/alice/x"},  # content-guard: allow home-path
                        {"If-Match": "4"},
                        400,
                    ),
                    (
                        "admin",
                        "wl-34-attempt",
                        {"action": "failed", "run_id": "a\nb"},
                        {"If-Match": "4"},
                        400,
                    ),
                    ("admin", "wl-34-attempt", {"action": "nope"}, None, 400),
                    (
                        "admin",
                        "wl-34-attempt",
                        {"action": "nope"},
                        {"If-Match": "4", "X-Worklore-Generation": "abc"},
                        400,
                    ),
                    (
                        "admin",
                        "wl-34-attempt",
                        {"action": "nope"},
                        {"If-Match": "4", "X-Worklore-Generation": "\u00b2"},
                        400,
                    ),
                    ("admin", "wl-34-attempt", {"action": "started"}, {"If-Match": "99"}, 409),
                    ("admin", "missing", {"action": "started"}, {"If-Match": "1"}, 404),
                    ("admin", "missing", {"action": "failed", "run_id": 5}, {"If-Match": "1"}, 400),
                ]
                for who, work_id, body, headers, expected in error_cases:
                    response, _ = pair.compare(
                        "POST", f"/work/items/{work_id}/attempts", who, body, headers
                    )
                    self.assertEqual(response.status, expected, (body, headers))

                # Operator node-a: needs an owned fleet-run; retries are idempotent.
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-34-attempt/attempts",
                    "node-a",
                    {"action": "started", "run_id": "run-1"},
                    {"If-Match": "4"},
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["item"]["version"], 5)
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-34-attempt/attempts",
                    "node-a",
                    {"action": "started", "run_id": "run-1"},
                    {"If-Match": "5"},
                )
                self.assertEqual(response.status, 200)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-34-attempt/attempts",
                    "node-a",
                    {"action": "failed", "run_id": "run-1"},
                    {"If-Match": "5"},
                )
                self.assertEqual(parsed["item"]["version"], 6)
                self.assertEqual(parsed["item"]["attempt_count"], 1)
                for body in (
                    {"action": "started", "run_id": "other"},
                    {"action": "started"},
                ):
                    response, _ = pair.compare(
                        "POST",
                        "/work/items/wl-34-attempt/attempts",
                        "node-a",
                        body,
                        {"If-Match": "6"},
                    )
                    self.assertEqual(response.status, 403)

                # Plain node-b is allowed on non-campaign items with its own run.
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-34-attempt/attempts",
                    "node-b",
                    {"action": "started", "run_id": "run-2"},
                    {"If-Match": "6"},
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["item"]["version"], 7)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-34-attempt/attempts",
                    "node-b",
                    {"action": "failed", "run_id": "run-2"},
                    {"If-Match": "7"},
                )
                self.assertEqual(parsed["item"]["version"], 8)
                self.assertEqual(parsed["item"]["attempt_count"], 2)
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-34-attempt/attempts",
                    "node-b",
                    {"action": "reset"},
                    {"If-Match": "8"},
                )
                self.assertEqual(response.status, 403)
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-34-attempt/attempts",
                    "node-b",
                    {"action": "started"},
                    {"If-Match": "8"},
                )
                self.assertEqual(response.status, 403)

                # Claimability and attempt-event ceiling.
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-21-blocked-ready/attempts",
                    "admin",
                    {"action": "started"},
                    {"If-Match": "1"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(json.loads(response.body)["code"], "open-blockers")
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-35-ceiling/attempts",
                    "admin",
                    {"action": "failed"},
                    {"If-Match": "1"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(json.loads(response.body)["code"], "attempt-conflict")

                # Campaign member capability ladder on wl-15-m1.
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-15-m1/execution",
                    "admin",
                    {"node_id": "node-b", "run_id": "run-m1"},
                )
                self.assertEqual(response.status, 201)
                capability_cases = [
                    ({"If-Match": "1"}, 403, "holder-mismatch"),
                    (
                        {"If-Match": "1", "X-Worklore-Generation": "abc"},
                        400,
                        "field-bound",
                    ),
                    (
                        {"If-Match": "1", "X-Worklore-Generation": "0", "X-Worklore-Holder": "short"},
                        400,
                        "field-bound",
                    ),
                    (
                        {
                            "If-Match": "1",
                            "X-Worklore-Generation": "0",
                            "X-Worklore-Holder": PHASE2_NONCE,
                        },
                        403,
                        "holder-mismatch",
                    ),
                ]
                for headers, expected, code in capability_cases:
                    response, parsed = pair.compare(
                        "POST",
                        "/work/items/wl-15-m1/attempts",
                        "node-b",
                        {"action": "started", "run_id": "run-m1"},
                        headers,
                    )
                    self.assertEqual(response.status, expected, headers)
                    self.assertEqual(parsed["code"], code)
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-15-m1/attempts",
                    "node-b",
                    {"action": "reset"},
                    {"If-Match": "1"},
                )
                self.assertEqual(response.status, 403)
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-15-m1/attempts",
                    "node-a",
                    {"action": "reset"},
                    {"If-Match": "1"},
                )
                self.assertEqual(response.status, 200)

                # Campaign grant success and holder/generation mismatches on camp-4.
                grant_headers = {
                    "If-Match": "1",
                    "X-Worklore-Generation": "1",
                    "X-Worklore-Holder": PHASE2_NONCE,
                }
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-40-m1/attempts",
                    "node-b",
                    {"action": "started", "run_id": "run-4"},
                    grant_headers,
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["item"]["version"], 2)
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-40-m1/attempts",
                    "node-b",
                    {"action": "started", "run_id": "run-4"},
                    {
                        "If-Match": "2",
                        "X-Worklore-Generation": "1",
                        "X-Worklore-Holder": PHASE2_NONCE,
                    },
                )
                self.assertEqual(response.status, 200)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-40-m1/attempts",
                    "node-b",
                    {"action": "failed", "run_id": "run-4"},
                    {
                        "If-Match": "2",
                        "X-Worklore-Generation": "1",
                        "X-Worklore-Holder": PHASE2_OTHER_NONCE,
                    },
                )
                self.assertEqual(response.status, 403)
                self.assertEqual(parsed["code"], "holder-mismatch")
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-40-m1/attempts",
                    "node-b",
                    {"action": "failed", "run_id": "run-4"},
                    {
                        "If-Match": "2",
                        "X-Worklore-Generation": "0",
                        "X-Worklore-Holder": PHASE2_NONCE,
                    },
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "stale-generation")
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-40-m2/attempts",
                    "node-b",
                    {"action": "started", "run_id": "run-4-m2"},
                    grant_headers,
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "stale-generation")

                pair.snapshot()
                pair.compare("GET", "/work/items/wl-40-m1/events", "admin")
            finally:
                self.stop(hubs)

    def test_completions_phase2_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(
                work, seed_phase2, env_overrides={"BRIGADE_WORKLORE_OPERATOR_NODES": "node-a"}
            )
            try:
                pair = MutationPair(self, hubs, tokens)
                for who, expected in (
                    ("admin", 400),
                    ("node-a", 400),
                    ("node-b", 403),
                    ("revoked", 401),
                    ("reserved", 403),
                    ("bogus", 401),
                    ("none", 401),
                ):
                    response, _ = pair.compare(
                        "POST",
                        "/work/items/wl-01-ready/completions",
                        who,
                        {"evidence_refs": []},
                    )
                    self.assertEqual(response.status, expected, who)
                pair.compare(
                    "POST",
                    "/work/items/wl-01-ready/completions",
                    "admin",
                    {"evidence_refs": [], "extra": 1},
                    {"If-Match": "1"},
                )
                pair.compare(
                    "POST",
                    "/work/items/wl-01-ready/completions",
                    "admin",
                    {"evidence_refs": [], "extra": 1},
                )
                bad_evidence = [
                    "x",
                    5,
                    ["ok", "bad space"],
                    [""],
                    [1],
                    ["a" * 129],
                    ["ok"] * 21,
                    ["bad/ref"],
                ]
                for evidence in bad_evidence:
                    response, parsed = pair.compare(
                        "POST",
                        "/work/items/wl-01-ready/completions",
                        "admin",
                        {"evidence_refs": evidence},
                        {"If-Match": "1"},
                    )
                    self.assertEqual(response.status, 400, evidence)
                    self.assertEqual(parsed["code"], "field-bound", evidence)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-01-ready/completions",
                    "admin",
                    {"evidence_refs": ["ok"]},
                    {"If-Match": "99"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "version-conflict")
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/missing/completions",
                    "admin",
                    {"evidence_refs": "x"},
                    {"If-Match": "1"},
                )
                self.assertEqual(response.status, 400)
                self.assertEqual(parsed["code"], "field-bound")
                response, _ = pair.compare(
                    "POST",
                    "/work/items/missing/completions",
                    "admin",
                    {"evidence_refs": []},
                    {"If-Match": "1"},
                )
                self.assertEqual(response.status, 404)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-18-m1/completions",
                    "admin",
                    {"evidence_refs": []},
                    {"If-Match": "1"},
                )
                self.assertEqual(response.status, 400)
                self.assertEqual(parsed["error"], "cannot complete from completed")
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-15-campaign/completions",
                    "admin",
                    {"evidence_refs": []},
                    {"If-Match": "1"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "campaign-incomplete")

                # Happy paths across statuses, evidence, operator and campaign.
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-01-ready/completions",
                    "admin",
                    {"evidence_refs": ["pr-1", "check_2"]},
                    {"If-Match": "1"},
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["item"]["status"], "completed")
                self.assertEqual(parsed["item"]["version"], 5)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-06-noacc/completions",
                    "admin",
                    {},
                    {"If-Match": "1"},
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["item"]["status"], "completed")
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-33-camp/completions",
                    "admin",
                    {"evidence_refs": []},
                    {"If-Match": "1"},
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["item"]["status"], "completed")
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-14-events/completions",
                    "node-a",
                    {"evidence_refs": ["evt-ref"]},
                    {"If-Match": "1"},
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["item"]["version"], 6)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-14-events/completions",
                    "node-b",
                    {"evidence_refs": []},
                    {"If-Match": "6"},
                )
                self.assertEqual(response.status, 403)

                _, created = pair.compare(
                    "POST",
                    "/work/items",
                    "admin",
                    {"title": "Complete me", "kind": "repo", "acceptance": ["done"]},
                )
                created_label = created["item"]["work_id"]
                ids = [
                    next(
                        actual
                        for actual, label in pair.ids[i].maps["wl"].items()
                        if label == created_label
                    )
                    for i in range(2)
                ]
                response, parsed = pair.compare(
                    "POST",
                    "",
                    "admin",
                    {"evidence_refs": []},
                    {"If-Match": "1"},
                    path_for=lambda i: f"/work/items/{ids[i]}/completions",
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["item"]["version"], 6)
                self.assertEqual(parsed["item"]["ready_at"], iso(0))

                _, noacc = pair.compare(
                    "POST",
                    "/work/items",
                    "admin",
                    {"title": "No acc", "kind": "repo", "acceptance": []},
                )
                noacc_label = noacc["item"]["work_id"]
                noacc_ids = [
                    next(
                        actual
                        for actual, label in pair.ids[i].maps["wl"].items()
                        if label == noacc_label
                    )
                    for i in range(2)
                ]
                response, parsed = pair.compare(
                    "POST",
                    "",
                    "admin",
                    {"evidence_refs": []},
                    {"If-Match": "1"},
                    path_for=lambda i: f"/work/items/{noacc_ids[i]}/completions",
                )
                self.assertEqual(response.status, 400)
                self.assertEqual(parsed["code"], "acceptance-required")

                pair.snapshot()
                pair.compare("GET", "/work/items/wl-01-ready/events", "admin")
                pair.compare("GET", "/work/items/wl-14-events/events", "admin")
                pair.compare("GET", "/work/items/wl-15-campaign", "admin")
            finally:
                self.stop(hubs)

    def test_links_phase2_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(
                work, seed_phase2, env_overrides={"BRIGADE_WORKLORE_OPERATOR_NODES": "node-a"}
            )
            try:
                pair = MutationPair(self, hubs, tokens)
                for who, expected in (
                    ("admin", 403),
                    ("node-a", 403),
                    ("node-b", 403),
                    ("revoked", 401),
                    ("reserved", 403),
                    ("bogus", 401),
                    ("none", 401),
                ):
                    response, _ = pair.compare(
                        "POST",
                        "/work/items/wl-13-links/links",
                        who,
                        {"link_type": "bogus"},
                    )
                    self.assertEqual(response.status, expected, who)
                # A valid body still hits the operator gate for a plain node.
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-13-links/links",
                    "node-b",
                    {"link_type": "url", "external_key": "https://example.test/gated"},
                )
                self.assertEqual(response.status, 403)
                self.assertEqual(parsed, {"error": "operator token required", "code": "forbidden"})
                # Malformed bodies and raw framing parity on a phase-2 route.
                for raw in (b"{", b"[]", b'"x"'):
                    pair.compare("POST", "/work/items/wl-13-links/links", "admin", raw=raw)
                for label, extra_headers, raw_body, expected_body in (
                    (
                        "missing-cl",
                        [],
                        b"",
                        b'{"error": "bad Content-Length or Transfer-Encoding"}',
                    ),
                    (
                        "te-chunked",
                        ["Transfer-Encoding: chunked"],
                        b"2\r\n{}\r\n0\r\n\r\n",
                        b'{"error":"bad Content-Length or Transfer-Encoding"}',
                    ),
                    (
                        "malformed-json-cl",
                        ["Content-Length: 1"],
                        b"{",
                        b'{"error":"body is not valid JSON"}',
                    ),
                ):
                    raw_responses = [
                        send_raw(
                            hub,
                            "POST",
                            "/work/items/wl-13-links/links",
                            hub.admin_token,
                            extra_headers,
                            raw_body,
                        )
                        for hub in hubs
                    ]
                    for response in raw_responses:
                        self.assertEqual(response.status, 400, label)
                    self.assertEqual(raw_responses[0].body, raw_responses[1].body, label)
                    if label != "malformed-json-cl":
                        self.assertEqual(raw_responses[0].body, expected_body, label)
                    for header in ("content-type", "cache-control", "referrer-policy"):
                        self.assertEqual(
                            raw_responses[0].headers.get(header),
                            raw_responses[1].headers.get(header),
                            (label, header),
                        )
                pair.compare(
                    "POST",
                    "/work/items/missing/links",
                    "admin",
                    {"bogus": 1},
                )
                link_errors = [
                    {"link_type": "url", "external_key": "https://example.test/x", "extra": 1},
                    {"link_type": "fleet-run", "external_key": "https://example.test/x"},
                    {"link_type": "bogus", "external_key": "https://example.test/x"},
                    {"link_type": 1, "external_key": "https://example.test/x"},
                    {"link_type": "url"},
                    {"link_type": "url", "external_key": ""},
                    {"link_type": "url", "external_key": "a\nb"},
                    {"link_type": "url", "external_key": "/home/alice/link"},  # content-guard: allow home-path
                    {"link_type": "url", "external_key": "ghp_aaaaaaaaaaaaaaaa"},
                    {"link_type": "url", "external_key": "key-1", "url": ""},
                    {"link_type": "url", "external_key": "key-1", "url": "http://example.com"},
                    {"link_type": "url", "external_key": "key-1", "url": "https:///path"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://example.com:"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://example.com:abc"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://example.com:65536"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://user:pass@x"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://exa mple.com"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://example.com/a\nb"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://%65xample.com"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://\u4f8b\u3048.jp"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://::1"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://[:]"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://[:::]"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://[1]"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://[1.2.3.4]"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://a[b]c"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://["},
                    {"link_type": "url", "external_key": "key-1", "url": "https://]"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://u[1]@x"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://u@x[1]"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://u@[1.2.3.4]"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://u@[::1]"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://u@[fe80::1%25eth0]"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://u@[fe80::1%eth0]"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://u@[::1%1]"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://u:p@[::1%25en0]:8"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://u@[fe80::1%]"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://u@[fe80::1%a%b]"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://[vZ.x]"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://[v1.]"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://[V1.x]"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://[::1]x"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://example.com\\path"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://example.com/path "},
                    {"link_type": "url", "external_key": "key-1", "url": "https://example.com", "display_ref": 1},
                    {"link_type": "url", "external_key": "key-1", "url": "https://example.com", "display_ref": ""},
                    {"link_type": "url", "external_key": "key-1", "url": "https://example.com", "display_ref": "a\nb"},
                    {"link_type": "url", "external_key": "key-1", "url": "https://example.com", "display_ref": "/home/alice/ref"},  # content-guard: allow home-path
                ]
                for body in link_errors:
                    pair.compare("POST", "/work/items/wl-13-links/links", "admin", body)

                # Happy add paths across link types.
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-13-links/links",
                    "admin",
                    {"link_type": "url", "external_key": "https://example.test/new"},
                )
                self.assertEqual(response.status, 201)
                self.assertEqual(parsed["link"]["url"], "https://example.test/new")
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-13-links/links",
                    "node-a",
                    {
                        "link_type": "url",
                        "external_key": "key-u2",
                        "url": "https://example.test/u2",
                        "display_ref": "u2",
                    },
                )
                self.assertEqual(response.status, 201)
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-13-links/links",
                    "admin",
                    {"link_type": "github", "external_key": "owner/repo#new", "display_ref": "new"},
                )
                self.assertEqual(response.status, 201)
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-13-links/links",
                    "admin",
                    {
                        "link_type": "brigade",
                        "external_key": "brigade-new",
                        "url": "https://example.test/b",
                    },
                )
                self.assertEqual(response.status, 201)
                for body in (
                    {"link_type": "url", "external_key": "https://example.com:080"},
                    {
                        "link_type": "url",
                        "external_key": "ipv6-url",
                        "url": "https://[2001:db8::1]:8443/path",
                    },
                    {
                        "link_type": "url",
                        "external_key": "ipvfuture-url",
                        "url": "https://[v1.x]/path",
                    },
                    {
                        "link_type": "github",
                        "external_key": "ipv6",
                        "url": "https://[::1]:443/x",
                        "display_ref": "v6",
                    },
                    {"link_type": "url", "external_key": " https://example.com"},
                ):
                    response, _ = pair.compare(
                        "POST", "/work/items/wl-13-links/links", "admin", body
                    )
                    self.assertEqual(response.status, 201, body)
                # Global uniqueness by (link_type, external_key).
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-14-events/links",
                    "admin",
                    {"link_type": "url", "external_key": "https://example.test/new"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["error"], "external link already exists")
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-14-events/links",
                    "admin",
                    {"link_type": "github", "external_key": "owner/repo#13"},
                )
                self.assertEqual(response.status, 409)

                # Ceiling and delete validation.
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-31-full-links/links",
                    "admin",
                    {"link_type": "url", "external_key": "https://example.test/full/new"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "link-conflict")
                self.assertIn("link ceiling", parsed["error"])
                response, parsed = pair.compare(
                    "DELETE",
                    "/work/items/wl-31-full-links/links/ln-full-000",
                    "admin",
                    headers={"If-Match": "9"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["error"], "item version does not match")
                response, _ = pair.compare(
                    "DELETE",
                    "/work/items/wl-31-full-links/links/ln-full-000",
                    "admin",
                    headers={"If-Match": "abc"},
                )
                self.assertEqual(response.status, 400)
                response, _ = pair.compare(
                    "DELETE",
                    "/work/items/wl-31-full-links/links/ln-full-000",
                    "admin",
                )
                self.assertEqual(response.status, 200)
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-31-full-links/links",
                    "admin",
                    {"link_type": "url", "external_key": "https://example.test/full/new"},
                )
                self.assertEqual(response.status, 201)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-31-full-links/links",
                    "admin",
                    {"link_type": "url", "external_key": "https://example.test/full/another"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "link-conflict")

                # DELETE auth and errors.
                for who, expected in (
                    ("admin", 404),
                    ("node-a", 404),
                    ("node-b", 403),
                    ("revoked", 401),
                    ("reserved", 403),
                    ("bogus", 401),
                    ("none", 401),
                ):
                    response, _ = pair.compare(
                        "DELETE", "/work/items/wl-13-links/links/missing", who
                    )
                    self.assertEqual(response.status, expected, who)
                response, _ = pair.compare(
                    "DELETE", "/work/items/missing/links/ln-13-url", "admin"
                )
                self.assertEqual(response.status, 404)
                response, _ = pair.compare(
                    "DELETE", "/work/items/wl-13-links/links/ln%2D13-url", "admin"
                )
                self.assertEqual(response.status, 404)
                response, _ = pair.compare(
                    "DELETE", "/work/items/wl-13-links/links/ln-13-url", "admin"
                )
                self.assertEqual(response.status, 200)
                # Adapter-owned eligible link refuses; closed link deletes with detail.
                response, parsed = pair.compare(
                    "DELETE", "/work/items/wl-02-imported/links/ln-02-github", "admin"
                )
                self.assertEqual(response.status, 403)
                self.assertEqual(parsed["error"], "adapter link is still eligible")
                response, _ = pair.compare(
                    "DELETE", "/work/items/wl-32-owned/links/ln-32-github", "admin",
                    headers={"If-Match": "1"},
                )
                self.assertEqual(response.status, 200)
                # Operator-managed source links delete; last source link becomes native.
                for link_id in ("ln-13-github", "ln-13-brigade-a", "ln-13-brigade-b"):
                    response, _ = pair.compare(
                        "DELETE", f"/work/items/wl-13-links/links/{link_id}", "admin"
                    )
                    self.assertEqual(response.status, 200, link_id)
                response, parsed = pair.compare(
                    "DELETE", "/work/items/wl-40-m1/links/ln-m4-fleet", "admin"
                )
                self.assertEqual(response.status, 403)
                self.assertEqual(parsed["error"], "link is adapter or fleet managed")
                pair.compare("GET", "/work/items/wl-31-full-links?links_limit=5", "admin")
                pair.snapshot()
            finally:
                self.stop(hubs)

    def test_execution_phase2_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(
                work, seed_phase2, env_overrides={"BRIGADE_WORKLORE_OPERATOR_NODES": "node-a"}
            )
            try:
                pair = MutationPair(self, hubs, tokens)
                pair.compare(
                    "POST",
                    "/work/items/missing/execution",
                    "admin",
                    {"node_id": "node-a", "run_id": "run-1"},
                )
                pair.compare(
                    "POST",
                    "/work/items/wl-14-events/execution",
                    "admin",
                    {"node_id": "node-a", "run_id": "run-1", "extra": 1},
                )
                for who, body, expected in (
                    ("admin", {"node_id": "node-a", "run_id": "missing"}, 403),
                    ("admin", {}, 403),
                    ("admin", {"node_id": 5, "run_id": 5}, 403),
                    ("node-a", {"node_id": "node-a", "run_id": "missing"}, 403),
                    ("node-b", {"node_id": "node-a", "run_id": "run-1"}, 403),
                    ("revoked", {"node_id": "node-a", "run_id": "run-1"}, 401),
                    ("reserved", {"node_id": "node-a", "run_id": "run-1"}, 403),
                    ("bogus", {"node_id": "node-a", "run_id": "run-1"}, 401),
                    ("none", {"node_id": "node-a", "run_id": "run-1"}, 401),
                ):
                    response, _ = pair.compare(
                        "POST", "/work/items/wl-14-events/execution", who, body
                    )
                    self.assertEqual(response.status, expected, (who, body))
                # Plain node-b may link its own run.
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-03-claimed/execution",
                    "node-b",
                    {"node_id": "node-b", "run_id": "run-2"},
                )
                self.assertEqual(response.status, 201)
                # Repeat returns the existing link.
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-03-claimed/execution",
                    "node-b",
                    {"node_id": "node-b", "run_id": "run-2"},
                )
                self.assertEqual(response.status, 201)

                # Admin creates and replays a fleet-run link; conflicts across items.
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-02-imported/execution",
                    "admin",
                    {"node_id": "node-a", "run_id": "run-1"},
                )
                self.assertEqual(response.status, 201)
                self.assertEqual(parsed["link"]["link_type"], "fleet-run")
                self.assertEqual(parsed["link"]["external_key"], "node-a/run-1")
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-02-imported/execution",
                    "admin",
                    {"node_id": "node-a", "run_id": "run-1"},
                )
                self.assertEqual(response.status, 201)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-01-ready/execution",
                    "admin",
                    {"node_id": "node-a", "run_id": "run-1"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["error"], "fleet run is already linked to another work item")
                # Operator node-a and plain node-b create links for their own runs.
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-02-imported/execution",
                    "node-a",
                    {"node_id": "node-a", "run_id": "run-new"},
                )
                self.assertEqual(response.status, 201)

                # Campaign grant binding, nonce echo and historical relink fences.
                camp_headers = {
                    "X-Worklore-Generation": "1",
                    "X-Worklore-Holder": PHASE2_NONCE,
                }
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-40-m1/execution",
                    "node-b",
                    {"node_id": "node-b", "run_id": "run-4-new"},
                )
                self.assertEqual(response.status, 403)
                self.assertEqual(parsed["code"], "holder-mismatch")
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-40-m1/execution",
                    "node-b",
                    {"node_id": "node-b", "run_id": "run-4-new"},
                    camp_headers,
                )
                self.assertEqual(response.status, 201)
                self.assertEqual(parsed["link"]["external_key"], "node-b/run-4-new")
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-40-m1/execution",
                    "node-b",
                    {"node_id": "node-b", "run_id": PHASE2_NONCE},
                    camp_headers,
                )
                self.assertEqual(response.status, 400)
                self.assertEqual(parsed["code"], "private-data")
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-40-m1/execution",
                    "admin",
                    {"node_id": "node-b", "run_id": "run-hist"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["error"], "historical campaign execution cannot be relinked")
                # Existing execution link returns before capability checks.
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-40-m1/execution",
                    "node-b",
                    {"node_id": "node-b", "run_id": "run-4"},
                )
                self.assertEqual(response.status, 201)

                # Fleet-run retention trims oldest links before insert.
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-30-fleet/execution",
                    "admin",
                    {"node_id": "node-a", "run_id": "run-trim"},
                )
                self.assertEqual(response.status, 201)
                snapshot = pair.snapshot()
                fleet_links = [
                    row for row in snapshot["links"] if row[1] == "wl-30-fleet"
                ]
                self.assertEqual(len(fleet_links), 50)
                # Link ceiling applies to execution links too.
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-31-full-links/execution",
                    "admin",
                    {"node_id": "node-a", "run_id": "run-ceil"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "link-conflict")
                self.assertIn("link ceiling", parsed["error"])
                pair.compare("GET", "/work/items/wl-40-m1", "admin")
                pair.compare("GET", "/work/items/wl-30-fleet?links_limit=100", "admin")
            finally:
                self.stop(hubs)


    def test_mutation_request_log_labels(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(
                work, seed_writable, env_overrides={"BRIGADE_WORKLORE_OPERATOR_NODES": "node-a"}
            )
            try:
                pair = MutationPair(self, hubs, tokens)
                pair.compare("POST", "/work/items", "admin", {"title": "Log item", "kind": "repo"})
                pair.compare(
                    "PATCH",
                    "/work/items/wl-14-events",
                    "admin",
                    {"title": "Logged"},
                    {"If-Match": "1"},
                )
                pair.compare(
                    "POST",
                    "/work/items/wl-14-events/transitions",
                    "admin",
                    {"to_status": "defining"},
                    {"If-Match": "2"},
                )
                pair.compare(
                    "POST",
                    "/work/edges",
                    "admin",
                    {"source": "wl-01-ready", "target": "wl-05-manual", "type": "blocks"},
                )
                pair.compare("DELETE", "/work/edges/missing", "admin")
                pair.compare(
                    "POST",
                    "/work/items/wl-14-events/attempts",
                    "admin",
                    {"action": "started"},
                    {"If-Match": "1"},
                )
                pair.compare(
                    "POST",
                    "/work/items/wl-01-ready/completions",
                    "admin",
                    {"evidence_refs": []},
                    {"If-Match": "1"},
                )
                pair.compare(
                    "POST",
                    "/work/items/wl-13-links/links",
                    "admin",
                    {"link_type": "url", "external_key": "https://example.test/log"},
                )
                pair.compare(
                    "DELETE",
                    "/work/items/wl-13-links/links/missing",
                    "admin",
                )
                pair.compare(
                    "POST",
                    "/work/items/wl-14-events/execution",
                    "admin",
                    {"node_id": "node-a", "run_id": "run-1"},
                )
                for hub in hubs:
                    lines = [
                        json.loads(line)
                        for line in hub.log.read_text().splitlines()
                        if line.startswith("{") and '"event":"request"' in line
                    ]
                    work_lines = [line for line in lines if line.get("route", "").startswith("/work")]
                    self.assertTrue(work_lines)
                    self.assertTrue(all(line["family"] == "work" for line in work_lines))
                    seen = {(line["method"], line["route"]) for line in work_lines}
                    for method, route in (
                        ("POST", "/work/items"),
                        ("PATCH", "/work/items/:id"),
                        ("POST", "/work/items/:id/transitions"),
                        ("POST", "/work/edges"),
                        ("DELETE", "/work/edges/:id"),
                        ("POST", "/work/items/:id/attempts"),
                        ("POST", "/work/items/:id/completions"),
                        ("POST", "/work/items/:id/links"),
                        ("DELETE", "/work/items/:id/links/:link"),
                        ("POST", "/work/items/:id/execution"),
                    ):
                        self.assertIn((method, route), seen, (route, seen))
            finally:
                self.stop(hubs)



class WorklorePhase3Parity(unittest.TestCase):
    maxDiff = None

    def compare(self, hubs, tokens, method, path, who="admin", body=None, headers=None):
        responses = []
        for hub in hubs:
            responses.append(send(hub, method, path, token_for(hub, tokens, who), body, headers))
        case = (method, path, who, body, headers)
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
                (case, header),
            )
        return responses[1]

    def run_fixture(self, work: Path, seed, *, env_overrides=None, gate=True):
        work.mkdir(parents=True, exist_ok=True)
        clock = work / "clock"
        clock.write_text(str(START), encoding="utf-8")
        template = work / "template.db"
        tokens = seed(template)
        overrides = dict(env_overrides or {})
        if gate:
            overrides.setdefault("BRIGADE_WORKLORE_ENABLED", "1")
        hubs, _ = launch_pair(
            work, template, clock, env_overrides=overrides
        )
        return tokens, hubs

    def stop(self, hubs):
        for hub in hubs:
            hc.stop_hub(hub)

    def db_snapshot(self, path):
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            tables = {}
            for table in (
                "work_items",
                "work_events",
                "work_links",
                "work_edges",
                "work_campaigns",
                "work_campaign_members",
            ):
                rows = conn.execute(f"SELECT * FROM {table}").fetchall()
                tables[table] = sorted(json.dumps(list(row), default=str) for row in rows)
            return tables
        finally:
            conn.close()

    def test_phase3_reads_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(
                work,
                seed_phase3,
                env_overrides={"BRIGADE_WORKLORE_OPERATOR_NODES": "node-a"},
            )
            try:
                def compare(*args, **kw):
                    return self.compare(hubs, tokens, *args, **kw)

                before = self.db_snapshot(work / "template.db")

                read_routes = []
                for work_id in (
                    "wl-50-live",
                    "wl-51-idle",
                    "wl-52-terminal",
                    "wl-53-lease",
                    "wl-54-unknown",
                    "wl-59-cloud",
                    "wl-10-offered",
                    "wl-57-done",
                    "wl-56-external",
                    "missing",
                ):
                    read_routes.append(f"/work/items/{work_id}/ownership")
                for work_id in (
                    "wl-50-live",
                    "wl-51-idle",
                    "wl-52-terminal",
                    "wl-53-lease",
                    "wl-54-unknown",
                    "wl-59-cloud",
                    "wl-66-many-runs",
                    "wl-01-ready",
                    "wl-56-external",
                    "missing",
                    "wl-60-bad-title",
                    "wl-61-bad-snapshot",
                    "wl-62-bad-report",
                    "wl-63-bad-checkpoint",
                    "wl-64-bad-time",
                    "wl-65-bad-runref",
                ):
                    read_routes.append(f"/work/items/{work_id}/prepared-handoff")
                verification_items = (
                    "wl-70-checks",
                    "wl-80-wait",
                    "wl-81-stale",
                    "wl-82-mismatch",
                    "wl-83-current",
                    "wl-84-not-linked",
                    "wl-85-terminal",
                    "wl-86-unowned",
                    "wl-87-stale-link",
                    "wl-88-multi",
                    "wl-89-bad-url",
                    "wl-90-parent",
                    "wl-91-mid",
                    "wl-92-target",
                    "wl-93-bad-edge",
                    "wl-95-missing-pred",
                    "wl-56-external",
                    "missing",
                    "wl-01-ready",
                )
                for work_id in verification_items:
                    read_routes.append(f"/work/items/{work_id}/required-checks")
                    read_routes.append(f"/work/items/{work_id}/merge-completion")

                # Auth ladder on every new read route.
                for route in read_routes:
                    for who in (
                        "admin",
                        "node-a",
                        "node-b",
                        "revoked",
                        "reserved",
                        "bogus",
                        "none",
                    ):
                        compare("GET", route, who)

                # Prepared-handoff fleet_dot/private-path and owner-binding
                # edges (Python oracle: valid v4 exceptions and public v6 are
                # 200; non-public hosts, secret assignments and ambiguous
                # private paths are 500 internal-error; oversized owner ids
                # are 400 field-bound).
                edge_cases = [
                    ("wl-67-v4-global", 200),
                    ("wl-67-v6-global", 200),
                    ("wl-67-secret-benign", 200),
                    ("wl-67-port-leading-zero", 200),
                    ("wl-67-port-many-zero", 200),
                    ("wl-67-port-empty", 200),
                    ("wl-67-port-explicit", 200),
                    ("wl-68-port-65535", 500),
                    ("wl-68-port-65536", 500),
                    ("wl-68-port-overflow", 500),
                    ("wl-68-port-alpha", 500),
                    ("wl-68-v4-0008", 500),
                    ("wl-68-v4-0011", 500),
                    ("wl-68-v4-doc", 500),
                    ("wl-68-v4-multicast", 500),
                    ("wl-68-v4-broadcast", 500),
                    ("wl-69-v6-mapped-loop", 500),
                    ("wl-69-v6-mapped-10", 500),
                    ("wl-69-v6-mapped-192", 500),
                    ("wl-69-v6-mapped-08", 500),
                    ("wl-69-v6-discard", 500),
                    ("wl-69-v6-teredo", 500),
                    ("wl-69-v6-bench", 500),
                    ("wl-69-v6-6to4", 500),
                    ("wl-69-v6-doc", 500),
                    ("wl-69-v6-ula", 500),
                    ("wl-69-v6-link", 500),
                    ("wl-69-v6-mcast", 500),
                    ("wl-69-v6-translate1", 500),
                    ("wl-69-v6-loop", 500),
                    ("wl-69-v6-unspec", 500),
                    ("wl-67-secret-mysecret", 500),
                    ("wl-67-secret-token", 500),
                    ("wl-67-secret-xsecret", 500),
                    ("wl-67-secret-dotless", 500),
                    ("wl-67-secret-dotted", 500),
                    ("wl-67-secret-dotlesskey", 500),
                    ("wl-67-secret-longs", 500),
                    ("wl-67-secret-kelvin", 500),
                    ("wl-67-secret-bearer", 500),
                    ("wl-67-secret-cookie", 500),
                    ("wl-67-secret-authz", 500),
                    ("wl-67-secret-nbsp", 500),
                    ("wl-67-private-title", 500),
                    ("wl-67-private-progress", 500),
                ]
                if not ipaddress.ip_address("::ffff:100.64.0.1").is_global:
                    edge_cases.extend(
                        [
                            ("wl-67-v6-mapped-shared", 500),
                            ("wl-67-v6-mapped-mcast", 500),
                            ("wl-69-v6-rfc9637", 500),
                        ]
                    )
                for work_id, expected in edge_cases:
                    response = compare(
                        "GET", f"/work/items/{work_id}/prepared-handoff", "admin"
                    )
                    self.assertEqual(response.status, expected, work_id)
                for suffix in ("required-checks", "merge-completion"):
                    response = compare(
                        "GET", f"/work/items/wl-97-big-owner/{suffix}", "admin"
                    )
                    self.assertEqual(response.status, 400, suffix)

                # Query validation and path-segment handling.
                for route in (
                    "/work/items/wl-50-live/ownership",
                    "/work/items/wl-50-live/ownership?x=1",
                    "/work/items/wl-50-live/ownership?x=",
                    "/work/items/wl-50-live/ownership?",
                    "/work/items/wl-50-live/prepared-handoff?x=1",
                    "/work/items/wl-50-live/prepared-handoff?x=",
                    "/work/items/wl-70-checks/required-checks?x=1",
                    "/work/items/wl-70-checks/merge-completion?x=1",
                    "/work/items/wl-50-live%20/ownership",
                    "/work/items/missing%2Fid/prepared-handoff",
                ):
                    compare("GET", route, "admin")

                # Holder capability header on ownership GET.
                for work_id in (
                    "wl-50-live",
                    "wl-51-idle",
                    "wl-52-terminal",
                    "wl-53-lease",
                    "wl-54-unknown",
                    "wl-10-offered",
                    "wl-57-done",
                    "missing",
                ):
                    path = f"/work/items/{work_id}/ownership"
                    for who in ("admin", "node-a", "node-b"):
                        compare(
                            "GET",
                            path,
                            who,
                            headers={"X-Worklore-Holder": PHASE3_NONCE},
                        )
                        compare(
                            "GET",
                            path,
                            who,
                            headers={"x-worklore-holder": PHASE3_NONCE},
                        )
                    for holder in (
                        "",
                        "short",
                        "A" * 43,
                        PHASE3_NONCE + "x",
                        "é" * 43,
                    ):
                        compare(
                            "GET",
                            path,
                            "node-a",
                            headers={"X-Worklore-Holder": holder},
                        )
                # Holder header is ignored on the other item reads.
                for suffix in ("required-checks", "merge-completion", "prepared-handoff"):
                    compare(
                        "GET",
                        f"/work/items/wl-50-live/{suffix}",
                        "node-a",
                        headers={"X-Worklore-Holder": PHASE3_NONCE},
                    )

                # Cross-route refusal probes stay byte-identical and write-free;
                # only imports remains unported and proxied.
                for method, path, who, body in (
                    ("POST", "/work/items/wl-10-offered/ownership", "admin", {"action": "nope"}),
                    (
                        "POST",
                        "/work/items/wl-10-offered/ownership",
                        "node-a",
                        {"action": "withdraw"},
                    ),
                    ("POST", "/work/imports", "admin", {"adapter_id": "bad"}),
                    ("POST", "/work/items/wl-70-checks/merge-completion", "admin", {}),
                    ("POST", "/work/items/wl-70-checks/required-checks", "admin", {}),
                    (
                        "POST",
                        "/work/items/wl-70-checks/required-checks/compare",
                        "admin",
                        {},
                    ),
                ):
                    compare(method, path, who, body)

                # Request log family and route labels.
                for hub in hubs:
                    lines = [
                        json.loads(line)
                        for line in hub.log.read_text().splitlines()
                        if line.startswith("{") and '"event":"request"' in line
                    ]
                    work_lines = [line for line in lines if line.get("route", "").startswith("/work")]
                    self.assertTrue(work_lines)
                    self.assertTrue(all(line["family"] == "work" for line in work_lines))
                    seen = {(line["method"], line["route"]) for line in work_lines}
                    for method, route in (
                        ("GET", "/work/items/:id/ownership"),
                        ("GET", "/work/items/:id/prepared-handoff"),
                        ("GET", "/work/items/:id/required-checks"),
                        ("GET", "/work/items/:id/merge-completion"),
                        ("POST", "/work/items/:id/ownership"),
                        ("POST", "/work/items/:id/merge-completion"),
                        ("POST", "/work/items/:id/required-checks"),
                        ("POST", "/work/items/:id/required-checks/compare"),
                        ("POST", "/work/imports"),
                    ):
                        self.assertIn((method, route), seen, (route, seen))
                    self.assertEqual(self.db_snapshot(Path(hub.state_dir) / "hub.db"), before)
            finally:
                self.stop(hubs)



class WorklorePhase4MutationParity(unittest.TestCase):
    maxDiff = None

    def run_fixture(self, work: Path, seed):
        work.mkdir(parents=True, exist_ok=True)
        clock = work / "clock"
        clock.write_text(str(START), encoding="utf-8")
        template = work / "template.db"
        tokens = seed(template)
        hubs, _ = launch_pair(
            work,
            template,
            clock,
            env_overrides={
                "BRIGADE_WORKLORE_ENABLED": "1",
                "BRIGADE_WORKLORE_OPERATOR_NODES": "node-a",
            },
        )
        return tokens, hubs

    def stop(self, hubs):
        for hub in hubs:
            hc.stop_hub(hub)

    @staticmethod
    def proof(**overrides):
        proof = {
            "app_id": 1,
            "workflow_id": 2,
            "check_run_id": 3,
            "run_id": 4,
            "run_attempt": 1,
            "job_id": 5,
            "context": "ci",
            "workflow_path": ".github/workflows/ci.yml",
            "workflow_blob": "1" * 40,
            "actions_commit_sha": "2" * 40,
            "actions_tree_sha": "3" * 40,
        }
        proof.update(overrides)
        return proof

    @staticmethod
    def subject83(**overrides):
        subject = {
            "repository": "owner/repo",
            "pr_number": 83,
            "target_branch": "main",
            "target_base_sha": "b" * 40,
            "head_sha": "c" * 40,
            "pr_head_tree_sha": "d" * 40,
            "predecessors": [],
        }
        subject.update(overrides)
        return subject

    def test_required_checks_writes_and_compare_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(work, seed_phase4)
            try:
                pair = MutationPair(self, hubs, tokens)
                _, view83_parsed = pair.compare(
                    "GET", "/work/items/wl-83-current/required-checks", "admin"
                )
                _, view70_parsed = pair.compare(
                    "GET", "/work/items/wl-70-checks/required-checks", "admin"
                )
                _, view98_parsed = pair.compare(
                    "GET", "/work/items/wl-98-full/required-checks", "admin"
                )
                subject83 = self.subject83()
                proof = self.proof()
                base_accept = {
                    "binding": view83_parsed["binding"]["token"],
                    "observed_at": iso(0),
                    "subject": subject83,
                    "checks": [proof],
                    "waiting_reason": None,
                }
                before = pair.snapshot()

                # Auth ladder on every phase-4 route.
                routes = (
                    "/work/items/wl-83-current/required-checks",
                    "/work/items/wl-83-current/required-checks/compare",
                    "/work/items/wl-83-current/merge-completion",
                )
                expected = {
                    "admin": 400,
                    "node-a": 400,
                    "node-b": 403,
                    "revoked": 401,
                    "reserved": 403,
                    "bogus": 401,
                    "none": 401,
                }
                for route in routes:
                    for who, status in expected.items():
                        response, _ = pair.compare(
                            "POST",
                            route,
                            who,
                            {},
                            {"Idempotency-Key": "auth"},
                        )
                        self.assertEqual(response.status, status, (route, who))

                # Query validation precedes the operator gate, after body parse.
                for route in routes:
                    for suffix in ("?x=1", "?x=", "?"):
                        response, _ = pair.compare("POST", route + suffix, "admin", {})
                        self.assertEqual(response.status, 400, (route, suffix))
                        response, _ = pair.compare("POST", route + suffix, "node-b", {})
                        self.assertEqual(
                            response.status,
                            403 if suffix == "?" else 400,
                            (route, suffix, "node-b"),
                        )
                    response, _ = pair.compare(
                        "POST", route + "?x=1", "reserved", {"x": 1}
                    )
                    self.assertEqual(response.status, 403, (route, "reserved-query"))

                # Raw body framing/error order and bounds.
                for raw in (b"{", b"[]", b"null", b"", b"x" * 262145):
                    pair.compare(
                        "POST",
                        "/work/items/wl-83-current/required-checks",
                        "admin",
                        raw=raw,
                        headers={"Idempotency-Key": "raw"},
                    )
                malformed_reserved, _ = pair.compare(
                    "POST",
                    "/work/items/wl-83-current/required-checks",
                    "reserved",
                    raw=b"{",
                    headers={"Idempotency-Key": "raw"},
                )
                self.assertEqual(malformed_reserved.status, 400)
                non_operator_malformed, _ = pair.compare(
                    "POST",
                    "/work/items/wl-83-current/required-checks",
                    "node-b",
                    raw=b"{",
                    headers={"Idempotency-Key": "raw"},
                )
                self.assertEqual(non_operator_malformed.status, 400)
                for route in routes:
                    responses = [
                        send_raw(
                            hub,
                            "POST",
                            route,
                            hub.admin_token,
                            headers=["Idempotency-Key: raw"],
                            body=b"{}",
                        )
                        for hub in hubs
                    ]
                    self.assertEqual(responses[0].status, 400, route)
                    self.assertEqual(responses[0].body, responses[1].body, route)

                # Idempotency-Key validation precedes body validation for accept.
                for key, expected_body in (
                    ("missing", b'{"error": "Idempotency-Key is required", "code": "idempotency-key-required"}'),
                    ("empty", b'{"error": "Idempotency-Key is required", "code": "idempotency-key-required"}'),
                ):
                    hdrs = {} if key == "missing" else {"Idempotency-Key": ""}
                    response, _ = pair.compare(
                        "POST",
                        "/work/items/wl-83-current/required-checks",
                        "admin",
                        base_accept,
                        hdrs,
                    )
                    self.assertEqual(response.status, 400)
                    self.assertEqual(response.body, expected_body, key)
                for key in (
                    " ",
                    "a/b",
                    "k" * 129,
                    "/home/alice/key",  # content-guard: allow home-path
                ):
                    pair.compare(
                        "POST",
                        "/work/items/wl-83-current/required-checks",
                        "admin",
                        base_accept,
                        {"Idempotency-Key": key},
                    )
                # A valid key with a stale binding refuses without writing.
                stale_body = {**base_accept, "binding": "0" * 64}
                pair.compare(
                    "POST",
                    "/work/items/wl-83-current/required-checks",
                    "admin",
                    stale_body,
                    {"Idempotency-Key": "."},
                )

                # Required-check observation validation matrix.
                cases = []

                def add(mutator, **headers):
                    body = json.loads(json.dumps(base_accept))
                    mutator(body)
                    cases.append((body, headers or {"Idempotency-Key": "vk"}))

                for body in (
                    {},
                    {"extra": 1},
                    {key: base_accept[key] for key in base_accept if key != "checks"},
                ):
                    cases.append((body, {"Idempotency-Key": "vk"}))
                for binding in (
                    None,
                    1,
                    "a" * 63,
                    "A" * 64,
                    "g" * 64,
                    "a" * 65,
                ):
                    add(lambda b, binding=binding: b.__setitem__("binding", binding))
                for stamp in (
                    None,
                    1,
                    "",
                    "2026-01-01T00:00:00",
                    "2026-01-01t00:00:00Z",
                    "2026-01-01T00:00:00z",
                    "2026-01-01T00:00:00+24:00",
                    "2026-01-01T00:00:00.1234567Z",
                    "2026-02-30T00:00:00Z",
                    "0001-01-01T00:00:00+01:00",
                    "9999-12-31T23:59:59-01:00",
                    "x" * 65,
                ):
                    add(lambda b, stamp=stamp: b.__setitem__("observed_at", stamp))
                add(lambda b: b.__setitem__("subject", None))
                add(lambda b: b.__setitem__("subject", []))
                add(lambda b: b["subject"].__setitem__("repository", "Owner/Repo"))
                add(lambda b: b["subject"].__setitem__("repository", "owner/.git"))
                add(lambda b: b["subject"].__setitem__("repository", "owner/repo/extra"))
                for pr_number in (True, 1.0, "83", 0, -1, 2**63, 2**64):
                    add(lambda b, pr_number=pr_number: b["subject"].__setitem__("pr_number", pr_number))
                for branch in ("", "bad branch", "-branch", "a" * 256, "main\nx"):
                    add(lambda b, branch=branch: b["subject"].__setitem__("target_branch", branch))
                for revision in (
                    None,
                    "b" * 39,
                    "b" * 41,
                    "B" * 40,
                    "g" * 40,
                    "/home/alice/x",  # content-guard: allow home-path
                ):
                    for field in ("target_base_sha", "head_sha", "pr_head_tree_sha"):
                        add(
                            lambda b, field=field, revision=revision: b["subject"].__setitem__(
                                field, revision
                            )
                        )
                add(lambda b: b["subject"].__setitem__("predecessors", "x"))
                add(lambda b: b["subject"].__setitem__("predecessors", [
                    {
                        "work_id": f"wl-{index}",
                        "repository": "owner/repo",
                        "pr_number": index + 1,
                        "merge_sha": "e" * 40,
                    }
                    for index in range(13)
                ]))
                for pred in (
                    {},
                    {"work_id": "wl-1", "repository": "owner/repo", "pr_number": 1, "merge_sha": "e" * 40, "extra": 1},
                    {"work_id": "", "repository": "owner/repo", "pr_number": 1, "merge_sha": "e" * 40},
                    {"work_id": "wl 1", "repository": "owner/repo", "pr_number": 1, "merge_sha": "e" * 40},
                    {"work_id": "a/b", "repository": "owner/repo", "pr_number": 1, "merge_sha": "e" * 40},
                    {"work_id": "/home/alice/x", "repository": "owner/repo", "pr_number": 1, "merge_sha": "e" * 40},  # content-guard: allow home-path
                    {"work_id": "wl-1", "repository": "Owner/Repo", "pr_number": 1, "merge_sha": "e" * 40},
                    {"work_id": "wl-1", "repository": "owner/repo", "pr_number": True, "merge_sha": "e" * 40},
                    {"work_id": "wl-1", "repository": "owner/repo", "pr_number": 1, "merge_sha": "E" * 40},
                ):
                    add(lambda b, pred=pred: b["subject"].__setitem__("predecessors", [pred]))
                add(lambda b: b.__setitem__("checks", None))
                add(lambda b: b.__setitem__("checks", "x"))
                add(lambda b: b.__setitem__("checks", [proof] * 13))
                add(lambda b: b["checks"].__setitem__(0, []))
                add(lambda b: b["checks"][0].pop("context"))
                add(lambda b: b["checks"][0].__setitem__("extra", 1))
                for field in (
                    "app_id",
                    "workflow_id",
                    "check_run_id",
                    "run_id",
                    "run_attempt",
                    "job_id",
                ):
                    for bad in (True, 1.0, "1", 0, -1, 2**63):
                        add(
                            lambda b, field=field, bad=bad: b["checks"][0].__setitem__(field, bad)
                        )
                for context in (
                    None,
                    "",
                    "a\nb",
                    "a" * 256,
                    "/home/alice/x",  # content-guard: allow home-path
                    "ghp_aaaaaaaaaaaaaaaa",
                ):
                    add(lambda b, context=context: b["checks"][0].__setitem__("context", context))
                for workflow_path in (
                    None,
                    "",
                    ".github/workflows/.yml",
                    ".github/workflows/ci.txt",
                    ".github/workflows/" + "a" * 101 + ".yml",
                    ".github/workflows/ci.yml\n",
                    "x/.github/workflows/ci.yml",
                ):
                    add(
                        lambda b, workflow_path=workflow_path: b["checks"][0].__setitem__(
                            "workflow_path", workflow_path
                        )
                    )
                for field in ("workflow_blob", "actions_commit_sha", "actions_tree_sha"):
                    add(lambda b, field=field: b["checks"][0].__setitem__(field, "A" * 40))
                add(lambda b: b["checks"].append(self.proof(check_run_id=4)))
                add(lambda b: b["checks"].append(self.proof(context="ci-2")))
                for reason in (
                    True,
                    1,
                    "",
                    "merge-unavailable",
                    "bogus",
                ):
                    add(lambda b, reason=reason: b.__setitem__("waiting_reason", reason))
                add(lambda b: b.__setitem__("waiting_reason", "candidate-changed"))
                add(lambda b: b.__setitem__("checks", []))
                add(lambda b: b.__setitem__("binding", "0" * 64))
                add(lambda b: b.__setitem__("observed_at", iso(-400)))
                add(lambda b: b.__setitem__("observed_at", iso(400)))
                add(lambda b: b.__setitem__("subject", self.subject83(pr_number=84)))
                add(lambda b: b["subject"].__setitem__(
                    "predecessors",
                    [
                        {
                            "work_id": "wl-71-pred",
                            "repository": "owner/repo",
                            "pr_number": 71,
                            "merge_sha": "e" * 40,
                        }
                    ],
                ))
                for body, headers in cases:
                    pair.compare(
                        "POST",
                        "/work/items/wl-83-current/required-checks",
                        "admin",
                        body,
                        headers,
                    )

                # Missing items, inactive items and external history.
                for work_id in ("missing", "wl-86-unowned", "wl-56-external"):
                    pair.compare(
                        "POST",
                        f"/work/items/{work_id}/required-checks",
                        "admin",
                        stale_body,
                        {"Idempotency-Key": f"x-{work_id}"},
                    )

                self.assertEqual(pair.snapshot(), before)

                # Capacity is bounded to 200 observations per work item.
                full_body = {
                    "binding": view98_parsed["binding"]["token"],
                    "observed_at": iso(0),
                    "subject": None,
                    "checks": [],
                    "waiting_reason": "candidate-changed",
                }
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-98-full/required-checks",
                    "admin",
                    full_body,
                    {"Idempotency-Key": "full-key"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(json.loads(response.body)["code"], "ownership-capacity-exhausted")
                self.assertEqual(pair.snapshot(), before)

                # Compare: validation, green, waiting and read-only behavior.
                compare_body = {
                    "evidence_binding": view83_parsed["evidence_binding"],
                    "observed_at": iso(0),
                    "subject": subject83,
                }
                compare_cases = []
                for body in (
                    {},
                    {"extra": 1},
                    {"evidence_binding": None, "observed_at": iso(0), "subject": subject83},
                    {"evidence_binding": "0" * 64, "observed_at": iso(0), "subject": subject83},
                    {
                        "evidence_binding": view83_parsed["evidence_binding"],
                        "observed_at": iso(-400),
                        "subject": subject83,
                    },
                    {
                        "evidence_binding": view83_parsed["evidence_binding"],
                        "observed_at": "2026-01-01T00:00:00.1Z",
                        "subject": subject83,
                    },
                    {
                        "evidence_binding": view83_parsed["evidence_binding"],
                        "observed_at": iso(0),
                        "subject": self.subject83(target_branch="dev"),
                    },
                    {
                        "evidence_binding": view83_parsed["evidence_binding"],
                        "observed_at": iso(0),
                        "subject": None,
                    },
                    {
                        "evidence_binding": "short",
                        "observed_at": iso(0),
                        "subject": subject83,
                    },
                    {
                        "evidence_binding": view83_parsed["evidence_binding"],
                        "observed_at": "bad",
                        "subject": {"bad": 1},
                    },
                    {
                        "evidence_binding": view83_parsed["evidence_binding"],
                        "observed_at": "bad",
                        "subject": subject83,
                    },
                ):
                    compare_cases.append(("/work/items/wl-83-current/required-checks/compare", body))
                for path in (
                    "/work/items/missing/required-checks/compare",
                    "/work/items/wl-86-unowned/required-checks/compare",
                    "/work/items/wl-56-external/required-checks/compare",
                ):
                    compare_cases.append((path, compare_body))
                for path, body in compare_cases:
                    pair.compare("POST", path, "admin", body)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-83-current/required-checks/compare",
                    "admin",
                    compare_body,
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["state"], "green")
                self.assertEqual(parsed["observed_at"], "2026-01-01T00:00:00Z")
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-83-current/required-checks/compare",
                    "admin",
                    {
                        "evidence_binding": view83_parsed["evidence_binding"],
                        "observed_at": "2026-01-01T02:30:00.000000+02:30",
                        "subject": self.subject83(
                            repository="owner/repo",
                        ),
                    },
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["state"], "green")
                reordered = {
                    "evidence_binding": view83_parsed["evidence_binding"],
                    "observed_at": iso(0),
                    "subject": {
                        "predecessors": [],
                        "pr_head_tree_sha": "d" * 40,
                        "head_sha": "c" * 40,
                        "target_base_sha": "b" * 40,
                        "target_branch": "main",
                        "pr_number": 83,
                        "repository": "owner/repo",
                    },
                }
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-83-current/required-checks/compare",
                    "admin",
                    reordered,
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["state"], "green")
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-83-current/required-checks/compare",
                    "node-a",
                    compare_body,
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["state"], "green")
                self.assertEqual(pair.snapshot(), before)

                # Accept happy path, replay, changed payload, and node operator.
                subject70 = {
                    "repository": "owner/repo",
                    "pr_number": 70,
                    "target_branch": "main",
                    "target_base_sha": "b" * 40,
                    "head_sha": "c" * 40,
                    "pr_head_tree_sha": "d" * 40,
                    "predecessors": [
                        {
                            "work_id": "wl-71-pred",
                            "repository": "owner/repo",
                            "pr_number": 71,
                            "merge_sha": "e" * 40,
                        }
                    ],
                }
                body70 = {
                    "binding": view70_parsed["binding"]["token"],
                    "observed_at": "2026-01-01T02:30:00+02:30",
                    "subject": subject70,
                    "checks": [self.proof(check_run_id=70, context="ci-70")],
                    "waiting_reason": None,
                }
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-70-checks/required-checks",
                    "admin",
                    body70,
                    {"Idempotency-Key": "accept-70"},
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["state"], "waiting")
                self.assertEqual(parsed["waiting_reason"], "current-comparison-required")
                self.assertIsNotNone(parsed["evidence_binding"])
                self.assertEqual(parsed["observed_at"], "2026-01-01T00:00:00Z")
                snapshots = pair.snapshot()
                self.assertGreater(len(snapshots["events"]), len(before["events"]))
                response, replay_parsed = pair.compare(
                    "POST",
                    "/work/items/wl-70-checks/required-checks",
                    "admin",
                    body70,
                    {
                        "idempotency-key": "accept-70",
                        "If-Match": "99",
                        "X-Worklore-Generation": "7",
                        "X-Worklore-Holder": "A" * 43,
                    },
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(replay_parsed, parsed)
                changed = {**body70, "checks": [self.proof(check_run_id=71, context="ci-71")]}
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-70-checks/required-checks",
                    "admin",
                    changed,
                    {"Idempotency-Key": "accept-70"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(json.loads(response.body)["code"], "idempotency-conflict")
                # Same payload under a new key is stale after the new event.
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-70-checks/required-checks",
                    "admin",
                    body70,
                    {"Idempotency-Key": "accept-70-other"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(json.loads(response.body)["code"], "version-conflict")
                _, refreshed70 = pair.compare(
                    "GET", "/work/items/wl-70-checks/required-checks", "admin"
                )
                node_body = {
                    **body70,
                    "binding": refreshed70["binding"]["token"],
                    "checks": [self.proof(check_run_id=72, context="ci-72")],
                }
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-70-checks/required-checks",
                    "node-a",
                    node_body,
                    {"Idempotency-Key": "accept-70-node"},
                )
                self.assertEqual(response.status, 200)
                node_snapshot = pair.snapshot()
                self.assertNotEqual(node_snapshot, snapshots)
                for state in (Path(hub.state_dir) for hub in hubs):
                    conn = sqlite3.connect(f"file:{state / 'hub.db'}?mode=ro", uri=True)
                    try:
                        rows = conn.execute(
                            "SELECT actor_type, actor_id, node_id, occurred_at, received_at "
                            "FROM work_events WHERE work_id='wl-70-checks' "
                            "AND event_type='required-checks-observed' ORDER BY seq DESC LIMIT 1"
                        ).fetchall()
                        self.assertEqual(
                            rows,
                            [("operator", "node-a", "node-a", "2026-01-01T00:00:00Z", iso(0))],
                        )
                    finally:
                        conn.close()

                # Ported ownership refusals and unported imports stay
                # byte-identical; imports remains proxied.
                for method, path, body in (
                    ("POST", "/work/items/wl-70-checks/ownership", {"action": "nope"}),
                    ("POST", "/work/imports", {"adapter_id": "bad"}),
                ):
                    response, _ = pair.compare(method, path, "admin", body)
                    self.assertIn(response.status, (400, 409, 403), (method, path))
                pair.snapshot()

                # Request log family and route labels.
                for hub in hubs:
                    lines = [
                        json.loads(line)
                        for line in hub.log.read_text().splitlines()
                        if line.startswith("{") and '"event":"request"' in line
                    ]
                    work_lines = [
                        line for line in lines if line.get("route", "").startswith("/work")
                    ]
                    self.assertTrue(work_lines)
                    self.assertTrue(all(line["family"] == "work" for line in work_lines))
                    seen = {(line["method"], line["route"]) for line in work_lines}
                    for method, route in (
                        ("POST", "/work/items/:id/required-checks"),
                        ("POST", "/work/items/:id/required-checks/compare"),
                        ("POST", "/work/items/:id/merge-completion"),
                        ("POST", "/work/items/:id/ownership"),
                        ("POST", "/work/imports"),
                    ):
                        self.assertIn((method, route), seen, (route, seen))
            finally:
                self.stop(hubs)

    def test_merge_completion_writes_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(work, seed_phase4)
            try:
                pair = MutationPair(self, hubs, tokens)
                _, mc83 = pair.compare(
                    "GET", "/work/items/wl-83-current/merge-completion", "admin"
                )
                subject = mc83["binding"]["check_subject"]
                merge = {
                    **subject,
                    "merge_sha": "e" * 40,
                    "merge_tree_sha": "d" * 40,
                    "merged_at": "2026-01-01T02:30:00+02:30",
                    "target_tip_sha": "9" * 40,
                    "parents": ["b" * 40],
                }
                base_body = {
                    "binding": mc83["binding"]["token"],
                    "observed_at": iso(0),
                    "merge": merge,
                    "waiting_reason": None,
                }
                before = pair.snapshot()

                # Auth ladder.
                for who, status in (
                    ("admin", 400),
                    ("node-a", 400),
                    ("node-b", 403),
                    ("revoked", 401),
                    ("reserved", 403),
                    ("bogus", 401),
                    ("none", 401),
                ):
                    response, _ = pair.compare(
                        "POST",
                        "/work/items/wl-83-current/merge-completion",
                        who,
                        {},
                        {"Idempotency-Key": "auth"},
                    )
                    self.assertEqual(response.status, status, who)
                # Query validation precedes operator gating.
                for who in ("admin", "node-b"):
                    response, _ = pair.compare(
                        "POST",
                        "/work/items/wl-83-current/merge-completion?x=1",
                        who,
                        {},
                    )
                    self.assertEqual(response.status, 400, who)
                response, _ = pair.compare(
                    "POST", "/work/items/wl-83-current/merge-completion?", "admin", {}
                )
                self.assertEqual(response.status, 400)
                pair.compare(
                    "POST",
                    "/work/items/wl-83-current/merge-completion",
                    "reserved",
                    raw=b"{",
                    headers={"Idempotency-Key": "raw"},
                )
                pair.compare(
                    "POST",
                    "/work/items/wl-83-current/merge-completion",
                    "admin",
                    raw=b"x" * 262145,
                    headers={"Idempotency-Key": "raw"},
                )

                # Idempotency key is validated as an ownership reference.
                for headers in ({}, {"Idempotency-Key": ""}):
                    response, _ = pair.compare(
                        "POST",
                        "/work/items/wl-83-current/merge-completion",
                        "admin",
                        base_body,
                        headers,
                    )
                    self.assertEqual(response.status, 400)
                    self.assertEqual(json.loads(response.body)["error"], "reference must be a string")
                for key in (
                    " ",
                    "a/b",
                    "k" * 129,
                    "/home/alice/key",  # content-guard: allow home-path
                ):
                    pair.compare(
                        "POST",
                        "/work/items/wl-83-current/merge-completion",
                        "admin",
                        base_body,
                        {"Idempotency-Key": key},
                    )
                stale_key_body = {**base_body, "binding": "0" * 64}
                pair.compare(
                    "POST",
                    "/work/items/wl-83-current/merge-completion",
                    "admin",
                    stale_key_body,
                    {"Idempotency-Key": "."},
                )

                cases = []

                def add(mutator):
                    body = json.loads(json.dumps(base_body))
                    mutator(body)
                    cases.append(body)

                cases.extend(
                    (
                        {},
                        {"extra": 1},
                        {key: base_body[key] for key in base_body if key != "merge"},
                    )
                )
                for binding in (None, 1, "a" * 63, "A" * 64, "g" * 64):
                    add(lambda b, binding=binding: b.__setitem__("binding", binding))
                for stamp in (
                    None,
                    1,
                    "",
                    "2026-01-01T00:00:00",
                    "2026-01-01T00:00:00z",
                    "2026-01-01T00:00:00+24:00",
                    "2026-02-30T00:00:00Z",
                    "x" * 65,
                ):
                    add(lambda b, stamp=stamp: b.__setitem__("observed_at", stamp))
                for reason in (
                    True,
                    1,
                    "",
                    "check-unproven",
                    "bogus",
                ):
                    add(lambda b, reason=reason: b.__setitem__("waiting_reason", reason))
                add(lambda b: b.__setitem__("waiting_reason", "merge-unavailable"))
                add(lambda b: b.__setitem__("waiting_reason", "merge-unavailable") or b.__setitem__("merge", None))
                add(lambda b: b.__setitem__("waiting_reason", "merge-parents-mismatch") or b.__setitem__("merge", None))
                add(lambda b: b.__setitem__("waiting_reason", "merge-unavailable") or b.__setitem__("merge", merge))
                add(lambda b: b.__setitem__("waiting_reason", "merge-unavailable") or b.__setitem__("merge", None) or b.__setitem__("observed_at", iso(-400)))
                add(lambda b: b.__setitem__("merge", None))
                add(lambda b: b.__setitem__("merge", []))
                add(lambda b: b["merge"].pop("parents"))
                add(lambda b: b["merge"].__setitem__("extra", 1))
                for field in (
                    "merge_sha",
                    "merge_tree_sha",
                    "target_tip_sha",
                    "merged_at",
                    "parents",
                ):
                    if field == "parents":
                        for parents in (None, [], ["b" * 40, "c" * 40, "d" * 40], [None], ["B" * 40]):
                            add(lambda b, parents=parents: b["merge"].__setitem__("parents", parents))
                    elif field == "merged_at":
                        for merged_at in (None, "", "2026-01-01T00:00:00", "bad", "2026-02-30T00:00:00Z", 1):
                            add(lambda b, merged_at=merged_at: b["merge"].__setitem__("merged_at", merged_at))
                    else:
                        for bad in (None, "a" * 39, "A" * 40, "g" * 40):
                            add(lambda b, field=field, bad=bad: b["merge"].__setitem__(field, bad))
                add(lambda b: b["merge"].__setitem__("repository", "Owner/Repo"))
                add(lambda b: b["merge"].__setitem__("pr_number", True))
                add(lambda b: b["merge"].__setitem__("target_branch", "bad branch"))
                add(lambda b: b["merge"].__setitem__("target_base_sha", "A" * 40))
                add(lambda b: b["merge"].__setitem__("predecessors", "x"))
                add(lambda b: b["merge"].__setitem__("predecessors", [
                    {
                        "work_id": "wl-71-pred",
                        "repository": "owner/repo",
                        "pr_number": 71,
                        "merge_sha": "e" * 40,
                    }
                ]))
                # Binding/freshness/staleness and merge-subject conflicts.
                add(lambda b: b.__setitem__("binding", "0" * 64))
                add(lambda b: b.__setitem__("observed_at", iso(-400)))
                add(lambda b: b.__setitem__("observed_at", iso(400)))
                add(lambda b: b["merge"].__setitem__("merge_tree_sha", "9" * 40))
                add(lambda b: b["merge"].__setitem__("merge_sha", "b" * 40))
                add(lambda b: b["merge"].__setitem__("merge_sha", "c" * 40))
                add(lambda b: b["merge"].__setitem__("merge_sha", "2" * 40))
                add(lambda b: b["merge"].__setitem__("parents", ["b" * 40, "b" * 40]))
                add(lambda b: b["merge"].__setitem__("parents", ["c" * 40]))
                for body in cases:
                    pair.compare(
                        "POST",
                        "/work/items/wl-83-current/merge-completion",
                        "admin",
                        body,
                        {"Idempotency-Key": "merge-vk"},
                    )

                # Missing, inactive, external and non-current-check items.
                for work_id in ("missing", "wl-56-external"):
                    waiting = {
                        "binding": "0" * 64,
                        "observed_at": iso(0),
                        "merge": None,
                        "waiting_reason": "merge-unavailable",
                    }
                    pair.compare(
                        "POST",
                        f"/work/items/{work_id}/merge-completion",
                        "admin",
                        waiting,
                        {"Idempotency-Key": f"m-{work_id}"},
                    )
                _, mc80 = pair.compare(
                    "GET", "/work/items/wl-80-wait/merge-completion", "admin"
                )
                pair.compare(
                    "POST",
                    "/work/items/wl-80-wait/merge-completion",
                    "admin",
                    {
                        "binding": mc80["binding"]["token"],
                        "observed_at": iso(0),
                        "merge": merge,
                        "waiting_reason": None,
                    },
                    {"Idempotency-Key": "m-80"},
                )

                # Predecessor that is not terminal refuses open-blockers.
                _, mc70 = pair.compare(
                    "GET", "/work/items/wl-70-checks/merge-completion", "admin"
                )
                merge70 = {
                    **mc70["binding"]["check_subject"],
                    "merge_sha": "f" * 40,
                    "merge_tree_sha": "d" * 40,
                    "merged_at": iso(0),
                    "target_tip_sha": "9" * 40,
                    "parents": ["b" * 40],
                }
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-70-checks/merge-completion",
                    "admin",
                    {
                        "binding": mc70["binding"]["token"],
                        "observed_at": iso(0),
                        "merge": merge70,
                        "waiting_reason": None,
                    },
                    {"Idempotency-Key": "m-70"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(json.loads(response.body)["code"], "open-blockers")
                self.assertEqual(pair.snapshot(), before)

                # Merge completion accepts a squash merge once and replays it.
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-83-current/merge-completion",
                    "admin",
                    base_body,
                    {"Idempotency-Key": "merge-admin"},
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["item"]["status"], "completed")
                self.assertEqual(parsed["item"]["version"], 5)
                after = pair.snapshot()
                self.assertGreater(len(after["events"]), len(before["events"]))
                response, replay = pair.compare(
                    "POST",
                    "/work/items/wl-83-current/merge-completion",
                    "admin",
                    base_body,
                    {"Idempotency-Key": "merge-admin"},
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(replay, parsed)
                changed = {**base_body, "merge": {**merge, "target_tip_sha": "8" * 40}}
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-83-current/merge-completion",
                    "admin",
                    changed,
                    {"Idempotency-Key": "merge-admin"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(json.loads(response.body)["code"], "idempotency-conflict")
                response, _ = pair.compare(
                    "POST",
                    "/work/items/wl-83-current/merge-completion",
                    "admin",
                    base_body,
                    {"Idempotency-Key": "merge-admin-2"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(json.loads(response.body)["code"], "version-conflict")

                # Node operator completion carries node attribution.
                _, mc99 = pair.compare(
                    "GET", "/work/items/wl-99-current/merge-completion", "admin"
                )
                merge99 = {
                    **mc99["binding"]["check_subject"],
                    "merge_sha": "e" * 40,
                    "merge_tree_sha": "d" * 40,
                    "merged_at": "2026-01-01T02:30:00+02:30",
                    "target_tip_sha": "9" * 40,
                    "parents": ["b" * 40, "c" * 40],
                }
                node_body = {
                    "binding": mc99["binding"]["token"],
                    "observed_at": iso(0),
                    "merge": merge99,
                    "waiting_reason": None,
                }
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-99-current/merge-completion",
                    "node-a",
                    node_body,
                    {"Idempotency-Key": "merge-node"},
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["item"]["status"], "completed")
                pair.snapshot()
                for state in (Path(hub.state_dir) for hub in hubs):
                    conn = sqlite3.connect(f"file:{state / 'hub.db'}?mode=ro", uri=True)
                    try:
                        rows = conn.execute(
                            "SELECT event_type, actor_type, actor_id, node_id "
                            "FROM work_events WHERE work_id='wl-99-current' "
                            "AND event_type IN ('completion-recorded', 'github-merge-observed') "
                            "ORDER BY seq"
                        ).fetchall()
                        self.assertEqual(
                            rows,
                            [
                                ("completion-recorded", "operator", "node-a", "node-a"),
                                ("github-merge-observed", "operator", "node-a", "node-a"),
                            ],
                        )
                    finally:
                        conn.close()

                for hub in hubs:
                    lines = [
                        json.loads(line)
                        for line in hub.log.read_text().splitlines()
                        if line.startswith("{") and '"event":"request"' in line
                    ]
                    seen = {
                        (line["method"], line["route"])
                        for line in lines
                        if line.get("family") == "work"
                    }
                    self.assertIn(("POST", "/work/items/:id/merge-completion"), seen)
                    self.assertTrue(all(
                        line["family"] == "work"
                        for line in lines
                        if line.get("route", "").startswith("/work")
                    ))
            finally:
                self.stop(hubs)


class WorklorePhase5OwnershipParity(unittest.TestCase):
    maxDiff = None

    NONCE_A = PHASE2_NONCE
    NONCE_B = PHASE2_OTHER_NONCE
    REVISION = "a" * 40
    OFFER: ClassVar[dict] = {
        "action": "offer",
        "target_node": "node-a",
        "exclusions": ["do not publish"],
        "authorization_ref": "grant-1",
        "attempt_budget": {"cap": 2, "source_ref": "budget-1"},
    }

    def run_fixture(self, work: Path, seed=seed_phase5):
        work.mkdir(parents=True, exist_ok=True)
        clock = work / "clock"
        clock.write_text(str(START), encoding="utf-8")
        template = work / "template.db"
        tokens = seed(template)
        hubs, _ = launch_pair(
            work,
            template,
            clock,
            env_overrides={
                "BRIGADE_WORKLORE_ENABLED": "1",
                "BRIGADE_WORKLORE_OPERATOR_NODES": "node-a",
            },
        )
        return tokens, hubs, clock

    def stop(self, hubs):
        for hub in hubs:
            hc.stop_hub(hub)

    def checkpoint(self, scope, *, generation=1, repo="example/project"):
        return {
            "action": "checkpoint",
            "generation": generation,
            "repo_identity": repo,
            "write_scope": scope,
            "source_revision": self.REVISION,
            "next_action": {"kind": "await-merge", "resume_condition": "checks complete"},
            "evidence_refs": [
                {"kind": "receipt", "ref": "receipt-1", "source_revision": self.REVISION}
            ],
        }

    @staticmethod
    def created_path(pair, work_id):
        def path_for(index):
            actual = next(
                actual
                for actual, label in pair.ids[index].maps["wl"].items()
                if label == work_id
            )
            return f"/work/items/{actual}/ownership"

        return path_for

    def test_ownership_lifecycle_auth_headers_replay_and_events_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs, _ = self.run_fixture(work)
            try:
                pair = MutationPair(self, hubs, tokens)
                _, created = pair.compare(
                    "POST", "/work/items", "admin", {"title": "Own draft", "kind": "repo"}
                )
                draft_id = created["item"]["work_id"]
                draft_path = self.created_path(pair, draft_id)

                def compare(
                    body, who="admin", headers=None, method="POST", path_for=None, raw=None
                ):
                    return pair.compare(
                        method,
                        "",
                        who,
                        body,
                        headers,
                        raw=raw,
                        path_for=path_for or draft_path,
                    )

                # Auth ladder: valid body, no write for the operator refusal.
                for who, expected in (
                    ("admin", 409),
                    ("node-a", 409),
                    ("node-b", 403),
                    ("revoked", 401),
                    ("reserved", 403),
                    ("bogus", 401),
                    ("none", 401),
                ):
                    response, _ = compare(
                        {"action": "withdraw"},
                        who,
                        {"If-Match": "0", "Idempotency-Key": "auth"},
                    )
                    self.assertEqual(response.status, expected, who)

                # Query validation before the route handler, but after base auth.
                for query in ("?x=1", "?x=", "?", "?__proto__=1"):
                    compare(
                        {"action": "withdraw"},
                        "admin",
                        {"If-Match": "0", "Idempotency-Key": "query"},
                        path_for=lambda i, q=query: draft_path(i) + q,
                    )
                    compare(
                        {"action": "withdraw"},
                        "node-b",
                        {"If-Match": "0", "Idempotency-Key": "query"},
                        path_for=lambda i, q=query: draft_path(i) + q,
                    )
                    compare(
                        {"action": "withdraw"},
                        "reserved",
                        {"If-Match": "0", "Idempotency-Key": "query"},
                        path_for=lambda i, q=query: draft_path(i) + q,
                    )

                # Malformed bodies, framing and the 256 KiB ownership body bound.
                for raw in (b"{", b"[]", b"null", b"", b"x" * 262145, b"1"):
                    compare(
                        None,
                        "admin",
                        {"If-Match": "0", "Idempotency-Key": "raw"},
                        raw=raw,
                    )
                for extra_headers, raw_body in (
                    ([], b""),
                    (["Transfer-Encoding: chunked"], b"2\r\n{}\r\n0\r\n\r\n"),
                ):
                    responses = [
                        send_raw(
                            hub,
                            "POST",
                            draft_path(i),
                            hub.admin_token,
                            headers=["Idempotency-Key: raw", *extra_headers],
                            body=raw_body,
                        )
                        for i, hub in enumerate(hubs)
                    ]
                    self.assertEqual(responses[0].status, 400, extra_headers)
                    self.assertEqual(responses[0].body, responses[1].body, extra_headers)

                # Header validation order and secrets are never reflected.
                before = pair.snapshot()
                for body, headers, expected in (
                    (
                        self.OFFER,
                        {"Idempotency-Key": "k", "X-Worklore-Holder": "bad"},
                        "if-match-required",
                    ),
                    (
                        self.OFFER,
                        {"If-Match": " ", "Idempotency-Key": "k"},
                        "if-match-required",
                    ),
                    (
                        self.OFFER,
                        {"If-Match": "0"},
                        "idempotency-key-required",
                    ),
                    (
                        self.OFFER,
                        {"If-Match": "0", "Idempotency-Key": ""},
                        "idempotency-key-required",
                    ),
                    (
                        self.OFFER,
                        {"If-Match": "0", "Idempotency-Key": " "},
                        "idempotency-key-required",
                    ),
                    (
                        self.OFFER,
                        {"If-Match": "0", "Idempotency-Key": "x" * 129},
                        "field-bound",
                    ),
                    (
                        self.OFFER,
                        {"If-Match": "0", "Idempotency-Key": "/home/alice/key"},  # content-guard: allow home-path
                        "private-data",
                    ),
                    (
                        {"action": "accept", "generation": 0},
                        {"If-Match": "0", "Idempotency-Key": "k", "X-Worklore-Holder": "bad"},
                        "field-bound",
                    ),
                    (
                        {"action": "nope", "secret": self.NONCE_A},
                        {
                            "If-Match": "0",
                            "Idempotency-Key": "k",
                            "X-Worklore-Holder": self.NONCE_A,
                        },
                        "private-data",
                    ),
                    (
                        {
                            **self.OFFER,
                            "exclusions": [{"nested": [self.NONCE_A]}],
                        },
                        {
                            "If-Match": "0",
                            "Idempotency-Key": "nested-echo",
                            "X-Worklore-Holder": self.NONCE_A,
                        },
                        "private-data",
                    ),
                    (
                        self.OFFER,
                        {
                            "If-Match": "0",
                            "Idempotency-Key": self.NONCE_A,
                            "X-Worklore-Holder": self.NONCE_A,
                        },
                        "private-data",
                    ),
                    (
                        {**self.OFFER, "generation": True},
                        {"If-Match": "0", "Idempotency-Key": "k"},
                        "unknown-field",
                    ),
                ):
                    response, parsed = compare(body, "admin", headers)
                    self.assertIn(response.status, (400, 403), (body, headers))
                    if expected in ("if-match-required", "idempotency-key-required", "field-bound", "private-data", "unknown-field"):
                        self.assertEqual(parsed["code"], expected, (body, headers))
                    self.assertNotIn(self.NONCE_A, response.body.decode())
                self.assertEqual(pair.snapshot(), before)

                # Offer metadata bounds and structural refusals write nothing.
                offer_patches = (
                    {"action": "nope"},
                    {"action": "a" * 129},
                    {"target_node": "admin"},
                    {"target_node": "node-revoked"},
                    {"target_node": "unknown"},
                    {"exclusions": ["x"] * 33},
                    {"exclusions": ["x" * 257]},
                    {"exclusions": ["line\u2028break"]},
                    {"authorization_ref": "bad/ref"},
                    {"authorization_ref": "x" * 129},
                    {"attempt_budget": {"cap": 0, "source_ref": "budget-1"}},
                    {"attempt_budget": {"cap": 100001, "source_ref": "budget-1"}},
                    {"attempt_budget": {"cap": True, "source_ref": "budget-1"}},
                    {"attempt_budget": {"cap": 1, "source_ref": "x" * 129}},
                    {"attempt_budget": {"cap": 1, "source_ref": "budget-1", "extra": 1}},
                )
                for index, patch in enumerate(offer_patches):
                    compare(
                        {**self.OFFER, **patch},
                        "admin",
                        {"If-Match": "0", "Idempotency-Key": f"bad-offer-{index}"},
                    )
                compare(
                    {k: v for k, v in self.OFFER.items() if k != "authorization_ref"},
                    "admin",
                    {"If-Match": "0", "Idempotency-Key": "missing-field"},
                )
                self.assertEqual(pair.snapshot(), before)

                # Happy offer, deterministic replay, and idempotency conflicts.
                headers_offer = {"If-Match": "0", "Idempotency-Key": "offer"}
                response, offered = compare(self.OFFER, "admin", headers_offer)
                self.assertEqual(response.status, 200)
                self.assertEqual(offered["ownership"]["state"], "offered")
                self.assertEqual(offered["ownership"]["revision"], 1)
                replay, parsed_replay = compare(self.OFFER, "admin", headers_offer)
                self.assertEqual(replay.status, 200)
                self.assertEqual(parsed_replay, offered)
                changed_offer, refusal = compare(
                    {**self.OFFER, "authorization_ref": "grant-2"},
                    "admin",
                    headers_offer,
                )
                self.assertEqual(changed_offer.status, 409)
                self.assertEqual(refusal["code"], "idempotency-conflict")
                wrong_action, refusal = compare(
                    {"action": "withdraw"},
                    "admin",
                    {"If-Match": "1", "Idempotency-Key": "offer"},
                )
                self.assertEqual(wrong_action.status, 409)
                self.assertEqual(refusal["code"], "idempotency-conflict")

                # Accept gates: nonce, node, generation, CAS, replay and fresh nonce.
                accept_body = {"action": "accept", "generation": 0}
                for who, nonce in (("node-b", self.NONCE_B), ("admin", None)):
                    response, parsed = compare(
                        accept_body,
                        who,
                        {
                            "If-Match": "1",
                            "Idempotency-Key": f"wrong-{who}",
                            "X-Worklore-Holder": nonce or self.NONCE_A,
                        },
                    )
                    self.assertEqual(response.status, 403, who)
                    self.assertEqual(parsed["code"], "holder-mismatch")
                for body, headers, expected in (
                    (accept_body, {"If-Match": "1", "Idempotency-Key": "acc"}, "field-bound"),
                    (
                        accept_body,
                        {
                            "If-Match": "1",
                            "Idempotency-Key": "acc",
                            "X-Worklore-Holder": "bad",
                        },
                        "field-bound",
                    ),
                    (
                        {**accept_body, "generation": True},
                        {"If-Match": "1", "Idempotency-Key": "acc", "X-Worklore-Holder": self.NONCE_A},
                        "field-bound",
                    ),
                    (
                        {**accept_body, "generation": 9},
                        {"If-Match": "1", "Idempotency-Key": "acc", "X-Worklore-Holder": self.NONCE_A},
                        "stale-generation",
                    ),
                    (
                        accept_body,
                        {"If-Match": "0", "Idempotency-Key": "acc", "X-Worklore-Holder": self.NONCE_A},
                        "version-conflict",
                    ),
                    (
                        accept_body,
                        {"If-Match": "1", "Idempotency-Key": "acc", "X-Worklore-Holder": self.NONCE_A},
                        None,
                    ),
                ):
                    response, parsed = compare(body, "node-a", headers)
                    if expected is None:
                        self.assertEqual(response.status, 200)
                        accepted = parsed
                    else:
                        self.assertEqual(response.status, 400 if expected in {"field-bound"} else 409, expected)
                        self.assertEqual(parsed["code"], expected)
                replay, parsed_replay = compare(
                    accept_body,
                    "node-a",
                    {"If-Match": "1", "Idempotency-Key": "acc", "X-Worklore-Holder": self.NONCE_A},
                )
                self.assertEqual(parsed_replay, accepted)
                wrong_nonce_replay, parsed = compare(
                    accept_body,
                    "node-a",
                    {"If-Match": "1", "Idempotency-Key": "acc", "X-Worklore-Holder": self.NONCE_B},
                )
                self.assertEqual(wrong_nonce_replay.status, 403)
                self.assertEqual(parsed["code"], "holder-mismatch")
                stale_replay, parsed = compare(
                    {**accept_body, "generation": 9},
                    "node-a",
                    {"If-Match": "1", "Idempotency-Key": "acc", "X-Worklore-Holder": self.NONCE_A},
                )
                self.assertEqual(stale_replay.status, 409)
                self.assertEqual(parsed["code"], "stale-generation")

                # Checkpoint strict metadata bounds before any write.
                owned_before = pair.snapshot()
                checkpoint_patches = (
                    {"repo_identity": "x" * 256},
                    {"repo_identity": "example/../other"},
                    {"write_scope": ["x"] * 33},
                    {"write_scope": ["x" * 257]},
                    {"write_scope": ["src", "src"]},
                    {"source_revision": "A" * 40},
                    {"source_revision": "a" * 39},
                    {"next_action": {"kind": "merge", "resume_condition": ""}},
                    {"next_action": {"kind": "verify", "resume_condition": "x" * 513}},
                    {
                        "evidence_refs": [
                            {
                                "kind": "receipt",
                                "ref": "x",
                                "source_revision": self.REVISION,
                                "outcome": "passed",
                            }
                        ]
                    },
                    {
                        "evidence_refs": [
                            {"kind": "raw-result", "ref": "x", "source_revision": self.REVISION}
                        ]
                    },
                    {"evidence_refs": self.checkpoint(["src"])["evidence_refs"] * 21},
                )
                for scope in (
                    "/absolute",
                    "../file",
                    "src/../file",
                    "./file",
                    "src//file",
                    "src/",
                    "C:/file",
                    "\\share\\file",
                    "src/*.py",
                    "src/?",
                    "src/[ab]",
                    "src\\file",
                    "src/\x00file",
                ):
                    checkpoint_patches += ({"write_scope": [scope]},)
                for index, patch in enumerate(checkpoint_patches):
                    response, parsed = compare(
                        {**self.checkpoint(["src/module.py"]), **patch},
                        "node-a",
                        {
                            "If-Match": "2",
                            "Idempotency-Key": f"bad-cp-{index}",
                            "X-Worklore-Holder": self.NONCE_A,
                        },
                    )
                    self.assertEqual(response.status, 400, patch)
                    self.assertIn(
                        parsed["code"],
                        {"field-bound", "unknown-field", "private-data"},
                        patch,
                    )
                response, parsed = compare(
                    {
                        **self.checkpoint(["src/module.py"]),
                        "write_scope": ["src", "src", "../x"],
                    },
                    "node-a",
                    {
                        "If-Match": "2",
                        "Idempotency-Key": "bad-cp-order",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                )
                self.assertEqual(response.status, 400)
                self.assertEqual(parsed["code"], "field-bound")
                self.assertEqual(parsed["error"], "ownership path must be canonical and relative")
                self.assertEqual(pair.snapshot(), owned_before)

                # Checkpoint happy path and immutable historical replay.
                checkpoint_body = self.checkpoint(["src/module.py"])
                response, checkpointed = compare(
                    checkpoint_body,
                    "node-a",
                    {
                        "If-Match": "2",
                        "Idempotency-Key": "checkpoint",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(checkpointed["ownership"]["revision"], 3)
                self.assertEqual(checkpointed["ownership"]["conflict_check"], "path-admission")

                # Handoff gates and target enrollment.
                handoff = {"action": "handoff", "generation": 1, "target_node": "node-b"}
                for body, expected in (
                    ({**handoff, "target_node": "admin"}, 400),
                    ({**handoff, "target_node": "unknown"}, 400),
                    ({**handoff, "target_node": "node-revoked"}, 403),
                    ({**handoff, "target_node": "missing"}, 403),
                ):
                    response, _ = compare(
                        body,
                        "node-a",
                        {
                            "If-Match": "3",
                            "Idempotency-Key": f"hand-{body['target_node']}",
                            "X-Worklore-Holder": self.NONCE_A,
                        },
                    )
                    self.assertEqual(response.status, expected, body)
                response, handoff_view = compare(
                    handoff,
                    "node-a",
                    {
                        "If-Match": "3",
                        "Idempotency-Key": "handoff",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(handoff_view["ownership"]["state"], "handoff-pending")
                old_holder, parsed = compare(
                    checkpoint_body,
                    "node-a",
                    {
                        "If-Match": "4",
                        "Idempotency-Key": "old-holder",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                )
                self.assertEqual(old_holder.status, 409)
                self.assertEqual(parsed["code"], "ownership-conflict")
                accepted_2, second_owner = compare(
                    {"action": "accept", "generation": 1},
                    "node-b",
                    {
                        "If-Match": "4",
                        "Idempotency-Key": "accept-2",
                        "X-Worklore-Holder": self.NONCE_B,
                    },
                )
                self.assertEqual(accepted_2.status, 200)
                self.assertEqual(second_owner["ownership"]["generation"], 2)
                self.assertEqual(second_owner["ownership"]["owner_node"], "node-b")
                stale_release, parsed = compare(
                    {"action": "release", "generation": 1},
                    "node-b",
                    {
                        "If-Match": "5",
                        "Idempotency-Key": "stale-release",
                        "X-Worklore-Holder": self.NONCE_B,
                    },
                )
                self.assertEqual(stale_release.status, 409)
                self.assertEqual(parsed["code"], "stale-generation")
                wrong_holder, parsed = compare(
                    {"action": "release", "generation": 2},
                    "node-b",
                    {
                        "If-Match": "5",
                        "Idempotency-Key": "wrong-holder",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                )
                self.assertEqual(wrong_holder.status, 403)
                self.assertEqual(parsed["code"], "holder-mismatch")
                released, released_view = compare(
                    {"action": "release", "generation": 2},
                    "node-b",
                    {
                        "If-Match": "5",
                        "Idempotency-Key": "release",
                        "X-Worklore-Holder": self.NONCE_B,
                    },
                )
                self.assertEqual(released.status, 200)
                self.assertEqual(released_view["ownership"]["state"], "unowned")
                self.assertEqual(released_view["ownership"]["generation"], 2)

                # Replaying an older action returns the original recorded bytes
                # and never restores authority or adds events.
                events_before = pair.snapshot()
                replay, replayed_accept = compare(
                    accept_body,
                    "node-a",
                    {
                        "If-Match": "1",
                        "Idempotency-Key": "acc",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                )
                self.assertEqual(replay.status, 200)
                self.assertEqual(replayed_accept, accepted)
                _replay_checkpoint, replayed_checkpoint = compare(
                    checkpoint_body,
                    "node-a",
                    {
                        "If-Match": "2",
                        "Idempotency-Key": "checkpoint",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                )
                self.assertEqual(replayed_checkpoint, checkpointed)
                self.assertEqual(pair.snapshot(), events_before)

                # Re-offer/accept with a previously-used holder nonce refuses,
                # while a fresh nonce succeeds.
                response, _ = compare(
                    self.OFFER,
                    "admin",
                    {"If-Match": "6", "Idempotency-Key": "reoffer"},
                )
                self.assertEqual(response.status, 200)
                reused, parsed = compare(
                    {"action": "accept", "generation": 2},
                    "node-a",
                    {
                        "If-Match": "7",
                        "Idempotency-Key": "reuse-nonce",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                )
                self.assertEqual(reused.status, 409)
                self.assertEqual(parsed["code"], "ownership-conflict")
                fresh = base64.urlsafe_b64encode(b"c" * 32).decode().rstrip("=")
                fresh_accept, fresh_view = compare(
                    {"action": "accept", "generation": 2},
                    "node-a",
                    {
                        "If-Match": "7",
                        "Idempotency-Key": "fresh-nonce",
                        "X-Worklore-Holder": fresh,
                    },
                )
                self.assertEqual(fresh_accept.status, 200)
                self.assertEqual(fresh_view["ownership"]["generation"], 3)
                response, withdrawn = compare(
                    {"action": "withdraw"},
                    "admin",
                    {"If-Match": "8", "Idempotency-Key": "withdraw-after-release"},
                )
                # withdraw only applies to offered state; after accept it refuses.
                self.assertEqual(response.status, 409)
                self.assertEqual(withdrawn["code"], "ownership-conflict")

                # Operator offer attribution and release/withdraw safety exits.
                _, created_2 = pair.compare(
                    "POST", "/work/items", "admin", {"title": "Withdraw item", "kind": "repo"}
                )
                draft2_id = created_2["item"]["work_id"]
                draft2_path = self.created_path(pair, draft2_id)
                response, operator_offer = compare(
                    {**self.OFFER, "target_node": "node-b"},
                    "node-a",
                    {"If-Match": "0", "Idempotency-Key": "operator-offer"},
                    path_for=draft2_path,
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(
                    operator_offer["ownership"]["granted_by"],
                    {"actor_id": "node-a", "actor_type": "operator"},
                )
                response, withdrawn = compare(
                    {"action": "withdraw"},
                    "admin",
                    {"If-Match": "1", "Idempotency-Key": "withdraw"},
                    path_for=draft2_path,
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(withdrawn["ownership"]["state"], "unowned")
                # Event rows carry native attribution and no holder secrets.
                snapshot = pair.snapshot()
                for index, hub in enumerate(hubs):
                    actual_second = next(
                        actual
                        for actual, label in pair.ids[index].maps["wl"].items()
                        if label == draft2_id
                    )
                    conn = sqlite3.connect(
                        f"file:{Path(hub.state_dir) / 'hub.db'}?mode=ro", uri=True
                    )
                    try:
                        rows = conn.execute(
                            "SELECT event_type, actor_type, actor_id, node_id, detail_json "
                            "FROM work_events WHERE work_id=? ORDER BY seq",
                            (actual_second,),
                        ).fetchall()
                        self.assertEqual(
                            [(row[0], row[1], row[2], row[3]) for row in rows],
                            [
                                ("created", "operator", "admin", None),
                                ("ownership-offered", "node", "node-a", "node-a"),
                                ("ownership-offer-withdrawn", "admin", "admin", None),
                            ],
                        )
                        self.assertFalse(any(self.NONCE_A in r[4] for r in rows))
                    finally:
                        conn.close()
                self.assertIsNotNone(snapshot)

                # Imports remain proxied before body parsing or any write; its
                # refusal bytes, snapshot and request-log family match.
                imports_before = pair.snapshot()
                for who, expected in (
                    ("admin", 400),
                    ("node-a", 400),
                    ("node-b", 403),
                    ("reserved", 403),
                ):
                    response, _ = pair.compare(
                        "POST", "/work/imports", who, {"adapter_id": "bad"}
                    )
                    self.assertEqual(response.status, expected, who)
                self.assertEqual(pair.snapshot(), imports_before)
                for hub in hubs:
                    lines = [
                        json.loads(line)
                        for line in hub.log.read_text().splitlines()
                        if line.startswith("{") and '"event":"request"' in line
                    ]
                    work_lines = [
                        line for line in lines if line.get("route", "").startswith("/work")
                    ]
                    self.assertTrue(work_lines)
                    self.assertTrue(all(line["family"] == "work" for line in work_lines))
                    seen = {(line["method"], line["route"]) for line in work_lines}
                    self.assertIn(("POST", "/work/items/:id/ownership"), seen)
                    self.assertIn(("POST", "/work/imports"), seen)
            finally:
                self.stop(hubs)

    def test_campaign_take_recover_lease_and_terminal_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs, clock = self.run_fixture(work)
            try:
                pair = MutationPair(self, hubs, tokens)

                def post(work_id, body, who="admin", headers=None):
                    return pair.compare(
                        "POST", f"/work/items/{work_id}/ownership", who, body, headers
                    )

                # A non-member cannot take; admin and non-operators are refused;
                # campaign members reject legacy offer assignment.
                _, created = pair.compare(
                    "POST", "/work/items", "admin", {"title": "Non member", "kind": "repo"}
                )
                nonmember = created["item"]["work_id"]
                nonmember_path = self.created_path(pair, nonmember)
                response, parsed = pair.compare(
                    "POST",
                    "",
                    "node-a",
                    {"action": "take", "generation": 0},
                    {"If-Match": "0", "Idempotency-Key": "take-x", "X-Worklore-Holder": self.NONCE_A},
                    path_for=nonmember_path,
                )
                self.assertEqual(response.status, 403)
                self.assertEqual(parsed["code"], "campaign-not-authorized")
                response, parsed = pair.compare(
                    "POST",
                    "",
                    "admin",
                    {"action": "take", "generation": 0},
                    {
                        "If-Match": "0",
                        "Idempotency-Key": "take-admin",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                    path_for=nonmember_path,
                )
                self.assertEqual(response.status, 403)
                self.assertEqual(parsed["code"], "holder-mismatch")
                response, parsed = post(
                    "wl-5-m1",
                    self.OFFER,
                    "admin",
                    {"If-Match": "0", "Idempotency-Key": "offer-member"},
                )
                self.assertEqual(response.status, 403)
                self.assertEqual(parsed["code"], "campaign-not-authorized")

                # Campaign take grants, replays, binds take keys per item and enforces
                # per-node concurrency and exclusions.
                take_body = {"action": "take", "generation": 0}
                take_headers = {
                    "If-Match": "0",
                    "Idempotency-Key": "take-1",
                    "X-Worklore-Holder": self.NONCE_A,
                }
                response, first_take = post("wl-5-m1", take_body, "node-a", take_headers)
                self.assertEqual(response.status, 200)
                ownership = first_take["ownership"]
                self.assertEqual(ownership["generation"], 1)
                self.assertEqual(ownership["owner_node"], "node-a")
                self.assertEqual(ownership["campaign_key"], "camp-5")
                self.assertEqual(ownership["campaign_repo"], "acme/one")
                self.assertEqual(ownership["campaign_offer_event"], "evt-5-offer")
                self.assertEqual(ownership["authorization_ref"], "grant-1")
                self.assertEqual(ownership["expires_at"], "2026-01-01T00:01:00+00:00")
                response, replay = post("wl-5-m1", take_body, "node-a", take_headers)
                self.assertEqual(response.status, 200)
                self.assertEqual(replay, first_take)
                response, parsed = post(
                    "wl-5-m2", take_body, "node-a", take_headers
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "idempotency-conflict")
                response, parsed = post(
                    "wl-5-m2",
                    take_body,
                    "node-a",
                    {
                        "If-Match": "0",
                        "Idempotency-Key": "take-2",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "campaign-concurrency-limit")
                response, second_take = post(
                    "wl-5-m2",
                    take_body,
                    "node-b",
                    {
                        "If-Match": "0",
                        "Idempotency-Key": "take-b",
                        "X-Worklore-Holder": self.NONCE_B,
                    },
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(second_take["ownership"]["owner_node"], "node-b")
                response, parsed = post(
                    "wl-5-m3",
                    take_body,
                    "node-b",
                    {
                        "If-Match": "0",
                        "Idempotency-Key": "take-excluded",
                        "X-Worklore-Holder": self.NONCE_B,
                    },
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "campaign-ineligible")

                # Campaign checkpoint is fenced to its member repository.
                wrong_repo = self.checkpoint(["lib"], repo="other/repo")
                response, parsed = post(
                    "wl-5-m1",
                    wrong_repo,
                    "node-a",
                    {
                        "If-Match": "1",
                        "Idempotency-Key": "cp-wrong-repo",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                )
                self.assertEqual(response.status, 403)
                self.assertEqual(parsed["code"], "campaign-not-authorized")
                response, checkpointed = post(
                    "wl-5-m1",
                    self.checkpoint(["lib"], repo="acme/one"),
                    "node-a",
                    {
                        "If-Match": "1",
                        "Idempotency-Key": "cp-member",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(checkpointed["ownership"]["repo_identity"], "acme/one")

                # Recover requires campaign membership, operator authority,
                # quiescence acknowledgement and matching generation.
                response, parsed = pair.compare(
                    "POST",
                    "",
                    "admin",
                    {
                        "action": "recover",
                        "generation": 0,
                        "holder_quiesced": True,
                        "evidence_ref": "evidence-1",
                    },
                    {"If-Match": "1", "Idempotency-Key": "recover-nonmember"},
                    path_for=nonmember_path,
                )
                self.assertEqual(response.status, 403)
                self.assertEqual(parsed["code"], "campaign-not-authorized")
                recover_body = {
                    "action": "recover",
                    "generation": 1,
                    "holder_quiesced": True,
                    "evidence_ref": "evidence-1",
                }
                for who, body, headers, expected in (
                    (
                        "node-b",
                        recover_body,
                        {"If-Match": "2", "Idempotency-Key": "recover-node", "X-Worklore-Holder": self.NONCE_B},
                        403,
                    ),
                    (
                        "node-a",
                        {**recover_body, "holder_quiesced": False},
                        {"If-Match": "2", "Idempotency-Key": "recover-quiesce", "X-Worklore-Holder": self.NONCE_A},
                        400,
                    ),
                    (
                        "node-a",
                        {**recover_body, "generation": 9},
                        {"If-Match": "2", "Idempotency-Key": "recover-gen", "X-Worklore-Holder": self.NONCE_A},
                        409,
                    ),
                    (
                        "node-a",
                        recover_body,
                        {"If-Match": "2", "Idempotency-Key": "recover-ok", "X-Worklore-Holder": self.NONCE_A},
                        200,
                    ),
                ):
                    response, parsed = post("wl-5-m1", body, who, headers)
                    self.assertEqual(response.status, expected, (who, body))
                    if expected != 200:
                        self.assertIn(parsed["code"], {"forbidden", "field-bound", "stale-generation"}, parsed)
                    else:
                        self.assertEqual(parsed["ownership"]["state"], "unowned")
                        self.assertEqual(parsed["ownership"]["generation"], 2)
                        self.assertEqual(parsed["ownership"]["revision"], 3)
                response, replay = post(
                    "wl-5-m1",
                    recover_body,
                    "node-a",
                    {"If-Match": "2", "Idempotency-Key": "recover-ok", "X-Worklore-Holder": self.NONCE_A},
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(replay["ownership"]["state"], "unowned")

                # Expired campaign lease refuses progress until an explicit release;
                # a new holder then reclaims with a fresh generation.
                clock.write_text(str(START + 61), encoding="utf-8")
                response, parsed = post(
                    "wl-5-m2",
                    self.checkpoint(["lib"], repo="acme/two"),
                    "node-b",
                    {
                        "If-Match": "1",
                        "Idempotency-Key": "expired-cp",
                        "X-Worklore-Holder": self.NONCE_B,
                    },
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "stale-generation")
                response, released = post(
                    "wl-5-m2",
                    {"action": "release", "generation": 1},
                    "node-b",
                    {
                        "If-Match": "1",
                        "Idempotency-Key": "release-expired",
                        "X-Worklore-Holder": self.NONCE_B,
                    },
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(released["ownership"]["state"], "unowned")
                response, reclaimed = post(
                    "wl-5-m2",
                    {"action": "take", "generation": 1},
                    "node-a",
                    {
                        "If-Match": "2",
                        "Idempotency-Key": "reclaim",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                )
                # node-a is already holding wl-5-m1? m1 recovered to unowned, so allowed.
                self.assertEqual(response.status, 200, reclaimed)
                self.assertEqual(reclaimed["ownership"]["generation"], 2)
                self.assertEqual(reclaimed["ownership"]["owner_node"], "node-a")
                response, replayed_take = post(
                    "wl-5-m2",
                    take_body,
                    "node-b",
                    {
                        "If-Match": "0",
                        "Idempotency-Key": "take-b",
                        "X-Worklore-Holder": self.NONCE_B,
                    },
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(replayed_take["ownership"]["owner_node"], "node-b")

                # Terminal items refuse new ownership progress but allow release.
                _, created_terminal = pair.compare(
                    "POST", "/work/items", "admin", {"title": "Terminal item", "kind": "repo"}
                )
                terminal_id = created_terminal["item"]["work_id"]
                terminal_path = self.created_path(pair, terminal_id)
                response, _ = pair.compare(
                    "POST",
                    "",
                    "admin",
                    self.OFFER,
                    {"If-Match": "0", "Idempotency-Key": "terminal-offer"},
                    path_for=terminal_path,
                )
                self.assertEqual(response.status, 200)
                response, _ = pair.compare(
                    "POST",
                    "",
                    "node-a",
                    {"action": "accept", "generation": 0},
                    {
                        "If-Match": "1",
                        "Idempotency-Key": "terminal-accept",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                    path_for=terminal_path,
                )
                self.assertEqual(response.status, 200)
                for index, hub in enumerate(hubs):
                    conn = sqlite3.connect(Path(hub.state_dir) / "hub.db")
                    try:
                        actual_terminal = next(
                            actual
                            for actual, label in pair.ids[index].maps["wl"].items()
                            if label == terminal_id
                        )
                        conn.execute(
                            "UPDATE work_items SET status='completed' WHERE work_id=?",
                            (actual_terminal,),
                        )
                        conn.commit()
                    finally:
                        conn.close()
                for body, expected in (
                    (self.checkpoint(["lib"]), 409),
                    ({"action": "handoff", "generation": 1, "target_node": "node-b"}, 409),
                ):
                    response, parsed = pair.compare(
                        "POST",
                        "",
                        "node-a",
                        body,
                        {
                            "If-Match": "2",
                            "Idempotency-Key": f"terminal-{body['action']}",
                            "X-Worklore-Holder": self.NONCE_A,
                        },
                        path_for=terminal_path,
                    )
                    self.assertEqual(response.status, expected, body)
                    self.assertEqual(parsed["code"], "ownership-conflict")
                response, released_terminal = pair.compare(
                    "POST",
                    "",
                    "node-a",
                    {"action": "release", "generation": 1},
                    {
                        "If-Match": "2",
                        "Idempotency-Key": "terminal-release",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                    path_for=terminal_path,
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(released_terminal["ownership"]["state"], "unowned")
                response, parsed = pair.compare(
                    "POST",
                    "",
                    "admin",
                    self.OFFER,
                    {"If-Match": "3", "Idempotency-Key": "terminal-reoffer"},
                    path_for=terminal_path,
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "ownership-conflict")
                pair.snapshot()
            finally:
                self.stop(hubs)

    def test_ownership_report_validation_and_history_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs, _ = self.run_fixture(work)
            try:
                pair = MutationPair(self, hubs, tokens)
                _, created = pair.compare(
                    "POST", "/work/items", "admin", {"title": "Report item", "kind": "repo"}
                )
                work_id = created["item"]["work_id"]
                path = self.created_path(pair, work_id)
                pair.compare(
                    "POST",
                    "",
                    "admin",
                    self.OFFER,
                    {"If-Match": "0", "Idempotency-Key": "offer"},
                    path_for=path,
                )
                pair.compare(
                    "POST",
                    "",
                    "node-a",
                    {"action": "accept", "generation": 0},
                    {
                        "If-Match": "1",
                        "Idempotency-Key": "accept",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                    path_for=path,
                )

                def report(body, revision=2, key="report", generation=1):
                    return pair.compare(
                        "POST",
                        "",
                        "node-a",
                        {
                            "action": "report",
                            "generation": generation,
                            "report": body,
                        },
                        {
                            "If-Match": str(revision),
                            "Idempotency-Key": key,
                            "X-Worklore-Holder": self.NONCE_A,
                        },
                        path_for=path,
                    )

                base = {
                    "version": 1,
                    "provider": "dot",
                    "session_id": "session-1",
                    "agent_label": "agent-1",
                    "sequence": 1,
                    "observed_at": "2026-01-01T00:00:00Z",
                    "repo_identity": "github.com/example/repo",
                    "source": "explicit-metadata",
                    "source_scope": "explicit-session",
                    "coverage": "explicitly-reported-sessions",
                    "task": "task summary",
                    "progress": "half",
                    "blocker": "none",
                    "result": "pending",
                    "evidence_refs": [
                        "https://example.com/evidence",
                        "https://8.8.8.8/x",
                        "https://[2001:4860:4860::8888]/x",
                        "receipt-1",
                    ],
                }
                response, valid = report(base, key="report-1")
                self.assertEqual(response.status, 200)
                stored = valid["ownership"]["last_report"]
                self.assertEqual(stored["observed_at"], "2026-01-01T00:00:00+00:00")
                self.assertEqual(stored["session_id"], "session-1")
                self.assertEqual(stored["reporter_node"], "node-a")
                self.assertEqual(stored["evidence_verification"], "reported-unverified")
                self.assertEqual(stored["provider_lifecycle"], "unobserved")
                response, replay = report(base, key="report-1")
                self.assertEqual(response.status, 200)
                self.assertEqual(replay, valid)

                invalid_reports = (
                    {**base, "version": 2},
                    {**base, "version": True},
                    {**base, "provider": "other"},
                    {**base, "sequence": -1},
                    {**base, "sequence": True},
                    {**base, "sequence": 2**53},
                    {**base, "agent_label": "bad label"},
                    {**base, "agent_label": ""},
                    {**base, "session_id": "self", "parent_session_id": "self"},
                    {**base, "work_id": "wl-1"},
                    {**base, "ownership_revision": 2, "generation": 1},
                    {**base, "observed_at": "2026-01-01T00:00:00"},
                    {**base, "observed_at": "2026-01-01T00:00:00z"},
                    {**base, "repo_identity": "Example/Repo/Project"},
                    {**base, "repo_identity": "example/repo"},
                    {**base, "repo_identity": "example/../repo"},
                    {**base, "source": "bad"},
                    {**base, "source_scope": "bad"},
                    {**base, "coverage": "other"},
                    {**base, "task": "x" * 401},
                    {**base, "task": "token: abcdefghijklmnop"},
                    {**base, "task": "line\u2028break"},
                    {**base, "evidence_refs": ["http://example.com/x"]},
                    {**base, "evidence_refs": ["https://localhost/x"]},
                    {**base, "evidence_refs": ["https://127.0.0.1/x"]},
                    {**base, "evidence_refs": ["https://[2001:db8::1]/x"]},
                    {**base, "evidence_refs": ["bad ref"]},
                    {**base, "evidence_refs": ["receipt-1"] * 9},
                    {**base, "extra": 1},
                )
                for index, body in enumerate(invalid_reports):
                    response, parsed = report(body, revision=3, key=f"bad-report-{index}")
                    self.assertEqual(response.status, 400, body)
                    self.assertEqual(parsed["code"], "field-bound", body)
                    self.assertEqual(parsed["error"], "invalid bounded ownership report")

                # Multiple reports with advancing revisions; history conflicts.
                response, second = report(
                    {
                        **base,
                        "sequence": 2,
                        "observed_at": "2026-01-01T00:00:01+00:00",
                    },
                    revision=3,
                    key="report-2",
                )
                self.assertEqual(response.status, 200)
                revision = second["ownership"]["revision"]
                for index, body in enumerate(
                    (
                        {**base, "sequence": 2, "observed_at": "2026-01-01T00:00:02Z"},
                        {**base, "sequence": 3, "observed_at": "2026-01-01T00:00:00Z"},
                        {**base, "sequence": 3, "observed_at": "2026-01-01T00:00:03Z", "agent_label": "other"},
                    )
                ):
                    response, parsed = report(body, revision=revision, key=f"conflict-{index}")
                    self.assertEqual(response.status, 409, body)
                    self.assertEqual(parsed["code"], "ownership-conflict")
                response, other_session = report(
                    {
                        **base,
                        "session_id": "session-2",
                        "sequence": 1,
                        "source": "cloud_threads",
                        "source_scope": "caller-created-tasks",
                    },
                    revision=revision,
                    key="other-session",
                )
                self.assertEqual(response.status, 200)
                revision = other_session["ownership"]["revision"]
                response, _advanced = report(
                    {
                        **base,
                        "sequence": 4,
                        "observed_at": "2026-01-01T00:00:05Z",
                    },
                    revision=revision,
                    key="report-advance",
                )
                self.assertEqual(response.status, 200)
                pair.snapshot()
            finally:
                self.stop(hubs)

    def test_ownership_path_scope_conflict_and_reflection_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs, _ = self.run_fixture(work)
            try:
                pair = MutationPair(self, hubs, tokens)
                _, created = pair.compare(
                    "POST", "/work/items", "admin", {"title": "Scope item", "kind": "repo"}
                )
                work_id = created["item"]["work_id"]
                path = self.created_path(pair, work_id)
                pair.compare(
                    "POST",
                    "",
                    "admin",
                    self.OFFER,
                    {"If-Match": "0", "Idempotency-Key": "offer"},
                    path_for=path,
                )
                pair.compare(
                    "POST",
                    "",
                    "node-a",
                    {"action": "accept", "generation": 0},
                    {
                        "If-Match": "1",
                        "Idempotency-Key": "accept",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                    path_for=path,
                )
                before = pair.snapshot()
                for index, scope in enumerate(
                    (
                        ["src"],
                        ["src/held"],
                        ["src/held/module.py"],
                        ["src/held/module.py", "other"],
                    )
                ):
                    response, parsed = pair.compare(
                        "POST",
                        "",
                        "node-a",
                        self.checkpoint(scope),
                        {
                            "If-Match": "2",
                            "Idempotency-Key": f"scope-conflict-{index}",
                            "X-Worklore-Holder": self.NONCE_A,
                        },
                        path_for=path,
                    )
                    self.assertEqual(response.status, 409, scope)
                    self.assertEqual(parsed["code"], "path-scope-conflict")
                    self.assertEqual(
                        parsed["resolution"], "replace-scope-or-release-holder"
                    )
                    self.assertEqual(parsed["conflicts"][0]["work_id"], "wl-5-scope-a")
                    self.assertEqual(parsed["conflicts"][0]["owner_node"], "node-a")
                    self.assertIn("held_path", parsed["conflicts"][0])
                    self.assertIs(parsed["truncated"], False)
                self.assertEqual(pair.snapshot(), before)
                # A disjoint path segment succeeds.
                response, disjoint = pair.compare(
                    "POST",
                    "",
                    "node-a",
                    self.checkpoint(["src/hel"]),
                    {
                        "If-Match": "2",
                        "Idempotency-Key": "disjoint",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                    path_for=path,
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(disjoint["ownership"]["write_scope"], ["src/hel"])
                # Another repository avoids the reservation.
                response, _other_repo = pair.compare(
                    "POST",
                    "",
                    "node-a",
                    self.checkpoint(["docs"], repo="example/other"),
                    {
                        "If-Match": "3",
                        "Idempotency-Key": "other-repo",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                    path_for=path,
                )
                self.assertEqual(response.status, 200)

                # A stored holder capability in the conflict output is refused
                # without reflecting the secret (reflection fence).
                _, created_b = pair.compare(
                    "POST", "/work/items", "admin", {"title": "Reflect item", "kind": "repo"}
                )
                reflect_id = created_b["item"]["work_id"]
                reflect_path = self.created_path(pair, reflect_id)
                pair.compare(
                    "POST",
                    "",
                    "admin",
                    {**self.OFFER, "target_node": "node-b"},
                    {"If-Match": "0", "Idempotency-Key": "reflect-offer"},
                    path_for=reflect_path,
                )
                pair.compare(
                    "POST",
                    "",
                    "node-b",
                    {"action": "accept", "generation": 0},
                    {
                        "If-Match": "1",
                        "Idempotency-Key": "reflect-accept",
                        "X-Worklore-Holder": self.NONCE_B,
                    },
                    path_for=reflect_path,
                )
                before_reflect = pair.snapshot()
                response, parsed = pair.compare(
                    "POST",
                    "",
                    "node-b",
                    self.checkpoint(["docs"]),
                    {
                        "If-Match": "2",
                        "Idempotency-Key": "reflect",
                        "X-Worklore-Holder": self.NONCE_B,
                    },
                    path_for=reflect_path,
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "path-scope-unavailable")
                self.assertEqual(
                    parsed["resolution"], "review-stored-scope-declarations"
                )
                self.assertNotIn("conflicts", parsed)
                self.assertNotIn("truncated", parsed)
                self.assertNotIn(self.NONCE_B, response.body.decode())
                self.assertEqual(pair.snapshot(), before_reflect)
            finally:
                self.stop(hubs)

        # Malformed stored reservations fail closed as path-scope-unavailable.
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)

            def bad_seed(template: Path):
                tokens = seed_phase5(template)
                conn = sqlite3.connect(template)
                try:
                    conn.execute(
                        "UPDATE work_events SET detail_json=? WHERE work_id='wl-5-scope-a' "
                        "AND event_type='ownership-checkpoint'",
                        ('{"broken": ',),
                    )
                    conn.commit()
                finally:
                    conn.close()
                return tokens

            tokens, hubs, _ = self.run_fixture(work, seed=bad_seed)
            try:
                pair = MutationPair(self, hubs, tokens)
                _, created = pair.compare(
                    "POST", "/work/items", "admin", {"title": "Bad scope", "kind": "repo"}
                )
                work_id = created["item"]["work_id"]
                path = self.created_path(pair, work_id)
                pair.compare(
                    "POST",
                    "",
                    "admin",
                    self.OFFER,
                    {"If-Match": "0", "Idempotency-Key": "offer"},
                    path_for=path,
                )
                pair.compare(
                    "POST",
                    "",
                    "node-a",
                    {"action": "accept", "generation": 0},
                    {
                        "If-Match": "1",
                        "Idempotency-Key": "accept",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                    path_for=path,
                )
                response, parsed = pair.compare(
                    "POST",
                    "",
                    "node-a",
                    self.checkpoint(["src"]),
                    {
                        "If-Match": "2",
                        "Idempotency-Key": "bad-reservation",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                    path_for=path,
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "path-scope-unavailable")
                self.assertNotIn("conflicts", parsed)
                pair.snapshot()
            finally:
                self.stop(hubs)


    def test_ownership_corrupt_stored_replay_and_report_history_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)

            def seed_corrupt(template: Path):
                tokens = seed_phase5(template)
                conn = sqlite3.connect(template)
                try:
                    seq = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM work_events").fetchone()[0] + 1

                    def raw_event(
                        work_id,
                        event_id,
                        event_type,
                        detail,
                        *,
                        actor_type="node",
                        actor_id="node-a",
                        node_id="node-a",
                    ):
                        nonlocal seq
                        stamp = iso(0)
                        conn.execute(
                            "INSERT INTO work_events (work_id, event_id, event_type, "
                            "from_status, to_status, actor_type, actor_id, node_id, run_id, "
                            "detail_json, occurred_at, received_at, seq) "
                            "VALUES (?, ?, ?, NULL, NULL, ?, ?, ?, NULL, ?, ?, ?, ?)",
                            (
                                work_id,
                                event_id,
                                event_type,
                                actor_type,
                                actor_id,
                                node_id,
                                detail,
                                stamp,
                                stamp,
                                seq,
                            ),
                        )
                        seq += 1
                        return seq - 1

                    # Replay lookup finds deterministic own-<digest> event row and
                    # parses malformed stored JSON -> Python 400 field-bound.
                    insert_item(
                        conn,
                        "wl-corrupt-replay",
                        title="Corrupt replay",
                        status="ready",
                        acceptance_json='["x"]',
                        created_at=iso(5),
                        updated_at=iso(5),
                    )
                    replay_key = "corrupt-replay"
                    event_id = "own-" + hashlib.sha256(f"admin\0admin\0{replay_key}".encode()).hexdigest()[:32]
                    raw_event(
                        "wl-corrupt-replay",
                        event_id,
                        "ownership-offered",
                        "{broken",
                        actor_type="admin",
                        actor_id="admin",
                        node_id=None,
                    )

                    # Malformed historical report row is not the latest ownership
                    # snapshot, so _current succeeds and validate_report_history
                    # fails while decoding the report history.
                    insert_item(
                        conn,
                        "wl-corrupt-report",
                        title="Corrupt report",
                        status="ready",
                        acceptance_json='["x"]',
                        created_at=iso(5),
                        updated_at=iso(5),
                    )
                    raw_event(
                        "wl-corrupt-report",
                        "corrupt-report-history",
                        "ownership-reported",
                        "{broken",
                    )
                    snapshot = ownership_snapshot(
                        state="owned",
                        generation=1,
                        revision=1,
                        owner_node="node-a",
                        holder_hash=PHASE2_HOLDER_HASH,
                        repo_identity="example/project",
                        write_scope=["src"],
                        source_revision="a" * 40,
                        next_action={"kind": "verify", "resume_condition": ""},
                        evidence_refs=[],
                        conflict_check="not-performed",
                        last_seq=seq,
                        updated_at=iso(5),
                    )
                    insert_event(
                        conn,
                        "wl-corrupt-report",
                        "own-corrupt-report-accept",
                        "ownership-accepted",
                        seq,
                        occurred_at=iso(0),
                        detail={
                            "action": "accept",
                            "authority": {},
                            "ownership": snapshot,
                        },
                    )
                    seq += 1
                    conn.commit()
                finally:
                    conn.close()
                return tokens

            tokens, hubs, _ = self.run_fixture(work, seed=seed_corrupt)
            try:
                pair = MutationPair(self, hubs, tokens)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-corrupt-replay/ownership",
                    "admin",
                    self.OFFER,
                    {"If-Match": "0", "Idempotency-Key": "corrupt-replay"},
                )
                self.assertEqual(response.status, 400)
                self.assertEqual(
                    parsed,
                    {
                        "error": "request field is out of bounds",
                        "code": "field-bound",
                    },
                )
                report = {
                    "version": 1,
                    "provider": "dot",
                    "agent_label": "worker-a",
                    "sequence": 1,
                    "observed_at": "2026-01-01T00:00:00Z",
                    "source": "explicit-metadata",
                    "source_scope": "explicit-session",
                    "coverage": "explicitly-reported-sessions",
                    "repo_identity": "github.com/example/project",
                    "session_id": "session-a",
                    "progress": "Checking",
                    "blocker": "none",
                    "result": "pending",
                    "task": "task",
                    "evidence_refs": ["receipt-a"],
                }
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-corrupt-report/ownership",
                    "node-a",
                    {
                        "action": "report",
                        "generation": 1,
                        "report": report,
                    },
                    {
                        "If-Match": "1",
                        "Idempotency-Key": "corrupt-report-action",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                )
                self.assertEqual(response.status, 400)
                self.assertEqual(
                    parsed,
                    {
                        "error": "request field is out of bounds",
                        "code": "field-bound",
                    },
                )
                # Missing item ownership actions map to 404 not-found.
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/missing/ownership",
                    "admin",
                    {"action": "withdraw"},
                    {"If-Match": "0", "Idempotency-Key": "missing-item"},
                )
                self.assertEqual(response.status, 404)
                self.assertEqual(parsed["code"], "not-found")
                pair.snapshot()
            finally:
                self.stop(hubs)

    def test_campaign_member_ineligibility_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs, _ = self.run_fixture(work)
            try:
                pair = MutationPair(self, hubs, tokens)

                def update(sql, params=()):
                    for hub in hubs:
                        conn = sqlite3.connect(Path(hub.state_dir) / "hub.db")
                        try:
                            conn.execute(sql, params)
                            conn.commit()
                        finally:
                            conn.close()

                def take(key):
                    return pair.compare(
                        "POST",
                        "/work/items/wl-5-m1/ownership",
                        "node-a",
                        {"action": "take", "generation": 0},
                        {
                            "If-Match": "0",
                            "Idempotency-Key": key,
                            "X-Worklore-Holder": self.NONCE_A,
                        },
                    )

                spec = worklore_campaigns.spec_fingerprint("camp spec", ["x"])
                member_fingerprint = worklore_campaigns.member_fingerprint(spec, "")
                cases = (
                    (
                        "status-blocked",
                        "UPDATE work_items SET status='blocked' WHERE work_id='wl-5-m1'",
                        "UPDATE work_items SET status='ready' WHERE work_id='wl-5-m1'",
                    ),
                    (
                        "status-deferred",
                        "UPDATE work_items SET status='deferred' WHERE work_id='wl-5-m1'",
                        "UPDATE work_items SET status='ready' WHERE work_id='wl-5-m1'",
                    ),
                    (
                        "status-defining",
                        "UPDATE work_items SET status='defining' WHERE work_id='wl-5-m1'",
                        "UPDATE work_items SET status='ready' WHERE work_id='wl-5-m1'",
                    ),
                    (
                        "status-completed",
                        "UPDATE work_items SET status='completed' WHERE work_id='wl-5-m1'",
                        "UPDATE work_items SET status='ready' WHERE work_id='wl-5-m1'",
                    ),
                    (
                        "blocker",
                        "UPDATE work_items SET blocker='waiting' WHERE work_id='wl-5-m1'",
                        "UPDATE work_items SET blocker=NULL WHERE work_id='wl-5-m1'",
                    ),
                    (
                        "attempt-budget",
                        "UPDATE work_items SET attempt_count=2 WHERE work_id='wl-5-m1'",
                        "UPDATE work_items SET attempt_count=0 WHERE work_id='wl-5-m1'",
                    ),
                    (
                        "item-drift",
                        "UPDATE work_items SET description='drifted' WHERE work_id='wl-5-m1'",
                        "UPDATE work_items SET description='' WHERE work_id='wl-5-m1'",
                    ),
                    (
                        "member-drift",
                        "UPDATE work_campaign_members SET spec_fingerprint='" + "0" * 64 + "' WHERE work_id='wl-5-m1'",
                        "UPDATE work_campaign_members SET spec_fingerprint='"
                        + member_fingerprint
                        + "' WHERE work_id='wl-5-m1'",
                    ),
                    (
                        "campaign-blocked",
                        "UPDATE work_items SET status='blocked' WHERE work_id='wl-5-camp'",
                        "UPDATE work_items SET status='ready' WHERE work_id='wl-5-camp'",
                    ),
                    (
                        "campaign-deferred",
                        "UPDATE work_items SET status='deferred' WHERE work_id='wl-5-camp'",
                        "UPDATE work_items SET status='ready' WHERE work_id='wl-5-camp'",
                    ),
                    (
                        "campaign-blocker",
                        "UPDATE work_items SET blocker='blocked' WHERE work_id='wl-5-camp'",
                        "UPDATE work_items SET blocker=NULL WHERE work_id='wl-5-camp'",
                    ),
                )
                for key, mutate, restore in cases:
                    update(mutate)
                    try:
                        response, parsed = take(key)
                        self.assertEqual(response.status, 409, key)
                        self.assertEqual(parsed["code"], "campaign-ineligible", key)
                    finally:
                        update(restore)
                pair.snapshot()
            finally:
                self.stop(hubs)

    def test_scope_external_reservation_truncation_and_capacity_parity(self):
        external_holder = "11" * 32
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)

            def seed_external_limits(template: Path):
                tokens = seed_phase5(template)
                conn = sqlite3.connect(template)
                try:
                    seq = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM work_events").fetchone()[0] + 1
                    # A valid typed external-peer registration with a held path.
                    insert_item(
                        conn,
                        "wl-5-external",
                        title="External reservation",
                        status="ready",
                        acceptance_json='["x"]',
                        created_at=iso(5),
                        updated_at=iso(5),
                    )
                    admission = {
                        "protocol_version": 1,
                        "admission_ref": "admission-1",
                        "work_id": "wl-5-external",
                        "generation": 1,
                        "principal": {"kind": "agent", "id": "agent:worker"},
                        "enrollment_id": "enroll-1",
                        "authorization_enrollment_epoch": "epoch-0123456789ab",
                        "repo_identity": "example/project",
                        "allowed_paths": ["external"],
                        "max_lease_seconds": 3600,
                        "actions": ["register", "report"],
                        "authorization_ref": "authorization-1",
                        "approval_ref": None,
                        "campaign_member": False,
                    }
                    binding = {
                        "protocol_version": 1,
                        "admission_ref": "admission-1",
                        "work_id": "wl-5-external",
                        "generation": 1,
                        "provider": "dot",
                        "task_id": "task-1",
                        "thread_id": "thread-1",
                        "repo_identity": "example/project",
                        "write_scope": ["external/held"],
                        "source_revision": "a" * 40,
                    }
                    snapshot = {
                        "state": "active",
                        "generation": 1,
                        "revision": 1,
                        "owner_node": None,
                        "owner_principal": {"kind": "agent", "id": "agent:worker"},
                        "admission": admission,
                        "binding": binding,
                        "holder_hash": external_holder,
                        "heartbeat": iso(0),
                        "expires_at": iso(300),
                        "last_report": None,
                        "last_seq": seq,
                        "updated_at": iso(0),
                    }
                    conn.execute(
                        "INSERT INTO work_events (work_id, event_id, event_type, "
                        "from_status, to_status, actor_type, actor_id, node_id, run_id, "
                        "detail_json, occurred_at, received_at, seq) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            "wl-5-external",
                            "ext-own-register-1",
                            "external-ownership-registered",
                            None,
                            None,
                            "agent",
                            "agent:worker",
                            None,
                            None,
                            json.dumps(
                                {
                                    "external_ownership_version": 1,
                                    "action": "register",
                                    "fingerprint": "22" * 32,
                                    "ownership": snapshot,
                                }
                            ),
                            iso(0),
                            iso(0),
                            seq,
                        ),
                    )
                    seq += 1

                    def add_scope_item(work_id, paths):
                        nonlocal seq
                        insert_item(
                            conn,
                            work_id,
                            title=f"Scope {work_id}",
                            status="ready",
                            acceptance_json='["x"]',
                            created_at=iso(5),
                            updated_at=iso(5),
                        )
                        reservation = ownership_snapshot(
                            state="owned",
                            generation=1,
                            revision=1,
                            owner_node="node-b",
                            holder_hash=PHASE3_HOLDER_HASH,
                            repo_identity="example/project",
                            write_scope=paths,
                            conflict_check="path-admission",
                            last_seq=seq,
                            updated_at=iso(5),
                        )
                        insert_event(
                            conn,
                            work_id,
                            f"own-{work_id}",
                            "ownership-accepted",
                            seq,
                            occurred_at=iso(0),
                            actor_type="node",
                            actor_id="node-b",
                            node_id="node-b",
                            detail={
                                "action": "accept",
                                "authority": {},
                                "ownership": reservation,
                            },
                        )
                        seq += 1

                    for index in range(9):
                        add_scope_item(
                            f"wl-5-conf-{index}",
                            [f"conflict/{index}"],
                        )
                    long_prefix = "a" * 200
                    for index in range(8):
                        add_scope_item(
                            f"wl-5-long-{index}",
                            [f"{long_prefix}/{index}"],
                        )
                    unicode_prefix = "é" * 240
                    for index in range(4):
                        add_scope_item(
                            f"wl-5-wide-{index}",
                            [f"{unicode_prefix}/{'b' * 14}{index}"],
                        )
                    conn.commit()
                finally:
                    conn.close()
                return tokens

            tokens, hubs, _ = self.run_fixture(work, seed=seed_external_limits)
            try:
                pair = MutationPair(self, hubs, tokens)

                def checkpoint(scope, key):
                    return pair.compare(
                        "POST",
                        "/work/items/wl-5-scope-a/ownership",
                        "node-a",
                        self.checkpoint(scope),
                        {
                            "If-Match": "2",
                            "Idempotency-Key": key,
                            "X-Worklore-Holder": self.NONCE_A,
                        },
                    )

                response, parsed = checkpoint(["external/held"], "external-overlap")
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "path-scope-conflict")
                self.assertEqual(parsed["truncated"], False)
                external_conflict = next(
                    record for record in parsed["conflicts"] if record["work_id"] == "wl-5-external"
                )
                self.assertIsNone(external_conflict["owner_node"])
                self.assertEqual(
                    external_conflict["owner_principal"],
                    {"kind": "agent", "id": "agent:worker"},
                )
                response, parsed = checkpoint(["conflict"], "conflict-many")
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "path-scope-conflict")
                self.assertEqual(len(parsed["conflicts"]), 8)
                self.assertIs(parsed["truncated"], True)
                response, parsed = checkpoint(["a" * 200], "conflict-bytes")
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "path-scope-conflict")
                response, parsed = checkpoint(["é" * 240], "conflict-wide-bytes")
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "path-scope-conflict")
                self.assertIs(parsed["truncated"], True)
                self.assertLess(len(parsed["conflicts"]), 8)
                pair.snapshot()
            finally:
                self.stop(hubs)

        # 1025 retained snapshots trip the 1024-row scan bound.
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)

            def seed_capacity(template: Path):
                tokens = seed_phase5(template)
                conn = sqlite3.connect(template)
                try:
                    seq = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM work_events").fetchone()[0] + 1
                    items = []
                    for index in range(1025):
                        work_id = f"wl-5-cap-{index:04d}"
                        items.append(
                            (
                                work_id,
                                work_id,
                                "desc",
                                "repo",
                                None,
                                "ready",
                                "normal",
                                0,
                                1000,
                                "medium",
                                "agent",
                                '["x"]',
                                None,
                                None,
                                None,
                                None,
                                0,
                                1,
                                iso(5),
                                iso(5),
                                None,
                            )
                        )
                        reservation = ownership_snapshot(
                            state="owned",
                            generation=1,
                            revision=1,
                            owner_node="node-b",
                            holder_hash=PHASE3_HOLDER_HASH,
                            repo_identity="unrelated/repo",
                            write_scope=[f"other/{index % 7}"],
                            conflict_check="path-admission",
                            last_seq=seq,
                            updated_at=iso(5),
                        )
                        insert_event(
                            conn,
                            work_id,
                            f"own-cap-{index:04d}",
                            "ownership-accepted",
                            seq,
                            occurred_at=iso(0),
                            actor_type="node",
                            actor_id="node-b",
                            node_id="node-b",
                            detail={
                                "action": "accept",
                                "authority": {},
                                "ownership": reservation,
                            },
                        )
                        seq += 1
                    conn.executemany(
                        "INSERT INTO work_items (work_id, title, description, kind, scope, "
                        "status, priority, burn_eligible, burn_rank, token_appetite, "
                        "execution_mode, acceptance_json, blocker, review_after, spend_by, "
                        "ready_at, attempt_count, version, created_at, updated_at, archived_at) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        items,
                    )
                    conn.commit()
                finally:
                    conn.close()
                return tokens

            tokens, hubs, _ = self.run_fixture(work, seed=seed_capacity)
            try:
                pair = MutationPair(self, hubs, tokens)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-5-scope-a/ownership",
                    "node-a",
                    self.checkpoint(["src/scan"]),
                    {
                        "If-Match": "2",
                        "Idempotency-Key": "capacity-1024",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "path-scope-capacity-exhausted")
                self.assertEqual(
                    parsed["resolution"],
                    "reduce-snapshot-set-or-retry-after-scope-review",
                )
            finally:
                self.stop(hubs)

    def test_ownership_event_capacity_boundaries_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)

            def seed_capacity(template: Path):
                tokens = seed_phase5(template)
                conn = sqlite3.connect(template)
                try:
                    seq = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM work_events").fetchone()[0] + 1

                    def fill(work_id, count, snapshot, event_type="ownership-offered"):
                        nonlocal seq
                        insert_item(
                            conn,
                            work_id,
                            title=f"Capacity {work_id}",
                            status="ready",
                            acceptance_json='["x"]',
                            created_at=iso(5),
                            updated_at=iso(5),
                        )
                        for index in range(count):
                            insert_event(
                                conn,
                                work_id,
                                f"cap-{work_id}-{index:04d}",
                                event_type,
                                seq,
                                occurred_at=iso(0),
                                detail={
                                    "action": "offer",
                                    "authority": {},
                                    "ownership": snapshot,
                                },
                            )
                            snapshot = {
                                **snapshot,
                                "last_seq": seq,
                            }
                            seq += 1

                    unowned = ownership_snapshot(
                        state="unowned",
                        updated_at=iso(5),
                    )
                    fill("wl-cap-offer-ok", 197, dict(unowned))
                    fill("wl-cap-offer-full", 198, dict(unowned))
                    digest_a = hashlib.sha256(base64.urlsafe_b64decode(PHASE2_NONCE + "=")).hexdigest()
                    owned = ownership_snapshot(
                        state="owned",
                        generation=1,
                        revision=1,
                        owner_node="node-a",
                        holder_hash=digest_a,
                        updated_at=iso(5),
                    )
                    fill("wl-cap-release-ok", 200, dict(owned), "ownership-checkpoint")
                    fill("wl-cap-release-full", 201, dict(owned), "ownership-checkpoint")
                    conn.commit()
                finally:
                    conn.close()
                return tokens

            tokens, hubs, _ = self.run_fixture(work, seed=seed_capacity)
            try:
                pair = MutationPair(self, hubs, tokens)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-cap-offer-ok/ownership",
                    "admin",
                    self.OFFER,
                    {"If-Match": "0", "Idempotency-Key": "cap-offer-ok"},
                )
                self.assertEqual(response.status, 200, parsed)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-cap-offer-full/ownership",
                    "admin",
                    self.OFFER,
                    {"If-Match": "0", "Idempotency-Key": "cap-offer-full"},
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "ownership-capacity-exhausted")
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-cap-release-ok/ownership",
                    "node-a",
                    {"action": "release", "generation": 1},
                    {
                        "If-Match": "1",
                        "Idempotency-Key": "cap-release-ok",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                )
                self.assertEqual(response.status, 200, parsed)
                response, parsed = pair.compare(
                    "POST",
                    "/work/items/wl-cap-release-full/ownership",
                    "node-a",
                    {"action": "release", "generation": 1},
                    {
                        "If-Match": "1",
                        "Idempotency-Key": "cap-release-full",
                        "X-Worklore-Holder": self.NONCE_A,
                    },
                )
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "ownership-capacity-exhausted")
                pair.snapshot()
            finally:
                self.stop(hubs)



class WorkloreImportParity(unittest.TestCase):
    maxDiff = None
    UPDATED = "2026-01-01T00:00:00+00:00"

    def run_fixture(self, work: Path, seed=seed_writable):
        work.mkdir(parents=True, exist_ok=True)
        clock = work / "clock"
        clock.write_text(str(START), encoding="utf-8")
        template = work / "template.db"
        tokens = seed(template)
        hubs, _ = launch_pair(
            work,
            template,
            clock,
            env_overrides={
                "BRIGADE_WORKLORE_ENABLED": "1",
                "BRIGADE_WORKLORE_OPERATOR_NODES": "node-a",
            },
        )
        return tokens, hubs

    def stop(self, hubs):
        for hub in hubs:
            hc.stop_hub(hub)

    @staticmethod
    def observation(**overrides):
        value = {
            "external_key": "owner/repo#1",
            "link_type": "github",
            "title": "Imported item",
            "source_policy": "eligible",
            "external_updated_at": WorkloreImportParity.UPDATED,
        }
        value.update(overrides)
        return value

    @staticmethod
    def batch(observations, **overrides):
        value = {
            "adapter_id": "github:team",
            "source_type": "github",
            "idempotency_key": "key-1",
            "observations": observations,
        }
        value.update(overrides)
        return value

    def test_import_auth_validation_bounds_and_plain_node_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(work)
            try:
                pair = MutationPair(self, hubs, tokens)
                # Auth ladder with one adapter per accepted caller: operator
                # and admin import, plain node skips the body and gets 403,
                # revoked/bogus/missing get 401 and the reserved id gets 403.
                for who, expected in (
                    ("admin", 200),
                    ("node-a", 200),
                    ("node-b", 403),
                    ("revoked", 401),
                    ("reserved", 403),
                    ("bogus", 401),
                    ("none", 401),
                ):
                    body = self.batch(
                        [
                            self.observation(
                                external_key=f"owner/repo#{who}",
                                title=f"Auth {who}",
                            )
                        ],
                        adapter_id=f"github:auth-{who}",
                        idempotency_key=f"auth-{who}",
                    )
                    response, _ = pair.compare("POST", "/work/imports", who, body)
                    self.assertEqual(response.status, expected, who)
                # Plain node/body-skip behavior holds even for malformed JSON
                # and bodies over the normal 256 KiB bound; operator/admin
                # still parse their bodies. Reserved/bogus/missing auth checks
                # happen before any body handling.
                for who, expected in (
                    ("node-b", 403),
                    ("reserved", 403),
                    ("revoked", 401),
                    ("bogus", 401),
                    ("none", 401),
                ):
                    response, _ = pair.compare("POST", "/work/imports", who, raw=b"x" * 262145)
                    self.assertEqual(response.status, expected, who)
                for who in ("admin", "node-a"):
                    response, _ = pair.compare("POST", "/work/imports", who, raw=b"x" * 262145)
                    self.assertEqual(response.status, 400, who)
                # Queries are ignored by imports (token is still refused by
                # the front), and both normalized import tails keep native
                # parity with Python's raw-path body bound.
                response, _ = pair.compare(
                    "POST",
                    "/work/imports?ignored=1",
                    "admin",
                    self.batch([], adapter_id="github:query"),
                )
                self.assertEqual(response.status, 200)
                for path in ("/work/imports/", "/work//imports"):
                    response, _ = pair.compare(
                        "POST",
                        path,
                        "admin",
                        self.batch([], adapter_id="github:tail"),
                    )
                    self.assertEqual(response.status, 200, path)
                    padded = json.dumps(self.batch([], adapter_id="github:tail-pad")).encode()
                    padded += b" " * (262145 - len(padded))
                    response, _ = pair.compare("POST", path, "admin", raw=padded)
                    self.assertEqual(response.status, 413, path)

                before = pair.snapshot()
                valid_obs = self.observation()
                invalid_bodies = [
                    {},
                    {"adapter_id": "github:team"},
                    self.batch([], extra=1),
                    self.batch([], adapter_id="bad"),
                    self.batch([], adapter_id="github:"),
                    self.batch([], adapter_id="brigade:team"),
                    self.batch([], adapter_id="github:bad space"),
                    self.batch([], adapter_id="github:" + "a" * 241),
                    self.batch([], adapter_id="github:" + "a" * 249),
                    self.batch([], adapter_id=0),
                    self.batch([], adapter_id=True),
                    self.batch([], adapter_id="/home/alice/adapter"),  # content-guard: allow home-path
                    self.batch([], source_type="gitlab"),
                    self.batch([], source_type=None),
                    self.batch([], idempotency_key=""),
                    self.batch([], idempotency_key="k" * 257),
                    self.batch([], idempotency_key="/home/alice/key"),  # content-guard: allow home-path
                    self.batch(None),
                    self.batch("x"),
                    self.batch([valid_obs] * 501),
                    self.batch([1]),
                    self.batch([{"external_key": "k"}]),
                    self.batch([self.observation(extra=1)]),
                    self.batch([self.observation(title=1)]),
                    self.batch([self.observation(title="t" * 241)]),
                    self.batch([self.observation(title="line\nbreak")]),
                    self.batch([self.observation(description="")]),
                    self.batch([self.observation(description="d" * 8001)]),
                    self.batch([self.observation(description=1)]),
                    self.batch([self.observation(description="token: " + "a" * 16)]),
                    self.batch([self.observation(external_key="")]),
                    self.batch([self.observation(external_key="k" * 257)]),
                    self.batch([self.observation(external_key="/home/alice/x")]),  # content-guard: allow home-path
                    self.batch([self.observation(link_type="url")]),
                    self.batch([self.observation(link_type=1)]),
                    self.batch(
                        [
                            self.observation(
                                link_type="brigade",
                                source_policy="label-removed",
                            )
                        ]
                    ),
                    self.batch([self.observation(source_policy="stale")]),
                    self.batch([self.observation(source_policy=1)]),
                    self.batch([self.observation(acceptance="x")]),
                    self.batch([self.observation(acceptance=["x"] * 21)]),
                    self.batch([self.observation(acceptance=[""])]),
                    self.batch([self.observation(acceptance=[1])]),
                    self.batch([self.observation(acceptance=["a\nb"])]),
                    self.batch([self.observation(stale="no")]),
                    self.batch([self.observation(stale=1)]),
                    self.batch([self.observation(proposed_status="open")]),
                    self.batch([self.observation(proposed_status=True)]),
                    self.batch([self.observation(priority="")]),
                    self.batch([self.observation(priority="p" * 65)]),
                    self.batch([self.observation(priority="/home/alice/p")]),  # content-guard: allow home-path
                    self.batch([self.observation(external_state="s" * 65)]),
                    self.batch([self.observation(external_updated_at="")]),
                    self.batch([self.observation(external_updated_at="t" * 65)]),
                    self.batch([self.observation(url="http://example.com/x")]),
                    self.batch([self.observation(url="https://")]),
                    self.batch([self.observation(url="https://user@example.com/x")]),
                    self.batch([self.observation(url="https://example.com:65536/x")]),
                    self.batch([self.observation(url="https://example.com/" + "a" * 2048)]),
                    self.batch([self.observation(url=1)]),
                    self.batch([self.observation(display_ref="")]),
                    self.batch([self.observation(display_ref="r" * 257)]),
                    self.batch([self.observation(dependencies="x")]),
                    self.batch(
                        [self.observation(dependencies=[{"type": "blocks", "id": f"x{index}"} for index in range(51)])]
                    ),
                    self.batch([self.observation(dependencies=[1])]),
                    self.batch([self.observation(dependencies=[{"type": "blocks"}])]),
                    self.batch([self.observation(dependencies=[{"type": "t" * 129, "id": "x"}])]),
                    self.batch([self.observation(dependencies=[{"type": "x", "id": ""}])]),
                    self.batch([self.observation(evidence_refs="x")]),
                    self.batch([self.observation(evidence_refs=["ref"] * 21)]),
                    self.batch([self.observation(evidence_refs=["bad ref"])]),
                    self.batch([self.observation(evidence_refs=[""])]),
                    self.batch([self.observation(evidence_refs=[1])]),
                ]
                for body in invalid_bodies:
                    pair.compare("POST", "/work/imports", "admin", body)
                self.assertEqual(pair.snapshot(), before)

                raw_cases = [
                    b"{",
                    b"[]",
                    b"null",
                    b'"x"',
                    b"1",
                    b"true",
                    b"",
                    b"[" * 33 + b"]" * 33,
                    b'{"observations": [' + b"0," * 1000 + b"0]}",
                    b'{"observations": [' + b"0," * 1001 + b"0]}",
                ]
                for raw in raw_cases:
                    pair.compare("POST", "/work/imports", "admin", raw=raw)
                for method, path, headers, raw_body, expected_status in (
                    (
                        "POST",
                        "/work/imports",
                        None,
                        b"",
                        400,
                    ),
                    (
                        "POST",
                        "/work/imports",
                        ["Transfer-Encoding: chunked"],
                        b"2\r\n{}\r\n0\r\n\r\n",
                        400,
                    ),
                ):
                    responses = [
                        send_raw(
                            hub,
                            method,
                            path,
                            hub.admin_token,
                            headers=headers,
                            body=raw_body,
                        )
                        for hub in hubs
                    ]
                    for response in responses:
                        self.assertEqual(response.status, expected_status)
                    self.assertEqual(responses[0].body, responses[1].body)
                    for header in ("content-type", "cache-control", "referrer-policy"):
                        self.assertEqual(
                            responses[0].headers.get(header),
                            responses[1].headers.get(header),
                        )

                # Imports accept bodies between 256 KiB and 5 MiB, and the
                # 5 MiB body bound is exact for the canonical path.
                base = json.dumps(self.batch([], adapter_id="github:padding")).encode()
                for size, expected in (
                    (300000, 200),
                    (5242880, 200),
                    (5242881, 413),
                ):
                    raw = base + b" " * (size - len(base))
                    response, _ = pair.compare("POST", "/work/imports", "admin", raw=raw)
                    self.assertEqual(response.status, expected, size)
                pair.compare(
                    "POST",
                    "/work/imports",
                    "node-b",
                    raw=base + b" " * (5242881 - len(base)),
                )
                pair.snapshot()
            finally:
                self.stop(hubs)

    def test_import_lifecycle_revisions_refusals_and_receipts_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(work)
            try:
                pair = MutationPair(self, hubs, tokens)
                # Operator-owned adapter: admin cannot claim it once node-a
                # owns it, and node-b plain gets the operator refusal.
                owner_batch = self.batch(
                    [
                        self.observation(
                            external_key="owner/repo#10",
                            title="Operator import",
                            description="from operator",
                            acceptance=["done", "café"],
                            external_state="open",
                            url="https://github.com/owner/repo/pull/10",
                            display_ref="#10",
                            proposed_status="completed",
                            priority="high",
                            dependencies=[
                                {"type": "blocks", "id": "owner/repo#11"},
                            ],
                            evidence_refs=["ref-1", "ref-2"],
                        ),
                        self.observation(
                            external_key="owner/repo#12",
                            title="Refused missing revision",
                            external_updated_at=None,
                        ),
                        self.observation(
                            external_key="owner/repo#8",
                            title="Operator-managed",
                        ),
                    ],
                    adapter_id="github:node-a-team",
                    idempotency_key="life-1",
                )
                # Remove the missing-revision key entirely rather than JSON null.
                del owner_batch["observations"][1]["external_updated_at"]
                response, first = pair.compare("POST", "/work/imports", "node-a", owner_batch)
                self.assertEqual(response.status, 200)
                self.assertEqual(first["created"], 1)
                self.assertEqual(first["refused"], 2)
                self.assertEqual(
                    [detail["reason"] for detail in first["refused_details"]],
                    [
                        "source-revision-missing",
                        "operator-managed-identity",
                    ],
                )
                # wl-02-imported's github link has no adapter owner, so its
                # observation is refused as operator-managed. A missing-revision
                # sibling is refused per identity and valid siblings still import.
                snap_one = pair.snapshot()
                # Replay same key and payload returns stored counts, clears
                # refused_details, and marks receipt-eligible items.
                response, replay = pair.compare("POST", "/work/imports", "node-a", owner_batch)
                self.assertEqual(response.status, 200)
                self.assertEqual(replay["created"], 1)
                self.assertEqual(replay["updated"], 0)
                self.assertEqual(replay["unchanged"], 0)
                self.assertEqual(replay["refused"], 2)
                self.assertEqual(replay["refused_details"], [])
                self.assertEqual(replay["items"], first["items"])
                self.assertTrue(first["items"][0]["eligible"])
                self.assertFalse(first["items"][1]["eligible"])
                self.assertEqual(pair.snapshot(), snap_one)
                # Same key with changed payload conflicts and writes nothing.
                changed_payload = {
                    **owner_batch,
                    "observations": [
                        {**owner_batch["observations"][0], "title": "Other title"},
                    ],
                }
                response, parsed = pair.compare("POST", "/work/imports", "node-a", changed_payload)
                self.assertEqual(response.status, 409)
                self.assertEqual(parsed["code"], "import-conflict")
                self.assertEqual(pair.snapshot(), snap_one)

                # The cursor owner fences the adapter namespace.
                response, parsed = pair.compare(
                    "POST",
                    "/work/imports",
                    "admin",
                    self.batch(
                        [self.observation(external_key="owner/repo#99")],
                        adapter_id="github:node-a-team",
                        idempotency_key="admin-cross",
                    ),
                )
                self.assertEqual(response.status, 403)
                self.assertEqual(parsed["code"], "adapter-owner-mismatch")
                response, parsed = pair.compare(
                    "POST",
                    "/work/imports",
                    "node-a",
                    self.batch(
                        [self.observation(external_key="owner/repo#100")],
                        adapter_id="github:node-a-team",
                        idempotency_key="owner-cross",
                    ),
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["created"], 1)

                # Revision gating: unchanged observations touch synced_at only;
                # newer revisions update links and titles; equal-revision stale
                # tombstones move live links to stale; same-revision changed
                # payloads are refused while preserving sibling imports.
                unchanged_batch = self.batch(
                    [
                        self.observation(
                            external_key="owner/repo#10",
                            title="Operator import",
                            description="from operator",
                            acceptance=["done", "café"],
                            external_state="open",
                            url="https://github.com/owner/repo/pull/10",
                            display_ref="#10",
                            proposed_status="completed",
                            priority="high",
                            dependencies=[
                                {"type": "blocks", "id": "owner/repo#11"},
                            ],
                            evidence_refs=["ref-1", "ref-2"],
                        )
                    ],
                    adapter_id="github:node-a-team",
                    idempotency_key="life-unchanged",
                )
                response, parsed = pair.compare("POST", "/work/imports", "node-a", unchanged_batch)
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["unchanged"], 1)
                self.assertEqual(parsed["created"], 0)
                self.assertEqual(parsed["updated"], 0)

                update_batch = self.batch(
                    [
                        self.observation(
                            external_key="owner/repo#10",
                            title="Updated title",
                            description="new description",
                            acceptance=["done"],
                            external_state="closed",
                            url="https://github.com/owner/repo/pull/10",
                            display_ref="#10-new",
                            external_updated_at="2026-01-01T00:00:01+00:00",
                            priority="low",
                        ),
                        self.observation(
                            external_key="owner/repo#10",
                            title="Equal revision changed",
                            description="not applied",
                            external_updated_at="2026-01-01T00:00:01+00:00",
                        ),
                        self.observation(
                            external_key="owner/repo#10",
                            title="Older revision",
                            external_updated_at="2025-12-31T23:59:59+00:00",
                        ),
                    ],
                    adapter_id="github:node-a-team",
                    idempotency_key="life-update",
                )
                response, parsed = pair.compare("POST", "/work/imports", "node-a", update_batch)
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["updated"], 1)
                self.assertEqual(parsed["refused"], 2)
                self.assertEqual(
                    [detail["reason"] for detail in parsed["refused_details"]],
                    [
                        "source-revision-not-advanced",
                        "source-revision-stale",
                    ],
                )
                snap_update = pair.snapshot()
                # Stale tombstone at the same revision succeeds when it is the
                # only one-way change and preserves external_state.
                stale_batch = self.batch(
                    [
                        self.observation(
                            external_key="owner/repo#10",
                            title="Updated title",
                            description="new description",
                            acceptance=["done"],
                            external_state=None,
                            url="https://github.com/owner/repo/pull/10",
                            display_ref="#10-new",
                            external_updated_at="2026-01-01T00:00:01+00:00",
                            priority="low",
                            stale=True,
                        )
                    ],
                    adapter_id="github:node-a-team",
                    idempotency_key="life-stale",
                )
                response, parsed = pair.compare("POST", "/work/imports", "node-a", stale_batch)
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["updated"], 1)
                self.assertNotEqual(pair.snapshot(), snap_update)

                # Refusal details cap at 20 while the refused count is exact.
                many_refused = self.batch(
                    [
                        self.observation(
                            external_key=f"owner/repo#9{index:02d}",
                            title=f"Missing {index}",
                        )
                        for index in range(25)
                    ],
                    adapter_id="github:node-a-team",
                    idempotency_key="many-refused",
                )
                for observation in many_refused["observations"]:
                    observation.pop("external_updated_at")
                response, parsed = pair.compare("POST", "/work/imports", "node-a", many_refused)
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["refused"], 25)
                self.assertEqual(len(parsed["refused_details"]), 20)
                self.assertEqual(parsed["created"], 0)

                # Identity conflict with another adapter refuses only that
                # identity; sibling imports continue.
                response, _ = pair.compare(
                    "POST",
                    "/work/imports",
                    "admin",
                    self.batch(
                        [self.observation(external_key="owner/repo#200", title="Original")],
                        adapter_id="github:other",
                        idempotency_key="other-1",
                    ),
                )
                self.assertEqual(response.status, 200)
                response, parsed = pair.compare(
                    "POST",
                    "/work/imports",
                    "node-a",
                    self.batch(
                        [
                            self.observation(
                                external_key="owner/repo#200",
                                title="Cross adapter",
                                external_updated_at="2026-01-01T00:00:02+00:00",
                            ),
                            self.observation(
                                external_key="owner/repo#201",
                                title="Fresh sibling",
                            ),
                        ],
                        adapter_id="github:node-a-team",
                        idempotency_key="cross-identity",
                    ),
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["created"], 1)
                self.assertEqual(parsed["refused"], 1)
                self.assertEqual(
                    parsed["refused_details"][0]["reason"],
                    "adapter-identity-conflict",
                )
                # A link whose owner node differs from the cursor owner is
                # refused per identity while sibling observations still import.
                for hub in hubs:
                    conn = sqlite3.connect(Path(hub.state_dir) / "hub.db")
                    try:
                        conn.execute(
                            "UPDATE work_links SET owner_node='node-b' "
                            "WHERE link_type='github' AND external_key='owner/repo#201'"
                        )
                        conn.commit()
                    finally:
                        conn.close()
                response, parsed = pair.compare(
                    "POST",
                    "/work/imports",
                    "node-a",
                    self.batch(
                        [
                            self.observation(
                                external_key="owner/repo#201",
                                title="Wrong owner node",
                                external_updated_at="2026-01-01T00:00:03+00:00",
                            ),
                            self.observation(
                                external_key="owner/repo#202",
                                title="Sibling after owner mismatch",
                            ),
                        ],
                        adapter_id="github:node-a-team",
                        idempotency_key="owner-node-mismatch",
                    ),
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["created"], 1)
                self.assertEqual(parsed["refused"], 1)
                self.assertEqual(parsed["refused_details"][0]["reason"], "owner-node-mismatch")
                pair.snapshot()
            finally:
                self.stop(hubs)

    def test_import_brigade_receipts_and_corrupt_stored_links_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tokens, hubs = self.run_fixture(work)
            try:
                pair = MutationPair(self, hubs, tokens)
                brigade_batch = self.batch(
                    [
                        self.observation(
                            link_type="brigade",
                            external_key="brigade-1",
                            title="Brigade import",
                        )
                    ],
                    adapter_id="brigade:team",
                    source_type="brigade",
                    idempotency_key="brigade-key",
                )
                response, parsed = pair.compare("POST", "/work/imports", "admin", brigade_batch)
                self.assertEqual(response.status, 200)
                self.assertEqual(parsed["created"], 1)
                # Legacy raw-hash receipt rows decode as ineligible, while
                # malformed receipts fall back to the raw fingerprint string.
                stored_receipt = None
                for hub in hubs:
                    conn = sqlite3.connect(Path(hub.state_dir) / "hub.db")
                    try:
                        stored = conn.execute(
                            "SELECT fingerprint FROM work_import_keys WHERE adapter_id='brigade:team' "
                            "AND idempotency_key='brigade-key'"
                        ).fetchone()[0]
                        stored_receipt = json.loads(stored)
                        conn.execute(
                            "UPDATE work_import_keys SET fingerprint=? WHERE adapter_id='brigade:team' "
                            "AND idempotency_key='brigade-key'",
                            (stored_receipt["fingerprint"],),
                        )
                        conn.commit()
                    finally:
                        conn.close()
                response, replay = pair.compare("POST", "/work/imports", "admin", brigade_batch)
                self.assertEqual(response.status, 200)
                self.assertFalse(replay["items"][0]["eligible"])
                # Corrupt stored source acceptance JSON maps to Python's
                # field-bound ValueError path rather than a 500.
                for hub in hubs:
                    conn = sqlite3.connect(Path(hub.state_dir) / "hub.db")
                    try:
                        conn.execute(
                            "UPDATE work_links SET source_acceptance_json='[' "
                            "WHERE link_type='brigade' AND external_key='brigade-1'"
                        )
                        conn.commit()
                    finally:
                        conn.close()
                response, parsed = pair.compare(
                    "POST",
                    "/work/imports",
                    "admin",
                    self.batch(
                        [
                            self.observation(
                                link_type="brigade",
                                external_key="brigade-1",
                                title="Brigade import",
                            )
                        ],
                        adapter_id="brigade:team",
                        source_type="brigade",
                        idempotency_key="brigade-corrupt",
                    ),
                )
                self.assertEqual(response.status, 400)
                self.assertEqual(parsed["code"], "field-bound")
                self.assertEqual(parsed["error"], "request field is out of bounds")
            finally:
                self.stop(hubs)


if __name__ == "__main__":
    unittest.main()
