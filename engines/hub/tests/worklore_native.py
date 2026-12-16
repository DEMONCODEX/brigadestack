"""Native Worklore GET reads preserve Python bytes for the ported routes."""

import hashlib
import http.client
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote, urlsplit

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "registry/skills/verify-brigade"))
sys.path.insert(0, str(ROOT / "src"))
import hub_contract as hc  # noqa: E402

from brigade import fleet_hub, worklore_campaigns, worklore_edges  # noqa: E402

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
):
    conn.execute(
        "INSERT INTO work_links (link_id, work_id, link_type, external_key, display_ref, url, "
        "external_state, external_updated_at, source_policy, source_acceptance_json, synced_at, "
        "stale_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            link_id,
            work_id,
            link_type,
            external_key or f"key-{link_id}",
            display_ref or f"ref-{link_id}",
            url,
            external_state,
            external_updated_at,
            source_policy,
            json.dumps(source_acceptance or []),
            synced_at or iso(1),
            stale_at,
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


def send(hub, method, path, token=None, body=None, headers=None):
    origin = urlsplit(hub.url)
    connection = http.client.HTTPConnection(origin.hostname, origin.port, timeout=30)
    try:
        request_headers = {"Content-Type": "application/json"}
        if token is not None:
            request_headers["Authorization"] = "Bearer " + token
        if headers:
            request_headers.update(headers)
        connection.request(
            method,
            path,
            body=json.dumps(body).encode() if body is not None else None,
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


if __name__ == "__main__":
    unittest.main()
