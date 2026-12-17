"""Managed Rust schema handoff: skip Python init_db only for a verified v51 file."""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import re
import runpy
import sqlite3
from pathlib import Path

import pytest

from brigade import fleet_hub, fleet_hub_startup

UPGRADE_FIXTURES = Path(__file__).resolve().parents[1] / "engines/hub/schema/upgrade-fixtures"
HOST = "127.0.0.1"
TOKEN = "fixture-admin-token"
WRITE = re.compile(
    r"^\s*(?:CREATE|ALTER|DROP|BEGIN|INSERT|UPDATE|DELETE|REPLACE)\b|^\s*PRAGMA\s+journal_mode\s*=",
    re.I,
)


def _managed(monkeypatch: pytest.MonkeyPatch, key: str = "start-key") -> None:
    monkeypatch.setenv("BRIGADE_HUB_SCHEMA_OWNER", "rust")
    monkeypatch.setenv("BRIGADE_HUB_MANAGED_LOOPBACK", key)
    monkeypatch.setenv("BRIGADE_HUB_UPSTREAM_KEY", key)


def _trace_connect(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    statements: list[str] = []
    real_connect = sqlite3.connect

    def traced(*args, **kwargs):
        conn = real_connect(*args, **kwargs)
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(sqlite3, "connect", traced)
    return statements


def _canonical(path: Path) -> Path:
    fleet_hub.init_db(path).close()
    return path


def _schema_objects(path: Path) -> list[tuple]:
    with closing(sqlite3.connect(path)) as conn:
        return conn.execute(
            "SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name"
        ).fetchall()


def test_managed_handoff_skips_init_db_and_writes_nothing_on_canonical_v51(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _canonical(tmp_path / "hub.db")
    with closing(sqlite3.connect(path)) as conn:
        before_schema_version = conn.execute("PRAGMA schema_version").fetchone()[0]
    before_objects = _schema_objects(path)
    _managed(monkeypatch)

    def forbidden_init_db(*_args, **_kwargs):
        raise AssertionError("managed Rust handoff must not call Python init_db for current v51")

    monkeypatch.setattr(fleet_hub, "init_db", forbidden_init_db)
    statements = _trace_connect(monkeypatch)
    server = fleet_hub.make_server(HOST, 0, path, TOKEN)
    try:
        assert statements, "expected read-only schema verification queries"
        writes = [statement for statement in statements if WRITE.match(statement)]
        assert writes == [], f"managed Python startup wrote on canonical v51: {writes}"
    finally:
        server.server_close()
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("PRAGMA schema_version").fetchone()[0] == before_schema_version
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert conn.execute("PRAGMA user_version").fetchone()[0] == fleet_hub.SCHEMA_VERSION
    assert _schema_objects(path) == before_objects


def test_managed_handoff_no_write_with_recent_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _canonical(tmp_path / "hub.db")
    now = datetime.now(timezone.utc).isoformat()
    with closing(sqlite3.connect(path)) as conn:
        conn.execute(
            "INSERT INTO fleet_messages "
            "(sender,recipient,subject,body,priority,client_id,payload_hash,created_at,received_at) "
            "VALUES ('node-a','node-b','recent','body','normal','recent-1','hash',?,?)",
            (now, now),
        )
        conn.commit()
    _managed(monkeypatch)

    def forbidden_init_db(*_args, **_kwargs):
        raise AssertionError("managed Rust handoff must not call Python init_db for current v51")

    monkeypatch.setattr(fleet_hub, "init_db", forbidden_init_db)
    statements = _trace_connect(monkeypatch)
    server = fleet_hub.make_server(HOST, 0, path, TOKEN)
    try:
        writes = [statement for statement in statements if WRITE.match(statement)]
        assert writes == [], f"no-op startup retention wrote on current data: {writes}"
    finally:
        server.server_close()
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM fleet_messages").fetchone()[0] == 1


def test_managed_handoff_requires_the_managed_loopback_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _canonical(tmp_path / "hub.db")
    calls = []
    real_init_db = fleet_hub.init_db

    def tracking_init_db(*args, **kwargs):
        calls.append(args)
        return real_init_db(*args, **kwargs)

    monkeypatch.setattr(fleet_hub, "init_db", tracking_init_db)
    # A bare ambient schema-owner variable cannot make standalone Python skip.
    monkeypatch.setenv("BRIGADE_HUB_SCHEMA_OWNER", "rust")
    monkeypatch.delenv("BRIGADE_HUB_MANAGED_LOOPBACK", raising=False)
    monkeypatch.delenv("BRIGADE_HUB_UPSTREAM_KEY", raising=False)
    assert not fleet_hub_startup._rust_owns_schema()
    server = fleet_hub.make_server(HOST, 0, path, TOKEN)
    try:
        assert len(calls) == 1
    finally:
        server.server_close()
    # A mismatched managed key is also refused.
    monkeypatch.setenv("BRIGADE_HUB_MANAGED_LOOPBACK", "one")
    monkeypatch.setenv("BRIGADE_HUB_UPSTREAM_KEY", "two")
    assert not fleet_hub_startup._rust_owns_schema()


def test_managed_handoff_repairs_missing_additive_columns_via_init_db_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _canonical(tmp_path / "hub.db")
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("ALTER TABLE events DROP COLUMN context")
        conn.execute("DROP INDEX events_node_received")
        conn.commit()
    _managed(monkeypatch)
    calls = []
    real_init_db = fleet_hub.init_db

    def tracking_init_db(*args, **kwargs):
        calls.append(args)
        return real_init_db(*args, **kwargs)

    monkeypatch.setattr(fleet_hub, "init_db", tracking_init_db)
    server = fleet_hub.make_server(HOST, 0, path, TOKEN)
    try:
        assert len(calls) == 1, "handoff verification must fall back to init_db for missing additive repairs"
    finally:
        server.server_close()
    with closing(sqlite3.connect(path)) as conn:
        columns = [row[1] for row in conn.execute("PRAGMA table_info(events)")]
        assert "context" in columns
        assert conn.execute("PRAGMA user_version").fetchone()[0] == fleet_hub.SCHEMA_VERSION
        assert not fleet_hub._missing_additive_columns(conn)
        assert (
            conn.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name='events_node_received'").fetchone()
            is not None
        )


def test_managed_handoff_migrates_legacy_database_via_init_db_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "hub.db"
    with closing(sqlite3.connect(path)) as conn:
        conn.executescript((UPGRADE_FIXTURES / "schema-45.sql").read_text(encoding="utf-8"))
    _managed(monkeypatch)
    calls = []
    real_init_db = fleet_hub.init_db

    def tracking_init_db(*args, **kwargs):
        calls.append(args)
        return real_init_db(*args, **kwargs)

    monkeypatch.setattr(fleet_hub, "init_db", tracking_init_db)
    server = fleet_hub.make_server(HOST, 0, path, TOKEN)
    try:
        assert len(calls) == 1, "legacy migration must still run before serving"
    finally:
        server.server_close()
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == fleet_hub.SCHEMA_VERSION
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert not fleet_hub._missing_additive_columns(conn)


def test_managed_handoff_accepts_rust_created_lazy_optional_families(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lockstep = runpy.run_path(
        str(Path(__file__).resolve().parents[1] / "engines/hub/schema/lockstep.py")
    )
    recorded = json.loads(lockstep["LAZY_CONTRACT"].read_text(encoding="utf-8"))
    path = _canonical(tmp_path / "hub.db")
    with closing(sqlite3.connect(path)) as conn:
        for spec in recorded["families"].values():
            lockstep["_apply_lazy_spec"](conn, spec)
        conn.commit()
        before_schema_version = conn.execute("PRAGMA schema_version").fetchone()[0]
    before_objects = _schema_objects(path)
    _managed(monkeypatch)

    def forbidden_init_db(*_args, **_kwargs):
        raise AssertionError("managed Rust handoff must not call Python init_db with lazy optional families")

    monkeypatch.setattr(fleet_hub, "init_db", forbidden_init_db)
    statements = _trace_connect(monkeypatch)
    server = fleet_hub.make_server(HOST, 0, path, TOKEN)
    try:
        writes = [statement for statement in statements if WRITE.match(statement)]
        assert writes == [], f"managed Python startup rewrote lazy optional families: {writes}"
    finally:
        server.server_close()
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("PRAGMA schema_version").fetchone()[0] == before_schema_version
        assert conn.execute("PRAGMA user_version").fetchone()[0] == fleet_hub.SCHEMA_VERSION
        names = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_schema WHERE type IN ('table', 'trigger')"
            )
        }
        assert {
            "work_edges",
            "fleet_mcp_reports",
            "fleet_model_inventory_observations",
            "fleet_model_inventory_projections",
            "fleet_model_inventory_aliases",
            "fleet_skill_reports",
            "fleet_skill_review_drafts",
            "fleet_skill_review_events",
            "fleet_project_boards",
            "fleet_node_projects",
            "fleet_node_project_snapshots",
            "fleet_t3_observations",
            "fleet_policy_migration",
            "fleet_policy_guard_model_policy_insert",
        } <= names
    assert _schema_objects(path) == before_objects


def test_managed_handoff_still_applies_startup_retention(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _canonical(tmp_path / "hub.db")
    old = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
    with closing(sqlite3.connect(path)) as conn:
        conn.execute(
            "INSERT INTO fleet_messages "
            "(sender,recipient,subject,body,priority,client_id,payload_hash,created_at,received_at) "
            "VALUES ('node-a','node-b','old','body','normal','old-1','hash',?,?)",
            (old, old),
        )
        conn.commit()
    _managed(monkeypatch)

    def forbidden_init_db(*_args, **_kwargs):
        raise AssertionError("managed Rust handoff must not call Python init_db for current v51")

    monkeypatch.setattr(fleet_hub, "init_db", forbidden_init_db)
    server = fleet_hub.make_server(HOST, 0, path, TOKEN)
    try:
        pass
    finally:
        server.server_close()
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM fleet_messages").fetchone()[0] == 0
