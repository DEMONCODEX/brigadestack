"""Managed Rust schema handoff for proxied lazy optional families."""

from __future__ import annotations

import json
import runpy
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from brigade import (
    fleet_hub,
    fleet_hub_schema_handoff as handoff,
    fleet_hub_upstream,
    fleet_mcp_inventory,
    fleet_model_inventory,
    fleet_node_projects,
    fleet_policy_migration,
    fleet_project_board,
    fleet_skills_review,
    fleet_t3_health,
    worklore_edges,
)

GUARD_TRIGGERS = tuple(
    f"fleet_policy_guard_{table}_{event.lower()}"
    for table, events in fleet_policy_migration._GUARD_TABLES
    for event in events
)
FAMILIES = {
    "fleet_mcp_reports": (
        fleet_mcp_inventory.ensure_schema,
        ("fleet_mcp_reports",),
        (),
        (),
    ),
    "fleet_skills_review": (
        fleet_skills_review.ensure_schema,
        ("fleet_skill_reports", "fleet_skill_review_drafts", "fleet_skill_review_events"),
        (),
        (),
    ),
    "fleet_project_boards": (
        fleet_project_board.ensure_schema,
        ("fleet_project_boards",),
        (),
        (),
    ),
    "fleet_node_projects": (
        fleet_node_projects.ensure_schema,
        ("fleet_node_projects", "fleet_node_project_snapshots"),
        ("fleet_node_projects_repo",),
        (),
    ),
    "fleet_t3_observations": (
        fleet_t3_health.ensure_schema,
        ("fleet_t3_observations",),
        (),
        (),
    ),
    "fleet_policy_migration": (
        fleet_policy_migration.ensure_schema,
        ("fleet_policy_migration",),
        (),
        GUARD_TRIGGERS,
    ),
    "work_edges": (
        worklore_edges.ensure_schema,
        ("work_edges",),
        ("work_edges_target",),
        (),
    ),
    "fleet_model_inventory": (
        fleet_model_inventory.ensure_schema,
        (
            "fleet_model_inventory_observations",
            "fleet_model_inventory_projections",
            "fleet_model_inventory_aliases",
        ),
        ("idx_fmi_obs_coverage",),
        (),
    ),
}
WRITE = {"CREATE", "ALTER", "DROP"}


class _Headers:
    def __init__(self, values: dict[str, list[str]]) -> None:
        self.values = values

    def get_all(self, name: str, failobj=None):
        return self.values.get(name, [] if failobj is None else failobj)


class _Server:
    def rekey_upstream_request(self, *_args) -> None:
        pass


class _Handler:
    def __init__(self, values: dict[str, list[str]]) -> None:
        self.headers = _Headers(values)
        self.server = _Server()
        self.client_address = ("127.0.0.1", 12345)
        self.request = None
        self.errors: list[tuple[int, str]] = []

    def send_error(self, status: int, message: str) -> None:
        self.errors.append((status, message))


def _managed(monkeypatch: pytest.MonkeyPatch, key: str = "managed-key") -> None:
    monkeypatch.setenv("BRIGADE_HUB_SCHEMA_OWNER", "rust")
    monkeypatch.setenv("BRIGADE_HUB_MANAGED_LOOPBACK", key)
    monkeypatch.setenv("BRIGADE_HUB_UPSTREAM_KEY", key)


def _authorize(
    monkeypatch: pytest.MonkeyPatch,
    ensured: str | None = None,
    *,
    key: str | None = "managed-key",
) -> _Handler:
    headers = {"X-Brigade-Client-Address": ["127.0.0.1"]}
    if key is not None:
        headers["X-Brigade-Upstream-Key"] = [key]
    if ensured is not None:
        headers["X-Brigade-Schema-Ensured"] = [ensured]
    handler = _Handler(headers)
    assert fleet_hub_upstream.authorize(handler)
    return handler


def _trace(conn: sqlite3.Connection) -> list[str]:
    statements: list[str] = []
    conn.set_trace_callback(statements.append)
    return statements


def _ddl(statements: list[str]) -> list[str]:
    writes = []
    for statement in statements:
        words = statement.lstrip().split(None, 1)
        if words and words[0].upper() in WRITE:
            writes.append(statement)
    return writes


def _objects(conn: sqlite3.Connection) -> set[tuple[str, str]]:
    return {
        (str(kind), str(name))
        for kind, name in conn.execute("SELECT type, name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'")
    }


def _fresh(path: Path) -> None:
    fleet_hub.init_db(path).close()


def _apply_family(path: Path, family: str) -> None:
    """Apply the reviewed Rust lazy DDL to set up the post-ensure state."""
    lockstep = runpy.run_path(str(Path(__file__).resolve().parents[1] / "engines/hub/schema/lockstep.py"))
    spec = json.loads(lockstep["LAZY_CONTRACT"].read_text(encoding="utf-8"))["families"][family]
    with closing(sqlite3.connect(path)) as conn:
        lockstep["_apply_lazy_spec"](conn, spec)
        conn.commit()


def test_managed_header_requires_the_verified_managed_handshake(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Standalone Python ignores the header completely, even if a client forges it.
    monkeypatch.delenv("BRIGADE_HUB_SCHEMA_OWNER", raising=False)
    monkeypatch.delenv("BRIGADE_HUB_MANAGED_LOOPBACK", raising=False)
    monkeypatch.delenv("BRIGADE_HUB_UPSTREAM_KEY", raising=False)
    assert fleet_hub_upstream.authorize(
        _Handler(
            {
                "X-Brigade-Client-Address": ["127.0.0.1"],
                "X-Brigade-Schema-Ensured": ["fleet_mcp_reports"],
            }
        )
    )
    assert handoff.request_ensured() == frozenset()

    # A managed child accepts the mark only after the per-start key check.
    _managed(monkeypatch)
    handler = _Handler(
        {
            "X-Brigade-Client-Address": ["127.0.0.1"],
            "X-Brigade-Upstream-Key": ["wrong-key"],
            "X-Brigade-Schema-Ensured": ["fleet_mcp_reports"],
        }
    )
    assert not fleet_hub_upstream.authorize(handler)
    assert handler.errors == [(403, "upstream key required")]
    assert handoff.request_ensured() == frozenset()
    good = _authorize(monkeypatch, "fleet_mcp_reports, unknown_family")
    assert good.errors == []
    assert handoff.request_ensured() == frozenset({"fleet_mcp_reports"})

    # An ambient schema-owner variable with a mismatched managed key is not managed.
    monkeypatch.setenv("BRIGADE_HUB_MANAGED_LOOPBACK", "one")
    monkeypatch.setenv("BRIGADE_HUB_UPSTREAM_KEY", "two")
    assert not handoff.rust_owns_schema()
    _authorize(monkeypatch, "fleet_mcp_reports", key="two")
    assert handoff.request_ensured() == frozenset()


@pytest.mark.parametrize("family", sorted(FAMILIES))
def test_managed_front_mark_skips_python_ddl_for_every_lazy_family(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, family: str
) -> None:
    path = tmp_path / "hub.db"
    _fresh(path)
    ensure_schema, tables, indexes, triggers = FAMILIES[family]
    _managed(monkeypatch)
    _authorize(monkeypatch, family)
    expected = {
        *(("table", name) for name in tables),
        *(("index", name) for name in indexes),
        *(("trigger", name) for name in triggers),
    }
    with closing(sqlite3.connect(path)) as conn:
        assert not (expected & _objects(conn)), f"{family} unexpectedly present on fresh v51"
        # The managed header is only trusted when Rust actually ensured the
        # family: missing objects refuse instead of skipping or running DDL.
        statements = _trace(conn)
        with pytest.raises(sqlite3.OperationalError, match="did not ensure lazy family"):
            ensure_schema(conn)
        assert _ddl(statements) == [], f"{family} ran Python DDL before Rust ensured it"

    _apply_family(path, family)
    with closing(sqlite3.connect(path)) as managed:
        statements = _trace(managed)
        ensure_schema(managed)
        ensure_schema(managed)
        assert _ddl(statements) == [], f"{family} ran Python DDL under the Rust handoff: {statements}"
        assert expected <= _objects(managed)

    # Standalone --engine python keeps Python as the schema owner and creates
    # the family on first use.
    with monkeypatch.context() as standalone_env:
        standalone_env.delenv("BRIGADE_HUB_SCHEMA_OWNER", raising=False)
        standalone_env.delenv("BRIGADE_HUB_MANAGED_LOOPBACK", raising=False)
        standalone_env.delenv("BRIGADE_HUB_UPSTREAM_KEY", raising=False)
        standalone_path = tmp_path / "standalone.db"
        _fresh(standalone_path)
        with closing(sqlite3.connect(standalone_path)) as standalone:
            statements = _trace(standalone)
            ensure_schema(standalone)
            assert _ddl(statements), f"{family} skipped DDL for standalone Python"
            assert expected <= _objects(standalone)


def test_managed_request_without_mark_requests_rust_ensure_instead_of_python_ddl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "hub.db"
    _fresh(path)
    _managed(monkeypatch)
    # The managed child received no ensured mark for this request.
    _authorize(monkeypatch, None)
    with closing(sqlite3.connect(path)) as conn:
        statements = _trace(conn)
        with pytest.raises(handoff.RustSchemaRequired, match="fleet_mcp_reports"):
            fleet_mcp_inventory.ensure_schema(conn)
        assert _ddl(statements) == [], "managed Python must leave lazy DDL to the Rust writer"
        assert ("table", "fleet_mcp_reports") not in _objects(conn)

    # A mark for a different family does not authorize skipping this family.
    _authorize(monkeypatch, "work_edges")
    with closing(sqlite3.connect(path)) as conn:
        statements = _trace(conn)
        with pytest.raises(handoff.RustSchemaRequired, match="fleet_mcp_reports"):
            fleet_mcp_inventory.ensure_schema(conn)
        assert _ddl(statements) == []


def test_t3_managed_handoff_requires_the_legacy_memory_column_upgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "hub.db"
    _fresh(path)
    _managed(monkeypatch)
    _authorize(monkeypatch, "fleet_t3_observations")
    with closing(sqlite3.connect(path)) as conn:
        conn.execute(
            "CREATE TABLE fleet_t3_observations (node_id TEXT NOT NULL PRIMARY KEY, "
            "last_success_at TEXT, last_attempt_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
        )
        conn.commit()
        statements = _trace(conn)
        with pytest.raises(sqlite3.OperationalError, match="missing column fleet_t3_observations.memory_used"):
            fleet_t3_health.ensure_schema(conn)
        assert _ddl(statements) == []


def test_policy_migration_family_covers_guard_triggers_and_rejects_partial_handoff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "hub.db"
    _fresh(path)
    _managed(monkeypatch)
    _authorize(monkeypatch, "fleet_policy_migration")
    with closing(sqlite3.connect(path)) as conn:
        statements = _trace(conn)
        with pytest.raises(sqlite3.OperationalError, match="did not ensure lazy family"):
            fleet_policy_migration.ensure_schema(conn)
        assert _ddl(statements) == []


def test_python_handshake_family_list_matches_the_reviewed_catalog() -> None:
    lockstep = runpy.run_path(str(Path(__file__).resolve().parents[1] / "engines/hub/schema/lockstep.py"))
    recorded = json.loads(lockstep["LAZY_CONTRACT"].read_text(encoding="utf-8"))
    assert set(handoff.KNOWN_FAMILIES) == set(recorded["families"])
    assert set(FAMILIES) == set(recorded["families"])
