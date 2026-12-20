"""Keep Python schema changes coupled to the Rust hub's reviewed structure."""

from __future__ import annotations

from contextlib import closing
import re
import runpy
import sqlite3
from pathlib import Path

import pytest

from brigade import fleet_hub

LOCKSTEP = Path(__file__).resolve().parents[1] / "engines/hub/schema/lockstep.py"


def test_fresh_and_migrated_hub_schema_lockstep(tmp_path: Path) -> None:
    runpy.run_path(str(LOCKSTEP))["fixtures"](tmp_path)


def test_fresh_v51_sql_is_accepted_by_python_init_db_without_ddl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fresh_sql = (LOCKSTEP.parent / "fresh-v51.sql").read_text(encoding="utf-8")
    fresh_seed = (LOCKSTEP.parent / "fresh-v51-seed.sql").read_text(encoding="utf-8")
    path = tmp_path / "hub.db"
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(fresh_sql + "\n" + fresh_seed)
        conn.execute(f"PRAGMA user_version={fleet_hub.SCHEMA_VERSION}")
        conn.commit()
        before_schema = conn.execute("PRAGMA schema_version").fetchone()[0]
        before_objects = conn.execute(
            "SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name"
        ).fetchall()
        before_data = {
            table: conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
            for table in (
                "fleet_policy_meta",
                "fleet_policy_revisions",
                "fleet_quota_meta",
                "model_consumer_defaults",
                "model_roster_meta",
                "retired_models",
                "work_schema_meta",
            )
        }
        assert before_data == {
            "fleet_policy_meta": 1,
            "fleet_policy_revisions": 1,
            "fleet_quota_meta": 1,
            "model_consumer_defaults": 2,
            "model_roster_meta": 1,
            "retired_models": 2,
            "work_schema_meta": 1,
        }

    statements: list[str] = []
    real_connect = fleet_hub.sqlite3.connect

    def traced_connect(*args, **kwargs):
        connection = real_connect(*args, **kwargs)
        connection.set_trace_callback(statements.append)
        return connection

    with monkeypatch.context() as patch:
        patch.setattr(fleet_hub.sqlite3, "connect", traced_connect)
        with closing(fleet_hub.init_db(path)):
            pass
    writes = [
        statement
        for statement in statements
        if re.match(r"\s*(CREATE|ALTER|DROP|BEGIN|INSERT|UPDATE|DELETE|PRAGMA\s+journal_mode)\b", statement, re.I)
    ]
    assert writes == []
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert conn.execute("PRAGMA user_version").fetchone()[0] == fleet_hub.SCHEMA_VERSION
        assert conn.execute("PRAGMA schema_version").fetchone()[0] == before_schema
        assert (
            conn.execute(
                "SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name"
            ).fetchall()
            == before_objects
        )
        after_data = {table: conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0] for table in before_data}
        assert after_data == before_data


def test_fresh_seed_timestamps_use_the_substitutable_now_token(tmp_path: Path) -> None:
    # Rust fresh seeding replaces this exact SQLite expression with its own
    # clock's isoformat timestamp, so a --test-clock-file stamps the seeded
    # rows as Python's init_db would under hub_clock.py. A fractional-second
    # (%f) form here would stamp wall-clock time instead and break storage
    # parity for a Rust-created database. Its count must equal the timestamp
    # cells so the token never aliases a text literal.
    lockstep = runpy.run_path(str(LOCKSTEP))
    seed = (LOCKSTEP.parent / "fresh-v51-seed.sql").read_text(encoding="utf-8")
    token = lockstep["_NOW_SQL"]
    assert "%f" not in token
    conn = fleet_hub.init_db(tmp_path / "fresh.db")
    try:
        assert seed.count(token) == lockstep["timestamp_cell_count"](conn) == 8
    finally:
        conn.close()
    assert "INSERT INTO" in seed


def test_python_schema_bump_requires_rust_update(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lockstep = runpy.run_path(str(LOCKSTEP))
    monkeypatch.setattr(fleet_hub, "SCHEMA_VERSION", fleet_hub.SCHEMA_VERSION + 1)
    with pytest.raises(AssertionError, match="Python schema bump needs Rust review"):
        lockstep["fixtures"](tmp_path)


def test_added_column_requires_rust_update(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lockstep = runpy.run_path(str(LOCKSTEP))
    original = fleet_hub.init_db

    def added_column(path: Path) -> sqlite3.Connection:
        conn = original(path)
        conn.execute("ALTER TABLE events ADD COLUMN unexpected TEXT")
        conn.commit()
        return conn

    monkeypatch.setattr(fleet_hub, "init_db", added_column)
    with pytest.raises(AssertionError, match="schema drift: fresh.db"):
        lockstep["fixtures"](tmp_path)


def test_new_lazy_table_requires_optional_contract(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from brigade import fleet_mcp_inventory

    original = fleet_mcp_inventory.ensure_schema

    def new_lazy_table(conn: sqlite3.Connection) -> None:
        original(conn)
        conn.execute("CREATE TABLE IF NOT EXISTS future_lazy_feature (value TEXT)")

    monkeypatch.setattr(fleet_mcp_inventory, "ensure_schema", new_lazy_table)
    with pytest.raises(AssertionError, match="schema drift: lazy.db"):
        runpy.run_path(str(LOCKSTEP))["fixtures"](tmp_path)


def test_lazy_contract_matches_python_and_covers_every_optional_family() -> None:
    import json

    lockstep = runpy.run_path(str(LOCKSTEP))
    required = json.loads(lockstep["REQUIRED"].read_text(encoding="utf-8"))
    lockstep["check_lazy_contract"](required)
    recorded = json.loads(lockstep["LAZY_CONTRACT"].read_text(encoding="utf-8"))
    assert {"work_edges", "fleet_model_inventory", "fleet_policy_migration"} <= set(recorded["families"])
    spec = recorded["families"]["fleet_policy_migration"]
    assert sum(1 for obj in spec["objects"] if obj["kind"] == "trigger") == 12
    assert recorded["families"]["fleet_t3_observations"]["column_upgrades"][0]["column"] == "memory_used"


def test_lazy_ddl_drift_requires_regeneration(monkeypatch: pytest.MonkeyPatch) -> None:
    import json

    from brigade import fleet_mcp_inventory

    lockstep = runpy.run_path(str(LOCKSTEP))
    required = json.loads(lockstep["REQUIRED"].read_text(encoding="utf-8"))
    original = fleet_mcp_inventory.ensure_schema

    def changed(conn: sqlite3.Connection) -> None:
        original(conn)
        conn.execute("CREATE TABLE IF NOT EXISTS fleet_mcp_reports_extra (value TEXT)")

    monkeypatch.setattr(fleet_mcp_inventory, "ensure_schema", changed)
    with pytest.raises(AssertionError, match="lazy-v51.json drifted"):
        lockstep["check_lazy_contract"](required)


def test_lazy_contract_schema_survives_python_rollback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import json
    import re

    lockstep = runpy.run_path(str(LOCKSTEP))
    recorded = json.loads(lockstep["LAZY_CONTRACT"].read_text(encoding="utf-8"))
    path = tmp_path / "hub.db"
    conn = fleet_hub.init_db(path)
    try:
        for spec in recorded["families"].values():
            lockstep["_apply_lazy_spec"](conn, spec)
        conn.commit()
        before = lockstep["snapshot"](conn)
        schema_version = conn.execute("PRAGMA schema_version").fetchone()[0]
    finally:
        conn.close()
    # Standalone --engine python rollback opens the same file through init_db.
    statements: list[str] = []
    real_connect = fleet_hub.sqlite3.connect

    def traced_connect(*args, **kwargs):
        connection = real_connect(*args, **kwargs)
        connection.set_trace_callback(statements.append)
        return connection

    monkeypatch.setattr(fleet_hub.sqlite3, "connect", traced_connect)
    with closing(fleet_hub.init_db(path)) as reopened:
        after = lockstep["snapshot"](reopened)
        assert reopened.execute("PRAGMA schema_version").fetchone()[0] == schema_version
    writes = [
        statement
        for statement in statements
        if re.match(r"\s*(CREATE|ALTER|DROP|BEGIN|INSERT|UPDATE|DELETE)\b", statement, re.I)
    ]
    assert writes == [], writes
    assert after == before
    for name in (
        "work_edges",
        "fleet_model_inventory_observations",
        "fleet_mcp_reports",
        "fleet_skill_reports",
        "fleet_project_boards",
        "fleet_node_projects",
        "fleet_t3_observations",
        "fleet_policy_migration",
    ):
        assert name in after["tables"], name
    assert "fleet_policy_guard_model_policy_insert" in after["triggers"]


def test_same_version_repair_variants_are_in_the_reviewed_contract(tmp_path: Path) -> None:
    import json

    lockstep = runpy.run_path(str(LOCKSTEP))
    required = json.loads(lockstep["REQUIRED"].read_text(encoding="utf-8"))
    variants = list(lockstep["repair_variants"](tmp_path))
    assert variants, "same-version repair variants must be generated"
    for name, table_name, table in variants:
        assert any(lockstep["matches_table"](table, variant) for variant in required["variants"][table_name]), name


def test_generation_covers_legacy_builders_and_rejects_hybrids(tmp_path: Path) -> None:
    lockstep = runpy.run_path(str(LOCKSTEP))
    required = lockstep["generate"](tmp_path)
    assert {"test_fleet_hub_sealed", "test_fleet_messages", "test_fleet_cloud", "test_fleet_model_roster"} <= {
        name for name, _ in lockstep["upgrade_inputs"]()
    }
    import copy

    actual = {key: copy.deepcopy(required[key]) for key in ("user_version", "tables", "triggers")}
    variants = required["variants"]["fleet_messages"]
    legacy = next(v for v in variants if any(c[0] == "client_id" and c[2] == 0 for c in v["columns"]))
    hybrid = copy.deepcopy(legacy)
    hybrid["columns"] = required["tables"]["fleet_messages"]["columns"]
    actual["tables"]["fleet_messages"] = hybrid
    assert not lockstep["compatible"](actual, required)


def test_findings_are_required_startup_objects(tmp_path: Path) -> None:
    lockstep = runpy.run_path(str(LOCKSTEP))
    conn = fleet_hub.init_db(tmp_path / "hub.db")
    try:
        actual = lockstep["snapshot"](conn)
        import json

        required = json.loads(lockstep["REQUIRED"].read_text(encoding="utf-8"))
        for name in ("fleet_findings", "fleet_finding_grants"):
            assert name in required["tables"]
            assert name not in required["optional"]["tables"]
            removed = {**actual, "tables": {k: v for k, v in actual["tables"].items() if k != name}}
            assert not lockstep["compatible"](removed, required)
    finally:
        conn.close()


def test_recovery_floor_bump_is_in_the_rust_contract(tmp_path: Path) -> None:
    # v50 adds no DDL: the claim recovery floor is a hub_meta row. The version
    # bump alone keeps a Python or Rust hub that predates the floor rule from
    # serving a restored file.
    lockstep = runpy.run_path(str(LOCKSTEP))
    import json

    required = json.loads(lockstep["REQUIRED"].read_text(encoding="utf-8"))
    assert required["user_version"] == fleet_hub.SCHEMA_VERSION >= 50
    assert "hub_meta" in required["tables"] and "hub_meta" not in required["optional"]["tables"]
    conn = fleet_hub.init_db(tmp_path / "hub.db")
    try:
        conn.execute("""INSERT INTO hub_meta (key, value) VALUES ('recovery', '{"claim_floor": 4294967296}')""")
        conn.commit()
        assert lockstep["compatible"](lockstep["snapshot"](conn), required)
    finally:
        conn.close()


SCHEMA_DIR = LOCKSTEP.parent
PRODUCTION = SCHEMA_DIR / "upgrade-fixtures/production-v50.sql"


def test_normalize_matches_rust_cases() -> None:
    import json

    normalize = runpy.run_path(str(LOCKSTEP))["normalize"]
    cases = json.loads((SCHEMA_DIR / "normalize-cases.json").read_text(encoding="utf-8"))["cases"]
    assert cases
    for case in cases:
        assert normalize(case["input"]) == case["output"], case["input"]


def test_normalize_keeps_quoted_and_commented_whitespace_distinct() -> None:
    """A CHECK, default or trigger body that accepts other values must not compare equal."""
    import json

    normalize = runpy.run_path(str(LOCKSTEP))["normalize"]
    distinct = json.loads((SCHEMA_DIR / "normalize-cases.json").read_text(encoding="utf-8"))["distinct"]
    assert distinct
    for left, right in distinct:
        assert normalize(left) != normalize(right), (left, right)


def _production_hub(tmp_path: Path, ddl: str) -> sqlite3.Connection:
    path = tmp_path / "production.db"
    with sqlite3.connect(path) as raw:
        raw.executescript(ddl)
    return fleet_hub.init_db(path)


def test_python_init_keeps_production_layouts_and_gate_accepts_them(tmp_path: Path) -> None:
    import json

    lockstep = runpy.run_path(str(LOCKSTEP))
    ddl = PRODUCTION.read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "raw.db") as raw:
        raw.executescript(ddl)
        before = {name: sql for name, sql in raw.execute("SELECT name, sql FROM sqlite_schema WHERE type='table'")}
    conn = _production_hub(tmp_path, ddl)
    try:
        # Python's own startup accepts the layouts as-is and rewrites nothing.
        for name in ("claims", "model_policy"):
            stored = conn.execute("SELECT sql FROM sqlite_schema WHERE name=?", (name,)).fetchone()[0]
            assert stored == before[name]
        actual = lockstep["snapshot"](conn)
    finally:
        conn.close()
    required = json.loads(lockstep["REQUIRED"].read_text(encoding="utf-8"))
    assert lockstep["compatible"](actual, required)

    # Without the punctuation rule, the production claims DDL matches no variant.
    legacy = " ".join(before["claims"].split())
    assert legacy != lockstep["normalize"](before["claims"])
    refused = {**actual, "tables": {**actual["tables"], "claims": {**actual["tables"]["claims"], "sql": legacy}}}
    assert not lockstep["compatible"](refused, required)

    # Without its recorded variant, the production model_policy order is refused.
    production = actual["tables"]["model_policy"]
    variants = required["variants"]["model_policy"]
    assert variants.count(production) == 1
    variants.remove(production)
    assert not lockstep["compatible"](actual, required)


@pytest.mark.parametrize(
    ("old", "new", "after"),
    [
        # init_db re-adds a missing claims column, so drop one after startup.
        ("", "", "ALTER TABLE claims DROP COLUMN session"),
        ("", "", "ALTER TABLE model_policy DROP COLUMN notes"),
        ("expires_at REAL NOT NULL", "expires_at TEXT NOT NULL", ""),
        ("enabled INTEGER NOT NULL", "enabled TEXT NOT NULL", ""),
        ("t3_model TEXT NOT NULL DEFAULT ''", "t3_model TEXT", ""),
    ],
)
def test_gate_still_refuses_different_production_schema(tmp_path: Path, old: str, new: str, after: str) -> None:
    import json

    lockstep = runpy.run_path(str(LOCKSTEP))
    ddl = PRODUCTION.read_text(encoding="utf-8")
    assert old in ddl
    conn = _production_hub(tmp_path, ddl.replace(old, new, 1) if old else ddl)
    try:
        if after:
            conn.execute(after)
            conn.commit()
        actual = lockstep["snapshot"](conn)
    finally:
        conn.close()
    required = json.loads(lockstep["REQUIRED"].read_text(encoding="utf-8"))
    assert not lockstep["compatible"](actual, required)


def test_migrate_contract_matches_python_and_catches_drift(monkeypatch: pytest.MonkeyPatch) -> None:
    import json

    lockstep = runpy.run_path(str(LOCKSTEP))
    recorded = json.loads(lockstep["MIGRATE_CONTRACT"].read_text(encoding="utf-8"))
    assert recorded == lockstep["migrate_contract"]()
    assert recorded["user_version"] == fleet_hub.SCHEMA_VERSION
    monkeypatch.setattr(fleet_hub, "SCHEMA_VERSION", fleet_hub.SCHEMA_VERSION + 1)
    assert recorded != lockstep["migrate_contract"]()
