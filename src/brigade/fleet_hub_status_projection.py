"""Materialized winning event keys used by Fleet Hub status reads."""

from __future__ import annotations

import sqlite3


TABLE = "fleet_latest_status"
TABLE_DDL = f"""CREATE TABLE IF NOT EXISTS {TABLE} (
    scope_key TEXT NOT NULL,
    node_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    digest TEXT NOT NULL,
    received_at TEXT,
    PRIMARY KEY (scope_key, run_id)
)"""
# Keep the cursor ordering from the API, including runs whose node and run IDs
# tie with a Grok Bot run. The index lets SQLite seek directly to a later page.
PAGE_KEY = "node_id, run_id, CASE WHEN scope_key = 'grokbot' THEN 'grokbot' ELSE 'node' END, digest"
PAGE_INDEX = "fleet_latest_status_page"
PAGE_INDEX_DDL = f"CREATE INDEX IF NOT EXISTS {PAGE_INDEX} ON {TABLE} ({PAGE_KEY})"
RECEIPT_INDEX = "fleet_latest_status_received"
WINNER_INDEX = "events_status_winner"

_COLUMNS = "scope_key, node_id, run_id, sequence, digest, received_at"
_WINNER_ORDER = "sequence DESC, received_at DESC, digest DESC"


def _scope(prefix: str = "") -> str:
    return f"CASE WHEN {prefix}harness = 'grokbot' THEN 'grokbot' ELSE 'node:' || {prefix}node_id END"


def _rank(prefix: str) -> str:
    # Older event schemas allow a NULL receipt. SQLite's DESC order puts those last.
    return f"({prefix}.sequence, {prefix}.received_at IS NOT NULL, coalesce({prefix}.received_at, ''), {prefix}.digest)"


_UPSERT_WINNER = (
    "ON CONFLICT(scope_key, run_id) DO UPDATE SET node_id=excluded.node_id, "
    "sequence=excluded.sequence, digest=excluded.digest, received_at=excluded.received_at"
)
BACKFILL_SQL = (
    f"INSERT INTO {TABLE} ({_COLUMNS}) "
    f"SELECT {_COLUMNS} FROM (SELECT {_scope()} AS scope_key, e.*, "
    f"ROW_NUMBER() OVER (PARTITION BY {_scope()}, run_id ORDER BY {_WINNER_ORDER}) AS rn "
    "FROM events e) WHERE rn = 1"
)
_NEW_KEY = f"scope_key = ({_scope('NEW.')}) AND run_id = NEW.run_id"
_NEW_VALUES = f"{_scope('NEW.')}, NEW.node_id, NEW.run_id, NEW.sequence, NEW.digest, NEW.received_at"
_INSERT_NEW = (
    f"INSERT INTO {TABLE} ({_COLUMNS}) VALUES ({_NEW_VALUES}) {_UPSERT_WINNER} "
    f"WHERE {_rank('excluded')} > {_rank(TABLE)};"
)
_CAN_WIN = f"NOT EXISTS (SELECT 1 FROM {TABLE} WHERE {_NEW_KEY} AND {_rank(TABLE)} >= {_rank('NEW')})"
# A native batch gives all events the same receipt. Update only the winner
# fields when its node and receipt still match, so SQLite leaves the receipt
# index alone. New groups and winners that move use the full upsert.
_ADVANCE_NEW = (
    f"UPDATE {TABLE} SET sequence = NEW.sequence, digest = NEW.digest "
    f"WHERE {_NEW_KEY} AND node_id = NEW.node_id AND received_at IS NEW.received_at; "
    f"INSERT INTO {TABLE} ({_COLUMNS}) SELECT {_NEW_VALUES} WHERE changes() = 0 {_UPSERT_WINNER};"
)
# A single ordered seek replaces the winner, even when many events share
# the same sequence and receipt and retention deletes them in winner order.
_REPLACE_OLD_WINNER = (
    f"DELETE FROM {TABLE} WHERE scope_key = ({_scope('OLD.')}) "
    "AND (node_id, run_id, sequence, digest) = (OLD.node_id, OLD.run_id, OLD.sequence, OLD.digest); "
    f"INSERT INTO {TABLE} ({_COLUMNS}) "
    f"SELECT ({_scope('OLD.')}), node_id, run_id, sequence, digest, received_at FROM events "
    f"WHERE changes() > 0 AND ({_scope()}) = ({_scope('OLD.')}) AND run_id = OLD.run_id "
    f"ORDER BY {_WINNER_ORDER} LIMIT 1;"
)
_TRIGGERS = {
    "insert": ("INSERT", _ADVANCE_NEW),
    "update": ("UPDATE OF node_id, run_id, sequence, digest, received_at, harness", _REPLACE_OLD_WINNER + _INSERT_NEW),
    "delete": ("DELETE", _REPLACE_OLD_WINNER),
}


def _trigger_ddl(name: str, event: str, sql: str) -> str:
    when = f" WHEN {_CAN_WIN}" if name == "insert" else ""
    return f"CREATE TRIGGER {TABLE}_{name} AFTER {event} ON events{when} BEGIN {sql} END"


_SCHEMA_OBJECTS = (
    ("table", TABLE, TABLE_DDL),
    ("index", PAGE_INDEX, PAGE_INDEX_DDL),
    ("index", RECEIPT_INDEX, f"CREATE INDEX IF NOT EXISTS {RECEIPT_INDEX} ON {TABLE} (received_at DESC)"),
    (
        "index",
        WINNER_INDEX,
        f"CREATE INDEX IF NOT EXISTS {WINNER_INDEX} ON events ({_scope()}, run_id, {_WINNER_ORDER})",
    ),
    *(
        (
            "trigger",
            f"{TABLE}_{name}",
            _trigger_ddl(name, event, sql),
        )
        for name, (event, sql) in _TRIGGERS.items()
    ),
)


# The Rust reader requires the same group. SQLite lists explicit indexes
# separately, so a surviving table alone is insufficient to trust its rows.
_READY_SQL = "SELECT COUNT(*) FROM sqlite_schema WHERE " + " OR ".join(
    f"(type = '{kind}' AND name = '{name}')" for kind, name, _ in _SCHEMA_OBJECTS
)


def ready(conn: sqlite3.Connection) -> bool:
    return bool(conn.execute(_READY_SQL).fetchone()[0] == len(_SCHEMA_OBJECTS))


_LEGACY_ACTIVE_INDEX = "fleet_latest_status_active"


def missing_schema(existing: dict[tuple[str, str], str | None]) -> list[str]:
    absent = []
    repair = []
    if ("index", _LEGACY_ACTIVE_INDEX) in existing:
        repair.append(f"DROP INDEX IF EXISTS {_LEGACY_ACTIVE_INDEX}")
    for kind, name, ddl in _SCHEMA_OBJECTS:
        key = (kind, name)
        if key not in existing:
            absent.append((kind, ddl))
        elif kind == "trigger" and existing[key] != ddl:
            repair.append(f"DROP TRIGGER {name}")
            absent.append((kind, ddl))
    repair.extend(ddl for _, ddl in absent)
    # A missing trigger means writes could have been missed. Rebuild from the
    # journal, including removing rows for events deleted in the meantime.
    if any(kind != "index" for kind, _ in absent):
        repair.extend((f"DELETE FROM {TABLE}", BACKFILL_SQL))
    return repair


def ensure_schema(conn: sqlite3.Connection) -> None:
    existing = {(kind, name): sql for kind, name, sql in conn.execute("SELECT type, name, sql FROM sqlite_schema")}
    for sql in missing_schema(existing):
        conn.execute(sql)
