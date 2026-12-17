"""Detect additive schema repairs for an existing Hub database."""

from __future__ import annotations

import sqlite3

from . import fleet_ci_schema, fleet_hub_events, fleet_hub_messages


SEALED_ACKED_INDEX = "fleet_messages_sealed_acked"
SEALED_ACKED_INDEX_DDL = "CREATE INDEX IF NOT EXISTS fleet_messages_sealed_acked ON fleet_messages (acked_at,id) WHERE content_state='sealed'"
MASTER_ROSTER_DDL = """
CREATE TABLE IF NOT EXISTS fleet_master_roster_revisions (
    revision INTEGER PRIMARY KEY CHECK (revision BETWEEN 1 AND 9007199254740991),
    document TEXT NOT NULL,
    digest TEXT NOT NULL,
    published_by TEXT NOT NULL,
    published_at TEXT NOT NULL
);
"""


def missing_column_ddl(
    conn: sqlite3.Connection, columns: tuple[tuple[str, str, str], ...], *, created: set[str] | None = None
) -> list[str]:
    return [
        ddl
        for table, column, ddl in columns
        if table not in (created or ())
        and column not in {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
    ]


def missing_additive_schema(
    conn: sqlite3.Connection,
    columns: tuple[tuple[str, str, str], ...],
    indexes: tuple[tuple[str, str], ...],
) -> list[str]:
    from . import fleet_hub_paging, fleet_hub_status_projection

    # A current-version hub may predate an additive table. Create tables first,
    # then the ALTERs that need their table, then indexes that need their columns.
    existing = {(kind, name): sql for kind, name, sql in conn.execute("SELECT type, name, sql FROM sqlite_schema")}
    schema_objects = (
        *fleet_hub_events.SCHEMA_OBJECTS,
        *fleet_ci_schema.LOCAL_GATE_SCHEMA_OBJECTS,
        ("table", "fleet_master_roster_revisions", MASTER_ROSTER_DDL),
    )
    absent = [(kind, name, ddl) for kind, name, ddl in schema_objects if (kind, name) not in existing]
    missing = [ddl for kind, _, ddl in absent if kind == "table"]
    created = {name for kind, name, _ in absent if kind == "table"}
    missing.extend(missing_column_ddl(conn, columns, created=created))
    missing.extend(fleet_hub_messages.missing_reply_backfills(conn))
    missing.extend(ddl for kind, _, ddl in absent if kind == "index")
    missing.extend(fleet_hub_status_projection.missing_schema(existing))
    # Index repair shares the current-version self-heal transaction and its
    # read-only fast path. Claim fencing tables retain their strict validation.
    missing.extend(
        ddl
        for name, ddl in indexes
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?", (name,)).fetchone() is None
    )
    if ("index", SEALED_ACKED_INDEX) not in existing:
        missing.append(SEALED_ACKED_INDEX_DDL)
    from . import fleet_hub_questions

    missing.extend(fleet_hub_questions.missing_schema(conn))
    from . import fleet_hub_identity, fleet_hub_message_keys

    return (
        missing
        + fleet_hub_paging.missing_schema(conn)
        + fleet_hub_message_keys.missing_schema(conn)
        + fleet_hub_identity.missing_schema(conn)
    )
