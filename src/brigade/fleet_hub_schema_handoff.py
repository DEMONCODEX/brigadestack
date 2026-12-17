"""Managed Rust schema ownership handoff for lazy optional families.

The Rust hub owns fresh/current-v51 schema readiness and the reviewed lazy
catalogue. In managed mode it pre-ensures the lazy family for a matched
proxied first-use request carrying a live bearer credential recognized by the
front's lookup (admin, node, or message principal) in its audited writer
transaction and marks that upstream request with `X-Brigade-Schema-Ensured`.
Python trusts the mark only on the keyed managed loopback child, verifies the
family objects are present read-only, and skips its local `ensure_schema` DDL
for that request. Every other caller -- anonymous or browser-session-only
requests, standalone `--engine python` rollback, direct library callers, tests,
backup staging, non-managed upstreams, and unclassified paths without the mark
-- keeps Python's existing on-demand DDL.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from collections.abc import Iterable, Sequence

_SCHEMA_OWNER_ENV = "BRIGADE_HUB_SCHEMA_OWNER"
_ENSURED_HEADER = "X-Brigade-Schema-Ensured"
KNOWN_FAMILIES = frozenset(
    {
        "fleet_mcp_reports",
        "fleet_model_inventory",
        "fleet_node_projects",
        "fleet_policy_migration",
        "fleet_project_boards",
        "fleet_skills_review",
        "fleet_t3_observations",
        "work_edges",
    }
)
_state = threading.local()


def rust_owns_schema() -> bool:
    """True only for the managed child of a Rust schema-owning front.

    Rust sets the schema owner alongside the per-start managed loopback key, so
    a stale or ambient environment variable cannot make standalone Python (the
    rollback path) skip its own schema initialization.
    """
    managed = os.environ.get("BRIGADE_HUB_MANAGED_LOOPBACK", "")
    return (
        os.environ.get(_SCHEMA_OWNER_ENV) == "rust"
        and bool(managed)
        and managed == os.environ.get("BRIGADE_HUB_UPSTREAM_KEY", "")
    )


def parse_ensured_header(values: Sequence[str]) -> frozenset[str]:
    """Known family names from one trusted front's ensured-list header.

    Malformed, repeated, oversized or unknown tokens are ignored; the caller
    only trusts the header after authenticating the front's loopback key.
    """
    if len(values) != 1:
        return frozenset()
    families = set()
    for token in values[0].split(",")[:16]:
        token = token.strip()
        if token in KNOWN_FAMILIES:
            families.add(token)
    return frozenset(families)


def set_request_ensured(families: Iterable[str]) -> None:
    """Record the families the Rust front ensured for this request thread."""
    _state.ensured = frozenset(families)


def request_ensured() -> frozenset[str]:
    return getattr(_state, "ensured", frozenset())


def _missing_objects(
    conn: sqlite3.Connection,
    *,
    tables: Iterable[str] = (),
    indexes: Iterable[str] = (),
    triggers: Iterable[str] = (),
    columns: Iterable[tuple[str, str]] = (),
) -> list[str]:
    expected = {
        *((("table", name) for name in tables)),
        *((("index", name) for name in indexes)),
        *((("trigger", name) for name in triggers)),
    }
    present = {
        (str(kind), str(name))
        for kind, name in conn.execute("SELECT type, name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'")
    }
    missing = sorted(f"{kind} {name}" for kind, name in expected - present)
    for table, column in columns:
        escaped = table.replace('"', '""')
        info = conn.execute(f'PRAGMA table_info("{escaped}")').fetchall()
        if column not in {row[1] for row in info}:
            missing.append(f"column {table}.{column}")
    return missing


def rust_objects_present(
    conn: sqlite3.Connection,
    *,
    tables: Iterable[str] = (),
    indexes: Iterable[str] = (),
    triggers: Iterable[str] = (),
    columns: Iterable[tuple[str, str]] = (),
) -> bool:
    """Read-only check that startup-owned Rust schema objects are all present."""
    if not rust_owns_schema():
        return False
    return not _missing_objects(conn, tables=tables, indexes=indexes, triggers=triggers, columns=columns)


def rust_ensured(
    conn: sqlite3.Connection,
    family: str,
    *,
    tables: Iterable[str] = (),
    indexes: Iterable[str] = (),
    triggers: Iterable[str] = (),
    columns: Iterable[tuple[str, str]] = (),
) -> bool:
    """True when Rust owns schema and verified this family for this request.

    Requires the managed ownership handshake and the front's per-request mark.
    The family's objects are then checked read-only before Python skips its
    DDL: if any is missing, raise instead of silently skipping so a missed
    front ensure never turns into a downstream "no such table" or a silent
    Python DDL fallback. Returns False when Rust did not claim the family, so
    the caller runs its existing local ``ensure_schema`` statements unchanged.
    """
    if not rust_owns_schema() or family not in request_ensured():
        return False
    missing = _missing_objects(conn, tables=tables, indexes=indexes, triggers=triggers, columns=columns)
    if missing:
        raise sqlite3.OperationalError(
            f"managed Rust schema handoff did not ensure lazy family {family}: missing {', '.join(missing)}"
        )
    return True
