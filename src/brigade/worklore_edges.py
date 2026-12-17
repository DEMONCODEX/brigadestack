"""Dependency edges and readiness for Fleet Hub work records."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from itertools import islice
from typing import Any, Mapping

from . import worklore_store as store
from .work_cmd import edges as graph
from .worklore_store import (
    WorkloreConflict,
    WorkloreNotFound,
    _in_transaction,
    _mint_id,
    _parse_limit,
    _read_snapshot,
)
from .worklore_validate import TERMINAL_STATUSES, WorkloreValidationError

READY_PAGE_DEFAULT = 50
READY_MAX_ITEMS = 2000
READY_MAX_EDGES = 4000

_SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS work_edges (
        edge_id TEXT PRIMARY KEY,
        source_work_id TEXT NOT NULL REFERENCES work_items(work_id) ON DELETE RESTRICT,
        target_work_id TEXT NOT NULL REFERENCES work_items(work_id) ON DELETE RESTRICT,
        edge_type TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE (source_work_id, target_work_id, edge_type)
    )
    """,
    "CREATE INDEX IF NOT EXISTS work_edges_target ON work_edges (target_work_id, edge_type)",
)


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Create the optional edge table in the caller's write transaction."""
    from . import fleet_hub_schema_handoff as handoff

    if handoff.rust_ensured(
        conn,
        "work_edges",
        tables=("work_edges",),
        indexes=("work_edges_target",),
    ):
        return
    for statement in _SCHEMA_STATEMENTS:
        conn.execute(statement)


def _has_edges_table(conn: sqlite3.Connection) -> bool:
    return (
        conn.execute("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'work_edges'").fetchone() is not None
    )


def _edge(row: sqlite3.Row | tuple[Any, ...]) -> dict[str, Any]:
    return {"id": row[0], "source": row[1], "target": row[2], "type": row[3], "created_at": row[4]}


def _graph_rows(conn: sqlite3.Connection, query: str, cap: int | None) -> Iterable[Any]:
    if cap is None:
        return conn.execute(query)
    rows = conn.execute(query + " LIMIT ?", (cap + 1,)).fetchall()
    if len(rows) > cap:
        raise WorkloreConflict(
            f"ready view supports at most {READY_MAX_ITEMS} work items and {READY_MAX_EDGES} dependency edges",
            code="ready-graph-too-large",
        )
    return rows


def _ledger(conn: sqlite3.Connection, *, bounded: bool = False, linked_only: bool = False) -> dict[str, Any]:
    edges = []
    if _has_edges_table(conn):
        edges = [
            _edge(row)
            for row in _graph_rows(
                conn,
                "SELECT edge_id, source_work_id, target_work_id, edge_type, created_at FROM work_edges",
                READY_MAX_EDGES if bounded else None,
            )
        ]
    query = "SELECT work_id, title, status, priority, created_at FROM work_items"
    if linked_only:
        if not edges:
            return {"version": graph.TASK_LEDGER_VERSION, "tasks": [], "edges": []}
        query += " WHERE work_id IN (SELECT source_work_id FROM work_edges UNION SELECT target_work_id FROM work_edges)"
    tasks = []
    for work_id, title, status, priority, created_at in _graph_rows(conn, query, READY_MAX_ITEMS if bounded else None):
        if status == "ready":
            projected = "pending"
        elif status in TERMINAL_STATUSES:
            projected = "done"
        else:
            projected = "in_progress"
        tasks.append(
            {"id": work_id, "text": title, "status": projected, "priority": priority, "created_at": created_at}
        )
    return {"version": graph.TASK_LEDGER_VERSION, "tasks": tasks, "edges": edges}


def add_edge(conn: sqlite3.Connection, raw: object) -> tuple[dict[str, Any], bool]:
    if not isinstance(raw, Mapping):
        raise WorkloreValidationError("edge body must be an object", code="field-bound")
    if set(raw) - {"source", "target", "type"}:
        raise WorkloreValidationError("unknown edge field", code="unknown-field")
    source, target, edge_type = raw.get("source"), raw.get("target"), raw.get("type")
    if not all(isinstance(value, str) and value for value in (source, target, edge_type)):
        raise WorkloreValidationError("source, target, and type are required", code="field-bound")

    if edge_type not in graph.READINESS_EDGE_TYPES:
        raise WorkloreValidationError("type must be blocks or parent-child", code="field-bound")

    def write() -> tuple[dict[str, Any], bool]:
        try:
            edge, created = graph.add_edge_to_ledger(
                _ledger(conn), source=str(source), target=str(target), edge_type=str(edge_type)
            )
        except graph.EdgeError as exc:
            if exc.reason in {graph.REASON_UNKNOWN_SOURCE, graph.REASON_UNKNOWN_TARGET}:
                raise WorkloreNotFound(str(exc)) from None
            if exc.reason in {graph.REASON_DEPENDENCY_CYCLE, graph.REASON_SELF_EDGE}:
                raise WorkloreConflict("dependency cycle rejected", code="dependency-cycle") from None
            raise WorkloreValidationError(str(exc), code="field-bound") from None
        if not created:
            return edge, False
        edge.update(id=_mint_id("wle-"), created_at=store._utc_now())
        ensure_schema(conn)
        conn.execute(
            "INSERT INTO work_edges (edge_id, source_work_id, target_work_id, edge_type, created_at) VALUES (?, ?, ?, ?, ?)",
            (edge["id"], edge["source"], edge["target"], edge["type"], edge["created_at"]),
        )
        return edge, True

    return _in_transaction(conn, write)


def add_edges(conn: sqlite3.Connection, raw: object) -> dict[str, int]:
    """Validate an edge batch against one graph snapshot, then commit it atomically."""
    if not isinstance(raw, list) or len(raw) > READY_MAX_EDGES:
        raise WorkloreValidationError(
            f"edges must be an array with at most {READY_MAX_EDGES} entries", code="field-bound"
        )
    parsed: list[tuple[str, str, str]] = []
    for edge in raw:
        if not isinstance(edge, Mapping) or set(edge) - {"source", "target", "type"}:
            raise WorkloreValidationError("edge must contain source, target, and type", code="field-bound")
        source, target, edge_type = edge.get("source"), edge.get("target"), edge.get("type")
        if not (
            isinstance(source, str)
            and source
            and isinstance(target, str)
            and target
            and isinstance(edge_type, str)
            and edge_type
        ):
            raise WorkloreValidationError("source, target, and type are required", code="field-bound")
        if edge_type not in graph.READINESS_EDGE_TYPES:
            raise WorkloreValidationError("type must be blocks or parent-child", code="field-bound")
        parsed.append((source, target, edge_type))

    def write() -> dict[str, int]:
        ledger = _ledger(conn)
        staged: list[dict[str, str]] = []
        for source, target, edge_type in parsed:
            try:
                edge, created = graph.add_edge_to_ledger(ledger, source=source, target=target, edge_type=edge_type)
            except graph.EdgeError as exc:
                if exc.reason in {graph.REASON_UNKNOWN_SOURCE, graph.REASON_UNKNOWN_TARGET}:
                    raise WorkloreNotFound(str(exc)) from None
                if exc.reason in {graph.REASON_DEPENDENCY_CYCLE, graph.REASON_SELF_EDGE}:
                    raise WorkloreConflict("dependency cycle rejected", code="dependency-cycle") from None
                raise WorkloreValidationError(str(exc), code="field-bound") from None
            if created:
                staged.append(edge)

        ensure_schema(conn)
        now = store._utc_now()
        for edge in staged:
            edge_id = _mint_id("wle-")
            conn.execute(
                "INSERT INTO work_edges (edge_id, source_work_id, target_work_id, edge_type, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (edge_id, edge["source"], edge["target"], edge["type"], now),
            )
        return {"created": len(staged), "unchanged": len(parsed) - len(staged)}

    return _in_transaction(conn, write)


def remove_edge(conn: sqlite3.Connection, edge_id: str) -> dict[str, Any]:
    def write() -> dict[str, Any]:
        if _has_edges_table(conn):
            row = conn.execute(
                "DELETE FROM work_edges WHERE edge_id = ? "
                "RETURNING edge_id, source_work_id, target_work_id, edge_type, created_at",
                (edge_id,),
            ).fetchone()
            if row is not None:
                return _edge(row)
        raise WorkloreNotFound("work edge not found")

    return _in_transaction(conn, write)


def ready(conn: sqlite3.Connection, *, limit: object = READY_PAGE_DEFAULT) -> dict[str, Any]:
    """Read graph-ready items independent of campaign ownership."""
    return _ready(conn, limit=limit, claimable=False, caller_node=None)


def claimable_ready(
    conn: sqlite3.Connection, *, limit: object = READY_PAGE_DEFAULT, caller_node: str | None = None
) -> dict[str, Any]:
    """Read graph-ready items that pass the campaign authority checks for this caller."""
    return _ready(conn, limit=limit, claimable=True, caller_node=caller_node)


def _ready(conn: sqlite3.Connection, *, limit: object, claimable: bool, caller_node: str | None) -> dict[str, Any]:
    from .worklore_campaigns import CandidateAuthority

    page_size = _parse_limit(limit)
    with _read_snapshot(conn):
        tasks = graph.iter_ready_tasks(_ledger(conn, bounded=True))
        if claimable:
            authority = CandidateAuthority(conn, caller_node, store._utc_now())
            tasks = (task for task in tasks if authority.refusal(task["id"]) is None)
        page = list(islice(tasks, page_size + 1))
    items = [
        {
            "work_id": item["id"],
            "title": item["text"],
            "status": "ready",
            "priority": item["priority"],
            "created_at": item["created_at"],
        }
        for item in page[:page_size]
    ]
    return {"items": items, "ready_count": len(items), "truncated": len(page) > page_size}


def _refusal_code(reason: str | None) -> str | None:
    if reason == "parent_not_startable":
        return "parent-not-startable"
    if reason == "open_blockers":
        return "open-blockers"
    return None if reason is None else "dependency-conflict"


def _has_incident_edge(conn: sqlite3.Connection, work_id: str) -> bool:
    return (
        conn.execute(
            "SELECT 1 FROM work_edges WHERE source_work_id = ? OR target_work_id = ? LIMIT 1",
            (work_id, work_id),
        ).fetchone()
        is not None
    )


class CandidateChecks:
    """Combined candidate checks for a burn scan in one read transaction."""

    def __init__(self, conn: sqlite3.Connection, caller_node: str | None) -> None:
        from .worklore_campaigns import CandidateAuthority

        self.conn = conn
        self.now = store._utc_now()
        self.authority = CandidateAuthority(conn, caller_node, self.now)
        self.dependencies: dict[str, str] | None = None
        self.graph_limit: str | None = None

    def refusal(self, work_id: str, item: Mapping[str, Any]) -> str | None:
        if self.dependencies is None:
            try:
                self.dependencies = graph.dependency_refusals(_ledger(self.conn, bounded=True, linked_only=True))
            except WorkloreConflict as exc:
                self.dependencies = {}
                self.graph_limit = exc.code
        if self.graph_limit and _has_incident_edge(self.conn, work_id):
            return self.graph_limit
        return _refusal_code(self.dependencies.get(work_id)) or self.authority.refusal(work_id, item)


def assert_claimable(conn: sqlite3.Connection, work_id: str) -> None:
    """Apply local ledger dependency rules before granting a new claim."""
    if not _has_edges_table(conn) or not _has_incident_edge(conn, work_id):
        return
    code = _refusal_code(graph.dependency_refusal(_ledger(conn), work_id))
    if code is not None:
        message = {
            "parent-not-startable": "parent work item cannot be claimed",
            "open-blockers": "work item has open blockers",
            "dependency-conflict": "work item has invalid dependencies",
        }[code]
        raise WorkloreConflict(message, code=code)
