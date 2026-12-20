"""Compare Python's fresh and migrated schema with the reviewed Rust contract.

Also owns the canonical fresh v51 DDL (`fresh-v51.sql`), default rows
(`fresh-v51-seed.sql`) that Rust applies when brigade-hub creates a new
database, the same-version additive repair contract (`repair-v51.json`) that
Rust mirrors for current v51 files, and the lazy-family DDL contract
(`lazy-v51.json`) captured from Python's on-demand `ensure_schema` functions.
Regenerate them after a reviewed schema change with
`python3 engines/hub/schema/lockstep.py --generate`.
"""

import ast
from contextlib import closing
import importlib
import itertools
import json
import re
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[3]), str(Path(__file__).resolve().parents[3] / "src")]

from brigade import fleet_hub, fleet_hub_status_projection  # noqa: E402 - repository-local import after path bootstrap

ROOT = Path(__file__).resolve().parents[3]
REQUIRED = Path(__file__).with_name("required.json")
FRESH_SQL = Path(__file__).with_name("fresh-v51.sql")
FRESH_HEADER = (
    "-- Canonical fresh Fleet Hub schema (user_version 51), captured from Python\n"
    "-- fleet_hub.init_db. Do not edit by hand; regenerate with:\n"
    "--   python3 engines/hub/schema/lockstep.py --capture-fresh\n\n"
)
FRESH_SEED_SQL = Path(__file__).with_name("fresh-v51-seed.sql")
REPAIR_CONTRACT = Path(__file__).with_name("repair-v51.json")
LAZY_CONTRACT = Path(__file__).with_name("lazy-v51.json")
MIGRATE_CONTRACT = Path(__file__).with_name("migrate-v51.json")
LAZY_FAMILIES = {
    "work_edges": "brigade.worklore_edges",
    "fleet_mcp_reports": "brigade.fleet_mcp_inventory",
    "fleet_model_inventory": "brigade.fleet_model_inventory",
    "fleet_skills_review": "brigade.fleet_skills_review",
    "fleet_project_boards": "brigade.fleet_project_board",
    "fleet_node_projects": "brigade.fleet_node_projects",
    "fleet_t3_observations": "brigade.fleet_t3_health",
    "fleet_policy_migration": "brigade.fleet_policy_migration",
}
LAZY_COLUMN_UPGRADES = {
    "fleet_t3_observations": ("fleet_t3_observations", "memory_used"),
}
_LAZY_DDL = re.compile(r"\s*(?:CREATE|ALTER)\b", re.IGNORECASE)
FRESH_SEED_HEADER = (
    "-- Canonical default rows Python fresh init_db seeds (user_version 51).\n"
    "-- Do not edit by hand; regenerate with:\n"
    "--   python3 engines/hub/schema/lockstep.py --capture-fresh\n"
    "-- Timestamps use SQLite 'now' at second precision in this file; Rust replaces\n"
    "-- that expression with its own clock's isoformat timestamp when it applies\n"
    "-- the file, so a --test-clock-file stamps the seeded rows as Python would.\n\n"
)
_NOW_SQL = "strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now')"
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?\+00:00$")
DROP_STATUS_PROJECTION = Path(__file__).with_name("drop-status-projection.sql")
ROSTER_COMPAT_FIXTURE = Path(__file__).with_name("roster-compat-v51.sql")
ROSTER_TABLE = "fleet_master_roster_revisions"


_SQL_SPACE = " \t\n\r\x0b\x0c"


def normalize(sql: str) -> str:
    """One pass over the DDL, identical to Rust `schema::normalize` (normalize-cases.json).

    Quoted text ('..', "..", `..` with doubled-quote escapes, and [..]) and
    comments (`--` through its newline, `/* .. */`) are copied unchanged.
    Elsewhere a whitespace run becomes one space, dropped at either end, after
    `(`, and before `,` or `)`. SQLite's ADD COLUMN splices `, col` in front of
    the closing parenthesis, so a newline there becomes ` ,`. Whitespace is
    SQLite's ASCII set.
    """
    n = len(sql)

    def find(start: int, needle: str) -> int:
        j = sql.find(needle, start)
        return n if j < 0 else j + len(needle)

    out: list[str] = []
    i, pending = 0, False
    while i < n:
        char = sql[i]
        if char in _SQL_SPACE:
            pending = True
            i += 1
            continue
        if pending and out and out[-1] != "(" and char not in ",)":
            out.append(" ")
        pending = False
        pair = sql[i : i + 2]
        if char in "'\"`":
            end = i + 1
            while True:
                end = find(end, char)
                if end < n and sql[end] == char:
                    end += 1
                else:
                    break
        elif char == "[":
            end = find(i + 1, "]")
        elif pair == "--":
            end = find(i + 2, "\n")
        elif pair == "/*":
            end = find(i + 2, "*/")
        else:
            end = i + 1
        out.append(sql[i:end])
        i = end
    return "".join(out)


def checks(sql: str) -> list[str]:
    """Extract balanced CHECK expressions, preserving nested parentheses."""
    result = []
    for match in re.finditer(r"\bCHECK\s*\(", sql, re.IGNORECASE):
        start = match.end()
        depth, quote, i = 1, "", start
        while i < len(sql) and depth:
            char = sql[i]
            if quote:
                if char == quote:
                    if i + 1 < len(sql) and sql[i + 1] == quote:
                        i += 1
                    else:
                        quote = ""
            elif char in "'\"`":
                quote = char
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            i += 1
        result.append(normalize(sql[start : i - 1]))
    return sorted(result)


def table_snapshot(conn: sqlite3.Connection, name: str, sql: str) -> dict:
    columns = sorted([list(row)[1:] for row in conn.execute(f'PRAGMA table_xinfo("{name}")')])
    indexes = {}
    for row in conn.execute(f'PRAGMA index_list("{name}")'):
        index = row[1]
        ddl = conn.execute("SELECT sql FROM sqlite_schema WHERE name=?", (index,)).fetchone()
        indexes[index] = {
            "unique": row[2],
            "origin": row[3],
            "partial": row[4],
            "columns": [[r[0], *r[2:]] for r in conn.execute(f'PRAGMA index_xinfo("{index}")')],
            "sql": normalize((ddl[0] if ddl else None) or ""),
        }
    return {
        "columns": columns,
        "indexes": indexes,
        "foreign_keys": [list(r) for r in conn.execute(f'PRAGMA foreign_key_list("{name}")')],
        "checks": checks(sql),
        "autoincrement": "AUTOINCREMENT" in sql.upper(),
        "column_order": [r[1] for r in conn.execute(f'PRAGMA table_xinfo("{name}")')],
        "sql": normalize(sql),
    }


def snapshot(conn: sqlite3.Connection) -> dict:
    objects = conn.execute(
        "SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    tables = {}
    triggers = {}
    for kind, name, _, sql in objects:
        if kind == "trigger":
            triggers[name] = normalize(sql)
        if kind != "table":
            continue
        tables[name] = table_snapshot(conn, name, sql)
    return {
        "user_version": conn.execute("PRAGMA user_version").fetchone()[0],
        "tables": tables,
        "triggers": triggers,
    }


def matches_table(actual: dict, variant: dict) -> bool:
    indexes = dict(variant["indexes"])
    for name in (
        fleet_hub_status_projection.PAGE_INDEX,
        fleet_hub_status_projection.RECEIPT_INDEX,
        fleet_hub_status_projection.WINNER_INDEX,
        "events_node_received",
    ):
        if name not in actual["indexes"]:
            indexes.pop(name, None)
    return actual == {**variant, "indexes": indexes}


def compatible(actual: dict, required: dict) -> bool:
    expected = {key: value for key, value in required.items() if key not in {"optional", "variants"}}
    for kind, objects in required["optional"].items():
        expected[kind] = dict(expected[kind])
        for name, structure in objects.items():
            if name in actual[kind]:
                expected[kind][name] = structure
    expected["tables"] = dict(expected["tables"])
    for name, variants in required["variants"].items():
        table = actual["tables"].get(name)
        if table is not None and any(matches_table(table, variant) for variant in variants):
            expected["tables"][name] = table
    return actual == expected


def use_lazy_features(conn: sqlite3.Connection) -> None:
    """Exercise supported feature entry points, without copying their DDL."""
    from brigade import (
        fleet_hub_policy_api,
        fleet_mcp_inventory,
        fleet_policy_migration,
        fleet_project_board,
        fleet_skills_review,
        worklore_edges,
    )
    from tests.fixtures import fleet_project_board as board_fixture

    fleet_mcp_inventory.store_report(
        conn,
        "schema-probe",
        {
            "schema_version": 1,
            "brigade_version": "0.0.0",
            "observed_at": "2026-01-01T00:00:00+00:00",
            "catalog_present": False,
            "servers": [],
            "harnesses": [],
        },
    )
    fleet_hub_policy_api.read_inventory(conn)
    fleet_skills_review.load_view(conn)
    fleet_project_board.store_snapshot(conn, board_fixture.snapshot())
    fleet_policy_migration.ensure_schema(conn)
    worklore_edges.ensure_schema(conn)
    conn.commit()


def discover_schema_helpers(conn: sqlite3.Connection) -> None:
    """Exercise all fleet schema helpers, including future lazy families.

    CI-node caches and export sinks own separate databases, not the hub file.
    Other CREATE-bearing fleet modules must expose a schema helper or be the
    hub's startup/migration owner. A new unclassified DDL owner fails lockstep.
    """
    for path in sorted((ROOT / "src/brigade").glob("fleet*.py")):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        helpers = [
            node.name
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in {"ensure_schema", "init_schema"}
        ]
        if helpers:
            module = importlib.import_module(f"brigade.{path.stem}")
            for name in helpers:
                getattr(module, name)(conn)
        elif re.search(r"CREATE\s+(?:TABLE|INDEX|TRIGGER)\b", source, re.I):
            assert path.stem in {
                "fleet_hub",
                "fleet_hub_claims",
                "fleet_hub_schema_repair",  # Run through fleet_hub.init_db.
                "fleet_ci_node",
                "fleet_export",
            }, f"unclassified schema owner: {path.name}"
    conn.commit()


def upgrade_inputs():
    """Release captures plus the supported hand-built regression layouts."""
    for folder in [
        ROOT / "registry/skills/verify-brigade/storage-parity-fixtures",
        REQUIRED.parent / "upgrade-fixtures",
    ]:
        for path in sorted(folder.glob("*.sql")):
            yield path.stem, path.read_text(encoding="utf-8")
    builders = {
        "test_fleet_hub_sealed.py": ["legacy_hub"],
        "test_fleet_messages.py": ["test_schema_migrates_existing_version_26_message_rows"],
        "test_fleet_message_grants.py": ["test_v30_migration_preserves_message_digest"],
        "test_fleet_model_roster.py": ["_v14_database"],
        "test_fleet_claims.py": ["test_pre_holder_token_claims_table_is_recreated", "_schema_13_database"],
        "test_run_preference.py": ["test_hub_preference_v18_row_survives_v19_migration"],
        "test_fleet_deck_badges.py": [],
        "test_fleet_command_deck.py": [],
        "test_fleet_cloud.py": ["test_v4_migration_preserves_existing_rows"],
        "test_fleet_nodes.py": ["_pre_holder_token_db"],
        "test_fleet_events_schema_upgrade.py": [],
        # The pre-memory optional table (#2710): a live hub keeps this shape until the first report upgrades it.
        "test_fleet_t3_health.py": [],
        "test_fleet_claim_generations.py": [
            "test_schema33_migration_preserves_retirements_and_starts_conservative_horizon"
        ],
    }
    yield (
        "model-policy-rebuild",
        """CREATE TABLE model_policy (
        seat TEXT, provider TEXT NOT NULL, model TEXT NOT NULL, enabled INTEGER NOT NULL,
        limit_count INTEGER, notes TEXT, updated_at TEXT NOT NULL, PRIMARY KEY(provider, model));""",
    )
    for file, functions in builders.items():
        tree = ast.parse((ROOT / "tests" / file).read_text(encoding="utf-8"))
        if not functions:
            nodes = [n for n in tree.body if isinstance(n, ast.Assign)]
        else:
            nodes = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name in functions]
        ddl = []
        for node in nodes:
            for n in ast.walk(node):
                try:
                    value = ast.literal_eval(n)
                except (ValueError, TypeError, SyntaxError):
                    continue
                if isinstance(value, str) and value.strip().upper().startswith("CREATE TABLE"):
                    ddl.append(value)
        if ddl:
            yield file.removesuffix(".py"), ";\n".join(ddl) + ";"

    tree = ast.parse((ROOT / "tests/test_fleet_claim_release.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name in {
            "test_v2_claim_rows_survive_the_lease_column_upgrade",
            "test_lease_column_upgrade_is_safe_under_concurrent_init",
        }:
            for value in ast.walk(node):
                try:
                    ddl = ast.literal_eval(value)
                except (ValueError, TypeError, SyntaxError):
                    continue
                if isinstance(ddl, str) and ddl.startswith("CREATE TABLE claims"):
                    yield node.name, ddl + ";"


def databases(directory: Path):
    for name, ddl in [("fresh", ""), *upgrade_inputs()]:
        path = directory / f"{name}.db"
        with closing(sqlite3.connect(path)) as conn:
            conn.executescript(ddl)
            conn.commit()
            if ddl:
                with closing(sqlite3.connect(directory / f"{name}.raw.db")) as raw:
                    conn.backup(raw)
            if name == "schema-51-before-rex":
                # Validate the complete table shape before Python's additive repair too.
                with closing(sqlite3.connect(directory / "sessions-before-rex.db")) as legacy:
                    conn.backup(legacy)
                    yield "sessions-before-rex", legacy
                # Preserve the previously accepted layout that added cloud context after the provider link.
                with closing(sqlite3.connect(directory / "sessions-cloud-last-before-rex.db")) as legacy:
                    conn.backup(legacy)
                    legacy.execute("ALTER TABLE interactive_sessions DROP COLUMN cloud_context_json")
                    legacy.execute("ALTER TABLE interactive_sessions ADD COLUMN cloud_context_json TEXT")
                    yield "sessions-cloud-last-before-rex", legacy
        conn = fleet_hub.init_db(path)
        try:
            yield name, conn
        finally:
            conn.close()
    # Both shapes use schema 51. Rust must accept the legacy table before Python repairs it.
    path = directory / "telemetry-before-pressure.db"
    with closing(fleet_hub.init_db(path)) as conn:
        conn.execute("ALTER TABLE fleet_machine_telemetry DROP COLUMN swap_pressure")
        conn.execute("ALTER TABLE fleet_machine_telemetry DROP COLUMN memory_pressure")
        conn.commit()
        yield "telemetry-before-pressure", conn
    with closing(fleet_hub.init_db(path)) as conn:
        yield "telemetry-after-pressure", conn
    # Existing v51 hubs are readable by Rust before Python adds the local gate table.
    before_path = directory / "ci-before-local-gates.db"
    with closing(fleet_hub.init_db(before_path)) as conn:
        conn.execute("DROP TABLE ci_local_gates")
        conn.execute("PRAGMA user_version=51")
        conn.commit()
        yield "ci-before-local-gates", conn
    after_path = directory / "ci-after-local-gates.db"
    with closing(sqlite3.connect(before_path)) as before, closing(sqlite3.connect(after_path)) as after:
        before.backup(after)
    with closing(fleet_hub.init_db(after_path)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone() == (51,)
        assert conn.execute("SELECT * FROM ci_local_gates").fetchall() == []
        yield "ci-after-local-gates", conn
    # Existing v51 databases are valid until the Python startup repair adds
    # the master roster table. The fresh and repaired table must match.
    roster_path = directory / "master-roster-upgrade.db"
    with closing(fleet_hub.init_db(roster_path)) as conn:
        conn.execute("DROP TABLE fleet_master_roster_revisions")
        conn.commit()
        yield "master-roster-before", conn
    with closing(fleet_hub.init_db(roster_path)) as conn, closing(sqlite3.connect(directory / "fresh.db")) as fresh:
        assert conn.execute("SELECT * FROM fleet_master_roster_revisions").fetchall() == []
        ddl = "SELECT sql FROM sqlite_schema WHERE name = 'fleet_master_roster_revisions'"
        assert conn.execute(ddl).fetchone() == fresh.execute(ddl).fetchone()
        yield "master-roster-after", conn
    # Existing v51 hubs are also readable by Rust before Python adds the
    # latest-status projection and its maintenance trigger.
    status_before_path = directory / "status-before-projection.db"
    with closing(fleet_hub.init_db(status_before_path)) as conn:
        conn.executescript(DROP_STATUS_PROJECTION.read_text(encoding="utf-8"))
        yield "status-before-projection", conn
    status_after_path = directory / "status-after-projection.db"
    with closing(sqlite3.connect(status_before_path)) as before, closing(sqlite3.connect(status_after_path)) as after:
        before.backup(after)
    with closing(fleet_hub.init_db(status_after_path)) as conn:
        assert conn.execute("SELECT * FROM fleet_latest_status").fetchall() == []
        yield "status-after-projection", conn
    # Rust can start before Python repairs the v51 receipt index.
    receipt_path = directory / "events-before-node-received.db"
    with closing(fleet_hub.init_db(receipt_path)) as conn:
        conn.execute("DROP INDEX events_node_received")
        yield "events-before-node-received", conn
    receipt_after_path = directory / "events-after-node-received.db"
    with closing(sqlite3.connect(receipt_path)) as before, closing(sqlite3.connect(receipt_after_path)) as after:
        before.backup(after)
    with closing(fleet_hub.init_db(receipt_after_path)) as conn:
        assert [row[2] for row in conn.execute("PRAGMA index_info(events_node_received)")] == ["node_id", "received_at"]
        yield "events-after-node-received", conn
    # An older v51 projection may still have the computed receipt index.
    with closing(fleet_hub.init_db(directory / "status-before-active-index-removal.db")) as conn:
        conn.execute(
            "CREATE INDEX fleet_latest_status_active ON fleet_latest_status "
            "(CASE WHEN lower(trim(received_at)) NOT IN ('now', 'subsec', 'subsecond') THEN julianday(received_at) END)"
        )
        yield "status-before-active-index-removal", conn
    # Python startup and same-version repair create the v51 roster table.
    # The fixture exercises the roster DDL accepted by Rust.
    with closing(fleet_hub.init_db(directory / f"{ROSTER_COMPAT_FIXTURE.stem}.db")) as conn:
        conn.executescript(ROSTER_COMPAT_FIXTURE.read_text(encoding="utf-8"))
        yield ROSTER_COMPAT_FIXTURE.stem, conn
    # Existing regression builders remove additive columns from a current DB.
    # Replay their complete old-table shapes, rather than accepting column-wise unions.
    drops = {
        "messages-sealed": ("fleet_messages", ["envelope", "envelope_bytes", "content_state"]),
        "sessions-cloud": ("interactive_sessions", ["rex_metadata_json", "cloud_context_json"]),
        "sessions-provider": ("interactive_sessions", ["rex_metadata_json", "provider_link_json"]),
        "events-context": ("events", ["context"]),
        "model-native": ("model_policy", ["t3_model"]),
        "principals-v45": ("fleet_message_principals", ["authorization_enrollment_epoch", "grant_epoch"]),
        "principal-enrollment": ("fleet_message_principals", ["enrollment_id"]),
        "message-sealed-reply": ("fleet_messages", ["sealed_reply_to"]),
        "paging-access": ("fleet_read_snapshots", ["last_access"]),
        "work-links-owner": ("work_links", ["adapter_id", "owner_node"]),
        "work-import-owner": ("work_import_keys", ["owner_node"]),
        "work-links-version": ("work_links", ["source_version"]),
        "questions-late": (
            "fleet_questions",
            [
                "late_answer_message_id",
                "late_answered_at",
                "operator_reply_after_desktop_message_id",
                "operator_reply_after_desktop_at",
            ],
        ),
    }
    for name, (table, columns) in drops.items():
        path = directory / f"{name}.db"
        conn = fleet_hub.init_db(path)
        cleanup = {
            "work-links-owner": ["DROP INDEX work_links_adapter", "DROP INDEX work_links_owner"],
            "work-import-owner": ["DROP INDEX work_import_keys_adapter", "DROP INDEX work_import_keys_owner"],
            "messages-sealed": ["DROP INDEX fleet_messages_sealed_acked"],
            "sessions-provider": ["DROP INDEX interactive_sessions_active_observer"],
            "questions-late": ["DROP TRIGGER fleet_questions_reply"],
        }
        for sql in cleanup.get(name, []):
            conn.execute(sql)
        for column in columns:
            conn.execute(f'ALTER TABLE "{table}" DROP COLUMN "{column}"')
        conn.execute("PRAGMA user_version=0")
        conn.commit()
        conn.close()
        conn = fleet_hub.init_db(path)
        try:
            yield name, conn
        finally:
            conn.close()
    conn = fleet_hub.init_db(directory / "lazy.db")
    use_lazy_features(conn)
    discover_schema_helpers(conn)
    try:
        yield "lazy", conn
    finally:
        conn.close()


def repair_variants(directory: Path):
    """Same-version v51 repair outputs for every subset of additive columns.

    Each combination is applied to a copy of a fresh v51 database without
    changing ``user_version``, then repaired by Python's ``init_db``. The
    resulting table layouts (column order/DDL) are recorded in required.json so
    Rust's schema gate accepts every layout its own additive repair can
    produce.
    """
    from brigade import fleet_hub_paging, fleet_hub_questions

    groups: dict[str, list[str]] = {}
    for table, column, _ddl in fleet_hub._ADDITIVE_COLUMNS:
        groups.setdefault(table, []).append(column)
    for name, _kind in fleet_hub_questions.ADDITIVE_COLUMNS:
        groups.setdefault("fleet_questions", []).append(name)
    groups.setdefault("fleet_read_snapshots", []).append(fleet_hub_paging._LAST_ACCESS_COLUMN)
    cleanup = {
        "fleet_messages": ["DROP INDEX IF EXISTS fleet_messages_sealed_acked"],
        "interactive_sessions": ["DROP INDEX IF EXISTS interactive_sessions_active_observer"],
        "fleet_message_principals": [
            f"DROP TRIGGER IF EXISTS fleet_read_visibility_{table}_{event}"
            for table in ("nodes", "fleet_message_principals", "fleet_message_send_grants")
            for event in ("insert", "delete", "update")
        ],
        "fleet_questions": ["DROP TRIGGER IF EXISTS fleet_questions_reply"],
        "fleet_events": ["DROP INDEX IF EXISTS fleet_events_producer"],
    }
    base = directory / "repair-base.db"
    with closing(fleet_hub.init_db(base)):
        pass
    try:
        for table, columns in sorted(groups.items()):
            for size in range(1, len(columns) + 1):
                for subset in itertools.combinations(columns, size):
                    with closing(sqlite3.connect(base)) as source, closing(sqlite3.connect(":memory:")) as conn:
                        source.backup(conn)
                        for sql in cleanup.get(table, ()):
                            conn.execute(sql)
                        for column in subset:
                            conn.execute(f'ALTER TABLE "{table}" DROP COLUMN "{column}"')
                        conn.commit()
                        # In-memory same-version repair: same statements as init_db,
                        # without a per-combination file fsync.
                        fleet_hub._init_schema(conn, Path("repair-work.db"))
                        name = f"repair-{table}-{'-'.join(subset)}"
                        sql = conn.execute(
                            "SELECT sql FROM sqlite_schema WHERE type='table' AND name=?", (table,)
                        ).fetchone()[0]
                        yield name, table, table_snapshot(conn, table, sql)
    finally:
        for suffix in ("", "-wal", "-shm", "-journal"):
            path = Path(f"{base}{suffix}")
            if path.exists():
                path.unlink()


def generate(directory: Path) -> dict:
    snapshots = {name: snapshot(conn) for name, conn in databases(directory)}
    fresh = snapshots["fresh"]
    assert {"fleet_findings", "fleet_finding_grants"} <= set(fresh["tables"])
    lazy = snapshots["lazy"]
    required = dict(fresh)
    required["tables"] = {
        name: table
        for name, table in fresh["tables"].items()
        if name in snapshots["ci-before-local-gates"]["tables"]
        and name in snapshots["status-before-projection"]["tables"]
        and name in snapshots["master-roster-before"]["tables"]
    }
    required["triggers"] = {
        name: trigger
        for name, trigger in fresh["triggers"].items()
        if name in snapshots["status-before-projection"]["triggers"]
    }
    required["optional"] = {
        kind: {name: value for name, value in lazy[kind].items() if name not in required[kind]}
        for kind in ["tables", "triggers"]
    }
    roster = snapshots[ROSTER_COMPAT_FIXTURE.stem]["tables"][ROSTER_TABLE]
    required["optional"]["tables"][ROSTER_TABLE] = roster
    variants = {}
    for source, actual in snapshots.items():
        if source in {ROSTER_COMPAT_FIXTURE.stem, "events-before-node-received"}:
            continue
        for name, table in actual["tables"].items():
            values = variants.setdefault(name, [])
            if table not in values:
                values.append(table)
    for source, table_name, table in repair_variants(directory):
        values = variants.setdefault(table_name, [])
        if table not in values:
            values.append(table)
    required["variants"] = variants
    return required


def dump_fresh_sql(conn: sqlite3.Connection) -> str:
    """The exact DDL sqlite_schema holds after Python's fresh init_db."""
    rows = conn.execute(
        "SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' "
        "ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 WHEN 'trigger' THEN 2 ELSE 3 END, name"
    ).fetchall()
    # Keep SQLite's stored DDL bytes, including any trailing whitespace inside
    # the statement before the semicolon. Rust executes this in one transaction.
    return FRESH_HEADER + "".join(f"{sql};\n" for (sql,) in rows)


def _is_timestamp(value: object) -> bool:
    return isinstance(value, str) and _TIMESTAMP.fullmatch(value) is not None


def _sql_literal(value: object) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, bytes):
        return f"X'{value.hex()}'"
    return "'" + str(value).replace("'", "''") + "'"


def _quoted(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def timestamp_cell_count(conn: sqlite3.Connection) -> int:
    """Count timestamp cells in the seeded rows a fresh init_db leaves behind."""
    count = 0
    tables = conn.execute(
        "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    for (table,) in tables:
        for row in conn.execute(f"SELECT * FROM {_quoted(table)}").fetchall():
            count += sum(1 for value in row if _is_timestamp(value))
    return count


def dump_seed_sql(conn: sqlite3.Connection) -> str:
    """The default rows Python's fresh init_db inserts, with SQLite `now` timestamps.

    The `_NOW_SQL` token is second-precision SQLite time. Rust substitutes its
    clock's Python-`isoformat` timestamp for it (see ownership.rs), matching
    what `fleet_hub._utc_now()` would seed under the same clock; executing this
    file directly (lockstep fixtures) still yields a valid timestamp.
    """
    lines = []
    tables = conn.execute(
        "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    for (table,) in tables:
        columns = [row[1] for row in conn.execute(f"PRAGMA table_info({_quoted(table)})")]
        rows = conn.execute(f"SELECT * FROM {_quoted(table)}").fetchall()
        if not rows:
            continue
        names = ", ".join(_quoted(column) for column in columns)
        for row in rows:
            values = ", ".join(_NOW_SQL if _is_timestamp(value) else _sql_literal(value) for value in row)
            lines.append(f"INSERT INTO {_quoted(table)} ({names}) VALUES ({values});")
    # Python's fresh init_db also leaves one sqlite_sequence row behind: the
    # fleet_message_sends backfill INSERT..SELECT runs (inserting nothing) and
    # SQLite still creates its sequence entry at seq 0. Storage parity dumps
    # sqlite_sequence by rowid, so a Rust-created database must create that
    # row first, exactly here, or its row order differs from Python's.
    if conn.execute(
        "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='sqlite_sequence'"
    ).fetchone():
        for name, seq in conn.execute("SELECT name, seq FROM sqlite_sequence ORDER BY rowid"):
            lines.append(
                f"INSERT INTO \"sqlite_sequence\" (\"name\", \"seq\") "
                f"VALUES ({_sql_literal(name)}, {_sql_literal(seq)});"
            )
    return FRESH_SEED_HEADER + "\n".join(lines) + ("\n" if lines else "")


def data_snapshot(conn: sqlite3.Connection) -> dict[str, list[tuple]]:
    """All table rows, with timestamps replaced by a placeholder."""
    snapshot_data = {}
    tables = conn.execute(
        "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    for (table,) in tables:
        rows = [
            tuple("<timestamp>" if _is_timestamp(value) else value for value in row)
            for row in conn.execute(f"SELECT * FROM {_quoted(table)}").fetchall()
        ]
        if rows:
            snapshot_data[table] = sorted(rows, key=repr)
    return snapshot_data


def repair_contract() -> dict:
    """The same-version v51 additive repair statements Rust applies, from Python."""
    from brigade import (
        fleet_ci_schema,
        fleet_hub_claims,
        fleet_hub_events,
        fleet_hub_identity,
        fleet_hub_message_keys,
        fleet_hub_messages,
        fleet_hub_paging,
        fleet_hub_questions,
        fleet_hub_schema_repair,
        fleet_hub_status_projection,
    )

    def objects(items: list[tuple[str, str, str]]) -> list[dict]:
        return [{"kind": kind, "name": name, "ddl": ddl} for kind, name, ddl in items]

    schema_objects = objects(
        [
            *fleet_hub_events.SCHEMA_OBJECTS,
            *fleet_ci_schema.LOCAL_GATE_SCHEMA_OBJECTS,
            ("table", "fleet_master_roster_revisions", fleet_hub_schema_repair.MASTER_ROSTER_DDL),
        ]
    )
    questions_objects = [
        {"name": name, "ddl": ddl} for name, ddl in fleet_hub_questions._OBJECTS
    ]
    questions_columns = [
        {
            "name": name,
            "ddl": f"ALTER TABLE fleet_questions ADD COLUMN {name} {kind}",
        }
        for name, kind in fleet_hub_questions.ADDITIVE_COLUMNS
    ]
    return {
        "user_version": fleet_hub.SCHEMA_VERSION,
        "additive_columns": [
            {"table": table, "column": column, "ddl": ddl}
            for table, column, ddl in fleet_hub._ADDITIVE_COLUMNS
        ],
        "additive_indexes": [
            {"name": name, "ddl": ddl} for name, ddl in fleet_hub._ADDITIVE_INDEXES
        ],
        "reply_backfills": [
            {"column": column, "sql": sql}
            for column, sql in fleet_hub_messages.REPLY_BACKFILLS
        ],
        "sealed_acked_index": {
            "name": fleet_hub_schema_repair.SEALED_ACKED_INDEX,
            "ddl": fleet_hub_schema_repair.SEALED_ACKED_INDEX_DDL,
        },
        "schema_objects": schema_objects,
        "status_projection": {
            "legacy_active_index": fleet_hub_status_projection._LEGACY_ACTIVE_INDEX,
            "table": fleet_hub_status_projection.TABLE,
            "objects": objects(fleet_hub_status_projection._SCHEMA_OBJECTS),
            "backfill": [
                f"DELETE FROM {fleet_hub_status_projection.TABLE}",
                fleet_hub_status_projection.BACKFILL_SQL,
            ],
        },
        "questions": {
            "objects": questions_objects,
            "additive_columns": questions_columns,
            "legacy_filter": fleet_hub_questions.LEGACY_FILTER,
            "legacy_update": fleet_hub_questions.LEGACY_UPDATE,
            "trigger_name": "fleet_questions_reply",
            "trigger_ddl": fleet_hub_questions._TRIGGER,
        },
        "paging": {
            "objects": objects(list(fleet_hub_paging._SCHEMA)),
            "visibility_prefix": "fleet_read_visibility_",
            "visible_update": f"UPDATE fleet_read_snapshot_rows SET visible={fleet_hub_paging._VISIBLE_SQL}",
            "last_access_column": fleet_hub_paging._LAST_ACCESS_COLUMN,
            "last_access_alter": fleet_hub_paging._LAST_ACCESS_ALTER,
            "last_access_backfill": fleet_hub_paging._LAST_ACCESS_BACKFILL,
        },
        "message_keys": {"objects": objects(list(fleet_hub_message_keys.SCHEMA))},
        "identity": {"objects": objects(list(fleet_hub_identity.SCHEMA))},
        "events": {
            "schema": list(fleet_hub_events._SCHEMA),
            "producer_column": "producer",
            "producer_column_ddl": fleet_hub_events.PRODUCER_COLUMN_DDL,
            "generation_column": "generation",
            "generation_column_ddl": fleet_hub_events.GENERATION_COLUMN_DDL,
            "producer_index_ddl": fleet_hub_events.PRODUCER_INDEX_DDL,
            "message_created": fleet_hub_events.MESSAGE_CREATED,
        },
        "claims": {
            "max_claim_targets": fleet_hub_claims.MAX_CLAIM_TARGETS,
            "max_retired_holders": fleet_hub_claims.MAX_RETIRED_HOLDERS,
            "max_generation": fleet_hub_claims.MAX_GENERATION,
            "fence_schema": fleet_hub_claims._FENCE_SCHEMA,
            "retired_schema": fleet_hub_claims._RETIRED_SCHEMA,
            "retired_legacy_schema": fleet_hub_claims._RETIRED_V33_SCHEMA,
            "retired_indexes": list(fleet_hub_claims._RETIRED_INDEXES),
        },
    }


def capture_repair() -> None:
    REPAIR_CONTRACT.write_text(
        json.dumps(repair_contract(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _lazy_schema_objects(conn: sqlite3.Connection) -> set[tuple[str, str]]:
    return {
        (kind, name)
        for kind, name in conn.execute(
            "SELECT type, name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' "
            "AND sql IS NOT NULL AND type IN ('table', 'index', 'trigger')"
        )
    }


def _lazy_ddl(conn: sqlite3.Connection, ensure_schema) -> list[str]:
    statements: list[str] = []
    conn.set_trace_callback(statements.append)
    try:
        ensure_schema(conn)
    finally:
        conn.set_trace_callback(None)
    return [statement for statement in statements if _LAZY_DDL.match(statement)]


def _apply_lazy_spec(conn: sqlite3.Connection, spec: dict) -> None:
    """Mirror Rust's lazy ensure: canonical DDL plus missing-column upgrades."""
    for statement in spec["statements"]:
        conn.execute(statement)
    for upgrade in spec.get("column_upgrades", []):
        columns = {
            row[1]
            for row in conn.execute(f'PRAGMA table_info("{upgrade["table"]}")')
        }
        if upgrade["column"] not in columns:
            conn.execute(upgrade["ddl"])


def lazy_contract() -> dict:
    """Canonical lazy-family DDL captured from Python's ensure_schema functions."""
    families: dict[str, dict] = {}
    with tempfile.TemporaryDirectory() as directory:
        base_path = Path(directory) / "fresh.db"
        with closing(fleet_hub.init_db(base_path)):
            pass
        for family, module_name in sorted(LAZY_FAMILIES.items()):
            module = importlib.import_module(module_name)
            ensure_schema = module.ensure_schema
            with closing(sqlite3.connect(base_path)) as source, closing(
                sqlite3.connect(":memory:")
            ) as conn:
                source.backup(conn)
                before = _lazy_schema_objects(conn)
                statements = _lazy_ddl(conn, ensure_schema)
                after = _lazy_schema_objects(conn)
            added = after - before
            new_tables = sorted(name for kind, name in added if kind == "table")
            new_indexes = sorted(name for kind, name in added if kind == "index")
            new_triggers = sorted(name for kind, name in added if kind == "trigger")
            upgrades = []
            if family in LAZY_COLUMN_UPGRADES:
                table, column = LAZY_COLUMN_UPGRADES[family]
                with closing(sqlite3.connect(base_path)) as source, closing(
                    sqlite3.connect(":memory:")
                ) as legacy:
                    source.backup(legacy)
                    ensure_schema(legacy)
                    legacy.execute(f'ALTER TABLE "{table}" DROP COLUMN "{column}"')
                    legacy.commit()
                    added_ddl = [
                        statement
                        for statement in _lazy_ddl(legacy, ensure_schema)
                        if statement not in statements
                    ]
                assert len(added_ddl) == 1, (family, added_ddl)
                upgrades.append({"table": table, "column": column, "ddl": added_ddl[0]})
            objects = [
                *({"kind": "table", "name": name} for name in new_tables),
                *({"kind": "index", "name": name} for name in new_indexes),
                *({"kind": "trigger", "name": name} for name in new_triggers),
            ]
            families[family] = {
                "statements": statements,
                "objects": objects,
                "column_upgrades": upgrades,
            }
    return {"user_version": fleet_hub.SCHEMA_VERSION, "families": families}


def capture_lazy() -> None:
    LAZY_CONTRACT.write_text(
        json.dumps(lazy_contract(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def check_lazy_contract(required: dict) -> None:
    """Keep Python's lazy ensure_schema DDL and Rust's catalog in lockstep."""
    recorded = json.loads(LAZY_CONTRACT.read_text(encoding="utf-8"))
    assert recorded == lazy_contract(), (
        "lazy-v51.json drifted from Python ensure_schema DDL; run lockstep.py --generate"
    )
    assert recorded["user_version"] == fleet_hub.SCHEMA_VERSION
    families = recorded["families"]
    assert set(families) == set(LAZY_FAMILIES)
    # The fresh/repair startup add-ons are not lazy; every other optional
    # object must belong to exactly one captured lazy family.
    startup_tables = {
        "ci_local_gates",
        "fleet_latest_status",
        "fleet_master_roster_revisions",
    }
    startup_triggers = {
        "fleet_latest_status_insert",
        "fleet_latest_status_update",
        "fleet_latest_status_delete",
    }
    covered_tables = {
        object["name"]
        for spec in families.values()
        for object in spec["objects"]
        if object["kind"] == "table"
    }
    covered_triggers = {
        object["name"]
        for spec in families.values()
        for object in spec["objects"]
        if object["kind"] == "trigger"
    }
    assert covered_tables == set(required["optional"]["tables"]) - startup_tables, (
        "lazy-v51.json does not cover every optional table"
    )
    assert covered_triggers == set(required["optional"]["triggers"]) - startup_triggers, (
        "lazy-v51.json does not cover every optional trigger"
    )
    with tempfile.TemporaryDirectory() as directory:
        base_path = Path(directory) / "fresh.db"
        with closing(fleet_hub.init_db(base_path)):
            pass
        with closing(sqlite3.connect(base_path)) as base:
            for family, spec in families.items():
                with closing(sqlite3.connect(":memory:")) as conn:
                    base.backup(conn)
                    before = snapshot(conn)
                    _apply_lazy_spec(conn, spec)
                    after = snapshot(conn)
                    added_tables = set(after["tables"]) - set(before["tables"])
                    added_triggers = set(after["triggers"]) - set(before["triggers"])
                    assert added_tables == {
                        object["name"]
                        for object in spec["objects"]
                        if object["kind"] == "table"
                    }, f"lazy-v51.json table drift: {family}"
                    assert added_triggers == {
                        object["name"]
                        for object in spec["objects"]
                        if object["kind"] == "trigger"
                    }, f"lazy-v51.json trigger drift: {family}"
                    for name in added_tables:
                        assert after["tables"][name] == required["optional"]["tables"][name], (
                            f"lazy-v51.json differs from required.json: {name}"
                        )
                    for name in added_triggers:
                        assert after["triggers"][name] == required["optional"]["triggers"][name], (
                            f"lazy-v51.json differs from required.json: {name}"
                        )
                    assert compatible(after, required), f"lazy-v51.json drift: {family}"
                    schema_version = conn.execute("PRAGMA schema_version").fetchone()[0]
                    _apply_lazy_spec(conn, spec)
                    assert (
                        conn.execute("PRAGMA schema_version").fetchone()[0] == schema_version
                    ), f"lazy-v51.json ensure is not idempotent: {family}"
                    for upgrade in spec.get("column_upgrades", []):
                        conn.execute(
                            f'ALTER TABLE "{upgrade["table"]}" DROP COLUMN "{upgrade["column"]}"'
                        )
                        _apply_lazy_spec(conn, spec)
                        assert (
                            snapshot(conn)["tables"][upgrade["table"]]
                            == required["optional"]["tables"][upgrade["table"]]
                        ), f"lazy-v51.json column upgrade drift: {family}"
                        assert compatible(snapshot(conn), required), (
                            f"lazy-v51.json column upgrade drift: {family}"
                        )


_CREATE_DDL = re.compile(r"\s*CREATE\b", re.IGNORECASE)


def _capture_create_statements(ensure_fn) -> list[str]:
    with closing(sqlite3.connect(":memory:")) as conn:
        statements: list[str] = []
        conn.set_trace_callback(statements.append)
        ensure_fn(conn)
        return [statement.strip() for statement in statements if _CREATE_DDL.match(statement)]


def migrate_contract() -> dict:
    """Canonical pre-v51 migration DDL and constants captured from Python."""
    from brigade import (
        fleet_admin_stats,
        fleet_ci_schema,
        fleet_hub_actions,
        fleet_hub_audit,
        fleet_hub_claims,
        fleet_hub_enrollment,
        fleet_hub_findings,
        fleet_hub_grokbot,
        fleet_hub_messages,
        fleet_hub_model_roster,
        fleet_hub_policy,
        fleet_hub_preference,
        fleet_hub_routing,
        fleet_hub_schema_repair,
        fleet_hub_sessions,
        fleet_model_roster,
        fleet_policy,
        fleet_policy_delegation,
        worklore_campaigns,
        worklore_store,
    )

    message_creates = _capture_create_statements(
        lambda conn: fleet_hub_messages.ensure_schema(conn, prune_messages=False)
    )
    assert len(message_creates) == 13, len(message_creates)
    admin_stats_creates = _capture_create_statements(
        lambda conn: fleet_admin_stats.ensure_schema(conn, prune=False)
    )
    assert len(admin_stats_creates) == 3, len(admin_stats_creates)
    actions_creates = _capture_create_statements(fleet_hub_actions.ensure_schema)
    assert len(actions_creates) == 8, len(actions_creates)
    empty_policy = fleet_policy.parse_document(fleet_policy.empty_document())

    return {
        "user_version": fleet_hub.SCHEMA_VERSION,
        "events_schema": fleet_hub._SCHEMA.strip(),
        "events_additive_columns": [
            ["exit_status", "INTEGER"],
            ["capability_fingerprint", "TEXT"],
            ["repo_identity", "TEXT"],
            ["context", "TEXT"],
        ],
        "claims_schema": fleet_hub._CLAIMS_SCHEMA.strip(),
        "claims_additive_columns": [
            ["harness", "TEXT"],
            ["role", "TEXT"],
            ["job", "TEXT"],
            ["session", "TEXT"],
            ["lock_token", "TEXT"],
            ["lock_acquired_at", "TEXT"],
            ["lock_run_dir", "TEXT"],
        ],
        "claim_fences_schema": fleet_hub_claims._FENCE_SCHEMA.strip(),
        "claim_retired_schema": fleet_hub_claims._RETIRED_SCHEMA.strip(),
        "claim_retired_indexes": [s.strip() for s in fleet_hub_claims._RETIRED_INDEXES],
        "max_claim_targets": fleet_hub_claims.MAX_CLAIM_TARGETS,
        "core_tables_and_indexes": [
            "CREATE INDEX IF NOT EXISTS events_run_seq ON events (node_id, run_id, sequence)",
            "CREATE INDEX IF NOT EXISTS events_received_at ON events (received_at)",
            "CREATE INDEX IF NOT EXISTS events_grokbot_run_seq "
            "ON events (run_id, sequence, received_at, digest) WHERE harness = 'grokbot'",
            fleet_hub._NODES_SCHEMA.strip(),
            fleet_hub_schema_repair.MASTER_ROSTER_DDL.strip(),
            fleet_hub._CLOUD_LEASES_SCHEMA.strip(),
            fleet_hub._CLOUD_PROVIDER_STATE_SCHEMA.strip(),
            fleet_hub._CLOUD_GLOBAL_STATE_SCHEMA.strip(),
            fleet_hub._MODEL_LEASES_SCHEMA.strip(),
        ],
        "cloud_provider_aliases": sorted(
            [alias, canonical] for alias, canonical in fleet_hub.CLOUD_PROVIDER_ALIASES.items()
        ),
        "model_policy_schema": fleet_hub._MODEL_POLICY_SCHEMA.strip(),
        "core_lease_indexes": [
            "CREATE INDEX IF NOT EXISTS cloud_leases_active ON cloud_leases (provider, expires_at)",
            "CREATE INDEX IF NOT EXISTS model_leases_active ON model_leases (seat, expires_at)",
        ],
        "grokbot_schema": fleet_hub_grokbot.GROKBOT_SCHEMA.strip(),
        "grokbot_job_additive_columns": [
            [col, kind] for col, kind in fleet_hub_grokbot._JOB_ADDITIVE_COLUMNS.items()
        ],
        "grokbot_operation_additive_columns": [
            [col, kind] for col, kind in fleet_hub_grokbot._OPERATION_ADDITIVE_COLUMNS.items()
        ],
        "run_preference_schema": fleet_hub_preference._RUN_PREFERENCE_SCHEMA.strip(),
        "run_preference_additive_columns": ["research", "security", "scout"],
        "sessions_schema": fleet_hub_sessions.SCHEMA.strip(),
        "sessions_additive_columns": ["cloud_context_json", "provider_link_json", "rex_metadata_json"],
        "additive_indexes": [ddl.strip() for _, ddl in fleet_hub._ADDITIVE_INDEXES],
        "model_roster": {
            "roster_columns": [[col.split()[0], col] for col in fleet_hub_model_roster._ROSTER_COLUMNS],
            "schemas": [
                fleet_hub_model_roster._META_SCHEMA.strip(),
                fleet_hub_model_roster._DEFAULTS_SCHEMA.strip(),
                fleet_hub_model_roster._RETIRED_SCHEMA.strip(),
                fleet_hub_model_roster._AUDIT_SCHEMA.strip(),
                fleet_hub_model_roster._LAUNCH_PROOF_SCHEMA.strip(),
            ],
            "lease_linkage_columns": [
                [col.split()[0], col] for col in fleet_hub_model_roster._LEASE_LINKAGE_COLUMNS
            ],
            "permanent_retired_families": [
                [provider, family] for provider, family in fleet_model_roster.PERMANENT_RETIRED_FAMILIES
            ],
            "permanent_retired_reason": fleet_model_roster.PERMANENT_REASON,
            "consumers": sorted(fleet_model_roster.CONSUMERS),
        },
        "worklore": {
            "reconcile_version": worklore_store.WORKLORE_RECONCILE_VERSION,
            "schema_statements": [s.strip() for s in worklore_store._SCHEMA_STATEMENTS],
            "index_statements": [s.strip() for s in worklore_store._INDEX_STATEMENTS],
            "import_link_types": sorted(worklore_store.IMPORT_LINK_TYPES),
            "adapter_import_key_retention": worklore_store.ADAPTER_IMPORT_KEY_RETENTION,
            "owner_import_key_retention": worklore_store.OWNER_IMPORT_KEY_RETENTION,
            "adapter_sync_event_retention": worklore_store.ADAPTER_SYNC_EVENT_RETENTION,
            "adapter_sync_event_types": sorted(worklore_store.ADAPTER_SYNC_EVENT_TYPES),
        },
        "worklore_campaigns_statements": [s.strip() for s in worklore_campaigns._SCHEMA_STATEMENTS],
        "policy": {
            "statements": _capture_create_statements(fleet_hub_policy.ensure_schema),
            "revision_columns": fleet_hub_policy._REVISION_COLUMNS,
            "policy_schema": fleet_policy.POLICY_SCHEMA,
            "empty_document_json": fleet_policy.canonical_json(empty_policy),
            "empty_document_digest": fleet_policy.document_digest(empty_policy),
        },
        "routing_statements": _capture_create_statements(fleet_hub_routing.ensure_schema),
        "telemetry_additive_columns": [["memory_pressure", "REAL"], ["swap_pressure", "REAL"]],
        "delegation_statements": _capture_create_statements(fleet_policy_delegation.ensure_schema),
        "enrollment_statements": _capture_create_statements(fleet_hub_enrollment.ensure_schema),
        "messages": {
            "table_schema": message_creates[0],
            "principal_schema": message_creates[1],
            "sends_schema": message_creates[2],
            "indexes": message_creates[3:12],
            "grants_schema": message_creates[12],
            "sender_daily_window_seconds": int(fleet_hub_messages.SENDER_DAILY_WINDOW.total_seconds()),
        },
        "audit_statements": _capture_create_statements(fleet_hub_audit.ensure_schema),
        "admin_stats": {
            "snapshots_statements": admin_stats_creates[:2],
            "weeks_schema": admin_stats_creates[2],
        },
        "actions": {
            "pre_column_statements": actions_creates[:6],
            "post_column_statements": actions_creates[6:],
        },
        "ci_statements": _capture_create_statements(fleet_ci_schema.ensure_schema),
        "findings_statements": _capture_create_statements(fleet_hub_findings.ensure_schema),
    }


def capture_migrate() -> None:
    MIGRATE_CONTRACT.write_text(
        json.dumps(migrate_contract(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def capture_fresh() -> None:
    with tempfile.TemporaryDirectory() as directory:
        conn = fleet_hub.init_db(Path(directory) / "fresh.db")
        try:
            FRESH_SQL.write_text(dump_fresh_sql(conn), encoding="utf-8")
            FRESH_SEED_SQL.write_text(dump_seed_sql(conn), encoding="utf-8")
        finally:
            conn.close()


def fixtures(directory: Path) -> None:
    required = json.loads(REQUIRED.read_text(encoding="utf-8"))
    assert required["user_version"] == fleet_hub.SCHEMA_VERSION, "Python schema bump needs Rust review"
    assert json.loads(REPAIR_CONTRACT.read_text(encoding="utf-8")) == repair_contract(), (
        "repair-v51.json drifted from Python additive repairs; run lockstep.py --generate"
    )
    assert json.loads(MIGRATE_CONTRACT.read_text(encoding="utf-8")) == migrate_contract(), (
        "migrate-v51.json drifted from Python pre-v51 migrations; run lockstep.py --generate"
    )
    for name, conn in databases(directory):
        actual = snapshot(conn)
        assert compatible(actual, required), f"schema drift: {name}.db"
        if name in {"fresh", "status-after-projection"}:
            assert actual["user_version"] == 51
            assert actual["tables"][ROSTER_TABLE] == required["optional"]["tables"][ROSTER_TABLE]
        if name == ROSTER_COMPAT_FIXTURE.stem:
            assert actual["tables"][ROSTER_TABLE] == required["optional"]["tables"][ROSTER_TABLE]
        if name == "lazy":
            for kind, objects in required["optional"].items():
                assert set(objects) <= set(actual[kind]), f"unexercised optional {kind}"
    check_lazy_contract(required)
    for name, table_name, table in repair_variants(directory):
        assert any(matches_table(table, variant) for variant in required["variants"][table_name]), (
            f"repair variant drift: {name}.db"
        )
    # The checked-in fresh DDL Rust embeds must be byte-for-byte Python's
    # fresh schema and must produce a database snapshot identical to it.
    checked_in = FRESH_SQL.read_text(encoding="utf-8")
    checked_in_seed = FRESH_SEED_SQL.read_text(encoding="utf-8")
    object_sql = (
        "SELECT type,name,tbl_name,sql FROM sqlite_schema "
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name"
    )
    with closing(sqlite3.connect(directory / "fresh.db")) as fresh:
        assert checked_in == dump_fresh_sql(fresh), (
            "fresh-v51.sql drifted from Python fresh init_db; run lockstep.py --capture-fresh"
        )
        assert checked_in_seed == dump_seed_sql(fresh), (
            "fresh-v51-seed.sql drifted from Python fresh init_db; run lockstep.py --capture-fresh"
        )
        # Rust's seed substitution replaces the token everywhere in the file.
        # Lock its occurrences to the timestamp cells so a future captured seed
        # containing the token inside a text literal fails capture/review
        # instead of being silently rewritten by Rust bootstrap.
        assert checked_in_seed.count(_NOW_SQL) == timestamp_cell_count(fresh), (
            "fresh-v51-seed.sql timestamp token count differs from Python fresh timestamp cells; "
            "a captured text literal may contain the substitutable token"
        )
        expected = snapshot(fresh)
        expected_objects = fresh.execute(object_sql).fetchall()
        expected_data = data_snapshot(fresh)
    owned_path = directory / "rust-ownership-fresh.db"
    with closing(sqlite3.connect(owned_path)) as owned:
        owned.execute("PRAGMA journal_mode=WAL")
        owned.executescript(checked_in + "\n" + checked_in_seed)
        owned.execute(f"PRAGMA user_version={fleet_hub.SCHEMA_VERSION}")
        owned.commit()
        assert snapshot(owned) == expected, "fresh-v51.sql differs from Python fresh schema"
        assert owned.execute(object_sql).fetchall() == expected_objects, (
            "fresh-v51.sql stored object DDL differs from Python fresh schema"
        )
        assert data_snapshot(owned) == expected_data, "fresh-v51-seed.sql differs from Python fresh defaults"
        schema_version = owned.execute("PRAGMA schema_version").fetchone()[0]
    # Python's init_db accepts the Rust-owned database without writing DDL,
    # seed rows, or switching journal mode; a newer schema bump still needs
    # both sides updated.
    with closing(fleet_hub.init_db(owned_path)) as reopened:
        assert reopened.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert reopened.execute("PRAGMA schema_version").fetchone()[0] == schema_version
        assert snapshot(reopened) == expected
        assert data_snapshot(reopened) == expected_data
    conn = fleet_hub.init_db(directory / "lazy.db")
    assert snapshot(conn) == actual, "Python reopen changed lazy schema"
    conn.close()


if __name__ == "__main__":
    if sys.argv[1:] == ["--generate"]:
        with tempfile.TemporaryDirectory() as directory:
            REQUIRED.write_text(
                json.dumps(generate(Path(directory)), indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        capture_fresh()
        capture_repair()
        capture_lazy()
        capture_migrate()
    elif sys.argv[1:] == ["--capture-fresh"]:
        capture_fresh()
    elif sys.argv[1:] == ["--capture-repair"]:
        capture_repair()
    elif sys.argv[1:] == ["--capture-lazy"]:
        capture_lazy()
    elif sys.argv[1:] == ["--capture-migrate"]:
        capture_migrate()
    else:
        fixtures(Path(sys.argv[1]))
