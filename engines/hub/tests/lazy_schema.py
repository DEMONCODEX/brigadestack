"""Managed-front lazy DDL must preserve readiness, node writes and restart."""

import json
import sys
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
import runpy
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "registry/skills/verify-brigade"))
import hub_contract as hc  # noqa: E402 - repository-local import after path bootstrap

BINARY = ROOT / "engines/hub/target/debug/brigade-hub"


from brigade import fleet_hub, fleet_policy


LAZY_TABLES = (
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
)
LAZY_TRIGGERS = tuple(
    f"fleet_policy_guard_{table}_{event.lower()}"
    for table, events in (
        ("model_policy", ("INSERT", "UPDATE", "DELETE")),
        ("model_consumer_defaults", ("INSERT", "UPDATE", "DELETE")),
        ("model_roster_meta", ("INSERT", "UPDATE", "DELETE")),
        ("run_preference", ("INSERT", "UPDATE", "DELETE")),
    )
    for event in events
)
FAMILY_OBJECTS = {
    "work_edges": {("table", "work_edges"), ("index", "work_edges_target")},
    "fleet_mcp_reports": {("table", "fleet_mcp_reports")},
    "fleet_model_inventory": {
        ("table", "fleet_model_inventory_observations"),
        ("table", "fleet_model_inventory_projections"),
        ("table", "fleet_model_inventory_aliases"),
        ("index", "idx_fmi_obs_coverage"),
    },
    "fleet_skills_review": {
        ("table", "fleet_skill_reports"),
        ("table", "fleet_skill_review_drafts"),
        ("table", "fleet_skill_review_events"),
    },
    "fleet_project_boards": {("table", "fleet_project_boards")},
    "fleet_node_projects": {
        ("table", "fleet_node_projects"),
        ("table", "fleet_node_project_snapshots"),
        ("index", "fleet_node_projects_repo"),
    },
    "fleet_t3_observations": {("table", "fleet_t3_observations")},
    "fleet_policy_migration": {("table", "fleet_policy_migration"), *(("trigger", t) for t in LAZY_TRIGGERS)},
}


def schema_objects(db):
    with closing(sqlite3.connect(db, timeout=10)) as conn:
        return {
            (str(kind), str(name))
            for kind, name in conn.execute("SELECT type, name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'")
        }


def schema_cookie(db):
    with closing(sqlite3.connect(db, timeout=10)) as conn:
        return (conn.execute("PRAGMA schema_version").fetchone()[0], conn.execute("PRAGMA user_version").fetchone()[0])


def insert_work_item(conn, work_id):
    conn.execute(
        "INSERT INTO work_items (work_id, title, description, kind, scope, status, priority, burn_eligible, "
        "burn_rank, token_appetite, execution_mode, acceptance_json, blocker, review_after, spend_by, ready_at, "
        "attempt_count, version, created_at, updated_at, archived_at) "
        "VALUES (?, ?, 'desc', 'repo', NULL, 'captured', 'normal', 0, 1000, 'medium', 'agent', '[]', NULL, NULL, "
        "NULL, NULL, 0, 1, ?, ?, NULL)",
        (work_id, work_id, "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00+00:00"),
    )


class LazySchema(unittest.TestCase):
    def test_same_version_additive_repair_before_serving(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            db = work / "hub.db"
            with closing(fleet_hub.init_db(db)):
                pass
            with closing(sqlite3.connect(db)) as conn:
                conn.execute("ALTER TABLE events DROP COLUMN context")
                conn.execute("DROP INDEX events_node_received")
                conn.execute("DROP TABLE fleet_master_roster_revisions")
                conn.commit()
            self.drive(work)
            with closing(sqlite3.connect(db)) as conn:
                self.assertEqual(conn.execute("PRAGMA user_version").fetchone(), (51,))
                self.assertIn("context", [row[1] for row in conn.execute("PRAGMA table_info(events)")])
                self.assertEqual(
                    conn.execute(
                        "SELECT COUNT(*) FROM sqlite_schema WHERE "
                        "(type='index' AND name='events_node_received') OR "
                        "(type='table' AND name='fleet_master_roster_revisions')"
                    ).fetchone(),
                    (2,),
                )

    def test_migrated_legacy_messages(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            inputs = dict(runpy.run_path(str(ROOT / "engines/hub/schema/lockstep.py"))["upgrade_inputs"]())
            with closing(sqlite3.connect(work / "hub.db")) as conn:
                conn.executescript(inputs["test_fleet_hub_sealed"])
            self.drive(work)

    def test_mcp_report_and_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            self.drive(Path(directory))

    def test_native_policy_inventory_creates_lazy_family_and_restarts(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            db = work / "hub.db"
            with closing(fleet_hub.init_db(db)):
                pass
            template = (
                f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}} "
                "--route-mode policy=native"
            )
            for phase in range(2):
                hub = hc.launch_hub(
                    template,
                    brigade=[sys.executable, "-m", "brigade"],
                    state_dir=work,
                    startup_timeout=30,
                )
                try:
                    if phase == 0:
                        response = hc.request(
                            hub.url, "GET", "/policy/inventory", token=hub.admin_token
                        )
                        self.assertEqual(response.status, 200, response.body)
                        with closing(sqlite3.connect(db)) as conn:
                            tables = {
                                row[0]
                                for row in conn.execute(
                                    "SELECT name FROM sqlite_schema WHERE type='table' AND name IN "
                                    "('fleet_model_inventory_observations',"
                                    "'fleet_model_inventory_projections',"
                                    "'fleet_model_inventory_aliases')"
                                )
                            }
                            self.assertEqual(len(tables), 3)
                            index = conn.execute(
                                "SELECT 1 FROM sqlite_schema WHERE type='index' "
                                "AND name='idx_fmi_obs_coverage'"
                            ).fetchone()
                            self.assertIsNotNone(index)
                    time.sleep(1.5)
                    self.assertEqual(hc.request(hub.url, "GET", "/ready").status, 200)
                finally:
                    hc.stop_hub(hub)

    def test_managed_front_owns_proxied_first_use_families(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            blog = work / "audit.jsonl"
            hub = hc.launch_hub(
                f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}}",
                brigade=[sys.executable, "-m", "brigade"],
                state_dir=work,
                startup_timeout=30,
                env_overrides={
                    "BRIGADE_WORKLORE_ENABLED": "1",
                    "HUB_AUDIT_FILE": str(blog),
                },
            )
            try:
                db = work / "hub.db"
                self.assertEqual(schema_objects(db) & FAMILY_OBJECTS["fleet_mcp_reports"], set())
                for name in LAZY_TABLES:
                    self.assertNotIn(("table", name), schema_objects(db), name)
                for trigger in LAZY_TRIGGERS:
                    self.assertNotIn(("trigger", trigger), schema_objects(db), trigger)
                self.assertEqual(hc.request(hub.url, "GET", "/ready").status, 200)

                added = hc.request(
                    hub.url,
                    "POST",
                    "/nodes",
                    token=hub.admin_token,
                    body={"action": "add", "node_id": "schema-probe"},
                )
                self.assertEqual(added.status, 200, added.body)
                node_token = added.json["token"]
                doc = fleet_policy.empty_document()
                doc["machines"] = {"worker-a": {"os": "linux", "node_id": "schema-probe", "concurrency": 1}}
                saved = hc.request(
                    hub.url,
                    "POST",
                    "/policy",
                    token=hub.admin_token,
                    body={
                        "action": "save",
                        "expected_version": 1,
                        "reason": "schema probe fixture",
                        "document": doc,
                    },
                )
                self.assertEqual(saved.status, 200, saved.body)
                self.assertTrue(schema_objects(db).isdisjoint(FAMILY_OBJECTS["fleet_mcp_reports"]))

                def first_use(family, request):
                    objects = schema_objects(db)
                    self.assertTrue(objects.isdisjoint(FAMILY_OBJECTS[family]), f"{family} existed before first use")
                    response = request()
                    self.assertIn(response.status, (200, 201), response.body)
                    self.assertLessEqual(FAMILY_OBJECTS[family], schema_objects(db), family)
                    cookie = schema_cookie(db)
                    repeat = request()
                    self.assertIn(repeat.status, (200, 201), repeat.body)
                    self.assertEqual(
                        schema_cookie(db), cookie, f"{family} repeated ensure changed schema"
                    )

                # 1. MCP report (POST /mcp/report) and the audit trail of the Rust writer.
                log_before = blog.read_text(encoding="utf-8").splitlines() if blog.exists() else []
                mcp_body = {
                    "schema_version": 1,
                    "brigade_version": "0.0.0",
                    "observed_at": "2026-01-01T00:00:00+00:00",
                    "catalog_present": False,
                    "servers": [],
                    "harnesses": [],
                }
                first_use(
                    "fleet_mcp_reports",
                    lambda: hc.request(hub.url, "POST", "/mcp/report", token=node_token, body=mcp_body),
                )
                log_after = blog.read_text(encoding="utf-8").splitlines() if blog.exists() else []
                new_records = [json.loads(line) for line in log_after[len(log_before) :]]
                self.assertTrue(
                    any(record["kind"] == "begin" for record in new_records),
                    f"lazy ensure left no audited write lock: {new_records}",
                )
                self.assertTrue(
                    any(record["kind"] == "write" for record in new_records),
                    f"lazy ensure left no audited write: {new_records}",
                )

                # 2. Skills review page.
                first_use(
                    "fleet_skills_review",
                    lambda: hc.request(hub.url, "GET", "/deck/skills", token=hub.admin_token),
                )

                # 3. Project board snapshot intake.
                from tests.fixtures import fleet_project_board as board_fixture

                first_use(
                    "fleet_project_boards",
                    lambda: hc.request(
                        hub.url,
                        "POST",
                        "/projects/board",
                        token=node_token,
                        body=board_fixture.snapshot(),
                    ),
                )

                # 4. Model inventory through the policy page (policy stays proxied).
                first_use(
                    "fleet_model_inventory",
                    lambda: hc.request(hub.url, "GET", "/deck/policy", token=hub.admin_token),
                )

                # 5. Node projects and T3 observations through /policy node actions.
                observed_at = datetime.now(timezone.utc).isoformat()
                first_use(
                    "fleet_node_projects",
                    lambda: hc.request(
                        hub.url,
                        "POST",
                        "/policy",
                        token=node_token,
                        body={
                            "action": "projects-observe",
                            "node_id": "schema-probe",
                            "environment_id": "env-1",
                            "ttl_seconds": 60,
                            "observed_at": observed_at,
                            "projects": [
                                {
                                    "project_id": "mcp:probe",
                                    "repo_key": "github.com/escoffier-labs/brigade",
                                }
                            ],
                        },
                    ),
                )
                first_use(
                    "fleet_t3_observations",
                    lambda: hc.request(
                        hub.url,
                        "POST",
                        "/policy",
                        token=node_token,
                        body={"action": "t3-observe", "node_id": "schema-probe", "ok": True},
                    ),
                )

                # 6. Worklore edges with work=proxy.
                with closing(sqlite3.connect(db, timeout=10)) as conn:
                    insert_work_item(conn, "work-a")
                    insert_work_item(conn, "work-b")
                    conn.commit()
                first_use(
                    "work_edges",
                    lambda: hc.request(
                        hub.url,
                        "POST",
                        "/work/edges",
                        token=hub.admin_token,
                        body={"source": "work-a", "target": "work-b", "type": "blocks"},
                    ),
                )

                # The migration family has no proxied HTTP route and stays absent
                # until its caller uses it: nothing pre-created every family.
                self.assertNotIn(("table", "fleet_policy_migration"), schema_objects(db))
                for trigger in LAZY_TRIGGERS:
                    self.assertNotIn(("trigger", trigger), schema_objects(db))
                with closing(sqlite3.connect(db)) as conn:
                    self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0], "wal")
                    self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 51)
            finally:
                hc.stop_hub(hub)

    def test_unauthorized_and_malformed_proxied_requests_create_no_lazy_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            hub = hc.launch_hub(
                f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}}",
                brigade=[sys.executable, "-m", "brigade"],
                state_dir=work,
                startup_timeout=30,
                env_overrides={"BRIGADE_WORKLORE_ENABLED": "1"},
            )
            try:
                db = work / "hub.db"
                added = hc.request(
                    hub.url,
                    "POST",
                    "/nodes",
                    token=hub.admin_token,
                    body={"action": "add", "node_id": "schema-probe"},
                )
                self.assertEqual(added.status, 200, added.body)
                node_token = added.json["token"]
                doc = fleet_policy.empty_document()
                doc["machines"] = {
                    "worker-a": {
                        "os": "linux",
                        "node_id": "schema-probe",
                        "concurrency": 1,
                        "t3_environment_id": "env-1",
                    }
                }
                saved = hc.request(
                    hub.url,
                    "POST",
                    "/policy",
                    token=hub.admin_token,
                    body={
                        "action": "save",
                        "expected_version": 1,
                        "reason": "schema probe fixture",
                        "document": doc,
                    },
                )
                self.assertEqual(saved.status, 200, saved.body)
                before_cookie = schema_cookie(db)
                before_objects = schema_objects(db)
                self.assertTrue(before_objects.isdisjoint(set().union(*FAMILY_OBJECTS.values())))
                invalid = [
                    ("POST", "/mcp/report", {"schema_version": 1, "servers": []}),
                    ("POST", "/skills/report", {}),
                    ("POST", "/projects/board", {}),
                    ("POST", "/policy", {"action": "inventory-ingest"}),
                    ("POST", "/policy", {"action": "projects-observe"}),
                    ("POST", "/policy", {"action": "t3-observe"}),
                    ("POST", "/work//edges", {"source": "a", "target": "b", "type": "blocks"}),
                    ("POST", "/work/edges/", {"edges": []}),
                    ("GET", "/deck/mcp", None),
                    ("GET", "/deck/skills", None),
                    ("GET", "/deck/policy", None),
                    ("GET", "/deck/repos", None),
                    ("GET", "/policy/inventory", None),
                ]
                for method, path, body in invalid:
                    for token in (None, "junk"):
                        response = hc.request(hub.url, method, path, token=token, body=body)
                        self.assertIn(response.status, (401, 403), (method, path, token, response.body))
                for token, method, path, raw in [
                    (hub.admin_token, "POST", "/work//edges", b"{"),
                    (hub.admin_token, "POST", "/policy", b'{"action":"inventory-ingest"'),
                    (node_token, "POST", "/policy", b'{"action":"t3-observe"'),
                    (node_token, "POST", "/mcp/report", b"{"),
                    (node_token, "POST", "/skills/report", b"{"),
                    (node_token, "POST", "/projects/board", b"{"),
                ]:
                    response = hc.request(hub.url, method, path, token=token, raw=raw)
                    self.assertEqual(response.status, 400, (method, path, response.body))
                report = {
                    "schema_version": 1,
                    "brigade_version": "0.0.0",
                    "observed_at": "2026-01-01T00:00:00+00:00",
                    "catalog_present": False,
                    "servers": [],
                    "harnesses": [],
                }
                for token, path, body in [
                    (hub.admin_token, "/mcp/report", report),
                    (hub.admin_token, "/skills/report", {}),
                    (hub.admin_token, "/projects/board", {}),
                    (node_token, "/work//edges", {"source": "work-a", "target": "work-b", "type": "blocks"}),
                    (node_token, "/work/edges/", {"edges": []}),
                    (hub.admin_token, "/policy", {"action": "inventory-ingest"}),
                    (node_token, "/policy", {"action": "inventory-ingest"}),
                    (
                        node_token,
                        "/policy",
                        {
                            "action": "projects-observe",
                            "node_id": "schema-probe",
                            "environment_id": "env-2",
                            "ttl_seconds": 60,
                            "observed_at": datetime.now(timezone.utc).isoformat(),
                            "projects": [
                                {
                                    "project_id": "mcp:probe",
                                    "repo_key": "github.com/escoffier-labs/brigade",
                                }
                            ],
                        },
                    ),
                ]:
                    response = hc.request(hub.url, "POST", path, token=token, body=body)
                    self.assertEqual(response.status, 403, (path, body, response.body))
                self.assertEqual(schema_cookie(db), before_cookie)
                self.assertEqual(schema_objects(db), before_objects)
            finally:
                hc.stop_hub(hub)

    def test_concurrent_writes_do_not_see_schema_gate_503_during_first_use(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            hub = hc.launch_hub(
                f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}}",
                brigade=[sys.executable, "-m", "brigade"],
                state_dir=work,
                startup_timeout=30,
            )
            try:
                added = hc.request(
                    hub.url,
                    "POST",
                    "/nodes",
                    token=hub.admin_token,
                    body={"action": "add", "node_id": "schema-race"},
                )
                self.assertEqual(added.status, 200, added.body)
                token = added.json["token"]
                barrier = threading.Barrier(17)
                failures = []
                lock = threading.Lock()

                def writer(index):
                    barrier.wait()
                    for sequence in range(1, 21):
                        response = hc.request(
                            hub.url,
                            "POST",
                            "/events",
                            token=token,
                            body=[
                                {
                                    "node_id": "schema-race",
                                    "run_id": f"race-{index}",
                                    "sequence": sequence,
                                    "state": "run.started",
                                    "ts": "2026-01-01T00:00:00+00:00",
                                    "digest": f"race-{index}-{sequence}",
                                    "repo": "example-repo",
                                    "seat": "coder",
                                    "harness": "codex",
                                }
                            ],
                        )
                        if response.status != 200:
                            with lock:
                                failures.append((response.status, response.body))

                threads = [threading.Thread(target=writer, args=(index,)) for index in range(16)]
                for thread in threads:
                    thread.start()
                barrier.wait()
                page = hc.request(hub.url, "GET", "/deck/skills", token=hub.admin_token)
                for thread in threads:
                    thread.join()
                self.assertEqual(page.status, 200, page.body)
                self.assertEqual(failures, [])
                self.assertLessEqual(FAMILY_OBJECTS["fleet_skills_review"], schema_objects(work / "hub.db"))
            finally:
                hc.stop_hub(hub)

    def test_worklore_slash_variants_and_batch_use_rust_owned_ddl(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            hub = hc.launch_hub(
                f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}}",
                brigade=[sys.executable, "-m", "brigade"],
                state_dir=work,
                startup_timeout=30,
                env_overrides={"BRIGADE_WORKLORE_ENABLED": "1"},
            )
            try:
                db = work / "hub.db"
                self.assertTrue(schema_objects(db).isdisjoint(FAMILY_OBJECTS["work_edges"]))
                with closing(sqlite3.connect(db, timeout=10)) as conn:
                    for work_id in ("work-a", "work-b", "work-c"):
                        insert_work_item(conn, work_id)
                    conn.commit()
                created = hc.request(
                    hub.url,
                    "POST",
                    "/work//edges",
                    token=hub.admin_token,
                    body={"source": "work-a", "target": "work-b", "type": "blocks"},
                )
                self.assertEqual(created.status, 201, created.body)
                self.assertLessEqual(FAMILY_OBJECTS["work_edges"], schema_objects(db))
                cookie = schema_cookie(db)
                batch = hc.request(
                    hub.url,
                    "POST",
                    "/work/edges/",
                    token=hub.admin_token,
                    body={
                        "edges": [
                            {"source": "work-b", "target": "work-c", "type": "blocks"},
                        ]
                    },
                )
                self.assertEqual(batch.status, 200, batch.body)
                self.assertEqual(schema_cookie(db), cookie)
            finally:
                hc.stop_hub(hub)

    def test_malformed_family_and_newer_schema_refuse_without_partial_schema(self):
        # Malformed existing optional family: the front refuses before proxying.
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            hub = hc.launch_hub(
                f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}}",
                brigade=[sys.executable, "-m", "brigade"],
                state_dir=work,
                startup_timeout=30,
            )
            try:
                db = work / "hub.db"
                with closing(sqlite3.connect(db, timeout=10)) as conn:
                    conn.execute("CREATE TABLE fleet_mcp_reports (node_id TEXT)")
                    conn.commit()
                before = schema_objects(db)
                response = hc.request(hub.url, "GET", "/deck/mcp", token=hub.admin_token)
                self.assertEqual(response.status, 503, response.body)
                self.assertEqual(response.json, {"error": "hub busy", "reason": "schema-changed"})
                self.assertEqual(schema_objects(db), before)
            finally:
                hc.stop_hub(hub)

        # Newer schema version: refused, file untouched.
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            hub = hc.launch_hub(
                f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}}",
                brigade=[sys.executable, "-m", "brigade"],
                state_dir=work,
                startup_timeout=30,
            )
            try:
                db = work / "hub.db"
                with closing(sqlite3.connect(db, timeout=10)) as conn:
                    conn.execute("PRAGMA user_version=52")
                    conn.commit()
                before = schema_objects(db)
                response = hc.request(hub.url, "GET", "/deck/mcp", token=hub.admin_token)
                self.assertEqual(response.status, 503, response.body)
                self.assertNotIn(b"fleet_mcp_reports", response.body)
                self.assertEqual(schema_objects(db), before)
            finally:
                hc.stop_hub(hub)

    def test_standalone_python_rollback_keeps_lazy_ddl_and_rust_families(self):
        # A Rust-created lazy family remains valid after rollback to --engine python.
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            hub = hc.launch_hub(
                f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}}",
                brigade=[sys.executable, "-m", "brigade"],
                state_dir=work,
                startup_timeout=30,
            )
            try:
                db = work / "hub.db"
                added = hc.request(
                    hub.url,
                    "POST",
                    "/nodes",
                    token=hub.admin_token,
                    body={"action": "add", "node_id": "schema-probe"},
                )
                token = added.json["token"]
                report = hc.request(
                    hub.url,
                    "POST",
                    "/mcp/report",
                    token=token,
                    body={
                        "schema_version": 1,
                        "brigade_version": "0.0.0",
                        "observed_at": "2026-01-01T00:00:00+00:00",
                        "catalog_present": False,
                        "servers": [],
                        "harnesses": [],
                    },
                )
                self.assertEqual(report.status, 200, report.body)
            finally:
                hc.stop_hub(hub)
            before = schema_cookie(work / "hub.db")
            objects_before = schema_objects(work / "hub.db")
            python = hc.launch_hub(hc.DEFAULT_HUB_CMD, brigade=[sys.executable, "-m", "brigade"], state_dir=work, startup_timeout=30)
            try:
                self.assertEqual(hc.request(python.url, "GET", "/deck/mcp", token=python.admin_token).status, 200)
                # Standalone Python still creates a fresh lazy family on first use.
                self.assertEqual(hc.request(python.url, "GET", "/deck/skills", token=python.admin_token).status, 200)
                self.assertTrue(FAMILY_OBJECTS["fleet_skills_review"] <= schema_objects(work / "hub.db"))
                added = hc.request(
                    python.url,
                    "POST",
                    "/nodes",
                    token=python.admin_token,
                    body={"action": "add", "node_id": "python-probe"},
                )
                self.assertEqual(added.status, 200, added.body)
                report = hc.request(
                    python.url,
                    "POST",
                    "/mcp/report",
                    token=added.json["token"],
                    body={
                        "schema_version": 1,
                        "brigade_version": "0.0.0",
                        "observed_at": "2026-01-01T00:00:00+00:00",
                        "catalog_present": False,
                        "servers": [],
                        "harnesses": [],
                    },
                )
                self.assertEqual(report.status, 200, report.body)
                self.assertTrue(FAMILY_OBJECTS["fleet_model_inventory"].isdisjoint(schema_objects(work / "hub.db")))
                self.assertNotEqual(schema_objects(work / "hub.db"), objects_before)
            finally:
                hc.stop_hub(python)

    def drive(self, work):
        template = f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}}"
        for phase in range(2):
            hub = hc.launch_hub(template, brigade=[sys.executable, "-m", "brigade"], state_dir=work, startup_timeout=30)
            try:
                if phase == 0:
                    added = hc.request(
                        hub.url,
                        "POST",
                        "/nodes",
                        token=hub.admin_token,
                        body={"action": "add", "node_id": "schema-probe"},
                    )
                    self.assertEqual(added.status, 200, added.body)
                    token = added.json["token"]
                    report = hc.request(
                        hub.url,
                        "POST",
                        "/mcp/report",
                        token=token,
                        body={
                            "schema_version": 1,
                            "brigade_version": "0.0.0",
                            "observed_at": "2026-01-01T00:00:00+00:00",
                            "catalog_present": False,
                            "servers": [],
                            "harnesses": [],
                        },
                    )
                    self.assertEqual(report.status, 200, report.body)
                # Cross at least one maintenance revalidation tick.
                time.sleep(1.5)
                self.assertEqual(hc.request(hub.url, "GET", "/ready").status, 200)
                written = hc.request(
                    hub.url,
                    "POST",
                    "/events",
                    token=token,
                    body=[
                        {
                            "node_id": "schema-probe",
                            "run_id": "schema-probe-run",
                            "sequence": phase,
                            "state": "run.started",
                            "ts": "2026-01-01T00:00:00+00:00",
                            "digest": f"schema-probe-{phase}",
                            "repo": "example-repo",
                            "seat": "coder",
                            "harness": "codex",
                        }
                    ],
                )
                self.assertEqual(written.status, 200, written.body)
                self.assertEqual(hc.request(hub.url, "GET", "/ready").status, 200)
            finally:
                hc.stop_hub(hub)


if __name__ == "__main__":
    unittest.main()
