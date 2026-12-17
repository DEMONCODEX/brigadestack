"""Managed-front lazy DDL must preserve readiness, node writes and restart."""

import sys
import sqlite3
from contextlib import closing
import runpy
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "registry/skills/verify-brigade"))
import hub_contract as hc  # noqa: E402 - repository-local import after path bootstrap

BINARY = ROOT / "engines/hub/target/debug/brigade-hub"


from brigade import fleet_hub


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
