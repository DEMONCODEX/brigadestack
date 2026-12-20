use brigade_hub::schema::{
    self,
    lazy::{self, LazyEnsured},
    ownership,
};
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::process::Command;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hub-lazy-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn fresh(path: &Path) {
    assert_eq!(
        ownership::ensure(path, None).unwrap(),
        ownership::Ensured::Created
    );
}

fn copy_db(source: &Path, target: &Path) {
    let _ = std::fs::remove_file(target);
    for suffix in ["", "-wal", "-shm"] {
        let from = PathBuf::from(format!("{}{suffix}", source.display()));
        let to = PathBuf::from(format!("{}{suffix}", target.display()));
        if from.exists() {
            std::fs::copy(&from, &to).unwrap();
        }
    }
}

fn python_ensure(path: &Path, family: &str) {
    let module = match family {
        "work_edges" => "worklore_edges",
        "fleet_mcp_reports" => "fleet_mcp_inventory",
        "fleet_model_inventory" => "fleet_model_inventory",
        "fleet_skills_review" => "fleet_skills_review",
        "fleet_project_boards" => "fleet_project_board",
        "fleet_node_projects" => "fleet_node_projects",
        "fleet_t3_observations" => "fleet_t3_health",
        "fleet_policy_migration" => "fleet_policy_migration",
        other => panic!("unknown family in test mapping: {other}"),
    };
    let status = Command::new("python3")
        .env(
            "PYTHONPATH",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../src"),
        )
        .args([
            "-c",
            &format!(
                "import sqlite3, sys; from brigade import {module}; \
                 conn = sqlite3.connect(sys.argv[1]); {module}.ensure_schema(conn); conn.commit(); conn.close()"
            ),
        ])
        .arg(path)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "python ensure_schema {module} failed for {}",
        path.display()
    );
}

fn object_exists(path: &Path, kind: &str, name: &str) -> bool {
    let conn = Connection::open(path).unwrap();
    conn.query_row(
        "SELECT 1 FROM sqlite_schema WHERE type=? AND name=?",
        rusqlite::params![kind, name],
        |row| row.get::<_, i64>(0),
    )
    .is_ok()
}

#[test]
fn lazy_ensure_matches_python_for_every_family_and_is_idempotent() {
    let dir = temp_dir("parity");
    let base = dir.join("base.db");
    fresh(&base);
    let python_path = dir.join("python.db");
    let rust_path = dir.join("rust.db");
    copy_db(&base, &python_path);
    copy_db(&base, &rust_path);
    for family in lazy::family_names() {
        assert_eq!(
            lazy::ensure_path(&rust_path, family).unwrap(),
            LazyEnsured::Created,
            "{family}"
        );
        python_ensure(&python_path, family);
        let python_conn = Connection::open(&python_path).unwrap();
        let rust_conn = Connection::open(&rust_path).unwrap();
        assert_eq!(
            schema::snapshot(&rust_conn).unwrap(),
            schema::snapshot(&python_conn).unwrap(),
            "{family}: Rust lazy DDL differs from Python ensure_schema"
        );
        schema::check(&rust_conn).unwrap();
        lazy::validate(&rust_conn, family).unwrap();
    }
    let before = {
        let conn = Connection::open(&rust_path).unwrap();
        schema::cookie(&conn).unwrap()
    };
    for family in lazy::family_names() {
        assert_eq!(
            lazy::ensure_path(&rust_path, family).unwrap(),
            LazyEnsured::Present,
            "{family}"
        );
    }
    let after = {
        let conn = Connection::open(&rust_path).unwrap();
        schema::cookie(&conn).unwrap()
    };
    assert_eq!(before, after, "idempotent lazy ensure changed schema");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lazy_families_stay_absent_until_first_use() {
    let dir = temp_dir("absence");
    let path = dir.join("hub.db");
    fresh(&path);
    for (kind, name) in [
        ("table", "work_edges"),
        ("table", "fleet_mcp_reports"),
        ("table", "fleet_model_inventory_observations"),
        ("table", "fleet_t3_observations"),
        ("table", "fleet_policy_migration"),
        ("trigger", "fleet_policy_guard_model_policy_insert"),
    ] {
        assert!(!object_exists(&path, kind, name), "{name}");
    }
    assert_eq!(
        lazy::ensure_path(&path, "work_edges").unwrap(),
        LazyEnsured::Created
    );
    assert!(object_exists(&path, "table", "work_edges"));
    assert!(object_exists(&path, "index", "work_edges_target"));
    for (kind, name) in [
        ("table", "fleet_mcp_reports"),
        ("table", "fleet_model_inventory_observations"),
        ("table", "fleet_t3_observations"),
        ("table", "fleet_policy_migration"),
        ("trigger", "fleet_policy_guard_model_policy_insert"),
    ] {
        assert!(!object_exists(&path, kind, name), "unexpected {name}");
    }
    let conn = Connection::open(&path).unwrap();
    schema::check(&conn).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lazy_t3_legacy_table_upgrades_in_place() {
    let dir = temp_dir("t3-upgrade");
    let path = dir.join("hub.db");
    fresh(&path);
    assert_eq!(
        lazy::ensure_path(&path, "fleet_t3_observations").unwrap(),
        LazyEnsured::Created
    );
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("ALTER TABLE fleet_t3_observations DROP COLUMN memory_used")
            .unwrap();
    }
    assert_eq!(
        lazy::ensure_path(&path, "fleet_t3_observations").unwrap(),
        LazyEnsured::Upgraded
    );
    let conn = Connection::open(&path).unwrap();
    let columns: Vec<String> = conn
        .prepare("PRAGMA table_info(fleet_t3_observations)")
        .unwrap()
        .query_map([], |row| row.get(1))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert!(columns.contains(&"memory_used".to_string()), "{columns:?}");
    schema::check(&conn).unwrap();
    lazy::validate(&conn, "fleet_t3_observations").unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lazy_ensure_rolls_back_partial_ddl_on_validation_failure() {
    let dir = temp_dir("rollback");
    let path = dir.join("hub.db");
    fresh(&path);
    assert_eq!(
        lazy::ensure_path(&path, "work_edges").unwrap(),
        LazyEnsured::Created
    );
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "DROP TABLE work_edges; \
             CREATE TABLE work_edges (edge_id TEXT PRIMARY KEY, source_work_id TEXT NOT NULL, \
             target_work_id TEXT NOT NULL, edge_type TEXT NOT NULL, created_at TEXT NOT NULL, \
             UNIQUE (source_work_id, target_work_id, edge_type))",
        )
        .unwrap();
    }
    let before = {
        let conn = Connection::open(&path).unwrap();
        schema::cookie(&conn).unwrap()
    };
    let error = lazy::ensure_path(&path, "work_edges").unwrap_err();
    assert!(
        error.contains("table work_edges has an unsupported definition"),
        "{error}"
    );
    let after = {
        let conn = Connection::open(&path).unwrap();
        assert!(
            conn.query_row(
                "SELECT 1 FROM sqlite_schema WHERE type='index' AND name='work_edges_target'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .is_err(),
            "failed lazy ensure left the created index behind"
        );
        schema::cookie(&conn).unwrap()
    };
    assert_eq!(before, after, "failed lazy ensure changed schema");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lazy_validation_repairs_missing_index_and_refuses_corrupt_table() {
    let dir = temp_dir("validate");
    let path = dir.join("hub.db");
    fresh(&path);
    assert_eq!(
        lazy::ensure_path(&path, "work_edges").unwrap(),
        LazyEnsured::Created
    );
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("DROP INDEX work_edges_target").unwrap();
    }
    let conn = Connection::open(&path).unwrap();
    assert!(lazy::validate(&conn, "work_edges").is_err());
    drop(conn);
    assert_eq!(
        lazy::ensure_path(&path, "work_edges").unwrap(),
        LazyEnsured::Created
    );
    {
        let conn = Connection::open(&path).unwrap();
        lazy::validate(&conn, "work_edges").unwrap();
        conn.execute_batch("ALTER TABLE work_edges ADD COLUMN unexpected TEXT")
            .unwrap();
    }
    let before = {
        let conn = Connection::open(&path).unwrap();
        schema::cookie(&conn).unwrap()
    };
    let error = lazy::ensure_path(&path, "work_edges").unwrap_err();
    assert!(
        error.contains("table work_edges has an unsupported definition"),
        "{error}"
    );
    let after = {
        let conn = Connection::open(&path).unwrap();
        assert!(lazy::validate(&conn, "work_edges").is_err());
        schema::cookie(&conn).unwrap()
    };
    assert_eq!(before, after, "failed validation changed schema");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lazy_ensure_refuses_newer_schema_and_leaves_legacy_untouched() {
    let dir = temp_dir("versions");
    let newer = dir.join("newer.db");
    fresh(&newer);
    {
        let conn = Connection::open(&newer).unwrap();
        conn.pragma_update(None, "user_version", 52_i64).unwrap();
    }
    let before = schema::snapshot(&Connection::open(&newer).unwrap()).unwrap();
    let error = lazy::ensure_path(&newer, "work_edges").unwrap_err();
    assert!(error.contains(schema::NEWER_SCHEMA), "{error}");
    assert!(error.contains("schema version 52"), "{error}");
    let after_conn = Connection::open(&newer).unwrap();
    assert_eq!(
        schema::snapshot(&after_conn).unwrap(),
        before,
        "newer schema file was modified"
    );
    drop(after_conn);

    let legacy = dir.join("legacy.db");
    fresh(&legacy);
    {
        let conn = Connection::open(&legacy).unwrap();
        conn.pragma_update(None, "user_version", 50_i64).unwrap();
    }
    let before = schema::snapshot(&Connection::open(&legacy).unwrap()).unwrap();
    assert_eq!(
        lazy::ensure_path(&legacy, "work_edges").unwrap(),
        LazyEnsured::Legacy(50)
    );
    let conn = Connection::open(&legacy).unwrap();
    assert_eq!(schema::snapshot(&conn).unwrap(), before);
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        50
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn shared_writer_ensure_command_creates_validates_and_refuses_corrupt_family() {
    use brigade_hub::writer;
    use std::sync::Arc;

    let dir = temp_dir("writer-command");
    let path = dir.join("hub.db");
    fresh(&path);
    let writer = writer::Writer::start(
        writer::Config::new(path.clone()),
        Arc::new(writer::Arbiter::default()),
    )
    .unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let ensure = || {
        let writer = writer.clone();
        runtime.block_on(async {
            let budget = writer::Budget {
                events: 0,
                bytes: 64 * 1024,
                durable: true,
                deadline: std::time::Instant::now() + std::time::Duration::from_secs(10),
            };
            let rx = writer
                .submit(
                    lazy::EnsureCommand {
                        family: "fleet_mcp_reports",
                    },
                    budget,
                )
                .await
                .unwrap();
            rx.await.unwrap()
        })
    };
    assert!(ensure().is_ok());
    assert!(object_exists(&path, "table", "fleet_mcp_reports"));
    assert!(ensure().is_ok(), "repeated ensure must be idempotent");
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "DROP TABLE fleet_mcp_reports; CREATE TABLE fleet_mcp_reports (bad TEXT)",
        )
        .unwrap();
    }
    let before = {
        let conn = Connection::open(&path).unwrap();
        schema::snapshot(&conn).unwrap()
    };
    let error = ensure().unwrap_err();
    assert_eq!(error.status, 503);
    assert_eq!(error.reason, "schema-changed");
    let after = {
        let conn = Connection::open(&path).unwrap();
        schema::snapshot(&conn).unwrap()
    };
    assert_eq!(before, after, "failed ensure left partial schema");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lazy_ensure_audit_records_writes_locks_and_route() {
    let dir = temp_dir("audit");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("configured.db");
    fresh(&db);
    let route = dir.join("routed.db");
    std::fs::copy(&db, &route).unwrap();
    let log = dir.join("audit.jsonl");
    assert!(
        Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "lazy_audit_child"])
            .env("HUB_AUDIT_FILE", &log)
            .env("HUB_AUDIT_DB", &db)
            .env("HUB_AUDIT_DB_ROUTE", &route)
            .status()
            .unwrap()
            .success()
    );
    let records: Vec<serde_json::Value> = std::fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(records.iter().any(|record| record["kind"] == "ready"));
    assert!(
        records
            .iter()
            .filter(|record| record["kind"] == "write")
            .count()
            >= 2
    );
    assert!(records.iter().any(|record| record["kind"] == "begin"));
    assert!(object_exists(&route, "table", "work_edges"));
    assert!(!object_exists(&db, "table", "work_edges"));
    let routed_conn = Connection::open(&route).unwrap();
    schema::check(&routed_conn).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[ignore = "subprocess entry for lazy_ensure_audit_records_writes_locks_and_route"]
fn lazy_audit_child() {
    let db = std::env::var_os("HUB_AUDIT_DB").unwrap();
    let outcome = lazy::ensure_path(std::path::Path::new(&db), "work_edges").unwrap();
    assert_eq!(outcome, LazyEnsured::Created);
}
