use brigade_hub::schema::audit;
use rusqlite::{Connection, OpenFlags};

#[test]
fn native_audit_records_writes_locks_and_route() {
    let dir = std::env::temp_dir().join(format!("hub-audit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("hub.db");
    Connection::open(&db).unwrap();
    let route = dir.join("routed.db");
    std::fs::hard_link(&db, &route).unwrap();
    let log = dir.join("audit.jsonl");
    std::fs::File::create(&log).unwrap();
    assert!(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "audit_child"])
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
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert!(records.iter().any(|r| r["kind"] == "ready"));
    assert!(records.iter().filter(|r| r["kind"] == "write").count() >= 3);
    assert!(records.iter().any(|r| r["kind"] == "begin"));
    assert_eq!(
        Connection::open(&route)
            .unwrap()
            .query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
fn native_audit_records_fresh_schema_bootstrap_writes_and_route() {
    let dir = std::env::temp_dir().join(format!("hub-audit-bootstrap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("configured.db");
    Connection::open(&db).unwrap();
    let route = dir.join("routed.db");
    let log = dir.join("audit.jsonl");
    // The audit log does not exist until the first event: bootstrap must
    // create it like the Python audit launcher does, not fail on ENOENT.
    assert!(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "bootstrap_audit_child"])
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
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert!(records.iter().any(|r| r["kind"] == "ready"));
    assert!(records.iter().filter(|r| r["kind"] == "write").count() >= 3);
    assert!(records.iter().any(|r| r["kind"] == "begin"));
    let routed = Connection::open(&route).unwrap();
    assert_eq!(
        routed
            .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        brigade_hub::schema::supported_version()
    );
    assert!(
        routed
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap()
            > 0
    );
    let untouched = Connection::open(&db).unwrap();
    assert_eq!(
        untouched
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
fn native_audit_records_same_version_repair_writes_and_route() {
    let dir = std::env::temp_dir().join(format!("hub-audit-repair-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("configured.db");
    let route = dir.join("routed.db");
    let log = dir.join("audit.jsonl");
    assert_eq!(
        brigade_hub::schema::ownership::ensure(&db, None).unwrap(),
        brigade_hub::schema::ownership::Ensured::Created
    );
    Connection::open(&db)
        .unwrap()
        .execute_batch("DROP TABLE ci_local_gates")
        .unwrap();
    std::fs::copy(&db, &route).unwrap();
    assert!(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "repair_audit_child"])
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
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert!(records.iter().any(|r| r["kind"] == "ready"));
    assert!(records.iter().filter(|r| r["kind"] == "write").count() >= 3);
    assert!(records.iter().any(|r| r["kind"] == "begin"));
    let count = |path: &std::path::Path| -> i64 {
        Connection::open(path)
            .unwrap()
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='ci_local_gates'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
    };
    assert_eq!(count(&route), 1, "routed database was not repaired");
    assert_eq!(
        count(&db),
        0,
        "configured path was touched under audit route"
    );
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
fn native_audit_records_legacy_migration_writes_and_route() {
    let dir = std::env::temp_dir().join(format!("hub-audit-migrate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("configured.db");
    let route = dir.join("routed.db");
    let log = dir.join("audit.jsonl");
    let fixture = include_str!("../schema/upgrade-fixtures/schema-45.sql");
    Connection::open(&db)
        .unwrap()
        .execute_batch(fixture)
        .unwrap();
    std::fs::copy(&db, &route).unwrap();
    assert!(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "migrate_audit_child"])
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
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert!(records.iter().any(|r| r["kind"] == "ready"));
    assert!(records.iter().filter(|r| r["kind"] == "write").count() >= 3);
    assert!(records.iter().any(|r| r["kind"] == "begin"));
    let version = |path: &std::path::Path| -> i64 {
        Connection::open(path)
            .unwrap()
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap()
    };
    assert_eq!(
        version(&route),
        brigade_hub::schema::supported_version(),
        "routed database was not migrated to v51"
    );
    assert_eq!(
        version(&db),
        45,
        "configured path was touched under audit route"
    );
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
#[ignore = "subprocess entry for native_audit_records_legacy_migration_writes_and_route"]
fn migrate_audit_child() {
    let db = std::env::var_os("HUB_AUDIT_DB").unwrap();
    let outcome = brigade_hub::schema::ownership::ensure(std::path::Path::new(&db), None).unwrap();
    assert_eq!(
        outcome,
        brigade_hub::schema::ownership::Ensured::Migrated(45)
    );
}
#[test]
#[ignore = "subprocess entry for native_audit_records_same_version_repair_writes_and_route"]
fn repair_audit_child() {
    let db = std::env::var_os("HUB_AUDIT_DB").unwrap();
    let outcome = brigade_hub::schema::ownership::ensure(std::path::Path::new(&db), None).unwrap();
    assert_eq!(outcome, brigade_hub::schema::ownership::Ensured::Repaired);
}
#[test]
#[ignore = "subprocess entry for native_audit_records_fresh_schema_bootstrap_writes_and_route"]
fn bootstrap_audit_child() {
    let db = std::env::var_os("HUB_AUDIT_DB").unwrap();
    let outcome = brigade_hub::schema::ownership::ensure(std::path::Path::new(&db), None).unwrap();
    assert_eq!(outcome, brigade_hub::schema::ownership::Ensured::Created);
}

#[test]
#[ignore = "subprocess entry for native_audit_records_writes_locks_and_route"]
fn audit_child() {
    let db = std::env::var_os("HUB_AUDIT_DB").unwrap();
    let c = audit::open(std::path::Path::new(&db), OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    assert_eq!(
        c.path(),
        std::env::var("HUB_AUDIT_DB_ROUTE").ok().as_deref()
    );
    c.execute_batch("CREATE TABLE events(x); INSERT INTO events VALUES(1); /* comment */ BEGIN IMMEDIATE; ROLLBACK; PRAGMA wal_checkpoint(PASSIVE);").unwrap();
}
