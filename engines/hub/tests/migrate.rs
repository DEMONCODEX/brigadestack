//! Rust pre-v51 historical migration parity, data preservation, rollback, and
//! concurrency tests against Python `fleet_hub.init_db`.
use brigade_hub::schema::{self, ownership};
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hub-migrate-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn python_exe() -> String {
    if let Ok(exe) = std::env::var("BRIGADE_HUB_PYTHON") {
        if !exe.is_empty() {
            return exe;
        }
    }
    let venv = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.venv/bin/python");
    if venv.exists() {
        return venv.to_string_lossy().into_owned();
    }
    "python3".to_owned()
}

fn python_init_db(path: &Path) {
    let output = Command::new(python_exe())
        .env(
            "PYTHONPATH",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../src"),
        )
        .args([
            "-c",
            "import sys; from pathlib import Path; from brigade import fleet_hub; \
             fleet_hub.init_db(Path(sys.argv[1]), prune_messages=False).close()",
        ])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "python init_db failed for {}: {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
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

fn row_values(conn: &Connection, sql: &str) -> Vec<Vec<String>> {
    let mut stmt = conn.prepare(sql).unwrap();
    let count = stmt.column_count();
    stmt.query_map([], |row| {
        (0..count)
            .map(|i| {
                let value = row.get_ref(i)?;
                Ok(match value {
                    rusqlite::types::ValueRef::Null => "NULL".to_owned(),
                    rusqlite::types::ValueRef::Integer(v) => v.to_string(),
                    rusqlite::types::ValueRef::Real(v) => v.to_string(),
                    rusqlite::types::ValueRef::Text(v) => String::from_utf8_lossy(v).into_owned(),
                    rusqlite::types::ValueRef::Blob(v) => format!("blob:{}", v.len()),
                })
            })
            .collect::<rusqlite::Result<Vec<_>>>()
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

#[test]
fn every_upgrade_fixture_migrates_to_identical_v51_schema_as_python() {
    let dir = temp_dir("all-fixtures");
    let fixtures_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("schema/upgrade-fixtures");
    let mut fixtures: Vec<PathBuf> = std::fs::read_dir(&fixtures_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("sql"))
        .collect();
    fixtures.sort();
    assert!(
        fixtures.len() >= 35,
        "expected full historical fixture set, found {}",
        fixtures.len()
    );

    for fixture in fixtures {
        let stem = fixture.file_stem().unwrap().to_string_lossy().into_owned();
        let sql = std::fs::read_to_string(&fixture).unwrap();
        let base = dir.join(format!("{stem}-base.db"));
        {
            let conn = Connection::open(&base).unwrap();
            conn.execute_batch(&sql)
                .unwrap_or_else(|e| panic!("fixture {stem} failed to load: {e}"));
        }
        let initial_version: i64 = Connection::open(&base)
            .unwrap()
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        let py_path = dir.join(format!("{stem}-py.db"));
        let rs_path = dir.join(format!("{stem}-rs.db"));
        copy_db(&base, &py_path);
        copy_db(&base, &rs_path);

        python_init_db(&py_path);
        let outcome = ownership::ensure(&rs_path, None)
            .unwrap_or_else(|e| panic!("Rust ensure failed on {stem}: {e}"));
        if initial_version < schema::supported_version() {
            assert_eq!(
                outcome,
                ownership::Ensured::Migrated(initial_version),
                "{stem}: expected Migrated({initial_version})"
            );
        } else {
            assert!(
                matches!(
                    outcome,
                    ownership::Ensured::Current | ownership::Ensured::Repaired
                ),
                "{stem}: unexpected outcome {outcome:?}"
            );
        }

        let py_conn = Connection::open(&py_path).unwrap();
        let rs_conn = Connection::open(&rs_path).unwrap();
        assert_eq!(
            schema::snapshot(&rs_conn).unwrap(),
            schema::snapshot(&py_conn).unwrap(),
            "{stem}: Rust migrated schema snapshot differs from Python init_db"
        );
        schema::check(&rs_conn).unwrap();
        let version: i64 = rs_conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, schema::supported_version(), "{stem}: user_version");
        let mode: String = rs_conn
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal", "{stem}: journal_mode");

        // Second ensure must be a read-only Current no-op.
        let before_cookie = schema::cookie(&rs_conn).unwrap();
        assert_eq!(
            ownership::ensure(&rs_path, None).unwrap(),
            ownership::Ensured::Current,
            "{stem}: second ensure did not settle to Current"
        );
        assert_eq!(
            schema::cookie(&Connection::open(&rs_path).unwrap()).unwrap(),
            before_cookie,
            "{stem}: second ensure changed schema cookie"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn data_preserving_transforms_match_python_init_db() {
    let dir = temp_dir("data-transforms");
    let clock = dir.join("clock.txt");
    std::fs::write(&clock, "1760000000\n").unwrap();

    // Start from schema-14 (before model_roster, worklore, policy, messages, claim_fences,
    // chef->orchestrator rename, cloud provider alias canonicalization).
    let base = dir.join("base.db");
    let fixture = include_str!("../schema/upgrade-fixtures/schema-14.sql");
    {
        let conn = Connection::open(&base).unwrap();
        conn.execute_batch(fixture).unwrap();
        // Seed rows exercising every historical data transform:
        // 1. claims -> claim_fences generation=1 seeding
        conn.execute_batch(
            "INSERT INTO claims \
             (target, owner_node, holder_token, acquired_at, renewed_at, ttl_seconds, expires_at) \
             VALUES ('repo:alpha', 'node-1', 'tok-1', '2026-01-01T00:00:00+00:00', \
                     '2026-01-01T00:00:00+00:00', 300, 1800000000.0);\
             INSERT INTO cloud_leases \
             (lease_id, provider, owner_node, holder_token, state, admitted_at, renewed_at, ttl_seconds, expires_at) \
             VALUES ('l1', 'cursor-cloud', 'node-1', 'tok-1', 'active', '2026-01-01T00:00:00+00:00', \
                     '2026-01-01T00:00:00+00:00', 300, 1800000000.0);\
             INSERT INTO cloud_provider_state \
             (provider, enabled, limit_count, hosted, circuit_state, updated_at) \
             VALUES ('cursor-cloud', 1, 5, 1, 'closed', '2026-01-01T00:00:00+00:00');\
             INSERT INTO cloud_provider_state \
             (provider, enabled, limit_count, hosted, circuit_state, updated_at) \
             VALUES ('codex-cloud', 1, 3, 1, 'closed', '2026-01-01T00:00:00+00:00');\
             INSERT INTO cloud_provider_state \
             (provider, enabled, limit_count, hosted, circuit_state, updated_at) \
             VALUES ('codex', 1, 4, 1, 'closed', '2026-01-01T00:00:00+00:00');\
             INSERT INTO run_preference (id, chef, updated_at) \
             VALUES (1, 'codex-seat', '2026-01-01T00:00:00+00:00');\
             INSERT INTO events (node_id, run_id, sequence, digest, state, ts, received_at) \
             VALUES ('node-1', 'run-1', 1, 'dig-1', 'running', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:01+00:00');",
        )
        .unwrap();
    }

    let py_path = dir.join("python.db");
    let rs_path = dir.join("rust.db");
    copy_db(&base, &py_path);
    copy_db(&base, &rs_path);

    python_init_db(&py_path);
    assert_eq!(
        ownership::ensure(&rs_path, Some(clock.to_str().unwrap())).unwrap(),
        ownership::Ensured::Migrated(14)
    );

    let py = Connection::open(&py_path).unwrap();
    let rs = Connection::open(&rs_path).unwrap();
    assert_eq!(
        schema::snapshot(&rs).unwrap(),
        schema::snapshot(&py).unwrap()
    );
    // Claims preserved and claim_fences seeded
    assert_eq!(
        row_values(
            &rs,
            "SELECT target, generation FROM claim_fences ORDER BY target"
        ),
        vec![vec!["repo:alpha".to_owned(), "1".to_owned()]]
    );
    assert_eq!(
        row_values(&rs, "SELECT target, owner_node, holder_token FROM claims"),
        row_values(&py, "SELECT target, owner_node, holder_token FROM claims")
    );
    // Cloud provider aliases canonicalized identically (conflict keeps canonical row)
    assert_eq!(
        row_values(
            &rs,
            "SELECT lease_id, provider FROM cloud_leases ORDER BY lease_id"
        ),
        row_values(
            &py,
            "SELECT lease_id, provider FROM cloud_leases ORDER BY lease_id"
        )
    );
    assert_eq!(
        row_values(
            &rs,
            "SELECT provider, limit_count FROM cloud_provider_state ORDER BY provider"
        ),
        vec![
            vec!["codex".to_owned(), "4".to_owned()],
            vec!["cursor".to_owned(), "5".to_owned()],
        ]
    );
    // run_preference.chef renamed to orchestrator with value preserved
    assert_eq!(
        row_values(&rs, "SELECT id, orchestrator FROM run_preference"),
        vec![vec!["1".to_owned(), "codex-seat".to_owned()]]
    );
    // fleet_latest_status backfilled from events
    assert_eq!(
        row_values(
            &rs,
            "SELECT node_id, run_id, sequence, digest FROM fleet_latest_status"
        ),
        row_values(
            &py,
            "SELECT node_id, run_id, sequence, digest FROM fleet_latest_status"
        )
    );
    // Seeded policy/roster/quota/worklore metadata rows present
    assert_eq!(
        row_values(
            &rs,
            "SELECT singleton, current_revision FROM fleet_policy_meta"
        ),
        vec![vec!["1".to_owned(), "1".to_owned()]]
    );
    assert_eq!(
        row_values(
            &rs,
            "SELECT singleton, revision, updated_by FROM model_roster_meta"
        ),
        vec![vec![
            "1".to_owned(),
            "1".to_owned(),
            "schema-v15".to_owned()
        ]]
    );
    assert_eq!(
        row_values(&rs, "SELECT singleton, version FROM fleet_quota_meta"),
        vec![vec!["1".to_owned(), "0".to_owned()]]
    );

    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn message_payload_hash_and_principal_epoch_backfills_match_python() {
    let dir = temp_dir("messages-backfill");
    let base = dir.join("base.db");
    {
        let conn = Connection::open(&base).unwrap();
        // Exact v26 fleet_messages layout from test_fleet_messages (recorded in required.json).
        conn.execute_batch(
            "CREATE TABLE fleet_messages (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 sender TEXT NOT NULL,
                 recipient TEXT NOT NULL,
                 subject TEXT NOT NULL,
                 body TEXT NOT NULL,
                 reference TEXT,
                 priority TEXT NOT NULL,
                 reply_to INTEGER,
                 created_at TEXT NOT NULL,
                 acked_at TEXT,
                 acked_by TEXT
             );
             PRAGMA user_version = 26;
             INSERT INTO fleet_messages \
             (id, sender, recipient, subject, body, reference, priority, reply_to, created_at) \
             VALUES \
             (1, 'node-a', 'node-b', 'hello café', 'line1\n\"quoted\"\\path', NULL, 'normal', NULL, '2026-01-01T00:00:00+00:00'),\
             (2, 'node-b', 'node-a', 're: hello', 'body', 'ref-1', 'high', 1, '2026-12-17T20:00:00+00:00');",
        )
        .unwrap();
    }
    let py_path = dir.join("python.db");
    let rs_path = dir.join("rust.db");
    copy_db(&base, &py_path);
    copy_db(&base, &rs_path);

    python_init_db(&py_path);
    assert_eq!(
        ownership::ensure(&rs_path, None).unwrap(),
        ownership::Ensured::Migrated(26)
    );

    let py = Connection::open(&py_path).unwrap();
    let rs = Connection::open(&rs_path).unwrap();
    assert_eq!(
        schema::snapshot(&rs).unwrap(),
        schema::snapshot(&py).unwrap()
    );
    assert_eq!(
        row_values(
            &rs,
            "SELECT id, client_id, payload_hash, received_at, is_reply FROM fleet_messages ORDER BY id"
        ),
        row_values(
            &py,
            "SELECT id, client_id, payload_hash, received_at, is_reply FROM fleet_messages ORDER BY id"
        ),
        "message backfills (including Unicode/escaped payload_hash) must match Python exactly"
    );

    // Also test principal epoch backfills on a real schema-30.sql database.
    let p_base = dir.join("principals-base.db");
    let fixture30 = include_str!("../schema/upgrade-fixtures/schema-30.sql");
    {
        let conn = Connection::open(&p_base).unwrap();
        conn.execute_batch(fixture30).unwrap();
        conn.execute_batch(
            "INSERT INTO fleet_message_principals (principal_id, name, label, token_hash, created_at) \
             VALUES ('p-1', 'node-a', 'Node A', 'hash-a', '2026-01-01T00:00:00+00:00');",
        )
        .unwrap();
    }
    assert_eq!(
        ownership::ensure(&p_base, None).unwrap(),
        ownership::Ensured::Migrated(30)
    );
    let p_rs = Connection::open(&p_base).unwrap();
    let epochs = row_values(
        &p_rs,
        "SELECT authorization_enrollment_epoch, grant_epoch FROM fleet_message_principals WHERE name='node-a'",
    );
    assert_eq!(epochs.len(), 1);
    assert_eq!(epochs[0][0].len(), 32);
    assert_eq!(epochs[0][1].len(), 32);
    assert_ne!(epochs[0][0], epochs[0][1]);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn failed_legacy_migration_rolls_back_atomically() {
    let dir = temp_dir("rollback-on-failure");
    let path = dir.join("corrupt.db");
    let fixture = include_str!("../schema/upgrade-fixtures/schema-45.sql");
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(fixture).unwrap();
        // Insert an active claim without a matching claim_fences row so migration fails validation.
        conn.execute_batch(
            "INSERT INTO claims \
             (target, owner_node, holder_token, acquired_at, renewed_at, ttl_seconds, expires_at) \
             VALUES ('bad-target', 'node-1', 'tok-1', '2026-01-01T00:00:00+00:00', \
                     '2026-01-01T00:00:00+00:00', 300, 1800000000.0);",
        )
        .unwrap();
    }
    let before_objects = row_values(
        &Connection::open(&path).unwrap(),
        "SELECT type, name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
    );
    let err = ownership::ensure(&path, None).unwrap_err();
    assert!(err.contains("claim generation fence"), "{err}");

    let after = Connection::open(&path).unwrap();
    let version: i64 = after
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(
        version, 45,
        "failed migration must not advance user_version"
    );
    let after_objects = row_values(
        &after,
        "SELECT type, name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
    );
    assert_eq!(
        after_objects, before_objects,
        "failed migration must roll back all partial DDL"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn concurrent_first_open_on_legacy_database_migrates_once_and_settles() {
    let dir = temp_dir("concurrent-legacy");
    let path = dir.join("hub.db");
    let fixture = include_str!("../schema/upgrade-fixtures/schema-30.sql");
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(fixture).unwrap();
    }
    let threads = 6;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let p = path.clone();
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            ownership::ensure(&p, None)
        }));
    }
    let results: Vec<ownership::Ensured> = handles
        .into_iter()
        .map(|h| h.join().unwrap().unwrap())
        .collect();
    let migrated = results
        .iter()
        .filter(|r| matches!(r, ownership::Ensured::Migrated(30)))
        .count();
    let current = results
        .iter()
        .filter(|r| matches!(r, ownership::Ensured::Current))
        .count();
    assert_eq!(migrated, 1, "exactly one racer should migrate: {results:?}");
    assert_eq!(
        current,
        threads - 1,
        "other racers should observe Current: {results:?}"
    );
    let conn = Connection::open(&path).unwrap();
    schema::check(&conn).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn legacy_migration_secures_file_and_sidecar_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("secure-storage");
    let path = dir.join("hub.db");
    let fixture = include_str!("../schema/upgrade-fixtures/schema-40.sql");
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(fixture).unwrap();
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        ownership::ensure(&path, None).unwrap(),
        ownership::Ensured::Migrated(40)
    );
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "migrated db file must be tightened to 0600");
    std::fs::remove_dir_all(dir).unwrap();
}
