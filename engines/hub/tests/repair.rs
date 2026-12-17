use brigade_hub::schema::{self, ownership};
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::process::Command;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hub-repair-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn python_init_db(path: &Path) {
    let status = Command::new("python3")
        .env(
            "PYTHONPATH",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../src"),
        )
        .args([
            "-c",
            "import sys; from pathlib import Path; from brigade import fleet_hub; \
             fleet_hub.init_db(Path(sys.argv[1])).close()",
        ])
        .arg(path)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "python init_db failed for {}",
        path.display()
    );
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

fn apply_damage(path: &Path, statements: &[&str]) {
    let conn = Connection::open(path).unwrap();
    for sql in statements {
        conn.execute_batch(sql)
            .unwrap_or_else(|error| panic!("damage failed at {sql}: {error}"));
    }
    drop(conn);
}

fn repair_parity(name: &str, damage: &[&str]) {
    let dir = temp_dir(name);
    let base = dir.join("base.db");
    fresh(&base);
    apply_damage(&base, damage);
    let python_path = dir.join("python.db");
    let rust_path = dir.join("rust.db");
    copy_db(&base, &python_path);
    copy_db(&base, &rust_path);
    python_init_db(&python_path);
    assert_eq!(
        ownership::ensure(&rust_path, None).unwrap(),
        ownership::Ensured::Repaired,
        "{name}: Rust did not report a repair"
    );
    let python_conn = Connection::open(&python_path).unwrap();
    let rust_conn = Connection::open(&rust_path).unwrap();
    let python_snapshot = schema::snapshot(&python_conn).unwrap();
    let rust_snapshot = schema::snapshot(&rust_conn).unwrap();
    assert_eq!(
        rust_snapshot, python_snapshot,
        "{name}: repaired schema differs"
    );
    schema::check(&rust_conn).unwrap();
    let before = schema::cookie(&rust_conn).unwrap();
    assert_eq!(
        ownership::ensure(&rust_path, None).unwrap(),
        ownership::Ensured::Current,
        "{name}: repaired database did not settle to Current"
    );
    let after = schema::cookie(&Connection::open(&rust_path).unwrap()).unwrap();
    assert_eq!(before, after, "{name}: reopen changed schema");
    std::fs::remove_dir_all(dir).unwrap();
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
fn same_version_additive_repairs_and_backfills_match_python() {
    let dir = temp_dir("parity-data");
    let base = dir.join("base.db");
    fresh(&base);
    apply_damage(
        &base,
        &[
            "DROP TABLE ci_local_gates",
            "DROP TABLE fleet_master_roster_revisions",
            "DROP TRIGGER fleet_latest_status_insert",
            "DROP TRIGGER fleet_latest_status_update",
            "DROP TRIGGER fleet_latest_status_delete",
            "CREATE INDEX fleet_latest_status_active ON fleet_latest_status \
             (CASE WHEN lower(trim(received_at)) NOT IN ('now', 'subsec', 'subsecond') \
              THEN julianday(received_at) END)",
            "DROP INDEX events_node_received",
            "DROP INDEX fleet_messages_sealed_acked",
            "DROP INDEX interactive_sessions_active_observer",
            "DROP INDEX fleet_events_producer",
            "DROP TRIGGER fleet_questions_reply",
            "DROP TRIGGER fleet_read_visibility_nodes_insert",
            "DROP TRIGGER fleet_read_visibility_nodes_delete",
            "DROP TRIGGER fleet_read_visibility_nodes_update",
            "DROP TRIGGER fleet_read_visibility_fleet_message_principals_insert",
            "DROP TRIGGER fleet_read_visibility_fleet_message_principals_delete",
            "DROP TRIGGER fleet_read_visibility_fleet_message_principals_update",
            "DROP TRIGGER fleet_read_visibility_fleet_message_send_grants_insert",
            "DROP TRIGGER fleet_read_visibility_fleet_message_send_grants_delete",
            "DROP TRIGGER fleet_read_visibility_fleet_message_send_grants_update",
            "ALTER TABLE events DROP COLUMN context",
            "ALTER TABLE model_policy DROP COLUMN t3_model",
            "ALTER TABLE fleet_machine_telemetry DROP COLUMN memory_pressure",
            "ALTER TABLE fleet_machine_telemetry DROP COLUMN swap_pressure",
            "ALTER TABLE interactive_sessions DROP COLUMN rex_metadata_json",
            "ALTER TABLE interactive_sessions DROP COLUMN provider_link_json",
            "ALTER TABLE fleet_message_principals DROP COLUMN role",
            "ALTER TABLE fleet_message_principals DROP COLUMN person",
            "ALTER TABLE fleet_messages DROP COLUMN sealed_reply_to",
            "ALTER TABLE fleet_messages DROP COLUMN is_reply",
            "ALTER TABLE fleet_messages DROP COLUMN envelope_bytes",
            "ALTER TABLE fleet_messages DROP COLUMN content_state",
            "ALTER TABLE fleet_questions DROP COLUMN late_answer_message_id",
            "ALTER TABLE fleet_questions DROP COLUMN late_answered_at",
            "ALTER TABLE fleet_questions DROP COLUMN operator_reply_after_desktop_message_id",
            "ALTER TABLE fleet_questions DROP COLUMN operator_reply_after_desktop_at",
            "ALTER TABLE fleet_read_snapshots DROP COLUMN last_access",
            "ALTER TABLE fleet_events DROP COLUMN producer",
            "ALTER TABLE fleet_event_subscriptions DROP COLUMN generation",
            // Old-shape data for the backfills and repair paths.
            "CREATE TRIGGER fleet_questions_reply AFTER INSERT ON fleet_messages BEGIN SELECT 1; END",
            "CREATE TRIGGER fleet_read_visibility_nodes_insert AFTER INSERT ON nodes BEGIN SELECT 1; END",
            "INSERT INTO fleet_messages \
             (id,sender,recipient,subject,body,priority,client_id,payload_hash,created_at,received_at,envelope) \
             VALUES (1,'node-a','node-b','subject','body','normal','client-1','hash-1','2026-01-01','2026-01-01',NULL)",
            "INSERT INTO fleet_messages \
             (id,sender,recipient,subject,body,priority,client_id,payload_hash,reply_to,created_at,received_at,envelope) \
             VALUES (2,'node-b','node-a','re','body','normal','client-2','hash-2',1,'2026-01-01','2026-01-01','{}')",
            "INSERT INTO fleet_messages \
             (id,sender,recipient,subject,body,priority,client_id,payload_hash,created_at,received_at,kind) \
             VALUES (3,'node-a','node-b','question','q','normal','client-3','hash-3','2026-01-01','2026-01-01','question')",
            "INSERT INTO fleet_questions \
             (question_id,caller,generation,request_id,payload_hash,operator,question,message_id,created_at,deadline) \
             VALUES ('q1','node-a','gen','req','hash','node-b','q',3,'2026-01-01','2026-01-01T00:01:00+00:00')",
            "INSERT INTO fleet_read_snapshots \
             (snapshot_id,caller,query_hash,expires_at,payload,payload_bytes) \
             VALUES ('s1','node-a','qh',1000,'{}',2)",
            "INSERT INTO fleet_events (event_id,name,subject,data,created_at) \
             VALUES ('e1','message.created','agent:bob','{\"sender\":\"agent:alice\"}',1)",
            "INSERT INTO fleet_events (event_id,name,subject,data,created_at) \
             VALUES ('e2','claim.expired','node-1','{}',2)",
            "INSERT INTO fleet_events (event_id,name,subject,data,created_at) \
             VALUES ('e3','message.created','agent:carol','not-json',3)",
            "INSERT INTO fleet_event_subscriptions \
             (id,principal_id,name,arguments,url,secret,created_at) \
             VALUES ('sub1','agent:alice','message.created','{}','http://example.invalid','s',1)",
            "INSERT INTO events (node_id,run_id,sequence,digest,state,ts,received_at) \
             VALUES ('node-a','run-1',1,'d1','run.started','2026-01-01','2026-01-01')",
        ],
    );
    let python_path = dir.join("python.db");
    let rust_path = dir.join("rust.db");
    copy_db(&base, &python_path);
    copy_db(&base, &rust_path);
    python_init_db(&python_path);
    assert_eq!(
        ownership::ensure(&rust_path, None).unwrap(),
        ownership::Ensured::Repaired
    );
    let python_conn = Connection::open(&python_path).unwrap();
    let rust_conn = Connection::open(&rust_path).unwrap();
    assert_eq!(
        schema::snapshot(&rust_conn).unwrap(),
        schema::snapshot(&python_conn).unwrap(),
        "repaired schema differs from Python"
    );
    schema::check(&rust_conn).unwrap();
    for sql in [
        "SELECT seq,event_id,name,subject,producer,data,created_at FROM fleet_events ORDER BY seq",
        "SELECT id,reply_to,sealed_reply_to,is_reply,kind,envelope,envelope_bytes,content_state \
         FROM fleet_messages ORDER BY id",
        "SELECT question_id,late_answer_message_id,late_answered_at, \
         operator_reply_after_desktop_message_id,operator_reply_after_desktop_at \
         FROM fleet_questions ORDER BY question_id",
        "SELECT snapshot_id,expires_at,last_access FROM fleet_read_snapshots ORDER BY snapshot_id",
        "SELECT id,generation FROM fleet_event_subscriptions ORDER BY id",
        "SELECT scope_key,node_id,run_id,sequence,digest,received_at FROM fleet_latest_status \
         ORDER BY scope_key,run_id",
        "SELECT type,name FROM sqlite_schema WHERE name IN \
         ('fleet_latest_status_active','events_node_received','fleet_messages_sealed_acked', \
          'fleet_questions_reply','fleet_read_visibility_nodes_insert','fleet_events_producer') \
         ORDER BY type,name",
    ] {
        assert_eq!(
            row_values(&rust_conn, sql),
            row_values(&python_conn, sql),
            "data differs after repair: {sql}"
        );
    }
    let producers = row_values(&rust_conn, "SELECT producer FROM fleet_events ORDER BY seq");
    assert_eq!(
        producers,
        vec![
            vec!["agent:alice".to_owned()],
            vec!["node-1".to_owned()],
            vec!["agent:carol".to_owned()]
        ]
    );
    let messages = row_values(
        &rust_conn,
        "SELECT id,sealed_reply_to,is_reply,kind FROM fleet_messages ORDER BY id",
    );
    assert_eq!(messages[0], vec!["1", "NULL", "0", "NULL"]);
    assert_eq!(messages[1], vec!["2", "1", "1", "NULL"]);
    assert_eq!(messages[2], vec!["3", "NULL", "0", "operator_question"]);
    assert_eq!(
        row_values(&rust_conn, "SELECT last_access FROM fleet_read_snapshots"),
        vec![vec!["400"]]
    );
    assert_eq!(
        row_values(
            &rust_conn,
            "SELECT generation FROM fleet_event_subscriptions"
        ),
        vec![vec![""]]
    );
    assert_eq!(
        row_values(&rust_conn, "SELECT COUNT(*) FROM fleet_latest_status"),
        vec![vec!["1"]]
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn missing_additive_column_subsets_match_python() {
    for (name, damage) in [
        (
            "messages-envelope",
            vec![
                "DROP INDEX fleet_messages_sealed_acked",
                "ALTER TABLE fleet_messages DROP COLUMN envelope",
            ],
        ),
        (
            "messages-sealed",
            vec![
                "DROP INDEX fleet_messages_sealed_acked",
                "ALTER TABLE fleet_messages DROP COLUMN envelope",
                "ALTER TABLE fleet_messages DROP COLUMN envelope_bytes",
                "ALTER TABLE fleet_messages DROP COLUMN content_state",
            ],
        ),
        (
            "telemetry-memory",
            vec!["ALTER TABLE fleet_machine_telemetry DROP COLUMN memory_pressure"],
        ),
        (
            "sessions-provider",
            vec![
                "DROP INDEX interactive_sessions_active_observer",
                "ALTER TABLE interactive_sessions DROP COLUMN provider_link_json",
            ],
        ),
        (
            "sessions-rex",
            vec!["ALTER TABLE interactive_sessions DROP COLUMN rex_metadata_json"],
        ),
        (
            "principals-role",
            vec![
                "DROP TRIGGER fleet_read_visibility_nodes_insert",
                "DROP TRIGGER fleet_read_visibility_nodes_delete",
                "DROP TRIGGER fleet_read_visibility_nodes_update",
                "DROP TRIGGER fleet_read_visibility_fleet_message_principals_insert",
                "DROP TRIGGER fleet_read_visibility_fleet_message_principals_delete",
                "DROP TRIGGER fleet_read_visibility_fleet_message_principals_update",
                "DROP TRIGGER fleet_read_visibility_fleet_message_send_grants_insert",
                "DROP TRIGGER fleet_read_visibility_fleet_message_send_grants_delete",
                "DROP TRIGGER fleet_read_visibility_fleet_message_send_grants_update",
                "ALTER TABLE fleet_message_principals DROP COLUMN role",
            ],
        ),
        (
            "questions-desktop",
            vec![
                "DROP TRIGGER fleet_questions_reply",
                "ALTER TABLE fleet_questions DROP COLUMN operator_reply_after_desktop_message_id",
                "ALTER TABLE fleet_questions DROP COLUMN operator_reply_after_desktop_at",
            ],
        ),
    ] {
        repair_parity(name, &damage);
    }
}

#[test]
fn damaged_claim_fences_are_refused() {
    let dir = temp_dir("fences");
    let path = dir.join("hub.db");
    fresh(&path);
    apply_damage(&path, &["DROP TABLE claim_fences"]);
    let error = ownership::ensure(&path, None).unwrap_err();
    assert!(error.contains("claim generation fence"), "{error}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn damaged_retired_holder_fence_is_refused() {
    let dir = temp_dir("retired-fence");
    let path = dir.join("hub.db");
    fresh(&path);
    apply_damage(&path, &["DROP INDEX claim_retired_holders_age"]);
    let error = ownership::ensure(&path, None).unwrap_err();
    assert!(error.contains("claim retired-holder fence"), "{error}");
    std::fs::remove_dir_all(dir).unwrap();
}
