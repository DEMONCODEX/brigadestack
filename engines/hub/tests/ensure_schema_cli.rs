//! Offline `brigade-hub ensure-schema --db <PATH>` CLI integration tests.

use brigade_hub::schema;
use rusqlite::Connection;
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "brigade-ensure-schema-cli-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_cli(args: &[&str]) -> (i32, Value, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_brigade-hub"))
        .args(args)
        .output()
        .expect("run brigade-hub binary");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let json = stdout
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .and_then(|l| serde_json::from_str::<Value>(l).ok())
        .unwrap_or(Value::Null);
    (code, json, stderr)
}

fn assert_valid_v51(path: &Path) {
    let conn = Connection::open(path).unwrap();
    let version: i64 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, schema::supported_version());
    schema::check(&conn).unwrap();
}

#[test]
fn ensure_schema_cli_creates_validates_migrates_and_refuses_newer() {
    let dir = temp_dir("lifecycle");

    // 1. Fresh database creation
    let fresh = dir.join("fresh.db");
    let (code, json, stderr) = run_cli(&["ensure-schema", "--db", fresh.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(json["ok"], true);
    assert_eq!(json["action"], "created");
    assert_eq!(json["user_version"], schema::supported_version());
    assert_valid_v51(&fresh);

    // 2. Re-running on current v51 validates without rewriting
    let (code, json, stderr) = run_cli(&["ensure-schema", "--db", fresh.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(json["ok"], true);
    assert_eq!(json["action"], "current");
    assert_eq!(json["user_version"], schema::supported_version());

    // 3. Legacy pre-v51 database migrates offline to canonical v51
    let legacy = dir.join("legacy-30.db");
    {
        let conn = Connection::open(&legacy).unwrap();
        conn.execute_batch(include_str!("../schema/upgrade-fixtures/schema-30.sql"))
            .unwrap();
    }
    let (code, json, stderr) = run_cli(&["ensure-schema", "--db", legacy.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(json["ok"], true);
    assert_eq!(json["action"], "migrated");
    assert_eq!(json["from_version"], 30);
    assert_eq!(json["user_version"], schema::supported_version());
    assert_valid_v51(&legacy);

    // 4. Newer unsupported schema is refused with exit 1
    let newer = dir.join("newer.db");
    {
        let conn = Connection::open(&newer).unwrap();
        conn.execute_batch("PRAGMA user_version = 999;").unwrap();
    }
    let (code, json, _stderr) = run_cli(&["ensure-schema", "--db", newer.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert_eq!(json["ok"], false);
    assert!(
        json["error"]
            .as_str()
            .unwrap_or("")
            .contains("newer than supported"),
        "unexpected error: {json}"
    );

    // 5. Leading-dash relative path is accepted via `--db=...` and `--db <path>`
    let dash = dir.join("-dash.db");
    let (code, json, stderr) =
        run_cli(&["ensure-schema", &format!("--db={}", dash.to_str().unwrap())]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(json["ok"], true);
    assert_eq!(json["action"], "created");
    assert_valid_v51(&dash);

    // 6. Missing --db exits 2 (usage error)
    let (code, _json, _stderr) = run_cli(&["ensure-schema"]);
    assert_eq!(code, 2);

    std::fs::remove_dir_all(dir).unwrap();
}
