//! Integration tests for `brigade work` and `brigade outcome`.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use brigade_cli::EXIT_NOT_PORTED;
use brigade_work::outcome::{AttributionSource, OutcomeRecord, append_records};
use brigade_work::workspace::Workspace;
use serde_json::Value;
use tempfile::TempDir;

fn brigade(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_brigade"))
        .args(args)
        .output()
        .expect("run brigade")
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

fn seed_tasks(root: &Path, json_body: &str) {
    let dir = root.join(".brigade").join("work");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("tasks.json"), json_body).unwrap();
}

#[test]
fn work_tasks_ready_next_and_brief_on_populated_and_empty_workspace() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();

    // Read-only / no-workspace case: empty workspace with no .brigade/work yet succeeds cleanly.
    let empty_tasks = brigade(&["work", "tasks", "--target", target, "--json"]);
    assert!(empty_tasks.status.success(), "{}", stderr(&empty_tasks));
    let empty_json: Value = serde_json::from_str(&stdout(&empty_tasks)).unwrap();
    assert_eq!(empty_json["tasks"], Value::Array(vec![]));
    assert_eq!(empty_json["ready"]["ready"], Value::Array(vec![]));

    let empty_next = brigade(&["work", "next", "--target", target, "--json"]);
    assert!(empty_next.status.success());
    let empty_next_json: Value = serde_json::from_str(&stdout(&empty_next)).unwrap();
    assert_eq!(empty_next_json["task_id"], Value::Null);
    assert!(empty_next_json["next"].is_string());

    // Seed two pending tasks where t1 blocks t2, plus one completed task t0.
    seed_tasks(
        tmp.path(),
        r#"{
  "version": 2,
  "tasks": [
    {"id": "t0", "text": "Already done", "status": "done", "created_at": "2026-01-01T00:00:00Z"},
    {"id": "t1", "text": "Wire work commands", "status": "pending", "created_at": "2026-01-02T00:00:00Z"},
    {"id": "t2", "text": "Run integration tests", "status": "pending", "created_at": "2026-01-03T00:00:00Z"}
  ],
  "edges": [
    {"source": "t1", "target": "t2", "type": "blocks"}
  ]
}"#,
    );

    // Default `work tasks` excludes done tasks; `--all` includes them.
    let tasks = brigade(&["work", "tasks", "--target", target, "--json"]);
    assert!(tasks.status.success(), "{}", stderr(&tasks));
    let tasks_json: Value = serde_json::from_str(&stdout(&tasks)).unwrap();
    assert_eq!(tasks_json["tasks"].as_array().unwrap().len(), 2);
    assert_eq!(tasks_json["edges"].as_array().unwrap().len(), 1);
    assert_eq!(tasks_json["ready"]["ready"].as_array().unwrap().len(), 1);
    assert_eq!(tasks_json["ready"]["ready"][0]["id"], "t1");
    assert_eq!(tasks_json["ready"]["blocked_count"], 1);

    let tasks_all = brigade(&["work", "tasks", "--target", target, "--all", "--json"]);
    assert!(tasks_all.status.success());
    let tasks_all_json: Value = serde_json::from_str(&stdout(&tasks_all)).unwrap();
    assert_eq!(tasks_all_json["tasks"].as_array().unwrap().len(), 3);

    // `work ready` text and JSON
    let ready_json_out = brigade(&["work", "ready", "--target", target, "--json"]);
    assert!(ready_json_out.status.success());
    let ready_json: Value = serde_json::from_str(&stdout(&ready_json_out)).unwrap();
    assert_eq!(ready_json["ready"][0]["id"], "t1");
    assert_eq!(ready_json["blocked"][0]["id"], "t2");

    let ready_text = brigade(&["work", "ready", "--target", target]);
    assert!(ready_text.status.success());
    assert!(stdout(&ready_text).contains("t1"));
    assert!(stdout(&ready_text).contains("blocked: 1"));

    // `work ready --explain` includes dependency detail, and cycles/orphans.
    let ready_explain = brigade(&["work", "ready", "--target", target, "--explain"]);
    assert!(ready_explain.status.success());
    let explained = stdout(&ready_explain);
    assert!(explained.contains("- blocked t2"), "{explained}");
    assert!(explained.contains("blocking_dependency: t1"), "{explained}");

    // `work next` uses Python's `task_id` key and label.
    let next_out = brigade(&["work", "next", "--target", target, "--json"]);
    assert!(next_out.status.success());
    let next_json: Value = serde_json::from_str(&stdout(&next_out)).unwrap();
    assert_eq!(next_json["task_id"], "t1");
    assert!(next_json.get("next_task_id").is_none());
    assert_eq!(next_json["ready"]["ready"].as_array().unwrap().len(), 1);

    let next_text = brigade(&["work", "next", "--target", target]);
    assert!(next_text.status.success());
    assert!(stdout(&next_text).contains("task_id: t1"));
    assert!(!stdout(&next_text).contains("next_task_id:"));

    // `work brief`
    let brief_out = brigade(&["work", "brief", "--target", target, "--json"]);
    assert!(brief_out.status.success(), "{}", stderr(&brief_out));
    let brief_json: Value = serde_json::from_str(&stdout(&brief_out)).unwrap();
    assert!(brief_json.get("pending_tasks").is_some());
    assert!(brief_json.get("next").is_some());
    assert_eq!(brief_json["task_id"], "t1");

    let brief_text = brigade(&["work", "brief", "--target", target]);
    assert!(brief_text.status.success());
    assert!(stdout(&brief_text).contains("task_id: t1"));
    assert!(!stdout(&brief_text).contains("next_task_id:"));

    // `work brief --limit 0` is rejected like Python.
    let bad_limit = brigade(&["work", "brief", "--target", target, "--limit", "0"]);
    assert_eq!(bad_limit.status.code(), Some(2));
    assert!(stderr(&bad_limit).contains("--limit must be a positive integer"));
}

#[test]
fn work_claim_conflict_exit_13_reassign_and_release() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();
    seed_tasks(
        tmp.path(),
        r#"{
  "version": 2,
  "tasks": [
    {"id": "t1", "text": "First task", "status": "pending", "created_at": "2026-01-01T00:00:00Z"},
    {"id": "t2", "text": "Second task", "status": "pending", "created_at": "2026-01-02T00:00:00Z"}
  ],
  "edges": []
}"#,
    );

    // Claim t1 as alice
    let claim1 = brigade(&[
        "work", "claim", "t1", "--target", target, "--actor", "alice", "--json",
    ]);
    assert!(claim1.status.success(), "{}", stderr(&claim1));
    let c1: Value = serde_json::from_str(&stdout(&claim1)).unwrap();
    assert_eq!(c1["status"], "in_progress");
    assert_eq!(c1["task_id"], "t1");
    assert_eq!(c1["claim"]["actor"], "alice");
    let claim_id = c1["claim"]["claim_id"].as_str().unwrap().to_string();

    // Conflict: bob tries to claim t1 -> exit code 13 with structured JSON error
    let conflict = brigade(&[
        "work", "claim", "t1", "--target", target, "--actor", "bob", "--json",
    ]);
    assert_eq!(conflict.status.code(), Some(13));
    let err_json: Value = serde_json::from_str(&stdout(&conflict)).unwrap();
    assert_eq!(err_json["reason"], "already_claimed");
    assert_eq!(err_json["exit_code"], 13);
    assert_eq!(err_json["holder"], "alice");
    assert_eq!(err_json["claim_id"], claim_id);

    // Text conflict also exits 13 and prints holder + claim_id on stderr
    let conflict_text = brigade(&["work", "claim", "t1", "--target", target, "--actor", "bob"]);
    assert_eq!(conflict_text.status.code(), Some(13));
    assert!(stderr(&conflict_text).contains("holder: alice"));
    assert!(stderr(&conflict_text).contains(&format!("claim_id: {claim_id}")));

    // Reassign t1 from alice to bob
    let reassign = brigade(&[
        "work",
        "reassign",
        "t1",
        "--target",
        target,
        "--to-actor",
        "bob",
        "--if-actor",
        "alice",
        "--json",
    ]);
    assert!(reassign.status.success(), "{}", stderr(&reassign));
    let r_json: Value = serde_json::from_str(&stdout(&reassign)).unwrap();
    assert_eq!(r_json["status"], "in_progress");
    assert_eq!(r_json["claim"]["actor"], "bob");
    assert_eq!(r_json["previous"]["actor"], "alice");

    // Claim next as alice should pick up t2
    let claim_next = brigade(&[
        "work", "claim", "--target", target, "--next", "--actor", "alice", "--json",
    ]);
    assert!(claim_next.status.success(), "{}", stderr(&claim_next));
    let cn: Value = serde_json::from_str(&stdout(&claim_next)).unwrap();
    assert_eq!(cn["task_id"], "t2");

    // Release t1 as bob
    let release = brigade(&[
        "work", "release", "--target", target, "--task", "t1", "--actor", "bob", "--json",
    ]);
    assert!(release.status.success(), "{}", stderr(&release));
    let rel_json: Value = serde_json::from_str(&stdout(&release)).unwrap();
    assert_eq!(rel_json["released_count"], 1);
    assert_eq!(rel_json["released"][0]["task_id"], "t1");
}

#[test]
fn work_invalid_target_exits_2() {
    let tmp = TempDir::new().unwrap();
    let missing = tmp.path().join("does-not-exist");
    let out = brigade(&["work", "tasks", "--target", missing.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("error:"));
}

#[test]
fn outcome_list_and_status() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();

    // Empty workspace
    let empty_status = brigade(&["outcome", "status", "--target", target, "--json"]);
    assert!(empty_status.status.success(), "{}", stderr(&empty_status));
    let s0: Value = serde_json::from_str(&stdout(&empty_status)).unwrap();
    assert_eq!(s0["record_count"], 0);
    assert_eq!(s0["chain_valid"], true);

    // Append two verified outcome records using brigade_work::outcome::append_records
    let ws = Workspace::open(tmp.path()).unwrap();
    let rec1 = OutcomeRecord {
        artifact_id: "art-alpha".to_string(),
        artifact_kind: "pr".to_string(),
        task_id: "t1".to_string(),
        source: "ci".to_string(),
        signal_value: 1,
        evidence_ref: "ev-001".to_string(),
        ts: "2026-01-01T00:00:00Z".to_string(),
        code_graph_delta: None,
        context_eval: None,
        content_fingerprint: None,
        context: None,
        capability_fingerprint: None,
        route: None,
        route_fingerprint: None,
        reused_evidence_ref: None,
        attribution_source: AttributionSource::SessionObserved,
    };
    let rec2 = OutcomeRecord {
        artifact_id: "art-beta".to_string(),
        artifact_kind: "pr".to_string(),
        task_id: "t2".to_string(),
        source: "ci".to_string(),
        signal_value: -1,
        evidence_ref: "ev-002".to_string(),
        ts: "2026-01-02T00:00:00Z".to_string(),
        code_graph_delta: None,
        context_eval: None,
        content_fingerprint: None,
        context: None,
        capability_fingerprint: None,
        route: None,
        route_fingerprint: None,
        reused_evidence_ref: None,
        attribution_source: AttributionSource::CallerTyped,
    };
    append_records(&ws, &[rec1, rec2]).unwrap();

    // `outcome list` with filter and `--json`
    let list_all = brigade(&["outcome", "list", "--target", target, "--json"]);
    assert!(list_all.status.success(), "{}", stderr(&list_all));
    let l_json: Value = serde_json::from_str(&stdout(&list_all)).unwrap();
    assert_eq!(l_json["total_count"], 2);
    assert_eq!(l_json["count"], 2);
    assert_eq!(l_json["chain_error"], Value::Null);

    let list_filtered = brigade(&[
        "outcome",
        "list",
        "--target",
        target,
        "--artifact",
        "art-alpha",
        "--json",
    ]);
    assert!(list_filtered.status.success());
    let lf_json: Value = serde_json::from_str(&stdout(&list_filtered)).unwrap();
    assert_eq!(lf_json["count"], 1);
    assert_eq!(lf_json["records"][0]["artifact_id"], "art-alpha");

    // Python's `outcome doctor` verifies receipts and status-projection drift
    // too; until those checks are ported the Rust CLI keeps it NotPorted.
    let doctor = brigade(&["outcome", "doctor", "--target", target, "--json"]);
    assert_eq!(doctor.status.code(), Some(i32::from(EXIT_NOT_PORTED)));

    // Tamper with the ledger -> `outcome list` and `outcome status` fail closed with exit 1
    let records_path = ws.outcome_records_path();
    let tampered = fs::read_to_string(&records_path)
        .unwrap()
        .replace("art-alpha", "art-tampered");
    fs::write(&records_path, tampered).unwrap();

    let list_bad = brigade(&["outcome", "list", "--target", target, "--json"]);
    assert_eq!(list_bad.status.code(), Some(1));
    let list_bad_json: Value = serde_json::from_str(&stdout(&list_bad)).unwrap();
    assert!(list_bad_json["chain_error"].is_string());

    let status_bad = brigade(&["outcome", "status", "--target", target, "--json"]);
    assert_eq!(status_bad.status.code(), Some(1));
    let status_bad_json: Value = serde_json::from_str(&stdout(&status_bad)).unwrap();
    assert_eq!(status_bad_json["chain_valid"], false);
    assert!(status_bad_json["chain_error"].is_string());
}

#[test]
fn work_ready_missing_dependency_repair_commands_include_target() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();
    let work_dir = tmp.path().join(".brigade").join("work");
    fs::create_dir_all(&work_dir).unwrap();
    let ledger = serde_json::json!({
        "version": 2,
        "updated_at": "2026-01-01T00:00:00+00:00",
        "tasks": [
            {
                "id": "t-1",
                "text": "Blocked on missing task",
                "status": "pending",
                "priority": "normal",
                "created_at": "2026-01-01T00:00:00+00:00",
                "updated_at": "2026-01-01T00:00:00+00:00"
            }
        ],
        "edges": [
            {
                "source": "t-missing",
                "target": "t-1",
                "type": "blocks",
                "created_at": "2026-01-01T00:00:00+00:00"
            }
        ]
    });
    fs::write(
        work_dir.join("tasks.json"),
        serde_json::to_string_pretty(&ledger).unwrap(),
    )
    .unwrap();

    let expected_target = tmp.path().canonicalize().unwrap();
    let expected_flag = format!("--target {}", expected_target.display());

    let ready_json_out = brigade(&["work", "ready", "--target", target, "--json"]);
    assert!(
        ready_json_out.status.success(),
        "{}",
        stderr(&ready_json_out)
    );
    let ready_json: Value = serde_json::from_str(&stdout(&ready_json_out)).unwrap();
    let missing_repair = ready_json["blocked"][0]["missing_dependencies"][0]["repair_commands"][0]
        .as_str()
        .unwrap();
    assert!(
        missing_repair.contains(&expected_flag),
        "missing_dependencies repair command missing --target: {missing_repair}"
    );
    let orphan_repair = ready_json["orphans"][0]["repair_commands"][0]
        .as_str()
        .unwrap();
    assert!(
        orphan_repair.contains(&expected_flag),
        "orphans repair command missing --target: {orphan_repair}"
    );

    let ready_text_out = brigade(&["work", "ready", "--target", target, "--explain"]);
    assert!(
        ready_text_out.status.success(),
        "{}",
        stderr(&ready_text_out)
    );
    let text = stdout(&ready_text_out);
    assert!(
        text.contains("repair:") && text.contains(&expected_flag),
        "explain output missing targeted repair command:\n{text}"
    );
}
