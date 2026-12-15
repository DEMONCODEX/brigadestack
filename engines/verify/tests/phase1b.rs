//! Phase 1B end-to-end: JSONL protocol ingestion into dynamic edges, the
//! shared shadow `evaluate` core, legacy CI telemetry compatibility, and
//! verdict receipt persistence in the SQLite index.

use brigade_verify_engine::planner::{Edge, PlanInput};
use brigade_verify_engine::receipt_index::ReceiptIndex;
use brigade_verify_engine::{VerdictKind, evaluate, parse_batch, plan};

fn run_cli(args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_brigade-verify"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn rfc_events_become_dynamic_edges_that_feed_the_planner() {
    let text = "{\"event\":\"pass\",\"nodeid\":\"tests/test_foo.py::test_main\",\"duration_s\":0.042,\"retry\":0,\"touched\":[\"src/brigade/foo.py\"]}\n";
    let batch = parse_batch(text, "f.jsonl").unwrap();
    let edges = batch.dynamic_edges();
    assert_eq!(edges.len(), 1);
    let p = plan(&PlanInput {
        changed_files: vec!["src/brigade/foo.py".into()],
        dynamic_edges: edges,
        ..Default::default()
    });
    assert_eq!(p.selected.len(), 1);
    assert_eq!(p.selected[0].nodeid, "tests/test_foo.py::test_main");
    assert_eq!(
        p.selected[0].sources,
        vec![brigade_verify_engine::SelectionSource::Dynamic]
    );
}

#[test]
fn evaluate_passes_on_recovered_retry_lineage_from_legacy_telemetry() {
    let input = PlanInput {
        changed_files: vec!["src/brigade/foo.py".into()],
        dynamic_edges: vec![Edge {
            nodeid: "tests/test_foo.py::test_main".into(),
            touched: vec!["src/brigade/foo.py".into()],
            files: vec![],
        }],
        ..Default::default()
    };
    let p = plan(&input);
    let text = concat!(
        "{\"nodeid\":\"tests/test_foo.py::test_main\",\"outcome\":\"failed\",\"duration_seconds\":1.0,\"attempt\":1}\n",
        "{\"nodeid\":\"tests/test_foo.py::test_main\",\"outcome\":\"passed\",\"duration_seconds\":0.5,\"attempt\":2,\"recovered_on_retry\":true}\n",
    );
    let batch = parse_batch(text, "nodeid-events.jsonl").unwrap();
    let v = evaluate(&p, &batch);
    assert_eq!(v.verdict, VerdictKind::Pass);
    assert_eq!(
        v.recovered_on_retry_nodeids,
        vec!["tests/test_foo.py::test_main"]
    );
}

#[test]
fn cli_edges_prints_planner_dynamic_format() {
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("events.jsonl");
    std::fs::write(
        &events,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_a.py::test_x\",\"duration_s\":1,\"retry\":0,\"touched\":[\"src/a.py\"]}\n",
    )
    .unwrap();
    let out = run_cli(&["edges", "--events", events.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v[0]["nodeid"], "tests/test_a.py::test_x");
    assert_eq!(v[0]["touched"][0], "src/a.py");
}

#[test]
fn cli_evaluate_exit_codes_and_receipt_storage() {
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("events.jsonl");
    let db = dir.path().join("receipts.db");
    std::fs::write(
        &events,
        "{\"event\":\"fail\",\"nodeid\":\"tests/test_a.py::test_x\",\"duration_s\":1,\"retry\":0,\"touched\":[\"src/a.py\"]}\n",
    )
    .unwrap();
    // The nodeid is selected via its own changed test file.
    let known = dir.path().join("known.txt");
    std::fs::write(&known, "tests/test_a.py::test_x\n").unwrap();
    let out = run_cli(&[
        "evaluate",
        "--changed",
        "tests/test_a.py",
        "--known",
        known.to_str().unwrap(),
        "--events",
        events.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--id",
        "eval-1",
        "--head",
        "abc123",
    ]);
    assert_eq!(
        out.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"fail\""), "{stdout}");

    let idx = ReceiptIndex::open(&db).unwrap();
    let stored = idx.get("eval-1").unwrap().expect("receipt stored");
    assert_eq!(stored.status, "shadow_fail");
    let payload: serde_json::Value = serde_json::from_str(&stored.payload_json).unwrap();
    assert_eq!(payload["mode"], "shadow");
    assert_eq!(payload["verdict"]["verdict"], "fail");
    assert_eq!(
        payload["verdict"]["failed_nodeids"][0],
        "tests/test_a.py::test_x"
    );
    assert_eq!(payload["dynamic_edges"][0]["touched"][0], "src/a.py");
}

#[test]
fn cli_evaluate_pass_exits_zero_and_missing_exits_five() {
    let dir = tempfile::tempdir().unwrap();
    let known = dir.path().join("known.txt");
    std::fs::write(&known, "tests/test_a.py::test_x\n").unwrap();
    let events = dir.path().join("events.jsonl");
    std::fs::write(
        &events,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_a.py::test_x\",\"duration_s\":1,\"retry\":0}\n",
    )
    .unwrap();
    let pass = run_cli(&[
        "evaluate",
        "--changed",
        "tests/test_a.py",
        "--known",
        known.to_str().unwrap(),
        "--events",
        events.to_str().unwrap(),
    ]);
    assert_eq!(
        pass.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&pass.stdout)
    );

    std::fs::write(&events, "").unwrap();
    let missing = run_cli(&[
        "evaluate",
        "--changed",
        "tests/test_a.py",
        "--known",
        known.to_str().unwrap(),
        "--events",
        events.to_str().unwrap(),
    ]);
    assert_eq!(missing.status.code(), Some(5));
    let stdout = String::from_utf8_lossy(&missing.stdout);
    assert!(stdout.contains("indeterminate"), "{stdout}");
}

#[test]
fn cli_edges_merges_multiple_event_files() {
    let dir = tempfile::tempdir().unwrap();
    let f1 = dir.path().join("shard1.jsonl");
    let f2 = dir.path().join("shard2.jsonl");
    std::fs::write(
        &f1,
        "{\"event\":\"fail\",\"nodeid\":\"tests/test_a.py::test_x\",\"duration_s\":1,\"retry\":0,\"touched\":[\"src/a.py\"]}\n",
    )
    .unwrap();
    std::fs::write(
        &f2,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_a.py::test_x\",\"duration_s\":1,\"retry\":1,\"touched\":[\"src/b.py\"]}\n{\"event\":\"pass\",\"nodeid\":\"tests/test_a.py::test_y\",\"duration_s\":1,\"retry\":0,\"touched\":[\"src/c.py\"]}\n",
    )
    .unwrap();
    let out = run_cli(&[
        "edges",
        "--events",
        f1.to_str().unwrap(),
        "--events",
        f2.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 2);
    assert_eq!(v[0]["touched"], serde_json::json!(["src/a.py", "src/b.py"]));
}

#[test]
fn cli_evaluate_id_without_head_emits_no_verdict() {
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("events.jsonl");
    std::fs::write(
        &events,
        "{\"event\":\"pass\",\"nodeid\":\"a\",\"duration_s\":1,\"retry\":0}\n",
    )
    .unwrap();
    let out = run_cli(&[
        "evaluate",
        "--known",
        events.to_str().unwrap(),
        "--events",
        events.to_str().unwrap(),
        "--id",
        "eval-1",
    ]);
    assert!(!out.status.success());
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no verdict on failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn cli_rejects_malformed_jsonl_with_line_number() {
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("events.jsonl");
    std::fs::write(
        &events,
        "{\"event\":\"pass\",\"nodeid\":\"x\",\"duration_s\":1,\"retry\":0}\n{\"event\":\"bogus\"}\n",
    )
    .unwrap();
    let out = run_cli(&["edges", "--events", events.to_str().unwrap()]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(":2:"), "{stderr}");
}
