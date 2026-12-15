//! Phase 1A end-to-end (library level): planner union, shadow escapes, and
//! the receipt index working together as the CLI composes them.

use brigade_verify_engine::planner::{Edge, OwnershipRule, PlanInput};
use brigade_verify_engine::receipt_index::{Receipt, ReceiptIndex};
use brigade_verify_engine::{compare, plan};

fn sample_input() -> PlanInput {
    PlanInput {
        changed_files: vec!["src/brigade/foo.py".into(), "engines/hub/src/lib.rs".into()],
        dynamic_edges: vec![Edge {
            nodeid: "tests/test_foo.py::test_main".into(),
            touched: vec!["src/brigade/foo.py".into()],
            files: vec![],
        }],
        static_edges: vec![],
        static_affected_files: vec!["tests/test_bar.py".into()],
        known_nodeids: vec![
            "tests/test_foo.py::test_main".into(),
            "tests/test_bar.py::test_static".into(),
            "tests/test_hub.py::test_hub".into(),
            "tests/test_new.py::test_unobserved".into(),
            "tests/test_unrelated.py::test_idle".into(),
        ],
        ownership: vec![OwnershipRule {
            prefix: "engines/".into(),
            nodeids: vec![],
            nodeid_prefixes: vec!["tests/test_hub.py".into()],
        }],
    }
}

#[test]
fn planner_unions_all_four_sources() {
    let p = plan(&sample_input());
    let ids: Vec<&str> = p.selected.iter().map(|s| s.nodeid.as_str()).collect();
    assert!(ids.contains(&"tests/test_foo.py::test_main"), "{ids:?}");
    assert!(ids.contains(&"tests/test_bar.py::test_static"), "{ids:?}");
    assert!(ids.contains(&"tests/test_hub.py::test_hub"), "{ids:?}");
    assert!(
        ids.contains(&"tests/test_new.py::test_unobserved"),
        "unobserved nodeids must always be selected: {ids:?}"
    );
    // test_idle is known and unobserved, so it is selected too (bias to
    // selecting); it must carry only the unobserved source.
    let idle = p
        .selected
        .iter()
        .find(|s| s.nodeid == "tests/test_unrelated.py::test_idle")
        .expect("unobserved idle nodeid selected");
    assert_eq!(
        idle.sources,
        vec![brigade_verify_engine::SelectionSource::Unobserved]
    );
    assert_eq!(p.source_counts.get("dynamic"), Some(&1));
    assert_eq!(p.source_counts.get("ownership"), Some(&1));
}

#[test]
fn shadow_report_flags_planner_escape_against_ground_truth() {
    let p = plan(&sample_input());
    let planned: Vec<String> = p.selected.iter().map(|s| s.nodeid.clone()).collect();
    // Ground truth: a full run failed test_main (planned) and a nodeid the
    // planner could not know about from these inputs.
    let report = compare(
        planned,
        ["tests/test_foo.py::test_main".to_string()],
        [
            "tests/test_foo.py::test_main".to_string(),
            "tests/test_unknown.py::test_surprise".to_string(),
        ],
    );
    assert_eq!(report.escapes, vec!["tests/test_unknown.py::test_surprise"]);
    assert_eq!(report.escape_rate, 0.5);
    assert_eq!(report.legacy_escape_rate, 0.5);
    assert_eq!(report.ground_truth_failed_count, 2);
}

#[test]
fn cli_rejects_a_malformed_code_graph_report() {
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("affected.json");
    std::fs::write(&bad, r#"{"unexpected": true}"#).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_brigade-verify"))
        .args(["plan", "--changed", "src/foo.py", "--static-affected"])
        .arg(&bad)
        .output()
        .unwrap();
    assert!(!out.status.success(), "malformed report must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("affected_tests"), "{stderr}");
}

#[test]
fn cli_shadow_escape_exits_3_not_clap_usage_2() {
    let dir = tempfile::tempdir().unwrap();
    let legacy = dir.path().join("legacy.txt");
    let failed = dir.path().join("failed.txt");
    std::fs::write(&legacy, "tests/test_a.py::test_x\n").unwrap();
    std::fs::write(
        &failed,
        "tests/test_a.py::test_x\ntests/test_b.py::test_y\n",
    )
    .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_brigade-verify"))
        .args(["shadow", "--changed", "src/foo.py", "--legacy"])
        .arg(&legacy)
        .arg("--ground-truth")
        .arg(&failed)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("tests/test_b.py::test_y"), "{stdout}");
}

#[test]
fn receipt_index_round_trips_a_plan_receipt() {
    let p = plan(&sample_input());
    let payload = serde_json::to_string(&p).unwrap();
    let idx = ReceiptIndex::open_in_memory().unwrap();
    idx.put(&Receipt {
        id: "plan-1".into(),
        head_sha: "deadbeef".into(),
        status: "planned".into(),
        created_at_unix: 42,
        payload_json: payload,
    })
    .unwrap();
    let stored = idx.get("plan-1").unwrap().unwrap();
    let reparsed: serde_json::Value = serde_json::from_str(&stored.payload_json).unwrap();
    assert_eq!(
        reparsed["selected"].as_array().unwrap().len(),
        p.selected.len()
    );
    assert_eq!(reparsed["source_counts"]["dynamic"], 1);
    assert_eq!(idx.list_by_head("deadbeef").unwrap().len(), 1);
    assert!(idx.list_by_head("other").unwrap().is_empty());
}
