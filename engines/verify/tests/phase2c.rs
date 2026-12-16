//! Phase 2C end-to-end: deterministic TIA canary sampling through the CLI,
//! and shadow escape accounting that keeps canary-caught failures as TIA
//! escapes rather than folding them into TIA's true selection.

use std::process::{Command, Output};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_brigade-verify")
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(binary()).args(args).output().unwrap()
}

fn fixture(dir: &tempfile::TempDir, required: &[&str]) -> (String, String) {
    let ids: Vec<String> = (0..200)
        .map(|i| format!("tests/test_canary.py::test_{i:03}"))
        .collect();
    let known = dir.path().join("known.txt");
    std::fs::write(&known, ids.join("\n") + "\n").unwrap();
    let mut edges = Vec::new();
    for id in &ids {
        let mut files = vec!["src/other.py".to_string()];
        if required.contains(&id.as_str()) {
            files.push("src/foo.py".to_string());
        }
        edges.push(serde_json::json!({"nodeid": id, "touched": files}));
    }
    let dynamic = dir.path().join("edges.json");
    std::fs::write(&dynamic, serde_json::to_string(&edges).unwrap()).unwrap();
    (known.display().to_string(), dynamic.display().to_string())
}

#[test]
fn cli_plan_canary_is_deterministic_with_fixed_seed_vector() {
    let dir = tempfile::tempdir().unwrap();
    let (known, dynamic) = fixture(&dir, &[]);
    let args = [
        "plan",
        "--changed",
        "src/foo.py",
        "--known",
        &known,
        "--dynamic",
        &dynamic,
        "--canary-bps",
        "100",
        "--canary-seed",
        "fixed-canary-seed",
    ];
    let first = run_cli(&args);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let second = run_cli(&args);
    assert_eq!(first.stdout, second.stdout, "plan must be deterministic");
    let plan: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    let selected: Vec<&str> = plan["selected"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["nodeid"].as_str().unwrap())
        .collect();
    assert_eq!(
        selected,
        vec![
            "tests/test_canary.py::test_017",
            "tests/test_canary.py::test_092",
            "tests/test_canary.py::test_131",
        ]
    );
    for selection in plan["selected"].as_array().unwrap() {
        assert_eq!(selection["sources"], serde_json::json!(["canary"]));
    }
    assert_eq!(plan["source_counts"]["canary"], 3);
}

#[test]
fn cli_plan_canary_disable_default_seed_derivation_and_validation() {
    let dir = tempfile::tempdir().unwrap();
    let (known, dynamic) = fixture(&dir, &[]);
    let base = [
        "plan",
        "--changed",
        "src/foo.py",
        "--known",
        &known,
        "--dynamic",
        &dynamic,
    ];

    let mut disabled_args = base.to_vec();
    disabled_args.extend(["--canary-bps", "0"]);
    let disabled = run_cli(&disabled_args);
    assert!(
        disabled.status.success(),
        "{}",
        String::from_utf8_lossy(&disabled.stderr)
    );
    let plan: serde_json::Value = serde_json::from_slice(&disabled.stdout).unwrap();
    assert!(plan["selected"].as_array().unwrap().is_empty());
    assert!(plan["source_counts"].get("canary").is_none());

    // Default rate is 100 bps with a seed derived from the sorted changed files.
    let default = run_cli(&base);
    assert!(
        default.status.success(),
        "{}",
        String::from_utf8_lossy(&default.stderr)
    );
    let mut explicit_args = base.to_vec();
    explicit_args.extend([
        "--canary-bps",
        "100",
        "--canary-seed",
        "brigade-verify-canary-v1\nsrc/foo.py",
    ]);
    let explicit = run_cli(&explicit_args);
    assert_eq!(default.stdout, explicit.stdout);
    let plan: serde_json::Value = serde_json::from_slice(&default.stdout).unwrap();
    assert_eq!(
        plan["source_counts"].get("canary").and_then(|v| v.as_u64()),
        Some(1)
    );

    let mut invalid_args = base.to_vec();
    invalid_args.extend(["--canary-bps", "10001"]);
    let invalid = run_cli(&invalid_args);
    assert!(!invalid.status.success());
    let stderr = String::from_utf8_lossy(&invalid.stderr);
    assert!(stderr.contains("--canary-bps"), "{stderr}");
}

#[test]
fn cli_plan_canary_never_displaces_required_or_unobserved() {
    let dir = tempfile::tempdir().unwrap();
    let required = ["tests/test_canary.py::test_000"];
    let (known, dynamic) = fixture(&dir, &required);
    // Remove test_001's observation so it is unobserved (required selected).
    let edges_path = std::path::Path::new(&dynamic);
    let mut edges: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(edges_path).unwrap()).unwrap();
    edges.retain(|e| e["nodeid"] != "tests/test_canary.py::test_001");
    std::fs::write(edges_path, serde_json::to_string(&edges).unwrap()).unwrap();

    let out = run_cli(&[
        "plan",
        "--changed",
        "src/foo.py",
        "--known",
        &known,
        "--dynamic",
        &dynamic,
        "--canary-bps",
        "10000",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let selected = plan["selected"].as_array().unwrap();
    assert_eq!(selected.len(), 200);
    let dynamic_sel = selected
        .iter()
        .find(|s| s["nodeid"] == "tests/test_canary.py::test_000")
        .unwrap();
    assert_eq!(dynamic_sel["sources"], serde_json::json!(["dynamic"]));
    let unobserved_sel = selected
        .iter()
        .find(|s| s["nodeid"] == "tests/test_canary.py::test_001")
        .unwrap();
    assert_eq!(unobserved_sel["sources"], serde_json::json!(["unobserved"]));
    assert_eq!(plan["source_counts"]["canary"], 198);
}

fn shadow_fixture(dir: &tempfile::TempDir) -> (String, String, String, String) {
    let known = dir.path().join("known.txt");
    std::fs::write(
        &known,
        "tests/test_a.py::test_a\ntests/test_b.py::test_b\ntests/test_c.py::test_c\n",
    )
    .unwrap();
    let dynamic = dir.path().join("edges.json");
    std::fs::write(
        &dynamic,
        r#"[
            {"nodeid":"tests/test_a.py::test_a","touched":["src/foo.py"]},
            {"nodeid":"tests/test_b.py::test_b","touched":["src/other.py"]},
            {"nodeid":"tests/test_c.py::test_c","touched":["src/other.py"]}
        ]"#,
    )
    .unwrap();
    let legacy = dir.path().join("legacy.txt");
    std::fs::write(
        &legacy,
        "tests/test_a.py::test_a\ntests/test_b.py::test_b\ntests/test_c.py::test_c\n",
    )
    .unwrap();
    let failed = dir.path().join("failed.txt");
    std::fs::write(
        &failed,
        "tests/test_a.py::test_a\ntests/test_c.py::test_c\n",
    )
    .unwrap();
    (
        known.display().to_string(),
        dynamic.display().to_string(),
        legacy.display().to_string(),
        failed.display().to_string(),
    )
}

#[test]
fn cli_shadow_counts_canary_caught_failure_as_tia_escape_separately() {
    let dir = tempfile::tempdir().unwrap();
    let (known, dynamic, legacy, failed) = shadow_fixture(&dir);
    let args = [
        "shadow",
        "--changed",
        "src/foo.py",
        "--known",
        &known,
        "--dynamic",
        &dynamic,
        "--legacy",
        &legacy,
        "--ground-truth",
        &failed,
        "--canary-bps",
        "10000",
    ];
    let out = run_cli(&args);
    assert_eq!(out.status.code(), Some(3));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["planned_count"], 1);
    assert_eq!(report["canary_count"], 2);
    assert_eq!(report["selected_count"], 3);
    assert_eq!(
        report["escapes"],
        serde_json::json!(["tests/test_c.py::test_c"])
    );
    assert_eq!(
        report["canary_caught"],
        serde_json::json!(["tests/test_c.py::test_c"])
    );
    assert_eq!(
        report["canary_selected"],
        serde_json::json!(["tests/test_b.py::test_b", "tests/test_c.py::test_c"])
    );
    assert_eq!(report["escape_rate"], 0.5);
    assert_eq!(report["legacy_escape_rate"], 0.0);
}

#[test]
fn cli_shadow_true_tia_escape_not_hidden_by_canary() {
    let dir = tempfile::tempdir().unwrap();
    let (known, dynamic, legacy, _failed) = shadow_fixture(&dir);
    let failed = dir.path().join("failed-other.txt");
    std::fs::write(
        &failed,
        "tests/test_a.py::test_a\ntests/test_unknown.py::test_z\n",
    )
    .unwrap();
    let failed = failed.display().to_string();
    let args = [
        "shadow",
        "--changed",
        "src/foo.py",
        "--known",
        &known,
        "--dynamic",
        &dynamic,
        "--legacy",
        &legacy,
        "--ground-truth",
        &failed,
        "--canary-bps",
        "10000",
    ];
    let out = run_cli(&args);
    assert_eq!(out.status.code(), Some(3));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["escapes"],
        serde_json::json!(["tests/test_unknown.py::test_z"])
    );
    assert_eq!(report["canary_caught"], serde_json::json!([]));
    assert_eq!(report["canary_count"], 2);
    assert_eq!(report["escape_rate"], 0.5);
}

#[test]
fn cli_evaluate_includes_canary_by_default_and_zero_restores_tia_only() {
    let dir = tempfile::tempdir().unwrap();
    let (known, dynamic, _legacy, _failed) = shadow_fixture(&dir);
    let events = dir.path().join("events.jsonl");
    std::fs::write(
        &events,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_a.py::test_a\",\"duration_s\":1,\"retry\":0}\n",
    )
    .unwrap();
    let events = events.display().to_string();

    let with_canary = run_cli(&[
        "evaluate",
        "--changed",
        "src/foo.py",
        "--known",
        &known,
        "--dynamic",
        &dynamic,
        "--events",
        &events,
        "--canary-bps",
        "10000",
    ]);
    assert_eq!(with_canary.status.code(), Some(5));
    let verdict: serde_json::Value = serde_json::from_slice(&with_canary.stdout).unwrap();
    assert_eq!(verdict["verdict"], "indeterminate");
    assert_eq!(
        verdict["missing_nodeids"],
        serde_json::json!(["tests/test_b.py::test_b", "tests/test_c.py::test_c"])
    );

    let tia_only = run_cli(&[
        "evaluate",
        "--changed",
        "src/foo.py",
        "--known",
        &known,
        "--dynamic",
        &dynamic,
        "--events",
        &events,
        "--canary-bps",
        "0",
    ]);
    assert_eq!(tia_only.status.code(), Some(0));
    let verdict: serde_json::Value = serde_json::from_slice(&tia_only.stdout).unwrap();
    assert_eq!(verdict["verdict"], "pass");
}

#[test]
fn cli_evaluate_receipt_keeps_selection_source_provenance() {
    let dir = tempfile::tempdir().unwrap();
    let (known, dynamic, _legacy, _failed) = shadow_fixture(&dir);
    let events = dir.path().join("events.jsonl");
    std::fs::write(
        &events,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_a.py::test_a\",\"duration_s\":1,\"retry\":0}\n\
         {\"event\":\"pass\",\"nodeid\":\"tests/test_b.py::test_b\",\"duration_s\":1,\"retry\":0}\n\
         {\"event\":\"pass\",\"nodeid\":\"tests/test_c.py::test_c\",\"duration_s\":1,\"retry\":0}\n",
    )
    .unwrap();
    let db = dir.path().join("receipts.db");
    let out = run_cli(&[
        "evaluate",
        "--changed",
        "src/foo.py",
        "--known",
        &known,
        "--dynamic",
        &dynamic,
        "--events",
        events.to_str().unwrap(),
        "--canary-bps",
        "10000",
        "--db",
        db.to_str().unwrap(),
        "--id",
        "phase2c-canary",
        "--head",
        "abc123",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let index = brigade_verify_engine::receipt_index::ReceiptIndex::open(&db).unwrap();
    let receipt = index.get("phase2c-canary").unwrap().unwrap();
    let payload: serde_json::Value = serde_json::from_str(&receipt.payload_json).unwrap();
    assert_eq!(payload["selected"].as_array().unwrap().len(), 3);
    let sources = payload["selected_sources"].as_array().unwrap();
    let source_of = |nodeid: &str| {
        sources
            .iter()
            .find(|entry| entry["nodeid"] == nodeid)
            .map(|entry| entry["sources"].clone())
            .unwrap()
    };
    assert_eq!(
        source_of("tests/test_a.py::test_a"),
        serde_json::json!(["dynamic"])
    );
    assert_eq!(
        source_of("tests/test_b.py::test_b"),
        serde_json::json!(["canary"])
    );
    assert_eq!(
        source_of("tests/test_c.py::test_c"),
        serde_json::json!(["canary"])
    );
}

#[test]
fn cli_shadow_canary_can_be_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let (known, dynamic, legacy, failed) = shadow_fixture(&dir);
    let out = run_cli(&[
        "shadow",
        "--changed",
        "src/foo.py",
        "--known",
        &known,
        "--dynamic",
        &dynamic,
        "--legacy",
        &legacy,
        "--ground-truth",
        &failed,
        "--canary-bps",
        "0",
    ]);
    assert_eq!(out.status.code(), Some(3));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["planned_count"], 1);
    assert_eq!(report["canary_count"], 0);
    assert_eq!(report["selected_count"], 1);
    assert_eq!(
        report["escapes"],
        serde_json::json!(["tests/test_c.py::test_c"])
    );
    assert_eq!(report["canary_caught"], serde_json::json!([]));
}
