//! Integration tests for Rust-authoritative push-gate, Stop-gate, and
//! closeout policy evaluation (`work_gate` + `work_push`).

use std::fs;
use std::path::Path;
use std::process::Command;

use brigade_verify_engine::{
    PolicyMode, PushCheckRequest, ReceiptView, StopEvalRequest, evaluate_closeout,
    evaluate_push_check, evaluate_stop, inspect_policy, parse_branch_updates, push_inventory,
    stamp_gating,
};
use serde_json::{Map, Value, json};
use tempfile::TempDir;

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn init_push_repo(declaration: Option<&str>) -> (TempDir, std::path::PathBuf) {
    let tmp = TempDir::new().unwrap();
    let remote = tmp.path().join("remote.git");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&remote).unwrap();
    fs::create_dir_all(&repo).unwrap();
    git(&remote, &["init", "--bare", "-b", "main"]);
    git(&repo, &["init", "-b", "main"]);
    git(
        &repo,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    fs::write(repo.join("app.py"), "x = 1\n").unwrap();
    if let Some(decl) = declaration {
        fs::create_dir_all(repo.join("verify")).unwrap();
        fs::write(repo.join("verify/required-check.json"), decl).unwrap();
    }
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "initial"]);
    git(&repo, &["push", "-u", "origin", "main"]);
    git(&repo, &["remote", "set-head", "origin", "main"]);
    (tmp, repo)
}

fn required_decl(needs_arguments: bool, needs_passed_tests: bool) -> String {
    json!({
        "schema": "brigade.verify_required_check.v1",
        "argv_prefix": ["pytest"],
        "needs_arguments": needs_arguments,
        "needs_passed_tests": needs_passed_tests,
    })
    .to_string()
}

fn head_tree(repo: &Path) -> String {
    git(repo, &["rev-parse", "HEAD^{tree}"])
}

fn head_commit(repo: &Path) -> String {
    git(repo, &["rev-parse", "HEAD"])
}

fn write_receipt(repo: &Path, run_name: &str, receipt: &Value) {
    let run_dir = repo.join(".brigade/work/verify-runs").join(run_name);
    fs::create_dir_all(&run_dir).unwrap();
    fs::write(
        run_dir.join("receipt.json"),
        serde_json::to_string(receipt).unwrap(),
    )
    .unwrap();
}

#[allow(clippy::too_many_arguments)]
fn make_stamped_receipt(
    repo: &Path,
    tree: &str,
    started_at: &str,
    completed_at: &str,
    argv: &[&str],
    status: &str,
    outcomes_key: &str,
    outcomes: Value,
) -> Value {
    let mut cmd = Map::new();
    cmd.insert("argv".into(), json!(argv));
    cmd.insert("status".into(), json!(status));
    cmd.insert(
        "exit_code".into(),
        json!(if status == "completed" { 0 } else { 1 }),
    );
    cmd.insert(outcomes_key.into(), outcomes);

    let mut receipt = json!({
        "run_id": "run-1",
        "status": status,
        "tree_stable": true,
        "tree_fingerprint": tree,
        "started_at": started_at,
        "completed_at": completed_at,
        "commands": [Value::Object(cmd)],
    });
    let mut view: ReceiptView = serde_json::from_value(receipt.clone()).unwrap();
    let stamp = stamp_gating(repo, &mut view);
    receipt
        .as_object_mut()
        .unwrap()
        .insert("gating".into(), Value::Object(stamp));
    receipt
}

#[test]
fn push_check_accepts_legacy_and_current_receipts_and_rejects_missing() {
    let (_tmp, repo) = init_push_repo(Some(&required_decl(true, true)));
    let tree = head_tree(&repo);

    // No receipts -> missing_receipt (exit 1).
    let missing = evaluate_push_check(&PushCheckRequest {
        target: repo.clone(),
        ref_name: Some("HEAD".into()),
        details: true,
        ..Default::default()
    });
    assert_eq!(missing.exit_code, 1);
    assert_eq!(missing.refs[0].status, "missing_receipt");
    assert!(missing.refs[0].details.is_some());

    // Legacy `test_outcomes` receipt -> ok (exit 0).
    let legacy = make_stamped_receipt(
        &repo,
        &tree,
        "2026-01-01T12:00:01Z",
        "2026-01-01T12:00:02Z",
        &["pytest", "tests/test_a.py"],
        "completed",
        "test_outcomes",
        json!({"passed": 3, "failed": 0, "errors": 0, "no_tests_ran": false}),
    );
    write_receipt(&repo, "20260101-120001-work-verify-aaaaaa", &legacy);

    let ok_legacy = evaluate_push_check(&PushCheckRequest {
        target: repo.clone(),
        ref_name: Some("HEAD".into()),
        ..Default::default()
    });
    assert_eq!(ok_legacy.exit_code, 0);
    assert_eq!(ok_legacy.refs[0].status, "ok");

    // Current Rust `event_outcomes` receipt -> ok (exit 0).
    fs::remove_dir_all(repo.join(".brigade/work/verify-runs")).unwrap();
    let current = make_stamped_receipt(
        &repo,
        &tree,
        "2026-01-01T12:00:03Z",
        "2026-01-01T12:00:04Z",
        &["pytest", "tests/test_a.py"],
        "completed",
        "event_outcomes",
        json!({"passed": 2, "failed": 0, "errors": 0, "no_tests_ran": false}),
    );
    write_receipt(&repo, "20260101-120003-work-verify-bbbbbb", &current);

    let ok_current = evaluate_push_check(&PushCheckRequest {
        target: repo.clone(),
        ref_name: Some("HEAD".into()),
        ..Default::default()
    });
    assert_eq!(ok_current.exit_code, 0);
    assert_eq!(ok_current.refs[0].status, "ok");
}

#[test]
fn push_check_handles_masked_pass_env_prefix_malformed_and_timeout() {
    let (_tmp, repo) = init_push_repo(Some(&required_decl(true, true)));
    let tree = head_tree(&repo);

    // Older passing receipt, newer failing required receipt -> rejected (masked pass).
    let older_pass = make_stamped_receipt(
        &repo,
        &tree,
        "2026-01-01T12:00:01Z",
        "2026-01-01T12:00:02Z",
        &["pytest", "tests/test_a.py"],
        "completed",
        "test_outcomes",
        json!({"passed": 1, "failed": 0, "errors": 0, "no_tests_ran": false}),
    );
    let newer_fail = make_stamped_receipt(
        &repo,
        &tree,
        "2026-01-01T12:00:05Z",
        "2026-01-01T12:00:06Z",
        &["pytest", "tests/test_a.py"],
        "failed",
        "test_outcomes",
        json!({"passed": 0, "failed": 1, "errors": 0, "no_tests_ran": false}),
    );
    write_receipt(&repo, "20260101-120001-work-verify-aaaaaa", &older_pass);
    write_receipt(&repo, "20260101-120005-work-verify-bbbbbb", &newer_fail);

    let masked = evaluate_push_check(&PushCheckRequest {
        target: repo.clone(),
        ref_name: Some("HEAD".into()),
        details: true,
        ..Default::default()
    });
    assert_eq!(masked.exit_code, 1);
    assert_eq!(masked.refs[0].status, "rejected");
    assert_eq!(
        masked.refs[0]
            .details
            .as_ref()
            .unwrap()
            .reason_code
            .as_deref(),
        Some("newer_required_failure")
    );
    assert!(
        masked.refs[0]
            .reason
            .as_deref()
            .unwrap()
            .contains("An earlier run had passed.")
    );

    // Timeout (0ms budget) fails closed with indeterminate / check_timeout.
    let timed_out = evaluate_push_check(&PushCheckRequest {
        target: repo.clone(),
        ref_name: Some("HEAD".into()),
        details: true,
        timeout_ms: Some(0),
        ..Default::default()
    });
    assert_eq!(timed_out.exit_code, 3);
    assert_eq!(timed_out.refs[0].status, "indeterminate");
    assert_eq!(
        timed_out.refs[0]
            .details
            .as_ref()
            .unwrap()
            .reason_code
            .as_deref(),
        Some("check_timeout")
    );

    // Malformed newer receipt fails closed with indeterminate.
    let bad_dir = repo.join(".brigade/work/verify-runs/20260101-120009-work-verify-cccccc");
    fs::create_dir_all(&bad_dir).unwrap();
    fs::write(bad_dir.join("receipt.json"), "{not-json").unwrap();
    let malformed = evaluate_push_check(&PushCheckRequest {
        target: repo.clone(),
        ref_name: Some("HEAD".into()),
        ..Default::default()
    });
    assert_eq!(malformed.exit_code, 3);
    assert_eq!(malformed.refs[0].status, "indeterminate");
    assert!(
        malformed.refs[0]
            .reason
            .as_deref()
            .unwrap()
            .contains("is malformed")
    );
}

#[test]
fn push_check_handles_not_applicable_and_base_predates_policy() {
    let (_tmp, repo) = init_push_repo(None);

    // Neither base nor default tip has a declaration -> not_applicable (exit 0).
    let na = evaluate_push_check(&PushCheckRequest {
        target: repo.clone(),
        ref_name: Some("HEAD".into()),
        ..Default::default()
    });
    assert_eq!(na.exit_code, 0);
    assert_eq!(na.refs[0].status, "not_applicable");

    // Branch off old main, then add required-check.json on origin/main -> base_predates_policy (exit 3).
    git(&repo, &["checkout", "-b", "topic"]);
    fs::write(repo.join("topic.py"), "y = 2\n").unwrap();
    git(&repo, &["add", "topic.py"]);
    git(&repo, &["commit", "-m", "topic"]);
    let topic_tip = head_commit(&repo);

    git(&repo, &["checkout", "main"]);
    fs::create_dir_all(repo.join("verify")).unwrap();
    fs::write(
        repo.join("verify/required-check.json"),
        required_decl(true, true),
    )
    .unwrap();
    git(&repo, &["add", "verify/required-check.json"]);
    git(&repo, &["commit", "-m", "add required check"]);
    git(&repo, &["push", "origin", "main"]);

    let predates = evaluate_push_check(&PushCheckRequest {
        target: repo.clone(),
        stdin_text: Some(format!(
            "refs/heads/topic {topic_tip} refs/heads/topic {}\n",
            "0".repeat(40)
        )),
        ..Default::default()
    });
    assert_eq!(predates.exit_code, 3);
    assert_eq!(predates.refs[0].status, "base_predates_policy");
}

#[test]
fn push_inventory_lists_named_runs_and_reports_stray() {
    let (_tmp, repo) = init_push_repo(Some(&required_decl(true, true)));
    let tree = head_tree(&repo);
    let rec = make_stamped_receipt(
        &repo,
        &tree,
        "2026-01-01T12:00:01Z",
        "2026-01-01T12:00:02Z",
        &["pytest", "tests/test_a.py"],
        "completed",
        "test_outcomes",
        json!({"passed": 1, "failed": 0, "errors": 0, "no_tests_ran": false}),
    );
    write_receipt(&repo, "20260101-120001-work-verify-aaaaaa", &rec);
    write_receipt(&repo, "stray-backup", &rec);

    let inv = push_inventory(&repo);
    assert!(inv.ok);
    assert_eq!(inv.runs.len(), 1);
    assert_eq!(inv.runs[0].name, "20260101-120001-work-verify-aaaaaa");
    assert_eq!(inv.runs[0].started_secs, 1_767_268_801);
    assert_eq!(inv.runs[0].started_nanos, 0);
    assert!(!inv.runs[0].running);
    assert_eq!(inv.stray.len(), 1);
    assert_eq!(inv.stray[0].name, "stray-backup");
}

#[test]
fn stop_and_closeout_policy_authority_matches_semantics_and_fails_closed() {
    let (_tmp, repo) = init_push_repo(Some(&required_decl(true, true)));
    let tree = head_tree(&repo);

    let policy_report = inspect_policy(&repo, Some(5_000));
    assert_eq!(policy_report.policy.mode, PolicyMode::RequiredCheck);
    assert!(!policy_report.timed_out);
    assert!(policy_report.notice.is_none());

    // Timeout fails closed.
    let timeout_report = inspect_policy(&repo, Some(0));
    assert!(timeout_report.timed_out);
    assert_eq!(timeout_report.policy.mode, PolicyMode::Unresolved);
    assert!(
        timeout_report
            .notice
            .as_deref()
            .unwrap()
            .contains("Git timed out")
    );

    // Eligible receipt passes both closeout and Stop.
    let good_val = make_stamped_receipt(
        &repo,
        &tree,
        "2026-01-01T12:00:05Z",
        "2026-01-01T12:00:06Z",
        &["pytest", "tests/test_a.py"],
        "completed",
        "test_outcomes",
        json!({"passed": 1, "failed": 0, "errors": 0, "no_tests_ran": false}),
    );
    let good_view: ReceiptView = serde_json::from_value(good_val).unwrap();

    let closeout_ok = evaluate_closeout(&repo, &good_view, Some(&tree), Some(5_000));
    assert!(closeout_ok.eligible);
    assert!(closeout_ok.explanation.is_none());

    let stop_ok = evaluate_stop(&StopEvalRequest {
        root: repo.clone(),
        policy: Some(policy_report.policy.clone()),
        started_at: Some("2026-01-01T12:00:00Z".into()),
        receipts: vec![good_view.clone()],
        ..Default::default()
    });
    assert_eq!(stop_ok.matched_index, Some(0));
    assert_eq!(
        stop_ok.completed_at.as_deref(),
        Some("2026-01-01T12:00:06Z")
    );

    // Ineligible receipt (no selector) fails both closeout and Stop with guidance.
    let bad_val = make_stamped_receipt(
        &repo,
        &tree,
        "2026-01-01T12:00:05Z",
        "2026-01-01T12:00:06Z",
        &["pytest"],
        "completed",
        "test_outcomes",
        json!({"passed": 1, "failed": 0, "errors": 0, "no_tests_ran": false}),
    );
    let bad_view: ReceiptView = serde_json::from_value(bad_val).unwrap();

    let closeout_bad = evaluate_closeout(&repo, &bad_view, Some(&tree), Some(5_000));
    assert!(!closeout_bad.eligible);
    assert_eq!(closeout_bad.reason, "no_selector");
    assert!(
        closeout_bad
            .explanation
            .as_deref()
            .unwrap()
            .contains("no test selector")
    );

    let stop_bad = evaluate_stop(&StopEvalRequest {
        root: repo.clone(),
        policy: Some(policy_report.policy.clone()),
        started_at: Some("2026-01-01T12:00:00Z".into()),
        receipts: vec![bad_view],
        replacement: Some("brigade work verify run --target . --argv-json '[\"pytest\"]'".into()),
        since: Some("2026-01-01T12:00:00Z".into()),
        ..Default::default()
    });
    assert!(stop_bad.matched_index.is_none());
    assert!(stop_bad.last_ineligible.is_some());
    assert!(
        stop_bad
            .block_guidance
            .as_deref()
            .unwrap()
            .contains("no test selector")
    );

    // Closeout timeout fails closed.
    let closeout_timeout = evaluate_closeout(&repo, &good_view, Some(&tree), Some(0));
    assert!(!closeout_timeout.eligible);
    assert_eq!(closeout_timeout.reason, "policy_timeout");
    assert!(
        closeout_timeout
            .explanation
            .as_deref()
            .unwrap()
            .contains("Git timed out")
    );

    // Sanity check parse_branch_updates public export.
    let parsed = parse_branch_updates(&format!(
        "refs/heads/main {} refs/heads/main {}\n",
        "1".repeat(40),
        "2".repeat(40)
    ))
    .unwrap();
    assert_eq!(parsed.len(), 1);
}

#[test]
fn push_check_enforces_scan_cap_policy_change_and_invocation_rules() {
    let (_tmp, repo) = init_push_repo(Some(&required_decl(true, true)));
    let tree = head_tree(&repo);

    // Env prefix (FOO=1 pytest tests/test_a.py) is rejected for missing selector / ambiguous invocation.
    let env_prefix = make_stamped_receipt(
        &repo,
        &tree,
        "2026-01-01T12:00:01Z",
        "2026-01-01T12:00:02Z",
        &["env", "FOO=1", "pytest", "tests/test_a.py"],
        "completed",
        "test_outcomes",
        json!({"passed": 1, "failed": 0, "errors": 0, "no_tests_ran": false}),
    );
    write_receipt(&repo, "20260101-120001-work-verify-aaaaaa", &env_prefix);
    let env_res = evaluate_push_check(&PushCheckRequest {
        target: repo.clone(),
        ref_name: Some("HEAD".into()),
        ..Default::default()
    });
    assert_eq!(env_res.exit_code, 1);
    assert_eq!(env_res.refs[0].status, "rejected");

    // Clean store, write a receipt with no passed tests -> rejected.
    fs::remove_dir_all(repo.join(".brigade/work/verify-runs")).unwrap();
    let zero_passed = make_stamped_receipt(
        &repo,
        &tree,
        "2026-01-01T12:00:02Z",
        "2026-01-01T12:00:03Z",
        &["pytest", "tests/test_a.py"],
        "completed",
        "test_outcomes",
        json!({"passed": 0, "failed": 0, "errors": 0, "no_tests_ran": true}),
    );
    write_receipt(&repo, "20260101-120002-work-verify-bbbbbb", &zero_passed);
    let zero_res = evaluate_push_check(&PushCheckRequest {
        target: repo.clone(),
        ref_name: Some("HEAD".into()),
        ..Default::default()
    });
    assert_eq!(zero_res.exit_code, 1);
    assert_eq!(zero_res.refs[0].status, "rejected");

    // Scan cap: > 128 receipts in verify-runs returns indeterminate.
    fs::remove_dir_all(repo.join(".brigade/work/verify-runs")).unwrap();
    for i in 0..130 {
        let rec = make_stamped_receipt(
            &repo,
            &tree,
            "2026-01-01T12:00:01Z",
            "2026-01-01T12:00:02Z",
            &["pytest", "tests/test_a.py"],
            "completed",
            "test_outcomes",
            json!({"passed": 1, "failed": 0, "errors": 0, "no_tests_ran": false}),
        );
        write_receipt(&repo, &format!("20260101-120001-work-verify-{i:06x}"), &rec);
    }
    let cap_res = evaluate_push_check(&PushCheckRequest {
        target: repo.clone(),
        ref_name: Some("HEAD".into()),
        details: true,
        ..Default::default()
    });
    assert_eq!(cap_res.exit_code, 3);
    assert_eq!(cap_res.refs[0].status, "indeterminate");
    assert!(
        cap_res.refs[0]
            .remedy
            .as_deref()
            .unwrap()
            .contains("push-gate prune")
    );
}
