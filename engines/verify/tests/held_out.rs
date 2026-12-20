//! End-to-end CLI integration tests for Phase 3 held-out check injection
//! (`brigade-verify held-out seal|inject|record|verify|status`).

use std::process::Command;

use brigade_verify_engine::{
    AuthorHeldOutView, HeldOutReviewSummary, HeldOutSetManifest, HeldOutStoreStatus,
    PrincipalHeldOutAuditView, SignedReceipt, unseal_writable,
};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade-verify")
}

#[test]
fn held_out_end_to_end_cli_flow_and_redaction() {
    let dir = tempfile::tempdir().unwrap();
    let wt = dir.path().join("worktree");
    std::fs::create_dir_all(wt.join("src")).unwrap();
    std::fs::create_dir_all(wt.join("verify")).unwrap();
    std::fs::write(wt.join("src/tool.py"), b"def run(): return 42\n").unwrap();
    std::fs::write(
        wt.join("verify/required-check.json"),
        br#"{"command":["pytest"]}"#,
    )
    .unwrap();

    // 1. Produce a real Phase 2A hermetic snapshot via CLI.
    let snap_dir = dir.path().join("snapshot-2a");
    let out = Command::new(bin())
        .args([
            "snapshot",
            "--root",
            wt.to_str().unwrap(),
            "--out",
            snap_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "snapshot failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let snap_json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let source_snapshot_digest = snap_json["snapshot_digest"].as_str().unwrap().to_string();

    // 2. Create held-out source directory outside the worktree.
    let ho_src = dir.path().join("ho-source");
    std::fs::create_dir_all(ho_src.join("tests")).unwrap();
    std::fs::write(
        ho_src.join("tests/test_hidden_acceptance.py"),
        b"def test_secret_boundary():\n    assert True\n",
    )
    .unwrap();

    let store_dir = dir.path().join("principal-held-out-store");

    // 3. Refuse sealing into worktree or `.brigade/`.
    let bad_wt = Command::new(bin())
        .args([
            "held-out",
            "--worktree",
            wt.to_str().unwrap(),
            "--store-dir",
            wt.join("held-out").to_str().unwrap(),
            "seal",
            "--source-dir",
            ho_src.to_str().unwrap(),
            "--set-id",
            "acceptance",
            "--version",
            "v1",
            "--owner",
            "reviewer-1",
            "--created-at-unix",
            "1000",
        ])
        .output()
        .unwrap();
    assert!(!bad_wt.status.success());

    let bad_brigade = Command::new(bin())
        .args([
            "held-out",
            "--worktree",
            wt.to_str().unwrap(),
            "--store-dir",
            wt.join(".brigade/held-out").to_str().unwrap(),
            "seal",
            "--source-dir",
            ho_src.to_str().unwrap(),
            "--set-id",
            "acceptance",
            "--version",
            "v1",
            "--owner",
            "reviewer-1",
            "--created-at-unix",
            "1000",
        ])
        .output()
        .unwrap();
    assert!(!bad_brigade.status.success());

    // 4. Seal held-out set under principal store.
    let seal_out = Command::new(bin())
        .args([
            "held-out",
            "--worktree",
            wt.to_str().unwrap(),
            "--store-dir",
            store_dir.to_str().unwrap(),
            "seal",
            "--source-dir",
            ho_src.to_str().unwrap(),
            "--set-id",
            "acceptance",
            "--version",
            "v1",
            "--owner",
            "reviewer-1",
            "--created-at-unix",
            "1000",
        ])
        .output()
        .unwrap();
    assert!(
        seal_out.status.success(),
        "seal failed: {}",
        String::from_utf8_lossy(&seal_out.stderr)
    );
    let sealed: HeldOutSetManifest = serde_json::from_slice(&seal_out.stdout).unwrap();
    assert_eq!(sealed.file_count, 1);

    // 5. Status reports verified set without exposing file contents/paths.
    let status_out = Command::new(bin())
        .args([
            "held-out",
            "--worktree",
            wt.to_str().unwrap(),
            "--store-dir",
            store_dir.to_str().unwrap(),
            "status",
        ])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_text = String::from_utf8_lossy(&status_out.stdout);
    assert!(!status_text.contains("test_hidden_acceptance.py"));
    let status: HeldOutStoreStatus = serde_json::from_str(&status_text).unwrap();
    assert_eq!(status.sets.len(), 1);
    assert!(status.sets[0].integrity_ok);

    // 6. Inject into review snapshot twice; verify determinism and redaction.
    let review_a = dir.path().join("review-snap-a");
    let inject_a = Command::new(bin())
        .args([
            "held-out",
            "--worktree",
            wt.to_str().unwrap(),
            "--store-dir",
            store_dir.to_str().unwrap(),
            "inject",
            "--snapshot-dir",
            snap_dir.to_str().unwrap(),
            "--out",
            review_a.to_str().unwrap(),
            "--set-id",
            "acceptance",
            "--version",
            "v1",
        ])
        .output()
        .unwrap();
    assert!(
        inject_a.status.success(),
        "inject failed: {}",
        String::from_utf8_lossy(&inject_a.stderr)
    );
    let inject_a_text = String::from_utf8_lossy(&inject_a.stdout);
    assert!(!inject_a_text.contains("test_hidden_acceptance.py"));
    let summary_a: HeldOutReviewSummary = serde_json::from_str(&inject_a_text).unwrap();

    let review_b = dir.path().join("review-snap-b");
    let inject_b = Command::new(bin())
        .args([
            "held-out",
            "--worktree",
            wt.to_str().unwrap(),
            "--store-dir",
            store_dir.to_str().unwrap(),
            "inject",
            "--snapshot-dir",
            snap_dir.to_str().unwrap(),
            "--out",
            review_b.to_str().unwrap(),
            "--set-id",
            "acceptance",
            "--version",
            "v1",
        ])
        .output()
        .unwrap();
    assert!(inject_b.status.success());
    let summary_b: HeldOutReviewSummary = serde_json::from_slice(&inject_b.stdout).unwrap();
    assert_eq!(summary_a, summary_b);
    assert!(
        review_a
            .join("control/held-out/tests/test_hidden_acceptance.py")
            .is_file()
    );
    assert!(!snap_dir.join("control/held-out").exists());

    // 7. Enroll a Phase 2B Verifier Principal and record a held-out result.
    let db = dir.path().join("receipts.db");
    let custody_dir = dir.path().join("verifier-custody");
    let enroll = Command::new(bin())
        .args([
            "principal",
            "--db",
            db.to_str().unwrap(),
            "--custody-dir",
            custody_dir.to_str().unwrap(),
            "--worktree",
            wt.to_str().unwrap(),
            "enroll",
            "--principal-id",
            "verifier-main",
            "--actor",
            "ops",
            "--i-am-the-verifier-principal",
            "--policy-digest",
            "policy-abc",
        ])
        .output()
        .unwrap();
    assert!(
        enroll.status.success(),
        "enroll failed: {}",
        String::from_utf8_lossy(&enroll.stderr)
    );

    let input_file = dir.path().join("run-input.json");
    let run_input = serde_json::json!({
        "record_id": "ho-rec-1",
        "head_sha": "0123456789abcdef",
        "source_snapshot_digest": source_snapshot_digest,
        "review_snapshot_digest": summary_a.review_snapshot_digest,
        "set_id": "acceptance",
        "set_version": "v1",
        "set_owner": "reviewer-1",
        "set_digest": sealed.set_digest,
        "execution_context": "ci",
        "recorded_at_unix": 2000,
        "cases": [
            {
                "case_id": "hidden_case_alpha",
                "outcome": "fail",
                "duration_s": 0.12,
                "detail": "Expected SECRET_TOKEN_XYZ but got 42",
                "case_source_path": "tests/test_hidden_acceptance.py"
            }
        ]
    });
    std::fs::write(
        &input_file,
        serde_json::to_string_pretty(&run_input).unwrap(),
    )
    .unwrap();

    let signed_file = dir.path().join("signed-ho.json");
    let rec_out = Command::new(bin())
        .args([
            "held-out",
            "--worktree",
            wt.to_str().unwrap(),
            "--store-dir",
            store_dir.to_str().unwrap(),
            "record",
            "--db",
            db.to_str().unwrap(),
            "--custody-dir",
            custody_dir.to_str().unwrap(),
            "--principal-id",
            "verifier-main",
            "--input-file",
            input_file.to_str().unwrap(),
            "--store",
            "--out-file",
            signed_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        rec_out.status.success(),
        "record failed: {}",
        String::from_utf8_lossy(&rec_out.stderr)
    );
    let rec_stdout = String::from_utf8_lossy(&rec_out.stdout);
    assert!(!rec_stdout.contains("hidden_case_alpha"));
    assert!(!rec_stdout.contains("SECRET_TOKEN_XYZ"));
    assert!(!rec_stdout.contains("test_hidden_acceptance.py"));

    // 8. Author-facing verify: valid signature, redacted output.
    let verify_author = Command::new(bin())
        .args([
            "held-out",
            "--worktree",
            wt.to_str().unwrap(),
            "verify",
            "--db",
            db.to_str().unwrap(),
            "--custody-dir",
            custody_dir.to_str().unwrap(),
            "--id",
            "ho-rec-1",
        ])
        .output()
        .unwrap();
    assert!(
        verify_author.status.success(),
        "verify author failed: {}",
        String::from_utf8_lossy(&verify_author.stderr)
    );
    let author_text = String::from_utf8_lossy(&verify_author.stdout);
    assert!(!author_text.contains("hidden_case_alpha"));
    assert!(!author_text.contains("SECRET_TOKEN_XYZ"));
    let author_view: AuthorHeldOutView = serde_json::from_str(&author_text).unwrap();
    assert!(author_view.verified);
    assert!(author_view.fact.detail_withheld);
    assert_eq!(author_view.fact.counts.failed, 1);

    // 9. Principal-side verify with withheld detail audit.
    let verify_principal = Command::new(bin())
        .args([
            "held-out",
            "--worktree",
            wt.to_str().unwrap(),
            "--store-dir",
            store_dir.to_str().unwrap(),
            "verify",
            "--db",
            db.to_str().unwrap(),
            "--custody-dir",
            custody_dir.to_str().unwrap(),
            "--id",
            "ho-rec-1",
            "--with-principal-detail",
        ])
        .output()
        .unwrap();
    assert!(
        verify_principal.status.success(),
        "verify principal failed: {}",
        String::from_utf8_lossy(&verify_principal.stderr)
    );
    let audit: PrincipalHeldOutAuditView =
        serde_json::from_slice(&verify_principal.stdout).unwrap();
    assert!(audit.detail_verified);
    assert_eq!(audit.principal_detail.cases.len(), 1);
    assert_eq!(audit.principal_detail.cases[0].case_id, "hidden_case_alpha");

    // 10. Tampered signed file rejected by CLI.
    let mut env_obj: SignedReceipt =
        serde_json::from_str(&std::fs::read_to_string(&signed_file).unwrap()).unwrap();
    env_obj.receipt.payload_json = env_obj
        .receipt
        .payload_json
        .replace("\"failed\":1", "\"failed\":0");
    let tampered_file = dir.path().join("tampered-ho.json");
    std::fs::write(
        &tampered_file,
        serde_json::to_string_pretty(&env_obj).unwrap(),
    )
    .unwrap();
    let bad_verify = Command::new(bin())
        .args([
            "held-out",
            "--worktree",
            wt.to_str().unwrap(),
            "verify",
            "--db",
            db.to_str().unwrap(),
            "--custody-dir",
            custody_dir.to_str().unwrap(),
            "--signed-file",
            tampered_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_verify.status.success());

    // Cleanup readonly trees cleanly on Windows.
    let _ = unseal_writable(&snap_dir);
    let _ = unseal_writable(&review_a);
    let _ = unseal_writable(&review_b);
    let _ = unseal_writable(&store_dir);
    let _ = unseal_writable(&custody_dir);
}
