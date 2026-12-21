//! Integration tests for `brigade work verify required` and `brigade work verify push-check`.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use brigade_cli::EXIT_NOT_PORTED;
use brigade_verify_engine::{PYTEST_OPTION_GUIDANCE, ReceiptView, stamp_gating};
use serde_json::{Value, json};
use tempfile::TempDir;

fn brigade(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_brigade"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run brigade")
}

fn brigade_with_stdin(args: &[&str], stdin_bytes: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_brigade"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn brigade");
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_bytes).expect("write stdin");
    }
    child.wait_with_output().expect("wait brigade")
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

fn git(root: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn init_repo(root: &Path) -> String {
    git(root, &["init", "-b", "main"]);
    git(root, &["config", "user.name", "Test"]);
    git(root, &["config", "user.email", "test@example.invalid"]);
    git(
        root,
        &[
            "remote",
            "add",
            "origin",
            &root.join("unused-remote").display().to_string(),
        ],
    );
    fs::write(root.join(".gitignore"), ".brigade/\n").unwrap();
    fs::write(root.join("src.py"), "value = 1\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "initial"]);
    let base = git(root, &["rev-parse", "HEAD"]);
    git(root, &["update-ref", "refs/remotes/origin/main", &base]);
    base
}

fn write_required_check_policy(root: &Path) {
    let dir = root.join("verify");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("required-check.json"),
        r#"{
  "schema": "brigade.verify_required_check.v1",
  "argv_prefix": ["./scripts/verify-focused", "--"],
  "needs_arguments": true,
  "needs_passed_tests": true,
  "needs_plan_coverage": false
}"#,
    )
    .unwrap();
}

fn write_receipt(root: &Path, tree: &str, second: u8, passed: u64, failed: u64) {
    let mut receipt = json!({
        "status": "completed",
        "started_at": format!("2026-01-01T12:00:{second:02}+00:00"),
        "tree_stable": true,
        "tree_fingerprint": tree,
        "commands": [
            {
                "argv": ["./scripts/verify-focused", "--", "tests/test_a.py"],
                "test_outcomes": {
                    "passed": passed,
                    "failed": failed,
                    "errors": 0,
                    "no_tests_ran": passed == 0 && failed == 0
                }
            }
        ]
    });
    let mut view: ReceiptView = serde_json::from_value(receipt.clone()).unwrap();
    let gating = stamp_gating(root, &mut view);
    receipt["gating"] = serde_json::to_value(gating).unwrap();

    let run_dir = root
        .join(".brigade")
        .join("work")
        .join("verify-runs")
        .join(format!(
            "20260101-1200{second:02}-work-verify-ffff{second:02}"
        ));
    fs::create_dir_all(&run_dir).unwrap();
    fs::write(
        run_dir.join("receipt.json"),
        serde_json::to_string_pretty(&receipt).unwrap(),
    )
    .unwrap();
}

#[test]
fn work_verify_required_unconfigured_and_invalid_args() {
    let tmp = TempDir::new().unwrap();
    init_repo(tmp.path());
    let target = tmp.path().to_str().unwrap();

    // Unconfigured repo exits 3 and emits valid JSON payload.
    let json_out = brigade(&["work", "verify", "required", "--target", target, "--json"]);
    assert_eq!(json_out.status.code(), Some(3), "{}", stderr(&json_out));
    let payload: Value = serde_json::from_str(&stdout(&json_out)).unwrap();
    assert_eq!(payload["schema"], "brigade.verify_required.v1");
    assert_eq!(payload["mode"], "unconfigured");
    assert_eq!(payload["local_requirement"], "unknown");

    // Human output prints unconfigured message and exits 3.
    let text_out = brigade(&["work", "verify", "required", "-t", target, "--worktree"]);
    assert_eq!(text_out.status.code(), Some(3), "{}", stderr(&text_out));
    assert!(
        stdout(&text_out).contains("Required-test planning is not configured:"),
        "stdout={}",
        stdout(&text_out)
    );

    // Invalid target (non-existent directory) exits 2.
    let missing = tmp.path().join("does-not-exist");
    let bad_target = brigade(&[
        "work",
        "verify",
        "required",
        "--target",
        missing.to_str().unwrap(),
    ]);
    assert_eq!(bad_target.status.code(), Some(2));
    assert!(
        stderr(&bad_target).contains("error: --target is not a directory:"),
        "stderr={}",
        stderr(&bad_target)
    );

    // Invalid flag exits 2.
    let bad_flag = brigade(&["work", "verify", "required", "--no-such-flag"]);
    assert_eq!(bad_flag.status.code(), Some(2));
}

#[test]
fn work_verify_required_configured_selective_plan() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    init_repo(root);

    fs::create_dir_all(root.join("scripts")).unwrap();
    fs::create_dir_all(root.join("verify")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("scripts/planner.py"),
        r#"import argparse, json
parser = argparse.ArgumentParser()
parser.add_argument("--base")
parser.add_argument("--repo")
parser.add_argument("--output")
args = parser.parse_args()
json.dump({"mode": "selective", "selected": ["tests/test_a.py"], "full_triggers": []}, open(args.output, "w"))
"#,
    )
    .unwrap();
    fs::write(
        root.join("verify/required-tests.json"),
        r#"{
  "schema": "brigade.verify_required_config.v1",
  "planner_files": ["scripts/planner.py"],
  "planner_argv": ["{python}", "{planner_dir}/scripts/planner.py", "--base", "{base}", "--repo", "{head_dir}", "--output", "{output}"],
  "mode_key": "mode",
  "selected_key": "selected",
  "run_argv": ["./scripts/verify-focused", "--", "{tests}"]
}"#,
    )
    .unwrap();
    fs::write(root.join("tests/test_a.py"), "def test_a():\n    pass\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "add planner"]);
    let base = git(root, &["rev-parse", "HEAD"]);
    git(root, &["update-ref", "refs/remotes/origin/main", &base]);

    let target = root.to_str().unwrap();

    // JSON output with --worktree.
    let json_out = brigade(&[
        "work",
        "verify",
        "required",
        "--target",
        target,
        "--worktree",
        "--json",
    ]);
    assert_eq!(json_out.status.code(), Some(0), "{}", stderr(&json_out));
    let payload: Value = serde_json::from_str(&stdout(&json_out)).unwrap();
    assert_eq!(payload["mode"], "selective");
    assert_eq!(payload["tests"], json!(["tests/test_a.py"]));
    assert_eq!(
        payload["run_argv"],
        json!(["./scripts/verify-focused", "--", "tests/test_a.py"])
    );
    assert_eq!(payload["covers_worktree"], true);

    // Human output with --worktree prints command, Bash/Git Bash line, and pytest guidance.
    let text_out = brigade(&[
        "work",
        "verify",
        "required",
        "--target",
        target,
        "--worktree",
    ]);
    assert_eq!(text_out.status.code(), Some(0), "{}", stderr(&text_out));
    let text = stdout(&text_out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "./scripts/verify-focused -- tests/test_a.py");
    assert!(
        lines[1].starts_with("Run from the repository root in "),
        "lines={lines:?}"
    );
    assert_eq!(lines[2], PYTEST_OPTION_GUIDANCE);

    // Dirty worktree without --worktree notes uncommitted changes are not covered.
    fs::write(root.join("src.py"), "value = 2\n").unwrap();
    let dirty_out = brigade(&["work", "verify", "required", "--target", target]);
    assert_eq!(dirty_out.status.code(), Some(0), "{}", stderr(&dirty_out));
    assert!(
        stdout(&dirty_out).contains("Uncommitted changes are not covered by this plan."),
        "stdout={}",
        stdout(&dirty_out)
    );
}

#[test]
fn work_verify_push_check_verdicts_and_input_errors() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let target = root.to_str().unwrap();
    init_repo(root);

    // Commit required-check policy on base (origin/main).
    write_required_check_policy(root);
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "add required check"]);
    let base = git(root, &["rev-parse", "HEAD"]);
    git(root, &["update-ref", "refs/remotes/origin/main", &base]);

    // Feature commit on HEAD.
    fs::write(root.join("src.py"), "value = 2\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "feature change"]);
    let head = git(root, &["rev-parse", "HEAD"]);
    let tree = git(root, &["rev-parse", "HEAD^{tree}"]);

    // 1. missing_receipt via --ref HEAD (JSON + text) -> exit 1.
    let missing_json = brigade(&[
        "work",
        "verify",
        "push-check",
        "--target",
        target,
        "--ref",
        "HEAD",
        "--json",
    ]);
    assert_eq!(
        missing_json.status.code(),
        Some(1),
        "{}",
        stderr(&missing_json)
    );
    let payload: Value = serde_json::from_str(&stdout(&missing_json)).unwrap();
    assert_eq!(payload["refs"][0]["ref"], "HEAD");
    assert_eq!(payload["refs"][0]["status"], "missing_receipt");

    let missing_text = brigade(&[
        "work",
        "verify",
        "push-check",
        "--target",
        target,
        "--ref",
        "HEAD",
    ]);
    assert_eq!(missing_text.status.code(), Some(1));
    assert!(
        stdout(&missing_text).contains("HEAD: missing_receipt"),
        "stdout={}",
        stdout(&missing_text)
    );

    // 2. missing_receipt via stdin pre-push line -> exit 1.
    let stdin_line = format!("refs/heads/feat {head} refs/heads/feat {base}\n");
    let stdin_missing = brigade_with_stdin(
        &["work", "verify", "push-check", "--target", target, "--json"],
        stdin_line.as_bytes(),
    );
    assert_eq!(
        stdin_missing.status.code(),
        Some(1),
        "{}",
        stderr(&stdin_missing)
    );
    let stdin_payload: Value = serde_json::from_str(&stdout(&stdin_missing)).unwrap();
    assert_eq!(stdin_payload["refs"][0]["ref"], "refs/heads/feat");
    assert_eq!(stdin_payload["refs"][0]["status"], "missing_receipt");

    // 3. Write a passing receipt -> ok (exit 0) for both --ref HEAD and stdin.
    write_receipt(root, &tree, 1, 1, 0);
    let ok_ref = brigade(&[
        "work",
        "verify",
        "push-check",
        "--target",
        target,
        "--ref",
        "HEAD",
        "--json",
    ]);
    assert_eq!(ok_ref.status.code(), Some(0), "{}", stderr(&ok_ref));
    let ok_payload: Value = serde_json::from_str(&stdout(&ok_ref)).unwrap();
    assert_eq!(ok_payload["refs"][0]["status"], "ok");

    let ok_stdin = brigade_with_stdin(
        &["work", "verify", "push-check", "--target", target],
        stdin_line.as_bytes(),
    );
    assert_eq!(ok_stdin.status.code(), Some(0), "{}", stderr(&ok_stdin));
    assert!(
        stdout(&ok_stdin).contains("refs/heads/feat: ok"),
        "stdout={}",
        stdout(&ok_stdin)
    );

    // 4. Write a newer failing receipt -> rejected (exit 1).
    write_receipt(root, &tree, 2, 0, 1);
    let rejected = brigade(&[
        "work",
        "verify",
        "push-check",
        "--target",
        target,
        "--ref",
        "HEAD",
        "--json",
    ]);
    assert_eq!(rejected.status.code(), Some(1), "{}", stderr(&rejected));
    let rej_payload: Value = serde_json::from_str(&stdout(&rejected)).unwrap();
    assert_eq!(rej_payload["refs"][0]["status"], "rejected");

    // 5. Empty stdin -> exit 0, {"refs":[]}, empty text output.
    let empty_json = brigade_with_stdin(
        &["work", "verify", "push-check", "--target", target, "--json"],
        b"",
    );
    assert_eq!(empty_json.status.code(), Some(0));
    let empty_payload: Value = serde_json::from_str(&stdout(&empty_json)).unwrap();
    assert_eq!(empty_payload, json!({"refs": []}));

    let empty_text = brigade_with_stdin(&["work", "verify", "push-check", "--target", target], b"");
    assert_eq!(empty_text.status.code(), Some(0));
    assert!(stdout(&empty_text).is_empty());

    // 6. Malformed stdin line -> exit 2 with diagnostic on stderr.
    let bad_stdin = brigade_with_stdin(
        &["work", "verify", "push-check", "--target", target],
        b"bad line\n",
    );
    assert_eq!(bad_stdin.status.code(), Some(2));
    assert!(
        stderr(&bad_stdin).contains("push-check: Expected four fields per pre-push line."),
        "stderr={}",
        stderr(&bad_stdin)
    );

    // 7. Unknown --ref -> exit 2.
    let bad_ref = brigade(&[
        "work",
        "verify",
        "push-check",
        "--target",
        target,
        "--ref",
        "no-such-ref-xyz",
    ]);
    assert_eq!(bad_ref.status.code(), Some(2));
    assert!(
        stderr(&bad_ref).contains("push-check:"),
        "stderr={}",
        stderr(&bad_ref)
    );
}

#[test]
fn work_verify_push_check_base_predates_policy_and_indeterminate() {
    // base_predates_policy: feature branched before origin/main added the policy -> exit 3.
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let initial = init_repo(root);

    // Create feature branch from initial commit (which has no policy).
    git(root, &["checkout", "-b", "feat", &initial]);
    fs::write(root.join("src.py"), "value = 2\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "feature before policy"]);

    // Advance main and origin/main to add required-check policy.
    git(root, &["checkout", "main"]);
    write_required_check_policy(root);
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "add policy on main"]);
    let new_main = git(root, &["rev-parse", "HEAD"]);
    git(root, &["update-ref", "refs/remotes/origin/main", &new_main]);

    let predates = brigade(&[
        "work",
        "verify",
        "push-check",
        "--target",
        root.to_str().unwrap(),
        "--ref",
        "feat",
        "--json",
    ]);
    assert_eq!(predates.status.code(), Some(3), "{}", stderr(&predates));
    let payload: Value = serde_json::from_str(&stdout(&predates)).unwrap();
    assert_eq!(payload["refs"][0]["status"], "base_predates_policy");

    // indeterminate: non-git directory -> exit 3.
    let non_git = TempDir::new().unwrap();
    let indet = brigade(&[
        "work",
        "verify",
        "push-check",
        "--target",
        non_git.path().to_str().unwrap(),
        "--ref",
        "HEAD",
        "--json",
    ]);
    assert_eq!(indet.status.code(), Some(3), "{}", stderr(&indet));
    let indet_payload: Value = serde_json::from_str(&stdout(&indet)).unwrap();
    assert_eq!(indet_payload["refs"][0]["status"], "indeterminate");
}

#[test]
fn work_verify_push_check_rejects_non_utf8_and_oversized_stdin() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();

    // Invalid UTF-8 pre-push input is a usage/input error (exit 2).
    let bad_utf8 = brigade_with_stdin(
        &["work", "verify", "push-check", "--target", target],
        &[b'a', 0xff, b'\n'],
    );
    assert_eq!(bad_utf8.status.code(), Some(2));
    assert!(
        stderr(&bad_utf8).contains("Pre-push input is not valid UTF-8."),
        "stderr={}",
        stderr(&bad_utf8)
    );

    // A valid multibyte character straddling the read cap must report
    // too-large input, not invalid UTF-8.
    let mut straddling = vec![b'a'; 256 * 1024];
    straddling.push(0xc3); // first byte of a two-byte UTF-8 sequence
    let too_large = brigade_with_stdin(
        &["work", "verify", "push-check", "--target", target],
        &straddling,
    );
    assert_eq!(too_large.status.code(), Some(2));
    let err = stderr(&too_large);
    assert!(
        err.contains("Pre-push input exceeds the size limit."),
        "stderr={err}"
    );
    assert!(!err.contains("not valid UTF-8"), "stderr={err}");
}

#[test]
fn unported_work_verify_and_closeout_exit_3() {
    let cases: &[(&[&str], &str)] = &[
        (
            &["work", "verify", "plan", "--target", "."],
            "work verify plan",
        ),
        (
            &["work", "verify", "run", "--target", "."],
            "work verify run",
        ),
        (
            &["work", "verify", "runs", "--target", "."],
            "work verify runs",
        ),
        (&["work", "verify", "show", "run-1"], "work verify show"),
        (&["work", "verify", "ci", "--target", "."], "work verify ci"),
        (
            &["work", "verify", "push-gate", "status"],
            "work verify push-gate",
        ),
        (&["work", "closeout", "--target", "."], "work closeout"),
    ];
    for (args, expected_label) in cases {
        let out = brigade(args);
        assert_eq!(
            out.status.code(),
            Some(i32::from(EXIT_NOT_PORTED)),
            "{args:?} stderr={}",
            stderr(&out)
        );
        assert!(stdout(&out).is_empty(), "{args:?}");
        assert!(
            stderr(&out).contains(&format!("`brigade {expected_label}` is not ported yet")),
            "{args:?} stderr={}",
            stderr(&out)
        );
    }
}
