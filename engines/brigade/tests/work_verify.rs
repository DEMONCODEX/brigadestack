//! Integration tests for `brigade work verify` (`required`, `runs`, `show`, `push-check`).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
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
fn work_verify_runs_empty_sorting_limit_malformed_and_errors() {
    let tmp = TempDir::new().unwrap();
    let root = brigade_memory::fsio::resolve(tmp.path());
    let target = root.to_str().unwrap();
    let runs_root = root.join(".brigade").join("work").join("verify-runs");

    // 1. Empty workspace (verify-runs does not exist yet): text + JSON.
    let empty_text = brigade(&["work", "verify", "runs", "--target", target]);
    assert_eq!(empty_text.status.code(), Some(0), "{}", stderr(&empty_text));
    assert_eq!(
        stdout(&empty_text),
        format!(
            "work verify runs: {}\nverify_runs_root: {}\nruns: none\n",
            root.display(),
            runs_root.display()
        )
    );

    let empty_json = brigade(&["work", "verify", "runs", "-t", target, "--json"]);
    assert_eq!(empty_json.status.code(), Some(0), "{}", stderr(&empty_json));
    let empty_payload: Value = serde_json::from_str(&stdout(&empty_json)).unwrap();
    assert_eq!(
        empty_payload,
        json!({
            "runs": [],
            "target": root.display().to_string(),
            "verify_runs_root": runs_root.display().to_string(),
        })
    );

    // 2. Populate valid receipts plus noise (non-dir file, missing receipt.json, malformed JSON, non-object JSON).
    fs::create_dir_all(&runs_root).unwrap();
    fs::write(runs_root.join("stray-file.txt"), "ignore me\n").unwrap();
    fs::create_dir_all(runs_root.join("empty-dir")).unwrap();

    let bad_json_dir = runs_root.join("bad-json");
    fs::create_dir_all(&bad_json_dir).unwrap();
    fs::write(bad_json_dir.join("receipt.json"), "{not-valid-json").unwrap();

    let non_dict_dir = runs_root.join("non-dict");
    fs::create_dir_all(&non_dict_dir).unwrap();
    fs::write(non_dict_dir.join("receipt.json"), "[\"a\", \"b\"]").unwrap();

    // Directory where receipt.json is itself a directory (not a file).
    let dir_receipt = runs_root.join("receipt-is-dir");
    fs::create_dir_all(dir_receipt.join("receipt.json")).unwrap();

    // Unreadable receipt file (on Unix when not running as root).
    #[cfg(unix)]
    let unreadable_path: Option<std::path::PathBuf> = {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let is_root = fs::metadata("/proc/self").is_ok_and(|meta| meta.uid() == 0);
        if is_root {
            None
        } else {
            let unreadable_dir = runs_root.join("unreadable");
            fs::create_dir_all(&unreadable_dir).unwrap();
            let p = unreadable_dir.join("receipt.json");
            fs::write(&p, r#"{"run_id": "should-be-skipped"}"#).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
            Some(p)
        }
    };

    // Receipt A: oldest by started_at, no explicit `path` (should default to run_dir).
    let dir_a = runs_root.join("run-a");
    fs::create_dir_all(&dir_a).unwrap();
    fs::write(
        dir_a.join("receipt.json"),
        serde_json::to_string_pretty(&json!({
            "run_id": "20260101-100000-work-verify-aaaa",
            "status": "completed",
            "started_at": "2026-01-01T10:00:00+00:00",
            "commands": [{"command": "pytest -q", "status": "completed", "exit_code": 0}]
        }))
        .unwrap(),
    )
    .unwrap();

    // Receipt B: newest by started_at, explicit `path` preserved, 2 commands.
    let dir_b = runs_root.join("run-b");
    fs::create_dir_all(&dir_b).unwrap();
    fs::write(
        dir_b.join("receipt.json"),
        serde_json::to_string_pretty(&json!({
            "run_id": "20260102-120000-work-verify-bbbb",
            "status": "failed",
            "started_at": "2026-01-02T12:00:00+00:00",
            "path": "/explicit/custom/path",
            "commands": [
                {"command": "ruff check .", "status": "completed", "exit_code": 0},
                {"command": "pytest", "status": "failed", "exit_code": 1}
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    // Receipt C: missing started_at, falls back to run_id for sort key ("2026-01-01T15..." sits between A and B).
    let dir_c = runs_root.join("run-c");
    fs::create_dir_all(&dir_c).unwrap();
    fs::write(
        dir_c.join("receipt.json"),
        serde_json::to_string_pretty(&json!({
            "run_id": "2026-01-01T15:00:00-fallback",
            "status": "completed"
        }))
        .unwrap(),
    )
    .unwrap();

    // Full text output: sorted B, C, A.
    let text_out = brigade(&["work", "verify", "runs", "--target", target]);
    assert_eq!(text_out.status.code(), Some(0), "{}", stderr(&text_out));
    assert_eq!(
        stdout(&text_out),
        format!(
            "work verify runs: {}\nverify_runs_root: {}\n\
- 20260102-120000-work-verify-bbbb [failed] commands=2 2026-01-02T12:00:00+00:00\n\
- 2026-01-01T15:00:00-fallback [completed] commands=0 None\n\
- 20260101-100000-work-verify-aaaa [completed] commands=1 2026-01-01T10:00:00+00:00\n",
            root.display(),
            runs_root.display()
        )
    );

    // JSON output with --limit 2: returns B and C; verify default `path` injection and preserved explicit `path`.
    let limited_json = brigade(&[
        "work", "verify", "runs", "--target", target, "--limit", "2", "--json",
    ]);
    assert_eq!(
        limited_json.status.code(),
        Some(0),
        "{}",
        stderr(&limited_json)
    );
    let limited_payload: Value = serde_json::from_str(&stdout(&limited_json)).unwrap();
    let runs = limited_payload["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0]["run_id"], "20260102-120000-work-verify-bbbb");
    assert_eq!(runs[0]["path"], "/explicit/custom/path");
    assert_eq!(runs[1]["run_id"], "2026-01-01T15:00:00-fallback");
    assert_eq!(runs[1]["path"], dir_c.display().to_string());

    // All 3 in JSON checks default `path` on A.
    let all_json = brigade(&["work", "verify", "runs", "--target", target, "--json"]);
    assert_eq!(all_json.status.code(), Some(0));
    let all_payload: Value = serde_json::from_str(&stdout(&all_json)).unwrap();
    assert_eq!(all_payload["runs"][2]["path"], dir_a.display().to_string());

    // 3. Invalid --limit (0 and negative) -> exit 2.
    for bad in ["0", "-3"] {
        let bad_limit = brigade(&["work", "verify", "runs", "--target", target, "--limit", bad]);
        assert_eq!(bad_limit.status.code(), Some(2), "limit={bad}");
        assert!(stdout(&bad_limit).is_empty());
        assert_eq!(
            stderr(&bad_limit),
            "error: --limit must be a positive integer\n"
        );
    }

    // 4. Missing target -> exit 2.
    let missing = root.join("no-such-dir");
    let bad_target = brigade(&[
        "work",
        "verify",
        "runs",
        "--target",
        missing.to_str().unwrap(),
    ]);
    assert_eq!(bad_target.status.code(), Some(2));
    assert!(
        stderr(&bad_target).contains("error: --target is not a directory:"),
        "stderr={}",
        stderr(&bad_target)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        struct RestorePermissions(std::path::PathBuf, u32);
        impl Drop for RestorePermissions {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
            }
        }
        if let Some(path) = &unreadable_path {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
        }
        let is_root = fs::metadata("/proc/self").is_ok_and(|meta| meta.uid() == 0);
        if !is_root {
            // Unreadable verify-runs root directory must fail loudly rather than report empty history.
            let _restore = RestorePermissions(runs_root.clone(), 0o755);
            fs::set_permissions(&runs_root, fs::Permissions::from_mode(0o000)).unwrap();
            let unreadable_runs = brigade(&["work", "verify", "runs", "--target", target]);
            let unreadable_show =
                brigade(&["work", "verify", "show", "latest", "--target", target]);
            drop(_restore);
            assert_eq!(unreadable_runs.status.code(), Some(1));
            assert!(
                stderr(&unreadable_runs).contains("error: failed to read"),
                "stderr={}",
                stderr(&unreadable_runs)
            );
            assert_eq!(unreadable_show.status.code(), Some(1));
            assert!(
                stderr(&unreadable_show).contains("error: failed to read"),
                "stderr={}",
                stderr(&unreadable_show)
            );
        }
    }
}

#[test]
fn work_verify_show_resolution_identity_summaries_and_errors() {
    let tmp = TempDir::new().unwrap();
    let root = brigade_memory::fsio::resolve(tmp.path());
    let target = root.to_str().unwrap();
    let runs_root = root.join(".brigade").join("work").join("verify-runs");

    // Empty workspace: `latest` -> exit 1.
    let missing_latest = brigade(&["work", "verify", "show", "latest", "--target", target]);
    assert_eq!(missing_latest.status.code(), Some(1));
    assert_eq!(
        stderr(&missing_latest),
        "error: verification run not found: latest\n"
    );

    // Empty run id -> exit 2.
    let empty_id = brigade(&["work", "verify", "show", "", "--target", target]);
    assert_eq!(empty_id.status.code(), Some(2));
    assert_eq!(
        stderr(&empty_id),
        "error: verification run id cannot be empty\n"
    );

    // Missing target -> exit 2.
    let missing_dir = root.join("does-not-exist");
    let bad_target = brigade(&[
        "work",
        "verify",
        "show",
        "latest",
        "--target",
        missing_dir.to_str().unwrap(),
    ]);
    assert_eq!(bad_target.status.code(), Some(2));
    assert!(stderr(&bad_target).contains("error: --target is not a directory:"));

    // Populate malformed + two receipts sharing a prefix.
    fs::create_dir_all(&runs_root).unwrap();
    let bad_dir = runs_root.join("corrupt");
    fs::create_dir_all(&bad_dir).unwrap();
    fs::write(bad_dir.join("receipt.json"), "not json").unwrap();

    // Older receipt without identity fields and with missing optional fields.
    let dir_old = runs_root.join("shared-prefix-old");
    fs::create_dir_all(&dir_old).unwrap();
    fs::write(
        dir_old.join("receipt.json"),
        serde_json::to_string_pretty(&json!({
            "run_id": "20260101-shared-old",
            "status": "completed",
            "target": target,
            "started_at": "2026-01-01T00:00:00+00:00",
            "commands": [
                "non-dict-ignored",
                {"command": "true", "status": "completed", "exit_code": 0}
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    // Newer receipt with identity binding and long/multiline stdout & stderr summaries.
    // stdout has a space right at index 136 so `[:137].rstrip()` strips it before `...`.
    let long_stdout = format!("alpha   beta\n\t{} tail", "x".repeat(125));
    let dir_new = runs_root.join("shared-prefix-new");
    fs::create_dir_all(&dir_new).unwrap();
    fs::write(
        dir_new.join("receipt.json"),
        serde_json::to_string_pretty(&json!({
            "run_id": "20260101-shared-new",
            "status": "failed",
            "target": target,
            "started_at": "2026-01-02T00:00:00+00:00",
            "completed_at": "2026-01-02T00:00:05+00:00",
            "baseline_commit": "1111111111111111111111111111111111111111",
            "tree_fingerprint": "2222222222222222222222222222222222222222",
            "changes_patch_sha256": "3333333333333333333333333333333333333333333333333333333333333333",
            "commands": [
                {
                    "command": "pytest -q",
                    "status": "failed",
                    "exit_code": 1,
                    "stdout_summary": long_stdout,
                    "stderr_summary": "  boom\n  line2  "
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    // `latest` resolves to newer receipt and renders identity binding + truncated stdout + collapsed stderr.
    let latest_text = brigade(&["work", "verify", "show", "latest", "-t", target]);
    assert_eq!(
        latest_text.status.code(),
        Some(0),
        "{}",
        stderr(&latest_text)
    );
    let expected_stdout_short = format!("alpha beta {}...", "x".repeat(125));
    let expected_lines = [
        "work verify run: 20260101-shared-new".to_string(),
        "status: failed".to_string(),
        format!("target: {target}"),
        "started: 2026-01-02T00:00:00+00:00".to_string(),
        "completed: 2026-01-02T00:00:05+00:00".to_string(),
        "baseline commit: 1111111111111111111111111111111111111111".to_string(),
        "tree fingerprint: 2222222222222222222222222222222222222222".to_string(),
        "patch hash: 3333333333333333333333333333333333333333333333333333333333333333".to_string(),
        "verified tree 2222222222222222222222222222222222222222 = baseline 1111111111111111111111111111111111111111 + patch 3333333333333333333333333333333333333333333333333333333333333333".to_string(),
        "- pytest -q [failed] exit=1".to_string(),
        format!("  stdout: {expected_stdout_short}"),
        "  stderr: boom line2".to_string(),
    ];
    assert_eq!(
        stdout(&latest_text),
        format!("{}\n", expected_lines.join("\n"))
    );

    // Unique prefix resolves to older receipt; no identity lines; missing completed_at prints `None`.
    let old_text = brigade(&[
        "work",
        "verify",
        "show",
        "20260101-shared-o",
        "--target",
        target,
    ]);
    assert_eq!(old_text.status.code(), Some(0), "{}", stderr(&old_text));
    assert_eq!(
        stdout(&old_text),
        format!(
            "work verify run: 20260101-shared-old\n\
status: completed\n\
target: {target}\n\
started: 2026-01-01T00:00:00+00:00\n\
completed: None\n\
- true [completed] exit=0\n"
        )
    );

    // JSON output includes injected `path` and sorted keys.
    let old_json = brigade(&[
        "work",
        "verify",
        "show",
        "20260101-shared-o",
        "--target",
        target,
        "--json",
    ]);
    assert_eq!(old_json.status.code(), Some(0), "{}", stderr(&old_json));
    let old_payload: Value = serde_json::from_str(&stdout(&old_json)).unwrap();
    assert_eq!(old_payload["run_id"], "20260101-shared-old");
    assert_eq!(old_payload["path"], dir_old.display().to_string());

    // Ambiguous prefix -> exit 2.
    let ambiguous = brigade(&[
        "work",
        "verify",
        "show",
        "20260101-shared-",
        "--target",
        target,
    ]);
    assert_eq!(ambiguous.status.code(), Some(2));
    assert_eq!(
        stderr(&ambiguous),
        "error: verification run id is ambiguous: 20260101-shared-\n"
    );

    // Unknown id -> exit 1.
    let not_found = brigade(&["work", "verify", "show", "no-such-run", "--target", target]);
    assert_eq!(not_found.status.code(), Some(1));
    assert_eq!(
        stderr(&not_found),
        "error: verification run not found: no-such-run\n"
    );
}

#[test]
fn unported_work_verify_and_closeout_exit_3() {
    let cases: &[(&[&str], &str)] = &[
        (
            &["work", "verify", "plan", "--target", "."],
            "work verify plan",
        ),
        (&["work", "verify", "ci", "--target", "."], "work verify ci"),
        (
            &["work", "verify", "push-gate", "status"],
            "work verify push-gate",
        ),
        (&["work", "closeout", "--target", "."], "work closeout"),
        (
            &[
                "work",
                "verify",
                "run",
                "--command",
                "true",
                "--code-graph-timeout",
                "5.5",
            ],
            "work verify run --code-graph-timeout",
        ),
        (
            &[
                "work",
                "verify",
                "run",
                "--command",
                "true",
                "--capture",
                "brigade-work",
            ],
            "work verify run --capture",
        ),
        (
            &[
                "work",
                "verify",
                "run",
                "--command",
                "true",
                "--capture-kind",
                "skill",
            ],
            "work verify run --capture-kind",
        ),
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

#[test]
fn work_verify_run_usage_and_validation_errors() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();

    // Missing command -> exit 2 with Python's exact error message.
    let missing_cmd = brigade(&["work", "verify", "run", "--target", target]);
    assert_eq!(missing_cmd.status.code(), Some(2));
    assert_eq!(
        stderr(&missing_cmd),
        "error: no verification commands found; pass --command or --manifest\n"
    );

    // Mutually exclusive --command and --argv-json -> exit 2.
    let both = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "true",
        "--argv-json",
        r#"["true"]"#,
    ]);
    assert_eq!(both.status.code(), Some(2));
    assert!(
        stderr(&both).contains("mutually exclusive"),
        "stderr={}",
        stderr(&both)
    );

    // Invalid --argv-json (not JSON, empty array, non-string element) -> exit 2.
    for bad_json in ["{not-json", "[]", "[1, 2]", r#"{"a": 1}"#] {
        let out = brigade(&[
            "work",
            "verify",
            "run",
            "--target",
            target,
            "--argv-json",
            bad_json,
        ]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "bad_json={bad_json} stderr={}",
            stderr(&out)
        );
        assert!(
            stderr(&out).contains("--argv-json"),
            "bad_json={bad_json} stderr={}",
            stderr(&out)
        );
    }

    // --timeout 0 and --timeout -5 -> exit 2.
    for bad_timeout in ["0", "-5"] {
        let out = brigade(&[
            "work",
            "verify",
            "run",
            "--target",
            target,
            "--command",
            "true",
            "--timeout",
            bad_timeout,
        ]);
        assert_eq!(out.status.code(), Some(2), "timeout={bad_timeout}");
        assert_eq!(
            stderr(&out),
            "error: --timeout must be a positive integer\n"
        );
    }

    // Blank --command values are validation errors and never create a receipt.
    for blank in ["", "   "] {
        let out = brigade(&[
            "work",
            "verify",
            "run",
            "--target",
            target,
            "--command",
            blank,
        ]);
        assert_eq!(out.status.code(), Some(2), "blank={blank:?}");
        assert!(stdout(&out).is_empty(), "blank={blank:?}");
        assert_eq!(
            stderr(&out),
            "error: verification command cannot be empty\n",
            "blank={blank:?}"
        );
    }
    assert!(
        !tmp.path().join(".brigade/work/verify-runs").exists(),
        "blank commands must not create receipt directories"
    );

    // Invalid target -> exit 2.
    let missing_dir = tmp.path().join("no-such-dir");
    let bad_target = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        missing_dir.to_str().unwrap(),
        "--command",
        "true",
    ]);
    assert_eq!(bad_target.status.code(), Some(2));
    assert!(
        stderr(&bad_target).contains("error: --target is not a directory:"),
        "stderr={}",
        stderr(&bad_target)
    );
}

#[test]
fn work_verify_run_command_success_receipt_logs_runs_show_and_reuse() {
    let tmp = TempDir::new().unwrap();
    let root = brigade_memory::fsio::resolve(tmp.path());
    init_repo(&root);
    let target = root.to_str().unwrap();

    // 1. Successful --command run with --json.
    let first = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "echo hello-verify",
        "--json",
    ]);
    assert_eq!(first.status.code(), Some(0), "{}", stderr(&first));
    let first_json: Value = serde_json::from_str(&stdout(&first)).unwrap();
    let first_run_id = first_json["run_id"].as_str().unwrap().to_string();
    let first_dir = Path::new(first_json["path"].as_str().unwrap());
    assert_eq!(first_json["status"], "completed");
    assert_eq!(first_json["target"], target);
    assert_eq!(first_json["tree_stable"], true);
    assert!(first_json["tree_fingerprint"].as_str().is_some());
    assert_eq!(
        first_json["tree_fingerprint"],
        first_json["tree_fingerprint_after"]
    );
    assert_eq!(first_json["planned_commands"], json!(["echo hello-verify"]));
    assert_eq!(first_json["commands"].as_array().unwrap().len(), 1);
    assert_eq!(first_json["commands"][0]["status"], "completed");
    assert_eq!(first_json["commands"][0]["exit_code"], 0);
    assert_eq!(first_json["commands"][0]["stdout_summary"], "hello-verify");
    assert_eq!(first_json["gating"]["mode"], "audit_only");
    assert_eq!(first_json["gating"]["eligible"], true);

    // Durable receipt and log files exist on disk.
    assert!(first_dir.join("receipt.json").is_file());
    assert_eq!(
        fs::read_to_string(first_dir.join("command-1-stdout.log")).unwrap(),
        "hello-verify\n"
    );
    assert_eq!(
        fs::read_to_string(first_dir.join("command-1-stderr.log")).unwrap(),
        ""
    );

    // 2. Identical tree + same command reuses the passing receipt (text output).
    let reused = brigade(&[
        "work",
        "verify",
        "run",
        "-t",
        target,
        "--command",
        "echo hello-verify",
    ]);
    assert_eq!(reused.status.code(), Some(0), "{}", stderr(&reused));
    let reused_text = stdout(&reused);
    assert!(
        reused_text.contains(&format!("work verify run: {target}\n")),
        "stdout={reused_text}"
    );
    assert!(
        reused_text.contains(&format!(
            "reused from: {first_run_id}. Use --no-reuse to execute again.\n"
        )),
        "stdout={reused_text}"
    );
    assert!(
        reused_text.contains("status: completed\n"),
        "stdout={reused_text}"
    );
    assert!(
        reused_text.contains("- echo hello-verify [completed] exit=0\n"),
        "stdout={reused_text}"
    );
    assert!(reused_text.contains("receipt: "), "stdout={reused_text}");

    // 3. --no-reuse executes again and does NOT set reused_from.
    let fresh = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "echo hello-verify",
        "--no-reuse",
        "--json",
    ]);
    assert_eq!(fresh.status.code(), Some(0), "{}", stderr(&fresh));
    let fresh_json: Value = serde_json::from_str(&stdout(&fresh)).unwrap();
    let fresh_run_id = fresh_json["run_id"].as_str().unwrap().to_string();
    assert_ne!(fresh_run_id, first_run_id);
    assert!(fresh_json.get("reused_from").is_none());
    assert_eq!(fresh_json["status"], "completed");

    // 4. `work verify runs` and `work verify show` can read the written receipts.
    let runs_out = brigade(&["work", "verify", "runs", "--target", target, "--json"]);
    assert_eq!(runs_out.status.code(), Some(0), "{}", stderr(&runs_out));
    let runs_json: Value = serde_json::from_str(&stdout(&runs_out)).unwrap();
    assert_eq!(runs_json["runs"].as_array().unwrap().len(), 3);
    assert_eq!(runs_json["runs"][0]["run_id"], fresh_run_id);

    let show_out = brigade(&[
        "work",
        "verify",
        "show",
        &first_run_id,
        "--target",
        target,
        "--json",
    ]);
    assert_eq!(show_out.status.code(), Some(0), "{}", stderr(&show_out));
    let show_json: Value = serde_json::from_str(&stdout(&show_out)).unwrap();
    assert_eq!(show_json["run_id"], first_run_id);
    assert_eq!(show_json["status"], "completed");
}

#[test]
fn work_verify_run_failure_timeout_rejected_and_argv_json() {
    let tmp = TempDir::new().unwrap();
    let root = brigade_memory::fsio::resolve(tmp.path());
    init_repo(&root);
    let target = root.to_str().unwrap();

    // 1. Failing command -> nonzero exit code and failed status.
    let fail = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "false",
        "--no-reuse",
        "--json",
    ]);
    assert_eq!(fail.status.code(), Some(1), "{}", stderr(&fail));
    let fail_json: Value = serde_json::from_str(&stdout(&fail)).unwrap();
    assert_eq!(fail_json["status"], "failed");
    assert_eq!(fail_json["commands"][0]["status"], "failed");
    assert_eq!(fail_json["commands"][0]["exit_code"], 1);
    assert_eq!(fail_json["gating"]["eligible"], false);

    // 2. Timeout -> exit 124 and timed_out command status.
    let timeout = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "sleep 5",
        "--timeout",
        "1",
        "--no-reuse",
        "--json",
    ]);
    assert_eq!(timeout.status.code(), Some(124), "{}", stderr(&timeout));
    let timeout_json: Value = serde_json::from_str(&stdout(&timeout)).unwrap();
    assert_eq!(timeout_json["status"], "failed");
    assert_eq!(timeout_json["commands"][0]["status"], "timed_out");
    assert!(timeout_json["commands"][0]["exit_code"].is_null());

    // 3. Rejected commands (shell metacharacters, blocked shell, env-only, missing binary) -> exit 2 + rejected receipt.
    for rejected_cmd in [
        "echo a; echo b",
        "bash -c true",
        "env -Sbash -c true",
        "FOO=bar",
        "definitely-not-a-real-command-xyz123",
    ] {
        let rej = brigade(&[
            "work",
            "verify",
            "run",
            "--target",
            target,
            "--command",
            rejected_cmd,
            "--no-reuse",
            "--json",
        ]);
        assert_eq!(
            rej.status.code(),
            Some(2),
            "cmd={rejected_cmd:?} stderr={}",
            stderr(&rej)
        );
        let rej_json: Value = serde_json::from_str(&stdout(&rej)).unwrap();
        assert_eq!(rej_json["status"], "rejected", "cmd={rejected_cmd:?}");
        assert_eq!(
            rej_json["commands"][0]["status"], "rejected",
            "cmd={rejected_cmd:?}"
        );
        assert_eq!(rej_json["commands"][0]["exit_code"], 2);
    }

    // 4. --argv-json bypasses shell metacharacter heuristic (safe literal punctuation).
    let argv_ok = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--argv-json",
        r#"["echo", "a;b|c"]"#,
        "--no-reuse",
        "--json",
    ]);
    assert_eq!(argv_ok.status.code(), Some(0), "{}", stderr(&argv_ok));
    let argv_json: Value = serde_json::from_str(&stdout(&argv_ok)).unwrap();
    assert_eq!(argv_json["status"], "completed");
    assert_eq!(argv_json["commands"][0]["stdout_summary"], "a;b|c");
    assert_eq!(argv_json["commands"][0]["argv"], json!(["echo", "a;b|c"]));

    // 5. --argv-json still blocks high-risk shells, launcher short-option
    // smuggling, and trailing-slash shell paths.
    for blocked_argv in [
        r#"["bash", "-c", "true"]"#,
        r#"["env", "-Sbash", "-c", "echo pwned"]"#,
        r#"["env", "-S/bin/sh"]"#,
        r#"["/bin/bash/"]"#,
    ] {
        let argv_shell = brigade(&[
            "work",
            "verify",
            "run",
            "--target",
            target,
            "--argv-json",
            blocked_argv,
            "--no-reuse",
            "--json",
        ]);
        assert_eq!(
            argv_shell.status.code(),
            Some(2),
            "argv={blocked_argv} stderr={}",
            stderr(&argv_shell)
        );
        let argv_shell_json: Value = serde_json::from_str(&stdout(&argv_shell)).unwrap();
        assert_eq!(argv_shell_json["status"], "rejected", "argv={blocked_argv}");
        assert!(
            argv_shell_json["commands"][0]["stderr_summary"]
                .as_str()
                .unwrap_or("")
                .contains("high-risk verification command"),
            "argv={blocked_argv} json={argv_shell_json}"
        );
    }

    // 6. Blank raw commands are refused before a malformed receipt can be
    // written (work verify push-check rejects blank planned_commands).
    for blank_cmd in ["", "   "] {
        let blank = brigade(&[
            "work",
            "verify",
            "run",
            "--target",
            target,
            "--command",
            blank_cmd,
            "--no-reuse",
            "--json",
        ]);
        assert_eq!(blank.status.code(), Some(2), "blank={blank_cmd:?}");
        assert!(stdout(&blank).is_empty(), "blank={blank_cmd:?}");
        assert_eq!(
            stderr(&blank),
            "error: verification command cannot be empty\n",
            "blank={blank_cmd:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn work_verify_run_receipt_satisfies_push_check() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let root = brigade_memory::fsio::resolve(tmp.path());
    init_repo(&root);

    // Commit required-check policy + executable script on origin/main.
    write_required_check_policy(&root);
    fs::create_dir_all(root.join("scripts")).unwrap();
    let script_path = root.join("scripts/verify-focused");
    fs::write(&script_path, "#!/bin/sh\necho '1 passed in 0.01s'\n").unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    git(&root, &["add", "."]);
    git(&root, &["commit", "-m", "add required check and script"]);
    let base = git(&root, &["rev-parse", "HEAD"]);
    git(&root, &["update-ref", "refs/remotes/origin/main", &base]);

    // Feature commit.
    fs::write(root.join("src.py"), "value = 2\n").unwrap();
    git(&root, &["add", "."]);
    git(&root, &["commit", "-m", "feature"]);
    let target = root.to_str().unwrap();

    // Run required check via `brigade work verify run --argv-json`.
    let run_out = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--argv-json",
        r#"["./scripts/verify-focused", "--", "tests/test_a.py"]"#,
        "--json",
    ]);
    assert_eq!(run_out.status.code(), Some(0), "{}", stderr(&run_out));
    let run_json: Value = serde_json::from_str(&stdout(&run_out)).unwrap();
    assert_eq!(run_json["status"], "completed");
    assert_eq!(run_json["gating"]["mode"], "required_check");
    assert_eq!(run_json["gating"]["eligible"], true);
    assert_eq!(run_json["gating"]["reason"], "passed_required_check");
    assert_eq!(run_json["commands"][0]["test_outcomes"]["passed"], 1);

    // `brigade work verify push-check --ref HEAD` accepts the written receipt.
    let push_out = brigade(&[
        "work",
        "verify",
        "push-check",
        "--target",
        target,
        "--ref",
        "HEAD",
        "--json",
    ]);
    assert_eq!(push_out.status.code(), Some(0), "{}", stderr(&push_out));
    let push_json: Value = serde_json::from_str(&stdout(&push_out)).unwrap();
    assert_eq!(push_json["refs"][0]["status"], "ok");
}

#[cfg(unix)]
#[test]
fn work_verify_run_regression_edge_cases() {
    let tmp = TempDir::new().unwrap();
    let root = brigade_memory::fsio::resolve(tmp.path());
    init_repo(&root);
    let target = root.to_str().unwrap();

    // 1. Unreadable newer run directory blocks reuse of an older passing receipt.
    let first = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "echo reuse-guard",
        "--json",
    ]);
    assert_eq!(first.status.code(), Some(0), "{}", stderr(&first));
    let corrupted_dir = root.join(".brigade/work/verify-runs/20991231-235959-work-verify-deadbe");
    fs::create_dir_all(&corrupted_dir).unwrap();
    fs::write(corrupted_dir.join("receipt.json"), "{corrupt").unwrap();
    let after_corrupt = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "echo reuse-guard",
        "--json",
    ]);
    assert_eq!(
        after_corrupt.status.code(),
        Some(0),
        "{}",
        stderr(&after_corrupt)
    );
    let after_corrupt_json: Value = serde_json::from_str(&stdout(&after_corrupt)).unwrap();
    assert!(
        after_corrupt_json.get("reused_from").is_none(),
        "must not reuse older pass behind unreadable newer run"
    );

    // 2. Non-executable script that passes preflight exists check returns exit 127 on spawn error.
    let nonexec = root.join("not_exec.sh");
    fs::write(&nonexec, "#!/bin/sh\necho hi\n").unwrap();
    let spawn_err = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "./not_exec.sh",
        "--no-reuse",
        "--json",
    ]);
    assert_eq!(spawn_err.status.code(), Some(127), "{}", stderr(&spawn_err));
    let spawn_json: Value = serde_json::from_str(&stdout(&spawn_err)).unwrap();
    assert_eq!(spawn_json["commands"][0]["exit_code"], 127);

    // 3. Earlier rejection (exit 2) followed by later timeout returns exit 124.
    let rej_then_timeout = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "bash -c true",
        "--command",
        "sleep 5",
        "--timeout",
        "1",
        "--no-reuse",
        "--json",
    ]);
    assert_eq!(
        rej_then_timeout.status.code(),
        Some(124),
        "{}",
        stderr(&rej_then_timeout)
    );
}

#[cfg(unix)]
#[test]
fn work_verify_run_env_prefix_timestamps_and_sequential_resolution() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let root = brigade_memory::fsio::resolve(tmp.path());
    init_repo(&root);
    let target = root.to_str().unwrap();

    // Environment assignments prefixing a raw command are applied and listed
    // in the command record, and each command keeps its own timestamps.
    let run = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "BRIGADE_VERIFY_ENV=visible printenv BRIGADE_VERIFY_ENV",
        "--command",
        "echo second",
        "--no-reuse",
        "--json",
    ]);
    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));
    let run_json: Value = serde_json::from_str(&stdout(&run)).unwrap();
    assert_eq!(run_json["status"], "completed");
    assert_eq!(
        run_json["planned_commands"],
        json!([
            "BRIGADE_VERIFY_ENV=visible printenv BRIGADE_VERIFY_ENV",
            "echo second"
        ])
    );
    let commands = run_json["commands"].as_array().unwrap();
    assert_eq!(commands.len(), 2);
    assert_eq!(commands[0]["env"], json!(["BRIGADE_VERIFY_ENV"]));
    assert_eq!(commands[0]["stdout_summary"], "visible");
    assert_eq!(commands[1]["stdout_summary"], "second");
    let started0 = commands[0]["started_at"].as_str().unwrap();
    let completed0 = commands[0]["completed_at"].as_str().unwrap();
    let started1 = commands[1]["started_at"].as_str().unwrap();
    let completed1 = commands[1]["completed_at"].as_str().unwrap();
    assert!(started0 <= completed0, "{started0} > {completed0}");
    assert!(completed0 <= started1, "{completed0} > {started1}");
    assert!(started1 <= completed1, "{started1} > {completed1}");
    assert_ne!(started0, started1);

    // A command created by an earlier step is resolved before the later step runs.
    let template = root.join("template.sh");
    fs::write(&template, "#!/bin/sh\necho sequential-ok\n").unwrap();
    fs::set_permissions(&template, fs::Permissions::from_mode(0o755)).unwrap();
    let sequential = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "ln -s template.sh generated.sh",
        "--command",
        "./generated.sh",
        "--no-reuse",
        "--json",
    ]);
    assert_eq!(sequential.status.code(), Some(0), "{}", stderr(&sequential));
    let sequential_json: Value = serde_json::from_str(&stdout(&sequential)).unwrap();
    assert_eq!(sequential_json["status"], "completed");
    assert_eq!(
        sequential_json["commands"][1]["stdout_summary"],
        "sequential-ok"
    );
}

#[cfg(unix)]
#[test]
fn work_verify_run_argv_file_hashes_invalidate_reuse() {
    let tmp = TempDir::new().unwrap();
    let root = brigade_memory::fsio::resolve(tmp.path());
    init_repo(&root);
    fs::write(root.join(".gitignore"), ".brigade/\ninput.txt\n").unwrap();
    git(&root, &["add", ".gitignore"]);
    git(&root, &["commit", "-m", "ignore input"]);
    fs::write(root.join("input.txt"), "abc").unwrap();
    let target = root.to_str().unwrap();

    let first = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "wc -c input.txt",
        "--json",
    ]);
    assert_eq!(first.status.code(), Some(0), "{}", stderr(&first));
    let first_json: Value = serde_json::from_str(&stdout(&first)).unwrap();
    let first_run_id = first_json["run_id"].as_str().unwrap().to_string();
    let hashes = first_json["argv_file_hashes"].as_object().unwrap();
    assert!(
        hashes.keys().any(|key| key.ends_with("input.txt")),
        "hashes={hashes:?}"
    );

    // Modify the ignored input file: the Git tree fingerprint is unchanged,
    // but the argv file binding changes so reuse must execute again.
    fs::write(root.join("input.txt"), "abcdef\n").unwrap();
    let second = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "wc -c input.txt",
        "--json",
    ]);
    assert_eq!(second.status.code(), Some(0), "{}", stderr(&second));
    let second_json: Value = serde_json::from_str(&stdout(&second)).unwrap();
    let second_run_id = second_json["run_id"].as_str().unwrap().to_string();
    assert_ne!(second_run_id, first_run_id);
    assert!(second_json.get("reused_from").is_none());
    assert_ne!(
        second_json["argv_file_hashes"],
        first_json["argv_file_hashes"]
    );

    // With the input unchanged, the new receipt is reused.
    let third = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "wc -c input.txt",
        "--json",
    ]);
    assert_eq!(third.status.code(), Some(0), "{}", stderr(&third));
    let third_json: Value = serde_json::from_str(&stdout(&third)).unwrap();
    assert_eq!(third_json["reused_from"], second_run_id);
}

#[cfg(unix)]
#[test]
fn work_verify_run_busy_marker_and_plain_exit_75() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let root = brigade_memory::fsio::resolve(tmp.path());
    init_repo(&root);
    let target = root.to_str().unwrap();
    let busy = root.join("busy.sh");
    fs::write(
        &busy,
        "#!/bin/sh\necho 'brigade-verify: busy' >&2\nexit 75\n",
    )
    .unwrap();
    fs::set_permissions(&busy, fs::Permissions::from_mode(0o755)).unwrap();
    let plain = root.join("plain75.sh");
    fs::write(&plain, "#!/bin/sh\necho 'ordinary failure' >&2\nexit 75\n").unwrap();
    fs::set_permissions(&plain, fs::Permissions::from_mode(0o755)).unwrap();

    let busy_out = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--argv-json",
        r#"["./busy.sh"]"#,
        "--no-reuse",
        "--json",
    ]);
    assert_eq!(busy_out.status.code(), Some(75), "{}", stderr(&busy_out));
    let busy_json: Value = serde_json::from_str(&stdout(&busy_out)).unwrap();
    assert_eq!(busy_json["status"], "busy");
    assert_eq!(busy_json["commands"][0]["status"], "busy");
    assert_eq!(busy_json["commands"][0]["exit_code"], 75);

    let plain_out = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--argv-json",
        r#"["./plain75.sh"]"#,
        "--no-reuse",
        "--json",
    ]);
    assert_eq!(plain_out.status.code(), Some(1), "{}", stderr(&plain_out));
    let plain_json: Value = serde_json::from_str(&stdout(&plain_out)).unwrap();
    assert_eq!(plain_json["status"], "failed");
    assert_eq!(plain_json["commands"][0]["status"], "failed");
    assert_eq!(plain_json["commands"][0]["exit_code"], 75);
}

fn canonical_receipt_digest_for_test(receipt: &Value) -> String {
    let mut obj = receipt.as_object().unwrap().clone();
    obj.remove("digests");
    let rendered =
        brigade_memory::pyjson::dumps(&Value::Object(obj), brigade_memory::pyjson::Style::Compact);
    brigade_verify_engine::sha256_hex(rendered.as_bytes())
}

fn hmac_sha256_for_test(key: &[u8], msg: &[u8]) -> String {
    let mut block = [0u8; 64];
    block[..key.len()].copy_from_slice(key);
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend(block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(msg);
    let inner_hex = brigade_verify_engine::sha256_hex(&inner);
    let mut inner_bytes = Vec::with_capacity(32);
    for pair in inner_hex.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(pair).unwrap();
        inner_bytes.push(u8::from_str_radix(s, 16).unwrap());
    }
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend(block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_bytes);
    brigade_verify_engine::sha256_hex(&outer)
}

#[test]
fn work_verify_run_manifest_tracked_resolution_execution_and_metadata() {
    let tmp = TempDir::new().unwrap();
    let root = brigade_memory::fsio::resolve(tmp.path());
    init_repo(&root);
    fs::write(root.join(".gitignore"), ".brigade/\n").unwrap();
    fs::create_dir_all(root.join("skills/demo")).unwrap();
    fs::write(root.join("skills/demo/SKILL.md"), "# demo skill\n").unwrap();
    fs::create_dir_all(root.join("verify/manifests")).unwrap();
    let manifest_payload = json!({
        "schema": "brigade.verify_manifest.v1",
        "schema_version": 1,
        "manifest_id": "demo-verify",
        "binding_mode": "patch_backed",
        "verifier_id": "brigade.verify.test",
        "patch_source": "worktree",
        "subject": {
            "artifact_kind": "skill",
            "artifact_id": "demo",
            "subject_path": "skills/demo/SKILL.md"
        },
        "scope_globs": ["skills/demo/**"],
        "checks": [
            {
                "check_id": "eff-1",
                "check_role": "effectiveness",
                "command": "echo manifest-ok"
            },
            {
                "check_id": "util-1",
                "check_role": "utility_guardrail",
                "command": ["echo", "guard-ok"],
                "obligation_id": "ob-guard"
            }
        ],
        "required_utility_check_ids": ["util-1"]
    });
    fs::write(
        root.join("verify/manifests/demo-verify.json"),
        serde_json::to_string_pretty(&manifest_payload).unwrap(),
    )
    .unwrap();
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "track manifest"]);
    let head = git(&root, &["rev-parse", "HEAD"]);
    git(&root, &["update-ref", "refs/remotes/origin/main", &head]);

    // Modify the subject in the worktree so changes.patch and owned_delta_sha256 are populated.
    fs::write(root.join("skills/demo/SKILL.md"), "# demo skill\nupdated\n").unwrap();

    let target = root.to_str().unwrap();
    for selector in [
        "demo-verify",
        "verify/manifests/demo-verify.json",
        "./verify/manifests/demo-verify.json",
    ] {
        let out = brigade(&[
            "work",
            "verify",
            "run",
            "--target",
            target,
            "--manifest",
            selector,
            "--json",
        ]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "selector={selector} stderr={}",
            stderr(&out)
        );
        let receipt: Value = serde_json::from_str(&stdout(&out)).unwrap();
        assert_eq!(receipt["status"], "completed");
        assert_eq!(receipt["verify_manifest_id"], "demo-verify");
        assert_eq!(receipt["required_utility_check_ids"], json!(["util-1"]));
        assert_eq!(receipt["commands"][0]["check_id"], "eff-1");
        assert_eq!(receipt["commands"][0]["check_role"], "effectiveness");
        assert_eq!(receipt["commands"][1]["check_id"], "util-1");
        assert_eq!(receipt["commands"][1]["check_role"], "utility_guardrail");
        assert_eq!(receipt["commands"][1]["obligation_id"], "ob-guard");
        assert_eq!(receipt["subject_binding"]["binding_mode"], "patch_backed");
        assert_eq!(receipt["subject_binding"]["artifact_id"], "demo");
        assert_eq!(
            receipt["subject_binding"]["manifest_binding"]["manifest_id"],
            "demo-verify"
        );
        assert_eq!(
            receipt["subject_binding"]["manifest_binding"]["base_source"],
            "default_branch"
        );
        assert_eq!(
            receipt["subject_binding"]["manifest_binding"]["source_path"],
            "verify/manifests/demo-verify.json"
        );
        assert!(
            receipt["subject_binding"]["patch_binding"]["subject_hash"]
                .as_str()
                .unwrap()
                .starts_with("sha256:")
        );
        assert!(
            receipt["subject_binding"]["producer_binding"]["owned_delta_sha256"]
                .as_str()
                .is_some()
        );
        assert_eq!(
            receipt["digests"]["receipt_sha256"].as_str().unwrap(),
            canonical_receipt_digest_for_test(&receipt)
        );
    }
}

#[test]
fn work_verify_run_manifest_errors_and_mutual_exclusion() {
    let tmp = TempDir::new().unwrap();
    let root = brigade_memory::fsio::resolve(tmp.path());
    init_repo(&root);
    let target = root.to_str().unwrap();

    // Mutual exclusion with --command and --argv-json.
    for extra in [
        &["--command", "true"][..],
        &["--argv-json", r#"["true"]"#][..],
    ] {
        let mut args = vec![
            "work",
            "verify",
            "run",
            "--target",
            target,
            "--manifest",
            "x",
        ];
        args.extend_from_slice(extra);
        let out = brigade(&args);
        assert_eq!(out.status.code(), Some(2));
        assert_eq!(
            stderr(&out),
            "error: --command, --argv-json, and --manifest are mutually exclusive\n"
        );
    }

    // Missing manifest -> exit 1 with Python message.
    let missing = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--manifest",
        "does-not-exist",
    ]);
    assert_eq!(missing.status.code(), Some(1));
    assert_eq!(
        stderr(&missing),
        "error: verify manifest not found: does-not-exist\n"
    );

    // Untracked manifest on disk -> refused (not on default branch).
    fs::create_dir_all(root.join("verify/manifests")).unwrap();
    fs::write(
        root.join("verify/manifests/untracked.json"),
        serde_json::to_string_pretty(&json!({
            "schema": "brigade.verify_manifest.v1",
            "schema_version": 1,
            "manifest_id": "untracked",
            "binding_mode": "patch_backed",
            "verifier_id": "brigade.verify.test",
            "subject": {
                "artifact_kind": "skill",
                "artifact_id": "demo",
                "subject_path": "README.md"
            },
            "checks": [{
                "check_id": "c1",
                "check_role": "effectiveness",
                "command": "true"
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let untracked = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--manifest",
        "untracked",
    ]);
    assert_eq!(untracked.status.code(), Some(2));
    assert!(
        stderr(&untracked).contains("manifest_not_on_default_branch"),
        "stderr={}",
        stderr(&untracked)
    );

    // Tracked invalid manifest payload -> exit 2 with validation details.
    fs::write(
        root.join("verify/manifests/broken.json"),
        serde_json::to_string_pretty(&json!({
            "schema": "brigade.verify_manifest.v1",
            "schema_version": 1,
            "manifest_id": "broken",
            "binding_mode": "patch_backed",
            "verifier_id": "brigade.verify.test",
            "subject": {"artifact_kind": "skill", "artifact_id": "demo"},
            "checks": []
        }))
        .unwrap(),
    )
    .unwrap();
    git(&root, &["add", "verify/manifests/broken.json"]);
    git(&root, &["commit", "-q", "-m", "add invalid manifest"]);
    let head = git(&root, &["rev-parse", "HEAD"]);
    git(&root, &["update-ref", "refs/remotes/origin/main", &head]);
    let invalid = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--manifest",
        "broken",
    ]);
    assert_eq!(invalid.status.code(), Some(2));
    assert!(
        stderr(&invalid).contains("subject.subject_path is required")
            && stderr(&invalid).contains("checks must be a non-empty array"),
        "stderr={}",
        stderr(&invalid)
    );
}

#[test]
fn work_verify_run_executed_and_reused_lifecycle_sidecars_and_digests() {
    let tmp = TempDir::new().unwrap();
    let root = brigade_memory::fsio::resolve(tmp.path());
    init_repo(&root);
    fs::write(root.join("src.py"), "value = 2\n# modified-for-patch\n").unwrap();
    let target = root.to_str().unwrap();

    // First run executes.
    let first = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "echo hello-lifecycle",
        "--json",
    ]);
    assert_eq!(first.status.code(), Some(0), "{}", stderr(&first));
    let first_receipt: Value = serde_json::from_str(&stdout(&first)).unwrap();
    let first_dir = PathBuf::from(first_receipt["path"].as_str().unwrap());

    // changes.patch and matching changes_patch_sha256.
    let patch_bytes = fs::read(first_dir.join("changes.patch")).unwrap();
    assert!(
        String::from_utf8_lossy(&patch_bytes).contains("modified-for-patch"),
        "patch={}",
        String::from_utf8_lossy(&patch_bytes)
    );
    assert_eq!(
        first_receipt["changes_patch_sha256"].as_str().unwrap(),
        brigade_verify_engine::sha256_hex(&patch_bytes)
    );

    // summary.md exists with expected structure.
    let summary = fs::read_to_string(first_dir.join("summary.md")).unwrap();
    assert!(summary.starts_with("# Brigade Work Verification\n"));
    assert!(summary.contains("- Baseline commit: `"));
    assert!(summary.contains("- Tree fingerprint: `"));
    assert!(summary.contains("- Patch hash: `"));
    assert!(summary.contains("## Commands\n"));
    assert!(summary.contains("## Evidence\n"));

    // Digests: algorithm, sorted relative log hashes, canonical receipt_sha256.
    assert_eq!(first_receipt["digests"]["algorithm"], "sha256");
    let logs = first_receipt["digests"]["logs"].as_object().unwrap();
    let keys: Vec<&String> = logs.keys().collect();
    assert_eq!(keys, vec!["command-1-stderr.log", "command-1-stdout.log"]);
    assert_eq!(
        logs["command-1-stdout.log"].as_str().unwrap(),
        brigade_verify_engine::sha256_hex(
            &fs::read(first_dir.join("command-1-stdout.log")).unwrap()
        )
    );
    assert_eq!(
        first_receipt["digests"]["receipt_sha256"].as_str().unwrap(),
        canonical_receipt_digest_for_test(&first_receipt)
    );

    // Second run reuses the first receipt and still writes summary, patch, and digests.
    let second = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "echo hello-lifecycle",
        "--json",
    ]);
    assert_eq!(second.status.code(), Some(0), "{}", stderr(&second));
    let second_receipt: Value = serde_json::from_str(&stdout(&second)).unwrap();
    assert_eq!(second_receipt["reused_from"], first_receipt["run_id"]);
    let second_dir = PathBuf::from(second_receipt["path"].as_str().unwrap());
    assert!(second_dir.join("changes.patch").is_file());
    assert!(second_dir.join("summary.md").is_file());
    assert_eq!(second_receipt["digests"]["algorithm"], "sha256");
    assert_eq!(second_receipt["digests"]["logs"], json!({}));
    assert_eq!(
        second_receipt["digests"]["receipt_sha256"]
            .as_str()
            .unwrap(),
        canonical_receipt_digest_for_test(&second_receipt)
    );
    assert_eq!(
        second_receipt["changes_patch_sha256"],
        first_receipt["changes_patch_sha256"]
    );
}

#[cfg(unix)]
#[test]
fn work_verify_run_signing_key_stamps_verifiable_signature_and_fail_closed() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let root = brigade_memory::fsio::resolve(tmp.path());
    init_repo(&root);

    let key_hex = "01".repeat(32);
    let key_bytes = vec![0x01u8; 32];
    let expected_key_id = brigade_verify_engine::sha256_hex(&key_bytes)[..8].to_string();
    let key_path = root.join(".brigade/receipt-signing-key");
    fs::create_dir_all(key_path.parent().unwrap()).unwrap();
    fs::write(&key_path, format!("{key_hex}\n")).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    let target = root.to_str().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_brigade"))
        .env_remove("BRIGADE_RECEIPT_SIGNING_KEY_FILE")
        .args([
            "work",
            "verify",
            "run",
            "--target",
            target,
            "--command",
            "echo signed-ok",
            "--no-reuse",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let receipt: Value = serde_json::from_str(&stdout(&out)).unwrap();
    let digest = receipt["digests"]["receipt_sha256"].as_str().unwrap();
    assert_eq!(digest, canonical_receipt_digest_for_test(&receipt));
    assert_eq!(receipt["digests"]["key_id"], expected_key_id);
    assert_eq!(
        receipt["digests"]["signature"].as_str().unwrap(),
        hmac_sha256_for_test(&key_bytes, digest.as_bytes())
    );
    assert_eq!(receipt["digests"]["workspace_key_id"], expected_key_id);
    let ws_msg = format!("brigade.work-verify.v1\n{digest}");
    assert_eq!(
        receipt["digests"]["workspace_signature"].as_str().unwrap(),
        hmac_sha256_for_test(&key_bytes, ws_msg.as_bytes())
    );

    // Malformed signing key -> fail closed (digests removed rather than writing wrong digests).
    fs::write(&key_path, "not-valid-hex\n").unwrap();
    let bad = Command::new(env!("CARGO_BIN_EXE_brigade"))
        .env_remove("BRIGADE_RECEIPT_SIGNING_KEY_FILE")
        .args([
            "work",
            "verify",
            "run",
            "--target",
            target,
            "--command",
            "echo bad-key",
            "--no-reuse",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(0), "{}", stderr(&bad));
    let bad_receipt: Value = serde_json::from_str(&stdout(&bad)).unwrap();
    assert!(
        bad_receipt.get("digests").is_none(),
        "expected digests removed on signing error: {bad_receipt}"
    );
}

#[test]
fn work_verify_run_retention_archive_failure_symlink_and_overlap_safety() {
    let tmp = TempDir::new().unwrap();
    let root = brigade_memory::fsio::resolve(tmp.path());
    init_repo(&root);

    fs::create_dir_all(root.join(".brigade")).unwrap();
    fs::write(
        root.join(".brigade/config.json"),
        serde_json::to_string_pretty(&json!({
            "version": 1,
            "depth": "repo",
            "harnesses": ["claude"],
            "owner": "claude",
            "includes": [],
            "verify_runs_keep": 2,
            "verify_archive_enabled": true,
            "verify_archive_dir": ".brigade/work/verify-archive"
        }))
        .unwrap(),
    )
    .unwrap();

    let target = root.to_str().unwrap();
    let mut run_ids = Vec::new();
    for idx in 0..4 {
        let out = brigade(&[
            "work",
            "verify",
            "run",
            "--target",
            target,
            "--command",
            &format!("echo run-{idx}"),
            "--no-reuse",
            "--json",
        ]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let receipt: Value = serde_json::from_str(&stdout(&out)).unwrap();
        run_ids.push(receipt["run_id"].as_str().unwrap().to_string());
        std::thread::sleep(std::time::Duration::from_millis(5));
    }

    let runs_root = root.join(".brigade/work/verify-runs");
    let archive_root = root.join(".brigade/work/verify-archive");
    let remaining: Vec<String> = fs::read_dir(&runs_root)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(remaining.len(), 2, "remaining={remaining:?}");

    let index_text = fs::read_to_string(archive_root.join("index.jsonl")).unwrap();
    let index_entries: Vec<Value> = index_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(index_entries.len(), 2);
    for entry in &index_entries {
        assert_eq!(entry["schema"], "brigade.verify_archive_index.v1");
        assert_eq!(entry["schema_version"], 1);
        assert_eq!(entry["already_archived"], false);
        let archived_id = entry["run_id"].as_str().unwrap();
        assert!(
            archive_root
                .join(archived_id)
                .join("receipt.json")
                .is_file()
        );
    }

    // Archive failure safety: plant a conflicting destination for the oldest remaining run.
    let mut sorted_remaining = remaining.clone();
    sorted_remaining.sort();
    let conflict_id = sorted_remaining[0].clone();
    let conflict_dest = archive_root.join(&conflict_id);
    fs::create_dir_all(&conflict_dest).unwrap();
    fs::write(conflict_dest.join("receipt.json"), "{\"conflict\":true}\n").unwrap();

    // Also test symlink safety on Unix: symlinked run dir must be ignored, not deleted.
    #[cfg(unix)]
    let symlink_target = {
        let outside = tmp.path().join("outside-dir");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), "keep").unwrap();
        std::os::unix::fs::symlink(&outside, runs_root.join("00000000-000000-symlink")).unwrap();
        outside
    };

    let extra = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "echo run-conflict",
        "--no-reuse",
        "--json",
    ]);
    assert_eq!(extra.status.code(), Some(0), "{}", stderr(&extra));
    // Conflict run must NOT have been deleted when archival failed.
    assert!(
        runs_root.join(&conflict_id).is_dir(),
        "stale run was deleted despite archival conflict"
    );
    #[cfg(unix)]
    {
        assert!(symlink_target.join("keep.txt").is_file());
        assert!(fs::symlink_metadata(runs_root.join("00000000-000000-symlink")).is_ok());
    }

    // Overlap safety: overlapping archive_dir must safely skip pruning without deleting runs.
    fs::write(
        root.join(".brigade/config.json"),
        serde_json::to_string_pretty(&json!({
            "version": 1,
            "depth": "repo",
            "harnesses": ["claude"],
            "owner": "claude",
            "includes": [],
            "verify_runs_keep": 1,
            "verify_archive_enabled": true,
            "verify_archive_dir": ".brigade/work/verify-runs/nested"
        }))
        .unwrap(),
    )
    .unwrap();
    let before_overlap = fs::read_dir(&runs_root).unwrap().count();
    let overlap = brigade(&[
        "work",
        "verify",
        "run",
        "--target",
        target,
        "--command",
        "echo overlap",
        "--no-reuse",
        "--json",
    ]);
    assert_eq!(overlap.status.code(), Some(0), "{}", stderr(&overlap));
    let after_overlap = fs::read_dir(&runs_root).unwrap().count();
    assert_eq!(
        after_overlap,
        before_overlap + 1,
        "overlapping archive root should refuse to prune"
    );
}

#[test]
fn work_verify_run_manifest_verifier_session_env_parity() {
    let tmp = TempDir::new().unwrap();
    let root = brigade_memory::fsio::resolve(tmp.path());
    init_repo(&root);
    fs::create_dir_all(root.join("verify/manifests")).unwrap();
    fs::write(
        root.join("verify/manifests/demo-verify.json"),
        serde_json::to_string_pretty(&json!({
            "schema": "brigade.verify_manifest.v1",
            "schema_version": 1,
            "manifest_id": "demo-verify",
            "binding_mode": "patch_backed",
            "verifier_id": "brigade.verify.test",
            "patch_source": "worktree",
            "subject": {
                "artifact_kind": "skill",
                "artifact_id": "demo",
                "subject_path": "src.py"
            },
            "checks": [{
                "check_id": "eff-1",
                "check_role": "effectiveness",
                "command": "echo session-ok"
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "track manifest"]);
    let head = git(&root, &["rev-parse", "HEAD"]);
    git(&root, &["update-ref", "refs/remotes/origin/main", &head]);
    let target = root.to_str().unwrap();

    let run_with_env = |extra: &[(&str, &str)]| -> Value {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_brigade"));
        for key in [
            "BRIGADE_CLAUDE_SESSION",
            "BRIGADE_VERIFY_SESSION_ID",
            "CLAUDE_CODE_SESSION_ID",
            "BRIGADE_AGENT_SESSION",
            "BRIGADE_RUN_ID",
        ] {
            cmd.env_remove(key);
        }
        for (key, value) in extra {
            cmd.env(key, value);
        }
        let out = cmd
            .args([
                "work",
                "verify",
                "run",
                "--target",
                target,
                "--manifest",
                "demo-verify",
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        serde_json::from_str(&stdout(&out)).unwrap()
    };

    let explicit = run_with_env(&[("BRIGADE_CLAUDE_SESSION", "0123456789abcdef")]);
    assert_eq!(
        explicit["subject_binding"]["verifier_identity"]["session_id"],
        "0123456789abcdef"
    );

    let expected_native =
        &brigade_verify_engine::sha256_hex(br#"{"claude_session_id":"native-session-1"}"#)[..16];
    let native = run_with_env(&[("CLAUDE_CODE_SESSION_ID", "native-session-1")]);
    assert_eq!(
        native["subject_binding"]["verifier_identity"]["session_id"],
        expected_native
    );
}
