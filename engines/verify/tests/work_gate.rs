//! Work-verify cutover: end-to-end coverage through the real
//! `brigade-verify` binary.
//!
//! These tests restore the integration coverage the Python planner tests used
//! to provide: a multi-token `argv_prefix` with a short non-matching command,
//! and the `miseledger-export-*.jsonl` glob exclusion in the working-tree
//! fingerprint. They run on Windows and Linux; the glob test needs a shell
//! only through Git, which both platforms have.

use std::path::Path;
use std::process::{Command, Stdio};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_brigade-verify")
}

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn git_text(root: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?} failed");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn write(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, text).unwrap();
}

fn commit_all(root: &Path, message: &str) -> String {
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", message]);
    git_text(root, &["rev-parse", "HEAD"])
}

fn init_repo(root: &Path) -> String {
    std::fs::create_dir_all(root).unwrap();
    git(root, &["init", "-q", "-b", "main", "."]);
    git(root, &["config", "user.email", "test@example.com"]);
    git(root, &["config", "user.name", "Work Gate Test"]);
    git(root, &["config", "commit.gpgsign", "false"]);
    write(root, "README.md", "hi\n");
    let head = commit_all(root, "base");
    // A self-remote plus a pinned tip ref stand in for a fetched origin/main.
    git(root, &["remote", "add", "origin", root.to_str().unwrap()]);
    git(root, &["update-ref", "refs/remotes/origin/main", &head]);
    head
}

fn run(args: &[&str], root: &Path, stdin: Option<&str>) -> (i32, String, String) {
    let mut command = Command::new(binary());
    command
        .args(args)
        .current_dir(root)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    if let Some(text) = stdin {
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
    }
    let output = child.wait_with_output().unwrap();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn worktree_required_plan_keeps_glob_pathspec_exclusion() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    init_repo(root);
    write(
        root,
        "scripts/planner.py",
        "import argparse, json\nparser = argparse.ArgumentParser()\nparser.add_argument('--output')\nargs = parser.parse_args()\njson.dump({'mode': 'full', 'selected': {}, 'full_triggers': []}, open(args.output, 'w'))\n",
    );
    write(
        root,
        "verify/required-tests.json",
        r#"{"schema":"brigade.verify_required_config.v1","planner_files":["scripts/planner.py"],"planner_argv":["{python}","{planner_dir}/scripts/planner.py","--output","{output}"],"mode_key":"mode","selected_key":"selected","run_argv":["./scripts/verify-focused","--","{tests}"]}"#,
    );
    commit_all(root, "configure planner");
    git(root, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    let head = git_text(root, &["rev-parse", "HEAD"]);
    let head_tree = git_text(root, &["rev-parse", "HEAD^{tree}"]);
    // Generated evidence outside the committed tree must not change the
    // worktree fingerprint; this path is excluded by a `:(glob)` pathspec.
    write(root, ".brigade/work/miseledger-export-run.jsonl", "{}\n");
    let (computed, _) = brigade_verify_engine::worktree_tree(
        root,
        &brigade_verify_engine::work_plan::planner_env(),
        None,
    )
    .unwrap();
    assert_eq!(computed, head_tree, "direct library tree");
    let (code, stdout, stderr) = run(
        &["gate", "work", "required", "--root", ".", "--worktree"],
        root,
        None,
    );
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    let payload: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(payload["head_sha"], head);
    assert_eq!(payload["tree_id"], head_tree);
    assert_eq!(payload["covers_worktree"], true);
}

#[test]
fn stamp_handles_short_commands_with_a_multi_token_prefix() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    init_repo(root);
    write(
        root,
        "verify/required-check.json",
        r#"{"schema":"brigade.verify_required_check.v1","argv_prefix":["focused","--"],"needs_arguments":true,"needs_passed_tests":true,"needs_plan_coverage":true}"#,
    );
    commit_all(root, "declare");
    git(root, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    let tree = git_text(root, &["rev-parse", "HEAD^{tree}"]);
    let receipt = serde_json::json!({
        "status": "completed",
        "tree_stable": true,
        "tree_fingerprint": tree,
        "commands": [
            {"argv": ["true"], "status": "completed", "exit_code": 0},
            {"argv": ["focused", "--", "tests/test_sample.py"], "status": "completed", "exit_code": 0, "test_outcomes": {"passed": 1, "failed": 0, "errors": 0, "no_tests_ran": false}}
        ]
    });
    let (code, stdout, stderr) = run(
        &["gate", "work", "stamp", "--root", ".", "--receipt", "-"],
        root,
        Some(&receipt.to_string()),
    );
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    let stamp: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(stamp["eligible"], true, "{stamp}");
    assert_eq!(stamp["reason"], "passed_required_check");
}
