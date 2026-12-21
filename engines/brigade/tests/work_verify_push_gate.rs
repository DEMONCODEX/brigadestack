//! Integration tests for `brigade work verify push-gate`.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade")
}

fn git(dir: &Path, args: &[&str]) -> Output {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Test User")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test User")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("git should run");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn init_repo(dir: &Path) -> String {
    git(dir, &["init", "-b", "main"]);
    fs::write(dir.join("README.md"), "hello\n").unwrap();
    git(dir, &["add", "README.md"]);
    git(dir, &["commit", "-m", "init"]);
    String::from_utf8(git(dir, &["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string()
}

#[cfg(unix)]
fn write_executable(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn run_brigade(
    args: &[&str],
    cwd: Option<&Path>,
    path_prefix: Option<&Path>,
    stdin_data: Option<&str>,
) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    if let Some(prefix) = path_prefix {
        let base = std::env::var("PATH").unwrap_or_default();
        cmd.env("PATH", format!("{}:{base}", prefix.display()));
    }
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("brigade should spawn");
    if let Some(data) = stdin_data {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(data.as_bytes())
            .unwrap();
    }
    child.wait_with_output().expect("brigade should exit")
}

#[test]
fn push_gate_validation_and_non_git_errors() {
    let tmp = TempDir::new().unwrap();
    let non_git = tmp.path().to_str().unwrap();

    // Non-git target -> exit 1
    for sub in ["status", "install", "uninstall", "report", "prune"] {
        let out = run_brigade(
            &["work", "verify", "push-gate", sub, "--target", non_git],
            None,
            None,
            None,
        );
        assert_eq!(out.status.code(), Some(1), "sub={sub}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("a Git worktree is required"),
            "sub={sub} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Invalid --mode -> exit 2
    let out = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "install",
            "--target",
            non_git,
            "--mode",
            "bogus",
        ],
        None,
        None,
        None,
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("expected mode warn, enforce, or off"));

    // --block-only with --mode -> exit 2
    let out = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "install",
            "--target",
            non_git,
            "--block-only",
            "--mode",
            "warn",
        ],
        None,
        None,
        None,
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--block-only cannot be used with --mode")
    );

    // --dry-run / --confirm-insert without --block-only -> exit 2
    for flag in ["--dry-run", "--confirm-insert"] {
        let out = run_brigade(
            &[
                "work",
                "verify",
                "push-gate",
                "install",
                "--target",
                non_git,
                flag,
            ],
            None,
            None,
            None,
        );
        assert_eq!(out.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .contains("--dry-run and --confirm-insert require --block-only")
        );
    }

    // Invalid --since -> exit 2
    let out = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "report",
            "--target",
            non_git,
            "--since",
            "2026-13-99",
        ],
        None,
        None,
        None,
    );
    assert_eq!(out.status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn push_gate_install_status_enforce_and_uninstall_lifecycle() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_repo(&repo);
    let target = repo.to_str().unwrap();

    // Fake PATH with brigade + real timeout
    let fake_bin = tmp.path().join("bin");
    fs::create_dir(&fake_bin).unwrap();
    write_executable(&fake_bin.join("brigade"), "#!/usr/bin/env bash\nexit 0\n");

    // 1. Initial status is off and not wired.
    let out = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "status",
            "--target",
            target,
            "--json",
        ],
        None,
        Some(&fake_bin),
        None,
    );
    assert_eq!(out.status.code(), Some(0));
    let st: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(st["mode"], "off");
    assert_eq!(st["wired"], false);
    assert_eq!(st["hook_exists"], false);

    // 2. Install default (warn) creates minimal hook.
    let out = run_brigade(
        &["work", "verify", "push-gate", "install", "--target", target],
        None,
        Some(&fake_bin),
        None,
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hook = repo.join(".git/hooks/pre-push");
    assert!(hook.is_file());

    let out = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "status",
            "--target",
            target,
            "--json",
        ],
        None,
        Some(&fake_bin),
        None,
    );
    assert_eq!(out.status.code(), Some(0));
    let st: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(st["mode"], "warn");
    assert_eq!(st["wired"], true);
    assert_eq!(st["hook_verified"], true);
    assert_eq!(st["hook_version"], 2);
    assert_eq!(st["current"], true);
    assert_eq!(st["will_run"], true);

    // 3. Install --mode enforce succeeds when brigade + timeout are on PATH.
    let out = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "install",
            "--target",
            target,
            "--mode",
            "enforce",
        ],
        None,
        Some(&fake_bin),
        None,
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "status",
            "--target",
            target,
            "--json",
        ],
        None,
        Some(&fake_bin),
        None,
    );
    let st: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(st["mode"], "enforce");
    assert_eq!(st["enforce_effective"], true);

    // 4. Uninstall unsets config and removes minimal hook.
    let out = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "uninstall",
            "--target",
            target,
        ],
        None,
        Some(&fake_bin),
        None,
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("mode unset"));
    assert!(
        !hook.exists(),
        "minimal hook should be removed on uninstall"
    );
}

#[cfg(unix)]
#[test]
fn push_gate_block_only_insert_dry_run_update_and_guards() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_repo(&repo);
    let target = repo.to_str().unwrap();
    let hook = repo.join(".git/hooks/pre-push");

    // 1. Non-bash shebang rejected.
    write_executable(&hook, "#!/bin/sh\nSTDIN_REFS=\"$(cat)\"\nexit 0\n");
    let out = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "install",
            "--target",
            target,
            "--block-only",
            "--confirm-insert",
        ],
        None,
        None,
        None,
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Bash interpreter line"));

    // 2. Bash hook without block: refused without --confirm-insert.
    let custom_hook = "#!/usr/bin/env bash\nset -euo pipefail\nSTDIN_REFS=\"$(cat)\"\necho custom-check\nexit 0\n";
    write_executable(&hook, custom_hook);
    let out = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "install",
            "--target",
            target,
            "--block-only",
        ],
        None,
        None,
        None,
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--confirm-insert"));

    // 3. --block-only --dry-run previews unified diff without modifying hook.
    let out = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "install",
            "--target",
            target,
            "--block-only",
            "--dry-run",
        ],
        None,
        None,
        None,
    );
    assert_eq!(out.status.code(), Some(0));
    let diff = String::from_utf8_lossy(&out.stdout);
    assert!(diff.contains("--- pre-push (before)"), "diff={diff}");
    assert!(diff.contains("+++ pre-push (after)"), "diff={diff}");
    assert!(
        diff.contains("+# BEGIN Brigade push gate v2"),
        "diff={diff}"
    );
    assert_eq!(fs::read_to_string(&hook).unwrap(), custom_hook);

    // 4. --block-only --confirm-insert inserts v2 block, creates backup, preserves custom content.
    let out = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "install",
            "--target",
            target,
            "--block-only",
            "--confirm-insert",
        ],
        None,
        None,
        None,
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("Restore the previous hook with: cp -p --")
    );
    let updated = fs::read_to_string(&hook).unwrap();
    assert!(updated.contains("# BEGIN Brigade push gate v2"));
    assert!(updated.contains("echo custom-check"));

    // 5. Re-running --block-only reports already current.
    let out = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "install",
            "--target",
            target,
            "--block-only",
        ],
        None,
        None,
        None,
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("already current"));

    // 6. Updating v1 block replaces it with v2.
    let v1_hook = "#!/usr/bin/env bash\nSTDIN_REFS=\"$(cat)\"\n# BEGIN Brigade push gate v1\nprintf '%s' \"$STDIN_REFS\" | brigade work verify push-gate run\n# END Brigade push gate v1\necho keep-me\n";
    write_executable(&hook, v1_hook);
    let out = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "install",
            "--target",
            target,
            "--block-only",
        ],
        None,
        None,
        None,
    );
    assert_eq!(out.status.code(), Some(0));
    let replaced = fs::read_to_string(&hook).unwrap();
    assert!(replaced.contains("# BEGIN Brigade push gate v2"));
    assert!(!replaced.contains("# BEGIN Brigade push gate v1"));
    assert!(replaced.contains("echo keep-me"));

    // 7. Uninstall preserves custom non-minimal hook.
    let out = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "uninstall",
            "--target",
            target,
        ],
        None,
        None,
        None,
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(
        hook.is_file(),
        "custom hook must not be deleted on uninstall"
    );
}

#[test]
fn push_gate_report_aggregates_since_text_and_json() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_repo(&repo);
    let target = repo.to_str().unwrap();

    // Populate clone-local telemetry log.
    let log_dir = repo.join(".git/brigade");
    fs::create_dir_all(&log_dir).unwrap();
    let rows = [
        json!({"schema":"brigade.push_gate.v1","time":"2026-12-18T10:00:00+00:00","result":"ok","would_block":false,"duration_ms":15}),
        json!({"schema":"brigade.push_gate.v1","time":"2026-12-20T10:00:00+00:00","result":"missing_receipt","would_block":true,"blocked":true,"duration_ms":40}),
        json!({"schema":"brigade.push_gate.v1","time":"2026-12-20T11:00:00+00:00","result":"gate_error","would_block":false,"blocked":false,"duration_ms":21}),
    ];
    let body = rows
        .iter()
        .map(|r| serde_json::to_string(r).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(log_dir.join("push-gate.jsonl"), body).unwrap();

    let out = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "report",
            "--target",
            target,
            "--since",
            "2026-12-20",
            "--json",
        ],
        None,
        None,
        None,
    );
    assert_eq!(out.status.code(), Some(0));
    let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rep["total"], 2);
    assert_eq!(rep["would_block"], 1);
    assert_eq!(rep["blocked"], 1);
    assert_eq!(rep["gate_errors"], 1);
    assert_eq!(rep["median_ms"], 30.5);
    assert_eq!(rep["p95_ms"], 40);
    assert!(rep["days"].get("2026-12-18").is_none());
    assert!(rep["days"].get("2026-12-20").is_some());

    let out_text = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "report",
            "--target",
            target,
            "--since",
            "2026-12-20",
        ],
        None,
        None,
        None,
    );
    assert_eq!(out_text.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out_text.stdout);
    assert!(
        text.contains("Total  gate_error=1, missing_receipt=1 | would block 50.0%"),
        "text={text}"
    );
    assert!(
        text.contains("2026-12-20  gate_error=1, missing_receipt=1"),
        "text={text}"
    );
}

#[cfg(unix)]
#[test]
fn push_gate_run_v1_and_v2_decisions_and_logging() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    let base_head = init_repo(&repo);
    git(
        &repo,
        &[
            "remote",
            "add",
            "origin",
            &repo.join("unused-remote").display().to_string(),
        ],
    );

    // Configure required verify policy + script on origin/main.
    fs::create_dir_all(repo.join("verify")).unwrap();
    fs::write(
        repo.join("verify/required-check.json"),
        r#"{
  "schema": "brigade.verify_required_check.v1",
  "argv_prefix": ["./scripts/verify-focused", "--"],
  "needs_arguments": true,
  "needs_passed_tests": true,
  "needs_plan_coverage": false
}"#,
    )
    .unwrap();
    fs::create_dir_all(repo.join("scripts")).unwrap();
    write_executable(
        &repo.join("scripts/verify-focused"),
        "#!/bin/sh\necho '1 passed in 0.01s'\n",
    );
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "configure verify policy"]);
    let policy_head = String::from_utf8(git(&repo, &["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();
    git(
        &repo,
        &["update-ref", "refs/remotes/origin/main", &policy_head],
    );
    git(
        &repo,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
        ],
    );

    // Create feature branch with a change so it needs a receipt.
    git(&repo, &["checkout", "-b", "feat/demo"]);
    fs::write(repo.join("app.txt"), "change\n").unwrap();
    git(&repo, &["add", "app.txt"]);
    git(&repo, &["commit", "-m", "feat change"]);
    let feat_head = String::from_utf8(git(&repo, &["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_string();

    let stdin_line = format!(
        "refs/heads/feat/demo {feat_head} refs/heads/feat/demo 0000000000000000000000000000000000000000\n"
    );

    // 1. off mode -> silent exit 0
    let out = run_brigade(
        &["work", "verify", "push-gate", "run", "--hook-v2"],
        Some(&repo),
        None,
        Some(&stdin_line),
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());

    // 2. warn mode -> exit 0, advisory stderr, logged with would_block=true
    git(&repo, &["config", "--local", "brigade.pushGate", "warn"]);
    let out = run_brigade(
        &["work", "verify", "push-gate", "run", "--hook-v2"],
        Some(&repo),
        None,
        Some(&stdin_line),
    );
    assert_eq!(out.status.code(), Some(0));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("missing_receipt"), "stderr={err}");

    // 3. enforce mode with v1 hook (no --hook-v2) -> does NOT block, emits v1 notice
    git(&repo, &["config", "--local", "brigade.pushGate", "enforce"]);
    let out = run_brigade(
        &["work", "verify", "push-gate", "run"],
        Some(&repo),
        None,
        Some(&stdin_line),
    );
    assert_eq!(out.status.code(), Some(0));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("hook block is version 1"), "stderr={err}");

    // 4. enforce mode with v2 hook (--hook-v2) -> blocks with exit 3
    let out = run_brigade(
        &["work", "verify", "push-gate", "run", "--hook-v2"],
        Some(&repo),
        None,
        Some(&stdin_line),
    );
    assert_eq!(out.status.code(), Some(3));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("missing_receipt"), "stderr={err}");

    // 5. Run verification to produce an eligible receipt, then v2 enforce passes with exit 0!
    let run_out = run_brigade(
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--argv-json",
            r#"["./scripts/verify-focused", "--", "tests/test_a.py"]"#,
        ],
        None,
        None,
        None,
    );
    assert_eq!(
        run_out.status.code(),
        Some(0),
        "verify run failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let out = run_brigade(
        &["work", "verify", "push-gate", "run", "--hook-v2"],
        Some(&repo),
        None,
        Some(&stdin_line),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Verify telemetry log captured all 4 active invocations (warn, v1 enforce, v2 blocked, v2 ok).
    let rep_out = run_brigade(
        &[
            "work",
            "verify",
            "push-gate",
            "report",
            "--target",
            repo.to_str().unwrap(),
            "--json",
        ],
        None,
        None,
        None,
    );
    assert_eq!(rep_out.status.code(), Some(0));
    let rep: Value = serde_json::from_slice(&rep_out.stdout).unwrap();
    assert_eq!(rep["total"], 4);
    assert_eq!(rep["blocked"], 1);
    assert_eq!(rep["results"]["ok"], 1);
    let _ = base_head;
}

#[test]
fn push_gate_prune_empty_and_config_limit() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_repo(&repo);
    let target = repo.to_str().unwrap();

    // Empty repo -> pruned 0, remaining 0.
    let out = run_brigade(
        &["work", "verify", "push-gate", "prune", "--target", target],
        None,
        None,
        None,
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .contains("Pruned 0 local verify run(s). Local receipts remaining: 0.")
    );

    // verify_runs_keep > 128 -> exit 1 with actionable message.
    fs::create_dir_all(repo.join(".brigade")).unwrap();
    fs::write(
        repo.join(".brigade/config.json"),
        r#"{"version": 1, "depth": "repo", "harnesses": [], "includes": [], "verify_runs_keep": 500}"#,
    )
    .unwrap();
    let out = run_brigade(
        &["work", "verify", "push-gate", "prune", "--target", target],
        None,
        None,
        None,
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("at most 128"));
}

#[test]
fn push_gate_respects_git_config_global_hooks_path() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_repo(&repo);
    let custom_hooks = dir.path().join("custom-hooks");
    fs::create_dir_all(&custom_hooks).unwrap();
    let global_cfg = dir.path().join("gitconfig");
    fs::write(
        &global_cfg,
        format!("[core]\n\thooksPath = {}\n", custom_hooks.display()),
    )
    .unwrap();

    let mut cmd = Command::new(bin());
    cmd.args([
        "work",
        "verify",
        "push-gate",
        "status",
        "--target",
        repo.to_str().unwrap(),
        "--json",
    ])
    .env("GIT_CONFIG_GLOBAL", &global_cfg)
    .env("GIT_CONFIG_NOSYSTEM", "1");
    let out = cmd.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        payload["hook_path"].as_str().unwrap(),
        custom_hooks.join("pre-push").to_str().unwrap()
    );
}
