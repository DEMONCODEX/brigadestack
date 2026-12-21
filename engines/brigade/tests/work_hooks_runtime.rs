//! Integration tests for the Rust Claude work-loop hook runtime
//! (`SessionStart`, `UserPromptSubmit`, `Stop`) and residual `NotPorted` events.
//!
//! All tests use isolated temporary HOMEs and temporary targets; real operator
//! home directories and credentials are never touched.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use brigade_cli::hooks::envelope::{
    DOCTOR_POINTER, MAX_HOOK_STDIN_BYTES, render_additional_context,
};
use brigade_cli::hooks::package::PACKAGE_REF;
use brigade_cli::hooks::state::{session_fingerprint, state_filename};
use serde_json::{Value, json};
use tempfile::TempDir;

fn brigade_bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade")
}

fn brigade_hook_bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade-hook")
}

fn isolated_cmd(bin: &str, home: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env("HOME", home)
        .env("USERPROFILE", home)
        .env("BRIGADE_HOME", home.join(".brigade"))
        .env("CLAUDE_CONFIG_DIR", home.join(".claude"))
        .env_remove("BRIGADE_RECALL_AUDIENCE")
        .env_remove("CLAUDE_CODE_REMOTE")
        .env_remove("BRIGADE_WORK_MODE")
        .env_remove("BRIGADE_HOOK_PIN_TARGET")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null");
    cmd
}

fn run_hook_with_stdin(
    bin: &str,
    home: &Path,
    args: &[&str],
    stdin_bytes: &[u8],
    extra_env: &[(&str, &str)],
) -> Output {
    let mut cmd = isolated_cmd(bin, home);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn hook binary");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
    }
    child.wait_with_output().expect("wait hook binary")
}

fn parse_single_json_stdout(output: &Output) -> Value {
    assert_eq!(
        output.status.code(),
        Some(0),
        "expected exit 0, got {:?}; stderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "expected exactly one JSON line on stdout, got: {stdout:?}"
    );
    serde_json::from_str(lines[0]).unwrap_or_else(|err| {
        panic!("stdout is not valid JSON ({err}): {stdout:?}");
    })
}

fn write_workspace_config(target: &Path, depth: &str, harnesses: &[&str], work_mode: &str) {
    let brigade_dir = target.join(".brigade");
    fs::create_dir_all(&brigade_dir).unwrap();
    let cfg = json!({
        "version": 1,
        "depth": depth,
        "harnesses": harnesses,
        "includes": [],
        "work": { "mode": work_mode }
    });
    fs::write(
        brigade_dir.join("config.json"),
        serde_json::to_string_pretty(&cfg).unwrap(),
    )
    .unwrap();
}

fn write_memory_card(workspace: &Path, slug: &str, title: &str, tags: &[&str], body: &str) {
    let dir = workspace.join("memory").join("cards");
    fs::create_dir_all(&dir).unwrap();
    let tags_yaml: Vec<String> = tags.iter().map(|t| format!("\"{t}\"")).collect();
    let content = format!(
        "---\nid: {slug}\ntitle: {title}\ntags: [{}]\n---\n\n{body}\n",
        tags_yaml.join(", ")
    );
    fs::write(dir.join(format!("{slug}.md")), content).unwrap();
}

fn opt_in_local_recall(home: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(home, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let output = isolated_cmd(brigade_bin(), home)
        .args([
            "work",
            "hooks",
            "install",
            "--scope",
            "user",
            "--recall-audience",
            "local",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "local recall opt-in failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn write_session_state_file(target: &Path, session_id: &str, payload: &Value) {
    let sessions_dir = target
        .join(".brigade")
        .join("work")
        .join("claude-hooks")
        .join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();
    let name = state_filename(session_id).unwrap();
    fs::write(
        sessions_dir.join(name),
        serde_json::to_string_pretty(payload).unwrap(),
    )
    .unwrap();
}

#[test]
fn package_mismatch_exits_zero_with_no_stdout() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    for (bin, prefix) in [
        (brigade_hook_bin(), vec![]),
        (brigade_bin(), vec!["work", "hook-run"]),
    ] {
        for event in ["SessionStart", "UserPromptSubmit", "Stop"] {
            let mut args = prefix.clone();
            args.extend_from_slice(&["--event", event, "--package", "other-pkg@0.1.0"]);
            let out = run_hook_with_stdin(bin, &home, &args, b"{}", &[]);
            assert_eq!(out.status.code(), Some(0));
            assert!(
                out.stdout.is_empty(),
                "package mismatch must be silent like Python, got {:?}",
                String::from_utf8_lossy(&out.stdout)
            );
        }
    }
}

#[test]
fn unported_events_remain_explicit_not_ported_exit_three() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let residual = [
        "PostModelSwitch",
        "PreToolUse",
        "PostToolUse",
        "PostToolUseFailure",
        "PreCompact",
        "SessionEnd",
    ];
    for (bin, prefix) in [
        (brigade_hook_bin(), vec![]),
        (brigade_bin(), vec!["work", "hook-run"]),
    ] {
        for event in residual {
            let mut args = prefix.clone();
            args.extend_from_slice(&["--event", event, "--package", PACKAGE_REF]);
            let out = run_hook_with_stdin(bin, &home, &args, b"{}", &[]);
            assert_eq!(
                out.status.code(),
                Some(3),
                "{bin} {event} expected exit 3, got {:?}",
                out.status.code()
            );
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("is not ported yet"),
                "{bin} {event} stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

#[test]
fn malformed_and_oversized_stdin_fail_open_with_degraded_envelope_and_log() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    write_workspace_config(&repo, "repo", &["claude"], "strict");
    let repo_str = repo.to_string_lossy().into_owned();

    // Malformed JSON
    let out = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &[
            "--event",
            "SessionStart",
            "--package",
            PACKAGE_REF,
            "--target",
            &repo_str,
        ],
        b"{not valid json",
        &[],
    );
    let parsed = parse_single_json_stdout(&out);
    assert_eq!(
        parsed["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    assert_eq!(
        parsed["hookSpecificOutput"]["additionalContext"],
        DOCTOR_POINTER
    );

    // Non-object JSON
    let out_arr = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &[
            "--event",
            "UserPromptSubmit",
            "--package",
            PACKAGE_REF,
            "--target",
            &repo_str,
        ],
        b"[1, 2, 3]",
        &[],
    );
    let parsed_arr = parse_single_json_stdout(&out_arr);
    assert_eq!(
        parsed_arr["hookSpecificOutput"]["hookEventName"],
        "UserPromptSubmit"
    );
    assert_eq!(
        parsed_arr["hookSpecificOutput"]["additionalContext"],
        DOCTOR_POINTER
    );

    // Oversized (> 1 MiB) stdin
    let oversized = vec![b'a'; MAX_HOOK_STDIN_BYTES + 128];
    let out_big = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &[
            "--event",
            "Stop",
            "--package",
            PACKAGE_REF,
            "--target",
            &repo_str,
        ],
        &oversized,
        &[],
    );
    let parsed_big = parse_single_json_stdout(&out_big);
    assert_eq!(parsed_big["hookSpecificOutput"]["hookEventName"], "Stop");
    assert_eq!(
        parsed_big["hookSpecificOutput"]["additionalContext"],
        DOCTOR_POINTER
    );

    let log_path = repo
        .join(".brigade")
        .join("work")
        .join("claude-hooks")
        .join("hook.log");
    let log_text = fs::read_to_string(&log_path).expect("hook.log should be written");
    assert!(log_text.contains("SessionStart: degraded:"));
    assert!(log_text.contains("UserPromptSubmit: degraded:"));
    assert!(log_text.contains("Stop: degraded: hook stdin exceeds"));
}

#[test]
fn unwired_target_noop_and_init_hint_rules() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    // 1. Plain non-git unwired directory -> no-op `{}`
    let plain = tmp.path().join("plain");
    fs::create_dir_all(&plain).unwrap();
    let payload_plain = json!({ "session_id": "s1", "cwd": plain });
    let out = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "SessionStart", "--package", PACKAGE_REF],
        payload_plain.to_string().as_bytes(),
        &[],
    );
    assert_eq!(parse_single_json_stdout(&out), json!({}));
    assert!(!plain.join(".brigade").exists());

    // 2. Unwired real git checkout (.git directory) -> init hint, no `.brigade` created
    let real_git = tmp.path().join("real-git");
    fs::create_dir_all(real_git.join(".git")).unwrap();
    let payload_git = json!({ "session_id": "s2", "cwd": real_git });
    let out_git = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "SessionStart", "--package", PACKAGE_REF],
        payload_git.to_string().as_bytes(),
        &[],
    );
    let parsed_git = parse_single_json_stdout(&out_git);
    assert_eq!(
        parsed_git["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    let ctx = parsed_git["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(ctx.contains("brigade init --target"));
    assert!(ctx.contains("--harnesses claude --owner claude --git-exclude"));
    assert!(!real_git.join(".brigade").exists());

    // 3. Worktree / submodule (.git file) -> no init hint (`{}`)
    let worktree = tmp.path().join("worktree");
    fs::create_dir_all(&worktree).unwrap();
    fs::write(
        worktree.join(".git"),
        "gitdir: ../real-git/.git/worktrees/wt\n",
    )
    .unwrap();
    let payload_wt = json!({ "session_id": "s3", "cwd": worktree });
    let out_wt = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "SessionStart", "--package", PACKAGE_REF],
        payload_wt.to_string().as_bytes(),
        &[],
    );
    assert_eq!(parse_single_json_stdout(&out_wt), json!({}));

    // 4. Operator home with `.git/` -> never hints on operator home (`{}`)
    fs::create_dir_all(home.join(".git")).unwrap();
    let payload_home = json!({ "session_id": "s4", "cwd": home });
    let out_home = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "SessionStart", "--package", PACKAGE_REF],
        payload_home.to_string().as_bytes(),
        &[],
    );
    assert_eq!(parse_single_json_stdout(&out_home), json!({}));
}

#[test]
fn session_start_brief_injection_and_idempotent_briefed_state() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("wired-repo");
    fs::create_dir_all(&home).unwrap();
    write_workspace_config(&repo, "repo", &["claude"], "strict");

    let payload = json!({
        "session_id": "sess-brief-1",
        "cwd": repo,
        "source": "startup"
    });

    // First SessionStart injects brief and persists briefed=true
    let first = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "SessionStart", "--package", PACKAGE_REF],
        payload.to_string().as_bytes(),
        &[],
    );
    let parsed = parse_single_json_stdout(&first);
    assert_eq!(
        parsed["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    let ctx = parsed["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(ctx.contains("[Brigade] If this context appears truncated"));
    assert!(ctx.contains("work brief:"));
    assert!(ctx.contains("suggested_command:"));

    let state_file = repo
        .join(".brigade")
        .join("work")
        .join("claude-hooks")
        .join("sessions")
        .join(state_filename("sess-brief-1").unwrap());
    let state_json: Value =
        serde_json::from_str(&fs::read_to_string(&state_file).unwrap()).unwrap();
    assert_eq!(state_json["briefed"], json!(true));
    assert_eq!(
        state_json["session_fingerprint"],
        json!(session_fingerprint("sess-brief-1"))
    );

    // Second startup/resume SessionStart is idempotent -> `{}`
    let second = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "SessionStart", "--package", PACKAGE_REF],
        payload.to_string().as_bytes(),
        &[],
    );
    assert_eq!(parse_single_json_stdout(&second), json!({}));

    // Compaction SessionStart restores the brief with compact restore prefix
    let compact_payload = json!({
        "session_id": "sess-brief-1",
        "cwd": repo,
        "source": "compact"
    });
    let compact = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "SessionStart", "--package", PACKAGE_REF],
        compact_payload.to_string().as_bytes(),
        &[],
    );
    let parsed_compact = parse_single_json_stdout(&compact);
    let compact_ctx = parsed_compact["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(compact_ctx.contains("[Brigade] Context was compacted;"));
    assert!(compact_ctx.contains("work brief:"));
}

#[test]
fn user_prompt_submit_recall_empty_and_connector_vs_local_audience_withholding() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("recall-ws");
    fs::create_dir_all(&home).unwrap();
    write_workspace_config(&ws, "workspace", &["claude"], "strict");
    write_memory_card(
        &ws,
        "postgres-backup-runbook",
        "Postgres Backup Runbook",
        &["postgres", "ops"],
        "SECRET_BODY_TOKEN_MUST_NOT_APPEAR_IN_RECALL",
    );

    let prompt_payload = json!({
        "session_id": "sess-recall-1",
        "cwd": ws,
        "prompt": "how do we run postgres backup?"
    });

    // Default (no local marker) -> connector audience -> recall withheld (`{}`)
    let default_out = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "UserPromptSubmit", "--package", PACKAGE_REF],
        prompt_payload.to_string().as_bytes(),
        &[],
    );
    assert_eq!(parse_single_json_stdout(&default_out), json!({}));

    // Opt in to local recall audience inside temp HOME
    opt_in_local_recall(&home);

    // Local audience recalls card metadata (title + path), never card body
    let local_out = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "UserPromptSubmit", "--package", PACKAGE_REF],
        prompt_payload.to_string().as_bytes(),
        &[],
    );
    let parsed_local = parse_single_json_stdout(&local_out);
    assert_eq!(
        parsed_local["hookSpecificOutput"]["hookEventName"],
        "UserPromptSubmit"
    );
    let ctx = parsed_local["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(ctx.contains("Postgres Backup Runbook"), "ctx: {ctx}");
    assert!(ctx.contains("postgres-backup-runbook.md"), "ctx: {ctx}");
    assert!(!ctx.contains("SECRET_BODY_TOKEN_MUST_NOT_APPEAR_IN_RECALL"));

    // Explicit env narrowing (BRIGADE_RECALL_AUDIENCE=connector or CLAUDE_CODE_REMOTE=1) withholds recall
    for env_pair in [
        ("BRIGADE_RECALL_AUDIENCE", "connector"),
        ("CLAUDE_CODE_REMOTE", "1"),
    ] {
        let narrowed = run_hook_with_stdin(
            brigade_hook_bin(),
            &home,
            &["--event", "UserPromptSubmit", "--package", PACKAGE_REF],
            prompt_payload.to_string().as_bytes(),
            &[env_pair],
        );
        assert_eq!(
            parse_single_json_stdout(&narrowed),
            json!({}),
            "env {:?} must withhold recall",
            env_pair
        );
    }

    // Unmatched or blank prompt -> empty envelope `{}`
    let unmatched = json!({
        "session_id": "sess-recall-1",
        "cwd": ws,
        "prompt": "zzzznonexistentterm99999"
    });
    let out_none = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "UserPromptSubmit", "--package", PACKAGE_REF],
        unmatched.to_string().as_bytes(),
        &[],
    );
    assert_eq!(parse_single_json_stdout(&out_none), json!({}));
}

#[test]
fn stop_strict_block_once_stop_hook_active_observe_off_and_covering_receipt() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    // 1. Strict mode + write_observed + no receipt -> blocks once, second Stop does not re-block
    let strict_repo = tmp.path().join("strict-repo");
    write_workspace_config(&strict_repo, "repo", &["claude"], "strict");
    let sid = "sess-stop-strict";
    let fp = session_fingerprint(sid);
    write_session_state_file(
        &strict_repo,
        sid,
        &json!({
            "session_id": sid,
            "session_fingerprint": fp,
            "started_at": "2026-01-01T00:00:00Z",
            "write_observed": true,
            "last_write_at": "2026-01-01T00:01:00Z",
            "briefed": true,
            "custom_keep": "preserve-me"
        }),
    );
    let stop_payload = json!({ "session_id": sid, "cwd": strict_repo });
    let first_stop = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "Stop", "--package", PACKAGE_REF],
        stop_payload.to_string().as_bytes(),
        &[],
    );
    let parsed_block = parse_single_json_stdout(&first_stop);
    assert_eq!(parsed_block["decision"], "block");
    let reason = parsed_block["reason"]
        .as_str()
        .expect("block reason should be a string");
    assert!(!reason.trim().is_empty());
    assert!(
        reason.contains("--command ") || reason.contains("--argv-json "),
        "block guidance must use valid verify run flags: {reason}"
    );
    assert!(
        !reason.contains(" -- <check>"),
        "block guidance must not use invalid positional `-- <check>` syntax: {reason}"
    );

    // Second Stop on the same session must not re-block and records ended_unverified
    let second_stop = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "Stop", "--package", PACKAGE_REF],
        stop_payload.to_string().as_bytes(),
        &[],
    );
    assert_eq!(parse_single_json_stdout(&second_stop), json!({}));
    let state_path = strict_repo
        .join(".brigade")
        .join("work")
        .join("claude-hooks")
        .join("sessions")
        .join(state_filename(sid).unwrap());
    let after_state: Value =
        serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    assert!(after_state["stop_blocked_at"].as_str().is_some());
    assert!(after_state["ended_unverified"].as_str().is_some());
    assert_eq!(after_state["custom_keep"], json!("preserve-me"));

    // 2. stop_hook_active=true never blocks even on fresh unverified write
    let sid_active = "sess-stop-active";
    write_session_state_file(
        &strict_repo,
        sid_active,
        &json!({
            "session_id": sid_active,
            "session_fingerprint": session_fingerprint(sid_active),
            "started_at": "2026-01-01T00:00:00Z",
            "write_observed": true,
            "last_write_at": "2026-01-01T00:01:00Z"
        }),
    );
    let active_payload = json!({
        "session_id": sid_active,
        "cwd": strict_repo,
        "stop_hook_active": true
    });
    let out_active = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "Stop", "--package", PACKAGE_REF],
        active_payload.to_string().as_bytes(),
        &[],
    );
    assert_eq!(parse_single_json_stdout(&out_active), json!({}));
    let active_state_path = strict_repo
        .join(".brigade")
        .join("work")
        .join("claude-hooks")
        .join("sessions")
        .join(state_filename(sid_active).unwrap());
    let active_state: Value =
        serde_json::from_str(&fs::read_to_string(&active_state_path).unwrap()).unwrap();
    assert!(
        active_state.get("ended_unverified").is_none(),
        "stop_hook_active must not record ended_unverified"
    );

    // 3. observe and off modes do not block
    for mode in ["observe", "off"] {
        let mode_repo = tmp.path().join(format!("repo-{mode}"));
        write_workspace_config(&mode_repo, "repo", &["claude"], mode);
        let sid_m = format!("sess-{mode}");
        write_session_state_file(
            &mode_repo,
            &sid_m,
            &json!({
                "session_id": sid_m,
                "session_fingerprint": session_fingerprint(&sid_m),
                "started_at": "2026-01-01T00:00:00Z",
                "write_observed": true,
                "last_write_at": "2026-01-01T00:01:00Z"
            }),
        );
        let payload_m = json!({ "session_id": sid_m, "cwd": mode_repo });
        let out_m = run_hook_with_stdin(
            brigade_hook_bin(),
            &home,
            &["--event", "Stop", "--package", PACKAGE_REF],
            payload_m.to_string().as_bytes(),
            &[],
        );
        assert_eq!(
            parse_single_json_stdout(&out_m),
            json!({}),
            "mode {mode} must not block"
        );
    }

    // 4. Covering verify receipt -> does not block and clears session state
    let covered_repo = tmp.path().join("covered-repo");
    write_workspace_config(&covered_repo, "repo", &["claude"], "strict");
    let sid_cov = "sess-stop-covered";
    let fp_cov = session_fingerprint(sid_cov);
    write_session_state_file(
        &covered_repo,
        sid_cov,
        &json!({
            "session_id": sid_cov,
            "session_fingerprint": fp_cov,
            "started_at": "2026-01-01T00:00:00Z",
            "write_observed": true,
            "briefed": true,
            "last_write_at": "2026-01-01T00:01:00Z"
        }),
    );
    let run_dir = covered_repo
        .join(".brigade")
        .join("work")
        .join("verify-runs")
        .join("run-001");
    fs::create_dir_all(&run_dir).unwrap();
    let receipt = json!({
        "run_id": "run-001",
        "target": covered_repo.canonicalize().unwrap().to_string_lossy(),
        "status": "completed",
        "returncode": 0,
        "started_at": "2026-01-01T00:02:00Z",
        "completed_at": "2026-01-01T00:02:05Z",
        "harness_session": {
            "harness": "claude",
            "fingerprint": fp_cov
        }
    });
    fs::write(
        run_dir.join("receipt.json"),
        serde_json::to_string_pretty(&receipt).unwrap(),
    )
    .unwrap();

    let payload_cov = json!({ "session_id": sid_cov, "cwd": covered_repo });
    let out_cov = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "Stop", "--package", PACKAGE_REF],
        payload_cov.to_string().as_bytes(),
        &[],
    );
    assert_eq!(parse_single_json_stdout(&out_cov), json!({}));
    let cov_state = covered_repo
        .join(".brigade")
        .join("work")
        .join("claude-hooks")
        .join("sessions")
        .join(state_filename(sid_cov).unwrap());
    assert!(cov_state.is_file(), "Stop must keep session state records");
    let cov_state_json: Value =
        serde_json::from_str(&fs::read_to_string(&cov_state).unwrap()).unwrap();
    assert_eq!(cov_state_json["briefed"], json!(true));
    assert!(cov_state_json.get("stop_blocked_at").is_none());
}

#[cfg(unix)]
#[test]
fn state_path_symlink_and_escape_refusal() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // 1. Symlinked sessions directory pointing outside target -> degraded, no write outside
    let repo_dir_sym = tmp.path().join("repo-dir-sym");
    write_workspace_config(&repo_dir_sym, "repo", &["claude"], "strict");
    let hooks_dir = repo_dir_sym
        .join(".brigade")
        .join("work")
        .join("claude-hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    symlink(&outside, hooks_dir.join("sessions")).unwrap();

    let payload = json!({ "session_id": "sym-dir-1", "cwd": repo_dir_sym });
    let out = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "SessionStart", "--package", PACKAGE_REF],
        payload.to_string().as_bytes(),
        &[],
    );
    let parsed = parse_single_json_stdout(&out);
    assert_eq!(parsed["continue"], json!(false));
    assert!(
        parsed["stopReason"]
            .as_str()
            .unwrap()
            .contains("integrity check failed")
    );
    assert_eq!(
        fs::read_dir(&outside).unwrap().count(),
        0,
        "symlinked sessions dir must never receive writes outside target"
    );

    // 2. Symlinked session state file pointing outside target -> degraded, target untouched
    let repo_file_sym = tmp.path().join("repo-file-sym");
    write_workspace_config(&repo_file_sym, "repo", &["claude"], "strict");
    let sessions_dir = repo_file_sym
        .join(".brigade")
        .join("work")
        .join("claude-hooks")
        .join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();
    let outside_file = outside.join("victim.json");
    fs::write(&outside_file, "{\"keep\":true}\n").unwrap();
    let fname = state_filename("sym-file-1").unwrap();
    symlink(&outside_file, sessions_dir.join(&fname)).unwrap();

    let payload_file = json!({ "session_id": "sym-file-1", "cwd": repo_file_sym });
    let out_file = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "SessionStart", "--package", PACKAGE_REF],
        payload_file.to_string().as_bytes(),
        &[],
    );
    let parsed_file = parse_single_json_stdout(&out_file);
    assert_eq!(parsed_file["continue"], json!(false));
    assert!(
        parsed_file["stopReason"]
            .as_str()
            .unwrap()
            .contains("integrity check failed")
    );
    assert_eq!(
        fs::read_to_string(&outside_file).unwrap(),
        "{\"keep\":true}\n",
        "outside symlink target must remain untouched"
    );

    // 3. Traversal session_id stays strictly contained inside sessions dir
    let repo_escape = tmp.path().join("repo-escape");
    write_workspace_config(&repo_escape, "repo", &["claude"], "strict");
    let escape_sid = "../../../etc/passwd";
    let payload_esc = json!({ "session_id": escape_sid, "cwd": repo_escape });
    let out_esc = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "SessionStart", "--package", PACKAGE_REF],
        payload_esc.to_string().as_bytes(),
        &[],
    );
    let parsed_esc = parse_single_json_stdout(&out_esc);
    assert_eq!(
        parsed_esc["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    let expected = repo_escape
        .join(".brigade")
        .join("work")
        .join("claude-hooks")
        .join("sessions")
        .join(state_filename(escape_sid).unwrap());
    assert!(expected.is_file());
    assert!(!expected.to_string_lossy().contains("/../"));
}

#[test]
fn non_ascii_session_fingerprint_and_state_filename_match_python() {
    assert_eq!(session_fingerprint("sess-é-🔥"), "4e5213a6d76c1a58");
    assert_eq!(state_filename("sess-é-🔥").unwrap(), "sess-067e18c3.json");
    assert_eq!(session_fingerprint("会话-1"), "b4a61775a3347a50");
    assert_eq!(state_filename("会话-1").unwrap(), "1-734b6e43.json");
}

#[test]
fn user_prompt_submit_control_only_prompt_does_not_fallback_to_cwd_recall() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("postgres-workspace");
    fs::create_dir_all(&home).unwrap();
    write_workspace_config(&ws, "workspace", &["claude"], "strict");
    write_memory_card(
        &ws,
        "postgres-runbook",
        "Postgres Runbook",
        &["postgres"],
        "CARD_BODY_SHOULD_NOT_APPEAR",
    );
    opt_in_local_recall(&home);
    let hm = ws.join("memory");
    assert!(hm.is_dir());

    let payload = json!({
        "session_id": "sess-control-prompt",
        "cwd": ws,
        "prompt": "\u{200c}\u{034f}\u{0007}"
    });
    let out = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "UserPromptSubmit", "--package", PACKAGE_REF],
        payload.to_string().as_bytes(),
        &[],
    );
    assert_eq!(parse_single_json_stdout(&out), json!({}));
}

#[test]
fn stop_rejects_foreign_target_receipt_and_falls_back_on_null_threshold() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    // A receipt stamped for another repo must not cover this repo.
    let repo = tmp.path().join("foreign-receipt-repo");
    write_workspace_config(&repo, "repo", &["claude"], "strict");
    let other = tmp.path().join("other-repo");
    fs::create_dir_all(&other).unwrap();
    let sid = "sess-stop-foreign";
    let fp = session_fingerprint(sid);
    write_session_state_file(
        &repo,
        sid,
        &json!({
            "session_id": sid,
            "session_fingerprint": fp,
            "started_at": "2026-01-01T00:00:00Z",
            "write_observed": true,
            "last_write_at": "2026-01-01T00:01:00Z"
        }),
    );
    let run_dir = repo.join(".brigade/work/verify-runs/run-foreign");
    fs::create_dir_all(&run_dir).unwrap();
    let receipt = json!({
        "run_id": "run-foreign",
        "target": other.canonicalize().unwrap().to_string_lossy(),
        "status": "completed",
        "returncode": 0,
        "started_at": "2026-01-01T00:02:00Z",
        "completed_at": "2026-01-01T00:02:05Z",
        "harness_session": {"harness": "claude", "fingerprint": fp}
    });
    fs::write(
        run_dir.join("receipt.json"),
        serde_json::to_string_pretty(&receipt).unwrap(),
    )
    .unwrap();
    let out = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "Stop", "--package", PACKAGE_REF],
        json!({"session_id": sid, "cwd": repo})
            .to_string()
            .as_bytes(),
        &[],
    );
    let parsed = parse_single_json_stdout(&out);
    assert_eq!(parsed["decision"], "block");

    // Null last_verification_write_at must fall back to last_write_at for the covering receipt.
    let repo2 = tmp.path().join("null-threshold-repo");
    write_workspace_config(&repo2, "repo", &["claude"], "strict");
    let sid2 = "sess-stop-null-threshold";
    let fp2 = session_fingerprint(sid2);
    write_session_state_file(
        &repo2,
        sid2,
        &json!({
            "session_id": sid2,
            "session_fingerprint": fp2,
            "started_at": "2026-01-01T00:00:00Z",
            "last_verification_write_at": null,
            "write_observed": true,
            "briefed": true,
            "last_write_at": "2026-01-01T00:01:00Z"
        }),
    );
    let run_dir2 = repo2.join(".brigade/work/verify-runs/run-null");
    fs::create_dir_all(&run_dir2).unwrap();
    let receipt2 = json!({
        "run_id": "run-null",
        "target": repo2.canonicalize().unwrap().to_string_lossy(),
        "status": "completed",
        "returncode": 0,
        "started_at": "2026-01-01T00:02:00Z",
        "completed_at": "2026-01-01T00:02:05Z",
        "harness_session": {"harness": "claude", "fingerprint": fp2}
    });
    fs::write(
        run_dir2.join("receipt.json"),
        serde_json::to_string_pretty(&receipt2).unwrap(),
    )
    .unwrap();
    let out2 = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "Stop", "--package", PACKAGE_REF],
        json!({"session_id": sid2, "cwd": repo2})
            .to_string()
            .as_bytes(),
        &[],
    );
    assert_eq!(parse_single_json_stdout(&out2), json!({}));
    let state_path = repo2
        .join(".brigade/work/claude-hooks/sessions")
        .join(state_filename(sid2).unwrap());
    let state: Value = serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    assert_eq!(state["briefed"], json!(true));
    assert!(state.get("stop_blocked_at").is_none());
}

#[cfg(unix)]
#[test]
fn stop_and_session_start_integrity_refusals_and_oversized_state() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    // Stop on a symlinked session state file must fail closed with a block.
    let repo = tmp.path().join("stop-integrity-repo");
    write_workspace_config(&repo, "repo", &["claude"], "strict");
    let sessions = repo.join(".brigade/work/claude-hooks/sessions");
    fs::create_dir_all(&sessions).unwrap();
    let outside = tmp.path().join("outside-state.json");
    fs::write(&outside, "{}").unwrap();
    let sid = "stop-symlink";
    let name = state_filename(sid).unwrap();
    symlink(&outside, sessions.join(&name)).unwrap();
    let out = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "Stop", "--package", PACKAGE_REF],
        json!({"session_id": sid, "cwd": repo})
            .to_string()
            .as_bytes(),
        &[],
    );
    let parsed = parse_single_json_stdout(&out);
    assert_eq!(parsed["decision"], "block");
    assert!(
        parsed["reason"]
            .as_str()
            .unwrap()
            .contains("integrity check failed")
    );

    // Oversized session state returns integrity refusal, not silent absence.
    let big_repo = tmp.path().join("big-state-repo");
    write_workspace_config(&big_repo, "repo", &["claude"], "strict");
    let big_sessions = big_repo.join(".brigade/work/claude-hooks/sessions");
    fs::create_dir_all(&big_sessions).unwrap();
    let big_sid = "big-state";
    let big_name = state_filename(big_sid).unwrap();
    let big = format!("{{\"pad\":\"{}\"}}", "x".repeat(270_000));
    fs::write(big_sessions.join(&big_name), big).unwrap();
    let out_big = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "SessionStart", "--package", PACKAGE_REF],
        json!({"session_id": big_sid, "cwd": big_repo, "source": "startup"})
            .to_string()
            .as_bytes(),
        &[],
    );
    let parsed_big = parse_single_json_stdout(&out_big);
    assert_eq!(parsed_big["continue"], json!(false));
    assert!(
        parsed_big["stopReason"]
            .as_str()
            .unwrap()
            .contains("integrity check failed")
    );
}

#[test]
fn work_hook_run_fast_path_executes_ported_event() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let out = run_hook_with_stdin(
        brigade_bin(),
        &home,
        &[
            "work",
            "hook-run",
            "--event",
            "SessionStart",
            "--package",
            PACKAGE_REF,
        ],
        b"{\"session_id\":\"s1\",\"cwd\":\"/nonexistent-unwired-path\"}",
        &[],
    );
    assert_eq!(parse_single_json_stdout(&out), json!({}));
}

#[test]
fn additional_context_caps_keep_banner_order_and_oversized_stub() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("caps-repo");
    fs::create_dir_all(&target).unwrap();

    let records: Vec<String> = (0..40).map(|i| format!("record-{i:02}")).collect();
    let env =
        render_additional_context("SessionStart", &records, Some(&target), "sess-caps").unwrap();
    let ctx = env["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    let lines: Vec<&str> = ctx.lines().collect();
    assert!(lines[0].starts_with("[Brigade] If this context appears truncated"));
    assert!(
        lines[1].starts_with("[Brigade] Elided 8 of 40 records (items cap)"),
        "banner must precede records: {ctx}"
    );
    assert!(ctx.chars().count() <= 8_000);
    let injections = target.join(".brigade/work/claude-hooks/injections");
    assert!(fs::read_dir(&injections).unwrap().count() >= 1);

    let huge = "x".repeat(9_000);
    let env_huge =
        render_additional_context("SessionStart", &[huge], Some(&target), "sess-huge").unwrap();
    let ctx_huge = env_huge["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(ctx_huge.contains("Record exceeds injection budget"));
    assert!(ctx_huge.chars().count() <= 8_000);

    let long_records: Vec<String> = (0..30)
        .map(|i| format!("r{i:02}-{}", "y".repeat(500)))
        .collect();
    let env_chars =
        render_additional_context("SessionStart", &long_records, Some(&target), "sess-chars")
            .unwrap();
    let ctx_chars = env_chars["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(ctx_chars.chars().count() <= 8_000);
    let lines_chars: Vec<&str> = ctx_chars.lines().collect();
    assert!(lines_chars[0].starts_with("[Brigade] If"));
    assert!(
        lines_chars[1].starts_with("[Brigade] Elided") && lines_chars[1].contains("(chars cap)"),
        "char cap banner must precede records: {ctx_chars}"
    );
    assert!(lines_chars[2].starts_with("r00-"));
}

#[test]
fn malformed_stdin_does_not_create_log_in_unwired_target_pin() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let unwired = tmp.path().join("unwired-pin");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&unwired).unwrap();
    let out = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &[
            "--event",
            "SessionStart",
            "--package",
            PACKAGE_REF,
            "--target",
            unwired.to_str().unwrap(),
        ],
        b"{not json",
        &[],
    );
    let parsed = parse_single_json_stdout(&out);
    assert_eq!(
        parsed["hookSpecificOutput"]["additionalContext"],
        DOCTOR_POINTER
    );
    assert!(
        !unwired.join(".brigade").exists(),
        "unwired --target pin must not receive hook.log"
    );
}

#[test]
fn malformed_stdin_with_wired_subdir_pin_logs_at_wired_root() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("wired-root");
    fs::create_dir_all(&home).unwrap();
    write_workspace_config(&repo, "repo", &["claude"], "strict");
    let subdir = repo.join("nested").join("sub");
    fs::create_dir_all(&subdir).unwrap();
    let out = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &[
            "--event",
            "SessionStart",
            "--package",
            PACKAGE_REF,
            "--target",
            subdir.to_str().unwrap(),
        ],
        b"{not json",
        &[],
    );
    let parsed = parse_single_json_stdout(&out);
    assert_eq!(
        parsed["hookSpecificOutput"]["additionalContext"],
        DOCTOR_POINTER
    );
    assert!(repo.join(".brigade/work/claude-hooks/hook.log").is_file());
    assert!(!subdir.join(".brigade").exists());
}

#[test]
fn hook_env_caps_bound_additional_context() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("caps-env-repo");
    fs::create_dir_all(&home).unwrap();
    write_workspace_config(&repo, "repo", &["claude"], "strict");
    let payload = json!({"session_id": "sess-caps-env", "cwd": repo, "source": "startup"});
    let out = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "SessionStart", "--package", PACKAGE_REF],
        payload.to_string().as_bytes(),
        &[
            ("BRIGADE_HOOK_MAX_CHARS", "160"),
            ("BRIGADE_HOOK_MAX_ITEMS", "1"),
        ],
    );
    let parsed = parse_single_json_stdout(&out);
    let ctx = parsed["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(!ctx.is_empty());
    assert!(
        ctx.chars().count() <= 160,
        "BRIGADE_HOOK_MAX_CHARS must bound output: {} chars",
        ctx.chars().count()
    );
}

#[cfg(unix)]
#[test]
fn read_only_sessions_dir_fails_open_on_session_start_and_observe_off_stop() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let repo = tmp.path().join("readonly-repo");
    write_workspace_config(&repo, "repo", &["claude"], "strict");
    let hooks_root = repo.join(".brigade/work/claude-hooks");
    fs::create_dir_all(&hooks_root).unwrap();
    fs::set_permissions(&hooks_root, fs::Permissions::from_mode(0o500)).unwrap();

    // Verify chmod 0o500 actually prevents creating entries (e.g. non-root user).
    let probe = hooks_root.join(".write-probe");
    if fs::write(&probe, b"x").is_ok() {
        let _ = fs::remove_file(&probe);
        let _ = fs::set_permissions(&hooks_root, fs::Permissions::from_mode(0o700));
        return;
    }

    // SessionStart must fail open with degraded envelope, never abort (`continue: false`).
    let start_out = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "SessionStart", "--package", PACKAGE_REF],
        json!({"session_id": "ro-start", "cwd": repo, "source": "startup"})
            .to_string()
            .as_bytes(),
        &[],
    );
    let parsed_start = parse_single_json_stdout(&start_out);
    assert!(
        parsed_start.get("continue").is_none(),
        "read-only hooks dir must not abort Claude startup: {parsed_start}"
    );
    assert_eq!(
        parsed_start["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    assert!(
        parsed_start["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .is_some_and(|s| s.contains("degraded")),
        "expected fail-open degraded envelope: {parsed_start}"
    );
    assert_eq!(
        fs::metadata(&hooks_root).unwrap().permissions().mode() & 0o777,
        0o500,
        "degraded logging must not re-enable write bits on a read-only hooks directory"
    );

    // Strict Stop on read-only hooks dir must fail open, not block.
    let strict_stop = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "Stop", "--package", PACKAGE_REF],
        json!({"session_id": "ro-stop-strict", "cwd": repo})
            .to_string()
            .as_bytes(),
        &[],
    );
    let parsed_strict_stop = parse_single_json_stdout(&strict_stop);
    assert!(
        parsed_strict_stop.get("decision").is_none(),
        "read-only hooks dir must not block Stop: {parsed_strict_stop}"
    );

    // Restore permissions to switch work_mode and re-lock for observe/off checks.
    for mode in ["observe", "off"] {
        fs::set_permissions(&hooks_root, fs::Permissions::from_mode(0o700)).unwrap();
        write_workspace_config(&repo, "repo", &["claude"], mode);
        fs::set_permissions(&hooks_root, fs::Permissions::from_mode(0o500)).unwrap();

        let stop_out = run_hook_with_stdin(
            brigade_hook_bin(),
            &home,
            &["--event", "Stop", "--package", PACKAGE_REF],
            json!({"session_id": format!("ro-stop-{mode}"), "cwd": repo})
                .to_string()
                .as_bytes(),
            &[],
        );
        let parsed = parse_single_json_stdout(&stop_out);
        assert_eq!(
            parsed,
            json!({}),
            "Stop in {mode} mode must return empty envelope on read-only hooks dir: {parsed}"
        );
    }

    let _ = fs::set_permissions(&hooks_root, fs::Permissions::from_mode(0o700));
}

#[test]
fn rust_verify_run_stamps_harness_session_and_covers_stop() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("stamp-repo");
    fs::create_dir_all(&home).unwrap();
    write_workspace_config(&repo, "repo", &["claude"], "strict");
    let sid = "sess-verify-stamp";
    let fp = session_fingerprint(sid);
    write_session_state_file(
        &repo,
        sid,
        &json!({
            "session_id": sid,
            "session_fingerprint": fp,
            "started_at": "2020-01-01T00:00:00Z",
            "write_observed": true,
            "briefed": true,
            "last_write_at": "2020-01-01T00:01:00Z"
        }),
    );
    let out = isolated_cmd(brigade_bin(), &home)
        .args([
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "true",
            "--json",
        ])
        .env("BRIGADE_CLAUDE_SESSION", &fp)
        .env_remove("BRIGADE_RUN_ID")
        .env_remove("CLAUDE_CODE_SESSION_ID")
        .env_remove("BRIGADE_AGENT_SESSION")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "verify run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let runs = repo.join(".brigade/work/verify-runs");
    let receipt_path = fs::read_dir(&runs)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path().join("receipt.json"))
        .find(|p| p.is_file())
        .expect("receipt.json should exist");
    let receipt: Value = serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    assert_eq!(receipt["harness_session"]["harness"], json!("claude"));
    assert_eq!(receipt["harness_session"]["fingerprint"], json!(fp));

    let stop_out = run_hook_with_stdin(
        brigade_hook_bin(),
        &home,
        &["--event", "Stop", "--package", PACKAGE_REF],
        json!({"session_id": sid, "cwd": repo})
            .to_string()
            .as_bytes(),
        &[],
    );
    assert_eq!(parse_single_json_stdout(&stop_out), json!({}));

    // Bare ambient BRIGADE_AGENT_SESSION without BRIGADE_CLAUDE_SESSION or
    // CLAUDE_CODE_SESSION_ID must leave harness_session unbound (matches Python).
    let ambient_repo = tmp.path().join("ambient-only-repo");
    write_workspace_config(&ambient_repo, "repo", &["claude"], "strict");
    let ambient_out = isolated_cmd(brigade_bin(), &home)
        .args([
            "work",
            "verify",
            "run",
            "--target",
            ambient_repo.to_str().unwrap(),
            "--command",
            "true",
            "--json",
        ])
        .env("BRIGADE_AGENT_SESSION", &fp)
        .env_remove("BRIGADE_CLAUDE_SESSION")
        .env_remove("BRIGADE_RUN_ID")
        .env_remove("CLAUDE_CODE_SESSION_ID")
        .output()
        .unwrap();
    assert!(
        ambient_out.status.success(),
        "ambient-only verify run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ambient_out.stdout),
        String::from_utf8_lossy(&ambient_out.stderr)
    );
    let ambient_runs = ambient_repo.join(".brigade/work/verify-runs");
    let ambient_receipt_path = fs::read_dir(&ambient_runs)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path().join("receipt.json"))
        .find(|p| p.is_file())
        .expect("ambient receipt.json should exist");
    let ambient_receipt: Value =
        serde_json::from_str(&fs::read_to_string(&ambient_receipt_path).unwrap()).unwrap();
    assert!(
        ambient_receipt.get("harness_session").is_none(),
        "bare BRIGADE_AGENT_SESSION must not stamp Claude harness_session: {ambient_receipt}"
    );
}
