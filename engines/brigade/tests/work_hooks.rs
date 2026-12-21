use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use brigade_cli::hooks::doctor::{
    DoctorStatus, hooks_installation_doctor_check, latch_doctor_check, recall_audience_doctor_check,
};
use brigade_cli::hooks::package::{
    HOOK_SCRIPT_NAME, MANAGED_EVENTS, PACKAGE_ID, PACKAGE_REF, PACKAGE_VERSION, hook_script_text,
    is_legacy_handler, is_managed_handler, is_managed_user_handler, managed_groups,
    managed_user_groups, packaged_script_digest,
};
use brigade_cli::hooks::recall_audience;
use serde_json::{Value, json};
use tempfile::TempDir;

static ENV_LOCK: Mutex<()> = Mutex::new(());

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
        .env_remove("BRIGADE_WORK_MODE");
    cmd
}

fn write_claude_workspace_config(target: &Path, harnesses: &[&str]) {
    let cfg_dir = target.join(".brigade");
    fs::create_dir_all(&cfg_dir).unwrap();
    let cfg = json!({
        "version": 1,
        "depth": "repo",
        "harnesses": harnesses
    });
    fs::write(
        cfg_dir.join("config.json"),
        serde_json::to_string_pretty(&cfg).unwrap(),
    )
    .unwrap();
}

struct EnvGuard {
    saved: Vec<(String, Option<std::ffi::OsString>)>,
}

impl EnvGuard {
    fn set(vars: &[(&str, Option<&Path>)]) -> Self {
        let mut saved = Vec::new();
        for (key, val) in vars {
            saved.push(((*key).to_string(), std::env::var_os(key)));
            // SAFETY: callers hold ENV_LOCK for the lifetime of EnvGuard.
            unsafe {
                match val {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, old) in self.saved.drain(..).rev() {
            // SAFETY: callers hold ENV_LOCK for the lifetime of EnvGuard.
            unsafe {
                match old {
                    Some(v) => std::env::set_var(&key, v),
                    None => std::env::remove_var(&key),
                }
            }
        }
    }
}

#[test]
fn package_script_text_and_digests_match_python_byte_for_byte() {
    assert_eq!(PACKAGE_ID, "brigade-claude-work-loop");
    assert_eq!(PACKAGE_VERSION, "1.5.0");
    assert_eq!(PACKAGE_REF, "brigade-claude-work-loop@1.5.0");
    assert_eq!(MANAGED_EVENTS.len(), 9);

    let unpinned_digest = packaged_script_digest(None);
    assert_eq!(
        unpinned_digest,
        "a096f33f39ac784afff9aac1ba0091a43565893aea121746a01246ee94143b7b"
    );
    let pinned_digest = packaged_script_digest(Some(Path::new("/tmp/my repo")));
    assert_eq!(
        pinned_digest,
        "a2ada8a36e8047cd56f4d6c694eac4541a0980f2e8c3cabe78b35e7722f120ab"
    );
    assert!(hook_script_text(Some(Path::new("/tmp/my repo"))).contains("'/tmp/my repo'"));
}

#[test]
fn package_predicates_classify_managed_user_and_legacy_handlers() {
    let groups = managed_groups();
    assert_eq!(groups.len(), MANAGED_EVENTS.len());
    for event in MANAGED_EVENTS {
        let handler = &groups[event][0]["hooks"][0];
        assert!(is_managed_handler(handler, Some(event)));
        assert!(!is_legacy_handler(handler));
    }

    let script = PathBuf::from("/tmp/fake-claude/hooks").join(HOOK_SCRIPT_NAME);
    let user_groups = managed_user_groups(&script);
    for event in MANAGED_EVENTS {
        let handler = &user_groups[event][0]["hooks"][0];
        assert!(is_managed_user_handler(handler, &script, Some(event)));
        assert!(!is_managed_handler(handler, Some(event)));
    }

    let legacy = json!({
        "type": "command",
        "command": "python3 /repo/.brigade/hooks/brigade-work-loop.py --event Stop"
    });
    assert!(is_legacy_handler(&legacy));
    assert!(!is_managed_handler(&legacy, Some("Stop")));
}

#[test]
fn project_scope_install_status_update_uninstall_preserves_foreign_and_cleans_codex() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join(".claude")).unwrap();
    fs::create_dir_all(repo.join(".codex")).unwrap();

    // Seed foreign hook + legacy hook in .claude/settings.json
    let foreign_settings = json!({
        "theme": "dark",
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Read",
                    "hooks": [
                        {"type": "command", "command": "echo foreign-pretool"},
                        {"type": "command", "command": "python3 brigade-work-loop.py"}
                    ]
                }
            ]
        }
    });
    fs::write(
        repo.join(".claude/settings.json"),
        serde_json::to_string_pretty(&foreign_settings).unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            repo.join(".claude/settings.json"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }

    // Seed Codex observe hook + foreign hook in .codex/hooks.json
    let codex_hooks = json!({
        "hooks": {
            "Stop": [
                {
                    "matcher": "*",
                    "hooks": [
                        {"type": "command", "command": brigade_cli::hooks::install::CODEX_HOOK_COMMAND, "async": true},
                        {"type": "command", "command": "echo foreign-codex"}
                    ]
                }
            ]
        }
    });
    fs::write(
        repo.join(".codex/hooks.json"),
        serde_json::to_string_pretty(&codex_hooks).unwrap(),
    )
    .unwrap();

    // Install
    let out = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "install", "--target"])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(&format!("claude hooks: installed {PACKAGE_REF} ->")));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(repo.join(".claude/settings.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Sidecar exists with expected fields
    let sidecar: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".brigade/claude-hooks.json")).unwrap())
            .unwrap();
    assert_eq!(sidecar["package_id"], PACKAGE_ID);
    assert_eq!(sidecar["package_version"], PACKAGE_VERSION);
    assert_eq!(sidecar["managed_events"].as_array().unwrap().len(), 9);

    // Status JSON
    let st = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "status", "--target"])
        .arg(&repo)
        .arg("--json")
        .output()
        .unwrap();
    assert!(st.status.success());
    let payload: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(payload["installed"], true);
    assert_eq!(payload["current"], true);
    assert_eq!(payload["foreign_handler_count"], 1);
    assert_eq!(payload["legacy_handler_count"], 0);
    assert_eq!(payload["duplicate_handler_count"], 0);
    assert_eq!(payload["scope_widened"], false);
    assert_eq!(payload["missing_events"], json!([]));

    // Status text
    let st_text = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "status", "--target"])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(st_text.status.success());
    let st_stdout = String::from_utf8_lossy(&st_text.stdout);
    assert!(st_stdout.contains("claude hooks: current"));
    assert!(st_stdout.contains("events: SessionStart, PostModelSwitch"));

    // Update is idempotent
    let upd = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "update", "--target"])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(upd.status.success());
    assert!(String::from_utf8_lossy(&upd.stdout).contains("claude hooks: updated"));

    // Uninstall removes managed hooks, sidecar, and Codex observe hooks while preserving foreign
    let uninst = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "uninstall", "--target"])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(uninst.status.success());
    assert!(!repo.join(".brigade/claude-hooks.json").exists());

    let after_settings: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".claude/settings.json")).unwrap())
            .unwrap();
    assert_eq!(after_settings["theme"], "dark");
    let pretool_groups = after_settings["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(pretool_groups.len(), 1);
    assert_eq!(
        pretool_groups[0]["hooks"][0]["command"],
        "echo foreign-pretool"
    );

    let after_codex: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".codex/hooks.json")).unwrap()).unwrap();
    let codex_groups = after_codex["hooks"]["Stop"].as_array().unwrap();
    assert_eq!(codex_groups.len(), 1);
    assert_eq!(codex_groups[0]["hooks"][0]["command"], "echo foreign-codex");
}

#[test]
fn project_scope_refuses_operator_home_collision() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let out = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "install", "--target"])
        .arg(&home)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("refusing project-scope hook install at"));
    assert!(stderr.contains("--scope user"));
    assert!(!home.join(".claude/settings.json").exists());
}

#[test]
fn user_scope_pin_validation_install_status_and_uninstall() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let wired = tmp.path().join("wired");
    let unwired = tmp.path().join("unwired");
    let codex_only = tmp.path().join("codex-only");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&wired).unwrap();
    fs::create_dir_all(&unwired).unwrap();
    fs::create_dir_all(&codex_only).unwrap();
    write_claude_workspace_config(&wired, &["claude"]);
    write_claude_workspace_config(&codex_only, &["codex"]);

    // Unwired explicit target refused
    let bad1 = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "install", "--scope", "user", "--target"])
        .arg(&unwired)
        .output()
        .unwrap();
    assert_eq!(bad1.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad1.stderr)
            .contains("user-scope --target must be a Claude-wired Brigade workspace")
    );

    // Non-Claude harness refused
    let bad2 = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "install", "--scope", "user", "--target"])
        .arg(&codex_only)
        .output()
        .unwrap();
    assert_eq!(bad2.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad2.stderr)
            .contains("user-scope --target must be a Claude-wired Brigade workspace")
    );

    // Config missing depth refused (matching Python Selection.validate())
    let no_depth = tmp.path().join("no-depth");
    fs::create_dir_all(no_depth.join(".brigade")).unwrap();
    fs::write(
        no_depth.join(".brigade/config.json"),
        r#"{"version": 1, "harnesses": ["claude"]}"#,
    )
    .unwrap();
    let bad3 = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "install", "--scope", "user", "--target"])
        .arg(&no_depth)
        .output()
        .unwrap();
    assert_eq!(bad3.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad3.stderr).contains("unknown depth"));

    // Wired Claude workspace installs user-scope script + settings + sidecar with pin
    let ok = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "install", "--scope", "user", "--target"])
        .arg(&wired)
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let script_path = home.join(".claude/hooks").join(HOOK_SCRIPT_NAME);
    assert!(script_path.is_file());
    let script_text = fs::read_to_string(&script_path).unwrap();
    assert!(script_text.contains(&wired.canonicalize().unwrap().display().to_string()));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&script_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    // Status JSON reports user scope, script_present, script_current, target_pin
    let st = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "status", "--scope", "user", "--json"])
        .output()
        .unwrap();
    assert!(st.status.success());
    let payload: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(payload["scope"], "user");
    assert_eq!(payload["installed"], true);
    assert_eq!(payload["current"], true);
    assert_eq!(payload["script_installed"], true);
    assert_eq!(payload["script_current"], true);
    assert_eq!(
        payload["pinned_target"],
        wired.canonicalize().unwrap().display().to_string()
    );

    // Uninstall removes user script and sidecar
    let uninst = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "uninstall", "--scope", "user"])
        .output()
        .unwrap();
    assert!(uninst.status.success());
    assert!(!script_path.exists());
    assert!(!home.join(".claude/brigade-claude-hooks.json").exists());
}

#[test]
fn settings_validation_errors_and_duplicate_detection() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join(".claude")).unwrap();

    // Malformed JSON
    fs::write(repo.join(".claude/settings.json"), "{ not json").unwrap();
    let out = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "install", "--target"])
        .arg(&repo)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("JSONDecodeError"));

    let st = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "status", "--target"])
        .arg(&repo)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(2));
    let payload: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert!(
        payload["error"]
            .as_str()
            .unwrap()
            .contains("JSONDecodeError")
    );

    // Duplicate managed handlers detected by status
    let dup = json!({
        "hooks": {
            "Stop": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": format!("brigade work hook-run --event Stop --package {PACKAGE_REF}"),
                            "timeout": 30
                        },
                        {
                            "type": "command",
                            "command": format!("brigade work hook-run --event Stop --package {PACKAGE_REF}"),
                            "timeout": 30
                        }
                    ]
                }
            ]
        }
    });
    fs::write(
        repo.join(".claude/settings.json"),
        serde_json::to_string_pretty(&dup).unwrap(),
    )
    .unwrap();
    let st_dup = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "status", "--target"])
        .arg(&repo)
        .arg("--json")
        .output()
        .unwrap();
    assert!(st_dup.status.success());
    let dup_payload: Value = serde_json::from_slice(&st_dup.stdout).unwrap();
    assert_eq!(dup_payload["duplicate_handler_count"], 1);
    assert_eq!(dup_payload["current"], false);
}

#[test]
fn recall_audience_local_connector_and_doctor_use_temp_home_only() {
    let _guard = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let bhome = home.join(".brigade");
    fs::create_dir_all(&home).unwrap();
    let _env = EnvGuard::set(&[
        ("HOME", Some(&home)),
        ("USERPROFILE", Some(&home)),
        ("BRIGADE_HOME", Some(&bhome)),
        ("BRIGADE_RECALL_AUDIENCE", None),
        ("CLAUDE_CODE_REMOTE", None),
    ]);

    // Default without marker is connector
    assert_eq!(recall_audience::audience(), recall_audience::CONNECTOR);
    let doc_default_active = recall_audience_doctor_check(true);
    assert_eq!(doc_default_active.status, DoctorStatus::Warn);
    assert!(
        doc_default_active
            .detail
            .contains("local recall not enabled")
    );
    let doc_default_inactive = recall_audience_doctor_check(false);
    assert_eq!(doc_default_inactive.status, DoctorStatus::Info);

    // Opt in to local (succeeds on Linux hosts with /etc/machine-id)
    let write_err = recall_audience::write_marker();
    if write_err.is_none() {
        assert_eq!(recall_audience::audience(), recall_audience::LOCAL);
        let doc_local = recall_audience_doctor_check(true);
        assert_eq!(doc_local.status, DoctorStatus::Ok);
        assert!(doc_local.detail.contains("local"));

        // Opt out back to connector
        assert_eq!(recall_audience::opt_out(), None);
        assert_eq!(recall_audience::audience(), recall_audience::CONNECTOR);
    }

    // CLI --recall-audience connector writes/clears inside temp home only
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    write_claude_workspace_config(&repo, &["claude"]);
    let out = isolated_cmd(brigade_bin(), &home)
        .args([
            "work",
            "hooks",
            "install",
            "--target",
            repo.to_str().unwrap(),
            "--recall-audience",
            "connector",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("claude hooks: recall audience -> connector")
    );
}

#[test]
fn latch_doctor_and_hooks_installation_doctor_helpers() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();

    // No sessions dir -> latch_doctor returns None
    assert!(latch_doctor_check(&repo).is_none());

    // Write a latched session state file
    let sessions = repo.join(".brigade/work/claude-hooks/sessions");
    fs::create_dir_all(&sessions).unwrap();
    let state = json!({
        "hook_latched": true,
        "hook_timeout_count": 2,
        "ended_unverified_after_latch": "2026-12-21T12:00:00Z",
        "hook_timeout_history": [{"event": "Stop", "step": "verify"}]
    });
    fs::write(
        sessions.join("sess-deadbeef.json"),
        serde_json::to_string(&state).unwrap(),
    )
    .unwrap();

    let check = latch_doctor_check(&repo).expect("expected latch warning");
    assert_eq!(check.status, DoctorStatus::Warn);
    assert_eq!(check.name, "Claude hook timeout latch");
    assert!(
        check
            .detail
            .contains("1 recent session(s) bypass Claude hooks")
    );
    assert!(check.detail.contains("1 ended unverified after latch"));
    assert!(check.detail.contains("last timeout Stop/verify"));

    // hooks_installation_doctor_check: unwired -> None; wired without install -> Warn; installed -> Ok
    assert!(hooks_installation_doctor_check(&repo).is_none());
    write_claude_workspace_config(&repo, &["claude"]);
    let missing = hooks_installation_doctor_check(&repo).unwrap();
    assert_eq!(missing.status, DoctorStatus::Warn);
    assert!(missing.detail.contains("missing hook package"));

    let inst = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "install", "--target"])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(inst.status.success());
    let ok = hooks_installation_doctor_check(&repo).unwrap();
    assert_eq!(ok.status, DoctorStatus::Ok);
    assert!(ok.detail.contains("state=enforced; current hooks"));
}

#[test]
fn brigade_hook_and_work_hook_run_flag_parity_and_explicit_not_ported() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    for (label, bin, prefix) in [
        ("brigade-hook", brigade_hook_bin(), vec![]),
        ("work hook-run", brigade_bin(), vec!["work", "hook-run"]),
    ] {
        // Missing required args -> exit 2
        let missing = isolated_cmd(bin, &home).args(&prefix).output().unwrap();
        assert_eq!(missing.status.code(), Some(2), "{label} missing args");
        assert!(
            String::from_utf8_lossy(&missing.stderr)
                .contains("the following arguments are required: --event, --package"),
            "{label} stderr: {}",
            String::from_utf8_lossy(&missing.stderr)
        );

        // Invalid event -> exit 2
        let bad_ev = isolated_cmd(bin, &home)
            .args(&prefix)
            .args(["--event", "Bogus", "--package", PACKAGE_REF])
            .output()
            .unwrap();
        assert_eq!(bad_ev.status.code(), Some(2), "{label} bad event");
        assert!(
            String::from_utf8_lossy(&bad_ev.stderr).contains("invalid choice: 'Bogus'"),
            "{label} stderr: {}",
            String::from_utf8_lossy(&bad_ev.stderr)
        );

        // Extra unknown flag -> exit 2 with root usage
        let extra = isolated_cmd(bin, &home)
            .args(&prefix)
            .args(["--event", "Stop", "--package", PACKAGE_REF, "--bad"])
            .output()
            .unwrap();
        assert_eq!(extra.status.code(), Some(2), "{label} extra flag");
        let extra_err = String::from_utf8_lossy(&extra.stderr);
        assert!(extra_err.contains("usage: brigade [-h] [--version] <command> ..."));
        assert!(extra_err.contains("brigade: error: unrecognized arguments: --bad"));

        // Missing option value before another flag -> exit 2 (must not swallow next flag)
        for (missing_args, expected_flag) in [
            (
                vec!["--event", "Stop", "--target", "--package", PACKAGE_REF],
                "argument --target/-t: expected one argument",
            ),
            (
                vec!["--event", "Stop", "--package", "--target", "/tmp"],
                "argument --package: expected one argument",
            ),
            (
                vec!["--event", "--package", PACKAGE_REF],
                "argument --event: expected one argument",
            ),
        ] {
            let missing_val = isolated_cmd(bin, &home)
                .args(&prefix)
                .args(&missing_args)
                .output()
                .unwrap();
            assert_eq!(
                missing_val.status.code(),
                Some(2),
                "{label} missing value {:?}",
                missing_args
            );
            assert!(
                String::from_utf8_lossy(&missing_val.stderr).contains(expected_flag),
                "{label} stderr: {}",
                String::from_utf8_lossy(&missing_val.stderr)
            );
        }

        // Negative-number / single-dash target values are accepted like Python argparse (exit 3 NotPorted)
        for target_val in ["-1", "-"] {
            let valid_dash_target = isolated_cmd(bin, &home)
                .args(&prefix)
                .args([
                    "--event",
                    "Stop",
                    "--package",
                    PACKAGE_REF,
                    "--target",
                    target_val,
                ])
                .output()
                .unwrap();
            assert_eq!(
                valid_dash_target.status.code(),
                Some(3),
                "{label} --target {target_val} stderr: {}",
                String::from_utf8_lossy(&valid_dash_target.stderr)
            );
        }

        // Valid invocation -> explicit NotPorted exit 3
        let valid = isolated_cmd(bin, &home)
            .args(&prefix)
            .args(["--event", "Stop", "--package", PACKAGE_REF])
            .output()
            .unwrap();
        assert_eq!(valid.status.code(), Some(3), "{label} valid event");
        assert!(
            String::from_utf8_lossy(&valid.stderr).contains("is not ported yet"),
            "{label} stderr: {}",
            String::from_utf8_lossy(&valid.stderr)
        );
    }

    // Top-level `brigade doctor` remains NotPorted exit 3
    let doctor = isolated_cmd(brigade_bin(), &home)
        .args(["doctor"])
        .output()
        .unwrap();
    assert_eq!(doctor.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&doctor.stderr).contains("is not ported yet"));
}
