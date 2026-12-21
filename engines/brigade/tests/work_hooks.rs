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
    let sidecar_path = repo.join(".brigade/claude-hooks.json");
    let sidecar: Value = serde_json::from_str(&fs::read_to_string(&sidecar_path).unwrap()).unwrap();
    assert_eq!(sidecar["package_id"], PACKAGE_ID);
    assert_eq!(sidecar["package_version"], PACKAGE_VERSION);
    assert_eq!(sidecar["managed_events"].as_array().unwrap().len(), 9);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&sidecar_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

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
        assert_eq!(mode, 0o711);
    }

    let user_sidecar = home.join(".claude/brigade/claude-hooks.json");
    assert!(user_sidecar.is_file());
    assert!(!home.join(".claude/brigade-claude-hooks.json").exists());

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
    assert!(!user_sidecar.exists());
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    }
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
    assert!(ok.detail.contains("state=hooks-current; current hooks"));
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

        // Negative-number / single-dash target values are accepted like Python argparse (exit 0)
        for target_val in ["-1", "-"] {
            let valid_dash_target = isolated_cmd(bin, &home)
                .args(&prefix)
                .args([
                    "--event",
                    "PreToolUse",
                    "--package",
                    PACKAGE_REF,
                    "--target",
                    target_val,
                ])
                .output()
                .unwrap();
            assert_eq!(
                valid_dash_target.status.code(),
                Some(0),
                "{label} --target {target_val} stderr: {}",
                String::from_utf8_lossy(&valid_dash_target.stderr)
            );
            let parsed: Value =
                serde_json::from_slice(&valid_dash_target.stdout).expect("single JSON object");
            assert!(
                parsed.is_object(),
                "{label} --target {target_val}: {parsed}"
            );
        }

        // Valid managed event -> exit 0 with a single JSON object on stdout
        let valid = isolated_cmd(bin, &home)
            .args(&prefix)
            .args(["--event", "PreToolUse", "--package", PACKAGE_REF])
            .output()
            .unwrap();
        assert_eq!(valid.status.code(), Some(0), "{label} valid managed event");
        let parsed: Value = serde_json::from_slice(&valid.stdout).expect("single JSON object");
        assert!(parsed.is_object(), "{label} valid managed event: {parsed}");
    }

    // Top-level `brigade doctor` remains NotPorted exit 3
    let doctor = isolated_cmd(brigade_bin(), &home)
        .args(["doctor"])
        .output()
        .unwrap();
    assert_eq!(doctor.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&doctor.stderr).contains("is not ported yet"));
}

#[cfg(unix)]
#[test]
fn entry_parser_preserves_non_utf8_attached_target_bytes() {
    use std::ffi::OsString;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    use brigade_cli::hooks::entry::parse_args;

    let raw = vec![b'/', b't', b'm', b'p', b'/', 0xff, b'x'];
    for prefix in [&b"--target="[..], &b"-t"[..]] {
        let mut arg = prefix.to_vec();
        arg.extend_from_slice(&raw);
        let args = vec![
            OsString::from("--event"),
            OsString::from("Stop"),
            OsString::from("--package"),
            OsString::from(PACKAGE_REF),
            OsString::from_vec(arg),
        ];
        let parsed = parse_args(&args)
            .expect("parse should succeed")
            .expect("not help");
        let target = parsed.target.expect("target parsed");
        assert_eq!(target.as_os_str().as_bytes(), raw.as_slice());
    }
}

#[cfg(unix)]
#[test]
fn latch_doctor_refuses_symlink_and_hardlink_session_files() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let outside = tmp.path().join("outside.json");
    fs::create_dir_all(&repo).unwrap();
    let state = json!({"hook_latched": true, "hook_timeout_count": 2});
    fs::write(&outside, serde_json::to_string(&state).unwrap()).unwrap();

    // A symlinked state file is not a plain regular file and is skipped, never followed.
    let sessions = repo.join(".brigade/work/claude-hooks/sessions");
    fs::create_dir_all(&sessions).unwrap();
    symlink(&outside, sessions.join("sess-deadbeef.json")).unwrap();
    assert!(latch_doctor_check(&repo).is_none());

    // Hardlinked state file has nlink > 1 and is refused as an integrity error.
    fs::remove_file(sessions.join("sess-deadbeef.json")).unwrap();
    fs::hard_link(&outside, sessions.join("sess-deadbeef.json")).unwrap();
    let check = latch_doctor_check(&repo).expect("hardlink must warn");
    assert_eq!(check.status, DoctorStatus::Warn);
    assert!(
        check
            .detail
            .contains("could not read recent Claude hook session state")
    );

    // A symlinked sidecar is refused via no-follow open rather than followed.
    fs::remove_file(sessions.join("sess-deadbeef.json")).unwrap();
    fs::write(
        sessions.join("sess-deadbeef.json"),
        serde_json::to_string(&state).unwrap(),
    )
    .unwrap();
    symlink(&outside, sessions.join("sess-deadbeef.json.timeouts")).unwrap();
    let check = latch_doctor_check(&repo).expect("symlink sidecar must warn");
    assert_eq!(check.status, DoctorStatus::Warn);
    assert!(
        check
            .detail
            .contains("could not read recent Claude hook session state")
    );

    // A symlinked sessions directory component must be refused without following it.
    let linked_repo = tmp.path().join("linked-repo");
    let real_sessions = tmp.path().join("real-sessions");
    fs::create_dir_all(linked_repo.join(".brigade/work/claude-hooks")).unwrap();
    fs::create_dir_all(&real_sessions).unwrap();
    fs::write(
        real_sessions.join("sess-deadbeef.json"),
        serde_json::to_string(&state).unwrap(),
    )
    .unwrap();
    symlink(
        &real_sessions,
        linked_repo.join(".brigade/work/claude-hooks/sessions"),
    )
    .unwrap();
    let check = latch_doctor_check(&linked_repo).expect("symlinked dir must warn");
    assert_eq!(check.status, DoctorStatus::Warn);
}

#[test]
fn workspace_config_validation_and_legacy_work_mode_aliases() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    // Legacy yolo mode maps to off rather than strict.
    let yolo = tmp.path().join("yolo");
    fs::create_dir_all(yolo.join(".brigade")).unwrap();
    fs::write(
        yolo.join(".brigade/config.json"),
        r#"{"version":1,"depth":"repo","harnesses":["claude"],"work":{"mode":"yolo"}}"#,
    )
    .unwrap();
    let inst = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "install", "--target"])
        .arg(&yolo)
        .output()
        .unwrap();
    assert!(
        inst.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&inst.stderr)
    );
    let st = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "status", "--target"])
        .arg(&yolo)
        .arg("--json")
        .output()
        .unwrap();
    assert!(st.status.success());
    let payload: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(payload["work_mode"], "off");

    // Invalid fields rejected like Python load_config/Selection.validate.
    let cases = [
        (
            r#"{"version":1,"depth":"repo","harnesses":["claude","bogus"]}"#,
            "unknown harness",
        ),
        (
            r#"{"version":1,"depth":"repo","harnesses":["claude"],"includes":["bogus"]}"#,
            "unknown include",
        ),
        (
            r#"{"version":1,"depth":"repo","harnesses":["claude"],"owner":"codex"}"#,
            "not in selected harnesses",
        ),
        (
            r#"{"version":1,"depth":"repo","harnesses":["claude"],"run":{"record":"bogus"}}"#,
            "run.record must be",
        ),
    ];
    for (index, (cfg, expected)) in cases.iter().enumerate() {
        let repo = tmp.path().join(format!("bad-{index}"));
        fs::create_dir_all(repo.join(".brigade")).unwrap();
        fs::write(repo.join(".brigade/config.json"), cfg).unwrap();
        let out = isolated_cmd(brigade_bin(), &home)
            .args(["work", "hooks", "install", "--scope", "user", "--target"])
            .arg(&repo)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{cfg}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(expected), "{cfg}: {stderr}");
    }
}

#[cfg(unix)]
#[test]
fn latch_doctor_refuses_symlinked_root_with_trailing_slash() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let real = tmp.path().join("real-repo");
    fs::create_dir_all(real.join(".brigade/work/claude-hooks/sessions")).unwrap();
    let link = tmp.path().join("repo-link");
    symlink(&real, &link).unwrap();
    let with_slash = PathBuf::from(format!("{}/", link.display()));
    let check =
        latch_doctor_check(&with_slash).expect("root symlink with trailing slash must warn");
    assert_eq!(check.status, DoctorStatus::Warn);
    assert!(
        check
            .detail
            .contains("could not read recent Claude hook session state")
    );
}

#[cfg(unix)]
#[test]
fn codex_cleanup_refuses_symlinks_fifo_oversized_and_preserves_mode() {
    use std::ffi::{CString, c_char};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use brigade_cli::hooks::install::{CODEX_HOOK_COMMAND, remove_codex_observe_hooks};

    unsafe extern "C" {
        fn mkfifo(pathname: *const c_char, mode: u32) -> i32;
    }

    let tmp = TempDir::new().unwrap();
    let owned_doc = json!({
        "hooks": {
            "Stop": [{
                "hooks": [
                    {"type": "command", "command": CODEX_HOOK_COMMAND, "async": true},
                    {"type": "command", "command": "echo foreign-codex"}
                ]
            }]
        }
    });

    // Symlinked .codex directory.
    let outside_dir = tmp.path().join("outside-codex");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(outside_dir.join("hooks.json"), "{}").unwrap();
    let symlink_dir_repo = tmp.path().join("symlink-dir-repo");
    fs::create_dir_all(&symlink_dir_repo).unwrap();
    symlink(&outside_dir, symlink_dir_repo.join(".codex")).unwrap();
    assert!(remove_codex_observe_hooks(&symlink_dir_repo).is_some());

    // Symlinked hooks.json.
    let outside_file = tmp.path().join("outside-hooks.json");
    fs::write(&outside_file, "{}").unwrap();
    let symlink_file_repo = tmp.path().join("symlink-file-repo");
    fs::create_dir_all(symlink_file_repo.join(".codex")).unwrap();
    symlink(&outside_file, symlink_file_repo.join(".codex/hooks.json")).unwrap();
    assert!(remove_codex_observe_hooks(&symlink_file_repo).is_some());

    // FIFO must not block or be accepted as hooks.json.
    let fifo_repo = tmp.path().join("fifo-repo");
    fs::create_dir_all(fifo_repo.join(".codex")).unwrap();
    let fifo_path = fifo_repo.join(".codex/hooks.json");
    let c_path = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { mkfifo(c_path.as_ptr(), 0o600) }, 0);
    assert!(remove_codex_observe_hooks(&fifo_repo).is_some());

    // Oversized hooks.json (> 1 MiB) is refused without unbounded read.
    let big_repo = tmp.path().join("big-repo");
    fs::create_dir_all(big_repo.join(".codex")).unwrap();
    let mut big = String::from("{\"hooks\":{},\"pad\":\"");
    big.push_str(&"x".repeat(1_048_577));
    big.push_str("\"}");
    fs::write(big_repo.join(".codex/hooks.json"), big).unwrap();
    assert!(remove_codex_observe_hooks(&big_repo).is_some());

    // Existing custom mode is preserved on atomic replacement.
    let mode_repo = tmp.path().join("mode-repo");
    fs::create_dir_all(mode_repo.join(".codex")).unwrap();
    let hooks_path = mode_repo.join(".codex/hooks.json");
    fs::write(
        &hooks_path,
        serde_json::to_string_pretty(&owned_doc).unwrap(),
    )
    .unwrap();
    fs::set_permissions(&hooks_path, fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(remove_codex_observe_hooks(&mode_repo), None);
    assert_eq!(
        fs::metadata(&hooks_path).unwrap().permissions().mode() & 0o777,
        0o640
    );
    let cleaned: Value = serde_json::from_str(&fs::read_to_string(&hooks_path).unwrap()).unwrap();
    let handlers = cleaned["hooks"]["Stop"][0]["hooks"].as_array().unwrap();
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0]["command"], "echo foreign-codex");
}

#[test]
fn workspace_config_scalar_validation_and_strict_mode_aliases() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let invalid_cases = [
        (
            r#"{"version":1,"depth":"repo","harnesses":["claude"],"code_graph_delta_timeout_seconds":0}"#,
            "code_graph_delta_timeout_seconds must be a positive number",
        ),
        (
            r#"{"version":1,"depth":"repo","harnesses":["claude"],"capture_before_retry":"bogus"}"#,
            "capture_before_retry must be one of",
        ),
        (
            r#"{"version":1,"depth":"repo","harnesses":["claude"],"verify_runs_keep":0}"#,
            "verify_runs_keep must be a positive integer",
        ),
        (
            r#"{"version":1,"depth":"repo","harnesses":["claude"],"verify_runs_keep":true}"#,
            "verify_runs_keep must be a positive integer",
        ),
        (
            r#"{"version":1,"depth":"repo","harnesses":["claude"],"verify_runs_keep":1.0}"#,
            "verify_runs_keep must be a positive integer",
        ),
        (
            r#"{"version":1,"depth":"repo","harnesses":["claude"],"verify_archive_enabled":"yes"}"#,
            "verify_archive_enabled must be true or false",
        ),
        (
            r#"{"version":1,"depth":"repo","harnesses":["claude"],"verify_archive_dir":" "}"#,
            "verify_archive_dir must be a non-empty string",
        ),
        (
            r#"{"version":1,"depth":"repo","harnesses":["claude"],"run_lock_wait_seconds":-1}"#,
            "run_lock_wait_seconds must be a non-negative number",
        ),
        (
            r#"{"version":1,"depth":"repo","harnesses":["claude"],"memory_recall_target":""}"#,
            "memory_recall_target must be a non-empty string when set",
        ),
        (
            r#"{"version":1,"depth":"repo","harnesses":["claude"],"run":[]}"#,
            "run must be an object",
        ),
        (
            r#"{"version":1,"depth":5,"harnesses":["claude"]}"#,
            "unknown depth",
        ),
        (
            r#"{"version":1,"depth":"repo","harnesses":["claude"],"owner":5}"#,
            "not in selected harnesses",
        ),
        (
            r#"{"version":1,"depth":"repo","harnesses":["claude"],"includes":"bogus"}"#,
            "includes must be a list",
        ),
    ];
    for (index, (cfg, expected)) in invalid_cases.iter().enumerate() {
        let repo = tmp.path().join(format!("scalar-bad-{index}"));
        fs::create_dir_all(repo.join(".brigade")).unwrap();
        fs::write(repo.join(".brigade/config.json"), cfg).unwrap();
        let out = isolated_cmd(brigade_bin(), &home)
            .args(["work", "hooks", "install", "--scope", "user", "--target"])
            .arg(&repo)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{cfg}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(expected), "{cfg}: {stderr}");
    }

    for (index, mode) in ["engineer", "enforced", "bogus"].iter().enumerate() {
        let repo = tmp.path().join(format!("strict-alias-{index}"));
        fs::create_dir_all(repo.join(".brigade")).unwrap();
        fs::write(
            repo.join(".brigade/config.json"),
            format!(
                r#"{{"version":1,"depth":"repo","harnesses":["claude"],"work":{{"mode":"{mode}"}}}}"#
            ),
        )
        .unwrap();
        let inst = isolated_cmd(brigade_bin(), &home)
            .args(["work", "hooks", "install", "--target"])
            .arg(&repo)
            .output()
            .unwrap();
        assert!(
            inst.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&inst.stderr)
        );
        let st = isolated_cmd(brigade_bin(), &home)
            .args(["work", "hooks", "status", "--target"])
            .arg(&repo)
            .arg("--json")
            .output()
            .unwrap();
        assert!(st.status.success());
        let payload: Value = serde_json::from_slice(&st.stdout).unwrap();
        assert!(
            payload.get("work_mode").is_none(),
            "{mode} should resolve strict: {payload}"
        );
    }
}

#[cfg(unix)]
#[test]
fn atomic_writes_preserve_custom_modes_and_scripts_gain_exec_bits() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(home.join(".claude/hooks")).unwrap();
    fs::create_dir_all(repo.join(".claude")).unwrap();
    let settings = repo.join(".claude/settings.json");
    fs::write(&settings, "{}").unwrap();
    fs::set_permissions(&settings, fs::Permissions::from_mode(0o640)).unwrap();

    let inst = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "install", "--target"])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(
        inst.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&inst.stderr)
    );
    assert_eq!(
        fs::metadata(&settings).unwrap().permissions().mode() & 0o777,
        0o640
    );

    let wired = tmp.path().join("wired");
    fs::create_dir_all(&wired).unwrap();
    write_claude_workspace_config(&wired, &["claude"]);
    let script = home.join(".claude/hooks").join(HOOK_SCRIPT_NAME);
    fs::write(&script, "old").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o640)).unwrap();
    let user_inst = isolated_cmd(brigade_bin(), &home)
        .args(["work", "hooks", "install", "--scope", "user", "--target"])
        .arg(&wired)
        .output()
        .unwrap();
    assert!(
        user_inst.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&user_inst.stderr)
    );
    assert_eq!(
        fs::metadata(&script).unwrap().permissions().mode() & 0o777,
        0o751
    );
}
