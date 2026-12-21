//! Integration tests for `brigade work verify ci` and closeout helpers.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use brigade_cli::commands::work_verify_ci::{
    closeout_evidence, closeout_summary, verify_ci_with_timeout,
};
use serde_json::Value;
use tempfile::TempDir;

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade")
}

fn git(dir: &Path, home: &Path, args: &[&str]) -> Output {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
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

fn init_repo(dir: &Path, home: &Path) -> String {
    git(dir, home, &["init", "-b", "main"]);
    fs::write(dir.join("README.md"), "hello\n").unwrap();
    git(dir, home, &["add", "README.md"]);
    git(dir, home, &["commit", "-m", "init"]);
    git(
        dir,
        home,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/escoffier-labs/brigadestack.git",
        ],
    );
    String::from_utf8(git(dir, home, &["rev-parse", "HEAD"]).stdout)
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

fn path_with_prefix(prefix: &Path) -> String {
    let base = std::env::var("PATH").unwrap_or_default();
    format!("{}:{base}", prefix.display())
}

fn run_brigade_with_env(args: &[&str], path_env: &str, home: &Path) -> Output {
    Command::new(bin())
        .args(args)
        .env("PATH", path_env)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("brigade should run")
}

#[test]
fn verify_ci_rejects_dirty_tree_and_ignores_brigade_work_runtime() {
    let _env_guard = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir(&home).unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    let head = init_repo(&repo, &home);

    // Dirty tracked file -> exit 2 before contacting gh.
    fs::write(repo.join("README.md"), "modified\n").unwrap();
    let out = Command::new(bin())
        .args(["work", "verify", "ci", "--target", repo.to_str().unwrap()])
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("working tree differs from HEAD"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Restore tracked file and add untracked runtime state under .brigade/work -> treated as clean.
    fs::write(repo.join("README.md"), "hello\n").unwrap();
    fs::create_dir_all(repo.join(".brigade/work/verify-runs")).unwrap();
    fs::write(repo.join(".brigade/work/verify-runs/notes.txt"), "runtime").unwrap();

    #[cfg(unix)]
    {
        let fake_bin = tmp.path().join("bin");
        fs::create_dir(&fake_bin).unwrap();
        write_executable(
            &fake_bin.join("gh"),
            &format!(
                r#"#!/usr/bin/env bash
cat <<'EOF'
[{{"check_runs":[{{"id":10,"name":"ci-gate","head_sha":"{head}","status":"completed","conclusion":"success","app":{{"slug":"github-actions"}},"html_url":"https://github.com/escoffier-labs/brigadestack/runs/10"}}]}}]
EOF
"#
            ),
        );
        let out = run_brigade_with_env(
            &[
                "work",
                "verify",
                "ci",
                "--target",
                repo.to_str().unwrap(),
                "--json",
            ],
            &path_with_prefix(&fake_bin),
            &home,
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(payload["schema"], "brigade.verify_ci.v1");
        assert_eq!(payload["state"], "passed");
        assert_eq!(payload["head_sha"], head);
        assert_eq!(payload["check_name"], "ci-gate");
        assert_eq!(payload["repository"], "escoffier-labs/brigadestack");
        assert!(
            repo.join(format!(".brigade/work/verify-ci/{head}.json"))
                .is_file()
        );
    }
}

#[cfg(unix)]
#[test]
fn verify_ci_states_filtering_custom_check_and_closeout_helpers() {
    let _env_guard = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir(&home).unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    let head = init_repo(&repo, &home);
    let fake_bin = tmp.path().join("bin");
    fs::create_dir(&fake_bin).unwrap();

    // 1. Passed: ignores untrusted app and cancelled run, picks newest decisive run by id.
    write_executable(
        &fake_bin.join("gh"),
        &format!(
            r#"#!/usr/bin/env bash
cat <<'EOF'
[{{"check_runs":[
  {{"id":100,"name":"ci-gate","head_sha":"{head}","status":"completed","conclusion":"failure","app":{{"slug":"untrusted-app"}},"html_url":"https://example.test/100"}},
  {{"id":101,"name":"ci-gate","head_sha":"{head}","status":"completed","conclusion":"cancelled","app":{{"slug":"github-actions"}},"html_url":"https://example.test/101"}},
  {{"id":102,"name":"ci-gate","head_sha":"{head}","status":"completed","conclusion":"failure","app":{{"slug":"github-actions"}},"html_url":"https://example.test/102"}},
  {{"id":105,"name":"ci-gate","head_sha":"{head}","status":"completed","conclusion":"success","app":{{"slug":"github-actions"}},"html_url":"https://example.test/105"}}
]}}]
EOF
"#
        ),
    );
    let out = run_brigade_with_env(
        &["work", "verify", "ci", "--target", repo.to_str().unwrap()],
        &path_with_prefix(&fake_bin),
        &home,
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("CI on HEAD: passed (ci-gate,"),
        "stdout={text}"
    );

    // Verify closeout_evidence + closeout_summary read the persisted record.
    let ev = closeout_evidence(&repo);
    assert_eq!(ev["state"], "passed");
    assert_eq!(ev["head_sha"], head);
    assert!(closeout_summary(&ev).contains("CI on HEAD: passed (ci-gate,"));

    // 2. Failed -> exit 1
    write_executable(
        &fake_bin.join("gh"),
        &format!(
            r#"#!/usr/bin/env bash
cat <<'EOF'
[{{"check_runs":[
  {{"id":200,"name":"ci-gate","head_sha":"{head}","status":"completed","conclusion":"failure","app":{{"slug":"github-actions"}},"html_url":"https://example.test/200"}}
]}}]
EOF
"#
        ),
    );
    let out = run_brigade_with_env(
        &[
            "work",
            "verify",
            "ci",
            "--target",
            repo.to_str().unwrap(),
            "--json",
        ],
        &path_with_prefix(&fake_bin),
        &home,
    );
    assert_eq!(out.status.code(), Some(1));
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["state"], "failed");

    // 3. Pending -> exit 2
    write_executable(
        &fake_bin.join("gh"),
        &format!(
            r#"#!/usr/bin/env bash
cat <<'EOF'
[{{"check_runs":[
  {{"id":201,"name":"ci-gate","head_sha":"{head}","status":"in_progress","conclusion":null,"app":{{"slug":"github-actions"}},"html_url":"https://example.test/201"}}
]}}]
EOF
"#
        ),
    );
    let out = run_brigade_with_env(
        &[
            "work",
            "verify",
            "ci",
            "--target",
            repo.to_str().unwrap(),
            "--json",
        ],
        &path_with_prefix(&fake_bin),
        &home,
    );
    assert_eq!(out.status.code(), Some(2));
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["state"], "pending");

    // 4. Custom --check writes digest-suffixed filename and does not require github-actions app.
    write_executable(
        &fake_bin.join("gh"),
        &format!(
            r#"#!/usr/bin/env bash
cat <<'EOF'
[{{"check_runs":[
  {{"id":300,"name":"custom-lint","head_sha":"{head}","status":"completed","conclusion":"success","app":{{"slug":"other-ci"}},"html_url":"https://example.test/300"}}
]}}]
EOF
"#
        ),
    );
    let out = run_brigade_with_env(
        &[
            "work",
            "verify",
            "ci",
            "--target",
            repo.to_str().unwrap(),
            "--check",
            "custom-lint",
            "--json",
        ],
        &path_with_prefix(&fake_bin),
        &home,
    );
    assert_eq!(out.status.code(), Some(0));
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["state"], "passed");
    assert_eq!(payload["check_name"], "custom-lint");
    let entries: Vec<String> = fs::read_dir(repo.join(".brigade/work/verify-ci"))
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        entries
            .iter()
            .any(|name| name.starts_with(&format!("{head}."))
                && name != &format!("{head}.json")
                && name.ends_with(".json")),
        "expected digest-suffixed filename in {entries:?}"
    );
}

#[cfg(unix)]
#[test]
fn verify_ci_handles_missing_gh_malformed_json_missing_origin_and_timeout() {
    let _env_guard = ENV_LOCK.lock().unwrap();
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir(&home).unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_repo(&repo, &home);

    // 1. Missing gh on PATH -> exit 2, unknown state
    let empty_bin = tmp.path().join("empty-bin");
    fs::create_dir(&empty_bin).unwrap();
    let git_path =
        String::from_utf8(Command::new("which").arg("git").output().unwrap().stdout).unwrap();
    std::os::unix::fs::symlink(git_path.trim(), empty_bin.join("git")).unwrap();

    let out = run_brigade_with_env(
        &[
            "work",
            "verify",
            "ci",
            "--target",
            repo.to_str().unwrap(),
            "--json",
        ],
        empty_bin.to_str().unwrap(),
        &home,
    );
    assert_eq!(out.status.code(), Some(2));
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["state"], "unknown");
    assert!(
        payload["reason"]
            .as_str()
            .unwrap()
            .contains("gh is unavailable"),
        "payload={payload}"
    );

    // 2. Malformed JSON from gh -> exit 2, unknown state
    let fake_bin = tmp.path().join("bin");
    fs::create_dir(&fake_bin).unwrap();
    write_executable(
        &fake_bin.join("gh"),
        "#!/usr/bin/env bash\necho '{not-valid-json'\n",
    );
    let out = run_brigade_with_env(
        &[
            "work",
            "verify",
            "ci",
            "--target",
            repo.to_str().unwrap(),
            "--json",
        ],
        &path_with_prefix(&fake_bin),
        &home,
    );
    assert_eq!(out.status.code(), Some(2));
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["state"], "unknown");

    // 3. Timeout via verify_ci_with_timeout (short 150ms budget against sleeping gh)
    write_executable(&fake_bin.join("gh"), "#!/usr/bin/env bash\nsleep 5\n");
    let prev_path = std::env::var_os("PATH");
    let prev_home = std::env::var_os("HOME");
    unsafe {
        std::env::set_var("PATH", path_with_prefix(&fake_bin));
        std::env::set_var("HOME", &home);
    }
    let outcome = verify_ci_with_timeout(&repo, "ci-gate", true, Duration::from_millis(150));
    if let Some(p) = prev_path {
        unsafe {
            std::env::set_var("PATH", p);
        }
    }
    if let Some(h) = prev_home {
        unsafe {
            std::env::set_var("HOME", h);
        }
    }
    assert_eq!(outcome.exit_code, 2);
    let payload: Value = serde_json::from_str(outcome.stdout.as_deref().unwrap()).unwrap();
    assert_eq!(payload["state"], "unknown");
    assert!(
        payload["reason"].as_str().unwrap().contains("timed out"),
        "payload={payload}"
    );

    // 4. Missing origin remote -> exit 2 with actionable diagnostic
    git(&repo, &home, &["remote", "remove", "origin"]);
    let out = run_brigade_with_env(
        &["work", "verify", "ci", "--target", repo.to_str().unwrap()],
        &path_with_prefix(&fake_bin),
        &home,
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("No GitHub origin remote was found"),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
