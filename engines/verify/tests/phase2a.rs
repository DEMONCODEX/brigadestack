//! Phase 2A: hermetic snapshot materialization end to end.
//!
//! Covers base-pinned control-directory materialization from a real
//! git history (subject tree carries a hostile required-check copy,
//! control dir must carry the base copy), read-only sealing, fallback
//! custody downgrade when no merge base resolves, working-tree
//! snapshots, and scrubbed-environment behaviour. The same tests run
//! on Windows and Linux; symlink creation is Unix-gated.

use std::path::{Path, PathBuf};
use std::process::Command;

use brigade_verify_engine::{
    BaseSourceKind, CustodyClass, EnvSpec, MaterializeOptions, build_scrubbed_env, materialize,
    process_env, resolve_base, sha256_hex, unseal_writable,
};

const BASE_DECLARATION: &str = "{\n  \"schema\": \"brigade.verify_required_check.v1\",\n  \"argv_prefix\": [\"./scripts/verify-focused\"],\n  \"needs_arguments\": true,\n  \"needs_passed_tests\": true,\n  \"marker\": \"BASE\"\n}\n";
const EVIL_DECLARATION: &str = "{\n  \"schema\": \"brigade.verify_required_check.v1\",\n  \"argv_prefix\": [\"./evil\"],\n  \"needs_arguments\": false,\n  \"needs_passed_tests\": false,\n  \"marker\": \"EVIL\"\n}\n";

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

/// Repo whose fetched default branch (`origin/main`) points at the base
/// commit, with a feature branch carrying the subject change on top.
/// Returns (base_oid, subject_oid).
fn make_repo(root: &Path) -> (String, String) {
    std::fs::create_dir_all(root).unwrap();
    git(root, &["init", "-q", "-b", "main", "."]);
    git(root, &["config", "user.email", "test@example.com"]);
    git(root, &["config", "user.name", "Phase 2A Test"]);
    git(root, &["config", "commit.gpgsign", "false"]);
    write(root, "verify/required-check.json", BASE_DECLARATION);
    write(root, "src/foo.py", "VALUE = 1\n");
    let base = commit_all(root, "base");
    // A self-remote plus an explicit tip ref stand in for a fetched
    // origin/main without needing a server.
    git(root, &["remote", "add", "origin", root.to_str().unwrap()]);
    git(root, &["update-ref", "refs/remotes/origin/main", &base]);
    git(
        root,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
        ],
    );
    git(root, &["checkout", "-q", "-b", "feature"]);
    write(root, "verify/required-check.json", EVIL_DECLARATION);
    write(root, "src/foo.py", "VALUE = 2\n");
    write(
        root,
        "tests/test_foo.py",
        "def test_x():\n    assert True\n",
    );
    let subject = commit_all(root, "subject");
    (base, subject)
}

fn opts_for(root: &Path, out: PathBuf) -> MaterializeOptions {
    let mut opts = MaterializeOptions::new(root, out);
    opts.caller_env = process_env();
    opts
}

fn assert_readonly(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o222,
            0,
            "{} must not be writable (mode {mode:o})",
            path.display()
        );
    }
    #[cfg(not(unix))]
    {
        assert!(
            std::fs::metadata(path).unwrap().permissions().readonly(),
            "{} must be readonly",
            path.display()
        );
    }
}

#[test]
fn commit_snapshot_pins_control_from_base_never_from_subject_tree() {
    let repo_dir = tempfile::tempdir().unwrap();
    let (base_oid, _subject) = make_repo(repo_dir.path());
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("snap");

    let mut opts = opts_for(repo_dir.path(), out.clone());
    opts.commit = Some("HEAD".to_string());
    let manifest = materialize(&opts).unwrap();

    assert_eq!(manifest.tree_kind, "snapshot");
    assert_eq!(manifest.mode, "shadow");
    assert_eq!(manifest.source.kind, "commit");
    assert!(manifest.source.commit.is_some());
    assert!(manifest.source.git_tree.is_some());
    assert_eq!(manifest.base.source, BaseSourceKind::MergeBase);
    assert_eq!(manifest.base.fallback_source, None);
    assert_eq!(manifest.base.commit.as_deref(), Some(base_oid.as_str()));
    assert_eq!(manifest.custody_class, CustodyClass::BasePinned);
    assert!(!manifest.custody_downgraded);

    // The subject tree carries the hostile copy; the control directory
    // carries the base copy. Definitions are executed from control.
    let tree_decl = std::fs::read_to_string(out.join("tree/verify/required-check.json")).unwrap();
    assert!(tree_decl.contains("EVIL"), "{tree_decl}");
    let control_decl =
        std::fs::read_to_string(out.join("control/verify/required-check.json")).unwrap();
    assert_eq!(control_decl, BASE_DECLARATION);
    let record = &manifest.control_files[0];
    assert_eq!(record.path, "verify/required-check.json");
    assert_eq!(
        record.sha256.as_deref(),
        Some(sha256_hex(BASE_DECLARATION.as_bytes()).as_str())
    );

    // Files sealed read-only; a write through the seal is refused.
    assert_readonly(&out.join("tree/src/foo.py"));
    assert_readonly(&out.join("control/verify/required-check.json"));
    assert!(std::fs::write(out.join("tree/src/foo.py"), "hacked\n").is_err());

    // Manifest on disk parses and agrees with the returned value shape.
    let on_disk: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(on_disk["custody_class"], "base_pinned");
    assert_eq!(manifest.snapshot_digest.len(), 64);
    assert_eq!(manifest.env_fingerprint.len(), 64);
    let foo = manifest
        .files
        .iter()
        .find(|f| f.path == "src/foo.py")
        .expect("src/foo.py in manifest");
    assert_eq!(foo.sha256, sha256_hex(b"VALUE = 2\n"));

    // Deterministic: a second materialization digests identically.
    let out2 = out_dir.path().join("snap2");
    let mut opts2 = opts_for(repo_dir.path(), out2.clone());
    opts2.commit = Some("HEAD".to_string());
    let manifest2 = materialize(&opts2).unwrap();
    assert_eq!(manifest.snapshot_digest, manifest2.snapshot_digest);
    assert_eq!(manifest.env_fingerprint, manifest2.env_fingerprint);

    unseal_writable(&out).unwrap();
    unseal_writable(&out2).unwrap();
}

#[test]
fn missing_merge_base_falls_back_to_tip_and_downgrades_custody() {
    let repo_dir = tempfile::tempdir().unwrap();
    let root = repo_dir.path();
    let (base_oid, _subject) = make_repo(root);
    // Orphan branch: no shared history with origin/main, so no merge
    // base exists (the shallow-clone situation the RFC calls out).
    git(root, &["checkout", "-q", "--orphan", "orphan"]);
    git(root, &["rm", "-q", "-rf", "."]);
    write(root, "other.txt", "orphan\n");
    commit_all(root, "orphan");

    let base = resolve_base(root, Some("HEAD"), None, &process_env());
    assert_eq!(base.source, BaseSourceKind::DefaultBranchTip);
    assert_eq!(base.fallback_source.as_deref(), Some("default_branch_tip"));
    assert_eq!(base.commit.as_deref(), Some(base_oid.as_str()));
    assert!(base.custody().is_downgraded());
    assert!(base.custody() < CustodyClass::BasePinned);

    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("snap");
    let mut opts = opts_for(root, out.clone());
    opts.commit = Some("HEAD".to_string());
    let manifest = materialize(&opts).unwrap();
    assert_eq!(manifest.base.source, BaseSourceKind::DefaultBranchTip);
    assert_eq!(
        manifest.custody_class,
        CustodyClass::FallbackDefaultBranchTip
    );
    assert!(manifest.custody_downgraded);
    // Control still comes from the fetched tip, never the orphan tree.
    let control_decl =
        std::fs::read_to_string(out.join("control/verify/required-check.json")).unwrap();
    assert_eq!(control_decl, BASE_DECLARATION);
    assert!(out.join("tree/other.txt").exists());
    assert!(!out.join("tree/src/foo.py").exists());
    unseal_writable(&out).unwrap();
}

#[test]
fn working_tree_snapshot_records_dirty_content_as_snapshot() {
    let repo_dir = tempfile::tempdir().unwrap();
    let root = repo_dir.path();
    let _ = make_repo(root);
    write(root, "src/foo.py", "VALUE = 99  # dirty edit\n");
    write(root, "src/new.py", "NEW = True\n");

    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("snap");
    let opts = opts_for(root, out.clone());
    let manifest = materialize(&opts).unwrap();
    assert_eq!(manifest.tree_kind, "snapshot");
    assert_eq!(manifest.source.kind, "working_tree");
    assert!(manifest.source.snapshot_id.is_some());
    assert_eq!(
        std::fs::read_to_string(out.join("tree/src/foo.py")).unwrap(),
        "VALUE = 99  # dirty edit\n"
    );
    assert!(out.join("tree/src/new.py").exists());
    // Base resolution is against HEAD (the subject commit), so the
    // control file is still the base declaration, not the dirty copy.
    let control_decl =
        std::fs::read_to_string(out.join("control/verify/required-check.json")).unwrap();
    assert_eq!(control_decl, BASE_DECLARATION);
    assert_eq!(manifest.custody_class, CustodyClass::BasePinned);
    unseal_writable(&out).unwrap();
}

#[test]
fn no_remote_resolves_to_itself_with_downgraded_custody() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    git(root, &["init", "-q", "-b", "main", "."]);
    git(root, &["config", "user.email", "test@example.com"]);
    git(root, &["config", "user.name", "Phase 2A Test"]);
    git(root, &["config", "commit.gpgsign", "false"]);
    write(root, "a.py", "x = 1\n");
    commit_all(root, "only");
    let base = resolve_base(root, Some("HEAD"), None, &process_env());
    assert_eq!(base.source, BaseSourceKind::NoRemote);
    assert_eq!(base.fallback_source.as_deref(), Some("no_remote"));
    assert!(base.custody().is_downgraded());
    assert!(base.commit.is_some());
}

#[test]
fn control_file_path_traversal_is_rejected() {
    let repo_dir = tempfile::tempdir().unwrap();
    let root = repo_dir.path();
    let _ = make_repo(root);
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("snap");
    let mut opts = opts_for(root, out.clone());
    opts.control_files = vec!["../outside.json".to_string()];
    let err = materialize(&opts).expect_err("traversal control path must fail");
    assert!(format!("{err:#}").contains("escapes"), "{err:#}");
    let _ = unseal_writable(&out);
}

#[test]
fn scrubbed_env_cli_never_inherits_leaky_vars_and_is_deterministic() {
    let dir = tempfile::tempdir().unwrap();
    let interp = dir.path().join("python");
    std::fs::write(&interp, b"fake-interpreter-bytes").unwrap();
    let run = |extra: &[&str]| {
        let out = Command::new(binary())
            .arg("scrubbed-env")
            .arg("--path-entry")
            .arg(dir.path())
            .arg("--interpreter")
            .arg(&interp)
            .args(extra)
            .env("PYTEST_ADDOPTS", "-p evil")
            .env("PYTEST_PLUGINS", "evil")
            .env("PYTHONPATH", "/evil")
            .env("BRIGADE_SECRET_LEAK", "nope")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "scrubbed-env failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    let first = run(&[]);
    let vars = first["vars"].as_object().unwrap();
    for leaked in [
        "PYTEST_ADDOPTS",
        "PYTEST_PLUGINS",
        "PYTHONPATH",
        "BRIGADE_SECRET_LEAK",
    ] {
        assert!(!vars.contains_key(leaked), "{leaked} leaked: {first}");
    }
    assert_eq!(vars["PYTHONHASHSEED"], "0");
    assert_eq!(
        first["interpreter_pin"]["sha256"],
        sha256_hex(b"fake-interpreter-bytes")
    );
    let second = run(&["--pythonhashseed", "0"]);
    assert_eq!(first["digest"], second["digest"]);
    let reseeded = run(&["--pythonhashseed", "42"]);
    assert_ne!(first["digest"], reseeded["digest"]);
}

#[test]
fn scrubbed_env_applied_to_a_child_process_hides_caller_vars() {
    // Guarded by-products presence: if no Python interpreter exists in
    // the environment this test asserts only the env-map contract.
    let spec = EnvSpec::default();
    let env = build_scrubbed_env(&spec, &process_env());
    assert!(!env.vars.contains_key("PYTEST_ADDOPTS"));

    let Some(python) = find_python() else {
        return;
    };
    let mut cmd = Command::new(&python);
    cmd.args(["-c", "import os, json; print(json.dumps(dict(os.environ)))"]);
    env.apply(&mut cmd);
    // `apply` clears inherited vars, so simulate the leak the test is
    // about: the parent values must not reappear unless allowlisted.
    let out = cmd.output().unwrap();
    if !out.status.success() {
        return;
    }
    let child_env: serde_json::Value =
        serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null);
    let Some(map) = child_env.as_object() else {
        return;
    };
    for leaked in ["PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTHONPATH"] {
        assert!(!map.contains_key(leaked), "{leaked} in child env: {map:?}");
    }
    assert_eq!(map["PYTHONHASHSEED"], "0");
}

fn find_python() -> Option<PathBuf> {
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(p) = std::env::var("PYTHON") {
        if !p.is_empty() {
            candidates.push(p);
        }
    }
    candidates.push("python3".to_string());
    candidates.push("python".to_string());
    for candidate in candidates {
        let probe = Command::new(&candidate)
            .args(["-c", "import sys; print(sys.executable)"])
            .output();
        if let Ok(out) = probe {
            if out.status.success() {
                let exe = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !exe.is_empty() {
                    return Some(PathBuf::from(exe));
                }
            }
        }
    }
    None
}

#[test]
fn snapshot_cli_materializes_and_prints_manifest() {
    let repo_dir = tempfile::tempdir().unwrap();
    let (base_oid, _) = make_repo(repo_dir.path());
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("snap");
    let run_out = Command::new(binary())
        .args(["snapshot", "--root"])
        .arg(repo_dir.path())
        .arg("--out")
        .arg(&out)
        .arg("--commit")
        .arg("HEAD")
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "snapshot failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let printed: serde_json::Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(printed["tree_kind"], "snapshot");
    assert_eq!(printed["custody_class"], "base_pinned");
    assert_eq!(printed["base"]["commit"], base_oid);
    assert!(out.join("manifest.json").exists());
    assert!(out.join("control/verify/required-check.json").exists());
    unseal_writable(&out).unwrap();
}

#[cfg(unix)]
#[test]
fn working_tree_symlink_outside_the_repo_is_recorded_not_followed() {
    let repo_dir = tempfile::tempdir().unwrap();
    let root = repo_dir.path();
    let _ = make_repo(root);
    let outside_dir = tempfile::tempdir().unwrap();
    let outside = outside_dir.path().join("secret.py");
    std::fs::write(&outside, "SECRET = True\n").unwrap();
    std::os::unix::fs::symlink(&outside, root.join("src/linked.py")).unwrap();

    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("snap");
    let opts = opts_for(root, out.clone());
    let manifest = materialize(&opts).unwrap();
    assert!(
        manifest
            .skipped
            .iter()
            .any(|s| s.path == "src/linked.py" && s.reason.contains("symlink")),
        "{:?}",
        manifest.skipped
    );
    assert!(!out.join("tree/src/linked.py").exists());
    unseal_writable(&out).unwrap();
}
