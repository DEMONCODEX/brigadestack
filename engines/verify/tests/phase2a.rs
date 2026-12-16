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
    // Guarded by Python presence: if no interpreter exists in the
    // environment this test asserts only the env-map contract.
    let spec = EnvSpec::default();
    let env = build_scrubbed_env(&spec, &process_env());
    assert!(!env.vars.contains_key("PYTEST_ADDOPTS"));

    let Some(python) = find_python() else {
        return;
    };
    let mut cmd = Command::new(&python);
    cmd.args(["-c", "import os, json; print(json.dumps(dict(os.environ)))"]);
    // Sentinels set on the command before apply: env_clear inside
    // apply must remove even explicitly-set caller variables. Without
    // a sentinel this test would pass vacuously on a clean parent env.
    cmd.env("PYTEST_ADDOPTS", "-p evil-sentinel");
    cmd.env("BRIGADE_SENTINEL_LEAK", "yes");
    env.apply(&mut cmd);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "python child failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let child_env: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let Some(map) = child_env.as_object() else {
        panic!("child env is not an object: {child_env}");
    };
    for leaked in [
        "PYTEST_ADDOPTS",
        "PYTEST_PLUGINS",
        "PYTHONPATH",
        "BRIGADE_SENTINEL_LEAK",
    ] {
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

#[test]
fn default_ref_cannot_manufacture_base_pinned_custody() {
    // Review regression: --default-ref HEAD would merge-base the
    // subject with itself and read control files from the subject.
    let repo_dir = tempfile::tempdir().unwrap();
    let root = repo_dir.path();
    let _ = make_repo(root);
    for bad_ref in ["HEAD", "refs/heads/feature", "origin/main"] {
        let out_dir = tempfile::tempdir().unwrap();
        let mut opts = opts_for(root, out_dir.path().join("snap"));
        opts.commit = Some("HEAD".to_string());
        opts.default_ref = Some(bad_ref.to_string());
        let err = materialize(&opts).expect_err("non-remote default ref must fail");
        assert!(
            format!("{err:#}").contains("remote-tracking"),
            "{bad_ref}: {err:#}"
        );
    }
}

#[test]
fn output_inside_root_is_rejected() {
    let repo_dir = tempfile::tempdir().unwrap();
    let root = repo_dir.path();
    let _ = make_repo(root);
    let mut opts = opts_for(root, root.join("snap-inside"));
    opts.commit = Some("HEAD".to_string());
    let err = materialize(&opts).expect_err("out inside root must fail");
    assert!(format!("{err:#}").contains("inside"), "{err:#}");
}

#[test]
fn subdirectory_root_still_pins_the_repository_control_file() {
    let repo_dir = tempfile::tempdir().unwrap();
    let root = repo_dir.path();
    let (base_oid, _) = make_repo(root);
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("snap");
    let mut opts = opts_for(&root.join("src"), out.clone());
    opts.commit = Some("HEAD".to_string());
    let manifest = materialize(&opts).unwrap();
    assert_eq!(manifest.base.source, BaseSourceKind::MergeBase);
    assert_eq!(manifest.base.commit.as_deref(), Some(base_oid.as_str()));
    assert_eq!(
        std::fs::read_to_string(out.join("control/verify/required-check.json")).unwrap(),
        BASE_DECLARATION
    );
    // Committed snapshots are full-tree regardless of the root dir.
    assert!(out.join("tree/src/foo.py").exists());
    unseal_writable(&out).unwrap();
}

#[test]
fn digest_matches_independent_recomputation() {
    let repo_dir = tempfile::tempdir().unwrap();
    let root = repo_dir.path();
    let _ = make_repo(root);
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("snap");
    let mut opts = opts_for(root, out.clone());
    opts.commit = Some("HEAD".to_string());
    let manifest = materialize(&opts).unwrap();
    let mut canonical = String::new();
    for f in &manifest.files {
        canonical.push_str(&format!("file\0{}\0{}\0{}\n", f.path, f.mode, f.sha256));
    }
    for l in &manifest.links {
        canonical.push_str(&format!("link\0{}\0{}\n", l.path, l.target_sha256));
    }
    for s in &manifest.skipped {
        canonical.push_str(&format!("skipped\0{}\0{}\n", s.path, s.reason));
    }
    for c in &manifest.control_files {
        let label = match c.source {
            brigade_verify_engine::ControlSource::Base => "base",
            brigade_verify_engine::ControlSource::Worktree => "worktree",
            brigade_verify_engine::ControlSource::Missing => "missing",
        };
        canonical.push_str(&format!(
            "control\0{}\0{}\0{}\n",
            c.path,
            c.sha256.as_deref().unwrap_or(""),
            label
        ));
    }
    assert_eq!(manifest.snapshot_digest, sha256_hex(canonical.as_bytes()));
    unseal_writable(&out).unwrap();
}

#[test]
fn fallback_advances_past_tip_without_control_to_head_then_worktree() {
    let repo_dir = tempfile::tempdir().unwrap();
    let root = repo_dir.path();
    std::fs::create_dir_all(root).unwrap();
    git(root, &["init", "-q", "-b", "main", "."]);
    git(root, &["config", "user.email", "test@example.com"]);
    git(root, &["config", "user.name", "Phase 2A Test"]);
    git(root, &["config", "commit.gpgsign", "false"]);
    // Tip has NO declaration; the orphan HEAD will carry the only one.
    write(root, "a.py", "x = 1\n");
    let tip = commit_all(root, "tip-no-declaration");
    git(root, &["remote", "add", "origin", root.to_str().unwrap()]);
    git(root, &["update-ref", "refs/remotes/origin/main", &tip]);
    git(
        root,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
        ],
    );
    git(root, &["checkout", "-q", "--orphan", "orphan"]);
    git(root, &["rm", "-q", "-rf", "."]);
    write(root, "verify/required-check.json", BASE_DECLARATION);
    write(root, "other.txt", "orphan\n");
    commit_all(root, "orphan-with-declaration");

    let base = resolve_base(root, Some("HEAD"), None, &process_env());
    assert_eq!(base.source, BaseSourceKind::Head, "{base:?}");
    assert_eq!(base.custody(), CustodyClass::FallbackHead);

    // Remove the declaration from HEAD's tree (new orphan commit) and
    // leave it only as an uncommitted worktree file: source = worktree.
    git(root, &["rm", "-q", "verify/required-check.json"]);
    commit_all(root, "orphan-without-declaration");
    write(root, "verify/required-check.json", BASE_DECLARATION);
    let base = resolve_base(root, Some("HEAD"), None, &process_env());
    assert_eq!(base.source, BaseSourceKind::Worktree, "{base:?}");
    assert_eq!(base.custody(), CustodyClass::FallbackWorktree);

    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("snap");
    let mut opts = opts_for(root, out.clone());
    opts.commit = Some("HEAD".to_string());
    let manifest = materialize(&opts).unwrap();
    assert_eq!(manifest.base.source, BaseSourceKind::Worktree);
    assert_eq!(
        std::fs::read_to_string(out.join("control/verify/required-check.json")).unwrap(),
        BASE_DECLARATION
    );
    unseal_writable(&out).unwrap();
}

#[test]
fn gitlink_is_recorded_in_skipped() {
    let repo_dir = tempfile::tempdir().unwrap();
    let root = repo_dir.path();
    let _ = make_repo(root);
    let base_oid = git_text(root, &["rev-parse", "HEAD~1"]);
    git(
        root,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{base_oid},submodule"),
        ],
    );
    git(root, &["commit", "-q", "-m", "add gitlink"]);
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("snap");
    let mut opts = opts_for(root, out.clone());
    opts.commit = Some("HEAD".to_string());
    let manifest = materialize(&opts).unwrap();
    assert!(
        manifest
            .skipped
            .iter()
            .any(|s| s.path == "submodule" && s.reason == "gitlink_not_materialized"),
        "{:?}",
        manifest.skipped
    );
    unseal_writable(&out).unwrap();
}

#[test]
fn oversized_committed_file_is_skipped_from_its_size() {
    let repo_dir = tempfile::tempdir().unwrap();
    let root = repo_dir.path();
    let _ = make_repo(root);
    // 64 MiB + 1 byte: committed, then skipped by size before reading.
    let big = vec![0u8; 64 * 1024 * 1024 + 1];
    std::fs::write(root.join("big.bin"), &big).unwrap();
    drop(big);
    commit_all(root, "add oversized blob");
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("snap");
    let mut opts = opts_for(root, out.clone());
    opts.commit = Some("HEAD".to_string());
    let manifest = materialize(&opts).unwrap();
    assert!(
        manifest
            .skipped
            .iter()
            .any(|s| s.path == "big.bin" && s.reason == "too_large"),
        "{:?}",
        manifest.skipped
    );
    assert!(!manifest.files.iter().any(|f| f.path == "big.bin"));
    assert!(!out.join("tree/big.bin").exists());
    unseal_writable(&out).unwrap();
}

#[test]
fn many_files_snapshot_completes_without_pipe_deadlock() {
    // Regression for the cat-file batch deadlock: the writer thread
    // feeds OIDs while the reader drains stdout.
    let repo_dir = tempfile::tempdir().unwrap();
    let root = repo_dir.path();
    let _ = make_repo(root);
    for i in 0..800 {
        write(root, &format!("many/f{i:04}.txt"), &format!("file {i}\n"));
    }
    commit_all(root, "many files");
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("snap");
    let mut opts = opts_for(root, out.clone());
    opts.commit = Some("HEAD".to_string());
    let manifest = materialize(&opts).unwrap();
    assert!(
        manifest.files.len() >= 800,
        "expected >= 800 files, got {}",
        manifest.files.len()
    );
    unseal_writable(&out).unwrap();
}

#[test]
fn executable_control_file_mode_is_preserved_in_manifest_and_seal() {
    let repo_dir = tempfile::tempdir().unwrap();
    let root = repo_dir.path();
    std::fs::create_dir_all(root).unwrap();
    git(root, &["init", "-q", "-b", "main", "."]);
    git(root, &["config", "user.email", "test@example.com"]);
    git(root, &["config", "user.name", "Phase 2A Test"]);
    git(root, &["config", "commit.gpgsign", "false"]);
    write(root, "verify/required-check.json", BASE_DECLARATION);
    git(root, &["add", "-A"]);
    git(
        root,
        &["update-index", "--chmod=+x", "verify/required-check.json"],
    );
    git(root, &["commit", "-q", "-m", "base exec decl"]);
    let base_oid = git_text(root, &["rev-parse", "HEAD"]);
    git(root, &["remote", "add", "origin", root.to_str().unwrap()]);
    git(root, &["update-ref", "refs/remotes/origin/main", &base_oid]);
    git(
        root,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
        ],
    );
    git(root, &["checkout", "-q", "-b", "feature"]);
    write(root, "src.py", "x = 1\n");
    commit_all(root, "feature");
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("snap");
    let mut opts = opts_for(root, out.clone());
    opts.commit = Some("HEAD".to_string());
    let manifest = materialize(&opts).unwrap();
    let record = &manifest.control_files[0];
    assert_eq!(record.mode.as_deref(), Some("100755"), "{record:?}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(out.join("control/verify/required-check.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(
            mode & 0o111,
            0,
            "control file must stay executable, mode {mode:o}"
        );
        assert_eq!(
            mode & 0o222,
            0,
            "control file must be sealed, mode {mode:o}"
        );
    }
    unseal_writable(&out).unwrap();
}

#[test]
fn sealed_directory_mutation_matches_the_platform_guarantee() {
    let repo_dir = tempfile::tempdir().unwrap();
    let root = repo_dir.path();
    let _ = make_repo(root);
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("snap");
    let opts = opts_for(root, out.clone());
    let _ = materialize(&opts).unwrap();
    let probe = out.join("tree/should-not-exist.txt");
    let created = std::fs::write(&probe, "x\n");
    #[cfg(unix)]
    assert!(
        created.is_err(),
        "Unix sealed dir must refuse entry creation"
    );
    #[cfg(not(unix))]
    {
        // Windows: the readonly directory attribute does not stop
        // entry creation; only file contents are sealed. The docs
        // state this limitation instead of claiming otherwise.
        assert!(
            created.is_ok(),
            "Windows sealed dir allows entry creation (documented)"
        );
        std::fs::remove_file(&probe).unwrap();
    }
    unseal_writable(&out).unwrap();
}

#[cfg(unix)]
#[test]
fn committed_symlinks_internal_materialize_and_escaping_are_skipped() {
    let repo_dir = tempfile::tempdir().unwrap();
    let root = repo_dir.path();
    let _ = make_repo(root);
    std::os::unix::fs::symlink("foo.py", root.join("src/inner_link.py")).unwrap();
    std::os::unix::fs::symlink("../../outside.py", root.join("src/escape_link.py")).unwrap();
    commit_all(root, "add symlinks");
    let out_dir = tempfile::tempdir().unwrap();
    let out = out_dir.path().join("snap");
    let mut opts = opts_for(root, out.clone());
    opts.commit = Some("HEAD".to_string());
    let manifest = materialize(&opts).unwrap();
    assert!(
        manifest.links.iter().any(|l| l.path == "src/inner_link.py"),
        "links={:?} skipped={:?}",
        manifest.links,
        manifest.skipped
    );
    let eta = out.join("tree/src/inner_link.py");
    assert!(eta.symlink_metadata().unwrap().file_type().is_symlink());
    assert!(
        manifest
            .skipped
            .iter()
            .any(|s| s.path == "src/escape_link.py" && s.reason == "symlink_escapes_snapshot"),
        "{:?}",
        manifest.skipped
    );
    assert!(!out.join("tree/src/escape_link.py").exists());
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
