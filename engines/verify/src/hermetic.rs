//! Hermetic snapshot execution substrate (RFC 3.2, Phase 2A).
//!
//! This module materializes an immutable workspace snapshot for later
//! verification runs and prepares the scrubbed environment those runs
//! will use. It deliberately does NOT execute any check: Phase 2A is
//! the custody substrate in shadow/opt-in mode, and the Python gate
//! keeps deciding. Phase 2B (Verifier Principal signing) and the TIA
//! cutover build on the boundary defined here.
//!
//! Layout produced by [`materialize`]:
//!
//! ```text
//! <out>/tree/        read-only snapshot of the subject tree
//! <out>/control/     read-only base-pinned policy and check files
//! <out>/manifest.json  engine-owned record of both, with digests
//! ```
//!
//! Custody rules enforced here:
//!
//! - Control files (policy and check definitions) are read from the
//!   resolved base tree - merge base with the fetched default branch
//!   first - and materialized under `control/` before any test process
//!   could start. Copies inside `tree/` are subject files; they are
//!   never executed as definitions and never consulted for policy.
//! - When no merge base resolves (shallow clones, orphan branches),
//!   fallback sources are tried in the Python gate's order: fetched
//!   default-branch tip, then local `HEAD`, then the working tree. The
//!   fallback source is recorded and the custody class is downgraded
//!   ([`CustodyClass`]) instead of silently counting the same.
//! - Tree materialization treats the tree as hostile input: paths are
//!   validated repo-relative, symlink targets escaping the snapshot are
//!   never created or followed, gitlinks are skipped, and oversized
//!   files are recorded in `skipped` instead of being read unbounded.
//! - Sealing makes `tree/` and `control/` read-only. On a single-user
//!   host this is a cooperative boundary (the owner can always chmod),
//!   per the RFC section 4 residual-risk note; it stops test processes
//!   and accidents, and Phase 2B custody is what upgrades the claim.
//!
//! [`build_scrubbed_env`] replaces caller-environment inheritance with
//! an explicit allowlist so `PYTEST_ADDOPTS`, `PYTEST_PLUGINS`, and
//! `PYTHONPATH` cannot leak into a verdict. There is intentionally no
//! API to add arbitrary variables: the allowlist is code, not config.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::planner::normalize_path;
use crate::sha256::sha256_hex;

pub const REQUIRED_CHECK_PATH: &str = "verify/required-check.json";
pub const MANIFEST_SCHEMA: &str = "brigade.verify_hermetic_snapshot.v1";
/// Largest control file materialized from the base tree (1 MiB, the
/// same bound the Python gate applies to the required-check file).
pub const MAX_CONTROL_BYTES: usize = 1024 * 1024;
/// Largest single tree file copied into a snapshot. Larger files are
/// recorded in `skipped` with reason `too_large`, never silently read.
pub const MAX_TREE_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Where the effective base (policy source) came from. `merge_base` is
/// the only full-custody source; every other variant is a recorded
/// fallback for shallow clones or missing history (RFC 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaseSourceKind {
    MergeBase,
    DefaultBranchTip,
    Head,
    Worktree,
    /// No remote at all: the base is HEAD itself. There is no fetched
    /// default branch to prove a merge base against, so custody is
    /// downgraded even though the Python gate resolves this case
    /// without a fallback marker.
    NoRemote,
    /// No usable source at all (policy is audit-only / missing).
    None,
}

impl BaseSourceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::MergeBase => "merge_base",
            Self::DefaultBranchTip => "default_branch_tip",
            Self::Head => "head",
            Self::Worktree => "worktree",
            Self::NoRemote => "no_remote",
            Self::None => "none",
        }
    }

    /// Python-gate stamp vocabulary: `null` only for a resolved merge
    /// base. Every 2A fallback is named, including `no_remote`.
    pub fn fallback_source(self) -> Option<&'static str> {
        match self {
            Self::MergeBase => None,
            Self::DefaultBranchTip => Some("default_branch_tip"),
            Self::Head => Some("head"),
            Self::Worktree => Some("worktree"),
            Self::NoRemote => Some("no_remote"),
            Self::None => Some("none"),
        }
    }

    pub fn custody(self) -> CustodyClass {
        match self {
            Self::MergeBase => CustodyClass::BasePinned,
            Self::DefaultBranchTip => CustodyClass::FallbackDefaultBranchTip,
            Self::Head | Self::NoRemote => CustodyClass::FallbackHead,
            Self::Worktree => CustodyClass::FallbackWorktree,
            Self::None => CustodyClass::None,
        }
    }
}

/// Custody class recorded in the manifest. Ordered by rank: a fallback
/// source never ranks at or above base-pinned custody.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustodyClass {
    None = 0,
    FallbackWorktree = 1,
    FallbackHead = 2,
    FallbackDefaultBranchTip = 3,
    BasePinned = 4,
}

impl CustodyClass {
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::FallbackWorktree => "fallback_worktree",
            Self::FallbackHead => "fallback_head",
            Self::FallbackDefaultBranchTip => "fallback_default_branch_tip",
            Self::BasePinned => "base_pinned",
        }
    }

    pub fn is_downgraded(self) -> bool {
        self != Self::BasePinned
    }
}

/// Resolved effective base for policy materialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseResolution {
    pub source: BaseSourceKind,
    /// Base commit the control files were (or would be) read from.
    /// `None` only for the worktree and no-source cases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// Fetched default-branch tip the merge base was computed against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch_tip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// `null` exactly when `source` is `merge_base` (Python stamp rule).
    pub fallback_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl BaseResolution {
    pub fn custody(&self) -> CustodyClass {
        self.source.custody()
    }
}

/// Whether one control file was present in its source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlSource {
    Base,
    Worktree,
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlFileRecord {
    pub path: String,
    pub source: ControlSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFile {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
    /// Git mode (`100644`/`100755`) for committed trees, or the
    /// owner-execute-derived mode for working-tree snapshots.
    pub mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedEntry {
    pub path: String,
    pub reason: String,
}

/// Subject-tree provenance. `tree_kind` in the manifest is always
/// `snapshot` in Phase 2A (RFC 2.2 of the receipt proposal): the
/// snapshot digest claims content equality, never commit equality.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSource {
    /// `commit` or `working_tree`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_tree: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HermeticManifest {
    pub schema: String,
    /// Always `shadow` in Phase 2A: nothing here gates a merge.
    pub mode: String,
    pub tree_kind: String,
    pub source: SnapshotSource,
    pub base: BaseResolution,
    pub custody_class: CustodyClass,
    pub custody_downgraded: bool,
    pub control_files: Vec<ControlFileRecord>,
    pub files: Vec<ManifestFile>,
    pub skipped: Vec<SkippedEntry>,
    /// SHA-256 over the canonical per-file lines (path, mode, digest).
    pub snapshot_digest: String,
    pub env_fingerprint: String,
    pub env: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interpreter_pin: Option<PathPin>,
    pub path_pins: Vec<PathPin>,
}

/// One pinned PATH entry or interpreter. For directories the digest
/// covers the sorted immediate entry names (adding a shim binary to a
/// PATH directory changes it); for files it covers the file bytes, so
/// an interpreter pin names exact content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathPin {
    pub entry: String,
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Inputs for the scrubbed environment. Fixed keys only; see module docs.
#[derive(Debug, Clone, Default)]
pub struct EnvSpec {
    /// Interpreter whose bytes are pinned by content hash. The runner
    /// spawns this path directly; it is not placed in the environment.
    pub interpreter: Option<PathBuf>,
    /// Explicit PATH allowlist. Empty means platform system directories.
    pub path_entries: Vec<PathBuf>,
    /// PYTHONHASHSEED value; `0` (deterministic) by default.
    pub pythonhashseed: Option<String>,
    /// Directory that becomes HOME/USERPROFILE and TEMP/TMP, so test
    /// processes cannot read the real user's configuration.
    pub scratch_dir: Option<PathBuf>,
    /// Optional SOURCE_DATE_EPOCH pass-through (fixed key, caller value).
    pub source_date_epoch: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScrubbedEnv {
    pub vars: BTreeMap<String, String>,
    /// Deterministic SHA-256 over the vars plus pins, for receipts.
    pub digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interpreter_pin: Option<PathPin>,
    pub path_pins: Vec<PathPin>,
}

impl ScrubbedEnv {
    /// Apply to a child command: clear the inherited environment, then
    /// set exactly the allowlisted variables. This is the runner-ready
    /// boundary Phase 2B custody execution will call.
    pub fn apply(&self, command: &mut Command) {
        command.env_clear();
        for (key, value) in &self.vars {
            command.env(key, value);
        }
    }
}

#[derive(Debug, Clone)]
pub struct MaterializeOptions {
    pub root: PathBuf,
    pub out: PathBuf,
    /// Subject commit/tree-ish. `None` snapshots the working tree via
    /// the stat-cached snapshot scan (dirty trees included, recorded
    /// as `tree_kind: snapshot`).
    pub commit: Option<String>,
    /// Merge-base reference override, e.g. `refs/remotes/origin/main`.
    pub default_ref: Option<String>,
    /// Repo-relative control files to pin from the base. Empty means
    /// just `verify/required-check.json`.
    pub control_files: Vec<String>,
    pub env_spec: EnvSpec,
    /// Caller environment consulted only for allowlisted platform keys
    /// (SystemRoot on Windows). Defaults to the process environment.
    pub caller_env: BTreeMap<String, String>,
}

impl MaterializeOptions {
    pub fn new(root: impl Into<PathBuf>, out: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            out: out.into(),
            commit: None,
            default_ref: None,
            control_files: Vec::new(),
            env_spec: EnvSpec::default(),
            caller_env: process_env(),
        }
    }
}

pub fn process_env() -> BTreeMap<String, String> {
    std::env::vars_os()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        })
        .collect()
}

/// Validate and normalize a repo-relative path for materialization.
/// Rejects absolute paths, drive prefixes, `..` escapes, and control
/// characters. Returns the normalized forward-slash form.
pub fn validate_repo_path(raw: &str) -> Result<String> {
    if raw.is_empty() {
        bail!("empty repo-relative path");
    }
    if raw.chars().any(|c| c.is_control()) {
        bail!("repo-relative path contains a control character: {raw:?}");
    }
    let replaced = raw.trim().replace('\\', "/");
    let drive = replaced
        .as_bytes()
        .get(1)
        .map(|b| *b == b':')
        .unwrap_or(false);
    if replaced.starts_with('/') || drive {
        bail!("repo-relative path must not be absolute: {raw:?}");
    }
    let normalized = normalize_path(&replaced);
    if normalized.is_empty()
        || normalized == ".."
        || normalized.starts_with("../")
        || normalized.split('/').any(|seg| seg == "..")
    {
        bail!("repo-relative path escapes the tree: {raw:?}");
    }
    Ok(normalized)
}

fn path_separator() -> &'static str {
    if cfg!(windows) { ";" } else { ":" }
}

fn default_path_entries(caller_env: &BTreeMap<String, String>) -> Vec<PathBuf> {
    if cfg!(windows) {
        let root = caller_env
            .get("SystemRoot")
            .or_else(|| caller_env.get("SYSTEMROOT"))
            .cloned()
            .unwrap_or_else(|| r"C:\Windows".to_string());
        vec![PathBuf::from(&root).join("System32"), PathBuf::from(root)]
    } else {
        vec![PathBuf::from("/usr/bin"), PathBuf::from("/bin")]
    }
}

fn pin_entry(entry: &Path) -> PathPin {
    let display = entry.display().to_string();
    let meta = match std::fs::symlink_metadata(entry) {
        Ok(m) => m,
        Err(_) => {
            return PathPin {
                entry: display,
                exists: false,
                sha256: None,
            };
        }
    };
    let sha256 = if meta.file_type().is_dir() {
        let mut names: Vec<String> = Vec::new();
        if let Ok(read) = std::fs::read_dir(entry) {
            for child in read.flatten() {
                let kind = child
                    .file_type()
                    .map(|t| {
                        if t.is_dir() {
                            "dir"
                        } else if t.is_symlink() {
                            "link"
                        } else {
                            "file"
                        }
                    })
                    .unwrap_or("?");
                names.push(format!("{}\0{kind}\n", child.file_name().to_string_lossy()));
            }
        }
        names.sort();
        Some(sha256_hex(names.concat().as_bytes()))
    } else if meta.file_type().is_file() {
        std::fs::read(entry).map(|bytes| sha256_hex(&bytes)).ok()
    } else {
        None
    };
    PathPin {
        entry: display,
        exists: true,
        sha256,
    }
}

/// Build the scrubbed execution environment from an explicit spec.
/// `caller_env` is consulted only for allowlisted platform keys
/// (`SystemRoot` on Windows); nothing else is inherited, so leaky
/// variables such as `PYTEST_ADDOPTS`, `PYTEST_PLUGINS`, and
/// `PYTHONPATH` are absent by construction.
pub fn build_scrubbed_env(spec: &EnvSpec, caller_env: &BTreeMap<String, String>) -> ScrubbedEnv {
    let entries: Vec<PathBuf> = if spec.path_entries.is_empty() {
        default_path_entries(caller_env)
    } else {
        spec.path_entries.clone()
    };
    let path_value = entries
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(path_separator());
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    vars.insert("PATH".to_string(), path_value);
    vars.insert("LANG".to_string(), "C.UTF-8".to_string());
    vars.insert("LC_ALL".to_string(), "C.UTF-8".to_string());
    vars.insert("TZ".to_string(), "UTC".to_string());
    vars.insert(
        "PYTHONHASHSEED".to_string(),
        spec.pythonhashseed
            .clone()
            .unwrap_or_else(|| "0".to_string()),
    );
    vars.insert("PYTHONNOUSERSITE".to_string(), "1".to_string());
    vars.insert("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string());
    if cfg!(windows) {
        vars.insert("PYTHONUTF8".to_string(), "1".to_string());
        if let Some(root) = caller_env
            .get("SystemRoot")
            .or_else(|| caller_env.get("SYSTEMROOT"))
        {
            vars.insert("SystemRoot".to_string(), root.clone());
        }
    }
    if let Some(epoch) = &spec.source_date_epoch {
        vars.insert("SOURCE_DATE_EPOCH".to_string(), epoch.clone());
    }
    if let Some(scratch) = &spec.scratch_dir {
        let scratch = scratch.display().to_string();
        if cfg!(windows) {
            vars.insert("USERPROFILE".to_string(), scratch.clone());
        } else {
            vars.insert("HOME".to_string(), scratch.clone());
        }
        vars.insert("TEMP".to_string(), scratch.clone());
        vars.insert("TMP".to_string(), scratch);
    }
    let path_pins: Vec<PathPin> = entries.iter().map(|e| pin_entry(e)).collect();
    let interpreter_pin = spec.interpreter.as_deref().map(pin_entry);
    let fingerprint_input = serde_json::json!({
        "vars": vars,
        "path_pins": path_pins,
        "interpreter_pin": interpreter_pin,
    });
    let digest = sha256_hex(fingerprint_input.to_string().as_bytes());
    ScrubbedEnv {
        vars,
        digest,
        interpreter_pin,
        path_pins,
    }
}

/// Environment for engine-owned `git` probes: the caller's environment
/// minus every `GIT_*` override (mirrors the Python gate's
/// `trusted_git_env`), so a hostile worktree environment cannot steer
/// repository discovery.
fn git_env(caller_env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    caller_env
        .iter()
        .filter(|(k, _)| !k.to_uppercase().starts_with("GIT_"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

fn git_output(
    root: &Path,
    args: &[&str],
    caller_env: &BTreeMap<String, String>,
) -> Result<(bool, Vec<u8>)> {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .env_clear()
        .envs(git_env(caller_env))
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running git {}", args.join(" ")))?;
    Ok((output.status.success(), output.stdout))
}

fn git_text(root: &Path, args: &[&str], caller_env: &BTreeMap<String, String>) -> Option<String> {
    let (ok, stdout) = git_output(root, args, caller_env).ok()?;
    if !ok {
        return None;
    }
    let text = String::from_utf8_lossy(&stdout).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

fn validate_refspec(raw: &str) -> Result<String> {
    let value = raw.trim();
    if value.is_empty()
        || value.starts_with('-')
        || value.contains("..")
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        bail!("invalid default-branch reference: {raw:?}");
    }
    Ok(value.to_string())
}

/// Resolve the fetched default-branch tip: explicit override, then
/// `refs/remotes/origin/HEAD`, then `origin/main`, then `origin/master`
/// (the Python resolver's candidate order).
fn default_branch_tip(
    root: &Path,
    override_ref: Option<&str>,
    caller_env: &BTreeMap<String, String>,
) -> Result<Option<(String, String)>> {
    if let Some(raw) = override_ref {
        let reference = validate_refspec(raw)?;
        let tip = git_text(
            root,
            &["rev-parse", "--verify", &format!("{reference}^{{commit}}")],
            caller_env,
        );
        return Ok(tip.map(|t| (reference, t)));
    }
    let mut candidates: Vec<String> = Vec::new();
    if let Some(full) = git_text(
        root,
        &["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"],
        caller_env,
    ) {
        if full.starts_with("refs/remotes/origin/") {
            candidates.push(full);
        }
    }
    candidates.push("refs/remotes/origin/main".to_string());
    candidates.push("refs/remotes/origin/master".to_string());
    candidates.dedup();
    for reference in candidates {
        if let Some(tip) = git_text(
            root,
            &["rev-parse", "--verify", &format!("{reference}^{{commit}}")],
            caller_env,
        ) {
            return Ok(Some((reference, tip)));
        }
    }
    Ok(None)
}

fn head_commit(root: &Path, spec: &str, caller_env: &BTreeMap<String, String>) -> Option<String> {
    git_text(
        root,
        &["rev-parse", "--verify", &format!("{spec}^{{commit}}")],
        caller_env,
    )
}

fn make_resolution(
    source: BaseSourceKind,
    commit: Option<String>,
    tip: Option<String>,
    reference: Option<String>,
    message: Option<String>,
) -> BaseResolution {
    BaseResolution {
        source,
        fallback_source: source.fallback_source().map(str::to_string),
        commit,
        default_branch_tip: tip,
        reference,
        message,
    }
}

/// Resolve the effective (base-pinned or fallback) policy source for
/// `commit_spec` (default `HEAD`), mirroring the Python gate: merge
/// base with the fetched default branch first, then - recorded and
/// custody-downgraded - the fetched tip, local `HEAD`, and finally
/// the working tree. Shallow clones land on the fallback path because
/// their merge base does not resolve.
pub fn resolve_base(
    root: &Path,
    commit_spec: Option<&str>,
    default_ref: Option<&str>,
    caller_env: &BTreeMap<String, String>,
) -> BaseResolution {
    let commit = commit_spec.unwrap_or("HEAD");
    let (remotes_ok, remotes_out) = git_output(root, &["remote"], caller_env).unwrap_or_default();
    if !remotes_ok {
        return make_resolution(
            BaseSourceKind::None,
            None,
            None,
            None,
            Some("git could not list remotes for this target".to_string()),
        );
    }
    let has_remotes = !String::from_utf8_lossy(&remotes_out).trim().is_empty();
    if !has_remotes && default_ref.is_none() {
        return match head_commit(root, commit, caller_env) {
            Some(oid) => make_resolution(
                BaseSourceKind::NoRemote,
                Some(oid),
                None,
                Some(commit.to_string()),
                Some("no remote configured; base is the commit itself".to_string()),
            ),
            None => make_resolution(
                BaseSourceKind::None,
                None,
                None,
                None,
                Some(format!("no commit at {commit}")),
            ),
        };
    }
    let tip_info = default_branch_tip(root, default_ref, caller_env).unwrap_or_default();
    if let Some((reference, tip)) = &tip_info {
        if let Some(merged) = git_text(root, &["merge-base", commit, tip], caller_env) {
            return make_resolution(
                BaseSourceKind::MergeBase,
                Some(merged),
                Some(tip.clone()),
                Some(reference.clone()),
                None,
            );
        }
        return make_resolution(
            BaseSourceKind::DefaultBranchTip,
            Some(tip.clone()),
            Some(tip.clone()),
            Some(reference.clone()),
            Some(format!(
                "no merge base with {reference}; using the fetched tip (fallback)"
            )),
        );
    }
    if let Some(oid) = head_commit(root, "HEAD", caller_env) {
        return make_resolution(
            BaseSourceKind::Head,
            Some(oid),
            None,
            Some("HEAD".to_string()),
            Some("no fetched default branch; using local HEAD (fallback)".to_string()),
        );
    }
    make_resolution(
        BaseSourceKind::Worktree,
        None,
        None,
        None,
        Some("no committed base available; using the working tree (fallback)".to_string()),
    )
}

struct TreeEntryRaw {
    mode: String,
    oid: String,
    path: String,
}

fn ls_tree(
    root: &Path,
    commit: &str,
    caller_env: &BTreeMap<String, String>,
) -> Result<Vec<TreeEntryRaw>> {
    let (ok, stdout) = git_output(root, &["ls-tree", "-r", "-t", "-z", commit], caller_env)
        .context("listing committed tree")?;
    if !ok {
        bail!("git ls-tree failed for {commit}");
    }
    let mut entries = Vec::new();
    for record in stdout.split(|b| *b == 0) {
        if record.is_empty() {
            continue;
        }
        let tab = record
            .iter()
            .position(|b| *b == b'\t')
            .context("malformed ls-tree entry")?;
        let meta = String::from_utf8_lossy(&record[..tab]).into_owned();
        let path = String::from_utf8_lossy(&record[tab + 1..]).into_owned();
        let mut fields = meta.split_whitespace();
        let mode = fields.next().unwrap_or_default().to_string();
        let _kind = fields.next().unwrap_or_default();
        let oid = fields.next().unwrap_or_default().to_string();
        if mode.is_empty() || oid.is_empty() {
            bail!("malformed ls-tree entry for {path:?}");
        }
        // Materialization collects blobs only; tree rows from -t are
        // directory scaffolding the parents of blob paths replace.
        if _kind == "blob" {
            entries.push(TreeEntryRaw { mode, oid, path });
        }
    }
    Ok(entries)
}

/// Read blobs with one `git cat-file --batch` process. Returns bytes by
/// oid; a missing oid is an error, never a silent empty file.
fn read_blobs_batch(
    root: &Path,
    oids: &[String],
    caller_env: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let unique: BTreeSet<&String> = oids.iter().collect();
    let mut out: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    if unique.is_empty() {
        return Ok(out);
    }
    let mut child = Command::new("git")
        .args(["cat-file", "--batch"])
        .current_dir(root)
        .env_clear()
        .envs(git_env(caller_env))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("running git cat-file --batch")?;
    {
        let mut stdin = child.stdin.take().context("cat-file stdin")?;
        for oid in &unique {
            writeln!(stdin, "{oid}").context("writing cat-file request")?;
        }
    }
    let stdout = child.stdout.take().context("cat-file stdout")?;
    let mut reader = BufReader::new(stdout);
    for oid in &unique {
        let mut header = String::new();
        reader
            .read_line(&mut header)
            .context("reading cat-file header")?;
        let fields: Vec<&str> = header.split_whitespace().collect();
        if fields.len() < 3 || fields[1] == "missing" {
            bail!("git cat-file could not read blob {oid}");
        }
        let size: usize = fields[2]
            .parse()
            .with_context(|| format!("bad cat-file size for {oid}"))?;
        let mut bytes = vec![0u8; size];
        reader
            .read_exact(&mut bytes)
            .with_context(|| format!("reading blob {oid}"))?;
        let mut newline = [0u8; 1];
        reader
            .read_exact(&mut newline)
            .context("reading cat-file trailing newline")?;
        out.insert((*oid).clone(), bytes);
    }
    let _ = child.wait();
    Ok(out)
}

/// Read one committed regular file at `commit`, returning its bytes and
/// git mode. `None` means the path is absent at that commit; a present
/// but non-regular or oversized entry is an error.
fn read_committed_file(
    root: &Path,
    commit: &str,
    rel_path: &str,
    caller_env: &BTreeMap<String, String>,
) -> Result<Option<(Vec<u8>, String)>> {
    let (ok, stdout) = git_output(root, &["ls-tree", "-z", commit, "--", rel_path], caller_env)?;
    if !ok || stdout.is_empty() {
        return Ok(None);
    }
    let record = stdout.split(|b| *b == 0).next().unwrap_or(&[]);
    let text = String::from_utf8_lossy(record).into_owned();
    let (meta, _path) = text
        .split_once('\t')
        .context("malformed committed file entry")?;
    let mut fields = meta.split_whitespace();
    let mode = fields.next().unwrap_or_default().to_string();
    let kind = fields.next().unwrap_or_default().to_string();
    let oid = fields.next().unwrap_or_default().to_string();
    if kind != "blob" || (mode != "100644" && mode != "100755") {
        bail!("{rel_path} at {commit} is not a regular file");
    }
    let blobs = read_blobs_batch(root, &[oid], caller_env)?;
    let bytes = blobs.into_values().next().context("empty blob read")?;
    if bytes.len() > MAX_CONTROL_BYTES {
        bail!("{rel_path} at {commit} exceeds the control-file size limit");
    }
    Ok(Some((bytes, mode)))
}

fn read_worktree_control(root: &Path, rel_path: &str) -> Result<Option<Vec<u8>>> {
    let path = root.join(rel_path);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(_) => return Ok(None),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!("{rel_path} in the working tree is not a regular file");
    }
    if meta.len() > MAX_CONTROL_BYTES as u64 {
        bail!("{rel_path} in the working tree exceeds the control-file size limit");
    }
    Ok(Some(
        std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?,
    ))
}

/// True when `target` (link text) resolved against `link_dir` stays
/// inside the snapshot. Lexical only: no filesystem access.
fn symlink_target_inside(link_dir: &str, target: &str) -> bool {
    if target.is_empty() || target.starts_with('/') || target.contains('\\') {
        // Backslash targets are separators on Windows; treat as escape.
        if target.contains('\\') {
            return false;
        }
    }
    if target.starts_with('/') {
        return false;
    }
    let mut parts: Vec<&str> = Vec::new();
    if !link_dir.is_empty() {
        parts.extend(link_dir.split('/'));
    }
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return false;
                }
            }
            other => parts.push(other),
        }
    }
    true
}

fn write_snapshot_file(tree_root: &Path, rel: &str, bytes: &[u8], executable: bool) -> Result<()> {
    let destination = tree_root.join(rel);
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    std::fs::write(&destination, bytes)
        .with_context(|| format!("writing {}", destination.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if executable { 0o755 } else { 0o644 };
        std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("chmod {}", destination.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = executable;
    }
    Ok(())
}

fn create_snapshot_symlink(tree_root: &Path, rel: &str, target: &str) -> Result<()> {
    let destination = tree_root.join(rel);
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, &destination)
            .with_context(|| format!("creating symlink {}", destination.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        // Windows symlink creation needs privilege; recording the skip
        // (done by the caller) is the honest Phase 2A outcome there.
        let _ = (destination, target);
        bail!("symlink materialization is not available on this platform");
    }
}

/// Seal a tree read-only: files lose write permission, directories
/// lose write permission (Unix modes 0444/0555, preserving the
/// executable bit; Windows readonly attribute). Returns the number of
/// entries sealed.
pub fn seal_readonly(root: &Path) -> Result<usize> {
    let mut count = 0usize;
    seal_walk(root, &mut count)?;
    Ok(count)
}

fn seal_walk(path: &Path, count: &mut usize) -> Result<()> {
    let meta =
        std::fs::symlink_metadata(path).with_context(|| format!("stating {}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        for child in std::fs::read_dir(path)
            .with_context(|| format!("reading {}", path.display()))?
            .flatten()
        {
            seal_walk(&child.path(), count)?;
        }
        set_readonly(path, true, true)?;
    } else {
        #[cfg(unix)]
        let executable = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o111 != 0
        };
        #[cfg(not(unix))]
        let executable = false;
        set_readonly(path, executable, false)?;
    }
    *count += 1;
    Ok(())
}

fn set_readonly(path: &Path, executable: bool, is_dir: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if is_dir {
            0o555
        } else if executable {
            0o555
        } else {
            0o444
        };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("sealing {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (executable, is_dir);
        let mut perms = std::fs::metadata(path)
            .with_context(|| format!("stating {}", path.display()))?
            .permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(path, perms)
            .with_context(|| format!("sealing {}", path.display()))?;
    }
    Ok(())
}

/// Reverse [`seal_readonly`] (owner-writable again). Exists so tests
/// and tempdir cleanup can remove a sealed snapshot on Windows, where
/// deletion of readonly files fails; a future runner uses it only on
/// engine-owned output copies, never on the sealed snapshot itself.
#[allow(clippy::permissions_set_readonly_false)] // Windows-only block below
pub fn unseal_writable(root: &Path) -> Result<()> {
    let meta = match std::fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(_) => return Ok(()),
    };
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        for child in std::fs::read_dir(root)?.flatten() {
            unseal_writable(&child.path())?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if meta.is_dir() { 0o755 } else { 0o644 };
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let mut perms = meta.permissions();
        perms.set_readonly(false);
        std::fs::set_permissions(root, perms)?;
    }
    Ok(())
}

struct CollectedTree {
    source: SnapshotSource,
    files: Vec<ManifestFile>,
    skipped: Vec<SkippedEntry>,
}

fn collect_from_commit(
    opts: &MaterializeOptions,
    tree_root: &Path,
    commit_spec: &str,
) -> Result<CollectedTree> {
    let commit = head_commit(&opts.root, commit_spec, &opts.caller_env)
        .with_context(|| format!("resolving subject commit {commit_spec}"))?;
    let git_tree = git_text(
        &opts.root,
        &["rev-parse", "--verify", &format!("{commit}^{{tree}}")],
        &opts.caller_env,
    );
    let entries = ls_tree(&opts.root, &commit, &opts.caller_env)?;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut blob_oids: Vec<String> = Vec::new();
    let mut planned: Vec<(TreeEntryRaw, String)> = Vec::new();
    let mut skipped: Vec<SkippedEntry> = Vec::new();
    for entry in entries {
        let rel = validate_repo_path(&entry.path)
            .with_context(|| format!("invalid path in committed tree: {:?}", entry.path))?;
        if !seen.insert(rel.clone()) {
            bail!("duplicate path in committed tree: {rel}");
        }
        match entry.mode.as_str() {
            "100644" | "100755" | "120000" => {
                blob_oids.push(entry.oid.clone());
                planned.push((entry, rel));
            }
            "160000" => skipped.push(SkippedEntry {
                path: rel,
                reason: "gitlink_not_materialized".to_string(),
            }),
            other => skipped.push(SkippedEntry {
                path: rel,
                reason: format!("unsupported_mode_{other}"),
            }),
        }
    }
    let blobs = read_blobs_batch(&opts.root, &blob_oids, &opts.caller_env)?;
    let mut files = Vec::new();
    for (entry, rel) in planned {
        let bytes = blobs
            .get(&entry.oid)
            .with_context(|| format!("missing blob {} for {rel}", entry.oid))?;
        if entry.mode == "120000" {
            let target = String::from_utf8_lossy(bytes).into_owned();
            let link_dir = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            if !symlink_target_inside(link_dir, &target) {
                skipped.push(SkippedEntry {
                    path: rel,
                    reason: "symlink_escapes_snapshot".to_string(),
                });
                continue;
            }
            match create_snapshot_symlink(tree_root, &rel, &target) {
                Ok(()) => {}
                Err(_) => skipped.push(SkippedEntry {
                    path: rel,
                    reason: "symlink_not_materialized".to_string(),
                }),
            }
            continue;
        }
        if bytes.len() as u64 > MAX_TREE_FILE_BYTES {
            skipped.push(SkippedEntry {
                path: rel,
                reason: "too_large".to_string(),
            });
            continue;
        }
        let executable = entry.mode == "100755";
        write_snapshot_file(tree_root, &rel, bytes, executable)?;
        files.push(ManifestFile {
            sha256: sha256_hex(bytes),
            bytes: bytes.len() as u64,
            path: rel,
            mode: entry.mode.clone(),
        });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    skipped.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(CollectedTree {
        source: SnapshotSource {
            kind: "commit".to_string(),
            commit: Some(commit),
            git_tree,
            snapshot_id: None,
            generation: None,
        },
        files,
        skipped,
    })
}

fn collect_from_worktree(opts: &MaterializeOptions, tree_root: &Path) -> Result<CollectedTree> {
    let snapshot = crate::snapshot::scan(&opts.root, None);
    let mut files = Vec::new();
    let mut skipped: Vec<SkippedEntry> = Vec::new();
    for (path, entry) in &snapshot.entries {
        let rel = validate_repo_path(path)
            .with_context(|| format!("invalid path in working-tree snapshot: {path:?}"))?;
        if entry.is_symlink {
            skipped.push(SkippedEntry {
                path: rel,
                reason: "symlink_not_materialized".to_string(),
            });
            continue;
        }
        if entry.size > MAX_TREE_FILE_BYTES {
            skipped.push(SkippedEntry {
                path: rel,
                reason: "too_large".to_string(),
            });
            continue;
        }
        let source_path = opts.root.join(path);
        let bytes = std::fs::read(&source_path)
            .with_context(|| format!("reading {}", source_path.display()))?;
        #[cfg(unix)]
        let executable = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(&source_path)
                .map(|m| m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        };
        #[cfg(not(unix))]
        let executable = false;
        write_snapshot_file(tree_root, &rel, &bytes, executable)?;
        files.push(ManifestFile {
            sha256: sha256_hex(&bytes),
            bytes: bytes.len() as u64,
            path: rel,
            mode: if executable {
                "100755".to_string()
            } else {
                "100644".to_string()
            },
        });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    skipped.sort_by(|a, b| a.path.cmp(&b.path));
    for rel in &snapshot.scan_errors {
        skipped.push(SkippedEntry {
            path: rel.clone(),
            reason: "scan_error".to_string(),
        });
    }
    Ok(CollectedTree {
        source: SnapshotSource {
            kind: "working_tree".to_string(),
            commit: None,
            git_tree: None,
            snapshot_id: Some(snapshot.snapshot_id.clone()),
            generation: Some(snapshot.generation),
        },
        files,
        skipped,
    })
}

fn collect_control_files(
    opts: &MaterializeOptions,
    control_root: &Path,
    base: &BaseResolution,
) -> Result<Vec<ControlFileRecord>> {
    let wanted: BTreeSet<String> = if opts.control_files.is_empty() {
        BTreeSet::from([REQUIRED_CHECK_PATH.to_string()])
    } else {
        opts.control_files
            .iter()
            .map(|p| validate_repo_path(p))
            .collect::<Result<BTreeSet<String>>>()?
    };
    let mut records = Vec::new();
    for rel in wanted {
        let content: Option<(Vec<u8>, String, ControlSource)> = match base.source {
            BaseSourceKind::Worktree => read_worktree_control(&opts.root, &rel)?
                .map(|b| (b, "100644".to_string(), ControlSource::Worktree)),
            BaseSourceKind::None => None,
            _ => match &base.commit {
                Some(commit) => read_committed_file(&opts.root, commit, &rel, &opts.caller_env)?
                    .map(|(bytes, mode)| (bytes, mode, ControlSource::Base)),
                None => None,
            },
        };
        match content {
            Some((bytes, mode, source)) => {
                let destination = control_root.join(&rel);
                if let Some(parent) = destination.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&destination, &bytes)
                    .with_context(|| format!("writing control file {}", destination.display()))?;
                records.push(ControlFileRecord {
                    sha256: Some(sha256_hex(&bytes)),
                    bytes: Some(bytes.len() as u64),
                    mode: Some(mode),
                    path: rel,
                    source,
                });
            }
            None => records.push(ControlFileRecord {
                sha256: None,
                bytes: None,
                mode: None,
                path: rel,
                source: ControlSource::Missing,
            }),
        }
    }
    records.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(records)
}

fn snapshot_digest(source: &SnapshotSource, files: &[ManifestFile]) -> String {
    let mut canonical = String::new();
    if let Some(tree) = &source.git_tree {
        canonical.push_str(&format!("git-tree\0{tree}\n"));
    }
    for f in files {
        canonical.push_str(&format!("{}\0{}\0{}\n", f.path, f.mode, f.sha256));
    }
    sha256_hex(canonical.as_bytes())
}

/// Materialize a hermetic snapshot: subject tree under `tree/`,
/// base-pinned control files under `control/`, both sealed read-only,
/// plus `manifest.json` recording digests, custody, the scrubbed
/// environment, and every skipped entry. The output directory must be
/// absent or empty; this function never overwrites a prior snapshot.
pub fn materialize(opts: &MaterializeOptions) -> Result<HermeticManifest> {
    if !opts.root.is_dir() {
        bail!("snapshot root {} is not a directory", opts.root.display());
    }
    if opts.out.exists() {
        let mut read = std::fs::read_dir(&opts.out)
            .with_context(|| format!("reading output {}", opts.out.display()))?;
        if read.next().is_some() {
            bail!(
                "snapshot output {} already exists and is not empty",
                opts.out.display()
            );
        }
    }
    let env = build_scrubbed_env(&opts.env_spec, &opts.caller_env);
    let base_commit_spec = opts.commit.as_deref().unwrap_or("HEAD");
    let base = resolve_base(
        &opts.root,
        Some(base_commit_spec),
        opts.default_ref.as_deref(),
        &opts.caller_env,
    );
    let tree_root = opts.out.join("tree");
    let control_root = opts.out.join("control");
    std::fs::create_dir_all(&tree_root)
        .with_context(|| format!("creating {}", tree_root.display()))?;
    std::fs::create_dir_all(&control_root)
        .with_context(|| format!("creating {}", control_root.display()))?;

    let collected = match &opts.commit {
        Some(spec) => collect_from_commit(opts, &tree_root, spec)?,
        None => collect_from_worktree(opts, &tree_root)?,
    };
    let control_files = collect_control_files(opts, &control_root, &base)?;
    seal_readonly(&tree_root)?;
    seal_readonly(&control_root)?;

    let custody = base.custody();
    let manifest = HermeticManifest {
        schema: MANIFEST_SCHEMA.to_string(),
        mode: "shadow".to_string(),
        tree_kind: "snapshot".to_string(),
        snapshot_digest: snapshot_digest(&collected.source, &collected.files),
        source: collected.source,
        files: collected.files,
        skipped: collected.skipped,
        base: base.clone(),
        custody_class: custody,
        custody_downgraded: custody.is_downgraded(),
        control_files,
        env_fingerprint: env.digest.clone(),
        env: env.vars.clone(),
        interpreter_pin: env.interpreter_pin.clone(),
        path_pins: env.path_pins.clone(),
    };
    let manifest_path = opts.out.join("manifest.json");
    std::fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)
        .with_context(|| format!("writing {}", manifest_path.display()))?;
    Ok(manifest)
}

/// Lexical containment check used by tests and future runners: is
/// `candidate` (already joined under `root`) inside `root` after
/// normalization? Platform paths are compared component-wise.
pub fn is_within(root: &Path, candidate: &Path) -> bool {
    let root_parts: Vec<Component<'_>> = root.components().collect();
    let cand_parts: Vec<Component<'_>> = candidate.components().collect();
    cand_parts.len() >= root_parts.len() && cand_parts[..root_parts.len()] == root_parts[..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custody_downgrade_ordering() {
        assert_eq!(
            BaseSourceKind::MergeBase.custody(),
            CustodyClass::BasePinned
        );
        assert!(CustodyClass::BasePinned > CustodyClass::FallbackDefaultBranchTip);
        assert!(CustodyClass::FallbackDefaultBranchTip > CustodyClass::FallbackHead);
        assert!(CustodyClass::FallbackHead > CustodyClass::FallbackWorktree);
        assert!(CustodyClass::FallbackWorktree.is_downgraded());
        assert!(!CustodyClass::BasePinned.is_downgraded());
        assert_eq!(
            BaseSourceKind::NoRemote.custody(),
            CustodyClass::FallbackHead
        );
        assert_eq!(BaseSourceKind::MergeBase.fallback_source(), None);
        assert_eq!(
            BaseSourceKind::DefaultBranchTip.fallback_source(),
            Some("default_branch_tip")
        );
    }

    #[test]
    fn repo_path_validation_rejects_escapes() {
        assert_eq!(validate_repo_path("src//a.py").unwrap(), "src/a.py");
        assert_eq!(validate_repo_path("./src/a.py").unwrap(), "src/a.py");
        for bad in [
            "../evil.py",
            "a/../../evil.py",
            "/abs/evil.py",
            r"C:\evil.py",
            "..",
            "",
            "a\tb.py",
        ] {
            assert!(validate_repo_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn scrubbed_env_drops_leaky_caller_vars() {
        let mut caller = BTreeMap::new();
        caller.insert("PYTEST_ADDOPTS".to_string(), "-p evil".to_string());
        caller.insert("PYTEST_PLUGINS".to_string(), "evil".to_string());
        caller.insert("PYTHONPATH".to_string(), "/evil".to_string());
        caller.insert("PATH".to_string(), "/evil/bin".to_string());
        caller.insert("SECRET_TOKEN".to_string(), "leak".to_string());
        let dir = tempfile::tempdir().unwrap();
        let spec = EnvSpec {
            path_entries: vec![dir.path().to_path_buf()],
            ..EnvSpec::default()
        };
        let env = build_scrubbed_env(&spec, &caller);
        for leaked in [
            "PYTEST_ADDOPTS",
            "PYTEST_PLUGINS",
            "PYTHONPATH",
            "SECRET_TOKEN",
        ] {
            assert!(!env.vars.contains_key(leaked), "{leaked}");
        }
        assert_eq!(env.vars["PYTHONHASHSEED"], "0");
        assert_eq!(env.vars["PYTHONNOUSERSITE"], "1");
        assert_eq!(env.vars["TZ"], "UTC");
        assert_eq!(
            env.vars["PATH"],
            dir.path().display().to_string(),
            "PATH is exactly the allowlist"
        );
        // Deterministic: same inputs, same digest.
        let again = build_scrubbed_env(&spec, &caller);
        assert_eq!(env.digest, again.digest);
        assert_eq!(env.vars, again.vars);
    }

    #[test]
    fn path_pin_changes_when_directory_gains_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let caller = BTreeMap::new();
        let spec = EnvSpec {
            path_entries: vec![dir.path().to_path_buf()],
            ..EnvSpec::default()
        };
        let before = build_scrubbed_env(&spec, &caller);
        std::fs::write(dir.path().join("python"), "shim\n").unwrap();
        let after = build_scrubbed_env(&spec, &caller);
        assert_ne!(before.digest, after.digest);
        assert!(after.path_pins[0].exists);
        assert!(after.path_pins[0].sha256.is_some());
    }

    #[test]
    fn interpreter_pin_hashes_exact_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let interp = dir.path().join("python");
        std::fs::write(&interp, b"fake-interpreter").unwrap();
        let caller = BTreeMap::new();
        let env = build_scrubbed_env(
            &EnvSpec {
                interpreter: Some(interp),
                ..EnvSpec::default()
            },
            &caller,
        );
        let pin = env.interpreter_pin.expect("interpreter pin");
        assert_eq!(
            pin.sha256.as_deref(),
            Some(sha256_hex(b"fake-interpreter").as_str())
        );
    }

    #[test]
    fn symlink_target_containment_is_lexical() {
        assert!(symlink_target_inside("a/b", "../c.py"));
        assert!(symlink_target_inside("", "c.py"));
        assert!(!symlink_target_inside("", "../outside.py"));
        assert!(!symlink_target_inside("a", "../../outside.py"));
        assert!(!symlink_target_inside("", "/etc/passwd"));
        assert!(!symlink_target_inside("a", r"..\outside.py"));
    }

    #[test]
    fn validate_refspec_rejects_shellish_values() {
        assert!(validate_refspec("refs/remotes/origin/main").is_ok());
        for bad in ["-evil", "a b", "a..b", ""] {
            assert!(validate_refspec(bad).is_err(), "{bad:?}");
        }
    }
}
