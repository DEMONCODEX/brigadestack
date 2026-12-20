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
//! <out>/tree/          read-only snapshot of the subject tree
//! <out>/control/       read-only base-pinned policy and check files
//! <out>/manifest.json  engine-owned record of both, sealed read-only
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
//!   fallback sources are tried in the Python gate's order - fetched
//!   default-branch tip, then local `HEAD`, then the working tree -
//!   advancing when the primary control file is absent at a candidate,
//!   exactly as the Python gate's `_fallback_policy` does. The source
//!   actually used is recorded and the custody class is downgraded
//!   ([`CustodyClass`]) instead of silently counting the same.
//! - The fetched default branch must be a remote-tracking ref
//!   (`refs/remotes/...`); a local ref such as `HEAD` cannot manufacture
//!   `base_pinned` custody over subject content.
//! - Tree materialization treats the tree as hostile input: paths are
//!   validated repo-relative (no escapes, no Windows reserved or
//!   trailing-dot/space segments, no case-insensitive collisions),
//!   symlink targets escaping the snapshot are never created, created
//!   links are re-checked by canonicalization, gitlinks are recorded,
//!   and oversized files are skipped from their `ls-tree` size before
//!   any bytes are read. Blobs stream through one `git cat-file`
//!   process fed by a writer thread, so large trees cannot deadlock
//!   on pipe buffers or exhaust memory.
//! - Sealing makes `tree/`, `control/`, and `manifest.json` read-only
//!   for files on both platforms, and denies directory writes on Unix.
//!   On Windows the readonly directory attribute does not stop entry
//!   creation inside a directory, so directory membership there is
//!   protected only by engine custody of the output root, not by the
//!   attribute. On a single-user host all of this is a cooperative
//!   boundary (the owner can always chmod), per the RFC section 4
//!   residual-risk note; it stops test processes and accidents, and
//!   Phase 2B custody is what upgrades the claim.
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
/// skipped from their committed size, before any bytes are read.
pub const MAX_TREE_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SYMLINK_TARGET_BYTES: usize = 4096;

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
/// source never ranks at or above base-pinned custody. Note the
/// `no_remote` source maps to `fallback_head` custody; `no_remote`
/// itself is a `fallback_source` label, not a custody class.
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

impl ControlSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Worktree => "worktree",
            Self::Missing => "missing",
        }
    }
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

/// One symlink actually materialized inside the snapshot. Symlinks are
/// part of the digest contract; skipped ones appear in `skipped`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestLink {
    pub path: String,
    pub target: String,
    pub target_sha256: String,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Materialized symlinks, sorted by path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<ManifestLink>,
    pub skipped: Vec<SkippedEntry>,
    /// SHA-256 over the canonical lines of every materialized file,
    /// link, skipped entry, and control record (see `compute_digest`).
    pub snapshot_digest: String,
    pub env_fingerprint: String,
    pub env: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interpreter_pin: Option<PathPin>,
    pub path_pins: Vec<PathPin>,
}

/// One pinned PATH entry or interpreter. For directories the digest
/// covers the sorted immediate entry names (adding a shim binary to a
/// PATH directory changes it); for files it covers the resolved file
/// bytes, following symlinks so `/usr/bin/python3 -> python3.12`
/// still pins exact content. A broken symlink pins nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathPin {
    pub entry: String,
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_symlink: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
}

fn is_false(v: &bool) -> bool {
    !*v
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
    /// Directory that becomes HOME/USERPROFILE and TEMP/TMP/TMPDIR, so
    /// test processes cannot read the real user's configuration.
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

    /// Explicit caller-supplied environment for the work-verify
    /// compatibility mode. No allowlist is applied: the caller already chose
    /// the map (for example the process environment plus `FOO=bar` prefixes).
    pub fn from_caller_vars(vars: BTreeMap<String, String>) -> Self {
        let digest = sha256_hex(
            serde_json::json!({"mode": "caller", "vars": vars})
                .to_string()
                .as_bytes(),
        );
        Self {
            vars,
            digest,
            interpreter_pin: None,
            path_pins: Vec::new(),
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
    /// Merge-base reference override; must be a remote-tracking ref
    /// (`refs/remotes/...`), e.g. `refs/remotes/origin/main`.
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

fn env_get_ci<'a>(map: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    map.get(name).map(String::as_str).or_else(|| {
        map.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    })
}

const WINDOWS_RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

fn is_windows_reserved_segment(segment: &str) -> bool {
    let base = segment.split('.').next().unwrap_or(segment);
    let upper = base.to_uppercase();
    if WINDOWS_RESERVED.contains(&upper.as_str()) {
        return true;
    }
    for prefix in ["COM", "LPT"] {
        if let Some(rest) = upper.strip_prefix(prefix) {
            if rest.len() == 1 && rest.as_bytes()[0].is_ascii_digit() {
                let digit = rest.as_bytes()[0];
                if (b'1'..=b'9').contains(&digit) {
                    return true;
                }
            }
        }
    }
    false
}

/// Validate and normalize a repo-relative path for materialization.
/// Rejects absolute paths, drive prefixes, `:` (ADS on Windows), any
/// backslash, `..` escapes, control characters, leading/trailing
/// whitespace, segments with a trailing dot or space, and Windows
/// reserved device names. The reserved/trailing rules apply on every
/// platform so a snapshot digest never depends on the host OS.
pub fn validate_repo_path(raw: &str) -> Result<String> {
    if raw.is_empty() {
        bail!("empty repo-relative path");
    }
    if raw.trim() != raw {
        bail!("repo-relative path has leading or trailing whitespace: {raw:?}");
    }
    if raw.chars().any(|c| c.is_control()) {
        bail!("repo-relative path contains a control character: {raw:?}");
    }
    if raw.contains('\\') {
        bail!("repo-relative path contains a backslash: {raw:?}");
    }
    if raw.contains(':') {
        bail!("repo-relative path contains a colon (drive or ADS syntax): {raw:?}");
    }
    if raw.starts_with('/') {
        bail!("repo-relative path must not be absolute: {raw:?}");
    }
    let normalized = normalize_path(raw);
    if normalized.is_empty()
        || normalized == ".."
        || normalized.starts_with("../")
        || normalized.split('/').any(|seg| seg == "..")
    {
        bail!("repo-relative path escapes the tree: {raw:?}");
    }
    for segment in normalized.split('/') {
        if segment.is_empty() || segment.trim() != segment || segment.ends_with('.') {
            bail!("repo-relative path has an invalid segment {segment:?} in {raw:?}");
        }
        if is_windows_reserved_segment(segment) {
            bail!("repo-relative path uses a reserved device name: {raw:?}");
        }
    }
    Ok(normalized)
}

fn path_separator() -> &'static str {
    if cfg!(windows) { ";" } else { ":" }
}

fn default_path_entries(caller_env: &BTreeMap<String, String>) -> Vec<PathBuf> {
    if cfg!(windows) {
        let root = env_get_ci(caller_env, "SystemRoot")
            .unwrap_or(r"C:\Windows")
            .to_string();
        vec![PathBuf::from(&root).join("System32"), PathBuf::from(root)]
    } else {
        vec![PathBuf::from("/usr/bin"), PathBuf::from("/bin")]
    }
}

fn pin_entry(entry: &Path) -> PathPin {
    let display = entry.display().to_string();
    let link_meta = match std::fs::symlink_metadata(entry) {
        Ok(m) => m,
        Err(_) => {
            return PathPin {
                entry: display,
                exists: false,
                sha256: None,
                is_symlink: false,
                link_target: None,
            };
        }
    };
    let is_symlink = link_meta.file_type().is_symlink();
    let link_target = if is_symlink {
        std::fs::read_link(entry)
            .ok()
            .map(|t| t.display().to_string())
    } else {
        None
    };
    // Follow symlinks for the pin itself: /usr/bin/python3 usually IS
    // a symlink, and pinning nothing for the common case is useless.
    let meta = match std::fs::metadata(entry) {
        Ok(m) => m,
        Err(_) => {
            return PathPin {
                entry: display,
                exists: false,
                sha256: None,
                is_symlink,
                link_target,
            };
        }
    };
    let sha256 = if meta.is_dir() {
        match std::fs::read_dir(entry) {
            Ok(read) => {
                let mut names: Vec<String> = Vec::new();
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
                names.sort();
                Some(sha256_hex(names.concat().as_bytes()))
            }
            // An unreadable directory pins nothing; hashing it as the
            // empty listing would fabricate a digest for unknown state.
            Err(_) => None,
        }
    } else if meta.is_file() {
        std::fs::read(entry).map(|bytes| sha256_hex(&bytes)).ok()
    } else {
        None
    };
    PathPin {
        entry: display,
        exists: true,
        sha256,
        is_symlink,
        link_target,
    }
}

/// Build the scrubbed execution environment from an explicit spec.
/// `caller_env` is consulted only for allowlisted platform keys
/// (`SystemRoot` on Windows, case-insensitively); nothing else is
/// inherited, so leaky variables such as `PYTEST_ADDOPTS`,
/// `PYTEST_PLUGINS`, and `PYTHONPATH` are absent by construction.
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
        if let Some(root) = env_get_ci(caller_env, "SystemRoot") {
            vars.insert("SystemRoot".to_string(), root.to_string());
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
        vars.insert("TMP".to_string(), scratch.clone());
        vars.insert("TMPDIR".to_string(), scratch);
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

/// A default-branch override must be a remote-tracking ref. Accepting
/// `HEAD` or a local branch here would let the caller manufacture
/// `base_pinned` custody over subject content (merge base of the
/// subject with itself is the subject).
pub fn validate_refspec(raw: &str) -> Result<String> {
    let value = raw.trim();
    if !value.starts_with("refs/remotes/")
        || value.len() <= "refs/remotes/".len()
        || value.contains("..")
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
        || value.split('/').any(|seg| seg.is_empty())
    {
        bail!(
            "default-branch reference must be a remote-tracking ref (refs/remotes/<remote>/<branch>): {raw:?}"
        );
    }
    Ok(value.to_string())
}

fn validate_commit_spec(raw: &str) -> Result<()> {
    let value = raw.trim();
    if value.is_empty()
        || value.starts_with('-')
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        bail!("invalid commit specifier: {raw:?}");
    }
    Ok(())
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

fn committed_file_present(
    root: &Path,
    commit: &str,
    probe_path: &str,
    caller_env: &BTreeMap<String, String>,
) -> bool {
    let (ok, stdout) = match git_output(
        root,
        &["ls-tree", "-z", "--full-tree", commit, "--", probe_path],
        caller_env,
    ) {
        Ok(v) => v,
        Err(_) => return false,
    };
    ok && !stdout.is_empty()
}

/// Resolve the effective (base-pinned or fallback) policy source for
/// `commit_spec` (default `HEAD`), mirroring the Python gate.
/// `probe_path` is the primary control file whose presence at a
/// fallback candidate decides whether that candidate is used (the
/// Python gate advances tip -> HEAD -> worktree on absence).
pub fn resolve_base_with_probe(
    root: &Path,
    commit_spec: Option<&str>,
    default_ref: Option<&str>,
    caller_env: &BTreeMap<String, String>,
    probe_path: &str,
) -> BaseResolution {
    let commit = commit_spec.unwrap_or("HEAD");
    if validate_commit_spec(commit).is_err() {
        return make_resolution(
            BaseSourceKind::None,
            None,
            None,
            None,
            Some(format!("invalid commit specifier {commit:?}")),
        );
    }
    let tip_info = match default_branch_tip(root, default_ref, caller_env) {
        Ok(v) => v,
        Err(e) => {
            return make_resolution(
                BaseSourceKind::None,
                None,
                None,
                None,
                Some(format!("{e:#}")),
            );
        }
    };
    let (remotes_ok, remotes_out) = git_output(root, &["remote"], caller_env).unwrap_or_default();
    let has_remotes = remotes_ok && !String::from_utf8_lossy(&remotes_out).trim().is_empty();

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
        // No merge base (shallow clone, orphan history): advance
        // exactly like the Python gate's fallback policy.
        if committed_file_present(root, tip, probe_path, caller_env) {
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
            if committed_file_present(root, &oid, probe_path, caller_env) {
                return make_resolution(
                    BaseSourceKind::Head,
                    Some(oid),
                    Some(tip.clone()),
                    Some("HEAD".to_string()),
                    Some(
                        "control file absent at fetched tip; using local HEAD (fallback)"
                            .to_string(),
                    ),
                );
            }
        }
        return make_resolution(
            BaseSourceKind::Worktree,
            None,
            Some(tip.clone()),
            Some(reference.clone()),
            Some(
                "control file absent at fetched tip and HEAD; using the working tree (fallback)"
                    .to_string(),
            ),
        );
    }

    if !has_remotes && default_ref.is_none() && remotes_ok {
        // Genuinely remote-less repository: base is the commit itself,
        // at downgraded custody (no fetched tip proves anything).
        if let Some(oid) = head_commit(root, commit, caller_env) {
            return make_resolution(
                BaseSourceKind::NoRemote,
                Some(oid),
                None,
                Some(commit.to_string()),
                Some("no remote configured; base is the commit itself".to_string()),
            );
        }
    }
    // No fetched tip (or remotes could not be listed): Python falls
    // back to HEAD when the control file is present there, else the
    // working tree - including when git itself is unavailable, where
    // the worktree read is the last honest source left.
    if let Some(oid) = head_commit(root, "HEAD", caller_env) {
        if committed_file_present(root, &oid, probe_path, caller_env) {
            return make_resolution(
                BaseSourceKind::Head,
                Some(oid),
                None,
                Some("HEAD".to_string()),
                Some("no fetched default branch; using local HEAD (fallback)".to_string()),
            );
        }
    }
    make_resolution(
        BaseSourceKind::Worktree,
        None,
        None,
        None,
        Some("no committed base available; using the working tree (fallback)".to_string()),
    )
}

/// Resolve the effective base using `verify/required-check.json` as
/// the presence probe (the Python gate's declaration).
pub fn resolve_base(
    root: &Path,
    commit_spec: Option<&str>,
    default_ref: Option<&str>,
    caller_env: &BTreeMap<String, String>,
) -> BaseResolution {
    resolve_base_with_probe(
        root,
        commit_spec,
        default_ref,
        caller_env,
        REQUIRED_CHECK_PATH,
    )
}

struct TreeEntryRaw {
    mode: String,
    kind: String,
    oid: String,
    /// Committed size from `ls-tree -l`; `None` for trees and gitlinks.
    size: Option<u64>,
    path: String,
}

fn ls_tree(
    root: &Path,
    commit: &str,
    caller_env: &BTreeMap<String, String>,
) -> Result<Vec<TreeEntryRaw>> {
    let (ok, stdout) = git_output(
        root,
        &["ls-tree", "-r", "-t", "-l", "-z", "--full-tree", commit],
        caller_env,
    )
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
        let kind = fields.next().unwrap_or_default().to_string();
        let oid = fields.next().unwrap_or_default().to_string();
        let size_field = fields.next().unwrap_or_default().to_string();
        if mode.is_empty() || oid.is_empty() {
            bail!("malformed ls-tree entry for {path:?}");
        }
        let size = size_field.parse::<u64>().ok();
        entries.push(TreeEntryRaw {
            mode,
            kind,
            oid,
            size,
            path,
        });
    }
    Ok(entries)
}

/// Stream blobs through one `git cat-file --batch` process, in request
/// order. A writer thread feeds the OIDs while the calling thread
/// reads responses, so a multi-thousand-file tree cannot deadlock on
/// pipe buffers. Each header's oid, type, and size are validated
/// against the request before any bytes are handed to `on_blob`.
fn stream_blobs(
    root: &Path,
    requests: &[(String, u64)],
    caller_env: &BTreeMap<String, String>,
    on_blob: &mut dyn FnMut(&str, &[u8]) -> Result<()>,
) -> Result<()> {
    if requests.is_empty() {
        return Ok(());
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
    let mut writer_stdin = child.stdin.take().context("cat-file stdin")?;
    let stdout = child.stdout.take().context("cat-file stdout")?;
    let read_result: Result<()> = std::thread::scope(|scope| {
        let writer = scope.spawn(move || -> std::io::Result<()> {
            for (oid, _) in requests {
                writeln!(writer_stdin, "{oid}")?;
            }
            drop(writer_stdin);
            Ok(())
        });
        let mut reader = BufReader::new(stdout);
        let mut result: Result<()> = Ok(());
        for (oid, expected_size) in requests {
            let step = (|| -> Result<()> {
                let mut header = String::new();
                reader
                    .read_line(&mut header)
                    .context("reading cat-file header")?;
                let fields: Vec<&str> = header.split_whitespace().collect();
                if fields.len() < 3 {
                    bail!("git cat-file returned a malformed header for {oid}");
                }
                if fields[0] != oid.as_str() || fields[1] != "blob" {
                    bail!("git cat-file header mismatch for {oid}: {}", header.trim());
                }
                let size: u64 = fields[2]
                    .parse()
                    .with_context(|| format!("bad cat-file size for {oid}"))?;
                if size != *expected_size {
                    bail!(
                        "git cat-file size mismatch for {oid}: header {size}, ls-tree {expected_size}"
                    );
                }
                let mut bytes = vec![0u8; size as usize];
                reader
                    .read_exact(&mut bytes)
                    .with_context(|| format!("reading blob {oid}"))?;
                let mut newline = [0u8; 1];
                reader
                    .read_exact(&mut newline)
                    .context("reading cat-file trailing newline")?;
                on_blob(oid, &bytes)
            })();
            if let Err(e) = step {
                result = Err(e);
                break;
            }
        }
        let _ = writer.join();
        result
    });
    let status = child.wait().context("waiting for git cat-file")?;
    read_result?;
    if !status.success() {
        bail!("git cat-file --batch exited with {status}");
    }
    Ok(())
}

/// Read one committed regular file at `commit`, returning its bytes and
/// git mode. The `ls-tree -l` size is checked against the control cap
/// BEFORE any blob bytes are read. `None` means absent; a present but
/// non-regular entry is an error.
fn read_committed_file(
    root: &Path,
    commit: &str,
    rel_path: &str,
    caller_env: &BTreeMap<String, String>,
) -> Result<Option<(Vec<u8>, String)>> {
    let (ok, stdout) = git_output(
        root,
        &["ls-tree", "-l", "-z", "--full-tree", commit, "--", rel_path],
        caller_env,
    )?;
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
    let size_field = fields.next().unwrap_or_default().to_string();
    if kind != "blob" || (mode != "100644" && mode != "100755") {
        bail!("{rel_path} at {commit} is not a regular file");
    }
    let size: u64 = size_field
        .parse()
        .with_context(|| format!("bad committed size for {rel_path}"))?;
    if size > MAX_CONTROL_BYTES as u64 {
        bail!("{rel_path} at {commit} exceeds the control-file size limit");
    }
    let mut found: Option<Vec<u8>> = None;
    stream_blobs(root, &[(oid, size)], caller_env, &mut |_oid, bytes| {
        found = Some(bytes.to_vec());
        Ok(())
    })?;
    Ok(found.map(|bytes| (bytes, mode)))
}

/// Read a regular file without following a symlink swapped in after
/// the stat check, bounded to `cap + 1` bytes. Returns `None` only
/// when the path does not exist.
fn read_bounded_nofollow(path: &Path, cap: usize) -> Result<Option<Vec<u8>>> {
    let link_meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("stating {}", path.display())),
    };
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(all(unix, target_os = "linux"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0o400000); // O_NOFOLLOW
    }
    #[cfg(all(unix, target_os = "macos"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0x0100); // O_NOFOLLOW
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("stating open {}", path.display()))?;
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let mut bytes = Vec::new();
    file.take((cap as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok(Some(bytes))
}

fn read_worktree_control(root: &Path, rel_path: &str) -> Result<Option<(Vec<u8>, String)>> {
    let path = root.join(rel_path);
    let Some(bytes) = read_bounded_nofollow(&path, MAX_CONTROL_BYTES)? else {
        return Ok(None);
    };
    if bytes.len() > MAX_CONTROL_BYTES {
        bail!("{rel_path} in the working tree exceeds the control-file size limit");
    }
    #[cfg(unix)]
    let executable = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(&path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    };
    #[cfg(not(unix))]
    let executable = false;
    Ok(Some((
        bytes,
        if executable {
            "100755".to_string()
        } else {
            "100644".to_string()
        },
    )))
}

/// True when `target` (link text) resolved against `link_dir` stays
/// inside the snapshot. Lexical only: no filesystem access. Created
/// links are additionally re-checked by canonicalization after all
/// entries materialize (see `collect_from_commit`).
fn symlink_target_inside(link_dir: &str, target: &str) -> bool {
    if target.is_empty() || target.starts_with('/') || target.contains('\\') {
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
/// executable bit; Windows readonly attribute, which protects files
/// but not directory-entry creation). Returns entries sealed.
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
        let mode = if is_dir || executable { 0o555 } else { 0o444 };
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

/// Reverse [`seal_readonly`] (owner-writable again, preserving any
/// executable bits). Exists so tests and tempdir cleanup can remove a
/// sealed snapshot on Windows, where deletion of readonly files
/// fails; a future runner uses it only on engine-owned output copies,
/// never on the sealed snapshot itself.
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
        let mut mode = if meta.is_dir() { 0o755 } else { 0o644 };
        if meta.permissions().mode() & 0o111 != 0 {
            mode |= 0o111;
        }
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
    links: Vec<ManifestLink>,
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
    let mut files: Vec<ManifestFile> = Vec::new();
    let mut links: Vec<ManifestLink> = Vec::new();
    let mut skipped: Vec<SkippedEntry> = Vec::new();
    // Blob reads in ls-tree order; oversized entries are skipped from
    // their committed size before a single byte is requested.
    let mut requests: Vec<(String, u64)> = Vec::new();
    let mut by_oid: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut planned: Vec<(String, String, u64)> = Vec::new(); // (rel, mode, size)
    for entry in entries {
        if entry.kind == "tree" {
            continue;
        }
        let rel = validate_repo_path(&entry.path)
            .with_context(|| format!("invalid path in committed tree: {:?}", entry.path))?;
        if !seen.insert(rel.to_lowercase()) {
            bail!("duplicate (case-insensitive) path in committed tree: {rel}");
        }
        if entry.kind == "commit" || entry.mode == "160000" {
            skipped.push(SkippedEntry {
                path: rel,
                reason: "gitlink_not_materialized".to_string(),
            });
            continue;
        }
        match entry.mode.as_str() {
            "100644" | "100755" | "120000" => {
                let size = entry.size.unwrap_or(0);
                if entry.mode != "120000" && size > MAX_TREE_FILE_BYTES {
                    skipped.push(SkippedEntry {
                        path: rel,
                        reason: "too_large".to_string(),
                    });
                    continue;
                }
                if entry.mode == "120000" && size > MAX_SYMLINK_TARGET_BYTES as u64 {
                    skipped.push(SkippedEntry {
                        path: rel,
                        reason: "symlink_target_too_long".to_string(),
                    });
                    continue;
                }
                let index = planned.len();
                by_oid.entry(entry.oid.clone()).or_default().push(index);
                planned.push((rel, entry.mode.clone(), size));
                requests.push((entry.oid.clone(), size));
            }
            other => skipped.push(SkippedEntry {
                path: rel,
                reason: format!("unsupported_mode_{other}"),
            }),
        }
    }
    let mut created_links: Vec<String> = Vec::new();
    {
        let mut occurrence: BTreeMap<String, usize> = BTreeMap::new();
        let mut on_blob = |oid: &str, bytes: &[u8]| -> Result<()> {
            let seen_count = occurrence.entry(oid.to_string()).or_insert(0);
            let slot = *seen_count;
            *seen_count += 1;
            let Some(indices) = by_oid.get(oid) else {
                bail!("unexpected blob {oid} from cat-file");
            };
            let Some(&index) = indices.get(slot) else {
                bail!("duplicate blob response for {oid}");
            };
            let (rel, mode, _size) = &planned[index];
            if mode == "120000" {
                let target = String::from_utf8_lossy(bytes).into_owned();
                let link_dir = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                if !symlink_target_inside(link_dir, &target) {
                    skipped.push(SkippedEntry {
                        path: rel.clone(),
                        reason: "symlink_escapes_snapshot".to_string(),
                    });
                    return Ok(());
                }
                match create_snapshot_symlink(tree_root, rel, &target) {
                    Ok(()) => {
                        created_links.push(rel.clone());
                        links.push(ManifestLink {
                            path: rel.clone(),
                            target_sha256: sha256_hex(bytes),
                            target,
                        });
                    }
                    Err(_) => skipped.push(SkippedEntry {
                        path: rel.clone(),
                        reason: "symlink_not_materialized".to_string(),
                    }),
                }
                return Ok(());
            }
            write_snapshot_file(tree_root, rel, bytes, mode == "100755")?;
            files.push(ManifestFile {
                sha256: sha256_hex(bytes),
                bytes: bytes.len() as u64,
                path: rel.clone(),
                mode: mode.clone(),
            });
            Ok(())
        };
        stream_blobs(&opts.root, &requests, &opts.caller_env, &mut on_blob)?;
    }
    // Transitive containment: a link that resolves (through other
    // links) outside the canonical tree root is removed and recorded,
    // even when its own lexical target looked internal. Dangling
    // in-tree links (canonicalize fails) cannot be followed anywhere
    // and keep their lexical verdict.
    if !created_links.is_empty() {
        if let Ok(canon_root) = std::fs::canonicalize(tree_root) {
            let escaping: BTreeSet<String> = created_links
                .iter()
                .filter(|rel| {
                    std::fs::canonicalize(tree_root.join(rel))
                        .map(|resolved| !is_within(&canon_root, &resolved))
                        .unwrap_or(false)
                })
                .cloned()
                .collect();
            if !escaping.is_empty() {
                links.retain(|l| !escaping.contains(&l.path));
                for rel in &escaping {
                    let _ = std::fs::remove_file(tree_root.join(rel));
                    skipped.push(SkippedEntry {
                        path: rel.clone(),
                        reason: "symlink_escapes_snapshot".to_string(),
                    });
                }
            }
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    links.sort_by(|a, b| a.path.cmp(&b.path));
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
        links,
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
        let source_path = opts.root.join(&rel);
        // Bounded no-follow read from the opened handle: a file swapped
        // for a symlink after the scan is refused here, and one that
        // grew past the cap is recorded, not copied unbounded. A file
        // deleted or locked mid-scan is a skipped entry, not an abort.
        let bytes = match read_bounded_nofollow(&source_path, MAX_TREE_FILE_BYTES as usize) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                skipped.push(SkippedEntry {
                    path: rel,
                    reason: "read_error".to_string(),
                });
                continue;
            }
            Err(_) => {
                skipped.push(SkippedEntry {
                    path: rel,
                    reason: "read_error".to_string(),
                });
                continue;
            }
        };
        if bytes.len() as u64 > MAX_TREE_FILE_BYTES {
            skipped.push(SkippedEntry {
                path: rel,
                reason: "too_large".to_string(),
            });
            continue;
        }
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
    for rel in &snapshot.scan_errors {
        skipped.push(SkippedEntry {
            path: rel.clone(),
            reason: "scan_error".to_string(),
        });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    skipped.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(CollectedTree {
        source: SnapshotSource {
            kind: "working_tree".to_string(),
            commit: None,
            git_tree: None,
            snapshot_id: Some(snapshot.snapshot_id.clone()),
            generation: Some(snapshot.generation),
        },
        files,
        links: Vec::new(),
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
        let mut set = BTreeSet::new();
        for raw in &opts.control_files {
            let rel = validate_repo_path(raw)?;
            // Control paths go into a git pathspec; glob metacharacters
            // there would name a different file than the literal one
            // written to the control directory.
            if rel.contains(['*', '?', '[']) {
                bail!("control-file path contains a glob character: {raw:?}");
            }
            set.insert(rel);
        }
        set
    };
    let mut records = Vec::new();
    for rel in wanted {
        let content: Option<(Vec<u8>, String, ControlSource)> = match base.source {
            BaseSourceKind::Worktree => read_worktree_control(&opts.root, &rel)?
                .map(|(b, m)| (b, m, ControlSource::Worktree)),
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
                // Apply the recorded mode BEFORE sealing, or an
                // executable check script would seal at 0444 while the
                // manifest claims 100755.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let unix_mode = if mode == "100755" { 0o755 } else { 0o644 };
                    std::fs::set_permissions(
                        &destination,
                        std::fs::Permissions::from_mode(unix_mode),
                    )?;
                }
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

/// Canonical digest contract: one NUL-delimited line per materialized
/// file (`file`), link (`link`), skipped entry (`skipped`), and
/// control record (`control`, source label included; missing files
/// digest as an empty hash field). Two snapshots digest equally only
/// when every one of those sets agrees, on either source kind.
fn compute_digest(
    files: &[ManifestFile],
    links: &[ManifestLink],
    skipped: &[SkippedEntry],
    control_files: &[ControlFileRecord],
) -> String {
    let mut canonical = String::new();
    for f in files {
        canonical.push_str(&format!("file\0{}\0{}\0{}\n", f.path, f.mode, f.sha256));
    }
    for l in links {
        canonical.push_str(&format!("link\0{}\0{}\n", l.path, l.target_sha256));
    }
    for s in skipped {
        canonical.push_str(&format!("skipped\0{}\0{}\n", s.path, s.reason));
    }
    for c in control_files {
        canonical.push_str(&format!(
            "control\0{}\0{}\0{}\n",
            c.path,
            c.sha256.as_deref().unwrap_or(""),
            c.source.label()
        ));
    }
    sha256_hex(canonical.as_bytes())
}

fn normalized_components(path: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir => out.push("/".to_string()),
            Component::Prefix(prefix) => {
                out.push(prefix.as_os_str().to_string_lossy().into_owned())
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.last(), Some(last) if last != ".." && last != "/") {
                    out.pop();
                } else {
                    out.push("..".to_string());
                }
            }
            Component::Normal(part) => out.push(part.to_string_lossy().into_owned()),
        }
    }
    out
}

/// Lexical containment after normalization: is `candidate` inside
/// `root` once `.`/`..` segments are resolved? An unresolvable `..`
/// in either path, or one in the candidate beyond the root, is false.
pub fn is_within(root: &Path, candidate: &Path) -> bool {
    let root_parts = normalized_components(root);
    let cand_parts = normalized_components(candidate);
    if root_parts.iter().any(|p| p == "..") || cand_parts.iter().any(|p| p == "..") {
        return false;
    }
    cand_parts.len() >= root_parts.len() && cand_parts[..root_parts.len()] == root_parts[..]
}

fn absolute_normalized(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut parts: Vec<String> = Vec::new();
    for component in absolute.components() {
        match component {
            Component::RootDir => parts.push("/".to_string()),
            Component::Prefix(prefix) => {
                parts.insert(0, prefix.as_os_str().to_string_lossy().into_owned())
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(parts.last(), Some(last) if last != "/") {
                    parts.pop();
                }
            }
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
        }
    }
    PathBuf::from(parts.join("/"))
}

/// Materialize a hermetic snapshot: subject tree under `tree/`,
/// base-pinned control files under `control/`, both sealed read-only,
/// plus a sealed `manifest.json` recording digests, custody, the
/// scrubbed environment, and every skipped entry. The output directory
/// must be absent or empty, must not sit inside the subject root, and
/// is cleaned back to empty when materialization fails partway.
pub fn materialize(opts: &MaterializeOptions) -> Result<HermeticManifest> {
    if !opts.root.is_dir() {
        bail!("snapshot root {} is not a directory", opts.root.display());
    }
    if let Some(commit) = &opts.commit {
        validate_commit_spec(commit)?;
    }
    if let Some(reference) = &opts.default_ref {
        validate_refspec(reference)?;
    }
    let out_abs = absolute_normalized(&opts.out);
    let root_abs = absolute_normalized(&opts.root);
    if is_within(&root_abs, &out_abs) {
        bail!(
            "snapshot output {} must not be inside the snapshot root {}",
            opts.out.display(),
            opts.root.display()
        );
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
    match materialize_inner(opts) {
        Ok(manifest) => Ok(manifest),
        Err(e) => {
            // Never leave a half-sealed, unusable output behind: a
            // retry into the same directory must start from empty.
            let _ = unseal_writable(&opts.out);
            let _ = std::fs::remove_dir_all(opts.out.join("tree"));
            let _ = std::fs::remove_dir_all(opts.out.join("control"));
            let _ = std::fs::remove_file(opts.out.join("manifest.json"));
            Err(e)
        }
    }
}

fn materialize_inner(opts: &MaterializeOptions) -> Result<HermeticManifest> {
    let env = build_scrubbed_env(&opts.env_spec, &opts.caller_env);
    let base_commit_spec = opts.commit.as_deref().unwrap_or("HEAD");
    let probe = opts
        .control_files
        .first()
        .map(|p| validate_repo_path(p))
        .transpose()?
        .unwrap_or_else(|| REQUIRED_CHECK_PATH.to_string());
    let base = resolve_base_with_probe(
        &opts.root,
        Some(base_commit_spec),
        opts.default_ref.as_deref(),
        &opts.caller_env,
        &probe,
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
    let digest = compute_digest(
        &collected.files,
        &collected.links,
        &collected.skipped,
        &control_files,
    );
    let manifest = HermeticManifest {
        schema: MANIFEST_SCHEMA.to_string(),
        mode: "shadow".to_string(),
        tree_kind: "snapshot".to_string(),
        snapshot_digest: digest,
        source: collected.source,
        files: collected.files,
        links: collected.links,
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
    // The manifest is the custody record; seal it like the trees so a
    // process handed the snapshot root cannot rewrite its claims.
    set_readonly(&manifest_path, false, false)?;
    Ok(manifest)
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
        assert_eq!(CustodyClass::FallbackHead.label(), "fallback_head");
    }

    #[test]
    fn repo_path_validation_rejects_escapes_and_hostile_names() {
        assert_eq!(validate_repo_path("src//a.py").unwrap(), "src/a.py");
        assert_eq!(validate_repo_path("./src/a.py").unwrap(), "src/a.py");
        for bad in [
            "../evil.py",
            "a/../../evil.py",
            "/abs/evil.py",
            r"C:\evil.py",
            "a:b",
            "foo:bar",
            "..",
            "",
            "a\tb.py",
            "NUL",
            "nul.txt",
            "a/NUL",
            "COM1",
            "lpt9.py",
            "dotted.",
            "a/trailing ",
            " leading.py",
            "trailing.py ",
            r"src\foo.py",
            "a/ /b.py",
        ] {
            assert!(validate_repo_path(bad).is_err(), "{bad:?}");
        }
        // Leading-dot segments (dotfiles) are fine; only trailing dots
        // and bare device names are refused.
        assert!(validate_repo_path(".gitignore").is_ok());
        assert!(validate_repo_path("com10.txt").is_ok());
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
        let again = build_scrubbed_env(&spec, &caller);
        assert_eq!(env.digest, again.digest);
        assert_eq!(env.vars, again.vars);
    }

    #[cfg(windows)]
    #[test]
    fn systemroot_lookup_is_case_insensitive_on_windows() {
        for spelling in ["SystemRoot", "SYSTEMROOT", "systemroot", "SyStEmRoOt"] {
            let mut caller = BTreeMap::new();
            caller.insert(spelling.to_string(), r"D:\Win".to_string());
            let env = build_scrubbed_env(&EnvSpec::default(), &caller);
            assert_eq!(
                env.vars.get("SystemRoot").map(String::as_str),
                Some(r"D:\Win"),
                "{spelling}"
            );
            assert!(
                env.vars["PATH"].contains(r"D:\Win"),
                "{spelling}: {}",
                env.vars["PATH"]
            );
        }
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
        assert!(!pin.is_symlink);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_interpreter_pin_hashes_resolved_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("python3.12");
        std::fs::write(&real, b"real-interpreter").unwrap();
        let link = dir.path().join("python3");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let env = build_scrubbed_env(
            &EnvSpec {
                interpreter: Some(link),
                ..EnvSpec::default()
            },
            &BTreeMap::new(),
        );
        let pin = env.interpreter_pin.expect("interpreter pin");
        assert!(pin.is_symlink);
        assert_eq!(
            pin.sha256.as_deref(),
            Some(sha256_hex(b"real-interpreter").as_str())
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
        assert!(!symlink_target_inside("", ""));
    }

    #[test]
    fn refspec_must_be_remote_tracking() {
        assert!(validate_refspec("refs/remotes/origin/main").is_ok());
        for bad in [
            "HEAD",
            "refs/heads/main",
            "origin/main",
            "-evil",
            "refs/remotes/",
            "refs/remotes/a/../b",
            "",
        ] {
            assert!(validate_refspec(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn is_within_normalizes_and_rejects_escapes() {
        assert!(is_within(Path::new("/a/b"), Path::new("/a/b/c.py")));
        assert!(is_within(Path::new("/a/b"), Path::new("/a/b")));
        assert!(is_within(Path::new("/a/b"), Path::new("/a/b/c/../d.py")));
        assert!(!is_within(Path::new("/a/b"), Path::new("/a/b/../c.py")));
        assert!(!is_within(
            Path::new("/a/b"),
            Path::new("/a/b/../../etc/passwd")
        ));
        assert!(!is_within(Path::new("/a/b"), Path::new("/a/bc/d.py")));
        assert!(!is_within(Path::new("/a/b"), Path::new("/a")));
    }
}
