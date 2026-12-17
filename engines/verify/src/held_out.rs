//! Structural held-out check injection core (RFC 3.6 item 4, Phase 3).
//!
//! Opt-in, shadow-only substrate for held-out checks:
//! - Held-out check sets live in a principal-owned store outside the agent
//!   worktree and never under `.brigade/` (reusing Phase 2B
//!   [`crate::custody::validate_custody_dir`] plus restrictive per-file
//!   permissions: `0700`/`0600` on Unix, `readonly` + `PUBLIC`-refusal on
//!   Windows).
//! - Sealing imports a held-out check directory with strict repo-relative
//!   path validation, symlink/traversal refusal, bounded file/total sizes,
//!   versioned metadata, and a canonical SHA-256 `set_digest`.
//! - Injection takes an existing Phase 2A hermetic snapshot (`tree/`,
//!   `control/`, `manifest.json`) without modifying it, verifies its
//!   `snapshot_digest` and materialized files, and writes a new read-only
//!   review snapshot containing the injected held-out files under
//!   `control/held-out/` plus a deterministic `review-manifest.json`.
//! - Recording writes a signed third closeout fact (`fact_kind:
//!   "held_out_check"`) signed with the Phase 2B Verifier Principal Ed25519
//!   custody API (`crate::custody::sign_receipt`). Per-case details are
//!   withheld from the signed fact and stored only under the principal's
//!   held-out store, bound to the signed fact by `withheld_detail_digest`.
//!   Author-facing views redact case contents/paths/messages while
//!   principal-side audit verifies both the Ed25519 signature and the
//!   withheld detail digest.
//!
//! Residual limit, stated plainly: on a single-user host where the agent
//! and Verifier Principal share an OS account, filesystem separation is
//! procedural rather than cryptographic (RFC section 4,
//! `docs/proposals/held-out-checks.md`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::custody::{
    SignedReceipt, VerificationStatus, default_custody_dir, sign_receipt, validate_custody_dir,
    verify_signed_receipt,
};
use crate::hermetic::{
    ControlFileRecord, ControlSource, CustodyClass, HermeticManifest, MANIFEST_SCHEMA,
    ManifestFile, ManifestLink, SkippedEntry, is_within, unseal_writable, validate_repo_path,
};
use crate::receipt_index::{Receipt, ReceiptIndex};
use crate::sha256::sha256_hex;

pub const HELD_OUT_SET_SCHEMA: &str = "brigade.verify_held_out_set.v1";
pub const HELD_OUT_REVIEW_SCHEMA: &str = "brigade.verify_held_out_review_snapshot.v1";
pub const HELD_OUT_FACT_SCHEMA: &str = "brigade.verify_held_out_fact.v1";
pub const HELD_OUT_DETAIL_SCHEMA: &str = "brigade.verify_held_out_detail.v1";
pub const HELD_OUT_FACT_KIND: &str = "held_out_check";
pub const HELD_OUT_INJECTED_ROOT: &str = "control/held-out";

/// Maximum files allowed in one sealed held-out check set.
pub const MAX_HELD_OUT_FILES: usize = 512;
/// Maximum bytes allowed for a single held-out check file (1 MiB).
pub const MAX_HELD_OUT_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum total bytes allowed across all files in one held-out set (16 MiB).
pub const MAX_HELD_OUT_TOTAL_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum per-case entries allowed in one recorded held-out run.
pub const MAX_HELD_OUT_CASES: usize = 10_000;
/// Maximum bytes allowed in a single case's withheld failure detail (16 KiB).
pub const MAX_CASE_DETAIL_BYTES: usize = 16 * 1024;
const MAX_IDENTIFIER_LEN: usize = 128;

const SETS_DIR: &str = "sets";
const BLOBS_DIR: &str = "blobs";
const DETAILS_DIR: &str = "details";
const SET_MANIFEST_FILE: &str = "manifest.json";
const REVIEW_MANIFEST_FILE: &str = "review-manifest.json";

/// Default held-out store location under the Phase 2B Verifier Principal
/// custody root: `<home>/.brigade-verifier/held-out`.
pub fn default_held_out_store_dir() -> Result<PathBuf> {
    Ok(default_custody_dir()?.join("held-out"))
}

/// Validate a held-out store directory against Phase 2B custody rules:
/// absolute, outside any `.brigade/` tree, outside the worktree (including
/// canonicalized repo-root containment), outside Windows `PUBLIC`, and not
/// a symlink itself.
pub fn validate_held_out_store_dir(store_dir: &Path, worktree_root: Option<&Path>) -> Result<()> {
    validate_custody_dir(store_dir, worktree_root)?;
    if let Ok(md) = std::fs::symlink_metadata(store_dir) {
        if md.file_type().is_symlink() {
            bail!(
                "held-out store dir {} must not be a symlink",
                store_dir.display()
            );
        }
        if !md.is_dir() {
            bail!(
                "held-out store path {} is not a directory",
                store_dir.display()
            );
        }
    }
    Ok(())
}

fn check_store_dir_permissions(dir: &Path) -> Result<()> {
    let md = std::fs::symlink_metadata(dir)
        .with_context(|| format!("stating held-out store dir {}", dir.display()))?;
    if md.file_type().is_symlink() {
        bail!("held-out store dir {} must not be a symlink", dir.display());
    }
    if !md.is_dir() {
        bail!("held-out store path {} is not a directory", dir.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = md.permissions().mode();
        if mode & 0o077 != 0 {
            bail!(
                "held-out store directory {} has group/other permissions (mode {:o}); expected 0700-class",
                dir.display(),
                mode & 0o777
            );
        }
    }
    Ok(())
}

fn ensure_restricted_dir(dir: &Path) -> Result<()> {
    if let Ok(md) = std::fs::symlink_metadata(dir) {
        if md.file_type().is_symlink() {
            bail!(
                "refusing to use symlinked custody directory {}",
                dir.display()
            );
        }
    }
    std::fs::create_dir_all(dir)
        .with_context(|| format!("creating held-out directory {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting held-out directory {}", dir.display()))?;
    }
    #[cfg(windows)]
    {
        let md = std::fs::metadata(dir)
            .with_context(|| format!("stating held-out directory {}", dir.display()))?;
        if !md.is_dir() {
            bail!("held-out path {} is not a directory", dir.display());
        }
    }
    Ok(())
}

fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Ok(md) = std::fs::symlink_metadata(path) {
        if md.file_type().is_symlink() {
            bail!(
                "refusing to write held-out file through symlink {}",
                path.display()
            );
        }
        bail!(
            "refusing to overwrite existing immutable held-out file {}",
            path.display()
        );
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    {
        use std::io::Write;
        let mut f = opts
            .open(path)
            .with_context(|| format!("creating held-out file {}", path.display()))?;
        f.write_all(bytes)
            .with_context(|| format!("writing held-out file {}", path.display()))?;
        f.sync_all().ok();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restricting held-out file {}", path.display()))?;
    }
    #[cfg(windows)]
    {
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(path, perms)
            .with_context(|| format!("protecting held-out file {}", path.display()))?;
    }
    Ok(())
}

fn check_restricted_file_permissions(path: &Path) -> Result<()> {
    let md = std::fs::symlink_metadata(path)
        .with_context(|| format!("stating held-out file {}", path.display()))?;
    if md.file_type().is_symlink() {
        bail!("held-out file {} must not be a symlink", path.display());
    }
    if !md.is_file() {
        bail!("held-out path {} is not a regular file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = md.permissions().mode();
        if mode & 0o077 != 0 {
            bail!(
                "held-out file {} has group/other permissions (mode {:o}); expected 0600-class",
                path.display(),
                mode & 0o777
            );
        }
    }
    #[cfg(windows)]
    {
        if !md.permissions().readonly() {
            bail!(
                "held-out file {} is not readonly-protected on Windows; refusing to use it",
                path.display()
            );
        }
    }
    Ok(())
}

fn validate_identifier(raw: &str, what: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw {
        bail!("{what} must be non-empty without surrounding whitespace: {raw:?}");
    }
    if trimmed.len() > MAX_IDENTIFIER_LEN {
        bail!("{what} exceeds maximum length ({MAX_IDENTIFIER_LEN}): {raw:?}");
    }
    if trimmed.starts_with('.') || trimmed.contains("..") {
        bail!("{what} must not start with '.' or contain '..': {raw:?}");
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!("{what} contains invalid characters (allowed: [A-Za-z0-9._-]): {raw:?}");
    }
    Ok(trimmed.to_string())
}

fn validate_hex_sha256(value: &str, what: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("{what} must be a 64-character hex SHA-256 digest: {value:?}");
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_non_empty_text(raw: &str, what: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        bail!("{what} must be non-empty and free of control characters: {raw:?}");
    }
    Ok(trimmed.to_string())
}

/// Read a regular file without following a symlink, bounded to `cap + 1` bytes.
fn read_bounded_nofollow(path: &Path, cap: u64) -> Result<Vec<u8>> {
    let link_meta =
        std::fs::symlink_metadata(path).with_context(|| format!("stating {}", path.display()))?;
    if link_meta.file_type().is_symlink() {
        bail!("refusing to follow symlink {}", path.display());
    }
    if !link_meta.is_file() {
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
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok(bytes)
}

/// One file inside a sealed held-out check set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOutFileRecord {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
    pub mode: String,
}

/// Versioned metadata for a sealed held-out check set stored under
/// Verifier Principal custody.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOutSetManifest {
    pub schema: String,
    pub set_id: String,
    pub version: String,
    pub owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub created_at_unix: i64,
    pub file_count: usize,
    pub total_bytes: u64,
    pub set_digest: String,
    pub files: Vec<HeldOutFileRecord>,
}

/// Redacted set summary safe for status/audit listings without exposing
/// individual file paths or contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOutSetSummary {
    pub set_id: String,
    pub version: String,
    pub owner: String,
    pub set_digest: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub created_at_unix: i64,
    pub integrity_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity_error: Option<String>,
}

/// Inputs for sealing/importing a held-out check set from `source_dir`.
#[derive(Debug, Clone)]
pub struct SealOptions {
    pub store_dir: PathBuf,
    pub worktree_root: Option<PathBuf>,
    pub source_dir: PathBuf,
    pub set_id: String,
    pub version: String,
    pub owner: String,
    pub description: Option<String>,
    pub created_at_unix: i64,
}

fn set_dir(store_dir: &Path, set_id: &str, version: &str) -> PathBuf {
    store_dir.join(SETS_DIR).join(set_id).join(version)
}

fn set_manifest_path(store_dir: &Path, set_id: &str, version: &str) -> PathBuf {
    set_dir(store_dir, set_id, version).join(SET_MANIFEST_FILE)
}

fn set_blobs_dir(store_dir: &Path, set_id: &str, version: &str) -> PathBuf {
    set_dir(store_dir, set_id, version).join(BLOBS_DIR)
}

fn detail_path(store_dir: &Path, record_id: &str) -> PathBuf {
    store_dir
        .join(DETAILS_DIR)
        .join(format!("{record_id}.json"))
}

/// Canonical digest over a held-out set's metadata and sorted file records.
pub fn compute_set_digest(
    set_id: &str,
    version: &str,
    owner: &str,
    files: &[HeldOutFileRecord],
) -> String {
    let mut canonical = String::from("brigade-verify-held-out-set-v1\n");
    canonical.push_str(&format!("set_id={}:{set_id}\n", set_id.len()));
    canonical.push_str(&format!("version={}:{version}\n", version.len()));
    canonical.push_str(&format!("owner={}:{owner}\n", owner.len()));
    for f in files {
        canonical.push_str(&format!(
            "file\0{}\0{}\0{}\0{}\n",
            f.path, f.mode, f.bytes, f.sha256
        ));
    }
    sha256_hex(canonical.as_bytes())
}

fn walk_source_dir(
    root: &Path,
    current: &Path,
    rel_prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(current)
        .with_context(|| format!("reading source directory {}", current.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("iterating source directory {}", current.display()))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name();
        let name_str = name
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF-8 file name in held-out source: {name:?}"))?;
        let path = entry.path();
        let md = std::fs::symlink_metadata(&path)
            .with_context(|| format!("stating {}", path.display()))?;
        if md.file_type().is_symlink() {
            bail!(
                "held-out source contains a symlink (refused): {}",
                path.display()
            );
        }
        let rel = if rel_prefix.is_empty() {
            name_str.to_string()
        } else {
            format!("{rel_prefix}/{name_str}")
        };
        if md.is_dir() {
            validate_repo_path(&rel).with_context(|| {
                format!(
                    "invalid directory path in held-out source {}",
                    root.display()
                )
            })?;
            walk_source_dir(root, &path, &rel, out)?;
        } else if md.is_file() {
            let valid_rel = validate_repo_path(&rel).with_context(|| {
                format!("invalid file path in held-out source {}", root.display())
            })?;
            if valid_rel.contains(['*', '?', '[']) {
                bail!("held-out file path contains a glob metacharacter: {valid_rel:?}");
            }
            out.push((valid_rel, path));
        } else {
            bail!(
                "held-out source contains unsupported non-regular entry: {}",
                path.display()
            );
        }
    }
    Ok(())
}

/// Seal/import a held-out check set from `opts.source_dir` into
/// `opts.store_dir` under Verifier Principal custody.
///
/// Enforces:
/// - `store_dir` is outside the worktree and never under `.brigade/`.
/// - `source_dir` contains only regular files (no symlinks), strict
///   repo-relative paths, no case-insensitive collisions, and bounded
///   file/total sizes.
/// - Sealed versions are immutable: re-sealing an existing `(set_id,
///   version)` is refused.
/// - Restrictive permissions (`0700` dirs, `0600` files on Unix;
///   `readonly` files on Windows).
pub fn seal_held_out_set(opts: &SealOptions) -> Result<HeldOutSetManifest> {
    validate_held_out_store_dir(&opts.store_dir, opts.worktree_root.as_deref())?;
    let set_id = validate_identifier(&opts.set_id, "held-out set_id")?;
    let version = validate_identifier(&opts.version, "held-out version")?;
    let owner = validate_non_empty_text(&opts.owner, "held-out owner")?;

    let src_md = std::fs::symlink_metadata(&opts.source_dir)
        .with_context(|| format!("stating held-out source {}", opts.source_dir.display()))?;
    if src_md.file_type().is_symlink() || !src_md.is_dir() {
        bail!(
            "held-out source {} must be a real directory (not a symlink)",
            opts.source_dir.display()
        );
    }

    let mut discovered: Vec<(String, PathBuf)> = Vec::new();
    walk_source_dir(&opts.source_dir, &opts.source_dir, "", &mut discovered)?;
    if discovered.is_empty() {
        bail!(
            "held-out source {} contains no files; empty sets are refused",
            opts.source_dir.display()
        );
    }
    if discovered.len() > MAX_HELD_OUT_FILES {
        bail!(
            "held-out source has {} files, exceeding maximum ({MAX_HELD_OUT_FILES})",
            discovered.len()
        );
    }

    let mut seen_lower: BTreeSet<String> = BTreeSet::new();
    let mut file_records: Vec<HeldOutFileRecord> = Vec::with_capacity(discovered.len());
    let mut blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_bytes: u64 = 0;

    for (rel, path) in &discovered {
        if !seen_lower.insert(rel.to_ascii_lowercase()) {
            bail!("duplicate (case-insensitive) path in held-out source: {rel:?}");
        }
        let bytes = read_bounded_nofollow(path, MAX_HELD_OUT_FILE_BYTES)?;
        if bytes.len() as u64 > MAX_HELD_OUT_FILE_BYTES {
            bail!(
                "held-out file {rel:?} exceeds maximum file size ({MAX_HELD_OUT_FILE_BYTES} bytes)"
            );
        }
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        if total_bytes > MAX_HELD_OUT_TOTAL_BYTES {
            bail!("held-out set exceeds maximum total size ({MAX_HELD_OUT_TOTAL_BYTES} bytes)");
        }
        #[cfg(unix)]
        let executable = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(path)
                .map(|m| m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        };
        #[cfg(not(unix))]
        let executable = false;
        let digest = sha256_hex(&bytes);
        let byte_len = bytes.len() as u64;
        blobs.entry(digest.clone()).or_insert(bytes);
        file_records.push(HeldOutFileRecord {
            path: rel.clone(),
            sha256: digest,
            bytes: byte_len,
            mode: if executable {
                "100755".to_string()
            } else {
                "100644".to_string()
            },
        });
    }
    file_records.sort_by(|a, b| a.path.cmp(&b.path));

    ensure_restricted_dir(&opts.store_dir)?;
    ensure_restricted_dir(&opts.store_dir.join(SETS_DIR))?;
    ensure_restricted_dir(&opts.store_dir.join(SETS_DIR).join(&set_id))?;

    let target_dir = set_dir(&opts.store_dir, &set_id, &version);
    // Atomically claim the version directory so a concurrent seal cannot
    // race into the same directory and delete the winner's files on error.
    let create_res = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            builder.create(&target_dir)
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir(&target_dir)
        }
    };
    match create_res {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!(
                "held-out set {set_id}@{version} is already sealed in {}; seal a new version instead",
                opts.store_dir.display()
            );
        }
        Err(e) => {
            return Err(e).with_context(|| {
                format!("creating held-out set directory {}", target_dir.display())
            });
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target_dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting held-out directory {}", target_dir.display()))?;
    }
    let blobs_root = set_blobs_dir(&opts.store_dir, &set_id, &version);
    if let Err(e) = ensure_restricted_dir(&blobs_root) {
        let _ = unseal_writable(&target_dir);
        let _ = std::fs::remove_dir_all(&target_dir);
        return Err(e);
    }

    let set_digest = compute_set_digest(&set_id, &version, &owner, &file_records);
    let manifest = HeldOutSetManifest {
        schema: HELD_OUT_SET_SCHEMA.to_string(),
        set_id: set_id.clone(),
        version: version.clone(),
        owner,
        description: opts.description.clone(),
        created_at_unix: opts.created_at_unix,
        file_count: file_records.len(),
        total_bytes,
        set_digest,
        files: file_records,
    };

    let write_res: Result<()> = (|| {
        for (digest, bytes) in &blobs {
            write_restricted_file(&blobs_root.join(digest), bytes)?;
        }
        let body = serde_json::to_string_pretty(&manifest)?;
        write_restricted_file(
            &set_manifest_path(&opts.store_dir, &set_id, &version),
            body.as_bytes(),
        )?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = unseal_writable(&target_dir);
        let _ = std::fs::remove_dir_all(&target_dir);
        return Err(e);
    }

    Ok(manifest)
}

/// Load and strictly verify a sealed held-out check set from `store_dir`.
/// Checks custody containment, directory and file permissions, schema,
/// path safety, bounds, canonical `set_digest`, and every stored blob's
/// SHA-256 and byte length.
pub fn load_held_out_set(
    store_dir: &Path,
    worktree_root: Option<&Path>,
    set_id: &str,
    version: &str,
) -> Result<(HeldOutSetManifest, BTreeMap<String, Vec<u8>>)> {
    validate_held_out_store_dir(store_dir, worktree_root)?;
    check_store_dir_permissions(store_dir)?;
    let set_id = validate_identifier(set_id, "held-out set_id")?;
    let version = validate_identifier(version, "held-out version")?;

    let target_dir = set_dir(store_dir, &set_id, &version);
    check_store_dir_permissions(&target_dir)?;
    let manifest_file = set_manifest_path(store_dir, &set_id, &version);
    check_restricted_file_permissions(&manifest_file)?;
    let manifest_bytes = read_bounded_nofollow(&manifest_file, MAX_HELD_OUT_FILE_BYTES)?;
    let manifest: HeldOutSetManifest = serde_json::from_slice(&manifest_bytes)
        .with_context(|| format!("parsing held-out manifest {}", manifest_file.display()))?;

    if manifest.schema != HELD_OUT_SET_SCHEMA {
        bail!(
            "unsupported held-out set schema {:?} (expected {HELD_OUT_SET_SCHEMA})",
            manifest.schema
        );
    }
    if manifest.set_id != set_id || manifest.version != version {
        bail!(
            "held-out manifest identity {}@{} does not match requested {set_id}@{version}",
            manifest.set_id,
            manifest.version
        );
    }
    validate_non_empty_text(&manifest.owner, "held-out owner")?;
    if manifest.files.is_empty() || manifest.files.len() > MAX_HELD_OUT_FILES {
        bail!(
            "held-out manifest file count {} out of bounds (1..={MAX_HELD_OUT_FILES})",
            manifest.files.len()
        );
    }
    if manifest.file_count != manifest.files.len() {
        bail!(
            "held-out manifest file_count {} != files.len() {}",
            manifest.file_count,
            manifest.files.len()
        );
    }

    let mut prev_path: Option<&str> = None;
    let mut seen_lower: BTreeSet<String> = BTreeSet::new();
    let mut sum_bytes: u64 = 0;
    let blobs_root = set_blobs_dir(store_dir, &set_id, &version);
    check_store_dir_permissions(&blobs_root)?;
    let mut loaded_blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for rec in &manifest.files {
        let valid = validate_repo_path(&rec.path)?;
        if valid != rec.path {
            bail!(
                "held-out manifest path {:?} is not normalized ({valid:?})",
                rec.path
            );
        }
        if let Some(prev) = prev_path {
            if prev >= rec.path.as_str() {
                bail!("held-out manifest files are not strictly sorted by path");
            }
        }
        prev_path = Some(&rec.path);
        if !seen_lower.insert(rec.path.to_ascii_lowercase()) {
            bail!(
                "duplicate (case-insensitive) path in held-out manifest: {:?}",
                rec.path
            );
        }
        if rec.mode != "100644" && rec.mode != "100755" {
            bail!(
                "unsupported held-out file mode {:?} for {}",
                rec.mode,
                rec.path
            );
        }
        let digest = validate_hex_sha256(&rec.sha256, "held-out file sha256")?;
        if digest != rec.sha256 {
            bail!(
                "held-out file sha256 for {} must be lowercase hex",
                rec.path
            );
        }
        if rec.bytes > MAX_HELD_OUT_FILE_BYTES {
            bail!(
                "held-out file {} exceeds maximum size ({MAX_HELD_OUT_FILE_BYTES})",
                rec.path
            );
        }
        sum_bytes = sum_bytes.saturating_add(rec.bytes);
        if sum_bytes > MAX_HELD_OUT_TOTAL_BYTES {
            bail!("held-out set exceeds maximum total size ({MAX_HELD_OUT_TOTAL_BYTES})");
        }
        match loaded_blobs.entry(digest.clone()) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                let blob_path = blobs_root.join(&digest);
                check_restricted_file_permissions(&blob_path)?;
                let bytes = read_bounded_nofollow(&blob_path, MAX_HELD_OUT_FILE_BYTES)?;
                if bytes.len() as u64 != rec.bytes {
                    bail!(
                        "held-out blob {} byte length {} != manifest {}",
                        digest,
                        bytes.len(),
                        rec.bytes
                    );
                }
                let actual = sha256_hex(&bytes);
                if actual != digest {
                    bail!(
                        "held-out blob integrity mismatch for {}: expected {digest}, got {actual}",
                        rec.path
                    );
                }
                slot.insert(bytes);
            }
            std::collections::btree_map::Entry::Occupied(existing) => {
                if existing.get().len() as u64 != rec.bytes {
                    bail!(
                        "held-out blob {} byte length mismatch for {}",
                        digest,
                        rec.path
                    );
                }
            }
        }
    }

    if sum_bytes != manifest.total_bytes {
        bail!(
            "held-out manifest total_bytes {} != summed bytes {sum_bytes}",
            manifest.total_bytes
        );
    }

    let recomputed = compute_set_digest(
        &manifest.set_id,
        &manifest.version,
        &manifest.owner,
        &manifest.files,
    );
    if recomputed != manifest.set_digest {
        bail!(
            "held-out set digest mismatch: manifest {} != recomputed {recomputed}",
            manifest.set_digest
        );
    }

    Ok((manifest, loaded_blobs))
}

/// Inspect the held-out store: validates custody containment, permissions,
/// and (when `verify_sets` is true) verifies every sealed set's integrity.
/// Never exposes file contents or paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOutStoreStatus {
    pub store_dir: String,
    pub exists: bool,
    pub sets: Vec<HeldOutSetSummary>,
    pub detail_records: usize,
}

pub fn store_status(
    store_dir: &Path,
    worktree_root: Option<&Path>,
    verify_sets: bool,
) -> Result<HeldOutStoreStatus> {
    validate_held_out_store_dir(store_dir, worktree_root)?;
    if !store_dir.exists() {
        return Ok(HeldOutStoreStatus {
            store_dir: store_dir.display().to_string(),
            exists: false,
            sets: Vec::new(),
            detail_records: 0,
        });
    }
    check_store_dir_permissions(store_dir)?;

    let mut sets: Vec<HeldOutSetSummary> = Vec::new();
    let sets_root = store_dir.join(SETS_DIR);
    if sets_root.exists() {
        check_store_dir_permissions(&sets_root)?;
        let mut set_entries: Vec<_> =
            std::fs::read_dir(&sets_root)?.collect::<std::io::Result<Vec<_>>>()?;
        set_entries.sort_by_key(|e| e.file_name());
        for set_entry in set_entries {
            let sid = set_entry.file_name().to_string_lossy().into_owned();
            if !set_entry.path().is_dir() {
                continue;
            }
            let mut ver_entries: Vec<_> =
                std::fs::read_dir(set_entry.path())?.collect::<std::io::Result<Vec<_>>>()?;
            ver_entries.sort_by_key(|e| e.file_name());
            for ver_entry in ver_entries {
                let ver = ver_entry.file_name().to_string_lossy().into_owned();
                if !ver_entry.path().is_dir() {
                    continue;
                }
                if verify_sets {
                    match load_held_out_set(store_dir, worktree_root, &sid, &ver) {
                        Ok((m, _)) => sets.push(HeldOutSetSummary {
                            set_id: m.set_id,
                            version: m.version,
                            owner: m.owner,
                            set_digest: m.set_digest,
                            file_count: m.file_count,
                            total_bytes: m.total_bytes,
                            created_at_unix: m.created_at_unix,
                            integrity_ok: true,
                            integrity_error: None,
                        }),
                        Err(e) => sets.push(HeldOutSetSummary {
                            set_id: sid.clone(),
                            version: ver,
                            owner: String::new(),
                            set_digest: String::new(),
                            file_count: 0,
                            total_bytes: 0,
                            created_at_unix: 0,
                            integrity_ok: false,
                            integrity_error: Some(format!("{e:#}")),
                        }),
                    }
                } else {
                    let mf = set_manifest_path(store_dir, &sid, &ver);
                    match std::fs::read(&mf)
                        .ok()
                        .and_then(|b| serde_json::from_slice::<HeldOutSetManifest>(&b).ok())
                    {
                        Some(m) => sets.push(HeldOutSetSummary {
                            set_id: m.set_id,
                            version: m.version,
                            owner: m.owner,
                            set_digest: m.set_digest,
                            file_count: m.file_count,
                            total_bytes: m.total_bytes,
                            created_at_unix: m.created_at_unix,
                            integrity_ok: true,
                            integrity_error: None,
                        }),
                        None => sets.push(HeldOutSetSummary {
                            set_id: sid.clone(),
                            version: ver,
                            owner: String::new(),
                            set_digest: String::new(),
                            file_count: 0,
                            total_bytes: 0,
                            created_at_unix: 0,
                            integrity_ok: false,
                            integrity_error: Some("unreadable manifest".to_string()),
                        }),
                    }
                }
            }
        }
    }

    let mut detail_records = 0usize;
    let details_root = store_dir.join(DETAILS_DIR);
    if details_root.exists() {
        check_store_dir_permissions(&details_root)?;
        for entry in std::fs::read_dir(&details_root)?.flatten() {
            if entry.path().extension().and_then(|s| s.to_str()) == Some("json") {
                detail_records += 1;
            }
        }
    }

    Ok(HeldOutStoreStatus {
        store_dir: store_dir.display().to_string(),
        exists: true,
        sets,
        detail_records,
    })
}

// =========================================================================
// Review-time snapshot injection (Phase 2A HermeticManifest compatibility)
// =========================================================================

/// Provenance of the injected held-out check set (safe to include in
/// summaries without exposing file paths or contents).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOutSetProvenance {
    pub set_id: String,
    pub version: String,
    pub owner: String,
    pub set_digest: String,
    pub file_count: usize,
    pub total_bytes: u64,
}

/// One injected file record inside the principal-side review manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InjectedFileRecord {
    pub held_out_path: String,
    pub target_path: String,
    pub sha256: String,
    pub bytes: u64,
    pub mode: String,
}

/// Review-only snapshot manifest written to `<review_out>/review-manifest.json`.
/// Deterministic: contains no wall-clock timestamps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOutReviewManifest {
    pub schema: String,
    pub mode: String,
    pub review_only: bool,
    pub source_snapshot_digest: String,
    pub source_tree_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_commit: Option<String>,
    pub custody_class: CustodyClass,
    pub env_fingerprint: String,
    pub injected_root: String,
    pub held_out_set: HeldOutSetProvenance,
    pub injected_files: Vec<InjectedFileRecord>,
    pub review_snapshot_digest: String,
}

/// Author-safe summary of a review snapshot injection: omits per-file
/// paths/digests so held-out file layout is not leaked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOutReviewSummary {
    pub schema: String,
    pub mode: String,
    pub review_only: bool,
    pub source_snapshot_digest: String,
    pub source_tree_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_commit: Option<String>,
    pub custody_class: CustodyClass,
    pub env_fingerprint: String,
    pub held_out_set: HeldOutSetProvenance,
    pub review_snapshot_digest: String,
}

impl HeldOutReviewManifest {
    pub fn summary(&self) -> HeldOutReviewSummary {
        HeldOutReviewSummary {
            schema: self.schema.clone(),
            mode: self.mode.clone(),
            review_only: self.review_only,
            source_snapshot_digest: self.source_snapshot_digest.clone(),
            source_tree_kind: self.source_tree_kind.clone(),
            source_commit: self.source_commit.clone(),
            custody_class: self.custody_class,
            env_fingerprint: self.env_fingerprint.clone(),
            held_out_set: self.held_out_set.clone(),
            review_snapshot_digest: self.review_snapshot_digest.clone(),
        }
    }
}

/// Options for injecting a sealed held-out set into a Phase 2A hermetic
/// snapshot to produce a separate read-only review snapshot.
#[derive(Debug, Clone)]
pub struct InjectOptions {
    pub store_dir: PathBuf,
    pub worktree_root: Option<PathBuf>,
    pub source_snapshot_dir: PathBuf,
    pub review_out: PathBuf,
    pub set_id: String,
    pub version: String,
}

/// Recompute the Phase 2A `HermeticManifest::snapshot_digest` using the
/// exact canonical contract defined in `crate::hermetic::compute_digest`.
fn recompute_hermetic_digest(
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

/// Canonical digest of a review snapshot combining the verified Phase 2A
/// source snapshot digest, the held-out set provenance, and sorted injected
/// files.
pub fn compute_review_snapshot_digest(
    source_snapshot_digest: &str,
    held_out_set: &HeldOutSetProvenance,
    injected_root: &str,
    injected_files: &[InjectedFileRecord],
) -> String {
    let mut canonical = String::from("brigade-verify-held-out-review-v1\n");
    canonical.push_str(&format!(
        "source_snapshot_digest={source_snapshot_digest}\n"
    ));
    canonical.push_str(&format!(
        "set_id={}:{}\n",
        held_out_set.set_id.len(),
        held_out_set.set_id
    ));
    canonical.push_str(&format!(
        "set_version={}:{}\n",
        held_out_set.version.len(),
        held_out_set.version
    ));
    canonical.push_str(&format!("set_digest={}\n", held_out_set.set_digest));
    canonical.push_str(&format!("injected_root={injected_root}\n"));
    for f in injected_files {
        canonical.push_str(&format!(
            "injected\0{}\0{}\0{}\0{}\0{}\n",
            f.held_out_path, f.target_path, f.mode, f.bytes, f.sha256
        ));
    }
    sha256_hex(canonical.as_bytes())
}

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

fn validate_manifest_link(link: &ManifestLink, tree_dir: &Path) -> Result<String> {
    let rel = validate_repo_path(&link.path)?;
    validate_hex_sha256(&link.target_sha256, "source snapshot symlink target_sha256")?;
    // Phase 2A hashes the raw symlink blob bytes while storing `from_utf8_lossy`
    // in `link.target`, so only compare `sha256(link.target)` when no lossy
    // replacement occurred. `manifest.snapshot_digest` already binds `target_sha256`.
    if !link.target.contains('\u{FFFD}') {
        let expected_sha = sha256_hex(link.target.as_bytes());
        if link.target_sha256 != expected_sha {
            bail!(
                "source snapshot symlink {:?} target_sha256 mismatch: manifest {} != {expected_sha}",
                link.path,
                link.target_sha256
            );
        }
    }
    let link_dir = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    if !symlink_target_inside(link_dir, &link.target) {
        bail!(
            "source snapshot symlink {:?} target {:?} escapes tree root",
            link.path,
            link.target
        );
    }
    #[cfg(unix)]
    {
        let on_disk = tree_dir.join(&rel);
        let meta = std::fs::symlink_metadata(&on_disk)
            .with_context(|| format!("stating source snapshot symlink {}", on_disk.display()))?;
        if !meta.file_type().is_symlink() {
            bail!(
                "source snapshot entry {:?} is not a symlink on disk",
                link.path
            );
        }
        let actual_target = std::fs::read_link(&on_disk)
            .with_context(|| format!("reading source snapshot symlink {}", on_disk.display()))?;
        if actual_target.to_string_lossy() != link.target {
            bail!(
                "source snapshot symlink {:?} target on disk {:?} != manifest {:?}",
                link.path,
                actual_target,
                link.target
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tree_dir;
    }
    Ok(rel)
}

fn verify_source_snapshot(source_dir: &Path) -> Result<(HermeticManifest, Vec<u8>)> {
    if !source_dir.is_dir() {
        bail!(
            "source snapshot {} is not a directory",
            source_dir.display()
        );
    }
    let manifest_path = source_dir.join("manifest.json");
    let raw_manifest =
        read_bounded_nofollow(&manifest_path, 32 * 1024 * 1024).with_context(|| {
            format!(
                "reading source snapshot manifest {}",
                manifest_path.display()
            )
        })?;
    let manifest: HermeticManifest = serde_json::from_slice(&raw_manifest).with_context(|| {
        format!(
            "parsing source snapshot manifest {}",
            manifest_path.display()
        )
    })?;
    if manifest.schema != MANIFEST_SCHEMA {
        bail!(
            "unsupported source snapshot schema {:?} (expected {MANIFEST_SCHEMA})",
            manifest.schema
        );
    }
    let recomputed = recompute_hermetic_digest(
        &manifest.files,
        &manifest.links,
        &manifest.skipped,
        &manifest.control_files,
    );
    if recomputed != manifest.snapshot_digest {
        bail!(
            "source snapshot digest mismatch: manifest {} != recomputed {recomputed}",
            manifest.snapshot_digest
        );
    }
    let tree_dir = source_dir.join("tree");
    let control_dir = source_dir.join("control");
    if !tree_dir.is_dir() || !control_dir.is_dir() {
        bail!(
            "source snapshot {} is missing tree/ or control/ directory",
            source_dir.display()
        );
    }
    for f in &manifest.files {
        let rel = validate_repo_path(&f.path)?;
        let bytes = read_bounded_nofollow(&tree_dir.join(&rel), f.bytes.saturating_add(1))?;
        if bytes.len() as u64 != f.bytes || sha256_hex(&bytes) != f.sha256 {
            bail!(
                "source snapshot tree file {:?} failed integrity check",
                f.path
            );
        }
    }
    for link in &manifest.links {
        validate_manifest_link(link, &tree_dir)?;
    }
    for c in &manifest.control_files {
        let rel = validate_repo_path(&c.path)?;
        if c.source == ControlSource::Missing {
            continue;
        }
        let expected_sha = c.sha256.as_deref().ok_or_else(|| {
            anyhow::anyhow!("source snapshot control file {:?} missing sha256", c.path)
        })?;
        let expected_bytes = c.bytes.ok_or_else(|| {
            anyhow::anyhow!("source snapshot control file {:?} missing bytes", c.path)
        })?;
        let bytes =
            read_bounded_nofollow(&control_dir.join(&rel), expected_bytes.saturating_add(1))?;
        if bytes.len() as u64 != expected_bytes || sha256_hex(&bytes) != expected_sha {
            bail!(
                "source snapshot control file {:?} failed integrity check",
                c.path
            );
        }
    }
    Ok((manifest, raw_manifest))
}

fn create_owner_dir_all(path: &Path) -> Result<()> {
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut cur = path.to_path_buf();
    while !cur.exists() {
        missing.push(cur.clone());
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent.to_path_buf();
    }
    for dir in missing.into_iter().rev() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e).with_context(|| format!("creating {}", dir.display())),
            }
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        }
    }
    Ok(())
}

fn write_snapshot_file(root: &Path, rel: &str, bytes: &[u8], executable: bool) -> Result<()> {
    let dest = root.join(rel);
    if let Some(parent) = dest.parent() {
        create_owner_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mode = if executable { 0o700 } else { 0o600 };
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&dest)
            .with_context(|| format!("writing {}", dest.display()))?;
        f.write_all(bytes)
            .with_context(|| format!("writing {}", dest.display()))?;
        f.set_permissions(std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("chmod {}", dest.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = executable;
        std::fs::write(&dest, bytes).with_context(|| format!("writing {}", dest.display()))?;
    }
    Ok(())
}

fn seal_owner_readonly(root: &Path) -> Result<()> {
    let meta =
        std::fs::symlink_metadata(root).with_context(|| format!("stating {}", root.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        for child in std::fs::read_dir(root)
            .with_context(|| format!("reading {}", root.display()))?
            .flatten()
        {
            seal_owner_readonly(&child.path())?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o500))
                .with_context(|| format!("sealing {}", root.display()))?;
        }
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let executable = meta.permissions().mode() & 0o111 != 0;
            let mode = if executable { 0o500 } else { 0o400 };
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(mode))
                .with_context(|| format!("sealing {}", root.display()))?;
        }
        #[cfg(not(unix))]
        {
            let mut perms = meta.permissions();
            perms.set_readonly(true);
            std::fs::set_permissions(root, perms)
                .with_context(|| format!("sealing {}", root.display()))?;
        }
    }
    Ok(())
}

fn absolute_normalized(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Inject a verified held-out check set into an existing Phase 2A hermetic
/// snapshot, producing a new read-only review snapshot at `opts.review_out`.
///
/// The source snapshot is never modified. Held-out files are materialized
/// under `<review_out>/control/held-out/<rel_path>`, keeping `<review_out>/tree/`
/// identical to the agent's subject tree.
pub fn inject_into_snapshot(opts: &InjectOptions) -> Result<HeldOutReviewManifest> {
    let (set_manifest, blobs) = load_held_out_set(
        &opts.store_dir,
        opts.worktree_root.as_deref(),
        &opts.set_id,
        &opts.version,
    )?;

    if let Some(wt) = &opts.worktree_root {
        let wt_abs = absolute_normalized(wt);
        let out_abs = absolute_normalized(&opts.review_out);
        if is_within(&wt_abs, &out_abs) {
            bail!(
                "review snapshot output {} must not be inside the worktree {}",
                opts.review_out.display(),
                wt.display()
            );
        }
    }
    let src_abs = absolute_normalized(&opts.source_snapshot_dir);
    let out_abs = absolute_normalized(&opts.review_out);
    if is_within(&src_abs, &out_abs) || is_within(&out_abs, &src_abs) {
        bail!(
            "review snapshot output {} must be distinct from source snapshot {}",
            opts.review_out.display(),
            opts.source_snapshot_dir.display()
        );
    }

    if opts.review_out.exists() {
        let mut read = std::fs::read_dir(&opts.review_out)
            .with_context(|| format!("reading output {}", opts.review_out.display()))?;
        if read.next().is_some() {
            bail!(
                "review snapshot output {} already exists and is not empty",
                opts.review_out.display()
            );
        }
    }

    let (source_manifest, raw_source_manifest) = verify_source_snapshot(&opts.source_snapshot_dir)?;

    match inject_inner(
        opts,
        &source_manifest,
        &raw_source_manifest,
        &set_manifest,
        &blobs,
    ) {
        Ok(review_manifest) => Ok(review_manifest),
        Err(e) => {
            let _ = unseal_writable(&opts.review_out);
            let _ = std::fs::remove_dir_all(opts.review_out.join("tree"));
            let _ = std::fs::remove_dir_all(opts.review_out.join("control"));
            let _ = std::fs::remove_file(opts.review_out.join("manifest.json"));
            let _ = std::fs::remove_file(opts.review_out.join(REVIEW_MANIFEST_FILE));
            Err(e)
        }
    }
}

fn inject_inner(
    opts: &InjectOptions,
    source_manifest: &HermeticManifest,
    raw_source_manifest: &[u8],
    set_manifest: &HeldOutSetManifest,
    blobs: &BTreeMap<String, Vec<u8>>,
) -> Result<HeldOutReviewManifest> {
    ensure_restricted_dir(&opts.review_out)?;
    let review_tree = opts.review_out.join("tree");
    let review_control = opts.review_out.join("control");
    ensure_restricted_dir(&review_tree)?;
    ensure_restricted_dir(&review_control)?;

    // 1. Copy verified subject tree files & internal symlinks verbatim.
    let src_tree = opts.source_snapshot_dir.join("tree");
    for f in &source_manifest.files {
        let bytes = read_bounded_nofollow(&src_tree.join(&f.path), f.bytes.saturating_add(1))?;
        write_snapshot_file(&review_tree, &f.path, &bytes, f.mode == "100755")?;
    }
    #[cfg(unix)]
    {
        for link in &source_manifest.links {
            let rel = validate_repo_path(&link.path)?;
            let dest = review_tree.join(&rel);
            if let Some(parent) = dest.parent() {
                create_owner_dir_all(parent)?;
            }
            std::os::unix::fs::symlink(&link.target, &dest)
                .with_context(|| format!("copying snapshot symlink {}", dest.display()))?;
        }
        if !source_manifest.links.is_empty() {
            let canon_tree = std::fs::canonicalize(&review_tree)
                .with_context(|| format!("canonicalizing {}", review_tree.display()))?;
            for link in &source_manifest.links {
                let dest = review_tree.join(&link.path);
                if let Ok(resolved) = std::fs::canonicalize(&dest) {
                    if !is_within(&canon_tree, &resolved) {
                        bail!(
                            "review snapshot symlink {:?} resolves outside tree root",
                            link.path
                        );
                    }
                }
            }
        }
    }

    // 2. Copy base-pinned control files verbatim.
    let src_control = opts.source_snapshot_dir.join("control");
    let mut existing_control_lower: BTreeSet<String> = BTreeSet::new();
    for c in &source_manifest.control_files {
        if c.source == ControlSource::Missing {
            continue;
        }
        let expected_bytes = c.bytes.unwrap_or(0);
        let bytes =
            read_bounded_nofollow(&src_control.join(&c.path), expected_bytes.saturating_add(1))?;
        let executable = c.mode.as_deref() == Some("100755");
        write_snapshot_file(&review_control, &c.path, &bytes, executable)?;
        existing_control_lower.insert(c.path.to_ascii_lowercase());
    }

    // 3. Inject verified held-out check files under control/held-out/.
    let mut injected_files: Vec<InjectedFileRecord> = Vec::with_capacity(set_manifest.files.len());
    for rec in &set_manifest.files {
        let rel_under_control = format!("held-out/{}", rec.path);
        let target_path = format!("{HELD_OUT_INJECTED_ROOT}/{}", rec.path);
        if existing_control_lower.contains(&rel_under_control.to_ascii_lowercase()) {
            bail!(
                "held-out file {:?} collides with existing control file",
                rel_under_control
            );
        }
        let bytes = blobs
            .get(&rec.sha256)
            .ok_or_else(|| anyhow::anyhow!("missing verified blob {}", rec.sha256))?;
        write_snapshot_file(
            &review_control,
            &rel_under_control,
            bytes,
            rec.mode == "100755",
        )?;
        injected_files.push(InjectedFileRecord {
            held_out_path: rec.path.clone(),
            target_path,
            sha256: rec.sha256.clone(),
            bytes: rec.bytes,
            mode: rec.mode.clone(),
        });
    }
    injected_files.sort_by(|a, b| a.held_out_path.cmp(&b.held_out_path));

    // 4. Write source manifest verbatim plus deterministic review manifest.
    write_snapshot_file(
        &opts.review_out,
        "manifest.json",
        raw_source_manifest,
        false,
    )?;

    let provenance = HeldOutSetProvenance {
        set_id: set_manifest.set_id.clone(),
        version: set_manifest.version.clone(),
        owner: set_manifest.owner.clone(),
        set_digest: set_manifest.set_digest.clone(),
        file_count: set_manifest.file_count,
        total_bytes: set_manifest.total_bytes,
    };
    let review_snapshot_digest = compute_review_snapshot_digest(
        &source_manifest.snapshot_digest,
        &provenance,
        HELD_OUT_INJECTED_ROOT,
        &injected_files,
    );
    let review_manifest = HeldOutReviewManifest {
        schema: HELD_OUT_REVIEW_SCHEMA.to_string(),
        mode: "shadow".to_string(),
        review_only: true,
        source_snapshot_digest: source_manifest.snapshot_digest.clone(),
        source_tree_kind: source_manifest.tree_kind.clone(),
        source_commit: source_manifest.source.commit.clone(),
        custody_class: source_manifest.custody_class,
        env_fingerprint: source_manifest.env_fingerprint.clone(),
        injected_root: HELD_OUT_INJECTED_ROOT.to_string(),
        held_out_set: provenance,
        injected_files,
        review_snapshot_digest,
    };
    let review_body = serde_json::to_string_pretty(&review_manifest)?;
    let review_manifest_path = opts.review_out.join(REVIEW_MANIFEST_FILE);
    write_snapshot_file(
        &opts.review_out,
        REVIEW_MANIFEST_FILE,
        review_body.as_bytes(),
        false,
    )?;

    // 5. Seal tree, control, and both manifests owner-only read-only so
    // private held-out checks and paths are never readable by other local
    // accounts (even when review_out is placed under /tmp).
    seal_owner_readonly(&review_tree)?;
    seal_owner_readonly(&review_control)?;
    seal_owner_readonly(&opts.review_out.join("manifest.json"))?;
    seal_owner_readonly(&review_manifest_path)?;

    Ok(review_manifest)
}

/// Verify a materialized review snapshot's manifests, digests, and
/// injected held-out files on disk.
pub fn verify_review_snapshot(review_dir: &Path) -> Result<HeldOutReviewManifest> {
    let (source_manifest, _) = verify_source_snapshot(review_dir)?;
    let review_path = review_dir.join(REVIEW_MANIFEST_FILE);
    let bytes = read_bounded_nofollow(&review_path, 32 * 1024 * 1024)
        .with_context(|| format!("reading review manifest {}", review_path.display()))?;
    let review: HeldOutReviewManifest = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing review manifest {}", review_path.display()))?;
    if review.schema != HELD_OUT_REVIEW_SCHEMA {
        bail!(
            "unsupported review manifest schema {:?} (expected {HELD_OUT_REVIEW_SCHEMA})",
            review.schema
        );
    }
    if !review.review_only {
        bail!("review manifest must have review_only=true");
    }
    if review.source_snapshot_digest != source_manifest.snapshot_digest {
        bail!("review manifest source_snapshot_digest does not match manifest.json");
    }
    if review.injected_root != HELD_OUT_INJECTED_ROOT {
        bail!(
            "unexpected injected_root {:?} (expected {HELD_OUT_INJECTED_ROOT})",
            review.injected_root
        );
    }
    for f in &review.injected_files {
        let valid = validate_repo_path(&f.target_path)?;
        if valid != f.target_path || !valid.starts_with("control/held-out/") {
            bail!("invalid injected target_path {:?}", f.target_path);
        }
        let disk_bytes =
            read_bounded_nofollow(&review_dir.join(&valid), f.bytes.saturating_add(1))?;
        if disk_bytes.len() as u64 != f.bytes || sha256_hex(&disk_bytes) != f.sha256 {
            bail!("injected held-out file {:?} failed integrity check", valid);
        }
    }
    let recomputed = compute_review_snapshot_digest(
        &review.source_snapshot_digest,
        &review.held_out_set,
        &review.injected_root,
        &review.injected_files,
    );
    if recomputed != review.review_snapshot_digest {
        bail!(
            "review_snapshot_digest mismatch: manifest {} != recomputed {recomputed}",
            review.review_snapshot_digest
        );
    }
    Ok(review)
}

// =========================================================================
// Signed third closeout fact with withheld per-case details (Phase 2B)
// =========================================================================

/// Coarse-grained execution context for held-out results (no hostnames or
/// local paths, per `docs/proposals/held-out-checks.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionContext {
    Ci,
    ReviewSeat,
    MergeQueue,
}

/// Per-case outcome in the withheld principal-side detail record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeldOutCaseOutcome {
    Pass,
    Fail,
    Error,
    CouldNotRun,
    Skipped,
}

impl HeldOutCaseOutcome {
    fn label(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Error => "error",
            Self::CouldNotRun => "could_not_run",
            Self::Skipped => "skipped",
        }
    }
}

/// Overall held-out check outcome recorded in the third closeout fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeldOutOutcome {
    Pass,
    Fail,
    CouldNotRun,
}

impl HeldOutOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::CouldNotRun => "could_not_run",
        }
    }
}

/// Aggregate case counts safe for the author-facing signed closeout fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOutCounts {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub error: usize,
    pub could_not_run: usize,
    pub skipped: usize,
}

/// Principal-only per-case detail. Never placed in the signed closeout
/// fact or author-facing views.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeldOutCaseDetail {
    pub case_id: String,
    pub outcome: HeldOutCaseOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_s: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_source_path: Option<String>,
}

/// Input to recording a held-out run result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeldOutRunInput {
    pub record_id: String,
    pub head_sha: String,
    pub source_snapshot_digest: String,
    pub review_snapshot_digest: String,
    pub set_id: String,
    pub set_version: String,
    pub set_owner: String,
    pub set_digest: String,
    pub execution_context: ExecutionContext,
    pub recorded_at_unix: i64,
    pub cases: Vec<HeldOutCaseDetail>,
}

/// Principal-only withheld detail bundle stored inside the Verifier
/// Principal's held-out store (`<store_dir>/details/<record_id>.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeldOutPrincipalDetail {
    pub schema: String,
    pub record_id: String,
    pub head_sha: String,
    pub set_id: String,
    pub set_version: String,
    pub set_digest: String,
    pub recorded_at_unix: i64,
    pub detail_digest: String,
    pub cases: Vec<HeldOutCaseDetail>,
}

/// The third closeout fact (alongside local verify receipt and CI result).
/// Signed by the Verifier Principal via Phase 2B `sign_receipt`.
/// Intentionally contains zero per-case identifiers, file paths, or failure
/// text; `withheld_detail_digest` cryptographically binds it to the
/// principal-only detail bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOutCloseoutFact {
    pub schema: String,
    pub fact_kind: String,
    pub mode: String,
    pub record_id: String,
    pub head_sha: String,
    pub source_snapshot_digest: String,
    pub review_snapshot_digest: String,
    pub set_id: String,
    pub set_version: String,
    pub set_owner: String,
    pub set_digest: String,
    pub execution_context: ExecutionContext,
    pub recorded_at_unix: i64,
    pub overall_outcome: HeldOutOutcome,
    pub counts: HeldOutCounts,
    pub detail_withheld: bool,
    pub withheld_detail_digest: String,
}

/// Result of recording and signing a held-out run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedHeldOutRecord {
    pub fact: HeldOutCloseoutFact,
    pub signed_receipt: SignedReceipt,
}

/// Author-facing verified view: redacts all per-case contents/details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorHeldOutView {
    pub verified: bool,
    pub verification_status: VerificationStatus,
    pub signer_principal_id: String,
    pub key_id: String,
    pub generation: i64,
    pub fact: HeldOutCloseoutFact,
}

/// Principal-side audit view: verified signed fact plus the verified
/// withheld per-case detail bundle from custody.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrincipalHeldOutAuditView {
    pub author_view: AuthorHeldOutView,
    pub detail_verified: bool,
    pub principal_detail: HeldOutPrincipalDetail,
}

/// Options for recording and signing a held-out run result.
pub struct RecordOptions<'a> {
    pub index: &'a ReceiptIndex,
    pub custody_dir: &'a Path,
    pub store_dir: &'a Path,
    pub worktree_root: Option<&'a Path>,
    pub principal_id: &'a str,
    pub store_in_index: bool,
}

fn summarize_cases(cases: &[HeldOutCaseDetail]) -> (HeldOutCounts, HeldOutOutcome) {
    let mut counts = HeldOutCounts {
        total: cases.len(),
        passed: 0,
        failed: 0,
        error: 0,
        could_not_run: 0,
        skipped: 0,
    };
    for c in cases {
        match c.outcome {
            HeldOutCaseOutcome::Pass => counts.passed += 1,
            HeldOutCaseOutcome::Fail => counts.failed += 1,
            HeldOutCaseOutcome::Error => counts.error += 1,
            HeldOutCaseOutcome::CouldNotRun => counts.could_not_run += 1,
            HeldOutCaseOutcome::Skipped => counts.skipped += 1,
        }
    }
    let outcome = derive_outcome(&counts);
    (counts, outcome)
}

fn derive_outcome(counts: &HeldOutCounts) -> HeldOutOutcome {
    if counts.failed > 0 || counts.error > 0 {
        HeldOutOutcome::Fail
    } else if counts.total == 0 || counts.could_not_run > 0 || counts.passed == 0 {
        HeldOutOutcome::CouldNotRun
    } else {
        HeldOutOutcome::Pass
    }
}

/// Canonical SHA-256 over the sorted withheld case details.
pub fn compute_detail_digest(
    record_id: &str,
    head_sha: &str,
    set_digest: &str,
    cases: &[HeldOutCaseDetail],
) -> String {
    let mut canonical = String::from("brigade-verify-held-out-detail-v1\n");
    canonical.push_str(&format!("record_id={}:{record_id}\n", record_id.len()));
    canonical.push_str(&format!("head_sha={}:{head_sha}\n", head_sha.len()));
    canonical.push_str(&format!("set_digest={set_digest}\n"));
    for c in cases {
        let dur = c
            .duration_s
            .map(|d| format!("{:.6}", d))
            .unwrap_or_default();
        let detail = c.detail.as_deref().unwrap_or("");
        let src = c.case_source_path.as_deref().unwrap_or("");
        canonical.push_str(&format!(
            "case\0{}:{}\0{}\0{}\0{}:{}\0{}:{}\n",
            c.case_id.len(),
            c.case_id,
            c.outcome.label(),
            dur,
            src.len(),
            src,
            detail.len(),
            detail
        ));
    }
    sha256_hex(canonical.as_bytes())
}

/// Record a held-out run result:
/// 1. Validates store/custody paths, digests, and bounded case inputs.
/// 2. Persists per-case details only inside `<store_dir>/details/<record_id>.json`
///    with restrictive permissions (`0600` Unix / `readonly` Windows).
/// 3. Constructs the redacted `HeldOutCloseoutFact` (`detail_withheld: true`)
///    bound to the withheld bundle via `withheld_detail_digest`.
/// 4. Signs the closeout fact using Phase 2B `custody::sign_receipt` and
///    optionally stores the signed envelope in `ReceiptIndex`.
pub fn record_held_out_result(
    opts: &RecordOptions<'_>,
    input: &HeldOutRunInput,
) -> Result<SignedHeldOutRecord> {
    validate_custody_dir(opts.custody_dir, opts.worktree_root)?;
    validate_held_out_store_dir(opts.store_dir, opts.worktree_root)?;

    let record_id = validate_identifier(&input.record_id, "held-out record_id")?;
    let head_sha = validate_non_empty_text(&input.head_sha, "held-out head_sha")?;
    let source_snapshot_digest =
        validate_hex_sha256(&input.source_snapshot_digest, "source_snapshot_digest")?;
    let review_snapshot_digest =
        validate_hex_sha256(&input.review_snapshot_digest, "review_snapshot_digest")?;
    let set_id = validate_identifier(&input.set_id, "held-out set_id")?;
    let set_version = validate_identifier(&input.set_version, "held-out set_version")?;
    let set_owner = validate_non_empty_text(&input.set_owner, "held-out set_owner")?;
    let set_digest = validate_hex_sha256(&input.set_digest, "set_digest")?;

    // If the named set is sealed in this store, verify the recorded
    // set_digest and set_owner match the sealed set so mismatched metadata
    // cannot be attested against a known set.
    if set_dir(opts.store_dir, &set_id, &set_version).exists() {
        let (sealed, _) =
            load_held_out_set(opts.store_dir, opts.worktree_root, &set_id, &set_version)?;
        if sealed.set_digest != set_digest {
            bail!(
                "recorded set_digest {set_digest} does not match sealed set {set_id}@{set_version} digest {}",
                sealed.set_digest
            );
        }
        if sealed.owner != set_owner {
            bail!(
                "recorded set_owner {set_owner:?} does not match sealed set {set_id}@{set_version} owner {:?}",
                sealed.owner
            );
        }
    }

    if input.cases.len() > MAX_HELD_OUT_CASES {
        bail!(
            "held-out run has {} cases, exceeding maximum ({MAX_HELD_OUT_CASES})",
            input.cases.len()
        );
    }

    let mut sorted_cases: Vec<HeldOutCaseDetail> = Vec::with_capacity(input.cases.len());
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    for c in &input.cases {
        let cid = validate_non_empty_text(&c.case_id, "held-out case_id")?;
        if !seen_ids.insert(cid.clone()) {
            bail!("duplicate held-out case_id: {cid:?}");
        }
        if let Some(d) = c.duration_s {
            if !d.is_finite() || d < 0.0 {
                bail!("invalid non-finite or negative duration_s for case {cid:?}");
            }
        }
        if let Some(detail) = &c.detail {
            if detail.len() > MAX_CASE_DETAIL_BYTES {
                bail!(
                    "withheld detail for case {cid:?} exceeds maximum ({MAX_CASE_DETAIL_BYTES} bytes)"
                );
            }
        }
        let validated_src = match &c.case_source_path {
            Some(p) => Some(validate_repo_path(p)?),
            None => None,
        };
        sorted_cases.push(HeldOutCaseDetail {
            case_id: cid,
            outcome: c.outcome,
            duration_s: c.duration_s,
            detail: c.detail.clone(),
            case_source_path: validated_src,
        });
    }
    sorted_cases.sort_by(|a, b| a.case_id.cmp(&b.case_id));

    let (counts, overall_outcome) = summarize_cases(&sorted_cases);
    let withheld_detail_digest =
        compute_detail_digest(&record_id, &head_sha, &set_digest, &sorted_cases);

    let fact = HeldOutCloseoutFact {
        schema: HELD_OUT_FACT_SCHEMA.to_string(),
        fact_kind: HELD_OUT_FACT_KIND.to_string(),
        mode: "shadow".to_string(),
        record_id: record_id.clone(),
        head_sha: head_sha.clone(),
        source_snapshot_digest,
        review_snapshot_digest,
        set_id: set_id.clone(),
        set_version: set_version.clone(),
        set_owner,
        set_digest: set_digest.clone(),
        execution_context: input.execution_context,
        recorded_at_unix: input.recorded_at_unix,
        overall_outcome,
        counts,
        detail_withheld: true,
        withheld_detail_digest: withheld_detail_digest.clone(),
    };

    let receipt = Receipt {
        id: record_id.clone(),
        head_sha: head_sha.clone(),
        status: overall_outcome.as_str().to_string(),
        created_at_unix: input.recorded_at_unix,
        payload_json: serde_json::to_string(&fact)?,
    };

    if opts.store_in_index && opts.index.get(&record_id)?.is_some() {
        bail!("receipt id {record_id:?} already exists in receipt index; use a distinct record_id");
    }

    let detail_bundle = HeldOutPrincipalDetail {
        schema: HELD_OUT_DETAIL_SCHEMA.to_string(),
        record_id: record_id.clone(),
        head_sha: head_sha.clone(),
        set_id,
        set_version,
        set_digest,
        recorded_at_unix: input.recorded_at_unix,
        detail_digest: withheld_detail_digest,
        cases: sorted_cases,
    };
    let detail_json = serde_json::to_string_pretty(&detail_bundle)?;
    if detail_json.len() as u64 > MAX_HELD_OUT_TOTAL_BYTES {
        bail!(
            "withheld detail bundle size ({} bytes) exceeds maximum ({MAX_HELD_OUT_TOTAL_BYTES} bytes)",
            detail_json.len()
        );
    }

    // Sign first so any custody/key/revocation error refuses before writing
    // any withheld detail file to disk.
    let signed_receipt = sign_receipt(
        opts.index,
        opts.custody_dir,
        opts.worktree_root,
        opts.principal_id,
        &receipt,
    )?;

    ensure_restricted_dir(opts.store_dir)?;
    ensure_restricted_dir(&opts.store_dir.join(DETAILS_DIR))?;
    let detail_file = detail_path(opts.store_dir, &record_id);
    write_restricted_file(&detail_file, detail_json.as_bytes())?;

    if opts.store_in_index {
        let mut stored = receipt;
        stored.payload_json = serde_json::to_string(&signed_receipt)?;
        opts.index.put(&stored)?;
    }

    Ok(SignedHeldOutRecord {
        fact,
        signed_receipt,
    })
}

/// Verify a signed held-out closeout fact envelope via Phase 2B
/// `verify_signed_receipt` and strict schema/binding/redaction checks.
/// Rejects unsigned, tampered, revoked, future-generation, mismatched, or
/// leaky records. Returns the redacted author-safe view.
pub fn verify_held_out_record(
    index: &ReceiptIndex,
    custody_dir: Option<&Path>,
    worktree_root: Option<&Path>,
    signed: &SignedReceipt,
) -> Result<AuthorHeldOutView> {
    let verification_status = verify_signed_receipt(index, custody_dir, worktree_root, signed)?;

    // Defense-in-depth: ensure the signed payload JSON object carries no
    // forbidden per-case detail fields before deserializing.
    let raw_value: serde_json::Value = serde_json::from_str(&signed.receipt.payload_json)
        .context("held-out receipt payload is not valid JSON")?;
    let obj = raw_value
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("held-out receipt payload must be a JSON object"))?;
    for forbidden in ["cases", "detail", "case_source_path", "case_id"] {
        if obj.contains_key(forbidden) {
            bail!(
                "held-out closeout fact contains forbidden unredacted field {forbidden:?}; refusing"
            );
        }
    }

    let fact: HeldOutCloseoutFact = serde_json::from_value(raw_value)
        .context("parsing HeldOutCloseoutFact from signed receipt payload")?;

    if fact.schema != HELD_OUT_FACT_SCHEMA {
        bail!(
            "unsupported held-out fact schema {:?} (expected {HELD_OUT_FACT_SCHEMA})",
            fact.schema
        );
    }
    if fact.fact_kind != HELD_OUT_FACT_KIND {
        bail!(
            "unexpected fact_kind {:?} (expected {HELD_OUT_FACT_KIND})",
            fact.fact_kind
        );
    }
    if !fact.detail_withheld {
        bail!("held-out closeout fact must set detail_withheld=true");
    }
    if fact.record_id != signed.receipt.id {
        bail!(
            "held-out fact record_id {:?} != signed receipt id {:?}",
            fact.record_id,
            signed.receipt.id
        );
    }
    if fact.head_sha != signed.receipt.head_sha {
        bail!(
            "held-out fact head_sha {:?} != signed receipt head_sha {:?}",
            fact.head_sha,
            signed.receipt.head_sha
        );
    }
    if fact.overall_outcome.as_str() != signed.receipt.status {
        bail!(
            "held-out fact outcome {:?} != signed receipt status {:?}",
            fact.overall_outcome.as_str(),
            signed.receipt.status
        );
    }
    if fact.recorded_at_unix != signed.receipt.created_at_unix {
        bail!(
            "held-out fact recorded_at_unix {} != signed receipt created_at_unix {}",
            fact.recorded_at_unix,
            signed.receipt.created_at_unix
        );
    }

    validate_hex_sha256(&fact.source_snapshot_digest, "source_snapshot_digest")?;
    validate_hex_sha256(&fact.review_snapshot_digest, "review_snapshot_digest")?;
    validate_hex_sha256(&fact.set_digest, "set_digest")?;
    validate_hex_sha256(&fact.withheld_detail_digest, "withheld_detail_digest")?;

    let summed = fact
        .counts
        .passed
        .saturating_add(fact.counts.failed)
        .saturating_add(fact.counts.error)
        .saturating_add(fact.counts.could_not_run)
        .saturating_add(fact.counts.skipped);
    if summed != fact.counts.total {
        bail!(
            "held-out fact counts sum ({summed}) != total ({})",
            fact.counts.total
        );
    }
    let expected_outcome = derive_outcome(&fact.counts);
    if expected_outcome != fact.overall_outcome {
        bail!(
            "held-out fact overall_outcome {:?} inconsistent with counts (expected {:?})",
            fact.overall_outcome,
            expected_outcome
        );
    }

    Ok(AuthorHeldOutView {
        verified: true,
        verification_status,
        signer_principal_id: signed.signer_principal_id.clone(),
        key_id: signed.key_id.clone(),
        generation: signed.generation,
        fact,
    })
}

/// Principal-side audit: verifies the signed closeout fact AND loads and
/// verifies the withheld per-case detail bundle from `store_dir`.
pub fn audit_held_out_detail(
    index: &ReceiptIndex,
    custody_dir: Option<&Path>,
    store_dir: &Path,
    worktree_root: Option<&Path>,
    signed: &SignedReceipt,
) -> Result<PrincipalHeldOutAuditView> {
    let author_view = verify_held_out_record(index, custody_dir, worktree_root, signed)?;
    validate_held_out_store_dir(store_dir, worktree_root)?;
    check_store_dir_permissions(store_dir)?;
    let details_root = store_dir.join(DETAILS_DIR);
    check_store_dir_permissions(&details_root)?;

    let record_id = validate_identifier(&author_view.fact.record_id, "held-out record_id")?;
    let file = detail_path(store_dir, &record_id);
    check_restricted_file_permissions(&file)?;
    let bytes = read_bounded_nofollow(&file, MAX_HELD_OUT_TOTAL_BYTES)?;
    if bytes.len() as u64 > MAX_HELD_OUT_TOTAL_BYTES {
        bail!(
            "withheld detail bundle {} exceeds maximum size ({MAX_HELD_OUT_TOTAL_BYTES} bytes)",
            file.display()
        );
    }
    let detail: HeldOutPrincipalDetail = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing withheld detail {}", file.display()))?;

    if detail.schema != HELD_OUT_DETAIL_SCHEMA {
        bail!(
            "unsupported withheld detail schema {:?} (expected {HELD_OUT_DETAIL_SCHEMA})",
            detail.schema
        );
    }
    if detail.record_id != author_view.fact.record_id
        || detail.head_sha != author_view.fact.head_sha
        || detail.set_id != author_view.fact.set_id
        || detail.set_version != author_view.fact.set_version
        || detail.set_digest != author_view.fact.set_digest
    {
        bail!("withheld detail metadata does not match signed closeout fact");
    }

    let recomputed = compute_detail_digest(
        &detail.record_id,
        &detail.head_sha,
        &detail.set_digest,
        &detail.cases,
    );
    if recomputed != detail.detail_digest || recomputed != author_view.fact.withheld_detail_digest {
        bail!(
            "withheld detail digest mismatch: detail was tampered with (expected {}, got {recomputed})",
            author_view.fact.withheld_detail_digest
        );
    }
    let (counts, outcome) = summarize_cases(&detail.cases);
    if counts != author_view.fact.counts || outcome != author_view.fact.overall_outcome {
        bail!("withheld detail counts/outcome do not match signed closeout fact");
    }

    Ok(PrincipalHeldOutAuditView {
        author_view,
        detail_verified: true,
        principal_detail: detail,
    })
}

/// Load a signed held-out envelope stored as a receipt row in `ReceiptIndex`
/// and bind the row columns to the signed inner receipt (same binding rule
/// as `verify-receipt --id`).
pub fn load_signed_held_out_from_index(index: &ReceiptIndex, id: &str) -> Result<SignedReceipt> {
    let receipt = index
        .get(id)?
        .with_context(|| format!("held-out receipt {id} not found"))?;
    let parsed: SignedReceipt = serde_json::from_str(&receipt.payload_json).map_err(|e| {
        anyhow::anyhow!("held-out receipt {id} is unsigned (payload is not a signed envelope): {e}")
    })?;
    if parsed.receipt.id != receipt.id
        || parsed.receipt.head_sha != receipt.head_sha
        || parsed.receipt.status != receipt.status
        || parsed.receipt.created_at_unix != receipt.created_at_unix
    {
        bail!(
            "held-out receipt row {id} does not match its signed envelope (id/head/status/created_at_unix differ); refusing"
        );
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custody::{
        PrincipalSideAttestation, enroll_principal, publish_policy, revoke_principal,
    };
    use crate::hermetic::{MaterializeOptions, materialize};

    fn make_source_dir(parent: &Path) -> PathBuf {
        let src = parent.join("held-out-src");
        std::fs::create_dir_all(src.join("tests")).unwrap();
        std::fs::write(
            src.join("tests/test_secret_case.py"),
            b"def test_hidden():\n    assert 1 + 1 == 2\n",
        )
        .unwrap();
        std::fs::write(src.join("fixtures.json"), br#"{"expected":42}"#).unwrap();
        src
    }

    fn make_worktree_and_snapshot(parent: &Path) -> (PathBuf, PathBuf) {
        let wt = parent.join("worktree");
        std::fs::create_dir_all(wt.join("src")).unwrap();
        std::fs::create_dir_all(wt.join("verify")).unwrap();
        std::fs::write(wt.join("src/app.py"), b"def add(a, b): return a + b\n").unwrap();
        std::fs::write(
            wt.join("verify/required-check.json"),
            br#"{"cmd":"pytest"}"#,
        )
        .unwrap();

        let snap = parent.join("snapshot-2a");
        let opts = MaterializeOptions::new(&wt, &snap);
        materialize(&opts).unwrap();
        (wt, snap)
    }

    #[test]
    fn store_refuses_worktree_and_dot_brigade_and_relative() {
        let dir = tempfile::tempdir().unwrap();
        let wt = dir.path().join("repo");
        std::fs::create_dir_all(wt.join(".git")).unwrap();
        std::fs::create_dir_all(wt.join(".brigade")).unwrap();

        assert!(validate_held_out_store_dir(Path::new("relative/store"), Some(&wt)).is_err());
        assert!(validate_held_out_store_dir(&wt.join("held-out"), Some(&wt)).is_err());
        assert!(validate_held_out_store_dir(&wt.join(".brigade/held-out"), Some(&wt)).is_err());
        assert!(
            validate_held_out_store_dir(&dir.path().join(".brigade/held-out"), Some(&wt)).is_err()
        );
        assert!(validate_held_out_store_dir(&dir.path().join("verifier-store"), Some(&wt)).is_ok());
    }

    #[test]
    fn seal_load_and_permissions_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let wt = dir.path().join("worktree");
        std::fs::create_dir_all(&wt).unwrap();
        let src = make_source_dir(dir.path());
        let store = dir.path().join("held-out-store");

        let manifest = seal_held_out_set(&SealOptions {
            store_dir: store.clone(),
            worktree_root: Some(wt.clone()),
            source_dir: src,
            set_id: "suite-alpha".into(),
            version: "v1".into(),
            owner: "reviewer-alice".into(),
            description: Some("acceptance cases".into()),
            created_at_unix: 100,
        })
        .unwrap();

        assert_eq!(manifest.schema, HELD_OUT_SET_SCHEMA);
        assert_eq!(manifest.file_count, 2);
        assert_eq!(manifest.files[0].path, "fixtures.json");
        assert_eq!(manifest.files[1].path, "tests/test_secret_case.py");

        // Re-sealing the same version is refused.
        let src2 = dir.path().join("held-out-src");
        assert!(
            seal_held_out_set(&SealOptions {
                store_dir: store.clone(),
                worktree_root: Some(wt.clone()),
                source_dir: src2,
                set_id: "suite-alpha".into(),
                version: "v1".into(),
                owner: "reviewer-alice".into(),
                description: None,
                created_at_unix: 101,
            })
            .is_err()
        );

        let (loaded, blobs) = load_held_out_set(&store, Some(&wt), "suite-alpha", "v1").unwrap();
        assert_eq!(loaded, manifest);
        assert_eq!(blobs.len(), 2);

        // Permission enforcement: loosening permissions must cause load to refuse.
        let mf_path = set_manifest_path(&store, "suite-alpha", "v1");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&mf_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let dir_mode = std::fs::metadata(&store).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);

            std::fs::set_permissions(&mf_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_held_out_set(&store, Some(&wt), "suite-alpha", "v1").is_err());
            std::fs::set_permissions(&mf_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(windows)]
        {
            assert!(
                std::fs::metadata(&mf_path)
                    .unwrap()
                    .permissions()
                    .readonly()
            );
            #[allow(clippy::permissions_set_readonly_false)]
            {
                let mut p = std::fs::metadata(&mf_path).unwrap().permissions();
                p.set_readonly(false);
                std::fs::set_permissions(&mf_path, p).unwrap();
            }
            assert!(load_held_out_set(&store, Some(&wt), "suite-alpha", "v1").is_err());
            let mut p = std::fs::metadata(&mf_path).unwrap().permissions();
            p.set_readonly(true);
            std::fs::set_permissions(&mf_path, p).unwrap();
        }

        // Cleanup readonly files cleanly on Windows.
        let _ = unseal_writable(&store);
    }

    #[test]
    fn seal_refuses_symlinks_traversal_and_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");

        // Oversized single file refused.
        let big_src = dir.path().join("big-src");
        std::fs::create_dir_all(&big_src).unwrap();
        let too_big = vec![b'x'; (MAX_HELD_OUT_FILE_BYTES as usize) + 1];
        std::fs::write(big_src.join("huge.py"), too_big).unwrap();
        assert!(
            seal_held_out_set(&SealOptions {
                store_dir: store.clone(),
                worktree_root: None,
                source_dir: big_src,
                set_id: "big".into(),
                version: "v1".into(),
                owner: "rev".into(),
                description: None,
                created_at_unix: 1,
            })
            .is_err()
        );

        // Traversal in set_id / version refused.
        let ok_src = make_source_dir(dir.path());
        assert!(
            seal_held_out_set(&SealOptions {
                store_dir: store.clone(),
                worktree_root: None,
                source_dir: ok_src.clone(),
                set_id: "../escape".into(),
                version: "v1".into(),
                owner: "rev".into(),
                description: None,
                created_at_unix: 1,
            })
            .is_err()
        );

        // Symlink inside source directory refused (Unix).
        #[cfg(unix)]
        {
            let link_src = dir.path().join("link-src");
            std::fs::create_dir_all(&link_src).unwrap();
            std::os::unix::fs::symlink("/etc/passwd", link_src.join("escape.py")).unwrap();
            assert!(
                seal_held_out_set(&SealOptions {
                    store_dir: store.clone(),
                    worktree_root: None,
                    source_dir: link_src,
                    set_id: "linked".into(),
                    version: "v1".into(),
                    owner: "rev".into(),
                    description: None,
                    created_at_unix: 1,
                })
                .is_err()
            );
        }

        let _ = unseal_writable(&store);
    }

    #[test]
    fn inject_produces_deterministic_review_snapshot_without_modifying_source() {
        let dir = tempfile::tempdir().unwrap();
        let (wt, snap) = make_worktree_and_snapshot(dir.path());
        let src = make_source_dir(dir.path());
        let store = dir.path().join("held-out-store");

        seal_held_out_set(&SealOptions {
            store_dir: store.clone(),
            worktree_root: Some(wt.clone()),
            source_dir: src,
            set_id: "acceptance".into(),
            version: "v1".into(),
            owner: "reviewer-bob".into(),
            description: None,
            created_at_unix: 200,
        })
        .unwrap();

        let source_manifest_before = std::fs::read(snap.join("manifest.json")).unwrap();

        let review1 = dir.path().join("review-1");
        let rm1 = inject_into_snapshot(&InjectOptions {
            store_dir: store.clone(),
            worktree_root: Some(wt.clone()),
            source_snapshot_dir: snap.clone(),
            review_out: review1.clone(),
            set_id: "acceptance".into(),
            version: "v1".into(),
        })
        .unwrap();

        let review2 = dir.path().join("review-2");
        let rm2 = inject_into_snapshot(&InjectOptions {
            store_dir: store.clone(),
            worktree_root: Some(wt.clone()),
            source_snapshot_dir: snap.clone(),
            review_out: review2.clone(),
            set_id: "acceptance".into(),
            version: "v1".into(),
        })
        .unwrap();

        // Deterministic across runs.
        assert_eq!(rm1, rm2);
        assert_eq!(rm1.review_snapshot_digest, rm2.review_snapshot_digest);
        assert!(rm1.review_only);
        assert!(
            review1
                .join("control/held-out/tests/test_secret_case.py")
                .is_file()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [
                review1.clone(),
                review1.join("control/held-out"),
                review1.join("control/held-out/tests/test_secret_case.py"),
                review1.join(REVIEW_MANIFEST_FILE),
            ] {
                let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    mode & 0o077,
                    0,
                    "review snapshot entry {} must not grant group/other access (got {mode:o})",
                    p.display()
                );
            }
        }
        // Source snapshot untouched and has no held-out files.
        assert_eq!(
            std::fs::read(snap.join("manifest.json")).unwrap(),
            source_manifest_before
        );
        assert!(!snap.join("control/held-out").exists());
        assert!(!snap.join(REVIEW_MANIFEST_FILE).exists());

        // Verify review snapshot passes cleanly.
        let verified = verify_review_snapshot(&review1).unwrap();
        assert_eq!(verified, rm1);

        // Tampering with an injected file breaks verification.
        unseal_writable(&review1).unwrap();
        std::fs::write(
            review1.join("control/held-out/fixtures.json"),
            b"{\"expected\":999}",
        )
        .unwrap();
        assert!(verify_review_snapshot(&review1).is_err());

        let _ = unseal_writable(&snap);
        let _ = unseal_writable(&review1);
        let _ = unseal_writable(&review2);
        let _ = unseal_writable(&store);
    }

    #[test]
    fn record_verify_redaction_and_tamper_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let wt = dir.path().join("worktree");
        std::fs::create_dir_all(&wt).unwrap();
        let custody_dir = dir.path().join("custody");
        let store_dir = dir.path().join("held-out-store");
        let index = ReceiptIndex::open_in_memory().unwrap();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        enroll_principal(
            &index,
            &custody_dir,
            Some(&wt),
            &att,
            "verifier-1",
            "policy-digest-v1",
            10,
            Some([7u8; 32]),
        )
        .unwrap();

        let run_input = HeldOutRunInput {
            record_id: "ho-run-1".into(),
            head_sha: "deadbeef1234".into(),
            source_snapshot_digest: "a".repeat(64),
            review_snapshot_digest: "b".repeat(64),
            set_id: "acceptance".into(),
            set_version: "v1".into(),
            set_owner: "reviewer-bob".into(),
            set_digest: "c".repeat(64),
            execution_context: ExecutionContext::ReviewSeat,
            recorded_at_unix: 500,
            cases: vec![
                HeldOutCaseDetail {
                    case_id: "case-overdue-today".into(),
                    outcome: HeldOutCaseOutcome::Pass,
                    duration_s: Some(0.05),
                    detail: None,
                    case_source_path: Some("tests/secret_overdue.py".into()),
                },
                HeldOutCaseDetail {
                    case_id: "case-malformed-date".into(),
                    outcome: HeldOutCaseOutcome::Fail,
                    duration_s: Some(0.08),
                    detail: Some("AssertionError: expected exit 2 on SECRET_FIXTURE_99".into()),
                    case_source_path: Some("tests/secret_malformed.py".into()),
                },
            ],
        };

        let recorded = record_held_out_result(
            &RecordOptions {
                index: &index,
                custody_dir: &custody_dir,
                store_dir: &store_dir,
                worktree_root: Some(&wt),
                principal_id: "verifier-1",
                store_in_index: true,
            },
            &run_input,
        )
        .unwrap();

        assert_eq!(recorded.fact.overall_outcome, HeldOutOutcome::Fail);
        assert_eq!(recorded.fact.counts.total, 2);
        assert_eq!(recorded.fact.counts.passed, 1);
        assert_eq!(recorded.fact.counts.failed, 1);
        assert!(recorded.fact.detail_withheld);

        // Author-facing signed payload MUST NOT contain any case ID, path, or failure text.
        let author_json = serde_json::to_string(&recorded.signed_receipt).unwrap();
        assert!(!author_json.contains("case-malformed-date"));
        assert!(!author_json.contains("SECRET_FIXTURE_99"));
        assert!(!author_json.contains("secret_malformed.py"));
        assert!(!author_json.contains("case-overdue-today"));

        // Verify from index returns redacted author view.
        let loaded = load_signed_held_out_from_index(&index, "ho-run-1").unwrap();
        let author_view =
            verify_held_out_record(&index, Some(&custody_dir), Some(&wt), &loaded).unwrap();
        assert!(author_view.verified);
        assert_eq!(author_view.verification_status, VerificationStatus::Current);
        assert_eq!(author_view.fact.counts.failed, 1);

        // Principal-side audit verifies and returns full cases.
        let audit =
            audit_held_out_detail(&index, Some(&custody_dir), &store_dir, Some(&wt), &loaded)
                .unwrap();
        assert!(audit.detail_verified);
        assert_eq!(audit.principal_detail.cases.len(), 2);

        // Unsigned record rejected.
        let mut unsigned = loaded.clone();
        unsigned.signature_hex.clear();
        assert!(verify_held_out_record(&index, Some(&custody_dir), Some(&wt), &unsigned).is_err());

        // Tampered payload rejected.
        let mut tampered = loaded.clone();
        tampered.receipt.payload_json = tampered
            .receipt
            .payload_json
            .replace("\"failed\":1", "\"failed\":0");
        assert!(verify_held_out_record(&index, Some(&custody_dir), Some(&wt), &tampered).is_err());

        // Stale generation flagged after policy publish.
        publish_policy(
            &index,
            &custody_dir,
            Some(&wt),
            &att,
            "policy-digest-v2",
            1,
            600,
        )
        .unwrap();
        let stale_view =
            verify_held_out_record(&index, Some(&custody_dir), Some(&wt), &loaded).unwrap();
        assert!(matches!(
            stale_view.verification_status,
            VerificationStatus::StaleGeneration {
                signed_generation: 1,
                current_generation: 2
            }
        ));

        // Revoked signer rejected.
        revoke_principal(&index, &custody_dir, Some(&wt), &att, "verifier-1", 700).unwrap();
        assert!(verify_held_out_record(&index, Some(&custody_dir), Some(&wt), &loaded).is_err());

        let _ = unseal_writable(&custody_dir);
        let _ = unseal_writable(&store_dir);
    }

    #[test]
    fn tamper_with_blob_source_snapshot_and_withheld_detail_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (wt, snap) = make_worktree_and_snapshot(dir.path());
        let src = make_source_dir(dir.path());
        let store = dir.path().join("held-out-store");
        let custody_dir = dir.path().join("custody");

        let sealed = seal_held_out_set(&SealOptions {
            store_dir: store.clone(),
            worktree_root: Some(wt.clone()),
            source_dir: src,
            set_id: "suite-tamper".into(),
            version: "v1".into(),
            owner: "reviewer".into(),
            description: None,
            created_at_unix: 10,
        })
        .unwrap();

        // Tamper with a sealed blob on disk; load and status both catch it.
        let blob_sha = &sealed.files[0].sha256;
        let blob_path = set_blobs_dir(&store, "suite-tamper", "v1").join(blob_sha);
        unseal_writable(&blob_path).unwrap();
        let orig_blob = std::fs::read(&blob_path).unwrap();
        std::fs::write(&blob_path, b"corrupted").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&blob_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(windows)]
        {
            let mut p = std::fs::metadata(&blob_path).unwrap().permissions();
            p.set_readonly(true);
            std::fs::set_permissions(&blob_path, p).unwrap();
        }
        assert!(load_held_out_set(&store, Some(&wt), "suite-tamper", "v1").is_err());
        let st = store_status(&store, Some(&wt), true).unwrap();
        assert_eq!(st.sets.len(), 1);
        assert!(!st.sets[0].integrity_ok);

        // Restore blob so we can test source snapshot tamper & detail tamper.
        unseal_writable(&blob_path).unwrap();
        std::fs::write(&blob_path, orig_blob).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&blob_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(windows)]
        {
            let mut p = std::fs::metadata(&blob_path).unwrap().permissions();
            p.set_readonly(true);
            std::fs::set_permissions(&blob_path, p).unwrap();
        }

        // Inject into worktree or overlapping source snapshot is refused.
        assert!(
            inject_into_snapshot(&InjectOptions {
                store_dir: store.clone(),
                worktree_root: Some(wt.clone()),
                source_snapshot_dir: snap.clone(),
                review_out: wt.join("review-in-wt"),
                set_id: "suite-tamper".into(),
                version: "v1".into(),
            })
            .is_err()
        );
        assert!(
            inject_into_snapshot(&InjectOptions {
                store_dir: store.clone(),
                worktree_root: Some(wt.clone()),
                source_snapshot_dir: snap.clone(),
                review_out: snap.clone(),
                set_id: "suite-tamper".into(),
                version: "v1".into(),
            })
            .is_err()
        );

        // Tamper with source snapshot tree file -> inject refuses.
        unseal_writable(&snap).unwrap();
        std::fs::write(snap.join("tree/src/app.py"), b"tampered").unwrap();
        assert!(
            inject_into_snapshot(&InjectOptions {
                store_dir: store.clone(),
                worktree_root: Some(wt.clone()),
                source_snapshot_dir: snap.clone(),
                review_out: dir.path().join("review-out"),
                set_id: "suite-tamper".into(),
                version: "v1".into(),
            })
            .is_err()
        );

        // Tamper with withheld detail file -> principal audit refuses.
        let index = ReceiptIndex::open_in_memory().unwrap();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        enroll_principal(
            &index,
            &custody_dir,
            Some(&wt),
            &att,
            "verifier-2",
            "policy-v1",
            1,
            Some([9u8; 32]),
        )
        .unwrap();
        let recorded = record_held_out_result(
            &RecordOptions {
                index: &index,
                custody_dir: &custody_dir,
                store_dir: &store,
                worktree_root: Some(&wt),
                principal_id: "verifier-2",
                store_in_index: true,
            },
            &HeldOutRunInput {
                record_id: "ho-detail-tamper".into(),
                head_sha: "abc123".into(),
                source_snapshot_digest: "1".repeat(64),
                review_snapshot_digest: "2".repeat(64),
                set_id: "suite-tamper".into(),
                set_version: "v1".into(),
                set_owner: "reviewer".into(),
                set_digest: sealed.set_digest.clone(),
                execution_context: ExecutionContext::Ci,
                recorded_at_unix: 42,
                cases: vec![HeldOutCaseDetail {
                    case_id: "c1".into(),
                    outcome: HeldOutCaseOutcome::Pass,
                    duration_s: Some(0.01),
                    detail: None,
                    case_source_path: None,
                }],
            },
        )
        .unwrap();

        let dp = detail_path(&store, "ho-detail-tamper");
        unseal_writable(&dp).unwrap();
        let edited = std::fs::read_to_string(&dp)
            .unwrap()
            .replace("\"pass\"", "\"fail\"");
        std::fs::write(&dp, edited).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dp, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(windows)]
        {
            let mut p = std::fs::metadata(&dp).unwrap().permissions();
            p.set_readonly(true);
            std::fs::set_permissions(&dp, p).unwrap();
        }
        assert!(
            audit_held_out_detail(
                &index,
                Some(&custody_dir),
                &store,
                Some(&wt),
                &recorded.signed_receipt,
            )
            .is_err()
        );

        let _ = unseal_writable(&custody_dir);
        let _ = unseal_writable(&store);
        let _ = unseal_writable(&snap);
    }

    #[test]
    fn outcome_derivation_and_bounded_case_validation() {
        let (counts, outcome) = summarize_cases(&[]);
        assert_eq!(counts.total, 0);
        assert_eq!(outcome, HeldOutOutcome::CouldNotRun);

        let (_, outcome) = summarize_cases(&[
            HeldOutCaseDetail {
                case_id: "a".into(),
                outcome: HeldOutCaseOutcome::Pass,
                duration_s: None,
                detail: None,
                case_source_path: None,
            },
            HeldOutCaseDetail {
                case_id: "b".into(),
                outcome: HeldOutCaseOutcome::CouldNotRun,
                duration_s: None,
                detail: None,
                case_source_path: None,
            },
        ]);
        assert_eq!(outcome, HeldOutOutcome::CouldNotRun);

        // Oversized detail rejected.
        let dir = tempfile::tempdir().unwrap();
        let custody_dir = dir.path().join("custody");
        let store_dir = dir.path().join("store");
        let index = ReceiptIndex::open_in_memory().unwrap();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        enroll_principal(
            &index,
            &custody_dir,
            None,
            &att,
            "v1",
            "pol",
            1,
            Some([3u8; 32]),
        )
        .unwrap();

        let bad_input = HeldOutRunInput {
            record_id: "ho-big".into(),
            head_sha: "abc".into(),
            source_snapshot_digest: "a".repeat(64),
            review_snapshot_digest: "b".repeat(64),
            set_id: "s".into(),
            set_version: "v1".into(),
            set_owner: "rev".into(),
            set_digest: "c".repeat(64),
            execution_context: ExecutionContext::MergeQueue,
            recorded_at_unix: 10,
            cases: vec![HeldOutCaseDetail {
                case_id: "c1".into(),
                outcome: HeldOutCaseOutcome::Fail,
                duration_s: None,
                detail: Some("x".repeat(MAX_CASE_DETAIL_BYTES + 1)),
                case_source_path: None,
            }],
        };
        assert!(
            record_held_out_result(
                &RecordOptions {
                    index: &index,
                    custody_dir: &custody_dir,
                    store_dir: &store_dir,
                    worktree_root: None,
                    principal_id: "v1",
                    store_in_index: false,
                },
                &bad_input,
            )
            .is_err()
        );

        // Unredacted leaky fact payload rejected even if signed.
        let leaky = Receipt {
            id: "ho-leaky".into(),
            head_sha: "abc".into(),
            status: "pass".into(),
            created_at_unix: 1,
            payload_json: serde_json::json!({
                "schema": HELD_OUT_FACT_SCHEMA,
                "fact_kind": HELD_OUT_FACT_KIND,
                "mode": "shadow",
                "record_id": "ho-leaky",
                "head_sha": "abc",
                "source_snapshot_digest": "a".repeat(64),
                "review_snapshot_digest": "b".repeat(64),
                "set_id": "s",
                "set_version": "v1",
                "set_owner": "rev",
                "set_digest": "c".repeat(64),
                "execution_context": "ci",
                "recorded_at_unix": 1,
                "overall_outcome": "pass",
                "counts": {"total": 1, "passed": 1, "failed": 0, "error": 0, "could_not_run": 0, "skipped": 0},
                "detail_withheld": true,
                "withheld_detail_digest": "d".repeat(64),
                "cases": [{"case_id": "leaked"}]
            })
            .to_string(),
        };
        let signed_leaky = sign_receipt(&index, &custody_dir, None, "v1", &leaky).unwrap();
        assert!(verify_held_out_record(&index, Some(&custody_dir), None, &signed_leaky).is_err());

        let _ = unseal_writable(&custody_dir);
        let _ = unseal_writable(&store_dir);
    }
}
