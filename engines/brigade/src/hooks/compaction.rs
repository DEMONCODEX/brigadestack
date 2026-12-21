//! One-shot compaction restore markers under the user cache directory.
//!
//! Mirrors `src/brigade/claude_hooks/compaction_marker.py`:
//! - Markers live under `<cache_root>/brigade/claude-hooks/compaction/<key>/`,
//!   never inside a repository.
//! - `PreCompact` writes versioned `pending.json` (mode `0600`, `0700` dirs,
//!   symlink rejection).
//! - `SessionStart` clears markers so `UserPromptSubmit` does not double-inject.
//! - `UserPromptSubmit` atomically claims `pending.json`, renders the restored
//!   brief, and completes (deletes) the claim on success or releases it back to
//!   `pending.json` on failure.

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use brigade_memory::pyjson::{self, Style};
use brigade_work::clock::Timestamp;
use serde_json::{Map, Value, json};

use crate::hooks::envelope::stable_hash_json;
use crate::hooks::paths::resolved_path;
#[cfg(unix)]
use crate::hooks::unix_io::{AnchoredDir, AnchoredError};

pub const SCHEMA: &str = "brigade.claude-hooks.compaction-marker.v1";
pub const SCHEMA_VERSION: i64 = 1;
pub const MARKER_DIRNAME: &str = "compaction";
pub const STALE_CLAIM_SECONDS: i64 = 60;
const MAX_MARKER_BYTES: usize = 64 * 1024;
const PENDING_NAME: &str = "pending.json";

static CLAIM_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub enum CompactionError {
    Integrity(String),
    Io(String),
}

impl std::fmt::Display for CompactionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Integrity(msg) | Self::Io(msg) => f.write_str(msg),
        }
    }
}

#[cfg(unix)]
impl From<AnchoredError> for CompactionError {
    fn from(err: AnchoredError) -> Self {
        match err {
            AnchoredError::Integrity(msg) => Self::Integrity(msg),
            AnchoredError::Io(msg) => Self::Io(msg),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompactionClaim {
    pub key: String,
    pub cache_root: PathBuf,
    pub filename: String,
}

/// Resolve the OS-specific user cache root matching `component_paths.cache_root`.
pub fn cache_root() -> Result<PathBuf, CompactionError> {
    #[cfg(windows)]
    {
        env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                CompactionError::Io(
                    "windows component cache root requires LOCALAPPDATA".to_string(),
                )
            })
    }
    #[cfg(target_os = "macos")]
    {
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| CompactionError::Io("component cache root requires HOME".to_string()))?;
        Ok(home.join("Library").join("Caches"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = env::var_os("XDG_CACHE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
        {
            return Ok(xdg);
        }
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| CompactionError::Io("component cache root requires HOME".to_string()))?;
        Ok(home.join(".cache"))
    }
}

/// Stable 16-char hash distinguishing concurrent sessions and workspaces.
pub fn marker_key(session_id: &str, workspace: &Path) -> String {
    let workspace_key = resolved_path(workspace)
        .unwrap_or_else(|| workspace.to_path_buf())
        .to_string_lossy()
        .into_owned();
    stable_hash_json(&json!({
        "session_id": session_id,
        "workspace": workspace_key,
    }))
}

fn ensure_cache_root(root: &Path) -> Result<(), CompactionError> {
    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CompactionError::Integrity(format!(
                    "compaction cache root must not be a symlink or non-directory: {}",
                    root.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(root).map_err(|e| {
                CompactionError::Io(format!("create cache root {} failed: {e}", root.display()))
            })?;
            let meta = fs::symlink_metadata(root).map_err(|e| {
                CompactionError::Io(format!("stat cache root {} failed: {e}", root.display()))
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CompactionError::Integrity(format!(
                    "compaction cache root must not be a symlink: {}",
                    root.display()
                )));
            }
            Ok(())
        }
        Err(err) => Err(CompactionError::Io(format!(
            "stat cache root {} failed: {err}",
            root.display()
        ))),
    }
}

fn build_record(
    session_id: &str,
    workspace: &Path,
    trigger: &str,
    trigger_detail: Option<&str>,
) -> Map<String, Value> {
    let workspace_key = resolved_path(workspace)
        .unwrap_or_else(|| workspace.to_path_buf())
        .to_string_lossy()
        .into_owned();
    let mut map = Map::new();
    map.insert("schema".to_string(), Value::String(SCHEMA.to_string()));
    map.insert(
        "schema_version".to_string(),
        Value::Number(SCHEMA_VERSION.into()),
    );
    map.insert(
        "session_id".to_string(),
        Value::String(session_id.to_string()),
    );
    map.insert("workspace".to_string(), Value::String(workspace_key));
    map.insert(
        "created_at".to_string(),
        Value::String(Timestamp::now().isoformat()),
    );
    map.insert("trigger".to_string(), Value::String(trigger.to_string()));
    if let Some(detail) = trigger_detail.filter(|s| !s.trim().is_empty()) {
        map.insert(
            "trigger_detail".to_string(),
            Value::String(detail.to_string()),
        );
    }
    map
}

fn serialize_record(map: &Map<String, Value>) -> Vec<u8> {
    let mut rendered = pyjson::dumps(&Value::Object(map.clone()), Style::Indent2);
    rendered.push('\n');
    rendered.into_bytes()
}

fn parse_valid_record(bytes: &[u8]) -> Option<Map<String, Value>> {
    if bytes.len() > MAX_MARKER_BYTES {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let Value::Object(map) = serde_json::from_str::<Value>(text).ok()? else {
        return None;
    };
    if map.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
        return None;
    }
    if map.get("schema_version").and_then(Value::as_i64) != Some(SCHEMA_VERSION) {
        return None;
    }
    Some(map)
}

fn system_time_to_timestamp(time: SystemTime) -> Option<Timestamp> {
    let duration = time.duration_since(UNIX_EPOCH).ok()?;
    let micros = i64::try_from(duration.as_micros()).ok()?;
    Some(Timestamp(micros))
}

fn claim_is_stale(record: &Map<String, Value>, now: Timestamp, mtime: Option<SystemTime>) -> bool {
    let claimed_at = record
        .get("claimed_at")
        .and_then(Value::as_str)
        .and_then(Timestamp::parse_iso)
        .or_else(|| mtime.and_then(system_time_to_timestamp));
    let Some(stamp) = claimed_at else {
        return false;
    };
    now.0.saturating_sub(stamp.0) >= STALE_CLAIM_SECONDS * 1_000_000
}

#[cfg(unix)]
fn pending_exists(dir: &AnchoredDir) -> Result<bool, CompactionError> {
    match dir.read_regular(PENDING_NAME, 1) {
        Ok(Some(_)) => Ok(true),
        Ok(None) => Ok(false),
        Err(msg) => Err(CompactionError::Integrity(msg)),
    }
}

#[cfg(not(unix))]
fn bounded_read_file(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let mut file = fs::File::open(path).ok()?;
    let opened = file.metadata().ok()?;
    if !opened.is_file() {
        return None;
    }
    let mut out = Vec::new();
    std::io::Read::take(&mut file, MAX_MARKER_BYTES as u64 + 1)
        .read_to_end(&mut out)
        .ok()?;
    if out.len() > MAX_MARKER_BYTES {
        return None;
    }
    Some(out)
}

/// Publish or replace `pending.json` for `(session_id, workspace)` under user cache.
pub fn write_pending(
    session_id: &str,
    workspace: &Path,
    trigger: &str,
    trigger_detail: Option<&str>,
) -> Result<PathBuf, CompactionError> {
    let root = cache_root()?;
    ensure_cache_root(&root)?;
    let key = marker_key(session_id, workspace);
    let data = serialize_record(&build_record(
        session_id,
        workspace,
        trigger,
        trigger_detail,
    ));

    #[cfg(unix)]
    {
        // Tighten both the `compaction` root and the per-key directory to 0700.
        let _compaction_dir = AnchoredDir::ensure_chain_typed(
            &root,
            &["brigade", "claude-hooks", MARKER_DIRNAME],
            Some(0o700),
        )?;
        let key_dir = AnchoredDir::ensure_chain_typed(
            &root,
            &["brigade", "claude-hooks", MARKER_DIRNAME, &key],
            Some(0o700),
        )?;
        key_dir.write_file_atomic_typed(PENDING_NAME, &data, 0o600)?;
    }
    #[cfg(not(unix))]
    {
        use crate::hooks::state::non_unix_io;
        let dir = non_unix_io::open_or_create_contained_dir(
            &root,
            &["brigade", "claude-hooks", MARKER_DIRNAME, &key],
            true,
        )
        .map_err(CompactionError::Integrity)?
        .ok_or_else(|| CompactionError::Io("compaction key dir unavailable".to_string()))?;
        non_unix_io::write_atomic_contained(&dir, PENDING_NAME, &data)
            .map_err(CompactionError::Io)?;
    }

    Ok(root
        .join("brigade")
        .join("claude-hooks")
        .join(MARKER_DIRNAME)
        .join(key)
        .join(PENDING_NAME))
}

/// Remove pending and claimed markers for `(session_id, workspace)` (best-effort).
pub fn clear_markers(session_id: &str, workspace: &Path) {
    let Ok(root) = cache_root() else {
        return;
    };
    let key = marker_key(session_id, workspace);
    let components = ["brigade", "claude-hooks", MARKER_DIRNAME, key.as_str()];

    #[cfg(unix)]
    {
        let Ok(Some(dir)) = AnchoredDir::open_chain(&root, &components) else {
            return;
        };
        let _ = dir.unlink_file(PENDING_NAME);
        if let Ok(names) = dir.child_names(256) {
            for raw in names {
                let name = raw.to_string_lossy();
                if name.starts_with("claimed-") && name.ends_with(".json") {
                    let _ = dir.unlink_file(&name);
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        use crate::hooks::state::non_unix_io;
        let Ok(Some(dir)) = non_unix_io::open_or_create_contained_dir(&root, &components, false)
        else {
            return;
        };
        if let Ok(path) = non_unix_io::contained_leaf(&dir, PENDING_NAME) {
            let _ = fs::remove_file(path);
        }
        if let Ok(rd) = fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with("claimed-") && name_str.ends_with(".json") {
                    if let Ok(path) = non_unix_io::contained_leaf(&dir, &name_str) {
                        let _ = fs::remove_file(path);
                    }
                }
            }
        }
    }

    #[cfg(unix)]
    if let Ok(Some(parent)) =
        AnchoredDir::open_chain_typed(&root, &["brigade", "claude-hooks", MARKER_DIRNAME])
    {
        let _ = parent.remove_empty_dir(&key);
    }
    #[cfg(not(unix))]
    {
        let key_path = root
            .join("brigade")
            .join("claude-hooks")
            .join(MARKER_DIRNAME)
            .join(key);
        let _ = fs::remove_dir(key_path);
    }
}

fn next_claim_filename() -> String {
    let seq = CLAIM_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("claimed-{}-{seq:08x}.json", std::process::id())
}

/// Atomically claim a pending compaction marker for `(session_id, workspace)`,
/// recovering stale claims first.
pub fn try_claim(
    session_id: &str,
    workspace: &Path,
) -> Result<Option<CompactionClaim>, CompactionError> {
    let Ok(root) = cache_root() else {
        return Ok(None);
    };
    let key = marker_key(session_id, workspace);
    let components = ["brigade", "claude-hooks", MARKER_DIRNAME, key.as_str()];

    #[cfg(unix)]
    {
        let dir = match AnchoredDir::open_chain_typed(&root, &components) {
            Ok(Some(d)) => d,
            Ok(None) => return Ok(None),
            Err(err) => return Err(CompactionError::from(err)),
        };

        // Recover stale claims.
        let now = Timestamp::now();
        let names = dir
            .child_names(usize::MAX)
            .map_err(CompactionError::Integrity)?;
        for raw in names {
            let name = raw.to_string_lossy();
            if !(name.starts_with("claimed-") && name.ends_with(".json")) {
                continue;
            }
            let mtime = dir.candidate_mtime(&name).ok().flatten();
            let Ok(Some(bytes)) = dir.read_regular(&name, MAX_MARKER_BYTES + 1) else {
                let _ = dir.unlink_file(&name);
                continue;
            };
            let Some(record) = parse_valid_record(&bytes) else {
                let _ = dir.unlink_file(&name);
                continue;
            };
            if !claim_is_stale(&record, now, mtime) {
                continue;
            }
            if pending_exists(&dir)? {
                let _ = dir.unlink_file(&name);
            } else {
                let _ = dir.rename_file_noreplace(&name, PENDING_NAME);
            }
        }

        let claim_name = next_claim_filename();
        let renamed = dir
            .rename_file(PENDING_NAME, &claim_name)
            .map_err(CompactionError::Io)?;
        if !renamed {
            return Ok(None);
        }
        let bytes = match dir.read_regular(&claim_name, MAX_MARKER_BYTES + 1) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Ok(None),
            Err(msg) => {
                let _ = dir.unlink_file(&claim_name);
                return Err(CompactionError::Integrity(msg));
            }
        };
        let Some(mut record) = parse_valid_record(&bytes) else {
            let _ = dir.unlink_file(&claim_name);
            return Ok(None);
        };

        record.insert(
            "claimed_at".to_string(),
            Value::String(Timestamp::now().isoformat()),
        );
        record.insert(
            "claimer_pid".to_string(),
            Value::Number(u64::from(std::process::id()).into()),
        );
        // If this write fails, keep the claim file; stale recovery falls back
        // to its mtime after the claim window.
        let _ = dir.write_file_atomic_typed(&claim_name, &serialize_record(&record), 0o600);

        Ok(Some(CompactionClaim {
            key,
            cache_root: root,
            filename: claim_name,
        }))
    }
    #[cfg(not(unix))]
    {
        use crate::hooks::state::non_unix_io;
        let Some(dir) = non_unix_io::open_or_create_contained_dir(&root, &components, false)
            .map_err(CompactionError::Integrity)?
        else {
            return Ok(None);
        };
        let now = Timestamp::now();
        // Stale-claim recovery (bounded, no symlink following).
        if let Ok(rd) = fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !(name.starts_with("claimed-") && name.ends_with(".json")) {
                    continue;
                }
                let path = dir.join(&name);
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.is_file() {
                    let _ = fs::remove_file(&path);
                    continue;
                }
                let Some(bytes) = bounded_read_file(&path) else {
                    let _ = fs::remove_file(&path);
                    continue;
                };
                let Some(record) = parse_valid_record(&bytes) else {
                    let _ = fs::remove_file(&path);
                    continue;
                };
                if !claim_is_stale(&record, now, meta.modified().ok()) {
                    continue;
                }
                let pending = dir.join(PENDING_NAME);
                match fs::symlink_metadata(&pending) {
                    Ok(p) if p.file_type().is_symlink() || !p.is_file() => {
                        return Err(CompactionError::Integrity(
                            "compaction pending marker is not a regular file".to_string(),
                        ));
                    }
                    Ok(_) => {
                        let _ = fs::remove_file(&path);
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        let _ = fs::rename(&path, &pending);
                    }
                    Err(e) => {
                        return Err(CompactionError::Io(format!(
                            "stat pending marker failed: {e}"
                        )));
                    }
                }
            }
        }
        let pending =
            non_unix_io::contained_leaf(&dir, PENDING_NAME).map_err(CompactionError::Integrity)?;
        let pending_meta = match fs::symlink_metadata(&pending) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Err(CompactionError::Integrity(
                    "compaction pending marker is not a regular file".to_string(),
                ));
            }
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(CompactionError::Io(format!(
                    "stat pending marker failed: {e}"
                )));
            }
        };
        let _ = pending_meta;
        let Some(bytes) = bounded_read_file(&pending) else {
            let _ = fs::remove_file(&pending);
            return Ok(None);
        };
        let Some(mut record) = parse_valid_record(&bytes) else {
            let _ = fs::remove_file(&pending);
            return Ok(None);
        };
        let claim_name = next_claim_filename();
        let claimed = dir.join(&claim_name);
        if fs::rename(&pending, &claimed).is_err() {
            return Ok(None);
        }
        record.insert(
            "claimed_at".to_string(),
            Value::String(Timestamp::now().isoformat()),
        );
        record.insert(
            "claimer_pid".to_string(),
            Value::Number(u64::from(std::process::id()).into()),
        );
        let _ = non_unix_io::write_atomic_contained(&dir, &claim_name, &serialize_record(&record));
        Ok(Some(CompactionClaim {
            key,
            cache_root: root,
            filename: claim_name,
        }))
    }
}

/// Return a claim back to `pending.json` so a later event can retry restore.
pub fn release_claim(claim: &CompactionClaim) {
    let components = [
        "brigade",
        "claude-hooks",
        MARKER_DIRNAME,
        claim.key.as_str(),
    ];
    #[cfg(unix)]
    {
        let Ok(Some(dir)) = AnchoredDir::open_chain_typed(&claim.cache_root, &components) else {
            return;
        };
        if let Ok(Some(bytes)) = dir.read_regular(&claim.filename, MAX_MARKER_BYTES + 1) {
            if let Some(mut record) = parse_valid_record(&bytes) {
                record.remove("claimed_at");
                record.remove("claimer_pid");
                if dir
                    .write_file_atomic_typed(&claim.filename, &serialize_record(&record), 0o600)
                    .is_err()
                {
                    return;
                }
            }
        } else {
            return;
        }
        match pending_exists(&dir) {
            Ok(true) => {
                let _ = dir.unlink_file(&claim.filename);
            }
            Ok(false) => {
                if !dir
                    .rename_file_noreplace(&claim.filename, PENDING_NAME)
                    .unwrap_or(false)
                {
                    let _ = dir.unlink_file(&claim.filename);
                }
            }
            Err(_) => {}
        }
    }
    #[cfg(not(unix))]
    {
        use crate::hooks::state::non_unix_io;
        let Ok(Some(dir)) =
            non_unix_io::open_or_create_contained_dir(&claim.cache_root, &components, false)
        else {
            return;
        };
        let Ok(claimed) = non_unix_io::contained_leaf(&dir, &claim.filename) else {
            return;
        };
        let Some(bytes) = bounded_read_file(&claimed) else {
            return;
        };
        if let Some(mut record) = parse_valid_record(&bytes) {
            record.remove("claimed_at");
            record.remove("claimer_pid");
            if non_unix_io::write_atomic_contained(
                &dir,
                &claim.filename,
                &serialize_record(&record),
            )
            .is_err()
            {
                return;
            }
        } else {
            return;
        }
        let pending = dir.join(PENDING_NAME);
        match fs::symlink_metadata(&pending) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => return,
            Ok(_) => {
                let _ = fs::remove_file(&claimed);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let _ = fs::rename(&claimed, &pending);
            }
            Err(_) => {}
        }
    }
}

/// Delete a claimed marker after the restored envelope is ready to emit.
pub fn complete_claim(claim: &CompactionClaim) {
    let components = [
        "brigade",
        "claude-hooks",
        MARKER_DIRNAME,
        claim.key.as_str(),
    ];
    #[cfg(unix)]
    {
        if let Ok(Some(dir)) = AnchoredDir::open_chain(&claim.cache_root, &components) {
            let _ = dir.unlink_file(&claim.filename);
        }
    }
    #[cfg(not(unix))]
    {
        use crate::hooks::state::non_unix_io;
        if let Ok(Some(dir)) =
            non_unix_io::open_or_create_contained_dir(&claim.cache_root, &components, false)
        {
            if let Ok(path) = non_unix_io::contained_leaf(&dir, &claim.filename) {
                let _ = fs::remove_file(path);
            }
        }
    }
    #[cfg(unix)]
    if let Ok(Some(parent)) = AnchoredDir::open_chain_typed(
        &claim.cache_root,
        &["brigade", "claude-hooks", MARKER_DIRNAME],
    ) {
        let _ = parent.remove_empty_dir(&claim.key);
    }
    #[cfg(not(unix))]
    {
        let key_path = claim
            .cache_root
            .join("brigade")
            .join("claude-hooks")
            .join(MARKER_DIRNAME)
            .join(&claim.key);
        let _ = fs::remove_dir(key_path);
    }
}
