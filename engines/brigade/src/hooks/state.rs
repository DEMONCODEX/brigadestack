//! Hook target discovery, unwired git-checkout detection, and anchored session state I/O.
//!
//! Mirrors `src/brigade/wiring.py::resolve_wired_target`,
//! `claude_hooks/runtime.py::effective_hook_target`, and anchored no-follow
//! session-state persistence under `<target>/.brigade/work/claude-hooks/sessions/`.

use std::fs;
use std::path::{Path, PathBuf};

use brigade_memory::fsio::expand_user;
use brigade_memory::pyjson::{self, Style};
use brigade_work::clock::Timestamp;
use serde_json::{Map, Value, json};

use crate::hooks::envelope::{slugify, stable_hash_json, stable_hash_str};
use crate::hooks::install::{WorkspaceConfig, load_workspace_config};
use crate::hooks::paths::{is_operator_home, resolved_path};
#[cfg(unix)]
use crate::hooks::unix_io::{AnchoredDir, AnchoredError};

pub const SESSIONS_COMPONENTS: &[&str] = &[".brigade", "work", "claude-hooks", "sessions"];
pub const MAX_SESSION_STATE_BYTES: usize = 256 * 1024;
const HOOK_PIN_ENV: &str = "BRIGADE_HOOK_PIN_TARGET";

#[derive(Debug, Clone)]
pub enum SessionStateError {
    Integrity(String),
    Io(String),
}

impl std::fmt::Display for SessionStateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Integrity(msg) | Self::Io(msg) => f.write_str(msg),
        }
    }
}

/// Extract a non-empty `session_id` string from a hook payload.
pub fn payload_session_id(payload: &Map<String, Value>) -> Option<&str> {
    payload
        .get("session_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// Canonical 16-char Claude session fingerprint matching Python `_session_fingerprint`.
pub fn session_fingerprint(session_id: &str) -> String {
    stable_hash_json(&json!({"claude_session_id": session_id}))
}

/// Contained session-state filename: `<slug[:80]>-<stable_hash[:8]>.json`.
pub fn state_filename(session_id: &str) -> Result<String, String> {
    let slug: String = slugify(session_id, "session").chars().take(80).collect();
    let suffix = &stable_hash_str(session_id)[..8];
    let name = format!("{slug}-{suffix}.json");
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err("computed session state filename is not contained".to_string());
    }
    Ok(name)
}

fn path_is_within(path: &Path, root: &Path) -> bool {
    path == root || path.starts_with(root)
}

fn resolve_pin(pin: Option<&Path>) -> Option<PathBuf> {
    let raw = match pin {
        Some(p) => p.to_path_buf(),
        None => {
            let env_val = std::env::var(HOOK_PIN_ENV).ok()?;
            let trimmed = env_val.trim();
            if trimmed.is_empty() {
                return None;
            }
            PathBuf::from(trimmed)
        }
    };
    let resolved = resolved_path(&raw)?;
    if is_operator_home(&resolved) {
        return None;
    }
    Some(resolved)
}

/// Walk upward from `cwd` looking for a Brigade-wired project with `harness`.
///
/// Matches `src/brigade/wiring.py::resolve_wired_target`: if a directory has
/// `.brigade/config.json` that is unreadable or does not select `harness`, the
/// walk stops rather than falling through to a parent workspace.
pub fn resolve_wired_target(cwd: &str, harness: Option<&str>) -> Option<PathBuf> {
    let trimmed = cwd.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut current = resolved_path(Path::new(trimmed))?;
    match fs::metadata(&current) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            current = current.parent()?.to_path_buf();
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            current = current.parent()?.to_path_buf();
        }
        Err(_) => return None,
    }
    let required = harness
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_ascii_lowercase);
    let mut cursor: Option<&Path> = Some(&current);
    while let Some(candidate) = cursor {
        let cfg_path = candidate.join(".brigade").join("config.json");
        match fs::metadata(&cfg_path) {
            Ok(meta) if meta.is_file() => {
                let config = match load_workspace_config(candidate) {
                    Ok(Some(cfg)) => cfg,
                    _ => return None,
                };
                if let Some(req) = &required {
                    let selected = config.harnesses.iter().any(|h| h.eq_ignore_ascii_case(req));
                    if !selected {
                        return None;
                    }
                }
                return Some(candidate.to_path_buf());
            }
            Ok(_) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(_) => return None,
        }
        cursor = candidate.parent();
    }
    None
}

/// Resolve the Claude-wired workspace a hook may operate on, or `None` to no-op.
///
/// Mirrors `claude_hooks/runtime.py::effective_hook_target`: never treats the
/// operator's home directory as a target, and honors `--target` / env pin
/// scoping.
pub fn effective_hook_target(payload: &Map<String, Value>, pin: Option<&Path>) -> Option<PathBuf> {
    let raw_cwd = payload.get("cwd").and_then(Value::as_str);
    let derived = raw_cwd.and_then(|cwd| resolve_wired_target(cwd, Some("claude")));
    let resolved_pin = resolve_pin(pin);
    if let Some(pin_root) = resolved_pin {
        if let Some(d) = derived {
            if path_is_within(&d, &pin_root) {
                return (!is_operator_home(&d)).then_some(d);
            }
        }
        if let Some(cwd_str) = raw_cwd.filter(|s| !s.trim().is_empty()) {
            if let Some(cwd) = resolved_path(Path::new(cwd_str)) {
                if path_is_within(&cwd, &pin_root) && !is_operator_home(&pin_root) {
                    return resolve_wired_target(&pin_root.to_string_lossy(), Some("claude"))
                        .map(|_| pin_root);
                }
            }
        }
        return None;
    }
    let d = derived?;
    if is_operator_home(&d) {
        return None;
    }
    Some(d)
}

/// True only when `cwd` is a standalone git checkout (plain `.git` directory)
/// and not the operator's home directory.
///
/// `.git` files (linked worktrees, submodules, `--separate-git-dir`) and
/// symlinked `.git` entries return `false`.
pub fn is_unwired_real_git_checkout(cwd: &Path) -> bool {
    let Some(resolved) = resolved_path(cwd) else {
        return false;
    };
    if is_operator_home(&resolved) {
        return false;
    }
    let marker = resolved.join(".git");
    match fs::symlink_metadata(&marker) {
        Ok(meta) => !meta.file_type().is_symlink() && meta.is_dir(),
        Err(_) => false,
    }
}

/// Resolve the machine-local memory recall target for a wired Brigade workspace.
///
/// Mirrors `memory_hooks.py::resolve_memory_recall_target`: uses explicit
/// `memory_recall_target` when configured, or defaults to `wired_target` for
/// `workspace`-depth installs. `repo`-depth installs stay unconfigured unless
/// `memory_recall_target` is set.
pub fn resolve_memory_recall_target(wired_target: &Path) -> Option<PathBuf> {
    let cfg: WorkspaceConfig = load_workspace_config(wired_target).ok()??;
    if let Some(configured) = cfg.memory_recall_target {
        let candidate = expand_user(Path::new(&configured));
        return resolved_path(&candidate);
    }
    if cfg.depth == "workspace" {
        return resolved_path(wired_target);
    }
    None
}

#[cfg(not(unix))]
pub(crate) mod non_unix_io {
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};

    fn is_safe_component(part: &str) -> bool {
        !part.is_empty()
            && part != "."
            && part != ".."
            && !part.contains('/')
            && !part.contains('\\')
            && !part.contains('\0')
    }

    /// Walk `components` under `root` without traversing symlinks or directory junctions.
    /// When `create` is false and a component is missing, returns `Ok(None)`.
    pub(crate) fn open_or_create_contained_dir(
        root: &Path,
        components: &[&str],
        create: bool,
    ) -> Result<Option<PathBuf>, String> {
        let root_meta =
            fs::symlink_metadata(root).map_err(|e| format!("stat workspace root failed: {e}"))?;
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return Err("workspace root is not a real directory".to_string());
        }
        let canon_root = fs::canonicalize(root)
            .map_err(|e| format!("canonicalize workspace root failed: {e}"))?;
        let mut cur = canon_root.clone();
        for &part in components {
            if !is_safe_component(part) {
                return Err(format!("invalid path component: {part:?}"));
            }
            cur = cur.join(part);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(format!(
                            "refused non-directory or link at {}",
                            cur.display()
                        ));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    if !create {
                        return Ok(None);
                    }
                    fs::create_dir(&cur)
                        .map_err(|e| format!("create dir {} failed: {e}", cur.display()))?;
                    let meta = fs::symlink_metadata(&cur)
                        .map_err(|e| format!("stat dir {} failed: {e}", cur.display()))?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(format!("refused link after create at {}", cur.display()));
                    }
                }
                Err(err) => return Err(format!("stat {} failed: {err}", cur.display())),
            }
            let canon_cur = fs::canonicalize(&cur)
                .map_err(|e| format!("canonicalize {} failed: {e}", cur.display()))?;
            if !canon_cur.starts_with(&canon_root) {
                return Err(format!(
                    "path {} escapes workspace root {}",
                    cur.display(),
                    canon_root.display()
                ));
            }
            cur = canon_cur;
        }
        Ok(Some(cur))
    }

    /// Atomically replace a contained regular file with a private temp + rename.
    #[cfg(not(unix))]
    pub(crate) fn write_atomic_contained(
        dir: &Path,
        filename: &str,
        data: &[u8],
    ) -> Result<PathBuf, String> {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let target = contained_leaf(dir, filename)?;
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".{filename}.{}.{}.tmp", std::process::id(), seq));
        let result = (|| -> Result<(), String> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|e| format!("open temp {} failed: {e}", tmp.display()))?;
            file.write_all(data)
                .map_err(|e| format!("write temp {} failed: {e}", tmp.display()))?;
            file.sync_all()
                .map_err(|e| format!("sync temp {} failed: {e}", tmp.display()))?;
            drop(file);
            fs::rename(&tmp, &target)
                .map_err(|e| format!("replace {} failed: {e}", target.display()))
        })();
        if let Err(err) = result {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        Ok(target)
    }

    /// Validate a leaf filename under an already-verified canonical directory.
    pub(crate) fn contained_leaf(dir: &Path, filename: &str) -> Result<PathBuf, String> {
        if !is_safe_component(filename) {
            return Err(format!("invalid leaf filename: {filename:?}"));
        }
        let path = dir.join(filename);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(format!(
                        "refused symlink or non-regular file {}",
                        path.display()
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("stat {} failed: {err}", path.display())),
        }
        Ok(path)
    }
}

/// Read persisted session state using held no-follow I/O on Unix.
///
/// Returns `Ok(None)` when the sessions directory or state file does not exist.
/// Returns `Err(SessionStateError::Integrity(_))` on symlink, hardlink, escape,
/// or directory-swap violations.
pub fn read_session_state(
    target: &Path,
    session_id: &str,
) -> Result<Option<Map<String, Value>>, SessionStateError> {
    let name = state_filename(session_id).map_err(SessionStateError::Integrity)?;
    #[cfg(unix)]
    {
        let dir = AnchoredDir::open_chain(target, SESSIONS_COMPONENTS)
            .map_err(SessionStateError::Integrity)?;
        let Some(dir) = dir else {
            return Ok(None);
        };
        let bytes = dir
            .read_regular(&name, MAX_SESSION_STATE_BYTES.saturating_add(1))
            .map_err(SessionStateError::Integrity)?;
        let Some(bytes) = bytes else {
            return Ok(None);
        };
        if bytes.len() > MAX_SESSION_STATE_BYTES {
            return Err(SessionStateError::Integrity(
                "session state exceeds size limit".to_string(),
            ));
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return Ok(None);
        };
        let Ok(Value::Object(map)) = serde_json::from_str::<Value>(text) else {
            return Ok(None);
        };
        Ok(Some(map))
    }
    #[cfg(not(unix))]
    {
        let Some(dir) =
            non_unix_io::open_or_create_contained_dir(target, SESSIONS_COMPONENTS, false)
                .map_err(SessionStateError::Integrity)?
        else {
            return Ok(None);
        };
        let path =
            non_unix_io::contained_leaf(&dir, &name).map_err(SessionStateError::Integrity)?;
        if !path.is_file() {
            return Ok(None);
        }
        let meta = fs::symlink_metadata(&path).map_err(|e| SessionStateError::Io(e.to_string()))?;
        if meta.len() > MAX_SESSION_STATE_BYTES as u64 {
            return Err(SessionStateError::Integrity(
                "session state exceeds size limit".to_string(),
            ));
        }
        let raw = fs::read_to_string(&path).map_err(|e| SessionStateError::Io(e.to_string()))?;
        let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw) else {
            return Ok(None);
        };
        Ok(Some(map))
    }
}

#[cfg(unix)]
impl From<AnchoredError> for SessionStateError {
    fn from(err: AnchoredError) -> Self {
        match err {
            AnchoredError::Integrity(msg) => Self::Integrity(msg),
            AnchoredError::Io(msg) => Self::Io(msg),
        }
    }
}

/// Atomically persist session state under `<target>/.brigade/work/claude-hooks/sessions/`.
pub fn write_session_state(
    target: &Path,
    session_id: &str,
    state: &Map<String, Value>,
) -> Result<(), SessionStateError> {
    let name = state_filename(session_id).map_err(SessionStateError::Integrity)?;
    let mut rendered = pyjson::dumps(&Value::Object(state.clone()), Style::Indent2);
    rendered.push('\n');
    #[cfg(unix)]
    {
        let dir = AnchoredDir::ensure_chain_typed(target, SESSIONS_COMPONENTS, Some(0o700))?;
        dir.write_file_atomic_typed(&name, rendered.as_bytes(), 0o600)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let Some(root) =
            non_unix_io::open_or_create_contained_dir(target, SESSIONS_COMPONENTS, true)
                .map_err(SessionStateError::Integrity)?
        else {
            return Err(SessionStateError::Integrity(
                "sessions dir unavailable".to_string(),
            ));
        };
        non_unix_io::write_atomic_contained(&root, &name, rendered.as_bytes())
            .map_err(SessionStateError::Io)?;
        Ok(())
    }
}

/// Remove a session state file if present, using held no-follow I/O on Unix.
pub fn clear_session_state(target: &Path, session_id: &str) -> Result<(), SessionStateError> {
    let name = state_filename(session_id).map_err(SessionStateError::Integrity)?;
    #[cfg(unix)]
    {
        let dir = AnchoredDir::open_chain(target, SESSIONS_COMPONENTS)
            .map_err(SessionStateError::Integrity)?;
        if let Some(dir) = dir {
            dir.unlink_file(&name)
                .map_err(SessionStateError::Integrity)?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let Some(dir) =
            non_unix_io::open_or_create_contained_dir(target, SESSIONS_COMPONENTS, false)
                .map_err(SessionStateError::Integrity)?
        else {
            return Ok(());
        };
        let path =
            non_unix_io::contained_leaf(&dir, &name).map_err(SessionStateError::Integrity)?;
        let _ = fs::remove_file(path);
        Ok(())
    }
}

/// Serialize a read-modify-write window for one session state, using a held
/// directory lock file on Unix. On non-Unix the closure still re-reads state
/// before patching so concurrent field updates are preserved.
fn with_session_lock<T>(
    target: &Path,
    session_id: &str,
    action: impl FnOnce() -> Result<T, SessionStateError>,
) -> Result<T, SessionStateError> {
    #[cfg(unix)]
    {
        let name = state_filename(session_id).map_err(SessionStateError::Integrity)?;
        let lock_name = format!("{name}.lock");
        let dir = AnchoredDir::ensure_chain_typed(target, SESSIONS_COMPONENTS, Some(0o700))?;
        let lock = dir.lock_exclusive_typed(&lock_name)?;
        let result = action();
        let final_validation = dir.validate().map_err(SessionStateError::Integrity);
        drop(lock);
        match (result, final_validation) {
            (Ok(value), Ok(())) => Ok(value),
            (Ok(_), Err(err)) | (Err(err), _) => Err(err),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (target, session_id);
        action()
    }
}

/// Re-read the current session state under a lock, apply `fields`, and write it
/// back atomically so concurrent hook writers' unrelated fields survive.
pub fn patch_session_state_fields(
    target: &Path,
    session_id: &str,
    fields: &[(&str, Value)],
) -> Result<Map<String, Value>, SessionStateError> {
    with_session_lock(target, session_id, || {
        let persisted = read_session_state(target, session_id)?;
        let mut state = normalize_state(session_id, persisted.clone());
        for (key, value) in fields {
            state.insert((*key).to_string(), value.clone());
        }
        if fields.is_empty() && persisted.as_ref() == Some(&state) {
            return Ok(state);
        }
        write_session_state(target, session_id, &state)?;
        Ok(state)
    })
}

/// Normalize a session state map, ensuring required baseline keys are populated.
pub fn normalize_state(
    session_id: &str,
    persisted: Option<Map<String, Value>>,
) -> Map<String, Value> {
    let mut state = persisted.unwrap_or_default();
    state.insert(
        "session_id".to_string(),
        Value::String(session_id.to_string()),
    );
    let fp = state
        .get("session_fingerprint")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| session_fingerprint(session_id));
    state.insert("session_fingerprint".to_string(), Value::String(fp));
    let now = Timestamp::now();
    let started_valid = state
        .get("started_at")
        .and_then(Value::as_str)
        .and_then(Timestamp::parse_iso)
        .is_some_and(|ts| ts <= now);
    if !started_valid {
        state.insert("started_at".to_string(), Value::String(now.isoformat()));
    }
    for key in [
        "pending_write_at",
        "last_write_at",
        "last_verification_write_at",
        "last_attributed_write_at",
    ] {
        let drop_key = state
            .get(key)
            .and_then(Value::as_str)
            .and_then(Timestamp::parse_iso)
            .is_none_or(|ts| ts > now);
        if drop_key {
            state.remove(key);
        }
    }
    if !state.get("briefed").is_some_and(Value::is_boolean) {
        state.insert("briefed".to_string(), Value::Bool(false));
    }
    if !state.get("write_observed").is_some_and(Value::is_boolean) {
        state.insert("write_observed".to_string(), Value::Bool(false));
    }
    state
}
