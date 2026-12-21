//! Claude Code and Brigade home path resolution.
//!
//! Mirrors `src/brigade/claude_hooks/paths.py`.

use std::env;
use std::path::{Path, PathBuf};

use brigade_memory::fsio::{expand_user, resolve};

/// Expand `~` and resolve symlinks / relative segments like Python's `Path.expanduser().resolve()`.
pub fn resolved_path(value: &Path) -> Option<PathBuf> {
    let expanded = expand_user(value);
    Some(resolve(&expanded))
}

/// Return the current user's home directory, honoring `HOME` (and `USERPROFILE` on Windows).
pub fn operator_home() -> Option<PathBuf> {
    let raw = if cfg!(windows) {
        env::var_os("USERPROFILE").or_else(|| env::var_os("HOME"))
    } else {
        env::var_os("HOME").or_else(|| env::var_os("USERPROFILE"))
    };
    raw.filter(|value| !value.is_empty()).map(PathBuf::from)
}

/// True when `path` resolves to the current user's home directory.
pub fn is_operator_home(path: &Path) -> bool {
    let Some(resolved) = resolved_path(path) else {
        return false;
    };
    let Some(home) = operator_home().and_then(|h| resolved_path(&h)) else {
        return false;
    };
    resolved == home
}

/// Return the Claude Code user config root.
///
/// Honors `CLAUDE_CONFIG_DIR` when set and non-empty; otherwise `~/.claude`.
pub fn resolve_claude_home() -> PathBuf {
    if let Some(raw) = env::var_os("CLAUDE_CONFIG_DIR").filter(|v| !v.is_empty()) {
        return resolve(&expand_user(Path::new(&raw)));
    }
    let home = operator_home().unwrap_or_else(|| PathBuf::from("~"));
    resolve(&expand_user(&home)).join(".claude")
}

/// Return the Brigade user home directory (`BRIGADE_HOME`, else `~/.brigade`).
pub fn brigade_home() -> PathBuf {
    if let Some(raw) = env::var_os("BRIGADE_HOME").filter(|v| !v.is_empty()) {
        return expand_user(Path::new(&raw));
    }
    let home = operator_home().unwrap_or_else(|| PathBuf::from("~"));
    expand_user(&home).join(".brigade")
}
