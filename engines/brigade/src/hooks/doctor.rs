//! Hook doctor foundations: timeout latch diagnostics, recall audience, and hook installation checks.
//!
//! Mirrors `src/brigade/claude_hooks/latch_doctor.py`, the latch summary reader in
//! `src/brigade/claude_hooks/session_state.py`, `recall_audience.doctor_check`, and
//! the hook-installation checks in `src/brigade/doctor.py`.
//!
//! These are library helpers ready for a future `brigade doctor` port; top-level
//! `brigade doctor` remains `NotPorted` (exit 3) in the Rust CLI.

use std::collections::HashMap;
use std::ffi::OsString;
#[cfg(not(unix))]
use std::fs;
#[cfg(not(unix))]
use std::io::Read;
use std::path::Path;
#[cfg(not(unix))]
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use serde_json::Value;

use crate::hooks::install::{HooksScope, load_workspace_config, resolve_work_mode, status_payload};
use crate::hooks::paths::resolved_path;
use crate::hooks::recall_audience;

pub const RECENT_LIMIT: usize = 64;
pub const SCAN_LIMIT: usize = 2048;
pub const HOOK_TIMEOUT_LATCH_AFTER: usize = 2;

const TIMEOUT_JOURNAL_MAX_BYTES: usize = 4096;
const PENDING_MAX_BYTES: usize = 65536;
const STATE_MAX_BYTES: usize = 16 * 1024 * 1024;
const LATCH_LABEL: &str = "Claude hook timeout latch";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorStatus {
    Ok,
    Info,
    Warn,
    Fail,
}

impl DoctorStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    pub status: DoctorStatus,
    pub name: String,
    pub detail: String,
}

/// Match `^(.+-[0-9a-f]{8}\.json)(?:\.timeouts(?:\.pending)?)?$` and return the base `*.json` name.
pub(crate) fn match_state_filename(name: &str) -> Option<&str> {
    let base = name
        .strip_suffix(".timeouts.pending")
        .or_else(|| name.strip_suffix(".timeouts"))
        .unwrap_or(name);
    let stem = base.strip_suffix(".json")?;
    if stem.len() < 10 {
        return None;
    }
    let split = stem.len() - 9;
    let bytes = stem.as_bytes();
    if bytes[split] != b'-' {
        return None;
    }
    let hex = &bytes[split + 1..];
    if hex.len() == 8 && hex.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Some(base)
    } else {
        None
    }
}

/// Parse complete newline-terminated lines in a `.timeouts` journal, returning timeout marker count.
pub(crate) fn parse_timeout_journal_count(data: &[u8]) -> usize {
    let mut count = 0usize;
    let mut start = 0usize;
    for (idx, &byte) in data.iter().enumerate() {
        if byte == b'\n' {
            let mut line = &data[start..idx];
            if line.ends_with(b"\r") {
                line = &line[..line.len() - 1];
            }
            start = idx + 1;
            let trimmed: Vec<&[u8]> = line
                .split(|b| b.is_ascii_whitespace())
                .filter(|part| !part.is_empty())
                .collect();
            let Some(&first) = trimmed.first() else {
                continue;
            };
            if first == b"announced" || first == b"detail" || first == b"stop-block" {
                continue;
            }
            count += 1;
        }
    }
    count
}

fn count_pending_lines(data: &[u8]) -> usize {
    data.split(|&b| b == b'\n')
        .filter(|line| line.iter().any(|b| !b.is_ascii_whitespace()))
        .count()
}

#[cfg(not(unix))]
fn read_bounded_regular(path: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat failed: {e}")),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("not a plain regular file".to_string());
    }
    let file = fs::File::open(path).map_err(|e| format!("open failed: {e}"))?;
    let opened = file.metadata().map_err(|e| format!("fstat failed: {e}"))?;
    if !opened.is_file() {
        return Err("not a plain regular file".to_string());
    }
    let mut buf = Vec::new();
    file.take(max_bytes as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read failed: {e}"))?;
    Ok(Some(buf))
}

fn non_neg_usize(val: Option<&Value>) -> usize {
    val.and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0)
}

#[cfg(unix)]
enum SessionsView {
    Anchored(crate::hooks::unix_io::AnchoredDir),
}

#[cfg(not(unix))]
enum SessionsView {
    Path(PathBuf),
}

enum SessionsLookup {
    Missing,
    Ready(SessionsView),
    IntegrityError,
}

fn open_sessions_view(target: &Path) -> SessionsLookup {
    #[cfg(unix)]
    {
        const COMPONENTS: &[&str] = &[".brigade", "work", "claude-hooks", "sessions"];
        match crate::hooks::unix_io::AnchoredDir::open_chain(target, COMPONENTS) {
            Ok(Some(dir)) => SessionsLookup::Ready(SessionsView::Anchored(dir)),
            Ok(None) => SessionsLookup::Missing,
            Err(_) => SessionsLookup::IntegrityError,
        }
    }
    #[cfg(not(unix))]
    {
        let mut current = target.to_path_buf();
        for component in [".brigade", "work", "claude-hooks", "sessions"] {
            current.push(component);
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return SessionsLookup::IntegrityError;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return SessionsLookup::Missing;
                }
                Err(_) => return SessionsLookup::IntegrityError,
            }
        }
        SessionsLookup::Ready(SessionsView::Path(current))
    }
}

impl SessionsView {
    fn child_names(&self, limit: usize) -> Result<Vec<OsString>, String> {
        match self {
            #[cfg(unix)]
            Self::Anchored(dir) => dir.child_names(limit),
            #[cfg(not(unix))]
            Self::Path(dir) => {
                let mut names = Vec::new();
                let read_dir = fs::read_dir(dir).map_err(|e| format!("read_dir failed: {e}"))?;
                for entry in read_dir {
                    let entry = entry.map_err(|e| format!("read_dir failed: {e}"))?;
                    names.push(entry.file_name());
                    if names.len() >= limit {
                        break;
                    }
                }
                Ok(names)
            }
        }
    }

    fn candidate_mtime(&self, name: &str) -> Result<Option<SystemTime>, String> {
        match self {
            #[cfg(unix)]
            Self::Anchored(dir) => dir.candidate_mtime(name),
            #[cfg(not(unix))]
            Self::Path(dir) => {
                let path = dir.join(name);
                let meta = match fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(format!("stat failed: {e}")),
                };
                if !meta.file_type().is_file() {
                    return Ok(None);
                }
                meta.modified()
                    .map(Some)
                    .map_err(|e| format!("mtime failed: {e}"))
            }
        }
    }

    fn read_regular(&self, name: &str, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
        match self {
            #[cfg(unix)]
            Self::Anchored(dir) => dir.read_regular(name, max_bytes),
            #[cfg(not(unix))]
            Self::Path(dir) => read_bounded_regular(&dir.join(name), max_bytes),
        }
    }
}

fn read_latch_summary(
    view: &SessionsView,
    state_name: &str,
) -> Result<(bool, bool, Option<String>), String> {
    let state_obj = match view.read_regular(state_name, STATE_MAX_BYTES)? {
        Some(bytes) => serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default(),
        None => serde_json::Map::new(),
    };

    let journal_bytes = view
        .read_regular(&format!("{state_name}.timeouts"), TIMEOUT_JOURNAL_MAX_BYTES)?
        .unwrap_or_default();
    let journal_lines = parse_timeout_journal_count(&journal_bytes);

    let pending_bytes = view
        .read_regular(&format!("{state_name}.timeouts.pending"), PENDING_MAX_BYTES)?
        .unwrap_or_default();
    let pending_lines = count_pending_lines(&pending_bytes);

    let state_count = non_neg_usize(state_obj.get("hook_timeout_count"));
    let journal_folded = non_neg_usize(state_obj.get("hook_timeout_journal_folded"));
    let pending_folded = non_neg_usize(state_obj.get("hook_timeout_pending_folded"));
    let effective = state_count
        + journal_lines.saturating_sub(journal_folded)
        + pending_lines.saturating_sub(pending_folded);

    let latched = state_obj.get("hook_latched").and_then(Value::as_bool) == Some(true)
        || effective >= HOOK_TIMEOUT_LATCH_AFTER;
    let ended = state_obj
        .get("ended_unverified_after_latch")
        .and_then(Value::as_str)
        .is_some();
    let last_step = state_obj
        .get("hook_timeout_history")
        .and_then(Value::as_array)
        .and_then(|arr| arr.last())
        .and_then(Value::as_object)
        .and_then(|entry| {
            let ev = entry.get("event")?.as_str()?;
            let step = entry.get("step")?.as_str()?;
            Some(format!("{ev}/{step}"))
        });

    Ok((latched, ended, last_step))
}

fn latch_warn() -> Option<DoctorCheck> {
    Some(DoctorCheck {
        status: DoctorStatus::Warn,
        name: LATCH_LABEL.to_string(),
        detail: "could not read recent Claude hook session state".to_string(),
    })
}

/// Port of `src/brigade/claude_hooks/latch_doctor.py:check(target)`.
pub fn latch_doctor_check(target: &Path) -> Option<DoctorCheck> {
    let view = match open_sessions_view(target) {
        SessionsLookup::Missing => return None,
        SessionsLookup::IntegrityError => return latch_warn(),
        SessionsLookup::Ready(view) => view,
    };

    let threshold = SystemTime::now()
        .checked_sub(Duration::from_secs(24 * 60 * 60))
        .unwrap_or(SystemTime::UNIX_EPOCH);

    let names = match view.child_names(SCAN_LIMIT + 1) {
        Ok(names) => names,
        Err(_) => return latch_warn(),
    };
    let scan_cut_short = names.len() > SCAN_LIMIT;

    let mut newest: HashMap<String, SystemTime> = HashMap::new();
    for name_os in names.iter().take(SCAN_LIMIT) {
        let Some(name) = name_os.to_str() else {
            continue;
        };
        let Some(state_name) = match_state_filename(name) else {
            continue;
        };
        let mtime = match view.candidate_mtime(name) {
            Ok(Some(mtime)) => mtime,
            Ok(None) => continue,
            Err(_) => return latch_warn(),
        };
        if mtime >= threshold {
            let entry_slot = newest.entry(state_name.to_string()).or_insert(threshold);
            if mtime > *entry_slot {
                *entry_slot = mtime;
            }
        }
    }

    let mut candidates: Vec<(String, SystemTime)> = newest.into_iter().collect();
    candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut count = 0usize;
    let mut ended_unverified = 0usize;
    let mut last_step: Option<String> = None;
    for (state_name, _) in candidates.iter().take(RECENT_LIMIT) {
        let Ok((latched, ended, step)) = read_latch_summary(&view, state_name) else {
            return latch_warn();
        };
        if latched {
            count += 1;
            if last_step.is_none() {
                last_step = step;
            }
        }
        if ended {
            ended_unverified += 1;
        }
    }

    if count > 0 || scan_cut_short || candidates.len() > RECENT_LIMIT {
        let mut scope =
            format!("past 24 hours, checked at most {RECENT_LIMIT} most recent sessions");
        if scan_cut_short {
            scope.push_str(&format!(
                ", directory scan cut short after {SCAN_LIMIT} entries"
            ));
        }
        let step_display = last_step.unwrap_or_else(|| "unknown/unknown".to_string());
        return Some(DoctorCheck {
            status: if count > 0 {
                DoctorStatus::Warn
            } else {
                DoctorStatus::Info
            },
            name: LATCH_LABEL.to_string(),
            detail: format!(
                "{count} recent session(s) bypass Claude hooks after repeated timeouts; {ended_unverified} ended unverified after latch; last timeout {step_display} ({scope})"
            ),
        });
    }
    None
}

/// Port of `recall_audience.doctor_check(recall_active)` mapped to `DoctorCheck`.
pub fn recall_audience_doctor_check(recall_active: bool) -> DoctorCheck {
    let (status_raw, name, detail) = recall_audience::doctor_check(recall_active);
    let status = match status_raw.as_str() {
        "ok" => DoctorStatus::Ok,
        "info" => DoctorStatus::Info,
        _ => DoctorStatus::Warn,
    };
    DoctorCheck {
        status,
        name,
        detail,
    }
}

/// Structured hook installation / settings / legacy diagnostics for a Claude-wired workspace.
///
/// Mirrors the hook status, error, and legacy-handler diagnostics in `src/brigade/doctor.py`
/// (`_check_claude_work_loop`), but only covers hook installation state. Instruction-import,
/// skill freshness, and dormancy checks from `src/brigade/claude_hooks/classify.py` are not
/// ported yet, so a current package is reported as `hooks-current` rather than `enforced`.
pub fn hooks_installation_doctor_check(target: &Path) -> Option<DoctorCheck> {
    let resolved = resolved_path(target)?;
    let cfg = load_workspace_config(&resolved).ok()??;
    if !cfg.harnesses.iter().any(|h| h == "claude") {
        return None;
    }

    let hooks = status_payload(&resolved, HooksScope::Project);
    let mode = resolve_work_mode(&resolved);
    let hook_error = hooks
        .get("error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let installed = hooks
        .get("installed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let current = hooks
        .get("current")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let legacy_count = hooks
        .get("legacy_handler_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let mut issues: Vec<String> = Vec::new();
    if let Some(err) = hook_error {
        issues.push(format!("hook settings error: {err}"));
    } else if !installed {
        let missing: Vec<&str> = hooks
            .get("missing_events")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if !missing.is_empty() {
            issues.push(format!("missing hook package events={}", missing.join(",")));
        } else {
            issues.push("missing hook package sidecar".to_string());
        }
    } else if !current {
        issues.push("stale hook package".to_string());
    }

    let state = if hook_error.is_some() {
        "error"
    } else if mode != "strict" {
        mode.as_str()
    } else if current {
        "hooks-current"
    } else if hooks
        .get("managed_events")
        .and_then(Value::as_array)
        .is_some_and(|a| a.is_empty())
    {
        "advisory-only"
    } else {
        "partial"
    };

    let clean_unenforced = (state == "off" || state == "observe") && issues.is_empty();
    let mut status = if hook_error.is_some() {
        DoctorStatus::Fail
    } else if state == "hooks-current" || clean_unenforced {
        DoctorStatus::Ok
    } else {
        DoctorStatus::Warn
    };

    let diagnostics = if issues.is_empty() {
        "current hooks".to_string()
    } else {
        issues.join("; ")
    };
    let mut detail = format!("state={state}; {diagnostics}");
    if legacy_count > 0 && status != DoctorStatus::Fail {
        status = DoctorStatus::Warn;
        detail.push_str(&format!(
            "; {legacy_count} legacy hook handler(s) in .claude/settings.json - run `brigade work hooks install --target {}` to reconcile",
            resolved.display()
        ));
    }

    Some(DoctorCheck {
        status,
        name: "claude work loop".to_string(),
        detail,
    })
}
