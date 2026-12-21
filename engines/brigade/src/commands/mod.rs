//! Subcommand argument definitions and dispatch for ported verbs.

pub mod fleet;
pub mod handoff;
pub mod memory;
pub mod node;
pub mod outcome;
pub mod work;
pub mod work_hooks;
pub mod work_verify;
pub mod work_verify_ci;
pub(crate) mod work_verify_lifecycle;
pub(crate) mod work_verify_manifest;
pub mod work_verify_push_gate;
pub mod work_verify_push_gate_hook;
pub mod work_verify_push_gate_log;
pub(crate) mod work_verify_run;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use brigade_memory::pyjson::{self, Style};
use serde_json::Value as SerdeValue;

use crate::CommandOutcome;

/// Expand a leading `~` or `~/` using `HOME` / `USERPROFILE`, matching Python's `Path.expanduser()`.
pub fn expand_user(path: &Path) -> PathBuf {
    brigade_memory::fsio::expand_user(path)
}

/// Render a `serde_json::Value` matching Python's `json.dumps(v, indent=2, sort_keys=True)`.
pub fn json_pretty(value: &SerdeValue) -> String {
    pyjson::dumps(value, Style::Indent2)
}

/// Build a `NotPorted` outcome for an unported subcommand under a partially ported verb.
pub fn not_ported_subcommand(verb: &str, args: &[OsString]) -> CommandOutcome {
    let label = match args.first().and_then(|s| s.to_str()) {
        Some(sub) if !sub.starts_with('-') => format!("{verb} {sub}"),
        _ => verb.to_string(),
    };
    CommandOutcome::not_ported(label)
}

/// Truncate a string to a single line of at most `max_chars` characters, matching `helpers._short`.
pub fn short_text(text: &str, max_chars: usize) -> String {
    use brigade_memory::pytext::{py_space, py_split};
    let collapsed = py_split(text).join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let prefix: String = collapsed
            .chars()
            .take(max_chars.saturating_sub(3))
            .collect();
        format!("{}...", prefix.trim_end_matches(py_space))
    }
}
