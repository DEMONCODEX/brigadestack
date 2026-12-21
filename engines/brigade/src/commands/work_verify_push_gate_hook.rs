//! Pre-push hook execution (`brigade work verify push-gate run [--hook-v2]`)
//! and terminal display helpers.
//!
//! Mirrors `src/brigade/work_cmd/push_gate_hook.py` and `push_gate_display.py`.

use std::env;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use brigade_verify_engine::work_push::{
    DEFAULT_BUDGET_MS, PushCheckRequest, PushRefDetails, PushRefResult, evaluate_push_check,
    parse_branch_updates, terminal_text,
};
use brigade_work::json::shlex_quote;
use serde_json::json;

use crate::CommandOutcome;
use crate::commands::work_verify::{
    StdinReadError, TIMEOUT_MESSAGE, read_bounded_stdin, resolve_verify_archive_path,
};
use crate::commands::work_verify_push_gate::{
    ENFORCE_V1_NOTICE, git_with_timeout, normalized_mode, read_mode,
};
use crate::commands::work_verify_push_gate_log::{
    SCHEMA as LOG_SCHEMA, append_rows, format_utc_iso_py, log_path, now_utc_parts,
};

const MASKED_PASS: &str = "newer_required_failure";
const AMBIGUOUS_INVOCATION: &str = "required_check_invocation";

/// Format a copyable Bash argument, using `$'...'` byte-escaping when the value
/// contains characters that `terminal_text` escapes.
pub fn shell_arg(value: &str) -> String {
    if value == terminal_text(value) {
        return shlex_quote(value);
    }
    let mut out = String::from("$'");
    for &byte in value.as_bytes() {
        if (32..=126).contains(&byte) && byte != b'\'' && byte != b'\\' {
            out.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "\\x{byte:02x}");
        }
    }
    out.push('\'');
    out
}

/// Format a string similarly to Python's `repr(str)` for diagnostic messages.
pub fn py_repr(value: &str) -> String {
    let use_double = value.contains('\'') && !value.contains('"');
    let quote = if use_double { '"' } else { '\'' };
    let mut out = String::with_capacity(value.len() + 2);
    out.push(quote);
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(quote);
            }
            c if !c.is_control() => out.push(c),
            c => {
                let code = c as u32;
                use std::fmt::Write as _;
                if code <= 0xff {
                    let _ = write!(&mut out, "\\x{code:02x}");
                } else if code <= 0xffff {
                    let _ = write!(&mut out, "\\u{code:04x}");
                } else {
                    let _ = write!(&mut out, "\\U{code:08x}");
                }
            }
        }
    }
    out.push(quote);
    out
}

pub fn push_diagnostic(stderr_lines: &mut Vec<String>, lines: &[&str], remedy: Option<&str>) {
    for line in lines {
        stderr_lines.push(terminal_text(line));
    }
    if let Some(rem) = remedy {
        if !rem.is_empty() {
            for line in rem.split('\n') {
                stderr_lines.push(terminal_text(line));
            }
        }
    }
}

fn reason_for_verdict(verdict: &str) -> &'static str {
    match verdict {
        "ok" => "receipt_eligible",
        "missing_receipt" => "receipt_missing",
        "rejected" => "receipt_ineligible",
        "not_applicable" => "no_required_check",
        "base_predates_policy" => "base_predates_required_check",
        _ => "verdict_unavailable",
    }
}

pub fn run_hook(hook_v2: bool) -> CommandOutcome {
    let started = Instant::now();
    let deadline = started + Duration::from_millis(DEFAULT_BUDGET_MS);
    let target = match env::current_dir() {
        Ok(dir) => dir,
        Err(err) => {
            return CommandOutcome::err(
                0,
                terminal_text(&format!(
                    "push gate: did not run for this push because the working directory could not be determined: {err}"
                )),
            );
        }
    };

    let mut stderr_lines: Vec<String> = Vec::new();
    let configured = match read_mode(&target, true) {
        Ok(v) => v,
        Err(exc) => {
            let line1 = format!(
                "push gate: did not run for this push because Git could not read the configuration: {exc}"
            );
            push_diagnostic(
                &mut stderr_lines,
                &[
                    &line1,
                    "Fix the Git configuration, then check with brigade work verify push-gate status.",
                ],
                None,
            );
            return CommandOutcome::err(0, stderr_lines.join("\n"));
        }
    };
    let mode = normalized_mode(configured.as_deref());
    if mode != "warn" && mode != "enforce" {
        if !mode.is_empty() && mode != "off" {
            let msg = format!(
                "push gate: unrecognised brigade.pushGate value {}; the gate is not running",
                py_repr(configured.as_deref().unwrap_or(""))
            );
            push_diagnostic(&mut stderr_lines, &[&msg], None);
            return CommandOutcome::err(0, stderr_lines.join("\n"));
        }
        return CommandOutcome::ok_empty();
    }

    let legacy_enforce = mode == "enforce" && !hook_v2;
    let enforce = mode == "enforce" && hook_v2;

    let stdin_text = match read_bounded_stdin(deadline) {
        Ok(text) => text,
        Err(
            StdinReadError::Timeout
            | StdinReadError::Io(_)
            | StdinReadError::InvalidUtf8
            | StdinReadError::TooLarge,
        ) => {
            return CommandOutcome::err(
                if enforce { 2 } else { 0 },
                "push gate: could not read Git's pre-push updates or common directory. \
                 Run brigade work verify push-gate status and check the repository.",
            );
        }
    };

    let updates = match parse_branch_updates(&stdin_text) {
        Ok(u) => u,
        Err(_) => {
            return CommandOutcome::err(
                if enforce { 2 } else { 0 },
                "push gate: could not read Git's pre-push updates or common directory. \
                 Run brigade work verify push-gate status and check the repository.",
            );
        }
    };
    if updates.is_empty() {
        return CommandOutcome::ok_empty();
    }
    if legacy_enforce {
        stderr_lines.push(ENFORCE_V1_NOTICE.to_string());
    }

    let remaining = deadline.saturating_duration_since(Instant::now());
    let common_dir = match git_with_timeout(
        &target,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
        remaining,
    ) {
        Ok(out) if out.status == 0 => PathBuf::from(out.stdout.trim_end_matches(['\r', '\n'])),
        _ => {
            stderr_lines.push(
                "push gate: could not read Git's pre-push updates or common directory. \
                 Run brigade work verify push-gate status and check the repository."
                    .to_string(),
            );
            return CommandOutcome::err(if enforce { 2 } else { 0 }, stderr_lines.join("\n"));
        }
    };

    let log = log_path(&common_dir);
    let archive_path = resolve_verify_archive_path(&target);
    let request = PushCheckRequest {
        target: target.clone(),
        updates: updates.clone(),
        stdin_text: None,
        ref_name: None,
        details: true,
        timeout_ms: Some(DEFAULT_BUDGET_MS),
        archive_path: Some(archive_path),
    };
    let report = evaluate_push_check(&request);
    for line in &report.diagnostics {
        stderr_lines.push(terminal_text(line));
    }

    let results: Vec<PushRefResult> = if report.input_error.is_some() {
        updates
            .iter()
            .map(|u| PushRefResult {
                ref_name: Some(u.ref_name.clone()),
                status: "indeterminate".to_string(),
                reason: Some("Brigade could not evaluate verification receipts.".to_string()),
                remedy: None,
                details: Some(PushRefDetails {
                    tip: Some(u.tip.clone()),
                    tree: None,
                    reason_code: Some("check_failed".to_string()),
                }),
            })
            .collect()
    } else if report.refs.is_empty() {
        updates
            .iter()
            .map(|u| PushRefResult {
                ref_name: Some(u.ref_name.clone()),
                status: "indeterminate".to_string(),
                reason: Some(TIMEOUT_MESSAGE.to_string()),
                remedy: None,
                details: Some(PushRefDetails {
                    tip: Some(u.tip.clone()),
                    tree: None,
                    reason_code: Some("check_timeout".to_string()),
                }),
            })
            .collect()
    } else {
        report.refs
    };

    let (now_secs, now_nanos) = now_utc_parts();
    let stamp = format_utc_iso_py(now_secs, now_nanos);
    let duration_ms = (started.elapsed().as_secs_f64() * 1000.0).round() as u64;
    let target_str = target.to_string_lossy().to_string();

    let mut rows = Vec::with_capacity(results.len());
    let mut blocked = false;
    for item in &results {
        let verdict = item.status.as_str();
        let ref_name = item.ref_name.as_deref().unwrap_or("");
        let tip = item
            .details
            .as_ref()
            .and_then(|d| d.tip.as_deref())
            .unwrap_or("");
        let tree = item.details.as_ref().and_then(|d| d.tree.as_deref());
        let code = item
            .details
            .as_ref()
            .and_then(|d| d.reason_code.as_deref())
            .unwrap_or("");
        let failed = matches!(code, "check_timeout" | "check_failed");
        let would_block = matches!(verdict, "missing_receipt" | "rejected");
        let refused = enforce && (would_block || verdict == "indeterminate");
        blocked |= refused;

        if !legacy_enforce && (would_block || verdict == "indeterminate") {
            let remedy = match item.remedy.as_deref().filter(|s| !s.is_empty()) {
                Some(r) => r.to_string(),
                None => format!(
                    "brigade work verify push-check --target {} --ref {}",
                    shell_arg(&target_str),
                    shell_arg(tip)
                ),
            };
            let label = format!("push gate: {ref_name} ({verdict})");
            let reason_text = item.reason.as_deref().unwrap_or("");
            if !refused && verdict == "indeterminate" {
                let (command, guidance) = match remedy.split_once('\n') {
                    Some((c, g)) => (c, g),
                    None => (remedy.as_str(), ""),
                };
                let mut advisory = format!("{label} {reason_text}");
                if !guidance.is_empty() {
                    advisory.push(' ');
                    advisory.push_str(guidance);
                }
                let full = format!("{advisory} Run: {command}");
                push_diagnostic(&mut stderr_lines, &[&full], None);
            } else {
                let mut lines: Vec<String> = vec![label];
                if refused || code == MASKED_PASS || code == AMBIGUOUS_INVOCATION {
                    lines.push(reason_text.to_string());
                }
                if refused && remedy.starts_with("brigade work verify run ") {
                    lines.push(format!(
                        "Verify commit {tip} in this worktree, then retry the push."
                    ));
                }
                let line_refs: Vec<&str> = lines.iter().map(String::as_str).collect();
                push_diagnostic(&mut stderr_lines, &line_refs, Some(&remedy));
            }
        }

        let result_str = if failed { "gate_error" } else { verdict };
        let reason_str = if legacy_enforce {
            "hook_too_old"
        } else if failed {
            code
        } else {
            reason_for_verdict(verdict)
        };
        let mut row = json!({
            "schema": LOG_SCHEMA,
            "time": stamp,
            "mode": mode,
            "ref": ref_name,
            "tip": tip,
            "tree": tree,
            "result": result_str,
            "reason": reason_str,
            "would_block": would_block,
            "duration_ms": duration_ms,
            "brigade_version": env!("CARGO_PKG_VERSION"),
            "brigade_source_commit": serde_json::Value::Null,
            "brigade_install_source": "rust_cli",
            "worktree": target_str,
        });
        if mode == "enforce" {
            if let Some(obj) = row.as_object_mut() {
                obj.insert("blocked".to_string(), json!(blocked));
            }
        }
        rows.push(row);
    }
    if mode == "enforce" {
        for row in &mut rows {
            if let Some(obj) = row.as_object_mut() {
                obj.insert("blocked".to_string(), json!(blocked));
            }
        }
    }

    if append_rows(&log, &rows).is_err() {
        stderr_lines.push("push gate: could not write the observation log".to_string());
    }

    let stderr = if stderr_lines.is_empty() {
        None
    } else {
        Some(stderr_lines.join("\n"))
    };
    CommandOutcome {
        exit_code: if blocked { 3 } else { 0 },
        stdout: None,
        stderr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_arg_quotes_safe_and_escapes_control() {
        assert_eq!(shell_arg("/tmp/foo/bar"), "/tmp/foo/bar");
        assert_eq!(shell_arg("/tmp/with space"), "'/tmp/with space'");
        assert_eq!(shell_arg("a\nb"), "$'a\\x0ab'");
    }

    #[test]
    fn py_repr_matches_python_string_repr() {
        assert_eq!(py_repr("bogus"), "'bogus'");
        assert_eq!(py_repr("it's"), "\"it's\"");
        assert_eq!(py_repr("a\nb"), "'a\\nb'");
    }
}
