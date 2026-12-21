//! Rust runtime for Claude Code work-loop hook events.
//!
//! All 9 managed events route through `hook_run`:
//! - `SessionStart`: wired target discovery, unwired real-git-checkout init hint,
//!   compaction marker clear, `brigade_work` brief injection, audience-aware
//!   `brigade_memory` recall, and idempotent `briefed` session state persistence.
//! - `UserPromptSubmit`: wired target check, one-shot compaction marker claim &
//!   brief restore, and audience-aware prompt recall via `brigade_memory`.
//! - `PreToolUse` / `PostToolUse` / `PostToolUseFailure`: write-tool
//!   (`Edit`, `Write`, `NotebookEdit`) and confident Bash write observation with
//!   monotonic session-state updates under the held session lock.
//! - `PreCompact`: versioned `pending.json` compaction marker under user cache
//!   with mode `0600` / `0700` dirs and symlink rejection.
//! - `PostModelSwitch`: local model identity update when work mode is active.
//! - `Stop`: `stop_hook_active` handling, work-mode gating (`strict` blocks once,
//!   `observe`/`off` do not block), covering verify-receipt evaluation via
//!   `brigade_verify_engine::work_gate::evaluate_stop`, and unverified-end
//!   recording.
//! - `SessionEnd`: local integrity validation and empty-envelope no-op (no
//!   network presence/heartbeat calls).

use std::io;
#[cfg(not(unix))]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use brigade_memory::fsio::expand_user;
use brigade_memory::pyjson::{self, Style};
use brigade_memory::recall::{
    DEFAULT_RECALL_LIMIT, QuerySource, RecallRequest, RecallStatus, normalize_query,
};
use brigade_verify_engine::work_gate::{
    GatePolicy, PolicyMode, ReceiptView, StopEvalRequest, evaluate_stop,
};
use brigade_verify_engine::work_plan::{planner_env, worktree_tree};
use brigade_work::brief::{BriefArgs, build_brief};
use brigade_work::clock::Timestamp;
use brigade_work::json::shlex_quote;
use brigade_work::workspace::Workspace;
use serde_json::{Map, Value};

use crate::CommandOutcome;
use crate::commands::short_text;
use crate::hooks::compaction::{self, CompactionError};
use crate::hooks::envelope::{
    append_log, block_envelope, degraded_envelope, empty_envelope, integrity_envelope,
    parse_hook_stdin, read_bounded_stdin, render_additional_context, serialize_envelope,
};
use crate::hooks::install::resolve_work_mode;
use crate::hooks::package::{PACKAGE_REF, is_managed_event};
use crate::hooks::paths::{is_operator_home, resolved_path};
use crate::hooks::recall_audience;
use crate::hooks::state::{
    SessionStateError, clear_pending_bash, effective_hook_target, has_pending_write,
    is_unwired_real_git_checkout, mutate_session_state, newest_pending_timestamp,
    patch_session_state_fields, payload_session_id, read_session_state, record_pending_bash,
    resolve_memory_recall_target, resolve_wired_target, session_fingerprint, stamp_pending_write,
    stamp_write_observed,
};
#[cfg(unix)]
use crate::hooks::unix_io::AnchoredDir;
use crate::hooks::write_detect::{
    bash_command, is_confident_bash_write, is_write_tool, payload_tool_use_id,
};

const COMPACT_RESTORE_PREFIX: &str =
    "[Brigade] Context was compacted; the workflow rules below are restored.";
const STOP_POLICY_BUDGET_MS: u64 = 4_000;
const MAX_VERIFY_RECEIPT_BYTES: usize = 1_048_576;
#[cfg(unix)]
const VERIFY_RUNS_COMPONENTS: &[&str] = &[".brigade", "work", "verify-runs"];
const CLAUDE_SESSION_ENV: &str = "BRIGADE_CLAUDE_SESSION";

struct HookDegraded {
    message: String,
    log_target: Option<PathBuf>,
    integrity: bool,
}

impl HookDegraded {
    fn new(message: impl Into<String>, log_target: Option<PathBuf>) -> Self {
        Self {
            message: message.into(),
            log_target,
            integrity: false,
        }
    }

    fn integrity(message: impl Into<String>, log_target: Option<PathBuf>) -> Self {
        Self {
            message: message.into(),
            log_target,
            integrity: true,
        }
    }

    fn from_state_error(err: SessionStateError, context: &str, target: &Path) -> Self {
        match err {
            SessionStateError::Integrity(msg) => {
                Self::integrity(format!("{context}: {msg}"), Some(target.to_path_buf()))
            }
            SessionStateError::Io(msg) => {
                Self::new(format!("{context}: {msg}"), Some(target.to_path_buf()))
            }
        }
    }

    fn from_compaction_error(err: CompactionError, context: &str, target: &Path) -> Self {
        match err {
            CompactionError::Integrity(msg) => {
                Self::integrity(format!("{context}: {msg}"), Some(target.to_path_buf()))
            }
            CompactionError::Io(msg) => {
                Self::new(format!("{context}: {msg}"), Some(target.to_path_buf()))
            }
        }
    }
}

/// True for all managed Claude work-loop events ported to Rust.
pub fn is_ported_event(event: &str) -> bool {
    is_managed_event(event)
}

/// Dispatch `brigade-hook` / `brigade work hook-run`.
pub fn hook_run(event: &str, package: &str, target: Option<&Path>) -> CommandOutcome {
    let mut stdin = io::stdin().lock();
    hook_run_with_reader(event, package, target, &mut stdin)
}

/// Testable entry point accepting an arbitrary stdin reader.
pub fn hook_run_with_reader<R: io::Read>(
    event: &str,
    package: &str,
    target: Option<&Path>,
    reader: &mut R,
) -> CommandOutcome {
    if !is_managed_event(event) {
        return CommandOutcome::err(
            2,
            format!("brigade work hook-run: error: invalid hook event: {event}"),
        );
    }
    if !is_ported_event(event) {
        return CommandOutcome::not_ported("work hook-run");
    }
    if package != PACKAGE_REF {
        // Python `hook_run` returns 0 before emitting anything on mismatch.
        return CommandOutcome {
            exit_code: 0,
            stdout: None,
            stderr: None,
        };
    }

    let pin_log_target = best_effort_log_target(target, None);
    let raw = match read_bounded_stdin(reader) {
        Ok(bytes) => bytes,
        Err(msg) => return fail_open(event, pin_log_target.as_deref(), &msg),
    };
    let payload = match parse_hook_stdin(&raw) {
        Ok(map) => map,
        Err(msg) => return fail_open(event, pin_log_target.as_deref(), &msg),
    };

    let result = match event {
        "SessionStart" => handle_session_start(&payload, target),
        "PostModelSwitch" => handle_post_model_switch(&payload, target),
        "UserPromptSubmit" => handle_user_prompt_submit(&payload, target),
        "PreToolUse" => handle_pre_tool_use(&payload, target),
        "PostToolUse" => handle_post_tool_use(&payload, target),
        "PostToolUseFailure" => handle_post_tool_use_failure(&payload, target),
        "PreCompact" => handle_pre_compact(&payload, target),
        "Stop" => handle_stop(&payload, target),
        "SessionEnd" => handle_session_end(&payload, target),
        _ => return CommandOutcome::not_ported("work hook-run"),
    };

    match result {
        Ok(Some(envelope)) => emit_ok_envelope(&envelope),
        Ok(None) => emit_ok_envelope(&empty_envelope(event)),
        Err(degraded) => {
            if degraded.integrity {
                let stop_hook_active = payload.get("stop_hook_active") == Some(&Value::Bool(true));
                return emit_ok_envelope(&integrity_envelope(event, stop_hook_active));
            }
            let log_target = degraded
                .log_target
                .or_else(|| best_effort_log_target(target, Some(&payload)));
            fail_open(event, log_target.as_deref(), &degraded.message)
        }
    }
}

fn emit_ok_envelope(payload: &Value) -> CommandOutcome {
    CommandOutcome {
        exit_code: 0,
        stdout: Some(serialize_envelope(payload)),
        stderr: None,
    }
}

fn fail_open(event: &str, log_target: Option<&Path>, detail: &str) -> CommandOutcome {
    if let Some(target) = log_target {
        append_log(target, &format!("{event}: degraded: {detail}"));
    }
    emit_ok_envelope(&degraded_envelope(event))
}

fn best_effort_log_target(
    pin: Option<&Path>,
    payload: Option<&Map<String, Value>>,
) -> Option<PathBuf> {
    if let Some(p) = payload {
        if let Some(wired) = effective_hook_target(p, pin) {
            return Some(wired);
        }
    }
    if let Some(p) = pin {
        if let Some(resolved) = resolved_path(p) {
            if let Some(wired) = resolve_wired_target(&resolved.to_string_lossy(), Some("claude")) {
                if !is_operator_home(&wired) {
                    return Some(wired);
                }
            }
        }
    }
    None
}

fn payload_cwd(payload: &Map<String, Value>, fallback: &Path) -> PathBuf {
    payload
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| resolved_path(Path::new(s)))
        .unwrap_or_else(|| fallback.to_path_buf())
}

fn render_work_brief(target: &Path) -> Result<String, String> {
    let workspace =
        Workspace::open(target).map_err(|err| format!("open workspace failed: {err}"))?;
    let brief = build_brief(&workspace, &BriefArgs::default())
        .map_err(|err| format!("brief failed: {err}"))?;
    let mut lines = vec![
        format!("work brief: {}", brief.target),
        format!("tasks_path: {}", brief.tasks_path),
        format!("pending: {}", brief.pending_tasks.len()),
        format!("ready: {}", brief.ready_tasks.len()),
        format!("active_claims: {}", brief.active_claims.len()),
        format!("stale_claims: {}", brief.stale_claims.len()),
        format!("next_source: {}", brief.next_source.as_str()),
    ];
    if let Some(task_id) = &brief.next_task_id {
        lines.push(format!("task_id: {}", task_id.py_str()));
    }
    lines.push(format!("next: {}", short_text(&brief.next, 120)));
    lines.push(format!("suggested_command: {}", brief.suggested_command));
    Ok(lines.join("\n"))
}

fn split_nonempty_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim_end)
        .filter(|line| !line.trim().is_empty())
        .map(str::to_string)
        .collect()
}

/// Run audience-aware local memory recall via `brigade_memory::recall::recall_cards`.
///
/// Fails closed for `connector` audience (or whenever the local marker / env
/// refuses `local`) because the full `memory_content_scan` egress scanner is
/// not linked into `brigade-cli`.
fn run_audience_aware_recall(wired_target: &Path, cwd: &Path, prompt: Option<&str>) -> String {
    if recall_audience::audience() != recall_audience::LOCAL {
        return String::new();
    }
    let Some(recall_target) = resolve_memory_recall_target(wired_target) else {
        return String::new();
    };
    if !recall_target.exists() {
        return String::new();
    }
    let (query, query_source) = match prompt {
        Some(p) => {
            if normalize_query(p).is_empty() {
                return String::new();
            }
            (Some(p), QuerySource::Prompt)
        }
        None => (None, QuerySource::Cwd),
    };
    let req = RecallRequest {
        target: &recall_target,
        cwd,
        limit: DEFAULT_RECALL_LIMIT,
        query,
        query_source,
        exclude: &[],
    };
    let payload = brigade_memory::recall::recall_cards(&req);
    if payload.status != RecallStatus::Ok || payload.matches.is_empty() {
        return String::new();
    }
    payload.to_text()
}

fn handle_unwired_init_hint(payload: &Map<String, Value>) -> Result<Option<Value>, HookDegraded> {
    let Some(raw_cwd) = payload
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let cwd_path = Path::new(raw_cwd);
    if !is_unwired_real_git_checkout(cwd_path) {
        return Ok(None);
    }
    let resolved = resolved_path(cwd_path).unwrap_or_else(|| cwd_path.to_path_buf());
    let command = format!(
        "brigade init --target {} --depth repo --harnesses claude --owner claude --git-exclude",
        shlex_quote(&resolved.to_string_lossy())
    );
    let session_id = payload_session_id(payload).unwrap_or("unwired");
    let records = vec![
        format!(
            "This git repository is not Brigade-wired. Configure it before real work so verification and memory are captured: {command}"
        ),
        "Then start with: brigade work brief --target .".to_string(),
    ];
    let env = render_additional_context("SessionStart", &records, None, session_id)
        .map_err(|msg| HookDegraded::new(msg, None))?;
    Ok(Some(env))
}

fn handle_session_start(
    payload: &Map<String, Value>,
    pin: Option<&Path>,
) -> Result<Option<Value>, HookDegraded> {
    let Some(target) = effective_hook_target(payload, pin) else {
        if pin.is_none() {
            return handle_unwired_init_hint(payload);
        }
        return Ok(None);
    };
    let Some(session_id) = payload_session_id(payload) else {
        return Ok(None);
    };

    let state = patch_session_state_fields(&target, session_id, &[]).map_err(|err| {
        HookDegraded::from_state_error(err, "session state normalization failed", &target)
    })?;
    // True starts and compact restarts both clear any leftover marker so
    // UserPromptSubmit does not double-inject.
    compaction::clear_markers(session_id, &target);
    let source = payload.get("source").and_then(Value::as_str);

    if source != Some("compact") && state.get("briefed") == Some(&Value::Bool(true)) {
        return Ok(None);
    }

    let brief_text =
        render_work_brief(&target).map_err(|msg| HookDegraded::new(msg, Some(target.clone())))?;
    let cwd = payload_cwd(payload, &target);
    let recall_text = run_audience_aware_recall(&target, &cwd, None);

    let mut records = Vec::new();
    if source == Some("compact") {
        records.push(COMPACT_RESTORE_PREFIX.to_string());
    }
    records.extend(split_nonempty_lines(&brief_text));
    if !recall_text.trim().is_empty() {
        records.extend(split_nonempty_lines(&recall_text));
    }

    // Persist the full injection copy before marking the session briefed so a
    // failed injection write cannot leave later SessionStart calls silent.
    let env = render_additional_context("SessionStart", &records, Some(&target), session_id)
        .map_err(|msg| HookDegraded::new(msg, Some(target.clone())))?;
    patch_session_state_fields(&target, session_id, &[("briefed", Value::Bool(true))]).map_err(
        |err| HookDegraded::from_state_error(err, "session state write failed", &target),
    )?;
    Ok(Some(env))
}

fn handle_user_prompt_submit(
    payload: &Map<String, Value>,
    pin: Option<&Path>,
) -> Result<Option<Value>, HookDegraded> {
    let Some(session_id) = payload_session_id(payload) else {
        return Ok(None);
    };
    let Some(target) = effective_hook_target(payload, pin) else {
        return Ok(None);
    };

    if let Some(claim) = compaction::try_claim(session_id, &target).map_err(|err| {
        HookDegraded::from_compaction_error(err, "compaction marker claim failed", &target)
    })? {
        let restore_result = (|| -> Result<Value, HookDegraded> {
            let brief_text = render_work_brief(&target)
                .map_err(|msg| HookDegraded::new(msg, Some(target.clone())))?;
            let mut records = vec![COMPACT_RESTORE_PREFIX.to_string()];
            records.extend(split_nonempty_lines(&brief_text));
            render_additional_context("UserPromptSubmit", &records, Some(&target), session_id)
                .map_err(|msg| HookDegraded::new(msg, Some(target.clone())))
        })();
        match restore_result {
            Ok(env) => {
                compaction::complete_claim(&claim);
                return Ok(Some(env));
            }
            Err(err) => {
                compaction::release_claim(&claim);
                return Err(err);
            }
        }
    }

    let Some(prompt) = payload
        .get("prompt")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    else {
        return Ok(None);
    };

    let cwd = payload_cwd(payload, &target);
    let recall_text = run_audience_aware_recall(&target, &cwd, Some(prompt));
    let records = split_nonempty_lines(&recall_text);
    if records.is_empty() {
        return Ok(None);
    }

    let env = render_additional_context("UserPromptSubmit", &records, Some(&target), session_id)
        .map_err(|msg| HookDegraded::new(msg, Some(target.clone())))?;
    Ok(Some(env))
}

fn handle_pre_tool_use(
    payload: &Map<String, Value>,
    pin: Option<&Path>,
) -> Result<Option<Value>, HookDegraded> {
    let Some(target) = effective_hook_target(payload, pin) else {
        return Ok(None);
    };
    let Some(session_id) = payload_session_id(payload) else {
        return Ok(None);
    };
    let Some(tool_name) = payload.get("tool_name").and_then(Value::as_str) else {
        return Ok(None);
    };

    if is_write_tool(tool_name) {
        let now = Timestamp::now();
        mutate_session_state(&target, session_id, |state| {
            stamp_pending_write(state, now);
        })
        .map_err(|err| {
            HookDegraded::from_state_error(err, "session state write failed", &target)
        })?;
        return Ok(None);
    }

    if tool_name == "Bash" {
        if let Some(cmd) = bash_command(payload) {
            let cwd = payload_cwd(payload, &target);
            if is_confident_bash_write(cmd, &cwd, &target) {
                let now = Timestamp::now();
                let tool_use_id = payload_tool_use_id(payload);
                mutate_session_state(&target, session_id, |state| {
                    record_pending_bash(state, tool_use_id, now);
                })
                .map_err(|err| {
                    HookDegraded::from_state_error(err, "session state write failed", &target)
                })?;
            }
        }
    }

    Ok(None)
}

fn handle_post_tool_use(
    payload: &Map<String, Value>,
    pin: Option<&Path>,
) -> Result<Option<Value>, HookDegraded> {
    let Some(target) = effective_hook_target(payload, pin) else {
        return Ok(None);
    };
    let Some(session_id) = payload_session_id(payload) else {
        return Ok(None);
    };
    let Some(tool_name) = payload.get("tool_name").and_then(Value::as_str) else {
        return Ok(None);
    };

    if is_write_tool(tool_name) {
        let now = Timestamp::now();
        mutate_session_state(&target, session_id, |state| {
            stamp_write_observed(state, now);
            if !has_pending_write(state) {
                state.remove("pending_write_at");
            }
        })
        .map_err(|err| {
            HookDegraded::from_state_error(err, "session state write failed", &target)
        })?;
        return Ok(None);
    }

    if tool_name == "Bash" {
        let cwd = payload_cwd(payload, &target);
        let confident =
            bash_command(payload).is_some_and(|cmd| is_confident_bash_write(cmd, &cwd, &target));
        let tool_use_id = payload_tool_use_id(payload);
        if confident {
            let now = Timestamp::now();
            mutate_session_state(&target, session_id, |state| {
                clear_pending_bash(state, tool_use_id);
                stamp_write_observed(state, now);
            })
            .map_err(|err| {
                HookDegraded::from_state_error(err, "session state write failed", &target)
            })?;
        } else {
            let existing = read_session_state(&target, session_id).map_err(|err| {
                HookDegraded::from_state_error(err, "session state read failed", &target)
            })?;
            if existing.as_ref().is_some_and(has_pending_write) {
                let now = Timestamp::now();
                mutate_session_state(&target, session_id, |state| {
                    if clear_pending_bash(state, tool_use_id) {
                        stamp_write_observed(state, now);
                    }
                })
                .map_err(|err| {
                    HookDegraded::from_state_error(err, "session state write failed", &target)
                })?;
            }
        }
    }

    Ok(None)
}

fn handle_post_tool_use_failure(
    payload: &Map<String, Value>,
    pin: Option<&Path>,
) -> Result<Option<Value>, HookDegraded> {
    let Some(target) = effective_hook_target(payload, pin) else {
        return Ok(None);
    };
    let Some(session_id) = payload_session_id(payload) else {
        return Ok(None);
    };
    let Some(tool_name) = payload.get("tool_name").and_then(Value::as_str) else {
        return Ok(None);
    };

    if tool_name == "Bash" {
        let cwd = payload_cwd(payload, &target);
        let confident =
            bash_command(payload).is_some_and(|cmd| is_confident_bash_write(cmd, &cwd, &target));
        let tool_use_id = payload_tool_use_id(payload);
        if confident {
            let now = Timestamp::now();
            mutate_session_state(&target, session_id, |state| {
                clear_pending_bash(state, tool_use_id);
                stamp_write_observed(state, now);
            })
            .map_err(|err| {
                HookDegraded::from_state_error(err, "session state write failed", &target)
            })?;
        } else {
            let existing = read_session_state(&target, session_id).map_err(|err| {
                HookDegraded::from_state_error(err, "session state read failed", &target)
            })?;
            if existing.as_ref().is_some_and(has_pending_write) {
                let now = Timestamp::now();
                mutate_session_state(&target, session_id, |state| {
                    if clear_pending_bash(state, tool_use_id) {
                        stamp_write_observed(state, now);
                    }
                })
                .map_err(|err| {
                    HookDegraded::from_state_error(err, "session state write failed", &target)
                })?;
            }
        }
        return Ok(None);
    }

    if is_write_tool(tool_name) {
        let existing = read_session_state(&target, session_id).map_err(|err| {
            HookDegraded::from_state_error(err, "session state read failed", &target)
        })?;
        if existing
            .as_ref()
            .is_some_and(|state| state.contains_key("pending_write_at"))
        {
            mutate_session_state(&target, session_id, |state| {
                if !has_pending_write(state) {
                    state.remove("pending_write_at");
                }
            })
            .map_err(|err| {
                HookDegraded::from_state_error(err, "session state write failed", &target)
            })?;
        }
    }

    Ok(None)
}

fn handle_pre_compact(
    payload: &Map<String, Value>,
    pin: Option<&Path>,
) -> Result<Option<Value>, HookDegraded> {
    let Some(session_id) = payload_session_id(payload) else {
        return Ok(None);
    };
    let Some(target) = effective_hook_target(payload, pin) else {
        return Ok(None);
    };
    let detail = payload
        .get("trigger")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    compaction::write_pending(session_id, &target, "PreCompact", detail).map_err(|err| {
        HookDegraded::from_compaction_error(err, "compaction marker write failed", &target)
    })?;
    Ok(None)
}

fn map_model_identity(raw: &str) -> String {
    let mut model = raw.to_ascii_lowercase();
    if let Some(open) = model.rfind('[') {
        if model.ends_with(']') {
            let inner = &model[open + 1..model.len() - 1];
            if !inner.is_empty()
                && inner.len() <= 8
                && inner
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            {
                model.truncate(open);
            }
        }
    }
    let families = [
        "claude-",
        "gpt-",
        "gemini-",
        "kimi-",
        "glm-",
        "composer-",
        "muse-",
    ];
    let valid = (3..=48).contains(&model.len())
        && model
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        && families.iter().any(|prefix| model.starts_with(prefix));
    if valid { model } else { "unknown".to_string() }
}

fn handle_post_model_switch(
    payload: &Map<String, Value>,
    pin: Option<&Path>,
) -> Result<Option<Value>, HookDegraded> {
    let Some(target) = effective_hook_target(payload, pin) else {
        return Ok(None);
    };
    let Some(session_id) = payload_session_id(payload) else {
        return Ok(None);
    };
    if resolve_work_mode(&target) == "off" {
        return Ok(None);
    }
    if let Some(raw_model) = payload.get("to_model").and_then(Value::as_str) {
        let model = map_model_identity(raw_model);
        patch_session_state_fields(
            &target,
            session_id,
            &[
                ("model", Value::String(model)),
                (
                    "model_source",
                    Value::String("hook-model-switch".to_string()),
                ),
            ],
        )
        .map_err(|err| {
            HookDegraded::from_state_error(err, "session state write failed", &target)
        })?;
    }
    Ok(None)
}

fn handle_session_end(
    payload: &Map<String, Value>,
    pin: Option<&Path>,
) -> Result<Option<Value>, HookDegraded> {
    let Some(target) = effective_hook_target(payload, pin) else {
        return Ok(None);
    };
    let Some(session_id) = payload_session_id(payload) else {
        return Ok(None);
    };
    // Validate session-state directory integrity without creating new state or
    // making network presence/heartbeat calls.
    read_session_state(&target, session_id).map_err(|err| {
        HookDegraded::from_state_error(err, "session state integrity check failed", &target)
    })?;
    Ok(None)
}

fn receipt_target_matches(value: &Value, target: &Path) -> bool {
    let Some(raw) = value.get("target").and_then(Value::as_str) else {
        return false;
    };
    let expanded = expand_user(Path::new(raw));
    resolved_path(&expanded).is_some_and(|path| path == target)
}

fn push_receipt(receipts: &mut Vec<(Option<Timestamp>, ReceiptView)>, value: Value, target: &Path) {
    if !receipt_target_matches(&value, target) {
        return;
    }
    let Ok(view) = serde_json::from_value::<ReceiptView>(value) else {
        return;
    };
    let sort_key = view
        .completed_at
        .as_deref()
        .and_then(Timestamp::parse_iso)
        .or_else(|| view.started_at.as_deref().and_then(Timestamp::parse_iso));
    receipts.push((sort_key, view));
}

#[cfg(unix)]
fn load_verify_receipts(target: &Path) -> Vec<ReceiptView> {
    let Ok(Some(root)) = AnchoredDir::open_chain(target, VERIFY_RUNS_COMPONENTS) else {
        return Vec::new();
    };
    let Ok(names) = root.child_names(usize::MAX) else {
        return Vec::new();
    };
    let mut receipts: Vec<(Option<Timestamp>, ReceiptView)> = Vec::new();
    for name_os in names {
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let mut components: Vec<&str> = VERIFY_RUNS_COMPONENTS.to_vec();
        components.push(name);
        let Ok(Some(run_dir)) = AnchoredDir::open_chain(target, &components) else {
            continue;
        };
        let Ok(Some(bytes)) =
            run_dir.read_regular("receipt.json", MAX_VERIFY_RECEIPT_BYTES.saturating_add(1))
        else {
            continue;
        };
        if bytes.len() > MAX_VERIFY_RECEIPT_BYTES {
            continue;
        }
        let Ok(raw) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(raw) else {
            continue;
        };
        push_receipt(&mut receipts, value, target);
    }
    receipts.sort_by_key(|a| std::cmp::Reverse(a.0));
    receipts.into_iter().map(|(_, view)| view).collect()
}

#[cfg(not(unix))]
fn load_verify_receipts(target: &Path) -> Vec<ReceiptView> {
    use std::fs;
    let root = target.join(".brigade").join("work").join("verify-runs");
    let Ok(meta) = fs::symlink_metadata(&root) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut receipts: Vec<(Option<Timestamp>, ReceiptView)> = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        let Ok(dir_meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            continue;
        }
        let receipt_path = dir.join("receipt.json");
        let Ok(meta) = fs::symlink_metadata(&receipt_path) else {
            continue;
        };
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.len() > MAX_VERIFY_RECEIPT_BYTES as u64
        {
            continue;
        }
        let Ok(mut file) = fs::File::open(&receipt_path) else {
            continue;
        };
        let Ok(opened) = file.metadata() else {
            continue;
        };
        if !opened.is_file() || opened.len() > MAX_VERIFY_RECEIPT_BYTES as u64 {
            continue;
        }
        let mut bytes = Vec::new();
        if std::io::Read::take(&mut file, MAX_VERIFY_RECEIPT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .is_err()
            || bytes.len() > MAX_VERIFY_RECEIPT_BYTES
        {
            continue;
        }
        let Ok(raw) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(raw) else {
            continue;
        };
        push_receipt(&mut receipts, value, target);
    }
    receipts.sort_by_key(|a| std::cmp::Reverse(a.0));
    receipts.into_iter().map(|(_, view)| view).collect()
}

fn live_tree_fingerprint(target: &Path) -> Option<String> {
    let env = planner_env();
    let deadline = Some(Instant::now() + Duration::from_millis(1_000));
    worktree_tree(target, &env, deadline)
        .ok()
        .map(|(tree, _head)| tree)
}

fn verify_replacement_command(target: &Path, default_command: &Value, fingerprint: &str) -> String {
    let target_arg = shlex_quote(&target.to_string_lossy());
    let fp_arg = shlex_quote(fingerprint);
    let (option, value) = match default_command {
        Value::String(cmd) if !cmd.trim().is_empty() => ("--command", cmd.clone()),
        Value::Array(items) if !items.is_empty() => (
            "--argv-json",
            pyjson::dumps(&Value::Array(items.clone()), Style::Default),
        ),
        _ => ("--command", "<check>".to_string()),
    };
    let val_arg = shlex_quote(&value);
    // `--capture auto` is intentionally omitted until Rust `work verify run`
    // supports `--capture`; documented as a residual in engines/brigade/README.md.
    format!(
        "{CLAUDE_SESSION_ENV}={fp_arg} brigade work verify run --target {target_arg} {option} {val_arg}"
    )
}

fn command_span(command: &str) -> String {
    let mut longest = 0usize;
    let mut current = 0usize;
    for ch in command.chars() {
        if ch == '`' {
            current += 1;
            longest = longest.max(current);
        } else {
            current = 0;
        }
    }
    let fence = "`".repeat(longest + 1);
    if command.starts_with('`')
        || command.ends_with('`')
        || (command.starts_with(' ') && command.ends_with(' '))
    {
        format!("{fence} {command} {fence}")
    } else {
        format!("{fence}{command}{fence}")
    }
}

fn fallback_stop_guidance(display_target: &str, policy: &GatePolicy, replacement: &str) -> String {
    if policy.mode == PolicyMode::Unresolved {
        return format!("{display_target}: {}", policy.policy_error());
    }
    if policy.needs_plan_coverage && policy.fallback_source.is_some() {
        return format!("{display_target}: The required-test plan needs a resolved Git base.");
    }
    let mut msg = format!(
        "{display_target}: run {} in a POSIX shell.",
        command_span(replacement)
    );
    if policy.mode == PolicyMode::AuditOnly {
        msg.push_str("\n  This repository declares no required check.");
    }
    msg
}

fn has_nonempty_str(state: &Map<String, Value>, key: &str) -> bool {
    state
        .get(key)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

fn handle_stop(
    payload: &Map<String, Value>,
    pin: Option<&Path>,
) -> Result<Option<Value>, HookDegraded> {
    let Some(target) = effective_hook_target(payload, pin) else {
        return Ok(None);
    };
    let Some(session_id) = payload_session_id(payload) else {
        return Ok(None);
    };

    let mode = resolve_work_mode(&target);
    if mode != "strict" {
        // `observe` and `off` never block closeout at Stop; keep session state untouched.
        return Ok(None);
    }
    if payload.get("stop_hook_active") == Some(&Value::Bool(true)) {
        return Ok(None);
    }

    let state = patch_session_state_fields(&target, session_id, &[]).map_err(|err| {
        HookDegraded::from_state_error(err, "session state normalization failed", &target)
    })?;

    let write_observed =
        state.get("write_observed") == Some(&Value::Bool(true)) || has_pending_write(&state);
    if !write_observed {
        return Ok(None);
    }

    let fingerprint = state
        .get("session_fingerprint")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| session_fingerprint(session_id));

    let base_threshold = ["last_verification_write_at", "last_write_at", "started_at"]
        .iter()
        .find_map(|key| {
            state
                .get(*key)
                .and_then(Value::as_str)
                .and_then(Timestamp::parse_iso)
        });
    let pending_threshold = newest_pending_timestamp(&state);
    let receipt_threshold = match (base_threshold, pending_threshold) {
        (Some(a), Some(b)) => Some(if b > a { b } else { a }.isoformat()),
        (Some(a), None) => Some(a.isoformat()),
        (None, Some(b)) => Some(b.isoformat()),
        (None, None) => None,
    };

    let audited_tree = live_tree_fingerprint(&target);
    let mut receipts = load_verify_receipts(&target);
    if let Some(tree) = audited_tree.as_deref() {
        receipts.retain(|view| view.tree_fingerprint.as_deref() == Some(tree));
    }

    let display_target = target.display().to_string();
    let started = Instant::now();
    let request = StopEvalRequest {
        root: target.clone(),
        display_target: Some(display_target.clone()),
        policy: None,
        current_tree: Some(audited_tree.clone()),
        started_at: receipt_threshold.clone(),
        session_fingerprint: Some(fingerprint.clone()),
        receipts,
        timeout_ms: Some(STOP_POLICY_BUDGET_MS),
        prior_last_ineligible: None,
        replacement: None,
        since: receipt_threshold.clone(),
    };
    let report = evaluate_stop(&request);

    if report.timed_out {
        return Ok(None);
    }

    if report.matched_index.is_some() {
        mutate_session_state(&target, session_id, |state| {
            state.remove("stop_blocked_at");
            state.remove("ended_unverified");
        })
        .map_err(|err| {
            HookDegraded::from_state_error(err, "session state write failed", &target)
        })?;
        return Ok(None);
    }

    let already_blocked = has_nonempty_str(&state, "stop_blocked_at");
    if already_blocked {
        if !has_nonempty_str(&state, "ended_unverified") {
            patch_session_state_fields(
                &target,
                session_id,
                &[(
                    "ended_unverified",
                    Value::String(Timestamp::now().isoformat()),
                )],
            )
            .map_err(|err| {
                HookDegraded::from_state_error(err, "session state write failed", &target)
            })?;
        }
        return Ok(None);
    }

    patch_session_state_fields(
        &target,
        session_id,
        &[(
            "stop_blocked_at",
            Value::String(Timestamp::now().isoformat()),
        )],
    )
    .map_err(|err| HookDegraded::from_state_error(err, "session state write failed", &target))?;

    let replacement = verify_replacement_command(&target, &report.command, &fingerprint);
    let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
    let remaining_ms = STOP_POLICY_BUDGET_MS.saturating_sub(elapsed_ms);
    // A cached-policy follow-up with no receipts is cheap; it still computes
    // block_guidance with prior_last_ineligible and since, even at zero budget.
    let followup = StopEvalRequest {
        root: target.clone(),
        display_target: Some(display_target.clone()),
        policy: Some(report.policy.clone()),
        current_tree: Some(audited_tree.clone()),
        started_at: None,
        session_fingerprint: None,
        receipts: Vec::new(),
        timeout_ms: Some(remaining_ms),
        prior_last_ineligible: report.last_ineligible.clone(),
        replacement: Some(replacement.clone()),
        since: receipt_threshold.clone(),
    };
    let followup_report = evaluate_stop(&followup);
    let guidance = followup_report
        .block_guidance
        .unwrap_or_else(|| fallback_stop_guidance(&display_target, &report.policy, &replacement));
    let mut lines = vec![guidance];
    if let Some(notice) = report.notice {
        lines.push(notice);
    }
    Ok(Some(block_envelope(&lines.join("\n"))))
}
