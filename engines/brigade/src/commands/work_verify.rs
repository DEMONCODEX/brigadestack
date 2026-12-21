//! `brigade work verify` CLI wiring over `brigade-verify-engine`.
//!
//! Implemented subcommands: `required`, `run` (direct `--command` / `--argv-json`),
//! `runs`, `show`, and `push-check`. All other `work verify` subcommands (`plan`,
//! `ci`, `push-gate`, ...) and unported `run` flags stay on the explicit
//! `NotPorted` path (exit 3).

use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use brigade_verify_engine::work_plan::PLANNER_TIMEOUT_SECS;
use brigade_verify_engine::work_push::{DEFAULT_BUDGET_MS, INPUT_BYTES};
use brigade_verify_engine::{
    PYTEST_OPTION_GUIDANCE, PushCheckRequest, PushRefResult, RequiredPlanOptions,
    RequiredPlanPayload, evaluate_push_check, plan_required, terminal_text,
};
use brigade_work::json::shlex_quote;
use clap::{Args, Subcommand};

use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::CommandOutcome;
use crate::commands::work_verify_ci::{WorkVerifyCiArgs, run_verify_ci};
use crate::commands::work_verify_push_gate::{
    WorkVerifyPushGateArgs, dispatch as dispatch_push_gate,
};
use crate::commands::work_verify_run::{WorkVerifyRunArgs, run_verify_run};
use crate::commands::{expand_user, json_pretty, not_ported_subcommand, short_text};

const MAX_HINT_CHARS: usize = 4000;
const VERIFY_SHOW_SUMMARY_LIMIT: usize = 140;
const DEFAULT_VERIFY_ARCHIVE_DIR: &str = ".brigade/work/verify-archive";
pub(super) const TIMEOUT_MESSAGE: &str = "The push check reached its two-second time limit.";

#[derive(Debug, Args)]
pub struct WorkVerifyArgs {
    #[command(subcommand)]
    pub command: WorkVerifyCommand,
}

#[derive(Debug, Subcommand)]
pub enum WorkVerifyCommand {
    /// Plan the tests required by the current diff.
    Required(WorkVerifyRequiredArgs),
    /// Run local verification commands and write a receipt.
    Run(WorkVerifyRunArgs),
    /// List local work verification receipts.
    Runs(WorkVerifyRunsArgs),
    /// Show one local work verification receipt.
    Show(WorkVerifyShowArgs),
    /// Record a GitHub CI check for the current HEAD.
    Ci(WorkVerifyCiArgs),
    /// Check local verification receipts for pushed branch tips.
    #[command(name = "push-check")]
    PushCheck(WorkVerifyPushCheckArgs),
    /// Manage the pre-push verification gate.
    #[command(name = "push-gate")]
    PushGate(WorkVerifyPushGateArgs),
    /// Unported `work verify` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct WorkVerifyRequiredArgs {
    /// Repository to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Plan against the current Git tree.
    #[arg(long)]
    pub worktree: bool,
}

#[derive(Debug, Args)]
pub struct WorkVerifyRunsArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Maximum runs to list.
    #[arg(long, default_value_t = 20, allow_hyphen_values = true)]
    pub limit: i64,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct WorkVerifyShowArgs {
    /// Run id, unique prefix, or latest.
    pub run_id: String,
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct WorkVerifyPushCheckArgs {
    /// Repository to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Check a local ref instead of reading pre-push lines.
    #[arg(long = "ref")]
    pub ref_name: Option<String>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn dispatch(args: &WorkVerifyArgs) -> CommandOutcome {
    match &args.command {
        WorkVerifyCommand::Required(a) => run_required(a),
        WorkVerifyCommand::Run(a) => run_verify_run(a),
        WorkVerifyCommand::Runs(a) => run_runs(a),
        WorkVerifyCommand::Show(a) => run_show(a),
        WorkVerifyCommand::Ci(a) => run_verify_ci(a),
        WorkVerifyCommand::PushCheck(a) => run_push_check(a),
        WorkVerifyCommand::PushGate(a) => dispatch_push_gate(a),
        WorkVerifyCommand::Unported(rest) => not_ported_subcommand("work verify", rest),
    }
}

fn absolutize_path(target: &Path) -> PathBuf {
    let expanded = expand_user(target);
    if expanded.is_absolute() {
        expanded
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(&expanded))
            .unwrap_or(expanded)
    }
}

pub(super) fn resolve_existing_dir(target: &Path) -> Result<PathBuf, PathBuf> {
    let resolved = brigade_memory::fsio::resolve(&expand_user(target));
    if !resolved.is_dir() {
        return Err(resolved);
    }
    Ok(resolved)
}

fn render_required_human(payload: &RequiredPlanPayload) -> String {
    let mut lines = Vec::new();
    match payload.mode.as_str() {
        "selective" => {
            let command = payload
                .run_argv
                .iter()
                .map(|arg| shlex_quote(arg))
                .collect::<Vec<_>>()
                .join(" ");
            if command.chars().count() > MAX_HINT_CHARS {
                if let Some(record) = payload.record_path.as_deref().filter(|s| !s.is_empty()) {
                    lines.push(format!("The full command is long. See it in {record}."));
                } else {
                    lines.push("The full command is long.".to_string());
                }
            } else {
                lines.push(command);
                let shell = if cfg!(windows) { "Git Bash" } else { "Bash" };
                lines.push(format!("Run from the repository root in {shell}."));
                lines.push(PYTEST_OPTION_GUIDANCE.to_string());
            }
        }
        "full" => {
            let head = payload.head_sha.as_deref().unwrap_or("None");
            lines.push(format!(
                "Required CI on head commit {head} is the check. Do not run the full suite locally."
            ));
        }
        "unconfigured" => {
            let reason = payload.reason.as_deref().unwrap_or("None");
            lines.push(format!(
                "Required-test planning is not configured: {reason}"
            ));
        }
        _ => {
            let reason = payload.reason.as_deref().unwrap_or("None");
            lines.push(format!(
                "Required-test planning failed: {reason}. CI is required."
            ));
        }
    }
    if payload.tree_id.is_some() && !payload.covers_worktree {
        lines.push("Uncommitted changes are not covered by this plan.".to_string());
    }
    if payload.base_source.as_deref() == Some("no_remote") {
        lines.push(
            "The plan was computed from local HEAD because the repository has no remote. It is not an independent check."
                .to_string(),
        );
    }
    lines.join("\n")
}

fn run_required(args: &WorkVerifyRequiredArgs) -> CommandOutcome {
    let resolved = match resolve_existing_dir(&args.target) {
        Ok(dir) => dir,
        Err(bad) => {
            return CommandOutcome::err(
                2,
                format!("error: --target is not a directory: {}", bad.display()),
            );
        }
    };

    let mut options = RequiredPlanOptions::new(&resolved);
    options.worktree = args.worktree;
    options.deadline_secs = if args.worktree {
        Some(PLANNER_TIMEOUT_SECS)
    } else {
        None
    };

    let payload = plan_required(&options);
    let exit_code = u8::try_from(payload.exit_code()).unwrap_or(1);
    let stdout = if args.json {
        match serde_json::to_value(&payload) {
            Ok(val) => json_pretty(&val),
            Err(err) => {
                return CommandOutcome::err(2, format!("error: failed to serialize plan: {err}"));
            }
        }
    } else {
        render_required_human(&payload)
    };

    CommandOutcome {
        exit_code,
        stdout: Some(stdout),
        stderr: None,
    }
}

pub(super) fn verify_runs_root(target: &Path) -> PathBuf {
    target.join(".brigade").join("work").join("verify-runs")
}

fn py_is_truthy(value: &JsonValue) -> bool {
    match value {
        JsonValue::Null => false,
        JsonValue::Bool(b) => *b,
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                i != 0
            } else if let Some(u) = n.as_u64() {
                u != 0
            } else if let Some(f) = n.as_f64() {
                f != 0.0
            } else {
                true
            }
        }
        JsonValue::String(s) => !s.is_empty(),
        JsonValue::Array(items) => !items.is_empty(),
        JsonValue::Object(map) => !map.is_empty(),
    }
}

fn py_str(value: &JsonValue) -> String {
    match value {
        JsonValue::Null => "None".to_string(),
        JsonValue::Bool(true) => "True".to_string(),
        JsonValue::Bool(false) => "False".to_string(),
        JsonValue::Number(n) => {
            if n.is_f64() {
                brigade_memory::pytext::py_float_repr(n.as_f64().unwrap_or(0.0))
            } else {
                n.to_string()
            }
        }
        JsonValue::String(s) => s.clone(),
        JsonValue::Array(_) | JsonValue::Object(_) => brigade_work::json::parse(&value.to_string())
            .map(|parsed| parsed.py_str())
            .unwrap_or_else(|_| value.to_string()),
    }
}

pub(super) fn py_field(map: &JsonMap<String, JsonValue>, key: &str) -> String {
    map.get(key).map_or_else(|| "None".to_string(), py_str)
}

fn receipt_sort_key(map: &JsonMap<String, JsonValue>) -> String {
    if let Some(v) = map.get("started_at").filter(|v| py_is_truthy(v)) {
        return py_str(v);
    }
    if let Some(v) = map.get("run_id").filter(|v| py_is_truthy(v)) {
        return py_str(v);
    }
    String::new()
}

fn receipt_run_id_str(map: &JsonMap<String, JsonValue>) -> String {
    map.get("run_id")
        .filter(|v| py_is_truthy(v))
        .map_or_else(String::new, py_str)
}

fn receipt_commands_len(map: &JsonMap<String, JsonValue>) -> usize {
    match map.get("commands") {
        Some(JsonValue::Array(items)) => items.len(),
        Some(JsonValue::Object(items)) => items.len(),
        Some(JsonValue::String(s)) => s.chars().count(),
        _ => 0,
    }
}

fn verify_identity_fields(map: &JsonMap<String, JsonValue>) -> Option<(&str, &str, &str)> {
    let baseline = map
        .get("baseline_commit")?
        .as_str()
        .filter(|s| !s.is_empty())?;
    let fingerprint = map
        .get("tree_fingerprint")?
        .as_str()
        .filter(|s| !s.is_empty())?;
    let patch_hash = map
        .get("changes_patch_sha256")?
        .as_str()
        .filter(|s| !s.is_empty())?;
    Some((baseline, fingerprint, patch_hash))
}

fn read_verify_receipt(run_dir: &Path) -> Option<JsonMap<String, JsonValue>> {
    let receipt_path = run_dir.join("receipt.json");
    if !receipt_path.is_file() {
        return None;
    }
    let raw = fs::read_to_string(&receipt_path).ok()?;
    let JsonValue::Object(mut data) = serde_json::from_str::<JsonValue>(&raw).ok()? else {
        return None;
    };
    data.entry("path".to_string())
        .or_insert_with(|| JsonValue::String(run_dir.display().to_string()));
    Some(data)
}

pub(super) fn collect_verify_receipts(
    target: &Path,
) -> Result<Vec<JsonMap<String, JsonValue>>, String> {
    let root = verify_runs_root(target);
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let entries =
        fs::read_dir(&root).map_err(|err| format!("failed to read {}: {err}", root.display()))?;
    let mut valid = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("failed to read {}: {err}", root.display()))?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        if let Some(receipt) = read_verify_receipt(&path) {
            valid.push(receipt);
        }
    }
    valid.sort_by_cached_key(|a| std::cmp::Reverse(receipt_sort_key(a)));
    Ok(valid)
}

fn resolve_verify_receipt(
    target: &Path,
    run_id: &str,
) -> Result<JsonMap<String, JsonValue>, (u8, String)> {
    if run_id.is_empty() {
        return Err((2, "verification run id cannot be empty".to_string()));
    }
    let mut receipts = collect_verify_receipts(target).map_err(|err| (1, err))?;
    if run_id == "latest" {
        return if receipts.is_empty() {
            Err((1, "verification run not found: latest".to_string()))
        } else {
            Ok(receipts.remove(0))
        };
    }
    let mut matches: Vec<JsonMap<String, JsonValue>> = receipts
        .into_iter()
        .filter(|run| receipt_run_id_str(run).starts_with(run_id))
        .collect();
    match matches.len() {
        0 => Err((1, format!("verification run not found: {run_id}"))),
        1 => Ok(matches.remove(0)),
        _ => Err((2, format!("verification run id is ambiguous: {run_id}"))),
    }
}

fn run_runs(args: &WorkVerifyRunsArgs) -> CommandOutcome {
    if args.limit < 1 {
        return CommandOutcome::err(2, "error: --limit must be a positive integer");
    }
    let resolved = match resolve_existing_dir(&args.target) {
        Ok(dir) => dir,
        Err(bad) => {
            return CommandOutcome::err(
                2,
                format!("error: --target is not a directory: {}", bad.display()),
            );
        }
    };

    let limit = usize::try_from(args.limit).unwrap_or(usize::MAX);
    let all_runs = match collect_verify_receipts(&resolved) {
        Ok(runs) => runs,
        Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
    };
    let runs: Vec<JsonMap<String, JsonValue>> = all_runs.into_iter().take(limit).collect();
    let runs_root = verify_runs_root(&resolved);

    if args.json {
        let payload = serde_json::json!({
            "target": resolved.display().to_string(),
            "verify_runs_root": runs_root.display().to_string(),
            "runs": runs.into_iter().map(JsonValue::Object).collect::<Vec<_>>(),
        });
        return CommandOutcome::ok(json_pretty(&payload));
    }

    let mut lines = vec![
        format!("work verify runs: {}", resolved.display()),
        format!("verify_runs_root: {}", runs_root.display()),
    ];
    if runs.is_empty() {
        lines.push("runs: none".to_string());
    } else {
        for run in &runs {
            lines.push(format!(
                "- {} [{}] commands={} {}",
                py_field(run, "run_id"),
                py_field(run, "status"),
                receipt_commands_len(run),
                py_field(run, "started_at"),
            ));
        }
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn run_show(args: &WorkVerifyShowArgs) -> CommandOutcome {
    let resolved = match resolve_existing_dir(&args.target) {
        Ok(dir) => dir,
        Err(bad) => {
            return CommandOutcome::err(
                2,
                format!("error: --target is not a directory: {}", bad.display()),
            );
        }
    };

    let run = match resolve_verify_receipt(&resolved, &args.run_id) {
        Ok(run) => run,
        Err((code, msg)) => return CommandOutcome::err(code, format!("error: {msg}")),
    };

    if args.json {
        return CommandOutcome::ok(json_pretty(&JsonValue::Object(run)));
    }

    let mut lines = vec![
        format!("work verify run: {}", py_field(&run, "run_id")),
        format!("status: {}", py_field(&run, "status")),
        format!("target: {}", py_field(&run, "target")),
        format!("started: {}", py_field(&run, "started_at")),
        format!("completed: {}", py_field(&run, "completed_at")),
    ];
    if let Some((baseline, fingerprint, patch_hash)) = verify_identity_fields(&run) {
        lines.push(format!("baseline commit: {baseline}"));
        lines.push(format!("tree fingerprint: {fingerprint}"));
        lines.push(format!("patch hash: {patch_hash}"));
        lines.push(format!(
            "verified tree {fingerprint} = baseline {baseline} + patch {patch_hash}"
        ));
    }
    if let Some(JsonValue::Array(commands)) = run.get("commands") {
        for command in commands {
            if let Some(cmd) = command.as_object() {
                lines.push(format!(
                    "- {} [{}] exit={}",
                    py_field(cmd, "command"),
                    py_field(cmd, "status"),
                    py_field(cmd, "exit_code"),
                ));
                if let Some(stdout_summary) = cmd.get("stdout_summary").filter(|v| py_is_truthy(v))
                {
                    lines.push(format!(
                        "  stdout: {}",
                        short_text(&py_str(stdout_summary), VERIFY_SHOW_SUMMARY_LIMIT)
                    ));
                }
                if let Some(stderr_summary) = cmd.get("stderr_summary").filter(|v| py_is_truthy(v))
                {
                    lines.push(format!(
                        "  stderr: {}",
                        short_text(&py_str(stderr_summary), VERIFY_SHOW_SUMMARY_LIMIT)
                    ));
                }
            }
        }
    }
    CommandOutcome::ok(lines.join("\n"))
}

pub(super) fn resolve_verify_archive_path(target: &Path) -> PathBuf {
    let canonical = target.join(".brigade").join("config.json");
    let legacy = target.join(".solo-mise").join("config.json");
    let cfg_path = if canonical.is_file() {
        canonical
    } else if legacy.is_file() {
        legacy
    } else {
        return target.join(DEFAULT_VERIFY_ARCHIVE_DIR);
    };
    if let Ok(raw) = fs::read_to_string(&cfg_path) {
        // Match Python's utf-8-sig config read (Windows editors may add a BOM).
        let raw = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
            if let Some(dir) = val.get("verify_archive_dir").and_then(|v| v.as_str()) {
                let trimmed = dir.trim();
                if !trimmed.is_empty() {
                    let p = expand_user(Path::new(trimmed));
                    return if p.is_absolute() { p } else { target.join(p) };
                }
            }
        }
    }
    target.join(DEFAULT_VERIFY_ARCHIVE_DIR)
}

pub(super) enum StdinReadError {
    Timeout,
    Io(String),
    InvalidUtf8,
    TooLarge,
}

pub(super) fn read_bounded_stdin(deadline: Instant) -> Result<String, StdinReadError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(StdinReadError::Timeout);
    }
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = Vec::new();
        let limit = (INPUT_BYTES + 1) as u64;
        let res = Read::take(&mut stdin, limit).read_to_end(&mut buf);
        let _ = tx.send(res.map(|_| buf));
    });
    match rx.recv_timeout(remaining) {
        Ok(Ok(bytes)) => {
            // Check the byte limit before UTF-8 validation so a multibyte
            // character straddling the read cap reports too-large, not invalid UTF-8.
            if bytes.len() > INPUT_BYTES {
                return Err(StdinReadError::TooLarge);
            }
            String::from_utf8(bytes).map_err(|_| StdinReadError::InvalidUtf8)
        }
        Ok(Err(err)) => Err(StdinReadError::Io(err.to_string())),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(StdinReadError::Timeout),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(StdinReadError::Io(
            "stdin reader terminated unexpectedly".to_string(),
        )),
    }
}

fn push_check_exit_code(results: &[PushRefResult]) -> u8 {
    if results
        .iter()
        .any(|r| matches!(r.status.as_str(), "missing_receipt" | "rejected"))
    {
        return 1;
    }
    if results
        .iter()
        .any(|r| matches!(r.status.as_str(), "base_predates_policy" | "indeterminate"))
    {
        return 3;
    }
    0
}

fn render_push_check_output(results: &[PushRefResult], json_output: bool) -> Option<String> {
    if json_output {
        let payload = serde_json::json!({ "refs": results });
        return Some(serde_json::to_string(&payload).unwrap_or_else(|_| "{\"refs\":[]}".into()));
    }
    let mut lines = Vec::new();
    for result in results {
        if result.status == "not_applicable" {
            continue;
        }
        let name = result
            .ref_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("push-check");
        lines.push(terminal_text(&format!("{name}: {}", result.status)));
        if let Some(reason) = result.reason.as_deref().filter(|s| !s.is_empty()) {
            lines.push(terminal_text(reason));
        }
        if let Some(remedy) = result.remedy.as_deref().filter(|s| !s.is_empty()) {
            for line in remedy.split('\n') {
                lines.push(terminal_text(line));
            }
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

fn run_push_check(args: &WorkVerifyPushCheckArgs) -> CommandOutcome {
    let deadline = Instant::now() + Duration::from_millis(DEFAULT_BUDGET_MS);
    let mut stderr_lines: Vec<String> = Vec::new();

    let stdin_text = if args.ref_name.is_none() {
        match read_bounded_stdin(deadline) {
            Ok(text) => Some(text),
            Err(StdinReadError::TooLarge) => {
                return CommandOutcome::err(
                    2,
                    terminal_text("push-check: Pre-push input exceeds the size limit."),
                );
            }
            Err(StdinReadError::InvalidUtf8) => {
                return CommandOutcome::err(
                    2,
                    terminal_text("push-check: Pre-push input is not valid UTF-8."),
                );
            }
            Err(StdinReadError::Timeout) => {
                let results = vec![PushRefResult {
                    ref_name: None,
                    status: "indeterminate".to_string(),
                    reason: Some(TIMEOUT_MESSAGE.to_string()),
                    remedy: None,
                    details: None,
                }];
                return CommandOutcome {
                    exit_code: push_check_exit_code(&results),
                    stdout: render_push_check_output(&results, args.json),
                    stderr: None,
                };
            }
            Err(StdinReadError::Io(msg)) => {
                let results = vec![PushRefResult {
                    ref_name: None,
                    status: "indeterminate".to_string(),
                    reason: Some(msg),
                    remedy: None,
                    details: None,
                }];
                return CommandOutcome {
                    exit_code: push_check_exit_code(&results),
                    stdout: render_push_check_output(&results, args.json),
                    stderr: None,
                };
            }
        }
    } else {
        None
    };

    let abs_target = absolutize_path(&args.target);
    let archive_path = resolve_verify_archive_path(&abs_target);
    let remaining_ms = deadline
        .saturating_duration_since(Instant::now())
        .as_millis()
        .min(u128::from(u64::MAX)) as u64;

    let request = PushCheckRequest {
        target: abs_target,
        updates: Vec::new(),
        stdin_text,
        ref_name: args.ref_name.clone(),
        details: false,
        timeout_ms: Some(remaining_ms),
        archive_path: Some(archive_path),
    };

    let report = evaluate_push_check(&request);
    for line in &report.diagnostics {
        stderr_lines.push(terminal_text(line));
    }

    if let Some(input_error) = report.input_error {
        stderr_lines.push(terminal_text(&format!("push-check: {input_error}")));
        return CommandOutcome::err(2, stderr_lines.join("\n"));
    }

    let exit_code = push_check_exit_code(&report.refs);
    let stdout = render_push_check_output(&report.refs, args.json);
    let stderr = if stderr_lines.is_empty() {
        None
    } else {
        Some(stderr_lines.join("\n"))
    };

    CommandOutcome {
        exit_code,
        stdout,
        stderr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn terminal_text_escapes_control_and_format_characters() {
        assert_eq!(terminal_text("ok: clean"), "ok: clean");
        assert_eq!(
            terminal_text("line1\nline2\x1b[31m"),
            "line1\\nline2\\x1b[31m"
        );
        assert_eq!(terminal_text("a\tb\rc"), "a\\tb\\rc");
        assert_eq!(terminal_text("\u{202e}"), "\\u202e");
        assert_eq!(terminal_text("\u{2066}"), "\\u2066");
        assert_eq!(terminal_text("\u{200b}"), "\\u200b");
        assert_eq!(terminal_text("\u{2028}"), "\\u2028");
        assert_eq!(terminal_text("\u{e000}"), "\\ue000");
    }

    #[test]
    fn py_str_matches_python_for_floats_and_containers() {
        assert_eq!(py_str(&json!(1e-5)), "1e-05");
        assert_eq!(py_str(&json!(1e20)), "1e+20");
        assert_eq!(py_str(&json!([1, "a", true])), "[1, 'a', True]");
        assert_eq!(py_str(&json!({"a": 1, "b": 2})), "{'a': 1, 'b': 2}");
        assert_eq!(py_str(&json!(null)), "None");
        assert_eq!(py_str(&json!(true)), "True");
    }

    #[test]
    fn short_text_uses_python_whitespace_and_unicode_char_counts() {
        assert_eq!(short_text("a\x1cb\tc", 20), "a b c");
        assert_eq!(short_text("ééééé", 4), "é...");
        assert_eq!(short_text(&format!("{} ", "x".repeat(10)), 8), "xxxxx...");
    }

    #[test]
    fn verify_archive_path_handles_bom_and_legacy_workspace_config() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        assert_eq!(
            resolve_verify_archive_path(root),
            root.join(DEFAULT_VERIFY_ARCHIVE_DIR)
        );

        fs::create_dir_all(root.join(".brigade")).unwrap();
        fs::write(
            root.join(".brigade/config.json"),
            "\u{feff}{\"verify_archive_dir\":\"archives/bom\"}",
        )
        .unwrap();
        assert_eq!(resolve_verify_archive_path(root), root.join("archives/bom"));
        fs::remove_dir_all(root.join(".brigade")).unwrap();

        fs::create_dir_all(root.join(".solo-mise")).unwrap();
        fs::write(
            root.join(".solo-mise/config.json"),
            r#"{"verify_archive_dir": "archives/legacy"}"#,
        )
        .unwrap();
        assert_eq!(
            resolve_verify_archive_path(root),
            root.join("archives/legacy")
        );
    }

    #[test]
    fn push_check_exit_code_matches_python_precedence() {
        let mk = |status: &str| PushRefResult {
            ref_name: Some("refs/heads/main".into()),
            status: status.into(),
            reason: None,
            remedy: None,
            details: None,
        };
        assert_eq!(push_check_exit_code(&[]), 0);
        assert_eq!(push_check_exit_code(&[mk("ok"), mk("not_applicable")]), 0);
        assert_eq!(push_check_exit_code(&[mk("ok"), mk("indeterminate")]), 3);
        assert_eq!(push_check_exit_code(&[mk("base_predates_policy")]), 3);
        assert_eq!(
            push_check_exit_code(&[mk("indeterminate"), mk("missing_receipt")]),
            1
        );
        assert_eq!(
            push_check_exit_code(&[mk("base_predates_policy"), mk("rejected")]),
            1
        );
    }
}
