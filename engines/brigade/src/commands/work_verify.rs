//! `brigade work verify` CLI wiring over `brigade-verify-engine`.
//!
//! Implemented subcommands: `required` and `push-check`. All other `work verify`
//! subcommands (`plan`, `run`, `runs`, `show`, `ci`, `push-gate`, ...) stay on
//! the explicit `NotPorted` path (exit 3).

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

use crate::CommandOutcome;
use crate::commands::{expand_user, json_pretty, not_ported_subcommand};

const MAX_HINT_CHARS: usize = 4000;
const DEFAULT_VERIFY_ARCHIVE_DIR: &str = ".brigade/work/verify-archive";
const TIMEOUT_MESSAGE: &str = "The push check reached its two-second time limit.";

#[derive(Debug, Args)]
pub struct WorkVerifyArgs {
    #[command(subcommand)]
    pub command: WorkVerifyCommand,
}

#[derive(Debug, Subcommand)]
pub enum WorkVerifyCommand {
    /// Plan the tests required by the current diff.
    Required(WorkVerifyRequiredArgs),
    /// Check local verification receipts for pushed branch tips.
    #[command(name = "push-check")]
    PushCheck(WorkVerifyPushCheckArgs),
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
        WorkVerifyCommand::PushCheck(a) => run_push_check(a),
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

fn resolve_existing_dir(target: &Path) -> Result<PathBuf, PathBuf> {
    let abs = absolutize_path(target);
    if !abs.is_dir() {
        return Err(abs);
    }
    Ok(fs::canonicalize(&abs).unwrap_or(abs))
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

fn resolve_verify_archive_path(target: &Path) -> PathBuf {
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

enum StdinReadError {
    Timeout,
    Io(String),
    InvalidUtf8,
    TooLarge,
}

fn read_bounded_stdin(deadline: Instant) -> Result<String, StdinReadError> {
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
