//! `brigade work verify run` execution core (direct `--command` / `--argv-json` and `--manifest`).
//!
//! Uses `brigade_verify_engine::work_run` as the execution, reuse, and gating
//! authority, and writes durable local receipts under
//! `.brigade/work/verify-runs/<run_id>/` with Python-compatible identity
//! (`changes.patch` / `changes_patch_sha256`), `summary.md`, canonical digests
//! and optional signing, and config-driven retention/archival.

use std::collections::{BTreeMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use brigade_memory::fsio::{MAX_STATE_BYTES, ReadError, read_bounded};
use brigade_verify_engine::gate::CommandStatus;
use brigade_verify_engine::work_plan::{planner_env, worktree_tree};
use brigade_verify_engine::{
    ReceiptCommand, ReceiptView, ReuseRequest, WorkCommand, WorkRunRequest, process_env,
    select_reuse_receipt, sha256_hex, stamp_gating, work_run,
};
use brigade_work::json::shlex_quote;
use clap::Args;
use serde_json::{Map as JsonMap, Value as JsonValue, json};

use crate::CommandOutcome;
use crate::commands::json_pretty;
use crate::commands::work_verify::{py_field, resolve_existing_dir, verify_runs_root};
use crate::commands::work_verify_lifecycle::{
    capture_verify_identity, prune_verify_runs, stamp_receipt_digests_and_signatures,
    write_verify_markdown,
};
use crate::commands::work_verify_manifest::{
    VerifyManifest, apply_manifest_scoring_fields, resolve_manifest,
    stamp_verify_command_failure_taxonomy, stamp_verify_receipt_failure_taxonomy,
};

const VERIFY_RECEIPT_SCHEMA_VERSION: u64 = 2;
const MAX_ARGV_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_REUSE_RECEIPTS: usize = 64;
const SUMMARY_LIMIT: usize = 1200;
const ENV_VALUE_LIMIT: usize = 2048;
const BUSY_EXIT_CODE: i32 = 75;
const POLICY_MAX_EMBEDDED_DEPTH: usize = 4;
const POLICY_MAX_ARGUMENT_LENGTH: usize = 4096;

static RUN_ID_COUNTER: AtomicU64 = AtomicU64::new(0);

const HIGH_RISK_COMMANDS: &[&str] = &[
    "bash",
    "busybox",
    "cmd",
    "dash",
    "fish",
    "ksh",
    "powershell",
    "pwsh",
    "rsync",
    "scp",
    "sh",
    "ssh",
    "zsh",
];

const POLICY_LAUNCHERS: &[&str] = &[
    "chroot", "chrt", "conda", "direnv", "doas", "env", "flock", "hatch", "ionice", "mise", "nice",
    "nohup", "npm", "npx", "nsenter", "pdm", "pipx", "pnpm", "poetry", "runuser", "script",
    "setsid", "stdbuf", "sudo", "taskset", "time", "timeout", "unshare", "uv", "uvx", "xargs",
    "yarn",
];

const POLICY_EXECUTABLE_SUFFIXES: &[&str] = &[
    ".exe", ".bat", ".cmd", ".com", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".msc",
];

#[derive(Debug, Args)]
pub struct WorkVerifyRunArgs {
    /// Repo or workspace to update.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Verification command. May be repeated. Mutually exclusive with --argv-json.
    #[arg(long = "command", action = clap::ArgAction::Append)]
    pub command: Vec<String>,
    /// JSON array of argv strings for one verification command, executed directly without a shell.
    #[arg(long = "argv-json", value_name = "JSON")]
    pub argv_json: Option<String>,
    /// Timeout per command in seconds.
    #[arg(long, default_value_t = 900, allow_hyphen_values = true)]
    pub timeout: i64,
    /// Always execute; do not reuse the latest identical-tree passing receipt.
    #[arg(long = "no-reuse")]
    pub no_reuse: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Registered verifier manifest id or tracked workspace manifest path.
    #[arg(long = "manifest", value_name = "ID")]
    pub manifest: Option<String>,
    /// Timeout for code graph sync/diff (not ported yet; exits 3).
    #[arg(
        long = "code-graph-timeout",
        value_name = "FLOAT",
        allow_hyphen_values = true
    )]
    pub code_graph_timeout: Option<f64>,
    /// Capture outcome for an artifact id (not ported yet; exits 3).
    #[arg(long = "capture", value_name = "ID")]
    pub capture: Option<String>,
    /// Artifact kind for --capture (not ported yet; exits 3).
    #[arg(long = "capture-kind", value_name = "KIND")]
    pub capture_kind: Option<String>,
}

#[derive(Debug, Clone)]
pub(super) enum PlannedInput {
    StringCommand(String),
    Argv(Vec<String>),
}

impl PlannedInput {
    fn display(&self) -> String {
        match self {
            Self::StringCommand(cmd) => cmd.clone(),
            Self::Argv(argv) => shlex_join(argv),
        }
    }
}

type ParsedCommand =
    Result<(Vec<String>, BTreeMap<String, String>), (BTreeMap<String, String>, String)>;

struct PreparedCommand {
    parsed: ParsedCommand,
}

pub(super) fn run_verify_run(args: &WorkVerifyRunArgs) -> CommandOutcome {
    if args.code_graph_timeout.is_some() {
        return CommandOutcome::not_ported("work verify run --code-graph-timeout");
    }
    if args.capture.is_some() {
        return CommandOutcome::not_ported("work verify run --capture");
    }
    if args.capture_kind.is_some() {
        return CommandOutcome::not_ported("work verify run --capture-kind");
    }

    let has_command = !args.command.is_empty();
    let has_argv_json = args.argv_json.is_some();
    let has_manifest = args.manifest.is_some();
    let source_count =
        usize::from(has_command) + usize::from(has_argv_json) + usize::from(has_manifest);
    if source_count > 1 {
        return CommandOutcome::err(
            2,
            "error: --command, --argv-json, and --manifest are mutually exclusive",
        );
    }
    if source_count == 0 {
        return CommandOutcome::err(
            2,
            "error: no verification commands found; pass --command or --manifest",
        );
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

    if args.timeout < 1 {
        return CommandOutcome::err(2, "error: --timeout must be a positive integer");
    }
    let timeout_s = u64::try_from(args.timeout).unwrap_or(u64::MAX);

    let mut manifest: Option<VerifyManifest> = None;
    let planned: Vec<PlannedInput> = if let Some(manifest_id) = &args.manifest {
        match resolve_manifest(&resolved, manifest_id) {
            Ok(found) => {
                let cmds = found.planned_commands();
                manifest = Some(found);
                cmds
            }
            Err(err) => {
                let code = if err.contains("not found") { 1 } else { 2 };
                return CommandOutcome::err(code, format!("error: {err}"));
            }
        }
    } else if let Some(raw_json) = &args.argv_json {
        match parse_argv_json(raw_json) {
            Ok(argv) => vec![PlannedInput::Argv(argv)],
            Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
        }
    } else {
        args.command
            .iter()
            .cloned()
            .map(PlannedInput::StringCommand)
            .collect()
    };

    // A blank raw command would otherwise write a rejected receipt whose
    // `planned_commands` entry is empty. `work verify push-check` treats any
    // receipt with a blank planned command as malformed, so refuse it before a
    // run directory exists instead of poisoning the receipt store.
    if planned
        .iter()
        .any(|item| matches!(item, PlannedInput::StringCommand(cmd) if cmd.trim().is_empty()))
    {
        return CommandOutcome::err(2, "error: verification command cannot be empty");
    }

    let planned_display: Vec<String> = planned.iter().map(PlannedInput::display).collect();
    let prepared: Vec<PreparedCommand> = planned
        .iter()
        .map(|item| {
            let parsed = match item {
                PlannedInput::StringCommand(cmd) => verify_parse_command(cmd, &resolved),
                PlannedInput::Argv(argv) => verify_parse_argv(argv, &resolved),
            };
            PreparedCommand { parsed }
        })
        .collect();

    let all_valid = prepared.iter().all(|c| c.parsed.is_ok());
    let (tree_before, _head_before) = read_worktree_identity(&resolved);
    let inherited_env = inherited_test_env();
    let mut stderr_notes: Vec<String> = Vec::new();
    let mut reuse_skipped: Option<String> = None;

    if !args.no_reuse && manifest.is_none() && all_valid {
        if let Some(fingerprint) = tree_before.as_deref() {
            let (candidate_views, candidate_sources) = load_reuse_candidates(&resolved);
            let planned_argv: Vec<Vec<String>> = prepared
                .iter()
                .filter_map(|c| c.parsed.as_ref().ok().map(|(argv, _)| argv.clone()))
                .collect();
            let decision = select_reuse_receipt(&ReuseRequest {
                root: resolved.clone(),
                tree_fingerprint: Some(fingerprint.to_string()),
                planned_display: planned_display.clone(),
                commands: planned_argv,
                candidates: candidate_views,
            });
            reuse_skipped = decision.reason.clone();
            if let (Some(index), Some(gating)) = (decision.candidate_index, decision.gating) {
                if let Some(source) = candidate_sources.get(index) {
                    match try_write_reused_receipt(
                        &resolved,
                        source,
                        &planned_display,
                        args.timeout,
                        gating,
                        Some(fingerprint),
                    ) {
                        Ok(Some(receipt)) => {
                            return finish_outcome(receipt, 0, args.json, stderr_notes);
                        }
                        Ok(None) => {
                            reuse_skipped = Some("tree_changed_during_reuse_capture".to_string());
                        }
                        Err(err) => {
                            return CommandOutcome::err(
                                1,
                                format!("error: failed to write reused receipt: {err}"),
                            );
                        }
                    }
                } else {
                    reuse_skipped = Some("reuse_candidate_unavailable".to_string());
                }
            }
        }
    }

    if let Some(reason) = &reuse_skipped {
        stderr_notes.push(format!("verification reuse skipped: {reason}"));
    }

    match execute_and_write_receipt(
        &resolved,
        &planned,
        &planned_display,
        args.timeout,
        timeout_s,
        &inherited_env,
        reuse_skipped,
        manifest.as_ref(),
    ) {
        Ok((receipt, rc)) => finish_outcome(receipt, rc, args.json, stderr_notes),
        Err(err) => CommandOutcome::err(1, format!("error: failed to write receipt: {err}")),
    }
}

fn finish_outcome(
    receipt: JsonMap<String, JsonValue>,
    rc: i32,
    json_output: bool,
    stderr_notes: Vec<String>,
) -> CommandOutcome {
    let stdout = if json_output {
        json_pretty(&JsonValue::Object(receipt))
    } else {
        render_run_human(&receipt)
    };
    let stderr = if stderr_notes.is_empty() {
        None
    } else {
        Some(stderr_notes.join("\n"))
    };
    CommandOutcome {
        exit_code: rc_to_exit_code(rc),
        stdout: Some(stdout),
        stderr,
    }
}

fn rc_to_exit_code(rc: i32) -> u8 {
    if rc == 0 {
        0
    } else if rc < 0 {
        (128i32.saturating_add(rc.saturating_neg())).clamp(1, 255) as u8
    } else if rc <= 255 {
        rc as u8
    } else {
        1
    }
}

fn render_run_human(receipt: &JsonMap<String, JsonValue>) -> String {
    let mut lines = vec![
        format!("work verify run: {}", py_field(receipt, "target")),
        format!("run: {}", py_field(receipt, "run_id")),
        format!("status: {}", py_field(receipt, "status")),
    ];
    if let Some(reused) = receipt
        .get("reused_from")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
    {
        lines.push(format!(
            "reused from: {reused}. Use --no-reuse to execute again."
        ));
    }
    let commands = receipt
        .get("commands")
        .and_then(JsonValue::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    lines.push(format!("commands: {}", commands.len()));
    for command in commands {
        if let Some(cmd) = command.as_object() {
            lines.push(format!(
                "- {} [{}] exit={}",
                py_field(cmd, "command"),
                py_field(cmd, "status"),
                py_field(cmd, "exit_code"),
            ));
        }
    }
    let receipt_path = receipt
        .get("path")
        .and_then(JsonValue::as_str)
        .map(|p| PathBuf::from(p).join("receipt.json"))
        .unwrap_or_else(|| PathBuf::from("receipt.json"));
    lines.push(format!("receipt: {}", receipt_path.display()));
    lines.join("\n")
}

fn parse_argv_json(raw: &str) -> Result<Vec<String>, String> {
    let value: JsonValue =
        serde_json::from_str(raw).map_err(|exc| format!("--argv-json is not valid JSON: {exc}"))?;
    let Some(items) = value.as_array() else {
        return Err("--argv-json must be a JSON array of strings".to_string());
    };
    if items.is_empty() {
        return Err("--argv-json must be a JSON array of strings".to_string());
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(s) = item.as_str() else {
            return Err("--argv-json must be a JSON array of strings".to_string());
        };
        out.push(s.to_string());
    }
    Ok(out)
}

pub(super) fn read_worktree_identity(target: &Path) -> (Option<String>, Option<String>) {
    match worktree_tree(target, &planner_env(), None) {
        Ok((tree, head)) => (Some(tree), Some(head)),
        Err(_) => (None, None),
    }
}

const DEFAULT_GIT_STDOUT_LIMIT: usize = 64 * 1024 * 1024;
const DEFAULT_GIT_STDERR_LIMIT: usize = 1024 * 1024;

pub(super) fn run_git_bounded(root: &Path, args: &[OsString], timeout: Duration) -> Option<Output> {
    run_git_bounded_limited(
        root,
        args,
        timeout,
        Some(DEFAULT_GIT_STDOUT_LIMIT),
        Some(DEFAULT_GIT_STDERR_LIMIT),
    )
}

pub(super) fn run_git_bounded_limited(
    root: &Path,
    args: &[OsString],
    timeout: Duration,
    max_stdout: Option<usize>,
    max_stderr: Option<usize>,
) -> Option<Output> {
    run_git_bounded_limited_with_env(root, args, timeout, max_stdout, max_stderr, None)
}

pub(super) fn run_git_bounded_limited_with_env(
    root: &Path,
    args: &[OsString],
    timeout: Duration,
    max_stdout: Option<usize>,
    max_stderr: Option<usize>,
    extra_env: Option<&BTreeMap<OsString, OsString>>,
) -> Option<Output> {
    let mut git_env: BTreeMap<OsString, OsString> = planner_env()
        .into_iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        .collect();
    if let Some(extra) = extra_env {
        for (key, value) in extra {
            git_env.insert(key.clone(), value.clone());
        }
    }
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(root)
        .args(args)
        .env_clear()
        .envs(git_env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().ok()?;
    let mut stdout_pipe = child.stdout.take()?;
    let mut stderr_pipe = child.stderr.take()?;
    let exceeded = Arc::new(AtomicBool::new(false));
    let stdout_exceeded = Arc::clone(&exceeded);
    let stderr_exceeded = Arc::clone(&exceeded);
    let (stdout_tx, stdout_rx) = mpsc::channel::<Vec<u8>>();
    let (stderr_tx, stderr_rx) = mpsc::channel::<Vec<u8>>();
    let _stdout_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 64 * 1024];
        loop {
            match stdout_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if max_stdout.is_some_and(|limit| buf.len().saturating_add(n) > limit) {
                        stdout_exceeded.store(true, Ordering::SeqCst);
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(_) => break,
            }
        }
        let _ = stdout_tx.send(buf);
    });
    let _stderr_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 64 * 1024];
        loop {
            match stderr_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if max_stderr.is_some_and(|limit| buf.len().saturating_add(n) > limit) {
                        stderr_exceeded.store(true, Ordering::SeqCst);
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(_) => break,
            }
        }
        let _ = stderr_tx.send(buf);
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        if exceeded.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let stdout = stdout_rx.recv_timeout(Duration::from_secs(2)).ok()?;
    let stderr = stderr_rx.recv_timeout(Duration::from_secs(2)).ok()?;
    if exceeded.load(Ordering::SeqCst) {
        return None;
    }
    Some(Output {
        status,
        stdout,
        stderr,
    })
}

fn read_git_snapshot(target: &Path, head_hint: Option<&str>) -> Option<JsonValue> {
    const GIT_SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(30);
    let head = match head_hint {
        Some(h) if !h.is_empty() => h.to_string(),
        _ => {
            let out = run_git_bounded(
                target,
                &[OsString::from("rev-parse"), OsString::from("HEAD")],
                GIT_SNAPSHOT_TIMEOUT,
            )?;
            if !out.status.success() {
                return None;
            }
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        }
    };
    if head.is_empty() {
        return None;
    }
    let branch_out = run_git_bounded(
        target,
        &[
            OsString::from("rev-parse"),
            OsString::from("--abbrev-ref"),
            OsString::from("HEAD"),
        ],
        GIT_SNAPSHOT_TIMEOUT,
    )?;
    if !branch_out.status.success() {
        return None;
    }
    let branch = String::from_utf8_lossy(&branch_out.stdout)
        .trim()
        .to_string();
    if branch.is_empty() {
        return None;
    }
    let status_out = run_git_bounded(
        target,
        &[OsString::from("status"), OsString::from("--porcelain")],
        GIT_SNAPSHOT_TIMEOUT,
    )?;
    if !status_out.status.success() {
        return None;
    }
    let dirty_files = String::from_utf8_lossy(&status_out.stdout).lines().count();
    Some(json!({
        "head": head,
        "branch": branch,
        "dirty_files": dirty_files,
    }))
}

fn same_verification_tree(target: &Path, before: &str, after: &str) -> bool {
    if before == after {
        return true;
    }
    let valid_oid = |sha: &str| {
        (sha.len() == 40 || sha.len() == 64)
            && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    if !valid_oid(before) || !valid_oid(after) {
        return false;
    }
    let args = vec![
        OsString::from("diff-tree"),
        OsString::from("-r"),
        OsString::from("--name-only"),
        OsString::from("-z"),
        OsString::from("--no-relative"),
        OsString::from("--no-renames"),
        OsString::from("--ignore-submodules=none"),
        OsString::from(format!("{before}^{{tree}}")),
        OsString::from(format!("{after}^{{tree}}")),
        OsString::from("--"),
    ];
    let Some(out) = run_git_bounded(target, &args, Duration::from_secs(30)) else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    out.stdout
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .all(|path| path.starts_with(b".brigade/"))
}

fn is_standard_run_name(name: &str) -> bool {
    // Matches `[0-9]{8}-[0-9]{6}-work-verify-[0-9a-f]{6}` (34 ASCII bytes).
    let b = name.as_bytes();
    if b.len() != 34 {
        return false;
    }
    b[0..8].iter().all(u8::is_ascii_digit)
        && b[8] == b'-'
        && b[9..15].iter().all(u8::is_ascii_digit)
        && &b[15..28] == b"-work-verify-"
        && b[28..34]
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

fn has_complete_planned_commands_identity(map: &JsonMap<String, JsonValue>) -> bool {
    if let Some(planned) = map.get("planned_commands") {
        if let Some(entries) = planned.as_array() {
            if entries.iter().all(JsonValue::is_string) {
                return !entries.is_empty()
                    && entries
                        .iter()
                        .all(|entry| entry.as_str().is_some_and(|text| !text.trim().is_empty()));
            }
        }
    }
    let Some(commands) = map.get("commands").and_then(JsonValue::as_array) else {
        return false;
    };
    if commands.is_empty() {
        return false;
    }
    commands.iter().all(|command| {
        command
            .as_object()
            .and_then(|entry| entry.get("command"))
            .and_then(JsonValue::as_str)
            .is_some_and(|text| !text.trim().is_empty())
    })
}

fn read_receipt_map(run_dir: &Path) -> Option<JsonMap<String, JsonValue>> {
    let receipt_path = run_dir.join("receipt.json");
    // Match Python's `is_file()` check before opening so a FIFO or device
    // receipt cannot block or be read as a receipt.
    if !fs::metadata(&receipt_path).ok()?.is_file() {
        return None;
    }
    let data = read_bounded(&receipt_path, MAX_STATE_BYTES).ok()?;
    let raw = String::from_utf8(data).ok()?;
    let JsonValue::Object(map) = serde_json::from_str(&raw).ok()? else {
        return None;
    };
    Some(map)
}

/// Fail-closed bounded receipt scan mirroring Python's `verify_argv_files._recent_receipts`.
///
/// Stops scanning as soon as any newer run directory has a missing/unreadable receipt or
/// incomplete command identity so an older pass can never hide behind an unreadable or
/// ambiguous newer run.
fn load_reuse_candidates(target: &Path) -> (Vec<ReceiptView>, Vec<JsonMap<String, JsonValue>>) {
    let root = verify_runs_root(target);
    let Ok(entries) = fs::read_dir(&root) else {
        return (Vec::new(), Vec::new());
    };
    let mut names: Vec<String> = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            return (Vec::new(), Vec::new());
        };
        let Ok(meta) = fs::metadata(entry.path()) else {
            return (Vec::new(), Vec::new());
        };
        if !meta.is_dir() {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            return (Vec::new(), Vec::new());
        };
        names.push(name);
    }
    if names.is_empty() {
        return (Vec::new(), Vec::new());
    }

    // Sort newest-first, putting legacy (non-standard) names first like Python's
    // `key=lambda name: (_RUN_NAME.fullmatch(name) is None, name)` descending.
    names.sort_by(|a, b| {
        let key_a = (!is_standard_run_name(a), a.as_str());
        let key_b = (!is_standard_run_name(b), b.as_str());
        key_b.cmp(&key_a)
    });

    let legacy = !is_standard_run_name(&names[0]);
    if names.len() > MAX_REUSE_RECEIPTS {
        if legacy {
            return (Vec::new(), Vec::new());
        }
        names.truncate(MAX_REUSE_RECEIPTS + 1);
        let boundary = names.pop().unwrap_or_default();
        let boundary_second = &boundary[..15.min(boundary.len())];
        names.retain(|n| &n[..15.min(n.len())] != boundary_second);
    }

    let mut views = Vec::new();
    let mut sources = Vec::new();
    let mut idx = 0;
    while idx < names.len() {
        let group_key = if legacy {
            ""
        } else {
            &names[idx][..15.min(names[idx].len())]
        };
        let mut group_end = idx + 1;
        while group_end < names.len() {
            let next_key = if legacy {
                ""
            } else {
                &names[group_end][..15.min(names[group_end].len())]
            };
            if next_key != group_key {
                break;
            }
            group_end += 1;
        }

        let mut group_receipts: Vec<JsonMap<String, JsonValue>> =
            Vec::with_capacity(group_end - idx);
        for name in &names[idx..group_end] {
            let Some(map) = read_receipt_map(&root.join(name)) else {
                return (views, sources);
            };
            if !has_complete_planned_commands_identity(&map) {
                return (views, sources);
            }
            group_receipts.push(map);
        }
        group_receipts.sort_by(|a, b| {
            let key = |map: &JsonMap<String, JsonValue>| -> String {
                let started = map
                    .get("started_at")
                    .and_then(JsonValue::as_str)
                    .filter(|text| !text.is_empty());
                let run_id = map
                    .get("run_id")
                    .and_then(JsonValue::as_str)
                    .filter(|text| !text.is_empty());
                started.or(run_id).unwrap_or("").to_string()
            };
            key(b).cmp(&key(a))
        });
        for map in group_receipts {
            let Ok(view) = serde_json::from_value::<ReceiptView>(JsonValue::Object(map.clone()))
            else {
                return (views, sources);
            };
            views.push(view);
            sources.push(map);
        }
        idx = group_end;
    }
    (views, sources)
}

fn inherited_test_env() -> JsonValue {
    let mut map = JsonMap::new();
    map.insert(
        "pythonpath_set".to_string(),
        JsonValue::Bool(std::env::var_os("PYTHONPATH").is_some()),
    );
    if std::env::var_os("PY").is_some() {
        map.insert("py_set".to_string(), JsonValue::Bool(true));
    }
    for name in ["PYTEST_ADDOPTS", "PYTEST_PLUGINS"] {
        if let Some(val) = std::env::var_os(name) {
            let text = val.to_string_lossy();
            let bounded: String = text.chars().take(ENV_VALUE_LIMIT).collect();
            map.insert(name.to_string(), JsonValue::String(bounded));
        }
    }
    JsonValue::Object(map)
}

fn try_write_reused_receipt(
    target: &Path,
    source: &JsonMap<String, JsonValue>,
    planned_display: &[String],
    timeout: i64,
    gating: JsonMap<String, JsonValue>,
    admitted_fingerprint: Option<&str>,
) -> Result<Option<JsonMap<String, JsonValue>>, String> {
    let started_sys = SystemTime::now();
    let started_inst = Instant::now();
    let (run_id, run_dir) = create_run_dir(target, started_sys)?;

    let identity = capture_verify_identity(target, &run_dir);
    if admitted_fingerprint.is_none()
        || identity.tree_fingerprint.as_deref() != admitted_fingerprint
    {
        let _ = fs::remove_file(run_dir.join("changes.patch"));
        let _ = fs::remove_dir_all(&run_dir);
        return Ok(None);
    }
    let tree_now = identity.tree_fingerprint.clone();
    let head_now = identity.baseline_commit.clone();

    let completed_sys = SystemTime::now();
    let duration_seconds = started_inst.elapsed().as_secs_f64();

    let mut receipt = JsonMap::new();
    receipt.insert(
        "schema_version".into(),
        JsonValue::from(VERIFY_RECEIPT_SCHEMA_VERSION),
    );
    receipt.insert("run_id".into(), JsonValue::String(run_id));
    receipt.insert(
        "target".into(),
        JsonValue::String(target.display().to_string()),
    );
    receipt.insert("status".into(), JsonValue::String("completed".into()));
    receipt.insert(
        "started_at".into(),
        JsonValue::String(format_utc_iso(started_sys)),
    );
    receipt.insert(
        "completed_at".into(),
        JsonValue::String(format_utc_iso(completed_sys)),
    );
    receipt.insert("duration_seconds".into(), json!(duration_seconds));
    receipt.insert("timeout".into(), JsonValue::from(timeout));
    receipt.insert(
        "path".into(),
        JsonValue::String(run_dir.display().to_string()),
    );
    receipt.insert(
        "commands".into(),
        source
            .get("commands")
            .cloned()
            .unwrap_or_else(|| JsonValue::Array(Vec::new())),
    );
    receipt.insert(
        "planned_commands".into(),
        JsonValue::Array(
            planned_display
                .iter()
                .cloned()
                .map(JsonValue::String)
                .collect(),
        ),
    );
    receipt.insert(
        "argv_file_hashes".into(),
        source
            .get("argv_file_hashes")
            .cloned()
            .unwrap_or_else(|| JsonValue::Object(JsonMap::new())),
    );
    if let Some(inherited) = source.get("inherited_test_env").filter(|v| !v.is_null()) {
        receipt.insert("inherited_test_env".into(), inherited.clone());
    }
    receipt.insert(
        "baseline_commit".into(),
        head_now
            .clone()
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null),
    );
    receipt.insert(
        "tree_fingerprint".into(),
        tree_now
            .clone()
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null),
    );
    receipt.insert(
        "tree_fingerprint_head".into(),
        identity
            .tree_fingerprint_head
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null),
    );
    receipt.insert(
        "tree_fingerprint_after".into(),
        tree_now.map(JsonValue::String).unwrap_or(JsonValue::Null),
    );
    receipt.insert("tree_stable".into(), JsonValue::Null);
    receipt.insert(
        "changes_patch_sha256".into(),
        identity
            .changes_patch_sha256
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null),
    );
    if let Some(reused_from) = source
        .get("run_id")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
    {
        receipt.insert("reused_from".into(), JsonValue::String(reused_from.into()));
    }
    receipt.insert("gating".into(), JsonValue::Object(gating));
    if let Some(git) = read_git_snapshot(target, head_now.as_deref()) {
        receipt.insert("git".into(), git);
    }

    stamp_harness_session(&mut receipt);
    stamp_receipt_digests_and_signatures(target, &run_dir, &mut receipt);
    write_receipt_json(&run_dir, &receipt)?;
    let _ = write_verify_markdown(&run_dir, &receipt);
    let _ = prune_verify_runs(target, None, None, Some(&run_dir));
    Ok(Some(receipt))
}

#[allow(clippy::too_many_arguments)]
fn execute_and_write_receipt(
    target: &Path,
    planned: &[PlannedInput],
    planned_display: &[String],
    timeout: i64,
    timeout_s: u64,
    inherited_env: &JsonValue,
    reuse_skipped: Option<String>,
    manifest: Option<&VerifyManifest>,
) -> Result<(JsonMap<String, JsonValue>, i32), String> {
    let started_sys = SystemTime::now();
    let started_inst = Instant::now();
    let (run_id, run_dir) = create_run_dir(target, started_sys)?;
    let identity = capture_verify_identity(target, &run_dir);
    let tree_before = identity.tree_fingerprint.clone();
    let head_before = identity.baseline_commit.clone();
    let (argv_hashes, _) = compute_argv_file_hashes(target, planned);
    let mut command_records: Vec<JsonValue> = Vec::with_capacity(planned.len());
    let mut rc = 0i32;

    // Parse and execute each command sequentially like Python: a build step
    // that creates a later executable makes that later command resolvable.
    for (idx, item) in planned.iter().enumerate() {
        let index = idx + 1;
        let display = item.display();
        let stdout_path = run_dir.join(format!("command-{index}-stdout.log"));
        let stderr_path = run_dir.join(format!("command-{index}-stderr.log"));
        let recorded_started_sys = SystemTime::now();
        let parsed = match item {
            PlannedInput::StringCommand(cmd) => verify_parse_command(cmd, target),
            PlannedInput::Argv(argv) => verify_parse_argv(argv, target),
        };
        match parsed {
            Err((env_map, error)) => {
                fs::write(&stdout_path, "")
                    .map_err(|err| format!("writing {}: {err}", stdout_path.display()))?;
                fs::write(&stderr_path, format!("{error}\n"))
                    .map_err(|err| format!("writing {}: {err}", stderr_path.display()))?;
                let env_names: Vec<JsonValue> =
                    env_map.keys().cloned().map(JsonValue::String).collect();
                let mut map = JsonMap::new();
                map.insert("command".into(), JsonValue::String(display));
                map.insert("env".into(), JsonValue::Array(env_names));
                map.insert(
                    "started_at".into(),
                    JsonValue::String(format_utc_iso(recorded_started_sys)),
                );
                map.insert("status".into(), JsonValue::String("rejected".into()));
                map.insert("exit_code".into(), JsonValue::from(2));
                map.insert("stdout_summary".into(), JsonValue::String(String::new()));
                map.insert("stderr_summary".into(), JsonValue::String(error));
                map.insert(
                    "stdout_log_path".into(),
                    JsonValue::String(stdout_path.display().to_string()),
                );
                map.insert(
                    "stderr_log_path".into(),
                    JsonValue::String(stderr_path.display().to_string()),
                );
                map.insert("test_outcomes".into(), JsonValue::Null);
                command_records.push(JsonValue::Object(map));
                if rc == 0 {
                    rc = 2;
                }
            }
            Ok((argv, env_map)) => {
                let env_names: Vec<JsonValue> =
                    env_map.keys().cloned().map(JsonValue::String).collect();
                let req = WorkRunRequest {
                    root: target.to_path_buf(),
                    commands: vec![WorkCommand {
                        display: display.clone(),
                        argv: verify_execution_argv(&argv, target),
                        env: env_map,
                        nodeids: Vec::new(),
                    }],
                    timeout_s: Some(timeout_s),
                    env: Some(process_env()),
                    tree_fingerprint: None,
                    inherited_test_env: None,
                    verify_manifest_id: None,
                    reuse_enabled: false,
                    reuse_candidates: Vec::new(),
                };
                let report = work_run(&req);
                let completed_sys = SystemTime::now();
                let record = match report {
                    Ok(report) => {
                        if let Some(cmd_report) =
                            report.gate.as_ref().and_then(|gate| gate.commands.first())
                        {
                            build_executed_command_record(
                                &display,
                                &argv,
                                env_names,
                                cmd_report,
                                recorded_started_sys,
                                completed_sys,
                                &stdout_path,
                                &stderr_path,
                            )?
                        } else {
                            write_failed_placeholder_record(
                                &display,
                                &argv,
                                env_names,
                                recorded_started_sys,
                                completed_sys,
                                None,
                                "",
                                &stdout_path,
                                &stderr_path,
                            )?
                        }
                    }
                    Err(err) => {
                        let error = format!("verification engine failed: {err}");
                        write_failed_placeholder_record(
                            &display,
                            &argv,
                            env_names,
                            recorded_started_sys,
                            completed_sys,
                            Some(127),
                            &error,
                            &stdout_path,
                            &stderr_path,
                        )?
                    }
                };
                let cmd_status = record
                    .get("status")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let exit_code = record
                    .get("exit_code")
                    .and_then(JsonValue::as_i64)
                    .and_then(|code| i32::try_from(code).ok());
                match cmd_status {
                    "timed_out" => rc = 124,
                    "failed" if rc == 0 => rc = exit_code.unwrap_or(127),
                    _ => {}
                }
                command_records.push(record);
            }
        }
    }

    let completed_sys = SystemTime::now();
    let duration_seconds = started_inst.elapsed().as_secs_f64();
    let (tree_after, _) = read_worktree_identity(target);
    let tree_stable = match (&tree_before, &tree_after) {
        (Some(before), Some(after)) => Some(same_verification_tree(target, before, after)),
        _ => None,
    };
    let (status, rc) = terminal_status(&command_records, planned_display.len(), rc);

    let parsed_commands: Vec<ReceiptCommand> = command_records
        .iter()
        .filter_map(|value| serde_json::from_value(value.clone()).ok())
        .collect();
    let started_at = format_utc_iso(started_sys);
    let completed_at = format_utc_iso(completed_sys);
    let mut view = ReceiptView {
        run_id: Some(run_id.clone()),
        status: Some(status.to_string()),
        tree_stable,
        tree_fingerprint: tree_before.clone(),
        reused_from: None,
        verify_manifest_id: manifest.map(|m| m.manifest_id.clone()),
        inherited_test_env: Some(inherited_env.clone()),
        planned_commands: Some(planned_display.to_vec()),
        argv_file_hashes: argv_hashes.clone(),
        started_at: Some(started_at.clone()),
        completed_at: Some(completed_at.clone()),
        harness_session: None,
        gating: None,
        commands: parsed_commands,
    };
    let gating = stamp_gating(target, &mut view);

    let mut receipt = JsonMap::new();
    receipt.insert(
        "schema_version".into(),
        JsonValue::from(VERIFY_RECEIPT_SCHEMA_VERSION),
    );
    receipt.insert("run_id".into(), JsonValue::String(run_id));
    receipt.insert(
        "target".into(),
        JsonValue::String(target.display().to_string()),
    );
    receipt.insert("status".into(), JsonValue::String(status.to_string()));
    receipt.insert("started_at".into(), JsonValue::String(started_at));
    receipt.insert("completed_at".into(), JsonValue::String(completed_at));
    receipt.insert("duration_seconds".into(), json!(duration_seconds));
    receipt.insert("timeout".into(), JsonValue::from(timeout));
    receipt.insert(
        "path".into(),
        JsonValue::String(run_dir.display().to_string()),
    );
    receipt.insert("commands".into(), JsonValue::Array(command_records));
    receipt.insert(
        "planned_commands".into(),
        JsonValue::Array(
            planned_display
                .iter()
                .cloned()
                .map(JsonValue::String)
                .collect(),
        ),
    );
    receipt.insert("argv_file_hashes".into(), argv_hashes_to_json(argv_hashes));
    receipt.insert("inherited_test_env".into(), inherited_env.clone());
    if let Some(reason) = reuse_skipped {
        receipt.insert("reuse_skipped".into(), JsonValue::String(reason));
    }
    receipt.insert(
        "baseline_commit".into(),
        head_before
            .clone()
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null),
    );
    receipt.insert(
        "tree_fingerprint".into(),
        tree_before
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null),
    );
    receipt.insert(
        "tree_fingerprint_head".into(),
        identity
            .tree_fingerprint_head
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null),
    );
    receipt.insert(
        "tree_fingerprint_after".into(),
        tree_after.map(JsonValue::String).unwrap_or(JsonValue::Null),
    );
    receipt.insert(
        "tree_stable".into(),
        tree_stable.map(JsonValue::Bool).unwrap_or(JsonValue::Null),
    );
    receipt.insert(
        "changes_patch_sha256".into(),
        identity
            .changes_patch_sha256
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null),
    );
    receipt.insert("gating".into(), JsonValue::Object(gating));
    if let Some(git) = read_git_snapshot(target, head_before.as_deref()) {
        receipt.insert("git".into(), git);
    }

    if let Some(manifest) = manifest {
        apply_manifest_scoring_fields(target, &mut receipt, manifest, &run_dir);
    } else {
        if let Some(JsonValue::Array(commands)) = receipt.get_mut("commands") {
            for command in commands {
                if let Some(obj) = command.as_object_mut() {
                    stamp_verify_command_failure_taxonomy(obj);
                }
            }
        }
        stamp_verify_receipt_failure_taxonomy(&mut receipt);
    }
    stamp_harness_session(&mut receipt);
    stamp_receipt_digests_and_signatures(target, &run_dir, &mut receipt);
    write_receipt_json(&run_dir, &receipt)?;
    let _ = write_verify_markdown(&run_dir, &receipt);
    let _ = prune_verify_runs(target, None, None, Some(&run_dir));
    Ok((receipt, rc))
}

#[allow(clippy::too_many_arguments)]
fn write_failed_placeholder_record(
    display: &str,
    argv: &[String],
    env_names: Vec<JsonValue>,
    started_sys: SystemTime,
    completed_sys: SystemTime,
    exit_code: Option<i32>,
    stderr_text: &str,
    stdout_path: &Path,
    stderr_path: &Path,
) -> Result<JsonValue, String> {
    fs::write(stdout_path, "")
        .map_err(|err| format!("writing {}: {err}", stdout_path.display()))?;
    fs::write(stderr_path, stderr_text)
        .map_err(|err| format!("writing {}: {err}", stderr_path.display()))?;
    let duration_seconds = completed_sys
        .duration_since(started_sys)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    let mut map = JsonMap::new();
    map.insert("command".into(), JsonValue::String(display.to_string()));
    map.insert(
        "argv".into(),
        JsonValue::Array(argv.iter().cloned().map(JsonValue::String).collect()),
    );
    map.insert("env".into(), JsonValue::Array(env_names));
    map.insert(
        "started_at".into(),
        JsonValue::String(format_utc_iso(started_sys)),
    );
    map.insert(
        "completed_at".into(),
        JsonValue::String(format_utc_iso(completed_sys)),
    );
    map.insert("duration_seconds".into(), json!(duration_seconds));
    map.insert("status".into(), JsonValue::String("failed".into()));
    map.insert(
        "exit_code".into(),
        exit_code.map(JsonValue::from).unwrap_or(JsonValue::Null),
    );
    map.insert("stdout_summary".into(), JsonValue::String(String::new()));
    map.insert(
        "stderr_summary".into(),
        JsonValue::String(scanner_run_summary(stderr_text, SUMMARY_LIMIT)),
    );
    map.insert(
        "stdout_log_path".into(),
        JsonValue::String(stdout_path.display().to_string()),
    );
    map.insert(
        "stderr_log_path".into(),
        JsonValue::String(stderr_path.display().to_string()),
    );
    map.insert("test_outcomes".into(), JsonValue::Null);
    Ok(JsonValue::Object(map))
}

#[allow(clippy::too_many_arguments)]
fn build_executed_command_record(
    display: &str,
    argv: &[String],
    env_names: Vec<JsonValue>,
    cmd_report: &brigade_verify_engine::CommandReport,
    started_sys: SystemTime,
    completed_sys: SystemTime,
    stdout_path: &Path,
    stderr_path: &Path,
) -> Result<JsonValue, String> {
    let status = if cmd_report.busy {
        "busy"
    } else {
        match cmd_report.status {
            CommandStatus::Passed => "completed",
            CommandStatus::TimedOut => "timed_out",
            _ => "failed",
        }
    };
    let exit_code =
        if cmd_report.status == CommandStatus::SpawnError && cmd_report.exit_code.is_none() {
            Some(127)
        } else {
            cmd_report.exit_code
        };
    let stdout = cmd_report.stdout.as_str();
    let stderr_owned: String;
    let stderr = if cmd_report.status == CommandStatus::SpawnError && cmd_report.stderr.is_empty() {
        stderr_owned = cmd_report
            .error
            .clone()
            .unwrap_or_else(|| "verification command failed to start".to_string());
        stderr_owned.as_str()
    } else {
        cmd_report.stderr.as_str()
    };

    fs::write(stdout_path, stdout)
        .map_err(|err| format!("writing {}: {err}", stdout_path.display()))?;
    fs::write(stderr_path, stderr)
        .map_err(|err| format!("writing {}: {err}", stderr_path.display()))?;

    let mut map = JsonMap::new();
    map.insert("command".into(), JsonValue::String(display.to_string()));
    map.insert(
        "argv".into(),
        JsonValue::Array(argv.iter().cloned().map(JsonValue::String).collect()),
    );
    map.insert("env".into(), JsonValue::Array(env_names));
    map.insert(
        "started_at".into(),
        JsonValue::String(format_utc_iso(started_sys)),
    );
    map.insert(
        "completed_at".into(),
        JsonValue::String(format_utc_iso(completed_sys)),
    );
    map.insert(
        "duration_seconds".into(),
        json!(cmd_report.duration_ms as f64 / 1000.0),
    );
    map.insert("status".into(), JsonValue::String(status.to_string()));
    map.insert(
        "exit_code".into(),
        exit_code.map(JsonValue::from).unwrap_or(JsonValue::Null),
    );
    map.insert(
        "stdout_summary".into(),
        JsonValue::String(scanner_run_summary(stdout, SUMMARY_LIMIT)),
    );
    map.insert(
        "stderr_summary".into(),
        JsonValue::String(scanner_run_summary(stderr, SUMMARY_LIMIT)),
    );
    map.insert(
        "stdout_log_path".into(),
        JsonValue::String(stdout_path.display().to_string()),
    );
    map.insert(
        "stderr_log_path".into(),
        JsonValue::String(stderr_path.display().to_string()),
    );
    map.insert(
        "test_outcomes".into(),
        cmd_report
            .test_outcomes
            .as_ref()
            .and_then(|o| serde_json::to_value(o).ok())
            .unwrap_or(JsonValue::Null),
    );
    Ok(JsonValue::Object(map))
}

fn terminal_status(records: &[JsonValue], planned_len: usize, mut rc: i32) -> (&'static str, i32) {
    let recorded = !records.is_empty() && records.len() == planned_len;
    let passed = |rec: &JsonValue| -> bool {
        rec.as_object().is_some_and(|m| {
            m.get("status").and_then(JsonValue::as_str) == Some("completed")
                && m.get("exit_code").and_then(JsonValue::as_i64) == Some(0)
        })
    };
    let nonpassing: Vec<&JsonValue> = records.iter().filter(|r| !passed(r)).collect();
    if recorded && nonpassing.is_empty() && rc == 0 {
        return ("completed", 0);
    }
    if recorded
        && !nonpassing.is_empty()
        && nonpassing.iter().all(|r| {
            r.as_object()
                .and_then(|m| m.get("status"))
                .and_then(JsonValue::as_str)
                == Some("busy")
        })
    {
        return ("busy", BUSY_EXIT_CODE);
    }
    if rc == 0 || rc == BUSY_EXIT_CODE {
        rc = nonpassing
            .iter()
            .filter_map(|r| r.as_object())
            .filter(|m| m.get("status").and_then(JsonValue::as_str) != Some("busy"))
            .filter_map(|m| m.get("exit_code").and_then(JsonValue::as_i64))
            .filter_map(|code| i32::try_from(code).ok())
            .find(|&code| code != 0 && code != BUSY_EXIT_CODE)
            .unwrap_or(1);
    }
    let has_failed_or_timed_out = records.iter().any(|r| {
        matches!(
            r.as_object()
                .and_then(|m| m.get("status"))
                .and_then(JsonValue::as_str),
            Some("failed" | "timed_out")
        )
    });
    if has_failed_or_timed_out {
        ("failed", rc)
    } else {
        ("rejected", rc)
    }
}

fn argv_hashes_to_json(hashes: Option<BTreeMap<String, String>>) -> JsonValue {
    match hashes {
        Some(map) => JsonValue::Object(
            map.into_iter()
                .map(|(k, v)| (k, JsonValue::String(v)))
                .collect(),
        ),
        None => JsonValue::Null,
    }
}

fn is_session_fingerprint(value: &str) -> bool {
    value.len() == 16
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Match Python `agent_identity.claude_session_fingerprint` / `outcome_attribution.session_fingerprint_from_env`.
fn claude_session_fingerprint_from_env() -> Option<String> {
    let explicit = std::env::var("BRIGADE_CLAUDE_SESSION").unwrap_or_default();
    if !explicit.is_empty() {
        return is_session_fingerprint(&explicit).then_some(explicit);
    }
    if !std::env::var("BRIGADE_RUN_ID")
        .unwrap_or_default()
        .is_empty()
    {
        return None;
    }
    let native_id = std::env::var("CLAUDE_CODE_SESSION_ID").unwrap_or_default();
    if native_id.is_empty() || native_id.chars().count() > 4096 {
        return None;
    }
    let native = crate::hooks::state::session_fingerprint(&native_id);
    let ambient_raw = std::env::var("BRIGADE_AGENT_SESSION").unwrap_or_default();
    if is_session_fingerprint(&ambient_raw) && ambient_raw != native {
        return None;
    }
    Some(native)
}

fn stamp_harness_session(receipt: &mut JsonMap<String, JsonValue>) {
    if let Some(fingerprint) = claude_session_fingerprint_from_env() {
        let mut session = JsonMap::new();
        session.insert("harness".into(), JsonValue::String("claude".into()));
        session.insert("fingerprint".into(), JsonValue::String(fingerprint));
        receipt.insert("harness_session".into(), JsonValue::Object(session));
    }
}

fn write_receipt_json(run_dir: &Path, receipt: &JsonMap<String, JsonValue>) -> Result<(), String> {
    let path = run_dir.join("receipt.json");
    let mut rendered = json_pretty(&JsonValue::Object(receipt.clone()));
    rendered.push('\n');
    fs::write(&path, rendered).map_err(|err| format!("writing {}: {err}", path.display()))
}

fn create_run_dir(target: &Path, started: SystemTime) -> Result<(String, PathBuf), String> {
    let root = verify_runs_root(target);
    fs::create_dir_all(&root).map_err(|err| format!("creating {}: {err}", root.display()))?;
    for _ in 0..8 {
        let run_id = make_run_id(started);
        let run_dir = root.join(&run_id);
        match fs::create_dir(&run_dir) {
            Ok(()) => return Ok((run_id, run_dir)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("creating {}: {err}", run_dir.display())),
        }
    }
    Err("could not allocate unique verification run directory".to_string())
}

fn make_run_id(started: SystemTime) -> String {
    let (secs, nanos) = system_time_parts(started);
    let (year, month, day, hour, minute, second) = utc_components(secs);
    let seq = RUN_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let seed = format!("{secs}:{nanos}:{pid}:{seq}");
    let hex = sha256_hex(seed.as_bytes());
    format!(
        "{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}-work-verify-{}",
        &hex[..6]
    )
}

fn system_time_parts(t: SystemTime) -> (i64, u32) {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(_) => (0, 0),
    }
}

fn utc_components(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let rest = secs.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    (year, month, day, rest / 3600, (rest % 3600) / 60, rest % 60)
}

pub(crate) fn format_utc_iso(t: SystemTime) -> String {
    let (secs, nanos) = system_time_parts(t);
    let (year, month, day, hour, minute, second) = utc_components(secs);
    let micros = nanos / 1000;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}+00:00")
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

fn scanner_run_summary(text: &str, limit: usize) -> String {
    let rendered = text.trim();
    if rendered.chars().count() <= limit {
        return rendered.to_string();
    }
    let prefix: String = rendered.chars().take(limit.saturating_sub(3)).collect();
    format!("{}...", prefix.trim_end())
}

fn shlex_join(parts: &[String]) -> String {
    parts
        .iter()
        .map(|part| shlex_quote(part))
        .collect::<Vec<_>>()
        .join(" ")
}

// ---------------------------------------------------------------------------
// Command preflight (parity with src/brigade/work_cmd/verify_commands.py & constants.py)
// ---------------------------------------------------------------------------

fn verify_parse_command(command: &str, target: &Path) -> ParsedCommand {
    let parts = split_verify_command(command)
        .map_err(|exc| (BTreeMap::new(), format!("invalid command: {exc}")))?;
    if parts.is_empty() {
        return Err((BTreeMap::new(), "empty command".to_string()));
    }
    let mut env = BTreeMap::new();
    let mut idx = 0usize;
    while idx < parts.len() {
        if let Some((key, val)) = split_env_assignment(&parts[idx]) {
            env.insert(key.to_string(), val.to_string());
            idx += 1;
        } else {
            break;
        }
    }
    let argv = parts[idx..].to_vec();
    if argv.is_empty() {
        return Err((
            env,
            "command contains only environment assignments".to_string(),
        ));
    }
    if argv.iter().any(|arg| arg.contains('\0')) {
        return Err((
            env,
            "verification command contains NUL characters".to_string(),
        ));
    }
    if let Some(executable) = policy_blocked_name(&argv) {
        return Err((env, high_risk_command_message(&executable)));
    }
    if argv.iter().any(|part| has_shell_meta(part)) {
        return Err((
            env,
            "high-risk verification command contains shell metacharacters (use --argv-json to pass a pre-parsed argv list instead)".to_string(),
        ));
    }
    let path_override = env.get("PATH").map(OsString::from);
    validate_executable(&argv[0], target, path_override.as_deref())
        .map_err(|msg| (env.clone(), msg))?;
    Ok((argv, env))
}

fn verify_parse_argv(argv: &[String], target: &Path) -> ParsedCommand {
    if argv.is_empty() {
        return Err((BTreeMap::new(), "empty command".to_string()));
    }
    if argv.iter().any(|arg| arg.contains('\0')) {
        return Err((
            BTreeMap::new(),
            "verification command contains NUL characters".to_string(),
        ));
    }
    if let Some(executable) = policy_blocked_name(argv) {
        return Err((BTreeMap::new(), high_risk_command_message(&executable)));
    }
    validate_executable(&argv[0], target, None).map_err(|msg| (BTreeMap::new(), msg))?;
    Ok((argv.to_vec(), BTreeMap::new()))
}

fn expand_verify_user(raw: &str) -> Option<PathBuf> {
    if raw == "~" {
        return verify_home_dir();
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        let trimmed = if cfg!(windows) {
            rest.trim_start_matches(['/', '\\'])
        } else {
            rest.trim_start_matches('/')
        };
        return Some(verify_home_dir()?.join(trimmed));
    }
    #[cfg(windows)]
    if let Some(rest) = raw.strip_prefix("~\\") {
        return Some(verify_home_dir()?.join(rest.trim_start_matches(['/', '\\'])));
    }
    Some(PathBuf::from(raw))
}

fn verify_home_dir() -> Option<PathBuf> {
    let candidate = if cfg!(windows) {
        std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))
    } else {
        std::env::var_os("HOME")
    }?;
    (!candidate.is_empty()).then(|| PathBuf::from(candidate))
}

fn join_target_path(target: &Path, expanded: &Path) -> PathBuf {
    if expanded.is_absolute() {
        return expanded.to_path_buf();
    }
    let joined = target.join(expanded);
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        joined
    } else {
        out
    }
}

fn verify_execution_argv(argv: &[String], target: &Path) -> Vec<String> {
    let mut execution_argv = argv.to_vec();
    let Some(first) = execution_argv.first() else {
        return execution_argv;
    };
    if !token_is_path(first) {
        return execution_argv;
    }
    let Some(expanded) = expand_verify_user(first) else {
        return execution_argv;
    };
    let executable_path = join_target_path(target, &expanded);
    execution_argv[0] = executable_path.to_string_lossy().into_owned();
    #[cfg(windows)]
    {
        if let Some(hosted) = windows_script_execution_argv(&executable_path, &execution_argv[1..])
        {
            return hosted;
        }
    }
    execution_argv
}

#[cfg(windows)]
fn windows_script_execution_argv(script: &Path, script_args: &[String]) -> Option<Vec<String>> {
    let suffix = script
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| format!(".{}", s.to_ascii_lowercase()));
    if suffix.as_deref() == Some(".ps1") {
        let host =
            which_executable("pwsh", None).or_else(|| which_executable("powershell", None))?;
        let mut out = vec![
            host.to_string_lossy().into_owned(),
            "-NoProfile".to_string(),
            "-File".to_string(),
            script.to_string_lossy().into_owned(),
        ];
        out.extend(script_args.iter().cloned());
        return Some(out);
    }
    if matches!(suffix.as_deref(), Some(".cmd") | Some(".bat")) {
        let comspec = std::env::var_os("ComSpec")
            .map(PathBuf::from)
            .or_else(|| which_executable("cmd", None))?;
        let mut out = vec![
            comspec.to_string_lossy().into_owned(),
            "/c".to_string(),
            script.to_string_lossy().into_owned(),
        ];
        out.extend(script_args.iter().cloned());
        return Some(out);
    }
    let token = read_script_shebang_token(script)?;
    let interpreter = windows_resolve_interpreter(&token)?;
    let mut out = vec![interpreter, script.to_string_lossy().into_owned()];
    out.extend(script_args.iter().cloned());
    Some(out)
}

#[cfg(windows)]
fn windows_git_shell_candidates(name: &str) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for key in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
        if let Some(value) = std::env::var_os(key) {
            if !value.is_empty() {
                roots.push(PathBuf::from(value).join("Git"));
            }
        }
    }
    roots.push(PathBuf::from(r"C:\Program Files\Git"));
    roots.push(PathBuf::from(r"C:\Program Files (x86)\Git"));
    let exe = format!("{name}.exe");
    let mut out = Vec::new();
    for root in roots {
        out.push(root.join("bin").join(&exe));
        out.push(root.join("usr").join("bin").join(&exe));
    }
    out
}

#[cfg(windows)]
fn is_wsl_bash(path: &Path) -> bool {
    let normalized = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    normalized.ends_with("\\system32\\bash.exe") || normalized.contains("\\windowsapps\\bash.exe")
}

#[cfg(windows)]
fn windows_resolve_interpreter(token: &str) -> Option<String> {
    let candidate = Path::new(token);
    if candidate.is_file() {
        return Some(token.to_string());
    }
    let spelling = token.replace('\\', "/");
    let mut name = spelling.rsplit('/').next().unwrap_or(&spelling).to_string();
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".exe") {
        let cut = name.len() - 4;
        name.truncate(cut);
    }
    if name == "bash" || name == "sh" {
        for path in windows_git_shell_candidates(&name) {
            if path.is_file() {
                return Some(path.to_string_lossy().into_owned());
            }
        }
    }
    let found = which_executable(&name, None);
    if let Some(executable) = &found {
        if !((name == "bash" || name == "sh") && is_wsl_bash(executable)) {
            return Some(executable.to_string_lossy().into_owned());
        }
    }
    if name == "bash" || name == "sh" {
        return found.map(|path| path.to_string_lossy().into_owned());
    }
    which_executable(token, None).map(|path| path.to_string_lossy().into_owned())
}

#[cfg(windows)]
fn read_script_shebang_token(script: &Path) -> Option<String> {
    let mut file = fs::File::open(script).ok()?;
    let mut buf = [0u8; 512];
    let n = file.read(&mut buf).ok()?;
    let line = buf[..n].split(|&b| b == b'\n').next()?;
    if !line.starts_with(b"#!") {
        return None;
    }
    let text = String::from_utf8_lossy(&line[2..]).trim().to_string();
    if text.is_empty() {
        return None;
    }
    let parts = shlex_split_posix(&text)
        .unwrap_or_else(|_| text.split_whitespace().map(str::to_string).collect());
    let first = parts.first()?;
    let name = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first);
    if name == "env" {
        parts.iter().skip(1).find(|p| !p.starts_with('-')).cloned()
    } else {
        Some(first.clone())
    }
}

fn validate_executable(
    argv0: &str,
    target: &Path,
    path_override: Option<&OsStr>,
) -> Result<(), String> {
    if argv0.trim().is_empty() {
        return Err(format!("verification command is not resolvable: {argv0}"));
    }
    if token_is_path(argv0) {
        let Some(expanded) = expand_verify_user(argv0) else {
            return Err(format!("verification command is not resolvable: {argv0}"));
        };
        let executable_path = join_target_path(target, &expanded);
        if !executable_path.exists() {
            return Err(format!("verification command is not resolvable: {argv0}"));
        }
        return Ok(());
    }
    if which_executable(argv0, path_override).is_none() {
        if argv0 == "python" && which_executable("python3", path_override).is_some() {
            return Err(
                "verification command interpreter python was not found on PATH; use available interpreter python3 instead"
                    .to_string(),
            );
        }
        return Err(format!("verification command is not resolvable: {argv0}"));
    }
    Ok(())
}

fn default_search_path() -> OsString {
    #[cfg(windows)]
    {
        OsString::from(r".;C:\bin")
    }
    #[cfg(not(windows))]
    {
        OsString::from("/bin:/usr/bin")
    }
}

fn which_executable(name: &str, path_override: Option<&OsStr>) -> Option<PathBuf> {
    let path_var = match path_override {
        Some(path) => {
            if path.is_empty() {
                return None;
            }
            path.to_os_string()
        }
        None => match std::env::var_os("PATH") {
            Some(value) if !value.is_empty() => value,
            _ => default_search_path(),
        },
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let pathext =
                std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
            for ext in pathext.split(';').filter(|e| !e.is_empty()) {
                let with_ext = dir.join(format!("{name}{ext}"));
                if is_executable_file(&with_ext) {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn token_is_path(token: &str) -> bool {
    token.contains('/')
        || (cfg!(windows) && (token.contains('\\') || token.as_bytes().get(1) == Some(&b':')))
}

fn has_shell_meta(token: &str) -> bool {
    token
        .chars()
        .any(|c| matches!(c, ';' | '&' | '|' | '`' | '<' | '>'))
        || token.contains("$(")
}

fn high_risk_command_message(executable: &str) -> String {
    let remedy = if cfg!(windows) {
        "python script.py, a .ps1/.cmd run by its path like .\\scripts\\check.ps1, or a shebang'd script path like ./scripts/check.sh"
    } else {
        "an executable script run by its path like ./scripts/check.sh"
    };
    format!(
        "high-risk verification command: {executable} (verify runs with no shell; use a resolvable executable, e.g. {remedy})"
    )
}

fn split_env_assignment(token: &str) -> Option<(&str, &str)> {
    let (key, val) = token.split_once('=')?;
    let mut chars = key.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    Some((key, val))
}

fn split_verify_command(command: &str) -> Result<Vec<String>, &'static str> {
    if cfg!(windows) {
        shlex_split_windows(command)
    } else {
        shlex_split_posix(command)
    }
}

fn shlex_split_windows(command: &str) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;

    for ch in command.chars() {
        match quote {
            Some(q) => {
                current.push(ch);
                if ch == q {
                    quote = None;
                }
            }
            None => match ch {
                '\'' | '"' => {
                    quote = Some(ch);
                    current.push(ch);
                }
                ' ' | '\t' | '\r' | '\n' => {
                    if !current.is_empty() {
                        out.push(strip_outer_quotes(&current));
                        current.clear();
                    }
                }
                c => current.push(c),
            },
        }
    }
    if quote.is_some() {
        return Err("No closing quotation");
    }
    if !current.is_empty() {
        out.push(strip_outer_quotes(&current));
    }
    Ok(out)
}

fn strip_outer_quotes(token: &str) -> String {
    let bytes = token.as_bytes();
    if bytes.len() >= 2 && bytes[0] == bytes[bytes.len() - 1] && matches!(bytes[0], b'"' | b'\'') {
        token[1..token.len() - 1].to_string()
    } else {
        token.to_string()
    }
}

fn shlex_split_posix(command: &str) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = command.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut any = false;

    while let Some(ch) = chars.next() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                any = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                any = true;
            }
            '\\' if !in_single => {
                if in_double {
                    match chars.peek().copied() {
                        Some(next) if matches!(next, '"' | '\\' | '\n') => {
                            chars.next();
                            if next != '\n' {
                                current.push(next);
                            }
                        }
                        None => return Err("No closing quotation"),
                        _ => current.push('\\'),
                    }
                } else {
                    match chars.next() {
                        Some('\n') => {}
                        Some(next) => current.push(next),
                        None => return Err("No escaped character"),
                    }
                }
                any = true;
            }
            ch if matches!(ch, ' ' | '\t' | '\r' | '\n') && !in_single && !in_double => {
                if !current.is_empty() || any {
                    out.push(std::mem::take(&mut current));
                    any = false;
                }
            }
            ch => {
                current.push(ch);
                any = true;
            }
        }
    }
    if in_single || in_double {
        return Err("No closing quotation");
    }
    if !current.is_empty() || any {
        out.push(current);
    }
    Ok(out)
}

fn normalize_policy_executable(argv0: &str) -> String {
    let spelling = argv0.replace('\\', "/");
    let raw_basename = spelling
        .rsplit('/')
        .find(|part| !part.is_empty() && *part != ".")
        .unwrap_or("");
    let bytes = raw_basename.as_bytes();
    // Strip a Windows drive prefix if present (e.g. C:cmd.exe -> cmd.exe).
    let no_drive = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &raw_basename[2..]
    } else {
        raw_basename
    };
    let before_stream = no_drive.split(':').next().unwrap_or(no_drive);
    let mut basename = before_stream.trim_end_matches(['.', ' ']).to_lowercase();
    for suffix in POLICY_EXECUTABLE_SUFFIXES {
        if let Some(stem) = basename.strip_suffix(suffix) {
            basename = stem.to_string();
            break;
        }
    }
    basename.strip_prefix("./").unwrap_or(&basename).to_string()
}

fn policy_prefix_limit() -> usize {
    HIGH_RISK_COMMANDS
        .iter()
        .map(|name| name.len())
        .max()
        .unwrap_or(0)
        .max(1)
}

/// Mirror Python's `_policy_launcher_values`: the whole argument, any `=`
/// value, and suffixes after short-option clusters (`env -Sbash`, `xargs -I{}`
/// style embedded command payloads) so launchers cannot smuggle a blocked shell.
fn policy_launcher_values(argument: &str) -> Vec<String> {
    let mut values = vec![argument.to_string()];
    if let Some((_, rhs)) = argument.split_once('=') {
        values.push(rhs.to_string());
    }
    let chars: Vec<char> = argument.chars().collect();
    if chars.first() == Some(&'-') {
        let mut end = 1usize;
        while end < chars.len() && chars[end].is_ascii_alphanumeric() {
            end += 1;
        }
        if end > 1 {
            let prefix_limit = policy_prefix_limit();
            let mut prefix_kinds: HashSet<bool> = HashSet::new();
            let stop = std::cmp::min(end + 1, chars.len());
            for index in 2..stop {
                if index < end.saturating_sub(prefix_limit) {
                    let starts_with_letter = chars[index].is_alphabetic();
                    if !prefix_kinds.insert(starts_with_letter) {
                        continue;
                    }
                }
                values.push(chars[index..].iter().collect());
            }
        }
    }
    values
}

fn launcher_subcommands(launcher: &str) -> Option<&'static [&'static str]> {
    match launcher {
        "conda" | "hatch" | "pdm" | "pipx" | "poetry" | "uv" => Some(&["run"]),
        "direnv" => Some(&["exec"]),
        "mise" | "npm" => Some(&["exec", "x"]),
        "pnpm" | "yarn" => Some(&["dlx", "exec"]),
        _ => None,
    }
}

fn policy_blocked_name(argv: &[String]) -> Option<String> {
    if argv.is_empty() {
        return None;
    }
    let executable = normalize_policy_executable(&argv[0]);
    if HIGH_RISK_COMMANDS.contains(&executable.as_str()) {
        return Some(executable);
    }
    if !POLICY_LAUNCHERS.contains(&executable.as_str()) {
        return None;
    }
    let argument_start = if let Some(subcommands) = launcher_subcommands(&executable) {
        argv.iter()
            .enumerate()
            .skip(1)
            .find_map(|(i, arg)| subcommands.contains(&arg.as_str()).then_some(i + 1))
            .unwrap_or(argv.len())
    } else {
        1
    };
    policy_blocked_arguments(&argv[argument_start..], &executable, 0)
}

fn policy_blocked_arguments(arguments: &[String], launcher: &str, depth: usize) -> Option<String> {
    for argument in arguments {
        if argument.chars().count() > POLICY_MAX_ARGUMENT_LENGTH {
            return Some(launcher.to_string());
        }
        for value in policy_launcher_values(argument) {
            if let Some(name) = policy_blocked_value(&value, launcher, depth) {
                return Some(name);
            }
            if launcher == "hatch" {
                if let Some(pos) = value.find(':') {
                    if let Some(name) = policy_blocked_value(&value[pos + 1..], launcher, depth) {
                        return Some(name);
                    }
                }
            }
        }
    }
    None
}

fn policy_first_word(value: &str) -> Option<&str> {
    let trimmed = value.trim_start_matches(|c: char| c.is_whitespace());
    let first = trimmed.chars().next()?;
    if first == '"' || first == '\'' {
        if let Some(rel) = trimmed[1..].find(first) {
            let end = 1 + rel + first.len_utf8();
            let after = &trimmed[end..];
            if after.is_empty() || after.chars().next().is_some_and(|c| c.is_whitespace()) {
                return Some(&trimmed[..end]);
            }
        }
    }
    let end = trimmed
        .find(|c: char| c.is_whitespace())
        .unwrap_or(trimmed.len());
    Some(&trimmed[..end])
}

fn policy_blocked_value(value: &str, launcher: &str, depth: usize) -> Option<String> {
    let trimmed_value = value.trim_matches(|c| c == '"' || c == '\'');
    let name = normalize_policy_executable(trimmed_value);
    if HIGH_RISK_COMMANDS.contains(&name.as_str()) {
        return Some(name);
    }
    if let Some(first) = policy_first_word(value) {
        if first != value && split_env_assignment(first).is_none() {
            let first_trimmed = first.trim_matches(|c| c == '"' || c == '\'');
            let first_name = normalize_policy_executable(first_trimmed);
            if HIGH_RISK_COMMANDS.contains(&first_name.as_str()) {
                return Some(first_name);
            }
        }
    }
    if !value
        .chars()
        .any(|c| c.is_whitespace() || c == '"' || c == '\'')
    {
        return None;
    }
    if depth >= POLICY_MAX_EMBEDDED_DEPTH {
        return Some(launcher.to_string());
    }
    let Ok(words) = shlex_split_posix(value) else {
        return Some(launcher.to_string());
    };
    let start = words
        .iter()
        .position(|w| split_env_assignment(w).is_none())
        .unwrap_or(words.len());
    policy_blocked_arguments(&words[start..], launcher, depth + 1)
}

fn compute_argv_file_hashes(
    root: &Path,
    planned: &[PlannedInput],
) -> (Option<BTreeMap<String, String>>, Option<String>) {
    let mut hashes = BTreeMap::new();
    for item in planned {
        let argv = match item {
            PlannedInput::Argv(a) => a.clone(),
            PlannedInput::StringCommand(cmd) => {
                let Ok(parts) = split_verify_command(cmd) else {
                    return (None, None);
                };
                let mut idx = 0usize;
                while idx < parts.len() && split_env_assignment(&parts[idx]).is_some() {
                    idx += 1;
                }
                parts[idx..].to_vec()
            }
        };
        if argv.is_empty() {
            return (None, None);
        }
        for (index, arg) in argv.iter().enumerate() {
            if index == 0 && !token_is_path(arg) {
                continue;
            }
            let Some(expanded) = expand_verify_user(arg) else {
                return (None, None);
            };
            let path = if expanded.is_absolute() {
                expanded
            } else {
                root.join(expanded)
            };
            let metadata = match fs::metadata(&path) {
                Ok(meta) => meta,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    if index == 0 {
                        return (None, None);
                    }
                    continue;
                }
                Err(_) => return (None, None),
            };
            if metadata.is_dir() {
                let (Ok(canonical_root), Ok(canonical_path)) =
                    (fs::canonicalize(root), fs::canonicalize(&path))
                else {
                    return (None, None);
                };
                if !canonical_path.starts_with(&canonical_root)
                    || git_ignored(&canonical_root, &canonical_path) != Some(false)
                {
                    return (None, None);
                }
                continue;
            }
            if !metadata.is_file() {
                return (None, None);
            }
            if metadata.len() > MAX_ARGV_FILE_BYTES {
                return (None, Some("argv_file_too_large".to_string()));
            }
            let Ok(canonical) = fs::canonicalize(&path) else {
                return (None, None);
            };
            let key = strip_verbatim_path(&canonical)
                .to_string_lossy()
                .into_owned();
            if let std::collections::btree_map::Entry::Vacant(entry) = hashes.entry(key) {
                let data = match read_bounded(&canonical, MAX_ARGV_FILE_BYTES) {
                    Ok(data) => data,
                    Err(ReadError::TooLarge) => {
                        return (None, Some("argv_file_too_large".to_string()));
                    }
                    Err(ReadError::Io(_)) => return (None, None),
                };
                entry.insert(sha256_hex(&data));
            }
        }
    }
    (Some(hashes), None)
}

/// Strip Windows verbatim path prefixes (`\\?\` and `\\?\UNC\`) so `argv_file_hashes` keys
/// match `brigade_verify_engine`'s `work_gate::strip_verbatim_path` and Python's `Path.resolve()`.
fn strip_verbatim_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{unc}"));
    }
    if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        return PathBuf::from(stripped);
    }
    path.to_path_buf()
}

fn git_ignored(root: &Path, path: &Path) -> Option<bool> {
    let root = strip_verbatim_path(root);
    let path = strip_verbatim_path(path);
    let args = vec![
        OsString::from("check-ignore"),
        OsString::from("--quiet"),
        path.into_os_string(),
    ];
    let output = run_git_bounded(&root, &args, Duration::from_secs(30))?;
    match output.status.code() {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shlex_split_handles_quotes_and_escapes() {
        assert_eq!(
            shlex_split_posix(r#"echo "hello world" 'a b' c\ d"#).unwrap(),
            vec!["echo", "hello world", "a b", "c d"]
        );
        // Python POSIX shlex preserves backslashes before `$` and backticks inside double quotes.
        assert_eq!(
            shlex_split_posix(r#"echo "\$foo" "\`bar\`" "\\baz""#).unwrap(),
            vec!["echo", r"\$foo", r"\`bar\`", r"\baz"]
        );
        // Windows shlex preserves literal path backslashes and strips matching outer quotes.
        assert_eq!(
            shlex_split_windows(r#".\scripts\check.ps1 "C:\my path\file.py""#).unwrap(),
            vec![r".\scripts\check.ps1", r"C:\my path\file.py"]
        );
        assert!(shlex_split_posix("echo 'unterminated").is_err());
        assert!(shlex_split_posix("echo trailing\\").is_err());
        assert!(shlex_split_windows(r#"echo "unterminated"#).is_err());
    }

    #[test]
    fn strip_verbatim_path_handles_windows_prefixes() {
        assert_eq!(
            strip_verbatim_path(Path::new(r"\\?\C:\repo\test.py")),
            PathBuf::from(r"C:\repo\test.py")
        );
        assert_eq!(
            strip_verbatim_path(Path::new(r"\\?\UNC\server\share\test.py")),
            PathBuf::from(r"\\server\share\test.py")
        );
        assert_eq!(
            strip_verbatim_path(Path::new("/tmp/repo/test.py")),
            PathBuf::from("/tmp/repo/test.py")
        );
    }

    #[test]
    fn policy_blocked_detects_shells_and_launchers() {
        assert_eq!(
            policy_blocked_name(&["bash".into(), "-c".into(), "echo hi".into()]),
            Some("bash".into())
        );
        assert_eq!(
            policy_blocked_name(&["/bin/sh".into(), "-c".into(), "true".into()]),
            Some("sh".into())
        );
        assert_eq!(
            policy_blocked_name(&["env".into(), "bash".into(), "-c".into(), "true".into()]),
            Some("bash".into())
        );
        assert_eq!(
            policy_blocked_name(&["uv".into(), "run".into(), "sh".into()]),
            Some("sh".into())
        );
        assert_eq!(
            policy_blocked_name(&["python3".into(), "-c".into(), "print(1)".into()]),
            None
        );
    }

    #[test]
    fn shell_meta_detection_matches_python() {
        assert!(has_shell_meta("a;b"));
        assert!(has_shell_meta("a|b"));
        assert!(has_shell_meta("a&b"));
        assert!(has_shell_meta("$(whoami)"));
        assert!(has_shell_meta("`id`"));
        assert!(has_shell_meta("a>b"));
        assert!(!has_shell_meta("print('hello')"));
        assert!(!has_shell_meta("./scripts/check.sh"));
    }

    #[test]
    fn scanner_summary_truncates_cleanly() {
        assert_eq!(scanner_run_summary("  hello  \n", 10), "hello");
        assert_eq!(scanner_run_summary("abcdefghij", 8), "abcde...");
    }

    #[test]
    fn policy_normalization_strips_trailing_slashes_and_dots() {
        assert_eq!(normalize_policy_executable("/bin/bash/"), "bash");
        assert_eq!(normalize_policy_executable("/bin/./bash"), "bash");
        assert_eq!(normalize_policy_executable("C:cmd.exe"), "cmd");
        assert_eq!(normalize_policy_executable("bash/."), "bash");
        assert_eq!(normalize_policy_executable("/"), "");
    }

    #[test]
    fn policy_blocks_launcher_short_option_smuggling() {
        for argv in [
            vec!["env", "-Sbash", "-c", "echo pwned"],
            vec!["env", "-S/bin/sh"],
            vec!["env", "-S\"sh -c true\""],
            vec!["env", "bash", "-c", "true"],
            vec!["env", "bash -c true"],
            vec!["sudo", "-u", "root", "bash", "-c", "true"],
            vec!["xargs", "-I{}", "sh", "-c"],
            vec!["/bin/bash/"],
            vec!["env", "-S\"bash -c 'echo pwned'\""],
        ] {
            let owned: Vec<String> = argv.iter().map(|arg| arg.to_string()).collect();
            assert!(
                policy_blocked_name(&owned).is_some(),
                "expected blocked: {argv:?}"
            );
        }
        let allowed: Vec<String> = ["env", "-S/bin/echo", "ok"]
            .iter()
            .map(|arg| arg.to_string())
            .collect();
        assert_eq!(policy_blocked_name(&allowed), None);
    }

    #[test]
    fn shlex_splits_only_ascii_whitespace_like_python() {
        assert_eq!(
            shlex_split_posix("echo\u{a0}x").unwrap(),
            vec!["echo\u{a0}x".to_string()]
        );
        assert_eq!(
            shlex_split_windows("echo\u{a0}x").unwrap(),
            vec!["echo\u{a0}x".to_string()]
        );
    }

    #[test]
    fn expand_verify_user_strips_repeated_slashes() {
        let Some(home) = verify_home_dir() else {
            return;
        };
        assert_eq!(
            expand_verify_user("~//bin/check"),
            Some(home.join("bin/check"))
        );
        assert_eq!(expand_verify_user("~///"), Some(home));
    }
}
