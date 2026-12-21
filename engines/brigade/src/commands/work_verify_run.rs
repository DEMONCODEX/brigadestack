//! `brigade work verify run` execution core (direct `--command` / `--argv-json`).
//!
//! Uses `brigade_verify_engine::work_run` as the execution, reuse, and gating
//! authority, and writes durable local receipts under
//! `.brigade/work/verify-runs/<run_id>/` consumable by `work verify runs`,
//! `work verify show`, and `work verify push-check`.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use brigade_verify_engine::gate::CommandStatus;
use brigade_verify_engine::work_plan::{planner_env, worktree_tree};
use brigade_verify_engine::{
    ReceiptCommand, ReceiptView, WorkCommand, WorkRunReport, WorkRunRequest, process_env,
    sha256_hex, stamp_gating, work_run,
};
use brigade_work::json::shlex_quote;
use clap::Args;
use serde_json::{Map as JsonMap, Value as JsonValue, json};

use crate::CommandOutcome;
use crate::commands::work_verify::{py_field, resolve_existing_dir, verify_runs_root};
use crate::commands::{expand_user, json_pretty};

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
    /// Registered verifier manifest id (not ported yet; exits 3).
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

enum PlannedInput {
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
    display: String,
    parsed: ParsedCommand,
}

pub(super) fn run_verify_run(args: &WorkVerifyRunArgs) -> CommandOutcome {
    if args.manifest.is_some() {
        return CommandOutcome::not_ported("work verify run --manifest");
    }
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
    if has_command && has_argv_json {
        return CommandOutcome::err(
            2,
            "error: --command, --argv-json, and --manifest are mutually exclusive",
        );
    }
    if !has_command && !has_argv_json {
        return CommandOutcome::err(
            2,
            "error: no verification commands found; pass --command or --manifest",
        );
    }

    let planned: Vec<PlannedInput> = if let Some(raw_json) = &args.argv_json {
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

    let planned_display: Vec<String> = planned.iter().map(PlannedInput::display).collect();
    let prepared: Vec<PreparedCommand> = planned
        .iter()
        .map(|item| {
            let display = item.display();
            let parsed = match item {
                PlannedInput::StringCommand(cmd) => verify_parse_command(cmd, &resolved),
                PlannedInput::Argv(argv) => verify_parse_argv(argv, &resolved),
            };
            PreparedCommand { display, parsed }
        })
        .collect();

    let all_valid = prepared.iter().all(|c| c.parsed.is_ok());
    let (tree_before, head_before) = read_worktree_identity(&resolved);
    let inherited_env = inherited_test_env();
    let (argv_hashes, _) = compute_argv_file_hashes(&resolved, &planned);

    let (reuse_candidates_views, candidates_by_id) = if !args.no_reuse && all_valid {
        load_reuse_candidates(&resolved)
    } else {
        (Vec::new(), HashMap::new())
    };

    let mut stderr_notes: Vec<String> = Vec::new();
    let mut reuse_skipped: Option<String> = None;

    if all_valid {
        let work_commands: Vec<WorkCommand> = prepared
            .iter()
            .map(|c| {
                let (argv, env) = c.parsed.as_ref().expect("all_valid checked");
                WorkCommand {
                    display: c.display.clone(),
                    argv: verify_execution_argv(argv, &resolved),
                    env: env.clone(),
                    nodeids: Vec::new(),
                }
            })
            .collect();

        let started_sys = SystemTime::now();
        let started_inst = Instant::now();
        let request = WorkRunRequest {
            root: resolved.clone(),
            commands: work_commands.clone(),
            timeout_s: Some(timeout_s),
            env: Some(process_env()),
            tree_fingerprint: tree_before.clone(),
            inherited_test_env: Some(inherited_env.clone()),
            verify_manifest_id: None,
            reuse_enabled: !args.no_reuse,
            reuse_candidates: reuse_candidates_views,
        };

        let report = match work_run(&request) {
            Ok(report) => report,
            Err(err) => {
                return CommandOutcome::err(1, format!("error: verification engine failed: {err}"));
            }
        };

        if report.mode == "reuse" {
            if let (Some(reused_id), Some(gating)) =
                (report.reused_run_id.as_deref(), report.gating.clone())
            {
                if let Some(source) = candidates_by_id.get(reused_id) {
                    match try_write_reused_receipt(
                        &resolved,
                        source,
                        &planned_display,
                        args.timeout,
                        gating,
                        tree_before.as_deref(),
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
                }
            }
            // Fallback to fresh execution if reuse capture saw a tree change or source vanished.
            if let Some(reason) = &reuse_skipped {
                stderr_notes.push(format!("verification reuse skipped: {reason}"));
            }
            let retry_started_sys = SystemTime::now();
            let retry_started_inst = Instant::now();
            let retry_req = WorkRunRequest {
                root: resolved.clone(),
                commands: work_commands,
                timeout_s: Some(timeout_s),
                env: Some(process_env()),
                tree_fingerprint: read_worktree_identity(&resolved).0,
                inherited_test_env: Some(inherited_env.clone()),
                verify_manifest_id: None,
                reuse_enabled: false,
                reuse_candidates: Vec::new(),
            };
            let retry_report = match work_run(&retry_req) {
                Ok(r) => r,
                Err(err) => {
                    return CommandOutcome::err(
                        1,
                        format!("error: verification engine failed: {err}"),
                    );
                }
            };
            let (retry_tree, retry_head) = read_worktree_identity(&resolved);
            return match write_executed_receipt_from_report(
                &resolved,
                &prepared,
                &planned_display,
                args.timeout,
                retry_started_sys,
                retry_started_inst,
                retry_report,
                retry_req.tree_fingerprint.or(retry_tree),
                retry_head,
                &inherited_env,
                argv_hashes,
                reuse_skipped,
            ) {
                Ok((receipt, rc)) => finish_outcome(receipt, rc, args.json, stderr_notes),
                Err(err) => {
                    CommandOutcome::err(1, format!("error: failed to write receipt: {err}"))
                }
            };
        }

        if let Some(reason) = report.reuse_reason.clone() {
            stderr_notes.push(format!("verification reuse skipped: {reason}"));
            reuse_skipped = Some(reason);
        }

        return match write_executed_receipt_from_report(
            &resolved,
            &prepared,
            &planned_display,
            args.timeout,
            started_sys,
            started_inst,
            report,
            tree_before,
            head_before,
            &inherited_env,
            argv_hashes,
            reuse_skipped,
        ) {
            Ok((receipt, rc)) => finish_outcome(receipt, rc, args.json, stderr_notes),
            Err(err) => CommandOutcome::err(1, format!("error: failed to write receipt: {err}")),
        };
    }

    // One or more commands failed upfront preflight: run per-command so earlier commands
    // (such as a build step creating a binary) can make later commands resolvable.
    match write_mixed_or_rejected_receipt(
        &resolved,
        &planned,
        &planned_display,
        args.timeout,
        timeout_s,
        tree_before,
        head_before,
        &inherited_env,
        argv_hashes,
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

fn read_worktree_identity(target: &Path) -> (Option<String>, Option<String>) {
    match worktree_tree(target, &planner_env(), None) {
        Ok((tree, head)) => (Some(tree), Some(head)),
        Err(_) => (None, None),
    }
}

fn read_git_snapshot(target: &Path, head_hint: Option<&str>) -> Option<JsonValue> {
    let head = match head_hint {
        Some(h) if !h.is_empty() => h.to_string(),
        _ => {
            let out = Command::new("git")
                .arg("-C")
                .arg(target)
                .args(["rev-parse", "HEAD"])
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        }
    };
    if head.is_empty() {
        return None;
    }
    let branch_out = Command::new("git")
        .arg("-C")
        .arg(target)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .ok()?;
    if !branch_out.status.success() {
        return None;
    }
    let branch = String::from_utf8_lossy(&branch_out.stdout)
        .trim()
        .to_string();
    if branch.is_empty() {
        return None;
    }
    let status_out = Command::new("git")
        .arg("-C")
        .arg(target)
        .args(["status", "--porcelain"])
        .output()
        .ok()?;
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
    let Some(planned) = map.get("planned_commands").and_then(JsonValue::as_array) else {
        return false;
    };
    !planned.is_empty() && planned.iter().all(|item| item.is_string())
}

fn read_receipt_map(run_dir: &Path) -> Option<JsonMap<String, JsonValue>> {
    let raw = fs::read_to_string(run_dir.join("receipt.json")).ok()?;
    let JsonValue::Object(map) = serde_json::from_str(&raw).ok()? else {
        return None;
    };
    Some(map)
}

/// Fail-closed bounded receipt scan mirroring Python's `verify_argv_files._recent_receipts`.
///
/// Stops scanning as soon as any newer run directory has a missing/unreadable receipt or
/// incomplete `planned_commands` identity so an older pass can never hide behind an
/// unreadable or ambiguous newer run.
fn load_reuse_candidates(
    target: &Path,
) -> (
    Vec<ReceiptView>,
    HashMap<String, JsonMap<String, JsonValue>>,
) {
    let root = verify_runs_root(target);
    let Ok(entries) = fs::read_dir(&root) else {
        return (Vec::new(), HashMap::new());
    };
    let mut names: Vec<String> = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            return (Vec::new(), HashMap::new());
        };
        let Ok(meta) = fs::metadata(entry.path()) else {
            return (Vec::new(), HashMap::new());
        };
        if !meta.is_dir() {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            return (Vec::new(), HashMap::new());
        };
        names.push(name);
    }
    if names.is_empty() {
        return (Vec::new(), HashMap::new());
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
            return (Vec::new(), HashMap::new());
        }
        names.truncate(MAX_REUSE_RECEIPTS + 1);
        let boundary = names.pop().unwrap_or_default();
        let boundary_second = &boundary[..15.min(boundary.len())];
        names.retain(|n| &n[..15.min(n.len())] != boundary_second);
    }

    let mut views = Vec::new();
    let mut by_id = HashMap::new();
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
                return (views, by_id);
            };
            if !has_complete_planned_commands_identity(&map) {
                return (views, by_id);
            }
            group_receipts.push(map);
        }
        group_receipts.sort_by(|a, b| {
            let ka = a
                .get("started_at")
                .or_else(|| a.get("run_id"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let kb = b
                .get("started_at")
                .or_else(|| b.get("run_id"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            kb.cmp(ka)
        });
        for map in group_receipts {
            let Ok(view) = serde_json::from_value::<ReceiptView>(JsonValue::Object(map.clone()))
            else {
                return (views, by_id);
            };
            if let Some(id) = view.run_id.clone() {
                by_id.insert(id, map);
            }
            views.push(view);
        }
        idx = group_end;
    }
    (views, by_id)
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

    let (tree_now, head_now) = read_worktree_identity(target);
    if admitted_fingerprint.is_none() || tree_now.as_deref() != admitted_fingerprint {
        let _ = fs::remove_dir_all(&run_dir);
        return Ok(None);
    }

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
        head_now
            .clone()
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null),
    );
    receipt.insert(
        "tree_fingerprint_after".into(),
        tree_now.map(JsonValue::String).unwrap_or(JsonValue::Null),
    );
    receipt.insert("tree_stable".into(), JsonValue::Null);
    receipt.insert("changes_patch_sha256".into(), JsonValue::Null);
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

    write_receipt_json(&run_dir, &receipt)?;
    Ok(Some(receipt))
}

#[allow(clippy::too_many_arguments)]
fn write_executed_receipt_from_report(
    target: &Path,
    prepared: &[PreparedCommand],
    planned_display: &[String],
    timeout: i64,
    started_sys: SystemTime,
    started_inst: Instant,
    report: WorkRunReport,
    tree_before: Option<String>,
    head_before: Option<String>,
    inherited_env: &JsonValue,
    argv_hashes: Option<BTreeMap<String, String>>,
    reuse_skipped: Option<String>,
) -> Result<(JsonMap<String, JsonValue>, i32), String> {
    let (run_id, run_dir) = create_run_dir(target, started_sys)?;
    let completed_sys = SystemTime::now();
    let duration_seconds = started_inst.elapsed().as_secs_f64();

    let gate_commands = report
        .gate
        .as_ref()
        .map(|g| g.commands.as_slice())
        .unwrap_or(&[]);

    let mut command_records = Vec::with_capacity(prepared.len());
    for (idx, item) in prepared.iter().enumerate() {
        let index = idx + 1;
        let stdout_path = run_dir.join(format!("command-{index}-stdout.log"));
        let stderr_path = run_dir.join(format!("command-{index}-stderr.log"));
        let (argv, env_map) = item.parsed.as_ref().expect("valid prepared command");
        let env_names: Vec<JsonValue> = env_map.keys().cloned().map(JsonValue::String).collect();

        let record = if let Some(cmd_report) = gate_commands.get(idx) {
            build_executed_command_record(
                &item.display,
                argv,
                env_names,
                cmd_report,
                started_sys,
                completed_sys,
                &stdout_path,
                &stderr_path,
            )?
        } else {
            fs::write(&stdout_path, "")
                .map_err(|err| format!("writing {}: {err}", stdout_path.display()))?;
            fs::write(&stderr_path, "verification engine omitted command report\n")
                .map_err(|err| format!("writing {}: {err}", stderr_path.display()))?;
            let mut map = JsonMap::new();
            map.insert("command".into(), JsonValue::String(item.display.clone()));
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
            map.insert("duration_seconds".into(), json!(0.0));
            map.insert("status".into(), JsonValue::String("failed".into()));
            map.insert("exit_code".into(), JsonValue::from(1));
            map.insert("stdout_summary".into(), JsonValue::String(String::new()));
            map.insert(
                "stderr_summary".into(),
                JsonValue::String("verification engine omitted command report".into()),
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
            JsonValue::Object(map)
        };
        command_records.push(record);
    }

    let mut derived_rc = 0i32;
    for rec in &command_records {
        let Some(obj) = rec.as_object() else {
            continue;
        };
        let cmd_status = obj.get("status").and_then(JsonValue::as_str).unwrap_or("");
        let exit_code = obj
            .get("exit_code")
            .and_then(JsonValue::as_i64)
            .map(|c| c as i32);
        match cmd_status {
            "timed_out" => derived_rc = 124,
            "busy" if derived_rc == 0 => derived_rc = BUSY_EXIT_CODE,
            "failed" if derived_rc == 0 => {
                derived_rc = exit_code.filter(|&c| c != 0).unwrap_or(127);
            }
            _ => {}
        }
    }
    let effective_rc = if derived_rc != 0 {
        derived_rc
    } else {
        report.rc
    };
    let (status, rc) = terminal_status(&command_records, planned_display.len(), effective_rc);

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
        report
            .tree_fingerprint
            .or(tree_before)
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null),
    );
    receipt.insert(
        "tree_fingerprint_head".into(),
        head_before
            .clone()
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null),
    );
    receipt.insert(
        "tree_fingerprint_after".into(),
        report
            .tree_fingerprint_after
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null),
    );
    receipt.insert(
        "tree_stable".into(),
        report
            .tree_stable
            .map(JsonValue::Bool)
            .unwrap_or(JsonValue::Null),
    );
    receipt.insert("changes_patch_sha256".into(), JsonValue::Null);
    if let Some(gating) = report.gating {
        receipt.insert("gating".into(), JsonValue::Object(gating));
    }
    if let Some(git) = read_git_snapshot(target, head_before.as_deref()) {
        receipt.insert("git".into(), git);
    }

    write_receipt_json(&run_dir, &receipt)?;
    Ok((receipt, rc))
}

#[allow(clippy::too_many_arguments)]
fn write_mixed_or_rejected_receipt(
    target: &Path,
    planned: &[PlannedInput],
    planned_display: &[String],
    timeout: i64,
    timeout_s: u64,
    tree_before: Option<String>,
    head_before: Option<String>,
    inherited_env: &JsonValue,
    argv_hashes: Option<BTreeMap<String, String>>,
) -> Result<(JsonMap<String, JsonValue>, i32), String> {
    let started_sys = SystemTime::now();
    let started_inst = Instant::now();
    let (run_id, run_dir) = create_run_dir(target, started_sys)?;

    let mut command_records = Vec::with_capacity(planned.len());
    let mut rc = 0i32;

    for (idx, item) in planned.iter().enumerate() {
        let index = idx + 1;
        let display = item.display();
        let parsed = match item {
            PlannedInput::StringCommand(cmd) => verify_parse_command(cmd, target),
            PlannedInput::Argv(argv) => verify_parse_argv(argv, target),
        };
        let stdout_path = run_dir.join(format!("command-{index}-stdout.log"));
        let stderr_path = run_dir.join(format!("command-{index}-stderr.log"));
        let cmd_started_sys = SystemTime::now();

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
                    JsonValue::String(format_utc_iso(cmd_started_sys)),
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
                let req = WorkRunRequest {
                    root: target.to_path_buf(),
                    commands: vec![WorkCommand {
                        display: display.clone(),
                        argv: verify_execution_argv(&argv, target),
                        env: env_map.clone(),
                        nodeids: Vec::new(),
                    }],
                    timeout_s: Some(timeout_s),
                    env: Some(process_env()),
                    tree_fingerprint: tree_before.clone(),
                    inherited_test_env: Some(inherited_env.clone()),
                    verify_manifest_id: None,
                    reuse_enabled: false,
                    reuse_candidates: Vec::new(),
                };
                let report =
                    work_run(&req).map_err(|err| format!("verification engine failed: {err}"))?;
                let cmd_completed_sys = SystemTime::now();
                let env_names: Vec<JsonValue> =
                    env_map.keys().cloned().map(JsonValue::String).collect();
                if let Some(cmd_report) = report.gate.as_ref().and_then(|g| g.commands.first()) {
                    let record = build_executed_command_record(
                        &display,
                        &argv,
                        env_names,
                        cmd_report,
                        cmd_started_sys,
                        cmd_completed_sys,
                        &stdout_path,
                        &stderr_path,
                    )?;
                    let cmd_status = record
                        .get("status")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("");
                    let exit_code = record
                        .get("exit_code")
                        .and_then(JsonValue::as_i64)
                        .map(|c| c as i32);
                    match cmd_status {
                        "timed_out" => rc = 124,
                        "busy" if rc == 0 => rc = BUSY_EXIT_CODE,
                        "failed" if rc == 0 => {
                            rc = exit_code.filter(|&c| c != 0).unwrap_or(127);
                        }
                        _ => {}
                    }
                    command_records.push(record);
                }
            }
        }
    }

    let completed_sys = SystemTime::now();
    let duration_seconds = started_inst.elapsed().as_secs_f64();
    let (tree_after, _) = read_worktree_identity(target);
    let tree_stable = match (&tree_before, &tree_after) {
        (Some(before), Some(after)) => Some(before == after),
        _ => None,
    };

    let (status, rc) = terminal_status(&command_records, planned_display.len(), rc);

    let parsed_commands: Vec<ReceiptCommand> = command_records
        .iter()
        .filter_map(|v| serde_json::from_value(v.clone()).ok())
        .collect();
    let mut view = ReceiptView {
        run_id: Some(run_id.clone()),
        status: Some(status.to_string()),
        tree_stable,
        tree_fingerprint: tree_before.clone(),
        reused_from: None,
        verify_manifest_id: None,
        inherited_test_env: Some(inherited_env.clone()),
        planned_commands: Some(planned_display.to_vec()),
        argv_file_hashes: argv_hashes.clone(),
        started_at: Some(format_utc_iso(started_sys)),
        completed_at: Some(format_utc_iso(completed_sys)),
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
        head_before
            .clone()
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
    receipt.insert("changes_patch_sha256".into(), JsonValue::Null);
    receipt.insert("gating".into(), JsonValue::Object(gating));
    if let Some(git) = read_git_snapshot(target, head_before.as_deref()) {
        receipt.insert("git".into(), git);
    }

    write_receipt_json(&run_dir, &receipt)?;
    Ok((receipt, rc))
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

fn format_utc_iso(t: SystemTime) -> String {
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

fn verify_execution_argv(argv: &[String], target: &Path) -> Vec<String> {
    let mut execution_argv = argv.to_vec();
    let Some(first) = execution_argv.first() else {
        return execution_argv;
    };
    if !token_is_path(first) {
        return execution_argv;
    }
    let expanded = expand_user(Path::new(first));
    if first == "~" || first.starts_with("~/") || first.starts_with("~\\") {
        execution_argv[0] = expanded.to_string_lossy().into_owned();
    }
    #[cfg(windows)]
    {
        let executable_path = if expanded.is_absolute() {
            expanded
        } else {
            target.join(expanded)
        };
        if let Some(hosted) = windows_script_execution_argv(&executable_path, &execution_argv[1..])
        {
            return hosted;
        }
    }
    #[cfg(not(windows))]
    let _ = target;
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
    let interpreter = which_executable(&token, None)?;
    let mut out = vec![
        interpreter.to_string_lossy().into_owned(),
        script.to_string_lossy().into_owned(),
    ];
    out.extend(script_args.iter().cloned());
    Some(out)
}

#[cfg(windows)]
fn read_script_shebang_token(script: &Path) -> Option<String> {
    use std::io::Read;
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
    path_override: Option<&std::ffi::OsStr>,
) -> Result<(), String> {
    if argv0.trim().is_empty() {
        return Err(format!("verification command is not resolvable: {argv0}"));
    }
    if token_is_path(argv0) {
        let mut p = expand_user(Path::new(argv0));
        if !p.is_absolute() {
            p = target.join(p);
        }
        if !p.exists() {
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

fn which_executable(name: &str, path_override: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let path_var = path_override
        .map(OsString::from)
        .or_else(|| std::env::var_os("PATH"))?;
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
                c if c.is_whitespace() => {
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
            ch if ch.is_whitespace() && !in_single && !in_double => {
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
    let raw_basename = spelling.rsplit('/').next().unwrap_or(&spelling);
    // Strip Windows drive prefix if present (e.g. C:cmd.exe -> cmd.exe).
    let no_drive = if raw_basename.len() >= 2 && raw_basename.as_bytes()[1] == b':' {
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
        if argument.len() > POLICY_MAX_ARGUMENT_LENGTH {
            return Some(launcher.to_string());
        }
        let mut candidates = vec![argument.as_str()];
        if let Some((_, val)) = argument.split_once('=') {
            candidates.push(val);
        }
        for value in candidates {
            if let Some(name) = policy_blocked_value(value, launcher, depth) {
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

fn policy_blocked_value(value: &str, launcher: &str, depth: usize) -> Option<String> {
    let trimmed = value.trim_matches(|c| c == '"' || c == '\'');
    let name = normalize_policy_executable(trimmed);
    if HIGH_RISK_COMMANDS.contains(&name.as_str()) {
        return Some(name);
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

// ---------------------------------------------------------------------------
// argv_file_hashes (parity with engines/verify/src/work_gate.rs & verify_argv_files.py)
// ---------------------------------------------------------------------------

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
            let path = expand_user(Path::new(arg));
            let path = if path.is_absolute() {
                path
            } else {
                root.join(path)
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
                let Ok(data) = fs::read(&canonical) else {
                    return (None, None);
                };
                if data.len() as u64 > MAX_ARGV_FILE_BYTES {
                    return (None, Some("argv_file_too_large".to_string()));
                }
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
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["check-ignore", "--quiet"])
        .arg(path)
        .output()
        .ok()?;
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
}
