//! Required-check gating and reuse decisions for the work-verify cutover.
//!
//! Rust now owns the verdict the Python gate used to compute:
//! - which `verify/required-check.json` declaration applies (base-pinned,
//!   with the same tip -> HEAD -> worktree fallback chain and stamp fields),
//! - whether a receipt ran the required check, passed tests, and covered the
//!   required-test plan,
//! - whether an older passing receipt may be reused for an identical tree.
//!
//! Python keeps only I/O: reading receipt files, writing the new receipt, and
//! forwarding this module's stamp. Fail-closed: a missing, unreadable,
//! malformed, timed-out, failed, or plan-incomplete input is never eligible.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::hermetic::{BaseSourceKind, REQUIRED_CHECK_PATH, resolve_base};
use crate::planner::Plan;
use crate::work_plan::{Git, is_repo_path, plan_snapshot, planner_env, worktree_tree};

pub const DECLARATION_SCHEMA: &str = "brigade.verify_required_check.v1";
pub const PLAN_SCHEMA_VERSION: u64 = 1;
/// Largest declaration read from Git or the working tree (1 MiB).
pub const MAX_DECLARATION_BYTES: usize = 1024 * 1024;
const MAX_LOCAL_TEST_FILES: usize = 20;
const TEST_ENV_OVERRIDES: [&str; 3] = ["PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTHONPATH"];
const SINGLE_OPTIONS: [&str; 2] = ["-v", "-vv"];
const NUMBER_OPTIONS: [&str; 3] = ["-n", "--timeout", "--durations"];
const TRACEBACK_STYLES: [&str; 6] = ["auto", "long", "short", "line", "native", "no"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    RequiredCheck,
    AuditOnly,
    Unresolved,
}

impl PolicyMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::RequiredCheck => "required_check",
            Self::AuditOnly => "audit_only",
            Self::Unresolved => "unresolved",
        }
    }
}

/// One loaded required-check policy, mirroring the Python `_GatePolicy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatePolicy {
    pub mode: PolicyMode,
    pub reason: String,
    pub argv_prefix: Vec<String>,
    pub needs_arguments: bool,
    pub needs_passed_tests: bool,
    pub needs_plan_coverage: bool,
    pub base_commit: Option<String>,
    pub declaration_sha256: Option<String>,
    pub fallback_source: Option<String>,
    pub base_message: Option<String>,
    pub error: Option<String>,
}

impl GatePolicy {
    fn new(mode: PolicyMode, reason: impl Into<String>) -> Self {
        Self {
            mode,
            reason: reason.into(),
            argv_prefix: Vec::new(),
            needs_arguments: false,
            needs_passed_tests: false,
            needs_plan_coverage: false,
            base_commit: None,
            declaration_sha256: None,
            fallback_source: None,
            base_message: None,
            error: None,
        }
    }

    fn with_fallback(mut self, source: impl Into<String>) -> Self {
        self.fallback_source = Some(source.into());
        self
    }

    /// Whether a stored stamp still belongs to this policy and tree.
    pub fn matches(&self, stamp: &Map<String, Value>, current_tree: Option<&str>) -> bool {
        let plan = stamp.get("plan");
        let mode = stamp.get("mode").and_then(Value::as_str);
        let declaration = stamp.get("declaration_sha256").and_then(Value::as_str);
        let fallback = stamp.get("fallback_source").and_then(Value::as_str);
        let plan_ok = !self.needs_plan_coverage
            || (plan.is_some_and(|plan| {
                plan.get("schema_version").and_then(Value::as_u64) == Some(PLAN_SCHEMA_VERSION)
                    && self.base_commit.is_some()
                    && self.fallback_source.is_none()
                    && plan.get("base_commit").and_then(Value::as_str)
                        == self.base_commit.as_deref()
                    && current_tree.is_some()
                    && plan.get("snapshot_tree").and_then(Value::as_str) == current_tree
            }));
        mode == Some(self.mode.label())
            && declaration == self.declaration_sha256.as_deref()
            && fallback == self.fallback_source.as_deref()
            && plan_ok
    }

    /// Build the receipt stamp for this policy, exactly like the Python shape.
    pub fn stamp(&self, eligible: bool, reason: &str) -> Map<String, Value> {
        let mut stamp = Map::new();
        stamp.insert("mode".into(), Value::String(self.mode.label().into()));
        stamp.insert("eligible".into(), Value::Bool(eligible));
        stamp.insert("reason".into(), Value::String(reason.into()));
        stamp.insert("plan_coverage".into(), Value::String("not_checked".into()));
        if let Some(declaration) = &self.declaration_sha256 {
            stamp.insert(
                "declaration_sha256".into(),
                Value::String(declaration.clone()),
            );
        }
        if let Some(base) = &self.base_commit {
            stamp.insert("base_commit".into(), Value::String(base.clone()));
        }
        if let Some(fallback) = &self.fallback_source {
            stamp.insert("fallback_source".into(), Value::String(fallback.clone()));
        }
        stamp
    }
}

fn parse_declaration(raw: &[u8], commit: Option<&str>) -> GatePolicy {
    let payload: Value = match serde_json::from_slice(raw) {
        Ok(value) => value,
        Err(err) => {
            let mut policy = GatePolicy::new(PolicyMode::Unresolved, "declaration_invalid");
            policy.error = Some(err.to_string());
            return policy;
        }
    };
    let Some(payload) = payload.as_object() else {
        let mut policy = GatePolicy::new(PolicyMode::Unresolved, "declaration_invalid");
        policy.error = Some(format!("expected schema {DECLARATION_SCHEMA}"));
        return policy;
    };
    if payload.get("schema").and_then(Value::as_str) != Some(DECLARATION_SCHEMA) {
        let mut policy = GatePolicy::new(PolicyMode::Unresolved, "declaration_invalid");
        policy.error = Some(format!("expected schema {DECLARATION_SCHEMA}"));
        return policy;
    }
    let prefix: Vec<String> = match payload.get("argv_prefix") {
        Some(Value::Array(items)) if !items.is_empty() => {
            let parsed: Option<Vec<String>> = items
                .iter()
                .map(|item| item.as_str().map(str::to_string))
                .collect();
            match parsed {
                Some(parsed) if !parsed[0].trim().is_empty() => parsed,
                _ => {
                    let mut policy = GatePolicy::new(PolicyMode::Unresolved, "declaration_invalid");
                    policy.error = Some("argv_prefix must be a nonempty command array".into());
                    return policy;
                }
            }
        }
        _ => {
            let mut policy = GatePolicy::new(PolicyMode::Unresolved, "declaration_invalid");
            policy.error = Some("argv_prefix must be a nonempty command array".into());
            return policy;
        }
    };
    if prefix.iter().any(|arg| {
        arg.chars().any(|ch| {
            ch == '`' || matches!(ch, '\n' | '\r' | '\u{2028}' | '\u{2029}') || is_control(ch)
        })
    }) {
        let mut policy = GatePolicy::new(PolicyMode::Unresolved, "declaration_invalid");
        policy.error =
            Some("argv_prefix cannot contain backticks, line breaks, or control characters".into());
        return policy;
    }
    let needs_arguments = payload.get("needs_arguments").and_then(Value::as_bool);
    let needs_passed_tests = payload.get("needs_passed_tests").and_then(Value::as_bool);
    let needs_plan_coverage = match payload.get("needs_plan_coverage") {
        None => Some(false),
        Some(value) => value.as_bool(),
    };
    let (Some(needs_arguments), Some(needs_passed_tests), Some(needs_plan_coverage)) =
        (needs_arguments, needs_passed_tests, needs_plan_coverage)
    else {
        let mut policy = GatePolicy::new(PolicyMode::Unresolved, "declaration_invalid");
        policy.error = Some(
            "needs_arguments and needs_passed_tests must be booleans (needs_plan_coverage too when present)"
                .into(),
        );
        return policy;
    };
    if needs_plan_coverage && !(needs_arguments && needs_passed_tests) {
        let mut policy = GatePolicy::new(PolicyMode::Unresolved, "declaration_invalid");
        policy.error =
            Some("needs_plan_coverage requires needs_arguments and needs_passed_tests".into());
        return policy;
    }
    GatePolicy {
        mode: PolicyMode::RequiredCheck,
        reason: "passed_required_check".into(),
        argv_prefix: prefix,
        needs_arguments,
        needs_passed_tests,
        needs_plan_coverage,
        base_commit: commit.map(str::to_string),
        declaration_sha256: Some(crate::sha256::sha256_hex(raw)),
        fallback_source: None,
        base_message: None,
        error: None,
    }
}

fn is_control(ch: char) -> bool {
    matches!(ch, '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{9f}')
}

fn unreadable(detail: impl Into<String>) -> GatePolicy {
    let mut policy = GatePolicy::new(PolicyMode::Unresolved, "declaration_unreadable");
    policy.error = Some(detail.into());
    policy
}

fn committed_policy(git: &Git<'_>, commit: &str) -> Result<Option<GatePolicy>> {
    let raw = git.run(&[
        "ls-tree",
        "--full-tree",
        "-l",
        "-z",
        commit,
        "--",
        REQUIRED_CHECK_PATH,
    ])?;
    if raw.is_empty() {
        return Ok(None);
    }
    let record = raw
        .split(|b| *b == 0)
        .find(|part| !part.is_empty())
        .unwrap_or(b"");
    let Some(tab) = record.iter().position(|b| *b == b'\t') else {
        return Ok(Some(unreadable(
            "Git could not read the declaration's tree entry",
        )));
    };
    let metadata: Vec<&[u8]> = record[..tab]
        .split(|b| *b == b' ')
        .filter(|field| !field.is_empty())
        .collect();
    if metadata.len() != 4
        || !matches!(metadata[0], b"100644" | b"100755")
        || metadata[1] != b"blob"
    {
        return Ok(Some(unreadable("the declaration must be a regular file")));
    }
    let Ok(size) = std::str::from_utf8(metadata[3])
        .unwrap_or("")
        .parse::<usize>()
    else {
        return Ok(Some(unreadable(
            "the declaration exceeds the size limit or Git could not determine its size",
        )));
    };
    if size > MAX_DECLARATION_BYTES {
        return Ok(Some(unreadable(
            "the declaration exceeds the size limit or Git could not determine its size",
        )));
    }
    let oid = String::from_utf8_lossy(metadata[2]).into_owned();
    let blob = git.run(&["cat-file", "blob", &oid])?;
    Ok(Some(parse_declaration(&blob, Some(commit))))
}

fn worktree_policy(root: &Path) -> GatePolicy {
    let path = root.join(REQUIRED_CHECK_PATH);
    let mut file = match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return GatePolicy::new(PolicyMode::AuditOnly, "audit_only").with_fallback("none");
        }
        Err(err) => return unreadable(err.to_string()).with_fallback("worktree"),
        Ok(metadata) if !metadata.is_file() => {
            return unreadable("the declaration must be a regular file").with_fallback("worktree");
        }
        Ok(_) => match fs::File::open(&path) {
            Ok(file) => file,
            Err(err) => return unreadable(err.to_string()).with_fallback("worktree"),
        },
    };
    let mut raw = Vec::new();
    use std::io::Read;
    if let Err(err) = file
        .by_ref()
        .take(MAX_DECLARATION_BYTES as u64 + 1)
        .read_to_end(&mut raw)
    {
        return unreadable(err.to_string()).with_fallback("worktree");
    }
    let policy = if raw.len() > MAX_DECLARATION_BYTES {
        unreadable("the declaration exceeds the size limit")
    } else {
        parse_declaration(&raw, None)
    };
    policy.with_fallback("worktree")
}

fn fallback_policy(
    root: &Path,
    base_message: Option<String>,
    default_branch_tip: Option<&str>,
) -> GatePolicy {
    let env = planner_env();
    let git = Git::new(root, env, None);
    if let Some(tip) = default_branch_tip {
        match committed_policy(&git, tip) {
            Ok(Some(mut policy)) => {
                policy.fallback_source = Some("default_branch_tip".into());
                policy.base_message = base_message;
                return policy;
            }
            Ok(None) => {}
            Err(err) => return fallback_error(err, base_message),
        }
    }
    match git.run(&["rev-parse", "--verify", "--quiet", "HEAD^{commit}"]) {
        Ok(head) => {
            let head = String::from_utf8_lossy(&head).trim().to_string();
            if !head.is_empty() {
                match committed_policy(&git, &head) {
                    Ok(Some(mut policy)) => {
                        policy.fallback_source = Some("head".into());
                        policy.base_message = base_message;
                        return policy;
                    }
                    Ok(None) => {}
                    Err(err) => return fallback_error(err, base_message),
                }
            }
        }
        // Python's `_git` returns a failed process for ordinary errors and
        // falls through; only a timeout aborts the policy lookup.
        Err(err) if err.to_string().contains("timed out") => {
            let mut policy = GatePolicy::new(PolicyMode::Unresolved, "policy_timeout");
            policy.base_message = base_message;
            return policy;
        }
        Err(_) => {}
    }
    let mut policy = worktree_policy(root);
    policy.base_message = base_message;
    policy
}

/// A failed base-pinned declaration read is never an audit-only pass.
fn fallback_error(err: anyhow::Error, base_message: Option<String>) -> GatePolicy {
    let mut policy = if err.to_string().contains("timed out") {
        GatePolicy::new(PolicyMode::Unresolved, "policy_timeout")
    } else {
        unreadable(err.to_string())
    };
    policy.base_message = base_message;
    policy
}

/// Load the effective required-check policy with the Python gate's fallback
/// chain. `deadline` mirrors the Stop/closeout budget; `None` keeps the lazy
/// verify-facts path without a Stop deadline.
pub fn load_policy(root: &Path, deadline: Option<Instant>) -> GatePolicy {
    let caller_env = crate::hermetic::process_env();
    let resolution = resolve_base(root, None, None, &caller_env);
    let base_message = resolution.message.clone();
    match resolution.source {
        BaseSourceKind::MergeBase | BaseSourceKind::NoRemote => {
            let Some(commit) = resolution.commit else {
                return GatePolicy::new(PolicyMode::AuditOnly, "audit_only");
            };
            let env = planner_env();
            let git = Git::new(root, env, deadline);
            match committed_policy(&git, &commit) {
                Ok(Some(policy)) => policy,
                Ok(None) => GatePolicy::new(PolicyMode::AuditOnly, "audit_only"),
                Err(err) if err.to_string().contains("timed out") => {
                    GatePolicy::new(PolicyMode::Unresolved, "policy_timeout")
                }
                Err(err) => unreadable(err.to_string()),
            }
        }
        BaseSourceKind::DefaultBranchTip => {
            let tip = resolution.commit.clone();
            fallback_policy(root, base_message, tip.as_deref())
        }
        BaseSourceKind::Head => fallback_policy(root, base_message, None),
        BaseSourceKind::Worktree => {
            let mut policy = worktree_policy(root);
            policy.base_message = base_message;
            policy
        }
        BaseSourceKind::None => fallback_policy(root, base_message, None),
    }
}

/// One recorded command in a verify receipt.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReceiptCommand {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_outcomes: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_outcomes: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_summary: Option<String>,
}

/// The receipt fields the verdict reads. Unknown fields are ignored.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReceiptView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_stable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reused_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_manifest_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherited_test_env: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planned_commands: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv_file_hashes: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gating: Option<Map<String, Value>>,
    #[serde(default)]
    pub commands: Vec<ReceiptCommand>,
}

impl ReceiptView {
    pub fn from_json(value: &Value) -> Result<Self> {
        serde_json::from_value(value.clone()).context("decoding verify receipt")
    }

    fn blocked_reason(&self) -> Option<&'static str> {
        if self.status.as_deref() != Some("completed") {
            return Some("not_completed");
        }
        if self.tree_stable == Some(false) {
            return Some("tree_changed_during_run");
        }
        None
    }
}

fn outcome_counts(value: &Value) -> Option<(i64, i64, i64, bool)> {
    let map = value.as_object()?;
    let count = |key: &str| -> Option<i64> {
        match map.get(key) {
            None => Some(0),
            Some(value) => value.as_i64(),
        }
    };
    let passed = count("passed")?;
    let failed = count("failed")?;
    let errors = count("errors")?;
    let no_tests = map.get("no_tests_ran").and_then(Value::as_bool);
    let ran = [
        "passed", "failed", "errors", "skipped", "xfailed", "xpassed",
    ]
    .iter()
    .filter_map(|key| map.get(*key).and_then(Value::as_i64))
    .sum::<i64>();
    Some((passed, failed, errors, no_tests.unwrap_or(ran == 0)))
}

/// Process-level evidence: the command exited zero and was not rejected.
fn command_succeeded(command: &ReceiptCommand) -> bool {
    command.status.as_deref() == Some("completed") && command.exit_code == Some(0)
}

/// Whether a command record shows passed tests.
///
/// Legacy receipts carry pytest's parsed `test_outcomes`; newer Rust gate
/// reports carry `event_outcomes` from the JSONL protocol. Either is accepted
/// only with at least one pass and no failure/error. Without outcome evidence
/// the process's zero exit is the fail-closed floor: a nonzero exit, timeout,
/// or rejected command never counts.
pub fn tests_passed(command: &ReceiptCommand) -> bool {
    let Some(value) = command
        .test_outcomes
        .as_ref()
        .or(command.event_outcomes.as_ref())
    else {
        // No outcome evidence (collect-only, an unknown runner, or a bare
        // exit) never satisfies `needs_passed_tests`.
        return false;
    };
    match outcome_counts(value) {
        Some((passed, failed, errors, no_tests)) => {
            passed > 0 && failed == 0 && errors == 0 && !no_tests
        }
        None => false,
    }
}

fn required_check_verdict(receipt: &ReceiptView, policy: &GatePolicy) -> (bool, String) {
    let prefix = &policy.argv_prefix;
    let matches: Vec<&ReceiptCommand> = receipt
        .commands
        .iter()
        .filter(|record| {
            record
                .argv
                .as_ref()
                .is_some_and(|argv| argv.len() >= prefix.len() && &argv[..prefix.len()] == prefix)
        })
        .collect();
    if matches.is_empty() {
        return (false, "not_the_required_check".into());
    }
    let selected: Vec<&&ReceiptCommand> = matches
        .iter()
        .filter(|record| {
            !policy.needs_arguments
                || record
                    .argv
                    .as_ref()
                    .is_some_and(|argv| argv.len() > prefix.len())
        })
        .collect();
    if selected.is_empty() {
        return (false, "no_selector".into());
    }
    if policy.needs_passed_tests && !selected.iter().any(|record| tests_passed(record)) {
        return (false, "no_tests_passed".into());
    }
    (true, "passed_required_check".into())
}

fn coverage_path(arg: &str) -> Option<String> {
    let path = arg.strip_prefix("./").unwrap_or(arg);
    let valid =
        is_repo_path(path) && !path.starts_with('@') && !path.contains(['*', '?', '[', ']']);
    valid.then(|| path.to_string())
}

fn command_files(argv: &[String], entries: &crate::work_plan::TreeEntries) -> BTreeSet<String> {
    let mut files = BTreeSet::new();
    let mut index = 0;
    let mut parse_options = true;
    while index < argv.len() {
        let arg = &argv[index];
        index += 1;
        if parse_options && arg.starts_with('-') {
            if arg == "--" {
                parse_options = false;
                continue;
            }
            if SINGLE_OPTIONS.contains(&arg.as_str())
                || (arg == "-p" && argv.get(index).map(String::as_str) == Some("xdist"))
            {
                if arg == "-p" {
                    index += 1;
                }
                continue;
            }
            let (option, separator, mut value) = match arg.split_once('=') {
                Some((option, value)) => (option, true, value.to_string()),
                None => (arg.as_str(), false, String::new()),
            };
            if !NUMBER_OPTIONS.contains(&option) && option != "--tb" {
                return BTreeSet::new();
            }
            if !separator {
                value = argv.get(index).cloned().unwrap_or_default();
                index += 1;
            }
            if option == "--tb" {
                if !TRACEBACK_STYLES.contains(&value.as_str()) {
                    return BTreeSet::new();
                }
            } else {
                let valid = if option == "--timeout" {
                    value.chars().all(|ch| ch.is_ascii_digit() || ch == '.')
                        && value.chars().filter(|ch| *ch == '.').count() <= 1
                        && value.chars().any(|ch| ch.is_ascii_digit())
                } else {
                    !value.is_empty() && value.chars().all(|ch| ch.is_ascii_digit())
                };
                if !valid {
                    return BTreeSet::new();
                }
            }
            continue;
        }
        let Some(path) = coverage_path(arg) else {
            return BTreeSet::new();
        };
        let Some(entry) = entries.get(&path) else {
            return BTreeSet::new();
        };
        if !crate::work_plan::regular_mode(&entry.mode) {
            return BTreeSet::new();
        }
        files.insert(path);
    }
    files
}

fn narrows_selection(arg: &str) -> bool {
    let option = arg.split('=').next().unwrap_or(arg);
    matches!(
        option,
        "-k" | "-m"
            | "--deselect"
            | "--ignore"
            | "--ignore-glob"
            | "--lf"
            | "--last-failed"
            | "--ff"
            | "--failed-first"
            | "--nf"
            | "--new-first"
            | "--sw"
            | "--stepwise"
            | "--sw-skip"
            | "--stepwise-skip"
    ) || (arg.starts_with("-k") && arg.len() > 2)
        || (arg.starts_with("-m") && arg.len() > 2)
}

fn covered_files(
    receipt: &ReceiptView,
    policy: &GatePolicy,
    entries: &crate::work_plan::TreeEntries,
) -> BTreeSet<String> {
    if let Some(inherited) = receipt
        .inherited_test_env
        .as_ref()
        .and_then(Value::as_object)
    {
        let env_names: BTreeSet<String> = inherited
            .keys()
            .map(|key| key.to_ascii_uppercase())
            .collect();
        if inherited.get("pythonpath_set").and_then(Value::as_bool) == Some(true)
            || TEST_ENV_OVERRIDES
                .iter()
                .any(|name| env_names.contains(*name))
        {
            return BTreeSet::new();
        }
    }
    let mut covered = BTreeSet::new();
    let prefix = &policy.argv_prefix;
    for record in &receipt.commands {
        let Some(argv) = &record.argv else {
            continue;
        };
        // Check the prefix before slicing: a short command is simply not a
        // contributing command, never a panic.
        if argv.len() < prefix.len() || &argv[..prefix.len()] != prefix {
            continue;
        }
        let env_override = record.env.as_ref().is_some_and(|names| {
            names
                .iter()
                .any(|name| TEST_ENV_OVERRIDES.contains(&name.to_ascii_uppercase().as_str()))
        });
        if env_override || !tests_passed(record) {
            continue;
        }
        let selectors = &argv[prefix.len()..];
        // Legacy receipts record pytest's deselected count. Rust event
        // outcomes have no such field, so a missing count falls back to
        // rejecting any argv option that narrows collection.
        let selection_complete = match recorded_deselected(record) {
            Some(deselected) => deselected == 0,
            None => !selectors.iter().any(|arg| narrows_selection(arg)),
        };
        if selection_complete {
            covered.extend(command_files(selectors, entries));
        }
    }
    covered
}

fn recorded_deselected(record: &ReceiptCommand) -> Option<i64> {
    [&record.test_outcomes, &record.event_outcomes]
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_object())
        .find_map(|outcomes| outcomes.get("deselected").and_then(Value::as_i64))
}

fn stamp_plan(
    root: &Path,
    receipt: &ReceiptView,
    policy: &GatePolicy,
    stamp: &mut Map<String, Value>,
) {
    let base = if policy.fallback_source.is_none() {
        policy.base_commit.clone()
    } else {
        None
    };
    let tree = receipt.tree_fingerprint.clone();
    let mut plan = Map::new();
    plan.insert("schema_version".into(), Value::from(PLAN_SCHEMA_VERSION));
    plan.insert("mode".into(), Value::String("not_checked".into()));
    plan.insert(
        "base_commit".into(),
        base.clone().map(Value::String).unwrap_or(Value::Null),
    );
    plan.insert(
        "snapshot_tree".into(),
        tree.clone().map(Value::String).unwrap_or(Value::Null),
    );
    plan.insert("required_files".into(), Value::Array(Vec::new()));
    plan.insert("missing_files".into(), Value::Array(Vec::new()));
    plan.insert("run_argv".into(), Value::Array(Vec::new()));
    stamp.insert("plan".into(), Value::Object(plan.clone()));
    if receipt.blocked_reason().is_some() {
        return;
    }
    if receipt.reused_from.is_some() {
        stamp.insert("eligible".into(), Value::Bool(false));
        stamp.insert("reason".into(), Value::String("missing_gating".into()));
        return;
    }
    if base.is_none() || tree.is_none() || receipt.tree_stable != Some(true) {
        let reason = if base.is_none() {
            "plan_base_unresolved"
        } else {
            "plan_tree_unavailable"
        };
        stamp.insert("eligible".into(), Value::Bool(false));
        stamp.insert("reason".into(), Value::String(reason.into()));
        return;
    }
    let base = base.unwrap();
    let tree = tree.unwrap();
    let deadline = Some(Instant::now() + std::time::Duration::from_secs(60));
    match plan_snapshot(root, &base, &tree, deadline, None) {
        Ok((fields, _config, entries)) => {
            if fields.mode == "unconfigured" {
                plan.insert("mode".into(), Value::String("unconfigured".into()));
                plan.insert(
                    "reason".into(),
                    Value::String("A required-test planner is not configured at the base.".into()),
                );
            } else if fields.mode == "full"
                || fields.tests.len() > MAX_LOCAL_TEST_FILES
                || fields
                    .test_files_total
                    .is_some_and(|total| total == fields.tests.len() as u64)
            {
                plan.insert("mode".into(), Value::String("ci_required".into()));
                plan.insert(
                    "required_files".into(),
                    Value::Array(fields.tests.iter().cloned().map(Value::String).collect()),
                );
                plan.insert(
                    "reason".into(),
                    Value::String(
                        "Required CI on the head commit is the check for this change.".into(),
                    ),
                );
            } else {
                let required = fields.tests;
                if required
                    .iter()
                    .any(|path| coverage_path(path).as_deref() != Some(path))
                {
                    stamp.insert("eligible".into(), Value::Bool(false));
                    stamp.insert("reason".into(), Value::String("plan_error".into()));
                    plan.insert("mode".into(), Value::String("error".into()));
                    plan.insert(
                        "reason".into(),
                        Value::String(
                            "planner selected paths that cannot be used as whole test files".into(),
                        ),
                    );
                    stamp.insert("plan".into(), Value::Object(plan));
                    return;
                }
                let covered = covered_files(receipt, policy, &entries);
                let missing: Vec<String> = required
                    .iter()
                    .filter(|path| !covered.contains(*path))
                    .cloned()
                    .collect();
                plan.insert("mode".into(), Value::String("selective".into()));
                plan.insert(
                    "required_files".into(),
                    Value::Array(required.iter().cloned().map(Value::String).collect()),
                );
                plan.insert(
                    "missing_files".into(),
                    Value::Array(missing.iter().cloned().map(Value::String).collect()),
                );
                plan.insert(
                    "run_argv".into(),
                    Value::Array(
                        [policy.argv_prefix.clone(), required.clone()]
                            .concat()
                            .into_iter()
                            .map(Value::String)
                            .collect(),
                    ),
                );
                if !missing.is_empty() {
                    stamp.insert("eligible".into(), Value::Bool(false));
                    stamp.insert("reason".into(), Value::String("plan_files_missing".into()));
                }
            }
        }
        Err(err) => {
            let reason = {
                let text = err.to_string();
                let joined = text.split_whitespace().collect::<Vec<_>>().join(" ");
                joined.chars().take(200).collect::<String>()
            };
            plan.insert("mode".into(), Value::String("error".into()));
            plan.insert("reason".into(), Value::String(reason));
            stamp.insert("eligible".into(), Value::Bool(false));
            stamp.insert("reason".into(), Value::String("plan_error".into()));
        }
    }
    stamp.insert("plan".into(), Value::Object(plan));
}

/// Compute and attach the gating stamp before a verify receipt is digested.
pub fn stamp_gating(root: &Path, receipt: &mut ReceiptView) -> Map<String, Value> {
    let problem = receipt.blocked_reason();
    if let Some(previous) = receipt.gating.clone() {
        // A canceled finalization can invalidate a verdict it already stamped.
        let mut previous = previous;
        if let Some(problem) = problem {
            previous.insert("eligible".into(), Value::Bool(false));
            previous.insert("reason".into(), Value::String(problem.into()));
        }
        receipt.gating = Some(previous.clone());
        return previous;
    }
    let policy = load_policy(root, None);
    let (eligible, reason) = if let Some(problem) = problem {
        (false, problem.to_string())
    } else if policy.mode == PolicyMode::Unresolved {
        (false, policy.reason.clone())
    } else if receipt.verify_manifest_id.is_some() && !policy.needs_plan_coverage {
        (true, "manifest_run".to_string())
    } else if policy.mode == PolicyMode::AuditOnly {
        (true, "audit_only".to_string())
    } else {
        required_check_verdict(receipt, &policy)
    };
    let mut stamp = policy.stamp(eligible, &reason);
    if policy.needs_plan_coverage {
        stamp_plan(root, receipt, &policy, &mut stamp);
    }
    receipt.gating = Some(stamp.clone());
    stamp
}

/// Read a stored verdict: a missing stamp requires a repository policy decision.
pub fn receipt_is_gating(receipt: &ReceiptView) -> (bool, String) {
    if let Some(problem) = receipt.blocked_reason() {
        return (false, problem.into());
    }
    let Some(stamp) = &receipt.gating else {
        return (false, "missing_gating".into());
    };
    match (stamp.get("eligible"), stamp.get("reason")) {
        (Some(Value::Bool(eligible)), Some(Value::String(reason))) => (*eligible, reason.clone()),
        _ => (false, "invalid_gating".into()),
    }
}

/// Return the stamp to copy if the source receipt still belongs to the current policy.
pub fn reuse_gating(
    root: &Path,
    receipt: &ReceiptView,
    current_tree: Option<&str>,
) -> Option<Map<String, Value>> {
    if receipt.blocked_reason().is_some() {
        return None;
    }
    let policy = load_policy(root, None);
    if policy.mode == PolicyMode::Unresolved {
        return None;
    }
    let (_, reason) = receipt_is_gating(receipt);
    if reason == "missing_gating" && policy.mode == PolicyMode::AuditOnly {
        return Some(policy.stamp(true, "audit_only"));
    }
    let stamp = receipt.gating.as_ref()?;
    let current_tree = current_tree
        .map(str::to_string)
        .or_else(|| worktree_fingerprint(root));
    if reason != "invalid_gating"
        && reason != "plan_error"
        && policy.matches(stamp, current_tree.as_deref())
    {
        return Some(stamp.clone());
    }
    None
}

/// Evaluate a saved receipt against a loaded policy and tree without I/O.
pub fn evaluate_receipt(
    policy: &GatePolicy,
    receipt: &ReceiptView,
    tree: Option<&str>,
) -> (bool, String) {
    if policy.mode == PolicyMode::Unresolved {
        return (false, policy.reason.clone());
    }
    if policy.mode == PolicyMode::AuditOnly {
        return match receipt.blocked_reason() {
            None => (true, "audit_only".into()),
            Some(problem) => (false, problem.into()),
        };
    }
    if let Some(problem) = receipt.blocked_reason() {
        return (false, problem.into());
    }
    if policy.needs_plan_coverage && policy.fallback_source.is_some() {
        return (false, "plan_base_unresolved".into());
    }
    let (eligible, reason) = receipt_is_gating(receipt);
    if let Some(stamp) = &receipt.gating {
        if reason != "invalid_gating" && !policy.matches(stamp, tree) {
            return (false, "policy_changed".into());
        }
    }
    (eligible, reason)
}

fn worktree_fingerprint(root: &Path) -> Option<String> {
    let env = planner_env();
    crate::work_plan::worktree_tree(root, &env, None)
        .ok()
        .map(|(tree, _)| tree)
}

/// Decide whether a candidate receipt may be reused for this tree.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReuseRequest {
    pub root: PathBuf,
    pub tree_fingerprint: Option<String>,
    pub planned_display: Vec<String>,
    pub commands: Vec<Vec<String>>,
    /// Candidate receipts, newest first. Python only reads and bounds them.
    pub candidates: Vec<ReceiptView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReuseDecision {
    /// Position of the selected candidate in the request's newest-first list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_index: Option<usize>,
    pub receipt: Option<ReceiptView>,
    pub gating: Option<Map<String, Value>>,
    pub reason: Option<String>,
}

/// Port of `verify_argv_files.select_reuse_receipt` + `reusable_receipt` +
/// `verify_gate.reuse_gating`: the Rust engine is the only decider.
pub fn select_reuse_receipt(request: &ReuseRequest) -> ReuseDecision {
    let Some(fingerprint) = request.tree_fingerprint.as_deref() else {
        return ReuseDecision {
            candidate_index: None,
            receipt: None,
            gating: None,
            reason: None,
        };
    };
    for (index, receipt) in request.candidates.iter().enumerate() {
        if receipt.tree_fingerprint.as_deref() != Some(fingerprint) {
            continue;
        }
        if planned_identity(receipt)
            != request
                .planned_display
                .iter()
                .map(|command| normalize_identity(command))
                .collect::<Vec<_>>()
        {
            continue;
        }
        if index > 0
            && receipt.status.as_deref() == Some("completed")
            && receipt.reused_from.is_some()
        {
            continue;
        }
        let (reusable, reason) = reusable_receipt(request, receipt);
        if !reusable {
            return ReuseDecision {
                candidate_index: None,
                receipt: None,
                gating: None,
                reason,
            };
        }
        let gating = reuse_gating(&request.root, receipt, request.tree_fingerprint.as_deref());
        return ReuseDecision {
            candidate_index: Some(index),
            receipt: Some(receipt.clone()),
            gating,
            reason,
        };
    }
    ReuseDecision {
        candidate_index: None,
        receipt: None,
        gating: None,
        reason: None,
    }
}

fn planned_identity(receipt: &ReceiptView) -> Vec<String> {
    if let Some(planned) = &receipt.planned_commands {
        return planned
            .iter()
            .map(|item| normalize_identity(item))
            .collect();
    }
    receipt
        .commands
        .iter()
        .filter_map(|command| command.command.as_deref().map(normalize_identity))
        .collect()
}

pub(crate) fn normalize_identity(command: &str) -> String {
    match shlex_split(command) {
        Some(parts) => shell_join(&parts),
        None => command.to_string(),
    }
}

/// POSIX shell quoting matching `shlex.quote`: tokens are joined so distinct
/// argv can never collide after normalization.
fn shell_join(parts: &[String]) -> String {
    parts
        .iter()
        .map(|part| shell_quote(part))
        .collect::<Vec<_>>()
        .join(" ")
}

fn shell_quote(value: &str) -> String {
    const SAFE: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@%+=:,./-";
    if !value.is_empty() && value.chars().all(|ch| SAFE.contains(ch)) {
        return value.to_string();
    }
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

fn shlex_split(command: &str) -> Option<Vec<String>> {
    // POSIX-ish split good enough for command identity: whitespace separates
    // tokens, single and double quotes group, backslash escapes outside quotes.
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
                // POSIX: inside double quotes a backslash only escapes
                // $, `, ", \ and newline; elsewhere it escapes any character.
                if in_double {
                    match chars.peek().copied() {
                        Some(next) if matches!(next, '$' | '`' | '"' | '\\' | '\n') => {
                            chars.next();
                            if next != '\n' {
                                current.push(next);
                            }
                        }
                        _ => current.push('\\'),
                    }
                } else if let Some(next) = chars.next() {
                    if next != '\n' {
                        current.push(next);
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
        return None;
    }
    if !current.is_empty() || any {
        out.push(current);
    }
    Some(out)
}

fn reusable_receipt(request: &ReuseRequest, latest: &ReceiptView) -> (bool, Option<String>) {
    let Some(fingerprint) = request.tree_fingerprint.as_deref() else {
        return (false, None);
    };
    if latest.status.as_deref() != Some("completed")
        || latest.tree_stable == Some(false)
        || latest.tree_fingerprint.as_deref() != Some(fingerprint)
        || latest.planned_commands.as_ref() != Some(&request.planned_display)
    {
        return (false, None);
    }
    if latest.commands.len() != request.planned_display.len()
        || latest.commands.is_empty()
        || latest
            .commands
            .iter()
            .any(|command| !command_succeeded(command))
    {
        return (false, None);
    }
    let (hashes, skip) = argv_file_hashes(&request.root, &request.commands);
    let matches = hashes.is_some() && latest.argv_file_hashes.as_ref() == hashes.as_ref();
    (matches, skip)
}

fn argv_file_hashes(
    root: &Path,
    commands: &[Vec<String>],
) -> (Option<BTreeMap<String, String>>, Option<String>) {
    let mut hashes = BTreeMap::new();
    for command in commands {
        if command.is_empty() {
            return (None, None);
        }
        for (index, arg) in command.iter().enumerate() {
            if index == 0 && !token_is_path(arg) {
                continue;
            }
            let Some(path) = expand_user(arg) else {
                // Python's Path.expanduser raises when HOME is missing; the
                // caller disables reuse rather than resolving repo-relative.
                return (None, None);
            };
            let path = if path.is_absolute() {
                path
            } else {
                root.join(path)
            };
            let metadata = match fs::metadata(&path) {
                Ok(metadata) => metadata,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    if index == 0 {
                        return (None, None);
                    }
                    continue;
                }
                Err(_) => return (None, None),
            };
            if metadata.is_dir() {
                // The directory may be an untracked symlink: judge the
                // resolved path, and refuse one that escapes the root.
                let (Some(canonical_root), Some(canonical_path)) =
                    (canonical_display(root), canonical_display(&path))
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
                return (None, Some("argv_file_too_large".into()));
            }
            let Some(raw_canonical) = fs::canonicalize(&path).ok() else {
                return (None, None);
            };
            // Read through the raw path (verbatim paths handle >260-char
            // Windows paths) but key the hash the way Python records it.
            let key = strip_verbatim_path(raw_canonical.clone())
                .to_string_lossy()
                .into_owned();
            if let std::collections::btree_map::Entry::Vacant(entry) = hashes.entry(key) {
                let data = match fs::read(&raw_canonical) {
                    Ok(data) => data,
                    Err(_) => return (None, None),
                };
                if data.len() as u64 > MAX_ARGV_FILE_BYTES {
                    return (None, Some("argv_file_too_large".into()));
                }
                entry.insert(crate::sha256::sha256_hex(&data));
            }
        }
    }
    (Some(hashes), None)
}

const MAX_ARGV_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Canonical path in the form Python's `Path.resolve()` returns.
///
/// Windows canonicalization yields verbatim paths (`\\?\C:\...`); Python
/// strips that prefix, and reuse keys must match the hashes the Python
/// writer recorded.
fn canonical_display(path: &Path) -> Option<PathBuf> {
    fs::canonicalize(path).ok().map(strip_verbatim_path)
}

/// Drop the Windows verbatim prefix from an already canonical path.
fn strip_verbatim_path(resolved: PathBuf) -> PathBuf {
    let text = resolved.to_string_lossy();
    match strip_windows_verbatim(&text) {
        Some(stripped) => PathBuf::from(stripped),
        None => resolved,
    }
}

/// Drop the Windows verbatim prefix the way Python's `Path.resolve()` does.
fn strip_windows_verbatim(text: &str) -> Option<String> {
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return Some(format!(r"\\{rest}"));
    }
    text.strip_prefix(r"\\?\").map(str::to_string)
}

/// Expand a leading `~` the way Python's `Path.expanduser()` does.
/// `None` when the home directory is unset or empty (Python raises).
fn expand_user(raw: &str) -> Option<PathBuf> {
    if raw == "~" {
        return home_dir();
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        return Some(home_dir()?.join(rest));
    }
    if cfg!(windows) {
        if let Some(rest) = raw.strip_prefix("~\\") {
            return Some(home_dir()?.join(rest));
        }
    }
    Some(PathBuf::from(raw))
}

fn home_dir() -> Option<PathBuf> {
    let candidate = if cfg!(windows) {
        std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))
    } else {
        std::env::var_os("HOME")
    }?;
    let path = PathBuf::from(candidate);
    (!path.as_os_str().is_empty()).then_some(path)
}

fn token_is_path(token: &str) -> bool {
    token.contains('/') || (cfg!(windows) && (token.contains('\\') || token.get(1..2) == Some(":")))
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

/// One command the work-verify caller wants executed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkCommand {
    /// Original display string for the receipt (`planned_commands`).
    pub display: String,
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodeids: Vec<String>,
}

/// Everything one `work verify run` needs from Rust. Python supplies only
/// observed facts (tree fingerprint, inherited env) and candidate receipts it
/// read from disk; Rust makes every selection/execution/verdict decision.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkRunRequest {
    pub root: PathBuf,
    pub commands: Vec<WorkCommand>,
    #[serde(default)]
    pub timeout_s: Option<u64>,
    /// Caller environment for the legacy work-verify execution mode. `None`
    /// uses the scrubbed allowlist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherited_test_env: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_manifest_id: Option<String>,
    #[serde(default)]
    pub reuse_enabled: bool,
    /// Candidate receipts newest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reuse_candidates: Vec<ReceiptView>,
}

/// The Rust decision returned to the thin Python receipt writer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkRunReport {
    pub schema: String,
    /// `reuse` or `run`.
    pub mode: String,
    pub rc: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reuse_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reused_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gating: Option<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<crate::gate::GateReport>,
    /// Receipt-shaped command records for the Python receipt writer.
    #[serde(default)]
    pub receipt_commands: Vec<Value>,
    pub receipt_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_fingerprint_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_stable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_fingerprint: Option<String>,
}

pub const WORK_RUN_SCHEMA: &str = "brigade.verify_work_run.v1";

fn receipt_command(report: &crate::gate::CommandReport, display: &str) -> Value {
    let status = if report.busy {
        "busy"
    } else {
        match report.status {
            crate::gate::CommandStatus::Passed => "completed",
            crate::gate::CommandStatus::TimedOut => "timed_out",
            _ => "failed",
        }
    };
    let mut record = Map::new();
    record.insert("command".into(), Value::String(display.to_string()));
    record.insert(
        "argv".into(),
        Value::Array(report.argv.iter().cloned().map(Value::String).collect()),
    );
    record.insert("status".into(), Value::String(status.into()));
    record.insert(
        "exit_code".into(),
        report.exit_code.map(Value::from).unwrap_or(Value::Null),
    );
    if !report.env_names.is_empty() {
        record.insert(
            "env".into(),
            Value::Array(
                report
                    .env_names
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
    }
    record.insert(
        "duration_seconds".into(),
        Value::from(report.duration_ms as f64 / 1000.0),
    );
    record.insert(
        "test_outcomes".into(),
        report
            .test_outcomes
            .as_ref()
            .map(|outcomes| serde_json::to_value(outcomes).unwrap_or(Value::Null))
            .unwrap_or(Value::Null),
    );
    Value::Object(record)
}

fn receipt_status(reports: &[crate::gate::CommandReport]) -> String {
    use crate::gate::CommandStatus;
    if reports.is_empty() {
        return "rejected".into();
    }
    if reports
        .iter()
        .all(|report| matches!(report.status, CommandStatus::Passed) && !report.busy)
    {
        return "completed".into();
    }
    if reports.iter().all(|report| report.busy) {
        return "busy".into();
    }
    if reports.iter().any(|report| {
        matches!(
            report.status,
            CommandStatus::Failed
                | CommandStatus::TimedOut
                | CommandStatus::SpawnError
                | CommandStatus::EventsMissing
                | CommandStatus::EventsInvalid
        )
    }) {
        return "failed".into();
    }
    "rejected".into()
}

fn receipt_rc(reports: &[crate::gate::CommandReport]) -> i32 {
    if reports
        .iter()
        .all(|report| matches!(report.status, crate::gate::CommandStatus::Passed) && !report.busy)
    {
        return 0;
    }
    if reports.iter().all(|report| report.busy) {
        return 75;
    }
    if reports
        .iter()
        .any(|report| matches!(report.status, crate::gate::CommandStatus::TimedOut))
    {
        return 124;
    }
    reports
        .iter()
        .filter_map(|report| report.exit_code)
        .find(|code| *code != 0 && *code != 75)
        .unwrap_or(1)
}

/// Plan or accept a command plan, decide reuse, execute, and stamp gating.
pub fn work_run(request: &WorkRunRequest) -> Result<WorkRunReport> {
    let root = fs::canonicalize(&request.root)
        .with_context(|| format!("resolving {}", request.root.display()))?;
    if request.commands.is_empty() {
        bail!("no verification commands found");
    }
    let planned_display: Vec<String> = request.commands.iter().map(|c| c.display.clone()).collect();
    let mut reuse_reason = None;
    if request.reuse_enabled {
        let decision = select_reuse_receipt(&ReuseRequest {
            root: root.clone(),
            tree_fingerprint: request.tree_fingerprint.clone(),
            planned_display: planned_display.clone(),
            commands: request.commands.iter().map(|c| c.argv.clone()).collect(),
            candidates: request.reuse_candidates.clone(),
        });
        reuse_reason = decision.reason.clone();
        if let (Some(receipt), Some(gating)) = (decision.receipt, decision.gating) {
            return Ok(WorkRunReport {
                schema: WORK_RUN_SCHEMA.into(),
                mode: "reuse".into(),
                rc: 0,
                reuse_reason,
                reused_run_id: receipt.run_id,
                gating: Some(gating),
                gate: None,
                receipt_commands: Vec::new(),
                receipt_status: "completed".into(),
                tree_fingerprint: request.tree_fingerprint.clone(),
                tree_fingerprint_after: request.tree_fingerprint.clone(),
                tree_stable: Some(true),
                head_sha: None,
                env_fingerprint: None,
            });
        }
    }
    let specs: Vec<crate::gate::CommandSpec> = request
        .commands
        .iter()
        .map(|command| crate::gate::CommandSpec {
            id: None,
            argv: command.argv.clone(),
            env: command.env.clone(),
            nodeids: command.nodeids.clone(),
            timeout_s: None,
            cwd: None,
        })
        .collect();
    let gate_plan = crate::gate::build_gate_plan(
        Plan {
            changed_files: Vec::new(),
            selected: Vec::new(),
            source_counts: BTreeMap::new(),
        },
        specs,
    );
    let options = crate::gate::GateOptions {
        root: root.clone(),
        default_timeout_s: request
            .timeout_s
            .unwrap_or(crate::gate::DEFAULT_COMMAND_TIMEOUT_SECS),
        env_spec: crate::hermetic::EnvSpec::default(),
        caller_env: crate::hermetic::process_env(),
        env_override: request.env.clone(),
    };
    let gate = crate::gate::execute_gate(&gate_plan, &options)?;
    let display_by_id: BTreeMap<String, String> = {
        let ids = gate
            .commands
            .iter()
            .map(|report| report.id.clone())
            .collect::<Vec<_>>();
        planned_display
            .iter()
            .cloned()
            .zip(ids)
            .map(|(display, id)| (id, display))
            .collect()
    };
    let receipt_commands: Vec<Value> = gate
        .commands
        .iter()
        .map(|report| {
            let display = display_by_id
                .get(&report.id)
                .cloned()
                .unwrap_or_else(|| report.argv.join(" "));
            receipt_command(report, &display)
        })
        .collect();
    let after = worktree_tree(&root, &planner_env(), None)
        .ok()
        .map(|(tree, _)| tree);
    let tree_stable = match (&request.tree_fingerprint, &after) {
        (Some(before), Some(after)) => Some(before == after),
        _ => None,
    };
    let status = receipt_status(&gate.commands);
    let parsed_commands: Vec<ReceiptCommand> = receipt_commands
        .iter()
        .filter_map(|value| serde_json::from_value(value.clone()).ok())
        .collect();
    let mut view = ReceiptView {
        run_id: None,
        status: Some(status.clone()),
        tree_stable,
        tree_fingerprint: request.tree_fingerprint.clone(),
        reused_from: None,
        verify_manifest_id: request.verify_manifest_id.clone(),
        inherited_test_env: request.inherited_test_env.clone(),
        planned_commands: Some(planned_display),
        argv_file_hashes: None,
        gating: None,
        commands: parsed_commands,
    };
    let gating = stamp_gating(&root, &mut view);
    Ok(WorkRunReport {
        schema: WORK_RUN_SCHEMA.into(),
        mode: "run".into(),
        rc: receipt_rc(&gate.commands),
        reuse_reason,
        reused_run_id: None,
        gating: Some(gating),
        gate: Some(gate),
        receipt_commands,
        receipt_status: status,
        tree_fingerprint: request.tree_fingerprint.clone(),
        tree_fingerprint_after: after,
        tree_stable,
        head_sha: None,
        env_fingerprint: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn declaration_parses_and_rejects_invalid_shapes() {
        let raw = br#"{"schema":"brigade.verify_required_check.v1","argv_prefix":["pytest"],"needs_arguments":true,"needs_passed_tests":true}"#;
        let policy = parse_declaration(raw, Some("abc"));
        assert_eq!(policy.mode, PolicyMode::RequiredCheck);
        assert_eq!(policy.argv_prefix, vec!["pytest"]);
        assert!(policy.declaration_sha256.is_some());
        for bad in [
            br#"{}"#.as_slice(),
            br#"{"schema":"brigade.verify_required_check.v1"}"#.as_slice(),
            br#"{"schema":"brigade.verify_required_check.v1","argv_prefix":[],"needs_arguments":true,"needs_passed_tests":true}"#.as_slice(),
            br#"{"schema":"brigade.verify_required_check.v1","argv_prefix":["x"],"needs_arguments":false,"needs_passed_tests":true,"needs_plan_coverage":true}"#.as_slice(),
            br#"not json"#.as_slice(),
        ] {
            assert_eq!(parse_declaration(bad, None).mode, PolicyMode::Unresolved, "{bad:?}");
        }
        let plan = parse_declaration(
            br#"{"schema":"brigade.verify_required_check.v1","argv_prefix":["x","--"],"needs_arguments":true,"needs_passed_tests":true,"needs_plan_coverage":true}"#,
            Some("abc"),
        );
        assert_eq!(plan.mode, PolicyMode::RequiredCheck);
        assert!(plan.needs_plan_coverage);
    }

    #[test]
    fn stamp_shape_matches_the_python_fields() {
        let raw = br#"{"schema":"brigade.verify_required_check.v1","argv_prefix":["pytest"],"needs_arguments":false,"needs_passed_tests":false}"#;
        let policy = parse_declaration(raw, Some("abc"));
        let stamp = policy.stamp(true, "passed_required_check");
        assert_eq!(stamp.get("mode").unwrap(), "required_check");
        assert_eq!(stamp.get("eligible").unwrap(), true);
        assert_eq!(stamp.get("plan_coverage").unwrap(), "not_checked");
        assert_eq!(stamp.get("base_commit").unwrap(), "abc");
        assert!(stamp.contains_key("declaration_sha256"));
        assert!(!stamp.contains_key("fallback_source"));
    }

    fn receipt(value: Value) -> ReceiptView {
        ReceiptView::from_json(&value).unwrap()
    }

    #[test]
    fn required_check_verdict_matches_prefix_selector_and_tests() {
        let policy = parse_declaration(
            br#"{"schema":"brigade.verify_required_check.v1","argv_prefix":["pytest","--"],"needs_arguments":true,"needs_passed_tests":true}"#,
            None,
        );
        let none = receipt(
            json!({"status":"completed","commands":[{"argv":["other"],"status":"completed","exit_code":0}]}),
        );
        assert_eq!(
            required_check_verdict(&none, &policy),
            (false, "not_the_required_check".into())
        );
        let no_selector = receipt(
            json!({"status":"completed","commands":[{"argv":["pytest","--"],"status":"completed","exit_code":0}]}),
        );
        assert_eq!(
            required_check_verdict(&no_selector, &policy),
            (false, "no_selector".into())
        );
        let failed = receipt(
            json!({"status":"completed","commands":[{"argv":["pytest","--","t"],"status":"failed","exit_code":1}]}),
        );
        assert_eq!(
            required_check_verdict(&failed, &policy),
            (false, "no_tests_passed".into())
        );
        let passed = receipt(json!({
            "status":"completed",
            "commands":[{
                "argv":["pytest","--","t"],
                "status":"completed",
                "exit_code":0,
                "test_outcomes":{"passed":1,"failed":0,"errors":0,"no_tests_ran":false},
            }],
        }));
        assert_eq!(
            required_check_verdict(&passed, &policy),
            (true, "passed_required_check".into())
        );
    }

    #[test]
    fn legacy_test_outcomes_stay_authoritative() {
        let outcomes =
            json!({"passed": 2, "failed": 0, "errors": 0, "skipped": 0, "no_tests_ran": false});
        let command = ReceiptCommand {
            test_outcomes: Some(outcomes),
            ..Default::default()
        };
        assert!(tests_passed(&command));
        let failed = ReceiptCommand {
            test_outcomes: Some(json!({"passed": 2, "failed": 1, "errors": 0})),
            ..Default::default()
        };
        assert!(!tests_passed(&failed));
        let no_tests = ReceiptCommand {
            test_outcomes: Some(
                json!({"passed": 0, "failed": 0, "errors": 0, "no_tests_ran": true}),
            ),
            ..Default::default()
        };
        assert!(!tests_passed(&no_tests));
    }

    #[test]
    fn receipt_gating_requires_a_bool_eligible_and_string_reason() {
        let missing = receipt(json!({"status":"completed"}));
        assert_eq!(
            receipt_is_gating(&missing),
            (false, "missing_gating".into())
        );
        let invalid =
            receipt(json!({"status":"completed","gating":{"eligible":"yes","reason":"x"}}));
        assert_eq!(
            receipt_is_gating(&invalid),
            (false, "invalid_gating".into())
        );
        let ok =
            receipt(json!({"status":"completed","gating":{"eligible":true,"reason":"audit_only"}}));
        assert_eq!(receipt_is_gating(&ok), (true, "audit_only".into()));
    }

    #[test]
    fn blocked_receipts_are_never_gating() {
        let not_completed =
            receipt(json!({"status":"failed","gating":{"eligible":true,"reason":"audit_only"}}));
        assert_eq!(
            receipt_is_gating(&not_completed),
            (false, "not_completed".into())
        );
        let changed = receipt(
            json!({"status":"completed","tree_stable":false,"gating":{"eligible":true,"reason":"audit_only"}}),
        );
        assert_eq!(
            receipt_is_gating(&changed),
            (false, "tree_changed_during_run".into())
        );
    }

    fn init_repo(root: &Path) {
        let run = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(root)
                .env("GIT_AUTHOR_NAME", "T")
                .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
                .env("GIT_COMMITTER_NAME", "T")
                .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?}");
        };
        run(&["init", "-q", "-b", "main"]);
        std::fs::write(root.join("README.md"), "hi\n").unwrap();
        run(&["add", "-A"]);
        run(&[
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@example.invalid",
            "commit",
            "-q",
            "-m",
            "initial",
        ]);
    }

    fn work_request(root: &Path, command: &[&str]) -> WorkRunRequest {
        WorkRunRequest {
            root: root.to_path_buf(),
            commands: vec![WorkCommand {
                display: command.join(" "),
                argv: command.iter().map(|value| value.to_string()).collect(),
                env: BTreeMap::new(),
                nodeids: Vec::new(),
            }],
            timeout_s: Some(30),
            env: Some(crate::hermetic::process_env()),
            tree_fingerprint: worktree_tree(root, &planner_env(), None)
                .ok()
                .map(|(tree, _)| tree),
            inherited_test_env: None,
            verify_manifest_id: None,
            reuse_enabled: false,
            reuse_candidates: Vec::new(),
        }
    }

    #[test]
    fn work_run_executes_and_stamps_the_gating_verdict() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let report =
            work_run(&work_request(tmp.path(), &["python3", "-c", "print('ok')"])).unwrap();
        assert_eq!(report.mode, "run");
        assert_eq!(report.rc, 0);
        assert_eq!(report.receipt_status, "completed");
        let gating = report.gating.unwrap();
        assert_eq!(gating.get("eligible").unwrap(), true);
        assert_eq!(gating.get("reason").unwrap(), "audit_only");
        let gate = report.gate.unwrap();
        assert_eq!(gate.verdict, crate::evaluate::VerdictKind::Pass);
        assert_eq!(gate.commands[0].status, crate::gate::CommandStatus::Passed);
    }

    #[test]
    fn work_run_failure_is_never_eligible() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let report = work_run(&work_request(
            tmp.path(),
            &["python3", "-c", "import sys; sys.exit(3)"],
        ))
        .unwrap();
        assert_ne!(report.rc, 0);
        assert_eq!(report.receipt_status, "failed");
        let gating = report.gating.unwrap();
        assert_eq!(gating.get("eligible").unwrap(), false);
        assert_eq!(gating.get("reason").unwrap(), "not_completed");
    }

    #[test]
    fn work_run_timeout_is_never_eligible() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let mut request =
            work_request(tmp.path(), &["python3", "-c", "import time; time.sleep(5)"]);
        request.timeout_s = Some(1);
        let report = work_run(&request).unwrap();
        assert_eq!(report.rc, 124);
        assert_eq!(report.receipt_status, "failed");
        let gate = report.gate.unwrap();
        assert_eq!(
            gate.commands[0].status,
            crate::gate::CommandStatus::TimedOut
        );
        assert!(gate.commands[0].timed_out);
        assert_eq!(report.gating.unwrap().get("eligible").unwrap(), false);
    }

    #[test]
    fn work_run_required_check_uses_declaration_prefix() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        std::fs::create_dir_all(tmp.path().join("verify")).unwrap();
        std::fs::write(
            tmp.path().join("verify/required-check.json"),
            r#"{"schema":"brigade.verify_required_check.v1","argv_prefix":["python3","-c"],"needs_arguments":true,"needs_passed_tests":true}"#,
        )
        .unwrap();
        let status = Command::new("git")
            .args(["add", "-A"])
            .current_dir(tmp.path())
            .status()
            .unwrap();
        assert!(status.success());
        let status = Command::new("git")
            .args([
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@example.invalid",
                "commit",
                "-q",
                "-m",
                "declare",
            ])
            .current_dir(tmp.path())
            .status()
            .unwrap();
        assert!(status.success());
        let policy = load_policy(tmp.path(), None);
        assert_eq!(policy.mode, PolicyMode::RequiredCheck, "{policy:?}");
        let report = work_run(&work_request(
            tmp.path(),
            &["python3", "-c", "print('1 passed in 0.01s')"],
        ))
        .unwrap();
        let gating = report.gating.unwrap();
        assert_eq!(gating.get("mode").unwrap(), "required_check", "{gating:?}");
        assert_eq!(gating.get("eligible").unwrap(), true, "{gating:?}");
        assert_eq!(gating.get("reason").unwrap(), "passed_required_check");
    }

    #[test]
    fn work_run_malformed_events_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        std::fs::write(tmp.path().join("events.jsonl"), "not json\n").unwrap();
        let script = "import pathlib, sys; pathlib.Path(sys.argv[1]).write_text('not json\\n')";
        let events = tmp.path().join("events.jsonl");
        let request = work_request(
            tmp.path(),
            &["python3", "-c", script, events.to_str().unwrap()],
        );
        let report = work_run(&request).unwrap();
        assert_eq!(report.receipt_status, "completed");
    }

    #[test]
    fn work_run_reuses_only_a_matching_clean_receipt() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let tree = worktree_tree(tmp.path(), &planner_env(), None).unwrap().0;
        let candidate = ReceiptView {
            run_id: Some("20260101-000000-work-verify-abcdef".into()),
            status: Some("completed".into()),
            tree_stable: Some(true),
            tree_fingerprint: Some(tree.clone()),
            planned_commands: Some(vec!["python3 -c print('ok')".into()]),
            argv_file_hashes: Some(BTreeMap::new()),
            commands: vec![ReceiptCommand {
                argv: Some(vec!["python3".into(), "-c".into(), "print('ok')".into()]),
                status: Some("completed".into()),
                exit_code: Some(0),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut request = work_request(tmp.path(), &["python3", "-c", "print('ok')"]);
        request.reuse_enabled = true;
        request.reuse_candidates = vec![candidate];
        let report = work_run(&request).unwrap();
        assert_eq!(report.mode, "reuse");
        assert_eq!(report.rc, 0);
        assert_eq!(report.gating.unwrap().get("reason").unwrap(), "audit_only");
        assert!(report.gate.is_none());

        // A dirty tree is not reusable: the fingerprint no longer matches.
        std::fs::write(tmp.path().join("README.md"), "changed\n").unwrap();
        let mut request = work_request(tmp.path(), &["python3", "-c", "print('ok')"]);
        request.reuse_enabled = true;
        request.reuse_candidates = vec![ReceiptView {
            tree_fingerprint: Some(tree),
            ..Default::default()
        }];
        let report = work_run(&request).unwrap();
        assert_eq!(report.mode, "run");
    }

    fn commit_all(root: &Path, message: &str) {
        let status = Command::new("git")
            .args(["add", "-A"])
            .current_dir(root)
            .status()
            .unwrap();
        assert!(status.success());
        let status = Command::new("git")
            .args([
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@example.invalid",
                "commit",
                "-q",
                "-m",
                message,
            ])
            .current_dir(root)
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn plan_coverage_requires_every_planned_file() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        init_repo(root);
        std::fs::create_dir_all(root.join("scripts")).unwrap();
        std::fs::create_dir_all(root.join("verify")).unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::write(
            root.join("scripts/planner.py"),
            "import argparse, json\nparser = argparse.ArgumentParser()\nparser.add_argument('--output')\nargs = parser.parse_args()\njson.dump({'mode': 'selective', 'selected': ['tests/a.py']}, open(args.output, 'w'))\n",
        )
        .unwrap();
        std::fs::write(root.join("tests/a.py"), "def test_a():\n    pass\n").unwrap();
        std::fs::write(
            root.join("verify/required-tests.json"),
            r#"{"schema":"brigade.verify_required_config.v1","planner_files":["scripts/planner.py"],"planner_argv":["{python}","{planner_dir}/scripts/planner.py","--output","{output}"],"mode_key":"mode","selected_key":"selected","run_argv":["focused","{tests}"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("verify/required-check.json"),
            r#"{"schema":"brigade.verify_required_check.v1","argv_prefix":["focused","--"],"needs_arguments":true,"needs_passed_tests":true,"needs_plan_coverage":true}"#,
        )
        .unwrap();
        commit_all(root, "configure");
        let tree = worktree_tree(root, &planner_env(), None).unwrap().0;
        let mut receipt = ReceiptView {
            status: Some("completed".into()),
            tree_stable: Some(true),
            tree_fingerprint: Some(tree),
            commands: vec![
                // A short command before the matching one must not panic.
                ReceiptCommand {
                    argv: Some(vec!["true".into()]),
                    status: Some("completed".into()),
                    exit_code: Some(0),
                    ..Default::default()
                },
                ReceiptCommand {
                    argv: Some(vec!["focused".into(), "--".into(), "tests/a.py".into()]),
                    status: Some("completed".into()),
                    exit_code: Some(0),
                    test_outcomes: Some(
                        serde_json::json!({"passed": 1, "failed": 0, "errors": 0, "no_tests_ran": false, "deselected": 0}),
                    ),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let stamp = stamp_gating(root, &mut receipt);
        assert_eq!(stamp.get("eligible").unwrap(), true, "{stamp:?}");
        assert_eq!(stamp.get("reason").unwrap(), "passed_required_check");
        let plan = stamp.get("plan").unwrap();
        assert_eq!(plan.get("mode").unwrap(), "selective");
        assert_eq!(plan.get("missing_files").unwrap(), &serde_json::json!([]));

        let mut missing = ReceiptView {
            status: Some("completed".into()),
            tree_stable: Some(true),
            tree_fingerprint: receipt.tree_fingerprint.clone(),
            commands: vec![ReceiptCommand {
                argv: Some(vec!["focused".into(), "--".into(), "tests/other.py".into()]),
                status: Some("completed".into()),
                exit_code: Some(0),
                test_outcomes: Some(
                    serde_json::json!({"passed": 1, "failed": 0, "errors": 0, "no_tests_ran": false, "deselected": 0}),
                ),
                ..Default::default()
            }],
            ..Default::default()
        };
        let stamp = stamp_gating(root, &mut missing);
        assert_eq!(stamp.get("eligible").unwrap(), false, "{stamp:?}");
        assert_eq!(stamp.get("reason").unwrap(), "plan_files_missing");
        assert_eq!(
            stamp.get("plan").unwrap().get("missing_files").unwrap(),
            &serde_json::json!(["tests/a.py"])
        );
    }

    #[test]
    fn covered_files_handles_short_commands_and_event_outcomes() {
        let policy = parse_declaration(
            br#"{"schema":"brigade.verify_required_check.v1","argv_prefix":["focused","--"],"needs_arguments":true,"needs_passed_tests":true,"needs_plan_coverage":true}"#,
            None,
        );
        let mut entries = crate::work_plan::TreeEntries::new();
        entries.insert(
            "tests/test_a.py".into(),
            crate::work_plan::TreeEntry {
                mode: b"100644".to_vec(),
                oid: b"0".repeat(40),
            },
        );
        // Shorter than the prefix: skipped, never a panic.
        let short = ReceiptView {
            commands: vec![ReceiptCommand {
                argv: Some(vec!["true".into()]),
                status: Some("completed".into()),
                exit_code: Some(0),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(covered_files(&short, &policy, &entries).is_empty());

        // Rust TestOutcomes has no "deselected": a narrowing option fails closed.
        let mut event_outcomes = ReceiptCommand {
            argv: Some(vec!["focused".into(), "--".into(), "-k".into(), "x".into()]),
            status: Some("completed".into()),
            exit_code: Some(0),
            ..Default::default()
        };
        event_outcomes.test_outcomes = Some(
            serde_json::json!({"passed": 1, "failed": 0, "errors": 0, "skipped": 0, "no_tests_ran": false}),
        );
        let narrowing = ReceiptView {
            commands: vec![event_outcomes.clone()],
            ..Default::default()
        };
        assert!(covered_files(&narrowing, &policy, &entries).is_empty());

        event_outcomes.argv = Some(vec![
            "focused".into(),
            "--".into(),
            "tests/test_a.py".into(),
        ]);
        let plain = ReceiptView {
            commands: vec![event_outcomes],
            ..Default::default()
        };
        assert_eq!(
            covered_files(&plain, &policy, &entries),
            BTreeSet::from(["tests/test_a.py".to_string()])
        );
    }

    #[test]
    fn normalize_identity_quotes_tokens_and_keeps_distinct_argv_distinct() {
        let quoted = normalize_identity("python3 -c 'a b'");
        let split = normalize_identity("python3 -c a b");
        assert_ne!(quoted, split);
        assert_eq!(quoted, "python3 -c 'a b'");
        assert_eq!(
            normalize_identity("focused -- tests/a.py"),
            "focused -- tests/a.py"
        );
        assert_eq!(
            shell_join(&["echo".to_string(), "it's".to_string()]),
            r#"echo 'it'"'"'s'"#
        );
    }

    #[test]
    fn double_quoted_backslash_only_escapes_posix_specials() {
        assert_eq!(
            shlex_split(r#"python3 -c "a\b""#).unwrap(),
            vec!["python3".to_string(), "-c".to_string(), r"a\b".to_string()]
        );
        assert_eq!(
            shlex_split(r#"python3 -c "say \"hi\"""#).unwrap(),
            vec![
                "python3".to_string(),
                "-c".to_string(),
                "say \"hi\"".to_string()
            ]
        );
        assert_eq!(
            shlex_split(r"echo a\ b").unwrap(),
            vec!["echo".to_string(), "a b".to_string()]
        );
    }

    #[test]
    fn argv_file_hashes_rejects_a_directory_symlink_escaping_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        #[cfg(not(unix))]
        return;
        let (hashes, reason) = argv_file_hashes(&root, &[vec!["./link".to_string()]]);
        assert!(hashes.is_none(), "{hashes:?} {reason:?}");
    }

    #[test]
    fn fallback_policy_is_unresolved_when_the_committed_declaration_is_unreadable() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        init_repo(root);
        // A directory at the declaration path is present to the probe but is
        // not a regular declaration: the fallback must refuse, not audit.
        std::fs::create_dir_all(root.join("verify/required-check.json")).unwrap();
        std::fs::write(root.join("verify/required-check.json/inner"), "{}\n").unwrap();
        commit_all(root, "hostile declaration");
        let policy = load_policy(root, None);
        assert_eq!(policy.mode, PolicyMode::Unresolved, "{policy:?}");
        assert_eq!(policy.reason, "declaration_unreadable");
    }

    #[test]
    fn windows_verbatim_prefix_is_stripped_for_reuse_keys() {
        assert_eq!(
            strip_windows_verbatim(r"\\?\C:\repo\python.exe").as_deref(),
            Some(r"C:\repo\python.exe")
        );
        assert_eq!(
            strip_windows_verbatim(r"\\?\UNC\server\share\x").as_deref(),
            Some(r"\\server\share\x")
        );
        assert_eq!(strip_windows_verbatim(r"C:\repo"), None);
    }

    #[test]
    fn pytest_summary_parser_matches_the_legacy_evidence() {
        let parsed = crate::gate::pytest_outcomes(
            "collected 13 items\n\n============ 12 passed, 1 skipped in 3.20s ============\n",
        )
        .unwrap();
        assert_eq!(parsed.passed, 12);
        assert_eq!(parsed.skipped, 1);
        assert_eq!(parsed.deselected, Some(0));
        assert!(!parsed.no_tests_ran);
        let none = crate::gate::pytest_outcomes("N tests collected in 0.01s\n");
        assert_eq!(none, None);
        let no_tests = crate::gate::pytest_outcomes("no tests ran in 0.01s\n").unwrap();
        assert!(no_tests.no_tests_ran);
        let skipped = crate::gate::pytest_outcomes("3 skipped in 0.01s\n").unwrap();
        assert_eq!(skipped.skipped, 3);
        assert!(!skipped.no_tests_ran);
        let failed =
            crate::gate::pytest_outcomes("1 failed, 2 passed, 3 deselected in 0.1s\n").unwrap();
        assert_eq!(
            (failed.failed, failed.passed, failed.deselected),
            (1, 2, Some(3))
        );
    }

    #[test]
    fn collect_only_and_skip_only_never_satisfy_needs_passed_tests() {
        for stdout in [
            "N tests collected in 0.01s",
            "collected 2 items",
            "3 skipped in 0.01s",
            "2 deselected in 0.01s",
        ] {
            let command = ReceiptCommand {
                test_outcomes: crate::gate::pytest_outcomes(stdout)
                    .map(|outcomes| serde_json::to_value(outcomes).unwrap()),
                ..Default::default()
            };
            assert!(!tests_passed(&command), "{stdout}");
        }
        let passed = crate::gate::pytest_outcomes("1 passed in 0.01s").unwrap();
        let command = ReceiptCommand {
            test_outcomes: Some(serde_json::to_value(passed).unwrap()),
            ..Default::default()
        };
        assert!(tests_passed(&command));
    }

    #[test]
    fn argv_file_hash_keys_use_resolved_python_style_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(root.join("tests/test_a.py"), "x").unwrap();
        let (hashes, reason) =
            argv_file_hashes(&root, &[vec!["pytest".into(), "tests/test_a.py".into()]]);
        assert!(reason.is_none());
        let expected = canonical_display(&root.join("tests/test_a.py"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            hashes.unwrap().keys().cloned().collect::<Vec<_>>(),
            vec![expected]
        );
    }

    #[test]
    fn expand_user_handles_home_and_plain_paths() {
        let home = home_dir();
        assert_eq!(expand_user("plain/path"), Some(PathBuf::from("plain/path")));
        match home {
            None => assert_eq!(expand_user("~/x"), None),
            Some(home) => assert_eq!(expand_user("~/x"), Some(home.join("x"))),
        }
    }

    #[test]
    fn command_files_honors_pytest_options_and_rejects_unknown_flags() {
        let mut entries = crate::work_plan::TreeEntries::new();
        entries.insert(
            "tests/test_a.py".into(),
            crate::work_plan::TreeEntry {
                mode: b"100644".to_vec(),
                oid: b"0".repeat(40),
            },
        );
        let argv = vec![
            "-p".to_string(),
            "xdist".to_string(),
            "-n".to_string(),
            "4".to_string(),
            "tests/test_a.py".to_string(),
        ];
        assert_eq!(
            command_files(&argv, &entries),
            BTreeSet::from(["tests/test_a.py".to_string()])
        );
        let unknown = vec!["--unknown".to_string(), "tests/test_a.py".to_string()];
        assert!(command_files(&unknown, &entries).is_empty());
        let missing = vec!["tests/missing.py".to_string()];
        assert!(command_files(&missing, &entries).is_empty());
    }
}
