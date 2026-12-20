//! First real Rust execution/gate core (RFC sections 3.1-3.5).
//!
//! This module plans or accepts a plan, executes caller-supplied argv
//! commands directly (never through a shell), applies the Phase 2A
//! scrubbed environment and a per-command timeout, captures bounded and
//! sanitized output, ingests per-nodeid JSONL evidence through the
//! existing [`crate::protocol`] parser, evaluates fail-closed with the
//! existing pure [`crate::evaluate`] core, stores gate receipts through
//! the existing [`crate::receipt_index`], and computes CAS keys with the
//! existing Phase 3A [`crate::cas`] logic where applicable.
//!
//! The Python gate still decides in production until the RFC cutover
//! gates pass. This module is the engine-side gate core: it does not
//! serve CAS hits, write CAS entries, enforce base-pinned control files
//! itself, or move policy/static-graph selection out of Python.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cas::{CasKey, CasKeyInput, cas_key, test_file_for_nodeid};
use crate::evaluate::{Verdict, VerdictKind, evaluate};
use crate::hermetic::{EnvSpec, ScrubbedEnv, build_scrubbed_env, validate_repo_path};
use crate::planner::{
    CanaryConfig, Edge, OwnershipRule, Plan, PlanInput, Selection, SelectionSource, normalize_path,
    plan_with_canary,
};
use crate::protocol::{Batch, parse_batch};
use crate::receipt_index::{Receipt, ReceiptIndex};
use crate::sha256::sha256_hex;

pub const GATE_PLAN_SCHEMA: &str = "brigade.verify_gate_plan.v1";
pub const GATE_REPORT_SCHEMA: &str = "brigade.verify_gate.v1";
pub const GATE_MODE: &str = "gate";
pub const DEFAULT_COMMAND_TIMEOUT_SECS: u64 = 900;
/// Maximum bytes retained from each captured stdout/stderr stream.
pub const MAX_CAPTURE_BYTES: usize = 64 * 1024;
const MAX_SANITIZED_BYTES: usize = 64 * 1024;
const OUTPUT_PIPE_GRACE: Duration = Duration::from_secs(3);
const TRUNCATION_MARKER: &str = "\n[output truncated]\n";

const SKIP_WALK_DIRS: [&str; 6] = [
    ".git",
    ".brigade",
    ".venv",
    "__pycache__",
    "node_modules",
    "target",
];
const PYTHON_ROOTS: [&str; 3] = ["src", "lib", "python"];

/// One command the gate should execute directly (no shell).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandSpec {
    /// Stable command id for reports and receipts. Defaults to `command-N`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Executable plus arguments. No shell interpolation is performed.
    /// `{events}` in any argument is replaced with the per-command JSONL
    /// events path.
    pub argv: Vec<String>,
    /// Extra environment entries applied on top of the base environment
    /// (for example `FOO=bar` prefixes the caller parsed out of a command
    /// string). Names are reported on the command report; values never are.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Optional expected/associated nodeids recorded for audit. These do
    /// not fabricate per-nodeid evidence when the command emits no events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodeids: Vec<String>,
    /// Per-command timeout override in seconds (must be positive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_s: Option<u64>,
    /// Repo-relative working directory; defaults to the gate root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
}

impl CommandSpec {
    pub fn validate(&self) -> Result<()> {
        if self.argv.is_empty() {
            bail!("command argv must not be empty");
        }
        if self.argv[0].trim().is_empty() {
            bail!("command argv[0] must not be empty");
        }
        if let Some(arg) = self.argv.iter().find(|a| a.contains('\0')) {
            bail!("command argv contains a NUL byte: {arg:?}");
        }
        if let Some(id) = &self.id {
            if id.trim().is_empty() {
                bail!("command id must not be empty");
            }
            if id.chars().any(char::is_control) {
                bail!("command id contains a control character");
            }
        }
        for nodeid in &self.nodeids {
            if nodeid.trim().is_empty() {
                bail!("command nodeids must not contain empty entries");
            }
            if nodeid.chars().any(char::is_control) {
                bail!("command nodeids contain a control character");
            }
        }
        if self.timeout_s == Some(0) {
            bail!("command timeout_s must be positive");
        }
        if let Some(cwd) = &self.cwd {
            validate_repo_path(cwd).context("validating command cwd")?;
        }
        for (name, value) in &self.env {
            if name.is_empty() || name.contains('=') || name.contains('\0') || value.contains('\0')
            {
                bail!("command env entries must be non-empty NUL-free NAME=value pairs");
            }
        }
        Ok(())
    }

    pub fn emits_events(&self) -> bool {
        self.argv.iter().any(|a| a.contains("{events}"))
    }
}

/// Gate plan document: a computed plan plus explicit commands to execute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatePlan {
    pub schema: String,
    pub plan: Plan,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<CommandSpec>,
}

impl GatePlan {
    pub fn validate(&self) -> Result<()> {
        if self.schema != GATE_PLAN_SCHEMA {
            bail!(
                "unsupported gate plan schema {:?}; expected {GATE_PLAN_SCHEMA:?}",
                self.schema
            );
        }
        effective_command_ids(&self.commands)?;
        Ok(())
    }
}

/// Build a gate plan document from a computed plan and commands.
pub fn build_gate_plan(plan: Plan, commands: Vec<CommandSpec>) -> GatePlan {
    GatePlan {
        schema: GATE_PLAN_SCHEMA.to_string(),
        plan,
        commands,
    }
}

/// Execution configuration for [`execute_gate`].
#[derive(Debug, Clone)]
pub struct GateOptions {
    pub root: PathBuf,
    pub default_timeout_s: u64,
    /// Base scrubbed-environment spec used as-is for the report
    /// environment fingerprint and CAS keys. Child processes instead get
    /// a separate environment whose `scratch_dir` is replaced with the
    /// per-run scratch directory.
    pub env_spec: EnvSpec,
    /// Caller environment used only for allowlisted platform keys inside
    /// [`build_scrubbed_env`] (e.g. `SystemRoot` on Windows).
    pub caller_env: BTreeMap<String, String>,
    /// Explicit caller-supplied child environment. When set, the engine does
    /// not scrub: it applies exactly this map (the work-verify compatibility
    /// mode until the hermetic cutover). The report records the resulting
    /// fingerprint. `None` keeps the scrubbed allowlist.
    pub env_override: Option<BTreeMap<String, String>>,
}

impl GateOptions {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            default_timeout_s: DEFAULT_COMMAND_TIMEOUT_SECS,
            env_spec: EnvSpec::default(),
            caller_env: crate::hermetic::process_env(),
            env_override: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandStatus {
    Passed,
    Failed,
    TimedOut,
    SpawnError,
    EventsMissing,
    EventsInvalid,
}

impl CommandStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::SpawnError => "spawn_error",
            Self::EventsMissing => "events_missing",
            Self::EventsInvalid => "events_invalid",
        }
    }

    fn is_process_failure(self) -> bool {
        matches!(self, Self::Failed | Self::TimedOut | Self::SpawnError)
    }

    fn is_evidence_problem(self) -> bool {
        matches!(self, Self::EventsMissing | Self::EventsInvalid)
    }
}

/// Per-command outcome counts derived from the shared JSONL protocol fold
/// (or carried from legacy receipt evidence). `no_tests_ran` is true when no
/// terminal event exists.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestOutcomes {
    pub passed: u64,
    pub failed: u64,
    pub errors: u64,
    pub skipped: u64,
    /// pytest's deselected count when a stdout summary was parsed. Event
    /// streams do not report it, so it stays absent there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deselected: Option<u64>,
    pub no_tests_ran: bool,
}

impl TestOutcomes {
    /// Build counts from one parsed batch using the same aggregate fold as
    /// `evaluate`/`summarize`; conflicted nodeids land in no bucket.
    pub fn from_batch(batch: &Batch) -> Self {
        let summary = batch.summarize();
        Self {
            passed: summary.passed_nodeids.len() as u64,
            failed: summary.failed_nodeids.len() as u64,
            errors: summary.error_nodeids.len() as u64,
            skipped: summary.skipped_nodeids.len() as u64,
            deselected: None,
            no_tests_ran: summary.terminal_nodeids.is_empty(),
        }
    }
}

/// Parse pytest's terminal summary line from captured stdout.
///
/// This keeps the receipt evidence fields the Python gate used to write
/// (`test_outcomes`), but it decides nothing: the Rust `tests_passed`,
/// `covered_files`, and `evaluate` core consume the counts. Only a line shaped
/// like pytest's summary counts, read from the end of the output, because
/// other tools print similar phrases and a test may print one itself.
pub fn pytest_outcomes(stdout: &str) -> Option<TestOutcomes> {
    for raw in stdout.lines().rev() {
        let line = strip_summary_rule(raw.trim());
        if let Some(rest) = line.strip_prefix("no tests ran") {
            if let Some(duration) = rest.strip_prefix(" in ") {
                if valid_summary_duration(duration) {
                    return Some(TestOutcomes {
                        deselected: Some(0),
                        no_tests_ran: true,
                        ..TestOutcomes::default()
                    });
                }
            }
            continue;
        }
        if let Some(body) = line.strip_prefix("Aggregate: ") {
            if let Some(outcomes) = counts_from_summary_body(body) {
                return Some(outcomes);
            }
            continue;
        }
        let Some(index) = line.rfind(" in ") else {
            continue;
        };
        if valid_summary_duration(&line[index + 4..]) {
            if let Some(outcomes) = counts_from_summary_body(&line[..index]) {
                return Some(outcomes);
            }
        }
    }
    None
}

fn strip_summary_rule(line: &str) -> &str {
    let mut text = line.trim();
    while let Some(rest) = text.strip_prefix('=') {
        text = rest.trim_start();
    }
    while let Some(rest) = text.strip_suffix('=') {
        text = rest.trim_end();
    }
    text
}

fn valid_summary_duration(value: &str) -> bool {
    let (main, trailing) = match value.find(" (") {
        Some(index) => (&value[..index], &value[index..]),
        None => (value, ""),
    };
    let Some(seconds) = main.strip_suffix('s') else {
        return false;
    };
    let mut parts = seconds.split('.');
    let whole = parts.next().unwrap_or("");
    let fraction = parts.next();
    !whole.is_empty()
        && whole.chars().all(|ch| ch.is_ascii_digit())
        && fraction
            .map(|part| !part.is_empty() && part.chars().all(|ch| ch.is_ascii_digit()))
            .unwrap_or(true)
        && parts.next().is_none()
        && (trailing.is_empty() || (trailing.starts_with(" (") && trailing.ends_with(')')))
}

fn counts_from_summary_body(body: &str) -> Option<TestOutcomes> {
    // Legacy receipts always carried the key; 0 when pytest summarized none.
    let mut out = TestOutcomes {
        deselected: Some(0),
        ..TestOutcomes::default()
    };
    let mut ran: u64 = 0;
    let mut items = 0usize;
    for item in body.split(',') {
        let item = item.trim();
        let mut parts = item.splitn(2, ' ');
        let (Some(count), Some(label)) = (parts.next(), parts.next()) else {
            return None;
        };
        let Ok(count) = count.parse::<u64>() else {
            return None;
        };
        match label {
            "passed" => {
                out.passed += count;
                ran += count;
            }
            "failed" | "subtests failed" => {
                out.failed += count;
                ran += count;
            }
            "error" | "errors" => {
                out.errors += count;
                ran += count;
            }
            "skipped" | "subtests passed" | "subtests skipped" | "subtests xfailed"
            | "subtests xpassed" => {
                if label == "skipped" {
                    out.skipped += count;
                }
                ran += count;
            }
            "xfailed" | "xpassed" => ran += count,
            "warning" | "warnings" | "rerun" => {}
            "deselected" => {
                out.deselected = Some(out.deselected.unwrap_or(0) + count);
            }
            _ => return None,
        }
        items += 1;
    }
    if items == 0 {
        return None;
    }
    out.no_tests_ran = ran == 0;
    Some(out)
}

/// One executed command as recorded in the report/receipt payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandReport {
    pub id: String,
    /// Sanitized original argv (placeholders preserved, secret-looking
    /// values redacted).
    pub argv: Vec<String>,
    /// Sorted names of extra environment entries used by this command.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodeids: Vec<String>,
    pub status: CommandStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    pub timed_out: bool,
    /// The process exited 75 with the full-gate busy marker.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub busy: bool,
    pub emits_events: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_count: Option<usize>,
    /// Per-nodeid outcome counts folded from this command's event stream.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_outcomes: Option<TestOutcomes>,
    pub duration_ms: u64,
    pub stdout: String,
    pub stdout_truncated: bool,
    pub stderr: String,
    pub stderr_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Gate verdict report printed by `gate run` and stored as a receipt
/// payload with status `gate_<verdict>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateReport {
    pub schema: String,
    pub mode: String,
    pub verdict: VerdictKind,
    pub reasons: Vec<String>,
    pub changed_files: Vec<String>,
    pub selected: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selected_sources: Vec<Selection>,
    pub source_counts: BTreeMap<String, usize>,
    pub commands: Vec<CommandReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_verdict: Option<Verdict>,
    pub dynamic_edges: Vec<Edge>,
    pub env_fingerprint: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cas_keys: Vec<CasKey>,
}

/// Parse a gate plan document or an existing `brigade-verify plan` JSON
/// output (or planner-input JSON) into a validated [`GatePlan`].
pub fn parse_gate_plan(text: &str, source: &str) -> Result<GatePlan> {
    parse_gate_plan_with_options(text, source, None, false)
}

/// Like [`parse_gate_plan`], optionally deriving Python static import
/// edges from planner-input JSON before planning.
pub fn parse_gate_plan_with_options(
    text: &str,
    source: &str,
    root: Option<&Path>,
    derive_static_imports: bool,
) -> Result<GatePlan> {
    let value: Value =
        serde_json::from_str(text).with_context(|| format!("parsing gate plan {source}"))?;
    let plan = parse_gate_plan_value(&value, source, root, derive_static_imports)?;
    plan.validate()?;
    Ok(plan)
}

/// Read and parse a gate plan file.
pub fn load_gate_plan(path: &Path) -> Result<GatePlan> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    parse_gate_plan(&text, &path.display().to_string())
}

fn parse_gate_plan_value(
    value: &Value,
    source: &str,
    root: Option<&Path>,
    derive_static_imports: bool,
) -> Result<GatePlan> {
    let obj = value
        .as_object()
        .with_context(|| format!("{source}: gate plan must be a JSON object"))?;
    if let Some(schema) = obj.get("schema") {
        let schema = schema
            .as_str()
            .with_context(|| format!("{source}: schema must be a string"))?;
        if schema != GATE_PLAN_SCHEMA {
            bail!(
                "{source}: unsupported gate plan schema {schema:?}; expected {GATE_PLAN_SCHEMA:?}"
            );
        }
    }
    let commands = match obj.get("commands") {
        None => Vec::new(),
        Some(v) => parse_commands_value(v, source)?,
    };
    if obj.contains_key("schema") && !obj.contains_key("plan") {
        bail!("{source}: gate plan with \"schema\" must contain a \"plan\" field");
    }
    let plan = if let Some(nested) = obj.get("plan") {
        parse_plan_value(nested, source, root, derive_static_imports)?
    } else if obj.contains_key("selected") {
        parse_plan_output_value(obj, source, derive_static_imports)?
    } else if has_planner_input_fields(obj) {
        parse_plan_input_value(obj, source, root, derive_static_imports)?
    } else {
        bail!(
            "{source}: expected a plan object with \"plan\", \"selected\", or planner input fields"
        );
    };
    let gate_plan = GatePlan {
        schema: GATE_PLAN_SCHEMA.to_string(),
        plan,
        commands,
    };
    gate_plan.validate()?;
    Ok(gate_plan)
}

fn parse_plan_value(
    value: &Value,
    source: &str,
    root: Option<&Path>,
    derive_static_imports: bool,
) -> Result<Plan> {
    let obj = value
        .as_object()
        .with_context(|| format!("{source}: plan must be a JSON object"))?;
    if obj.contains_key("selected") {
        parse_plan_output_value(obj, source, derive_static_imports)
    } else if has_planner_input_fields(obj) {
        parse_plan_input_value(obj, source, root, derive_static_imports)
    } else {
        bail!("{source}: plan object must contain \"selected\" or planner input fields");
    }
}

fn has_planner_input_fields(obj: &serde_json::Map<String, Value>) -> bool {
    [
        "changed_files",
        "changed",
        "dynamic_edges",
        "dynamic",
        "static_edges",
        "static",
        "static_affected_files",
        "static_affected",
        "known_nodeids",
        "known",
        "ownership",
        "canary",
        "canary_bps",
        "canary_seed",
    ]
    .iter()
    .any(|key| obj.contains_key(*key))
}

fn source_alias<'a>(
    obj: &'a serde_json::Map<String, Value>,
    keys: &[&str],
) -> Option<(&'a str, &'a Value)> {
    for key in keys {
        if let Some((key, value)) = obj.get_key_value(*key) {
            return Some((key.as_str(), value));
        }
    }
    None
}

fn parse_string_list_value(value: &Value, source: &str, field: &str) -> Result<Vec<String>> {
    let arr = value
        .as_array()
        .with_context(|| format!("{source}: field {field:?} must be an array of strings"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .with_context(|| format!("{source}: field {field:?} entries must be strings"))?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn opt_string_list(
    obj: &serde_json::Map<String, Value>,
    keys: &[&str],
    source: &str,
) -> Result<Option<Vec<String>>> {
    match source_alias(obj, keys) {
        None => Ok(None),
        Some((field, value)) => Ok(Some(parse_string_list_value(value, source, field)?)),
    }
}

fn opt_edges(
    obj: &serde_json::Map<String, Value>,
    keys: &[&str],
    source: &str,
) -> Result<Vec<Edge>> {
    let Some((field, value)) = source_alias(obj, keys) else {
        return Ok(Vec::new());
    };
    let arr = match value {
        Value::Array(_) => value.clone(),
        Value::Object(map) => map
            .get("edges")
            .and_then(Value::as_array)
            .map(|a| Value::Array(a.clone()))
            .with_context(|| {
                format!("{source}: field {field:?} must be an array or an object with an \"edges\" array")
            })?,
        _ => bail!(
            "{source}: field {field:?} must be an array or an object with an \"edges\" array"
        ),
    };
    serde_json::from_value(arr).with_context(|| format!("{source}: decoding edges in {field:?}"))
}

fn parse_canary(obj: &serde_json::Map<String, Value>, source: &str) -> Result<CanaryConfig> {
    if let Some(value) = obj.get("canary").filter(|value| !value.is_null()) {
        let config: CanaryConfig = serde_json::from_value(value.clone())
            .with_context(|| format!("{source}: decoding canary settings"))?;
        if config.bps > 10_000 {
            bail!(
                "{source}: canary.bps must be between 0 and 10000 (got {})",
                config.bps
            );
        }
        return Ok(config);
    }
    let bps = match obj.get("canary_bps") {
        None | Some(Value::Null) => CanaryConfig::default().bps,
        Some(value) => {
            let raw = value
                .as_u64()
                .with_context(|| format!("{source}: canary_bps must be an integer 0..10000"))?;
            if raw > 10_000 {
                bail!("{source}: canary_bps must be between 0 and 10000 (got {raw})");
            }
            u16::try_from(raw).expect("value <= 10000 fits u16")
        }
    };
    let seed = match obj.get("canary_seed") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_str()
                .with_context(|| format!("{source}: canary_seed must be a string"))?
                .to_string(),
        ),
    };
    Ok(CanaryConfig { bps, seed })
}

fn parse_plan_input_value(
    obj: &serde_json::Map<String, Value>,
    source: &str,
    root: Option<&Path>,
    derive_static_imports: bool,
) -> Result<Plan> {
    let changed_files =
        opt_string_list(obj, &["changed_files", "changed"], source)?.unwrap_or_default();
    let dynamic_edges = opt_edges(obj, &["dynamic_edges", "dynamic"], source)?;
    let static_edges = opt_edges(obj, &["static_edges", "static"], source)?;
    let static_affected_files =
        opt_string_list(obj, &["static_affected_files", "static_affected"], source)?
            .unwrap_or_default();
    let known_nodeids =
        opt_string_list(obj, &["known_nodeids", "known"], source)?.unwrap_or_default();
    let ownership = match obj.get("ownership") {
        None | Some(Value::Null) => Vec::new(),
        Some(value) => serde_json::from_value::<Vec<OwnershipRule>>(value.clone())
            .with_context(|| format!("{source}: decoding ownership rules"))?,
    };
    let canary = parse_canary(obj, source)?;
    let mut input = PlanInput {
        changed_files,
        dynamic_edges,
        static_edges,
        static_affected_files,
        known_nodeids,
        ownership,
    };
    if derive_static_imports {
        let root = root.context("--derive-static-imports requires a repository root")?;
        let derived = derive_python_import_edges(root, &input.known_nodeids)?;
        input.static_edges.extend(derived);
    }
    Ok(plan_with_canary(&input, &canary))
}

fn parse_plan_output_value(
    obj: &serde_json::Map<String, Value>,
    source: &str,
    derive_static_imports: bool,
) -> Result<Plan> {
    if derive_static_imports {
        bail!(
            "{source}: --derive-static-imports requires planner input fields, not a precomputed plan"
        );
    }
    let changed_raw = opt_string_list(obj, &["changed_files"], source)?.unwrap_or_default();
    let changed_files: Vec<String> = changed_raw
        .into_iter()
        .map(|p| normalize_path(&p))
        .filter(|p| !p.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let selected_value = obj.get("selected");
    let mut selected = Vec::new();
    if let Some(value) = selected_value {
        let arr = value
            .as_array()
            .with_context(|| format!("{source}: field \"selected\" must be an array"))?;
        let mut seen = BTreeSet::new();
        for (idx, item) in arr.iter().enumerate() {
            let selection = match item {
                Value::String(raw) => {
                    let nodeid = raw.trim().to_string();
                    if nodeid.is_empty() {
                        bail!("{source}: selected[{idx}] nodeid must not be empty");
                    }
                    Selection {
                        nodeid,
                        sources: Vec::new(),
                        matched_files: Vec::new(),
                    }
                }
                Value::Object(map) => {
                    let nodeid = map
                        .get("nodeid")
                        .and_then(Value::as_str)
                        .with_context(|| {
                            format!("{source}: selected[{idx}] object needs a nodeid string")
                        })?
                        .trim()
                        .to_string();
                    if nodeid.is_empty() {
                        bail!("{source}: selected[{idx}] nodeid must not be empty");
                    }
                    let sources = match map.get("sources") {
                        None | Some(Value::Null) => Vec::new(),
                        Some(v) => {
                            let arr = v.as_array().with_context(|| {
                                format!("{source}: selected[{idx}].sources must be an array")
                            })?;
                            let mut parsed = Vec::with_capacity(arr.len());
                            for s in arr {
                                parsed.push(
                                    serde_json::from_value::<SelectionSource>(s.clone())
                                        .with_context(|| {
                                            format!(
                                                "{source}: selected[{idx}].sources contains an unknown source"
                                            )
                                        })?,
                                );
                            }
                            parsed
                        }
                    };
                    let matched_files = match map.get("matched_files") {
                        None | Some(Value::Null) => Vec::new(),
                        Some(v) => parse_string_list_value(
                            v,
                            source,
                            &format!("selected[{idx}].matched_files"),
                        )?,
                    };
                    Selection {
                        nodeid,
                        sources,
                        matched_files,
                    }
                }
                _ => {
                    bail!("{source}: selected[{idx}] must be a nodeid string or a selection object")
                }
            };
            if !seen.insert(selection.nodeid.clone()) {
                bail!("{source}: duplicate selected nodeid {:?}", selection.nodeid);
            }
            selected.push(selection);
        }
    }
    selected.sort_by(|a, b| a.nodeid.cmp(&b.nodeid));
    let source_counts = match obj.get("source_counts") {
        None | Some(Value::Null) => {
            let mut counts = BTreeMap::new();
            for selection in &selected {
                for source in &selection.sources {
                    *counts.entry(source.label().to_string()).or_insert(0) += 1;
                }
            }
            counts
        }
        Some(value) => {
            let map = value
                .as_object()
                .with_context(|| format!("{source}: field \"source_counts\" must be an object"))?;
            let mut counts = BTreeMap::new();
            for (key, v) in map {
                let n = v.as_u64().with_context(|| {
                    format!("{source}: source_counts[{key:?}] must be a non-negative integer")
                })?;
                counts.insert(key.clone(), usize::try_from(n).unwrap_or(usize::MAX));
            }
            counts
        }
    };
    Ok(Plan {
        changed_files,
        selected,
        source_counts,
    })
}

fn parse_commands_value(value: &Value, source: &str) -> Result<Vec<CommandSpec>> {
    let arr = value
        .as_array()
        .with_context(|| format!("{source}: field \"commands\" must be an array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        out.push(parse_command_spec_value(
            item,
            &format!("{source}: commands[{idx}]"),
        )?);
    }
    Ok(out)
}

/// Parse one `--command-json` value: either a JSON argv array or a
/// [`CommandSpec`] object.
pub fn parse_command_json(text: &str, source: &str) -> Result<CommandSpec> {
    let value: Value =
        serde_json::from_str(text).with_context(|| format!("parsing command JSON {source}"))?;
    parse_command_spec_value(&value, source)
}

fn parse_command_spec_value(value: &Value, source: &str) -> Result<CommandSpec> {
    let spec = match value {
        Value::Array(arr) => {
            let mut argv = Vec::with_capacity(arr.len());
            for item in arr {
                let arg = item
                    .as_str()
                    .with_context(|| format!("{source}: argv entries must be strings"))?;
                argv.push(arg.to_string());
            }
            CommandSpec {
                id: None,
                argv,
                env: BTreeMap::new(),
                nodeids: Vec::new(),
                timeout_s: None,
                cwd: None,
            }
        }
        Value::Object(_) => serde_json::from_value::<CommandSpec>(value.clone())
            .with_context(|| format!("{source}: decoding command spec"))?,
        _ => bail!("{source}: command must be an argv array or a command spec object"),
    };
    spec.validate()
        .with_context(|| format!("{source}: invalid command"))?;
    Ok(spec)
}

fn effective_command_ids(commands: &[CommandSpec]) -> Result<Vec<String>> {
    let mut seen = BTreeSet::new();
    let mut ids = Vec::with_capacity(commands.len());
    for (idx, spec) in commands.iter().enumerate() {
        spec.validate()
            .with_context(|| format!("validating commands[{idx}]"))?;
        let id = match &spec.id {
            Some(id) => id.clone(),
            None => format!("command-{}", idx + 1),
        };
        if !seen.insert(id.clone()) {
            bail!("duplicate command id {id:?}");
        }
        ids.push(id);
    }
    Ok(ids)
}

struct CommandOutcome {
    report: CommandReport,
    batch: Option<Batch>,
}

/// Records termination signals so the wait loop can kill the command's whole
/// process group before the engine itself exits. Without this, a SIGTERM
/// from the caller would kill only `brigade-verify` and orphan the test tree.
#[cfg(unix)]
struct SignalGuard {
    previous: Vec<(libc::c_int, libc::sighandler_t)>,
}

#[cfg(unix)]
static RECEIVED_SIGNAL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

#[cfg(unix)]
extern "C" fn record_signal(signum: libc::c_int) {
    RECEIVED_SIGNAL.store(signum, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(unix)]
impl SignalGuard {
    fn install() -> Self {
        RECEIVED_SIGNAL.store(0, std::sync::atomic::Ordering::SeqCst);
        let mut previous = Vec::new();
        for signum in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            // SAFETY: the handler only stores into an atomic.
            let prior =
                unsafe { libc::signal(signum, record_signal as *const () as libc::sighandler_t) };
            previous.push((signum, prior));
        }
        Self { previous }
    }

    fn received(&self) -> Option<libc::c_int> {
        let signum = RECEIVED_SIGNAL.load(std::sync::atomic::Ordering::SeqCst);
        (signum != 0).then_some(signum)
    }

    /// Restore the default disposition and re-deliver the signal so the
    /// engine's own exit status still reports the interruption.
    fn reraise(mut self, signum: libc::c_int) -> ! {
        for (signal, previous) in self.previous.drain(..) {
            // SAFETY: restoring the handlers captured by install.
            unsafe {
                libc::signal(signal, previous);
            }
        }
        // SAFETY: raising a signal with its default disposition terminates.
        unsafe {
            libc::raise(signum);
        }
        std::process::exit(128 + signum);
    }
}

#[cfg(unix)]
impl Drop for SignalGuard {
    fn drop(&mut self) {
        for (signum, previous) in self.previous.drain(..) {
            // SAFETY: restoring the handlers captured by install.
            unsafe {
                libc::signal(signum, previous);
            }
        }
    }
}

#[cfg(not(unix))]
struct SignalGuard;

#[cfg(not(unix))]
impl SignalGuard {
    fn install() -> Self {
        Self
    }

    fn received(&self) -> Option<i32> {
        None
    }

    fn reraise(self, signum: i32) -> ! {
        std::process::exit(128 + signum)
    }
}

fn execute_command(
    root: &Path,
    env: &ScrubbedEnv,
    events_dir: &Path,
    default_timeout_s: u64,
    effective_id: &str,
    index: usize,
    spec: &CommandSpec,
) -> CommandOutcome {
    let (reported_argv, secrets) = sanitize_argv(&spec.argv);
    let emits_events = spec.emits_events();
    let timeout_s = spec.timeout_s.unwrap_or(default_timeout_s);
    let events_path = events_dir.join(format!("command-{}.jsonl", index + 1));
    let resolved_argv: Vec<String> = spec
        .argv
        .iter()
        .map(|arg| {
            if emits_events {
                arg.replace("{events}", &events_path.to_string_lossy())
            } else {
                arg.clone()
            }
        })
        .collect();

    let make_report = |status: CommandStatus,
                       exit_code: Option<i32>,
                       signal: Option<i32>,
                       timed_out: bool,
                       event_count: Option<usize>,
                       duration_ms: u64,
                       stdout: String,
                       stdout_truncated: bool,
                       stderr: String,
                       stderr_truncated: bool,
                       error: Option<String>|
     -> CommandReport {
        CommandReport {
            id: effective_id.to_string(),
            argv: reported_argv.clone(),
            env_names: spec.env.keys().cloned().collect(),
            nodeids: spec.nodeids.clone(),
            status,
            exit_code,
            signal,
            timed_out,
            busy: is_busy_exit(exit_code, &stdout, &stderr),
            emits_events,
            event_count,
            // Legacy-compatible evidence from the pytest summary; an event
            // stream overrides it below with protocol-derived counts.
            test_outcomes: pytest_outcomes(&stdout),
            duration_ms,
            stdout,
            stdout_truncated,
            stderr,
            stderr_truncated,
            error,
        }
    };

    let cwd = match resolve_command_cwd(root, spec.cwd.as_deref()) {
        Ok(path) => path,
        Err(err) => {
            let message = redact_secrets(&sanitize_text(&format!("{err:#}"), false), &secrets);
            return CommandOutcome {
                report: make_report(
                    CommandStatus::SpawnError,
                    None,
                    None,
                    false,
                    None,
                    0,
                    String::new(),
                    false,
                    String::new(),
                    false,
                    Some(message),
                ),
                batch: None,
            };
        }
    };

    let mut command = Command::new(&resolved_argv[0]);
    command.args(&resolved_argv[1..]);
    command.current_dir(&cwd);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    env.apply(&mut command);
    command.envs(&spec.env);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }

    let started = Instant::now();
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            let duration_ms = elapsed_ms(started);
            let message = redact_secrets(
                &sanitize_text(&format!("spawning {:?}: {err}", spec.argv[0]), false),
                &secrets,
            );
            return CommandOutcome {
                report: make_report(
                    CommandStatus::SpawnError,
                    None,
                    None,
                    false,
                    None,
                    duration_ms,
                    String::new(),
                    false,
                    String::new(),
                    false,
                    Some(message),
                ),
                batch: None,
            };
        }
    };
    let pid = child.id();
    let signals = SignalGuard::install();
    let stdout_reader = child.stdout.take().map(|stdout| {
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let mut reader = stdout;
            let _ = tx.send(read_bounded(&mut reader));
        });
        (rx, handle)
    });
    let stderr_reader = child.stderr.take().map(|stderr| {
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let mut reader = stderr;
            let _ = tx.send(read_bounded(&mut reader));
        });
        (rx, handle)
    });

    let timeout = Duration::from_secs(timeout_s);
    let mut timed_out = false;
    let mut status: Option<ExitStatus> = None;
    let mut wait_error: Option<String> = None;
    let mut child_reaped = false;
    loop {
        if let Some(signum) = signals.received() {
            // Kill the command's process group and descendants first, then
            // report the interruption like a signal-driven exit.
            kill_process_group(pid);
            let _ = child.kill();
            let _ = child.wait();
            signals.reraise(signum);
        }
        // On Linux, detect exit without reaping so the child's PID (and
        // process group id) stays reserved while descendants may still
        // hold the output pipes open.
        #[cfg(target_os = "linux")]
        let poll = child_has_exited_without_reaping(pid);
        #[cfg(not(target_os = "linux"))]
        let poll = match child.try_wait() {
            Ok(Some(exited)) => {
                status = Some(exited);
                child_reaped = true;
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(err) => Err(err),
        };
        match poll {
            Ok(true) => break,
            Ok(false) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    kill_process_group(pid);
                    let _ = child.kill();
                    #[cfg(not(target_os = "linux"))]
                    {
                        match child.wait() {
                            Ok(exited) => status = Some(exited),
                            Err(err) => wait_error = Some(err.to_string()),
                        }
                        child_reaped = true;
                    }
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                wait_error = Some(err.to_string());
                if !child_reaped {
                    kill_process_group(pid);
                }
                let _ = child.kill();
                match child.wait() {
                    Ok(exited) => status = Some(exited),
                    Err(wait_err) => {
                        if wait_error.is_none() {
                            wait_error = Some(wait_err.to_string());
                        }
                    }
                }
                child_reaped = true;
                break;
            }
        }
    }
    let duration_ms = elapsed_ms(started);
    let can_kill_group = !child_reaped;
    let (stdout_capture, stdout_error) = collect_reader(stdout_reader, pid, can_kill_group);
    let (stderr_capture, stderr_error) = collect_reader(stderr_reader, pid, can_kill_group);
    #[cfg(target_os = "linux")]
    if !child_reaped {
        match child.wait() {
            Ok(exited) => status = Some(exited),
            Err(err) => {
                if wait_error.is_none() {
                    wait_error = Some(err.to_string());
                }
            }
        }
    }
    // A signal that arrived after the wait loop still owns cleanup: the
    // command group must not outlive the engine.
    if let Some(signum) = signals.received() {
        kill_process_group(pid);
        signals.reraise(signum);
    }
    let output_error = stdout_error.is_some() || stderr_error.is_some();
    let (stdout_truncated, stderr_truncated) = (stdout_capture.truncated, stderr_capture.truncated);
    let stdout = redact_secrets(&stdout_capture.sanitized(), &secrets);
    let stderr = redact_secrets(&stderr_capture.sanitized(), &secrets);
    let mut error = wait_error
        .or(stdout_error)
        .or(stderr_error)
        .map(|e| redact_secrets(&sanitize_text(&e, false), &secrets));
    let (exit_code, signal) = exit_code_and_signal(status.as_ref());

    if timed_out {
        if error.is_none() {
            error = Some(format!("command timed out after {timeout_s}s"));
        }
        return CommandOutcome {
            report: make_report(
                CommandStatus::TimedOut,
                exit_code,
                signal,
                true,
                None,
                duration_ms,
                stdout,
                stdout_truncated,
                stderr,
                stderr_truncated,
                error,
            ),
            batch: None,
        };
    }
    if let Some(exited) = status {
        if !exited.success() {
            return CommandOutcome {
                report: make_report(
                    CommandStatus::Failed,
                    exit_code,
                    signal,
                    false,
                    None,
                    duration_ms,
                    stdout,
                    stdout_truncated,
                    stderr,
                    stderr_truncated,
                    error,
                ),
                batch: None,
            };
        }
    } else {
        if error.is_none() {
            error = Some("command did not report an exit status".to_string());
        }
        return CommandOutcome {
            report: make_report(
                CommandStatus::Failed,
                exit_code,
                signal,
                false,
                None,
                duration_ms,
                stdout,
                stdout_truncated,
                stderr,
                stderr_truncated,
                error,
            ),
            batch: None,
        };
    }
    if output_error {
        return CommandOutcome {
            report: make_report(
                CommandStatus::Failed,
                exit_code,
                signal,
                false,
                None,
                duration_ms,
                stdout,
                stdout_truncated,
                stderr,
                stderr_truncated,
                error,
            ),
            batch: None,
        };
    }

    if !emits_events {
        return CommandOutcome {
            report: make_report(
                CommandStatus::Passed,
                exit_code,
                signal,
                false,
                None,
                duration_ms,
                stdout,
                stdout_truncated,
                stderr,
                stderr_truncated,
                error,
            ),
            batch: None,
        };
    }

    let parsed_events = match fs::read_to_string(&events_path) {
        Ok(text) => parse_batch(&text, &format!("{effective_id} events.jsonl")),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let message = redact_secrets(
                &format!("command did not write its events file for {effective_id}"),
                &secrets,
            );
            return CommandOutcome {
                report: make_report(
                    CommandStatus::EventsMissing,
                    exit_code,
                    signal,
                    false,
                    Some(0),
                    duration_ms,
                    stdout,
                    stdout_truncated,
                    stderr,
                    stderr_truncated,
                    Some(message),
                ),
                batch: None,
            };
        }
        Err(err) => {
            let message = redact_secrets(
                &sanitize_text(&format!("reading events file: {err}"), false),
                &secrets,
            );
            return CommandOutcome {
                report: make_report(
                    CommandStatus::EventsInvalid,
                    exit_code,
                    signal,
                    false,
                    None,
                    duration_ms,
                    stdout,
                    stdout_truncated,
                    stderr,
                    stderr_truncated,
                    Some(message),
                ),
                batch: None,
            };
        }
    };
    match parsed_events {
        Err(err) => {
            let message = redact_secrets(&sanitize_text(&format!("{err:#}"), false), &secrets);
            CommandOutcome {
                report: make_report(
                    CommandStatus::EventsInvalid,
                    exit_code,
                    signal,
                    false,
                    None,
                    duration_ms,
                    stdout,
                    stdout_truncated,
                    stderr,
                    stderr_truncated,
                    Some(message),
                ),
                batch: None,
            }
        }
        Ok(batch) if batch.events.is_empty() => CommandOutcome {
            report: make_report(
                CommandStatus::EventsMissing,
                exit_code,
                signal,
                false,
                Some(0),
                duration_ms,
                stdout,
                stdout_truncated,
                stderr,
                stderr_truncated,
                Some("events file contained no events".to_string()),
            ),
            batch: None,
        },
        Ok(batch) => {
            let event_count = batch.events.len();
            let mut report = make_report(
                CommandStatus::Passed,
                exit_code,
                signal,
                false,
                Some(event_count),
                duration_ms,
                stdout,
                stdout_truncated,
                stderr,
                stderr_truncated,
                error,
            );
            report.test_outcomes = Some(TestOutcomes::from_batch(&batch));
            CommandOutcome {
                report,
                batch: Some(batch),
            }
        }
    }
}

/// The full-gate slot lock prints this exact marker when every slot is taken.
/// Exit 75 alone is not enough: any tool may use that code for an ordinary
/// failure.
pub const BUSY_MARKER: &str = "brigade-verify: busy";

fn is_busy_exit(exit_code: Option<i32>, stdout: &str, stderr: &str) -> bool {
    exit_code == Some(75)
        && [stdout, stderr]
            .into_iter()
            .any(|stream| stream.lines().any(|line| line.trim() == BUSY_MARKER))
}

fn resolve_command_cwd(root: &Path, cwd: Option<&str>) -> Result<PathBuf> {
    let Some(raw) = cwd else {
        return Ok(root.to_path_buf());
    };
    let normalized = validate_repo_path(raw)?;
    let candidate = root.join(normalized);
    let canonical =
        fs::canonicalize(&candidate).with_context(|| format!("resolving command cwd {raw:?}"))?;
    if !canonical.starts_with(root) {
        bail!("command cwd {raw:?} escapes the repository root");
    }
    if !canonical.is_dir() {
        bail!("command cwd {raw:?} is not a directory");
    }
    Ok(canonical)
}

/// Bounded capture: the first and last [`MAX_CAPTURE_BYTES`] of a stream.
///
/// The head is what the report shows. The tail exists so the pytest terminal
/// summary survives truncation: it is the last line of a long run, and the
/// gating verdict must not fail closed merely because the output was large.
#[derive(Debug, Default)]
struct BoundedCapture {
    head: Vec<u8>,
    tail: Vec<u8>,
    truncated: bool,
}

impl BoundedCapture {
    /// Sanitized text for a report: head plus, when truncated, the marker and
    /// the retained tail so terminal summary lines stay parseable.
    fn sanitized(&self) -> String {
        if !self.truncated {
            return sanitize_output(&self.head, false);
        }
        let mut text = sanitize_output(&self.head, true);
        text.push_str(&sanitize_output(&self.tail, false));
        text
    }
}

fn read_bounded<R: Read>(reader: &mut R) -> std::io::Result<BoundedCapture> {
    let mut capture = BoundedCapture::default();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let mut chunk = &buf[..n];
        if capture.head.len() < MAX_CAPTURE_BYTES {
            let room = MAX_CAPTURE_BYTES - capture.head.len();
            let take = chunk.len().min(room);
            capture.head.extend_from_slice(&chunk[..take]);
            chunk = &chunk[take..];
            if !chunk.is_empty() {
                capture.truncated = true;
            }
        } else {
            capture.truncated = true;
        }
        if !chunk.is_empty() {
            capture.tail.extend_from_slice(chunk);
            let excess = capture.tail.len().saturating_sub(MAX_CAPTURE_BYTES);
            if excess > 0 {
                capture.tail.drain(..excess);
            }
        }
    }
    Ok(capture)
}

type CaptureReader = (
    mpsc::Receiver<std::io::Result<BoundedCapture>>,
    thread::JoinHandle<()>,
);

fn collect_reader(
    reader: Option<CaptureReader>,
    pid: u32,
    can_kill_group: bool,
) -> (BoundedCapture, Option<String>) {
    let Some((rx, handle)) = reader else {
        return (BoundedCapture::default(), None);
    };
    match rx.recv_timeout(OUTPUT_PIPE_GRACE) {
        Ok(Ok(capture)) => {
            let _ = handle.join();
            (capture, None)
        }
        Ok(Err(err)) => {
            let _ = handle.join();
            (
                BoundedCapture::default(),
                Some(format!("reading command output: {err}")),
            )
        }
        Err(_) => {
            // A descendant kept the pipe open. Kill the process group only
            // while the child PID is still reserved (not yet reaped); do not
            // block forever waiting for the reader thread.
            if can_kill_group {
                kill_process_group(pid);
            }
            (
                BoundedCapture::default(),
                Some("command output pipe did not close".to_string()),
            )
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn child_has_exited_without_reaping(pid: u32) -> std::io::Result<bool> {
    let raw = i32::try_from(pid)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid child pid"))?;
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    loop {
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                raw as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            // SAFETY: successful waitid initialized `info`.
            return Ok(unsafe { info.si_pid() } == raw);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

pub(crate) fn kill_process_group(pid: u32) {
    #[cfg(unix)]
    {
        if let Ok(raw) = i32::try_from(pid) {
            if raw > 0 {
                // Reap descendants that left the child's process group (for
                // example under `timeout`, which puts its child in a fresh
                // group) before signaling the group itself. The child is not
                // reaped yet, so its /proc tree is still complete.
                #[cfg(target_os = "linux")]
                for descendant in descendant_pids(pid).into_iter().rev() {
                    if let Ok(raw_descendant) = i32::try_from(descendant) {
                        // SAFETY: plain SIGKILL to one pid; a reused pid is
                        // bounded by the un-reaped child's lifetime.
                        unsafe {
                            libc::kill(raw_descendant, libc::SIGKILL);
                        }
                    }
                }
                // SAFETY: `kill` is called with a negative pid to signal the
                // child's process group (created with process_group(0)); a
                // failure (already exited / no such group) is ignored.
                unsafe {
                    libc::kill(-raw, libc::SIGKILL);
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

/// Every live descendant of `root`, breadth-first, read from `/proc`.
#[cfg(target_os = "linux")]
fn descendant_pids(root: u32) -> Vec<u32> {
    let mut parents: Vec<(u32, u32)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            let Some((_, rest)) = stat.rsplit_once(')') else {
                continue;
            };
            let mut fields = rest.split_whitespace();
            let _state = fields.next();
            let Some(ppid) = fields.next().and_then(|value| value.parse::<u32>().ok()) else {
                continue;
            };
            parents.push((pid, ppid));
        }
    }
    let mut out = Vec::new();
    let mut frontier = vec![root];
    while let Some(parent) = frontier.pop() {
        for (pid, ppid) in &parents {
            if *ppid == parent && !out.contains(pid) {
                out.push(*pid);
                frontier.push(*pid);
            }
        }
    }
    out
}

fn exit_code_and_signal(status: Option<&ExitStatus>) -> (Option<i32>, Option<i32>) {
    let Some(status) = status else {
        return (None, None);
    };
    let code = status.code();
    #[cfg(unix)]
    let signal = {
        use std::os::unix::process::ExitStatusExt;
        if code.is_none() {
            status.signal()
        } else {
            None
        }
    };
    #[cfg(not(unix))]
    let signal = None;
    (code, signal)
}

fn elapsed_ms(started: Instant) -> u64 {
    let millis = started.elapsed().as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX)
}

fn sanitize_output(bytes: &[u8], truncated: bool) -> String {
    let raw = String::from_utf8_lossy(bytes);
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::new();
    let mut chars = normalized.chars().peekable();
    let mut was_truncated = truncated;
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\u{7}' {
                            break;
                        }
                        if c == '\u{1b}' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if ch == '\n' || ch == '\t' {
            if out.len() < MAX_SANITIZED_BYTES {
                out.push(ch);
            } else {
                was_truncated = true;
            }
            continue;
        }
        if ch.is_control() {
            continue;
        }
        if out.len() >= MAX_SANITIZED_BYTES {
            was_truncated = true;
            continue;
        }
        out.push(ch);
    }
    if was_truncated && !out.ends_with(TRUNCATION_MARKER) {
        out.push_str(TRUNCATION_MARKER);
    }
    out
}

fn sanitize_text(raw: &str, truncated: bool) -> String {
    sanitize_output(raw.as_bytes(), truncated)
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "token",
        "secret",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "authorization",
        "credential",
        "private_key",
        "access_key",
        "session_key",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn sanitize_argv(argv: &[String]) -> (Vec<String>, Vec<String>) {
    let mut report_argv = Vec::with_capacity(argv.len());
    let mut secrets = Vec::new();
    let mut redact_next = false;
    for arg in argv {
        if redact_next {
            report_argv.push("<redacted>".to_string());
            if arg.len() >= 4 {
                secrets.push(arg.clone());
            }
            redact_next = false;
            continue;
        }
        if let Some((left, right)) = arg.split_once('=') {
            let key = left.trim_start_matches('-');
            if is_sensitive_key(key) {
                report_argv.push(format!("{left}=<redacted>"));
                if right.len() >= 4 {
                    secrets.push(right.to_string());
                }
                continue;
            }
        }
        if let Some(rest) = arg.strip_prefix("Bearer ") {
            report_argv.push("Bearer <redacted>".to_string());
            if rest.len() >= 4 {
                secrets.push(rest.to_string());
            }
            continue;
        }
        let key = arg.trim_start_matches('-');
        if arg.starts_with('-') && is_sensitive_key(key) {
            report_argv.push(arg.clone());
            redact_next = true;
            continue;
        }
        report_argv.push(arg.clone());
    }
    secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    secrets.dedup();
    (report_argv, secrets)
}

fn redact_secrets(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if secret.is_empty() || secret == "<redacted>" {
            continue;
        }
        out = out.replace(secret, "<redacted>");
    }
    out
}

/// Execute all commands in `plan` against `options.root`, ingest any
/// per-nodeid JSONL evidence through the shared protocol/evaluate core,
/// and return a fail-closed gate report.
pub fn execute_gate(plan: &GatePlan, options: &GateOptions) -> Result<GateReport> {
    plan.validate()?;
    if options.default_timeout_s == 0 {
        bail!("default command timeout must be positive");
    }
    let root = fs::canonicalize(&options.root)
        .with_context(|| format!("resolving repository root {}", options.root.display()))?;
    if !root.is_dir() {
        bail!(
            "repository root {} is not a directory",
            options.root.display()
        );
    }
    let temp = tempfile::tempdir().context("creating gate scratch directory")?;
    let scratch_dir = temp.path().join("scratch");
    let events_dir = temp.path().join("events");
    fs::create_dir_all(&scratch_dir)
        .with_context(|| format!("creating scratch directory {}", scratch_dir.display()))?;
    fs::create_dir_all(&events_dir)
        .with_context(|| format!("creating events directory {}", events_dir.display()))?;

    let fingerprinted_env = match &options.env_override {
        Some(vars) => ScrubbedEnv::from_caller_vars(vars.clone()),
        None => build_scrubbed_env(&options.env_spec, &options.caller_env),
    };
    let scrubbed_env = match &options.env_override {
        Some(vars) => ScrubbedEnv::from_caller_vars(vars.clone()),
        None => {
            let mut child_env_spec = options.env_spec.clone();
            child_env_spec.scratch_dir = Some(scratch_dir);
            build_scrubbed_env(&child_env_spec, &options.caller_env)
        }
    };

    let ids = effective_command_ids(&plan.commands)?;
    let mut reports = Vec::with_capacity(plan.commands.len());
    let mut batch = Batch::default();
    for (index, (spec, id)) in plan.commands.iter().zip(ids.iter()).enumerate() {
        let outcome = execute_command(
            &root,
            &scrubbed_env,
            &events_dir,
            options.default_timeout_s,
            id,
            index,
            spec,
        );
        if let Some(parsed) = outcome.batch {
            batch.events.extend(parsed.events);
            batch.metas.extend(parsed.metas);
        }
        reports.push(outcome.report);
    }

    let dynamic_edges = batch.dynamic_edges();
    let expects_events = plan.commands.iter().any(CommandSpec::emits_events);
    let should_evaluate =
        !plan.plan.selected.is_empty() || !batch.events.is_empty() || expects_events;
    let event_verdict = if should_evaluate {
        Some(evaluate(&plan.plan, &batch))
    } else {
        None
    };

    let mut reasons = BTreeSet::new();
    let mut process_failure = false;
    let mut evidence_problem = false;
    for report in &reports {
        let status = report.status;
        if status.is_process_failure() {
            process_failure = true;
        }
        if status.is_evidence_problem() {
            evidence_problem = true;
        }
        match status {
            CommandStatus::Passed => {}
            CommandStatus::Failed => {
                reasons.insert(format!("command_failed:{}", report.id));
            }
            CommandStatus::TimedOut => {
                reasons.insert(format!("command_timeout:{}", report.id));
            }
            CommandStatus::SpawnError => {
                reasons.insert(format!("command_spawn_error:{}", report.id));
            }
            CommandStatus::EventsMissing => {
                reasons.insert(format!("events_missing:{}", report.id));
            }
            CommandStatus::EventsInvalid => {
                reasons.insert(format!("events_invalid:{}", report.id));
            }
        }
    }
    if reports.is_empty() {
        reasons.insert("no_commands".to_string());
    }
    if let Some(verdict) = &event_verdict {
        reasons.extend(verdict.reasons.iter().cloned());
    }
    let event_failed = event_verdict
        .as_ref()
        .is_some_and(|v| v.verdict == VerdictKind::Fail);
    let verdict = if process_failure || event_failed {
        VerdictKind::Fail
    } else if reports.is_empty() || evidence_problem {
        VerdictKind::Indeterminate
    } else if let Some(event) = &event_verdict {
        event.verdict
    } else {
        VerdictKind::Pass
    };

    let runner_version = unambiguous_runner_version(&batch);
    let cas_keys = compute_gate_cas_keys(
        &root,
        &plan.plan,
        &dynamic_edges,
        &fingerprinted_env,
        runner_version.as_deref(),
    );
    let selected: Vec<String> = plan
        .plan
        .selected
        .iter()
        .map(|s| s.nodeid.clone())
        .collect();
    Ok(GateReport {
        schema: GATE_REPORT_SCHEMA.to_string(),
        mode: GATE_MODE.to_string(),
        verdict,
        reasons: reasons.into_iter().collect(),
        changed_files: plan.plan.changed_files.clone(),
        selected,
        selected_sources: plan.plan.selected.clone(),
        source_counts: plan.plan.source_counts.clone(),
        commands: reports,
        event_verdict,
        dynamic_edges,
        env_fingerprint: fingerprinted_env.digest.clone(),
        cas_keys,
    })
}

fn unambiguous_runner_version(batch: &Batch) -> Option<String> {
    let versions: BTreeSet<&str> = batch
        .metas
        .iter()
        .filter_map(|meta| meta.runner_version.as_deref())
        .collect();
    if versions.len() != 1 {
        return None;
    }
    let version = *versions.iter().next()?;
    if version.trim().is_empty()
        || version.trim() != version
        || version.chars().any(char::is_control)
    {
        return None;
    }
    Some(version.to_string())
}

fn compute_gate_cas_keys(
    root: &Path,
    plan: &Plan,
    dynamic_edges: &[Edge],
    env: &ScrubbedEnv,
    runner_version: Option<&str>,
) -> Vec<CasKey> {
    let mut observed: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut candidates: BTreeSet<String> = BTreeSet::new();
    for edge in dynamic_edges {
        let files: Vec<String> = edge.all_files().into_iter().collect();
        if !files.is_empty() {
            observed
                .entry(edge.nodeid.clone())
                .or_default()
                .extend(files);
        }
        candidates.insert(edge.nodeid.clone());
    }
    for selection in &plan.selected {
        candidates.insert(selection.nodeid.clone());
    }
    let mut keys = Vec::new();
    for nodeid in candidates {
        if nodeid.trim().is_empty() {
            continue;
        }
        let Ok(test_file) = test_file_for_nodeid(&nodeid) else {
            continue;
        };
        let observed_files: Vec<String> = observed
            .get(&nodeid)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut closure_paths: BTreeSet<String> = observed_files.iter().cloned().collect();
        closure_paths.insert(test_file);
        let mut hashes = BTreeMap::new();
        let mut usable = true;
        for raw_path in closure_paths {
            let Ok(path) = validate_repo_path(&raw_path) else {
                usable = false;
                break;
            };
            let full = root.join(&path);
            let Ok(canonical) = fs::canonicalize(&full) else {
                usable = false;
                break;
            };
            if !canonical.starts_with(root) {
                usable = false;
                break;
            }
            let Ok(bytes) = fs::read(&canonical) else {
                usable = false;
                break;
            };
            hashes.insert(path, sha256_hex(&bytes));
        }
        if !usable {
            continue;
        }
        let mut input = CasKeyInput::with_current_versions(nodeid, observed_files, hashes, env);
        if let Some(version) = runner_version {
            input.plugin_version = version.to_string();
        }
        if let Ok(key) = cas_key(&input) {
            keys.push(key);
        }
    }
    keys
}

/// Store a gate report as a receipt with status `gate_<verdict>` and
/// payload `mode: "gate"`.
pub fn store_gate_receipt(
    db: &Path,
    report: &GateReport,
    id: &str,
    head: &str,
    created_at_unix: i64,
) -> Result<Receipt> {
    let receipt = Receipt {
        id: id.to_string(),
        head_sha: head.to_string(),
        status: format!("gate_{}", report.verdict.label()),
        created_at_unix,
        payload_json: serde_json::to_string(report)?,
    };
    ReceiptIndex::open(db)?.put(&receipt)?;
    Ok(receipt)
}

/// Derive simple static edges from Python import statements in the test
/// files named by `known_nodeids`. This is a deliberately line-based
/// helper for gate plans, not a Python AST/code-graph replacement.
pub fn derive_python_import_edges(root: &Path, known_nodeids: &[String]) -> Result<Vec<Edge>> {
    let root = fs::canonicalize(root)
        .with_context(|| format!("resolving repository root {}", root.display()))?;
    if !root.is_dir() {
        bail!("repository root {} is not a directory", root.display());
    }
    let mut python_files = Vec::new();
    walk_python_files(&root, &root, &mut python_files)?;
    python_files.sort();
    let mut module_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for file in &python_files {
        for module in module_names_for_path(file) {
            module_map.entry(module).or_default().insert(file.clone());
        }
    }

    let mut by_file: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for raw in known_nodeids {
        let nodeid = raw.trim();
        if nodeid.is_empty() {
            continue;
        }
        let raw_file = nodeid.split("::").next().unwrap_or(nodeid);
        let Ok(file) = validate_repo_path(raw_file) else {
            continue;
        };
        if !file.ends_with(".py") {
            continue;
        }
        by_file.entry(file).or_default().insert(nodeid.to_string());
    }

    let mut by_nodeid: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (test_file, nodeids) in by_file {
        let Ok(source) = fs::read_to_string(root.join(&test_file)) else {
            continue;
        };
        let mut targets = BTreeSet::new();
        for import in parse_python_imports(&source) {
            resolve_python_import(&import, &test_file, &module_map, &mut targets);
        }
        targets.remove(&test_file);
        if targets.is_empty() {
            continue;
        }
        for nodeid in nodeids {
            by_nodeid
                .entry(nodeid)
                .or_default()
                .extend(targets.iter().cloned());
        }
    }
    Ok(by_nodeid
        .into_iter()
        .map(|(nodeid, files)| Edge {
            nodeid,
            touched: Vec::new(),
            files: files.into_iter().collect(),
        })
        .collect())
}

fn walk_python_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("reading directory {}", dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let file_type = entry
            .file_type()
            .with_context(|| format!("statting {}", entry.path().display()))?;
        if file_type.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if file_type.is_dir() {
            if SKIP_WALK_DIRS.contains(&name.as_ref()) {
                continue;
            }
            walk_python_files(root, &entry.path(), out)?;
        } else if file_type.is_file() && name.ends_with(".py") {
            let rel = entry
                .path()
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            if let Ok(valid) = validate_repo_path(&rel) {
                out.push(valid);
            }
        }
    }
    Ok(())
}

fn module_names_for_path(path: &str) -> Vec<String> {
    let trimmed = path.strip_suffix(".py").unwrap_or(path);
    let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    let mut starts = vec![0usize];
    for (idx, segment) in segments.iter().enumerate() {
        if PYTHON_ROOTS.contains(segment) && idx + 1 < segments.len() {
            starts.push(idx + 1);
        }
    }
    let mut names = BTreeSet::new();
    for start in starts {
        let mut parts: Vec<&str> = segments[start..].to_vec();
        if parts.last() == Some(&"__init__") {
            parts.pop();
        }
        if parts.is_empty() {
            continue;
        }
        if parts.iter().all(|part| {
            !part.is_empty() && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }) {
            names.insert(parts.join("."));
        }
    }
    names.into_iter().collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ImportRequest {
    module: String,
    names: Vec<String>,
    level: usize,
}

fn parse_python_imports(source: &str) -> Vec<ImportRequest> {
    let mut out = Vec::new();
    for raw_line in source.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("import ") {
            for item in rest.split(',') {
                let Some(module) = item.split_whitespace().next() else {
                    continue;
                };
                if valid_python_module(module) {
                    out.push(ImportRequest {
                        module: module.to_string(),
                        names: Vec::new(),
                        level: 0,
                    });
                }
            }
        } else if let Some(rest) = line.strip_prefix("from ") {
            let Some(pos) = rest.find(" import ") else {
                continue;
            };
            let module_part = rest[..pos].trim();
            let names_part = rest[pos + " import ".len()..].trim();
            let level = module_part.chars().take_while(|c| *c == '.').count();
            let module = module_part[level..].trim();
            if module.is_empty() && level == 0 {
                continue;
            }
            if !module.is_empty() && !valid_python_module(module) {
                continue;
            }
            let names = names_part
                .trim_matches(|c| c == '(' || c == ')')
                .split(',')
                .filter_map(|item| item.split_whitespace().next())
                .filter(|name| valid_python_module(name))
                .map(str::to_string)
                .collect();
            out.push(ImportRequest {
                module: module.to_string(),
                names,
                level,
            });
        }
    }
    out
}

fn valid_python_module(module: &str) -> bool {
    !module.is_empty()
        && module.split('.').all(|part| {
            !part.is_empty() && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

fn resolve_python_import(
    import: &ImportRequest,
    current_file: &str,
    module_map: &BTreeMap<String, BTreeSet<String>>,
    out: &mut BTreeSet<String>,
) {
    if import.level > 0 {
        let mut base: Vec<&str> = current_file.split('/').collect();
        base.pop();
        for _ in 1..import.level {
            if !base.is_empty() {
                base.pop();
            }
        }
        if !import.module.is_empty() {
            base.extend(import.module.split('.'));
        }
        for candidate in relative_module_candidates(&base) {
            lookup_module(&candidate, module_map, out);
            for name in &import.names {
                lookup_module(&format!("{candidate}.{name}"), module_map, out);
            }
        }
        return;
    }
    if import.module.is_empty() {
        return;
    }
    lookup_module(&import.module, module_map, out);
    for name in &import.names {
        lookup_module(&format!("{}.{name}", import.module), module_map, out);
    }
}

fn relative_module_candidates(base: &[&str]) -> Vec<String> {
    let mut candidates = BTreeSet::new();
    if !base.is_empty() {
        candidates.insert(base.join("."));
    }
    for idx in 0..base.len() {
        if PYTHON_ROOTS.contains(&base[idx]) && idx + 1 < base.len() {
            let stripped = base[idx + 1..].join(".");
            if !stripped.is_empty() {
                candidates.insert(stripped);
            }
        }
    }
    candidates.into_iter().collect()
}

fn lookup_module(
    module: &str,
    module_map: &BTreeMap<String, BTreeSet<String>>,
    out: &mut BTreeSet<String>,
) {
    if let Some(files) = module_map.get(module) {
        out.extend(files.iter().cloned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_output_strips_ansi_and_controls_and_bounds() {
        let cleaned = sanitize_output(b"\x1b[31mred\x1b[0m\x07\r\nnext\tok", false);
        assert_eq!(cleaned, "red\nnext\tok");
        let big = vec![b'a'; MAX_CAPTURE_BYTES + 100];
        let cleaned = sanitize_output(&big, true);
        assert!(cleaned.ends_with(TRUNCATION_MARKER));
        assert!(cleaned.len() <= MAX_SANITIZED_BYTES + TRUNCATION_MARKER.len());
    }

    #[test]
    fn truncation_keeps_the_terminal_pytest_summary() {
        let mut data = vec![b'a'; MAX_CAPTURE_BYTES + 1000];
        data.extend_from_slice(b"\n1 passed in 0.01s\n");
        let mut reader = std::io::Cursor::new(data);
        let capture = read_bounded(&mut reader).unwrap();
        assert!(capture.truncated);
        let text = capture.sanitized();
        assert!(text.contains(TRUNCATION_MARKER));
        let outcomes = pytest_outcomes(&text).unwrap();
        assert_eq!(outcomes.passed, 1);
        assert_eq!(outcomes.failed, 0);
        assert!(!outcomes.no_tests_ran);

        // A short stream keeps only the head and parses normally.
        let mut reader = std::io::Cursor::new(b"3 skipped in 0.01s\n".to_vec());
        let capture = read_bounded(&mut reader).unwrap();
        assert!(!capture.truncated);
        assert_eq!(pytest_outcomes(&capture.sanitized()).unwrap().skipped, 3);
    }

    #[test]
    fn secret_argv_values_are_redacted_in_report_and_output() {
        let argv = vec![
            "cmd".to_string(),
            "--token=s3cr3t".to_string(),
            "--password".to_string(),
            "hunter22".to_string(),
            "GITHUB_TOKEN=abc123".to_string(),
            "plain".to_string(),
        ];
        let (report, secrets) = sanitize_argv(&argv);
        assert_eq!(report[1], "--token=<redacted>");
        assert_eq!(report[2], "--password");
        assert_eq!(report[3], "<redacted>");
        assert_eq!(report[4], "GITHUB_TOKEN=<redacted>");
        assert!(secrets.iter().any(|s| s == "s3cr3t"));
        assert!(secrets.iter().any(|s| s == "hunter22"));
        let output = redact_secrets("got s3cr3t and hunter22", &secrets);
        assert_eq!(output, "got <redacted> and <redacted>");
    }

    #[test]
    fn plan_parser_accepts_existing_plan_output_and_gate_document() {
        let plan_json = r#"{
            "changed_files": ["src/a.py"],
            "selected": [
                {"nodeid": "tests/test_a.py::t", "sources": ["dynamic"], "matched_files": ["src/a.py"]},
                "tests/test_b.py::u"
            ],
            "source_counts": {"dynamic": 1}
        }"#;
        let parsed = parse_gate_plan(plan_json, "plan.json").unwrap();
        assert_eq!(parsed.schema, GATE_PLAN_SCHEMA);
        assert_eq!(parsed.plan.selected.len(), 2);
        assert_eq!(parsed.plan.selected[0].nodeid, "tests/test_a.py::t");
        assert_eq!(parsed.plan.selected[1].nodeid, "tests/test_b.py::u");

        let doc = r#"{
            "schema": "brigade.verify_gate_plan.v1",
            "plan": {
                "changed_files": ["src/a.py"],
                "dynamic_edges": [{"nodeid": "tests/test_a.py::t", "touched": ["src/a.py"]}],
                "canary_bps": 0
            },
            "commands": [{"id": "c1", "argv": ["/bin/true"], "timeout_s": 2}]
        }"#;
        let parsed = parse_gate_plan(doc, "gate-plan.json").unwrap();
        assert_eq!(parsed.plan.selected[0].nodeid, "tests/test_a.py::t");
        assert_eq!(parsed.commands[0].id.as_deref(), Some("c1"));
    }

    #[test]
    fn command_json_rejects_shellish_or_unknown_fields() {
        let err = parse_command_json(r#"{"argv":["x"],"shell":true}"#, "cmd").unwrap_err();
        assert!(format!("{err:#}").contains("unknown field"), "{err:#}");
        assert!(parse_command_json("[]", "cmd").is_err());
        assert!(parse_command_json(r#"{"argv":["x"],"timeout_s":0}"#, "cmd").is_err());
        assert!(parse_command_json(r#"{"argv":["x"],"cwd":"../escape"}"#, "cmd").is_err());
    }

    #[test]
    fn plan_parser_rejects_missing_or_unrecognized_plans() {
        for bad in [
            "{}",
            r#"{"selections":[]}"#,
            r#"{"schema":"brigade.verify_gate_plan.v1"}"#,
            r#"{"schema":"brigade.verify_gate_plan.v1","commands":[]}"#,
            r#"{"schema":"brigade.verify_gate_plan.v1","plan":{}}"#,
            r#"{"affected_tests":[{"file_path":"tests/test_app.py"}]}"#,
        ] {
            assert!(parse_gate_plan(bad, "bad.json").is_err(), "{bad}");
        }
        assert!(parse_gate_plan(r#"{"selected":[]}"#, "ok.json").is_ok());
        assert!(parse_gate_plan(r#"{"changed_files":[]}"#, "ok.json").is_ok());
    }

    #[test]
    fn raw_planner_input_canary_defaults_to_planner_default_and_accepts_null() {
        let obj = serde_json::json!({"changed_files": ["src/a.py"]})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(parse_canary(&obj, "raw").unwrap(), CanaryConfig::default());
        assert_eq!(
            parse_canary(&obj, "raw").unwrap().bps,
            CanaryConfig::default().bps
        );
        let null_canary = serde_json::json!({"canary": null})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(
            parse_canary(&null_canary, "raw").unwrap(),
            CanaryConfig::default()
        );
        let disabled = serde_json::json!({"canary_bps": 0})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(parse_canary(&disabled, "raw").unwrap().bps, 0);
        assert!(
            parse_canary(
                &serde_json::json!({"canary": 5})
                    .as_object()
                    .unwrap()
                    .clone(),
                "raw"
            )
            .is_err()
        );
    }

    #[test]
    fn unambiguous_runner_version_requires_one_clean_value() {
        use crate::protocol::Meta;
        let mut batch = Batch::default();
        assert_eq!(unambiguous_runner_version(&batch), None);
        batch.metas.push(Meta {
            runner_version: Some("runner/1".to_string()),
            ..Default::default()
        });
        batch.metas.push(Meta {
            runner_version: Some("runner/1".to_string()),
            ..Default::default()
        });
        assert_eq!(
            unambiguous_runner_version(&batch),
            Some("runner/1".to_string())
        );
        batch.metas.push(Meta {
            runner_version: Some("runner/2".to_string()),
            ..Default::default()
        });
        assert_eq!(unambiguous_runner_version(&batch), None);
        let mut invalid = Batch::default();
        invalid.metas.push(Meta {
            runner_version: Some(" ".to_string()),
            ..Default::default()
        });
        assert_eq!(unambiguous_runner_version(&invalid), None);
    }

    #[test]
    fn execute_gate_fingerprint_uses_configured_env_spec_scratch_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let gate_plan = parse_gate_plan(r#"{"selected":[]}"#, "plan").unwrap();
        let mut options = GateOptions::new(tmp.path());
        options.caller_env = BTreeMap::new();
        options.env_spec.scratch_dir = Some(PathBuf::from("/configured/scratch"));
        let report = execute_gate(&gate_plan, &options).unwrap();
        let expected = build_scrubbed_env(&options.env_spec, &options.caller_env);
        assert_eq!(report.env_fingerprint, expected.digest);
        assert_ne!(
            report.env_fingerprint,
            build_scrubbed_env(&EnvSpec::default(), &options.caller_env).digest
        );
    }

    #[test]
    fn python_import_edges_resolve_absolute_and_relative_imports() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("src/pkg")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(root.join("src/pkg/__init__.py"), "").unwrap();
        fs::write(root.join("src/pkg/foo.py"), "def f():\n    return 1\n").unwrap();
        fs::write(root.join("src/pkg/bar.py"), "X = 1\n").unwrap();
        fs::write(
            root.join("tests/test_a.py"),
            "from pkg.foo import f\nfrom pkg import bar\nimport pkg.foo as foo\n",
        )
        .unwrap();
        let edges = derive_python_import_edges(
            root,
            &[
                "tests/test_a.py::test_one".to_string(),
                "tests/test_a.py::test_two".to_string(),
            ],
        )
        .unwrap();
        assert_eq!(edges.len(), 2);
        assert_eq!(
            edges[0].files,
            vec![
                "src/pkg/__init__.py".to_string(),
                "src/pkg/bar.py".to_string(),
                "src/pkg/foo.py".to_string()
            ]
        );
    }
}
