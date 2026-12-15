//! `brigade-verify` CLI (Phase 1A, shadow mode).
//!
//! Subcommands:
//! - `plan`: print the incremental plan (dynamic + static + ownership union).
//! - `shadow`: compare the plan against a legacy selection using ground
//!   truth failures from a full/nightly run; reports escape rates.
//! - `receipt`: put/get/list receipts in the SQLite index.
//!
//! This binary never runs tests and never decides a verdict. Legacy
//! selectors keep deciding until the Phase 1/2 exit gates pass.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};

use brigade_verify_engine::planner::{Edge, OwnershipRule, PlanInput};
use brigade_verify_engine::receipt_index::{Receipt, ReceiptIndex};
use brigade_verify_engine::{compare, plan};

#[derive(Debug, Parser)]
#[command(
    name = "brigade-verify",
    version,
    about = "Brigade verify engine (Phase 1A shadow planner)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Compute the incremental plan and print it as JSON.
    Plan(PlanArgs),
    /// Shadow-compare the plan with a legacy selection against ground truth.
    Shadow(ShadowArgs),
    /// Work with the SQLite receipt index.
    Receipt(ReceiptArgs),
}

/// Inputs shared by `plan` and `shadow`.
#[derive(Debug, Clone, Args)]
struct PlanArgs {
    /// Changed files, comma-separated. Repeatable.
    #[arg(long, value_delimiter = ',')]
    changed: Vec<String>,
    /// File with one changed path per line.
    #[arg(long)]
    changed_file: Option<PathBuf>,
    /// Dynamic coverage edges JSON: array or {"edges":[...]} of
    /// {"nodeid": "...", "touched": [...]} (or "files": [...]).
    #[arg(long)]
    dynamic: Option<PathBuf>,
    /// Static edges JSON, same shape as `--dynamic`.
    #[arg(long)]
    static_edges: Option<PathBuf>,
    /// Code-graph `affected` JSON output; reads affected_tests[].file_path.
    #[arg(long)]
    static_affected: Option<PathBuf>,
    /// File with one known nodeid per line (collection output).
    #[arg(long)]
    known: Option<PathBuf>,
    /// Ownership rules JSON: [{"prefix": "...", "nodeids": [...],
    /// "nodeid_prefixes": [...]}].
    #[arg(long)]
    ownership: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ShadowArgs {
    #[command(flatten)]
    plan: PlanArgs,
    /// Legacy selector output: one nodeid per line.
    #[arg(long)]
    legacy: PathBuf,
    /// Ground truth: nodeids that failed in a full/nightly run, one per line.
    #[arg(long)]
    ground_truth: PathBuf,
}

#[derive(Debug, Args)]
struct ReceiptArgs {
    /// SQLite index path (created if missing).
    #[arg(long, default_value = ".brigade/verify/receipts.db")]
    db: PathBuf,
    #[command(subcommand)]
    action: ReceiptAction,
}

#[derive(Debug, Subcommand)]
enum ReceiptAction {
    /// Store one receipt. Payload from --payload-json or --payload-file.
    Put {
        #[arg(long)]
        id: String,
        #[arg(long)]
        head: String,
        #[arg(long, default_value = "pass")]
        status: String,
        #[arg(long)]
        payload_json: Option<String>,
        #[arg(long)]
        payload_file: Option<PathBuf>,
        #[arg(long)]
        created_at_unix: Option<i64>,
    },
    /// Fetch one receipt by id as JSON (null if absent).
    Get {
        #[arg(long)]
        id: String,
    },
    /// List receipts for one head commit as a JSON array.
    List {
        #[arg(long)]
        head: String,
    },
}

fn read_lines(path: &PathBuf) -> Result<Vec<String>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect())
}

fn read_edges(path: &Option<PathBuf>) -> Result<Vec<Edge>> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let arr_value = match &value {
        serde_json::Value::Array(_) => value.clone(),
        serde_json::Value::Object(m) => serde_json::Value::Array(
            m.get("edges")
                .and_then(|v| v.as_array().cloned())
                .with_context(|| {
                    format!(
                        "{}: expected an array or an object with an \"edges\" array",
                        path.display()
                    )
                })?,
        ),
        _ => anyhow::bail!(
            "{}: expected an array or an object with an \"edges\" array",
            path.display()
        ),
    };
    serde_json::from_value(arr_value)
        .with_context(|| format!("decoding edges in {}", path.display()))
}

fn read_code_graph_affected(path: &Option<PathBuf>) -> Result<Vec<String>> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    // Strict on purpose: a schema-drifted report must fail loudly here,
    // not silently lose static attribution and under-select.
    let tests = value
        .get("affected_tests")
        .and_then(|v| v.as_array())
        .with_context(|| format!("{}: expected an \"affected_tests\" array", path.display()))?;
    let mut out = Vec::new();
    for t in tests {
        let p = t
            .get("file_path")
            .and_then(|v| v.as_str())
            .with_context(|| {
                format!(
                    "{}: affected_tests entry without a file_path string",
                    path.display()
                )
            })?;
        out.push(p.to_string());
    }
    Ok(out)
}

fn read_ownership(path: &Option<PathBuf>) -> Result<Vec<OwnershipRule>> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

fn build_input(args: &PlanArgs) -> Result<PlanInput> {
    let mut changed = args.changed.clone();
    if let Some(f) = &args.changed_file {
        changed.extend(read_lines(f)?);
    }
    let known = match &args.known {
        Some(f) => read_lines(f)?,
        None => Vec::new(),
    };
    Ok(PlanInput {
        changed_files: changed,
        dynamic_edges: read_edges(&args.dynamic)?,
        static_edges: read_edges(&args.static_edges)?,
        static_affected_files: read_code_graph_affected(&args.static_affected)?,
        known_nodeids: known,
        ownership: read_ownership(&args.ownership)?,
    })
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn receipt_action(db: &PathBuf, action: &ReceiptAction) -> Result<()> {
    let index = ReceiptIndex::open(db)?;
    match action {
        ReceiptAction::Put {
            id,
            head,
            status,
            payload_json,
            payload_file,
            created_at_unix,
        } => {
            let payload = match (payload_json, payload_file) {
                (Some(p), None) => p.clone(),
                (None, Some(f)) => std::fs::read_to_string(f)
                    .with_context(|| format!("reading {}", f.display()))?,
                (Some(_), Some(_)) => {
                    anyhow::bail!("pass only one of --payload-json and --payload-file")
                }
                (None, None) => anyhow::bail!("pass --payload-json or --payload-file"),
            };
            let receipt = Receipt {
                id: id.clone(),
                head_sha: head.clone(),
                status: status.clone(),
                created_at_unix: created_at_unix.unwrap_or_else(now_unix),
                payload_json: payload,
            };
            index.put(&receipt)?;
            println!("{}", serde_json::to_string_pretty(&receipt)?);
        }
        ReceiptAction::Get { id } => {
            let receipt = index.get(id)?;
            println!("{}", serde_json::to_string_pretty(&receipt)?);
        }
        ReceiptAction::List { head } => {
            let rows = index.list_by_head(head)?;
            println!("{}", serde_json::to_string_pretty(&rows)?);
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match &cli.command {
        Command::Plan(args) => {
            let input = build_input(args)?;
            let p = plan(&input);
            println!("{}", serde_json::to_string_pretty(&p)?);
        }
        Command::Shadow(args) => {
            let input = build_input(&args.plan)?;
            let p = plan(&input);
            let planned: Vec<String> = p.selected.iter().map(|s| s.nodeid.clone()).collect();
            let legacy = read_lines(&args.legacy)?;
            let failed = read_lines(&args.ground_truth)?;
            let report = compare(planned, legacy, failed);
            println!("{}", serde_json::to_string_pretty(&report)?);
            // Exit 3 only on a planner escape, so a shadow job can gate on
            // it without parsing JSON. The code is deliberately distinct
            // from clap's usage-error exit (2): a broken invocation must
            // never read as a measured escape. Legacy escapes are reported
            // but do not fail the command: today legacy decides.
            let failed_set: BTreeSet<String> = report.escapes.iter().cloned().collect();
            if !failed_set.is_empty() {
                std::process::exit(3);
            }
        }
        Command::Receipt(args) => receipt_action(&args.db, &args.action)?,
    }
    Ok(())
}
