//! `brigade outcome` CLI wiring over `brigade-work::outcome`.
//!
//! Implemented read-only subcommands: `list`, `status`, `doctor`.
//! Write/scoring subcommands (`capture`, `record`, `reconcile`, `score`, etc.)
//! stay on the explicit `NotPorted` path (exit 3).

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use brigade_work::json::{Value, object};
use brigade_work::outcome::{load_records, load_status, validate_ledger};
use brigade_work::workspace::Workspace;
use clap::{Args, Subcommand};

use crate::CommandOutcome;
use crate::commands::{expand_user, not_ported_subcommand};

#[derive(Debug, Args)]
pub struct OutcomeArgs {
    #[command(subcommand)]
    pub command: OutcomeCommand,
}

#[derive(Debug, Subcommand)]
pub enum OutcomeCommand {
    /// List verified outcome records from `memory/outcome/records.jsonl`.
    List(OutcomeListArgs),
    /// Show the outcome ledger status and persisted artifact status map.
    Status(OutcomeStatusArgs),
    /// Validate the outcome ledger digest chain and report health.
    Doctor(OutcomeDoctorArgs),
    /// Unported `outcome` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct OutcomeListArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Limit to a single artifact id.
    #[arg(long)]
    pub artifact: Option<String>,
    /// Maximum number of records to show (most recent last).
    #[arg(long)]
    pub limit: Option<usize>,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OutcomeStatusArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OutcomeDoctorArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

pub fn dispatch(args: &OutcomeArgs) -> CommandOutcome {
    match &args.command {
        OutcomeCommand::List(a) => run_list(a),
        OutcomeCommand::Status(a) => run_status(a),
        OutcomeCommand::Doctor(a) => run_doctor(a),
        OutcomeCommand::Unported(rest) => not_ported_subcommand("outcome", rest),
    }
}

fn open_workspace(target: &Path) -> Result<Workspace, CommandOutcome> {
    Workspace::open(expand_user(target))
        .map_err(|err| CommandOutcome::err(2, format!("error: {}", err.message)))
}

fn run_list(args: &OutcomeListArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let mut records = load_records(&workspace);
    if let Some(artifact) = &args.artifact {
        records.retain(|r| &r.artifact_id == artifact);
    }
    let total = records.len();
    if let Some(limit) = args.limit {
        if records.len() > limit {
            let start = records.len() - limit;
            records = records.split_off(start);
        }
    }
    let (last_digest, chain_error) = match validate_ledger(&workspace) {
        Ok(digest) => (digest, None),
        Err(err) => (None, Some(err.message)),
    };
    let exit_code = if chain_error.is_none() { 0 } else { 1 };

    if args.json {
        let rows: Vec<Value> = records.iter().map(|r| Value::Object(r.to_row())).collect();
        let payload = object([
            ("target", Value::str(workspace.root().display().to_string())),
            (
                "records_path",
                Value::str(workspace.outcome_records_path().display().to_string()),
            ),
            ("count", Value::int(rows.len() as i64)),
            ("total_count", Value::int(total as i64)),
            ("records", Value::Array(rows)),
            ("last_digest", last_digest.into()),
            ("chain_error", chain_error.into()),
        ]);
        return CommandOutcome {
            exit_code,
            stdout: Some(payload.to_pretty()),
            stderr: None,
        };
    }

    let mut lines = vec![
        format!("outcome records: {}", workspace.root().display()),
        format!(
            "records_path: {}",
            workspace.outcome_records_path().display()
        ),
        format!("count: {} (total: {total})", records.len()),
    ];
    if let Some(err) = chain_error {
        lines.push(format!("chain_error: {err}"));
    }
    if records.is_empty() {
        lines.push("records: none".to_string());
    } else {
        for rec in &records {
            let sign = if rec.signal_value > 0 {
                format!("+{}", rec.signal_value)
            } else {
                rec.signal_value.to_string()
            };
            lines.push(format!(
                "- {} [{}] {} signal={} source={} task={}",
                rec.ts, rec.artifact_kind, rec.artifact_id, sign, rec.source, rec.task_id
            ));
        }
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

fn run_status(args: &OutcomeStatusArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let records = load_records(&workspace);
    let artifacts = load_status(&workspace);
    let (last_digest, chain_error) = match validate_ledger(&workspace) {
        Ok(digest) => (digest, None),
        Err(err) => (None, Some(err.message)),
    };
    let chain_valid = chain_error.is_none();
    let exit_code = if chain_valid { 0 } else { 1 };

    if args.json {
        let payload = object([
            ("target", Value::str(workspace.root().display().to_string())),
            (
                "records_path",
                Value::str(workspace.outcome_records_path().display().to_string()),
            ),
            (
                "status_path",
                Value::str(workspace.outcome_status_path().display().to_string()),
            ),
            ("record_count", Value::int(records.len() as i64)),
            ("status_artifact_count", Value::int(artifacts.len() as i64)),
            ("artifacts", Value::Object(artifacts)),
            ("chain_valid", Value::Bool(chain_valid)),
            ("last_digest", last_digest.into()),
            ("chain_error", chain_error.into()),
        ]);
        return CommandOutcome {
            exit_code,
            stdout: Some(payload.to_pretty()),
            stderr: None,
        };
    }

    let mut lines = vec![
        format!("outcome status: {}", workspace.root().display()),
        format!(
            "records_path: {}",
            workspace.outcome_records_path().display()
        ),
        format!("record_count: {}", records.len()),
        format!("status_artifacts: {}", artifacts.len()),
        format!("chain: {}", if chain_valid { "ok" } else { "error" }),
    ];
    if let Some(digest) = last_digest {
        lines.push(format!("last_digest: {digest}"));
    }
    if let Some(err) = chain_error {
        lines.push(format!("chain_error: {err}"));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

fn run_doctor(args: &OutcomeDoctorArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let records = load_records(&workspace);
    let artifacts = load_status(&workspace);
    let (ok, last_digest, chain_error) = match validate_ledger(&workspace) {
        Ok(digest) => (true, digest, None),
        Err(err) => (false, None, Some(err.message)),
    };
    let exit_code = if ok { 0 } else { 1 };

    if args.json {
        let payload = object([
            ("target", Value::str(workspace.root().display().to_string())),
            (
                "records_path",
                Value::str(workspace.outcome_records_path().display().to_string()),
            ),
            ("ok", Value::Bool(ok)),
            ("record_count", Value::int(records.len() as i64)),
            ("status_artifact_count", Value::int(artifacts.len() as i64)),
            ("last_digest", last_digest.into()),
            ("chain_error", chain_error.into()),
        ]);
        return CommandOutcome {
            exit_code,
            stdout: Some(payload.to_pretty()),
            stderr: None,
        };
    }

    let mut lines = vec![
        format!("outcome doctor: {}", workspace.root().display()),
        format!("status: {}", if ok { "ok" } else { "fail" }),
        format!("record_count: {}", records.len()),
        format!("status_artifacts: {}", artifacts.len()),
    ];
    if let Some(digest) = last_digest {
        lines.push(format!("last_digest: {digest}"));
    }
    if let Some(err) = chain_error {
        lines.push(format!("error: {err}"));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}
