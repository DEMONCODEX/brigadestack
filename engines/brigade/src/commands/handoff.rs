//! `brigade handoff` CLI wiring over `brigade-memory::handoff`.
//!
//! Implemented subcommands: `lint`, `list`, `show`, `draft`.
//! Unported flags (`--content-guard`, `--guard`, `--causal-parent`) and every
//! other subcommand return `NotPorted` (exit 3).

use std::ffi::OsString;
use std::path::PathBuf;

use brigade_memory::Error as MemoryError;
use brigade_memory::handoff::queue::show_json;
use brigade_memory::handoff::{
    DEFAULT_DRAFT_DOCUMENT, DraftRequest, LintResult, ReadabilityFinding, build_draft, lint_paths,
    list_drafts, show_draft,
};
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value, json};

use crate::CommandOutcome;
use crate::commands::{expand_user, json_pretty, not_ported_subcommand};

#[derive(Debug, Args)]
pub struct HandoffArgs {
    #[command(subcommand)]
    pub command: HandoffCommand,
}

#[derive(Debug, Subcommand)]
pub enum HandoffCommand {
    /// Validate pending or explicit memory handoff files.
    Lint(HandoffLintArgs),
    /// List local Memory Handoff drafts.
    List(HandoffListArgs),
    /// Show one local Memory Handoff draft.
    Show(HandoffShowArgs),
    /// Write a linted Memory Handoff draft in Brigade style.
    Draft(Box<HandoffDraftArgs>),
    /// Unported `handoff` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct HandoffLintArgs {
    /// Handoff files to validate. Defaults to pending inbox files.
    pub paths: Vec<PathBuf>,
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Run content-guard leak scan plus injection heuristics (not ported yet).
    #[arg(long)]
    pub content_guard: bool,
    /// Content Guard policy name or path for --content-guard.
    #[arg(long, default_value = "personal")]
    pub guard_policy: String,
    /// Memory workspace whose cards and bootstrap documents the ingester reads.
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Promote standalone-readability warnings to lint failures.
    #[arg(long)]
    pub strict: bool,
}

#[derive(Debug, Args)]
pub struct HandoffListArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Override .brigade/handoff-sources.json.
    #[arg(long)]
    pub sources: Option<PathBuf>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Maximum drafts to show.
    #[arg(long, default_value_t = 20)]
    pub limit: usize,
}

#[derive(Debug, Args)]
pub struct HandoffShowArgs {
    /// Draft id, filename, path, or unique prefix.
    pub draft_id: String,
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Override .brigade/handoff-sources.json.
    #[arg(long)]
    pub sources: Option<PathBuf>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum DraftAction {
    #[value(name = "create-card")]
    CreateCard,
    #[value(name = "update-card")]
    UpdateCard,
    #[value(name = "no-card")]
    NoCard,
}

impl DraftAction {
    fn as_str(self) -> &'static str {
        match self {
            DraftAction::CreateCard => "create-card",
            DraftAction::UpdateCard => "update-card",
            DraftAction::NoCard => "no-card",
        }
    }
}

#[derive(Debug, Args)]
pub struct HandoffDraftArgs {
    /// Repo or workspace to update.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Writer inbox path or alias (e.g. codex, claude, devin).
    #[arg(long, default_value = "codex")]
    pub inbox: String,
    /// Handoff type, such as workflow, decision, setup, or bugfix.
    #[arg(long = "type", default_value = "workflow")]
    pub handoff_type: String,
    /// Short handoff title.
    #[arg(long)]
    pub title: String,
    /// Short handoff summary.
    #[arg(long)]
    pub summary: String,
    /// Durable fact bullet. May be repeated.
    #[arg(long)]
    pub fact: Vec<String>,
    /// Evidence bullet. May be repeated.
    #[arg(long)]
    pub evidence: Vec<String>,
    /// Recommended memory action.
    #[arg(long, value_enum, default_value_t = DraftAction::NoCard)]
    pub action: DraftAction,
    /// Exact USER.md line proposed for replacement through review.
    #[arg(long)]
    pub superseded_preference: Option<String>,
    /// Target card filename for card handoffs.
    #[arg(long)]
    pub target_card: Option<String>,
    /// Target document for no-card handoffs.
    #[arg(long, default_value = DEFAULT_DRAFT_DOCUMENT)]
    pub target_document: String,
    /// Memory workspace holding memory/cards and bootstrap documents.
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// SHA-256 of the current card for update-card.
    #[arg(long)]
    pub expected_sha: Option<String>,
    /// Suggested card or document content.
    #[arg(long)]
    pub content: Option<String>,
    /// Read suggested content from a file.
    #[arg(long)]
    pub content_file: Option<PathBuf>,
    /// Bind a checked local causal parent (not ported yet).
    #[arg(long, value_name = "KIND:ID")]
    pub causal_parent: Option<String>,
    /// Stable id slug to use in the filename.
    #[arg(long = "id")]
    pub draft_id: Option<String>,
    /// Overwrite an existing generated draft path.
    #[arg(long)]
    pub force: bool,
    /// Scan the generated draft with content-guard (not ported yet).
    #[arg(long)]
    pub guard: bool,
    /// Content Guard policy name or path for --guard.
    #[arg(long, default_value = "personal")]
    pub guard_policy: String,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn dispatch(args: &HandoffArgs) -> CommandOutcome {
    match &args.command {
        HandoffCommand::Lint(a) => run_lint(a),
        HandoffCommand::List(a) => run_list(a),
        HandoffCommand::Show(a) => run_show(a),
        HandoffCommand::Draft(a) => run_draft(a),
        HandoffCommand::Unported(rest) => not_ported_subcommand("handoff", rest),
    }
}

fn readability_error(finding: &ReadabilityFinding) -> String {
    let kind = if finding.category == "relative-date" {
        "relative date"
    } else {
        "unresolved reference"
    };
    format!(
        "line {}: [readability/{}] {}: {} (\"{}\"): {}",
        finding.line, finding.category, finding.section, kind, finding.matched, finding.suggestion
    )
}

fn apply_strict(mut results: Vec<LintResult>) -> Vec<LintResult> {
    for result in &mut results {
        if !result.readability.is_empty() {
            let promoted: Vec<String> = result.readability.iter().map(readability_error).collect();
            result.errors.extend(promoted);
            result.valid = false;
        }
    }
    results
}

fn run_lint(args: &HandoffLintArgs) -> CommandOutcome {
    if args.content_guard {
        return CommandOutcome::not_ported("handoff lint --content-guard");
    }
    let target = brigade_memory::fsio::resolve(&expand_user(&args.target));
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    let workspace = args
        .workspace
        .as_ref()
        .map(|w| brigade_memory::fsio::resolve(&expand_user(w)));
    let paths: Vec<PathBuf> = if args.paths.is_empty() {
        let queue = match list_drafts(&target, None) {
            Ok(q) => q,
            Err(err) => return emit_handoff_error(&err, args.json),
        };
        queue
            .drafts
            .into_iter()
            .map(|d| PathBuf::from(d.path))
            .collect()
    } else {
        args.paths.clone()
    };
    let mut results = lint_paths(&target, &paths, workspace.as_deref());
    if args.strict {
        results = apply_strict(results);
    }
    let readability_flagged_count = results.iter().filter(|r| !r.readability.is_empty()).count();
    let all_valid = results.iter().all(|r| r.valid);
    let exit_code = if all_valid { 0 } else { 1 };

    if args.json {
        let result_dicts: Vec<Value> = results
            .iter()
            .map(|r| {
                let mut row = r.to_json();
                if let Some(obj) = row.as_object_mut() {
                    obj.insert("injection_signals".into(), json!(0));
                    obj.insert("injection_heuristics".into(), json!([]));
                }
                row
            })
            .collect();
        let payload = json!({
            "target": target.to_string_lossy(),
            "count": results.len(),
            "valid": all_valid,
            "injection_flagged_count": 0,
            "readability_flagged_count": readability_flagged_count,
            "strict": args.strict,
            "results": result_dicts,
            "content_guard": [],
        });
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    }

    let mut lines = vec![
        format!("handoff lint: {}", target.display()),
        format!("files: {}", results.len()),
    ];
    for result in &results {
        let status = if result.valid { "OK" } else { "FAIL" };
        let action = result
            .action
            .as_deref()
            .map_or(String::new(), |a| format!(" ({a})"));
        lines.push(format!("[{status}] {}{action}", result.path));
        for error in &result.errors {
            lines.push(format!("  - {error}"));
        }
        for hint in &result.hints {
            lines.push(format!("  hint: {hint}"));
        }
        for warning in &result.warnings {
            if warning.starts_with("line ") {
                lines.push(format!("  {warning}"));
            } else {
                lines.push(format!("  warning: {warning}"));
            }
        }
    }
    if readability_flagged_count > 0 {
        let finding_count: usize = results.iter().map(|r| r.readability.len()).sum();
        let suffix = if args.strict {
            "(--strict: failing)"
        } else {
            "(--strict to fail)"
        };
        lines.push(format!(
            "readability: {finding_count} standalone-readability warning(s) in {readability_flagged_count} file(s) {suffix}"
        ));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

fn run_list(args: &HandoffListArgs) -> CommandOutcome {
    if args.limit < 1 {
        return CommandOutcome::err(2, "error: --limit must be a positive integer");
    }
    let target = expand_user(&args.target);
    let sources = args.sources.as_ref().map(|p| expand_user(p));
    let queue = match list_drafts(&target, sources.as_deref()) {
        Ok(q) => q,
        Err(err) => return emit_handoff_error(&err, args.json),
    };
    if args.json {
        CommandOutcome::ok(queue.to_json_text(args.limit))
    } else {
        CommandOutcome::ok(queue.to_text(args.limit))
    }
}

fn run_show(args: &HandoffShowArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let sources = args.sources.as_ref().map(|p| expand_user(p));
    let draft = match show_draft(&target, &args.draft_id, sources.as_deref()) {
        Ok(d) => d,
        Err(err) => return emit_handoff_error(&err, args.json),
    };
    if args.json {
        let resolved = brigade_memory::fsio::resolve(&target);
        CommandOutcome::ok(json_pretty(&show_json(&resolved, &draft)))
    } else {
        CommandOutcome::ok(draft.to_text())
    }
}

fn run_draft(args: &HandoffDraftArgs) -> CommandOutcome {
    if args.guard {
        return CommandOutcome::not_ported("handoff draft --guard");
    }
    if args.causal_parent.is_some() {
        return CommandOutcome::not_ported("handoff draft --causal-parent");
    }
    let target = expand_user(&args.target);
    let workspace = args.workspace.as_ref().map(|p| expand_user(p));
    let content_file = args.content_file.as_ref().map(|p| expand_user(p));
    let mut req = DraftRequest::new(&target, &args.title, &args.summary);
    req.content = args.content.as_deref();
    req.content_file = content_file.as_deref();
    req.handoff_type = &args.handoff_type;
    req.action = args.action.as_str();
    req.target_card = args.target_card.as_deref();
    req.target_document = Some(args.target_document.as_str());
    req.facts = &args.fact;
    req.evidence = &args.evidence;
    req.inbox = &args.inbox;
    req.draft_id = args.draft_id.as_deref();
    req.force = args.force;
    req.workspace = workspace.as_deref();
    req.expected_sha = args.expected_sha.as_deref();
    req.superseded_preference = args.superseded_preference.as_deref();

    let payload = match build_draft(&req) {
        Ok(p) => p,
        Err(err) => return emit_handoff_error(&err, args.json),
    };
    let exit_code = if payload.valid { 0 } else { 1 };
    let stdout = if args.json {
        payload.to_json_text()
    } else {
        payload.to_text()
    };
    CommandOutcome {
        exit_code,
        stdout: Some(stdout),
        stderr: None,
    }
}

fn emit_handoff_error(err: &MemoryError, json_output: bool) -> CommandOutcome {
    match err {
        MemoryError::DraftRefused(problems) => {
            let stdout = if json_output {
                Some(json_pretty(&json!({
                    "valid": false,
                    "written": false,
                    "errors": problems,
                })))
            } else {
                None
            };
            let stderr = problems
                .iter()
                .map(|p| format!("error: draft refused, nothing written: {p}"))
                .collect::<Vec<_>>()
                .join("\n");
            CommandOutcome {
                exit_code: 2,
                stdout,
                stderr: Some(stderr),
            }
        }
        MemoryError::Invalid(msg) => CommandOutcome::err(2, format!("error: {msg}")),
        MemoryError::NotFound(msg) => CommandOutcome::err(1, format!("error: {msg}")),
        MemoryError::Io(io) => CommandOutcome::err(1, format!("error: {io}")),
    }
}
