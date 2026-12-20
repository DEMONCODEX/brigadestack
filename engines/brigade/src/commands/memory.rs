//! `brigade memory` CLI wiring over `brigade-memory`.
//!
//! Implemented subcommands: `search` (local BM25 + search-log in `[hub] mode =
//! "off"`) and `recall` (bounded session-start recall). Unported flags
//! (`--include-archived`, `--repair-citations`), hub-mode search, and every
//! other subcommand return `NotPorted` (exit 3).

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use brigade_memory::Error as MemoryError;
use brigade_memory::recall::recall;
use brigade_memory::search::{DEFAULT_LIMIT, search};
use clap::{Args, Subcommand};

use crate::CommandOutcome;
use crate::commands::{expand_user, not_ported_subcommand};

#[derive(Debug, Args)]
pub struct MemoryArgs {
    #[command(subcommand)]
    pub command: MemoryCommand,
}

#[derive(Debug, Subcommand)]
pub enum MemoryCommand {
    /// Keyword-search local memory cards using BM25 and record to the search log.
    Search(MemorySearchArgs),
    /// Bounded session-start recall using task or checkout context (title, tags, path only).
    Recall(MemoryRecallArgs),
    /// Unported `memory` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct MemorySearchArgs {
    /// Search terms (matched against title, tags, summary, and body).
    pub query: String,
    /// Repo or workspace to search.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Maximum matches to show.
    #[arg(long, default_value_t = DEFAULT_LIMIT)]
    pub limit: usize,
    /// Search retained local archives too (not ported yet).
    #[arg(long)]
    pub include_archived: bool,
    /// Attach pinned Python source citations from a JSON manifest (not ported yet).
    #[arg(long, value_name = "MANIFEST")]
    pub repair_citations: Option<PathBuf>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MemoryRecallArgs {
    /// Memory hub or local read-only mirror to search.
    #[arg(short = 't', long)]
    pub target: PathBuf,
    /// Session working directory (stable repository identity, then basename fallback).
    #[arg(long)]
    pub cwd: PathBuf,
    /// Maximum matches to show (capped at 5).
    #[arg(long, default_value_t = 5)]
    pub limit: usize,
    /// Explicit task search terms (normalized and bounded to 256 characters).
    #[arg(long)]
    pub query: Option<String>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn dispatch(args: &MemoryArgs) -> CommandOutcome {
    match &args.command {
        MemoryCommand::Search(a) => run_search(a),
        MemoryCommand::Recall(a) => run_recall(a),
        MemoryCommand::Unported(rest) => not_ported_subcommand("memory", rest),
    }
}

fn emit_memory_error(err: &MemoryError) -> CommandOutcome {
    let code = match err {
        MemoryError::Invalid(_) | MemoryError::DraftRefused(_) => 2,
        MemoryError::NotFound(_) | MemoryError::Io(_) => 1,
    };
    CommandOutcome::err(code, format!("error: {err}"))
}

/// `memory_hub_search.enabled`: whether `memory search` must use the hub path.
/// In Python a readable `[hub]` table whose mode is not `off` (including an
/// invalid mode) routes there; a missing or unparseable config stays local.
fn memory_hub_mode_active(target: &Path) -> bool {
    let config = target.join(".brigade/memory-care.toml");
    let Ok(text) = std::fs::read_to_string(config) else {
        return false;
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let Ok(table) = toml::from_str::<toml::Table>(text) else {
        return false;
    };
    match table.get("hub") {
        None => false,
        Some(toml::Value::Table(hub)) => match hub.get("mode") {
            None => false,
            Some(toml::Value::String(mode)) if mode == "off" => false,
            Some(_) => true,
        },
        Some(_) => true,
    }
}

fn run_search(args: &MemorySearchArgs) -> CommandOutcome {
    if args.include_archived {
        return CommandOutcome::not_ported("memory search --include-archived");
    }
    if args.repair_citations.is_some() {
        return CommandOutcome::not_ported("memory search --repair-citations");
    }
    let target = expand_user(&args.target);
    if memory_hub_mode_active(&target) {
        // Python fuses hub/replica matches and keeps the query off disk here;
        // local BM25 would drop matches and write the query to search-log.jsonl.
        return CommandOutcome::not_ported("memory search (hub mode)");
    }
    let payload = match search(&target, &args.query, args.limit) {
        Ok(p) => p,
        Err(err) => return emit_memory_error(&err),
    };
    if args.json {
        CommandOutcome::ok(payload.to_json_text())
    } else {
        CommandOutcome::ok(payload.to_text())
    }
}

fn run_recall(args: &MemoryRecallArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let cwd = expand_user(&args.cwd);
    let payload = recall(&target, &cwd, args.limit, args.query.as_deref());
    if args.json {
        return CommandOutcome::ok(payload.to_json_text());
    }
    let text = payload.to_text();
    if text.is_empty() {
        CommandOutcome::ok_empty()
    } else {
        CommandOutcome::ok(text)
    }
}
