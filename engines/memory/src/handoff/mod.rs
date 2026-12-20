//! Handoff core: draft, lint, list and show, plus the ingest-receipt reads
//! the draft queue needs (`handoff_cmd/`, `handoff_content.py`,
//! `handoff_publish.py`, `handoff_ingest_rules.py`).
//!
//! Drafts are Markdown files in a writer inbox such as
//! `.codex/memory-handoffs/<YYYYMMDD-HHMMSS>-<slug>.md`. Tooling state lives
//! under `.brigade/handoffs/`. Ingest itself (promoting cards, routing
//! documents, writing receipts), archive and closeout are not ported.
pub mod draft;
pub mod lint;
pub mod queue;
pub mod readability;
pub mod rules;
pub mod sections;

pub use draft::{DraftPayload, DraftRequest, build_draft, render_handoff_draft, slugify};
pub use lint::{LintContext, LintResult, lint_file, lint_paths, lint_text};
pub use queue::{
    DraftQueue, HandoffDraft, IngestReceipt, draft_queue, drafts, find_draft, ingest_receipts,
    list_drafts, show_draft,
};
pub use readability::{ReadabilityFinding, scan_standalone_readability};
pub use rules::CardIdIndex;

use std::path::{Path, PathBuf};

pub const CARD_ACTIONS: [&str; 2] = ["create-card", "update-card"];
pub const NO_CARD_ACTION: &str = "no-card";
pub const HANDOFF_ACTIONS: [&str; 3] = ["create-card", "update-card", NO_CARD_ACTION];
pub const IGNORED_HANDOFF_NAME: &str = "TEMPLATE.md";
pub const HANDOFF_DRAFT_STALE_HOURS: f64 = 72.0;
pub const DEFAULT_DRAFT_INBOX: &str = ".codex/memory-handoffs";
pub const DEFAULT_DRAFT_DOCUMENT: &str = ".learnings/LEARNINGS.md";
pub const SOURCES_REL: &str = ".brigade/handoff-sources.json";
pub const STATE_REL: &str = ".brigade/handoffs";

/// Writer harness id and its repo-relative handoff inbox (`selection.WRITER_INBOXES`).
pub const WRITER_INBOXES: [(&str, &str); 19] = [
    ("claude", ".claude/memory-handoffs"),
    ("codex", ".codex/memory-handoffs"),
    ("opencode", ".opencode/memory-handoffs"),
    ("antigravity", ".antigravity/memory-handoffs"),
    ("pi", ".pi/memory-handoffs"),
    ("cursor", ".cursor/memory-handoffs"),
    ("aider", ".aider/memory-handoffs"),
    ("goose", ".goose/memory-handoffs"),
    ("continue", ".continue/memory-handoffs"),
    ("copilot", ".copilot/memory-handoffs"),
    ("qwen", ".qwen/memory-handoffs"),
    ("kimi", ".kimi/memory-handoffs"),
    ("adal", ".adal/memory-handoffs"),
    ("openhands", ".openhands/memory-handoffs"),
    ("grok", ".grok/memory-handoffs"),
    ("amp", ".amp/memory-handoffs"),
    ("crush", ".crush/memory-handoffs"),
    ("hermes", ".hermes/memory-handoffs"),
    ("devin", ".devin/memory-handoffs"),
];

/// `.brigade/handoffs` under `target`.
pub fn state_root(target: &Path) -> PathBuf {
    target.join(".brigade").join("handoffs")
}
/// `.brigade/handoffs/archive.jsonl`.
pub fn archive_records_path(target: &Path) -> PathBuf {
    state_root(target).join("archive.jsonl")
}
/// `.brigade/handoffs/ingest-runs`.
pub fn ingest_runs_root(target: &Path) -> PathBuf {
    state_root(target).join("ingest-runs")
}

/// `handoff_worktrees.is_handoff_filename`: any `.md` file except `TEMPLATE.md`.
pub fn is_handoff_filename(name: &str) -> bool {
    // `Path(name).suffix == ".md"`: a bare `.md` has no suffix.
    name != IGNORED_HANDOFF_NAME
        && name
            .strip_suffix(".md")
            .is_some_and(|stem| !stem.is_empty() && stem.chars().any(|c| c != '.'))
}
