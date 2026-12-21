//! Local memory search and handoff core for BrigadeStack.
//!
//! This crate is the Rust port of the Python local daily path: card
//! discovery, front matter, BM25 search and recall, the search log, and
//! handoff draft, lint, list, show and ingest-receipt reads. It reads and
//! writes the same Markdown, JSON and JSONL files at the same paths as the
//! Python package, so both can work on one workspace without a migration.
//!
//! The crate is a library. `engines/brigade` wires it under `memory` and
//! `handoff` later. See `README.md` for the Python to Rust map and for what
//! is deliberately not ported.

mod anchors;
pub mod bm25;
pub mod cards;
pub mod citations;
pub mod config;
pub mod frontmatter;
pub mod fsio;
pub mod handoff;
pub mod identity;
pub mod kani_proofs;
pub mod pyjson;
mod pytables;
pub mod pytext;
pub mod pytime;
pub mod recall;
pub mod search;
pub mod search_log;

pub use anchors::{anchor as is_anchor_id, strip_anchors};

/// An error from a memory or handoff operation.
#[derive(Debug)]
pub enum Error {
    /// The caller's input is wrong (Python raises `ValueError`, exit code 2).
    Invalid(String),
    /// A handoff draft would fail ingest. Nothing was written.
    DraftRefused(Vec<String>),
    /// The named thing does not exist (exit code 1 in Python).
    NotFound(String),
    Io(std::io::Error),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Invalid(message) | Error::NotFound(message) => f.write_str(message),
            Error::DraftRefused(problems) => f.write_str(&problems.join("; ")),
            Error::Io(error) => write!(f, "{error}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Error::Io(error)
    }
}
pub type Result<T> = std::result::Result<T, Error>;
