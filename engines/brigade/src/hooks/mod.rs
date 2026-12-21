//! Claude Code hook package, installation, direct entry, and doctor foundations.
//!
//! Implemented inside `brigade-cli` rather than a separate `engines/hooks` crate
//! to keep the root `Cargo.toml` and `Cargo.lock` untouched under the repository
//! proof-gate lockfile rule.

pub mod compaction;
pub mod doctor;
pub mod entry;
pub mod envelope;
pub mod install;
pub mod package;
pub mod paths;
pub mod recall_audience;
pub mod runtime;
pub mod state;
#[cfg(unix)]
pub mod unix_io;
pub mod write_detect;
