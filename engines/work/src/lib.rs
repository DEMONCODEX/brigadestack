//! Work-ledger, claim, brief, and outcome-ledger core for BrigadeStack.
//!
//! This crate reads and writes the same files as the Python `brigade work`
//! and `brigade outcome` commands, so both can operate on one workspace. See
//! the crate README for the module map and the surfaces left in Python.

pub mod brief;
pub mod claims;
pub mod clock;
pub mod error;
pub mod fsio;
pub mod ids;
pub mod json;
pub mod ledger;
pub mod lock;
pub mod outcome;
pub mod plans;
pub mod workspace;

pub use brief::{Brief, BriefArgs, NextSource, build_brief};
pub use claims::{
    ClaimArgs, ClaimOutcome, ClaimRecord, ReassignArgs, ReassignOutcome, ReleaseArgs,
    ReleaseOutcome, ReleasedClaim, StaleClaim, claim_task, list_stale_claims, reassign_task,
    release_tasks,
};
pub use clock::Timestamp;
pub use error::{ErrorKind, Result, WorkError};
pub use json::Value;
pub use ledger::{Ledger, LedgerSession, Readiness, resolve_readiness};
pub use outcome::{
    AttributionSource, OutcomeRecord, append_records, load_records, validate_ledger,
};
pub use workspace::Workspace;
