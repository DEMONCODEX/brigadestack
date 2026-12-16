//! Brigade Verify Engine, Phase 1A-1E.
//!
//! Shadow-mode only: this crate computes an incremental test plan from the
//! union of dynamic coverage edges, static code-graph edges, explicit path
//! ownership, and unobserved nodeids; parses the structured per-nodeid
//! JSONL runner protocol (and the legacy CI telemetry shape) into dynamic
//! edges; and evaluates evidence against a plan with one pure core. It does
//! not run tests and does not replace any legacy selector: the Python gate
//! keeps deciding until the RFC Phase 1/2 exit gates pass. See `README.md`
//! and `docs/proposals/verify-engine-architecture.md` section 6, Phase 1.

pub mod evaluate;
pub mod planner;
pub mod protocol;
pub mod receipt_index;
pub mod server;
pub mod shadow;
pub mod snapshot;

pub use evaluate::{Verdict, VerdictKind, evaluate};
pub use planner::{
    Edge, OwnershipRule, Plan, PlanInput, Selection, SelectionSource, normalize_path, plan,
};
pub use protocol::{
    Batch, CoveredRange, EventKind, EventsSummary, Meta, NodeEvent, NodeOutcome, TerminalOutcome,
    parse_batch,
};
pub use receipt_index::{Receipt, ReceiptIndex};
pub use server::{ServeConfig, Transport, call, serve};
pub use shadow::{ShadowReport, compare};
pub use snapshot::{Snapshot, scan as scan_snapshot};
