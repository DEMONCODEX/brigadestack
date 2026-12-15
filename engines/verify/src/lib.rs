//! Brigade Verify Engine, Phase 1A.
//!
//! Shadow-mode only: this crate computes an incremental test plan from the
//! union of dynamic coverage edges, static code-graph edges, explicit path
//! ownership, and unobserved nodeids. It does not run tests, decide verdicts,
//! or replace any legacy selector. See `README.md` and
//! `docs/proposals/verify-engine-architecture.md` section 6, Phase 1.

pub mod planner;
pub mod receipt_index;
pub mod shadow;

pub use planner::{
    Edge, OwnershipRule, Plan, PlanInput, Selection, SelectionSource, normalize_path, plan,
};
pub use receipt_index::{Receipt, ReceiptIndex};
pub use shadow::{ShadowReport, compare};
