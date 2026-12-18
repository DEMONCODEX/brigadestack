//! The single error type of the crate, shaped like the Python CLI's typed failures.

use std::fmt;
use std::path::Path;

use crate::json::{Map, Value};

/// Which Python failure class an error corresponds to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// `--target` is missing or not a directory.
    InvalidTarget,
    /// `TaskLedgerError`: `tasks.json` is unreadable, corrupt, or from a newer version.
    Ledger,
    /// `ClaimError`: a claim, release, or reassign precondition failed.
    Claim,
    /// `EdgeError`: an edge mutation was rejected.
    Edge,
    /// `PlanDecisionError`: a plan receipt blocks the task.
    PlanDecision,
    /// A task mutation was refused (unknown task, open children).
    Task,
    /// `RunLockError`: the task-ledger lock could not be taken or is malformed.
    Lock,
    /// `TaskLedgerLockTimeout`: the task-ledger lock stayed busy past its deadline.
    LockTimeout,
    /// `OutcomeLedgerError`: the outcome ledger is corrupt or could not be written.
    Outcome,
    /// An I/O failure outside the cases above.
    Io,
    /// The operation needs a platform facility this build does not have.
    Unsupported,
}

/// A failed operation. `reason` and `exit_code` carry the same values the Python
/// CLI reports, so an integrator can reproduce its JSON error payloads.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkError {
    pub kind: ErrorKind,
    pub reason: String,
    pub message: String,
    pub exit_code: i32,
    pub details: Map,
}

pub type Result<T> = std::result::Result<T, WorkError>;

impl WorkError {
    pub fn new(kind: ErrorKind, reason: &str, message: impl Into<String>, exit_code: i32) -> Self {
        WorkError {
            kind,
            reason: reason.to_string(),
            message: message.into(),
            exit_code,
            details: Map::new(),
        }
    }

    pub fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.details.insert(key.to_string(), value.into());
        self
    }

    pub fn with_details(mut self, details: Map) -> Self {
        self.details.extend(details);
        self
    }

    pub(crate) fn io(action: &str, path: &Path, err: &std::io::Error) -> Self {
        WorkError::new(
            ErrorKind::Io,
            "io_error",
            format!("could not {action} {}: {err}", path.display()),
            1,
        )
        .with("path", path.display().to_string())
    }

    /// The payload the Python `as_dict()` helpers build: `error`, `reason`,
    /// `exit_code`, then the details (which may override those keys, as in Python).
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("error".to_string(), Value::str(self.message.clone()));
        map.insert("reason".to_string(), Value::str(self.reason.clone()));
        map.insert(
            "exit_code".to_string(),
            Value::int(i64::from(self.exit_code)),
        );
        map.extend(self.details.clone());
        Value::Object(map)
    }
}

impl fmt::Display for WorkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for WorkError {}
