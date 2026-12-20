//! Workspace discovery: the paths the Python `brigade work` and `brigade outcome`
//! commands read and write, relative to a resolved `--target`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::{ErrorKind, Result, WorkError};

/// `edges.TASK_LEDGER_VERSION`: the newest `tasks.json` schema this crate reads and writes.
pub const TASK_LEDGER_VERSION: i64 = 2;
/// `constants.CLAIM_STALE_HOURS`: a claim older than this is reported as stale.
pub const CLAIM_STALE_HOURS: f64 = 24.0;
/// `constants.EXIT_GUARD_MISMATCH`: exit code for a lost claim race or guard mismatch.
pub const EXIT_GUARD_MISMATCH: i32 = 13;
/// `TASK_LEDGER_LOCK_DEADLINE_SECONDS`: how long a writer waits for the task-ledger lock.
pub const TASK_LEDGER_LOCK_DEADLINE: Duration = Duration::from_secs(30);
/// `SCANNER_CHILD_TASK_LEDGER_LOCK_DEADLINE_SECONDS`: the wait inside a scanner run.
pub const SCANNER_CHILD_TASK_LEDGER_LOCK_DEADLINE: Duration = Duration::from_secs(5);
/// `outcome_cmd._LOCK_WAIT_SECONDS`: how long an append waits for the outcome-ledger lock.
pub const OUTCOME_LOCK_WAIT: Duration = Duration::from_secs(30);
/// Environment marker of a scanner run (`inbox_lock.inside_scanner_run`).
pub const SCANNER_RUN_ENV: &str = "BRIGADE_SCANNER_RUN_ID";

/// `constants.TASK_TYPES`.
pub const TASK_TYPES: [&str; 8] = [
    "task", "feature", "bug", "docs", "security", "workflow", "research", "chore",
];
/// `constants.TASK_PRIORITIES`.
pub const TASK_PRIORITIES: [&str; 4] = ["low", "normal", "high", "urgent"];
/// `constants.TASK_SEAT_CLASSES`.
pub const TASK_SEAT_CLASSES: [&str; 3] = ["mechanical", "judgment", "review"];

/// A resolved Brigade workspace (`--target`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    root: PathBuf,
    ledger_lock_deadline: Option<Duration>,
    outcome_lock_wait: Duration,
}

impl Workspace {
    /// Resolve `target` the way the CLI does (`Path.resolve()`); it must be an
    /// existing directory. `~` expansion is the caller's concern.
    pub fn open(target: impl AsRef<Path>) -> Result<Workspace> {
        let target = target.as_ref();
        let root = std::fs::canonicalize(target)
            .ok()
            .filter(|path| path.is_dir())
            .ok_or_else(|| {
                WorkError::new(
                    ErrorKind::InvalidTarget,
                    "invalid_target",
                    format!("--target is not a directory: {}", target.display()),
                    2,
                )
                .with("target", target.display().to_string())
            })?;
        Ok(Workspace {
            root,
            ledger_lock_deadline: None,
            outcome_lock_wait: OUTCOME_LOCK_WAIT,
        })
    }

    /// Override how long mutations wait for the task-ledger lock.
    pub fn with_ledger_lock_deadline(mut self, deadline: Duration) -> Workspace {
        self.ledger_lock_deadline = Some(deadline);
        self
    }

    /// Override how long appends wait for the outcome-ledger lock.
    pub fn with_outcome_lock_wait(mut self, wait: Duration) -> Workspace {
        self.outcome_lock_wait = wait;
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The wait for the task-ledger lock: the override, else 5s inside a scanner run, else 30s.
    pub fn ledger_lock_deadline(&self) -> Duration {
        self.ledger_lock_deadline.unwrap_or_else(|| {
            if inside_scanner_run() {
                SCANNER_CHILD_TASK_LEDGER_LOCK_DEADLINE
            } else {
                TASK_LEDGER_LOCK_DEADLINE
            }
        })
    }

    pub fn outcome_lock_wait(&self) -> Duration {
        self.outcome_lock_wait
    }

    /// `.brigade/work`
    pub fn work_root(&self) -> PathBuf {
        self.root.join(".brigade").join("work")
    }

    /// `.brigade/work/current`: the id of the active session.
    pub fn current_path(&self) -> PathBuf {
        self.work_root().join("current")
    }

    /// `.brigade/work/tasks.json`
    pub fn tasks_path(&self) -> PathBuf {
        self.work_root().join("tasks.json")
    }

    /// `.brigade/work/tasks.json.lock`: a lock directory, not a file.
    pub fn tasks_lock_path(&self) -> PathBuf {
        self.work_root().join("tasks.json.lock")
    }

    /// `.brigade/work/plans`
    pub fn plans_dir(&self) -> PathBuf {
        self.work_root().join("plans")
    }

    /// The plan receipt for `task_id`: `<id>.json`, or `<id>.meta.json` for `kind == "meta"`.
    pub fn plan_receipt_path(&self, task_id: &str, kind: &str) -> PathBuf {
        let name = if kind == "meta" {
            format!("{task_id}.meta.json")
        } else {
            format!("{task_id}.json")
        };
        self.plans_dir().join(name)
    }

    /// The rendered plan beside the receipt: `<id>.plan.md` or `<id>.meta.plan.md`.
    pub fn plan_markdown_path(&self, task_id: &str, kind: &str) -> PathBuf {
        let name = if kind == "meta" {
            format!("{task_id}.meta.plan.md")
        } else {
            format!("{task_id}.plan.md")
        };
        self.plans_dir().join(name)
    }

    /// `.brigade/work/closeouts`
    pub fn closeouts_root(&self) -> PathBuf {
        self.work_root().join("closeouts")
    }

    /// `.brigade/work/verify-runs` (owned by the verify lane; exposed for path parity).
    pub fn verify_runs_root(&self) -> PathBuf {
        self.work_root().join("verify-runs")
    }

    /// `memory/outcome/records.jsonl`
    pub fn outcome_records_path(&self) -> PathBuf {
        self.root
            .join("memory")
            .join("outcome")
            .join("records.jsonl")
    }

    /// `memory/outcome/.records.lock`
    pub fn outcome_lock_path(&self) -> PathBuf {
        self.root
            .join("memory")
            .join("outcome")
            .join(".records.lock")
    }

    /// `memory/outcome/status.json`
    pub fn outcome_status_path(&self) -> PathBuf {
        self.root.join("memory").join("outcome").join("status.json")
    }
}

/// Whether this process is a marked scanner child (`BRIGADE_SCANNER_RUN_ID` is non-empty).
pub fn inside_scanner_run() -> bool {
    std::env::var_os(SCANNER_RUN_ENV).is_some_and(|value| !value.is_empty())
}
