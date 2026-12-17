//! Phase 3 flake quarantine SLO core (RFC 3.3, RFC 3.6 item 3, Phase 3).
//!
//! Shadow/opt-in only: this module derives intermittent nodeids from parsed
//! RFC 3.3 retry lineage (and legacy CI telemetry `recovered_on_retry`),
//! persists per-nodeid quarantine state and append-only transition history in
//! an additive, schema-versioned SQLite store (`.brigade/verify/quarantine.db`
//! by default), tracks consecutive clean-pass streaks toward de-quarantine
//! (default 50), supports explicit release/fix transitions, flags stale
//! quarantines (>30 days by default) for fix-or-delete, and reports the
//! quarantine SLO (quarantined count/percentage of observed suite and stale
//! list). It never enforces gate behavior or modifies existing commands,
//! selectors, or CI workflows.
//!
//! # Intermittent classification rule
//!
//! Given a parsed RFC 3.3 [`Batch`] (potentially merged from multiple shard or
//! retry event streams for one logical run), each nodeid with at least one
//! terminal event (`pass`, `fail`, `error`, `skip`) is classified as follows:
//!
//! 1. **Conflicted**: two or more disagreeing terminal outcomes exist at the
//!    same `retry` level (mirroring [`Batch::aggregate`]). Recorded as
//!    `conflicted`; never auto-quarantines and never advances or resets
//!    `clean_pass_streak`.
//! 2. **Intermittent**: non-conflicted, and EITHER:
//!    - the final outcome (at `max_retry`) is `pass` AND (`recovered_on_retry`
//!      was set on any terminal event for the nodeid OR at least one earlier
//!      retry level `r < max_retry` had `fail` or `error`), OR
//!    - the nodeid's retry lineage within the batch contains both a `pass` and
//!      a `fail`/`error` across different retry levels (for example `pass` at
//!      retry 0 and `fail` at retry 1).
//!
//!    A `skip` at retry 0 followed by `pass` at retry 1 (without
//!    `recovered_on_retry: true`) is treated as a clean pass, not a flake.
//! 3. **CleanPass**: non-conflicted, not intermittent, final outcome `pass`.
//! 4. **Fail / Error**: non-conflicted, not intermittent, final outcome `fail`
//!    or `error` (persistent failure; resets `clean_pass_streak` to 0 but does
//!    not auto-quarantine).
//! 5. **Skip**: non-conflicted, final outcome `skip` (does not advance or reset
//!    `clean_pass_streak`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};

use crate::protocol::{Batch, EventKind, TerminalOutcome};
use crate::sha256::sha256_hex;

pub const QUARANTINE_SCHEMA_VERSION: i64 = 1;
pub const QUARANTINE_POLICY_SCHEMA: &str = "brigade.verify-quarantine-policy.v1";
pub const QUARANTINE_STATUS_SCHEMA: &str = "brigade.verify-quarantine-status.v1";
pub const QUARANTINE_UPDATE_SCHEMA: &str = "brigade.verify-quarantine-update.v1";
pub const QUARANTINE_LIST_SCHEMA: &str = "brigade.verify-quarantine-list.v1";

pub const DEFAULT_INTERMITTENT_THRESHOLD: u64 = 1;
pub const DEFAULT_CLEAN_STREAK_TO_RELEASE: u64 = 50;
pub const DEFAULT_MAX_QUARANTINED_BPS: u32 = 200; // 2.00% of observed suite (RFC 3.6)
pub const DEFAULT_STALE_AFTER_DAYS: u64 = 30; // 30 days (RFC 3.6)

const SECONDS_PER_DAY: i64 = 86_400;
const MAX_STALE_DAYS: u64 = 36_500; // 100 years; prevents i64 overflow
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

const QUARANTINE_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS quarantine_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS quarantine_ingests (
    run_id TEXT PRIMARY KEY,
    content_sha256 TEXT NOT NULL,
    observed_at_unix INTEGER NOT NULL,
    stream_count INTEGER NOT NULL,
    nodeid_count INTEGER NOT NULL,
    intermittent_count INTEGER NOT NULL,
    created_at_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS quarantine_nodeids (
    nodeid TEXT PRIMARY KEY,
    state TEXT NOT NULL CHECK (state IN ('observed', 'quarantined', 'released')),
    last_outcome TEXT NOT NULL CHECK (
        last_outcome IN ('clean_pass', 'intermittent', 'fail', 'error', 'skip', 'conflicted')
    ),
    pass_count INTEGER NOT NULL,
    fail_count INTEGER NOT NULL,
    intermittent_count INTEGER NOT NULL,
    intermittent_since_release INTEGER NOT NULL,
    skip_count INTEGER NOT NULL,
    conflicted_count INTEGER NOT NULL,
    quarantined_failure_count INTEGER NOT NULL,
    clean_pass_streak INTEGER NOT NULL,
    first_seen_at_unix INTEGER NOT NULL,
    last_seen_at_unix INTEGER NOT NULL,
    quarantined_at_unix INTEGER,
    released_at_unix INTEGER,
    last_change_at_unix INTEGER NOT NULL,
    reason TEXT NOT NULL,
    last_run_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS quarantine_nodeids_state_idx
    ON quarantine_nodeids (state, nodeid);
CREATE TABLE IF NOT EXISTS quarantine_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nodeid TEXT NOT NULL,
    event_type TEXT NOT NULL,
    from_state TEXT,
    to_state TEXT NOT NULL,
    observed_at_unix INTEGER NOT NULL,
    run_id TEXT,
    actor TEXT,
    reason TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS quarantine_history_nodeid_idx
    ON quarantine_history (nodeid, id);
";

/// Lifecycle state of a tracked nodeid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineState {
    Observed,
    Quarantined,
    Released,
}

impl QuarantineState {
    pub fn as_str(self) -> &'static str {
        match self {
            QuarantineState::Observed => "observed",
            QuarantineState::Quarantined => "quarantined",
            QuarantineState::Released => "released",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "observed" => Ok(QuarantineState::Observed),
            "quarantined" => Ok(QuarantineState::Quarantined),
            "released" => Ok(QuarantineState::Released),
            other => bail!("invalid quarantine state {other:?}"),
        }
    }
}

/// Classification of one nodeid within one ingested batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationOutcome {
    CleanPass,
    Intermittent,
    Fail,
    Error,
    Skip,
    Conflicted,
}

impl ObservationOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            ObservationOutcome::CleanPass => "clean_pass",
            ObservationOutcome::Intermittent => "intermittent",
            ObservationOutcome::Fail => "fail",
            ObservationOutcome::Error => "error",
            ObservationOutcome::Skip => "skip",
            ObservationOutcome::Conflicted => "conflicted",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "clean_pass" => Ok(ObservationOutcome::CleanPass),
            "intermittent" => Ok(ObservationOutcome::Intermittent),
            "fail" => Ok(ObservationOutcome::Fail),
            "error" => Ok(ObservationOutcome::Error),
            "skip" => Ok(ObservationOutcome::Skip),
            "conflicted" => Ok(ObservationOutcome::Conflicted),
            other => bail!("invalid quarantine observation outcome {other:?}"),
        }
    }
}

/// Classified retry-lineage observation for one nodeid in a batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeObservation {
    pub nodeid: String,
    pub outcome: ObservationOutcome,
    pub attempts: usize,
    pub max_retry: u32,
    pub recovered_on_retry: bool,
    pub prior_fail_or_error: bool,
    pub detail: String,
}

/// Quarantine SLO policy, with RFC 3.6 defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantinePolicy {
    /// Number of intermittent observations (since initial observation or last
    /// release) required to move a nodeid into `quarantined`. Default: 1.
    #[serde(default = "default_intermittent_threshold")]
    pub intermittent_threshold: u64,
    /// Consecutive clean passes required while quarantined to auto-release
    /// the nodeid. Default: 50.
    #[serde(default = "default_clean_streak_to_release")]
    pub clean_streak_to_release: u64,
    /// Maximum allowed quarantined share of the observed suite in basis points
    /// (0..=10000). Default: 200 (2.00%).
    #[serde(default = "default_max_quarantined_bps")]
    pub max_quarantined_bps: u32,
    /// Age threshold in days after which a quarantined nodeid is flagged stale
    /// for fix-or-delete (strictly greater than `stale_after_days * 86400` s).
    /// Default: 30.
    #[serde(default = "default_stale_after_days")]
    pub stale_after_days: u64,
}

fn default_intermittent_threshold() -> u64 {
    DEFAULT_INTERMITTENT_THRESHOLD
}
fn default_clean_streak_to_release() -> u64 {
    DEFAULT_CLEAN_STREAK_TO_RELEASE
}
fn default_max_quarantined_bps() -> u32 {
    DEFAULT_MAX_QUARANTINED_BPS
}
fn default_stale_after_days() -> u64 {
    DEFAULT_STALE_AFTER_DAYS
}

impl Default for QuarantinePolicy {
    fn default() -> Self {
        Self {
            intermittent_threshold: DEFAULT_INTERMITTENT_THRESHOLD,
            clean_streak_to_release: DEFAULT_CLEAN_STREAK_TO_RELEASE,
            max_quarantined_bps: DEFAULT_MAX_QUARANTINED_BPS,
            stale_after_days: DEFAULT_STALE_AFTER_DAYS,
        }
    }
}

impl QuarantinePolicy {
    pub fn validate(&self) -> Result<()> {
        if self.intermittent_threshold == 0 {
            bail!("quarantine policy intermittent_threshold must be >= 1");
        }
        if self.clean_streak_to_release == 0 {
            bail!("quarantine policy clean_streak_to_release must be >= 1");
        }
        if self.max_quarantined_bps > 10_000 {
            bail!(
                "quarantine policy max_quarantined_bps must be in 0..=10000, got {}",
                self.max_quarantined_bps
            );
        }
        if self.stale_after_days == 0 || self.stale_after_days > MAX_STALE_DAYS {
            bail!(
                "quarantine policy stale_after_days must be in 1..={MAX_STALE_DAYS}, got {}",
                self.stale_after_days
            );
        }
        Ok(())
    }

    pub fn stale_threshold_secs(&self) -> i64 {
        (self.stale_after_days as i64).saturating_mul(SECONDS_PER_DAY)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFileEnvelope {
    schema: String,
    #[serde(default = "default_intermittent_threshold")]
    intermittent_threshold: u64,
    #[serde(default = "default_clean_streak_to_release")]
    clean_streak_to_release: u64,
    #[serde(default = "default_max_quarantined_bps")]
    max_quarantined_bps: u32,
    #[serde(default = "default_stale_after_days")]
    stale_after_days: u64,
}

/// Strictly parse and validate a `brigade.verify-quarantine-policy.v1` JSON
/// policy document. Unknown fields, wrong schema, and out-of-range values are
/// refused.
pub fn parse_policy_json(raw: &str) -> Result<QuarantinePolicy> {
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let env: PolicyFileEnvelope =
        serde_json::from_str(trimmed).context("parsing quarantine policy JSON")?;
    if env.schema != QUARANTINE_POLICY_SCHEMA {
        bail!(
            "unsupported quarantine policy schema {:?} (expected {:?})",
            env.schema,
            QUARANTINE_POLICY_SCHEMA
        );
    }
    let policy = QuarantinePolicy {
        intermittent_threshold: env.intermittent_threshold,
        clean_streak_to_release: env.clean_streak_to_release,
        max_quarantined_bps: env.max_quarantined_bps,
        stale_after_days: env.stale_after_days,
    };
    policy.validate()?;
    Ok(policy)
}

/// Stored state for one tracked nodeid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRecord {
    pub nodeid: String,
    pub state: QuarantineState,
    pub last_outcome: ObservationOutcome,
    pub pass_count: u64,
    pub fail_count: u64,
    pub intermittent_count: u64,
    pub intermittent_since_release: u64,
    pub skip_count: u64,
    pub conflicted_count: u64,
    pub quarantined_failure_count: u64,
    pub clean_pass_streak: u64,
    pub first_seen_at_unix: i64,
    pub last_seen_at_unix: i64,
    pub quarantined_at_unix: Option<i64>,
    pub released_at_unix: Option<i64>,
    pub last_change_at_unix: i64,
    pub reason: String,
    pub last_run_id: String,
}

/// One append-only history row for a nodeid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: i64,
    pub nodeid: String,
    pub event_type: String,
    pub from_state: Option<QuarantineState>,
    pub to_state: QuarantineState,
    pub observed_at_unix: i64,
    pub run_id: Option<String>,
    pub actor: Option<String>,
    pub reason: String,
}

/// Quarantine-view projection of one nodeid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineNodeView {
    pub nodeid: String,
    pub state: QuarantineState,
    pub last_outcome: ObservationOutcome,
    /// Quarantined nodeids still execute; failures are recorded for SLO and
    /// marked non-blocking in the quarantine view.
    pub runs_still_executed: bool,
    pub non_blocking: bool,
    /// Pass results of a quarantined nodeid do not restore changed-line gate
    /// eligibility until de-quarantined by the clean streak or explicit release.
    pub eligible_for_gate: bool,
    pub pass_count: u64,
    pub fail_count: u64,
    pub intermittent_count: u64,
    pub intermittent_since_release: u64,
    pub skip_count: u64,
    pub conflicted_count: u64,
    pub quarantined_failure_count: u64,
    pub clean_pass_streak: u64,
    pub remaining_clean_passes: u64,
    pub first_seen_at_unix: i64,
    pub last_seen_at_unix: i64,
    pub quarantined_at_unix: Option<i64>,
    pub released_at_unix: Option<i64>,
    pub last_change_at_unix: i64,
    pub quarantine_age_secs: Option<i64>,
    pub quarantine_age_days: Option<u64>,
    pub stale: bool,
    pub reason: String,
    pub last_run_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history: Option<Vec<HistoryEntry>>,
}

/// One nodeid quarantined longer than `stale_after_days` (default 30 days).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaleQuarantineEntry {
    pub nodeid: String,
    pub quarantined_at_unix: i64,
    pub age_secs: i64,
    pub age_days: u64,
    pub action: String,
    pub clean_pass_streak: u64,
    pub intermittent_count: u64,
    pub quarantined_failure_count: u64,
    pub reason: String,
}

/// Summary totals for the quarantine store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineTotals {
    pub distinct_nodeids: u64,
    pub observed_count: u64,
    pub quarantined_count: u64,
    pub released_count: u64,
    pub stale_quarantined_count: u64,
    pub ingested_runs: u64,
    pub total_intermittent_events: u64,
    pub total_quarantined_failures: u64,
}

/// SLO compliance summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineSlo {
    pub within_quarantined_budget: bool,
    pub within_stale_budget: bool,
    pub slo_ok: bool,
    pub max_quarantined_bps: u32,
    pub stale_after_days: u64,
}

/// Full shadow-mode SLO status report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuarantineStatusReport {
    pub schema: String,
    pub mode: String,
    pub schema_version: i64,
    pub as_of_unix: i64,
    pub suite_empty: bool,
    pub policy: QuarantinePolicy,
    pub totals: QuarantineTotals,
    /// Quarantined share in basis points (rounded down), or `null` when
    /// `distinct_nodeids == 0`.
    pub quarantined_bps: Option<u32>,
    /// Quarantined percentage of the observed suite (0.0..=100.0, 2 decimal
    /// places), or `null` when `distinct_nodeids == 0`.
    pub quarantined_percent: Option<f64>,
    pub slo: QuarantineSlo,
    pub quarantined_nodeids: Vec<QuarantineNodeView>,
    pub stale_nodeids: Vec<StaleQuarantineEntry>,
}

/// Result of ingesting one batch into [`QuarantineStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateReport {
    pub schema: String,
    pub mode: String,
    pub run_id: String,
    pub content_sha256: String,
    pub observed_at_unix: i64,
    pub duplicate: bool,
    pub stream_count: usize,
    pub observed_nodeids: usize,
    pub intermittent_nodeids: Vec<String>,
    pub newly_quarantined: Vec<String>,
    pub auto_released: Vec<String>,
    pub non_blocking_quarantined_failures: Vec<String>,
    pub conflicted_nodeids: Vec<String>,
}

/// Deterministic output of `list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineListReport {
    pub schema: String,
    pub mode: String,
    pub as_of_unix: i64,
    pub count: usize,
    pub nodeids: Vec<QuarantineNodeView>,
}

/// Input bundle for [`QuarantineStore::ingest_batch`].
pub struct IngestRequest<'a> {
    pub batch: &'a Batch,
    pub content_sha256: String,
    pub run_id: Option<String>,
    pub observed_at_unix: i64,
    pub stream_count: usize,
    pub policy: &'a QuarantinePolicy,
}

pub fn validate_nodeid(nodeid: &str) -> Result<()> {
    if nodeid.trim().is_empty() {
        bail!("nodeid must not be empty");
    }
    if nodeid.trim() != nodeid {
        bail!("nodeid has leading or trailing whitespace: {nodeid:?}");
    }
    if nodeid.chars().any(|c| c.is_control()) {
        bail!("nodeid contains a control character: {nodeid:?}");
    }
    // Reject backslashes in the file-path portion before `::` (repo paths use
    // forward slashes), while permitting escaped parameter IDs after `::`
    // (for example `tests/t.py::test_fn[a\nb]`).
    let file_part = nodeid.split_once("::").map_or(nodeid, |(f, _)| f);
    if file_part.contains('\\') {
        bail!("nodeid file path contains a backslash: {nodeid:?}");
    }
    Ok(())
}

fn validate_non_empty_label(value: &str, what: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        bail!("{what} must not be empty");
    }
    if trimmed != value {
        bail!("{what} has leading or trailing whitespace: {value:?}");
    }
    if value.chars().any(|c| c.is_control()) {
        bail!("{what} contains a control character: {value:?}");
    }
    Ok(value.to_string())
}

fn validate_sha256_hex(value: &str, what: &str) -> Result<String> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("{what} must be a 64-character hex SHA-256 digest: {value:?}");
    }
    Ok(value.to_ascii_lowercase())
}

fn validate_timestamp(ts: i64, what: &str) -> Result<()> {
    if ts < 0 {
        bail!("{what} must be >= 0, got {ts}");
    }
    Ok(())
}

/// Compute a deterministic, stream-order-independent SHA-256 digest over one
/// or more raw JSONL event streams. Sorting per-stream digests means ingesting
/// `[shard0, shard1]` and `[shard1, shard0]` produces the same content digest
/// for idempotent deduplication.
pub fn content_digest_for_streams<B: AsRef<[u8]>>(streams: &[B]) -> String {
    let mut digests: Vec<String> = streams.iter().map(|s| sha256_hex(s.as_ref())).collect();
    digests.sort();
    let mut canonical = format!(
        "brigade-verify-quarantine-streams-v1\ncount={}\n",
        digests.len()
    );
    for d in &digests {
        canonical.push_str(d);
        canonical.push('\n');
    }
    sha256_hex(canonical.as_bytes())
}

/// Classify every terminal nodeid in `batch` from its RFC 3.3 retry lineage.
/// Returned map is sorted by `nodeid`.
pub fn classify_batch(batch: &Batch) -> Result<BTreeMap<String, NodeObservation>> {
    struct Acc {
        terminals: Vec<(u32, TerminalOutcome, bool)>,
    }
    let mut by_nodeid: BTreeMap<String, Acc> = BTreeMap::new();
    for ev in &batch.events {
        let Some(nodeid) = &ev.nodeid else {
            continue;
        };
        let outcome = match ev.kind {
            EventKind::Pass => Some(TerminalOutcome::Pass),
            EventKind::Fail => Some(TerminalOutcome::Fail),
            EventKind::Error => Some(TerminalOutcome::Error),
            EventKind::Skip => Some(TerminalOutcome::Skip),
            EventKind::Start | EventKind::Meta => None,
        };
        if let Some(o) = outcome {
            validate_nodeid(nodeid)?;
            by_nodeid
                .entry(nodeid.clone())
                .or_insert_with(|| Acc {
                    terminals: Vec::new(),
                })
                .terminals
                .push((ev.retry, o, ev.recovered_on_retry));
        }
    }

    let mut out = BTreeMap::new();
    for (nodeid, acc) in by_nodeid {
        if acc.terminals.is_empty() {
            continue;
        }
        let max_retry = acc.terminals.iter().map(|(r, _, _)| *r).max().unwrap_or(0);
        let mut by_retry: BTreeMap<u32, Vec<TerminalOutcome>> = BTreeMap::new();
        for (r, o, _) in &acc.terminals {
            by_retry.entry(*r).or_default().push(*o);
        }
        let conflict = by_retry
            .values()
            .any(|outcomes| outcomes.iter().any(|o| *o != outcomes[0]));

        if conflict {
            out.insert(
                nodeid.clone(),
                NodeObservation {
                    nodeid,
                    outcome: ObservationOutcome::Conflicted,
                    attempts: acc.terminals.len(),
                    max_retry,
                    recovered_on_retry: false,
                    prior_fail_or_error: false,
                    detail: "conflicting terminal outcomes at the same retry level".into(),
                },
            );
            continue;
        }

        // Because there is no conflict at any retry level, every entry at
        // `max_retry` has the exact same outcome.
        let final_outcome = by_retry
            .get(&max_retry)
            .and_then(|v| v.first())
            .copied()
            .unwrap_or(TerminalOutcome::Pass);
        let flagged_recovered = acc.terminals.iter().any(|(_, _, rec)| *rec);
        let prior_fail_or_error = acc.terminals.iter().any(|(r, o, _)| {
            *r < max_retry && matches!(o, TerminalOutcome::Fail | TerminalOutcome::Error)
        });
        let has_pass = acc
            .terminals
            .iter()
            .any(|(_, o, _)| *o == TerminalOutcome::Pass);
        let has_fail_or_error = acc
            .terminals
            .iter()
            .any(|(_, o, _)| matches!(o, TerminalOutcome::Fail | TerminalOutcome::Error));

        let is_intermittent = (final_outcome == TerminalOutcome::Pass
            && (flagged_recovered || prior_fail_or_error))
            || (has_pass && has_fail_or_error);

        let (obs_outcome, detail) = if is_intermittent {
            if final_outcome == TerminalOutcome::Pass && prior_fail_or_error {
                (
                    ObservationOutcome::Intermittent,
                    format!("passed on retry {max_retry} after prior fail/error"),
                )
            } else if final_outcome == TerminalOutcome::Pass && flagged_recovered {
                (
                    ObservationOutcome::Intermittent,
                    "recovered on retry (telemetry flag)".into(),
                )
            } else {
                (
                    ObservationOutcome::Intermittent,
                    "mixed pass and fail/error across retry lineage".into(),
                )
            }
        } else {
            match final_outcome {
                TerminalOutcome::Pass => (ObservationOutcome::CleanPass, "clean pass".into()),
                TerminalOutcome::Fail => (ObservationOutcome::Fail, "final fail".into()),
                TerminalOutcome::Error => (ObservationOutcome::Error, "final error".into()),
                TerminalOutcome::Skip => (ObservationOutcome::Skip, "skipped".into()),
            }
        };

        out.insert(
            nodeid.clone(),
            NodeObservation {
                nodeid,
                outcome: obs_outcome,
                attempts: acc.terminals.len(),
                max_retry,
                recovered_on_retry: final_outcome == TerminalOutcome::Pass
                    && (flagged_recovered || prior_fail_or_error),
                prior_fail_or_error,
                detail,
            },
        );
    }
    Ok(out)
}

/// Additive, schema-versioned SQLite store for flake quarantine state and
/// append-only history.
pub struct QuarantineStore {
    conn: Connection,
}

impl QuarantineStore {
    /// Open (creating if needed) the quarantine store at `path`, enable WAL,
    /// and apply the additive v1 schema. Parent directories are created.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("creating quarantine store directory {}", parent.display())
                })?;
            }
        }
        let conn = Connection::open(path)
            .with_context(|| format!("opening quarantine store {}", path.display()))?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(QUARANTINE_SCHEMA_SQL)?;
        conn.execute(
            "INSERT INTO quarantine_meta (key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO NOTHING",
            params![QUARANTINE_SCHEMA_VERSION.to_string()],
        )?;
        let store = Self { conn };
        store.check_schema_version()?;
        Ok(store)
    }

    /// Open an existing quarantine store strictly read-only: no file or
    /// directory creation, no WAL pragma, no DDL. Foreign schema versions are
    /// refused.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| format!("opening quarantine store read-only {}", path.display()))?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        let store = Self { conn };
        store.check_schema_version()?;
        Ok(store)
    }

    /// In-memory store for tests and ephemeral use.
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        conn.pragma_update(None, "journal_mode", "MEMORY")?;
        conn.execute_batch(QUARANTINE_SCHEMA_SQL)?;
        conn.execute(
            "INSERT INTO quarantine_meta (key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO NOTHING",
            params![QUARANTINE_SCHEMA_VERSION.to_string()],
        )?;
        let store = Self { conn };
        store.check_schema_version()?;
        Ok(store)
    }

    fn check_schema_version(&self) -> Result<()> {
        let found = self.schema_version()?;
        if found != QUARANTINE_SCHEMA_VERSION {
            bail!(
                "quarantine store schema version {found} is not supported by this binary (expected {QUARANTINE_SCHEMA_VERSION})"
            );
        }
        Ok(())
    }

    pub fn schema_version(&self) -> Result<i64> {
        let v: String = self
            .conn
            .query_row(
                "SELECT value FROM quarantine_meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .context("reading quarantine_meta schema_version (not a quarantine store?)")?;
        v.parse()
            .with_context(|| format!("quarantine schema_version {v:?} is not an integer"))
    }

    /// Ingest one parsed batch atomically inside a `BEGIN IMMEDIATE`
    /// transaction.
    ///
    /// Deduplication:
    /// - If `run_id` is omitted, it is derived as `sha256:<content_sha256>`.
    /// - If `run_id` already exists with the same `content_sha256`, this call
    ///   is an idempotent no-op (`duplicate: true`) and never double-counts.
    /// - If `run_id` already exists with a different `content_sha256`, the
    ///   transaction fails loudly and mutates nothing.
    pub fn ingest_batch(&self, req: &IngestRequest<'_>) -> Result<UpdateReport> {
        req.policy.validate()?;
        validate_timestamp(req.observed_at_unix, "observed_at_unix")?;
        let content_sha256 = validate_sha256_hex(&req.content_sha256, "content_sha256")?;
        let run_id = match &req.run_id {
            Some(id) => validate_non_empty_label(id, "run_id")?,
            None => format!("sha256:{content_sha256}"),
        };
        let observations = classify_batch(req.batch)?;
        let created_at = now_unix();

        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| -> Result<UpdateReport> {
            let existing: Option<String> = match self.conn.query_row(
                "SELECT content_sha256 FROM quarantine_ingests WHERE run_id = ?1",
                params![&run_id],
                |r| r.get(0),
            ) {
                Ok(digest) => Some(digest),
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                Err(e) => return Err(e.into()),
            };
            if let Some(prev_digest) = existing {
                if prev_digest == content_sha256 {
                    return Ok(UpdateReport {
                        schema: QUARANTINE_UPDATE_SCHEMA.into(),
                        mode: "shadow".into(),
                        run_id,
                        content_sha256,
                        observed_at_unix: req.observed_at_unix,
                        duplicate: true,
                        stream_count: req.stream_count,
                        observed_nodeids: 0,
                        intermittent_nodeids: Vec::new(),
                        newly_quarantined: Vec::new(),
                        auto_released: Vec::new(),
                        non_blocking_quarantined_failures: Vec::new(),
                        conflicted_nodeids: Vec::new(),
                    });
                }
                bail!(
                    "run_id {run_id:?} was already ingested with a different content digest (stored {prev_digest}, got {content_sha256})"
                );
            }

            let mut intermittent_nodeids = Vec::new();
            let mut newly_quarantined = Vec::new();
            let mut auto_released = Vec::new();
            let mut non_blocking_quarantined_failures = Vec::new();
            let mut conflicted_nodeids = Vec::new();

            for obs in observations.values() {
                if obs.outcome == ObservationOutcome::Intermittent {
                    intermittent_nodeids.push(obs.nodeid.clone());
                } else if obs.outcome == ObservationOutcome::Conflicted {
                    conflicted_nodeids.push(obs.nodeid.clone());
                }

                let existing_row = self.load_node_record(&obs.nodeid)?;
                let is_new = existing_row.is_none();
                let mut rec = match existing_row {
                    Some(r) => r,
                    None => NodeRecord {
                        nodeid: obs.nodeid.clone(),
                        state: QuarantineState::Observed,
                        last_outcome: obs.outcome,
                        pass_count: 0,
                        fail_count: 0,
                        intermittent_count: 0,
                        intermittent_since_release: 0,
                        skip_count: 0,
                        conflicted_count: 0,
                        quarantined_failure_count: 0,
                        clean_pass_streak: 0,
                        first_seen_at_unix: req.observed_at_unix,
                        last_seen_at_unix: req.observed_at_unix,
                        quarantined_at_unix: None,
                        released_at_unix: None,
                        last_change_at_unix: req.observed_at_unix,
                        reason: "initial_observation".into(),
                        last_run_id: run_id.clone(),
                    },
                };
                let prev_state = rec.state;
                let predates_last_change =
                    !is_new && req.observed_at_unix < rec.last_change_at_unix;
                rec.first_seen_at_unix = rec.first_seen_at_unix.min(req.observed_at_unix);
                if is_new || req.observed_at_unix >= rec.last_seen_at_unix {
                    rec.last_outcome = obs.outcome;
                    rec.last_seen_at_unix = req.observed_at_unix;
                    rec.last_run_id = run_id.clone();
                }

                let mut history_events: Vec<(
                    &'static str,
                    Option<QuarantineState>,
                    QuarantineState,
                    String,
                )> = Vec::new();
                if is_new {
                    history_events.push((
                        "observed",
                        None,
                        QuarantineState::Observed,
                        obs.detail.clone(),
                    ));
                }

                match obs.outcome {
                    ObservationOutcome::CleanPass => {
                        rec.pass_count += 1;
                        if !predates_last_change {
                            rec.clean_pass_streak += 1;
                            if rec.state == QuarantineState::Quarantined
                                && rec.clean_pass_streak >= req.policy.clean_streak_to_release
                            {
                                rec.state = QuarantineState::Released;
                                rec.released_at_unix = Some(req.observed_at_unix);
                                rec.last_change_at_unix = req.observed_at_unix;
                                rec.intermittent_since_release = 0;
                                rec.reason =
                                    format!("clean_streak_reached:{}", rec.clean_pass_streak);
                                auto_released.push(rec.nodeid.clone());
                                history_events.push((
                                    "released_clean_streak",
                                    Some(prev_state),
                                    QuarantineState::Released,
                                    rec.reason.clone(),
                                ));
                            }
                        }
                    }
                    ObservationOutcome::Intermittent => {
                        rec.intermittent_count += 1;
                        if !predates_last_change {
                            rec.intermittent_since_release += 1;
                            rec.clean_pass_streak = 0;
                            if rec.state == QuarantineState::Quarantined {
                                rec.quarantined_failure_count += 1;
                                non_blocking_quarantined_failures.push(rec.nodeid.clone());
                                history_events.push((
                                    "quarantined_failure",
                                    Some(QuarantineState::Quarantined),
                                    QuarantineState::Quarantined,
                                    format!("non-blocking intermittent failure: {}", obs.detail),
                                ));
                            } else if rec.intermittent_since_release
                                >= req.policy.intermittent_threshold
                            {
                                let event_type = if prev_state == QuarantineState::Released {
                                    "re_quarantined"
                                } else {
                                    "quarantined"
                                };
                                rec.state = QuarantineState::Quarantined;
                                rec.quarantined_at_unix = Some(req.observed_at_unix);
                                rec.last_change_at_unix = req.observed_at_unix;
                                rec.reason = format!(
                                    "intermittent_threshold_reached:{}/{} ({})",
                                    rec.intermittent_since_release,
                                    req.policy.intermittent_threshold,
                                    obs.detail
                                );
                                newly_quarantined.push(rec.nodeid.clone());
                                history_events.push((
                                    event_type,
                                    Some(prev_state),
                                    QuarantineState::Quarantined,
                                    rec.reason.clone(),
                                ));
                            } else {
                                rec.reason = format!(
                                    "intermittent_candidate:{}/{} ({})",
                                    rec.intermittent_since_release,
                                    req.policy.intermittent_threshold,
                                    obs.detail
                                );
                            }
                        }
                    }
                    ObservationOutcome::Fail | ObservationOutcome::Error => {
                        rec.fail_count += 1;
                        if !predates_last_change {
                            rec.clean_pass_streak = 0;
                            if rec.state == QuarantineState::Quarantined {
                                rec.quarantined_failure_count += 1;
                                non_blocking_quarantined_failures.push(rec.nodeid.clone());
                                history_events.push((
                                    "quarantined_failure",
                                    Some(QuarantineState::Quarantined),
                                    QuarantineState::Quarantined,
                                    format!(
                                        "non-blocking failure while quarantined: {}",
                                        obs.detail
                                    ),
                                ));
                            }
                        }
                    }
                    ObservationOutcome::Skip => {
                        rec.skip_count += 1;
                        if obs.prior_fail_or_error && !predates_last_change {
                            rec.clean_pass_streak = 0;
                            if rec.state == QuarantineState::Quarantined {
                                rec.quarantined_failure_count += 1;
                                non_blocking_quarantined_failures.push(rec.nodeid.clone());
                                history_events.push((
                                    "quarantined_failure",
                                    Some(QuarantineState::Quarantined),
                                    QuarantineState::Quarantined,
                                    "non-blocking failure before skipped retry".into(),
                                ));
                            }
                        }
                    }
                    ObservationOutcome::Conflicted => {
                        rec.conflicted_count += 1;
                    }
                }

                self.upsert_node_record(&rec)?;
                for (ev_type, from_state, to_state, reason) in history_events {
                    self.insert_history(
                        &rec.nodeid,
                        ev_type,
                        from_state,
                        to_state,
                        req.observed_at_unix,
                        Some(&run_id),
                        None,
                        &reason,
                    )?;
                }
            }

            self.conn.execute(
                "INSERT INTO quarantine_ingests (
                    run_id, content_sha256, observed_at_unix, stream_count,
                    nodeid_count, intermittent_count, created_at_unix
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    &run_id,
                    &content_sha256,
                    req.observed_at_unix,
                    req.stream_count as i64,
                    observations.len() as i64,
                    intermittent_nodeids.len() as i64,
                    created_at,
                ],
            )?;

            Ok(UpdateReport {
                schema: QUARANTINE_UPDATE_SCHEMA.into(),
                mode: "shadow".into(),
                run_id,
                content_sha256,
                observed_at_unix: req.observed_at_unix,
                duplicate: false,
                stream_count: req.stream_count,
                observed_nodeids: observations.len(),
                intermittent_nodeids,
                newly_quarantined,
                auto_released,
                non_blocking_quarantined_failures,
                conflicted_nodeids,
            })
        })();

        match result {
            Ok(report) => {
                self.conn.execute_batch("COMMIT")?;
                Ok(report)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Explicitly release a quarantined nodeid (for example after a fix).
    /// Refuses unknown or non-quarantined nodeids and empty reasons. Never
    /// deletes history.
    pub fn release_nodeid(
        &self,
        nodeid: &str,
        reason: &str,
        actor: &str,
        at_unix: i64,
        policy: &QuarantinePolicy,
    ) -> Result<QuarantineNodeView> {
        validate_nodeid(nodeid)?;
        let reason = validate_non_empty_label(reason, "release reason")?;
        let actor = validate_non_empty_label(actor, "release actor")?;
        validate_timestamp(at_unix, "at_unix")?;
        policy.validate()?;

        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| -> Result<NodeRecord> {
            let mut rec = self
                .load_node_record(nodeid)?
                .with_context(|| format!("nodeid {nodeid:?} is not tracked in quarantine store"))?;
            if rec.state != QuarantineState::Quarantined {
                bail!(
                    "cannot release nodeid {nodeid:?}: current state is {:?} (expected quarantined)",
                    rec.state.as_str()
                );
            }
            let prev_state = rec.state;
            rec.state = QuarantineState::Released;
            rec.released_at_unix = Some(at_unix);
            rec.last_change_at_unix = at_unix;
            rec.intermittent_since_release = 0;
            rec.reason = format!("manual_release:{reason}");
            self.upsert_node_record(&rec)?;
            self.insert_history(
                nodeid,
                "released_manual",
                Some(prev_state),
                QuarantineState::Released,
                at_unix,
                None,
                Some(&actor),
                &rec.reason,
            )?;
            Ok(rec)
        })();

        match result {
            Ok(rec) => {
                self.conn.execute_batch("COMMIT")?;
                let history = self.history_for_nodeid(nodeid)?;
                Ok(project_node_view(&rec, at_unix, policy, Some(history)))
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Compute the shadow-mode quarantine SLO status report as of `as_of_unix`.
    pub fn status(
        &self,
        as_of_unix: i64,
        policy: &QuarantinePolicy,
    ) -> Result<QuarantineStatusReport> {
        validate_timestamp(as_of_unix, "as_of_unix")?;
        policy.validate()?;
        let records = self.load_all_records()?;
        let ingested_runs: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM quarantine_ingests", [], |r| r.get(0))?;
        Ok(build_status_report(
            &records,
            ingested_runs as u64,
            as_of_unix,
            policy,
        ))
    }

    /// List tracked nodeids in deterministic sorted order, optionally filtered
    /// by state and/or staleness.
    pub fn list(
        &self,
        state_filter: Option<QuarantineState>,
        stale_only: bool,
        as_of_unix: i64,
        policy: &QuarantinePolicy,
        include_history: bool,
    ) -> Result<QuarantineListReport> {
        validate_timestamp(as_of_unix, "as_of_unix")?;
        policy.validate()?;
        let records = self.load_all_records()?;
        let mut views = Vec::new();
        for rec in &records {
            if let Some(filter) = state_filter {
                if rec.state != filter {
                    continue;
                }
            }
            let history = if include_history {
                Some(self.history_for_nodeid(&rec.nodeid)?)
            } else {
                None
            };
            let view = project_node_view(rec, as_of_unix, policy, history);
            if stale_only && !view.stale {
                continue;
            }
            views.push(view);
        }
        Ok(QuarantineListReport {
            schema: QUARANTINE_LIST_SCHEMA.into(),
            mode: "shadow".into(),
            as_of_unix,
            count: views.len(),
            nodeids: views,
        })
    }

    /// Read append-only transition history for one nodeid, oldest first.
    pub fn history_for_nodeid(&self, nodeid: &str) -> Result<Vec<HistoryEntry>> {
        validate_nodeid(nodeid)?;
        let mut stmt = self.conn.prepare(
            "SELECT id, nodeid, event_type, from_state, to_state, observed_at_unix,
                    run_id, actor, reason
             FROM quarantine_history
             WHERE nodeid = ?1
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![nodeid], |r| {
            let from_raw: Option<String> = r.get(3)?;
            let to_raw: String = r.get(4)?;
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                from_raw,
                to_raw,
                r.get::<_, i64>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, String>(8)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, nid, event_type, from_raw, to_raw, observed_at_unix, run_id, actor, reason) =
                row?;
            let from_state = match from_raw {
                Some(s) => Some(QuarantineState::parse(&s)?),
                None => None,
            };
            let to_state = QuarantineState::parse(&to_raw)?;
            out.push(HistoryEntry {
                id,
                nodeid: nid,
                event_type,
                from_state,
                to_state,
                observed_at_unix,
                run_id,
                actor,
                reason,
            });
        }
        Ok(out)
    }

    fn load_node_record(&self, nodeid: &str) -> Result<Option<NodeRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT nodeid, state, last_outcome, pass_count, fail_count,
                    intermittent_count, intermittent_since_release, skip_count,
                    conflicted_count, quarantined_failure_count, clean_pass_streak,
                    first_seen_at_unix, last_seen_at_unix, quarantined_at_unix,
                    released_at_unix, last_change_at_unix, reason, last_run_id
             FROM quarantine_nodeids
             WHERE nodeid = ?1",
        )?;
        let mut rows = stmt.query(params![nodeid])?;
        if let Some(r) = rows.next()? {
            Ok(Some(row_to_node_record(r)?))
        } else {
            Ok(None)
        }
    }

    fn load_all_records(&self) -> Result<Vec<NodeRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT nodeid, state, last_outcome, pass_count, fail_count,
                    intermittent_count, intermittent_since_release, skip_count,
                    conflicted_count, quarantined_failure_count, clean_pass_streak,
                    first_seen_at_unix, last_seen_at_unix, quarantined_at_unix,
                    released_at_unix, last_change_at_unix, reason, last_run_id
             FROM quarantine_nodeids
             ORDER BY nodeid ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(row_to_node_record(r)?);
        }
        Ok(out)
    }

    fn upsert_node_record(&self, rec: &NodeRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO quarantine_nodeids (
                nodeid, state, last_outcome, pass_count, fail_count,
                intermittent_count, intermittent_since_release, skip_count,
                conflicted_count, quarantined_failure_count, clean_pass_streak,
                first_seen_at_unix, last_seen_at_unix, quarantined_at_unix,
                released_at_unix, last_change_at_unix, reason, last_run_id
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5,
                ?6, ?7, ?8,
                ?9, ?10, ?11,
                ?12, ?13, ?14,
                ?15, ?16, ?17, ?18
             )
             ON CONFLICT(nodeid) DO UPDATE SET
                state = excluded.state,
                last_outcome = excluded.last_outcome,
                pass_count = excluded.pass_count,
                fail_count = excluded.fail_count,
                intermittent_count = excluded.intermittent_count,
                intermittent_since_release = excluded.intermittent_since_release,
                skip_count = excluded.skip_count,
                conflicted_count = excluded.conflicted_count,
                quarantined_failure_count = excluded.quarantined_failure_count,
                clean_pass_streak = excluded.clean_pass_streak,
                first_seen_at_unix = excluded.first_seen_at_unix,
                last_seen_at_unix = excluded.last_seen_at_unix,
                quarantined_at_unix = excluded.quarantined_at_unix,
                released_at_unix = excluded.released_at_unix,
                last_change_at_unix = excluded.last_change_at_unix,
                reason = excluded.reason,
                last_run_id = excluded.last_run_id",
            params![
                &rec.nodeid,
                rec.state.as_str(),
                rec.last_outcome.as_str(),
                rec.pass_count as i64,
                rec.fail_count as i64,
                rec.intermittent_count as i64,
                rec.intermittent_since_release as i64,
                rec.skip_count as i64,
                rec.conflicted_count as i64,
                rec.quarantined_failure_count as i64,
                rec.clean_pass_streak as i64,
                rec.first_seen_at_unix,
                rec.last_seen_at_unix,
                rec.quarantined_at_unix,
                rec.released_at_unix,
                rec.last_change_at_unix,
                &rec.reason,
                &rec.last_run_id,
            ],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_history(
        &self,
        nodeid: &str,
        event_type: &str,
        from_state: Option<QuarantineState>,
        to_state: QuarantineState,
        observed_at_unix: i64,
        run_id: Option<&str>,
        actor: Option<&str>,
        reason: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO quarantine_history (
                nodeid, event_type, from_state, to_state, observed_at_unix,
                run_id, actor, reason
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                nodeid,
                event_type,
                from_state.map(|s| s.as_str()),
                to_state.as_str(),
                observed_at_unix,
                run_id,
                actor,
                reason,
            ],
        )?;
        Ok(())
    }
}

fn row_to_node_record(r: &rusqlite::Row<'_>) -> Result<NodeRecord> {
    let state_raw: String = r.get(1)?;
    let outcome_raw: String = r.get(2)?;
    Ok(NodeRecord {
        nodeid: r.get(0)?,
        state: QuarantineState::parse(&state_raw)?,
        last_outcome: ObservationOutcome::parse(&outcome_raw)?,
        pass_count: r.get::<_, i64>(3)?.max(0) as u64,
        fail_count: r.get::<_, i64>(4)?.max(0) as u64,
        intermittent_count: r.get::<_, i64>(5)?.max(0) as u64,
        intermittent_since_release: r.get::<_, i64>(6)?.max(0) as u64,
        skip_count: r.get::<_, i64>(7)?.max(0) as u64,
        conflicted_count: r.get::<_, i64>(8)?.max(0) as u64,
        quarantined_failure_count: r.get::<_, i64>(9)?.max(0) as u64,
        clean_pass_streak: r.get::<_, i64>(10)?.max(0) as u64,
        first_seen_at_unix: r.get(11)?,
        last_seen_at_unix: r.get(12)?,
        quarantined_at_unix: r.get(13)?,
        released_at_unix: r.get(14)?,
        last_change_at_unix: r.get(15)?,
        reason: r.get(16)?,
        last_run_id: r.get(17)?,
    })
}

fn project_node_view(
    rec: &NodeRecord,
    as_of_unix: i64,
    policy: &QuarantinePolicy,
    history: Option<Vec<HistoryEntry>>,
) -> QuarantineNodeView {
    let is_quarantined = rec.state == QuarantineState::Quarantined;
    let (quarantine_age_secs, quarantine_age_days, stale) = if is_quarantined {
        let started = rec.quarantined_at_unix.unwrap_or(rec.last_change_at_unix);
        let age_secs = (as_of_unix - started).max(0);
        let age_days = (age_secs / SECONDS_PER_DAY) as u64;
        let is_stale = age_secs > policy.stale_threshold_secs();
        (Some(age_secs), Some(age_days), is_stale)
    } else {
        (None, None, false)
    };
    let remaining_clean_passes = if is_quarantined {
        policy
            .clean_streak_to_release
            .saturating_sub(rec.clean_pass_streak)
    } else {
        0
    };
    QuarantineNodeView {
        nodeid: rec.nodeid.clone(),
        state: rec.state,
        last_outcome: rec.last_outcome,
        runs_still_executed: true,
        non_blocking: is_quarantined,
        eligible_for_gate: !is_quarantined,
        pass_count: rec.pass_count,
        fail_count: rec.fail_count,
        intermittent_count: rec.intermittent_count,
        intermittent_since_release: rec.intermittent_since_release,
        skip_count: rec.skip_count,
        conflicted_count: rec.conflicted_count,
        quarantined_failure_count: rec.quarantined_failure_count,
        clean_pass_streak: rec.clean_pass_streak,
        remaining_clean_passes,
        first_seen_at_unix: rec.first_seen_at_unix,
        last_seen_at_unix: rec.last_seen_at_unix,
        quarantined_at_unix: rec.quarantined_at_unix,
        released_at_unix: rec.released_at_unix,
        last_change_at_unix: rec.last_change_at_unix,
        quarantine_age_secs,
        quarantine_age_days,
        stale,
        reason: rec.reason.clone(),
        last_run_id: rec.last_run_id.clone(),
        history,
    }
}

/// Build an empty status report (used when the store file does not exist yet
/// and a read-only `status` command should not create it).
pub fn empty_status_report(
    as_of_unix: i64,
    policy: &QuarantinePolicy,
) -> Result<QuarantineStatusReport> {
    validate_timestamp(as_of_unix, "as_of_unix")?;
    policy.validate()?;
    Ok(build_status_report(&[], 0, as_of_unix, policy))
}

fn build_status_report(
    records: &[NodeRecord],
    ingested_runs: u64,
    as_of_unix: i64,
    policy: &QuarantinePolicy,
) -> QuarantineStatusReport {
    let mut observed_count = 0u64;
    let mut quarantined_count = 0u64;
    let mut released_count = 0u64;
    let mut total_intermittent_events = 0u64;
    let mut total_quarantined_failures = 0u64;
    let mut quarantined_nodeids = Vec::new();
    let mut stale_nodeids = Vec::new();

    // `records` is sorted by `nodeid`, so all output vectors are deterministic.
    let mut sorted_seen: BTreeSet<&str> = BTreeSet::new();
    for rec in records {
        sorted_seen.insert(&rec.nodeid);
        total_intermittent_events += rec.intermittent_count;
        total_quarantined_failures += rec.quarantined_failure_count;
        match rec.state {
            QuarantineState::Observed => observed_count += 1,
            QuarantineState::Released => released_count += 1,
            QuarantineState::Quarantined => {
                quarantined_count += 1;
                let view = project_node_view(rec, as_of_unix, policy, None);
                if view.stale {
                    stale_nodeids.push(StaleQuarantineEntry {
                        nodeid: rec.nodeid.clone(),
                        quarantined_at_unix: rec
                            .quarantined_at_unix
                            .unwrap_or(rec.last_change_at_unix),
                        age_secs: view.quarantine_age_secs.unwrap_or(0),
                        age_days: view.quarantine_age_days.unwrap_or(0),
                        action: "fix_or_delete".into(),
                        clean_pass_streak: rec.clean_pass_streak,
                        intermittent_count: rec.intermittent_count,
                        quarantined_failure_count: rec.quarantined_failure_count,
                        reason: rec.reason.clone(),
                    });
                }
                quarantined_nodeids.push(view);
            }
        }
    }

    let distinct_nodeids = sorted_seen.len() as u64;
    let suite_empty = distinct_nodeids == 0;
    let (quarantined_bps, quarantined_percent, within_quarantined_budget) = if suite_empty {
        (None, None, true)
    } else {
        let bps = ((quarantined_count as u128 * 10_000) / distinct_nodeids as u128) as u32;
        let pct = ((quarantined_count as f64 / distinct_nodeids as f64) * 10_000.0).round() / 100.0;
        let within = (quarantined_count as u128 * 10_000)
            <= (distinct_nodeids as u128 * u128::from(policy.max_quarantined_bps));
        (Some(bps), Some(pct), within)
    };
    let within_stale_budget = stale_nodeids.is_empty();

    QuarantineStatusReport {
        schema: QUARANTINE_STATUS_SCHEMA.into(),
        mode: "shadow".into(),
        schema_version: QUARANTINE_SCHEMA_VERSION,
        as_of_unix,
        suite_empty,
        policy: policy.clone(),
        totals: QuarantineTotals {
            distinct_nodeids,
            observed_count,
            quarantined_count,
            released_count,
            stale_quarantined_count: stale_nodeids.len() as u64,
            ingested_runs,
            total_intermittent_events,
            total_quarantined_failures,
        },
        quarantined_bps,
        quarantined_percent,
        slo: QuarantineSlo {
            within_quarantined_budget,
            within_stale_budget,
            slo_ok: within_quarantined_budget && within_stale_budget,
            max_quarantined_bps: policy.max_quarantined_bps,
            stale_after_days: policy.stale_after_days,
        },
        quarantined_nodeids,
        stale_nodeids,
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::parse_batch;

    fn batch_from_jsonl(jsonl: &str) -> Batch {
        parse_batch(jsonl, "test.jsonl").expect("valid test jsonl")
    }

    fn ingest(
        store: &QuarantineStore,
        jsonl: &str,
        run_id: Option<&str>,
        observed_at_unix: i64,
        policy: &QuarantinePolicy,
    ) -> Result<UpdateReport> {
        let batch = batch_from_jsonl(jsonl);
        let digest = content_digest_for_streams(&[jsonl.as_bytes()]);
        store.ingest_batch(&IngestRequest {
            batch: &batch,
            content_sha256: digest,
            run_id: run_id.map(str::to_string),
            observed_at_unix,
            stream_count: 1,
            policy,
        })
    }

    #[test]
    fn retry_lineage_classification_rules() {
        let jsonl = concat!(
            // 1. fail retry 0 -> pass retry 1 => intermittent
            "{\"event\":\"fail\",\"nodeid\":\"tests/t.py::test_flake_fail\",\"duration_s\":0.1,\"retry\":0}\n",
            "{\"event\":\"pass\",\"nodeid\":\"tests/t.py::test_flake_fail\",\"duration_s\":0.1,\"retry\":1}\n",
            // 2. error retry 0 -> pass retry 1 => intermittent
            "{\"event\":\"error\",\"nodeid\":\"tests/t.py::test_flake_err\",\"duration_s\":0.1,\"retry\":0}\n",
            "{\"event\":\"pass\",\"nodeid\":\"tests/t.py::test_flake_err\",\"duration_s\":0.1,\"retry\":1}\n",
            // 3. legacy recovered_on_retry => intermittent
            "{\"nodeid\":\"tests/t.py::test_legacy_rec\",\"outcome\":\"passed\",\"duration_seconds\":0.2,\"attempt\":2,\"recovered_on_retry\":true}\n",
            // 4. pass retry 0 -> fail retry 1 => intermittent (mixed lineage)
            "{\"event\":\"pass\",\"nodeid\":\"tests/t.py::test_pass_then_fail\",\"duration_s\":0.1,\"retry\":0}\n",
            "{\"event\":\"fail\",\"nodeid\":\"tests/t.py::test_pass_then_fail\",\"duration_s\":0.1,\"retry\":1}\n",
            // 5. persistent fail retry 0 -> fail retry 1 => fail (NOT intermittent)
            "{\"event\":\"fail\",\"nodeid\":\"tests/t.py::test_hard_fail\",\"duration_s\":0.1,\"retry\":0}\n",
            "{\"event\":\"fail\",\"nodeid\":\"tests/t.py::test_hard_fail\",\"duration_s\":0.1,\"retry\":1}\n",
            // 6. skip retry 0 -> pass retry 1 (no recovered_on_retry) => clean pass
            "{\"event\":\"skip\",\"nodeid\":\"tests/t.py::test_skip_then_pass\",\"reason\":\"env\",\"retry\":0}\n",
            "{\"event\":\"pass\",\"nodeid\":\"tests/t.py::test_skip_then_pass\",\"duration_s\":0.1,\"retry\":1}\n",
            // 7. same-retry conflict => conflicted
            "{\"event\":\"pass\",\"nodeid\":\"tests/t.py::test_conflict\",\"duration_s\":0.1,\"retry\":0}\n",
            "{\"event\":\"fail\",\"nodeid\":\"tests/t.py::test_conflict\",\"duration_s\":0.1,\"retry\":0}\n",
            // 8. plain clean pass
            "{\"event\":\"pass\",\"nodeid\":\"tests/t.py::test_clean\",\"duration_s\":0.1,\"retry\":0}\n",
        );
        let batch = batch_from_jsonl(jsonl);
        let classified = classify_batch(&batch).unwrap();

        assert_eq!(
            classified["tests/t.py::test_flake_fail"].outcome,
            ObservationOutcome::Intermittent
        );
        assert_eq!(
            classified["tests/t.py::test_flake_err"].outcome,
            ObservationOutcome::Intermittent
        );
        assert_eq!(
            classified["tests/t.py::test_legacy_rec"].outcome,
            ObservationOutcome::Intermittent
        );
        assert_eq!(
            classified["tests/t.py::test_pass_then_fail"].outcome,
            ObservationOutcome::Intermittent
        );
        assert_eq!(
            classified["tests/t.py::test_hard_fail"].outcome,
            ObservationOutcome::Fail
        );
        assert_eq!(
            classified["tests/t.py::test_skip_then_pass"].outcome,
            ObservationOutcome::CleanPass
        );
        assert_eq!(
            classified["tests/t.py::test_conflict"].outcome,
            ObservationOutcome::Conflicted
        );
        assert_eq!(
            classified["tests/t.py::test_clean"].outcome,
            ObservationOutcome::CleanPass
        );

        // Pytest escaped parameter IDs containing backslashes after `::` are valid;
        // backslashes in the file path prefix before `::` are still rejected.
        assert!(validate_nodeid(r"tests/t.py::test_param[a\nb]").is_ok());
        assert!(validate_nodeid(r"tests\t.py::test_param").is_err());
    }

    #[test]
    fn threshold_and_policy_validation_boundaries() {
        let mut p = QuarantinePolicy::default();
        assert!(p.validate().is_ok());

        p.intermittent_threshold = 0;
        assert!(p.validate().is_err());
        p = QuarantinePolicy::default();

        p.clean_streak_to_release = 0;
        assert!(p.validate().is_err());
        p = QuarantinePolicy::default();

        p.max_quarantined_bps = 10_001;
        assert!(p.validate().is_err());
        p.max_quarantined_bps = 10_000;
        assert!(p.validate().is_ok());
        p.max_quarantined_bps = 0;
        assert!(p.validate().is_ok());
        p = QuarantinePolicy::default();

        p.stale_after_days = 0;
        assert!(p.validate().is_err());
        p.stale_after_days = MAX_STALE_DAYS + 1;
        assert!(p.validate().is_err());

        // Strict JSON policy parsing
        assert!(parse_policy_json(
            r#"{"schema":"brigade.verify-quarantine-policy.v1","intermittent_threshold":2,"clean_streak_to_release":10,"max_quarantined_bps":150,"stale_after_days":14}"#
        ).is_ok());
        assert!(parse_policy_json(r#"{"schema":"wrong.schema.v1"}"#).is_err());
        assert!(
            parse_policy_json(
                r#"{"schema":"brigade.verify-quarantine-policy.v1","unknown_field":true}"#
            )
            .is_err()
        );

        // Threshold = 2: first intermittent stays observed, second quarantines.
        let store = QuarantineStore::open_in_memory().unwrap();
        let policy = QuarantinePolicy {
            intermittent_threshold: 2,
            ..QuarantinePolicy::default()
        };
        let flake = concat!(
            "{\"event\":\"fail\",\"nodeid\":\"tests/t.py::test_a\",\"duration_s\":0.1,\"retry\":0}\n",
            "{\"event\":\"pass\",\"nodeid\":\"tests/t.py::test_a\",\"duration_s\":0.1,\"retry\":1}\n",
        );
        let u1 = ingest(&store, flake, Some("r1"), 1_000, &policy).unwrap();
        assert!(u1.newly_quarantined.is_empty());
        assert_eq!(
            store
                .status(1_000, &policy)
                .unwrap()
                .totals
                .quarantined_count,
            0
        );
        assert_eq!(
            store.status(1_000, &policy).unwrap().totals.observed_count,
            1
        );

        let u2 = ingest(&store, flake, Some("r2"), 2_000, &policy).unwrap();
        assert_eq!(u2.newly_quarantined, vec!["tests/t.py::test_a"]);
        assert_eq!(
            store
                .status(2_000, &policy)
                .unwrap()
                .totals
                .quarantined_count,
            1
        );
    }

    #[test]
    fn clean_streak_releases_at_exact_50_and_failure_resets_streak() {
        let store = QuarantineStore::open_in_memory().unwrap();
        let policy = QuarantinePolicy::default();
        assert_eq!(policy.clean_streak_to_release, 50);

        let flake = concat!(
            "{\"event\":\"fail\",\"nodeid\":\"tests/t.py::test_flaky\",\"duration_s\":0.1,\"retry\":0}\n",
            "{\"event\":\"pass\",\"nodeid\":\"tests/t.py::test_flaky\",\"duration_s\":0.1,\"retry\":1}\n",
        );
        let pass = "{\"event\":\"pass\",\"nodeid\":\"tests/t.py::test_flaky\",\"duration_s\":0.1,\"retry\":0}\n";
        let fail = "{\"event\":\"fail\",\"nodeid\":\"tests/t.py::test_flaky\",\"duration_s\":0.1,\"retry\":0}\n";
        let skip = "{\"event\":\"skip\",\"nodeid\":\"tests/t.py::test_flaky\",\"reason\":\"os\",\"retry\":0}\n";

        let u0 = ingest(&store, flake, Some("r0"), 1_000, &policy).unwrap();
        assert_eq!(u0.newly_quarantined, vec!["tests/t.py::test_flaky"]);

        // 49 clean passes: still quarantined with 1 remaining.
        for i in 1..=49 {
            let u = ingest(&store, pass, Some(&format!("p1-{i}")), 1_000 + i, &policy).unwrap();
            assert!(u.auto_released.is_empty());
        }
        let st49 = store.status(1_050, &policy).unwrap();
        assert_eq!(st49.totals.quarantined_count, 1);
        assert_eq!(st49.quarantined_nodeids[0].clean_pass_streak, 49);
        assert_eq!(st49.quarantined_nodeids[0].remaining_clean_passes, 1);
        assert!(st49.quarantined_nodeids[0].non_blocking);
        assert!(!st49.quarantined_nodeids[0].eligible_for_gate);

        // A pure skip neither advances nor resets the streak.
        ingest(&store, skip, Some("skip-1"), 1_051, &policy).unwrap();
        assert_eq!(
            store.status(1_051, &policy).unwrap().quarantined_nodeids[0].clean_pass_streak,
            49
        );

        // A fail followed by a skipped retry MUST reset the streak and record a failure.
        let fail_then_skip = concat!(
            "{\"event\":\"fail\",\"nodeid\":\"tests/t.py::test_flaky\",\"duration_s\":0.1,\"retry\":0}\n",
            "{\"event\":\"skip\",\"nodeid\":\"tests/t.py::test_flaky\",\"reason\":\"os\",\"retry\":1}\n",
        );
        let u_fs = ingest(&store, fail_then_skip, Some("fail-skip-1"), 1_051, &policy).unwrap();
        assert_eq!(
            u_fs.non_blocking_quarantined_failures,
            vec!["tests/t.py::test_flaky"]
        );
        assert_eq!(
            store.status(1_051, &policy).unwrap().quarantined_nodeids[0].clean_pass_streak,
            0
        );

        // A failure resets the streak to 0 and is recorded as a non-blocking quarantined failure.
        let uf = ingest(&store, fail, Some("fail-1"), 1_052, &policy).unwrap();
        assert_eq!(
            uf.non_blocking_quarantined_failures,
            vec!["tests/t.py::test_flaky"]
        );
        let st_after_fail = store.status(1_052, &policy).unwrap();
        assert_eq!(st_after_fail.totals.quarantined_count, 1);
        assert_eq!(st_after_fail.quarantined_nodeids[0].clean_pass_streak, 0);
        assert_eq!(
            st_after_fail.quarantined_nodeids[0].remaining_clean_passes,
            50
        );
        assert_eq!(
            st_after_fail.quarantined_nodeids[0].quarantined_failure_count,
            2
        );

        // Now 49 clean passes again -> still quarantined.
        for i in 1..=49 {
            let u = ingest(&store, pass, Some(&format!("p2-{i}")), 2_000 + i, &policy).unwrap();
            assert!(u.auto_released.is_empty());
        }
        assert_eq!(
            store
                .status(2_050, &policy)
                .unwrap()
                .totals
                .quarantined_count,
            1
        );

        // Exact 50th clean pass -> auto-released!
        let u50 = ingest(&store, pass, Some("p2-50"), 2_051, &policy).unwrap();
        assert_eq!(u50.auto_released, vec!["tests/t.py::test_flaky"]);
        let st50 = store.status(2_051, &policy).unwrap();
        assert_eq!(st50.totals.quarantined_count, 0);
        assert_eq!(st50.totals.released_count, 1);

        // History is preserved and never deleted.
        let hist = store.history_for_nodeid("tests/t.py::test_flaky").unwrap();
        let types: Vec<&str> = hist.iter().map(|h| h.event_type.as_str()).collect();
        assert_eq!(
            types,
            vec![
                "observed",
                "quarantined",
                "quarantined_failure",
                "quarantined_failure",
                "released_clean_streak"
            ]
        );
    }

    #[test]
    fn duplicate_ingestion_idempotency_and_conflict_rollback() {
        let store = QuarantineStore::open_in_memory().unwrap();
        let policy = QuarantinePolicy::default();
        let flake = concat!(
            "{\"event\":\"fail\",\"nodeid\":\"tests/t.py::test_dup\",\"duration_s\":0.1,\"retry\":0}\n",
            "{\"event\":\"pass\",\"nodeid\":\"tests/t.py::test_dup\",\"duration_s\":0.1,\"retry\":1}\n",
        );

        // Ingest without explicit run_id -> derived from digest.
        let u1 = ingest(&store, flake, None, 1_000, &policy).unwrap();
        assert!(!u1.duplicate);
        assert_eq!(u1.observed_nodeids, 1);

        // Repeating identical stream without run_id -> duplicate no-op.
        let u2 = ingest(&store, flake, None, 1_001, &policy).unwrap();
        assert!(u2.duplicate);
        assert_eq!(u2.observed_nodeids, 0);

        // Multi-stream digest is order-independent.
        let d_ab = content_digest_for_streams(&[b"stream-a", b"stream-b"]);
        let d_ba = content_digest_for_streams(&[b"stream-b", b"stream-a"]);
        assert_eq!(d_ab, d_ba);

        // Explicit run_id with same content -> duplicate no-op.
        let pass = "{\"event\":\"pass\",\"nodeid\":\"tests/t.py::test_dup\",\"duration_s\":0.1,\"retry\":0}\n";
        let r1 = ingest(&store, pass, Some("ci-100"), 2_000, &policy).unwrap();
        assert!(!r1.duplicate);
        let r2 = ingest(&store, pass, Some("ci-100"), 2_001, &policy).unwrap();
        assert!(r2.duplicate);

        // Counts were not double-counted.
        let st = store.status(2_001, &policy).unwrap();
        assert_eq!(st.totals.ingested_runs, 2);
        assert_eq!(st.quarantined_nodeids[0].intermittent_count, 1);
        assert_eq!(st.quarantined_nodeids[0].clean_pass_streak, 1);

        // Same run_id with different content -> refused and rolled back.
        let other = "{\"event\":\"pass\",\"nodeid\":\"tests/t.py::test_other\",\"duration_s\":0.1,\"retry\":0}\n";
        assert!(ingest(&store, other, Some("ci-100"), 2_002, &policy).is_err());
        assert_eq!(
            store
                .status(2_002, &policy)
                .unwrap()
                .totals
                .distinct_nodeids,
            1
        );
    }

    #[test]
    fn stale_over_30_days_and_zero_suite_percentage() {
        let store = QuarantineStore::open_in_memory().unwrap();
        let policy = QuarantinePolicy::default();

        // Zero-suite percentage must be null, never 0% or NaN.
        let empty = store.status(1_000, &policy).unwrap();
        assert!(empty.suite_empty);
        assert_eq!(empty.totals.distinct_nodeids, 0);
        assert_eq!(empty.quarantined_bps, None);
        assert_eq!(empty.quarantined_percent, None);
        assert!(empty.slo.slo_ok);

        // Ingest 1 flaky + 49 clean = 50 distinct nodeids => 2.00% (200 bps).
        let mut jsonl = String::from(
            "{\"event\":\"fail\",\"nodeid\":\"tests/t.py::test_00\",\"duration_s\":0.1,\"retry\":0}\n\
             {\"event\":\"pass\",\"nodeid\":\"tests/t.py::test_00\",\"duration_s\":0.1,\"retry\":1}\n",
        );
        for i in 1..50 {
            jsonl.push_str(&format!(
                "{{\"event\":\"pass\",\"nodeid\":\"tests/t.py::test_{i:02}\",\"duration_s\":0.1,\"retry\":0}}\n"
            ));
        }
        let t0 = 1_700_000_000i64;
        ingest(&store, &jsonl, Some("run-1"), t0, &policy).unwrap();

        // At exact 30 days (30 * 86400): not stale yet, 2.00% <= 200 bps => slo_ok.
        let at_30d = t0 + 30 * SECONDS_PER_DAY;
        let st_30d = store.status(at_30d, &policy).unwrap();
        assert!(!st_30d.suite_empty);
        assert_eq!(st_30d.totals.distinct_nodeids, 50);
        assert_eq!(st_30d.quarantined_bps, Some(200));
        assert_eq!(st_30d.quarantined_percent, Some(2.0));
        assert!(st_30d.stale_nodeids.is_empty());
        assert!(st_30d.slo.within_quarantined_budget);
        assert!(st_30d.slo.within_stale_budget);
        assert!(st_30d.slo.slo_ok);

        // At 30 days + 1 second: flagged stale for fix_or_delete!
        let st_stale = store.status(at_30d + 1, &policy).unwrap();
        assert_eq!(st_stale.stale_nodeids.len(), 1);
        assert_eq!(st_stale.stale_nodeids[0].nodeid, "tests/t.py::test_00");
        assert_eq!(st_stale.stale_nodeids[0].action, "fix_or_delete");
        assert_eq!(st_stale.stale_nodeids[0].age_days, 30);
        assert!(!st_stale.slo.within_stale_budget);
        assert!(!st_stale.slo.slo_ok);
    }

    #[test]
    fn explicit_release_re_quarantine_and_additive_coexistence() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("shared.db");

        // Coexists additively with ReceiptIndex and CasStore in the same SQLite file.
        let receipts = crate::receipt_index::ReceiptIndex::open(&db_path).unwrap();
        let _cas = crate::cas::CasStore::open(&db_path).unwrap();
        let store = QuarantineStore::open(&db_path).unwrap();
        assert_eq!(receipts.schema_version().unwrap(), 1);
        assert_eq!(store.schema_version().unwrap(), QUARANTINE_SCHEMA_VERSION);

        let policy = QuarantinePolicy::default();
        let flake = concat!(
            "{\"event\":\"fail\",\"nodeid\":\"tests/t.py::test_rel\",\"duration_s\":0.1,\"retry\":0}\n",
            "{\"event\":\"pass\",\"nodeid\":\"tests/t.py::test_rel\",\"duration_s\":0.1,\"retry\":1}\n",
        );
        ingest(&store, flake, Some("r1"), 1_000, &policy).unwrap();

        // Manual release works and preserves history.
        let released = store
            .release_nodeid(
                "tests/t.py::test_rel",
                "fixed race",
                "alice",
                2_000,
                &policy,
            )
            .unwrap();
        assert_eq!(released.state, QuarantineState::Released);
        assert!(released.eligible_for_gate);
        assert!(!released.non_blocking);

        // Releasing again (already released) is refused.
        assert!(
            store
                .release_nodeid("tests/t.py::test_rel", "again", "alice", 2_100, &policy)
                .is_err()
        );

        // An out-of-order pre-release flake (observed before release at 2_000)
        // must NOT undo the release, though lifetime intermittent_count still increments.
        let u_old = ingest(&store, flake, Some("r_old"), 1_500, &policy).unwrap();
        assert!(u_old.newly_quarantined.is_empty());
        assert_eq!(
            store
                .status(2_100, &policy)
                .unwrap()
                .totals
                .quarantined_count,
            0
        );
        assert_eq!(
            store.status(2_100, &policy).unwrap().totals.released_count,
            1
        );

        // Re-flakes after release -> re-quarantined, lifetime intermittent_count == 3.
        let u2 = ingest(&store, flake, Some("r2"), 3_000, &policy).unwrap();
        assert_eq!(u2.newly_quarantined, vec!["tests/t.py::test_rel"]);
        let st = store.status(3_000, &policy).unwrap();
        assert_eq!(st.quarantined_nodeids[0].intermittent_count, 3);

        // Read-only open works and refuses foreign schema version.
        let ro = QuarantineStore::open_read_only(&db_path).unwrap();
        assert_eq!(
            ro.status(3_000, &policy).unwrap().totals.quarantined_count,
            1
        );

        // Bump schema version to foreign value and verify refusal.
        store
            .conn
            .execute(
                "UPDATE quarantine_meta SET value = '99' WHERE key = 'schema_version'",
                [],
            )
            .unwrap();
        assert!(QuarantineStore::open_read_only(&db_path).is_err());
        assert!(QuarantineStore::open(&db_path).is_err());
    }
}
