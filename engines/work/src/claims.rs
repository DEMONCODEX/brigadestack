//! Atomic task claims with compare-and-set guards.
//!
//! A claim is a `pending` -> `in_progress` transition with an assignee, made
//! under the task-ledger lock. Idempotency is keyed by the opaque claim id: the
//! same id retries as a no-op, a different id is refused even for the same
//! actor. Release and reassign compare the claim identity observed under the
//! lock, so a late reaper cannot clear a newer claim.

use crate::clock::Timestamp;
use crate::error::{ErrorKind, Result, WorkError};
use crate::ids::generate_claim_id;
use crate::json::{self, Map, Value, int_add_one, object, py_strip};
use crate::ledger::{
    BlockedTask, Ledger, LedgerSession, readiness_block_for_task, resolve_readiness,
};
use crate::plans::{self, decision_gate_message, unresolved_plan_decisions};
use crate::workspace::{EXIT_GUARD_MISMATCH, Workspace};

pub const REASON_ALREADY_CLAIMED: &str = "already_claimed";
pub const REASON_NOT_READY: &str = "not_ready";
pub const REASON_GUARD_MISMATCH: &str = "guard_mismatch";
pub const REASON_EMPTY_FILTER: &str = "empty_filter";
pub const REASON_CLAIM_ID_MISMATCH: &str = "claim_id_mismatch";
pub const REASON_NOT_CLAIMED: &str = "not_claimed";
pub const REASON_NO_READY: &str = "no_ready";
pub const REASON_UNKNOWN_TASK: &str = "unknown_task";
pub const REASON_MISSING_FILTER: &str = "missing_filter";

fn claim_error(reason: &str, message: impl Into<String>, exit_code: i32) -> WorkError {
    WorkError::new(ErrorKind::Claim, reason, message, exit_code)
}

/// The claim held on a task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimRecord {
    pub claim_id: String,
    pub actor: String,
    /// ISO-8601 timestamp, or empty when the stored value was not a string.
    pub claimed_at: String,
    /// The task's `item_revision` when the claim was made, as a decimal integer.
    pub item_revision: String,
}

impl ClaimRecord {
    pub fn to_json(&self) -> Value {
        object([
            ("claim_id", Value::str(self.claim_id.clone())),
            ("actor", Value::str(self.actor.clone())),
            ("claimed_at", Value::str(self.claimed_at.clone())),
            ("item_revision", Value::Int(self.item_revision.clone())),
        ])
    }
}

fn string_or_none(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(py_strip)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

/// Python's `int(value) if isinstance(value, int) else None`; `bool` is an `int` there.
fn as_py_int(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::Int(text)) => Some(text.clone()),
        Some(Value::Bool(flag)) => Some(if *flag { "1" } else { "0" }.to_string()),
        _ => None,
    }
}

fn status_or_pending(task: &Value) -> String {
    match task.get("status") {
        Some(value) if value.is_truthy() => value.py_str(),
        _ => "pending".to_string(),
    }
}

fn task_id_value(task: &Value) -> Value {
    task.get("id").cloned().unwrap_or(Value::Null)
}

fn task_id_text(task: &Value) -> String {
    task_id_value(task).py_str()
}

/// `claiming.claim_record`: the nested claim, else the legacy flat fields on an
/// `in_progress` task.
pub fn claim_record(task: &Value) -> Option<ClaimRecord> {
    if let Some(raw) = task.get("claim").filter(|raw| raw.as_object().is_some()) {
        let claim_id = string_or_none(raw.get("claim_id"));
        let actor =
            string_or_none(raw.get("actor")).or_else(|| string_or_none(task.get("assignee")));
        if let (Some(claim_id), Some(actor)) = (claim_id, actor) {
            return Some(ClaimRecord {
                claim_id,
                actor,
                claimed_at: raw
                    .get("claimed_at")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                item_revision: as_py_int(raw.get("item_revision"))
                    .unwrap_or_else(|| "0".to_string()),
            });
        }
    }
    let claim_id = string_or_none(task.get("claim_id"))?;
    let actor = string_or_none(task.get("assignee"))?;
    let in_progress = task
        .get("status")
        .is_some_and(|status| status.is_truthy() && status.py_str() == "in_progress");
    if !in_progress {
        return None;
    }
    Some(ClaimRecord {
        claim_id,
        actor,
        claimed_at: task
            .get("claimed_at")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        item_revision: as_py_int(task.get("item_revision")).unwrap_or_else(|| "0".to_string()),
    })
}

/// `claiming.holder_payload`.
fn holder_payload(task: &Value) -> Map {
    let mut map = Map::new();
    map.insert("task_id".into(), task_id_value(task));
    map.insert(
        "status".into(),
        task.get("status")
            .cloned()
            .unwrap_or_else(|| Value::str("pending")),
    );
    map.insert(
        "assignee".into(),
        string_or_none(task.get("assignee")).into(),
    );
    if let Some(record) = claim_record(task) {
        map.insert("holder".into(), Value::str(record.actor));
        map.insert("claim_id".into(), Value::str(record.claim_id));
        map.insert("claimed_at".into(), Value::str(record.claimed_at));
        map.insert("item_revision".into(), Value::Int(record.item_revision));
    }
    map
}

/// Names the holder and stops; it deliberately suggests no release or steal command.
fn conflict_message(task: &Value) -> String {
    match claim_record(task) {
        Some(record) => format!("task {} is held by {}", task_id_text(task), record.actor),
        None => format!("task {} is not claimable", task_id_text(task)),
    }
}

/// `normalize_filter_value`: stripped, and an empty value fails closed
/// (match-nothing, never match-all).
fn normalize_filter(value: &str, field: &str) -> Result<String> {
    let stripped = py_strip(value);
    if stripped.is_empty() {
        return Err(empty_filter(field, Value::str(value)));
    }
    Ok(stripped.to_string())
}

fn empty_filter(field: &str, value: Value) -> WorkError {
    claim_error(
        REASON_EMPTY_FILTER,
        format!("empty filter value for {field}: match-nothing (fail closed)"),
        2,
    )
    .with("field", field)
    .with("value", value)
}

fn normalize_optional(value: Option<&str>, field: &str) -> Result<Option<String>> {
    value
        .map(|value| normalize_filter(value, field))
        .transpose()
}

fn normalize_filter_list(values: Option<&[String]>, field: &str) -> Result<Option<Vec<String>>> {
    let Some(values) = values else {
        return Ok(None);
    };
    if values.is_empty() {
        return Err(empty_filter(field, Value::Array(Vec::new())));
    }
    let mut normalized: Vec<String> = Vec::new();
    for value in values {
        let item = normalize_filter(value, field)?;
        if !normalized.contains(&item) {
            normalized.push(item);
        }
    }
    Ok(Some(normalized))
}

fn task_map_mut(task: &mut Value) -> &mut Map {
    task.as_object_mut()
        .expect("claim targets are task objects")
}

fn bump_item_revision(task: &mut Value) -> String {
    let next = match as_py_int(task.get("item_revision")) {
        Some(current) => int_add_one(&current),
        None => "1".to_string(),
    };
    task_map_mut(task).insert("item_revision".into(), Value::Int(next.clone()));
    next
}

fn set_claim(task: &mut Value, actor: &str, claim_id: &str, claimed_at: &str) -> ClaimRecord {
    let record = ClaimRecord {
        claim_id: claim_id.to_string(),
        actor: actor.to_string(),
        claimed_at: claimed_at.to_string(),
        item_revision: bump_item_revision(task),
    };
    let map = task_map_mut(task);
    map.insert("status".into(), Value::str("in_progress"));
    map.insert("assignee".into(), Value::str(actor));
    map.insert("claim".into(), record.to_json());
    map.insert("updated_at".into(), Value::str(claimed_at));
    // Drop the flat legacy mirrors so the nested record is authoritative.
    map.remove("claim_id");
    map.remove("claimed_at");
    record
}

fn clear_claim(task: &mut Value, now: &str) {
    bump_item_revision(task);
    let map = task_map_mut(task);
    map.insert("status".into(), Value::str("pending"));
    for key in ["assignee", "claim", "claim_id", "claimed_at"] {
        map.remove(key);
    }
    map.insert("updated_at".into(), Value::str(now));
}

fn guard_mismatch(
    task: &Value,
    guard: &str,
    noun: &str,
    expected: &str,
    actual: Option<String>,
) -> WorkError {
    let actual: Value = actual.into();
    let mut details = holder_payload(task);
    details.insert("guard".into(), Value::str(guard));
    details.insert("expected".into(), Value::str(expected));
    details.insert("actual".into(), actual.clone());
    claim_error(
        REASON_GUARD_MISMATCH,
        format!(
            "guard mismatch: expected {noun} {}, found {}",
            Value::str(expected).py_repr(),
            actual.py_repr()
        ),
        EXIT_GUARD_MISMATCH,
    )
    .with_details(details)
}

fn check_guards(task: &Value, if_actor: Option<&str>, if_status: Option<&str>) -> Result<()> {
    if let Some(expected) = if_actor {
        let current = claim_record(task)
            .map(|record| record.actor)
            .or_else(|| string_or_none(task.get("assignee")));
        if current.as_deref() != Some(expected) {
            return Err(guard_mismatch(task, "if_actor", "actor", expected, current));
        }
    }
    if let Some(expected) = if_status {
        let current = status_or_pending(task);
        if current != expected {
            return Err(guard_mismatch(
                task,
                "if_status",
                "status",
                expected,
                Some(current),
            ));
        }
    }
    Ok(())
}

fn not_ready(task: &Value, status: &str, block: Value, message: String) -> WorkError {
    claim_error(REASON_NOT_READY, message, EXIT_GUARD_MISMATCH)
        .with("task_id", task_id_value(task))
        .with("status", status)
        .with("block", block)
}

fn block_reason_message(task: &Value, verb: &str, block: &BlockedTask) -> String {
    format!(
        "task {} is not ready {verb} (reason={})",
        task_id_text(task),
        block.reason
    )
}

/// `_evaluate_task_start_gates` (claim path): plan-decision and readiness gates
/// for a pending task. A non-pending task passes, so the claim itself can still
/// honor an idempotent retry or report the holder.
fn evaluate_start_gates(workspace: &Workspace, ledger: &Ledger, task: &Value) -> Result<()> {
    let status = status_or_pending(task);
    if status != "pending" {
        return Ok(());
    }
    let unresolved = unresolved_plan_decisions(workspace, task).map_err(|err| {
        let mut details = Map::new();
        details.insert("task_id".into(), task_id_value(task));
        details.extend(err.details.clone());
        claim_error(&err.reason, err.message.clone(), err.exit_code).with_details(details)
    })?;
    if !unresolved.is_empty() {
        return Err(claim_error(
            plans::REASON_UNRESOLVED_PLAN_DECISIONS,
            decision_gate_message(&unresolved),
            2,
        )
        .with("task_id", task_id_value(task))
        .with(
            "unresolved_decision_ids",
            json::string_array(unresolved.iter().cloned()),
        ));
    }
    if let Some(block) = readiness_block_for_task(ledger, &task_id_text(task)) {
        return Err(not_ready(
            task,
            &status,
            block.to_json(),
            block_reason_message(task, "to start", &block),
        ));
    }
    Ok(())
}

/// Inputs for [`claim_task`].
#[derive(Debug, Clone, Default)]
pub struct ClaimArgs {
    /// Exact task id or unique id prefix. Ignored when `claim_next` is set.
    pub task_id: Option<String>,
    pub actor: String,
    /// Caller-chosen idempotency key; generated when absent.
    pub claim_id: Option<String>,
    /// Claim the highest-priority ready task instead of a named one.
    pub claim_next: bool,
    /// Refuse unless the task's current holder is this actor.
    pub if_actor: Option<String>,
    /// Refuse unless the task's current status is this value.
    pub if_status: Option<String>,
}

/// Result of [`claim_task`].
#[derive(Debug, Clone, PartialEq)]
pub struct ClaimOutcome {
    pub task_id: Value,
    pub status: Value,
    pub assignee: String,
    pub claim: ClaimRecord,
    /// False when this claim id already held the task.
    pub created: bool,
    pub idempotent: bool,
    /// Size of the ready set, for `claim_next` claims.
    pub ready_count: Option<usize>,
}

impl ClaimOutcome {
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("task_id".into(), self.task_id.clone());
        map.insert("status".into(), self.status.clone());
        map.insert("assignee".into(), Value::str(self.assignee.clone()));
        map.insert("claim".into(), self.claim.to_json());
        map.insert("created".into(), self.created.into());
        map.insert("idempotent".into(), self.idempotent.into());
        if let Some(ready_count) = self.ready_count {
            map.insert("selected_from".into(), Value::str("ready"));
            map.insert("ready_count".into(), ready_count.into());
        }
        Value::Object(map)
    }
}

struct Guards {
    if_actor: Option<String>,
    if_status: Option<String>,
}

/// `apply_claim_to_task` on the task at `index`.
fn apply_claim(
    ledger: &mut Ledger,
    index: usize,
    actor: &str,
    claim_id: &str,
    guards: &Guards,
) -> Result<ClaimOutcome> {
    let actor = normalize_filter(actor, "actor")?;
    let claim_id = normalize_filter(claim_id, "claim_id")?;
    let if_actor = normalize_optional(guards.if_actor.as_deref(), "if_actor")?;
    let if_status = normalize_optional(guards.if_status.as_deref(), "if_status")?;
    let task = &ledger.tasks()[index];
    check_guards(task, if_actor.as_deref(), if_status.as_deref())?;
    if let Some(existing) = claim_record(task) {
        if existing.claim_id == claim_id {
            return Ok(ClaimOutcome {
                task_id: task_id_value(task),
                status: task.get("status").cloned().unwrap_or(Value::Null),
                assignee: existing.actor.clone(),
                claim: existing,
                created: false,
                idempotent: true,
                ready_count: None,
            });
        }
        return Err(claim_error(
            REASON_ALREADY_CLAIMED,
            conflict_message(task),
            EXIT_GUARD_MISMATCH,
        )
        .with_details(holder_payload(task)));
    }
    let status = status_or_pending(task);
    if status != "pending" {
        return Err(not_ready(
            task,
            &status,
            object([("reason", Value::str("wrong_status"))]),
            format!(
                "task {} is not ready for claim (status={status})",
                task_id_text(task)
            ),
        ));
    }
    if let Some(block) = readiness_block_for_task(ledger, &task_id_text(task)) {
        return Err(not_ready(
            task,
            &status,
            block.to_json(),
            block_reason_message(task, "for claim", &block),
        ));
    }
    let now = Timestamp::now().isoformat();
    let task = &mut ledger.tasks_mut()[index];
    let claim = set_claim(task, &actor, &claim_id, &now);
    Ok(ClaimOutcome {
        task_id: task_id_value(task),
        status: Value::str("in_progress"),
        assignee: actor,
        claim,
        created: true,
        idempotent: false,
        ready_count: None,
    })
}

fn unknown_task(task_id: &str) -> WorkError {
    claim_error(REASON_UNKNOWN_TASK, format!("task not found: {task_id}"), 1)
        .with("task_id", task_id)
}

/// Index of the last task object whose truthy id renders as `task_id`
/// (Python's `{str(task["id"]): task}` lookup).
fn index_by_rendered_id(ledger: &Ledger, task_id: &str) -> Option<usize> {
    ledger.tasks().iter().rposition(|task| {
        task.as_object().is_some()
            && task
                .get("id")
                .is_some_and(|id| id.is_truthy() && id.py_str() == task_id)
    })
}

const SKIPPABLE_CLAIM_REASONS: [&str; 3] = [
    REASON_ALREADY_CLAIMED,
    REASON_NOT_READY,
    REASON_GUARD_MISMATCH,
];
const SKIPPABLE_GATE_REASONS: [&str; 8] = [
    REASON_ALREADY_CLAIMED,
    REASON_NOT_READY,
    REASON_GUARD_MISMATCH,
    plans::REASON_UNRESOLVED_PLAN_DECISIONS,
    plans::REASON_MISSING_PLAN_RECEIPT,
    plans::REASON_CORRUPT_PLAN_RECEIPT,
    plans::REASON_PLAN_RECEIPT_MISMATCH,
    plans::REASON_MALFORMED_PLAN_DECISIONS,
];

/// Claim a task (`brigade work claim`). The whole compare-and-set runs under
/// the task-ledger lock; of two racing claimants exactly one gets `created`,
/// and the other gets `already_claimed` with exit code 13.
pub fn claim_task(workspace: &Workspace, args: &ClaimArgs) -> Result<ClaimOutcome> {
    let claim_id = match args.claim_id.as_deref() {
        Some(claim_id) if !claim_id.is_empty() => claim_id.to_string(),
        _ => generate_claim_id(),
    };
    let guards = Guards {
        if_actor: args.if_actor.clone(),
        if_status: args.if_status.clone(),
    };
    let mut session = LedgerSession::begin(workspace)?;
    if args.claim_next {
        let mut ordered = resolve_readiness(&session.ledger).ready;
        ordered.sort_by_cached_key(|item| item.claim_sort_key());
        for item in &ordered {
            let Some(index) = index_by_rendered_id(&session.ledger, &item.id) else {
                continue;
            };
            match evaluate_start_gates(workspace, &session.ledger, &session.ledger.tasks()[index]) {
                Ok(()) => {}
                Err(err) if SKIPPABLE_GATE_REASONS.contains(&err.reason.as_str()) => continue,
                Err(err) => return Err(err),
            }
            match apply_claim(&mut session.ledger, index, &args.actor, &claim_id, &guards) {
                Ok(mut outcome) => {
                    outcome.ready_count = Some(ordered.len());
                    session.commit()?;
                    return Ok(outcome);
                }
                Err(err) if SKIPPABLE_CLAIM_REASONS.contains(&err.reason.as_str()) => continue,
                Err(err) => return Err(err),
            }
        }
        return Err(
            claim_error(REASON_NO_READY, "no ready task available to claim", 1)
                .with("ready_count", ordered.len()),
        );
    }
    let Some(task_id) = args
        .task_id
        .as_deref()
        .filter(|task_id| !task_id.is_empty())
    else {
        return Err(claim_error(
            REASON_UNKNOWN_TASK,
            "task id is required unless --next is set",
            2,
        ));
    };
    let index = session
        .ledger
        .find_task_index(task_id)
        .ok_or_else(|| unknown_task(task_id))?;
    evaluate_start_gates(workspace, &session.ledger, &session.ledger.tasks()[index])?;
    let outcome = apply_claim(&mut session.ledger, index, &args.actor, &claim_id, &guards)?;
    session.commit()?;
    Ok(outcome)
}

/// Inputs for [`release_tasks`]. Each present filter narrows the match; an
/// empty list or blank entry is an error rather than match-all.
#[derive(Debug, Clone, Default)]
pub struct ReleaseArgs {
    /// Exact task ids.
    pub task_ids: Option<Vec<String>>,
    pub actors: Option<Vec<String>>,
    pub claim_ids: Option<Vec<String>>,
    /// Only claims at least this many hours old.
    pub stale_after_hours: Option<f64>,
    pub if_actor: Option<String>,
    pub if_status: Option<String>,
}

/// One released claim.
#[derive(Debug, Clone, PartialEq)]
pub struct ReleasedClaim {
    pub task_id: Value,
    pub released: ClaimRecord,
}

impl ReleasedClaim {
    pub fn to_json(&self) -> Value {
        object([
            ("task_id", self.task_id.clone()),
            ("status", Value::str("pending")),
            ("released", self.released.to_json()),
        ])
    }
}

/// Result of [`release_tasks`].
#[derive(Debug, Clone)]
pub struct ReleaseOutcome {
    pub released: Vec<ReleasedClaim>,
    /// Matched claims that a guard refused to release.
    pub skipped: Vec<WorkError>,
}

impl ReleaseOutcome {
    pub fn to_json(&self) -> Value {
        object([
            (
                "released",
                Value::Array(self.released.iter().map(ReleasedClaim::to_json).collect()),
            ),
            ("released_count", self.released.len().into()),
            (
                "skipped",
                Value::Array(self.skipped.iter().map(WorkError::to_json).collect()),
            ),
        ])
    }
}

fn not_claimed(task: &Value) -> WorkError {
    claim_error(
        REASON_NOT_CLAIMED,
        format!("task {} is not claimed", task_id_text(task)),
        1,
    )
    .with("task_id", task_id_value(task))
    .with(
        "status",
        task.get("status")
            .cloned()
            .unwrap_or_else(|| Value::str("pending")),
    )
}

fn claim_id_mismatch(task: &Value, expected: &str, actual: &str) -> WorkError {
    let mut details = holder_payload(task);
    details.insert("expected_claim_id".into(), Value::str(expected));
    details.insert("actual_claim_id".into(), Value::str(actual));
    claim_error(
        REASON_CLAIM_ID_MISMATCH,
        format!("claim id mismatch for task {}", task_id_text(task)),
        EXIT_GUARD_MISMATCH,
    )
    .with_details(details)
}

/// `apply_release_to_task`, fenced on the claim id the caller observed.
fn apply_release(task: &mut Value, claim_id: &str, guards: &Guards) -> Result<ReleasedClaim> {
    let if_actor = normalize_optional(guards.if_actor.as_deref(), "if_actor")?;
    let if_status = normalize_optional(guards.if_status.as_deref(), "if_status")?;
    let claim_id = normalize_filter(claim_id, "claim_id")?;
    check_guards(task, if_actor.as_deref(), if_status.as_deref())?;
    let existing = claim_record(task).ok_or_else(|| not_claimed(task))?;
    if existing.claim_id != claim_id {
        return Err(claim_id_mismatch(task, &claim_id, &existing.claim_id));
    }
    clear_claim(task, &Timestamp::now().isoformat());
    Ok(ReleasedClaim {
        task_id: task_id_value(task),
        released: existing,
    })
}

/// `claiming.claim_age_hours`.
pub fn claim_age_hours(task: &Value, now: Timestamp) -> Option<f64> {
    let record = claim_record(task)?;
    if record.claimed_at.is_empty() {
        return None;
    }
    Some(now.hours_since(Timestamp::parse_iso(&record.claimed_at)?))
}

fn matches_release_filters(
    task: &Value,
    task_ids: Option<&[String]>,
    actors: Option<&[String]>,
    claim_ids: Option<&[String]>,
    stale_after_hours: Option<f64>,
    now: Timestamp,
) -> bool {
    let Some(record) = claim_record(task) else {
        return false;
    };
    let excluded = |filter: Option<&[String]>, value: &String| {
        filter.is_some_and(|items| !items.contains(value))
    };
    if excluded(task_ids, &task_id_text(task))
        || excluded(actors, &record.actor)
        || excluded(claim_ids, &record.claim_id)
    {
        return false;
    }
    match stale_after_hours {
        // A NaN threshold matches nothing, as in Python.
        Some(threshold) => claim_age_hours(task, now).is_some_and(|age| age >= threshold),
        None => true,
    }
}

/// Release every claim matching the filters (`brigade work release`). When
/// every matched claim was refused by a guard, that refusal is the error.
pub fn release_tasks(workspace: &Workspace, args: &ReleaseArgs) -> Result<ReleaseOutcome> {
    // Normalize before taking the lock so an empty value never matches everything.
    let task_ids = normalize_filter_list(args.task_ids.as_deref(), "task")?;
    let actors = normalize_filter_list(args.actors.as_deref(), "actor")?;
    let claim_ids = normalize_filter_list(args.claim_ids.as_deref(), "claim_id")?;
    if task_ids.is_none()
        && actors.is_none()
        && claim_ids.is_none()
        && args.stale_after_hours.is_none()
    {
        return Err(claim_error(
            REASON_MISSING_FILTER,
            "release requires a filter (--task, --actor, and/or --claim-id)",
            2,
        ));
    }
    let guards = Guards {
        if_actor: args.if_actor.clone(),
        if_status: args.if_status.clone(),
    };
    let mut session = LedgerSession::begin(workspace)?;
    let now = Timestamp::now();
    let mut released: Vec<ReleasedClaim> = Vec::new();
    let mut skipped: Vec<WorkError> = Vec::new();
    for task in session.ledger.tasks_mut() {
        if task.as_object().is_none()
            || !matches_release_filters(
                task,
                task_ids.as_deref(),
                actors.as_deref(),
                claim_ids.as_deref(),
                args.stale_after_hours,
                now,
            )
        {
            continue;
        }
        let Some(existing) = claim_record(task) else {
            continue;
        };
        match apply_release(task, &existing.claim_id, &guards) {
            Ok(result) => released.push(result),
            Err(err) => skipped.push(err),
        }
    }
    if !released.is_empty() {
        session.commit()?;
    } else if !skipped.is_empty()
        && skipped
            .iter()
            .all(|err| err.exit_code == EXIT_GUARD_MISMATCH)
    {
        let first = &skipped[0];
        let mut details = Map::new();
        details.insert(
            "skipped".into(),
            Value::Array(skipped.iter().map(WorkError::to_json).collect()),
        );
        if let Value::Object(first_json) = first.to_json() {
            details.extend(first_json);
        }
        return Err(
            claim_error(&first.reason, first.message.clone(), EXIT_GUARD_MISMATCH)
                .with_details(details),
        );
    }
    Ok(ReleaseOutcome { released, skipped })
}

/// Inputs for [`reassign_task`].
#[derive(Debug, Clone, Default)]
pub struct ReassignArgs {
    /// Exact task id or unique id prefix.
    pub task_id: String,
    pub to_actor: String,
    /// Refuse unless the live claim has this id.
    pub claim_id: Option<String>,
    /// Id for the new claim; generated when absent.
    pub new_claim_id: Option<String>,
    pub if_actor: Option<String>,
    pub if_status: Option<String>,
}

/// Result of [`reassign_task`].
#[derive(Debug, Clone, PartialEq)]
pub struct ReassignOutcome {
    pub task_id: Value,
    pub assignee: String,
    pub previous: ClaimRecord,
    pub claim: ClaimRecord,
}

impl ReassignOutcome {
    pub fn to_json(&self) -> Value {
        object([
            ("task_id", self.task_id.clone()),
            ("status", Value::str("in_progress")),
            ("assignee", Value::str(self.assignee.clone())),
            ("previous", self.previous.to_json()),
            ("claim", self.claim.to_json()),
        ])
    }
}

/// Move a live claim to another actor under a new claim id, keeping the task
/// `in_progress` (`brigade work reassign`).
pub fn reassign_task(workspace: &Workspace, args: &ReassignArgs) -> Result<ReassignOutcome> {
    let mut session = LedgerSession::begin(workspace)?;
    let index = session
        .ledger
        .find_task_index(&args.task_id)
        .ok_or_else(|| unknown_task(&args.task_id))?;
    let to_actor = normalize_filter(&args.to_actor, "to_actor")?;
    let if_actor = normalize_optional(args.if_actor.as_deref(), "if_actor")?;
    let if_status = normalize_optional(args.if_status.as_deref(), "if_status")?;
    let claim_id = normalize_optional(args.claim_id.as_deref(), "claim_id")?;
    let new_claim_id = match args.new_claim_id.as_deref() {
        Some(new_claim_id) => normalize_filter(new_claim_id, "new_claim_id")?,
        None => generate_claim_id(),
    };
    let task = &mut session.ledger.tasks_mut()[index];
    check_guards(task, if_actor.as_deref(), if_status.as_deref())?;
    let previous = claim_record(task).ok_or_else(|| not_claimed(task))?;
    if let Some(expected) = claim_id
        .as_deref()
        .filter(|expected| *expected != previous.claim_id)
    {
        return Err(claim_id_mismatch(task, expected, &previous.claim_id));
    }
    let claim = set_claim(
        task,
        &to_actor,
        &new_claim_id,
        &Timestamp::now().isoformat(),
    );
    let outcome = ReassignOutcome {
        task_id: task_id_value(task),
        assignee: to_actor,
        previous,
        claim,
    };
    session.commit()?;
    Ok(outcome)
}

/// A claim old enough to be considered abandoned.
#[derive(Debug, Clone, PartialEq)]
pub struct StaleClaim {
    pub task_id: Value,
    pub text: String,
    pub assignee: String,
    pub claim_id: String,
    pub claimed_at: String,
    /// Rounded to two decimals.
    pub age_hours: f64,
}

impl StaleClaim {
    pub fn to_json(&self) -> Value {
        object([
            ("task_id", self.task_id.clone()),
            ("text", Value::str(self.text.clone())),
            ("assignee", Value::str(self.assignee.clone())),
            ("claim_id", Value::str(self.claim_id.clone())),
            ("claimed_at", Value::str(self.claimed_at.clone())),
            ("age_hours", Value::Float(self.age_hours)),
        ])
    }
}

/// `claiming.list_claimed_tasks`: claimed tasks ordered by id.
pub fn list_claimed_tasks(ledger: &Ledger) -> Vec<&Value> {
    let mut claimed: Vec<&Value> = ledger
        .tasks()
        .iter()
        .filter(|task| task.as_object().is_some() && claim_record(task).is_some())
        .collect();
    claimed.sort_by_cached_key(|task| crate::ledger::first_truthy_str(task, &["id"]));
    claimed
}

/// `claiming.list_stale_claims`. Claims carry no lease: age never releases a
/// claim by itself, it only makes the claim eligible for
/// [`ReleaseArgs::stale_after_hours`] and visible in the brief.
pub fn list_stale_claims(
    ledger: &Ledger,
    stale_after_hours: f64,
    now: Timestamp,
) -> Vec<StaleClaim> {
    list_claimed_tasks(ledger)
        .into_iter()
        .filter_map(|task| {
            let age = claim_age_hours(task, now)?;
            if age.is_nan() || age < stale_after_hours {
                return None;
            }
            let record = claim_record(task)?;
            Some(StaleClaim {
                task_id: task_id_value(task),
                text: crate::ledger::first_truthy_str(task, &["text"]),
                assignee: record.actor,
                claim_id: record.claim_id,
                claimed_at: record.claimed_at,
                age_hours: py_round2(age),
            })
        })
        .collect()
}

/// `round(value, 2)` for the magnitudes a claim age takes.
fn py_round2(value: f64) -> f64 {
    format!("{value:.2}").parse().unwrap_or(value)
}
