//! Native verification mutations matching `worklore_required_checks` and
//! `worklore_merge_completion`: observation accept/compare and merge-backed
//! completion.

use super::campaigns;
use super::ownership;
use super::query::py_decimal_value;
use super::store::{Row, value_to_py};
use super::verification::{self, PrLink, PrReference, Snapshot};
use super::write::{self, RequestHeaders, Seeds, TResult};
use super::{WErr, WResult, parse_stored, py_int, py_object, py_str, py_text, utc_now};
use crate::policy::PyValue;
use crate::wire::iso_us;
use crate::writer::WriteTx;
use rusqlite::types::Value as Sql;
use std::collections::{BTreeSet, HashSet};

const EVENT_CHECKS: &str = "required-checks-observed";
const EVENT_MERGE: &str = "github-merge-observed";
const MAX_CHECKS: usize = 12;
const MAX_PREDECESSORS: usize = 12;
const MAX_EVENTS: i64 = 200;
const TERMINAL_STATUSES: [&str; 3] = ["completed", "canceled", "archived"];
const CHECK_WAIT_REASONS: [&str; 7] = [
    "candidate-changed",
    "candidate-unavailable",
    "check-unproven",
    "lookup-incomplete",
    "lookup-unavailable",
    "predecessor-unavailable",
    "required-scope-unknown",
];
const MERGE_WAIT_REASONS: [&str; 15] = [
    "candidate-changed",
    "checked-base-unproven",
    "checked-head-mismatch",
    "closed-unmerged",
    "head-tree-unproven",
    "merge-identity-overlap",
    "merge-object-unavailable",
    "merge-parents-mismatch",
    "merge-timestamp-unavailable",
    "merge-tree-mismatch",
    "merge-unavailable",
    "predecessor-integration-unproven",
    "required-check-subject-unavailable",
    "target-branch-mismatch",
    "target-reachability-unproven",
];
const SUBJECT_FIELDS: [&str; 7] = [
    "repository",
    "pr_number",
    "target_branch",
    "target_base_sha",
    "head_sha",
    "pr_head_tree_sha",
    "predecessors",
];
const SUBJECT_OBJECT_FIELDS: [&str; 7] = SUBJECT_FIELDS;
const MERGE_OBJECT_FIELDS: [&str; 12] = [
    "repository",
    "pr_number",
    "target_branch",
    "target_base_sha",
    "head_sha",
    "pr_head_tree_sha",
    "predecessors",
    "merge_sha",
    "merge_tree_sha",
    "merged_at",
    "target_tip_sha",
    "parents",
];
const PROOF_FIELDS: [&str; 11] = [
    "app_id",
    "workflow_id",
    "check_run_id",
    "run_id",
    "run_attempt",
    "job_id",
    "context",
    "workflow_path",
    "workflow_blob",
    "actions_commit_sha",
    "actions_tree_sha",
];
const PROOF_ID_FIELDS: [&str; 6] = [
    "app_id",
    "workflow_id",
    "check_run_id",
    "run_id",
    "run_attempt",
    "job_id",
];

fn invalid(message: &str) -> WErr {
    WErr::field_bound(message)
}

fn hex64(value: &PyValue) -> bool {
    match value {
        PyValue::Str(text) => {
            text.len() == 64
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }
        _ => false,
    }
}

fn ownership_object(raw: &PyValue, allowed: &[&str]) -> WResult<Vec<(String, PyValue)>> {
    let Some(fields) = raw.as_object() else {
        return Err(invalid("ownership field must be an object"));
    };
    if fields
        .iter()
        .any(|(key, _)| !allowed.contains(&key.as_str()))
    {
        return Err(WErr::new("unknown-field", "unknown ownership field"));
    }
    if allowed
        .iter()
        .any(|name| !fields.iter().any(|(key, _)| key == name))
    {
        return Err(invalid("required ownership field is missing"));
    }
    Ok(fields.to_vec())
}

fn lookup<'a>(fields: &'a [(String, PyValue)], key: &str) -> &'a PyValue {
    static NULL: PyValue = PyValue::Null;
    fields
        .iter()
        .find(|(name, _)| name == key)
        .map_or(&NULL, |(_, value)| value)
}

fn replace_field(fields: &mut [(String, PyValue)], key: &str, value: PyValue) {
    if let Some((_, slot)) = fields.iter_mut().find(|(name, _)| name == key) {
        *slot = value;
    }
}

fn array(raw: &PyValue, maximum: usize) -> WResult<&[PyValue]> {
    match raw {
        PyValue::Array(items) if items.len() <= maximum => Ok(items),
        _ => Err(invalid("ownership array is out of bounds")),
    }
}

fn source_revision(raw: &PyValue) -> WResult<String> {
    let text = campaigns::ownership_text(raw, "source_revision", 40)?;
    if text.len() != 40
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid(
            "source_revision must be a lowercase 40-character hex revision",
        ));
    }
    Ok(text)
}

fn reference(raw: &PyValue) -> WResult<String> {
    campaigns::ownership_reference(raw)
}

fn take_ascii_digits(chars: &[char], index: &mut usize, count: usize) -> bool {
    if *index + count > chars.len() {
        return false;
    }
    for _ in 0..count {
        if !chars[*index].is_ascii_digit() {
            return false;
        }
        *index += 1;
    }
    true
}

fn timestamp_syntax(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut index = 0usize;
    if !take_ascii_digits(&chars, &mut index, 4)
        || chars.get(index) != Some(&'-')
        || {
            index += 1;
            !take_ascii_digits(&chars, &mut index, 2)
        }
        || chars.get(index) != Some(&'-')
        || {
            index += 1;
            !take_ascii_digits(&chars, &mut index, 2)
        }
        || chars.get(index) != Some(&'T')
    {
        return false;
    }
    index += 1;
    if !take_ascii_digits(&chars, &mut index, 2)
        || chars.get(index) != Some(&':')
        || {
            index += 1;
            !take_ascii_digits(&chars, &mut index, 2)
        }
        || chars.get(index) != Some(&':')
        || {
            index += 1;
            !take_ascii_digits(&chars, &mut index, 2)
        }
    {
        return false;
    }
    if chars.get(index) == Some(&'.') {
        index += 1;
        let start = index;
        while chars.get(index).is_some_and(|c| c.is_ascii_digit()) {
            index += 1;
        }
        let count = index - start;
        if !(1..=6).contains(&count) {
            return false;
        }
    }
    match chars.get(index) {
        Some('Z') => {
            index += 1;
            index == chars.len()
        }
        Some(sign) if *sign == '+' || *sign == '-' => {
            index += 1;
            let hour_start = index;
            if !take_ascii_digits(&chars, &mut index, 2) || chars.get(index) != Some(&':') || {
                index += 1;
                !take_ascii_digits(&chars, &mut index, 2)
            } {
                return false;
            }
            let hour_text: String = chars[hour_start..hour_start + 2].iter().collect();
            let minute_text: String = chars[index - 2..index].iter().collect();
            let Ok(hour) = hour_text.parse::<u32>() else {
                return false;
            };
            let Ok(minute) = minute_text.parse::<u32>() else {
                return false;
            };
            hour <= 23 && minute <= 59 && index == chars.len()
        }
        _ => false,
    }
}

/// `claude_actions_evidence._timestamp`: strictly formatted ISO timestamp
/// normalized to UTC with a trailing `Z` (or None when invalid).
pub(super) fn timestamp(raw: &PyValue) -> Option<String> {
    let PyValue::Str(text) = raw else {
        return None;
    };
    if text.is_empty() || text.chars().count() > 64 {
        return None;
    }
    // `_text` rejects Unicode category C characters. The timestamp regex only
    // admits digits and ASCII punctuation, and non-ASCII decimal digits fail
    // `datetime.fromisoformat`, so checking the ASCII syntax is sufficient.
    if text
        .chars()
        .any(|ch| py_decimal_value(ch).is_none() && !ch.is_ascii())
    {
        return None;
    }
    if !timestamp_syntax(text) {
        return None;
    }
    let normalized = text.replace('Z', "+00:00");
    let (micros, has_tz) = super::parse_datetime_with_tz(&normalized)?;
    if !has_tz {
        return None;
    }
    let min_us = crate::wire::days_from_civil(1, 1, 1) * 86_400_000_000i64;
    let max_us = crate::wire::days_from_civil(10000, 1, 1) * 86_400_000_000i64 - 1;
    if micros < min_us || micros > max_us {
        return None;
    }
    Some(iso_us(micros).replace("+00:00", "Z"))
}

fn ref_value(raw: &PyValue) -> WResult<PrReference> {
    let bad = || invalid("invalid pull request reference");
    let Some(repo_value) = raw.get("repository") else {
        return Err(bad());
    };
    let Some(repository) = verification::repository(repo_value) else {
        return Err(bad());
    };
    if repo_value.as_str() != Some(repository.as_str()) {
        return Err(bad());
    }
    let Some(pr_number) = raw
        .get("pr_number")
        .and_then(verification::provider_id_value)
    else {
        return Err(bad());
    };
    Ok(PrReference {
        repository,
        pr_number,
    })
}

fn ref_to_py(reference: &PrReference) -> PyValue {
    py_object(vec![
        ("repository", PyValue::s(&reference.repository)),
        ("pr_number", PyValue::Int(reference.pr_number)),
    ])
}

fn valid_branch(text: &str) -> bool {
    let bytes = text.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 255
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'/' | b'-'))
}

fn valid_workflow_path(text: &str) -> bool {
    let Some(rest) = text.strip_prefix(".github/workflows/") else {
        return false;
    };
    let stem = rest
        .strip_suffix(".yaml")
        .or_else(|| rest.strip_suffix(".yml"));
    let Some(stem) = stem else {
        return false;
    };
    (1..=100).contains(&stem.chars().count())
        && stem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

fn subject(raw: &PyValue) -> WResult<PyValue> {
    if matches!(raw, PyValue::Null) {
        return Ok(PyValue::Null);
    }
    let mut fields = ownership_object(raw, &SUBJECT_OBJECT_FIELDS)?;
    ref_value(raw)?;
    let branch = campaigns::ownership_text(lookup(&fields, "target_branch"), "target_branch", 255)?;
    if !valid_branch(&branch) {
        return Err(invalid("invalid target branch"));
    }
    for key in ["target_base_sha", "head_sha", "pr_head_tree_sha"] {
        let revision = source_revision(lookup(&fields, key))?;
        replace_field(&mut fields, key, PyValue::s(&revision));
    }
    let predecessors = lookup(&fields, "predecessors");
    if !matches!(predecessors, PyValue::Null) {
        let items = array(predecessors, MAX_PREDECESSORS)?;
        for row in items {
            let ref_fields =
                ownership_object(row, &["work_id", "repository", "pr_number", "merge_sha"])?;
            ref_value(row)?;
            reference(lookup(&ref_fields, "work_id"))?;
            source_revision(lookup(&ref_fields, "merge_sha"))?;
        }
    }
    Ok(PyValue::Object(fields))
}

fn validate_proof(row: &PyValue) -> WResult<PyValue> {
    let proof_fields = ownership_object(row, &PROOF_FIELDS)?;
    let proof = PyValue::Object(proof_fields);
    campaigns::ownership_text(
        proof.get("context").unwrap_or(&PyValue::Null),
        "context",
        255,
    )?;
    for field in PROOF_ID_FIELDS {
        if verification::provider_id_value(proof.get(field).unwrap_or(&PyValue::Null)).is_none() {
            return Err(invalid("invalid check provenance identity"));
        }
    }
    let workflow_path = campaigns::ownership_text(
        proof.get("workflow_path").unwrap_or(&PyValue::Null),
        "workflow_path",
        128,
    )?;
    if !valid_workflow_path(&workflow_path) {
        return Err(invalid("invalid check workflow path"));
    }
    for field in ["workflow_blob", "actions_commit_sha", "actions_tree_sha"] {
        source_revision(proof.get(field).unwrap_or(&PyValue::Null))?;
    }
    Ok(proof)
}

fn proofs(raw: &PyValue) -> WResult<Vec<PyValue>> {
    let items = array(raw, MAX_CHECKS)?;
    let mut result = Vec::with_capacity(items.len());
    let mut contexts: HashSet<String> = HashSet::new();
    let mut check_ids: HashSet<i64> = HashSet::new();
    for row in items {
        let proof = validate_proof(row)?;
        let context = proof
            .get("context")
            .and_then(py_text)
            .unwrap_or("")
            .to_string();
        let check_id = proof
            .get("check_run_id")
            .and_then(verification::provider_id_value)
            .unwrap_or(0);
        if !contexts.insert(context) || !check_ids.insert(check_id) {
            return Err(invalid("duplicate required check provenance"));
        }
        result.push(proof);
    }
    Ok(result)
}

fn parse_observation(raw: &PyValue) -> WResult<PyValue> {
    let mut fields = ownership_object(
        raw,
        &[
            "binding",
            "observed_at",
            "subject",
            "checks",
            "waiting_reason",
        ],
    )?;
    if !hex64(lookup(&fields, "binding")) {
        return Err(invalid("invalid observation binding"));
    }
    let stamp = timestamp(lookup(&fields, "observed_at"))
        .ok_or_else(|| invalid("invalid observation timestamp"))?;
    replace_field(&mut fields, "observed_at", PyValue::s(&stamp));
    let parsed_subject = subject(lookup(&fields, "subject"))?;
    replace_field(&mut fields, "subject", parsed_subject);
    let parsed_checks = proofs(lookup(&fields, "checks"))?;
    let reason = lookup(&fields, "waiting_reason").clone();
    let subject_value = lookup(&fields, "subject");
    if matches!(reason, PyValue::Null) {
        let valid_complete = !matches!(subject_value, PyValue::Null)
            && !matches!(
                subject_value.get("predecessors"),
                None | Some(PyValue::Null)
            )
            && !parsed_checks.is_empty();
        if !valid_complete {
            return Err(invalid(
                "complete observation requires candidate and check provenance",
            ));
        }
    } else {
        let valid_reason = matches!(
            &reason,
            PyValue::Str(text) if CHECK_WAIT_REASONS.contains(&text.as_str())
        );
        if !valid_reason || !parsed_checks.is_empty() {
            return Err(invalid("invalid waiting observation"));
        }
    }
    replace_field(&mut fields, "checks", PyValue::Array(parsed_checks));
    Ok(PyValue::Object(fields))
}

fn parse_merge_observation(raw: &PyValue) -> WResult<PyValue> {
    let mut fields = ownership_object(raw, &["binding", "observed_at", "merge", "waiting_reason"])?;
    if !hex64(lookup(&fields, "binding")) {
        return Err(invalid("invalid merge binding"));
    }
    let stamp = timestamp(lookup(&fields, "observed_at"))
        .ok_or_else(|| invalid("invalid merge timestamp"))?;
    let reason = lookup(&fields, "waiting_reason").clone();
    if !matches!(reason, PyValue::Null) {
        let valid_reason = matches!(
            &reason,
            PyValue::Str(text) if MERGE_WAIT_REASONS.contains(&text.as_str())
        );
        if !valid_reason || !matches!(lookup(&fields, "merge"), PyValue::Null) {
            return Err(invalid("invalid waiting merge observation"));
        }
        replace_field(&mut fields, "observed_at", PyValue::s(&stamp));
        return Ok(PyValue::Object(fields));
    }
    let mut merge_fields = ownership_object(lookup(&fields, "merge"), &MERGE_OBJECT_FIELDS)?;
    let subset: Vec<(String, PyValue)> = merge_fields
        .iter()
        .filter(|(key, _)| SUBJECT_OBJECT_FIELDS.contains(&key.as_str()))
        .cloned()
        .collect();
    subject(&PyValue::Object(subset))?;
    for key in ["merge_sha", "merge_tree_sha", "target_tip_sha"] {
        source_revision(lookup(&merge_fields, key))?;
    }
    let merged_at = timestamp(lookup(&merge_fields, "merged_at"))
        .ok_or_else(|| invalid("invalid GitHub merge timestamp"))?;
    replace_field(&mut merge_fields, "merged_at", PyValue::s(&merged_at));
    let parents = array(lookup(&merge_fields, "parents"), 2)?;
    if parents.is_empty() {
        return Err(invalid("merge commit requires one or two parents"));
    }
    for parent in parents {
        source_revision(parent)?;
    }
    replace_field(&mut fields, "merge", PyValue::Object(merge_fields));
    replace_field(&mut fields, "observed_at", PyValue::s(&stamp));
    Ok(PyValue::Object(fields))
}

fn canonical_int(value: &PyValue) -> Option<(bool, String)> {
    let text = match value {
        PyValue::Int(value) => value.to_string(),
        PyValue::UInt(value) => value.to_string(),
        PyValue::BigInt(text) => text.clone(),
        PyValue::Bool(value) => {
            if *value {
                "1".to_string()
            } else {
                "0".to_string()
            }
        }
        _ => return None,
    };
    let (negative, digits) = if let Some(rest) = text.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = text.strip_prefix('+') {
        (false, rest)
    } else {
        (false, text.as_str())
    };
    let trimmed = digits.trim_start_matches('0');
    let digits = if trimmed.is_empty() { "0" } else { trimmed }.to_string();
    if digits == "0" {
        Some((false, digits))
    } else {
        Some((negative, digits))
    }
}

fn numeric_float(value: &PyValue) -> Option<f64> {
    match value {
        PyValue::Int(value) => Some(*value as f64),
        PyValue::UInt(value) => Some(*value as f64),
        PyValue::BigInt(text) => text.parse::<f64>().ok(),
        PyValue::Float(value) => Some(*value),
        PyValue::Bool(value) => Some(if *value { 1.0 } else { 0.0 }),
        _ => None,
    }
}

/// Python `==` for validated JSON values (dict order and int/bool numeric
/// equality included).
pub(super) fn py_equal(a: &PyValue, b: &PyValue) -> bool {
    if let (Some(left), Some(right)) = (canonical_int(a), canonical_int(b)) {
        return left == right;
    }
    match (a, b) {
        (PyValue::Null, PyValue::Null) => true,
        (PyValue::Str(left), PyValue::Str(right)) => left == right,
        (PyValue::Array(left), PyValue::Array(right)) => {
            left.len() == right.len() && left.iter().zip(right).all(|(l, r)| py_equal(l, r))
        }
        (PyValue::Object(left), PyValue::Object(right)) => {
            left.len() == right.len()
                && left.iter().all(|(key, value)| {
                    right
                        .iter()
                        .find(|(name, _)| name == key)
                        .is_some_and(|(_, other)| py_equal(value, other))
                })
        }
        _ => {
            if let (Some(left), Some(right)) = (numeric_float(a), numeric_float(b)) {
                left == right
            } else {
                false
            }
        }
    }
}

/// `worklore_required_checks._assert_subject`.
fn assert_subject(subject: &PyValue, binding: &PyValue) -> WResult<()> {
    if matches!(subject, PyValue::Null) {
        return Ok(());
    }
    let reference = ref_value(subject)?;
    let link = binding.get("link").cloned().unwrap_or(PyValue::Null);
    let mut differs = !py_equal(&ref_to_py(&reference), &link);
    if !differs {
        if let Some(predecessors) = subject.get("predecessors") {
            if !matches!(predecessors, PyValue::Null) {
                let mut stripped: Vec<PyValue> = Vec::new();
                if let PyValue::Array(items) = predecessors {
                    for row in items {
                        let Some(fields) = row.as_object() else {
                            differs = true;
                            break;
                        };
                        let fields: Vec<(String, PyValue)> = fields
                            .iter()
                            .filter(|(key, _)| key != "merge_sha")
                            .cloned()
                            .collect();
                        stripped.push(PyValue::Object(fields));
                    }
                } else {
                    differs = true;
                }
                if !differs {
                    let expected = binding
                        .get("predecessors")
                        .cloned()
                        .unwrap_or(PyValue::Null);
                    differs = !py_equal(&PyValue::Array(stripped), &expected);
                }
            }
        }
    }
    if differs {
        return Err(WErr::new(
            "version-conflict",
            "observation subject differs from current links",
        ));
    }
    Ok(())
}

fn query_rows_tx(tx: &dyn WriteTx, sql: &str, params: &[Sql]) -> TResult<Vec<Row>> {
    let rows = tx.query(sql, params)?;
    Ok(rows
        .into_iter()
        .map(|row| row.into_iter().map(value_to_py).collect())
        .collect())
}

fn pr_link_tx(tx: &dyn WriteTx, work_id: &str) -> TResult<Option<PrLink>> {
    let rows = query_rows_tx(
        tx,
        "SELECT link_id, link_type, url, stale_at FROM work_links WHERE work_id = ? ORDER BY synced_at ASC, link_id ASC",
        &[Sql::Text(work_id.to_string())],
    )?;
    let mut matches: Vec<(PrLink, PyValue)> = Vec::new();
    for row in rows {
        let Some(link_type) = py_text(&row[1]) else {
            continue;
        };
        if !matches!(link_type, "url" | "github") {
            continue;
        }
        let Some(url) = py_text(&row[2]) else {
            continue;
        };
        let Some(reference) = verification::pr_link_from_url(url) else {
            continue;
        };
        let stale_at = row[3].clone();
        matches.push((
            PrLink {
                link_id: row[0].clone(),
                reference,
            },
            stale_at,
        ));
    }
    if matches.len() != 1 {
        return Ok(None);
    }
    let (link, stale_at) = matches.pop().unwrap();
    if !matches!(stale_at, PyValue::Null) {
        return Ok(None);
    }
    Ok(Some(link))
}

struct PredecessorsTx {
    graph: PyValue,
    predecessors: Option<Vec<PyValue>>,
}

fn predecessors_tx(tx: &dyn WriteTx, work_id: &str) -> TResult<PredecessorsTx> {
    if write::table_exists(tx, "work_edges")? {
        let mut pending = vec![work_id.to_string()];
        let mut visited: HashSet<String> = HashSet::new();
        let mut bindings: Vec<Vec<PyValue>> = Vec::new();
        let mut blockers: BTreeSet<String> = BTreeSet::new();
        let limit = (2 * MAX_PREDECESSORS + 1) as i64;
        while let Some(target) = pending.pop() {
            if !visited.insert(target.clone()) {
                continue;
            }
            let rows = query_rows_tx(
                tx,
                "SELECT edge_id, source_work_id, target_work_id, edge_type FROM work_edges WHERE target_work_id=? ORDER BY edge_id LIMIT ?",
                &[Sql::Text(target), Sql::Integer(limit)],
            )?;
            if bindings.len() + rows.len() > 2 * MAX_PREDECESSORS {
                return Ok(PredecessorsTx {
                    graph: PyValue::Null,
                    predecessors: None,
                });
            }
            for row in rows {
                bindings.push(row.clone());
                let source = row[1].clone();
                let kind = py_text(&row[3]).unwrap_or("");
                match kind {
                    "blocks" => {
                        if let Some(text) = py_text(&source) {
                            blockers.insert(text.to_string());
                        }
                    }
                    "parent-child" => pending.push(py_str(&source)),
                    _ => {
                        return Ok(PredecessorsTx {
                            graph: PyValue::Null,
                            predecessors: None,
                        });
                    }
                }
            }
        }
        if blockers.len() > MAX_PREDECESSORS {
            return Ok(PredecessorsTx {
                graph: PyValue::Null,
                predecessors: None,
            });
        }
        bindings.sort_by(|a, b| verification::row_cmp(a, b));
        let mut refs: Vec<PyValue> = Vec::new();
        let mut versions: Vec<PyValue> = Vec::new();
        let mut missing = false;
        for predecessor in blockers {
            let item = write::loaded_item(tx, &predecessor)?;
            let link = pr_link_tx(tx, &predecessor)?;
            let version = item.get("version").cloned().unwrap_or(PyValue::Null);
            let link_value = link.as_ref().map_or(PyValue::Null, PrLink::digest_value);
            versions.push(PyValue::Array(vec![
                PyValue::s(&predecessor),
                version,
                link_value,
            ]));
            if let Some(link) = link {
                refs.push(py_object(vec![
                    ("work_id", PyValue::s(&predecessor)),
                    ("repository", PyValue::s(&link.reference.repository)),
                    ("pr_number", PyValue::Int(link.reference.pr_number)),
                ]));
            } else {
                missing = true;
            }
        }
        return Ok(PredecessorsTx {
            graph: PyValue::Array(vec![
                PyValue::Array(bindings.into_iter().map(PyValue::Array).collect()),
                PyValue::Array(versions),
            ]),
            predecessors: if missing { None } else { Some(refs) },
        });
    }
    Ok(PredecessorsTx {
        graph: PyValue::Array(Vec::new()),
        predecessors: Some(Vec::new()),
    })
}

fn snapshot_tx(tx: &dyn WriteTx, work_id: &str, now: &str) -> TResult<Snapshot> {
    let item = write::loaded_item(tx, work_id)?;
    let holder = write::ownership_current_tx(tx, work_id)?;
    let link = pr_link_tx(tx, work_id)?;
    let graph = predecessors_tx(tx, work_id)?;
    let status = item.get("status").and_then(py_text).unwrap_or("");
    let owner_node = holder.get("owner_node").cloned().unwrap_or(PyValue::Null);
    let owner_binding = verification::py_to_sql(&owner_node)?;
    let active = !TERMINAL_STATUSES.contains(&status)
        && holder.get("state").and_then(py_text) == Some("owned")
        && !ownership::expired(&holder, now)
        && !query_rows_tx(
            tx,
            "SELECT 1 FROM nodes WHERE node_id=? AND revoked_at IS NULL",
            &[owner_binding],
        )?
        .is_empty();
    let identity = py_object(vec![
        ("work_id", PyValue::s(work_id)),
        (
            "version",
            item.get("version").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "ownership_revision",
            holder.get("revision").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "ownership_generation",
            holder.get("generation").cloned().unwrap_or(PyValue::Null),
        ),
    ]);
    let link_digest = link.as_ref().map_or(PyValue::Null, PrLink::digest_value);
    let digest_payload = PyValue::Array(vec![
        identity.clone(),
        PyValue::Bool(active),
        link_digest,
        graph.graph,
    ]);
    let state = verification::digest(&digest_payload);
    let link_binding = link
        .as_ref()
        .map_or(PyValue::Null, |link| link.reference.to_py());
    let predecessors_binding = graph.predecessors.map_or(PyValue::Null, PyValue::Array);
    let mut binding = identity;
    binding.set("link", link_binding);
    binding.set("predecessors", predecessors_binding);
    Ok(Snapshot {
        state,
        active,
        binding,
    })
}

fn latest_tx(tx: &dyn WriteTx, work_id: &str) -> TResult<(PyValue, PyValue)> {
    let rows = query_rows_tx(
        tx,
        "SELECT event_id, detail_json FROM work_events WHERE work_id=? AND event_type=? ORDER BY seq DESC LIMIT 1",
        &[
            Sql::Text(work_id.to_string()),
            Sql::Text(EVENT_CHECKS.to_string()),
        ],
    )?;
    let Some(row) = rows.into_iter().next() else {
        return Ok((PyValue::Null, PyValue::Object(Vec::new())));
    };
    let detail = parse_stored(&py_str(&row[1]))?;
    Ok((row[0].clone(), detail))
}

/// `worklore_required_checks.compare`.
pub fn compare(
    c: &rusqlite::Connection,
    work_id: &str,
    raw: &PyValue,
    actor_id: &str,
    is_admin: bool,
    clock: Option<&str>,
) -> WResult<PyValue> {
    let fields = ownership_object(raw, &["evidence_binding", "observed_at", "subject"])?;
    let evidence_binding = lookup(&fields, "evidence_binding").clone();
    if !matches!(evidence_binding, PyValue::Null) && !hex64(&evidence_binding) {
        return Err(invalid("invalid evidence binding"));
    }
    let stamp = timestamp(lookup(&fields, "observed_at"));
    let parsed_subject = subject(lookup(&fields, "subject"))?;
    let Some(stamp) = stamp else {
        return Err(invalid("invalid current comparison timestamp"));
    };
    if !is_admin {
        ownership::enrolled(c, actor_id)?;
    }
    let now = utc_now(clock);
    let snap = verification::snapshot(c, work_id, &now)?;
    let (latest_id, latest) = verification::latest(c, work_id)?;
    let recorded_binding = verification::digest(&PyValue::Array(vec![
        PyValue::s(&snap.state),
        latest_id.clone(),
        latest.get("fingerprint").cloned().unwrap_or(PyValue::Null),
    ]));
    let valid = snap.active
        && !matches!(snap.binding.get("link"), None | Some(PyValue::Null))
        && latest.get("state").and_then(py_text) == Some(snap.state.as_str())
        && verification::is_none(latest.get("waiting_reason"))
        && latest.get("checks").is_some_and(PyValue::truthy)
        && verification::fresh(latest.get("observed_at"), &now)
        && verification::fresh(Some(&PyValue::Str(stamp.clone())), &now)
        && matches!(&evidence_binding, PyValue::Str(text) if *text == recorded_binding)
        && !matches!(parsed_subject, PyValue::Null)
        && !matches!(
            parsed_subject.get("predecessors"),
            None | Some(PyValue::Null)
        )
        && latest
            .get("subject")
            .is_some_and(|latest_subject| py_equal(&parsed_subject, latest_subject));
    if valid {
        assert_subject(&parsed_subject, &snap.binding)?;
    }
    let checks = if valid {
        latest
            .get("checks")
            .cloned()
            .unwrap_or(PyValue::Array(Vec::new()))
    } else {
        PyValue::Array(Vec::new())
    };
    Ok(py_object(vec![
        ("state", PyValue::s(if valid { "green" } else { "waiting" })),
        (
            "waiting_reason",
            if valid {
                PyValue::Null
            } else {
                PyValue::s("current-comparison-mismatch")
            },
        ),
        (
            "subject",
            if valid { parsed_subject } else { PyValue::Null },
        ),
        ("checks", checks),
        ("observed_at", PyValue::Str(stamp)),
    ]))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn accept_required_checks(
    tx: &dyn WriteTx,
    _seeds: &dyn Seeds,
    work_id: &str,
    raw: &PyValue,
    headers: &RequestHeaders,
    actor_id: &str,
    is_admin: bool,
    is_operator: bool,
    clock: Option<&str>,
) -> TResult<(u16, PyValue)> {
    if !(is_admin || is_operator) {
        return Err(WErr::forbidden("operator token required", "forbidden").into());
    }
    let Some(raw_key) = headers
        .idempotency_key
        .as_deref()
        .filter(|key| !key.is_empty())
    else {
        return Err(WErr::new("idempotency-key-required", "Idempotency-Key is required").into());
    };
    let key = reference(&PyValue::s(raw_key))?;
    let body = parse_observation(raw)?;
    let principal = if is_admin { "admin" } else { "operator" };
    let event_id = format!(
        "checks-{}",
        verification::digest(&PyValue::Array(vec![
            PyValue::s(principal),
            PyValue::s(actor_id),
            PyValue::s(&key),
        ]))
    );
    let fingerprint = verification::digest(&body);
    if !is_admin {
        write::enrolled_tx(tx, actor_id)?;
    }
    let now = utc_now(clock);
    let snap = snapshot_tx(tx, work_id, &now)?;
    let replay = query_rows_tx(
        tx,
        "SELECT detail_json FROM work_events WHERE work_id=? AND event_id=? AND event_type=?",
        &[
            Sql::Text(work_id.to_string()),
            Sql::Text(event_id.clone()),
            Sql::Text(EVENT_CHECKS.to_string()),
        ],
    )?;
    if let Some(row) = replay.first() {
        let detail = parse_stored(&py_str(&row[0]))?;
        if detail.get("fingerprint").and_then(py_text) != Some(fingerprint.as_str()) {
            return Err(WErr::new(
                "idempotency-conflict",
                "observation key conflicts with recorded request",
            )
            .into());
        }
        let snap2 = snapshot_tx(tx, work_id, &now)?;
        let (latest_id2, latest2) = latest_tx(tx, work_id)?;
        return Ok((
            200,
            verification::view_value(&snap2, &latest_id2, &latest2, &now),
        ));
    }
    let (latest_id, _) = latest_tx(tx, work_id)?;
    let expected_binding =
        verification::digest(&PyValue::Array(vec![PyValue::s(&snap.state), latest_id]));
    let link_none = matches!(snap.binding.get("link"), None | Some(PyValue::Null));
    let binding_matches = body.get("binding").and_then(py_text) == Some(expected_binding.as_str());
    if !snap.active
        || link_none
        || !binding_matches
        || !verification::fresh(body.get("observed_at"), &now)
    {
        return Err(WErr::new("version-conflict", "check observation binding is stale").into());
    }
    assert_subject(body.get("subject").unwrap_or(&PyValue::Null), &snap.binding)?;
    let count_rows = query_rows_tx(
        tx,
        "SELECT COUNT(*) FROM work_events WHERE work_id=? AND event_type=?",
        &[
            Sql::Text(work_id.to_string()),
            Sql::Text(EVENT_CHECKS.to_string()),
        ],
    )?;
    let count = count_rows
        .first()
        .and_then(|row| row.first())
        .and_then(py_int)
        .unwrap_or(0);
    if count >= MAX_EVENTS {
        return Err(WErr::new(
            "ownership-capacity-exhausted",
            "check observation capacity exhausted",
        )
        .into());
    }
    let mut detail_fields = body.as_object().unwrap_or(&[]).to_vec();
    detail_fields.push(("state".into(), PyValue::s(&snap.state)));
    detail_fields.push(("fingerprint".into(), PyValue::s(&fingerprint)));
    detail_fields.push((
        "item_version".into(),
        snap.binding
            .get("version")
            .cloned()
            .unwrap_or(PyValue::Null),
    ));
    detail_fields.push((
        "ownership_revision".into(),
        snap.binding
            .get("ownership_revision")
            .cloned()
            .unwrap_or(PyValue::Null),
    ));
    detail_fields.push((
        "ownership_generation".into(),
        snap.binding
            .get("ownership_generation")
            .cloned()
            .unwrap_or(PyValue::Null),
    ));
    let detail_json = PyValue::Object(detail_fields).to_json();
    let observed_at = body.get("observed_at").cloned().unwrap_or(PyValue::Null);
    let node_id = if is_admin { None } else { Some(actor_id) };
    tx.execute(
        "INSERT INTO work_events (work_id, event_id, event_type, actor_type, actor_id, node_id, detail_json, occurred_at, received_at, seq) VALUES (?, ?, ?, 'operator', ?, ?, ?, ?, ?, (SELECT COALESCE(MAX(seq), 0) + 1 FROM work_events))",
        &[
            Sql::Text(work_id.to_string()),
            Sql::Text(event_id),
            Sql::Text(EVENT_CHECKS.to_string()),
            Sql::Text(actor_id.to_string()),
            write::opt_sql(node_id),
            Sql::Text(detail_json),
            Sql::Text(py_str(&observed_at)),
            Sql::Text(now.clone()),
        ],
    )?;
    let snap2 = snapshot_tx(tx, work_id, &now)?;
    let (latest_id2, latest2) = latest_tx(tx, work_id)?;
    Ok((
        200,
        verification::view_value(&snap2, &latest_id2, &latest2, &now),
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn accept_merge_completion(
    tx: &dyn WriteTx,
    seeds: &dyn Seeds,
    work_id: &str,
    raw: &PyValue,
    headers: &RequestHeaders,
    actor_id: &str,
    is_admin: bool,
    is_operator: bool,
    clock: Option<&str>,
) -> TResult<(u16, PyValue)> {
    if !(is_admin || is_operator) {
        return Err(WErr::forbidden("operator token required", "forbidden").into());
    }
    let key_value = headers
        .idempotency_key
        .as_deref()
        .filter(|key| !key.is_empty())
        .map_or(PyValue::Null, PyValue::s);
    let key = reference(&key_value)?;
    let body = parse_merge_observation(raw)?;
    let principal = if is_admin { "admin" } else { "operator" };
    let event_id = format!(
        "merge-{}",
        verification::digest(&PyValue::Array(vec![
            PyValue::s(principal),
            PyValue::s(actor_id),
            PyValue::s(&key),
        ]))
    );
    let fingerprint = verification::digest(&body);
    if !is_admin {
        write::enrolled_tx(tx, actor_id)?;
    }
    let replay = query_rows_tx(
        tx,
        "SELECT detail_json FROM work_events WHERE work_id=? AND event_id=? AND event_type=?",
        &[
            Sql::Text(work_id.to_string()),
            Sql::Text(event_id.clone()),
            Sql::Text(EVENT_MERGE.to_string()),
        ],
    )?;
    if let Some(row) = replay.first() {
        let detail = parse_stored(&py_str(&row[0]))?;
        if detail.get("fingerprint").and_then(py_text) != Some(fingerprint.as_str()) {
            return Err(WErr::new(
                "idempotency-conflict",
                "merge key conflicts with recorded request",
            )
            .into());
        }
        let item = write::loaded_item(tx, work_id)?;
        return Ok((200, py_object(vec![("item", item)])));
    }
    let now = utc_now(clock);
    let snap = snapshot_tx(tx, work_id, &now)?;
    let (latest_id, latest) = latest_tx(tx, work_id)?;
    let expected = verification::digest(&PyValue::Array(vec![
        PyValue::s(&snap.state),
        latest_id,
        latest.get("fingerprint").cloned().unwrap_or(PyValue::Null),
    ]));
    let reason = body.get("waiting_reason").cloned().unwrap_or(PyValue::Null);
    if let PyValue::Str(reason_text) = &reason {
        return Err(WErr::new("version-conflict", reason_text.clone()).into());
    }
    let binding_matches = body.get("binding").and_then(py_text) == Some(expected.as_str());
    if !verification::checks_current(snap.active, &latest, &snap.state, &now)
        || !binding_matches
        || !verification::fresh(body.get("observed_at"), &now)
    {
        return Err(WErr::new("version-conflict", "merge observation binding is stale").into());
    }
    let subject_value = latest.get("subject").cloned().unwrap_or(PyValue::Null);
    let merge = body.get("merge").cloned().unwrap_or(PyValue::Null);
    assert_subject(&subject_value, &snap.binding)?;
    let base = subject_value
        .get("target_base_sha")
        .cloned()
        .unwrap_or(PyValue::Null);
    let head = subject_value
        .get("head_sha")
        .cloned()
        .unwrap_or(PyValue::Null);
    let merge_subject = PyValue::Object(
        SUBJECT_FIELDS
            .iter()
            .map(|field| {
                (
                    (*field).to_string(),
                    merge.get(field).cloned().unwrap_or(PyValue::Null),
                )
            })
            .collect(),
    );
    let subject_ok = py_equal(&merge_subject, &subject_value);
    let parents = merge.get("parents").cloned().unwrap_or(PyValue::Null);
    let parents_ok = py_equal(&parents, &PyValue::Array(vec![base.clone()]))
        || py_equal(&parents, &PyValue::Array(vec![base.clone(), head.clone()]));
    let tree_ok = py_equal(
        merge.get("merge_tree_sha").unwrap_or(&PyValue::Null),
        subject_value
            .get("pr_head_tree_sha")
            .unwrap_or(&PyValue::Null),
    );
    let merge_sha = merge.get("merge_sha").cloned().unwrap_or(PyValue::Null);
    let mut overlap = py_equal(&merge_sha, &base) || py_equal(&merge_sha, &head);
    if let Some(checks) = latest.get("checks").and_then(PyValue::as_array) {
        for row in checks {
            if let Some(actions_commit_sha) = row.get("actions_commit_sha") {
                if py_equal(&merge_sha, actions_commit_sha) {
                    overlap = true;
                }
            }
        }
    }
    if !subject_ok || !parents_ok || !tree_ok || overlap {
        return Err(WErr::new(
            "version-conflict",
            "merge differs from required-check subject",
        )
        .into());
    }
    if let Some(predecessors) = subject_value
        .get("predecessors")
        .and_then(PyValue::as_array)
    {
        for predecessor in predecessors {
            let Some(identifier) = predecessor.get("work_id").and_then(py_text) else {
                continue;
            };
            let item = write::loaded_item(tx, identifier)?;
            let status = item.get("status").and_then(py_text).unwrap_or("");
            if !TERMINAL_STATUSES.contains(&status) {
                return Err(WErr::new("open-blockers", "merge dependency is not terminal").into());
            }
        }
    }
    let current = write::loaded_item(tx, work_id)?;
    let current_status = current.get("status").and_then(py_text).unwrap_or("");
    let current_status = current_status.to_string();
    let Some(path) = write::completion_path(&current_status) else {
        return Err(WErr::new("invalid-transition", "item cannot be completed").into());
    };
    let merge_sha_text = merge_sha.as_str().unwrap_or("").to_string();
    let refs = [format!("github-merge-{merge_sha_text}")];
    let current_version = current.get("version").and_then(py_int).unwrap_or(0);
    let node_id = if is_admin { None } else { Some(actor_id) };
    for (version, step) in (current_version..).zip(path.iter()) {
        write::transition_locked_tx(
            tx, seeds, work_id, step, version, "operator", actor_id, node_id, &now,
        )?;
    }
    let last = path.last().map(String::as_str).unwrap_or("");
    let completion_detail = py_object(vec![
        (
            "path",
            PyValue::Array(path.iter().map(|step| PyValue::s(step)).collect()),
        ),
        (
            "evidence_refs",
            PyValue::Array(refs.iter().map(|item| PyValue::s(item)).collect()),
        ),
    ]);
    write::append_event(
        tx,
        seeds,
        work_id,
        "completion-recorded",
        Some(&current_status),
        Some(last),
        "operator",
        actor_id,
        node_id,
        &now,
        &completion_detail,
    )?;
    let merge_detail = py_object(vec![
        ("fingerprint", PyValue::s(&fingerprint)),
        ("merge", merge),
    ]);
    let observed_at = body.get("observed_at").cloned().unwrap_or(PyValue::Null);
    tx.execute(
        "INSERT INTO work_events (work_id, event_id, event_type, from_status, to_status, actor_type, actor_id, node_id, run_id, detail_json, occurred_at, received_at, seq) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT COALESCE(MAX(seq), 0) + 1 FROM work_events))",
        &[
            Sql::Text(work_id.to_string()),
            Sql::Text(event_id),
            Sql::Text(EVENT_MERGE.to_string()),
            Sql::Text(current_status),
            Sql::Text(last.to_string()),
            Sql::Text("operator".into()),
            Sql::Text(actor_id.to_string()),
            write::opt_sql(node_id),
            Sql::Null,
            Sql::Text(merge_detail.to_json()),
            Sql::Text(py_str(&observed_at)),
            Sql::Text(now.clone()),
        ],
    )?;
    let item = write::loaded_item(tx, work_id)?;
    Ok((200, py_object(vec![("item", item)])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(raw: &str) -> PyValue {
        crate::policy_write::parse_body(raw.as_bytes()).unwrap()
    }

    fn error(result: WResult<PyValue>) -> WErr {
        result.expect_err("expected domain refusal")
    }

    trait TestMut {
        fn set_path(&mut self, keys: &[&str], value: PyValue);
    }

    impl TestMut for PyValue {
        fn set_path(&mut self, keys: &[&str], value: PyValue) {
            let (head, rest) = keys.split_first().unwrap();
            let PyValue::Object(fields) = self else {
                panic!("not an object");
            };
            let field = fields
                .iter_mut()
                .find(|(key, _)| key == head)
                .expect("missing field");
            if rest.is_empty() {
                field.1 = value;
            } else {
                field.1.set_path(rest, value);
            }
        }
    }

    fn object_field<'a>(value: &'a mut PyValue, key: &str) -> &'a mut PyValue {
        let PyValue::Object(fields) = value else {
            panic!("not an object");
        };
        &mut fields
            .iter_mut()
            .find(|(name, _)| name == key)
            .expect("missing field")
            .1
    }

    fn valid_observation() -> String {
        let subject = r#"{"repository":"owner/repo","pr_number":1,"target_branch":"main","target_base_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","head_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","pr_head_tree_sha":"cccccccccccccccccccccccccccccccccccccccc","predecessors":[{"work_id":"wl-0","repository":"owner/repo","pr_number":2,"merge_sha":"dddddddddddddddddddddddddddddddddddddddd"}]}"#;
        let proof = r#"{"app_id":1,"workflow_id":2,"check_run_id":3,"run_id":4,"run_attempt":1,"job_id":5,"context":"ci","workflow_path":".github/workflows/ci.yml","workflow_blob":"1111111111111111111111111111111111111111","actions_commit_sha":"2222222222222222222222222222222222222222","actions_tree_sha":"3333333333333333333333333333333333333333"}"#;
        format!(
            r#"{{"binding":"{}","observed_at":"2026-01-01T02:30:00.5+02:30","subject":{},"checks":[{}],"waiting_reason":null}}"#,
            "a".repeat(64),
            subject,
            proof
        )
    }

    #[test]
    fn timestamp_normalizes_and_rejects_like_python() {
        assert_eq!(
            timestamp(&PyValue::s("2026-01-01T00:00:00Z")).as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
        assert_eq!(
            timestamp(&PyValue::s("2026-01-01T00:00:00+00:00")).as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
        assert_eq!(
            timestamp(&PyValue::s("2026-01-01T02:30:00+02:30")).as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
        assert_eq!(
            timestamp(&PyValue::s("2026-01-01T00:00:00.120000Z")).as_deref(),
            Some("2026-01-01T00:00:00.120000Z")
        );
        assert_eq!(
            timestamp(&PyValue::s("2026-01-01T00:00:00.1Z")).as_deref(),
            Some("2026-01-01T00:00:00.100000Z")
        );
        assert_eq!(
            timestamp(&PyValue::s("2026-01-01T00:00:00.123456+05:00")).as_deref(),
            Some("2025-12-31T19:00:00.123456Z")
        );
        for bad in [
            "",
            "2026-01-01T00:00:00",
            "2026-01-01T00:00:00z",
            "2026-01-01t00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01T00:00:00+24:00",
            "2026-01-01T00:00:00.1234567Z",
            "2026-01-01T00:00:00.000000+24:00",
            "0001-01-01T00:00:00+01:00",
            "9999-12-31T23:59:59-01:00",
            "٢٠٢٦-01-01T00:00:00Z",
        ] {
            assert_eq!(timestamp(&PyValue::s(bad)), None, "{bad}");
        }
        assert_eq!(timestamp(&PyValue::Int(1)), None);
        assert_eq!(
            timestamp(&PyValue::s(&format!("{}Z", "x".repeat(64)))),
            None
        );
    }

    #[test]
    fn py_equal_compares_objects_and_big_integers_exactly() {
        let left = body(r#"{"b": 1, "a": 2, "big": 9007199254740992}"#);
        let right = body(r#"{"a": 2, "big": 9007199254740992, "b": true}"#);
        assert!(py_equal(&left, &right));
        let different = body(r#"{"a": 2, "big": 9007199254740993, "b": 1}"#);
        assert!(!py_equal(&left, &different));
        assert!(!py_equal(&body("[]"), &body("{}")));
    }

    #[test]
    fn observation_validation_normalizes_and_refuses_in_order() {
        let parsed = parse_observation(&body(&valid_observation())).unwrap();
        assert_eq!(
            parsed.get("observed_at").and_then(py_text),
            Some("2026-01-01T00:00:00.500000Z")
        );
        assert_eq!(
            parsed
                .get("subject")
                .and_then(|subject| subject.get("repository"))
                .and_then(py_text),
            Some("owner/repo")
        );

        let missing = error(parse_observation(&body("{}")));
        assert_eq!(missing.code, "field-bound");
        assert_eq!(missing.message, "required ownership field is missing");
        let unknown = error(parse_observation(&body(r#"{"x":1}"#)));
        assert_eq!(unknown.code, "unknown-field");
        assert_eq!(unknown.message, "unknown ownership field");
        let mut bad = body(&valid_observation());
        bad.set("binding", PyValue::s(&"A".repeat(64)));
        let invalid_binding = error(parse_observation(&bad));
        assert_eq!(invalid_binding.message, "invalid observation binding");
        let mut bad_timestamp = body(&valid_observation());
        bad_timestamp.set("observed_at", PyValue::s("2026-01-01T00:00:00z"));
        let invalid_stamp = error(parse_observation(&bad_timestamp));
        assert_eq!(invalid_stamp.message, "invalid observation timestamp");
        let mut bad_branch = body(&valid_observation());
        bad_branch.set_path(&["subject", "target_branch"], PyValue::s("bad branch"));
        let invalid_branch = error(parse_observation(&bad_branch));
        assert_eq!(invalid_branch.message, "invalid target branch");
        let mut duplicate = body(&valid_observation());
        if let PyValue::Array(checks) = object_field(&mut duplicate, "checks") {
            let copy = checks[0].clone();
            checks.push(copy);
        }
        let duplicate_error = error(parse_observation(&duplicate));
        assert_eq!(
            duplicate_error.message,
            "duplicate required check provenance"
        );
        let waiting = body(
            r#"{"binding":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observed_at":"2026-01-01T00:00:00Z","subject":null,"checks":[],"waiting_reason":"candidate-changed"}"#,
        );
        assert_eq!(
            parse_observation(&waiting)
                .unwrap()
                .get("waiting_reason")
                .and_then(py_text),
            Some("candidate-changed")
        );
        let mut invalid_waiting = waiting.clone();
        invalid_waiting.set("waiting_reason", PyValue::s("merge-unavailable"));
        assert_eq!(
            error(parse_observation(&invalid_waiting)).message,
            "invalid waiting observation"
        );
        let mut complete_without_subject = waiting.clone();
        complete_without_subject.set("waiting_reason", PyValue::Null);
        assert_eq!(
            error(parse_observation(&complete_without_subject)).message,
            "complete observation requires candidate and check provenance"
        );
        let mut check_identity = body(&valid_observation());
        check_identity.set_path(
            &["checks"],
            PyValue::Array(vec![PyValue::Object(vec![
                ("app_id".into(), PyValue::Bool(true)),
                ("workflow_id".into(), PyValue::Int(2)),
                ("check_run_id".into(), PyValue::Int(3)),
                ("run_id".into(), PyValue::Int(4)),
                ("run_attempt".into(), PyValue::Int(1)),
                ("job_id".into(), PyValue::Int(5)),
                ("context".into(), PyValue::s("ci")),
                (
                    "workflow_path".into(),
                    PyValue::s(".github/workflows/ci.yml"),
                ),
                ("workflow_blob".into(), PyValue::s(&"1".repeat(40))),
                ("actions_commit_sha".into(), PyValue::s(&"2".repeat(40))),
                ("actions_tree_sha".into(), PyValue::s(&"3".repeat(40))),
            ])]),
        );
        assert_eq!(
            error(parse_observation(&check_identity)).message,
            "invalid check provenance identity"
        );
    }

    #[test]
    fn merge_validation_normalizes_and_bounds() {
        let raw = r#"{
            "binding":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "observed_at":"2026-01-01T00:00:00Z",
            "merge":{
                "repository":"owner/repo","pr_number":1,"target_branch":"main",
                "target_base_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "head_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "pr_head_tree_sha":"cccccccccccccccccccccccccccccccccccccccc",
                "predecessors":[],
                "merge_sha":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                "merge_tree_sha":"cccccccccccccccccccccccccccccccccccccccc",
                "merged_at":"2026-01-01T02:30:00+02:30",
                "target_tip_sha":"ffffffffffffffffffffffffffffffffffffffff",
                "parents":["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
            },
            "waiting_reason":null
        }"#;
        let parsed = parse_merge_observation(&body(raw)).unwrap();
        assert_eq!(
            parsed
                .get("merge")
                .and_then(|merge| merge.get("merged_at"))
                .and_then(py_text),
            Some("2026-01-01T00:00:00Z")
        );
        let waiting = body(
            r#"{"binding":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","observed_at":"2026-01-01T00:00:00Z","merge":null,"waiting_reason":"merge-unavailable"}"#,
        );
        assert_eq!(
            parse_merge_observation(&waiting)
                .unwrap()
                .get("waiting_reason")
                .and_then(py_text),
            Some("merge-unavailable")
        );
        let mut invalid_reason = waiting.clone();
        invalid_reason.set("waiting_reason", PyValue::s("check-unproven"));
        assert_eq!(
            error(parse_merge_observation(&invalid_reason)).message,
            "invalid waiting merge observation"
        );
        let mut empty_parents = body(raw);
        empty_parents.set_path(&["merge", "parents"], PyValue::Array(Vec::new()));
        assert_eq!(
            error(parse_merge_observation(&empty_parents)).message,
            "merge commit requires one or two parents"
        );
        let mut bad_time = body(raw);
        bad_time.set_path(&["merge", "merged_at"], PyValue::s("2026-01-01T00:00:00"));
        assert_eq!(
            error(parse_merge_observation(&bad_time)).message,
            "invalid GitHub merge timestamp"
        );
        let mut bad_sha = body(raw);
        bad_sha.set_path(&["merge", "merge_sha"], PyValue::s(&"E".repeat(40)));
        assert_eq!(
            error(parse_merge_observation(&bad_sha)).message,
            "source_revision must be a lowercase 40-character hex revision"
        );
    }
}
