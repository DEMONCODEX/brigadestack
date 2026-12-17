//! Bounded path admission for ownership checkpoints, matching
//! `worklore_scope.admit_checkpoint`.

use super::campaigns;
use super::{WErr, WResult, parse_stored, py_str, py_text};
use crate::policy::PyValue;
use crate::writer::WriteTx;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use rusqlite::types::Value as Sql;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

const MAX_SCOPE_SNAPSHOTS: usize = 1024;
const MAX_SCOPE_CONFLICTS: usize = 8;
const MAX_SCOPE_CONFLICT_BYTES: usize = 7168;
const OWNERSHIP_EVENT_MAX_BYTES: usize = 65536;
const NODE_ID_MAX: usize = 128;
const SCOPE_MAX_ITEMS: usize = 32;
const SCOPE_PATH_MAX: usize = 256;
const REPO_IDENTITY_MAX: usize = 255;
const ACTION_MAX: usize = 128;

const RESOLUTIONS: [(&str, &str); 3] = [
    ("path-scope-conflict", "replace-scope-or-release-holder"),
    (
        "path-scope-capacity-exhausted",
        "reduce-snapshot-set-or-retry-after-scope-review",
    ),
    ("path-scope-unavailable", "review-stored-scope-declarations"),
];
const MESSAGES: [(&str, &str); 3] = [
    (
        "path-scope-conflict",
        "checkpoint paths overlap a reserved declaration. Ownership unchanged.",
    ),
    (
        "path-scope-capacity-exhausted",
        "checkpoint admission exceeds snapshot scan bound. Ownership unchanged.",
    ),
    (
        "path-scope-unavailable",
        "stored scope cannot be safely assessed. Ownership unchanged.",
    ),
];

fn scope_error(code: &'static str, conflicts: Option<Vec<PyValue>>, truncated: bool) -> WErr {
    let resolution = RESOLUTIONS
        .iter()
        .find(|(name, _)| *name == code)
        .map(|(_, value)| *value)
        .unwrap_or("");
    let message = MESSAGES
        .iter()
        .find(|(name, _)| *name == code)
        .map(|(_, value)| *value)
        .unwrap_or("");
    let mut details = vec![("resolution".to_string(), PyValue::s(resolution))];
    if let Some(conflicts) = conflicts {
        details.push(("conflicts".to_string(), PyValue::Array(conflicts)));
        details.push(("truncated".to_string(), PyValue::Bool(truncated)));
    }
    WErr::new(code, message).with_details(details)
}

const OWNERSHIP_BINDS: [&str; 9] = [
    "ownership-offered",
    "ownership-offer-withdrawn",
    "ownership-accepted",
    "ownership-taken",
    "ownership-checkpoint",
    "ownership-reported",
    "ownership-handoff-offered",
    "ownership-released",
    "ownership-recovered",
];
const EXTERNAL_NAMESPACE_PREDICATE: &str = "CASE typeof(event_type)\n WHEN 'text' THEN substr(event_type,1,19) COLLATE BINARY = 'external-ownership-'\n WHEN 'blob' THEN substr(event_type,1,19) = X'65787465726e616c2d6f776e6572736869702d'\n ELSE 0\nEND";
const OWNERSHIP_PREDICATE: &str = "(event_type IN (?,?,?,?,?,?,?,?,?) OR (CASE typeof(event_type)\n WHEN 'text' THEN substr(event_type,1,19) COLLATE BINARY = 'external-ownership-'\n WHEN 'blob' THEN substr(event_type,1,19) = X'65787465726e616c2d6f776e6572736869702d'\n ELSE 0\nEND))";
const RETAINING: [&str; 5] = [
    "ownership-accepted",
    "ownership-taken",
    "ownership-checkpoint",
    "ownership-reported",
    "ownership-handoff-offered",
];
const LEGACY_ACTIONS: [(&str, &str); 5] = [
    ("ownership-accepted", "accept"),
    ("ownership-taken", "take"),
    ("ownership-checkpoint", "checkpoint"),
    ("ownership-reported", "report"),
    ("ownership-handoff-offered", "handoff"),
];

fn raw_query(tx: &dyn WriteTx, sql: &str, params: &[Sql]) -> rusqlite::Result<Vec<Vec<Sql>>> {
    tx.query(sql, params)
}

fn rows_query(tx: &dyn WriteTx, work_id: &str) -> rusqlite::Result<Vec<Vec<Sql>>> {
    let ending = "CASE WHEN json_valid(e.detail_json) THEN \
         CASE WHEN json_type(e.detail_json)='object' THEN \
         CASE WHEN json_type(e.detail_json,'$.external_ownership_version')='integer' \
         AND json_extract(e.detail_json,'$.external_ownership_version')=1 THEN \
         CASE WHEN json_type(e.detail_json,'$.action')='text' THEN \
         CASE WHEN (e.event_type='external-ownership-released' AND json_extract(e.detail_json,'$.action')='release') \
         OR (e.event_type='external-ownership-expired' AND json_extract(e.detail_json,'$.action')='expire') \
         OR (e.event_type='external-ownership-withdrawn' AND json_extract(e.detail_json,'$.action')='withdraw') \
         THEN 1 ELSE 0 END ELSE 0 END ELSE 0 END ELSE 0 END ELSE 0 END";
    let sql = format!(
        "SELECT e.work_id,substr(e.event_type,1,129),substr(e.node_id,1,?),\
         substr(CAST(e.detail_json AS BLOB),1,?),substr(e.actor_type,1,16),substr(e.actor_id,1,129),e.seq \
         FROM work_events e JOIN (SELECT work_id,COALESCE(MAX(CASE WHEN \
         {EXTERNAL_NAMESPACE_PREDICATE} THEN seq END),MAX(seq)) AS seq FROM work_events WHERE work_id!=? AND \
         {OWNERSHIP_PREDICATE} GROUP BY work_id) latest ON e.work_id=latest.work_id AND e.seq=latest.seq \
         WHERE (e.event_type IN ({},{},{},{},{}) OR \
         (({EXTERNAL_NAMESPACE_PREDICATE}) AND ({ending})=0)) \
         ORDER BY e.work_id LIMIT ?",
        "?", "?", "?", "?", "?"
    );
    let mut params: Vec<Sql> = Vec::new();
    params.push(Sql::Integer((NODE_ID_MAX + 1) as i64));
    params.push(Sql::Integer((OWNERSHIP_EVENT_MAX_BYTES + 1) as i64));
    params.push(Sql::Text(work_id.to_string()));
    for bind in OWNERSHIP_BINDS {
        params.push(Sql::Text(bind.to_string()));
    }
    for bind in RETAINING {
        params.push(Sql::Text(bind.to_string()));
    }
    params.push(Sql::Integer((MAX_SCOPE_SNAPSHOTS + 1) as i64));
    raw_query(tx, &sql, &params)
}

/// `worklore_ownership._EXTERNAL_HISTORY_SQL` presence check.
pub(super) fn external_history_exists(tx: &dyn WriteTx, work_id: &str) -> WResult<bool> {
    let rows = tx.query(
        "SELECT 1 FROM work_events WHERE work_id=? AND typeof(event_type)='text' \
         AND event_type COLLATE BINARY >= 'external-ownership-' \
         AND event_type COLLATE BINARY < 'external-ownership.' \
         UNION ALL SELECT 1 FROM work_events WHERE work_id=? AND typeof(event_type)='blob' \
         AND event_type >= X'65787465726e616c2d6f776e6572736869702d' \
         AND event_type < X'65787465726e616c2d6f776e6572736869702e' LIMIT 1",
        &[
            Sql::Text(work_id.to_string()),
            Sql::Text(work_id.to_string()),
        ],
    )?;
    Ok(!rows.is_empty())
}

fn text_column(value: &Sql) -> Option<String> {
    match value {
        Sql::Text(text) => Some(text.clone()),
        _ => None,
    }
}

fn blob_bytes(value: &Sql) -> Option<Vec<u8>> {
    match value {
        Sql::Blob(bytes) => Some(bytes.clone()),
        Sql::Text(text) => Some(text.as_bytes().to_vec()),
        _ => None,
    }
}

struct Reservation {
    work_id: String,
    owner_node: Option<String>,
    owner_principal: Option<PyValue>,
    digest: Option<String>,
    repo: String,
    paths: Vec<String>,
}

fn digest_ok(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn path_valid(raw: &PyValue, field: &str, maximum: usize) -> Option<String> {
    let text = campaigns::ownership_text(raw, field, maximum).ok()?;
    if text
        .chars()
        .any(|ch| matches!(ch, '\\' | ':' | '*' | '?' | '[' | ']'))
        || text.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return None;
    }
    Some(text)
}

fn repo_valid(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= REPO_IDENTITY_MAX
        && text.split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        })
}

fn string_array(value: Option<&PyValue>, maximum: usize) -> Option<Vec<&PyValue>> {
    let PyValue::Array(items) = value? else {
        return None;
    };
    if items.len() > maximum {
        return None;
    }
    Some(items.iter().collect())
}

fn legacy_reservation(
    identifier: String,
    event_type: &str,
    principal: &Sql,
    raw: &[u8],
    repo_identity: &str,
) -> Option<Reservation> {
    if raw.len() > OWNERSHIP_EVENT_MAX_BYTES {
        return None;
    }
    let action = LEGACY_ACTIONS
        .iter()
        .find(|(name, _)| *name == event_type)
        .map(|(_, action)| *action)?;
    let raw_text = std::str::from_utf8(raw).ok()?;
    let detail = parse_stored(raw_text).ok()?;
    let snapshot = detail.get("ownership")?;
    let detail_action = detail.get("action")?;
    let action_text = campaigns::ownership_text(detail_action, "action", ACTION_MAX).ok()?;
    if action_text != action {
        return None;
    }
    let expected_state = if action == "handoff" {
        "handoff-pending"
    } else {
        "owned"
    };
    if snapshot.get("state").and_then(py_text) != Some(expected_state) {
        return None;
    }
    let owner = campaigns::ownership_node(snapshot.get("owner_node")?).ok()?;
    let principal_text = text_column(principal)?;
    let principal_node = campaigns::ownership_node(&PyValue::s(&principal_text)).ok()?;
    if owner != principal_node {
        return None;
    }
    let digest = snapshot.get("holder_hash").and_then(py_text)?;
    if !digest_ok(digest) {
        return None;
    }
    let raw_paths = string_array(snapshot.get("write_scope"), SCOPE_MAX_ITEMS)?;
    let mut repo = String::new();
    let mut paths = Vec::new();
    if !raw_paths.is_empty() {
        let repo_value = snapshot.get("repo_identity")?;
        repo = path_valid(repo_value, "repo_identity", REPO_IDENTITY_MAX)?;
        if !repo_valid(&repo) {
            return None;
        }
        if repo.eq_ignore_ascii_case(repo_identity) {
            for path in &raw_paths {
                paths.push(path_valid(path, "write_scope", SCOPE_PATH_MAX)?);
            }
        }
    }
    // `_reference(work_id)`: work ids are references.
    let work_id_ref = campaigns::ownership_reference(&PyValue::s(&identifier)).ok()?;
    if work_id_ref != identifier {
        return None;
    }
    Some(Reservation {
        work_id: identifier,
        owner_node: Some(owner),
        owner_principal: None,
        digest: Some(digest.to_string()),
        repo,
        paths,
    })
}

const EXTERNAL_EVENT_ACTIONS: [(&str, &str); 7] = [
    ("admit", "external-ownership-admitted"),
    ("register", "external-ownership-registered"),
    ("renew", "external-ownership-renewed"),
    ("report", "external-ownership-reported"),
    ("release", "external-ownership-released"),
    ("expire", "external-ownership-expired"),
    ("withdraw", "external-ownership-withdrawn"),
];
const EXTERNAL_ACTIONS: [&str; 5] = ["register", "read", "renew", "release", "report"];

fn ext_integer(value: &PyValue, minimum: i64, maximum: i64) -> Option<i64> {
    match value {
        PyValue::Int(v) if *v >= minimum && *v <= maximum => Some(*v),
        PyValue::UInt(v) => {
            let parsed = i64::try_from(*v).ok()?;
            (parsed >= minimum && parsed <= maximum).then_some(parsed)
        }
        PyValue::BigInt(text) => {
            let parsed = text.parse::<i64>().ok()?;
            (parsed >= minimum && parsed <= maximum).then_some(parsed)
        }
        _ => None,
    }
}

fn ext_object<'a>(value: &'a PyValue, keys: &[&str]) -> Option<&'a [(String, PyValue)]> {
    let entries = value.as_object()?;
    if entries
        .iter()
        .any(|(name, _)| !keys.contains(&name.as_str()))
    {
        return None;
    }
    if entries.len() != keys.len()
        || keys
            .iter()
            .any(|key| !entries.iter().any(|(name, _)| name == key))
    {
        return None;
    }
    Some(entries)
}

fn ext_field<'a>(entries: &'a [(String, PyValue)], key: &str) -> Option<&'a PyValue> {
    entries
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn ext_reference(value: &PyValue) -> Option<String> {
    let text = campaigns::ownership_text(value, "reference", 128).ok()?;
    if text.is_empty()
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return None;
    }
    Some(text)
}

fn ext_node(value: &PyValue) -> Option<String> {
    let text = campaigns::ownership_node(value).ok()?;
    Some(text)
}

fn ext_text(value: &PyValue, field: &str, maximum: usize) -> Option<String> {
    campaigns::ownership_text(value, field, maximum).ok()
}

fn ext_path(value: &PyValue, field: &str, maximum: usize) -> Option<String> {
    let text = ext_text(value, field, maximum)?;
    if text
        .chars()
        .any(|ch| matches!(ch, '\\' | ':' | '*' | '?' | '[' | ']'))
        || text.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return None;
    }
    Some(text)
}

fn ext_repo(value: &PyValue) -> Option<String> {
    let text = ext_path(value, "repo_identity", REPO_IDENTITY_MAX)?;
    let parts = text.split('/').collect::<Vec<_>>();
    if parts.iter().any(|part| {
        part.is_empty()
            || !part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    }) {
        return None;
    }
    Some(text.to_lowercase())
}

fn ext_source_revision(value: &PyValue) -> Option<String> {
    let text = ext_text(value, "source_revision", 40)?;
    (text.len() == 40
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    .then_some(text)
}

fn ext_epoch(value: &PyValue) -> Option<String> {
    let PyValue::Str(text) = value else {
        return None;
    };
    if !(16..=128).contains(&text.len()) {
        return None;
    }
    if !text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return None;
    }
    Some(text.clone())
}

struct ExtAdmission {
    admission_ref: String,
    work_id: String,
    generation: i64,
    repo_identity: String,
    allowed_paths: Vec<String>,
    max_lease_seconds: i64,
}

fn parse_ext_admission(raw: &PyValue) -> Option<ExtAdmission> {
    let keys = [
        "protocol_version",
        "admission_ref",
        "work_id",
        "generation",
        "principal",
        "enrollment_id",
        "authorization_enrollment_epoch",
        "repo_identity",
        "allowed_paths",
        "max_lease_seconds",
        "actions",
        "authorization_ref",
        "approval_ref",
        "campaign_member",
    ];
    let entries = ext_object(raw, &keys)?;
    let protocol = ext_integer(ext_field(entries, "protocol_version")?, 1, 1)?;
    let _ = protocol;
    let admission_ref = ext_reference(ext_field(entries, "admission_ref")?)?;
    let work_id = ext_reference(ext_field(entries, "work_id")?)?;
    let generation = ext_integer(ext_field(entries, "generation")?, 0, 9_999_999_999)?;
    let principal = ext_object(ext_field(entries, "principal")?, &["kind", "id"])?;
    let kind = ext_field(principal, "kind")?.as_str()?;
    if kind == "agent" {
        let id = ext_text(ext_field(principal, "id")?, "principal", 69)?;
        let rest = id.strip_prefix("agent:")?;
        let bytes = rest.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 63
            || !bytes[0].is_ascii_lowercase()
            || !bytes.iter().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'_' | b'-')
            })
        {
            return None;
        }
    } else if kind == "node" {
        ext_node(ext_field(principal, "id")?)?;
    } else {
        return None;
    }
    if kind != "agent" {
        return None;
    }
    let enrollment_id = ext_reference(ext_field(entries, "enrollment_id")?)?;
    let _ = enrollment_id;
    let epoch = ext_epoch(ext_field(entries, "authorization_enrollment_epoch")?)?;
    let _ = epoch;
    let repo_identity = ext_repo(ext_field(entries, "repo_identity")?)?;
    let allowed_raw = ext_field(entries, "allowed_paths")?;
    let PyValue::Array(allowed_items) = allowed_raw else {
        return None;
    };
    if allowed_items.is_empty() || allowed_items.len() > SCOPE_MAX_ITEMS {
        return None;
    }
    let mut allowed_paths = Vec::new();
    for item in allowed_items {
        allowed_paths.push(ext_path(item, "write_scope", SCOPE_PATH_MAX)?);
    }
    allowed_paths.sort();
    if allowed_paths.iter().collect::<HashSet<_>>().len() != allowed_paths.len() {
        return None;
    }
    let max_lease_seconds = ext_integer(ext_field(entries, "max_lease_seconds")?, 60, 3600)?;
    let actions_value = ext_field(entries, "actions")?;
    let PyValue::Array(actions_items) = actions_value else {
        return None;
    };
    if actions_items.is_empty() || actions_items.len() > 5 {
        return None;
    }
    let mut actions = Vec::new();
    for action in actions_items {
        let text = action.as_str()?;
        if !EXTERNAL_ACTIONS.contains(&text) || actions.contains(&text.to_string()) {
            return None;
        }
        actions.push(text.to_string());
    }
    if !actions.iter().any(|action| action == "register") {
        return None;
    }
    let authorization_ref = ext_reference(ext_field(entries, "authorization_ref")?)?;
    let _ = authorization_ref;
    if !matches!(ext_field(entries, "approval_ref")?, PyValue::Null) {
        let _ = ext_reference(ext_field(entries, "approval_ref")?)?;
    }
    match ext_field(entries, "campaign_member")? {
        PyValue::Bool(false) => {}
        _ => return None,
    }
    Some(ExtAdmission {
        admission_ref,
        work_id,
        generation,
        repo_identity,
        allowed_paths,
        max_lease_seconds,
    })
}

struct ExtRegistration {
    admission_ref: String,
    work_id: String,
    generation: i64,
    repo_identity: String,
    write_scope: Vec<String>,
}

fn parse_ext_registration(raw: &PyValue) -> Option<ExtRegistration> {
    let keys = [
        "protocol_version",
        "admission_ref",
        "work_id",
        "generation",
        "provider",
        "task_id",
        "thread_id",
        "repo_identity",
        "write_scope",
        "source_revision",
    ];
    let entries = ext_object(raw, &keys)?;
    ext_integer(ext_field(entries, "protocol_version")?, 1, 1)?;
    let generation = ext_integer(ext_field(entries, "generation")?, 0, 9_999_999_999)?;
    let admission_ref = ext_reference(ext_field(entries, "admission_ref")?)?;
    let work_id = ext_reference(ext_field(entries, "work_id")?)?;
    for field in ["provider", "task_id", "thread_id"] {
        ext_text(ext_field(entries, field)?, "external_binding", 128)?;
    }
    let repo_identity = ext_repo(ext_field(entries, "repo_identity")?)?;
    let scope_value = ext_field(entries, "write_scope")?;
    let PyValue::Array(scope_items) = scope_value else {
        return None;
    };
    if scope_items.is_empty() || scope_items.len() > SCOPE_MAX_ITEMS {
        return None;
    }
    let mut write_scope = Vec::new();
    for item in scope_items {
        write_scope.push(ext_path(item, "write_scope", SCOPE_PATH_MAX)?);
    }
    let unique: HashSet<&String> = write_scope.iter().collect();
    if unique.len() != write_scope.len() {
        return None;
    }
    ext_source_revision(ext_field(entries, "source_revision")?)?;
    Some(ExtRegistration {
        admission_ref,
        work_id,
        generation,
        repo_identity,
        write_scope,
    })
}

fn validate_ext_binding(admission: &ExtAdmission, binding: &ExtRegistration) -> Option<()> {
    if binding.generation != admission.generation {
        return None;
    }
    if binding.admission_ref != admission.admission_ref
        || binding.work_id != admission.work_id
        || binding.repo_identity != admission.repo_identity
    {
        return None;
    }
    for path in &binding.write_scope {
        if !admission
            .allowed_paths
            .iter()
            .any(|root| path == root || path.starts_with(&format!("{root}/")))
        {
            return None;
        }
    }
    Some(())
}

fn parse_ext_report(raw: &PyValue, repo_identity: &str) -> Option<PyValue> {
    let keys = [
        "version",
        "branch",
        "head_commit",
        "issues",
        "pull_requests",
    ];
    let entries = ext_object(raw, &keys)?;
    ext_integer(ext_field(entries, "version")?, 1, 1)?;
    ext_text(ext_field(entries, "branch")?, "branch", 128)?;
    ext_source_revision(ext_field(entries, "head_commit")?)?;
    let mut total = 0usize;
    for name in ["issues", "pull_requests"] {
        let PyValue::Array(items) = ext_field(entries, name)? else {
            return None;
        };
        if items.len() > 20 {
            return None;
        }
        total += items.len();
        for item in items {
            let ref_entries = ext_object(item, &["repo_identity", "number"])?;
            let repo = ext_repo(ext_field(ref_entries, "repo_identity")?)?;
            if repo != repo_identity {
                return None;
            }
            ext_integer(ext_field(ref_entries, "number")?, 1, 9_999_999_999)?;
        }
    }
    if total > 20 || raw.to_json().len() > 8192 {
        return None;
    }
    Some(raw.clone())
}

fn external_snapshot_event(
    identifier: &str,
    event_type: &str,
    node_id: Option<&Sql>,
    raw: &[u8],
    actor_type_row: &str,
    actor_id_row: &str,
    seq_value: &Sql,
) -> Option<PyValue> {
    let _ = node_id;
    if !(1..=OWNERSHIP_EVENT_MAX_BYTES).contains(&raw.len()) {
        return None;
    }
    let raw_text = std::str::from_utf8(raw).ok()?;
    let detail = parse_stored(raw_text).ok()?;
    let detail_entries = ext_object(
        &detail,
        &[
            "external_ownership_version",
            "action",
            "fingerprint",
            "ownership",
        ],
    )?;
    ext_integer(
        ext_field(detail_entries, "external_ownership_version")?,
        1,
        1,
    )?;
    let action = ext_field(detail_entries, "action")?.as_str()?;
    let expected_event = EXTERNAL_EVENT_ACTIONS
        .iter()
        .find(|(name, _)| *name == action)
        .map(|(_, event)| *event)?;
    if expected_event != event_type {
        return None;
    }
    let fingerprint = ext_field(detail_entries, "fingerprint")?.as_str()?;
    if !digest_ok(fingerprint) {
        return None;
    }
    let snapshot = ext_field(detail_entries, "ownership")?;
    let snapshot_keys = [
        "state",
        "generation",
        "revision",
        "owner_node",
        "owner_principal",
        "admission",
        "binding",
        "holder_hash",
        "heartbeat",
        "expires_at",
        "last_report",
        "last_seq",
        "updated_at",
    ];
    let snapshot_entries = ext_object(snapshot, &snapshot_keys)?;
    let admission = parse_ext_admission(ext_field(snapshot_entries, "admission")?)?;
    let reference = ext_reference(&PyValue::s(identifier))?;
    if reference != identifier || admission.work_id != reference {
        return None;
    }
    let generation = ext_integer(ext_field(snapshot_entries, "generation")?, 1, 9_999_999_999)?;
    if generation != admission.generation {
        return None;
    }
    ext_integer(ext_field(snapshot_entries, "revision")?, 1, 9_999_999_999)?;
    if !matches!(ext_field(snapshot_entries, "owner_node")?, PyValue::Null) {
        return None;
    }
    let admission_value = ext_field(snapshot_entries, "admission")?;
    let admission_keys = [
        "protocol_version",
        "admission_ref",
        "work_id",
        "generation",
        "principal",
        "enrollment_id",
        "authorization_enrollment_epoch",
        "repo_identity",
        "allowed_paths",
        "max_lease_seconds",
        "actions",
        "authorization_ref",
        "approval_ref",
        "campaign_member",
    ];
    let admission_entries = ext_object(admission_value, &admission_keys)?;
    let admission_principal = ext_field(admission_entries, "principal")?;
    let owner_principal = ext_field(snapshot_entries, "owner_principal")?;
    if !super::write::py_values_equal(owner_principal, admission_principal) {
        return None;
    }
    let state = match action {
        "admit" => "admitted",
        "withdraw" => "withdrawn",
        "release" => "released",
        "expire" => "expired",
        _ => "active",
    };
    if ext_field(snapshot_entries, "state")?.as_str()? != state {
        return None;
    }
    let expected_actor = if matches!(action, "admit" | "withdraw") {
        "admin"
    } else if action == "expire" {
        "hub"
    } else {
        "agent"
    };
    if actor_type_row != expected_actor {
        return None;
    }
    let expected_id = if expected_actor == "agent" {
        let principal_entries = ext_object(admission_principal, &["kind", "id"])?;
        ext_field(principal_entries, "id")?.as_str()?
    } else {
        expected_actor
    };
    if actor_id_row != expected_id {
        return None;
    }
    let last_seq = ext_integer(ext_field(snapshot_entries, "last_seq")?, 1, 9_999_999_999)?;
    let seq = match seq_value {
        Sql::Integer(value) => *value,
        _ => return None,
    };
    if last_seq != seq {
        return None;
    }
    let updated_text = ext_field(snapshot_entries, "updated_at")?.as_str()?;
    let (updated, updated_tz) = super::parse_datetime_with_tz(updated_text)?;
    if !updated_tz {
        return None;
    }
    if matches!(state, "admitted" | "withdrawn") {
        for key in [
            "binding",
            "holder_hash",
            "heartbeat",
            "expires_at",
            "last_report",
        ] {
            if !matches!(ext_field(snapshot_entries, key)?, PyValue::Null) {
                return None;
            }
        }
    } else {
        let binding = parse_ext_registration(ext_field(snapshot_entries, "binding")?)?;
        validate_ext_binding(&admission, &binding)?;
        let holder_hash = ext_field(snapshot_entries, "holder_hash")?.as_str()?;
        if !digest_ok(holder_hash) {
            return None;
        }
        let heartbeat_text = ext_field(snapshot_entries, "heartbeat")?.as_str()?;
        let (heartbeat, heartbeat_tz) = super::parse_datetime_with_tz(heartbeat_text)?;
        if !heartbeat_tz {
            return None;
        }
        let expires_text = ext_field(snapshot_entries, "expires_at")?.as_str()?;
        let (deadline, deadline_tz) = super::parse_datetime_with_tz(expires_text)?;
        if !deadline_tz {
            return None;
        }
        let duration = deadline.checked_sub(heartbeat)?;
        if duration < 0 || duration > admission.max_lease_seconds * 1_000_000 {
            return None;
        }
        if updated < heartbeat || (state == "expired" && updated < deadline) {
            return None;
        }
        let last_report = ext_field(snapshot_entries, "last_report")?;
        if !matches!(last_report, PyValue::Null) {
            parse_ext_report(last_report, &admission.repo_identity)?;
        }
    }
    Some(snapshot.clone())
}

fn external_reservation(
    identifier: String,
    event_type: &str,
    node_id: Option<&Sql>,
    raw: &[u8],
    actor_type_row: &str,
    actor_id_row: &str,
    seq_value: &Sql,
) -> Option<Reservation> {
    if !event_type.starts_with("external-ownership-") {
        return None;
    }
    if !matches!(node_id, Some(Sql::Null)) {
        return None;
    }
    let snapshot = external_snapshot_event(
        &identifier,
        event_type,
        node_id,
        raw,
        actor_type_row,
        actor_id_row,
        seq_value,
    )?;
    let binding = snapshot.get("binding")?;
    let paths = match binding {
        PyValue::Null => Vec::new(),
        _ => {
            let reg = parse_ext_registration(binding)?;
            reg.write_scope
        }
    };
    let admission = snapshot.get("admission")?;
    let repo = admission.get("repo_identity")?.as_str()?.to_string();
    let owner_principal = snapshot.get("owner_principal")?.clone();
    let digest = match snapshot.get("holder_hash")? {
        PyValue::Null => None,
        PyValue::Str(text) if digest_ok(text) => Some(text.clone()),
        _ => return None,
    };
    Some(Reservation {
        work_id: identifier,
        owner_node: None,
        owner_principal: Some(owner_principal),
        digest,
        repo,
        paths,
    })
}

fn reservation(row: &[Sql], repo_identity: &str) -> Option<Reservation> {
    let identifier = text_column(row.first()?)?;
    let event_type = text_column(row.get(1)?)?;
    let principal = row.get(2)?;
    let raw_value = row.get(3)?;
    let raw = blob_bytes(raw_value)?;
    let identifier = ext_reference(&PyValue::s(&identifier))?;
    if event_type.starts_with("external-ownership-") {
        let actor_type = text_column(row.get(4)?)?;
        let actor_id = text_column(row.get(5)?)?;
        let seq = row.get(6)?;
        return external_reservation(
            identifier,
            &event_type,
            Some(principal),
            &raw,
            &actor_type,
            &actor_id,
            seq,
        );
    }
    legacy_reservation(identifier, &event_type, principal, &raw, repo_identity)
}

fn scan_nonce_candidates(text: &str, digests: &HashSet<String>) -> bool {
    let bytes = text.as_bytes();
    let allowed =
        |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'/' | b'-');
    if bytes.len() >= 43 {
        for start in 0..=bytes.len() - 43 {
            let window = &bytes[start..start + 43];
            if !window.iter().all(|byte| allowed(*byte)) {
                continue;
            }
            let candidate = match std::str::from_utf8(window) {
                Ok(value) => value,
                Err(_) => continue,
            };
            // Python maps `-_` to `+/` via altchars, so every alphabet char is
            // accepted by the standard decoder.
            let normalized: String = candidate
                .chars()
                .map(|ch| match ch {
                    '-' => '+',
                    '_' => '/',
                    other => other,
                })
                .collect();
            let Ok(decoded) = STANDARD_NO_PAD.decode(normalized.as_bytes()) else {
                continue;
            };
            if candidate != URL_SAFE_NO_PAD.encode(&decoded)
                && candidate != STANDARD_NO_PAD.encode(&decoded)
            {
                continue;
            }
            if decoded.len() == 32 {
                let mut hasher = Sha256::new();
                hasher.update(&decoded);
                let digest = hex_bytes(&hasher.finalize());
                if digests.contains(&digest) {
                    return true;
                }
            }
        }
    }
    let hex_allowed = |byte: u8| byte.is_ascii_hexdigit();
    if bytes.len() >= 64 {
        for start in 0..=bytes.len() - 64 {
            let window = &bytes[start..start + 64];
            if !window.iter().all(|byte| hex_allowed(*byte)) {
                continue;
            }
            let Ok(candidate) = std::str::from_utf8(window) else {
                continue;
            };
            if digests.contains(&candidate.to_ascii_lowercase()) {
                return true;
            }
            let mut decoded = [0u8; 32];
            for index in 0..32 {
                let high = hex_value(window[index * 2]);
                let low = hex_value(window[index * 2 + 1]);
                if let (Some(high), Some(low)) = (high, low) {
                    decoded[index] = (high << 4) | low;
                }
            }
            let mut hasher = Sha256::new();
            hasher.update(decoded);
            let digest = hex_bytes(&hasher.finalize());
            if digests.contains(&digest) {
                return true;
            }
        }
    }
    false
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 15) as usize] as char);
    }
    out
}

fn reject_reflection(digests: &HashSet<String>, texts: &[String]) -> bool {
    let mut seen: HashSet<&str> = HashSet::new();
    for text in texts {
        if seen.insert(text.as_str()) && scan_nonce_candidates(text, digests) {
            return true;
        }
    }
    false
}

/// `worklore_scope.admit_checkpoint` under the caller's write transaction.
pub(super) fn admit_checkpoint(
    tx: &dyn WriteTx,
    work_id: &str,
    body: &PyValue,
    current_holder_digest: &str,
) -> WResult<()> {
    let requested: Vec<String> = body
        .get("write_scope")
        .and_then(PyValue::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(py_text)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if requested.is_empty() {
        return Ok(());
    }
    let repo_identity = body
        .get("repo_identity")
        .and_then(py_text)
        .unwrap_or("")
        .to_string();
    let rows = match rows_query(tx, work_id) {
        Ok(rows) => rows,
        Err(error) => return Err(WErr::from(error)),
    };
    let mut conflicts: Vec<PyValue> = Vec::new();
    let mut digests: HashSet<String> = HashSet::new();
    digests.insert(current_holder_digest.to_string());
    let mut truncated = false;
    let mut conflicted = false;
    let mut conflict_bytes = 2usize;
    for (index, row) in rows.iter().enumerate() {
        if index == MAX_SCOPE_SNAPSHOTS {
            return Err(scope_error("path-scope-capacity-exhausted", None, false));
        }
        let Some(reservation) = reservation(row, &repo_identity) else {
            return Err(scope_error("path-scope-unavailable", None, false));
        };
        if let Some(digest) = &reservation.digest {
            digests.insert(digest.clone());
        }
        if reservation.paths.is_empty() {
            continue;
        }
        if !reservation.repo.eq_ignore_ascii_case(&repo_identity) {
            continue;
        }
        let owner_node = reservation.owner_node.clone();
        for path in &requested {
            for held in &reservation.paths {
                if path != held
                    && !path.starts_with(&format!("{held}/"))
                    && !held.starts_with(&format!("{path}/"))
                {
                    continue;
                }
                conflicted = true;
                let mut record = vec![
                    (
                        "work_id".to_string(),
                        PyValue::Str(reservation.work_id.clone()),
                    ),
                    (
                        "owner_node".to_string(),
                        owner_node
                            .as_ref()
                            .map_or(PyValue::Null, |node| PyValue::Str(node.clone())),
                    ),
                    ("requested_path".to_string(), PyValue::Str(path.clone())),
                    ("held_path".to_string(), PyValue::Str(held.clone())),
                    (
                        "resolution".to_string(),
                        PyValue::s("replace-scope-or-release-holder"),
                    ),
                ];
                if let Some(principal) = &reservation.owner_principal {
                    record.push(("owner_principal".to_string(), principal.clone()));
                }
                let record = PyValue::Object(record);
                let record_bytes = record.to_json().len() + usize::from(!conflicts.is_empty()) * 2;
                if conflicts.len() == MAX_SCOPE_CONFLICTS
                    || conflict_bytes + record_bytes > MAX_SCOPE_CONFLICT_BYTES
                {
                    truncated = true;
                    continue;
                }
                conflict_bytes += record_bytes;
                conflicts.push(record);
            }
        }
    }
    if conflicted {
        let mut texts: Vec<String> = Vec::new();
        for record in &conflicts {
            for field in ["work_id", "owner_node", "requested_path", "held_path"] {
                if let Some(value) = record.get(field) {
                    texts.push(py_str(value));
                }
            }
        }
        for record in &conflicts {
            if let Some(principal) = record.get("owner_principal") {
                if let Some(identifier) = principal.get("id") {
                    texts.push(py_str(identifier));
                }
            }
        }
        if reject_reflection(&digests, &texts) {
            return Err(scope_error("path-scope-unavailable", None, false));
        }
        return Err(scope_error(
            "path-scope-conflict",
            Some(conflicts),
            truncated,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reflection_scanner_matches_nonce_and_hex_digest_spellings() {
        let nonce = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
        let decoded = URL_SAFE_NO_PAD.decode(nonce).unwrap();
        let digest = hex_bytes(&Sha256::digest(&decoded));
        let digest2 = hex_bytes(&Sha256::digest(b"another"));
        let mut digests = HashSet::new();
        digests.insert(digest.clone());
        assert!(scan_nonce_candidates(
            &format!("prefix-{nonce}-suffix"),
            &digests
        ));
        let standard = base64::engine::general_purpose::STANDARD.encode(&decoded);
        assert!(scan_nonce_candidates(&format!("x{standard}y"), &digests));
        assert!(scan_nonce_candidates(
            &format!("hex{}", hex_bytes(&decoded)),
            &digests
        ));
        assert!(scan_nonce_candidates(&format!("d{digest}d"), &digests));
        assert!(!scan_nonce_candidates("benign metadata", &digests));
        assert!(!scan_nonce_candidates(
            &format!("other {digest2}"),
            &digests
        ));
    }

    fn external_event_fixture(
        state: &str,
        updated_at: &str,
        expires_at: &str,
        campaign_member: bool,
        actions: &[&str],
        write_scope: &[&str],
    ) -> String {
        let principal = serde_json::json!({"kind": "agent", "id": "agent:worker"});
        let admission = serde_json::json!({
            "protocol_version": 1,
            "admission_ref": "admission-1",
            "work_id": "wl-ext",
            "generation": 1,
            "principal": principal,
            "enrollment_id": "enroll-1",
            "authorization_enrollment_epoch": "epoch-0123456789ab",
            "repo_identity": "example/project",
            "allowed_paths": ["external"],
            "max_lease_seconds": 3600,
            "actions": actions,
            "authorization_ref": "authorization-1",
            "approval_ref": null,
            "campaign_member": campaign_member,
        });
        let binding = serde_json::json!({
            "protocol_version": 1,
            "admission_ref": "admission-1",
            "work_id": "wl-ext",
            "generation": 1,
            "provider": "dot",
            "task_id": "task-1",
            "thread_id": "thread-1",
            "repo_identity": "example/project",
            "write_scope": write_scope,
            "source_revision": "a".repeat(40),
        });
        let snapshot = serde_json::json!({
            "state": state,
            "generation": 1,
            "revision": 1,
            "owner_node": null,
            "owner_principal": principal,
            "admission": admission,
            "binding": binding,
            "holder_hash": "11".repeat(32),
            "heartbeat": "2026-01-01T00:00:00+00:00",
            "expires_at": expires_at,
            "last_report": null,
            "last_seq": 5,
            "updated_at": updated_at,
        });
        serde_json::json!({
            "external_ownership_version": 1,
            "action": "register",
            "fingerprint": "22".repeat(32),
            "ownership": snapshot,
        })
        .to_string()
    }

    #[test]
    fn external_peer_reservation_decoder_matches_python_shapes() {
        let raw = external_event_fixture(
            "active",
            "2026-01-01T00:00:00+00:00",
            "2026-01-01T00:05:00+00:00",
            false,
            &["register", "report"],
            &["external/held"],
        );
        let snapshot = external_snapshot_event(
            "wl-ext",
            "external-ownership-registered",
            Some(&Sql::Null),
            raw.as_bytes(),
            "agent",
            "agent:worker",
            &Sql::Integer(5),
        );
        assert!(snapshot.is_some());
        let reservation = external_reservation(
            "wl-ext".into(),
            "external-ownership-registered",
            Some(&Sql::Null),
            raw.as_bytes(),
            "agent",
            "agent:worker",
            &Sql::Integer(5),
        )
        .unwrap();
        assert_eq!(reservation.repo, "example/project");
        assert_eq!(reservation.paths, vec!["external/held".to_string()]);
        assert!(reservation.owner_principal.is_some());

        for (label, raw) in [
            (
                "campaign member",
                external_event_fixture(
                    "active",
                    "2026-01-01T00:00:00+00:00",
                    "2026-01-01T00:05:00+00:00",
                    true,
                    &["register"],
                    &["external/held"],
                ),
            ),
            (
                "missing register action",
                external_event_fixture(
                    "active",
                    "2026-01-01T00:00:00+00:00",
                    "2026-01-01T00:05:00+00:00",
                    false,
                    &["report"],
                    &["external/held"],
                ),
            ),
            (
                "out of admission scope",
                external_event_fixture(
                    "active",
                    "2026-01-01T00:00:00+00:00",
                    "2026-01-01T00:05:00+00:00",
                    false,
                    &["register"],
                    &["other/held"],
                ),
            ),
            (
                "updated before heartbeat",
                external_event_fixture(
                    "active",
                    "2025-12-31T23:59:59+00:00",
                    "2026-01-01T00:05:00+00:00",
                    false,
                    &["register"],
                    &["external/held"],
                ),
            ),
            (
                "wrong state",
                external_event_fixture(
                    "released",
                    "2026-01-01T00:00:00+00:00",
                    "2026-01-01T00:05:00+00:00",
                    false,
                    &["register"],
                    &["external/held"],
                ),
            ),
        ] {
            assert!(
                external_snapshot_event(
                    "wl-ext",
                    "external-ownership-registered",
                    Some(&Sql::Null),
                    raw.as_bytes(),
                    "agent",
                    "agent:worker",
                    &Sql::Integer(5),
                )
                .is_none(),
                "{label}"
            );
        }
        let valid = external_event_fixture(
            "active",
            "2026-01-01T00:00:00+00:00",
            "2026-01-01T00:05:00+00:00",
            false,
            &["register"],
            &["external/held"],
        );
        assert!(
            external_snapshot_event(
                "wl-ext",
                "external-ownership-registered",
                Some(&Sql::Null),
                valid.as_bytes(),
                "admin",
                "agent:worker",
                &Sql::Integer(5),
            )
            .is_none()
        );
        assert!(
            external_snapshot_event(
                "wl-ext",
                "external-ownership-registered",
                Some(&Sql::Null),
                valid.as_bytes(),
                "agent",
                "agent:worker",
                &Sql::Integer(6),
            )
            .is_none()
        );
        assert!(
            external_snapshot_event(
                "wl-other",
                "external-ownership-registered",
                Some(&Sql::Null),
                valid.as_bytes(),
                "agent",
                "agent:worker",
                &Sql::Integer(5),
            )
            .is_none()
        );
        let admission = parse_ext_admission(
            &parse_stored(
                &serde_json::json!({
                    "protocol_version": 1,
                    "admission_ref": "admission-1",
                    "work_id": "wl-ext",
                    "generation": 1,
                    "principal": {"kind": "agent", "id": "agent:worker"},
                    "enrollment_id": "enroll-1",
                    "authorization_enrollment_epoch": "epoch-0123456789ab",
                    "repo_identity": "Example/Project",
                    "allowed_paths": ["external", "external"],
                    "max_lease_seconds": 3600,
                    "actions": ["register"],
                    "authorization_ref": "authorization-1",
                    "approval_ref": null,
                    "campaign_member": false,
                })
                .to_string(),
            )
            .unwrap(),
        );
        assert!(admission.is_none());
    }

    #[test]
    fn reservation_rejects_inconsistent_legacy_principal_and_paths() {
        let nonce = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
        let decoded = URL_SAFE_NO_PAD.decode(nonce).unwrap();
        let digest = hex_bytes(&Sha256::digest(&decoded));
        let ok = format!(
            r#"{{"action":"checkpoint","ownership":{{"state":"owned","owner_node":"node-a","holder_hash":"{digest}","repo_identity":"example/project","write_scope":["src"]}}}}"#
        );
        let principal = Sql::Text("node-a".into());
        assert!(
            legacy_reservation(
                "wl-1".into(),
                "ownership-checkpoint",
                &principal,
                ok.as_bytes(),
                "example/project"
            )
            .is_some()
        );
        let wrong_principal = Sql::Text("node-b".into());
        assert!(
            legacy_reservation(
                "wl-1".into(),
                "ownership-checkpoint",
                &wrong_principal,
                ok.as_bytes(),
                "example/project"
            )
            .is_none()
        );
        let bad_digest = ok.replace(&digest, "not-a-digest");
        assert!(
            legacy_reservation(
                "wl-1".into(),
                "ownership-checkpoint",
                &principal,
                bad_digest.as_bytes(),
                "example/project"
            )
            .is_none()
        );
        let wrong_action = ok.replace("checkpoint", "release");
        assert!(
            legacy_reservation(
                "wl-1".into(),
                "ownership-checkpoint",
                &principal,
                wrong_action.as_bytes(),
                "example/project"
            )
            .is_none()
        );
    }
}
