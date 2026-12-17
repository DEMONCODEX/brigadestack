//! Native adapter batch imports matching `worklore_store_operations.import_batch`
//! and `worklore_http._import_batch`.

use super::campaigns::safe_text_value;
use super::store::row_to_link;
use super::write::{
    ItemRecord, Seeds, TResult, WriteErr, append_event, loaded_item, mint, opt_sql, parse_create,
    py_truthy_str, py_values_equal, query_rows, safe_https_url,
};
use super::{WErr, compact_json, parse_iso_us, py_int, py_object, py_str, utc_now};
use crate::policy::PyValue;
use rusqlite::types::Value as Sql;
use std::collections::{BTreeSet, HashSet};

const LINK_COLUMNS: &str = "link_id, work_id, link_type, external_key, display_ref, url, external_state, external_updated_at, source_policy, source_acceptance_json, synced_at, stale_at";
const ADAPTER_ID_MAX: usize = 256;
const IDEMPOTENCY_KEY_MAX: usize = 256;
const IMPORT_MAX_OBSERVATIONS: usize = 500;
const ADAPTER_IMPORT_MAX_LINKS: i64 = 20000;
const OWNER_IMPORT_MAX_LINKS: i64 = 100000;
const REFUSED_DETAILS_MAX: usize = 20;
const ADAPTER_IMPORT_KEY_RETENTION: i64 = 500;
const OWNER_IMPORT_KEY_RETENTION: i64 = 5000;
const ADAPTER_SYNC_EVENT_RETENTION: i64 = 200;
const ADAPTER_SYNC_EVENT_TYPES: [&str; 2] = ["sync-observed", "sync-stale"];
const IMPORT_LINK_TYPES: [&str; 2] = ["github", "brigade"];
const SOURCE_TYPES: [&str; 2] = ["github", "brigade"];
const SOURCE_POLICIES: [&str; 4] = ["eligible", "label-removed", "closed", "completed"];
const OBSERVATION_FIELDS: [&str; 15] = [
    "external_key",
    "link_type",
    "title",
    "source_policy",
    "description",
    "acceptance",
    "external_state",
    "external_updated_at",
    "url",
    "display_ref",
    "proposed_status",
    "priority",
    "dependencies",
    "evidence_refs",
    "stale",
];
const DESCRIPTION_MAX: usize = 8000;
const ACCEPTANCE_ITEM_MAX: usize = 400;
const ACCEPTANCE_MAX_ITEMS: usize = 20;
const DEPENDENCIES_MAX_ITEMS: usize = 50;
const EVIDENCE_REFS_MAX_ITEMS: usize = 20;
const EXTERNAL_KEY_MAX: usize = 256;
const TITLE_MAX: usize = 240;
const DISPLAY_REF_MAX: usize = 256;
const EXTERNAL_STATE_MAX: usize = 64;
const PRIORITY_MAX: usize = 64;
const TIMESTAMP_MAX: usize = 64;

#[derive(Clone, Debug)]
struct Observation {
    external_key: String,
    link_type: String,
    title: String,
    source_policy: String,
    description: Option<String>,
    acceptance: Vec<String>,
    external_state: Option<String>,
    external_updated_at: Option<String>,
    url: Option<String>,
    display_ref: Option<String>,
    proposed_status: Option<String>,
    priority: Option<String>,
    dependencies: Option<Vec<PyValue>>,
    evidence_refs: Option<Vec<PyValue>>,
    stale: bool,
}

fn field_bound<T>(message: impl Into<String>) -> TResult<T> {
    Err(WErr::field_bound(&message.into()).into())
}

fn unknown_field<T>(field: &str) -> TResult<T> {
    Err(WErr::unknown_field(field).into())
}

fn raw_field<'a>(fields: &'a [(String, PyValue)], name: &str) -> Option<&'a PyValue> {
    fields
        .iter()
        .rev()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
}

fn optional_text(
    fields: &[(String, PyValue)],
    name: &str,
    max_len: usize,
) -> TResult<Option<String>> {
    match raw_field(fields, name) {
        None | Some(PyValue::Null) => Ok(None),
        Some(value) => Ok(Some(safe_text_value(value, name, max_len, 1)?)),
    }
}

fn evidence_ref_ok(text: &str) -> bool {
    let bytes = text.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn parse_observation(raw: &PyValue, source_type: &str) -> TResult<Observation> {
    let Some(fields) = raw.as_object() else {
        return field_bound("observation must be an object");
    };
    if let Some((unknown, _)) = fields
        .iter()
        .find(|(key, _)| !OBSERVATION_FIELDS.contains(&key.as_str()))
    {
        return unknown_field(unknown);
    }
    for required in ["external_key", "link_type", "title", "source_policy"] {
        if raw_field(fields, required).is_none() {
            return field_bound(format!("{required} is required"));
        }
    }
    let link_type_value = raw_field(fields, "link_type").unwrap();
    let link_type = match link_type_value {
        PyValue::Str(text) if IMPORT_LINK_TYPES.contains(&text.as_str()) => text.clone(),
        _ => return field_bound("link_type must be github or brigade"),
    };
    if link_type != source_type {
        return field_bound("link_type must match the batch source_type");
    }
    let source_policy_value = raw_field(fields, "source_policy").unwrap();
    let source_policy = match source_policy_value {
        PyValue::Str(text) if SOURCE_POLICIES.contains(&text.as_str()) => text.clone(),
        _ => return field_bound("source_policy must be an allowed source policy"),
    };

    let acceptance = match raw_field(fields, "acceptance") {
        None | Some(PyValue::Null) => Vec::new(),
        Some(PyValue::Array(items)) => {
            if items.len() > ACCEPTANCE_MAX_ITEMS {
                return field_bound(format!(
                    "acceptance must have at most {ACCEPTANCE_MAX_ITEMS} items"
                ));
            }
            let mut parsed = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                parsed.push(safe_text_value(
                    item,
                    &format!("acceptance[{index}]"),
                    ACCEPTANCE_ITEM_MAX,
                    1,
                )?);
            }
            parsed
        }
        Some(_) => return field_bound("acceptance must be an array of strings"),
    };

    let stale = match raw_field(fields, "stale") {
        None | Some(PyValue::Null) => false,
        Some(PyValue::Bool(value)) => *value,
        Some(_) => return field_bound("stale must be a boolean"),
    };

    let proposed_status = match raw_field(fields, "proposed_status") {
        None | Some(PyValue::Null) => None,
        Some(PyValue::Str(text)) if text == "completed" => Some("completed".to_string()),
        Some(_) => return field_bound("proposed_status must be completed when present"),
    };

    let dependencies = match raw_field(fields, "dependencies") {
        None | Some(PyValue::Null) => None,
        Some(PyValue::Array(items)) => {
            if items.len() > DEPENDENCIES_MAX_ITEMS {
                return field_bound(format!(
                    "dependencies must have at most {DEPENDENCIES_MAX_ITEMS} items"
                ));
            }
            let mut parsed = Vec::with_capacity(items.len());
            for item in items {
                let Some(entry) = item.as_object() else {
                    return field_bound("dependencies items must have type and id");
                };
                if raw_field(entry, "type").is_none() || raw_field(entry, "id").is_none() {
                    return field_bound("dependencies items must have type and id");
                }
                let kind = safe_text_value(
                    raw_field(entry, "type").unwrap(),
                    "dependencies.type",
                    128,
                    1,
                )?;
                let id =
                    safe_text_value(raw_field(entry, "id").unwrap(), "dependencies.id", 128, 1)?;
                parsed.push(py_object(vec![
                    ("type", PyValue::s(&kind)),
                    ("id", PyValue::s(&id)),
                ]));
            }
            Some(parsed)
        }
        Some(_) => return field_bound("dependencies must be an array"),
    };

    let evidence_refs = match raw_field(fields, "evidence_refs") {
        None | Some(PyValue::Null) => None,
        Some(PyValue::Array(items)) => {
            if items.len() > EVIDENCE_REFS_MAX_ITEMS {
                return field_bound(format!(
                    "evidence_refs must have at most {EVIDENCE_REFS_MAX_ITEMS} items"
                ));
            }
            let mut parsed = Vec::with_capacity(items.len());
            for item in items {
                let valid = matches!(item, PyValue::Str(text) if evidence_ref_ok(text));
                if !valid {
                    return field_bound(
                        "evidence_refs items must match the evidence token pattern",
                    );
                }
                if let PyValue::Str(text) = item {
                    parsed.push(PyValue::s(text));
                }
            }
            Some(parsed)
        }
        Some(_) => {
            return field_bound("evidence_refs items must match the evidence token pattern");
        }
    };

    let external_key = safe_text_value(
        raw_field(fields, "external_key").unwrap(),
        "external_key",
        EXTERNAL_KEY_MAX,
        1,
    )?;
    let title = safe_text_value(raw_field(fields, "title").unwrap(), "title", TITLE_MAX, 1)?;
    let description = optional_text(fields, "description", DESCRIPTION_MAX)?;
    let external_state = optional_text(fields, "external_state", EXTERNAL_STATE_MAX)?;
    let external_updated_at = optional_text(fields, "external_updated_at", TIMESTAMP_MAX)?;
    let url = safe_https_url(raw_field(fields, "url").unwrap_or(&PyValue::Null), "url")?;
    let display_ref = optional_text(fields, "display_ref", DISPLAY_REF_MAX)?;
    let priority = optional_text(fields, "priority", PRIORITY_MAX)?;

    Ok(Observation {
        external_key,
        link_type,
        title,
        source_policy,
        description,
        acceptance,
        external_state,
        external_updated_at,
        url,
        display_ref,
        proposed_status,
        priority,
        dependencies,
        evidence_refs,
        stale,
    })
}

fn parse_source_type(fields: &[(String, PyValue)]) -> TResult<String> {
    let source_type = raw_field(fields, "source_type").map_or_else(String::new, py_truthy_str);
    if !SOURCE_TYPES.contains(&source_type.as_str()) {
        return field_bound("source_type must be github or brigade");
    }
    Ok(source_type)
}

fn adapter_namespace_ok(adapter_id: &str, source_type: &str) -> bool {
    let prefix = format!("{source_type}:");
    let Some(suffix) = adapter_id.strip_prefix(&prefix) else {
        return false;
    };
    let bytes = suffix.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 240
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'/' | b'-'))
}

fn now_source_version(raw: Option<&str>) -> Option<i64> {
    let text = raw?;
    if text.is_empty() {
        return None;
    }
    parse_iso_us(text)
}

fn observed_source_version(observation: &Observation) -> Option<String> {
    let raw = observation.external_updated_at.as_deref()?;
    now_source_version(Some(raw)).map(|_| raw.to_string())
}

fn observation_detail(adapter_id: &str, observation: &Observation) -> PyValue {
    let mut fields = vec![
        ("adapter_id", PyValue::s(adapter_id)),
        ("external_key", PyValue::s(&observation.external_key)),
        ("link_type", PyValue::s(&observation.link_type)),
    ];
    if let Some(proposed) = &observation.proposed_status {
        fields.push(("proposed_status", PyValue::s(proposed)));
    }
    if let Some(priority) = &observation.priority {
        fields.push(("priority", PyValue::s(priority)));
    }
    if let Some(dependencies) = &observation.dependencies {
        fields.push(("dependencies", PyValue::Array(dependencies.clone())));
    }
    if let Some(evidence_refs) = &observation.evidence_refs {
        fields.push(("evidence_refs", PyValue::Array(evidence_refs.clone())));
    }
    py_object(fields)
}

fn source_acceptance_json(observation: &Observation) -> String {
    PyValue::Array(
        observation
            .acceptance
            .iter()
            .map(|value| PyValue::s(value))
            .collect(),
    )
    .to_json()
}

fn find_link(
    tx: &dyn crate::writer::WriteTx,
    link_type: &str,
    external_key: &str,
) -> TResult<Option<PyValue>> {
    let rows = query_rows(
        tx,
        &format!("SELECT {LINK_COLUMNS} FROM work_links WHERE link_type = ? AND external_key = ?"),
        &[
            Sql::Text(link_type.to_string()),
            Sql::Text(external_key.to_string()),
        ],
    )?;
    match rows.first() {
        None => Ok(None),
        Some(row) => Ok(Some(row_to_link(row)?)),
    }
}

type LinkClaim = (String, Option<String>, Option<String>);

fn link_claim(
    tx: &dyn crate::writer::WriteTx,
    work_id: &str,
    link_type: &str,
    external_key: &str,
) -> TResult<Option<LinkClaim>> {
    let rows = query_rows(
        tx,
        "SELECT adapter_id, owner_node, source_version FROM work_links WHERE work_id = ? AND link_type = ? AND external_key = ?",
        &[
            Sql::Text(work_id.to_string()),
            Sql::Text(link_type.to_string()),
            Sql::Text(external_key.to_string()),
        ],
    )?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    if matches!(row[0], PyValue::Null) {
        return Ok(None);
    }
    let owner = match &row[1] {
        PyValue::Null => None,
        value => Some(py_str(value)),
    };
    let version = match &row[2] {
        PyValue::Null => None,
        value => Some(py_str(value)),
    };
    Ok(Some((py_str(&row[0]), owner, version)))
}

fn observation_projection(
    observation: &Observation,
    current_link: &PyValue,
) -> Vec<(&'static str, PyValue)> {
    let display_ref = observation
        .display_ref
        .as_deref()
        .filter(|text| !text.is_empty())
        .unwrap_or(&observation.external_key);
    let external_state = if observation.stale && observation.external_state.is_none() {
        current_link
            .get("external_state")
            .cloned()
            .unwrap_or(PyValue::Null)
    } else {
        observation
            .external_state
            .clone()
            .map_or(PyValue::Null, PyValue::Str)
    };
    vec![
        ("display_ref", PyValue::s(display_ref)),
        (
            "url",
            observation.url.clone().map_or(PyValue::Null, PyValue::Str),
        ),
        ("external_state", external_state),
        (
            "external_updated_at",
            observation
                .external_updated_at
                .clone()
                .map_or(PyValue::Null, PyValue::Str),
        ),
        ("source_policy", PyValue::s(&observation.source_policy)),
        (
            "source_acceptance",
            PyValue::Array(
                observation
                    .acceptance
                    .iter()
                    .map(|value| PyValue::s(value))
                    .collect(),
            ),
        ),
    ]
}

fn projection_matches(current_link: &PyValue, expected: &[(&str, PyValue)]) -> bool {
    expected.iter().all(|(field, value)| {
        let current = current_link.get(field).unwrap_or(&PyValue::Null);
        py_values_equal(current, value)
    })
}

fn observation_changed(current_link: &PyValue, observation: &Observation) -> bool {
    let expected = observation_projection(observation, current_link);
    let stale_now = current_link
        .get("stale_at")
        .is_some_and(|value| !matches!(value, PyValue::Null));
    !projection_matches(current_link, &expected) || stale_now != observation.stale
}

fn one_way_stale_transition(current_link: &PyValue, observation: &Observation) -> bool {
    let stale_at_none = current_link
        .get("stale_at")
        .is_none_or(|value| matches!(value, PyValue::Null));
    let expected = observation_projection(observation, current_link);
    observation.stale && stale_at_none && projection_matches(current_link, &expected)
}

fn revision_refusal(
    stored: Option<&str>,
    incoming: Option<&str>,
    changed: bool,
    stale_transition: bool,
) -> Option<&'static str> {
    if !changed {
        return None;
    }
    let Some(candidate) = now_source_version(incoming) else {
        return Some("source-revision-missing");
    };
    let high_water = now_source_version(stored)?;
    if candidate < high_water {
        return Some("source-revision-stale");
    }
    if candidate == high_water && !stale_transition {
        return Some("source-revision-not-advanced");
    }
    None
}

fn link_from_observation(
    observation: &Observation,
    work_id: &str,
    link_id: &str,
    now: &str,
) -> PyValue {
    let display_ref = observation
        .display_ref
        .clone()
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| observation.external_key.clone());
    py_object(vec![
        ("link_id", PyValue::s(link_id)),
        ("work_id", PyValue::s(work_id)),
        ("link_type", PyValue::s(&observation.link_type)),
        ("external_key", PyValue::s(&observation.external_key)),
        ("display_ref", PyValue::s(&display_ref)),
        (
            "url",
            observation.url.clone().map_or(PyValue::Null, PyValue::Str),
        ),
        (
            "external_state",
            observation
                .external_state
                .clone()
                .map_or(PyValue::Null, PyValue::Str),
        ),
        (
            "external_updated_at",
            observation
                .external_updated_at
                .clone()
                .map_or(PyValue::Null, PyValue::Str),
        ),
        ("source_policy", PyValue::s(&observation.source_policy)),
        (
            "source_acceptance",
            PyValue::Array(
                observation
                    .acceptance
                    .iter()
                    .map(|value| PyValue::s(value))
                    .collect(),
            ),
        ),
        ("synced_at", PyValue::s(now)),
        (
            "stale_at",
            if observation.stale {
                PyValue::s(now)
            } else {
                PyValue::Null
            },
        ),
    ])
}

fn field_text<'a>(link: &'a PyValue, field: &str) -> &'a PyValue {
    link.get(field).unwrap_or(&PyValue::Null)
}

fn update_link(
    tx: &dyn crate::writer::WriteTx,
    link: &PyValue,
    source_version: Option<&str>,
) -> Result<(), WriteErr> {
    let acceptance = field_text(link, "source_acceptance").to_json();
    let stale_present = !matches!(field_text(link, "stale_at"), PyValue::Null);
    let external_state = field_text(link, "external_state");
    let external_state_sql = match external_state {
        PyValue::Null => Sql::Null,
        PyValue::Str(text) => Sql::Text(text.clone()),
        other => Sql::Text(py_str(other)),
    };
    let opt_sql_value = |value: &PyValue| -> Sql {
        match value {
            PyValue::Null => Sql::Null,
            PyValue::Str(text) => Sql::Text(text.clone()),
            other => Sql::Text(py_str(other)),
        }
    };
    tx.execute(
        "UPDATE work_links SET display_ref = ?, url = ?, external_state = CASE WHEN ? = 1 AND ? IS NULL THEN external_state ELSE ? END, external_updated_at = ?, source_policy = ?, source_acceptance_json = ?, synced_at = ?, stale_at = ?, source_version = COALESCE(?, source_version) WHERE link_id = ?",
        &[
            opt_sql_value(field_text(link, "display_ref")),
            opt_sql_value(field_text(link, "url")),
            Sql::Integer(i64::from(stale_present)),
            external_state_sql.clone(),
            external_state_sql,
            opt_sql_value(field_text(link, "external_updated_at")),
            opt_sql_value(field_text(link, "source_policy")),
            Sql::Text(acceptance),
            opt_sql_value(field_text(link, "synced_at")),
            opt_sql_value(field_text(link, "stale_at")),
            opt_sql(source_version),
            opt_sql_value(field_text(link, "link_id")),
        ],
    )?;
    Ok(())
}

fn touch_link_synced_at(
    tx: &dyn crate::writer::WriteTx,
    link_id: &PyValue,
    now: &str,
) -> Result<(), WriteErr> {
    tx.execute(
        "UPDATE work_links SET synced_at = ? WHERE link_id = ?",
        &[Sql::Text(now.to_string()), Sql::Text(py_str(link_id))],
    )?;
    Ok(())
}

fn touch_cursor(
    tx: &dyn crate::writer::WriteTx,
    adapter_id: &str,
    source_type: &str,
    owner_node: &str,
    now: &str,
) -> Result<(), WriteErr> {
    let existing = query_rows(
        tx,
        "SELECT adapter_id FROM work_sync_cursors WHERE adapter_id = ?",
        &[Sql::Text(adapter_id.to_string())],
    )?;
    if existing.is_empty() {
        tx.execute(
            "INSERT INTO work_sync_cursors (adapter_id, source_type, owner_node, cursor, last_success_at, last_error_code, updated_at) VALUES (?, ?, ?, NULL, ?, NULL, ?)",
            &[
                Sql::Text(adapter_id.to_string()),
                Sql::Text(source_type.to_string()),
                Sql::Text(owner_node.to_string()),
                Sql::Text(now.to_string()),
                Sql::Text(now.to_string()),
            ],
        )?;
        return Ok(());
    }
    tx.execute(
        "UPDATE work_sync_cursors SET last_success_at = ?, updated_at = ? WHERE adapter_id = ?",
        &[
            Sql::Text(now.to_string()),
            Sql::Text(now.to_string()),
            Sql::Text(adapter_id.to_string()),
        ],
    )?;
    Ok(())
}

fn trim_import_keys(
    tx: &dyn crate::writer::WriteTx,
    adapter_id: &str,
    owner_node: &str,
) -> Result<(), WriteErr> {
    for (column, value, keep) in [
        ("adapter_id", adapter_id, ADAPTER_IMPORT_KEY_RETENTION),
        ("owner_node", owner_node, OWNER_IMPORT_KEY_RETENTION),
    ] {
        tx.execute(
            &format!(
                "DELETE FROM work_import_keys WHERE {column} = ? AND rowid NOT IN (SELECT rowid FROM work_import_keys WHERE {column} = ? ORDER BY received_at DESC, rowid DESC LIMIT ?)"
            ),
            &[
                Sql::Text(value.to_string()),
                Sql::Text(value.to_string()),
                Sql::Integer(keep),
            ],
        )?;
    }
    Ok(())
}

fn trim_adapter_events(tx: &dyn crate::writer::WriteTx, work_id: &str) -> Result<(), WriteErr> {
    let placeholders = vec!["?"; ADAPTER_SYNC_EVENT_TYPES.len()].join(", ");
    let sql = format!(
        "DELETE FROM work_events WHERE work_id = ? AND actor_type = 'adapter' AND event_type IN ({placeholders}) AND seq NOT IN (SELECT seq FROM work_events WHERE work_id = ? AND actor_type = 'adapter' AND event_type IN ({placeholders}) ORDER BY seq DESC LIMIT ?)"
    );
    let mut params = vec![Sql::Text(work_id.to_string())];
    for event_type in ADAPTER_SYNC_EVENT_TYPES {
        params.push(Sql::Text(event_type.to_string()));
    }
    params.push(Sql::Text(work_id.to_string()));
    for event_type in ADAPTER_SYNC_EVENT_TYPES {
        params.push(Sql::Text(event_type.to_string()));
    }
    params.push(Sql::Integer(ADAPTER_SYNC_EVENT_RETENTION));
    tx.execute(&sql, &params)?;
    Ok(())
}

fn encode_import_key_receipt(fingerprint: &str, eligible: &HashSet<String>) -> String {
    let sorted: Vec<PyValue> = eligible
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(PyValue::Str)
        .collect();
    let value = PyValue::Object(vec![
        ("eligible_external_keys".into(), PyValue::Array(sorted)),
        ("fingerprint".into(), PyValue::s(fingerprint)),
        ("version".into(), PyValue::Int(1)),
    ]);
    compact_json(&value, true, true)
}

fn decode_import_key_receipt(value: &str) -> (String, HashSet<String>) {
    let fallback = || (value.to_string(), HashSet::new());
    let Ok(parsed) = crate::policy_write::parse_stored_json(value) else {
        return fallback();
    };
    let PyValue::Object(fields) = parsed else {
        return fallback();
    };
    let version = raw_field(&fields, "version");
    if !version.is_some_and(|version| py_values_equal(version, &PyValue::Int(1))) {
        return fallback();
    }
    let Some(PyValue::Str(fingerprint)) = raw_field(&fields, "fingerprint") else {
        return fallback();
    };
    let Some(PyValue::Array(eligible)) = raw_field(&fields, "eligible_external_keys") else {
        return fallback();
    };
    let eligible: HashSet<String> = eligible
        .iter()
        .filter_map(|item| match item {
            PyValue::Str(text) => Some(text.clone()),
            _ => None,
        })
        .collect();
    (fingerprint.clone(), eligible)
}

fn items_for_observations(
    tx: &dyn crate::writer::WriteTx,
    observations: &[Observation],
    eligible_external_keys: &HashSet<String>,
) -> TResult<Vec<PyValue>> {
    let mut items = Vec::new();
    for observation in observations {
        let external_key = observation.external_key.as_str();
        let Some(link) = find_link(tx, &observation.link_type, external_key)? else {
            continue;
        };
        items.push(py_object(vec![
            ("work_id", PyValue::s(&py_str(field_text(&link, "work_id")))),
            (
                "external_key",
                PyValue::s(&py_str(field_text(&link, "external_key"))),
            ),
            (
                "eligible",
                PyValue::Bool(eligible_external_keys.contains(external_key)),
            ),
        ]));
    }
    Ok(items)
}

fn zero_result() -> PyValue {
    py_object(vec![
        ("created", PyValue::Int(0)),
        ("updated", PyValue::Int(0)),
        ("unchanged", PyValue::Int(0)),
        ("refused", PyValue::Int(0)),
        ("refused_details", PyValue::Array(Vec::new())),
        ("items", PyValue::Array(Vec::new())),
    ])
}

fn cursor_owner(tx: &dyn crate::writer::WriteTx, adapter_id: &str) -> TResult<Option<String>> {
    let rows = query_rows(
        tx,
        "SELECT owner_node FROM work_sync_cursors WHERE adapter_id = ?",
        &[Sql::Text(adapter_id.to_string())],
    )?;
    Ok(rows.first().map(|row| py_str(&row[0])))
}

fn stored_int(value: &PyValue) -> TResult<i64> {
    py_int(value).ok_or_else(|| WErr::field_bound("request field is out of bounds").into())
}

fn import_headroom(
    tx: &dyn crate::writer::WriteTx,
    adapter_id: &str,
    owner_node: &str,
) -> Result<Vec<i64>, WriteErr> {
    let mut params = vec![Sql::Text(adapter_id.to_string())];
    let adapter_count = query_rows(
        tx,
        "SELECT COUNT(*) FROM work_links WHERE adapter_id = ?",
        &params,
    )?;
    params.clear();
    params.push(Sql::Text(owner_node.to_string()));
    let owner_count = query_rows(
        tx,
        "SELECT COUNT(*) FROM work_links WHERE owner_node = ?",
        &params,
    )?;
    let adapter_count = adapter_count
        .first()
        .and_then(|row| row.first())
        .and_then(py_int)
        .unwrap_or(0);
    let owner_count = owner_count
        .first()
        .and_then(|row| row.first())
        .and_then(py_int)
        .unwrap_or(0);
    Ok(vec![adapter_count, owner_count])
}

fn claim_headroom(counts: &mut [i64; 2]) -> TResult<()> {
    if counts[0] >= ADAPTER_IMPORT_MAX_LINKS {
        return Err(WErr::new(
            "import-conflict",
            format!("adapter has reached its {ADAPTER_IMPORT_MAX_LINKS} imported item ceiling"),
        )
        .into());
    }
    if counts[1] >= OWNER_IMPORT_MAX_LINKS {
        return Err(WErr::new(
            "import-conflict",
            format!("owner node has reached its {OWNER_IMPORT_MAX_LINKS} imported item ceiling"),
        )
        .into());
    }
    counts[0] += 1;
    counts[1] += 1;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn import_batch(
    tx: &dyn crate::writer::WriteTx,
    seeds: &dyn Seeds,
    body: &PyValue,
    actor_id: &str,
    owner_node: &str,
    clock: Option<&str>,
) -> TResult<(u16, PyValue)> {
    let Some(fields) = body.as_object() else {
        return field_bound("body must be an object");
    };
    const ALLOWED: [&str; 4] = [
        "adapter_id",
        "source_type",
        "idempotency_key",
        "observations",
    ];
    if let Some((unknown, _)) = fields
        .iter()
        .find(|(key, _)| !ALLOWED.contains(&key.as_str()))
    {
        return Err(WErr::unknown_field(unknown).into());
    }
    let adapter_input = raw_field(fields, "adapter_id").map_or_else(String::new, py_truthy_str);
    let adapter_id = safe_text_value(
        &PyValue::Str(adapter_input),
        "adapter_id",
        ADAPTER_ID_MAX,
        1,
    )?;
    let source_type = parse_source_type(fields)?;
    if !adapter_namespace_ok(&adapter_id, &source_type) {
        return field_bound(format!(
            "adapter_id must be {source_type}: followed by a bounded identifier"
        ));
    }
    let key_input = raw_field(fields, "idempotency_key").map_or_else(String::new, py_truthy_str);
    let idempotency_key = safe_text_value(
        &PyValue::Str(key_input),
        "idempotency_key",
        IDEMPOTENCY_KEY_MAX,
        1,
    )?;
    let observations_raw = match raw_field(fields, "observations") {
        Some(PyValue::Array(items)) => items.clone(),
        _ => return field_bound("observations must be an array"),
    };
    if observations_raw.len() > IMPORT_MAX_OBSERVATIONS {
        return field_bound(format!(
            "observations must have at most {IMPORT_MAX_OBSERVATIONS} items"
        ));
    }
    let mut parsed_observations = Vec::with_capacity(observations_raw.len());
    for item in &observations_raw {
        parsed_observations.push(parse_observation(item, &source_type)?);
    }
    let observations_value = PyValue::Array(observations_raw);
    let fingerprint = super::sha256_hex(&compact_json(&observations_value, true, false));

    let now = utc_now(clock);
    let existing_owner = cursor_owner(tx, &adapter_id)?;
    if let Some(existing_owner) = &existing_owner {
        if existing_owner != owner_node {
            return Err(WErr::forbidden(
                "adapter is owned by another node",
                "adapter-owner-mismatch",
            )
            .into());
        }
    }
    if parsed_observations.is_empty() && existing_owner.is_none() {
        return Ok((200, zero_result()));
    }
    let stored = query_rows(
        tx,
        "SELECT fingerprint, created, updated, unchanged, refused FROM work_import_keys WHERE adapter_id = ? AND idempotency_key = ?",
        &[
            Sql::Text(adapter_id.clone()),
            Sql::Text(idempotency_key.clone()),
        ],
    )?;
    if let Some(row) = stored.first() {
        let stored_fingerprint_raw = py_str(&row[0]);
        let (stored_fingerprint, replayed_eligible) =
            decode_import_key_receipt(&stored_fingerprint_raw);
        if stored_fingerprint != fingerprint {
            return Err(WErr::new(
                "import-conflict",
                "idempotency key reused with a different payload",
            )
            .into());
        }
        touch_cursor(tx, &adapter_id, &source_type, owner_node, &now)?;
        let items = items_for_observations(tx, &parsed_observations, &replayed_eligible)?;
        return Ok((
            200,
            py_object(vec![
                ("created", PyValue::Int(stored_int(&row[1])?)),
                ("updated", PyValue::Int(stored_int(&row[2])?)),
                ("unchanged", PyValue::Int(stored_int(&row[3])?)),
                ("refused", PyValue::Int(stored_int(&row[4])?)),
                ("refused_details", PyValue::Array(Vec::new())),
                ("items", PyValue::Array(items)),
            ]),
        ));
    }

    let mut created = 0i64;
    let mut updated = 0i64;
    let mut unchanged = 0i64;
    let mut refused = 0i64;
    let mut refused_details: Vec<PyValue> = Vec::new();
    let mut eligible_external_keys: HashSet<String> = HashSet::new();
    let mut headroom_values = import_headroom(tx, &adapter_id, owner_node)?;
    let mut headroom = [headroom_values.remove(0), headroom_values.remove(0)];
    for observation in &parsed_observations {
        let existing = find_link(tx, &observation.link_type, &observation.external_key)?;
        let detail = observation_detail(&adapter_id, observation);
        let refuse = |reason: &str, refused: &mut i64, refused_details: &mut Vec<PyValue>| {
            *refused += 1;
            if refused_details.len() < REFUSED_DETAILS_MAX {
                refused_details.push(py_object(vec![
                    ("external_key", PyValue::s(&observation.external_key)),
                    ("link_type", PyValue::s(&observation.link_type)),
                    ("reason", PyValue::s(reason)),
                ]));
            }
        };
        if let Some(existing) = &existing {
            let work_id = py_str(field_text(existing, "work_id"));
            let Some((owner_adapter, owner_event_node, high_water)) = link_claim(
                tx,
                &work_id,
                &observation.link_type,
                &observation.external_key,
            )?
            else {
                refuse(
                    "operator-managed-identity",
                    &mut refused,
                    &mut refused_details,
                );
                continue;
            };
            if owner_adapter != adapter_id {
                refuse(
                    "adapter-identity-conflict",
                    &mut refused,
                    &mut refused_details,
                );
                continue;
            }
            if let Some(owner_event_node) = &owner_event_node {
                if owner_event_node != owner_node {
                    refuse("owner-node-mismatch", &mut refused, &mut refused_details);
                    continue;
                }
            }
            let current = loaded_item(tx, &work_id)?;
            let changed = observation_changed(existing, observation);
            let incoming_version = now_source_version(observation.external_updated_at.as_deref());
            let stored_version = now_source_version(high_water.as_deref());
            let title_changed = !py_values_equal(
                current.get("title").unwrap_or(&PyValue::Null),
                &PyValue::s(&observation.title),
            );
            let title_same_revision = incoming_version.is_some()
                && stored_version.is_some()
                && incoming_version == stored_version;
            let title_update = title_changed
                && incoming_version.is_some()
                && (stored_version.is_none() || incoming_version > stored_version);
            let changed_for_revision = changed || (title_changed && !title_same_revision);
            let stale_transition = one_way_stale_transition(existing, observation)
                && stored_version == incoming_version;
            let reason = revision_refusal(
                high_water.as_deref(),
                observation.external_updated_at.as_deref(),
                changed_for_revision,
                stale_transition,
            );
            if let Some(reason) = reason {
                refuse(reason, &mut refused, &mut refused_details);
                continue;
            }
            if !changed_for_revision {
                touch_link_synced_at(tx, field_text(existing, "link_id"), &now)?;
                unchanged += 1;
                eligible_external_keys.insert(observation.external_key.clone());
                continue;
            }
            if stale_transition {
                tx.execute(
                    "UPDATE work_links SET stale_at = ?, synced_at = ? WHERE link_id = ?",
                    &[
                        Sql::Text(now.clone()),
                        Sql::Text(now.clone()),
                        opt_sql(Some(&py_str(field_text(existing, "link_id")))),
                    ],
                )?;
            } else {
                if title_update {
                    let current_version = current.get("version").and_then(py_int).unwrap_or(0);
                    let mut record = ItemRecord::from_projection(&current, &work_id)?;
                    record.title = observation.title.clone();
                    record.version = current_version + 1;
                    record.updated_at = now.clone();
                    record.update(tx)?;
                }
                let link = link_from_observation(
                    observation,
                    &work_id,
                    &py_str(field_text(existing, "link_id")),
                    &now,
                );
                let source_version = observed_source_version(observation);
                update_link(tx, &link, source_version.as_deref())?;
            }
            let status = py_str(current.get("status").unwrap_or(&PyValue::Null));
            append_event(
                tx,
                seeds,
                &work_id,
                "sync-observed",
                Some(&status),
                Some(&status),
                "adapter",
                actor_id,
                Some(owner_node),
                &now,
                &detail,
            )?;
            if observation.stale {
                append_event(
                    tx,
                    seeds,
                    &work_id,
                    "sync-stale",
                    Some(&status),
                    Some(&status),
                    "adapter",
                    actor_id,
                    Some(owner_node),
                    &now,
                    &detail,
                )?;
            }
            trim_adapter_events(tx, &work_id)?;
            updated += 1;
            eligible_external_keys.insert(observation.external_key.clone());
            continue;
        }

        let creation_reason = revision_refusal(
            None,
            observation.external_updated_at.as_deref(),
            true,
            false,
        );
        if let Some(reason) = creation_reason {
            refuse(reason, &mut refused, &mut refused_details);
            continue;
        }
        claim_headroom(&mut headroom)?;
        let kind = if observation.link_type == "github" {
            "repo"
        } else {
            "other"
        };
        let mut create_body: Vec<(String, PyValue)> = vec![
            ("title".into(), PyValue::s(&observation.title)),
            ("kind".into(), PyValue::s(kind)),
        ];
        if let Some(description) = observation
            .description
            .as_deref()
            .filter(|text| !text.is_empty())
        {
            create_body.push(("description".into(), PyValue::s(description)));
        }
        let parsed = parse_create(&create_body)?;
        let work_id = mint(seeds, "wl-")?;
        let record = parsed.item_record(work_id.clone(), &now);
        record.insert(tx)?;
        let link_id = mint(seeds, "lnk-")?;
        let link = link_from_observation(observation, &work_id, &link_id, &now);
        let source_version = observed_source_version(observation);
        tx.execute(
            "INSERT INTO work_links (link_id, work_id, link_type, external_key, display_ref, url, external_state, external_updated_at, source_policy, source_acceptance_json, synced_at, stale_at, adapter_id, owner_node, source_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                opt_sql(Some(&link_id)),
                opt_sql(Some(&work_id)),
                opt_sql(Some(&observation.link_type)),
                opt_sql(Some(&observation.external_key)),
                Sql::Text(py_str(field_text(&link, "display_ref"))),
                match field_text(&link, "url") {
                    PyValue::Null => Sql::Null,
                    value => Sql::Text(py_str(value)),
                },
                match field_text(&link, "external_state") {
                    PyValue::Null => Sql::Null,
                    value => Sql::Text(py_str(value)),
                },
                match field_text(&link, "external_updated_at") {
                    PyValue::Null => Sql::Null,
                    value => Sql::Text(py_str(value)),
                },
                opt_sql(Some(&observation.source_policy)),
                Sql::Text(source_acceptance_json(observation)),
                Sql::Text(now.clone()),
                if observation.stale {
                    Sql::Text(now.clone())
                } else {
                    Sql::Null
                },
                Sql::Text(adapter_id.clone()),
                Sql::Text(owner_node.to_string()),
                opt_sql(source_version.as_deref()),
            ],
        )?;
        append_event(
            tx,
            seeds,
            &work_id,
            "created",
            None,
            Some("captured"),
            "adapter",
            actor_id,
            Some(owner_node),
            &now,
            &detail,
        )?;
        for event_type in ["linked", "sync-observed"] {
            append_event(
                tx,
                seeds,
                &work_id,
                event_type,
                Some("captured"),
                Some("captured"),
                "adapter",
                actor_id,
                Some(owner_node),
                &now,
                &detail,
            )?;
        }
        if observation.stale {
            append_event(
                tx,
                seeds,
                &work_id,
                "sync-stale",
                Some("captured"),
                Some("captured"),
                "adapter",
                actor_id,
                Some(owner_node),
                &now,
                &detail,
            )?;
        }
        trim_adapter_events(tx, &work_id)?;
        created += 1;
        eligible_external_keys.insert(observation.external_key.clone());
    }

    let receipt = encode_import_key_receipt(&fingerprint, &eligible_external_keys);
    tx.execute(
        "INSERT INTO work_import_keys (adapter_id, idempotency_key, fingerprint, created, updated, unchanged, refused, received_at, owner_node) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            Sql::Text(adapter_id.clone()),
            Sql::Text(idempotency_key.clone()),
            Sql::Text(receipt),
            Sql::Integer(created),
            Sql::Integer(updated),
            Sql::Integer(unchanged),
            Sql::Integer(refused),
            Sql::Text(now.clone()),
            Sql::Text(owner_node.to_string()),
        ],
    )?;
    trim_import_keys(tx, &adapter_id, owner_node)?;
    touch_cursor(tx, &adapter_id, &source_type, owner_node, &now)?;
    let items = items_for_observations(tx, &parsed_observations, &eligible_external_keys)?;
    Ok((
        200,
        py_object(vec![
            ("created", PyValue::Int(created)),
            ("updated", PyValue::Int(updated)),
            ("unchanged", PyValue::Int(unchanged)),
            ("refused", PyValue::Int(refused)),
            ("refused_details", PyValue::Array(refused_details)),
            ("items", PyValue::Array(items)),
        ]),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_receipts_roundtrip_and_fall_back_like_python() {
        let eligible: HashSet<String> = ["b", "a", "aé"].into_iter().map(str::to_string).collect();
        let encoded = encode_import_key_receipt(&"f".repeat(64), &eligible);
        assert_eq!(
            encoded,
            format!(
                r#"{{"eligible_external_keys":["a","a\u00e9","b"],"fingerprint":"{}","version":1}}"#,
                "f".repeat(64)
            )
        );
        let (fingerprint, decoded) = decode_import_key_receipt(&encoded);
        assert_eq!(fingerprint, "f".repeat(64));
        assert_eq!(decoded, eligible);
        // Legacy raw hashes and malformed/versioned receipts fall back to the
        // raw stored value with no eligible identities.
        for raw in [
            "legacy-hash",
            "{",
            r#"{"version":2,"fingerprint":"f","eligible_external_keys":[]}"#,
            r#"{"version":1,"fingerprint":1,"eligible_external_keys":[]}"#,
            r#"{"version":1,"fingerprint":"f","eligible_external_keys":{}}"#,
            r#"{"version":1,"fingerprint":"f"}"#,
            "[]",
        ] {
            let (value, eligible) = decode_import_key_receipt(raw);
            assert_eq!(value, raw, "{raw}");
            assert!(eligible.is_empty(), "{raw}");
        }
        // Python equality treats True == 1 and filters non-string identities.
        let (fingerprint, eligible) = decode_import_key_receipt(
            r#"{"version":true,"fingerprint":"abc","eligible_external_keys":["a",1,"b","a"]}"#,
        );
        assert_eq!(fingerprint, "abc");
        assert_eq!(
            eligible,
            ["a".to_string(), "b".to_string()].into_iter().collect()
        );
        // Duplicate JSON keys keep the last value, as json.loads does.
        let (fingerprint, _) = decode_import_key_receipt(
            r#"{"version":2,"version":1,"fingerprint":"first","fingerprint":"last","eligible_external_keys":[]}"#,
        );
        assert_eq!(fingerprint, "last");
    }

    #[test]
    fn import_headroom_ceilings_match_python() {
        let mut counts = [ADAPTER_IMPORT_MAX_LINKS - 1, OWNER_IMPORT_MAX_LINKS - 1];
        assert!(claim_headroom(&mut counts).is_ok());
        assert_eq!(counts, [ADAPTER_IMPORT_MAX_LINKS, OWNER_IMPORT_MAX_LINKS]);
        let adapter_error = claim_headroom(&mut [ADAPTER_IMPORT_MAX_LINKS, 0]).unwrap_err();
        let WriteErr::Domain(error) = adapter_error else {
            panic!("expected domain refusal");
        };
        assert_eq!(error.code, "import-conflict");
        assert_eq!(
            error.message,
            "adapter has reached its 20000 imported item ceiling"
        );
        let owner_error = claim_headroom(&mut [0, OWNER_IMPORT_MAX_LINKS]).unwrap_err();
        let WriteErr::Domain(error) = owner_error else {
            panic!("expected domain refusal");
        };
        assert_eq!(error.code, "import-conflict");
        assert_eq!(
            error.message,
            "owner node has reached its 100000 imported item ceiling"
        );
    }

    #[test]
    fn import_path_framing_helpers_match_python() {
        assert!(!adapter_namespace_ok("github:", "github"));
        assert!(!adapter_namespace_ok("brigade:team", "github"));
        assert!(adapter_namespace_ok("github:team", "github"));
        assert!(adapter_namespace_ok(
            &format!("github:{}", "a".repeat(240)),
            "github"
        ));
        assert!(!adapter_namespace_ok(
            &format!("github:{}", "a".repeat(241)),
            "github"
        ));
        assert!(evidence_ref_ok("a.b_c-1"));
        assert!(!evidence_ref_ok(""));
        assert!(!evidence_ref_ok("bad ref"));
        assert!(!evidence_ref_ok(&"a".repeat(129)));
    }
}
