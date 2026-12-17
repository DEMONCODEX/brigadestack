//! Campaign reads matching `worklore_campaigns` and the member rollups.

use super::ownership::current_public;
use super::query::{
    Query, assert_no_private_data, contains_absolute_path, contains_controls, parse_limit,
};
use super::store::{Row, get_item, query, sql_text};
use super::{
    WErr, WResult, compact_json, parse_stored, py_int, py_object, py_str, py_text, sha256_hex,
};
use crate::policy::PyValue;
use crate::wire::py_trim;
use rusqlite::{Connection, types::Value as Sql};
use std::collections::HashSet;

pub const LIST_DEFAULT: usize = 20;
pub const LIST_MAX: usize = 50;
const REPO_MAX: usize = 255;
const TERMINAL_BUCKETS: [&str; 3] = ["completed", "canceled", "archived"];
const BUCKETS: [&str; 8] = [
    "unowned",
    "in_flight",
    "awaiting_gate",
    "attempt_limited",
    "blocked",
    "completed",
    "canceled",
    "archived",
];
const HELD_STATES: [&str; 2] = ["owned", "handoff-pending"];
const ATTEMPT_LIMIT: i64 = 2;
const BUDGET_CAP_MAX: i64 = 100000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub allowed_nodes: Vec<String>,
    pub per_node_concurrency: i64,
    pub attempt_budget_cap: i64,
    pub attempt_budget_source_ref: String,
    pub authorization_ref: String,
    pub exclusions: Vec<String>,
    pub lease_seconds: i64,
}

impl Offer {
    pub fn to_py(&self) -> PyValue {
        py_object(vec![
            (
                "allowed_nodes",
                PyValue::Array(
                    self.allowed_nodes
                        .iter()
                        .map(|value| PyValue::s(value))
                        .collect(),
                ),
            ),
            (
                "per_node_concurrency",
                PyValue::Int(self.per_node_concurrency),
            ),
            (
                "attempt_budget",
                py_object(vec![
                    ("cap", PyValue::Int(self.attempt_budget_cap)),
                    ("source_ref", PyValue::s(&self.attempt_budget_source_ref)),
                ]),
            ),
            ("authorization_ref", PyValue::s(&self.authorization_ref)),
            (
                "exclusions",
                PyValue::Array(
                    self.exclusions
                        .iter()
                        .map(|value| PyValue::s(value))
                        .collect(),
                ),
            ),
            ("lease_seconds", PyValue::Int(self.lease_seconds)),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct CampaignMemberRef {
    pub campaign_key: String,
    pub campaign_work_id: String,
    pub repo: String,
}

fn field_bound(message: &str) -> WErr {
    WErr::field_bound(message)
}

fn integer_field(value: &PyValue, minimum: i64, maximum: i64) -> WResult<i64> {
    let parsed = match value {
        PyValue::Int(v) => *v,
        PyValue::UInt(v) => {
            i64::try_from(*v).map_err(|_| field_bound("ownership integer is out of bounds"))?
        }
        PyValue::BigInt(v) => v
            .parse::<i64>()
            .map_err(|_| field_bound("ownership integer is out of bounds"))?,
        PyValue::Bool(_)
        | PyValue::Float(_)
        | PyValue::Str(_)
        | PyValue::Null
        | PyValue::Array(_)
        | PyValue::Object(_) => {
            return Err(field_bound("ownership integer is out of bounds"));
        }
    };
    if parsed < minimum || parsed > maximum {
        return Err(field_bound("ownership integer is out of bounds"));
    }
    Ok(parsed)
}

pub(super) fn safe_text_value(
    value: &PyValue,
    field: &str,
    max_len: usize,
    min_len: usize,
) -> WResult<String> {
    let Some(text) = py_text(value) else {
        return Err(field_bound(&format!("{field} must be a string")));
    };
    if contains_controls(text) {
        return Err(field_bound(&format!(
            "{field} must not contain control characters"
        )));
    }
    let length = text.chars().count();
    if length < min_len || length > max_len {
        return Err(field_bound(&format!(
            "{field} must be {min_len} to {max_len} characters"
        )));
    }
    assert_no_private_data(text, field)?;
    Ok(text.to_string())
}

/// `worklore_ownership._text`: `safe_text` followed by the absolute-path,
/// single-line and blank checks in that order.
pub(super) fn ownership_text(value: &PyValue, field: &str, max_len: usize) -> WResult<String> {
    let text = safe_text_value(value, field, max_len, 1)?;
    if contains_absolute_path(&text) {
        return Err(WErr::new(
            "private-data",
            "ownership metadata must not contain absolute paths",
        ));
    }
    if text.contains('\u{2028}') || text.contains('\u{2029}') {
        return Err(field_bound("ownership text must be a single line"));
    }
    if py_trim(&text).is_empty() {
        return Err(field_bound("ownership text must not be blank"));
    }
    Ok(text)
}

pub(super) fn ownership_node(value: &PyValue) -> WResult<String> {
    let text = ownership_text(value, "node", 128)?;
    let bytes = text.as_bytes();
    if text == "admin"
        || text == "unknown"
        || bytes.is_empty()
        || bytes.len() > 128
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(field_bound("ownership node is invalid"));
    }
    Ok(text)
}

pub(super) fn ownership_reference(value: &PyValue) -> WResult<String> {
    let text = ownership_text(value, "reference", 128)?;
    let valid = !text.is_empty()
        && text.len() <= 128
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid {
        return Err(field_bound("ownership reference is invalid"));
    }
    Ok(text)
}

fn canonical_repo(value: &PyValue, index: usize) -> WResult<String> {
    let field = format!("members[{index}].repo");
    let text = safe_text_value(value, &field, REPO_MAX, 1)?;
    let mut lowered = text.to_lowercase();
    if let Some(stripped) = lowered.strip_prefix("github.com/") {
        lowered = stripped.to_string();
    }
    let valid_chars = |segment: &str| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    if lowered.is_empty()
        || lowered.len() > REPO_MAX
        || !lowered.contains('/')
        || !lowered.split('/').all(valid_chars)
        || lowered
            .split('/')
            .any(|segment| segment == "." || segment == "..")
    {
        return Err(field_bound(&format!(
            "{field} must be a canonical repository identity"
        )));
    }
    Ok(lowered)
}

pub fn parse_offer(raw: &PyValue) -> WResult<Offer> {
    let PyValue::Object(entries) = raw else {
        return Err(field_bound("campaign offer must be an object"));
    };
    let required = [
        "allowed_nodes",
        "per_node_concurrency",
        "attempt_budget",
        "authorization_ref",
        "exclusions",
    ];
    if entries
        .iter()
        .any(|(key, _)| !required.contains(&key.as_str()) && key != "lease_seconds")
    {
        return Err(WErr::new("unknown-field", "unknown campaign offer field"));
    }
    if required
        .iter()
        .any(|name| !entries.iter().any(|(key, _)| key == name))
    {
        return Err(field_bound(
            "campaign offer requires all authorization bounds",
        ));
    }
    let get = |name: &str| {
        entries
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    };
    let nodes_raw = get("allowed_nodes").unwrap();
    let PyValue::Array(nodes_items) = nodes_raw else {
        return Err(field_bound("ownership array is out of bounds"));
    };
    if nodes_items.len() > 32 {
        return Err(field_bound("ownership array is out of bounds"));
    }
    let mut nodes = Vec::new();
    for item in nodes_items {
        nodes.push(ownership_node(item)?);
    }
    if nodes.is_empty() || nodes.iter().collect::<HashSet<_>>().len() != nodes.len() {
        return Err(field_bound(
            "campaign offer requires distinct allowed nodes",
        ));
    }
    nodes.sort();
    // Python parse_offer order: nodes, budget object shape, exclusions, then
    // per_node_concurrency, cap, source_ref, authorization_ref, lease_seconds.
    let budget_raw = get("attempt_budget").unwrap();
    let PyValue::Object(budget_entries) = budget_raw else {
        return Err(field_bound("ownership field must be an object"));
    };
    if budget_entries
        .iter()
        .any(|(key, _)| key != "cap" && key != "source_ref")
    {
        return Err(WErr::new("unknown-field", "unknown ownership field"));
    }
    if budget_entries.len() != 2 {
        return Err(field_bound("required ownership field is missing"));
    }
    let budget_get = |name: &str| {
        budget_entries
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
            .unwrap()
    };
    let exclusions_raw = get("exclusions").unwrap();
    let PyValue::Array(exclusion_items) = exclusions_raw else {
        return Err(field_bound("ownership array is out of bounds"));
    };
    if exclusion_items.len() > 32 {
        return Err(field_bound("ownership array is out of bounds"));
    }
    let mut exclusions = Vec::new();
    for (index, item) in exclusion_items.iter().enumerate() {
        exclusions.push(canonical_repo(item, index)?);
    }
    if exclusions.iter().collect::<HashSet<_>>().len() != exclusions.len() {
        return Err(field_bound(
            "campaign exclusions must be distinct repository identities",
        ));
    }
    let per_node_concurrency = integer_field(get("per_node_concurrency").unwrap(), 1, 32)?;
    let cap = integer_field(budget_get("cap"), 1, BUDGET_CAP_MAX)?;
    let source_ref = ownership_reference(budget_get("source_ref"))?;
    let authorization_ref = ownership_reference(get("authorization_ref").unwrap())?;
    exclusions.sort();
    let lease_seconds = match get("lease_seconds") {
        Some(value) => integer_field(value, 1, 3600)?,
        None => 300,
    };
    Ok(Offer {
        allowed_nodes: nodes,
        per_node_concurrency,
        attempt_budget_cap: cap,
        attempt_budget_source_ref: source_ref,
        authorization_ref,
        exclusions,
        lease_seconds,
    })
}

pub fn valid_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
    {
        return false;
    }
    key.to_lowercase() != "latest"
}

pub fn campaign_row(c: &Connection, key: &str) -> WResult<Row> {
    let rows = query(
        c,
        "SELECT campaign_key, work_id, created_at, created_by FROM work_campaigns WHERE campaign_key = ?",
        &[sql_text(key)],
    )?;
    rows.into_iter()
        .next()
        .ok_or_else(|| WErr::not_found("campaign not found"))
}

pub fn member_campaign(c: &Connection, work_id: &str) -> WResult<Option<PyValue>> {
    let rows = query(
        c,
        "SELECT m.campaign_key, c.work_id, m.repo FROM work_campaign_members m JOIN work_campaigns c ON c.campaign_key=m.campaign_key WHERE m.work_id=?",
        &[sql_text(work_id)],
    )?;
    Ok(rows.into_iter().next().map(|row| {
        py_object(vec![
            ("campaign_key", row[0].clone()),
            ("work_id", row[1].clone()),
            ("repo", row[2].clone()),
        ])
    }))
}

pub fn member_campaign_ref(c: &Connection, work_id: &str) -> WResult<Option<CampaignMemberRef>> {
    let rows = query(
        c,
        "SELECT m.campaign_key, c.work_id, m.repo FROM work_campaign_members m JOIN work_campaigns c ON c.campaign_key=m.campaign_key WHERE m.work_id=?",
        &[sql_text(work_id)],
    )?;
    Ok(rows.into_iter().next().map(|row| CampaignMemberRef {
        campaign_key: py_str(&row[0]),
        campaign_work_id: py_str(&row[1]),
        repo: py_str(&row[2]),
    }))
}

/// `worklore_campaigns.campaign_offer`; `None` without an offer event.
pub fn campaign_offer(
    c: &Connection,
    work_id: &str,
) -> WResult<Option<(PyValue, PyValue, PyValue, Offer)>> {
    let rows = query(
        c,
        "SELECT event_id, actor_id, actor_type, detail_json FROM work_events WHERE work_id=? AND event_type='campaign-offered' ORDER BY seq DESC LIMIT 1",
        &[sql_text(work_id)],
    )?;
    let Some(row) = rows.into_iter().next() else {
        return Ok(None);
    };
    let offer = (|| -> WResult<Offer> {
        let detail = parse_stored(&py_str(&row[3]))
            .map_err(|_| field_bound("stored campaign offer is invalid"))?;
        if !matches!(detail, PyValue::Object(_)) {
            return Err(field_bound("stored campaign offer is invalid"));
        }
        let offer_value = detail.get("offer").cloned().unwrap_or(PyValue::Null);
        parse_offer(&offer_value).map_err(|_| field_bound("stored campaign offer is invalid"))
    })()?;
    Ok(Some((
        row[0].clone(),
        row[1].clone(),
        row[2].clone(),
        offer,
    )))
}

pub fn member_excluded(c: &Connection, work_id: &str) -> WResult<bool> {
    let member = match member_campaign_ref(c, work_id) {
        Ok(Some(member)) => member,
        Ok(None) => return Ok(false),
        Err(error) if error.code == "internal-error" => {
            // A database without campaign tables has no exclusions.
            if table_missing(c, "work_campaigns") || table_missing(c, "work_campaign_members") {
                return Ok(false);
            }
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    let grant = match campaign_offer(c, &member.campaign_work_id) {
        Ok(Some(grant)) => grant,
        Ok(None) => return Ok(false),
        Err(_) => return Ok(true),
    };
    Ok(grant.3.exclusions.contains(&member.repo))
}

pub fn table_missing(c: &Connection, name: &str) -> bool {
    let lookup = query(
        c,
        "SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?",
        &[sql_text(name)],
    );
    match lookup {
        Ok(rows) => rows.is_empty(),
        Err(_) => false,
    }
}

fn item_spec_fingerprint(item: &PyValue) -> String {
    let description = item.get("description").cloned().unwrap_or(PyValue::Null);
    let acceptance = item
        .get("acceptance")
        .cloned()
        .unwrap_or_else(|| PyValue::Array(Vec::new()));
    let payload = py_object(vec![
        ("description", description),
        ("acceptance", acceptance),
    ]);
    sha256_hex(&compact_json(&payload, true, false))
}

pub fn spec_fingerprint(description: &PyValue, acceptance: &PyValue) -> String {
    let payload = py_object(vec![
        ("description", description.clone()),
        ("acceptance", acceptance.clone()),
    ]);
    sha256_hex(&compact_json(&payload, true, false))
}

pub fn member_fingerprint(spec: &str, override_text: &str) -> String {
    let payload = py_object(vec![
        ("spec", PyValue::s(spec)),
        ("override", PyValue::s(override_text)),
    ]);
    sha256_hex(&compact_json(&payload, true, false))
}

fn member_bucket(item: &PyValue, held: &PyValue) -> &'static str {
    let status = item.get("status").and_then(py_text).unwrap_or("");
    if TERMINAL_BUCKETS.contains(&status) {
        return match status {
            "completed" => "completed",
            "canceled" => "canceled",
            _ => "archived",
        };
    }
    if status == "blocked" {
        return "blocked";
    }
    if status == "verifying" {
        return "awaiting_gate";
    }
    let held_state = held.get("state").and_then(py_text).unwrap_or("");
    if matches!(status, "claimed" | "running") || HELD_STATES.contains(&held_state) {
        return "in_flight";
    }
    let attempts = item.get("attempt_count").and_then(py_int).unwrap_or(0);
    if attempts >= ATTEMPT_LIMIT {
        return "attempt_limited";
    }
    "unowned"
}

fn latest_link(c: &Connection, work_id: &str, link_type: &str) -> WResult<PyValue> {
    let rows = query(
        c,
        "SELECT display_ref, url, external_state FROM work_links WHERE work_id = ? AND link_type = ? ORDER BY external_updated_at IS NULL, external_updated_at DESC, synced_at DESC, link_id DESC LIMIT 1",
        &[sql_text(work_id), sql_text(link_type)],
    )?;
    Ok(match rows.into_iter().next() {
        None => PyValue::Null,
        Some(row) => py_object(vec![
            ("display_ref", row[0].clone()),
            ("url", row[1].clone()),
            ("external_state", row[2].clone()),
        ]),
    })
}

fn members(c: &Connection, key: &str, spec: &str) -> WResult<Vec<PyValue>> {
    let rows = query(
        c,
        "SELECT repo, work_id, override, spec_fingerprint FROM work_campaign_members WHERE campaign_key = ? ORDER BY repo ASC",
        &[sql_text(key)],
    )?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let repo = py_str(&row[0]);
        let work_id = py_str(&row[1]);
        let override_text = py_str(&row[2]);
        let stored = py_str(&row[3]);
        let item = get_item(c, &work_id)?;
        let held = current_public(c, &work_id)?;
        let next_action = held.get("next_action");
        let park_kind = next_action
            .and_then(|value| value.get("kind"))
            .and_then(py_text)
            .filter(|kind| {
                matches!(
                    *kind,
                    "await-review" | "await-checks" | "await-merge" | "blocked"
                )
            })
            .map_or(PyValue::Null, PyValue::s);
        let status = item.get("status").cloned().unwrap_or(PyValue::Null);
        let version = item
            .get("version")
            .and_then(py_int)
            .map(PyValue::Int)
            .unwrap_or(PyValue::Null);
        let bucket = member_bucket(&item, &held);
        let attempt_count = item
            .get("attempt_count")
            .and_then(py_int)
            .map(PyValue::Int)
            .unwrap_or(PyValue::Null);
        let drifted = stored != member_fingerprint(spec, &override_text);
        let owner_node = held.get("owner_node").cloned().unwrap_or(PyValue::Null);
        let ownership_state = held.get("state").cloned().unwrap_or(PyValue::Null);
        out.push(py_object(vec![
            ("repo", PyValue::s(&repo)),
            ("work_id", PyValue::s(&work_id)),
            ("status", status),
            ("version", version),
            ("bucket", PyValue::s(bucket)),
            ("attempt_count", attempt_count),
            ("drifted", PyValue::Bool(drifted)),
            ("owner_node", owner_node),
            ("ownership_state", ownership_state),
            ("park_kind", park_kind),
            ("brigade", latest_link(c, &work_id, "brigade")?),
            ("fleet_run", latest_link(c, &work_id, "fleet-run")?),
            ("github", latest_link(c, &work_id, "github")?),
        ]));
    }
    Ok(out)
}

fn summarize(members: &[PyValue]) -> PyValue {
    let mut counts = [0i64; 8];
    for member in members {
        let bucket = member.get("bucket").and_then(py_text).unwrap_or("");
        if let Some(index) = BUCKETS.iter().position(|name| *name == bucket) {
            counts[index] += 1;
        }
    }
    let done = !members.is_empty()
        && BUCKETS
            .iter()
            .enumerate()
            .filter(|(_, bucket)| !TERMINAL_BUCKETS.contains(bucket))
            .all(|(index, _)| counts[index] == 0);
    let drifted = members
        .iter()
        .filter(|member| member.get("drifted").is_some_and(PyValue::truthy))
        .count() as i64;
    let mut fields = vec![("total", PyValue::Int(members.len() as i64))];
    for (bucket, count) in BUCKETS.iter().zip(counts) {
        fields.push((*bucket, PyValue::Int(count)));
    }
    fields.push(("drifted", PyValue::Int(drifted)));
    fields.push(("done", PyValue::Bool(done)));
    py_object(fields)
}

fn campaign_object(c: &Connection, key: &str, members_opt: Option<&[PyValue]>) -> WResult<PyValue> {
    let row = campaign_row(c, key)?;
    let work_id = py_str(&row[1]);
    let item = get_item(c, &work_id)?;
    let spec = item_spec_fingerprint(&item);
    let computed;
    let members_slice = match members_opt {
        Some(members) => members,
        None => {
            computed = members(c, key, &spec)?;
            &computed
        }
    };
    let offer = campaign_offer(c, &work_id)?
        .map(|(_, _, _, offer)| offer.to_py())
        .unwrap_or(PyValue::Null);
    let version = item
        .get("version")
        .and_then(py_int)
        .map(PyValue::Int)
        .unwrap_or(PyValue::Null);
    Ok(py_object(vec![
        ("campaign_key", PyValue::s(&py_str(&row[0]))),
        ("work_id", PyValue::s(&work_id)),
        ("title", item.get("title").cloned().unwrap_or(PyValue::Null)),
        (
            "description",
            item.get("description").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "acceptance",
            item.get("acceptance").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "priority",
            item.get("priority").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "status",
            item.get("status").cloned().unwrap_or(PyValue::Null),
        ),
        ("version", version),
        ("spec_fingerprint", PyValue::s(&spec)),
        ("created_at", PyValue::s(&py_str(&row[2]))),
        ("created_by", PyValue::s(&py_str(&row[3]))),
        ("offer", offer),
        ("summary", summarize(members_slice)),
    ]))
}

pub fn list_campaigns(c: &Connection, q: &Query) -> WResult<PyValue> {
    let limit = parse_limit(q.get("limit"), LIST_DEFAULT, LIST_MAX)?;
    let rows = query(
        c,
        "SELECT campaign_key FROM work_campaigns ORDER BY created_at DESC, campaign_key DESC LIMIT ?",
        &[Sql::Integer(limit as i64)],
    )?;
    let mut campaigns = Vec::with_capacity(rows.len());
    for row in rows {
        let key = py_str(&row[0]);
        campaigns.push(campaign_object(c, &key, None)?);
    }
    Ok(py_object(vec![("campaigns", PyValue::Array(campaigns))]))
}

pub fn show_campaign(c: &Connection, key: &str) -> WResult<PyValue> {
    let row = campaign_row(c, key)?;
    let work_id = py_str(&row[1]);
    let item = get_item(c, &work_id)?;
    let spec = item_spec_fingerprint(&item);
    let member_rows = members(c, key, &spec)?;
    let campaign = campaign_object(c, key, Some(&member_rows))?;
    Ok(py_object(vec![
        ("campaign", campaign),
        ("members", PyValue::Array(member_rows)),
    ]))
}

/// `worklore_campaigns._eligible_campaign` returns the parsed offer authority.
pub struct CampaignGrant {
    pub event_id: PyValue,
    pub offer: Offer,
}

pub fn eligible_campaign(c: &Connection, member: &CampaignMemberRef) -> WResult<CampaignGrant> {
    let campaign = get_item(c, &member.campaign_work_id)?;
    let status = campaign.get("status").and_then(py_text).unwrap_or("");
    let blocker = campaign.get("blocker").is_some_and(PyValue::truthy);
    if TERMINAL_BUCKETS.contains(&status) || matches!(status, "blocked" | "deferred") || blocker {
        return Err(WErr::new(
            "campaign-ineligible",
            "campaign is not eligible for assignment",
        ));
    }
    let Some((event_id, _, _, offer)) = campaign_offer(c, &member.campaign_work_id)? else {
        return Err(WErr::forbidden(
            "campaign has no authorization offer",
            "campaign-not-authorized",
        ));
    };
    Ok(CampaignGrant { event_id, offer })
}

/// Expose item fields used by the ownership admission rules.
pub fn item_review_after(item: &PyValue) -> &PyValue {
    static NULL: PyValue = PyValue::Null;
    item.get("review_after").unwrap_or(&NULL)
}

pub fn item_description(item: &PyValue) -> &PyValue {
    static NULL: PyValue = PyValue::Null;
    item.get("description").unwrap_or(&NULL)
}

pub fn item_acceptance(item: &PyValue) -> &PyValue {
    static NULL: PyValue = PyValue::Null;
    item.get("acceptance").unwrap_or(&NULL)
}

pub fn item_blocker_truthy(item: &PyValue) -> bool {
    item.get("blocker").is_some_and(PyValue::truthy)
}

pub fn item_status_text(item: &PyValue) -> Option<String> {
    item.get("status").and_then(py_text).map(str::to_string)
}

pub fn item_attempt_count(item: &PyValue) -> i64 {
    item.get("attempt_count").and_then(py_int).unwrap_or(0)
}

pub fn member_spec_and_override(c: &Connection, work_id: &str) -> WResult<(String, String)> {
    let rows = query(
        c,
        "SELECT override, spec_fingerprint FROM work_campaign_members WHERE work_id=?",
        &[sql_text(work_id)],
    )?;
    let Some(row) = rows.into_iter().next() else {
        return Err(WErr::field_bound("request field is out of bounds"));
    };
    Ok((py_str(&row[0]), py_str(&row[1])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &str) -> PyValue {
        crate::policy_write::parse_body(raw.as_bytes()).unwrap()
    }

    fn offer_error(raw: &str) -> WErr {
        parse_offer(&parse(raw)).unwrap_err()
    }

    const BASE: &str = r#"{"allowed_nodes":["node-a"],"per_node_concurrency":1,"attempt_budget":{"cap":2,"source_ref":"budget-ref"},"authorization_ref":"auth-ref","exclusions":[]}"#;

    fn with(field: &str, value: &str) -> String {
        let mut offer = parse(BASE);
        offer.set(field, parse(value));
        offer.to_json()
    }

    fn with_budget(cap: &str, source_ref: &str) -> String {
        let mut offer = parse(BASE);
        offer.set(
            "attempt_budget",
            parse(&format!(r#"{{"cap":{cap},"source_ref":{source_ref}}}"#)),
        );
        offer.to_json()
    }

    fn assert_error(error: WErr, code: &str, message: &str) {
        assert_eq!(error.code, code, "{error:?}");
        assert_eq!(error.message, message, "{error:?}");
    }

    #[test]
    fn ownership_node_and_reference_match_python_text_rules() {
        let error = offer_error(&with("allowed_nodes", r#"["/etc/passwd"]"#));
        assert_error(
            error,
            "private-data",
            "ownership metadata must not contain absolute paths",
        );
        let error = offer_error(&with("allowed_nodes", r#"["C:\\foo"]"#));
        assert_error(
            error,
            "private-data",
            "ownership metadata must not contain absolute paths",
        );
        let error = offer_error(&with("allowed_nodes", r#"["\\\\server\\share"]"#));
        assert_error(
            error,
            "private-data",
            "ownership metadata must not contain absolute paths",
        );
        let error = offer_error(&with("allowed_nodes", r#"["/home/alice"]"#)); // <!-- content-guard: allow home-path -->
        assert_error(
            error,
            "private-data",
            "node must not contain a private home path",
        );
        let error = offer_error(&with("allowed_nodes", r#"["   "]"#));
        assert_error(error, "field-bound", "ownership text must not be blank");
        let error = offer_error(&with("allowed_nodes", "[\"\\u2028\"]"));
        assert_error(error, "field-bound", "ownership text must be a single line");
        let error = offer_error(&with("allowed_nodes", r#"["bad node"]"#));
        assert_error(error, "field-bound", "ownership node is invalid");

        for value in [r#""/etc/passwd""#, r#""C:\\foo""#, r#""\\\\server\\share""#] {
            let error = offer_error(&with("authorization_ref", value));
            assert_error(
                error,
                "private-data",
                "ownership metadata must not contain absolute paths",
            );
            let error = offer_error(&with_budget("2", value));
            assert_error(
                error,
                "private-data",
                "ownership metadata must not contain absolute paths",
            );
        }
        let error = offer_error(&with("authorization_ref", r#""   ""#));
        assert_error(error, "field-bound", "ownership text must not be blank");
        let error = offer_error(&with_budget("2", r#""   ""#));
        assert_error(error, "field-bound", "ownership text must not be blank");
        let error = offer_error(&with_budget("2", "\"\\u2029\""));
        assert_error(error, "field-bound", "ownership text must be a single line");

        // The text checks pass first; the evidence-reference regex still
        // rejects a slash in a relative-looking reference.
        let with_slash = parse(BASE);
        assert!(parse_offer(&with_slash).is_ok());
        let error = offer_error(&with("authorization_ref", r#""owner/repo""#));
        assert_error(error, "field-bound", "ownership reference is invalid");
    }

    #[test]
    fn parse_offer_validation_order_matches_python() {
        // per_node_concurrency is validated after exclusions.
        let mut offer = parse(
            r#"{"allowed_nodes":["node-a"],"per_node_concurrency":0,"attempt_budget":{"cap":2,"source_ref":"budget-ref"},"authorization_ref":"auth-ref","exclusions":"bad"}"#,
        );
        assert_error(
            parse_offer(&offer).unwrap_err(),
            "field-bound",
            "ownership array is out of bounds",
        );
        offer.set("exclusions", parse(r#"["x/y","X/Y"]"#));
        offer.set("per_node_concurrency", parse("33"));
        assert_error(
            parse_offer(&offer).unwrap_err(),
            "field-bound",
            "campaign exclusions must be distinct repository identities",
        );
        offer.set("exclusions", parse(r#"[]"#));
        offer.set("attempt_budget", parse(r#""bad""#));
        offer.set("per_node_concurrency", parse("0"));
        assert_error(
            parse_offer(&offer).unwrap_err(),
            "field-bound",
            "ownership field must be an object",
        );
        offer.set("exclusions", parse(r#""bad""#));
        assert_error(
            parse_offer(&offer).unwrap_err(),
            "field-bound",
            "ownership field must be an object",
        );

        // Budget object shape precedes exclusions; cap precedes source_ref.
        let mut offer = parse(BASE);
        offer.set(
            "attempt_budget",
            parse(r#"{"cap":0,"source_ref":"/etc/passwd"}"#),
        );
        assert_error(
            parse_offer(&offer).unwrap_err(),
            "field-bound",
            "ownership integer is out of bounds",
        );
        offer.set("exclusions", parse(r#""bad""#));
        assert_error(
            parse_offer(&offer).unwrap_err(),
            "field-bound",
            "ownership array is out of bounds",
        );

        // Per-node concurrency precedes cap; source_ref precedes auth ref.
        let mut offer = parse(BASE);
        offer.set(
            "attempt_budget",
            parse(r#"{"cap":0,"source_ref":"/etc/passwd"}"#),
        );
        offer.set("authorization_ref", parse(r#""   ""#));
        offer.set("per_node_concurrency", parse("0"));
        assert_error(
            parse_offer(&offer).unwrap_err(),
            "field-bound",
            "ownership integer is out of bounds",
        );
        offer.set("per_node_concurrency", parse("1"));
        offer.set(
            "attempt_budget",
            parse(r#"{"cap":2,"source_ref":"/etc/passwd"}"#),
        );
        assert_error(
            parse_offer(&offer).unwrap_err(),
            "private-data",
            "ownership metadata must not contain absolute paths",
        );

        // Authorization ref precedes lease_seconds.
        offer.set(
            "attempt_budget",
            parse(r#"{"cap":2,"source_ref":"budget-ref"}"#),
        );
        offer.set("lease_seconds", parse("0"));
        assert_error(
            parse_offer(&offer).unwrap_err(),
            "field-bound",
            "ownership text must not be blank",
        );
        offer.set("authorization_ref", parse(r#""auth-ref""#));
        assert_error(
            parse_offer(&offer).unwrap_err(),
            "field-bound",
            "ownership integer is out of bounds",
        );

        // Invalid node wins over a malformed budget.
        let mut offer = parse(BASE);
        offer.set("allowed_nodes", parse(r#"["bad node"]"#));
        offer.set("attempt_budget", parse(r#""bad""#));
        assert_error(
            parse_offer(&offer).unwrap_err(),
            "field-bound",
            "ownership node is invalid",
        );
        offer.set("allowed_nodes", parse(r#"["/etc/passwd"]"#));
        assert_error(
            parse_offer(&offer).unwrap_err(),
            "private-data",
            "ownership metadata must not contain absolute paths",
        );
    }

    #[test]
    fn big_integers_stay_integers_in_offer_bounds() {
        let error = offer_error(&with("per_node_concurrency", "100000000000000000000"));
        assert_error(error, "field-bound", "ownership integer is out of bounds");
        let error = offer_error(&with("lease_seconds", "-100000000000000000000"));
        assert_error(error, "field-bound", "ownership integer is out of bounds");
        let error = offer_error(&with("per_node_concurrency", "-0"));
        assert_error(error, "field-bound", "ownership integer is out of bounds");
    }
}
