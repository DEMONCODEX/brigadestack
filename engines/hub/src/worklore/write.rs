//! Native Worklore mutations matching `worklore_http`, `worklore_store`,
//! `worklore_validate`, `worklore_edges` and `work_cmd.edges`.
//!
//! Phase 1 ports item create/patch/transition and edge add/remove. Every
//! other mutation classifies as [`MutationRoute::Proxy`] and stays on the
//! Python upstream before any write or side effect.

use super::campaigns::{self, Offer};
use super::graph::{self, Edge, RawEdge, Task};
use super::query::{
    assert_no_private_data, contains_controls, parse_py_digit_int, py_is_digit,
    unquote_path_segment,
};
use super::store::{LinkSummary, Row, row_to_item, value_to_py};
use super::{
    WErr, compact_json, load_json_list, parse_stored, py_int, py_object, py_str, py_text,
    sha256_hex, utc_now,
};
use crate::policy::PyValue;
use crate::wire::py_trim;
use crate::writer::{ApplyError, Command, ReadTx, WriteTx};
use rusqlite::types::Value as Sql;
use serde_json::json;
use std::collections::{HashMap, HashSet};

const TITLE_MAX: usize = 240;
const DESCRIPTION_MAX: usize = 8000;
const SCOPE_MAX: usize = 128;
const BLOCKER_MAX: usize = 2000;
const ACCEPTANCE_ITEM_MAX: usize = 400;
const ACCEPTANCE_MAX_ITEMS: usize = 20;
const BURN_RANK_MAX: i64 = 10000;
const TIMESTAMP_MAX: usize = 64;
const IDEMPOTENCY_KEY_MAX: usize = 256;
const READY_MAX_EDGES: usize = 4000;
const REPO_MAX: usize = 255;

const KINDS: [&str; 8] = [
    "repo",
    "fleet",
    "research",
    "writing",
    "admin",
    "experiment",
    "idea",
    "other",
];
const PRIORITIES: [&str; 4] = ["low", "normal", "high", "urgent"];
const TOKEN_APPETITES: [&str; 4] = ["small", "medium", "large", "max"];
const EXECUTION_MODES: [&str; 3] = ["manual", "agent", "agent-with-review"];
const CREATE_FIELDS: [&str; 13] = [
    "title",
    "kind",
    "description",
    "scope",
    "priority",
    "burn_eligible",
    "burn_rank",
    "token_appetite",
    "execution_mode",
    "acceptance",
    "blocker",
    "review_after",
    "spend_by",
];
const ITEM_COLUMNS: &str = "work_id, title, description, kind, scope, status, priority, burn_eligible, burn_rank, token_appetite, execution_mode, acceptance_json, blocker, review_after, spend_by, ready_at, attempt_count, version, created_at, updated_at, archived_at";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MutationRoute {
    Proxy,
    CreateItem,
    PatchItem(String),
    Transition(String),
    EdgesPost,
    EdgeDelete(String),
    CreateCampaign,
}

/// Classify one non-GET `/work/*` request. Unported paths and methods are
/// `Proxy`: the caller leaves the request to Python untouched.
pub fn classify(method: &str, path: &str) -> MutationRoute {
    let raw_path = path.split_once('?').map_or(path, |(before, _)| before);
    let parts: Vec<&str> = raw_path
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    if parts.first().copied() != Some("work") {
        return MutationRoute::Proxy;
    }
    let rest = &parts[1..];
    match method.to_ascii_uppercase().as_str() {
        "POST" if rest == ["items"] => MutationRoute::CreateItem,
        "POST" if rest == ["campaigns"] => MutationRoute::CreateCampaign,
        "POST" if rest == ["edges"] => MutationRoute::EdgesPost,
        "POST" if rest.len() >= 2 && rest[0] == "items" => {
            if rest.len() == 3 && rest[2] == "transitions" {
                MutationRoute::Transition(rest[1].to_string())
            } else {
                MutationRoute::Proxy
            }
        }
        "PATCH" if rest.len() == 2 && rest[0] == "items" => {
            MutationRoute::PatchItem(rest[1].to_string())
        }
        "DELETE" if rest.len() == 2 && rest[0] == "edges" => {
            MutationRoute::EdgeDelete(unquote_path_segment(rest[1]))
        }
        _ => MutationRoute::Proxy,
    }
}

/// Header values Python passes through `worklore_http.Request.headers`.
#[derive(Clone, Debug, Default)]
pub struct RequestHeaders {
    pub if_match: Option<String>,
    pub idempotency_key: Option<String>,
}

/// The authenticated caller plus the request-scoped operator resolution.
#[derive(Clone, Debug)]
pub struct Caller {
    pub node_id: Option<String>,
    pub is_admin: bool,
    pub is_operator: bool,
}

impl Caller {
    pub fn from_node(node_id: Option<String>, operator_nodes: &[String]) -> Self {
        let is_admin = node_id.is_none();
        let is_operator = !is_admin
            && node_id
                .as_deref()
                .is_some_and(|node| !node.is_empty() && operator_nodes.iter().any(|n| n == node));
        Self {
            node_id,
            is_admin,
            is_operator,
        }
    }
}

/// `worklore_http._dispatch` caller checks plus `_require_operator`.
pub fn guard(caller: &Caller) -> Result<(), WErr> {
    if !caller.is_admin && caller.node_id.as_deref().is_none_or(str::is_empty) {
        return Err(WErr::new("unauthorized", "unauthorized"));
    }
    if !caller.is_admin && caller.node_id.as_deref() == Some("admin") {
        return Err(WErr::forbidden(
            "node id 'admin' is reserved for the hub admin token",
            "forbidden",
        ));
    }
    if !caller.is_admin && !caller.is_operator {
        return Err(WErr::forbidden("operator token required", "forbidden"));
    }
    Ok(())
}

pub trait Seeds: Send + Sync {
    /// `secrets.token_hex(12)`: 24 lowercase hex characters.
    fn token_hex(&self) -> std::io::Result<String>;
}

pub struct OsSeeds;

impl Seeds for OsSeeds {
    fn token_hex(&self) -> std::io::Result<String> {
        let mut raw = [0u8; 12];
        crate::platform::random_bytes(&mut raw)?;
        let mut out = String::with_capacity(24);
        for byte in raw {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
        Ok(out)
    }
}

pub struct WriteCommand {
    pub route: MutationRoute,
    pub body: PyValue,
    pub headers: RequestHeaders,
    pub key: String,
    pub admin: String,
    pub operator_nodes: Vec<String>,
    pub clock: Option<String>,
    pub seeds: Box<dyn Seeds>,
}

type TResult<T> = Result<T, WriteErr>;

#[derive(Debug)]
enum WriteErr {
    Domain(WErr),
    Sql(rusqlite::Error),
}

impl From<WErr> for WriteErr {
    fn from(error: WErr) -> Self {
        Self::Domain(error)
    }
}
impl From<rusqlite::Error> for WriteErr {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sql(error)
    }
}

fn field_bound<T>(message: impl Into<String>) -> TResult<T> {
    Err(WErr::field_bound(&message.into()).into())
}

fn query_rows<T: ReadTx + ?Sized>(tx: &T, sql: &str, params: &[Sql]) -> rusqlite::Result<Vec<Row>> {
    let rows = tx.query(sql, params)?;
    Ok(rows
        .into_iter()
        .map(|row| row.into_iter().map(value_to_py).collect())
        .collect())
}

fn table_exists<T: ReadTx + ?Sized>(tx: &T, name: &str) -> rusqlite::Result<bool> {
    let rows = query_rows(
        tx,
        "SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?",
        &[Sql::Text(name.to_string())],
    )?;
    Ok(!rows.is_empty())
}

fn load_json_field(value: &PyValue) -> TResult<Vec<PyValue>> {
    if !value.truthy() {
        return Ok(Vec::new());
    }
    let raw = py_str(value);
    Ok(load_json_list(Some(&raw))?)
}

fn link_summary<T: ReadTx + ?Sized>(tx: &T, work_id: &str) -> TResult<LinkSummary> {
    let source_types = ["brigade", "github"];
    let params = [
        Sql::Text(work_id.to_string()),
        Sql::Text(source_types[0].to_string()),
        Sql::Text(source_types[1].to_string()),
    ];
    let has_source = query_rows(
        tx,
        "SELECT 1 FROM work_links WHERE work_id = ? AND link_type IN (?, ?) LIMIT 1",
        &params,
    )?;
    let eligible = query_rows(
        tx,
        "SELECT 1 FROM work_links WHERE work_id = ? AND source_policy = 'eligible' AND link_type IN (?, ?) AND stale_at IS NULL LIMIT 1",
        &params,
    )?;
    let mut authoritative: Option<(PyValue, String, String)> = None;
    for link_type in source_types {
        let rows = query_rows(
            tx,
            "SELECT source_acceptance_json, synced_at, link_id FROM work_links WHERE work_id = ? AND source_policy = 'eligible' AND link_type = ? ORDER BY synced_at ASC, link_id ASC LIMIT 1",
            &[
                Sql::Text(work_id.to_string()),
                Sql::Text(link_type.to_string()),
            ],
        )?;
        if let Some(row) = rows.first() {
            let key = (py_str(&row[1]), py_str(&row[2]));
            let replace = match &authoritative {
                None => true,
                Some((_, synced, link)) => key < (synced.clone(), link.clone()),
            };
            if replace {
                authoritative = Some((row[0].clone(), key.0, key.1));
            }
        }
    }
    let mut blocking_policy = None;
    for policy in ["closed", "completed", "label-removed"] {
        let rows = query_rows(
            tx,
            "SELECT 1 FROM work_links WHERE work_id = ? AND source_policy = ? AND link_type IN (?, ?) AND stale_at IS NULL LIMIT 1",
            &[
                Sql::Text(work_id.to_string()),
                Sql::Text(policy.to_string()),
                Sql::Text(source_types[0].to_string()),
                Sql::Text(source_types[1].to_string()),
            ],
        )?;
        if !rows.is_empty() {
            blocking_policy = Some(policy.to_string());
            break;
        }
    }
    let source_acceptance = match &authoritative {
        Some((raw, _, _)) => load_json_field(raw)?,
        None => Vec::new(),
    };
    Ok(LinkSummary {
        blocking_policy,
        source_acceptance,
        has_source_link: !has_source.is_empty(),
        has_eligible_non_stale_source_link: !eligible.is_empty(),
    })
}

fn item_row<T: ReadTx + ?Sized>(tx: &T, work_id: &str) -> TResult<Option<Row>> {
    let rows = query_rows(
        tx,
        &format!("SELECT {ITEM_COLUMNS} FROM work_items WHERE work_id = ?"),
        &[Sql::Text(work_id.to_string())],
    )?;
    Ok(rows.into_iter().next())
}

fn loaded_item<T: ReadTx + ?Sized>(tx: &T, work_id: &str) -> TResult<PyValue> {
    let row = item_row(tx, work_id)?.ok_or_else(|| WErr::not_found("work item not found"))?;
    let summary = link_summary(tx, work_id)?;
    Ok(row_to_item(&row, &summary)?)
}

fn opt_sql(value: Option<&str>) -> Sql {
    value.map_or(Sql::Null, |text| Sql::Text(text.to_string()))
}

fn opt_text(value: &PyValue) -> Option<String> {
    match value {
        PyValue::Null => None,
        PyValue::Str(text) => Some(text.clone()),
        other => Some(py_str(other)),
    }
}

fn text_value(value: &PyValue) -> String {
    match value {
        PyValue::Str(text) => text.clone(),
        PyValue::Null => String::new(),
        other => py_str(other),
    }
}

#[derive(Clone, Debug)]
struct ItemRecord {
    work_id: String,
    title: String,
    description: String,
    kind: String,
    scope: Option<String>,
    status: String,
    priority: String,
    burn_eligible: bool,
    burn_rank: i64,
    token_appetite: String,
    execution_mode: String,
    acceptance: Vec<String>,
    blocker: Option<String>,
    review_after: Option<String>,
    spend_by: Option<String>,
    ready_at: Option<String>,
    attempt_count: i64,
    version: i64,
    created_at: String,
    updated_at: String,
    archived_at: Option<String>,
}

impl ItemRecord {
    fn insert<T: WriteTx + ?Sized>(&self, tx: &T) -> rusqlite::Result<()> {
        let acceptance = PyValue::Array(
            self.acceptance
                .iter()
                .map(|text| PyValue::Str(text.clone()))
                .collect(),
        )
        .to_json();
        tx.execute(
            "INSERT INTO work_items (work_id, title, description, kind, scope, status, priority, burn_eligible, burn_rank, token_appetite, execution_mode, acceptance_json, blocker, review_after, spend_by, ready_at, attempt_count, version, created_at, updated_at, archived_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                Sql::Text(self.work_id.clone()),
                Sql::Text(self.title.clone()),
                Sql::Text(self.description.clone()),
                Sql::Text(self.kind.clone()),
                opt_sql(self.scope.as_deref()),
                Sql::Text(self.status.clone()),
                Sql::Text(self.priority.clone()),
                Sql::Integer(i64::from(self.burn_eligible)),
                Sql::Integer(self.burn_rank),
                Sql::Text(self.token_appetite.clone()),
                Sql::Text(self.execution_mode.clone()),
                Sql::Text(acceptance),
                opt_sql(self.blocker.as_deref()),
                opt_sql(self.review_after.as_deref()),
                opt_sql(self.spend_by.as_deref()),
                opt_sql(self.ready_at.as_deref()),
                Sql::Integer(self.attempt_count),
                Sql::Integer(self.version),
                Sql::Text(self.created_at.clone()),
                Sql::Text(self.updated_at.clone()),
                opt_sql(self.archived_at.as_deref()),
            ],
        )?;
        Ok(())
    }

    fn update<T: WriteTx + ?Sized>(&self, tx: &T) -> rusqlite::Result<()> {
        let acceptance = PyValue::Array(
            self.acceptance
                .iter()
                .map(|text| PyValue::Str(text.clone()))
                .collect(),
        )
        .to_json();
        tx.execute(
            "UPDATE work_items SET title = ?, description = ?, kind = ?, scope = ?, status = ?, priority = ?, burn_eligible = ?, burn_rank = ?, token_appetite = ?, execution_mode = ?, acceptance_json = ?, blocker = ?, review_after = ?, spend_by = ?, ready_at = ?, attempt_count = ?, version = ?, created_at = ?, updated_at = ?, archived_at = ? WHERE work_id = ?",
            &[
                Sql::Text(self.title.clone()),
                Sql::Text(self.description.clone()),
                Sql::Text(self.kind.clone()),
                opt_sql(self.scope.as_deref()),
                Sql::Text(self.status.clone()),
                Sql::Text(self.priority.clone()),
                Sql::Integer(i64::from(self.burn_eligible)),
                Sql::Integer(self.burn_rank),
                Sql::Text(self.token_appetite.clone()),
                Sql::Text(self.execution_mode.clone()),
                Sql::Text(acceptance),
                opt_sql(self.blocker.as_deref()),
                opt_sql(self.review_after.as_deref()),
                opt_sql(self.spend_by.as_deref()),
                opt_sql(self.ready_at.as_deref()),
                Sql::Integer(self.attempt_count),
                Sql::Integer(self.version),
                Sql::Text(self.created_at.clone()),
                Sql::Text(self.updated_at.clone()),
                opt_sql(self.archived_at.as_deref()),
                Sql::Text(self.work_id.clone()),
            ],
        )?;
        Ok(())
    }

    fn from_projection(current: &PyValue, work_id: &str) -> TResult<Self> {
        let acceptance = match current.get("acceptance") {
            Some(PyValue::Array(items)) => items.iter().map(text_value).collect(),
            _ => Vec::new(),
        };
        Ok(Self {
            work_id: work_id.to_string(),
            title: text_value(current.get("title").unwrap_or(&PyValue::Null)),
            description: text_value(current.get("description").unwrap_or(&PyValue::Null)),
            kind: text_value(current.get("kind").unwrap_or(&PyValue::Null)),
            scope: current.get("scope").and_then(opt_text),
            status: text_value(current.get("status").unwrap_or(&PyValue::Null)),
            priority: text_value(current.get("priority").unwrap_or(&PyValue::Null)),
            burn_eligible: current.get("burn_eligible").is_some_and(PyValue::truthy),
            burn_rank: current.get("burn_rank").and_then(py_int).unwrap_or(0),
            token_appetite: text_value(current.get("token_appetite").unwrap_or(&PyValue::Null)),
            execution_mode: text_value(current.get("execution_mode").unwrap_or(&PyValue::Null)),
            acceptance,
            blocker: current.get("blocker").and_then(opt_text),
            review_after: current.get("review_after").and_then(opt_text),
            spend_by: current.get("spend_by").and_then(opt_text),
            ready_at: current.get("ready_at").and_then(opt_text),
            attempt_count: current.get("attempt_count").and_then(py_int).unwrap_or(0),
            version: current.get("version").and_then(py_int).unwrap_or(0),
            created_at: text_value(current.get("created_at").unwrap_or(&PyValue::Null)),
            updated_at: text_value(current.get("updated_at").unwrap_or(&PyValue::Null)),
            archived_at: current.get("archived_at").and_then(opt_text),
        })
    }
}

#[derive(Clone, Debug)]
struct CreateFields {
    title: String,
    kind: String,
    description: String,
    scope: Option<String>,
    priority: String,
    burn_eligible: i64,
    burn_rank: i64,
    token_appetite: String,
    execution_mode: String,
    acceptance: Vec<String>,
    blocker: Option<String>,
    review_after: Option<String>,
    spend_by: Option<String>,
}

impl CreateFields {
    fn fingerprint(&self) -> String {
        let value = PyValue::Object(vec![
            ("title".into(), PyValue::s(&self.title)),
            ("kind".into(), PyValue::s(&self.kind)),
            ("description".into(), PyValue::s(&self.description)),
            (
                "scope".into(),
                self.scope.clone().map_or(PyValue::Null, PyValue::Str),
            ),
            ("priority".into(), PyValue::s(&self.priority)),
            ("burn_eligible".into(), PyValue::Int(self.burn_eligible)),
            ("burn_rank".into(), PyValue::Int(self.burn_rank)),
            ("token_appetite".into(), PyValue::s(&self.token_appetite)),
            ("execution_mode".into(), PyValue::s(&self.execution_mode)),
            (
                "acceptance".into(),
                PyValue::Array(self.acceptance.iter().map(|s| PyValue::s(s)).collect()),
            ),
            (
                "blocker".into(),
                self.blocker.clone().map_or(PyValue::Null, PyValue::Str),
            ),
            (
                "review_after".into(),
                self.review_after
                    .clone()
                    .map_or(PyValue::Null, PyValue::Str),
            ),
            (
                "spend_by".into(),
                self.spend_by.clone().map_or(PyValue::Null, PyValue::Str),
            ),
        ]);
        sha256_hex(&compact_json(&value, true, false))
    }

    fn item_record(&self, work_id: String, now: &str) -> ItemRecord {
        ItemRecord {
            work_id,
            title: self.title.clone(),
            description: self.description.clone(),
            kind: self.kind.clone(),
            scope: self.scope.clone(),
            status: "captured".into(),
            priority: self.priority.clone(),
            burn_eligible: self.burn_eligible != 0,
            burn_rank: self.burn_rank,
            token_appetite: self.token_appetite.clone(),
            execution_mode: self.execution_mode.clone(),
            acceptance: self.acceptance.clone(),
            blocker: self.blocker.clone(),
            review_after: self.review_after.clone(),
            spend_by: self.spend_by.clone(),
            ready_at: None,
            attempt_count: 0,
            version: 1,
            created_at: now.to_string(),
            updated_at: now.to_string(),
            archived_at: None,
        }
    }
}

fn get_field<'a>(fields: &'a [(String, PyValue)], key: &str) -> Option<&'a PyValue> {
    fields.iter().find(|(name, _)| name == key).map(|(_, v)| v)
}

fn get_or_null<'a>(fields: &'a [(String, PyValue)], key: &str) -> &'a PyValue {
    static NULL: PyValue = PyValue::Null;
    get_field(fields, key).unwrap_or(&NULL)
}

fn safe_text(value: &PyValue, field: &str, max_len: usize, min_len: usize) -> TResult<String> {
    let Some(text) = py_text(value) else {
        return field_bound(format!("{field} must be a string"));
    };
    if contains_controls(text) {
        return field_bound(format!("{field} must not contain control characters"));
    }
    let length = text.chars().count();
    if length < min_len || length > max_len {
        return field_bound(format!("{field} must be {min_len} to {max_len} characters"));
    }
    assert_no_private_data(text, field)?;
    Ok(text.to_string())
}

fn safe_optional_text(
    value: &PyValue,
    field: &str,
    max_len: usize,
    min_len: usize,
) -> TResult<Option<String>> {
    if matches!(value, PyValue::Null) {
        return Ok(None);
    }
    safe_text(value, field, max_len, min_len).map(Some)
}

fn require_str(value: &PyValue, field: &str, max_len: usize, min_len: usize) -> TResult<String> {
    let Some(text) = py_text(value) else {
        return field_bound(format!("{field} must be a string"));
    };
    if contains_controls(text) {
        return field_bound(format!("{field} must not contain control characters"));
    }
    let length = text.chars().count();
    if length < min_len || length > max_len {
        return field_bound(format!("{field} must be {min_len} to {max_len} characters"));
    }
    Ok(text.to_string())
}

fn py_list_repr(items: &[&str]) -> String {
    let mut sorted = items.to_vec();
    sorted.sort();
    let inner = sorted
        .iter()
        .map(|item| format!("'{item}'"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{inner}]")
}

fn choice(value: &PyValue, field: &str, allowed: &[&str]) -> TResult<String> {
    match value {
        PyValue::Str(text) if allowed.contains(&text.as_str()) && !contains_controls(text) => {
            Ok(text.clone())
        }
        _ => field_bound(format!("{field} must be one of {}", py_list_repr(allowed))),
    }
}

fn int_flag(value: &PyValue, field: &str) -> TResult<i64> {
    match value {
        PyValue::Bool(flag) => Ok(i64::from(*flag)),
        PyValue::Int(0) | PyValue::Int(1) => Ok(match value {
            PyValue::Int(v) => *v,
            _ => 0,
        }),
        PyValue::UInt(0) | PyValue::UInt(1) => Ok(match value {
            PyValue::UInt(v) => *v as i64,
            _ => 0,
        }),
        PyValue::Float(f) if *f == 0.0 || *f == 1.0 => Ok(*f as i64),
        _ => field_bound(format!("{field} must be a boolean")),
    }
}

fn burn_rank(value: &PyValue) -> TResult<i64> {
    let parsed = match value {
        PyValue::Bool(_) => return field_bound("burn_rank must be an integer"),
        PyValue::Int(v) => *v,
        PyValue::UInt(v) => match i64::try_from(*v) {
            Ok(v) if v <= BURN_RANK_MAX => v,
            Ok(_) => return field_bound(format!("burn_rank must be 0 to {BURN_RANK_MAX}")),
            Err(_) => return field_bound(format!("burn_rank must be 0 to {BURN_RANK_MAX}")),
        },
        PyValue::BigInt(v) => match v.parse::<i64>() {
            Ok(parsed) if (0..=BURN_RANK_MAX).contains(&parsed) => parsed,
            _ => return field_bound(format!("burn_rank must be 0 to {BURN_RANK_MAX}")),
        },
        _ => return field_bound("burn_rank must be an integer"),
    };
    if !(0..=BURN_RANK_MAX).contains(&parsed) {
        return field_bound(format!("burn_rank must be 0 to {BURN_RANK_MAX}"));
    }
    Ok(parsed)
}

fn parse_timestamp(value: &PyValue, field: &str) -> TResult<Option<String>> {
    if matches!(value, PyValue::Null) {
        return Ok(None);
    }
    let text = require_str(value, field, TIMESTAMP_MAX, 0)?;
    if text.is_empty() {
        return Ok(None);
    }
    if super::parse_iso_us(&text).is_none() {
        return field_bound(format!("{field} must be an ISO-8601 timestamp"));
    }
    Ok(Some(text))
}

fn acceptance_items(value: Option<&PyValue>, required: bool) -> TResult<Vec<String>> {
    let items: &[PyValue] = match value {
        None => &[],
        Some(PyValue::Null) => &[],
        Some(PyValue::Array(items)) => items,
        Some(_) => return field_bound("acceptance must be an array of strings"),
    };
    if required && items.is_empty() {
        return Err(WErr::new("acceptance-required", "acceptance is required").into());
    }
    if items.len() > ACCEPTANCE_MAX_ITEMS {
        if required {
            return Err(WErr::new(
                "acceptance-required",
                format!("acceptance must have at most {ACCEPTANCE_MAX_ITEMS} items"),
            )
            .into());
        }
        return field_bound(format!(
            "acceptance must have at most {ACCEPTANCE_MAX_ITEMS} items"
        ));
    }
    let mut parsed = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let field = format!("acceptance[{index}]");
        let text = safe_text(item, &field, ACCEPTANCE_ITEM_MAX, 1)?;
        if py_trim(&text).is_empty() {
            return field_bound(format!("{field} must be a non-empty string"));
        }
        parsed.push(text);
    }
    if required && parsed.is_empty() {
        return Err(WErr::new("acceptance-required", "acceptance is required").into());
    }
    Ok(parsed)
}

fn parse_create(raw: &[(String, PyValue)]) -> TResult<CreateFields> {
    if let Some((unknown, _)) = raw
        .iter()
        .find(|(name, _)| !CREATE_FIELDS.contains(&name.as_str()))
    {
        return Err(WErr::unknown_field(unknown).into());
    }
    if get_field(raw, "title").is_none() || get_field(raw, "kind").is_none() {
        return field_bound("title and kind are required");
    }
    let title = safe_text(get_field(raw, "title").unwrap(), "title", TITLE_MAX, 1)?;
    let kind = choice(get_field(raw, "kind").unwrap(), "kind", &KINDS)?;
    let description = safe_optional_text(
        get_field(raw, "description").unwrap_or(&PyValue::Str(String::new())),
        "description",
        DESCRIPTION_MAX,
        0,
    )?
    .unwrap_or_default();
    let scope = safe_optional_text(get_or_null(raw, "scope"), "scope", SCOPE_MAX, 0)?;
    let priority = choice(
        get_field(raw, "priority").unwrap_or(&PyValue::s("normal")),
        "priority",
        &PRIORITIES,
    )?;
    let burn_eligible = int_flag(
        get_field(raw, "burn_eligible").unwrap_or(&PyValue::Int(0)),
        "burn_eligible",
    )?;
    let burn_rank = burn_rank(get_field(raw, "burn_rank").unwrap_or(&PyValue::Int(1000)))?;
    let token_appetite = choice(
        get_field(raw, "token_appetite").unwrap_or(&PyValue::s("medium")),
        "token_appetite",
        &TOKEN_APPETITES,
    )?;
    let execution_mode = choice(
        get_field(raw, "execution_mode").unwrap_or(&PyValue::s("manual")),
        "execution_mode",
        &EXECUTION_MODES,
    )?;
    let acceptance = acceptance_items(get_field(raw, "acceptance"), false)?;
    let blocker = safe_optional_text(get_or_null(raw, "blocker"), "blocker", BLOCKER_MAX, 0)?;
    let review_after = parse_timestamp(get_or_null(raw, "review_after"), "review_after")?;
    let spend_by = parse_timestamp(get_or_null(raw, "spend_by"), "spend_by")?;
    Ok(CreateFields {
        title,
        kind,
        description,
        scope,
        priority,
        burn_eligible,
        burn_rank,
        token_appetite,
        execution_mode,
        acceptance,
        blocker,
        review_after,
        spend_by,
    })
}

fn can_transition(current: &str, target: &str) -> bool {
    let allowed: &[&str] = match current {
        "captured" => &["defining", "ready", "canceled"],
        "defining" => &["ready", "deferred", "canceled"],
        "ready" => &["claimed", "deferred", "canceled"],
        "claimed" => &["running", "blocked", "canceled"],
        "running" => &["verifying", "blocked", "canceled"],
        "verifying" => &["completed", "blocked", "canceled"],
        "deferred" => &["ready", "canceled"],
        "blocked" => &["ready", "canceled"],
        "completed" => &["archived"],
        "canceled" => &["archived"],
        _ => &[],
    };
    allowed.contains(&target)
}

fn parse_if_match(raw: Option<&str>) -> TResult<i64> {
    let Some(raw) = raw else {
        return Err(WErr::new("if-match-required", "If-Match is required").into());
    };
    if raw.is_empty() {
        return Err(WErr::new("if-match-required", "If-Match is required").into());
    }
    let text = py_trim(raw);
    if text.is_empty() || text.chars().count() > 10 || !text.chars().all(py_is_digit) {
        return Err(WErr::new("if-match-required", "If-Match is required").into());
    }
    match parse_py_digit_int(text) {
        Some(value) => Ok(value),
        None => Err(WErr::field_bound("request field is out of bounds").into()),
    }
}

#[allow(clippy::too_many_arguments)]
fn append_event<T: WriteTx + ?Sized>(
    tx: &T,
    seeds: &dyn Seeds,
    work_id: &str,
    event_type: &str,
    from_status: Option<&str>,
    to_status: Option<&str>,
    actor_type: &str,
    actor_id: &str,
    node_id: Option<&str>,
    now: &str,
    detail: &PyValue,
) -> TResult<()> {
    let event_id = mint(seeds, "evt-")?;
    tx.execute(
        "INSERT INTO work_events (work_id, event_id, event_type, from_status, to_status, actor_type, actor_id, node_id, run_id, detail_json, occurred_at, received_at, seq) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT COALESCE(MAX(seq), 0) + 1 FROM work_events))",
        &[
            Sql::Text(work_id.to_string()),
            Sql::Text(event_id),
            Sql::Text(event_type.to_string()),
            opt_sql(from_status),
            opt_sql(to_status),
            Sql::Text(actor_type.to_string()),
            Sql::Text(actor_id.to_string()),
            opt_sql(node_id),
            Sql::Null,
            Sql::Text(detail.to_json()),
            Sql::Text(now.to_string()),
            Sql::Text(now.to_string()),
        ],
    )?;
    Ok(())
}

fn mint(seeds: &dyn Seeds, prefix: &str) -> TResult<String> {
    match seeds.token_hex() {
        Ok(hex) => Ok(format!("{prefix}{hex}")),
        Err(_) => Err(WErr::new("internal-error", "internal error").into()),
    }
}

#[allow(clippy::too_many_arguments)]
fn create_item(
    tx: &dyn WriteTx,
    seeds: &dyn Seeds,
    body: &PyValue,
    headers: &RequestHeaders,
    actor_id: &str,
    actor_type: &str,
    event_node_id: Option<&str>,
    clock: Option<&str>,
) -> TResult<(u16, PyValue)> {
    let Some(raw) = body.as_object() else {
        return field_bound("create body must be an object");
    };
    let parsed = parse_create(raw)?;
    let key = match headers.idempotency_key.as_deref() {
        None | Some("") => None,
        Some(raw_key) => {
            if contains_controls(raw_key) {
                return field_bound("idempotency_key must not contain control characters");
            }
            let length = raw_key.chars().count();
            if !(1..=IDEMPOTENCY_KEY_MAX).contains(&length) {
                return field_bound(format!(
                    "idempotency_key must be 1 to {IDEMPOTENCY_KEY_MAX} characters"
                ));
            }
            assert_no_private_data(raw_key, "idempotency_key")?;
            Some(raw_key)
        }
    };
    let fingerprint = parsed.fingerprint();
    if let Some(key) = key {
        let rows = query_rows(
            tx,
            "SELECT fingerprint, work_id FROM work_create_keys WHERE actor_id = ? AND idempotency_key = ?",
            &[Sql::Text(actor_id.to_string()), Sql::Text(key.to_string())],
        )?;
        if let Some(row) = rows.first() {
            if py_str(&row[0]) != fingerprint {
                return Err(WErr::new(
                    "import-conflict",
                    "idempotency key reused with a different payload",
                )
                .into());
            }
            let item = loaded_item(tx, &py_str(&row[1]))?;
            return Ok((201, py_object(vec![("item", item)])));
        }
    }
    let now = utc_now(clock);
    let work_id = mint(seeds, "wl-")?;
    let record = parsed.item_record(work_id.clone(), &now);
    record.insert(tx)?;
    append_event(
        tx,
        seeds,
        &work_id,
        "created",
        None,
        Some(&record.status),
        actor_type,
        actor_id,
        event_node_id,
        &now,
        &PyValue::Object(Vec::new()),
    )?;
    if let Some(key) = key {
        tx.execute(
            "INSERT INTO work_create_keys (actor_id, idempotency_key, fingerprint, work_id, received_at) VALUES (?, ?, ?, ?, ?)",
            &[
                Sql::Text(actor_id.to_string()),
                Sql::Text(key.to_string()),
                Sql::Text(fingerprint),
                Sql::Text(work_id.clone()),
                Sql::Text(now),
            ],
        )?;
    }
    let item = loaded_item(tx, &work_id)?;
    Ok((201, py_object(vec![("item", item)])))
}

#[allow(clippy::too_many_arguments)]
fn patch_item(
    tx: &dyn WriteTx,
    seeds: &dyn Seeds,
    work_id: &str,
    body: &PyValue,
    headers: &RequestHeaders,
    actor_id: &str,
    actor_type: &str,
    event_node_id: Option<&str>,
    clock: Option<&str>,
) -> TResult<(u16, PyValue)> {
    let expected_version = parse_if_match(headers.if_match.as_deref())?;
    let current = loaded_item(tx, work_id)?;
    let current_version = current.get("version").and_then(py_int).unwrap_or(0);
    if current_version != expected_version {
        return Err(WErr::new("version-conflict", "work item version does not match").into());
    }
    let Some(raw) = body.as_object() else {
        return field_bound("patch body must be an object");
    };
    for (name, _) in raw {
        if name == "kind" || !CREATE_FIELDS.contains(&name.as_str()) {
            return Err(WErr::unknown_field(name).into());
        }
    }
    let mut merged: Vec<(String, PyValue)> = Vec::new();
    for key in [
        "title",
        "kind",
        "description",
        "scope",
        "priority",
        "burn_eligible",
        "burn_rank",
        "token_appetite",
        "execution_mode",
        "acceptance",
        "blocker",
        "review_after",
        "spend_by",
    ] {
        merged.push((
            key.to_string(),
            current.get(key).cloned().unwrap_or(PyValue::Null),
        ));
    }
    for (name, value) in raw {
        if let Some((_, slot)) = merged.iter_mut().find(|(key, _)| key == name) {
            *slot = value.clone();
        } else {
            merged.push((name.clone(), value.clone()));
        }
    }
    let parsed = parse_create(&merged)?;
    let now = utc_now(clock);
    let mut record = ItemRecord::from_projection(&current, work_id)?;
    record.title = parsed.title;
    record.description = parsed.description;
    record.scope = parsed.scope;
    record.priority = parsed.priority;
    record.burn_eligible = parsed.burn_eligible != 0;
    record.burn_rank = parsed.burn_rank;
    record.token_appetite = parsed.token_appetite;
    record.execution_mode = parsed.execution_mode;
    record.acceptance = parsed.acceptance;
    record.blocker = parsed.blocker;
    record.review_after = parsed.review_after;
    record.spend_by = parsed.spend_by;
    record.version = current_version + 1;
    record.updated_at = now.clone();
    record.update(tx)?;
    let status = text_value(current.get("status").unwrap_or(&PyValue::Null));
    append_event(
        tx,
        seeds,
        work_id,
        "updated",
        Some(&status),
        Some(&status),
        actor_type,
        actor_id,
        event_node_id,
        &now,
        &PyValue::Object(Vec::new()),
    )?;
    let item = loaded_item(tx, work_id)?;
    Ok((200, py_object(vec![("item", item)])))
}

fn edge_table_ensure(tx: &dyn WriteTx) -> rusqlite::Result<()> {
    tx.execute(
        "CREATE TABLE IF NOT EXISTS work_edges (edge_id TEXT PRIMARY KEY, source_work_id TEXT NOT NULL REFERENCES work_items(work_id) ON DELETE RESTRICT, target_work_id TEXT NOT NULL REFERENCES work_items(work_id) ON DELETE RESTRICT, edge_type TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE (source_work_id, target_work_id, edge_type))",
        &[],
    )?;
    tx.execute(
        "CREATE INDEX IF NOT EXISTS work_edges_target ON work_edges (target_work_id, edge_type)",
        &[],
    )?;
    Ok(())
}

fn has_incident_edge(tx: &dyn WriteTx, work_id: &str) -> TResult<bool> {
    let rows = query_rows(
        tx,
        "SELECT 1 FROM work_edges WHERE source_work_id = ? OR target_work_id = ? LIMIT 1",
        &[
            Sql::Text(work_id.to_string()),
            Sql::Text(work_id.to_string()),
        ],
    )?;
    Ok(!rows.is_empty())
}

fn load_dependency_tasks(tx: &dyn WriteTx) -> TResult<HashMap<String, Task>> {
    let rows = query_rows(
        tx,
        "SELECT work_id, title, status, priority, created_at FROM work_items",
        &[],
    )?;
    let mut tasks = HashMap::new();
    for row in rows {
        let Some(id) = py_text(&row[0]) else {
            continue;
        };
        if py_trim(id).is_empty() {
            continue;
        }
        let status = py_text(&row[2]).unwrap_or("");
        let projected = if status == "ready" {
            "pending"
        } else if graph::TERMINAL_STATUSES.contains(&status) {
            "done"
        } else {
            "in_progress"
        };
        let created_sort = if row[4].truthy() {
            py_str(&row[4])
        } else {
            String::new()
        };
        tasks.insert(
            id.to_string(),
            Task {
                id: id.to_string(),
                text: row[1].clone(),
                projected_status: projected.to_string(),
                priority: row[3].clone(),
                created_at: row[4].clone(),
                created_sort,
            },
        );
    }
    Ok(tasks)
}

fn assert_claimable(tx: &dyn WriteTx, work_id: &str) -> TResult<()> {
    if !table_exists(tx, "work_edges")? || !has_incident_edge(tx, work_id)? {
        return Ok(());
    }
    let rows = query_rows(
        tx,
        "SELECT edge_id, source_work_id, target_work_id, edge_type, created_at FROM work_edges",
        &[],
    )?;
    let mut raw_edges = Vec::with_capacity(rows.len());
    for row in rows {
        let (Some(source), Some(target)) = (py_text(&row[1]), py_text(&row[2])) else {
            continue;
        };
        let kind = py_text(&row[3]).unwrap_or("").to_string();
        let id = py_text(&row[0]).map(py_trim).unwrap_or("").to_string();
        raw_edges.push(RawEdge {
            source: source.to_string(),
            target: target.to_string(),
            kind,
            id,
        });
    }
    let edges = graph::normalize_edges(&raw_edges);
    let tasks = load_dependency_tasks(tx)?;
    let refusals = graph::dependency_refusals(&edges, &tasks);
    let code = match refusals.get(work_id).map(String::as_str) {
        Some("parent_not_startable") => {
            Some(("parent-not-startable", "parent work item cannot be claimed"))
        }
        Some("open_blockers") => Some(("open-blockers", "work item has open blockers")),
        Some(_) => Some(("dependency-conflict", "work item has invalid dependencies")),
        None => None,
    };
    if let Some((code, message)) = code {
        return Err(WErr::new(code, message).into());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn transition(
    tx: &dyn WriteTx,
    seeds: &dyn Seeds,
    work_id: &str,
    body: &PyValue,
    headers: &RequestHeaders,
    actor_id: &str,
    actor_type: &str,
    event_node_id: Option<&str>,
    clock: Option<&str>,
) -> TResult<(u16, PyValue)> {
    let Some(raw) = body.as_object() else {
        return field_bound("body must be an object");
    };
    if let Some((unknown, _)) = raw.iter().find(|(key, _)| key != "to_status") {
        return Err(WErr::unknown_field(unknown).into());
    }
    let to_status = match get_field(raw, "to_status") {
        Some(value) if value.truthy() => py_str(value),
        _ => String::new(),
    };
    let expected_version = parse_if_match(headers.if_match.as_deref())?;
    let current = loaded_item(tx, work_id)?;
    let current_version = current.get("version").and_then(py_int).unwrap_or(0);
    if current_version != expected_version {
        return Err(WErr::new("version-conflict", "work item version does not match").into());
    }
    let current_status = text_value(current.get("status").unwrap_or(&PyValue::Null));
    if !can_transition(&current_status, &to_status) {
        return Err(WErr::new(
            "invalid-transition",
            format!("cannot transition from {current_status} to {to_status}"),
        )
        .into());
    }
    if to_status == "claimed" {
        assert_claimable(tx, work_id)?;
    }
    if to_status == "ready" {
        let effective = current
            .get("effective_acceptance")
            .cloned()
            .unwrap_or(PyValue::Array(Vec::new()));
        let _ = acceptance_items(Some(&effective), true)?;
    }
    let now = utc_now(clock);
    let mut record = ItemRecord::from_projection(&current, work_id)?;
    record.status = to_status.clone();
    let mut ready_at = record.ready_at.clone();
    if to_status == "ready" && current_status != "ready" {
        ready_at = Some(now.clone());
    }
    record.ready_at = ready_at;
    let mut archived_at = record.archived_at.clone();
    if to_status == "archived" {
        archived_at = Some(now.clone());
    }
    record.archived_at = archived_at;
    record.version = current_version + 1;
    record.updated_at = now.clone();
    record.update(tx)?;
    append_event(
        tx,
        seeds,
        work_id,
        "transitioned",
        Some(&current_status),
        Some(&to_status),
        actor_type,
        actor_id,
        event_node_id,
        &now,
        &PyValue::Object(Vec::new()),
    )?;
    let item = loaded_item(tx, work_id)?;
    Ok((200, py_object(vec![("item", item)])))
}

#[derive(Clone, Debug)]
struct LedgerEdge {
    id: Option<String>,
    source: String,
    target: String,
    kind: String,
    created_at: Option<String>,
}

fn load_ledger_edges(tx: &dyn WriteTx) -> TResult<Vec<LedgerEdge>> {
    if !table_exists(tx, "work_edges")? {
        return Ok(Vec::new());
    }
    let rows = query_rows(
        tx,
        "SELECT edge_id, source_work_id, target_work_id, edge_type, created_at FROM work_edges",
        &[],
    )?;
    let mut seen = HashSet::new();
    let mut edges = Vec::new();
    for row in rows {
        let (Some(source), Some(target)) = (py_text(&row[1]), py_text(&row[2])) else {
            continue;
        };
        let source = py_trim(source).to_string();
        let target = py_trim(target).to_string();
        if source.is_empty() || target.is_empty() {
            continue;
        }
        let kind = py_text(&row[3]).unwrap_or("").to_string();
        if !seen.insert((source.clone(), target.clone(), kind.clone())) {
            continue;
        }
        let id = py_text(&row[0])
            .map(py_trim)
            .filter(|text| !text.is_empty())
            .map(str::to_string);
        let created_at = py_text(&row[4])
            .map(py_trim)
            .filter(|text| !text.is_empty())
            .map(str::to_string);
        edges.push(LedgerEdge {
            id,
            source,
            target,
            kind,
            created_at,
        });
    }
    edges.sort_by(|a, b| {
        (
            a.kind.as_str(),
            a.source.as_str(),
            a.target.as_str(),
            a.id.as_deref().unwrap_or(""),
        )
            .cmp(&(
                b.kind.as_str(),
                b.source.as_str(),
                b.target.as_str(),
                b.id.as_deref().unwrap_or(""),
            ))
    });
    Ok(edges)
}

fn to_graph_edges(edges: &[LedgerEdge]) -> Vec<Edge> {
    edges
        .iter()
        .map(|edge| Edge {
            source: edge.source.clone(),
            target: edge.target.clone(),
            kind: edge.kind.clone(),
            id: edge.id.clone().unwrap_or_default(),
        })
        .collect()
}

fn edge_py_new(id: &str, source: &str, target: &str, kind: &str, created_at: &str) -> PyValue {
    py_object(vec![
        ("id", PyValue::s(id)),
        ("source", PyValue::s(source)),
        ("target", PyValue::s(target)),
        ("type", PyValue::s(kind)),
        ("created_at", PyValue::s(created_at)),
    ])
}

fn edge_py_normalized(edge: &LedgerEdge) -> PyValue {
    let mut fields = vec![
        ("source", PyValue::s(&edge.source)),
        ("target", PyValue::s(&edge.target)),
        ("type", PyValue::s(&edge.kind)),
    ];
    if let Some(id) = &edge.id {
        fields.push(("id", PyValue::s(id)));
    }
    if let Some(created_at) = &edge.created_at {
        fields.push(("created_at", PyValue::s(created_at)));
    }
    py_object(fields)
}

fn edge_validate_endpoints(
    edges: &[LedgerEdge],
    tasks: &HashMap<String, Task>,
    source: &str,
    target: &str,
    kind: &str,
) -> TResult<Option<usize>> {
    if source == target {
        return Err(WErr::new("dependency-cycle", "dependency cycle rejected").into());
    }
    if !tasks.contains_key(source) {
        return Err(WErr::not_found(&format!("unknown source task: {source}")).into());
    }
    if !tasks.contains_key(target) {
        return Err(WErr::not_found(&format!("unknown target task: {target}")).into());
    }
    if let Some(index) = edges
        .iter()
        .position(|edge| edge.source == source && edge.target == target && edge.kind == kind)
    {
        return Ok(Some(index));
    }
    let mut tentative = to_graph_edges(edges);
    tentative.insert(
        0,
        Edge {
            source: source.to_string(),
            target: target.to_string(),
            kind: kind.to_string(),
            id: String::new(),
        },
    );
    if !graph::cycle_nodes(&tentative).is_empty() {
        return Err(WErr::new("dependency-cycle", "dependency cycle rejected").into());
    }
    Ok(None)
}

fn edges_post(
    tx: &dyn WriteTx,
    seeds: &dyn Seeds,
    body: &PyValue,
    clock: Option<&str>,
) -> TResult<(u16, PyValue)> {
    let Some(raw) = body.as_object() else {
        return field_bound("edge body must be an object");
    };
    let batch = raw.len() == 1 && raw[0].0 == "edges";
    if batch {
        let Some(PyValue::Array(entries)) = get_field(raw, "edges") else {
            return field_bound(format!(
                "edges must be an array with at most {READY_MAX_EDGES} entries"
            ));
        };
        if entries.len() > READY_MAX_EDGES {
            return field_bound(format!(
                "edges must be an array with at most {READY_MAX_EDGES} entries"
            ));
        }
        let mut parsed: Vec<(String, String, String)> = Vec::with_capacity(entries.len());
        for entry in entries {
            let Some(fields) = entry.as_object() else {
                return field_bound("edge must contain source, target, and type");
            };
            if fields
                .iter()
                .any(|(key, _)| !matches!(key.as_str(), "source" | "target" | "type"))
            {
                return field_bound("edge must contain source, target, and type");
            }
            let values: Vec<Option<&str>> = ["source", "target", "type"]
                .iter()
                .map(|key| {
                    get_field(fields, key)
                        .and_then(py_text)
                        .filter(|text| !text.is_empty())
                })
                .collect();
            let (Some(source), Some(target), Some(kind)) = (values[0], values[1], values[2]) else {
                return field_bound("source, target, and type are required");
            };
            if !matches!(kind, "blocks" | "parent-child") {
                return field_bound("type must be blocks or parent-child");
            }
            parsed.push((source.to_string(), target.to_string(), kind.to_string()));
        }
        let tasks = load_dependency_tasks(tx)?;
        let mut edges = load_ledger_edges(tx)?;
        let mut staged: Vec<(String, String, String)> = Vec::new();
        for (source, target, kind) in &parsed {
            let existing = edge_validate_endpoints(&edges, &tasks, source, target, kind)?;
            if existing.is_none() {
                edges.push(LedgerEdge {
                    id: None,
                    source: source.clone(),
                    target: target.clone(),
                    kind: kind.clone(),
                    created_at: None,
                });
                staged.push((source.clone(), target.clone(), kind.clone()));
            }
        }
        edge_table_ensure(tx)?;
        let now = utc_now(clock);
        for (source, target, kind) in &staged {
            let edge_id = mint(seeds, "wle-")?;
            tx.execute(
                "INSERT INTO work_edges (edge_id, source_work_id, target_work_id, edge_type, created_at) VALUES (?, ?, ?, ?, ?)",
                &[
                    Sql::Text(edge_id),
                    Sql::Text(source.clone()),
                    Sql::Text(target.clone()),
                    Sql::Text(kind.clone()),
                    Sql::Text(now.clone()),
                ],
            )?;
        }
        return Ok((
            200,
            py_object(vec![
                ("created", PyValue::Int(staged.len() as i64)),
                (
                    "unchanged",
                    PyValue::Int((parsed.len() - staged.len()) as i64),
                ),
            ]),
        ));
    }

    if let Some((unknown, _)) = raw
        .iter()
        .find(|(key, _)| !matches!(key.as_str(), "source" | "target" | "type"))
    {
        let _ = unknown;
        return Err(WErr::new("unknown-field", "unknown edge field").into());
    }
    let source = get_field(raw, "source")
        .and_then(py_text)
        .filter(|s| !s.is_empty());
    let target = get_field(raw, "target")
        .and_then(py_text)
        .filter(|s| !s.is_empty());
    let kind = get_field(raw, "type")
        .and_then(py_text)
        .filter(|s| !s.is_empty());
    let (Some(source), Some(target), Some(kind)) = (source, target, kind) else {
        return field_bound("source, target, and type are required");
    };
    if !matches!(kind, "blocks" | "parent-child") {
        return field_bound("type must be blocks or parent-child");
    }
    let tasks = load_dependency_tasks(tx)?;
    let mut edges = load_ledger_edges(tx)?;
    if let Some(index) = edge_validate_endpoints(&edges, &tasks, source, target, kind)? {
        let edge = edge_py_normalized(&edges[index]);
        return Ok((
            200,
            py_object(vec![("edge", edge), ("created", PyValue::Bool(false))]),
        ));
    }
    let now = utc_now(clock);
    let edge_id = mint(seeds, "wle-")?;
    edge_table_ensure(tx)?;
    tx.execute(
        "INSERT INTO work_edges (edge_id, source_work_id, target_work_id, edge_type, created_at) VALUES (?, ?, ?, ?, ?)",
        &[
            Sql::Text(edge_id.clone()),
            Sql::Text(source.to_string()),
            Sql::Text(target.to_string()),
            Sql::Text(kind.to_string()),
            Sql::Text(now.clone()),
        ],
    )?;
    edges.push(LedgerEdge {
        id: Some(edge_id.clone()),
        source: source.to_string(),
        target: target.to_string(),
        kind: kind.to_string(),
        created_at: Some(now.clone()),
    });
    Ok((
        201,
        py_object(vec![
            ("edge", edge_py_new(&edge_id, source, target, kind, &now)),
            ("created", PyValue::Bool(true)),
        ]),
    ))
}

fn edge_delete(tx: &dyn WriteTx, edge_id: &str) -> TResult<(u16, PyValue)> {
    if table_exists(tx, "work_edges")? {
        let rows = query_rows(
            tx,
            "SELECT edge_id, source_work_id, target_work_id, edge_type, created_at FROM work_edges WHERE edge_id = ? LIMIT 1",
            &[Sql::Text(edge_id.to_string())],
        )?;
        if let Some(row) = rows.first() {
            tx.execute(
                "DELETE FROM work_edges WHERE edge_id = ?",
                &[Sql::Text(edge_id.to_string())],
            )?;
            let edge = py_object(vec![
                ("id", row[0].clone()),
                ("source", row[1].clone()),
                ("target", row[2].clone()),
                ("type", row[3].clone()),
                ("created_at", row[4].clone()),
            ]);
            return Ok((200, py_object(vec![("edge", edge)])));
        }
    }
    Err(WErr::not_found("work edge not found").into())
}

const CAMPAIGN_MAX_MEMBERS: usize = 256;
const CAMPAIGN_TERMINAL_BUCKETS: [&str; 3] = ["completed", "canceled", "archived"];
const CAMPAIGN_BUCKETS: [&str; 8] = [
    "unowned",
    "in_flight",
    "awaiting_gate",
    "attempt_limited",
    "blocked",
    "completed",
    "canceled",
    "archived",
];
const CAMPAIGN_HELD_STATES: [&str; 2] = ["owned", "handoff-pending"];
const OWNERSHIP_EVENT_TYPES: [&str; 9] = [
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

struct CampaignMemberRequest {
    repo: String,
    override_text: String,
}

struct CampaignRequest {
    campaign_key: String,
    item: CreateFields,
    members: Vec<CampaignMemberRequest>,
    offer: Option<Offer>,
}

fn campaign_parse_request(body: &PyValue) -> TResult<CampaignRequest> {
    let Some(raw) = body.as_object() else {
        return field_bound("create body must be an object");
    };
    const FIELDS: [&str; 7] = [
        "campaign_key",
        "title",
        "description",
        "acceptance",
        "priority",
        "members",
        "offer",
    ];
    if let Some((unknown, _)) = raw.iter().find(|(key, _)| !FIELDS.contains(&key.as_str())) {
        return Err(WErr::unknown_field(unknown).into());
    }
    if get_field(raw, "campaign_key").is_none()
        || get_field(raw, "title").is_none()
        || get_field(raw, "members").is_none()
    {
        return field_bound("campaign_key, title and members are required");
    }
    let key_raw = get_field(raw, "campaign_key").unwrap();
    let Some(key_text) = py_text(key_raw) else {
        return field_bound("campaign_key must be an opaque key");
    };
    if !campaigns::valid_key(key_text) {
        return field_bound("campaign_key must be an opaque key");
    }
    let campaign_key = safe_text(key_raw, "campaign_key", 128, 1)?;

    let mut item_body: Vec<(String, PyValue)> = vec![
        ("title".into(), get_field(raw, "title").unwrap().clone()),
        ("kind".into(), PyValue::s("fleet")),
        (
            "description".into(),
            get_field(raw, "description")
                .cloned()
                .unwrap_or_else(|| PyValue::s("")),
        ),
        (
            "acceptance".into(),
            get_field(raw, "acceptance")
                .cloned()
                .unwrap_or_else(|| PyValue::Array(Vec::new())),
        ),
        ("burn_eligible".into(), PyValue::Int(0)),
        ("execution_mode".into(), PyValue::s("manual")),
    ];
    if let Some(priority) = get_field(raw, "priority") {
        item_body.push(("priority".into(), priority.clone()));
    }
    let item = parse_create(&item_body)?;
    let acceptance_value = PyValue::Array(item.acceptance.iter().map(|s| PyValue::s(s)).collect());
    let _ = acceptance_items(Some(&acceptance_value), true)?;
    let Some(PyValue::Array(member_values)) = get_field(raw, "members") else {
        return field_bound(format!(
            "members must be an array of 1 to {CAMPAIGN_MAX_MEMBERS} entries"
        ));
    };
    if member_values.is_empty() || member_values.len() > CAMPAIGN_MAX_MEMBERS {
        return field_bound(format!(
            "members must be an array of 1 to {CAMPAIGN_MAX_MEMBERS} entries"
        ));
    }
    let mut members = Vec::with_capacity(member_values.len());
    let mut seen = HashSet::new();
    for (index, entry) in member_values.iter().enumerate() {
        let Some(fields) = entry.as_object() else {
            return field_bound(format!("members[{index}] must be an object"));
        };
        if let Some((extra, _)) = fields
            .iter()
            .find(|(key, _)| !matches!(key.as_str(), "repo" | "override"))
        {
            return Err(WErr::unknown_field(extra).into());
        }
        let field = format!("members[{index}].repo");
        let repo_text = safe_text(
            get_field(fields, "repo").unwrap_or(&PyValue::Null),
            &field,
            REPO_MAX,
            1,
        )?;
        let mut lowered = repo_text.to_lowercase();
        if let Some(stripped) = lowered.strip_prefix("github.com/") {
            lowered = stripped.to_string();
        }
        let segments: Vec<&str> = lowered.split('/').collect();
        let valid_segment = |segment: &str| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        };
        if lowered.is_empty()
            || lowered.chars().count() > REPO_MAX
            || !lowered.contains('/')
            || !segments.iter().all(|segment| valid_segment(segment))
            || segments
                .iter()
                .any(|segment| *segment == "." || *segment == "..")
        {
            return field_bound(format!("{field} must be a canonical repository identity"));
        }
        let canonical = lowered;
        if !seen.insert(canonical.clone()) {
            return field_bound(format!("members[{index}].repo is a duplicate"));
        }
        let override_text = safe_text(
            get_field(fields, "override").unwrap_or(&PyValue::s("")),
            &format!("members[{index}].override"),
            DESCRIPTION_MAX,
            0,
        )?;
        members.push(CampaignMemberRequest {
            repo: canonical,
            override_text,
        });
    }
    let offer = match get_field(raw, "offer") {
        Some(value) => Some(campaigns::parse_offer(value)?),
        None => None,
    };
    Ok(CampaignRequest {
        campaign_key,
        item,
        members,
        offer,
    })
}

fn campaign_offer_tx(tx: &dyn WriteTx, work_id: &str) -> TResult<Option<Offer>> {
    let rows = query_rows(
        tx,
        "SELECT event_id, actor_id, actor_type, detail_json FROM work_events WHERE work_id=? AND event_type='campaign-offered' ORDER BY seq DESC LIMIT 1",
        &[Sql::Text(work_id.to_string())],
    )?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let stored_invalid = || WErr::field_bound("stored campaign offer is invalid");
    let detail = parse_stored(&py_str(&row[3])).map_err(|_| stored_invalid())?;
    if !matches!(detail, PyValue::Object(_)) {
        return Err(stored_invalid().into());
    }
    let offer_value = detail.get("offer").cloned().unwrap_or(PyValue::Null);
    let offer = campaigns::parse_offer(&offer_value).map_err(|_| stored_invalid())?;
    Ok(Some(offer))
}

fn ownership_initial_public() -> PyValue {
    py_object(vec![
        ("state", PyValue::s("unowned")),
        ("generation", PyValue::Int(0)),
        ("revision", PyValue::Int(0)),
        ("owner_node", PyValue::Null),
        ("offered_to", PyValue::Null),
        ("granted_by", PyValue::Null),
        ("authorization_ref", PyValue::Null),
        ("exclusions", PyValue::Array(Vec::new())),
        ("attempt_budget", PyValue::Null),
        ("repo_identity", PyValue::Null),
        ("write_scope", PyValue::Array(Vec::new())),
        ("source_revision", PyValue::Null),
        ("next_action", PyValue::Null),
        ("evidence_refs", PyValue::Array(Vec::new())),
        ("last_report", PyValue::Null),
        ("last_seq", PyValue::Null),
        ("updated_at", PyValue::Null),
        ("liveness", PyValue::s("unknown")),
        ("conflict_check", PyValue::s("not-performed")),
    ])
}

fn ownership_current_public_tx(tx: &dyn WriteTx, work_id: &str) -> TResult<PyValue> {
    let external = query_rows(
        tx,
        "SELECT 1 FROM work_events WHERE work_id=? AND typeof(event_type)='text' AND event_type COLLATE BINARY >= 'external-ownership-' AND event_type COLLATE BINARY < 'external-ownership.' UNION ALL SELECT 1 FROM work_events WHERE work_id=? AND typeof(event_type)='blob' AND event_type >= X'65787465726e616c2d6f776e6572736869702d' AND event_type < X'65787465726e616c2d6f776e6572736869702e' LIMIT 1",
        &[
            Sql::Text(work_id.to_string()),
            Sql::Text(work_id.to_string()),
        ],
    )?;
    if !external.is_empty() {
        return Err(WErr::new(
            "ownership-conflict",
            "unsupported external ownership version; ownership unchanged",
        )
        .into());
    }
    let placeholders = vec!["?"; OWNERSHIP_EVENT_TYPES.len()].join(",");
    let sql = format!(
        "SELECT detail_json FROM work_events WHERE work_id=? AND event_type IN ({placeholders}) ORDER BY seq DESC LIMIT 1"
    );
    let mut params = vec![Sql::Text(work_id.to_string())];
    for event_type in OWNERSHIP_EVENT_TYPES {
        params.push(Sql::Text(event_type.to_string()));
    }
    let rows = query_rows(tx, &sql, &params)?;
    let Some(row) = rows.first() else {
        return Ok(ownership_initial_public());
    };
    let parsed = parse_stored(&py_str(&row[0]))?;
    let value = parsed.get("ownership").cloned().unwrap_or(PyValue::Null);
    match value {
        PyValue::Object(fields) => Ok(PyValue::Object(
            fields
                .into_iter()
                .filter(|(key, _)| key != "holder_hash")
                .collect(),
        )),
        _ => Err(WErr::field_bound("request field is out of bounds").into()),
    }
}

fn campaign_member_bucket(item: &PyValue, held: &PyValue) -> &'static str {
    let status = item.get("status").and_then(py_text).unwrap_or("");
    if CAMPAIGN_TERMINAL_BUCKETS.contains(&status) {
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
    if matches!(status, "claimed" | "running") || CAMPAIGN_HELD_STATES.contains(&held_state) {
        return "in_flight";
    }
    let attempts = item.get("attempt_count").and_then(py_int).unwrap_or(0);
    if attempts >= 2 {
        return "attempt_limited";
    }
    "unowned"
}

fn latest_link_tx(tx: &dyn WriteTx, work_id: &str, link_type: &str) -> TResult<PyValue> {
    let rows = query_rows(
        tx,
        "SELECT display_ref, url, external_state FROM work_links WHERE work_id = ? AND link_type = ? ORDER BY external_updated_at IS NULL, external_updated_at DESC, synced_at DESC, link_id DESC LIMIT 1",
        &[
            Sql::Text(work_id.to_string()),
            Sql::Text(link_type.to_string()),
        ],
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

fn campaign_members_tx(tx: &dyn WriteTx, key: &str, spec: &str) -> TResult<Vec<PyValue>> {
    let rows = query_rows(
        tx,
        "SELECT repo, work_id, override, spec_fingerprint FROM work_campaign_members WHERE campaign_key = ? ORDER BY repo ASC",
        &[Sql::Text(key.to_string())],
    )?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let repo = py_str(&row[0]);
        let work_id = py_str(&row[1]);
        let override_text = py_str(&row[2]);
        let stored = py_str(&row[3]);
        let item = loaded_item(tx, &work_id)?;
        let held = ownership_current_public_tx(tx, &work_id)?;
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
        let bucket = campaign_member_bucket(&item, &held);
        let attempt_count = item
            .get("attempt_count")
            .and_then(py_int)
            .map(PyValue::Int)
            .unwrap_or(PyValue::Null);
        let drifted = stored != campaigns::member_fingerprint(spec, &override_text);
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
            ("brigade", latest_link_tx(tx, &work_id, "brigade")?),
            ("fleet_run", latest_link_tx(tx, &work_id, "fleet-run")?),
            ("github", latest_link_tx(tx, &work_id, "github")?),
        ]));
    }
    Ok(out)
}

fn campaign_summary_tx(members: &[PyValue]) -> PyValue {
    let mut counts = [0i64; 8];
    for member in members {
        let bucket = member.get("bucket").and_then(py_text).unwrap_or("");
        if let Some(index) = CAMPAIGN_BUCKETS.iter().position(|name| *name == bucket) {
            counts[index] += 1;
        }
    }
    let done = !members.is_empty()
        && CAMPAIGN_BUCKETS
            .iter()
            .enumerate()
            .filter(|(_, bucket)| !CAMPAIGN_TERMINAL_BUCKETS.contains(bucket))
            .all(|(index, _)| counts[index] == 0);
    let drifted = members
        .iter()
        .filter(|member| member.get("drifted").is_some_and(PyValue::truthy))
        .count() as i64;
    let mut fields = vec![("total", PyValue::Int(members.len() as i64))];
    for (bucket, count) in CAMPAIGN_BUCKETS.iter().zip(counts) {
        fields.push((*bucket, PyValue::Int(count)));
    }
    fields.push(("drifted", PyValue::Int(drifted)));
    fields.push(("done", PyValue::Bool(done)));
    py_object(fields)
}

fn campaign_projection_tx(tx: &dyn WriteTx, key: &str) -> TResult<PyValue> {
    let rows = query_rows(
        tx,
        "SELECT campaign_key, work_id, created_at, created_by FROM work_campaigns WHERE campaign_key = ?",
        &[Sql::Text(key.to_string())],
    )?;
    let row = rows
        .into_iter()
        .next()
        .ok_or_else(|| WErr::not_found("campaign not found"))?;
    let work_id = py_str(&row[1]);
    let item = loaded_item(tx, &work_id)?;
    let description = item.get("description").cloned().unwrap_or(PyValue::Null);
    let acceptance = item
        .get("acceptance")
        .cloned()
        .unwrap_or_else(|| PyValue::Array(Vec::new()));
    let spec = campaigns::spec_fingerprint(&description, &acceptance);
    let members = campaign_members_tx(tx, key, &spec)?;
    let offer = campaign_offer_tx(tx, &work_id)?
        .map(|offer| offer.to_py())
        .unwrap_or(PyValue::Null);
    let version = item
        .get("version")
        .and_then(py_int)
        .map(PyValue::Int)
        .unwrap_or(PyValue::Null);
    let campaign = py_object(vec![
        ("campaign_key", row[0].clone()),
        ("work_id", row[1].clone()),
        ("title", item.get("title").cloned().unwrap_or(PyValue::Null)),
        ("description", description),
        ("acceptance", acceptance),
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
        ("created_at", row[2].clone()),
        ("created_by", row[3].clone()),
        ("offer", offer),
        ("summary", campaign_summary_tx(&members)),
    ]);
    Ok(campaign)
}

fn create_item_fields(
    tx: &dyn WriteTx,
    seeds: &dyn Seeds,
    fields: &CreateFields,
    now: &str,
    actor_type: &str,
    actor_id: &str,
    event_node_id: Option<&str>,
) -> TResult<String> {
    let work_id = mint(seeds, "wl-")?;
    let record = fields.item_record(work_id.clone(), now);
    record.insert(tx)?;
    append_event(
        tx,
        seeds,
        &work_id,
        "created",
        None,
        Some(&record.status),
        actor_type,
        actor_id,
        event_node_id,
        now,
        &PyValue::Object(Vec::new()),
    )?;
    Ok(work_id)
}

fn create_campaign(
    tx: &dyn WriteTx,
    seeds: &dyn Seeds,
    body: &PyValue,
    actor_id: &str,
    actor_type: &str,
    event_node_id: Option<&str>,
    clock: Option<&str>,
) -> TResult<(u16, PyValue)> {
    let request = campaign_parse_request(body)?;
    let key = request.campaign_key.clone();
    let parsed = request.item.clone();
    let requested_acceptance =
        PyValue::Array(parsed.acceptance.iter().map(|s| PyValue::s(s)).collect());
    let requested_spec =
        campaigns::spec_fingerprint(&PyValue::s(&parsed.description), &requested_acceptance);
    let now = utc_now(clock);
    let row = query_rows(
        tx,
        "SELECT work_id FROM work_campaigns WHERE campaign_key = ?",
        &[Sql::Text(key.clone())],
    )?;
    let existing_campaign = row.first().map(|row| py_str(&row[0]));
    let created = existing_campaign.is_none();
    let stored_rows = query_rows(
        tx,
        "SELECT repo, override FROM work_campaign_members WHERE campaign_key = ?",
        &[Sql::Text(key.clone())],
    )?;
    let mut stored: HashMap<String, String> = HashMap::new();
    for row in stored_rows {
        stored.insert(py_str(&row[0]), py_str(&row[1]));
    }
    let mut union: HashSet<String> = stored.keys().cloned().collect();
    for member in &request.members {
        union.insert(member.repo.clone());
    }
    if union.len() > CAMPAIGN_MAX_MEMBERS {
        return field_bound(format!(
            "campaign must contain at most {CAMPAIGN_MAX_MEMBERS} members in total"
        ));
    }
    let mut title = parsed.title.clone();
    let campaign_work_id;
    let stored_spec;
    if let Some(existing_id) = existing_campaign {
        campaign_work_id = existing_id;
        let current = loaded_item(tx, &campaign_work_id)?;
        title = text_value(current.get("title").unwrap_or(&PyValue::Null));
        let status = text_value(current.get("status").unwrap_or(&PyValue::Null));
        if CAMPAIGN_TERMINAL_BUCKETS.contains(&status.as_str()) {
            return Err(WErr::new(
                "campaign-closed",
                format!("campaign is {status} and accepts no members"),
            )
            .into());
        }
        let description = current.get("description").cloned().unwrap_or(PyValue::Null);
        let acceptance = current
            .get("acceptance")
            .cloned()
            .unwrap_or_else(|| PyValue::Array(Vec::new()));
        stored_spec = campaigns::spec_fingerprint(&description, &acceptance);
        if stored_spec != requested_spec {
            return Err(WErr::new(
                "campaign-spec-changed",
                "campaign spec differs from the stored campaign; patch the campaign item to change the spec",
            )
            .into());
        }
    } else {
        campaign_work_id = create_item_fields(
            tx,
            seeds,
            &parsed,
            &now,
            actor_type,
            actor_id,
            event_node_id,
        )?;
        tx.execute(
            "INSERT INTO work_campaigns (campaign_key, work_id, created_at, created_by) VALUES (?, ?, ?, ?)",
            &[
                Sql::Text(key.clone()),
                Sql::Text(campaign_work_id.clone()),
                Sql::Text(now.clone()),
                Sql::Text(actor_id.to_string()),
            ],
        )?;
        stored_spec = requested_spec.clone();
    }
    let current_offer = campaign_offer_tx(tx, &campaign_work_id)?;
    if let Some(requested_offer) = &request.offer {
        if let Some(current_offer) = &current_offer {
            if current_offer != requested_offer {
                return Err(
                    WErr::new("campaign-offer-conflict", "campaign offer is immutable").into(),
                );
            }
        }
        if current_offer.is_none() {
            let status = text_value(
                loaded_item(tx, &campaign_work_id)?
                    .get("status")
                    .unwrap_or(&PyValue::Null),
            );
            let detail = py_object(vec![("offer", requested_offer.to_py())]);
            append_event(
                tx,
                seeds,
                &campaign_work_id,
                "campaign-offered",
                Some(&status),
                Some(&status),
                actor_type,
                actor_id,
                event_node_id,
                &now,
                &detail,
            )?;
        }
    }
    let mut added = Vec::new();
    let mut existing = Vec::new();
    let mut conflicts = Vec::new();
    for member in &request.members {
        if let Some(stored_override) = stored.get(&member.repo) {
            existing.push(member.repo.clone());
            if stored_override != &member.override_text {
                conflicts.push(member.repo.clone());
            }
            continue;
        }
        let label = format!("{title} [{}]", member.repo);
        let label: String = label.chars().take(TITLE_MAX).collect();
        let member_acceptance =
            PyValue::Array(parsed.acceptance.iter().map(|s| PyValue::s(s)).collect());
        let member_fields = parse_create(&[
            ("title".to_string(), PyValue::s(&label)),
            ("kind".to_string(), PyValue::s("repo")),
            ("description".to_string(), PyValue::s(&member.override_text)),
            ("acceptance".to_string(), member_acceptance),
            ("burn_eligible".to_string(), PyValue::Int(0)),
            ("execution_mode".to_string(), PyValue::s("agent")),
        ])?;
        let member_work_id = create_item_fields(
            tx,
            seeds,
            &member_fields,
            &now,
            actor_type,
            actor_id,
            event_node_id,
        )?;
        let fingerprint = campaigns::member_fingerprint(&stored_spec, &member.override_text);
        tx.execute(
            "INSERT INTO work_campaign_members (campaign_key, repo, work_id, override, spec_fingerprint, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            &[
                Sql::Text(key.clone()),
                Sql::Text(member.repo.clone()),
                Sql::Text(member_work_id),
                Sql::Text(member.override_text.clone()),
                Sql::Text(fingerprint),
                Sql::Text(now.clone()),
            ],
        )?;
        added.push(member.repo.clone());
    }
    if !added.is_empty() {
        let status = if created {
            "captured".to_string()
        } else {
            text_value(
                loaded_item(tx, &campaign_work_id)?
                    .get("status")
                    .unwrap_or(&PyValue::Null),
            )
        };
        let detail = py_object(vec![
            ("campaign_key", PyValue::s(&key)),
            (
                "added",
                PyValue::Array(added.iter().map(|repo| PyValue::s(repo)).collect()),
            ),
        ]);
        append_event(
            tx,
            seeds,
            &campaign_work_id,
            "campaign-members-added",
            Some(&status),
            Some(&status),
            actor_type,
            actor_id,
            event_node_id,
            &now,
            &detail,
        )?;
    }
    let campaign = campaign_projection_tx(tx, &key)?;
    let payload = py_object(vec![
        ("campaign", campaign),
        ("created", PyValue::Bool(created)),
        (
            "added",
            PyValue::Array(added.iter().map(|repo| PyValue::s(repo)).collect()),
        ),
        (
            "existing",
            PyValue::Array(existing.iter().map(|repo| PyValue::s(repo)).collect()),
        ),
        (
            "override_conflicts",
            PyValue::Array(conflicts.iter().map(|repo| PyValue::s(repo)).collect()),
        ),
    ]);
    Ok((if created { 201 } else { 200 }, payload))
}

fn packed(status: u16, body: &PyValue) -> serde_json::Value {
    json!({"status": status, "body": body.to_json()})
}

fn packed_failure(error: WriteErr) -> serde_json::Value {
    match error {
        WriteErr::Domain(error) => match error.outcome() {
            super::Outcome::Json(status, body) => packed(status, &body),
            super::Outcome::Proxy => unreachable!("worklore domain errors always map"),
        },
        WriteErr::Sql(_) => unreachable!("sql errors are raised through ApplyError"),
    }
}

impl WriteCommand {
    fn dispatch(
        &self,
        tx: &dyn WriteTx,
        actor_id: &str,
        actor_type: &str,
        event_node_id: Option<&str>,
    ) -> TResult<(u16, PyValue)> {
        match &self.route {
            MutationRoute::Proxy => unreachable!("proxy routes are never submitted"),
            MutationRoute::CreateItem => create_item(
                tx,
                &*self.seeds,
                &self.body,
                &self.headers,
                actor_id,
                actor_type,
                event_node_id,
                self.clock.as_deref(),
            ),
            MutationRoute::PatchItem(work_id) => patch_item(
                tx,
                &*self.seeds,
                work_id,
                &self.body,
                &self.headers,
                actor_id,
                actor_type,
                event_node_id,
                self.clock.as_deref(),
            ),
            MutationRoute::Transition(work_id) => transition(
                tx,
                &*self.seeds,
                work_id,
                &self.body,
                &self.headers,
                actor_id,
                actor_type,
                event_node_id,
                self.clock.as_deref(),
            ),
            MutationRoute::EdgesPost => {
                edges_post(tx, &*self.seeds, &self.body, self.clock.as_deref())
            }
            MutationRoute::EdgeDelete(edge_id) => edge_delete(tx, edge_id),
            MutationRoute::CreateCampaign => create_campaign(
                tx,
                &*self.seeds,
                &self.body,
                actor_id,
                actor_type,
                event_node_id,
                self.clock.as_deref(),
            ),
        }
    }
}

impl Command for WriteCommand {
    fn apply(&self, tx: &dyn WriteTx) -> Result<serde_json::Value, ApplyError> {
        let node = match crate::claims::caller(tx, &self.key, &self.admin, false, false)? {
            Ok(node) => node,
            Err((status, body)) => {
                return Err(ApplyError::Refused(json!({"status": status, "body": body})));
            }
        };
        let caller = Caller::from_node(node.clone(), &self.operator_nodes);
        if let Err(error) = guard(&caller) {
            return Err(ApplyError::Refused(packed_failure(WriteErr::Domain(error))));
        }
        let is_admin = caller.is_admin;
        let actor_id = if is_admin {
            "admin".to_string()
        } else {
            node.clone().unwrap_or_default()
        };
        let actor_type = if is_admin || caller.is_operator {
            "operator"
        } else {
            "node"
        };
        let event_node_id = if is_admin { None } else { node.as_deref() };
        match self.dispatch(tx, &actor_id, actor_type, event_node_id) {
            Ok((status, body)) => Ok(packed(status, &body)),
            Err(WriteErr::Domain(error)) => {
                Err(ApplyError::Refused(packed_failure(WriteErr::Domain(error))))
            }
            Err(WriteErr::Sql(error)) => Err(error.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy() -> WriteCommand {
        WriteCommand {
            route: MutationRoute::Proxy,
            body: PyValue::Object(Vec::new()),
            headers: RequestHeaders::default(),
            key: "key".into(),
            admin: "admin".into(),
            operator_nodes: Vec::new(),
            clock: None,
            seeds: Box::new(OsSeeds),
        }
    }

    #[test]
    fn classify_ports_only_phase_one_mutations() {
        assert_eq!(classify("POST", "/work/items"), MutationRoute::CreateItem);
        assert_eq!(classify("post", "/work/items/"), MutationRoute::CreateItem);
        assert_eq!(
            classify("PATCH", "/work/items/wl-1"),
            MutationRoute::PatchItem("wl-1".into())
        );
        assert_eq!(
            classify("POST", "/work/items/wl-1/transitions"),
            MutationRoute::Transition("wl-1".into())
        );
        assert_eq!(classify("POST", "/work/edges"), MutationRoute::EdgesPost);
        assert_eq!(
            classify("POST", "/work/campaigns"),
            MutationRoute::CreateCampaign
        );
        assert_eq!(
            classify("DELETE", "/work/edges/wle%2D1"),
            MutationRoute::EdgeDelete("wle-1".into())
        );
        for (method, path) in [
            ("POST", "/work/items/wl-1/attempts"),
            ("POST", "/work/items/wl-1/completions"),
            ("POST", "/work/items/wl-1/links"),
            ("DELETE", "/work/items/wl-1/links/l1"),
            ("POST", "/work/items/wl-1/execution"),
            ("POST", "/work/items/wl-1/ownership"),
            ("POST", "/work/items/wl-1/merge-completion"),
            ("POST", "/work/items/wl-1/required-checks"),
            ("POST", "/work/imports"),
            ("DELETE", "/work/edges"),
            ("PUT", "/work/items"),
            ("POST", "/work/items/wl-1/unknown"),
            ("POST", "/workx/items"),
        ] {
            assert_eq!(
                classify(method, path),
                MutationRoute::Proxy,
                "{method} {path}"
            );
        }
    }

    #[test]
    fn if_match_and_operator_parsing_match_python() {
        assert_eq!(parse_if_match(Some("12")).unwrap(), 12);
        assert_eq!(parse_if_match(Some(" 007 ")).unwrap(), 7);
        for raw in [None, Some(""), Some("  "), Some("-1"), Some("1.0")] {
            let error = parse_if_match(raw).unwrap_err();
            match error {
                WriteErr::Domain(error) => {
                    assert_eq!(error.code, "if-match-required");
                    assert_eq!(error.message, "If-Match is required");
                }
                _ => panic!("unexpected error"),
            }
        }
        match parse_if_match(Some("\u{00b2}")).unwrap_err() {
            WriteErr::Domain(error) => {
                assert_eq!(error.code, "field-bound");
                assert_eq!(error.message, "request field is out of bounds");
            }
            _ => panic!("unexpected error"),
        }
        let nodes = vec!["node-a".to_string()];
        let admin = Caller::from_node(None, &nodes);
        assert!(admin.is_admin && guard(&admin).is_ok());
        let operator = Caller::from_node(Some("node-a".into()), &nodes);
        assert!(operator.is_operator && guard(&operator).is_ok());
        let refused = Caller::from_node(Some("node-b".into()), &nodes);
        let error = guard(&refused).unwrap_err();
        assert_eq!(error.code, "forbidden");
        assert_eq!(error.message, "operator token required");
        let reserved = Caller::from_node(Some("admin".into()), &nodes);
        assert_eq!(guard(&reserved).unwrap_err().code, "forbidden");
        let empty = Caller::from_node(Some(String::new()), &nodes);
        assert_eq!(guard(&empty).unwrap_err().code, "unauthorized");
    }

    fn domain_error<T: std::fmt::Debug>(result: TResult<T>) -> WErr {
        match result {
            Err(WriteErr::Domain(error)) => error,
            other => panic!("expected domain error: {other:?}"),
        }
    }

    #[test]
    fn safe_text_validation_order_and_messages() {
        let check = |value: PyValue, field: &str, max: usize, min: usize| {
            domain_error(safe_text(&value, field, max, min))
        };
        let error = check(PyValue::Int(1), "title", TITLE_MAX, 1);
        assert_eq!(error.message, "title must be a string");
        let error = check(PyValue::s("a\nb"), "title", TITLE_MAX, 1);
        assert_eq!(error.message, "title must not contain control characters");
        let error = check(PyValue::s(""), "title", TITLE_MAX, 1);
        assert_eq!(error.message, "title must be 1 to 240 characters");
        let error = check(PyValue::s("/home/alice/x"), "title", TITLE_MAX, 1); // <!-- content-guard: allow home-path -->
        assert_eq!(error.code, "private-data");
        assert_eq!(error.message, "title must not contain a private home path");
        let error = check(PyValue::s("ghp_aaaaaaaaaaaaaaaa"), "title", TITLE_MAX, 1);
        assert_eq!(
            error.message,
            "title must not contain a credential-shaped value"
        );
    }

    #[test]
    fn fingerprint_matches_python_canonical_json() {
        let raw = vec![
            ("title".to_string(), PyValue::s("t")),
            ("kind".to_string(), PyValue::s("repo")),
            ("description".to_string(), PyValue::s("d")),
            (
                "acceptance".to_string(),
                PyValue::Array(vec![PyValue::s("a")]),
            ),
        ];
        let parsed = parse_create(&raw).unwrap();
        assert_eq!(parsed.scope, None);
        assert_eq!(parsed.priority, "normal");
        assert_eq!(parsed.burn_eligible, 0);
        assert_eq!(parsed.burn_rank, 1000);
        assert_eq!(parsed.execution_mode, "manual");
        let canonical = compact_json(
            &PyValue::Object(vec![
                ("title".into(), PyValue::s("t")),
                ("kind".into(), PyValue::s("repo")),
                ("description".into(), PyValue::s("d")),
                ("scope".into(), PyValue::Null),
                ("priority".into(), PyValue::s("normal")),
                ("burn_eligible".into(), PyValue::Int(0)),
                ("burn_rank".into(), PyValue::Int(1000)),
                ("token_appetite".into(), PyValue::s("medium")),
                ("execution_mode".into(), PyValue::s("manual")),
                ("acceptance".into(), PyValue::Array(vec![PyValue::s("a")])),
                ("blocker".into(), PyValue::Null),
                ("review_after".into(), PyValue::Null),
                ("spend_by".into(), PyValue::Null),
            ]),
            true,
            false,
        );
        assert_eq!(parsed.fingerprint(), sha256_hex(&canonical));
    }

    #[test]
    fn transition_and_idempotency_header_validation() {
        assert!(can_transition("captured", "ready"));
        assert!(can_transition("ready", "claimed"));
        assert!(can_transition("completed", "archived"));
        assert!(!can_transition("completed", "ready"));
        assert!(!can_transition("unknown", "ready"));
        let allowed = &["low", "normal", "high", "urgent"];
        let error = domain_error(choice(&PyValue::s("nope"), "priority", allowed));
        assert_eq!(
            error.message,
            "priority must be one of ['high', 'low', 'normal', 'urgent']"
        );
        let command = dummy();
        assert_eq!(command.route, MutationRoute::Proxy);
    }

    use rusqlite::Connection;

    struct TestTx<'a>(&'a Connection);

    impl ReadTx for TestTx<'_> {
        fn query(&self, sql: &str, params: &[Sql]) -> rusqlite::Result<Vec<Vec<Sql>>> {
            let mut statement = self.0.prepare_cached(sql)?;
            let count = statement.column_count();
            statement
                .query_map(rusqlite::params_from_iter(params), |row| {
                    (0..count).map(|i| row.get(i)).collect()
                })?
                .collect()
        }
    }

    impl WriteTx for TestTx<'_> {
        fn execute(&self, sql: &str, params: &[Sql]) -> rusqlite::Result<usize> {
            self.0
                .prepare_cached(sql)?
                .execute(rusqlite::params_from_iter(params))
        }
    }

    fn setup() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE work_items (work_id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL, kind TEXT NOT NULL, scope TEXT, status TEXT NOT NULL, priority TEXT NOT NULL, burn_eligible INTEGER NOT NULL, burn_rank INTEGER NOT NULL, token_appetite TEXT NOT NULL, execution_mode TEXT NOT NULL, acceptance_json TEXT NOT NULL, blocker TEXT, review_after TEXT, spend_by TEXT, ready_at TEXT, attempt_count INTEGER NOT NULL, version INTEGER NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, archived_at TEXT);
             CREATE TABLE work_events (work_id TEXT NOT NULL, event_id TEXT NOT NULL, event_type TEXT NOT NULL, from_status TEXT, to_status TEXT, actor_type TEXT, actor_id TEXT, node_id TEXT, run_id TEXT, detail_json TEXT, occurred_at TEXT NOT NULL, received_at TEXT NOT NULL, seq INTEGER NOT NULL);
             CREATE TABLE work_links (link_id TEXT PRIMARY KEY, work_id TEXT, link_type TEXT, external_key TEXT, display_ref TEXT, url TEXT, external_state TEXT, external_updated_at TEXT, source_policy TEXT, source_acceptance_json TEXT, synced_at TEXT, stale_at TEXT, source_version TEXT);
             CREATE TABLE work_create_keys (actor_id TEXT NOT NULL, idempotency_key TEXT NOT NULL, fingerprint TEXT NOT NULL, work_id TEXT NOT NULL, received_at TEXT NOT NULL);
             CREATE TABLE work_edges (edge_id TEXT PRIMARY KEY, source_work_id TEXT NOT NULL, target_work_id TEXT NOT NULL, edge_type TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE (source_work_id, target_work_id, edge_type));
             CREATE TABLE work_campaigns (campaign_key TEXT PRIMARY KEY, work_id TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL, created_by TEXT NOT NULL);
             CREATE TABLE work_campaign_members (campaign_key TEXT NOT NULL, repo TEXT NOT NULL, work_id TEXT NOT NULL UNIQUE, override TEXT NOT NULL DEFAULT '', spec_fingerprint TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (campaign_key, repo));",
        )
        .unwrap();
        conn
    }

    fn command(
        route: MutationRoute,
        body: &str,
        if_match: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> WriteCommand {
        WriteCommand {
            route,
            body: crate::policy_write::parse_body(body.as_bytes()).unwrap(),
            headers: RequestHeaders {
                if_match: if_match.map(str::to_string),
                idempotency_key: idempotency_key.map(str::to_string),
            },
            key: "admin-token".into(),
            admin: "admin-token".into(),
            operator_nodes: Vec::new(),
            clock: None,
            seeds: Box::new(OsSeeds),
        }
    }

    fn run(conn: &Connection, command: &WriteCommand) -> (u16, serde_json::Value) {
        conn.execute_batch("SAVEPOINT command").unwrap();
        let result = command.apply(&TestTx(conn));
        let packed = match result {
            Ok(value) => {
                conn.execute_batch("RELEASE command").unwrap();
                value
            }
            Err(ApplyError::Refused(value)) => {
                conn.execute_batch("ROLLBACK TO command; RELEASE command")
                    .unwrap();
                value
            }
            Err(other) => {
                conn.execute_batch("ROLLBACK TO command; RELEASE command")
                    .unwrap();
                panic!("unexpected apply error: {other:?}");
            }
        };
        let status = packed["status"].as_u64().unwrap() as u16;
        let body = serde_json::from_str(packed["body"].as_str().unwrap()).unwrap();
        (status, body)
    }

    fn count(conn: &Connection, table: &str) -> i64 {
        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
    }

    #[test]
    fn item_create_patch_transition_commands_match_store_semantics() {
        let conn = setup();
        let create = command(
            MutationRoute::CreateItem,
            r#"{"title":"Alpha","kind":"repo","acceptance":["done"]}"#,
            None,
            Some("key-1"),
        );
        let (status, body) = run(&conn, &create);
        assert_eq!(status, 201);
        let work_id = body["item"]["work_id"].as_str().unwrap().to_string();
        assert!(work_id.starts_with("wl-"));
        assert_eq!(body["item"]["status"], "captured");
        assert_eq!(body["item"]["version"], 1);
        assert_eq!(count(&conn, "work_items"), 1);
        assert_eq!(count(&conn, "work_events"), 1);
        assert_eq!(count(&conn, "work_create_keys"), 1);
        let event_type: String = conn
            .query_row("SELECT event_type FROM work_events", [], |row| row.get(0))
            .unwrap();
        assert_eq!(event_type, "created");

        let (status, replay) = run(&conn, &create);
        assert_eq!(status, 201);
        assert_eq!(replay["item"]["work_id"], work_id);
        assert_eq!(count(&conn, "work_items"), 1);
        assert_eq!(count(&conn, "work_events"), 1);
        let conflict = command(
            MutationRoute::CreateItem,
            r#"{"title":"Changed","kind":"repo","acceptance":["done"]}"#,
            None,
            Some("key-1"),
        );
        let (status, body) = run(&conn, &conflict);
        assert_eq!(status, 409);
        assert_eq!(body["code"], "import-conflict");
        assert_eq!(count(&conn, "work_items"), 1);

        let patch = command(
            MutationRoute::PatchItem(work_id.clone()),
            r#"{"title":"Beta"}"#,
            Some("1"),
            None,
        );
        let (status, body) = run(&conn, &patch);
        assert_eq!(status, 200);
        assert_eq!(body["item"]["title"], "Beta");
        assert_eq!(body["item"]["version"], 2);
        let (status, body) = run(&conn, &patch);
        assert_eq!(status, 409);
        assert_eq!(body["code"], "version-conflict");
        let kind_patch = command(
            MutationRoute::PatchItem(work_id.clone()),
            r#"{"kind":"repo"}"#,
            Some("2"),
            None,
        );
        let (status, body) = run(&conn, &kind_patch);
        assert_eq!(status, 400);
        assert_eq!(body["error"], "unknown field: kind");
        let missing = command(
            MutationRoute::PatchItem(work_id.clone()),
            r#"{"title":"Gamma"}"#,
            None,
            None,
        );
        let (status, body) = run(&conn, &missing);
        assert_eq!(status, 400);
        assert_eq!(body["code"], "if-match-required");

        let to_defining = command(
            MutationRoute::Transition(work_id.clone()),
            r#"{"to_status":"defining"}"#,
            Some("2"),
            None,
        );
        assert_eq!(run(&conn, &to_defining).0, 200);
        let to_ready = command(
            MutationRoute::Transition(work_id.clone()),
            r#"{"to_status":"ready"}"#,
            Some("3"),
            None,
        );
        let (status, body) = run(&conn, &to_ready);
        assert_eq!(status, 200);
        assert_eq!(body["item"]["status"], "ready");
        assert!(body["item"]["ready_at"].is_string());
        assert_eq!(body["item"]["version"], 4);
        let illegal = command(
            MutationRoute::Transition(work_id.clone()),
            r#"{"to_status":"completed"}"#,
            Some("4"),
            None,
        );
        let (status, body) = run(&conn, &illegal);
        assert_eq!(status, 400);
        assert_eq!(body["code"], "invalid-transition");
        assert_eq!(body["error"], "cannot transition from ready to completed");

        // A transition to ready with no acceptance refuses without writing.
        let create_empty = command(
            MutationRoute::CreateItem,
            r#"{"title":"No acceptance","kind":"repo"}"#,
            None,
            None,
        );
        let (_, body) = run(&conn, &create_empty);
        let empty_id = body["item"]["work_id"].as_str().unwrap().to_string();
        let define = command(
            MutationRoute::Transition(empty_id.clone()),
            r#"{"to_status":"defining"}"#,
            Some("1"),
            None,
        );
        assert_eq!(run(&conn, &define).0, 200);
        let ready = command(
            MutationRoute::Transition(empty_id.clone()),
            r#"{"to_status":"ready"}"#,
            Some("2"),
            None,
        );
        let (status, body) = run(&conn, &ready);
        assert_eq!(status, 400);
        assert_eq!(body["code"], "acceptance-required");
        let status_col: String = conn
            .query_row(
                "SELECT status FROM work_items WHERE work_id=?",
                [&empty_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(status_col, "defining");
    }

    #[test]
    fn edge_and_campaign_commands_write_atomically() {
        let conn = setup();
        for title in ["First", "Second"] {
            let body = format!(r#"{{"title":"{title}","kind":"repo"}}"#);
            let create = command(MutationRoute::CreateItem, &body, None, None);
            assert_eq!(run(&conn, &create).0, 201);
        }
        let ids: Vec<String> = conn
            .prepare("SELECT work_id FROM work_items ORDER BY title")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        let (source, target) = (&ids[0], &ids[1]);
        let edge_body = format!(r#"{{"source":"{source}","target":"{target}","type":"blocks"}}"#);
        let edge = command(MutationRoute::EdgesPost, &edge_body, None, None);
        let (status, body) = run(&conn, &edge);
        assert_eq!(status, 201);
        let edge_id = body["edge"]["id"].as_str().unwrap().to_string();
        assert!(edge_id.starts_with("wle-"));
        let (status, body) = run(&conn, &edge);
        assert_eq!(status, 200);
        assert_eq!(body["created"], false);
        assert_eq!(body["edge"]["id"], edge_id);
        assert_eq!(count(&conn, "work_edges"), 1);
        let self_edge = format!(r#"{{"source":"{source}","target":"{source}","type":"blocks"}}"#);
        let (status, body) = run(
            &conn,
            &command(MutationRoute::EdgesPost, &self_edge, None, None),
        );
        assert_eq!(status, 409);
        assert_eq!(body["code"], "dependency-cycle");
        let delete = command(MutationRoute::EdgeDelete(edge_id.clone()), "{}", None, None);
        let (status, body) = run(&conn, &delete);
        assert_eq!(status, 200);
        assert_eq!(body["edge"]["id"], edge_id);
        assert_eq!(count(&conn, "work_edges"), 0);
        let (status, body) = run(&conn, &delete);
        assert_eq!(status, 404);
        assert_eq!(body["code"], "not-found");

        let campaign_body = r#"{"campaign_key":"camp-x","title":"Camp","acceptance":["done"],"members":[{"repo":"owner/repo"}]}"#;
        let create = command(MutationRoute::CreateCampaign, campaign_body, None, None);
        let (status, body) = run(&conn, &create);
        assert_eq!(status, 201);
        assert_eq!(body["created"], true);
        assert_eq!(body["added"], serde_json::json!(["owner/repo"]));
        assert_eq!(body["campaign"]["summary"]["unowned"], 1);
        let recreate = command(
            MutationRoute::CreateCampaign,
            r#"{"campaign_key":"camp-x","title":"Camp","acceptance":["done"],"members":[{"repo":"owner/repo"},{"repo":"owner/two"}]}"#,
            None,
            None,
        );
        let (status, body) = run(&conn, &recreate);
        assert_eq!(status, 200);
        assert_eq!(body["created"], false);
        assert_eq!(body["added"], serde_json::json!(["owner/two"]));
        assert_eq!(body["existing"], serde_json::json!(["owner/repo"]));
        assert_eq!(count(&conn, "work_campaigns"), 1);
        assert_eq!(count(&conn, "work_campaign_members"), 2);
        let changed = command(
            MutationRoute::CreateCampaign,
            r#"{"campaign_key":"camp-x","title":"Camp","description":"changed","acceptance":["done"],"members":[{"repo":"owner/repo"}]}"#,
            None,
            None,
        );
        let (status, body) = run(&conn, &changed);
        assert_eq!(status, 409);
        assert_eq!(body["code"], "campaign-spec-changed");
        assert_eq!(count(&conn, "work_campaign_members"), 2);
    }

    #[test]
    fn json_number_lexemes_and_big_integers_match_python() {
        let conn = setup();
        let create_zero = command(
            MutationRoute::CreateItem,
            r#"{"title":"Neg zero","kind":"repo","burn_rank":-0}"#,
            None,
            None,
        );
        let (status, body) = run(&conn, &create_zero);
        assert_eq!(status, 201, "{body}");
        assert_eq!(body["item"]["burn_rank"], 0);
        let zero_id = body["item"]["work_id"].as_str().unwrap().to_string();

        for raw in [
            r#"{"title":"Huge","kind":"repo","burn_rank":100000000000000000000}"#,
            r#"{"title":"Neg huge","kind":"repo","burn_rank":-100000000000000000000}"#,
        ] {
            let (status, body) = run(&conn, &command(MutationRoute::CreateItem, raw, None, None));
            assert_eq!(status, 400, "{body}");
            assert_eq!(body["code"], "field-bound");
            assert_eq!(body["error"], "burn_rank must be 0 to 10000");
        }
        let (status, body) = run(
            &conn,
            &command(
                MutationRoute::CreateItem,
                r#"{"title":"Float zero","kind":"repo","burn_rank":-0.0}"#,
                None,
                None,
            ),
        );
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["error"], "burn_rank must be an integer");

        let patch_zero = command(
            MutationRoute::PatchItem(zero_id.clone()),
            r#"{"burn_rank":-0}"#,
            Some("1"),
            None,
        );
        let (status, body) = run(&conn, &patch_zero);
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["item"]["burn_rank"], 0);
        assert_eq!(body["item"]["version"], 2);
        for raw in [
            r#"{"burn_rank":100000000000000000000}"#,
            r#"{"burn_rank":-100000000000000000000}"#,
        ] {
            let (status, body) = run(
                &conn,
                &command(
                    MutationRoute::PatchItem(zero_id.clone()),
                    raw,
                    Some("2"),
                    None,
                ),
            );
            assert_eq!(status, 400, "{body}");
            assert_eq!(body["code"], "field-bound");
            assert_eq!(body["error"], "burn_rank must be 0 to 10000");
        }
        let (status, body) = run(
            &conn,
            &command(
                MutationRoute::PatchItem(zero_id.clone()),
                r#"{"burn_rank":1.0}"#,
                Some("2"),
                None,
            ),
        );
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["error"], "burn_rank must be an integer");

        for (raw, expected) in [
            (
                r#"{"to_status":100000000000000000000}"#,
                "cannot transition from captured to 100000000000000000000",
            ),
            (
                r#"{"to_status":-100000000000000000000}"#,
                "cannot transition from captured to -100000000000000000000",
            ),
            (r#"{"to_status":-0}"#, "cannot transition from captured to "),
        ] {
            let (status, body) = run(
                &conn,
                &command(
                    MutationRoute::Transition(zero_id.clone()),
                    raw,
                    Some("2"),
                    None,
                ),
            );
            assert_eq!(status, 400, "{body}");
            assert_eq!(body["code"], "invalid-transition");
            assert_eq!(body["error"], expected);
        }
    }
}
