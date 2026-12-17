//! Item, link and event read projections matching `worklore_store` and
//! `worklore_store_operations`.

use super::query::{
    Cursor, Query, bounded_cursor, decode_cursor, encode_cursor, parse_bool, parse_limit,
    precheck_limit_len, require_text,
};
use super::{WErr, WResult, load_json_list, parse_stored, py_int, py_object, py_str, py_text};
use crate::policy::PyValue;
use rusqlite::{Connection, types::Value as Sql};

pub type Row = Vec<PyValue>;

const ITEM_COLUMNS: &str = "work_id, title, description, kind, scope, status, priority, burn_eligible, burn_rank, token_appetite, execution_mode, acceptance_json, blocker, review_after, spend_by, ready_at, attempt_count, version, created_at, updated_at, archived_at";
const LINK_COLUMNS: &str = "link_id, work_id, link_type, external_key, display_ref, url, external_state, external_updated_at, source_policy, source_acceptance_json, synced_at, stale_at";
const EVENT_COLUMNS: &str = "work_id, event_id, event_type, from_status, to_status, actor_type, actor_id, node_id, run_id, detail_json, occurred_at, received_at";
pub const EVENT_PAGE_COLUMNS: &str = "work_id, event_id, event_type, from_status, to_status, actor_type, actor_id, node_id, run_id, detail_json, occurred_at, received_at, seq";
/// `worklore_store._UNSCOPED_EVENT_PREDICATE`.
pub const UNSCOPED_EVENT_PREDICATE: &str = "CASE typeof(event_type)\n WHEN 'text' THEN substr(event_type, 1, 19) COLLATE BINARY <> 'external-ownership-'\n WHEN 'blob' THEN substr(event_type, 1, 19) <> X'65787465726e616c2d6f776e6572736869702d'\n ELSE 1\nEND";

pub const LINK_PAGE_DEFAULT: usize = 50;
pub const DETAIL_RECENT_EVENTS: usize = 20;
pub const LIST_SCAN_MAX: usize = 2000;
pub const LIST_SCAN_CHUNK: usize = 200;
pub const ITEM_LINK_PROJECTION_MAX: usize = 50;

pub fn value_to_py(value: Sql) -> PyValue {
    match value {
        Sql::Null => PyValue::Null,
        Sql::Integer(v) => PyValue::Int(v),
        Sql::Real(v) => PyValue::Float(v),
        Sql::Text(s) => PyValue::Str(s),
        Sql::Blob(bytes) => PyValue::Str(String::from_utf8_lossy(&bytes).into_owned()),
    }
}

pub fn query(c: &Connection, sql: &str, params: &[Sql]) -> WResult<Vec<Row>> {
    let mut statement = c.prepare_cached(sql)?;
    let count = statement.column_count();
    let mapped = statement.query_map(rusqlite::params_from_iter(params.iter()), |row| {
        let mut out = Vec::with_capacity(count);
        for index in 0..count {
            out.push(value_to_py(row.get::<_, Sql>(index)?));
        }
        Ok(out)
    })?;
    let mut rows = Vec::new();
    for row in mapped {
        rows.push(row?);
    }
    Ok(rows)
}

pub fn sql_text(value: &str) -> Sql {
    Sql::Text(value.to_string())
}

fn load_json_field(value: &PyValue) -> WResult<Vec<PyValue>> {
    if !value.truthy() {
        return Ok(Vec::new());
    }
    let raw = py_str(value);
    load_json_list(Some(&raw))
}

fn int_field(value: &PyValue) -> WResult<i64> {
    py_int(value).ok_or_else(|| WErr::field_bound("request field is out of bounds"))
}

/// Bounded read facts from `worklore_store_operations._link_summary`.
#[derive(Clone, Debug, Default)]
pub struct LinkSummary {
    pub blocking_policy: Option<String>,
    pub source_acceptance: Vec<PyValue>,
    pub has_source_link: bool,
    pub has_eligible_non_stale_source_link: bool,
}

const SOURCE_TYPES: [&str; 2] = ["brigade", "github"];

pub fn link_summary(c: &Connection, work_id: &str) -> WResult<LinkSummary> {
    let params = [
        sql_text(work_id),
        sql_text(SOURCE_TYPES[0]),
        sql_text(SOURCE_TYPES[1]),
    ];
    let has_source = query(
        c,
        "SELECT 1 FROM work_links WHERE work_id = ? AND link_type IN (?, ?) LIMIT 1",
        &params,
    )?;
    let eligible = query(
        c,
        "SELECT 1 FROM work_links WHERE work_id = ? AND source_policy = 'eligible' AND link_type IN (?, ?) AND stale_at IS NULL LIMIT 1",
        &params,
    )?;
    let mut authoritative: Option<(PyValue, String, String)> = None;
    for link_type in SOURCE_TYPES {
        let rows = query(
            c,
            "SELECT source_acceptance_json, synced_at, link_id FROM work_links WHERE work_id = ? AND source_policy = 'eligible' AND link_type = ? ORDER BY synced_at ASC, link_id ASC LIMIT 1",
            &[sql_text(work_id), sql_text(link_type)],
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
        let rows = query(
            c,
            "SELECT 1 FROM work_links WHERE work_id = ? AND source_policy = ? AND link_type IN (?, ?) AND stale_at IS NULL LIMIT 1",
            &[
                sql_text(work_id),
                sql_text(policy),
                sql_text(SOURCE_TYPES[0]),
                sql_text(SOURCE_TYPES[1]),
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

/// `worklore_store._row_to_item`.
pub fn row_to_item(row: &Row, summary: &LinkSummary) -> WResult<PyValue> {
    let acceptance = load_json_field(&row[11])?;
    let effective = if acceptance.is_empty() {
        summary.source_acceptance.clone()
    } else {
        acceptance.clone()
    };
    let fields = vec![
        ("work_id", row[0].clone()),
        ("title", row[1].clone()),
        ("description", row[2].clone()),
        ("kind", row[3].clone()),
        ("scope", row[4].clone()),
        ("status", row[5].clone()),
        ("priority", row[6].clone()),
        ("burn_eligible", PyValue::Bool(row[7].truthy())),
        ("burn_rank", row[8].clone()),
        ("token_appetite", row[9].clone()),
        ("execution_mode", row[10].clone()),
        ("blocker", row[12].clone()),
        ("review_after", row[13].clone()),
        ("spend_by", row[14].clone()),
        ("ready_at", row[15].clone()),
        ("attempt_count", PyValue::Int(int_field(&row[16])?)),
        ("version", PyValue::Int(int_field(&row[17])?)),
        ("created_at", row[18].clone()),
        ("updated_at", row[19].clone()),
        ("archived_at", row[20].clone()),
        ("acceptance", PyValue::Array(acceptance)),
        ("effective_acceptance", PyValue::Array(effective)),
    ];
    Ok(py_object(fields))
}

pub fn item_row(c: &Connection, work_id: &str) -> WResult<Option<Row>> {
    let rows = query(
        c,
        &format!("SELECT {ITEM_COLUMNS} FROM work_items WHERE work_id = ?"),
        &[sql_text(work_id)],
    )?;
    Ok(rows.into_iter().next())
}

pub fn require_item_row(c: &Connection, work_id: &str) -> WResult<Row> {
    item_row(c, work_id)?.ok_or_else(|| WErr::not_found("work item not found"))
}

pub fn get_item(c: &Connection, work_id: &str) -> WResult<PyValue> {
    let row = require_item_row(c, work_id)?;
    let summary = link_summary(c, work_id)?;
    row_to_item(&row, &summary)
}

/// `worklore_store.list_links`: every link on one item in synced-at order.
pub fn list_links(c: &Connection, work_id: &str) -> WResult<Vec<PyValue>> {
    let rows = query(
        c,
        &format!(
            "SELECT {LINK_COLUMNS} FROM work_links WHERE work_id = ? ORDER BY synced_at ASC, link_id ASC"
        ),
        &[sql_text(work_id)],
    )?;
    rows.iter().map(row_to_link).collect()
}

pub fn row_to_link(row: &Row) -> WResult<PyValue> {
    let acceptance = load_json_field(&row[9])?;
    Ok(py_object(vec![
        ("link_id", row[0].clone()),
        ("work_id", row[1].clone()),
        ("link_type", row[2].clone()),
        ("external_key", row[3].clone()),
        ("display_ref", row[4].clone()),
        ("url", row[5].clone()),
        ("external_state", row[6].clone()),
        ("external_updated_at", row[7].clone()),
        ("source_policy", row[8].clone()),
        // Python's `{**values, "source_acceptance": values.pop(...)}` expands
        // `values` before the inline pop, so the raw JSON column stays.
        ("source_acceptance_json", row[9].clone()),
        ("synced_at", row[10].clone()),
        ("stale_at", row[11].clone()),
        ("source_acceptance", PyValue::Array(acceptance)),
    ]))
}

pub fn row_to_event(row: &Row) -> WResult<PyValue> {
    if let Some(event_type) = py_text(&row[2]) {
        if event_type.starts_with("external-ownership-") {
            return Err(WErr::field_bound("event is unavailable"));
        }
    }
    let detail = if row[9].truthy() {
        let parsed = parse_stored(&py_str(&row[9]))?;
        match parsed {
            PyValue::Object(_) => parsed,
            _ => PyValue::Object(Vec::new()),
        }
    } else {
        PyValue::Object(Vec::new())
    };
    Ok(py_object(vec![
        ("work_id", row[0].clone()),
        ("event_id", row[1].clone()),
        ("event_type", row[2].clone()),
        ("from_status", row[3].clone()),
        ("to_status", row[4].clone()),
        ("actor_type", row[5].clone()),
        ("actor_id", row[6].clone()),
        ("node_id", row[7].clone()),
        ("run_id", row[8].clone()),
        ("occurred_at", row[10].clone()),
        ("received_at", row[11].clone()),
        ("detail", detail),
    ]))
}

fn item_candidates(
    c: &Connection,
    after: Option<&(String, String)>,
    limit: usize,
) -> WResult<Vec<Row>> {
    let mut params = Vec::new();
    let predicate = match after {
        Some((created_at, work_id)) => {
            params.push(Sql::Text(created_at.clone()));
            params.push(Sql::Text(work_id.clone()));
            " WHERE (created_at, work_id) > (?, ?)"
        }
        None => "",
    };
    params.push(Sql::Integer(limit as i64));
    query(
        c,
        &format!(
            "SELECT {ITEM_COLUMNS} FROM work_items{predicate} ORDER BY created_at ASC, work_id ASC LIMIT ?"
        ),
        &params,
    )
}

fn source_matches(c: &Connection, work_id: &str, source: Option<&str>) -> WResult<bool> {
    let Some(source) = source else {
        return Ok(true);
    };
    if SOURCE_TYPES.contains(&source) {
        let rows = query(
            c,
            "SELECT 1 FROM work_links WHERE work_id = ? AND link_type = ? LIMIT 1",
            &[sql_text(work_id), sql_text(source)],
        )?;
        return Ok(!rows.is_empty());
    }
    let rows = query(
        c,
        "SELECT 1 FROM work_links WHERE work_id = ? AND link_type IN (?, ?) LIMIT 1",
        &[
            sql_text(work_id),
            sql_text(SOURCE_TYPES[0]),
            sql_text(SOURCE_TYPES[1]),
        ],
    )?;
    Ok(rows.is_empty())
}

fn item_matches(
    c: &Connection,
    row: &Row,
    status: Option<&str>,
    kind: Option<&str>,
    burn_eligible: Option<bool>,
    source: Option<&str>,
) -> WResult<bool> {
    Ok((status.is_none_or(|value| py_str(&row[5]) == value))
        && (kind.is_none_or(|value| py_str(&row[3]) == value))
        && (burn_eligible.is_none_or(|value| row[7].truthy() == value))
        && source_matches(c, &py_str(&row[0]), source)?)
}

fn page_cursor(rows: &[Row], limit: usize, kind: &str, fields: &[(&str, usize)]) -> Option<String> {
    if rows.len() <= limit {
        return None;
    }
    let last = &rows[limit - 1];
    let values: Vec<(&str, String)> = fields
        .iter()
        .map(|(name, index)| (*name, py_str(&last[*index])))
        .collect();
    Some(encode_cursor(kind, &values))
}

pub fn list_items(c: &Connection, q: &Query) -> WResult<PyValue> {
    precheck_limit_len(q.get("limit"), 100)?;
    let cursor_raw = bounded_cursor(q.get("cursor"), 512)?;
    let page_size = parse_limit(q.get("limit"), 50, 100)?;
    let status = q.get("status");
    if let Some(status) = status {
        if !matches!(
            status,
            "captured"
                | "defining"
                | "ready"
                | "claimed"
                | "running"
                | "verifying"
                | "deferred"
                | "blocked"
                | "completed"
                | "canceled"
                | "archived"
        ) {
            return Err(WErr::field_bound("status must be an allowed work status"));
        }
    }
    let kind = q.get("kind");
    if let Some(kind) = kind {
        if !matches!(
            kind,
            "repo" | "fleet" | "research" | "writing" | "admin" | "experiment" | "idea" | "other"
        ) {
            return Err(WErr::field_bound("kind must be an allowed work kind"));
        }
    }
    let source = q.get("source");
    if let Some(source) = source {
        if !matches!(source, "github" | "brigade" | "native") {
            return Err(WErr::field_bound(
                "source must be github, brigade, or native",
            ));
        }
    }
    let cursor: Option<Cursor> = match cursor_raw {
        Some(raw) => Some(decode_cursor(raw, "items", &["created_at", "work_id"])?),
        None => None,
    };
    let parsed_burn = match q.get("burn_eligible") {
        Some(value) => Some(parse_bool(value, "burn_eligible")?),
        None => None,
    };
    let mut next_cursor = None;
    let item_rows =
        if status.is_none() && kind.is_none() && parsed_burn.is_none() && source.is_none() {
            let after = cursor.as_ref().map(|value| {
                (
                    value.get("created_at").unwrap_or("").to_string(),
                    value.get("work_id").unwrap_or("").to_string(),
                )
            });
            let rows = item_candidates(c, after.as_ref(), page_size + 1)?;
            next_cursor = page_cursor(
                &rows,
                page_size,
                "items",
                &[("created_at", 18), ("work_id", 0)],
            );
            rows.into_iter().take(page_size).collect::<Vec<_>>()
        } else {
            let mut after = cursor.as_ref().map(|value| {
                (
                    value.get("created_at").unwrap_or("").to_string(),
                    value.get("work_id").unwrap_or("").to_string(),
                )
            });
            let mut rows = Vec::new();
            let mut scanned = 0;
            while rows.len() < page_size && scanned < LIST_SCAN_MAX {
                let chunk = LIST_SCAN_CHUNK.min(LIST_SCAN_MAX - scanned);
                let candidates = item_candidates(c, after.as_ref(), chunk)?;
                if candidates.is_empty() {
                    break;
                }
                for candidate in candidates {
                    scanned += 1;
                    after = Some((py_str(&candidate[18]), py_str(&candidate[0])));
                    if item_matches(c, &candidate, status, kind, parsed_burn, source)? {
                        rows.push(candidate);
                        if rows.len() >= page_size {
                            break;
                        }
                    }
                }
            }
            if let Some(after) = &after {
                if !item_candidates(c, Some(after), 1)?.is_empty() {
                    next_cursor = Some(encode_cursor(
                        "items",
                        &[
                            ("created_at", after.0.clone()),
                            ("work_id", after.1.clone()),
                        ],
                    ));
                }
            }
            rows
        };
    let work_ids: Vec<String> = item_rows.iter().map(|row| py_str(&row[0])).collect();
    let mut items = Vec::with_capacity(item_rows.len());
    for (work_id, row) in work_ids.iter().zip(&item_rows) {
        let summary = link_summary(c, work_id)?;
        let mut item = row_to_item(row, &summary)?;
        let link_rows = query(
            c,
            &format!(
                "SELECT {LINK_COLUMNS} FROM work_links WHERE work_id = ? ORDER BY synced_at ASC, link_id ASC LIMIT ?"
            ),
            &[
                sql_text(work_id),
                Sql::Integer((ITEM_LINK_PROJECTION_MAX + 1) as i64),
            ],
        )?;
        let truncated = link_rows.len() > ITEM_LINK_PROJECTION_MAX;
        let mut links = Vec::new();
        for link in link_rows.iter().take(ITEM_LINK_PROJECTION_MAX) {
            links.push(row_to_link(link)?);
        }
        item.set("links", PyValue::Array(links));
        item.set("links_truncated", PyValue::Bool(truncated));
        items.push(item);
    }
    Ok(py_object(vec![
        ("items", PyValue::Array(items)),
        (
            "next_cursor",
            next_cursor.map_or(PyValue::Null, PyValue::Str),
        ),
    ]))
}

fn event_candidates(
    c: &Connection,
    after: Option<&(String, i64)>,
    limit: usize,
) -> WResult<Vec<Row>> {
    let mut params = Vec::new();
    let mut predicate = format!(" WHERE {UNSCOPED_EVENT_PREDICATE}");
    if let Some((occurred_at, seq)) = after {
        predicate.push_str(" AND (occurred_at, seq) < (?, ?)");
        params.push(Sql::Text(occurred_at.clone()));
        params.push(Sql::Integer(*seq));
    }
    params.push(Sql::Integer(limit as i64));
    query(
        c,
        &format!(
            "SELECT {EVENT_PAGE_COLUMNS} FROM work_events{predicate} ORDER BY occurred_at DESC, seq DESC LIMIT ?"
        ),
        &params,
    )
}

fn event_page_cursor(
    rows: &[Row],
    limit: usize,
    kind: &str,
    fields: &[(&str, usize)],
) -> Option<String> {
    if rows.len() <= limit {
        return None;
    }
    let last = &rows[limit - 1];
    let values: Vec<(&str, String)> = fields
        .iter()
        .map(|(name, index)| (*name, py_str(&last[*index])))
        .collect();
    Some(encode_cursor(kind, &values))
}

pub fn list_all_events(c: &Connection, q: &Query) -> WResult<PyValue> {
    precheck_limit_len(q.get("limit"), 100)?;
    let cursor_raw = bounded_cursor(q.get("cursor"), 512)?;
    let page_size = parse_limit(q.get("limit"), 50, 100)?;
    let work_id = match q.get("work_id") {
        Some(value) => Some(require_text(value, "work_id", 256)?),
        None => None,
    };
    let event_type = match q.get("event_type") {
        Some(value) => Some(require_text(value, "event_type", 128)?),
        None => None,
    };
    let cursor = match cursor_raw {
        Some(raw) => Some(decode_cursor(raw, "events", &["occurred_at", "seq"])?),
        None => None,
    };
    let events_rows;
    let next_cursor;
    if work_id.is_none() && event_type.is_none() {
        let after = match &cursor {
            Some(value) => Some((
                value.get("occurred_at").unwrap_or("").to_string(),
                value.seq()?,
            )),
            None => None,
        };
        let rows = event_candidates(c, after.as_ref(), page_size + 1)?;
        next_cursor = event_page_cursor(
            &rows,
            page_size,
            "events",
            &[("occurred_at", 10), ("seq", 12)],
        );
        events_rows = rows.into_iter().take(page_size).collect::<Vec<_>>();
    } else {
        let mut after = match &cursor {
            Some(value) => Some((
                value.get("occurred_at").unwrap_or("").to_string(),
                value.seq()?,
            )),
            None => None,
        };
        let mut rows = Vec::new();
        let mut scanned = 0;
        while rows.len() < page_size && scanned < LIST_SCAN_MAX {
            let chunk = LIST_SCAN_CHUNK.min(LIST_SCAN_MAX - scanned);
            let candidates = event_candidates(c, after.as_ref(), chunk)?;
            if candidates.is_empty() {
                break;
            }
            for candidate in candidates {
                scanned += 1;
                let seq = int_field(&candidate[12])?;
                after = Some((py_str(&candidate[10]), seq));
                if work_id.is_none_or(|value| py_str(&candidate[0]) == value)
                    && event_type.is_none_or(|value| py_str(&candidate[2]) == value)
                {
                    rows.push(candidate);
                    if rows.len() >= page_size {
                        break;
                    }
                }
            }
        }
        if let Some(after) = &after {
            if !event_candidates(c, Some(after), 1)?.is_empty() {
                next_cursor = Some(encode_cursor(
                    "events",
                    &[
                        ("occurred_at", after.0.clone()),
                        ("seq", after.1.to_string()),
                    ],
                ));
            } else {
                next_cursor = None;
            }
        } else {
            next_cursor = None;
        }
        events_rows = rows;
    }
    let events = events_rows
        .iter()
        .map(row_to_event)
        .collect::<WResult<Vec<_>>>()?;
    Ok(py_object(vec![
        ("events", PyValue::Array(events)),
        (
            "next_cursor",
            next_cursor.map_or(PyValue::Null, PyValue::Str),
        ),
    ]))
}

pub fn list_events_page(c: &Connection, work_id: &str, q: &Query) -> WResult<PyValue> {
    // Python evaluates both bounded arguments before list_events_page selects
    // the item row.
    precheck_limit_len(q.get("limit"), 100)?;
    let cursor_raw = bounded_cursor(q.get("cursor"), 512)?;
    let _ = require_item_row(c, work_id)?;
    let page_size = parse_limit(q.get("limit"), 50, 100)?;
    let cursor_values = match cursor_raw {
        Some(raw) => Some(decode_cursor(raw, "item-events", &["seq"])?),
        None => None,
    };
    let mut params = vec![sql_text(work_id)];
    let mut predicate = String::new();
    if let Some(cursor) = &cursor_values {
        predicate = " AND seq > ?".into();
        params.push(Sql::Integer(cursor.seq()?));
    }
    params.push(Sql::Integer((page_size + 1) as i64));
    let rows = query(
        c,
        &format!(
            "SELECT {EVENT_PAGE_COLUMNS} FROM work_events WHERE work_id = ? AND {UNSCOPED_EVENT_PREDICATE}{predicate} ORDER BY seq ASC LIMIT ?"
        ),
        &params,
    )?;
    let next_cursor = event_page_cursor(&rows, page_size, "item-events", &[("seq", 12)]);
    let events = rows
        .iter()
        .take(page_size)
        .map(row_to_event)
        .collect::<WResult<Vec<_>>>()?;
    Ok(py_object(vec![
        ("events", PyValue::Array(events)),
        (
            "next_cursor",
            next_cursor.map_or(PyValue::Null, PyValue::Str),
        ),
    ]))
}

pub fn show_item(c: &Connection, work_id: &str, q: &Query) -> WResult<PyValue> {
    let mut item = get_item(c, work_id)?;
    if let Some(campaign) = super::campaigns::member_campaign(c, work_id)? {
        item.set("campaign", campaign);
    }
    precheck_limit_len(q.get("links_limit"), 100)?;
    let cursor_raw = bounded_cursor(q.get("links_cursor"), 512)?;
    let _ = require_item_row(c, work_id)?;
    let page_size = parse_limit(q.get("links_limit"), LINK_PAGE_DEFAULT, 100)?;
    let cursor_values = match cursor_raw {
        Some(raw) => Some(decode_cursor(raw, "links", &["synced_at", "link_id"])?),
        None => None,
    };
    let mut params = vec![sql_text(work_id)];
    let mut predicate = String::new();
    if let Some(cursor) = &cursor_values {
        predicate = " AND (synced_at, link_id) > (?, ?)".into();
        params.push(sql_text(cursor.get("synced_at").unwrap_or("")));
        params.push(sql_text(cursor.get("link_id").unwrap_or("")));
    }
    params.push(Sql::Integer((page_size + 1) as i64));
    let link_rows = query(
        c,
        &format!(
            "SELECT {LINK_COLUMNS} FROM work_links WHERE work_id = ?{predicate} ORDER BY synced_at ASC, link_id ASC LIMIT ?"
        ),
        &params,
    )?;
    let next_cursor = page_cursor(
        &link_rows,
        page_size,
        "links",
        &[("synced_at", 10), ("link_id", 0)],
    );
    let links = link_rows
        .iter()
        .take(page_size)
        .map(row_to_link)
        .collect::<WResult<Vec<_>>>()?;
    let recent_rows = query(
        c,
        &format!(
            "SELECT {EVENT_COLUMNS} FROM work_events WHERE work_id = ? AND {UNSCOPED_EVENT_PREDICATE} ORDER BY seq DESC LIMIT ?"
        ),
        &[sql_text(work_id), Sql::Integer(DETAIL_RECENT_EVENTS as i64)],
    )?;
    let recent_events = recent_rows
        .iter()
        .rev()
        .map(row_to_event)
        .collect::<WResult<Vec<_>>>()?;
    Ok(py_object(vec![
        ("item", item),
        ("links", PyValue::Array(links)),
        (
            "links_next_cursor",
            next_cursor.map_or(PyValue::Null, PyValue::Str),
        ),
        ("recent_events", PyValue::Array(recent_events)),
    ]))
}
