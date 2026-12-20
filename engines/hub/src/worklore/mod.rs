//! Native reads for the opt-in Worklore family (`GET /work/*`).
//!
//! The Python hub (`worklore_http`, `worklore_store`, `worklore_campaigns`,
//! `worklore_edges`, `worklore_ownership`) is the oracle. Responses are
//! rendered with Python `json.dumps` spacing, ASCII escapes and dict insertion
//! order so the bytes match. Unported paths and methods return `Proxy` before
//! any write.

use crate::policy::PyValue;
use crate::wire::py_trim;
use rusqlite::Connection;
use std::path::{Path, PathBuf};

mod campaigns;
mod graph;
mod imports;
mod liveness;
mod ownership;
mod ownership_write;
mod prepared_handoff;
mod query;
mod report;
mod scope;
pub(crate) mod stamp;
mod store;
mod verification;
mod verification_write;
pub mod write;

pub use query::{Cursor, Query};
pub use verification_write::compare as verification_compare;
pub use write::{Caller as WorkloreCaller, MutationRoute};

/// Outcome of one native Worklore read attempt.
#[derive(Debug)]
pub enum Outcome {
    Json(u16, PyValue),
    Proxy,
}

/// A Worklore domain refusal, mapped to the stable HTTP JSON contract.
#[derive(Debug, Clone)]
pub struct WErr {
    pub code: &'static str,
    pub message: String,
    /// Extra payload fields appended after `error`/`code` (scope refusals).
    pub details: Vec<(String, PyValue)>,
}

impl WErr {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: Vec::new(),
        }
    }
    pub fn with_details(mut self, details: Vec<(String, PyValue)>) -> Self {
        self.details = details;
        self
    }
    pub fn field_bound(message: &str) -> Self {
        Self::new("field-bound", message)
    }
    pub fn not_found(message: &str) -> Self {
        Self::new("not-found", message)
    }
    pub fn forbidden(message: &str, code: &'static str) -> Self {
        Self::new(code, message)
    }
    pub fn unknown_field(field: &str) -> Self {
        Self::new("unknown-field", format!("unknown field: {field}"))
    }
    pub fn outcome(self) -> Outcome {
        match crate::worklore::status_for(self.code) {
            Some(status) => {
                let mut fields = vec![
                    ("error".to_string(), PyValue::s(&self.message)),
                    ("code".to_string(), PyValue::s(self.code)),
                ];
                fields.extend(self.details.iter().cloned());
                Outcome::Json(status, PyValue::Object(fields))
            }
            None => Outcome::Json(
                400,
                PyValue::obj(vec![
                    ("error", PyValue::s("request failed")),
                    ("code", PyValue::s("field-bound")),
                ]),
            ),
        }
    }
}

pub type WResult<T> = Result<T, WErr>;

impl From<rusqlite::Error> for WErr {
    fn from(_: rusqlite::Error) -> Self {
        // `worklore_http.handle` maps any sqlite3.Error to this stable envelope.
        Self::new("internal-error", "internal error")
    }
}

pub fn status_for(code: &str) -> Option<u16> {
    Some(match code {
        "unauthorized" => 401,
        "forbidden" => 403,
        "not-found" => 404,
        "version-conflict"
        | "import-conflict"
        | "campaign-spec-changed"
        | "campaign-offer-conflict"
        | "campaign-ineligible"
        | "campaign-concurrency-limit"
        | "campaign-incomplete"
        | "campaign-closed"
        | "attempt-conflict"
        | "link-conflict"
        | "ownership-conflict"
        | "stale-generation"
        | "idempotency-conflict"
        | "ownership-capacity-exhausted"
        | "path-scope-conflict"
        | "path-scope-capacity-exhausted"
        | "path-scope-unavailable"
        | "dependency-cycle"
        | "open-blockers"
        | "parent-not-startable"
        | "dependency-conflict"
        | "ready-graph-too-large" => 409,
        "if-match-required"
        | "invalid-transition"
        | "unknown-field"
        | "field-bound"
        | "private-data"
        | "acceptance-required"
        | "idempotency-key-required" => 400,
        "campaign-not-authorized"
        | "adapter-owner-mismatch"
        | "execution-mismatch"
        | "attempt-forbidden"
        | "link-forbidden"
        | "holder-mismatch" => 403,
        "hub-unavailable" => 503,
        "internal-error" => 500,
        _ => return None,
    })
}

pub fn py_object(fields: Vec<(&str, PyValue)>) -> PyValue {
    PyValue::Object(
        fields
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    )
}

pub fn py_str(value: &PyValue) -> String {
    match value {
        PyValue::Null => "None".into(),
        PyValue::Bool(true) => "True".into(),
        PyValue::Bool(false) => "False".into(),
        PyValue::Int(v) => v.to_string(),
        PyValue::UInt(v) => v.to_string(),
        PyValue::BigInt(v) => v.clone(),
        PyValue::Float(v) => crate::wire::py_float(*v),
        PyValue::Str(s) => s.clone(),
        PyValue::Array(_) | PyValue::Object(_) => {
            let mut out = String::new();
            write_repr(value, &mut out);
            out
        }
    }
}

fn write_repr(value: &PyValue, out: &mut String) {
    match value {
        PyValue::Null => out.push_str("None"),
        PyValue::Bool(true) => out.push_str("True"),
        PyValue::Bool(false) => out.push_str("False"),
        PyValue::Int(v) => out.push_str(&v.to_string()),
        PyValue::UInt(v) => out.push_str(&v.to_string()),
        PyValue::BigInt(v) => out.push_str(v),
        PyValue::Float(v) => out.push_str(&crate::wire::py_float(*v)),
        PyValue::Str(s) => {
            out.push('\'');
            for ch in s.chars() {
                match ch {
                    '\\' => out.push_str("\\\\"),
                    '\'' => out.push_str("\\'"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    c => out.push(c),
                }
            }
            out.push('\'');
        }
        PyValue::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                write_repr(item, out);
            }
            out.push(']');
        }
        PyValue::Object(fields) => {
            out.push('{');
            for (index, (key, item)) in fields.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                write_repr(&PyValue::Str(key.clone()), out);
                out.push_str(": ");
                write_repr(item, out);
            }
            out.push('}');
        }
    }
}

/// Python `int(value)` for the scalar values Worklore stores.
pub fn py_int(value: &PyValue) -> Option<i64> {
    match value {
        PyValue::Int(v) => Some(*v),
        PyValue::UInt(v) => i64::try_from(*v).ok(),
        PyValue::BigInt(v) => v.parse().ok(),
        PyValue::Bool(v) => Some(i64::from(*v)),
        PyValue::Float(v) if v.is_finite() => Some(*v as i64),
        PyValue::Str(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

pub fn py_text(value: &PyValue) -> Option<&str> {
    match value {
        PyValue::Str(s) => Some(s),
        _ => None,
    }
}

/// Parse stored JSON text the way `json.loads` does, deduplicating object keys
/// in place and preserving insertion order.
pub fn parse_stored(raw: &str) -> WResult<PyValue> {
    let mut value = crate::policy_write::parse_stored_json(raw)
        .map_err(|_| WErr::field_bound("request field is out of bounds"))?;
    dedup_pyvalue(&mut value);
    Ok(value)
}

fn dedup_pyvalue(value: &mut PyValue) {
    match value {
        PyValue::Array(items) => {
            for item in items {
                dedup_pyvalue(item);
            }
        }
        PyValue::Object(fields) => {
            let mut merged: Vec<(String, PyValue)> = Vec::with_capacity(fields.len());
            let mut pending = std::mem::take(fields);
            for (key, mut item) in pending.drain(..) {
                dedup_pyvalue(&mut item);
                if let Some((_, existing)) = merged.iter_mut().find(|(k, _)| *k == key) {
                    *existing = item;
                } else {
                    merged.push((key, item));
                }
            }
            *fields = merged;
        }
        _ => {}
    }
}

/// `_load_json_list`: empty/absent is `[]`; a JSON non-list is `[]`.
pub fn load_json_list(raw: Option<&str>) -> WResult<Vec<PyValue>> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    match parse_stored(raw)? {
        PyValue::Array(items) => Ok(items),
        _ => Ok(Vec::new()),
    }
}

/// Compact JSON in Python's `json.dumps` style (no item spacing).
pub fn compact_json(value: &PyValue, sort_keys: bool, ensure_ascii: bool) -> String {
    let mut out = String::new();
    write_compact(value, &mut out, sort_keys, ensure_ascii);
    out
}

fn write_compact(value: &PyValue, out: &mut String, sort_keys: bool, ensure_ascii: bool) {
    match value {
        PyValue::Null => out.push_str("null"),
        PyValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        PyValue::Int(v) => out.push_str(&v.to_string()),
        PyValue::UInt(v) => out.push_str(&v.to_string()),
        PyValue::BigInt(v) => out.push_str(v),
        PyValue::Float(v) => out.push_str(&crate::wire::py_float(*v)),
        PyValue::Str(s) => out.push_str(&json_string(s, ensure_ascii)),
        PyValue::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_compact(item, out, sort_keys, ensure_ascii);
            }
            out.push(']');
        }
        PyValue::Object(fields) => {
            out.push('{');
            let mut order: Vec<usize> = (0..fields.len()).collect();
            if sort_keys {
                order.sort_by(|&a, &b| fields[a].0.cmp(&fields[b].0));
            }
            for (position, index) in order.into_iter().enumerate() {
                if position > 0 {
                    out.push(',');
                }
                let (key, item) = &fields[index];
                out.push_str(&json_string(key, ensure_ascii));
                out.push(':');
                write_compact(item, out, sort_keys, ensure_ascii);
            }
            out.push('}');
        }
    }
}

fn json_string(s: &str, ensure_ascii: bool) -> String {
    if ensure_ascii {
        return crate::wire::quote(s);
    }
    // Python `json.dumps(..., ensure_ascii=False)` escapes only the characters
    // JSON requires (quote, backslash and C0 controls), leaving all other
    // Unicode as UTF-8.
    serde_json::to_string(s).unwrap_or_else(|_| crate::wire::quote(s))
}

pub fn sha256_hex(text: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut output = String::with_capacity(64);
    const HEX: &[u8] = b"0123456789abcdef";
    for byte in Sha256::digest(text.as_bytes()) {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 15) as usize] as char);
    }
    output
}

/// Python `datetime.now(timezone.utc).isoformat()` at microsecond precision.
pub fn utc_now(clock: Option<&str>) -> String {
    crate::wire::now(clock)
}

/// Parse an ISO-8601 timestamp to microseconds since the epoch. Naive values
/// are treated as UTC, matching `worklore_validate.as_datetime`.
pub fn parse_iso_us(raw: &str) -> Option<i64> {
    stamp::parse_as_datetime_us(raw)
}

/// Parse with Python 3.12 `datetime.fromisoformat` directly, reporting whether
/// the value carried an explicit timezone (`worklore_ownership.expired`).
pub fn parse_datetime_with_tz(raw: &str) -> Option<(i64, bool)> {
    stamp::parse_py_datetime(raw).map(|stamp| (stamp.micros, stamp.has_tz))
}

/// Python `worklore_http.enabled()`: recognized `BRIGADE_WORKLORE_ENABLED`
/// wins, otherwise `[fleet.worklore] enabled = true` in `fleet.toml`.
pub fn enabled() -> bool {
    enabled_with(|name| std::env::var(name).ok(), None)
}

pub fn enabled_with(env: impl Fn(&str) -> Option<String>, config_path: Option<&Path>) -> bool {
    if let Some(raw) = env("BRIGADE_WORKLORE_ENABLED") {
        let value = py_trim(&raw).to_lowercase();
        if matches!(value.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
        if matches!(value.as_str(), "0" | "false" | "no" | "off") {
            return false;
        }
    }
    worklore_section(&env, config_path)
        .and_then(|section| section.get("enabled").and_then(|v| v.as_bool()))
        == Some(true)
}

fn worklore_section(
    env: &impl Fn(&str) -> Option<String>,
    config_path: Option<&Path>,
) -> Option<toml::Table> {
    let path = config_path
        .map(PathBuf::from)
        .or_else(|| fleet_config_path_with(env))?;
    let text = std::fs::read_to_string(path).ok()?;
    let payload = text.parse::<toml::Table>().ok()?;
    match payload.get("fleet")?.get("worklore")? {
        toml::Value::Table(section) => Some(section.clone()),
        _ => None,
    }
}

pub const OPERATOR_NODES_ENV: &str = "BRIGADE_WORKLORE_OPERATOR_NODES";
const OPERATOR_NODES_MAX: usize = 32;

/// Python `worklore_http.operator_nodes()`: env override, else
/// `[fleet.worklore] operator_nodes` from `fleet.toml`.
pub fn operator_nodes() -> Vec<String> {
    operator_nodes_with(|name| std::env::var(name).ok(), None)
}

pub fn operator_nodes_with(
    env: impl Fn(&str) -> Option<String>,
    config_path: Option<&Path>,
) -> Vec<String> {
    if let Some(raw) = env(OPERATOR_NODES_ENV) {
        if py_trim(&raw).is_empty() {
            return Vec::new();
        }
        return normalize_operator_nodes(raw.split(',').map(|part| py_trim(part).to_string()));
    }
    let raw: Vec<toml::Value> = worklore_section(&env, config_path)
        .and_then(|section| section.get("operator_nodes").cloned())
        .and_then(|value| match value {
            toml::Value::Array(items) => Some(items),
            _ => None,
        })
        .unwrap_or_default();
    normalize_operator_nodes(raw.into_iter().filter_map(|value| match value {
        toml::Value::String(text) => Some(text),
        _ => None,
    }))
}

fn normalize_operator_nodes(raw: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut nodes = Vec::new();
    for value in raw {
        let node_id = py_trim(&value).to_string();
        let valid = node_id != "unknown"
            && node_id != "admin"
            && !node_id.is_empty()
            && node_id.len() <= 128
            && node_id.bytes().enumerate().all(|(index, byte)| {
                byte.is_ascii_alphanumeric() || (index > 0 && matches!(byte, b'.' | b'_' | b'-'))
            });
        if !valid || !seen.insert(node_id.clone()) {
            continue;
        }
        nodes.push(node_id);
        if nodes.len() >= OPERATOR_NODES_MAX {
            break;
        }
    }
    nodes
}

fn fleet_config_path_with(env: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let home = match env("BRIGADE_HOME").filter(|value| !value.is_empty()) {
        Some(override_home) => {
            let expanded = expand_tilde(&override_home, env)?;
            if !expanded.is_absolute() {
                return None;
            }
            expanded
        }
        None => {
            let raw = env("HOME")
                .or_else(|| env("USERPROFILE"))
                .filter(|value| !value.is_empty())?;
            PathBuf::from(raw).join(".brigade")
        }
    };
    Some(home.join("fleet.toml"))
}

fn expand_tilde(path: &str, env: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    if path == "~" {
        let home = env("HOME").filter(|value| !value.is_empty())?;
        return Some(PathBuf::from(home));
    }
    if let Some(rest) = path.strip_prefix("~/") {
        let home = env("HOME").filter(|value| !value.is_empty())?;
        return Some(PathBuf::from(home).join(rest));
    }
    Some(PathBuf::from(path))
}

/// Entry point run inside a reader-pool transaction. `node_id` is `Some` only
/// for a live node token; `None` is the admin token.
pub fn handle_get(
    c: &Connection,
    path: &str,
    query: Option<&str>,
    node_id: Option<&str>,
    clock: Option<&str>,
) -> Outcome {
    handle_get_with_holder(c, path, query, node_id, clock, None)
}

pub fn handle_get_with_holder(
    c: &Connection,
    path: &str,
    query: Option<&str>,
    node_id: Option<&str>,
    clock: Option<&str>,
    holder: Option<&str>,
) -> Outcome {
    match dispatch(c, path, query, node_id, clock, holder) {
        Ok(outcome) => outcome,
        Err(error) => error.outcome(),
    }
}

fn dispatch(
    c: &Connection,
    path: &str,
    query: Option<&str>,
    node_id: Option<&str>,
    clock: Option<&str>,
    holder: Option<&str>,
) -> WResult<Outcome> {
    let is_admin = node_id.is_none();
    if !is_admin && node_id.is_some_and(str::is_empty) {
        return Err(WErr::new("unauthorized", "unauthorized"));
    }
    if !is_admin && node_id == Some("admin") {
        return Err(WErr::new(
            "forbidden",
            "node id 'admin' is reserved for the hub admin token",
        ));
    }
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    if parts.first().copied() != Some("work") {
        return Ok(Outcome::Json(404, not_found_payload()));
    }
    let rest = &parts[1..];
    let q = Query::parse(query);
    match rest {
        ["items"] => {
            let allowed = [
                "status",
                "kind",
                "burn_eligible",
                "source",
                "limit",
                "cursor",
            ];
            q.validate(&allowed)?;
            match store::list_items(c, &q) {
                Ok(value) => Ok(Outcome::Json(200, value)),
                Err(error) => Err(error),
            }
        }
        ["events"] => {
            q.validate(&["work_id", "event_type", "limit", "cursor"])?;
            Ok(Outcome::Json(200, store::list_all_events(c, &q)?))
        }
        ["campaigns"] => {
            q.validate(&["limit"])?;
            Ok(Outcome::Json(200, campaigns::list_campaigns(c, &q)?))
        }
        ["campaigns", key] if rest.len() == 2 => {
            q.validate(&[])?;
            let key = query::unquote_path_segment(key);
            if !campaigns::valid_key(&key) {
                return Err(WErr::not_found("campaign not found"));
            }
            Ok(Outcome::Json(200, campaigns::show_campaign(c, &key)?))
        }
        ["queue", "burn"] => {
            q.validate(&["limit", "cursor"])?;
            let caller_node = if is_admin { None } else { node_id };
            Ok(Outcome::Json(
                200,
                graph::burn_queue(c, &q, caller_node, clock)?,
            ))
        }
        ["queue", "ready"] => {
            q.validate(&["limit"])?;
            let caller_node = if is_admin { None } else { node_id };
            Ok(Outcome::Json(
                200,
                graph::claimable_ready(c, &q, caller_node, clock)?,
            ))
        }
        ["items", work_id, tail @ ..] => {
            if tail.is_empty() {
                q.validate(&["links_limit", "links_cursor"])?;
                Ok(Outcome::Json(200, store::show_item(c, work_id, &q)?))
            } else if tail == ["events"] {
                q.validate(&["limit", "cursor"])?;
                Ok(Outcome::Json(200, store::list_events_page(c, work_id, &q)?))
            } else if tail == ["merge-completion"] {
                q.validate(&[])?;
                Ok(Outcome::Json(
                    200,
                    verification::merge_completion_read(c, work_id, clock)?,
                ))
            } else if tail == ["required-checks"] {
                q.validate(&[])?;
                Ok(Outcome::Json(
                    200,
                    verification::required_checks_read(c, work_id, clock)?,
                ))
            } else if tail == ["prepared-handoff"] {
                q.validate(&[])?;
                Ok(Outcome::Json(
                    200,
                    py_object(vec![(
                        "prepared_handoff",
                        prepared_handoff::prepared_handoff(c, work_id, clock)?,
                    )]),
                ))
            } else if tail == ["ownership"] {
                if !q.is_empty() {
                    return Err(WErr::new("unknown-field", "unknown ownership query field"));
                }
                let is_admin = node_id.is_none();
                let actor_id = node_id.unwrap_or("admin");
                Ok(Outcome::Json(
                    200,
                    py_object(vec![(
                        "ownership",
                        ownership::get_ownership(c, work_id, actor_id, is_admin, holder, clock)?,
                    )]),
                ))
            } else {
                // Unknown item subroutes stay on Python.
                Ok(Outcome::Proxy)
            }
        }
        _ => Ok(Outcome::Proxy),
    }
}

fn not_found_payload() -> PyValue {
    py_object(vec![
        ("error", PyValue::s("not found")),
        ("code", PyValue::s("not-found")),
    ])
}

/// Map a SQLite read failure to the Python handler's internal-error envelope.
pub fn internal_error() -> Outcome {
    WErr::new("internal-error", "internal error").outcome()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::quote;

    #[test]
    fn enabled_env_precedence_and_config() {
        let dir = std::env::temp_dir().join(format!("worklore-gate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("fleet.toml");
        std::fs::write(&config, "[fleet.worklore]\nenabled = true\n").unwrap();
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_string())
            }
        };
        assert!(enabled_with(env(&[]), Some(&config)));
        assert!(enabled_with(
            env(&[("BRIGADE_WORKLORE_ENABLED", "1")]),
            Some(&config)
        ));
        assert!(enabled_with(
            env(&[("BRIGADE_WORKLORE_ENABLED", " TRUE ")]),
            Some(&config)
        ));
        assert!(!enabled_with(
            env(&[("BRIGADE_WORKLORE_ENABLED", "0")]),
            Some(&config)
        ));
        assert!(enabled_with(
            env(&[("BRIGADE_WORKLORE_ENABLED", "maybe")]),
            Some(&config)
        ));
        std::fs::write(&config, "[fleet.worklore]\nenabled = false\n").unwrap();
        assert!(!enabled_with(env(&[]), Some(&config)));
        std::fs::write(&config, "[fleet.worklore]\nenabled = \"true\"\n").unwrap();
        assert!(!enabled_with(env(&[]), Some(&config)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn query_parsing_matches_python_parse_qs() {
        let q = Query::parse(Some("a=1&a=2&flag&b=%2B3&c=%ff&&=x"));
        assert_eq!(q.get("a"), Some("2"));
        assert_eq!(q.get("flag"), Some(""));
        assert_eq!(q.get("b"), Some("+3"));
        assert_eq!(q.get("c"), Some("\u{fffd}"));
        assert_eq!(q.get(""), Some("x"));
        assert_eq!(q.get("missing"), None);
        assert_eq!(Query::parse(None).get("a"), None);
        assert_eq!(Query::parse(Some("")).get("a"), None);
    }

    #[test]
    fn cursor_roundtrip_and_validation() {
        let encoded = query::encode_cursor(
            "burn",
            &[
                ("burn_rank", "2".into()),
                ("spend_by", "".into()),
                ("ready_at", "t".into()),
                ("work_id", "w".into()),
            ],
        );
        let decoded = query::decode_cursor(
            &encoded,
            "burn",
            &["burn_rank", "spend_by", "ready_at", "work_id"],
        )
        .unwrap();
        assert_eq!(decoded.get("burn_rank"), Some("2"));
        assert!(query::decode_cursor(&encoded, "items", &["created_at", "work_id"]).is_err());
        assert!(query::decode_cursor("invalid", "burn", &["burn_rank"]).is_err());
        assert!(query::decode_cursor("", "burn", &["burn_rank"]).is_err());
    }

    #[test]
    fn response_error_and_quote_bytes() {
        let error = WErr::new("not-found", "work item not found").outcome();
        match error {
            Outcome::Json(status, value) => {
                assert_eq!(status, 404);
                assert_eq!(
                    value.to_json(),
                    format!(
                        "{{\"error\": {}, \"code\": \"not-found\"}}",
                        quote("work item not found")
                    )
                );
            }
            Outcome::Proxy => panic!("expected json"),
        }
    }

    #[test]
    fn safe_text_query_validation_bounds() {
        assert_eq!(query::require_text("wl-1", "work_id", 256).unwrap(), "wl-1");
        assert!(query::require_text("", "work_id", 256).is_err());
        assert!(query::require_text("a\nb", "work_id", 256).is_err());
        let long = "a".repeat(257);
        assert!(query::require_text(&long, "work_id", 256).is_err());
        let private_path = format!("/{}/{}/thing", "home", "alice");
        let private = query::require_text(&private_path, "work_id", 256).unwrap_err();
        assert_eq!(private.code, "private-data");
        let credential = query::require_text("ghp_aaaaaaaaaaaaaaaa", "work_id", 256).unwrap_err();
        assert_eq!(credential.code, "private-data");
        for label in ["", "RSA "] {
            let pem = format!("-----BEGIN {label}PRIVATE KEY-----");
            let error = query::require_text(&pem, "work_id", 256).unwrap_err();
            assert_eq!(error.code, "private-data", "{pem}");
            assert_eq!(
                error.message,
                "work_id must not contain a credential-shaped value"
            );
        }
        let unicode_ws = format!("token:\u{00a0}{}", "a".repeat(16));
        let error = query::require_text(&unicode_ws, "event_type", 256).unwrap_err();
        assert_eq!(error.code, "private-data");
    }

    #[test]
    fn dispatch_classifies_reserved_nodes_and_unported_paths() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        let outcome = handle_get(
            &connection,
            "/work/items/wl-1/unknown-tail",
            None,
            None,
            None,
        );
        assert!(matches!(outcome, Outcome::Proxy));
        let outcome = handle_get(
            &connection,
            "/work/items/wl-1/prepared-handoff",
            None,
            None,
            None,
        );
        assert!(matches!(outcome, Outcome::Json(500, _)));
        let outcome = handle_get(&connection, "/work/unknown", None, None, None);
        assert!(matches!(outcome, Outcome::Proxy));
        let outcome = handle_get(&connection, "/work/items", None, Some(""), None);
        match outcome {
            Outcome::Json(401, value) => {
                assert_eq!(
                    value.to_json(),
                    r#"{"error": "unauthorized", "code": "unauthorized"}"#
                )
            }
            other => panic!("unexpected {other:?}"),
        }
        let outcome = handle_get(&connection, "/work/items", None, Some("admin"), None);
        match outcome {
            Outcome::Json(403, value) => assert_eq!(
                value.to_json(),
                r#"{"error": "node id 'admin' is reserved for the hub admin token", "code": "forbidden"}"#
            ),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn dispatch_validates_query_before_touching_storage() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        let outcome = handle_get(&connection, "/work/items", Some("bogus=1"), None, None);
        match outcome {
            Outcome::Json(400, value) => assert_eq!(
                value.to_json(),
                r#"{"error": "unknown field: bogus", "code": "unknown-field"}"#
            ),
            other => panic!("unexpected {other:?}"),
        }
        let outcome = handle_get(&connection, "/work/items", Some("cursor="), None, None);
        match outcome {
            Outcome::Json(400, value) => assert_eq!(
                value.to_json(),
                r#"{"error": "cursor is invalid", "code": "field-bound"}"#
            ),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn operator_nodes_env_wins_and_normalizes_like_python() {
        let dir = std::env::temp_dir().join(format!("worklore-ops-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("fleet.toml");
        std::fs::write(
            &config,
            "[fleet.worklore]\noperator_nodes = [\"node-b\", \" admin \", \"bad node\", \"unknown\", \"node-a\", \"node-b\"]\n",
        )
        .unwrap();
        let none = |_name: &str| None;
        assert_eq!(
            operator_nodes_with(none, Some(&config)),
            vec!["node-b".to_string(), "node-a".to_string()]
        );
        let env = |name: &str| {
            (name == OPERATOR_NODES_ENV).then(|| " node-c ,, admin,node-d ".to_string())
        };
        assert_eq!(
            operator_nodes_with(env, Some(&config)),
            vec!["node-c".to_string(), "node-d".to_string()]
        );
        let empty = |name: &str| (name == OPERATOR_NODES_ENV).then(String::new);
        assert!(operator_nodes_with(empty, Some(&config)).is_empty());
        let many = (0..40)
            .map(|index| format!("node-{index}"))
            .collect::<Vec<_>>()
            .join(",");
        let capped = move |name: &str| (name == OPERATOR_NODES_ENV).then(|| many.clone());
        assert_eq!(operator_nodes_with(capped, Some(&config)).len(), 32);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn enabled_reads_default_home_config_and_ignores_relative_override() {
        let dir = std::env::temp_dir().join(format!("worklore-home-{}", std::process::id()));
        let brigade_home = dir.join("home").join(".brigade");
        std::fs::create_dir_all(&brigade_home).unwrap();
        std::fs::write(
            brigade_home.join("fleet.toml"),
            "[fleet.worklore]\nenabled = true\n",
        )
        .unwrap();
        let home = dir.join("home").to_string_lossy().into_owned();
        let env = move |name: &str| (name == "HOME").then(|| home.clone());
        assert!(enabled_with(&env, None));
        let relative = |name: &str| (name == "BRIGADE_HOME").then(|| "relative-home".to_string());
        assert!(!enabled_with(relative, None));
        let dir_text = dir.to_string_lossy().into_owned();
        let home_dir = dir.join("home").to_string_lossy().into_owned();
        let override_env = move |name: &str| match name {
            "HOME" => Some(home_dir.clone()),
            "BRIGADE_HOME" => Some(dir_text.clone()),
            _ => None,
        };
        assert!(!enabled_with(override_env, None));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
