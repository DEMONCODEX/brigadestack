//! Native reads for the `/policy` cold-family routes: `GET /policy`,
//! `GET /policy/status` and `GET /policy/inventory`.
//!
//! The Python hub (`fleet_hub_api_http.serve_get`, `fleet_hub_policy_api`,
//! `fleet_hub_routing.control_plane_status`, `fleet_model_inventory.snapshot`)
//! is the oracle. Responses are built as ordered JSON values and rendered
//! with Python `json.dumps` spacing and ASCII escapes so the bytes match.
use crate::wire::{py_float, py_space, quote};
use rusqlite::{Connection, types::ValueRef};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::collections::{HashMap, HashSet};
use std::fmt;

pub const POLICY_SCHEMA: &str = "brigade.fleet_policy.v1";
pub const CONTROL_PLANE_SCHEMA: &str = "brigade.fleet_control_plane.v1";
pub const SNAPSHOT_SCHEMA: &str = "brigade.fleet_model_inventory.snapshot.v1";
pub const WORKLORE_INTEGRATION: &str = "work-next";

/// A JSON value that keeps object key insertion order, so Python's ordered
/// dicts serialize byte for byte. `serde_json::Value` sorts keys by default.
#[derive(Clone, Debug, PartialEq)]
pub enum PyValue {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    /// Arbitrary-precision JSON integer outside i64/u64, kept as canonical
    /// base-10 digits so Python's integer semantics survive parsing.
    BigInt(String),
    Float(f64),
    Str(String),
    Array(Vec<PyValue>),
    Object(Vec<(String, PyValue)>),
}

impl PyValue {
    pub fn obj(fields: Vec<(&str, PyValue)>) -> Self {
        PyValue::Object(
            fields
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }
    pub fn s(value: &str) -> Self {
        PyValue::Str(value.to_string())
    }
    pub fn opt_str(value: Option<String>) -> Self {
        value.map_or(PyValue::Null, PyValue::Str)
    }
    pub fn get(&self, key: &str) -> Option<&PyValue> {
        match self {
            PyValue::Object(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn set(&mut self, key: &str, value: PyValue) {
        if let PyValue::Object(fields) = self {
            if let Some((_, existing)) = fields.iter_mut().find(|(k, _)| k == key) {
                *existing = value;
            } else {
                fields.push((key.to_string(), value));
            }
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            PyValue::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            PyValue::Int(v) => Some(*v),
            PyValue::UInt(v) => i64::try_from(*v).ok(),
            PyValue::BigInt(v) => v.parse().ok(),
            PyValue::Float(v) if v.is_finite() => Some(*v as i64),
            PyValue::Bool(v) => Some(i64::from(*v)),
            PyValue::Str(s) => s.trim().parse().ok(),
            _ => None,
        }
    }
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            PyValue::Int(v) => Some(*v as f64),
            PyValue::UInt(v) => Some(*v as f64),
            PyValue::BigInt(v) => v.parse().ok(),
            PyValue::Float(v) => Some(*v),
            PyValue::Bool(v) => Some(if *v { 1.0 } else { 0.0 }),
            _ => None,
        }
    }
    /// Python truthiness for parsed JSON scalars and containers.
    pub fn truthy(&self) -> bool {
        match self {
            PyValue::Null => false,
            PyValue::Bool(b) => *b,
            PyValue::Int(v) => *v != 0,
            PyValue::UInt(v) => *v != 0,
            PyValue::BigInt(v) => !v.bytes().all(|b| b == b'0' || b == b'-'),
            PyValue::Float(v) => *v != 0.0,
            PyValue::Str(s) => !s.is_empty(),
            PyValue::Array(a) => !a.is_empty(),
            PyValue::Object(o) => !o.is_empty(),
        }
    }
    pub fn as_object(&self) -> Option<&[(String, PyValue)]> {
        match self {
            PyValue::Object(fields) => Some(fields),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&[PyValue]> {
        match self {
            PyValue::Array(items) => Some(items),
            _ => None,
        }
    }
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }
    fn write_json(&self, out: &mut String) {
        match self {
            PyValue::Null => out.push_str("null"),
            PyValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            PyValue::Int(v) => out.push_str(&v.to_string()),
            PyValue::UInt(v) => out.push_str(&v.to_string()),
            PyValue::BigInt(v) => out.push_str(v),
            PyValue::Float(v) => out.push_str(&py_float(*v)),
            PyValue::Str(s) => out.push_str(&quote(s)),
            PyValue::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            PyValue::Object(fields) => {
                out.push('{');
                for (i, (key, value)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(&quote(key));
                    out.push_str(": ");
                    value.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

impl<'de> Deserialize<'de> for PyValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ValueVisitor;
        impl<'de> Visitor<'de> for ValueVisitor {
            type Value = PyValue;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_bool<E>(self, v: bool) -> Result<PyValue, E> {
                Ok(PyValue::Bool(v))
            }
            fn visit_i64<E>(self, v: i64) -> Result<PyValue, E> {
                Ok(PyValue::Int(v))
            }
            fn visit_u64<E>(self, v: u64) -> Result<PyValue, E> {
                Ok(PyValue::UInt(v))
            }
            fn visit_f64<E>(self, v: f64) -> Result<PyValue, E> {
                Ok(PyValue::Float(v))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<PyValue, E> {
                Ok(PyValue::Str(v.to_string()))
            }
            fn visit_string<E>(self, v: String) -> Result<PyValue, E> {
                Ok(PyValue::Str(v))
            }
            fn visit_unit<E>(self) -> Result<PyValue, E> {
                Ok(PyValue::Null)
            }
            fn visit_none<E>(self) -> Result<PyValue, E> {
                Ok(PyValue::Null)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<PyValue, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    items.push(item);
                }
                Ok(PyValue::Array(items))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<PyValue, A::Error> {
                let mut fields = Vec::new();
                while let Some((key, value)) = map.next_entry::<String, PyValue>()? {
                    fields.push((key, value));
                }
                Ok(PyValue::Object(fields))
            }
        }
        deserializer.deserialize_any(ValueVisitor)
    }
}

pub fn parse_json(raw: &str) -> Result<PyValue, String> {
    serde_json::from_str(raw).map_err(|e| e.to_string())
}

/// The outcome of a native policy read. `Proxy` hands the request back to the
/// Python upstream (a Python-only edge, preserved rather than guessed).
#[derive(Debug)]
pub enum Outcome {
    Json(u16, PyValue),
    Proxy,
}

enum Fail {
    Sql(String),
    Fence(String),
    Proxy,
}
impl From<rusqlite::Error> for Fail {
    fn from(e: rusqlite::Error) -> Self {
        Fail::Sql(e.to_string())
    }
}
type PResult<T> = Result<T, Fail>;

fn error_body(status: u16, message: &str) -> Outcome {
    Outcome::Json(status, PyValue::obj(vec![("error", PyValue::s(message))]))
}

/// Entry point run inside a reader-pool transaction.
pub fn handle_get(c: &Connection, path: &str, query: Option<&str>, clock: Option<&str>) -> Outcome {
    let result = match path {
        "/policy" => get_policy(c, query),
        "/policy/status" => get_status(c, clock),
        "/policy/inventory" => get_inventory(c, clock),
        _ => Ok(Outcome::Proxy),
    };
    match result {
        Ok(outcome) => outcome,
        Err(Fail::Proxy) => Outcome::Proxy,
        Err(Fail::Fence(message)) => Outcome::Json(
            503,
            PyValue::obj(vec![
                ("error", PyValue::s(&message)),
                ("reason", PyValue::s("claim-fence-refused")),
            ]),
        ),
        Err(Fail::Sql(message)) => error_body(500, &format!("hub database error: {message}")),
    }
}

// --- Time helpers -----------------------------------------------------------

/// Days-to-civil inverse is in `wire::days_from_civil`.
/// Parse an ISO-8601 timestamp to UTC microseconds since the epoch.
/// Mirrors `datetime.fromisoformat(...).astimezone(timezone.utc)` closely
/// enough for the timestamp shapes the hub stores.
pub fn parse_iso_us(raw: &str) -> Option<i64> {
    let bytes = raw.as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    let year: i64 = raw.get(0..4)?.parse().ok()?;
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let month: i64 = raw.get(5..7)?.parse().ok()?;
    let day: i64 = raw.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let mut rest = &raw[10..];
    let (mut hour, mut minute, mut second, mut micros) = (0i64, 0i64, 0i64, 0i64);
    if !rest.is_empty() {
        let sep = rest.as_bytes()[0];
        if !matches!(sep, b'T' | b't' | b' ') {
            return None;
        }
        rest = &rest[1..];
        if rest.len() < 5 || rest.as_bytes()[2] != b':' {
            return None;
        }
        hour = rest[0..2].parse().ok()?;
        minute = rest[3..5].parse().ok()?;
        rest = &rest[5..];
        if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) {
            return None;
        }
        if rest.starts_with(':') {
            if rest.len() < 3 {
                return None;
            }
            second = rest[1..3].parse().ok()?;
            if second > 60 {
                return None;
            }
            rest = &rest[3..];
            if let Some(frac) = rest.strip_prefix('.').or_else(|| rest.strip_prefix(',')) {
                let digits: String = frac.chars().take_while(|c| c.is_ascii_digit()).collect();
                if digits.is_empty() {
                    return None;
                }
                let take = digits.len().min(6);
                let mut padded = digits[..take].to_string();
                while padded.len() < 6 {
                    padded.push('0');
                }
                micros = padded.parse().ok()?;
                rest = &frac[digits.len()..];
            }
        }
    }
    let mut offset_seconds = 0i64;
    if !rest.is_empty() {
        if rest == "Z" || rest == "z" {
            rest = "";
        } else if rest.starts_with('+') || rest.starts_with('-') {
            let sign = if rest.starts_with('-') { -1 } else { 1 };
            let body = &rest[1..];
            let (h, m) = match body.len() {
                2 => (body.parse::<i64>().ok()?, 0),
                4 => (
                    body[0..2].parse::<i64>().ok()?,
                    body[2..4].parse::<i64>().ok()?,
                ),
                5 if body.as_bytes()[2] == b':' => (
                    body[0..2].parse::<i64>().ok()?,
                    body[3..5].parse::<i64>().ok()?,
                ),
                8 if body.as_bytes()[2] == b':' && body.as_bytes()[5] == b':' => (
                    body[0..2].parse::<i64>().ok()?,
                    body[3..5].parse::<i64>().ok()?,
                ),
                _ => return None,
            };
            if h > 23 || m > 59 {
                return None;
            }
            offset_seconds = sign * (h * 3600 + m * 60);
            rest = "";
        } else {
            return None;
        }
    }
    if !rest.is_empty() {
        return None;
    }
    let days = crate::wire::days_from_civil(year, month, day);
    let secs = days * 86400 + hour * 3600 + minute * 60 + second - offset_seconds;
    Some(secs * 1_000_000 + micros)
}

/// `fleet_hub_routing._parse_stamp`: missing/empty yields `None`. A string
/// that does not parse is also `None` here (Python would raise).
fn stamp_value(v: Option<&PyValue>) -> Option<i64> {
    match v {
        Some(PyValue::Str(s)) if !s.is_empty() => parse_iso_us(s),
        _ => None,
    }
}

fn stamp_text(v: Option<&str>) -> Option<i64> {
    v.filter(|s| !s.is_empty()).and_then(parse_iso_us)
}

/// `fleet_model_inventory._parse_iso_timestamp`: strips, requires an explicit
/// timezone offset, rejects naive and malformed values.
fn parse_coverage_timestamp(v: Option<&PyValue>) -> Option<i64> {
    let raw = v?.as_str()?.trim_matches(py_space);
    if raw.is_empty() {
        return None;
    }
    let has_tz = raw.ends_with('Z') || raw.ends_with('z') || has_numeric_offset(raw);
    if !has_tz {
        return None;
    }
    parse_iso_us(raw)
}

fn has_numeric_offset(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 6 {
        return false;
    }
    // [+-]HH, [+-]HHMM or [+-]HH:MM at the end.
    for i in (0..bytes.len()).rev() {
        if bytes[i] == b'+' || bytes[i] == b'-' {
            let tail = &raw[i + 1..];
            return matches!(tail.len(), 2 | 4 | 5)
                && tail.chars().enumerate().all(|(idx, c)| {
                    c.is_ascii_digit() || (idx == 2 && tail.len() == 5 && c == ':')
                });
        }
    }
    false
}

fn format_inventory_iso(now_us: i64) -> String {
    crate::wire::iso_us(now_us).replace("+00:00", "Z")
}

// --- SQLite value helpers ---------------------------------------------------

fn row_py(row: &rusqlite::Row, idx: usize) -> rusqlite::Result<PyValue> {
    Ok(match row.get_ref(idx)? {
        ValueRef::Null => PyValue::Null,
        ValueRef::Integer(v) => PyValue::Int(v),
        ValueRef::Real(v) => PyValue::Float(v),
        ValueRef::Text(v) => PyValue::Str(String::from_utf8_lossy(v).into_owned()),
        ValueRef::Blob(_) => return Err(rusqlite::Error::InvalidQuery),
    })
}

fn python_str(v: &PyValue) -> String {
    match v {
        PyValue::Null => "None".into(),
        PyValue::Str(s) => s.clone(),
        PyValue::Bool(b) => if *b { "True" } else { "False" }.into(),
        PyValue::Int(i) => i.to_string(),
        PyValue::UInt(i) => i.to_string(),
        PyValue::BigInt(i) => i.clone(),
        PyValue::Float(f) => py_float(*f),
        other => other.to_json(),
    }
}

// --- Query parsing ----------------------------------------------------------

/// `parse_qs(query)` (keep_blank_values=False): drop blank values, first value wins.
fn first_query_value(query: Option<&str>, name: &str) -> Option<String> {
    let q = query?;
    url::form_urlencoded::parse(q.as_bytes())
        .find(|(k, v)| k == name && !v.is_empty())
        .map(|(_, v)| v.into_owned())
}

enum PyInt {
    Value(i128),
    Overflow(i128),
    Bad,
}

/// Python `int(s)` base 10: surrounding whitespace, sign, ASCII digits with
/// single underscores between digits.
fn parse_py_int(raw: &str) -> PyInt {
    let s = raw.trim_matches(py_space);
    if s.is_empty() {
        return PyInt::Bad;
    }
    let (sign, digits) = match s.as_bytes()[0] {
        b'+' => (1, &s[1..]),
        b'-' => (-1, &s[1..]),
        _ => (1, s),
    };
    if digits.is_empty() {
        return PyInt::Bad;
    }
    let mut cleaned = String::new();
    let mut prev_digit = false;
    for (i, c) in digits.chars().enumerate() {
        if c == '_' {
            if !prev_digit || i + 1 == digits.len() {
                return PyInt::Bad;
            }
            prev_digit = false;
            continue;
        }
        if let Some(d) = decimal_digit(c) {
            cleaned.push(char::from(b'0' + d));
            prev_digit = true;
        } else {
            return PyInt::Bad;
        }
    }
    if cleaned.is_empty() || cleaned.len() > 40 {
        return PyInt::Overflow(sign);
    }
    match cleaned.parse::<i128>() {
        Ok(v) => PyInt::Value(sign * v),
        Err(_) => PyInt::Overflow(sign),
    }
}

fn decimal_digit(c: char) -> Option<u8> {
    if c.is_ascii_digit() {
        return Some(c as u8 - b'0');
    }
    // Common Unicode decimal digit blocks (Arabic-Indic, Extended, Devanagari,
    // Thai, fullwidth) so Python int() parity holds for non-ASCII digits.
    let cp = c as u32;
    for (start, end) in [
        (0x0660, 0x0669),
        (0x06F0, 0x06F9),
        (0x0966, 0x096F),
        (0x0E50, 0x0E59),
        (0xFF10, 0xFF19),
    ] {
        if (start..=end).contains(&cp) {
            return Some((cp - start) as u8);
        }
    }
    None
}

// --- GET /policy ------------------------------------------------------------

struct Revision {
    revision: i64,
    schema: String,
    digest: String,
    document: PyValue,
    actor: String,
    reason: String,
    created_at: String,
    parent_revision: Option<i64>,
}

fn current_policy(c: &Connection) -> PResult<Revision> {
    let meta: Option<i64> = c
        .query_row(
            "SELECT current_revision FROM fleet_policy_meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    let Some(revision) = meta else {
        return Err(Fail::Sql(
            "fleet policy revision metadata is missing; run init_db".into(),
        ));
    };
    let row = c
        .query_row(
            "SELECT revision, schema, digest, document, actor, reason, created_at, parent_revision \
             FROM fleet_policy_revisions WHERE revision=?1",
            [revision],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            },
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    let Some((revision, schema, digest, raw_document, actor, reason, created_at, parent_revision)) =
        row
    else {
        return Err(Fail::Sql(format!(
            "fleet policy revision {revision} does not exist"
        )));
    };
    let document = parse_json(&raw_document).map_err(Fail::Sql)?;
    Ok(Revision {
        revision,
        schema,
        digest,
        document,
        actor,
        reason,
        created_at,
        parent_revision,
    })
}

fn policy_error(code: &str, message: &str) -> Outcome {
    Outcome::Json(
        400,
        PyValue::obj(vec![(
            "error",
            PyValue::obj(vec![
                ("code", PyValue::s(code)),
                ("message", PyValue::s(message)),
            ]),
        )]),
    )
}

fn get_policy(c: &Connection, query: Option<&str>) -> PResult<Outcome> {
    let history = first_query_value(query, "history")
        .map(|v| v.to_ascii_lowercase())
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"));
    let limit_raw = first_query_value(query, "limit").unwrap_or_else(|| "50".into());
    let limit = match parse_py_int(&limit_raw) {
        PyInt::Value(v) => v,
        PyInt::Overflow(sign) => {
            if history {
                // Python's list_revisions refuses the limit with an uncaught
                // FleetHubError (connection closes). Preserve that by proxying.
                return Err(Fail::Proxy);
            }
            if sign > 0 { i128::MAX } else { i128::MIN }
        }
        PyInt::Bad => return Ok(policy_error("invalid-request", "limit must be an integer")),
    };
    if history {
        if !(1..=500).contains(&limit) {
            // Match Python's current behavior of refusing out-of-range history
            // limits by leaving the request to the Python upstream.
            return Err(Fail::Proxy);
        }
        let rows = c
            .prepare(
                "SELECT revision, schema, digest, document, actor, reason, created_at, parent_revision \
                 FROM fleet_policy_revisions ORDER BY revision DESC LIMIT ?1",
            )?
            .query_map([limit as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let revisions = rows
            .into_iter()
            .map(
                |(revision, schema, digest, actor, reason, created_at, parent_revision)| {
                    PyValue::obj(vec![
                        ("revision", PyValue::Int(revision)),
                        ("schema", PyValue::s(&schema)),
                        ("digest", PyValue::s(&digest)),
                        ("actor", PyValue::s(&actor)),
                        ("reason", PyValue::s(&reason)),
                        ("created_at", PyValue::s(&created_at)),
                        (
                            "parent_revision",
                            parent_revision.map_or(PyValue::Null, PyValue::Int),
                        ),
                    ])
                },
            )
            .collect();
        return Ok(Outcome::Json(
            200,
            PyValue::obj(vec![
                ("schema", PyValue::s(POLICY_SCHEMA)),
                ("revisions", PyValue::Array(revisions)),
            ]),
        ));
    }
    let current = current_policy(c)?;
    // read_policy maps `revision` -> `version` and always returns the stored schema.
    let payload = PyValue::obj(vec![
        ("schema", PyValue::s(&current.schema)),
        ("version", PyValue::Int(current.revision)),
        ("digest", PyValue::s(&current.digest)),
        ("document", current.document),
        ("actor", PyValue::s(&current.actor)),
        ("reason", PyValue::s(&current.reason)),
        ("created_at", PyValue::s(&current.created_at)),
        (
            "parent_revision",
            current.parent_revision.map_or(PyValue::Null, PyValue::Int),
        ),
    ]);
    Ok(Outcome::Json(200, payload))
}

// --- GET /policy/status -----------------------------------------------------

fn get_status(c: &Connection, clock: Option<&str>) -> PResult<Outcome> {
    // Non-empty Worklore queues need the full burn evaluator (campaigns,
    // edges, attempts). Leave those requests to Python until that projection
    // is ported; the empty queue and unknown fallback are exact here.
    let work_rows: i64 = match c.query_row("SELECT COUNT(*) FROM work_items", [], |r| r.get(0)) {
        Ok(v) => v,
        Err(e) if e.to_string().starts_with("no such table") => 0,
        Err(e) => return Err(Fail::Sql(e.to_string())),
    };
    if work_rows > 0 {
        return Err(Fail::Proxy);
    }
    let now = crate::wire::epoch_us(clock);
    let current = current_policy(c)?;
    let authority = authority_projection(c)?;
    let sessions = session_states(c, &current)?;
    let machines = machines_projection(c, &current.document, now)?;
    let routes = routes_projection(c, now)?;
    let quota = list_observations(c)?;
    let quota_effective = quota_effective(c, &current.document, now)?;
    let pending = pending_autotick(c)?;
    // Route denials are the unselected route decisions, in route order.
    let mut denials = Vec::new();
    for item in &routes {
        if item
            .get("selected")
            .is_none_or(|v| matches!(v, PyValue::Null))
        {
            denials.push(PyValue::obj(vec![
                (
                    "decision_id",
                    item.get("decision_id").cloned().unwrap_or(PyValue::Null),
                ),
                (
                    "reason",
                    item.get("reason").cloned().unwrap_or(PyValue::Null),
                ),
            ]));
        }
    }
    let queue = PyValue::obj(vec![
        ("eligible_count", PyValue::Null),
        ("queued_count", PyValue::Null),
        ("blocked", PyValue::Array(vec![])),
        ("complete", PyValue::Bool(false)),
        ("pending_autotick", PyValue::Array(pending)),
        ("route_denials", PyValue::Array(denials)),
    ]);
    let policy = PyValue::obj(vec![
        ("version", PyValue::Int(current.revision)),
        ("digest", PyValue::s(&current.digest)),
        ("updated_at", PyValue::s(&current.created_at)),
    ]);
    Ok(Outcome::Json(
        200,
        PyValue::obj(vec![
            ("schema", PyValue::s(CONTROL_PLANE_SCHEMA)),
            ("authority", authority),
            ("policy", policy),
            ("sessions", PyValue::Array(sessions)),
            ("machines", PyValue::Array(machines)),
            ("quota", quota),
            ("quota_effective", PyValue::Array(quota_effective)),
            ("routes", PyValue::Array(routes)),
            ("queue", queue),
            ("integrations", PyValue::Array(vec![])),
        ]),
    ))
}

fn authority_projection(c: &Connection) -> PResult<PyValue> {
    let exists: bool = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='fleet_policy_migration')",
        [],
        |r| r.get::<_, i64>(0),
    )? != 0;
    let mut active = false;
    if exists {
        let value: Option<i64> = c
            .query_row(
                "SELECT activated FROM fleet_policy_migration WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })?;
        active = value == Some(1);
    }
    Ok(PyValue::obj(vec![
        ("active", PyValue::Bool(active)),
        (
            "status",
            PyValue::s(if active { "active" } else { "staged" }),
        ),
    ]))
}

const STATUS_SESSION_FIELDS: [&str; 21] = [
    "session_id",
    "receipt_key",
    "external_session_id",
    "consumer",
    "owner_node",
    "repo_identity",
    "origin",
    "source",
    "state",
    "context_state",
    "revision",
    "current_revision",
    "digest",
    "context_hash",
    "loaded_at",
    "refresh_state",
    "refresh_requested_at",
    "refresh_updated_at",
    "refresh_detail",
    "pending_apply_required",
    "reload",
];

fn session_key(
    node_id: &str,
    consumer: &str,
    repo_identity: Option<&str>,
    session_id: &str,
) -> String {
    use sha2::{Digest, Sha256};
    let mut material = String::new();
    material.push_str(node_id);
    material.push('\u{1f}');
    material.push_str(consumer);
    material.push('\u{1f}');
    material.push_str(repo_identity.unwrap_or(""));
    material.push('\u{1f}');
    material.push_str(session_id);
    let digest = Sha256::digest(material.as_bytes());
    let mut out = String::from("p:");
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

struct SessionRow {
    session_id: String,
    consumer: String,
    owner_node: String,
    repo_identity: Option<String>,
    revision: Option<i64>,
    digest: Option<String>,
    source: String,
    loaded_at: String,
    refresh_state: String,
    refresh_requested_at: Option<String>,
    refresh_updated_at: Option<String>,
    refresh_detail: Option<String>,
}

struct AckRow {
    receipt_key: String,
    external_session_id: String,
    revision: i64,
    digest: String,
    origin: String,
    context_hash: Option<String>,
}

fn get_ack_by_key(c: &Connection, key: &str) -> rusqlite::Result<Option<AckRow>> {
    let row = c
        .query_row(
            "SELECT receipt_key, external_session_id, revision, digest, origin, context_hash \
             FROM fleet_policy_acknowledged WHERE receipt_key=?1",
            [key],
            |r| {
                Ok(AckRow {
                    receipt_key: r.get(0)?,
                    external_session_id: r.get(1)?,
                    revision: r.get(2)?,
                    digest: r.get(3)?,
                    origin: r.get(4)?,
                    context_hash: r.get(5)?,
                })
            },
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    Ok(row)
}

struct PendingRow {
    revision: i64,
    digest: String,
    context_hash: Option<String>,
}

fn get_pending_by_key(c: &Connection, key: &str) -> rusqlite::Result<Option<PendingRow>> {
    let row = c
        .query_row(
            "SELECT revision, digest, context_hash FROM fleet_policy_pending WHERE pending_key=?1",
            [key],
            |r| {
                Ok(PendingRow {
                    revision: r.get(0)?,
                    digest: r.get(1)?,
                    context_hash: r.get(2)?,
                })
            },
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    Ok(row)
}

fn session_states(c: &Connection, current: &Revision) -> PResult<Vec<PyValue>> {
    let consumers = current
        .document
        .get("consumers")
        .and_then(PyValue::as_object);
    let capability_for = |consumer: &str| -> Option<String> {
        let consumers = consumers?;
        let (_, record) = consumers.iter().find(|(k, _)| k == consumer)?;
        if !record.truthy() {
            return None;
        }
        record
            .get("reload")
            .and_then(PyValue::as_str)
            .map(str::to_owned)
    };
    let rows = c
        .prepare(
            "SELECT session_id, consumer, owner_node, repo_identity, revision, digest, source, loaded_at, \
             refresh_state, refresh_requested_at, refresh_updated_at, refresh_detail \
             FROM fleet_policy_sessions ORDER BY session_id",
        )?
        .query_map([], |r| {
            Ok(SessionRow {
                session_id: r.get(0)?,
                consumer: r.get(1)?,
                owner_node: r.get(2)?,
                repo_identity: r.get(3)?,
                revision: r.get(4)?,
                digest: r.get(5)?,
                source: r.get(6)?,
                loaded_at: r.get(7)?,
                refresh_state: r.get(8)?,
                refresh_requested_at: r.get(9)?,
                refresh_updated_at: r.get(10)?,
                refresh_detail: r.get(11)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let capability = capability_for(&row.consumer);
        let mut ack = get_ack_by_key(c, &row.session_id)?;
        if ack.is_none() {
            let key = session_key(
                &row.owner_node,
                &row.consumer,
                row.repo_identity.as_deref(),
                &row.session_id,
            );
            ack = get_ack_by_key(c, &key)?;
        }
        let matched = ack.as_ref().is_some_and(|a| {
            Some(a.revision) == row.revision && row.digest.as_deref() == Some(a.digest.as_str())
        });
        let (
            receipt_key,
            external_session_id,
            loaded_origin,
            loaded_context_hash,
            loaded_revision,
            loaded_digest,
        ) = if matched {
            let a = ack.as_ref().unwrap();
            (
                a.receipt_key.clone(),
                a.external_session_id.clone(),
                Some(a.origin.clone()),
                a.context_hash.clone(),
                Some(a.revision),
                Some(a.digest.clone()),
            )
        } else {
            (
                row.session_id.clone(),
                row.session_id.clone(),
                None,
                None,
                row.revision,
                row.digest.clone(),
            )
        };
        let mut pending = get_pending_by_key(c, &receipt_key)?;
        if pending.is_none() {
            let key = session_key(
                &row.owner_node,
                &row.consumer,
                row.repo_identity.as_deref(),
                &external_session_id,
            );
            pending = get_pending_by_key(c, &key)?;
        }
        let pending_apply_required = if row.revision.is_none() || row.digest.is_none() {
            false
        } else if row.revision != Some(current.revision)
            || row.digest.as_deref() != Some(current.digest.as_str())
            || matches!(row.refresh_state.as_str(), "requested" | "failed")
        {
            true
        } else if let Some(p) = &pending {
            !matched
                || p.context_hash != loaded_context_hash
                || Some(p.revision) != loaded_revision
                || Some(p.digest.as_str()) != loaded_digest.as_deref()
        } else {
            false
        };
        let state = if row.revision.is_none() || row.digest.is_none() {
            "unknown"
        } else if !pending_apply_required {
            "current"
        } else if capability.as_deref() == Some("restart-required") {
            "restart-required"
        } else if capability.as_deref() == Some("refreshable") {
            "refreshable"
        } else {
            "stale"
        };
        let context_state = if !matched || loaded_context_hash.is_none() {
            "unknown"
        } else if pending_apply_required {
            "stale"
        } else {
            "current"
        };
        let mut fields: Vec<(&str, PyValue)> = Vec::with_capacity(STATUS_SESSION_FIELDS.len());
        for field in STATUS_SESSION_FIELDS {
            let value = match field {
                "session_id" => PyValue::s(&row.session_id),
                "receipt_key" => PyValue::s(&receipt_key),
                "external_session_id" => PyValue::s(&external_session_id),
                "consumer" => PyValue::s(&row.consumer),
                "owner_node" => PyValue::s(&row.owner_node),
                "repo_identity" => PyValue::opt_str(row.repo_identity.clone()),
                "origin" => PyValue::opt_str(loaded_origin.clone()),
                "source" => PyValue::s(&row.source),
                "state" => PyValue::s(state),
                "context_state" => PyValue::s(context_state),
                "revision" => row.revision.map_or(PyValue::Null, PyValue::Int),
                "current_revision" => PyValue::Int(current.revision),
                "digest" => PyValue::opt_str(row.digest.clone()),
                "context_hash" => PyValue::opt_str(loaded_context_hash.clone()),
                "loaded_at" => PyValue::s(&row.loaded_at),
                "refresh_state" => PyValue::s(&row.refresh_state),
                "refresh_requested_at" => PyValue::opt_str(row.refresh_requested_at.clone()),
                "refresh_updated_at" => PyValue::opt_str(row.refresh_updated_at.clone()),
                "refresh_detail" => PyValue::opt_str(row.refresh_detail.clone()),
                "pending_apply_required" => PyValue::Bool(pending_apply_required),
                "reload" => PyValue::opt_str(capability.clone()),
                _ => PyValue::Null,
            };
            fields.push((field, value));
        }
        out.push(PyValue::obj(fields));
    }
    Ok(out)
}

struct Telemetry {
    observed_at: Option<String>,
    ttl_seconds: i64,
    status: Option<String>,
    load: PyValue,
    running: PyValue,
    usable_seats: Option<PyValue>,
    credential_state: Option<String>,
}

fn load_telemetry(c: &Connection, node_id: &str) -> PResult<Option<Telemetry>> {
    let row = c
        .query_row(
            "SELECT node_id, machine, observed_at, ttl_seconds, status, load, running, active_claims, \
             usable_seats, credential_state, observed_id, memory_pressure, swap_pressure \
             FROM fleet_machine_telemetry WHERE node_id=?1",
            [node_id],
            |r| {
                Ok((
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    row_py(r, 5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                ))
            },
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    let Some((observed_at, ttl_seconds, status, load, running_raw, usable_raw, credential_state)) =
        row
    else {
        return Ok(None);
    };
    let running = match running_raw {
        Some(raw) if !raw.is_empty() => parse_json(&raw).map_err(Fail::Sql)?,
        _ => PyValue::obj(vec![
            ("session_ids", PyValue::Array(vec![])),
            ("run_ids", PyValue::Array(vec![])),
        ]),
    };
    let usable_seats = match usable_raw {
        Some(raw) if !raw.is_empty() => Some(parse_json(&raw).map_err(Fail::Sql)?),
        Some(_) => Some(PyValue::Array(vec![])),
        None => Some(PyValue::Array(vec![])),
    };
    Ok(Some(Telemetry {
        observed_at,
        ttl_seconds: ttl_seconds.unwrap_or(0),
        status,
        load,
        running,
        usable_seats,
        credential_state,
    }))
}

struct Reservation {
    reservation_id: String,
    machine: String,
    session_id: Option<String>,
    state: String,
    accepted: bool,
    expires_at: Option<String>,
}

fn load_reservations(c: &Connection) -> PResult<Vec<Reservation>> {
    let mut stmt = c.prepare(
        "SELECT reservation_id, decision_id, session_id, machine, seat, node_id, origin_node, state, \
         accepted, expires_at FROM fleet_reservations",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(Reservation {
                reservation_id: r.get(0)?,
                session_id: r.get(2)?,
                machine: r.get(3)?,
                state: r.get(7)?,
                accepted: r.get::<_, i64>(8)? != 0,
                expires_at: r.get(9)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn reservation_occupies(row: &Reservation, now: i64) -> bool {
    if row.state == "released" {
        return false;
    }
    let expires = stamp_text(row.expires_at.as_deref());
    if row.accepted {
        return true;
    }
    expires.is_some_and(|e| e > now)
}

struct ClaimRowForOccupancy {
    target: String,
    owner_node: Option<String>,
    session: Option<String>,
    expired: bool,
}

fn load_claims_for_occupancy(c: &Connection, now: i64) -> PResult<Vec<ClaimRowForOccupancy>> {
    let mut stmt = match c.prepare(
        "SELECT c.target, c.owner_node, c.session, c.expires_at, f.generation \
         FROM claims c LEFT JOIN claim_fences f ON f.target=c.target ORDER BY c.target",
    ) {
        Ok(stmt) => stmt,
        Err(e) => {
            let msg = e.to_string();
            if msg.starts_with("no such table")
                || msg.starts_with("no such column")
                || msg.starts_with("no such table:")
            {
                return Err(Fail::Fence(
                    "claim generation fence storage is missing or corrupt".into(),
                ));
            }
            return Err(Fail::Sql(msg));
        }
    };
    let rows = stmt.query_map([], |r| {
        let expires: f64 = r.get::<_, Option<f64>>(3)?.unwrap_or(0.0);
        let generation: Option<i64> = r.get(4)?;
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, Option<String>>(2)?,
            expires,
            generation,
        ))
    });
    let collected = match rows {
        Ok(rows) => rows.collect::<rusqlite::Result<Vec<_>>>(),
        Err(e) => Err(e),
    };
    let collected = match collected {
        Ok(v) => v,
        Err(e) => {
            let msg = e.to_string();
            if msg.starts_with("no such table") || msg.starts_with("no such column") {
                return Err(Fail::Fence(
                    "claim generation fence storage is missing or corrupt".into(),
                ));
            }
            return Err(Fail::Sql(msg));
        }
    };
    let mut out = Vec::with_capacity(collected.len());
    for (target, owner_node, session, expires, generation) in collected {
        match generation {
            Some(g) if (1..=i64::MAX).contains(&g) => {}
            _ => {
                return Err(Fail::Fence(
                    "claim generation fence is missing or corrupt".into(),
                ));
            }
        }
        let expired = expires <= (now as f64) / 1_000_000.0;
        out.push(ClaimRowForOccupancy {
            target,
            owner_node,
            session,
            expired,
        });
    }
    Ok(out)
}

fn occupancy(
    machine: &str,
    node_id: Option<&str>,
    telemetry: Option<&Telemetry>,
    reservations: &[Reservation],
    claims: &[ClaimRowForOccupancy],
    now: i64,
) -> usize {
    let mut identities: HashSet<String> = HashSet::new();
    for row in reservations {
        if !reservation_occupies(row, now) || row.machine != machine {
            continue;
        }
        if let Some(session) = row.session_id.as_deref().filter(|s| !s.is_empty()) {
            identities.insert(format!("session:{session}"));
        } else {
            identities.insert(format!("res:{}", row.reservation_id));
        }
    }
    if let Some(node_id) = node_id.filter(|n| !n.is_empty()) {
        for claim in claims {
            if claim.expired {
                continue;
            }
            if claim.owner_node.as_deref() != Some(node_id) {
                continue;
            }
            if let Some(session) = claim.session.as_deref().filter(|s| !s.is_empty()) {
                let key = format!("session:{session}");
                if !identities.contains(&key) {
                    identities.insert(key);
                }
            } else {
                identities.insert(format!("claim:{}", claim.target));
            }
        }
    }
    if let Some(telemetry) = telemetry {
        if let Some(running) = telemetry.running.as_object() {
            let get_list = |name: &str| -> Vec<String> {
                running
                    .iter()
                    .find(|(k, _)| k == name)
                    .and_then(|(_, v)| v.as_array())
                    .map(|items| {
                        items
                            .iter()
                            .filter(|v| v.truthy())
                            .map(|v| match v {
                                PyValue::Str(s) => s.clone(),
                                _ => python_str(v),
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            };
            for session in get_list("session_ids") {
                identities.insert(format!("session:{session}"));
            }
            for run in get_list("run_ids") {
                if !identities.contains(&format!("session:{run}")) {
                    identities.insert(format!("run:{run}"));
                }
            }
        }
    }
    identities.len()
}

fn t3_health(c: &Connection, now: i64) -> Option<(HashSet<String>, HashSet<String>)> {
    let mut stmt = match c.prepare("SELECT node_id, last_success_at FROM fleet_t3_observations") {
        Ok(s) => s,
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("no such table") {
                return Some((HashSet::new(), HashSet::new()));
            }
            return None;
        }
    };
    let rows = stmt
        .query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })
        .ok()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .ok()?;
    let mut fresh = HashSet::new();
    let mut stale = HashSet::new();
    for (node_id, last_success) in rows {
        let is_fresh =
            stamp_text(last_success.as_deref()).is_some_and(|stamp| now - stamp < 300 * 1_000_000);
        if is_fresh {
            fresh.insert(node_id);
        } else {
            stale.insert(node_id);
        }
    }
    Some((fresh, stale))
}

fn sessions_unknown_reason(
    health: &Option<(HashSet<String>, HashSet<String>)>,
    node_id: &str,
) -> Option<&'static str> {
    match health {
        None => Some("sessions-unknown"),
        Some((fresh, stale)) => {
            if stale.contains(node_id) {
                Some("sessions-unknown")
            } else if !fresh.contains(node_id) {
                Some("t3-health-missing")
            } else {
                None
            }
        }
    }
}

fn int_field(record: &PyValue, key: &str) -> i64 {
    record.get(key).and_then(PyValue::as_i64).unwrap_or(0)
}

fn machine_wide_reasons(
    machine: &PyValue,
    telemetry: Option<&Telemetry>,
    routing: &PyValue,
    seats: &[String],
    now: i64,
) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    if machine.get("enabled").is_some_and(|v| !v.truthy()) {
        reasons.push("machine-disabled");
    }
    if machine.get("draining").is_some_and(PyValue::truthy) {
        reasons.push("machine-draining");
    }
    let ttl = routing
        .get("telemetry_ttl_seconds")
        .filter(|v| v.truthy())
        .and_then(PyValue::as_i64)
        .unwrap_or(300);
    let Some(telemetry) = telemetry else {
        reasons.push("machine-unknown-telemetry");
        return reasons;
    };
    let observed_at = stamp_text(telemetry.observed_at.as_deref());
    let report_ttl = if telemetry.ttl_seconds != 0 {
        telemetry.ttl_seconds
    } else {
        ttl
    };
    let effective_ttl = ttl.min(report_ttl);
    let stale = observed_at.is_none_or(|observed| now - observed >= effective_ttl * 1_000_000);
    if stale {
        reasons.push("machine-stale-telemetry");
    }
    match telemetry.status.as_deref() {
        Some("unknown") => reasons.push("machine-unknown-telemetry"),
        Some("unavailable") => reasons.push("machine-unavailable"),
        Some("draining") => reasons.push("machine-draining"),
        Some("busy") => reasons.push("machine-busy"),
        _ => {}
    }
    match telemetry.credential_state.as_deref() {
        None => reasons.push("machine-unknown-auth"),
        Some("ok") => {}
        Some(_) => reasons.push("machine-stale-auth"),
    }
    match &telemetry.usable_seats {
        None | Some(PyValue::Null) => reasons.push("machine-unknown-inventory"),
        Some(value) => {
            let usable = value.as_array().unwrap_or(&[]);
            let any = seats.iter().any(|seat| {
                usable
                    .iter()
                    .any(|candidate| candidate.as_str() == Some(seat.as_str()))
            });
            if !any {
                reasons.push("machine-seat-unusable");
            }
        }
    }
    reasons
}

fn machines_projection(c: &Connection, document: &PyValue, now: i64) -> PResult<Vec<PyValue>> {
    let routing_default = PyValue::Object(vec![]);
    let routing = document
        .get("routing")
        .filter(|v| v.truthy())
        .unwrap_or(&routing_default);
    let seats = document
        .get("seats")
        .and_then(PyValue::as_object)
        .map(|fields| fields.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>())
        .unwrap_or_default();
    let machines_config = match document.get("machines") {
        Some(PyValue::Object(fields)) => fields.as_slice(),
        _ => &[],
    };
    let health = t3_health(c, now);
    let reservations = load_reservations(c)?;
    let claims = load_claims_for_occupancy(c, now)?;
    let mut out = Vec::with_capacity(machines_config.len());
    for (name, record) in machines_config {
        let node_id_value = record.get("node_id").cloned().unwrap_or(PyValue::Null);
        let node_id_str = match &node_id_value {
            PyValue::Str(s) if !s.is_empty() => Some(s.clone()),
            _ => None,
        };
        let telemetry = match &node_id_str {
            Some(node_id) => load_telemetry(c, node_id)?,
            None => None,
        };
        let count = occupancy(
            name,
            node_id_str.as_deref(),
            telemetry.as_ref(),
            &reservations,
            &claims,
            now,
        );
        let capacity = int_field(record, "concurrency");
        let mut state = "unknown".to_string();
        let last_observed_at = telemetry.as_ref().and_then(|t| t.observed_at.clone());
        let load = telemetry.as_ref().map_or(PyValue::Null, |t| t.load.clone());
        let mut unused_reason: Option<String> = None;
        let mut available_slots: Option<i64> = None;
        let reasons = machine_wide_reasons(record, telemetry.as_ref(), routing, &seats, now);
        if reasons.contains(&"machine-stale-telemetry") {
            unused_reason = Some("stale-telemetry".into());
        } else if reasons.contains(&"machine-unknown-telemetry") {
            unused_reason = Some("unknown-telemetry".into());
        } else {
            state = telemetry
                .as_ref()
                .and_then(|t| t.status.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unknown".into());
            if !routing.get("enabled").is_some_and(PyValue::truthy) {
                available_slots = Some(0);
                unused_reason = Some("routing-disabled".into());
            } else if let Some(first) = reasons.first() {
                available_slots = Some(0);
                unused_reason = Some((*first).into());
            } else if let Some(unknown) = sessions_unknown_reason(
                &health,
                &node_id_value
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| python_str(&node_id_value)),
            ) {
                unused_reason = Some(unknown.into());
            } else {
                let slots = (capacity - count as i64).max(0);
                available_slots = Some(slots);
                if slots > 0 && state == "available" {
                    unused_reason = Some("idle-capacity".into());
                }
            }
        }
        out.push(PyValue::obj(vec![
            ("id", PyValue::s(name)),
            ("node_id", node_id_value),
            ("os", record.get("os").cloned().unwrap_or(PyValue::Null)),
            ("state", PyValue::s(&state)),
            ("last_observed_at", PyValue::opt_str(last_observed_at)),
            ("load", load),
            ("capacity", PyValue::Int(capacity)),
            ("active_claims", PyValue::Int(count as i64)),
            (
                "available_slots",
                available_slots.map_or(PyValue::Null, PyValue::Int),
            ),
            ("eligible_queued_work", PyValue::Null),
            ("unused_reason", PyValue::opt_str(unused_reason)),
        ]));
    }
    Ok(out)
}

fn routes_projection(c: &Connection, now: i64) -> PResult<Vec<PyValue>> {
    let rows = c
        .prepare(
            "SELECT document, created_at, policy_version, origin, override_reason, reservation_id, work_id \
             FROM fleet_route_decisions ORDER BY created_at LIMIT 256",
        )?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                row_py(r, 2)?,
                row_py(r, 3)?,
                row_py(r, 4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut out = Vec::with_capacity(rows.len());
    for (document, created_at, policy_version, origin, override_reason, reservation_id, work_id) in
        rows
    {
        let payload = parse_json(&document).map_err(Fail::Sql)?;
        let mut reservation_state = PyValue::Null;
        if let Some(reservation_id) = reservation_id.as_deref().filter(|s| !s.is_empty()) {
            let stored = c
                .query_row(
                    "SELECT state, accepted, expires_at FROM fleet_reservations WHERE reservation_id=?1",
                    [reservation_id],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, i64>(1)? != 0,
                            r.get::<_, Option<String>>(2)?,
                        ))
                    },
                )
                .map(Some)
                .or_else(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    other => Err(other),
                })?;
            if let Some((state, accepted, expires_at)) = stored {
                let mut reservation_state_str = state;
                if accepted && reservation_state_str != "released" {
                    if let Some(expires) = stamp_text(expires_at.as_deref()) {
                        if expires <= now {
                            reservation_state_str = "unknown".into();
                        }
                    }
                }
                reservation_state = PyValue::s(&reservation_state_str);
            }
        }
        let decision_id = payload.get("decision_id").cloned().unwrap_or(PyValue::Null);
        let selected = payload.get("selected").cloned().unwrap_or(PyValue::Null);
        let reason = payload.get("reason").cloned().unwrap_or(PyValue::Null);
        let candidates = payload
            .get("candidates")
            .filter(|v| v.truthy())
            .cloned()
            .unwrap_or_else(|| PyValue::Array(vec![]));
        let resolved_work = work_id.filter(|s| !s.is_empty()).map_or_else(
            || payload.get("work_id").cloned().unwrap_or(PyValue::Null),
            PyValue::Str,
        );
        out.push(PyValue::obj(vec![
            ("decision_id", decision_id),
            ("policy_version", policy_version),
            ("origin", origin),
            ("selected", selected),
            ("reason", reason),
            ("candidates", candidates),
            ("created_at", PyValue::s(&created_at)),
            ("override_reason", override_reason),
            ("state", reservation_state),
            ("work_id", resolved_work),
        ]));
    }
    Ok(out)
}

fn list_observations(c: &Connection) -> PResult<PyValue> {
    let rows = c
        .prepare(
            "SELECT observation_id, document, raw FROM fleet_quota_observations \
             ORDER BY created_at, observation_id",
        )?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut out = Vec::with_capacity(rows.len());
    for (observation_id, document, raw) in rows {
        let mut payload = parse_json(&document).map_err(Fail::Sql)?;
        let raw_value = parse_json(&raw).map_err(Fail::Sql)?;
        payload.set("raw", raw_value);
        payload.set("observation_id", PyValue::Str(observation_id));
        out.push(payload);
    }
    Ok(PyValue::Array(out))
}

fn pending_autotick(c: &Connection) -> PResult<Vec<PyValue>> {
    let rows = c
        .prepare(
            "SELECT decision_id, admission_generation, reason FROM fleet_route_decisions \
             WHERE selected_machine IS NULL ORDER BY created_at DESC LIMIT 32",
        )?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<i64>>(1)?,
                row_py(r, 2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows
        .into_iter()
        .map(|(decision_id, generation, reason)| {
            PyValue::obj(vec![
                ("decision_id", PyValue::s(&decision_id)),
                ("generation", PyValue::Int(generation.unwrap_or(0))),
                ("reason", reason),
            ])
        })
        .collect())
}

// --- Quota admission (fleet_quota.admit_pool) -------------------------------

fn quota_active_override(obs: &PyValue, now: i64) -> bool {
    obs.get("source").and_then(PyValue::as_str) == Some("operator")
        && stamp_value(obs.get("expires_at")).is_some_and(|expires| expires > now)
}

fn quota_window_reset(window: &PyValue, now: i64) -> bool {
    let resets = match window.get("resets_at") {
        Some(PyValue::Str(s)) => parse_iso_us(s),
        _ => None,
    };
    resets.is_some_and(|r| r <= now)
}

fn quota_observation_instant(obs: &PyValue) -> Option<i64> {
    stamp_value(obs.get("collected_at"))
}

fn quota_is_fresh(obs: &PyValue, now: i64, freshness_seconds: i64) -> bool {
    let expires = stamp_value(obs.get("expires_at"));
    if expires.is_some_and(|e| e <= now) {
        return false;
    }
    if obs.get("source").and_then(PyValue::as_str) == Some("operator") {
        return expires.is_some_and(|e| e > now);
    }
    let Some(collected) = stamp_value(obs.get("collected_at")) else {
        return false;
    };
    let age_seconds = (now - collected) as f64 / 1_000_000.0;
    if age_seconds < -60.0 || age_seconds > freshness_seconds as f64 {
        return false;
    }
    let Some(provider_time) = stamp_value(obs.get("provider_time")) else {
        return true;
    };
    let provider_age = (now - provider_time) as f64 / 1_000_000.0;
    if provider_age < -60.0 {
        return false;
    }
    provider_age <= freshness_seconds as f64
}

fn quota_remaining_percent(window: &PyValue) -> Option<f64> {
    let used = window.get("used")?;
    let limit = window.get("limit")?;
    if matches!(used, PyValue::Bool(_)) || matches!(limit, PyValue::Bool(_)) {
        return None;
    }
    if !matches!(used, PyValue::Int(_) | PyValue::UInt(_) | PyValue::Float(_))
        || !matches!(
            limit,
            PyValue::Int(_) | PyValue::UInt(_) | PyValue::Float(_)
        )
    {
        return None;
    }
    let used = used.as_f64()?;
    let limit = limit.as_f64()?;
    if !used.is_finite() || !limit.is_finite() || limit <= 0.0 {
        return None;
    }
    Some((limit - used) / limit * 100.0)
}

struct QuotaEntry<'a> {
    observation: &'a PyValue,
    window: &'a PyValue,
}

struct Selected<'a> {
    status: &'static str,
    reason: Option<String>,
    window: &'a PyValue,
}

fn select_window_measurement<'a>(
    entries: &'a [QuotaEntry<'a>],
    now: i64,
    freshness_seconds: i64,
) -> Option<Selected<'a>> {
    if entries.is_empty() {
        return None;
    }
    let corrections: Vec<&QuotaEntry> = entries
        .iter()
        .filter(|e| quota_active_override(e.observation, now) && !quota_window_reset(e.window, now))
        .collect();
    if !corrections.is_empty() {
        let mut instants: HashSet<Option<i64>> = HashSet::new();
        let mut values: HashSet<(String, String, String)> = HashSet::new();
        for entry in &corrections {
            instants.insert(quota_observation_instant(entry.observation));
            values.insert((
                format_value(entry.window.get("used")),
                format_value(entry.window.get("limit")),
                format_value(entry.window.get("unit")),
            ));
        }
        if instants.len() == 1 && values.len() > 1 {
            return Some(Selected {
                status: "unknown",
                reason: Some("conflicting-current".into()),
                window: corrections[0].window,
            });
        }
        let latest_instant = instants.iter().filter_map(|v| *v).max();
        let chosen: Vec<&&QuotaEntry> = corrections
            .iter()
            .filter(|e| quota_observation_instant(e.observation) == latest_instant)
            .collect();
        let mut chosen_values: HashSet<(String, String, String)> = HashSet::new();
        for entry in &chosen {
            chosen_values.insert((
                format_value(entry.window.get("used")),
                format_value(entry.window.get("limit")),
                format_value(entry.window.get("unit")),
            ));
        }
        if latest_instant.is_none() || chosen_values.len() > 1 {
            return Some(Selected {
                status: "unknown",
                reason: Some("conflicting-current".into()),
                window: corrections[0].window,
            });
        }
        return Some(Selected {
            status: "current",
            reason: None,
            window: chosen[0].window,
        });
    }
    let mut sorted: Vec<&QuotaEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| {
        let ka = (
            quota_observation_instant(a.observation).unwrap_or(i64::MIN),
            observation_id_string(a.observation),
        );
        let kb = (
            quota_observation_instant(b.observation).unwrap_or(i64::MIN),
            observation_id_string(b.observation),
        );
        kb.cmp(&ka)
    });
    let mut latest_instant: Option<Option<i64>> = None;
    let mut latest_entries: Vec<&QuotaEntry> = Vec::new();
    for entry in sorted {
        let instant = quota_observation_instant(entry.observation);
        match latest_instant {
            None => {
                latest_instant = Some(instant);
                latest_entries.push(entry);
            }
            Some(latest) if instant == latest => latest_entries.push(entry),
            Some(_) => break,
        }
    }
    if latest_entries.is_empty() {
        return None;
    }
    let mut values: HashSet<(String, String, String)> = HashSet::new();
    for entry in &latest_entries {
        values.insert((
            format_value(entry.window.get("used")),
            format_value(entry.window.get("limit")),
            format_value(entry.window.get("unit")),
        ));
    }
    let window = latest_entries[0].window;
    if values.len() > 1 {
        return Some(Selected {
            status: "unknown",
            reason: Some("conflicting-current".into()),
            window,
        });
    }
    let observation = latest_entries[0].observation;
    if observation.get("status").and_then(PyValue::as_str) != Some("current") {
        let reason = observation
            .get("status")
            .and_then(PyValue::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        return Some(Selected {
            status: "unknown",
            reason: Some(reason.to_string()),
            window,
        });
    }
    if !quota_is_fresh(observation, now, freshness_seconds) {
        return Some(Selected {
            status: "unknown",
            reason: Some("stale".into()),
            window,
        });
    }
    if quota_window_reset(window, now) {
        return Some(Selected {
            status: "unknown",
            reason: Some("reset".into()),
            window,
        });
    }
    Some(Selected {
        status: "current",
        reason: None,
        window,
    })
}

fn observation_id_string(obs: &PyValue) -> String {
    match obs.get("observation_id") {
        Some(v) if v.truthy() => match v {
            PyValue::Str(s) => s.clone(),
            other => python_str(other),
        },
        _ => String::new(),
    }
}

fn format_value(v: Option<&PyValue>) -> String {
    match v {
        None | Some(PyValue::Null) => "null".into(),
        Some(PyValue::Bool(b)) => if *b { "True" } else { "False" }.into(),
        Some(PyValue::Str(s)) => format!("s:{s}"),
        Some(other) => other.to_json(),
    }
}

fn quota_unavailable(reason: &str) -> PyValue {
    PyValue::obj(vec![
        ("state", PyValue::s("unavailable")),
        ("reason", PyValue::s(reason)),
        ("available", PyValue::Array(vec![])),
        ("retired", PyValue::Array(vec![])),
        ("blocked", PyValue::Array(vec![])),
    ])
}

fn admit_pool(
    pool_id: &str,
    config: &PyValue,
    routing: &PyValue,
    rows: &[PyValue],
    now: i64,
) -> PyValue {
    let empty = || {
        PyValue::obj(vec![
            ("pool_id", PyValue::s(pool_id)),
            ("admitted", PyValue::Bool(false)),
            ("reasons", PyValue::Array(vec![PyValue::s("quota-unknown")])),
            ("windows", PyValue::Array(vec![])),
        ])
    };
    if !config.truthy() || config.as_object().is_none() {
        return empty();
    }
    let reserve = config
        .get("reserve_percent")
        .filter(|v| !matches!(v, PyValue::Null))
        .and_then(PyValue::as_i64)
        .unwrap_or_else(|| {
            routing
                .get("quota_reserve_percent")
                .filter(|v| v.truthy())
                .and_then(PyValue::as_i64)
                .unwrap_or(4)
        });
    let freshness = config
        .get("freshness_seconds")
        .filter(|v| v.truthy())
        .and_then(PyValue::as_i64)
        .unwrap_or(300);
    let account_id = match config.get("account_id").and_then(PyValue::as_str) {
        Some(s) => s,
        None => return empty(),
    };
    let provider = config.get("provider").and_then(PyValue::as_str);
    let configured_windows = config
        .get("windows")
        .and_then(PyValue::as_object)
        .unwrap_or(&[]);
    let matching: Vec<&PyValue> = rows
        .iter()
        .filter(|row| {
            row.get("pool_id").and_then(PyValue::as_str) == Some(pool_id)
                && row.get("account_id").and_then(PyValue::as_str) == Some(account_id)
                && (provider.is_none() || row.get("provider").and_then(PyValue::as_str) == provider)
        })
        .collect();
    if matching.is_empty() {
        return empty();
    }
    struct WindowEntry<'a> {
        observation: &'a PyValue,
        window: &'a PyValue,
        mismatch: bool,
    }
    let mut by_window: Vec<(String, Vec<WindowEntry>)> = Vec::new();
    for row in matching {
        if row.get("source").and_then(PyValue::as_str) == Some("operator")
            && !quota_active_override(row, now)
        {
            continue;
        }
        let windows = row
            .get("windows")
            .and_then(PyValue::as_array)
            .unwrap_or(&[]);
        for window in windows {
            let Some(window_id) = window.get("window_id").and_then(PyValue::as_str) else {
                continue;
            };
            let configured = configured_windows
                .iter()
                .find(|(id, _)| id == window_id)
                .map(|(_, v)| v);
            let mut mismatch = false;
            if let Some(configured) = configured {
                if let Some(unit) = configured.get("unit").filter(|v| v.truthy()) {
                    if window.get("unit") != Some(unit) {
                        mismatch = true;
                    }
                }
                if !mismatch
                    && configured
                        .get("limit")
                        .is_some_and(|v| !matches!(v, PyValue::Null))
                {
                    let limit = window
                        .get("limit")
                        .filter(|v| v.truthy())
                        .and_then(PyValue::as_f64)
                        .unwrap_or(0.0);
                    let configured_limit = configured.get("limit").and_then(PyValue::as_f64);
                    if Some(limit) != configured_limit {
                        mismatch = true;
                    }
                }
            }
            let entry = WindowEntry {
                observation: row,
                window,
                mismatch,
            };
            if let Some((_, list)) = by_window.iter_mut().find(|(id, _)| id == window_id) {
                list.push(entry);
            } else {
                by_window.push((window_id.to_string(), vec![entry]));
            }
        }
    }
    let required: Vec<String> = if !configured_windows.is_empty() {
        configured_windows.iter().map(|(k, _)| k.clone()).collect()
    } else {
        let mut keys: Vec<String> = by_window.iter().map(|(k, _)| k.clone()).collect();
        keys.sort();
        keys
    };
    if required.is_empty() {
        return empty();
    }
    let mut reports: Vec<PyValue> = Vec::new();
    let mut reasons: Vec<&'static str> = Vec::new();
    let mut admitted = true;
    for window_id in &required {
        let entries: Vec<QuotaEntry> = by_window
            .iter()
            .find(|(id, _)| id == window_id)
            .map(|(_, list)| {
                list.iter()
                    .filter(|e| !e.mismatch)
                    .map(|e| QuotaEntry {
                        observation: e.observation,
                        window: e.window,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut selected = select_window_measurement(&entries, now, freshness);
        let is_current = selected.as_ref().is_some_and(|s| s.status == "current");
        if !is_current {
            admitted = false;
            reasons.push("quota-unknown");
            let reason = match selected.take() {
                None => PyValue::Null,
                Some(s) => match s.reason.filter(|r| !r.is_empty()) {
                    Some(r) => PyValue::Str(r),
                    None => PyValue::s("missing"),
                },
            };
            reports.push(PyValue::obj(vec![
                ("window_id", PyValue::Str(window_id.clone())),
                ("status", PyValue::s("unknown")),
                ("reason", reason),
            ]));
            continue;
        }
        let window = selected.unwrap().window;
        let remaining_percent = quota_remaining_percent(window);
        let limit = window.get("limit").and_then(PyValue::as_f64).unwrap_or(0.0);
        let used = window.get("used").and_then(PyValue::as_f64).unwrap_or(0.0);
        let remaining = limit - used;
        if remaining_percent.is_none() {
            admitted = false;
            reasons.push("quota-unknown");
            reports.push(PyValue::obj(vec![
                ("window_id", PyValue::Str(window_id.clone())),
                ("status", PyValue::s("unknown")),
                ("reason", PyValue::s("non-finite")),
            ]));
            continue;
        }
        let remaining_percent = remaining_percent.unwrap();
        let mut status = "current";
        let mut reason = PyValue::Null;
        if remaining_percent <= reserve as f64 {
            admitted = false;
            reasons.push("quota-exhausted");
            status = "exhausted";
            reason = PyValue::s("reserve");
        }
        reports.push(PyValue::obj(vec![
            ("window_id", PyValue::Str(window_id.clone())),
            ("used", window.get("used").cloned().unwrap_or(PyValue::Null)),
            (
                "limit",
                window.get("limit").cloned().unwrap_or(PyValue::Null),
            ),
            ("remaining", PyValue::Float(remaining)),
            ("status", PyValue::s(status)),
            ("reason", reason),
        ]));
    }
    let mut unique_reasons: Vec<&'static str> = Vec::new();
    for reason in reasons {
        if !unique_reasons.contains(&reason) {
            unique_reasons.push(reason);
        }
    }
    if unique_reasons.contains(&"quota-unknown") {
        unique_reasons = vec!["quota-unknown"];
        admitted = false;
    }
    PyValue::obj(vec![
        ("pool_id", PyValue::s(pool_id)),
        (
            "admitted",
            PyValue::Bool(admitted && unique_reasons.is_empty()),
        ),
        (
            "reasons",
            PyValue::Array(unique_reasons.into_iter().map(PyValue::s).collect()),
        ),
        ("windows", PyValue::Array(reports)),
    ])
}

fn quota_effective(c: &Connection, document: &PyValue, now: i64) -> PResult<Vec<PyValue>> {
    let default = PyValue::Object(vec![]);
    let routing = document
        .get("routing")
        .filter(|v| v.truthy())
        .unwrap_or(&default);
    let pools = routing
        .get("quota_pools")
        .filter(|v| v.truthy())
        .and_then(PyValue::as_object)
        .map(|fields| fields.to_vec())
        .unwrap_or_default();
    if pools.is_empty() {
        return Ok(vec![]);
    }
    let raw_rows = c
        .prepare("SELECT document FROM fleet_quota_observations")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut rows = Vec::with_capacity(raw_rows.len());
    for raw in raw_rows {
        rows.push(parse_json(&raw).map_err(Fail::Sql)?);
    }
    let mut out = Vec::with_capacity(pools.len());
    for (pool_id, config) in pools {
        out.push(admit_pool(&pool_id, &config, routing, &rows, now));
    }
    Ok(out)
}

// --- GET /policy/inventory --------------------------------------------------

const KNOWN_ERROR_CODES: &[&str] = &[
    "probe-failed",
    "probe-timed-out",
    "executable-not-found",
    "permission-denied",
    "command-not-allowed",
    "output-too-large",
    "unsupported-output-shape",
    "unsupported-harness-no-verified-live-model-list",
    "authentication-revoked",
    "authentication-required",
    "rate-limit-exceeded",
    "quota-exceeded",
    "network-unavailable",
    "same-instant-conflict",
    "inventory-expired",
    "divergent-read",
    "provider-error",
    "future-timestamp-beyond-skew",
    "invalid-timeout",
    "ambiguous-provider-coverage",
    "coverage-not-found",
    "provider-not-inventoried",
    "partial-inventory-cannot-prove-missing",
];

fn sanitize_error_reason(raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        return "probe-failed".into();
    };
    let clean = raw.trim_matches(py_space);
    if clean.is_empty() {
        return "probe-failed".into();
    }
    if KNOWN_ERROR_CODES.contains(&clean) {
        return clean.to_string();
    }
    if let Some(rest) = clean.strip_prefix("probe-exited-") {
        if !rest.is_empty() && rest.chars().all(|c| decimal_digit(c).is_some()) {
            return clean.to_string();
        }
    }
    "provider-error".into()
}

fn evaluate_freshness(cov: &PyValue, now: i64) -> (&'static str, Option<String>) {
    let status = cov.get("status").and_then(PyValue::as_str);
    let scope = match cov.get("scope") {
        Some(v) => v.as_str(),
        None => Some("complete"),
    };
    let error_reason = cov
        .get("error_reason")
        .and_then(PyValue::as_str)
        .filter(|s| !s.trim_matches(py_space).is_empty())
        .or_else(|| {
            cov.get("reason")
                .and_then(PyValue::as_str)
                .filter(|s| !s.trim_matches(py_space).is_empty())
        });
    if status == Some("error") {
        return ("unavailable", Some(sanitize_error_reason(error_reason)));
    }
    if status == Some("conflict") {
        return ("unknown", Some("same-instant-conflict".into()));
    }
    let cap = parse_coverage_timestamp(cov.get("captured_at"));
    let exp = parse_coverage_timestamp(cov.get("expires_at"));
    let (Some(cap), Some(exp)) = (cap, exp) else {
        return ("unavailable", Some("inventory-unavailable".into()));
    };
    if cap - now > 300 * 1_000_000 {
        return ("unavailable", Some("future-timestamp-beyond-skew".into()));
    }
    if now >= exp {
        return ("stale", Some("inventory-expired".into()));
    }
    if scope == Some("partial") {
        return ("fresh", Some("partial-inventory".into()));
    }
    ("fresh", None)
}

struct Coverage {
    provider: String,
    harness: String,
    account_id: String,
    value: PyValue,
}

fn inventory_snapshot(c: &Connection, now: i64) -> PResult<(String, Vec<Coverage>)> {
    let rows = c
        .prepare(
            "SELECT provider, harness, account_id, observation_id, source, scope, status, captured_at, \
             expires_at, models_json, error_reason, evidence_type, updated_at \
             FROM fleet_model_inventory_projections ORDER BY provider ASC, harness ASC, account_id ASC",
        )?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, String>(9)?,
                r.get::<_, Option<String>>(10)?,
                r.get::<_, String>(11)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let generated_at = format_inventory_iso(now);
    let mut coverages = Vec::with_capacity(rows.len());
    for (
        provider,
        harness,
        account_id,
        observation_id,
        source,
        scope,
        status,
        captured_at,
        expires_at,
        models_json,
        error_reason,
        evidence_type,
    ) in rows
    {
        let models_list = parse_json(&models_json).map_err(Fail::Sql)?;
        let mut available_ids: Vec<PyValue> = Vec::new();
        let mut retired_ids: Vec<PyValue> = Vec::new();
        let mut blocked_ids: Vec<PyValue> = Vec::new();
        if let Some(models) = models_list.as_array() {
            for model in models {
                let Some(mid) = model.get("model_id") else {
                    continue;
                };
                let state = match model.get("state") {
                    Some(v) => v.as_str(),
                    None => Some("available"),
                };
                match state {
                    Some("available") => available_ids.push(mid.clone()),
                    Some("retired") => retired_ids.push(mid.clone()),
                    Some("blocked") => blocked_ids.push(mid.clone()),
                    _ => {}
                }
            }
        }
        let raw_cov = PyValue::obj(vec![
            ("status", PyValue::s(&status)),
            ("scope", PyValue::s(&scope)),
            ("captured_at", PyValue::s(&captured_at)),
            ("expires_at", PyValue::s(&expires_at)),
            ("error_reason", PyValue::opt_str(error_reason.clone())),
        ]);
        let (state, reason) = evaluate_freshness(&raw_cov, now);
        if matches!(state, "unavailable" | "unknown" | "stale") {
            available_ids.clear();
            retired_ids.clear();
            blocked_ids.clear();
        }
        let cov = PyValue::obj(vec![
            ("provider", PyValue::s(&provider)),
            ("harness", PyValue::s(&harness)),
            ("account_id", PyValue::s(&account_id)),
            ("observation_id", PyValue::s(&observation_id)),
            ("source", PyValue::s(&source)),
            ("scope", PyValue::s(&scope)),
            ("status", PyValue::s(&status)),
            ("state", PyValue::s(state)),
            ("reason", PyValue::opt_str(reason)),
            ("captured_at", PyValue::s(&captured_at)),
            ("expires_at", PyValue::s(&expires_at)),
            ("evidence_type", PyValue::s(&evidence_type)),
            ("available", PyValue::Array(available_ids)),
            ("retired", PyValue::Array(retired_ids)),
            ("blocked", PyValue::Array(blocked_ids)),
            ("models", models_list),
        ]);
        coverages.push(Coverage {
            provider,
            harness,
            account_id,
            value: cov,
        });
    }
    Ok((generated_at, coverages))
}

fn inventory_bindings(document: &PyValue) -> HashMap<String, (String, String)> {
    let mut out: HashMap<String, (String, String)> = HashMap::new();
    let Some(collectors) = document
        .get("routing")
        .and_then(|r| r.get("inventory_collectors"))
        .and_then(PyValue::as_object)
    else {
        return out;
    };
    let mut seen: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for (_, record) in collectors {
        let Some(record_fields) = record.as_object() else {
            continue;
        };
        let provider_value = record_fields
            .iter()
            .find(|(k, _)| k == "provider")
            .map(|(_, v)| v);
        let Some(provider_value) = provider_value.filter(|v| !matches!(v, PyValue::Null)) else {
            continue;
        };
        let provider = python_str(provider_value);
        let text_default = |key: &str| -> String {
            record_fields
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v)
                .filter(|v| v.truthy())
                .map(python_str)
                .unwrap_or_default()
        };
        let pair = (text_default("harness"), text_default("account_id"));
        if let Some((_, tuples)) = seen.iter_mut().find(|(p, _)| *p == provider) {
            if !tuples.contains(&pair) {
                tuples.push(pair);
            }
        } else {
            seen.push((provider, vec![pair]));
        }
    }
    for (provider, tuples) in seen {
        if tuples.len() == 1 {
            out.insert(provider, tuples[0].clone());
        }
    }
    out
}

fn apply_canonical_aliases(items: &[PyValue], aliases: &[(String, String)]) -> Vec<PyValue> {
    let mut present: HashSet<String> = HashSet::new();
    for item in items {
        if let Some(s) = item.as_str() {
            present.insert(s.to_string());
        }
    }
    let mut out: Vec<PyValue> = items.to_vec();
    for (canonical, native) in aliases {
        if present.contains(native) && !present.contains(canonical) {
            out.push(PyValue::Str(canonical.clone()));
            present.insert(canonical.clone());
        }
    }
    out
}

fn list_value(cov: &PyValue, key: &str) -> Vec<PyValue> {
    match cov.get(key) {
        Some(v) if v.truthy() => v.as_array().map(|a| a.to_vec()).unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn inventory_providers(
    c: &Connection,
    coverages: &[Coverage],
    bindings: &HashMap<String, (String, String)>,
    now: i64,
) -> PResult<Vec<(String, PyValue)>> {
    let mut by_provider: Vec<(String, Vec<usize>)> = Vec::new();
    for (idx, cov) in coverages.iter().enumerate() {
        if let Some((_, list)) = by_provider.iter_mut().find(|(p, _)| *p == cov.provider) {
            list.push(idx);
        } else {
            by_provider.push((cov.provider.clone(), vec![idx]));
        }
    }
    let mut result: Vec<(String, PyValue)> = Vec::new();
    for (provider, indices) in by_provider {
        let chosen: Option<usize> = if let Some(binding) = bindings.get(&provider) {
            let matching: Vec<usize> = indices
                .iter()
                .copied()
                .filter(|&i| {
                    coverages[i].harness == binding.0 && coverages[i].account_id == binding.1
                })
                .collect();
            match matching.len() {
                1 => Some(matching[0]),
                0 => {
                    result.push((provider, quota_unavailable("coverage-not-found")));
                    continue;
                }
                _ => {
                    result.push((provider, quota_unavailable("ambiguous-provider-coverage")));
                    continue;
                }
            }
        } else if indices.len() == 1 {
            Some(indices[0])
        } else {
            result.push((provider, quota_unavailable("ambiguous-provider-coverage")));
            continue;
        };
        let cov = &coverages[chosen.unwrap()].value;
        let (state, reason) = evaluate_freshness(cov, now);
        let scope = match cov.get("scope") {
            Some(v) => v.as_str(),
            None => Some("complete"),
        };
        let available = list_value(cov, "available");
        let retired = list_value(cov, "retired");
        let blocked = list_value(cov, "blocked");
        let aliases = c
            .prepare(
                "SELECT canonical_model, native_model FROM fleet_model_inventory_aliases WHERE provider = ?1",
            )?
            .query_map([&provider], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let available = apply_canonical_aliases(&available, &aliases);
        let retired = apply_canonical_aliases(&retired, &aliases);
        let blocked = apply_canonical_aliases(&blocked, &aliases);
        let mapped = if state == "fresh" && scope == Some("complete") {
            PyValue::obj(vec![
                ("state", PyValue::s("fresh")),
                ("available", PyValue::Array(available)),
                ("retired", PyValue::Array(retired)),
                ("blocked", PyValue::Array(blocked)),
            ])
        } else if state == "stale" {
            quota_unavailable("inventory-expired")
        } else if scope == Some("partial") {
            PyValue::obj(vec![
                ("state", PyValue::s("unavailable")),
                (
                    "reason",
                    PyValue::s("partial-inventory-cannot-prove-missing"),
                ),
                ("available", PyValue::Array(available)),
                ("retired", PyValue::Array(retired)),
                ("blocked", PyValue::Array(blocked)),
            ])
        } else {
            quota_unavailable(reason.as_deref().unwrap_or("inventory-unavailable"))
        };
        result.push((provider, mapped));
    }
    Ok(result)
}

fn get_inventory(c: &Connection, clock: Option<&str>) -> PResult<Outcome> {
    // fleet_model_inventory tables are an optional schema group created on
    // first use by Python's ensure_schema. A read-only reader cannot create
    // them, so leave that first request to Python.
    let present: i64 = c.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN \
         ('fleet_model_inventory_observations','fleet_model_inventory_projections','fleet_model_inventory_aliases')",
        [],
        |r| r.get(0),
    )?;
    if present < 3 {
        return Err(Fail::Proxy);
    }
    let now = crate::wire::epoch_us(clock);
    let (generated_at, coverages) = inventory_snapshot(c, now)?;
    let current = current_policy(c)?;
    let bindings = inventory_bindings(&current.document);
    let providers = inventory_providers(c, &coverages, &bindings, now)?;
    let coverage_values: Vec<PyValue> = coverages.into_iter().map(|c| c.value).collect();
    Ok(Outcome::Json(
        200,
        PyValue::obj(vec![
            ("schema", PyValue::s(SNAPSHOT_SCHEMA)),
            ("generated_at", PyValue::s(&generated_at)),
            ("coverages", PyValue::Array(coverage_values)),
            (
                "providers",
                PyValue::Object(providers.into_iter().collect()),
            ),
        ]),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value as J;

    const START_US: i64 = 1_767_225_600 * 1_000_000;

    struct Clock(std::path::PathBuf);
    impl Clock {
        fn new(value: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "brigade-policy-clock-{}-{}.txt",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::write(&path, value).unwrap();
            Self(path)
        }
        fn path(&self) -> Option<&str> {
            self.0.to_str()
        }
    }
    impl Drop for Clock {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "
            CREATE TABLE fleet_policy_meta (singleton INTEGER PRIMARY KEY, current_revision INTEGER NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT);
            CREATE TABLE fleet_policy_revisions (revision INTEGER PRIMARY KEY, schema TEXT NOT NULL, digest TEXT NOT NULL, document TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL, created_at TEXT NOT NULL, parent_revision INTEGER);
            CREATE TABLE fleet_policy_sessions (session_id TEXT PRIMARY KEY, consumer TEXT NOT NULL, owner_node TEXT NOT NULL, repo_identity TEXT, revision INTEGER, digest TEXT, source TEXT NOT NULL, loaded_at TEXT NOT NULL, refresh_state TEXT NOT NULL, refresh_requested_at TEXT, refresh_updated_at TEXT, refresh_detail TEXT, updated_at TEXT NOT NULL);
            CREATE TABLE fleet_policy_pending (pending_key TEXT PRIMARY KEY, session_id TEXT NOT NULL, consumer TEXT NOT NULL, owner_node TEXT NOT NULL, repo_identity TEXT, origin TEXT NOT NULL, revision INTEGER NOT NULL, digest TEXT NOT NULL, overrides TEXT, override_reason TEXT, effective TEXT NOT NULL, sources TEXT NOT NULL, selected TEXT, instructions TEXT, context_hash TEXT, source TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
            CREATE TABLE fleet_policy_acknowledged (receipt_key TEXT PRIMARY KEY, external_session_id TEXT NOT NULL, consumer TEXT NOT NULL, owner_node TEXT NOT NULL, repo_identity TEXT, origin TEXT NOT NULL, revision INTEGER NOT NULL, digest TEXT NOT NULL, source TEXT NOT NULL, effective TEXT NOT NULL, sources TEXT NOT NULL, selected TEXT, overrides TEXT, override_reason TEXT, context_hash TEXT, loaded_at TEXT NOT NULL, acknowledged_at TEXT NOT NULL);
            CREATE TABLE fleet_machine_telemetry (node_id TEXT PRIMARY KEY, machine TEXT, observed_at TEXT NOT NULL, ttl_seconds INTEGER NOT NULL, status TEXT NOT NULL, load REAL, running TEXT NOT NULL, active_claims TEXT NOT NULL, usable_seats TEXT NOT NULL, credential_state TEXT NOT NULL, observed_id TEXT NOT NULL, updated_at TEXT NOT NULL, memory_pressure REAL, swap_pressure REAL);
            CREATE TABLE fleet_reservations (reservation_id TEXT PRIMARY KEY, decision_id TEXT, session_id TEXT, machine TEXT, seat TEXT, node_id TEXT, origin_node TEXT, state TEXT, accepted INTEGER, expires_at TEXT, created_at TEXT, updated_at TEXT);
            CREATE TABLE claims (target TEXT PRIMARY KEY, owner_node TEXT, owner_conductor TEXT, harness TEXT, role TEXT, job TEXT, session TEXT, holder_token TEXT, acquired_at TEXT, renewed_at TEXT, ttl_seconds INTEGER, expires_at REAL, lock_token TEXT, lock_acquired_at TEXT, lock_run_dir TEXT);
            CREATE TABLE claim_fences (target TEXT PRIMARY KEY, generation INTEGER);
            CREATE TABLE fleet_t3_observations (node_id TEXT PRIMARY KEY, last_success_at TEXT, last_attempt_at TEXT NOT NULL, updated_at TEXT NOT NULL, memory_used REAL);
            CREATE TABLE fleet_route_decisions (decision_id TEXT PRIMARY KEY, request_key TEXT, request_digest TEXT, admission_generation INTEGER, policy_version INTEGER, policy_digest TEXT, origin TEXT, origin_node TEXT, session_id TEXT, consumer TEXT, repo_identity TEXT, workload TEXT, work_id TEXT, selected_machine TEXT, selected_seat TEXT, reservation_id TEXT, reason TEXT, override_reason TEXT, request_document TEXT, document TEXT, created_at TEXT);
            CREATE TABLE fleet_quota_observations (observation_id TEXT PRIMARY KEY, account_id TEXT, pool_id TEXT, provider TEXT, source TEXT, source_ref TEXT, collected_at TEXT, provider_time TEXT, expires_at TEXT, status TEXT, digest TEXT, document TEXT, raw TEXT, overrides_observation_id TEXT, reason TEXT, created_at TEXT);
            CREATE TABLE work_items (work_id TEXT PRIMARY KEY);
            CREATE TABLE fleet_model_inventory_observations (observation_id TEXT PRIMARY KEY, source TEXT NOT NULL, provider TEXT NOT NULL, harness TEXT NOT NULL DEFAULT '', account_id TEXT NOT NULL DEFAULT '', scope TEXT NOT NULL, status TEXT NOT NULL, captured_at TEXT NOT NULL, expires_at TEXT NOT NULL, models_json TEXT NOT NULL, error_reason TEXT, evidence_type TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE fleet_model_inventory_projections (provider TEXT NOT NULL, harness TEXT NOT NULL DEFAULT '', account_id TEXT NOT NULL DEFAULT '', observation_id TEXT NOT NULL, source TEXT NOT NULL, scope TEXT NOT NULL, status TEXT NOT NULL, captured_at TEXT NOT NULL, expires_at TEXT NOT NULL, models_json TEXT NOT NULL, error_reason TEXT, evidence_type TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (provider, harness, account_id));
            CREATE TABLE fleet_model_inventory_aliases (provider TEXT NOT NULL, canonical_model TEXT NOT NULL, native_model TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (provider, canonical_model));
            ",
        )
        .unwrap();
        c
    }

    fn seed_revision(
        c: &Connection,
        revision: i64,
        document: &str,
        digest: &str,
        created_at: &str,
        parent: Option<i64>,
    ) {
        c.execute(
            "INSERT INTO fleet_policy_revisions (revision, schema, digest, document, actor, reason, created_at, parent_revision) VALUES (?,?,?,?,?,?,?,?)",
            rusqlite::params![revision, POLICY_SCHEMA, digest, document, "fixture", "install", created_at, parent],
        )
        .unwrap();
    }

    fn seed_basic_policy(c: &Connection) -> String {
        let document = r#"{"consumers": {"t3-fleet": {"reload": "refreshable", "coverage": "verified", "default_patches": {}, "adapter_version": null, "seat_bindings": {}, "legacy_bootstrap": false, "notes": null}}, "defaults": {}, "machines": {"worker-a": {"allowed_overrides": [], "capabilities": [], "concurrency": 2, "discouraged_workloads": [], "draining": false, "enabled": true, "fallback": [], "os": "linux", "preferred_workloads": [], "priority": 100, "prohibited_workloads": [], "node_id": "node-a", "notes": null}}, "repositories": {}, "routing": {"enabled": true, "inventory_collectors": {"agy-a": {"account_id": "acct-generic", "harness": "agy", "node_id": "node-a", "provider": "provider-a", "source": "cli:agy"}}, "quota_pools": {"pool-a": {"account_id": "acct-a", "provider": "provider-a", "reserve_percent": null, "freshness_seconds": 300, "windows": {"weekly": {"window_id": "weekly", "unit": "requests", "limit": 100}}, "collector_node": null}, "pool-b": {"account_id": "acct-b", "provider": "provider-b", "reserve_percent": null, "freshness_seconds": 300, "windows": {"weekly": {"window_id": "weekly", "unit": "requests", "limit": 50}}, "collector_node": null}}, "quota_reserve_percent": 4, "reservation_ttl_seconds": 300, "telemetry_ttl_seconds": 300, "workload_requirements": {}}, "schema": "brigade.fleet_policy.v1", "seats": {"seat-alpha": {"bindings": {}, "concurrency": 1, "cost_class": "unknown", "effort": null, "eligible_machines": [], "enabled": true, "fallback": [], "model": "model-a-1", "pinned": false, "provider": "provider-a", "quota_pool": null, "retention": null, "timeout_seconds": null, "training_allowed": false, "notes": null}}}"#;
        let digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        seed_revision(c, 1, document, digest, "2026-01-01T00:00:00+00:00", None);
        c.execute(
            "INSERT INTO fleet_policy_meta (singleton, current_revision, updated_at, updated_by) VALUES (1, 1, '2026-01-01T00:00:00+00:00', 'schema')",
            [],
        )
        .unwrap();
        digest.to_string()
    }

    fn parse_body(outcome: Outcome) -> (u16, J) {
        match outcome {
            Outcome::Json(status, value) => {
                (status, serde_json::from_str(&value.to_json()).unwrap())
            }
            Outcome::Proxy => panic!("unexpected proxy"),
        }
    }

    fn parse_py(outcome: Outcome) -> (u16, PyValue) {
        match outcome {
            Outcome::Json(status, value) => (status, value),
            Outcome::Proxy => panic!("unexpected proxy"),
        }
    }

    fn py_keys(value: &PyValue, path: &[&str]) -> Vec<String> {
        let mut current = value;
        for key in path {
            current = current.get(key).unwrap();
        }
        current
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, _)| k.clone())
            .collect()
    }

    #[test]
    fn query_int_and_blank_value_parsing_match_python() {
        assert!(matches!(parse_py_int("  +2 "), PyInt::Value(2)));
        assert!(matches!(parse_py_int("1_0"), PyInt::Value(10)));
        assert!(matches!(parse_py_int("-0"), PyInt::Value(0)));
        assert!(matches!(parse_py_int("١٥"), PyInt::Value(15)));
        assert!(matches!(parse_py_int("abc"), PyInt::Bad));
        assert!(matches!(parse_py_int("2.0"), PyInt::Bad));
        assert!(matches!(parse_py_int("1__0"), PyInt::Bad));
        assert_eq!(
            first_query_value(Some("limit=2&limit=3"), "limit").as_deref(),
            Some("2")
        );
        assert_eq!(
            first_query_value(Some("limit=&limit=3"), "limit").as_deref(),
            Some("3")
        );
        assert_eq!(first_query_value(Some("limit="), "limit"), None);
        assert_eq!(
            first_query_value(Some("limit=%2B2"), "limit").as_deref(),
            Some("+2")
        );
    }

    #[test]
    fn current_policy_and_history_validation_match_python_shape() {
        let c = db();
        let digest = seed_basic_policy(&c);
        let (status, py_body) = parse_py(handle_get(&c, "/policy", None, None));
        assert_eq!(status, 200);
        assert_eq!(
            py_keys(&py_body, &[]),
            [
                "schema",
                "version",
                "digest",
                "document",
                "actor",
                "reason",
                "created_at",
                "parent_revision"
            ]
        );
        let body: J = serde_json::from_str(&py_body.to_json()).unwrap();
        assert_eq!(body["version"], 1);
        assert_eq!(body["digest"], digest);
        assert_eq!(body["parent_revision"], J::Null);
        assert_eq!(body["document"]["routing"]["enabled"], true);
        let raw = match handle_get(&c, "/policy", None, None) {
            Outcome::Json(_, value) => value.to_json(),
            _ => unreachable!(),
        };
        assert!(raw.contains("\"schema\": \"brigade.fleet_policy.v1\""));

        let (status, history_py) = parse_py(handle_get(
            &c,
            "/policy",
            Some("history=yes&limit=%2B2"),
            None,
        ));
        assert_eq!(status, 200);
        let history: J = serde_json::from_str(&history_py.to_json()).unwrap();
        assert_eq!(history["schema"], POLICY_SCHEMA);
        assert_eq!(history["revisions"].as_array().unwrap().len(), 1);
        let first_revision = history_py
            .get("revisions")
            .unwrap()
            .as_array()
            .unwrap()
            .first()
            .unwrap();
        assert_eq!(
            py_keys(first_revision, &[]),
            [
                "revision",
                "schema",
                "digest",
                "actor",
                "reason",
                "created_at",
                "parent_revision"
            ]
        );

        let (status, body) = parse_body(handle_get(&c, "/policy", Some("limit=abc"), None));
        assert_eq!(status, 400);
        assert_eq!(body["error"]["code"], "invalid-request");
        assert_eq!(body["error"]["message"], "limit must be an integer");
        // Blank limit is dropped by parse_qs, so the default applies.
        let (status, _) = parse_body(handle_get(&c, "/policy", Some("history=1&limit="), None));
        assert_eq!(status, 200);
        // Out-of-range history limit is a Python-only edge; proxy preserves it.
        assert!(matches!(
            handle_get(&c, "/policy", Some("history=1&limit=0"), None),
            Outcome::Proxy
        ));
        assert!(matches!(
            handle_get(&c, "/policy", Some("history=1&limit=501"), None),
            Outcome::Proxy
        ));
        // Out-of-range limit is ignored for the current document.
        let (status, _) = parse_body(handle_get(&c, "/policy", Some("limit=999999"), None));
        assert_eq!(status, 200);
    }

    #[test]
    fn status_projects_machines_routes_queue_and_quota() {
        let c = db();
        let digest = seed_basic_policy(&c);
        // Reservation occupies worker-a; claim also owns session-claim-1 and dedupes.
        c.execute(
            "INSERT INTO fleet_reservations (reservation_id, decision_id, session_id, machine, seat, node_id, origin_node, state, accepted, expires_at, created_at, updated_at) VALUES ('res-1','decision-1','session-claim-1','worker-a','seat-alpha','node-a','node-a','active',1,'2026-01-01T01:00:00+00:00','2025-12-31T23:00:00+00:00','2025-12-31T23:00:00+00:00')",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO claim_fences (target, generation) VALUES ('repo/claimed@checkout', 1)",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO claims (target, owner_node, owner_conductor, harness, role, job, session, holder_token, acquired_at, renewed_at, ttl_seconds, expires_at, lock_token, lock_acquired_at, lock_run_dir) VALUES ('repo/claimed@checkout','node-a',NULL,'codex',NULL,NULL,'session-claim-1','h','2025-12-31T23:59:00+00:00','2025-12-31T23:59:00+00:00',3600,?1,NULL,NULL,'/runs/x')",
            rusqlite::params![START_US as f64 / 1e6 + 3600.0],
        )
        .unwrap();
        c.execute(
            "INSERT INTO fleet_machine_telemetry (node_id, machine, observed_at, ttl_seconds, status, load, running, active_claims, usable_seats, credential_state, observed_id, updated_at) VALUES ('node-a','worker-a','2025-12-31T23:59:50+00:00',300,'available',0.5,'{\"session_ids\": [\"session-claim-1\"], \"run_ids\": [\"run-x\"]}','[]','[\"seat-alpha\"]','ok','obs-a','2025-12-31T23:59:50+00:00')",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO fleet_t3_observations (node_id, last_success_at, last_attempt_at, updated_at) VALUES ('node-a','2025-12-31T23:59:50+00:00','2025-12-31T23:59:50+00:00','2025-12-31T23:59:50+00:00')",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO fleet_route_decisions (decision_id, request_key, request_digest, admission_generation, policy_version, policy_digest, origin, origin_node, session_id, consumer, repo_identity, workload, work_id, selected_machine, selected_seat, reservation_id, reason, override_reason, request_document, document, created_at) VALUES ('decision-1','k1','d1',3,1,?1,'node-a','node-a','session-claim-1','t3-fleet','repo/public','general','work-1','worker-a','seat-alpha','res-1','ranked',NULL,'{}','{\"decision_id\":\"decision-1\",\"selected\":{\"machine\":\"worker-a\",\"seat\":\"seat-alpha\"},\"reason\":\"ranked\",\"candidates\":[{\"machine\":\"worker-a\",\"seat\":\"seat-alpha\",\"eligible\":true,\"reason\":null}],\"work_id\":\"work-1\"}','2025-12-31T23:59:30+00:00')",
            rusqlite::params![digest],
        )
        .unwrap();
        c.execute(
            "INSERT INTO fleet_route_decisions (decision_id, request_key, request_digest, admission_generation, policy_version, policy_digest, origin, origin_node, session_id, consumer, repo_identity, workload, work_id, selected_machine, selected_seat, reservation_id, reason, override_reason, request_document, document, created_at) VALUES ('decision-2','k2','d2',7,1,?1,'node-a','node-a','session-denied','t3-fleet','repo/public','general',NULL,NULL,NULL,NULL,'no-eligible-machine','note','{}','{\"decision_id\":\"decision-2\",\"selected\":null,\"reason\":\"no-eligible-machine\",\"candidates\":[]}','2025-12-31T23:59:50+00:00')",
            rusqlite::params![digest],
        )
        .unwrap();
        let observation = r#"{"account_id":"acct-a","collected_at":"2025-12-31T23:59:30+00:00","expires_at":"2026-01-01T06:00:00+00:00","observation_id":"quota-obs-1","overrides_observation_id":null,"pool_id":"pool-a","provider":"provider-a","provider_time":null,"reason":null,"schema":"brigade.fleet_quota_observations.v1","source":"crossusage-probe","source_ref":"fixture","status":"current","windows":[{"label":"Weekly","limit":100,"period_duration_ms":null,"resets_at":null,"unit":"requests","used":10,"window_id":"weekly"}]}"#;
        c.execute(
            "INSERT INTO fleet_quota_observations (observation_id, account_id, pool_id, provider, source, source_ref, collected_at, provider_time, expires_at, status, digest, document, raw, overrides_observation_id, reason, created_at) VALUES ('quota-obs-1','acct-a','pool-a','provider-a','crossusage-probe','fixture','2025-12-31T23:59:30+00:00',NULL,'2026-01-01T06:00:00+00:00','current','sha256:0',?1,?2,NULL,NULL,'2025-12-31T23:59:40+00:00')",
            rusqlite::params![observation, observation],
        )
        .unwrap();
        let clock = Clock::new("1767225600");
        let (status, py_body) = parse_py(handle_get(&c, "/policy/status", None, clock.path()));
        assert_eq!(status, 200);
        assert_eq!(
            py_keys(&py_body, &[]),
            [
                "schema",
                "authority",
                "policy",
                "sessions",
                "machines",
                "quota",
                "quota_effective",
                "routes",
                "queue",
                "integrations"
            ]
        );
        let body: J = serde_json::from_str(&py_body.to_json()).unwrap();
        assert_eq!(body["schema"], CONTROL_PLANE_SCHEMA);
        assert_eq!(body["authority"]["active"], false);
        assert_eq!(body["authority"]["status"], "staged");
        assert_eq!(body["policy"]["version"], 1);
        assert_eq!(body["policy"]["digest"], digest);
        let machine = &body["machines"][0];
        assert_eq!(machine["id"], "worker-a");
        assert_eq!(machine["state"], "available");
        assert_eq!(machine["capacity"], 2);
        assert_eq!(machine["active_claims"], 2);
        assert_eq!(machine["available_slots"], 0);
        assert_eq!(machine["unused_reason"], J::Null);
        assert_eq!(body["quota_effective"][0]["pool_id"], "pool-a");
        assert_eq!(body["quota_effective"][0]["admitted"], true);
        assert_eq!(body["quota_effective"][0]["windows"][0]["remaining"], 90.0);
        assert_eq!(body["quota_effective"][1]["pool_id"], "pool-b");
        assert_eq!(body["quota_effective"][1]["reasons"][0], "quota-unknown");
        assert_eq!(body["quota"][0]["observation_id"], "quota-obs-1");
        assert_eq!(body["quota"][0]["raw"]["observation_id"], "quota-obs-1");
        assert_eq!(body["routes"][0]["state"], "active");
        assert_eq!(body["routes"][0]["candidates"][0]["eligible"], true);
        assert_eq!(body["routes"][1]["state"], J::Null);
        assert_eq!(body["queue"]["eligible_count"], J::Null);
        assert_eq!(body["queue"]["complete"], false);
        assert_eq!(
            body["queue"]["pending_autotick"][0]["decision_id"],
            "decision-2"
        );
        assert_eq!(body["queue"]["pending_autotick"][0]["generation"], 7);
        assert_eq!(
            body["queue"]["route_denials"][0]["decision_id"],
            "decision-2"
        );
        assert_eq!(body["integrations"], J::Array(vec![]));
    }

    #[test]
    fn status_sessions_project_state_and_fall_back_for_work_items() {
        let c = db();
        let digest = seed_basic_policy(&c);
        let context = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        c.execute(
            "INSERT INTO fleet_policy_pending (pending_key, session_id, consumer, owner_node, repo_identity, origin, revision, digest, overrides, override_reason, effective, sources, selected, instructions, context_hash, source, created_at, updated_at) VALUES ('p:key','session-01','t3-fleet','node-a','repo/public','t3-fleet',1,?1,'{}',NULL,'{}','{}',NULL,NULL,?2,'resolve','2025-12-31T23:00:00+00:00','2025-12-31T23:00:00+00:00')",
            rusqlite::params![digest, context],
        )
        .unwrap();
        c.execute(
            "INSERT INTO fleet_policy_acknowledged (receipt_key, external_session_id, consumer, owner_node, repo_identity, origin, revision, digest, source, effective, sources, selected, overrides, override_reason, context_hash, loaded_at, acknowledged_at) VALUES ('p:key','session-01','t3-fleet','node-a','repo/public','t3-fleet',1,?1,'resolve','{}','{}',NULL,'{}',NULL,?2,'2025-12-31T23:00:00+00:00','2025-12-31T23:00:00+00:00')",
            rusqlite::params![digest, context],
        )
        .unwrap();
        c.execute(
            "INSERT INTO fleet_policy_sessions (session_id, consumer, owner_node, repo_identity, revision, digest, source, loaded_at, refresh_state, refresh_requested_at, refresh_updated_at, refresh_detail, updated_at) VALUES ('p:key','t3-fleet','node-a','repo/public',1,?1,'resolve','2025-12-31T23:00:00+00:00','none',NULL,NULL,NULL,'2025-12-31T23:00:00+00:00')",
            rusqlite::params![digest],
        )
        .unwrap();
        // A newer pending receipt marks the session refreshable and stale.
        c.execute(
            "UPDATE fleet_policy_pending SET context_hash='sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc' WHERE pending_key='p:key'",
            [],
        )
        .unwrap();
        let clock = Clock::new("1767225600");
        let (status, py_body) = parse_py(handle_get(&c, "/policy/status", None, clock.path()));
        assert_eq!(status, 200);
        let session_py = &py_body.get("sessions").unwrap().as_array().unwrap()[0];
        assert_eq!(py_keys(session_py, &[]), STATUS_SESSION_FIELDS);
        let body: J = serde_json::from_str(&py_body.to_json()).unwrap();
        let session = &body["sessions"][0];
        assert_eq!(session["receipt_key"], "p:key");
        assert_eq!(session["external_session_id"], "session-01");
        assert_eq!(session["state"], "refreshable");
        assert_eq!(session["context_state"], "stale");
        assert_eq!(session["pending_apply_required"], true);

        c.execute("INSERT INTO work_items (work_id) VALUES ('work-1')", [])
            .unwrap();
        assert!(matches!(
            handle_get(&c, "/policy/status", None, clock.path()),
            Outcome::Proxy
        ));
    }

    #[test]
    fn inventory_projects_fresh_ambiguous_error_partial_and_alias() {
        let c = db();
        seed_basic_policy(&c);
        let models = r#"[{"model_id": "model-a-1", "native_id": "model-a-1", "state": "available"}, {"model_id": "model-a-2", "state": "retired"}, {"model_id": "model-a-3", "state": "blocked"}]"#;
        let insert = |provider: &str,
                      harness: &str,
                      account: &str,
                      obs: &str,
                      scope: &str,
                      status: &str,
                      captured: &str,
                      expires: &str,
                      models: &str,
                      err: Option<&str>| {
            c.execute(
                "INSERT INTO fleet_model_inventory_projections (provider, harness, account_id, observation_id, source, scope, status, captured_at, expires_at, models_json, error_reason, evidence_type, updated_at) VALUES (?1,?2,?3,?4,'cli:agy',?5,?6,?7,?8,?9,?10,'cli_probe',?7)",
                rusqlite::params![provider, harness, account, obs, scope, status, captured, expires, models, err],
            )
            .unwrap();
        };
        insert(
            "provider-a",
            "agy",
            "acct-generic",
            "obs-pa",
            "complete",
            "ok",
            "2025-12-31T23:59:00Z",
            "2026-01-01T06:00:00Z",
            models,
            None,
        );
        insert(
            "provider-b",
            "h1",
            "acct-1",
            "obs-pb1",
            "complete",
            "ok",
            "2025-12-31T23:59:00Z",
            "2026-01-01T06:00:00Z",
            "[]",
            None,
        );
        insert(
            "provider-b",
            "h2",
            "acct-2",
            "obs-pb2",
            "complete",
            "ok",
            "2025-12-31T23:59:00Z",
            "2026-01-01T06:00:00Z",
            "[]",
            None,
        );
        insert(
            "provider-c",
            "agy",
            "acct-c",
            "obs-pc",
            "complete",
            "error",
            "2025-12-31T23:59:00Z",
            "2026-01-01T06:00:00Z",
            "[]",
            Some("probe-timed-out"),
        );
        insert(
            "provider-d",
            "agy",
            "acct-d",
            "obs-pd",
            "partial",
            "ok",
            "2025-12-31T23:59:00Z",
            "2026-01-01T06:00:00Z",
            r#"[{"model_id":"model-d-1","state":"available"}]"#,
            None,
        );
        insert(
            "provider-e",
            "agy",
            "acct-e",
            "obs-pe",
            "complete",
            "ok",
            "2025-12-31T22:00:00Z",
            "2025-12-31T23:59:00Z",
            r#"[{"model_id":"model-e-1","state":"available"}]"#,
            None,
        );
        c.execute(
            "INSERT INTO fleet_model_inventory_aliases (provider, canonical_model, native_model, created_at) VALUES ('provider-a','model-a-alias','model-a-1','2025-12-31T23:59:00Z')",
            [],
        )
        .unwrap();
        let clock = Clock::new("1767225600");
        let (status, py_body) = parse_py(handle_get(&c, "/policy/inventory", None, clock.path()));
        assert_eq!(status, 200);
        assert_eq!(
            py_keys(&py_body, &[]),
            ["schema", "generated_at", "coverages", "providers"]
        );
        let body: J = serde_json::from_str(&py_body.to_json()).unwrap();
        assert_eq!(body["schema"], SNAPSHOT_SCHEMA);
        assert_eq!(body["generated_at"], "2026-01-01T00:00:00Z");
        assert_eq!(body["providers"]["provider-a"]["state"], "fresh");
        assert_eq!(
            body["providers"]["provider-a"]["available"],
            J::Array(vec![
                J::String("model-a-1".into()),
                J::String("model-a-alias".into())
            ])
        );
        assert_eq!(
            body["providers"]["provider-a"]["retired"],
            J::Array(vec![J::String("model-a-2".into())])
        );
        assert_eq!(
            body["providers"]["provider-a"]["blocked"],
            J::Array(vec![J::String("model-a-3".into())])
        );
        assert_eq!(body["providers"]["provider-b"]["state"], "unavailable");
        assert_eq!(
            body["providers"]["provider-b"]["reason"],
            "ambiguous-provider-coverage"
        );
        assert_eq!(body["providers"]["provider-c"]["state"], "unavailable");
        assert_eq!(body["providers"]["provider-c"]["reason"], "probe-timed-out");
        assert_eq!(body["providers"]["provider-d"]["state"], "unavailable");
        assert_eq!(
            body["providers"]["provider-d"]["reason"],
            "partial-inventory-cannot-prove-missing"
        );
        assert!(
            body["providers"]["provider-d"]["available"]
                .as_array()
                .unwrap()
                .len()
                == 1
        );
        assert_eq!(body["providers"]["provider-e"]["state"], "unavailable");
        assert_eq!(
            body["providers"]["provider-e"]["reason"],
            "inventory-expired"
        );
        // First coverage records the stale state and cleared model lists.
        let stale = body["coverages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["provider"] == "provider-e")
            .unwrap();
        assert_eq!(stale["state"], "stale");
        assert_eq!(stale["reason"], "inventory-expired");
        assert_eq!(stale["available"], J::Array(vec![]));
        let stale_py = py_body
            .get("coverages")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c.get("provider").and_then(PyValue::as_str) == Some("provider-e"))
            .unwrap();
        assert_eq!(
            py_keys(stale_py, &[]),
            [
                "provider",
                "harness",
                "account_id",
                "observation_id",
                "source",
                "scope",
                "status",
                "state",
                "reason",
                "captured_at",
                "expires_at",
                "evidence_type",
                "available",
                "retired",
                "blocked",
                "models"
            ]
        );
        let stale: J = serde_json::from_str(&stale_py.to_json()).unwrap();
        assert_eq!(stale["state"], "stale");
        assert_eq!(stale["reason"], "inventory-expired");
        assert_eq!(stale["available"], J::Array(vec![]));
    }

    #[test]
    fn ordered_json_matches_python_spacing_and_keeps_key_order() {
        let value = parse_json(r#"{"b":1,"a":[true,null,2.5]}"#).unwrap();
        assert_eq!(value.to_json(), r#"{"b": 1, "a": [true, null, 2.5]}"#);
        let mut object = value;
        object.set("c", PyValue::s("café"));
        assert_eq!(
            object.to_json(),
            r#"{"b": 1, "a": [true, null, 2.5], "c": "caf\u00e9"}"#
        );
    }
}
