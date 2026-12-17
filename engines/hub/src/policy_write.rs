//! Native POST `/policy` request validation and admin writes.
//!
//! `fleet_hub_api_http._post_policy`, `fleet_hub_policy_api.handle_policy`
//! and `fleet_hub_policy.{preview,save,rollback}_policy` are the oracle.
//! Admin actions `preview`, `save` and `rollback` are served natively; every
//! other action is recognized, authenticated and then returned as `Proxy`
//! before any write so the Python upstream keeps its implementation.
use crate::claims;
use crate::policy::{self, PyValue};
use crate::policy_doc::{self, DocError};
use crate::wire::py_trim;
use crate::writer::{self, Command, WriteTx};
use rusqlite::types::Value;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const ADMIN_WRITE_HINT: &str = "enroll this node with 'brigade fleet nodes add' and configure its node token, or start the hub with --allow-admin-writes";
const ADMIN_ACTIONS: [&str; 3] = ["preview", "save", "rollback"];
const NODE_ACTIONS: [&str; 14] = [
    "resolve",
    "prepare",
    "acknowledge",
    "route",
    "work-next",
    "place",
    "reservation-accept",
    "reservation-renew",
    "reservation-release",
    "telemetry-observe",
    "projects-observe",
    "t3-observe",
    "delegation-create",
    "delegation-show",
];
const ACTIONS_SORTED: [&str; 20] = [
    "acknowledge",
    "delegation-create",
    "delegation-show",
    "inventory-ingest",
    "place",
    "prepare",
    "preview",
    "projects-observe",
    "quota-ingest",
    "refresh",
    "reservation-accept",
    "reservation-release",
    "reservation-renew",
    "resolve",
    "rollback",
    "route",
    "save",
    "t3-observe",
    "telemetry-observe",
    "work-next",
];

fn py_obj(fields: Vec<(&str, PyValue)>) -> PyValue {
    PyValue::obj(fields)
}
// --- Body parsing (fleet_hub_event_bounds.read_json_body) -------------------

#[derive(Debug)]
pub enum BodyFailure {
    /// A plain `{"error": message}` refusal, returned before the policy dispatcher.
    Plain(u16, String),
    /// Python accepts a value serde_json cannot represent (NaN, huge numbers,
    /// lone surrogate escapes). Leave the body to the upstream.
    Proxy,
}
type BodyResult<T> = Result<T, BodyFailure>;

fn body_plain<T>(message: &str) -> BodyResult<T> {
    Err(BodyFailure::Plain(400, message.to_string()))
}

fn scan_json(raw: &[u8]) -> BodyResult<()> {
    let mut quoted = false;
    let mut escape = false;
    let mut stack: Vec<bool> = Vec::new();
    let mut containers = 0usize;
    let mut items = 0usize;
    for &b in raw {
        if quoted {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                quoted = false;
            }
            continue;
        }
        if !b.is_ascii_whitespace() && !matches!(b, b',' | b']' | b'}') {
            if let Some(empty) = stack.last_mut() {
                if *empty {
                    items += 1;
                    *empty = false;
                }
            }
        }
        match b {
            b'"' => quoted = true,
            b'[' | b'{' => {
                containers += 1;
                stack.push(true);
            }
            b']' | b'}' => {
                stack.pop();
            }
            b',' => {
                items += 1;
                if let Some(empty) = stack.last_mut() {
                    *empty = false;
                }
            }
            _ => {}
        }
        if containers > 32768 {
            return body_plain("JSON containers exceed 32768");
        }
        if items > 131072 {
            return body_plain("JSON aggregate items exceed 131072");
        }
        if stack.len() > 32 {
            return body_plain("JSON nesting exceeds 32");
        }
    }
    Ok(())
}

fn has_nonfinite_literal(raw: &[u8]) -> bool {
    let mut i = 0;
    let mut quoted = false;
    let mut escape = false;
    while i < raw.len() {
        let b = raw[i];
        if quoted {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                quoted = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            quoted = true;
            i += 1;
            continue;
        }
        let rest = &raw[i..];
        if rest.starts_with(b"NaN")
            || rest.starts_with(b"Infinity")
            || rest.starts_with(b"-Infinity")
        {
            return true;
        }
        i += 1;
    }
    false
}

fn normalize_value(value: PyValue) -> PyValue {
    match value {
        PyValue::Array(items) => PyValue::Array(items.into_iter().map(normalize_value).collect()),
        PyValue::Object(fields) => {
            let mut out: Vec<(String, PyValue)> = Vec::with_capacity(fields.len());
            for (key, item) in fields {
                let item = normalize_value(item);
                if let Some((_, slot)) = out.iter_mut().find(|(k, _)| k == &key) {
                    *slot = item;
                } else {
                    out.push((key, item));
                }
            }
            PyValue::Object(out)
        }
        other => other,
    }
}

fn check_container_limits(raw: &PyValue) -> BodyResult<()> {
    let mut pending: Vec<&PyValue> = vec![raw];
    let mut containers = 0usize;
    let mut items = 0usize;
    while let Some(item) = pending.pop() {
        match item {
            PyValue::Array(rows) => {
                containers += 1;
                items += rows.len();
                if containers > 32768 {
                    return body_plain("JSON containers exceed 32768");
                }
                if items > 131072 {
                    return body_plain("JSON aggregate items exceed 131072");
                }
                if rows.len() > 1000 {
                    return body_plain("JSON container exceeds 1000 items");
                }
                pending.extend(rows.iter());
            }
            PyValue::Object(fields) => {
                containers += 1;
                items += fields.len();
                if containers > 32768 {
                    return body_plain("JSON containers exceed 32768");
                }
                if items > 131072 {
                    return body_plain("JSON aggregate items exceed 131072");
                }
                if fields.len() > 1000 {
                    return body_plain("JSON container exceeds 1000 items");
                }
                pending.extend(fields.iter().map(|(_, v)| v));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Parse one POST body with Python's structural bounds and errors while
/// preserving integer-vs-float lexemes. JSON integer tokens outside i64/u64
/// (and `-0`) keep Python's `int` semantics as [`PyValue::BigInt`] or `Int(0)`,
/// so downstream validators see an integer rather than a lossy float.
pub fn parse_body(raw: &[u8]) -> BodyResult<PyValue> {
    if raw.is_empty() {
        return body_plain("missing body");
    }
    scan_json(raw)?;
    // Validate with serde_json first so error classification for non-finite
    // literals, out-of-range floats and lone surrogates stays unchanged.
    if let Err(error) = serde_json::from_slice::<serde_json::Value>(raw) {
        let text = error.to_string();
        if has_nonfinite_literal(raw)
            || text.contains("number out of range")
            || text.contains("surrogate")
        {
            return Err(BodyFailure::Proxy);
        }
        return body_plain("body is not valid JSON");
    }
    let value =
        parse_py_json(raw).map_err(|_| BodyFailure::Plain(400, "body is not valid JSON".into()))?;
    if matches!(value, PyValue::Null) {
        return body_plain("body must be a JSON object or array");
    }
    let value = normalize_value(value);
    check_container_limits(&value)?;
    Ok(value)
}

struct PyJsonParser<'a> {
    raw: &'a [u8],
    pos: usize,
    lenient: bool,
}

impl PyJsonParser<'_> {
    fn skip_ws(&mut self) {
        while matches!(self.raw.get(self.pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<PyValue, ()> {
        self.skip_ws();
        let rest = self.raw.get(self.pos..).ok_or(())?;
        if self.lenient {
            for (token, value) in [
                (b"NaN".as_slice(), f64::NAN),
                (b"Infinity".as_slice(), f64::INFINITY),
                (b"-Infinity".as_slice(), f64::NEG_INFINITY),
            ] {
                if rest.starts_with(token) {
                    self.pos += token.len();
                    return Ok(PyValue::Float(value));
                }
            }
        }
        match *self.raw.get(self.pos).ok_or(())? {
            b'n' => {
                self.pos += 4;
                Ok(PyValue::Null)
            }
            b't' => {
                self.pos += 4;
                Ok(PyValue::Bool(true))
            }
            b'f' => {
                self.pos += 5;
                Ok(PyValue::Bool(false))
            }
            b'"' => self.parse_string().map(PyValue::Str),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(()),
        }
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        let start = self.pos;
        self.pos += 1;
        loop {
            match *self.raw.get(self.pos).ok_or(())? {
                b'\\' => self.pos += 2,
                b'"' => {
                    self.pos += 1;
                    break;
                }
                _ => self.pos += 1,
            }
        }
        let raw = &self.raw[start..self.pos];
        if self.lenient {
            decode_lenient_string(raw)
        } else {
            serde_json::from_slice::<String>(raw).map_err(|_| ())
        }
    }

    fn parse_number(&mut self) -> Result<PyValue, ()> {
        let start = self.pos;
        while let Some(&byte) = self.raw.get(self.pos) {
            if byte.is_ascii_digit() || matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let token = std::str::from_utf8(&self.raw[start..self.pos]).map_err(|_| ())?;
        if !token.contains(['.', 'e', 'E']) {
            let negative = token.starts_with('-');
            let digits = if negative { &token[1..] } else { token };
            if digits.bytes().all(|b| b == b'0') {
                // Python json.loads('-0') is int 0; no canonical zero is BigInt.
                return Ok(PyValue::Int(0));
            }
            if negative {
                if let Ok(value) = token.parse::<i64>() {
                    return Ok(PyValue::Int(value));
                }
                return Ok(PyValue::BigInt(token.to_string()));
            }
            if let Ok(value) = token.parse::<u64>() {
                if let Ok(value) = i64::try_from(value) {
                    return Ok(PyValue::Int(value));
                }
                return Ok(PyValue::UInt(value));
            }
            return Ok(PyValue::BigInt(token.to_string()));
        }
        let value = match serde_json::from_slice::<f64>(token.as_bytes()) {
            Ok(value) => value,
            Err(_) if self.lenient => token.parse::<f64>().map_err(|_| ())?,
            Err(_) => return Err(()),
        };
        Ok(PyValue::Float(value))
    }

    fn parse_array(&mut self) -> Result<PyValue, ()> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.raw.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(PyValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.raw.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(PyValue::Array(items));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_object(&mut self) -> Result<PyValue, ()> {
        self.pos += 1;
        let mut fields = Vec::new();
        self.skip_ws();
        if self.raw.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(PyValue::Object(fields));
        }
        loop {
            self.skip_ws();
            if self.raw.get(self.pos) != Some(&b'"') {
                return Err(());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.raw.get(self.pos) != Some(&b':') {
                return Err(());
            }
            self.pos += 1;
            let value = self.parse_value()?;
            fields.push((key, value));
            self.skip_ws();
            match self.raw.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(PyValue::Object(fields));
                }
                _ => return Err(()),
            }
        }
    }
}

fn parse_py_json(raw: &[u8]) -> Result<PyValue, ()> {
    parse_py_json_mode(raw, false)
}

fn parse_py_json_mode(raw: &[u8], lenient: bool) -> Result<PyValue, ()> {
    let mut parser = PyJsonParser {
        raw,
        pos: 0,
        lenient,
    };
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos == raw.len() {
        Ok(value)
    } else {
        Err(())
    }
}

fn decode_lenient_string(raw: &[u8]) -> Result<String, ()> {
    if raw.len() < 2 || raw.first() != Some(&b'"') || raw.last() != Some(&b'"') {
        return Err(());
    }
    let inner = &raw[1..raw.len() - 1];
    let mut out = String::new();
    let mut i = 0usize;
    while i < inner.len() {
        let byte = inner[i];
        if byte < 0x20 {
            return Err(());
        }
        if byte != b'\\' {
            let start = i;
            i += 1;
            while i < inner.len() && inner[i] != b'\\' {
                if inner[i] < 0x20 {
                    return Err(());
                }
                i += 1;
            }
            out.push_str(std::str::from_utf8(&inner[start..i]).map_err(|_| ())?);
            continue;
        }
        i += 1;
        let escaped = *inner.get(i).ok_or(())?;
        i += 1;
        match escaped {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{0008}'),
            b'f' => out.push('\u{000c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let hex = inner.get(i..i + 4).ok_or(())?;
                let code = u16::from_str_radix(std::str::from_utf8(hex).map_err(|_| ())?, 16)
                    .map_err(|_| ())?;
                i += 4;
                if (0xD800..=0xDBFF).contains(&code) {
                    let mut folded = false;
                    if inner.get(i..i + 2) == Some(b"\\u") {
                        let low_hex = inner.get(i + 2..i + 6).ok_or(())?;
                        let low =
                            u16::from_str_radix(std::str::from_utf8(low_hex).map_err(|_| ())?, 16)
                                .map_err(|_| ())?;
                        if (0xDC00..=0xDFFF).contains(&low) {
                            let scalar =
                                0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            out.push(char::from_u32(scalar).ok_or(())?);
                            i += 6;
                            folded = true;
                        }
                    }
                    if !folded {
                        out.push('\u{FFFD}');
                    }
                } else if (0xDC00..=0xDFFF).contains(&code) {
                    out.push('\u{FFFD}');
                } else {
                    out.push(char::from_u32(code as u32).ok_or(())?);
                }
            }
            _ => return Err(()),
        }
    }
    Ok(out)
}

/// The validated action string of a POST `/policy` request when Python's
/// `json.loads` would accept the body, including non-finite literals and lone
/// surrogate escapes that serde_json rejects but Python retains. Returns the
/// trimmed action only; malformed or non-object bodies yield `None`.
pub fn policy_action(raw: &[u8]) -> Option<String> {
    let value = match parse_body(raw) {
        Ok(value) => value,
        Err(_) => {
            if raw.is_empty() {
                return None;
            }
            scan_json(raw).ok()?;
            let value = normalize_value(parse_py_json_mode(raw, true).ok()?);
            check_container_limits(&value).ok()?;
            value
        }
    };
    let PyValue::Object(fields) = value else {
        return None;
    };
    let action = fields
        .iter()
        .find(|(key, _)| key == "action")
        .and_then(|(_, value)| value.as_str())?;
    let trimmed = py_trim(action);
    if trimmed.is_empty()
        || policy_doc::char_len(action) > policy_doc::MAX_TEXT
        || policy_doc::c0_or_del(action)
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Parse stored JSON preserving Python integer-vs-float lexemes (large
/// integers stay [`PyValue::BigInt`] instead of collapsing to an f64).
pub(crate) fn parse_stored_json(raw: &str) -> Result<PyValue, ()> {
    parse_py_json(raw.as_bytes())
}

// --- Errors and field parsing ----------------------------------------------

#[derive(Debug, Clone)]
struct ApiErr {
    status: u16,
    code: String,
    message: String,
}
fn api_err(status: u16, code: &str, message: impl Into<String>) -> ApiErr {
    ApiErr {
        status,
        code: code.to_string(),
        message: message.into(),
    }
}
fn invalid(message: impl Into<String>) -> ApiErr {
    api_err(400, "invalid-request", message)
}

/// `fleet_hub_policy_api.scrub_text`.
pub fn scrub_text(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    let starts = |chars: &[char], i: usize, needle: &str| -> bool {
        if i + needle.len() > chars.len() {
            return false;
        }
        needle
            .chars()
            .enumerate()
            .all(|(offset, c)| chars[i + offset].eq_ignore_ascii_case(&c))
    };
    let is_space = |c: char| crate::wire::py_space(c);
    while i < chars.len() {
        if starts(&chars, i, "bearer") && i + 6 < chars.len() && is_space(chars[i + 6]) {
            let mut j = i + 6;
            while j < chars.len() && is_space(chars[j]) {
                j += 1;
            }
            if j < chars.len() && !is_space(chars[j]) {
                while j < chars.len() && !is_space(chars[j]) {
                    j += 1;
                }
                out.push_str("[redacted]");
                i = j;
                continue;
            }
        }
        if starts(&chars, i, "token")
            && i + 5 < chars.len()
            && (chars[i + 5] == '=' || chars[i + 5] == ':')
        {
            let mut j = i + 6;
            while j < chars.len() && is_space(chars[j]) {
                j += 1;
            }
            if j < chars.len() && !is_space(chars[j]) {
                while j < chars.len() && !is_space(chars[j]) {
                    j += 1;
                }
                out.push_str("[redacted]");
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    if out.chars().count() > 512 {
        let mut truncated: String = out.chars().take(509).collect();
        truncated.push_str("...");
        return truncated;
    }
    out
}

fn policy_error_payload(error: &ApiErr) -> PyValue {
    py_obj(vec![(
        "error",
        py_obj(vec![
            ("code", PyValue::s(&error.code)),
            ("message", PyValue::s(&scrub_text(&error.message))),
        ]),
    )])
}
fn error_outcome(error: ApiErr) -> policy::Outcome {
    policy::Outcome::Json(error.status, policy_error_payload(&error))
}
fn plain_error(status: u16, message: &str) -> policy::Outcome {
    policy::Outcome::Json(status, py_obj(vec![("error", PyValue::s(message))]))
}

fn is_int(raw: &PyValue) -> bool {
    matches!(raw, PyValue::Int(_) | PyValue::UInt(_) | PyValue::BigInt(_))
}
fn int_value(raw: &PyValue) -> Option<i128> {
    match raw {
        PyValue::Int(v) => Some(i128::from(*v)),
        PyValue::UInt(v) => Some(i128::from(*v)),
        PyValue::BigInt(v) => v.parse().ok(),
        _ => None,
    }
}
fn int_string(raw: &PyValue) -> String {
    match raw {
        PyValue::Int(v) => v.to_string(),
        PyValue::UInt(v) => v.to_string(),
        PyValue::BigInt(v) => v.clone(),
        _ => "0".into(),
    }
}
fn text_field(
    raw: Option<&PyValue>,
    field: &str,
    required: bool,
) -> Result<Option<String>, ApiErr> {
    let Some(raw) = raw else {
        if required {
            return Err(invalid(format!("policy field '{field}' is required")));
        }
        return Ok(None);
    };
    if matches!(raw, PyValue::Null) {
        if required {
            return Err(invalid(format!("policy field '{field}' is required")));
        }
        return Ok(None);
    }
    let Some(value) = raw.as_str() else {
        return Err(invalid(format!(
            "policy field '{field}' must be a non-empty string"
        )));
    };
    let stripped = py_trim(value);
    if stripped.is_empty() {
        return Err(invalid(format!(
            "policy field '{field}' must be a non-empty string"
        )));
    }
    if policy_doc::char_len(value) > policy_doc::MAX_TEXT {
        return Err(invalid(format!("policy field '{field}' is too long")));
    }
    if policy_doc::c0_or_del(value) {
        return Err(invalid(format!(
            "policy field '{field}' must not contain control characters"
        )));
    }
    Ok(Some(stripped.to_string()))
}

fn int_field(
    raw: Option<&PyValue>,
    field: &str,
    required: bool,
) -> Result<Option<(i128, PyValue)>, ApiErr> {
    let Some(raw) = raw else {
        if required {
            return Err(invalid(format!("policy field '{field}' is required")));
        }
        return Ok(None);
    };
    if matches!(raw, PyValue::Null) {
        if required {
            return Err(invalid(format!("policy field '{field}' is required")));
        }
        return Ok(None);
    }
    if !is_int(raw) {
        return Err(invalid(format!(
            "policy field '{field}' must be an integer"
        )));
    }
    let value = int_value(raw).unwrap_or_else(|| {
        // A BigInt outside i128 still compares unequal to any stored revision;
        // the exact decimal lexeme is preserved in `raw` for messages.
        let negative = matches!(raw, PyValue::BigInt(text) if text.starts_with('-'));
        if negative { i128::MIN } else { i128::MAX }
    });
    Ok(Some((value, raw.clone())))
}

/// `fleet_hub_policy._bounded` for the already-stripped actor/reason fields.
fn bounded_field(value: &str, field: &str, limit: usize) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("fleet policy field '{field}' must not be empty"));
    }
    if policy_doc::char_len(value) > limit {
        return Err(format!(
            "fleet policy field '{field}' must be at most {limit} characters"
        ));
    }
    if policy_doc::c0_or_c1(value) {
        return Err(format!(
            "fleet policy field '{field}' must not contain control characters"
        ));
    }
    Ok(())
}

// --- Request classification -------------------------------------------------

/// The decision for one parsed POST `/policy` body.
#[derive(Debug)]
pub enum PostDecision {
    Reject(policy::Outcome),
    Proxy,
    Preview,
    Save,
    Rollback,
}

fn reject(error: ApiErr) -> PostDecision {
    PostDecision::Reject(error_outcome(error))
}

/// `fleet_hub_api_http._post_policy` plus `handle_policy`'s pre-dispatch checks.
/// Every refusal is produced before any write; unported actions return `Proxy`.
pub fn classify_post(
    parsed: &PyValue,
    caller: &Option<String>,
    allow_admin_writes: bool,
) -> PostDecision {
    let Some(body) = parsed.as_object() else {
        // `_post_policy` sends the policy-shaped refusal for a non-object body.
        return PostDecision::Reject(policy::Outcome::Json(
            400,
            py_obj(vec![(
                "error",
                py_obj(vec![
                    ("code", PyValue::s("invalid-request")),
                    ("message", PyValue::s("body is not valid JSON")),
                ]),
            )]),
        ));
    };
    let is_admin = caller.is_none();
    let caller_node = caller.as_deref();
    if let Some(raw_action) = get_field(body, "action") {
        if matches!(raw_action, PyValue::Array(_) | PyValue::Object(_)) {
            // Python's frozenset membership would raise TypeError on an
            // unhashable action; leave that body to the upstream.
            return PostDecision::Proxy;
        }
        if let Some(action) = raw_action.as_str() {
            if ADMIN_ACTIONS.contains(&action) && !is_admin {
                return reject(api_err(
                    403,
                    "auth-failed",
                    "the admin token is required for policy document writes",
                ));
            }
            if NODE_ACTIONS.contains(&action) && is_admin && !allow_admin_writes {
                return reject(api_err(
                    403,
                    "auth-failed",
                    format!(
                        "the admin token may not resolve or prepare policy: {ADMIN_WRITE_HINT}"
                    ),
                ));
            }
        }
    }
    if let Some(node) = caller_node {
        if let Some((_, claimed)) = body.iter().find(|(k, _)| k == "node_id") {
            if claimed.as_str() != Some(node) {
                return reject(api_err(
                    403,
                    "auth-failed",
                    "policy field 'node_id' is not allowed on node writes",
                ));
            }
        }
    }
    let action = match text_field(get_field(body, "action"), "action", true) {
        Ok(Some(action)) => action,
        Ok(None) => return reject(invalid("policy field 'action' is required")),
        Err(error) => return reject(error),
    };
    if !ACTIONS_SORTED.contains(&action.as_str()) {
        return reject(invalid(format!(
            "policy action must be one of: {}",
            ACTIONS_SORTED.join(", ")
        )));
    }
    if ADMIN_ACTIONS.contains(&action.as_str()) && !is_admin {
        return reject(api_err(
            403,
            "auth-failed",
            "the admin token is required for policy document writes",
        ));
    }
    if NODE_ACTIONS.contains(&action.as_str()) && caller_node.is_none() {
        return reject(api_err(
            403,
            "auth-failed",
            "enroll this node with 'brigade fleet nodes add' and configure its node token",
        ));
    }
    match action.as_str() {
        "preview" => PostDecision::Preview,
        "save" => PostDecision::Save,
        "rollback" => PostDecision::Rollback,
        _ => PostDecision::Proxy,
    }
}

fn get_field<'a>(object: &'a [(String, PyValue)], key: &str) -> Option<&'a PyValue> {
    object.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

// --- Revision reads ---------------------------------------------------------

struct RevisionData {
    revision: i64,
    document: PyValue,
}

enum WErr {
    Api(ApiErr),
    Sqlite(rusqlite::Error),
}
impl From<rusqlite::Error> for WErr {
    fn from(error: rusqlite::Error) -> Self {
        WErr::Sqlite(error)
    }
}
impl From<ApiErr> for WErr {
    fn from(error: ApiErr) -> Self {
        WErr::Api(error)
    }
}

fn value_text(value: &Value) -> Option<String> {
    match value {
        Value::Text(s) => Some(s.clone()),
        _ => None,
    }
}
fn value_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Integer(v) => Some(*v),
        Value::Text(s) => s.trim().parse().ok(),
        _ => None,
    }
}
fn fetch_revision_tx(tx: &dyn WriteTx, revision: i64) -> Result<RevisionData, WErr> {
    let rows = tx.query(
        "SELECT revision, digest, document FROM fleet_policy_revisions WHERE revision=?1",
        &[Value::Integer(revision)],
    )?;
    let Some(row) = rows.first() else {
        return Err(WErr::Api(invalid(format!(
            "fleet policy revision {revision} does not exist"
        ))));
    };
    let parsed = row
        .get(2)
        .and_then(value_text)
        .ok_or_else(|| WErr::Api(invalid("fleet policy revision document is not text")))?;
    let document = policy::parse_json(&parsed).map_err(|e| {
        WErr::Api(invalid(format!(
            "fleet policy revision document is invalid JSON: {e}"
        )))
    })?;
    Ok(RevisionData {
        revision: row.first().and_then(value_i64).unwrap_or(revision),
        document,
    })
}

fn fetch_current_tx(tx: &dyn WriteTx) -> Result<RevisionData, WErr> {
    let rows = tx.query(
        "SELECT current_revision FROM fleet_policy_meta WHERE singleton=1",
        &[],
    )?;
    let Some(row) = rows.first() else {
        return Err(WErr::Api(invalid(
            "fleet policy revision metadata is missing; run init_db",
        )));
    };
    let revision = row.first().and_then(value_i64).unwrap_or(0);
    fetch_revision_tx(tx, revision)
}

fn fetch_revision_conn(c: &rusqlite::Connection, revision: i64) -> Result<RevisionData, WErr> {
    let meta_row = c
        .query_row(
            "SELECT revision, digest, document FROM fleet_policy_revisions WHERE revision=?1",
            [revision],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    let Some((revision, _digest, parsed)) = meta_row else {
        return Err(WErr::Api(invalid(format!(
            "fleet policy revision {revision} does not exist"
        ))));
    };
    let document = policy::parse_json(&parsed).map_err(|e| {
        WErr::Api(invalid(format!(
            "fleet policy revision document is invalid JSON: {e}"
        )))
    })?;
    Ok(RevisionData { revision, document })
}
fn fetch_current_conn(c: &rusqlite::Connection) -> Result<RevisionData, WErr> {
    let meta = c
        .query_row(
            "SELECT current_revision FROM fleet_policy_meta WHERE singleton=1",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;
    let Some(revision) = meta else {
        return Err(WErr::Api(invalid(
            "fleet policy revision metadata is missing; run init_db",
        )));
    };
    fetch_revision_conn(c, revision)
}

fn w_err_outcome(error: WErr) -> policy::Outcome {
    match error {
        WErr::Api(error) => error_outcome(error),
        WErr::Sqlite(error) => plain_error(500, &format!("hub database error: {error}")),
    }
}

// --- Preview ---------------------------------------------------------------

fn empty_diff() -> PyValue {
    py_obj(vec![
        ("added", PyValue::Array(Vec::new())),
        ("removed", PyValue::Array(Vec::new())),
        ("changed", PyValue::Array(Vec::new())),
    ])
}
fn empty_affected() -> PyValue {
    py_obj(vec![
        ("consumers", PyValue::Array(Vec::new())),
        ("repositories", PyValue::Array(Vec::new())),
        ("sessions", PyValue::Array(Vec::new())),
    ])
}

/// Native `preview` admin action, run inside a reader pool job.
pub fn preview(c: &rusqlite::Connection, body: &PyValue) -> policy::Outcome {
    let expected = match int_field(
        get_field(body.as_object().unwrap_or(&[]), "expected_version"),
        "expected_version",
        true,
    ) {
        Ok(Some(value)) => value,
        Ok(None) => return error_outcome(invalid("policy field 'expected_version' is required")),
        Err(error) => return error_outcome(error),
    };
    let reason = match text_field(
        get_field(body.as_object().unwrap_or(&[]), "reason"),
        "reason",
        true,
    ) {
        Ok(Some(value)) => value,
        Ok(None) => return error_outcome(invalid("policy field 'reason' is required")),
        Err(error) => return error_outcome(error),
    };
    match preview_inner(c, body, expected, &reason) {
        Ok(outcome) => outcome,
        Err(error) => w_err_outcome(error),
    }
}

fn preview_inner(
    c: &rusqlite::Connection,
    body: &PyValue,
    expected: (i128, PyValue),
    reason: &str,
) -> Result<policy::Outcome, WErr> {
    if let Err(message) = bounded_field("admin", "actor", 128) {
        return Err(WErr::Api(invalid(message)));
    }
    if let Err(message) = bounded_field(reason, "reason", 512) {
        return Err(WErr::Api(invalid(message)));
    }
    let current = fetch_current_conn(c)?;
    let mut errors: Vec<PyValue> = Vec::new();
    if expected.0 != i128::from(current.revision) {
        errors.push(PyValue::obj(vec![
            ("code", PyValue::s("policy_revision_conflict")),
            ("expected_version", expected.1.clone()),
            ("current_revision", PyValue::Int(current.revision)),
        ]));
    }
    let document = get_field(body.as_object().unwrap_or(&[]), "document")
        .cloned()
        .unwrap_or(PyValue::Null);
    let proposed = match policy_doc::canonical_role_document(&document) {
        Ok(proposed) => proposed,
        Err(DocError(detail)) => {
            errors.push(PyValue::obj(vec![
                ("code", PyValue::s("invalid_document")),
                ("detail", PyValue::s(&detail)),
            ]));
            return Ok(policy::Outcome::Json(
                200,
                PyValue::obj(vec![
                    ("ok", PyValue::Bool(false)),
                    ("current_revision", PyValue::Int(current.revision)),
                    ("next_revision", PyValue::Int(current.revision + 1)),
                    ("digest", PyValue::Null),
                    ("diff", empty_diff()),
                    ("affected", empty_affected()),
                    ("errors", PyValue::Array(errors)),
                ]),
            ));
        }
    };
    let pin_errors = policy_doc::pin_errors(&current.document, &proposed)
        .map_err(|DocError(message)| WErr::Api(invalid(message)))?;
    errors.extend(pin_errors);
    let digest = policy_doc::document_digest(&proposed)
        .map_err(|DocError(message)| WErr::Api(invalid(message)))?;
    let diff = policy_doc::diff_documents(&current.document, &proposed)
        .map_err(|DocError(message)| WErr::Api(invalid(message)))?;
    let affected = policy_doc::affected(c, &current.document, &proposed)?;
    Ok(policy::Outcome::Json(
        200,
        PyValue::obj(vec![
            ("ok", PyValue::Bool(errors.is_empty())),
            ("current_revision", PyValue::Int(current.revision)),
            ("next_revision", PyValue::Int(current.revision + 1)),
            ("digest", PyValue::s(&digest)),
            ("diff", diff),
            ("affected", affected),
            ("errors", PyValue::Array(errors)),
        ]),
    ))
}

// --- Verifier sidecar (`fleet_hub_verifiers.refuse_listed`) -----------------

const VERIFIER_SIDECAR: &str = "fleet-hub-memory-verifiers.json";
const VERIFIER_MEMORY_FILE: &str = "fleet-hub-memory.db";
const VERIFIER_SCHEMA: &str = "brigade.memory-verifiers.v1";
const VERIFIER_LISTED: &str = "memory_policy_verifier_listed";
const VERIFIER_UNREADABLE: &str = "memory_policy_verifier_list_unreadable";
const VERIFIER_STALE: &str = "memory_policy_verifier_list_stale";
const VERIFIER_MAX_BYTES: u64 = 1024 * 1024;

fn verifier_error(code: &str, message: impl Into<String>) -> ApiErr {
    api_err(409, code, message)
}

fn hub_generation_tx(tx: &dyn WriteTx) -> Result<i64, ApiErr> {
    let rows = match tx.query(
        "SELECT value FROM hub_meta WHERE key = ?1",
        &[Value::Text("memory_verifier_generation".into())],
    ) {
        Ok(rows) => rows,
        Err(_) => return Ok(0),
    };
    let Some(row) = rows.first() else {
        return Ok(0);
    };
    let Some(value) = row.first() else {
        return Ok(0);
    };
    match value {
        Value::Integer(v) => Ok(*v),
        Value::Text(s) => {
            let trimmed = py_trim(s);
            trimmed.parse::<i64>().map_err(|_| {
                verifier_error(
                    VERIFIER_STALE,
                    format!("{VERIFIER_STALE}: the hub's verifier generation is not a number"),
                )
            })
        }
        _ => Err(verifier_error(
            VERIFIER_STALE,
            format!("{VERIFIER_STALE}: the hub's verifier generation is not a number"),
        )),
    }
}

fn database_list_tx(tx: &dyn WriteTx) -> Result<Vec<(i64, String, String)>, ApiErr> {
    let rows = tx
        .query("PRAGMA database_list", &[])
        .map_err(|e| api_err(409, VERIFIER_UNREADABLE, format!("hub database error: {e}")))?;
    let mut out = Vec::new();
    for row in rows {
        let seq = row.first().and_then(value_i64).unwrap_or(0);
        let name = row.get(1).and_then(value_text).unwrap_or_default();
        let file = row.get(2).and_then(value_text).unwrap_or_default();
        out.push((seq, name, file));
    }
    Ok(out)
}

fn sidecar_path_tx(tx: &dyn WriteTx) -> Result<Option<PathBuf>, ApiErr> {
    for (_seq, name, file) in database_list_tx(tx)? {
        if name == "main" && !file.is_empty() {
            return Ok(Some(Path::new(&file).with_file_name(VERIFIER_SIDECAR)));
        }
    }
    Ok(None)
}

fn python_io_name(error: &std::io::Error) -> &'static str {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => "PermissionError",
        std::io::ErrorKind::NotFound => "FileNotFoundError",
        std::io::ErrorKind::AlreadyExists => "FileExistsError",
        _ => {
            if error.raw_os_error() == Some(21) {
                "IsADirectoryError"
            } else {
                "OSError"
            }
        }
    }
}

fn flagged_tx(tx: &dyn WriteTx) -> Result<BTreeSet<String>, ApiErr> {
    let Some(path) = sidecar_path_tx(tx)? else {
        return Ok(BTreeSet::new());
    };
    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if path.with_file_name(VERIFIER_MEMORY_FILE).exists() {
                return Err(verifier_error(
                    VERIFIER_UNREADABLE,
                    format!(
                        "{VERIFIER_UNREADABLE}: hub memory is initialized but its verifier list is missing"
                    ),
                ));
            }
            return Ok(BTreeSet::new());
        }
        Err(error) => {
            return Err(verifier_error(
                VERIFIER_UNREADABLE,
                format!(
                    "{VERIFIER_UNREADABLE}: the memory verifier list could not be read ({})",
                    python_io_name(&error)
                ),
            ));
        }
    };
    let mut raw = Vec::new();
    file.take(VERIFIER_MAX_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|error| {
            verifier_error(
                VERIFIER_UNREADABLE,
                format!(
                    "{VERIFIER_UNREADABLE}: the memory verifier list could not be read ({})",
                    python_io_name(&error)
                ),
            )
        })?;
    let malformed = || {
        verifier_error(
            VERIFIER_UNREADABLE,
            format!("{VERIFIER_UNREADABLE}: the memory verifier list is malformed"),
        )
    };
    if raw.len() as u64 > VERIFIER_MAX_BYTES {
        return Err(malformed());
    }
    let parsed: serde_json::Value = serde_json::from_slice(&raw).map_err(|_| malformed())?;
    let Some(document) = parsed.as_object() else {
        return Err(malformed());
    };
    if document.get("schema").and_then(serde_json::Value::as_str) != Some(VERIFIER_SCHEMA) {
        return Err(malformed());
    }
    let Some(verifiers) = document
        .get("verifiers")
        .and_then(serde_json::Value::as_array)
    else {
        return Err(malformed());
    };
    let mut names = BTreeSet::new();
    for item in verifiers {
        let Some(name) = item.as_str() else {
            return Err(malformed());
        };
        names.insert(name.to_string());
    }
    let Some(generation_value) = document.get("generation") else {
        return Err(malformed());
    };
    if generation_value.is_f64() {
        return Err(malformed());
    }
    let Some(generation) = generation_value.as_i64().filter(|g| *g >= 0) else {
        return Err(malformed());
    };
    let expected = hub_generation_tx(tx)?;
    if generation != expected {
        return Err(verifier_error(
            VERIFIER_STALE,
            format!(
                "{VERIFIER_STALE}: the memory verifier list is at generation {generation} but the hub announced {expected}. Restart hub memory so it republishes the list, and if either database was restored, run the admin memory action verifier_resync"
            ),
        ));
    }
    Ok(names)
}

fn refuse_listed_tx(tx: &dyn WriteTx, document: &PyValue) -> Result<(), ApiErr> {
    let listed: Vec<String> = document
        .get("memory")
        .and_then(|memory| memory.get("reflect_principals"))
        .and_then(PyValue::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(PyValue::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if listed.is_empty() {
        return Ok(());
    }
    let flagged = flagged_tx(tx)?;
    let listed: BTreeSet<String> = listed.into_iter().collect();
    let names: Vec<String> = listed.intersection(&flagged).cloned().collect();
    if names.is_empty() {
        return Ok(());
    }
    Err(verifier_error(
        VERIFIER_LISTED,
        format!(
            "{VERIFIER_LISTED}: memory.reflect_principals lists verifier principal(s) {}. A verifier is never a reflect principal. Remove it from the policy, or have an admin clear its flag first",
            names.join(", ")
        ),
    ))
}

// --- Idle session sweep (`fleet_hub_policy.sweep_idle_sessions`) ------------

fn session_key(
    node_id: &str,
    consumer: &str,
    repo_identity: Option<&str>,
    session_id: &str,
) -> String {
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

fn parse_stamp_aware(raw: &str) -> Option<i64> {
    if raw.len() <= 10 {
        return None;
    }
    let tail = &raw[10..];
    let has_zone =
        tail.contains('+') || tail.contains('-') || tail.ends_with('Z') || tail.ends_with('z');
    if !has_zone {
        return None;
    }
    policy::parse_iso_us(raw)
}

enum EntryKind {
    Sessions,
    Pending,
    Acknowledged,
}
struct SweepEntry {
    kind: EntryKind,
    primary_key: String,
    keys: Vec<String>,
    stamps: Vec<Option<String>>,
}

fn find_root(parent: &mut HashMap<String, String>, item: &str) -> String {
    if !parent.contains_key(item) {
        parent.insert(item.to_string(), item.to_string());
    }
    let mut current = item.to_string();
    loop {
        let next = parent
            .get(&current)
            .cloned()
            .unwrap_or_else(|| current.clone());
        if next == current {
            break;
        }
        current = next;
    }
    let root = current;
    let mut walk = item.to_string();
    while walk != root {
        let next = parent.get(&walk).cloned().unwrap_or_else(|| walk.clone());
        parent.insert(walk, root.clone());
        walk = next;
    }
    root
}

fn sweep_idle_sessions(tx: &dyn WriteTx, now_us: i64) -> Result<usize, rusqlite::Error> {
    let mut entries: Vec<SweepEntry> = Vec::new();
    for row in tx.query(
        "SELECT session_id, consumer, owner_node, repo_identity, loaded_at, refresh_requested_at, refresh_updated_at, updated_at FROM fleet_policy_sessions",
        &[],
    )? {
        let session_id = row.first().and_then(value_text).unwrap_or_default();
        let consumer = row.get(1).and_then(value_text).unwrap_or_default();
        let owner = row.get(2).and_then(value_text).unwrap_or_default();
        let repo = row.get(3).and_then(value_text);
        let stamps = (4..8)
            .map(|idx| row.get(idx).and_then(value_text))
            .collect();
        let key = session_key(&owner, &consumer, repo.as_deref(), &session_id);
        entries.push(SweepEntry {
            kind: EntryKind::Sessions,
            primary_key: session_id.clone(),
            keys: vec![session_id, key],
            stamps,
        });
    }
    for row in tx.query(
        "SELECT pending_key, created_at, updated_at FROM fleet_policy_pending",
        &[],
    )? {
        let key = row.first().and_then(value_text).unwrap_or_default();
        let stamps = (1..3)
            .map(|idx| row.get(idx).and_then(value_text))
            .collect();
        entries.push(SweepEntry {
            kind: EntryKind::Pending,
            primary_key: key.clone(),
            keys: vec![key],
            stamps,
        });
    }
    for row in tx.query(
        "SELECT receipt_key, loaded_at, acknowledged_at FROM fleet_policy_acknowledged",
        &[],
    )? {
        let key = row.first().and_then(value_text).unwrap_or_default();
        let stamps = (1..3)
            .map(|idx| row.get(idx).and_then(value_text))
            .collect();
        entries.push(SweepEntry {
            kind: EntryKind::Acknowledged,
            primary_key: key.clone(),
            keys: vec![key],
            stamps,
        });
    }
    let mut parent: HashMap<String, String> = HashMap::new();
    for entry in &entries {
        let root = find_root(&mut parent, &entry.keys[0]);
        for other in &entry.keys[1..] {
            let other_root = find_root(&mut parent, other);
            parent.insert(other_root, root.clone());
        }
    }
    let mut latest: HashMap<String, i64> = HashMap::new();
    let mut kept: HashSet<String> = HashSet::new();
    for entry in &entries {
        let root = find_root(&mut parent, &entry.keys[0]);
        for raw in entry.stamps.iter().flatten() {
            match parse_stamp_aware(raw) {
                Some(stamp) => {
                    latest
                        .entry(root.clone())
                        .and_modify(|existing| {
                            if stamp > *existing {
                                *existing = stamp;
                            }
                        })
                        .or_insert(stamp);
                }
                None => {
                    kept.insert(root.clone());
                }
            }
        }
    }
    let cutoff = now_us - 14 * 86400 * 1_000_000i64;
    let mut idle: Vec<(i64, String)> = latest
        .into_iter()
        .filter(|(root, when)| !kept.contains(root) && *when < cutoff)
        .map(|(root, when)| (when, root))
        .collect();
    idle.sort();
    let doomed: HashSet<String> = idle.into_iter().take(500).map(|(_, root)| root).collect();
    if doomed.is_empty() {
        return Ok(0);
    }
    tx.execute("SAVEPOINT policy_session_sweep", &[])?;
    let result: Result<(), rusqlite::Error> = (|| {
        for entry in &entries {
            let root = find_root(&mut parent, &entry.keys[0]);
            if !doomed.contains(&root) {
                continue;
            }
            let sql = match entry.kind {
                EntryKind::Sessions => "DELETE FROM fleet_policy_sessions WHERE session_id=?1",
                EntryKind::Pending => "DELETE FROM fleet_policy_pending WHERE pending_key=?1",
                EntryKind::Acknowledged => {
                    "DELETE FROM fleet_policy_acknowledged WHERE receipt_key=?1"
                }
            };
            tx.execute(sql, &[Value::Text(entry.primary_key.clone())])?;
        }
        tx.execute("RELEASE SAVEPOINT policy_session_sweep", &[])?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = tx.execute("ROLLBACK TO SAVEPOINT policy_session_sweep", &[]);
        let _ = tx.execute("RELEASE SAVEPOINT policy_session_sweep", &[]);
        return Err(error);
    }
    Ok(doomed.len())
}

// --- Writer command ---------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteAction {
    Save,
    Rollback,
}

pub struct PolicyWriteCommand {
    pub action: WriteAction,
    pub body: PyValue,
    pub key: String,
    pub admin: String,
    pub allow_admin_writes: bool,
    pub clock: Option<String>,
}

fn packed(status: u16, body: &PyValue) -> serde_json::Value {
    json!({"status": status, "body": body.to_json()})
}
fn packed_body_string(status: u16, body: String) -> serde_json::Value {
    json!({"status": status, "body": body})
}

impl Command for PolicyWriteCommand {
    fn apply(&self, tx: &dyn WriteTx) -> Result<serde_json::Value, writer::ApplyError> {
        match claims::caller(tx, &self.key, &self.admin, false, self.allow_admin_writes)? {
            Ok(None) => {}
            Ok(Some(_)) => {
                let error = api_err(
                    403,
                    "auth-failed",
                    "the admin token is required for policy document writes",
                );
                return Ok(packed_body_string(
                    error.status,
                    policy_error_payload(&error).to_json(),
                ));
            }
            Err((status, body)) => return Ok(packed_body_string(status, body)),
        }
        let result = match self.action {
            WriteAction::Save => self.apply_save(tx),
            WriteAction::Rollback => self.apply_rollback(tx),
        };
        match result {
            Ok((status, body)) => Ok(packed(status, &body)),
            Err(WErr::Api(error)) => Ok(packed_body_string(
                error.status,
                policy_error_payload(&error).to_json(),
            )),
            Err(WErr::Sqlite(error)) => Err(error.into()),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn revision_payload(
    revision: i64,
    digest: &str,
    document: PyValue,
    actor: &str,
    reason: &str,
    now: &str,
    parent: i64,
    rollback: Option<(i64, i64)>,
) -> PyValue {
    let mut fields = vec![
        ("revision", PyValue::Int(revision)),
        ("schema", PyValue::s(policy_doc::POLICY_SCHEMA)),
        ("digest", PyValue::s(digest)),
        ("document", document),
        ("actor", PyValue::s(actor)),
        ("reason", PyValue::s(reason)),
        ("created_at", PyValue::s(now)),
        ("parent_revision", PyValue::Int(parent)),
    ];
    if let Some((rolled_back_from, restored_revision)) = rollback {
        fields.push(("rolled_back_from", PyValue::Int(rolled_back_from)));
        fields.push(("restored_revision", PyValue::Int(restored_revision)));
    }
    py_obj(fields)
}

impl PolicyWriteCommand {
    fn apply_save(&self, tx: &dyn WriteTx) -> Result<(u16, PyValue), WErr> {
        let body = self
            .body
            .as_object()
            .map(|fields| fields.to_vec())
            .unwrap_or_default();
        let document_raw = get_field(&body, "document")
            .cloned()
            .unwrap_or(PyValue::Null);
        if let Some(document) = document_raw.as_object() {
            if let Some(memory) = get_field(document, "memory") {
                if let Err(DocError(message)) = policy_doc::parse_memory(memory) {
                    return Err(WErr::Api(api_err(422, "invalid-memory-policy", message)));
                }
            }
        }
        let expected = int_field(
            get_field(&body, "expected_version"),
            "expected_version",
            true,
        )?
        .expect("required expected_version");
        let reason =
            text_field(get_field(&body, "reason"), "reason", true)?.expect("required reason");
        bounded_field("admin", "actor", 128).map_err(|message| WErr::Api(invalid(message)))?;
        bounded_field(&reason, "reason", 512).map_err(|message| WErr::Api(invalid(message)))?;
        let proposed = policy_doc::parse_document(&document_raw)
            .map_err(|DocError(message)| WErr::Api(invalid(message)))?;
        let current = fetch_current_tx(tx)?;
        if expected.0 != i128::from(current.revision) {
            return Err(WErr::Api(api_err(
                409,
                "revision-conflict",
                format!(
                    "policy_revision_conflict: expected {}, current {}",
                    int_string(&expected.1),
                    current.revision
                ),
            )));
        }
        if let Some(message) = policy_doc::pin_refusal(&current.document, &proposed)
            .map_err(|DocError(message)| WErr::Api(invalid(message)))?
        {
            return Err(WErr::Api(invalid(message)));
        }
        let document = policy_doc::canonical_role_document(&proposed)
            .map_err(|DocError(message)| WErr::Api(invalid(message)))?;
        refuse_listed_tx(tx, &document).map_err(WErr::Api)?;
        let digest = policy_doc::document_digest(&document)
            .map_err(|DocError(message)| WErr::Api(invalid(message)))?;
        let revision = current.revision + 1;
        let now = crate::wire::now(self.clock.as_deref());
        let rendered = policy_doc::canonical_json(&document);
        tx.execute(
            "INSERT INTO fleet_policy_revisions (revision, schema, digest, document, actor, reason, created_at, parent_revision) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            &[
                Value::Integer(revision),
                Value::Text(policy_doc::POLICY_SCHEMA.into()),
                Value::Text(digest.clone()),
                Value::Text(rendered),
                Value::Text("admin".into()),
                Value::Text(reason.clone()),
                Value::Text(now.clone()),
                Value::Integer(current.revision),
            ],
        )?;
        tx.execute(
            "UPDATE fleet_policy_meta SET current_revision=?1, updated_at=?2, updated_by=?3 WHERE singleton=1",
            &[
                Value::Integer(revision),
                Value::Text(now.clone()),
                Value::Text("admin".into()),
            ],
        )?;
        let sweep_now = crate::wire::epoch_us(self.clock.as_deref());
        let _ = sweep_idle_sessions(tx, sweep_now);
        Ok((
            200,
            revision_payload(
                revision,
                &digest,
                document,
                "admin",
                &reason,
                &now,
                current.revision,
                None,
            ),
        ))
    }

    fn apply_rollback(&self, tx: &dyn WriteTx) -> Result<(u16, PyValue), WErr> {
        let body = self
            .body
            .as_object()
            .map(|fields| fields.to_vec())
            .unwrap_or_default();
        let target_raw = match get_field(&body, "revision") {
            Some(value) if value.truthy() => value.clone(),
            _ => get_field(&body, "to_revision")
                .cloned()
                .unwrap_or(PyValue::Null),
        };
        let target = int_field(Some(&target_raw), "revision", true)?.expect("required revision");
        let expected = int_field(
            get_field(&body, "expected_version"),
            "expected_version",
            true,
        )?
        .expect("required expected_version");
        let reason =
            text_field(get_field(&body, "reason"), "reason", true)?.expect("required reason");
        bounded_field("admin", "actor", 128).map_err(|message| WErr::Api(invalid(message)))?;
        bounded_field(&reason, "reason", 512).map_err(|message| WErr::Api(invalid(message)))?;
        let current = fetch_current_tx(tx)?;
        if expected.0 != i128::from(current.revision) {
            return Err(WErr::Api(api_err(
                409,
                "revision-conflict",
                format!(
                    "policy_revision_conflict: expected {}, current {}",
                    int_string(&expected.1),
                    current.revision
                ),
            )));
        }
        let target_revision = i64::try_from(target.0).map_err(|_| {
            WErr::Api(invalid(format!(
                "fleet policy revision {} does not exist",
                int_string(&target.1)
            )))
        })?;
        let restored_row = fetch_revision_tx(tx, target_revision)?;
        let restored = policy_doc::parse_document(&restored_row.document)
            .map_err(|DocError(message)| WErr::Api(invalid(message)))?;
        if let Some(message) = policy_doc::pin_refusal(&current.document, &restored)
            .map_err(|DocError(message)| WErr::Api(invalid(message)))?
        {
            return Err(WErr::Api(invalid(message)));
        }
        let document = policy_doc::canonical_role_document(&restored)
            .map_err(|DocError(message)| WErr::Api(invalid(message)))?;
        refuse_listed_tx(tx, &document).map_err(WErr::Api)?;
        let digest = policy_doc::document_digest(&document)
            .map_err(|DocError(message)| WErr::Api(invalid(message)))?;
        let revision = current.revision + 1;
        let now = crate::wire::now(self.clock.as_deref());
        let rendered = policy_doc::canonical_json(&document);
        tx.execute(
            "INSERT INTO fleet_policy_revisions (revision, schema, digest, document, actor, reason, created_at, parent_revision) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            &[
                Value::Integer(revision),
                Value::Text(policy_doc::POLICY_SCHEMA.into()),
                Value::Text(digest.clone()),
                Value::Text(rendered),
                Value::Text("admin".into()),
                Value::Text(reason.clone()),
                Value::Text(now.clone()),
                Value::Integer(current.revision),
            ],
        )?;
        tx.execute(
            "UPDATE fleet_policy_meta SET current_revision=?1, updated_at=?2, updated_by=?3 WHERE singleton=1",
            &[
                Value::Integer(revision),
                Value::Text(now.clone()),
                Value::Text("admin".into()),
            ],
        )?;
        let sweep_now = crate::wire::epoch_us(self.clock.as_deref());
        let _ = sweep_idle_sessions(tx, sweep_now);
        Ok((
            200,
            revision_payload(
                revision,
                &digest,
                document,
                "admin",
                &reason,
                &now,
                current.revision,
                Some((current.revision, target_revision)),
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::parse_json;

    fn body(raw: &str) -> PyValue {
        parse_body(raw.as_bytes()).unwrap()
    }

    #[test]
    fn parse_body_matches_python_error_shapes() {
        assert!(matches!(
            parse_body(b""),
            Err(BodyFailure::Plain(_, message)) if message == "missing body"
        ));
        assert!(matches!(
            parse_body(b"{"),
            Err(BodyFailure::Plain(_, message)) if message == "body is not valid JSON"
        ));
        assert!(matches!(
            parse_body(b"null"),
            Err(BodyFailure::Plain(_, message)) if message == "body must be a JSON object or array"
        ));
        assert!(matches!(
            parse_body(format!("[{}]", vec!["0"; 1001].join(",")).as_bytes()),
            Err(BodyFailure::Plain(_, message)) if message == "JSON container exceeds 1000 items"
        ));
        assert!(matches!(
            parse_body(format!("{}1", "[".repeat(33)).as_bytes()),
            Err(BodyFailure::Plain(_, message)) if message == "JSON nesting exceeds 32"
        ));
        let duplicate = body(r#"{"action":"preview","action":"save"}"#);
        assert_eq!(
            get_field(duplicate.as_object().unwrap(), "action").and_then(PyValue::as_str),
            Some("save")
        );
    }

    #[test]
    fn classify_post_checks_auth_spoof_and_actions() {
        let admin: Option<String> = None;
        let node = Some("node-a".to_string());
        let preview = body(r#"{"action":"preview"}"#);
        assert!(matches!(
            classify_post(&preview, &admin, false),
            PostDecision::Preview
        ));
        match classify_post(&preview, &node, false) {
            PostDecision::Reject(policy::Outcome::Json(403, payload)) => {
                assert!(
                    payload
                        .to_json()
                        .contains("the admin token is required for policy document writes")
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        let resolve = body(r#"{"action":"resolve"}"#);
        match classify_post(&resolve, &admin, false) {
            PostDecision::Reject(policy::Outcome::Json(403, payload)) => {
                assert!(
                    payload
                        .to_json()
                        .contains("the admin token may not resolve or prepare policy")
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(
            classify_post(&resolve, &node, false),
            PostDecision::Proxy
        ));
        let shared = body(r#"{"action":"refresh"}"#);
        assert!(matches!(
            classify_post(&shared, &admin, false),
            PostDecision::Proxy
        ));
        let spoof = body(r#"{"action":"resolve","node_id":"node-b"}"#);
        match classify_post(&spoof, &node, false) {
            PostDecision::Reject(policy::Outcome::Json(403, payload)) => {
                assert!(
                    payload
                        .to_json()
                        .contains("policy field 'node_id' is not allowed on node writes")
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        let missing = body(r#"{"action":"preview"}"#);
        match classify_post(&missing, &Some("node-a".to_string()), true) {
            PostDecision::Reject(policy::Outcome::Json(403, payload)) => {
                assert!(
                    payload
                        .to_json()
                        .contains("the admin token is required for policy document writes")
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        let bad = body(r#"{"action":"bogus"}"#);
        match classify_post(&bad, &admin, false) {
            PostDecision::Reject(policy::Outcome::Json(400, payload)) => {
                assert!(payload.to_json().contains("policy action must be one of:"));
            }
            other => panic!("unexpected {other:?}"),
        }
        let non_object = body("[]");
        assert!(matches!(
            classify_post(&non_object, &admin, false),
            PostDecision::Reject(policy::Outcome::Json(400, _))
        ));
        let whitespace = body(r#"{"action":" save "}"#);
        match classify_post(&whitespace, &node, false) {
            PostDecision::Reject(policy::Outcome::Json(403, payload)) => {
                assert!(
                    payload
                        .to_json()
                        .contains("the admin token is required for policy document writes")
                );
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn scrub_text_redacts_secret_spellings_and_bounds() {
        assert_eq!(
            scrub_text("bad Bearer abc123 token=xyz"),
            "bad [redacted] [redacted]"
        );
        assert_eq!(
            scrub_text("token: abc and tokenism"),
            "[redacted] and tokenism"
        );
        let long = "x".repeat(600);
        let scrubbed = scrub_text(&long);
        assert_eq!(scrubbed.chars().count(), 512);
        assert!(scrubbed.ends_with("..."));
    }

    #[test]
    fn document_helpers_match_python_fixture() {
        let raw = parse_json(
            r#"{"schema":"brigade.fleet_policy.v1","defaults":{"roles":{"impl":"seat-alpha"},"data":{"allow_training":false}},"machines":{"worker-a":{"os":"linux","node_id":"node-a","concurrency":2}},"seats":{"seat-alpha":{"provider":"provider-a","model":"model-a-1"}},"consumers":{"t3-fleet":{"reload":"refreshable"}},"repositories":{"repo/public":{"privacy":"public"}}}"#,
        )
        .unwrap();
        let parsed = policy_doc::parse_document(&raw).unwrap();
        let canonical = policy_doc::canonical_json(&parsed);
        assert_eq!(
            canonical,
            r#"{"consumers":{"t3-fleet":{"adapter_version":null,"coverage":"unverified","default_patches":{},"legacy_bootstrap":false,"notes":null,"reload":"refreshable","seat_bindings":{}}},"defaults":{"data":{"allow_training":false},"roles":{"impl":"seat-alpha"}},"machines":{"worker-a":{"allowed_overrides":[],"capabilities":[],"concurrency":2,"discouraged_workloads":[],"draining":false,"enabled":true,"fallback":[],"node_id":"node-a","notes":null,"os":"linux","preferred_workloads":[],"priority":100,"prohibited_workloads":[]}},"repositories":{"repo/public":{"eligible_machines":[],"notes":null,"owner":null,"patches":{},"privacy":"public"}},"routing":{"enabled":false,"inventory_collectors":{},"quota_pools":{},"quota_reserve_percent":4,"reservation_ttl_seconds":300,"telemetry_ttl_seconds":300,"workload_requirements":{}},"schema":"brigade.fleet_policy.v1","seats":{"seat-alpha":{"bindings":{"brigade":{"cli":null,"model":null},"native":{"instance_id":null,"model":null},"t3_fleet":{"instance_id":null,"service_tier":null}},"concurrency":1,"cost_class":"unknown","effort":null,"eligible_machines":[],"enabled":true,"fallback":[],"model":"model-a-1","notes":null,"pinned":false,"provider":"provider-a","quota_pool":null,"retention":null,"timeout_seconds":null,"training_allowed":false}}}"#
        );
        assert_eq!(
            policy_doc::document_digest(&parsed).unwrap(),
            "sha256:5890b90c4c54d1a75bb48d22cb8a930ed305fbb1c4a7a8443c2e36c40f582371"
        );
        let mut changed = raw.clone();
        if let PyValue::Object(fields) = &mut changed {
            if let Some((_, defaults)) = fields.iter_mut().find(|(k, _)| k == "defaults") {
                defaults.set(
                    "roles",
                    PyValue::obj(vec![("impl", PyValue::s("seat-beta"))]),
                );
            }
        }
        let preview =
            policy_doc::diff_documents(&parsed, &policy_doc::parse_document(&changed).unwrap())
                .unwrap();
        assert!(preview.to_json().contains("defaults.roles.impl"));
        let broken = parse_json(r#"{"schema":"brigade.fleet_policy.v1","seats":{"s":{"provider":"p","model":"m","speed":"fast"}}}"#).unwrap();
        let error = policy_doc::parse_document(&broken).unwrap_err();
        assert_eq!(error.0, "unknown seat 's' field(s): speed");
        let memory = parse_json(r#"{"auto_apply":true}"#).unwrap();
        assert_eq!(
            policy_doc::parse_memory(&memory).unwrap_err().0,
            "fleet policy memory.auto_apply requires hub ownership, evidence freshness and both allowlists"
        );
    }

    use crate::writer::ReadTx;
    use rusqlite::{Connection, params_from_iter};

    struct TestTx<'a>(&'a Connection);
    impl ReadTx for TestTx<'_> {
        fn query(&self, sql: &str, params: &[Value]) -> rusqlite::Result<Vec<Vec<Value>>> {
            let mut stmt = self.0.prepare_cached(sql)?;
            let columns = stmt.column_count();
            stmt.query_map(params_from_iter(params), |row| {
                (0..columns).map(|idx| row.get(idx)).collect()
            })?
            .collect()
        }
    }
    impl WriteTx for TestTx<'_> {
        fn execute(&self, sql: &str, params: &[Value]) -> rusqlite::Result<usize> {
            self.0
                .prepare_cached(sql)?
                .execute(params_from_iter(params))
        }
    }

    fn temp_db(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "brigade-policy-write-{name}-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let conn = Connection::open(&path).unwrap();
        let empty = policy_doc::parse_document(
            &parse_json(r#"{"schema":"brigade.fleet_policy.v1"}"#).unwrap(),
        )
        .unwrap();
        let rendered = policy_doc::canonical_json(&empty);
        let digest = policy_doc::document_digest(&empty).unwrap();
        conn.execute_batch(
            "CREATE TABLE nodes (node_id TEXT PRIMARY KEY, token_sha256 TEXT NOT NULL, label TEXT, created_at TEXT NOT NULL, revoked_at TEXT);
             CREATE TABLE hub_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE fleet_policy_meta (singleton INTEGER PRIMARY KEY, current_revision INTEGER NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT);
             CREATE TABLE fleet_policy_revisions (revision INTEGER PRIMARY KEY, schema TEXT NOT NULL, digest TEXT NOT NULL, document TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL, created_at TEXT NOT NULL, parent_revision INTEGER);
             CREATE TABLE fleet_policy_sessions (session_id TEXT NOT NULL PRIMARY KEY, consumer TEXT NOT NULL, owner_node TEXT NOT NULL, repo_identity TEXT, revision INTEGER, digest TEXT, source TEXT NOT NULL, loaded_at TEXT NOT NULL, refresh_state TEXT NOT NULL DEFAULT 'none', refresh_requested_at TEXT, refresh_updated_at TEXT, refresh_detail TEXT, updated_at TEXT NOT NULL);
             CREATE TABLE fleet_policy_pending (pending_key TEXT NOT NULL PRIMARY KEY, session_id TEXT NOT NULL, consumer TEXT NOT NULL, owner_node TEXT NOT NULL, repo_identity TEXT, origin TEXT NOT NULL, revision INTEGER NOT NULL, digest TEXT NOT NULL, overrides TEXT, override_reason TEXT, effective TEXT NOT NULL, sources TEXT NOT NULL, selected TEXT, instructions TEXT, context_hash TEXT, source TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
             CREATE TABLE fleet_policy_acknowledged (receipt_key TEXT NOT NULL PRIMARY KEY, external_session_id TEXT NOT NULL, consumer TEXT NOT NULL, owner_node TEXT NOT NULL, repo_identity TEXT, origin TEXT NOT NULL, revision INTEGER NOT NULL, digest TEXT NOT NULL, source TEXT NOT NULL, effective TEXT NOT NULL, sources TEXT NOT NULL, selected TEXT, overrides TEXT, override_reason TEXT, context_hash TEXT, loaded_at TEXT NOT NULL, acknowledged_at TEXT NOT NULL);
             INSERT INTO fleet_policy_meta VALUES (1, 1, '2026-01-01T00:00:00+00:00', 'schema');",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO fleet_policy_revisions VALUES (1, ?1, ?2, ?3, 'schema', 'initial', '2026-01-01T00:00:00+00:00', NULL)",
            rusqlite::params![policy_doc::POLICY_SCHEMA, digest, rendered],
        )
        .unwrap();
        drop(conn);
        path
    }

    fn run_command(
        path: &Path,
        action: WriteAction,
        body: &str,
        clock: Option<String>,
    ) -> (u16, serde_json::Value, Connection) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        let command = PolicyWriteCommand {
            action,
            body: parse_json(body).unwrap(),
            key: "admin-key".into(),
            admin: "admin-key".into(),
            allow_admin_writes: false,
            clock,
        };
        let result = command.apply(&TestTx(&conn)).unwrap();
        let status = result["status"].as_u64().unwrap() as u16;
        let body: serde_json::Value =
            serde_json::from_str(result["body"].as_str().unwrap()).unwrap();
        conn.execute_batch("COMMIT").unwrap();
        (status, body, conn)
    }

    #[test]
    fn save_and_rollback_follow_cas_pins_and_history() {
        let path = temp_db("save");
        let clock_path = path.with_extension("clock");
        std::fs::write(&clock_path, "1767225600").unwrap();
        let clock = Some(clock_path.to_string_lossy().into_owned());
        let document = r#"{"schema":"brigade.fleet_policy.v1","defaults":{"roles":{"chef":"seat-a"}},"seats":{"seat-a":{"provider":"p","model":"m"}}}"#;
        let body = format!(
            r#"{{"action":"save","document":{document},"expected_version":1,"reason":" first "}}"#
        );
        let (status, payload, conn) = run_command(&path, WriteAction::Save, &body, clock.clone());
        assert_eq!(status, 200, "{payload}");
        assert_eq!(payload["revision"], 2);
        assert_eq!(payload["actor"], "admin");
        assert_eq!(payload["reason"], "first");
        assert_eq!(payload["created_at"], "2026-01-01T00:00:00+00:00");
        assert_eq!(payload["parent_revision"], 1);
        let document_saved = payload["document"].clone();
        assert_eq!(
            document_saved["defaults"]["roles"]["orchestrator"],
            "seat-a"
        );
        assert!(document_saved["defaults"]["roles"].get("chef").is_none());
        let rendered: String = conn
            .query_row(
                "SELECT document FROM fleet_policy_revisions WHERE revision=2",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            rendered,
            policy_doc::canonical_json(&parse_json(&document_saved.to_string()).unwrap())
        );
        drop(conn);
        // Stale expected_version is a 409 revision-conflict.
        let (status, conflict, _) = run_command(&path, WriteAction::Save, &body, clock.clone());
        assert_eq!(status, 409);
        assert_eq!(conflict["error"]["code"], "revision-conflict");
        assert!(
            conflict["error"]["message"]
                .as_str()
                .unwrap()
                .contains("policy_revision_conflict")
        );
        // Save a second revision, then rollback appends a new one.
        let second = r#"{"action":"save","document":{"schema":"brigade.fleet_policy.v1","seats":{"seat-a":{"provider":"p","model":"m2"}}},"expected_version":2,"reason":"second"}"#;
        let (status, payload, _) = run_command(&path, WriteAction::Save, second, clock.clone());
        assert_eq!(status, 200, "{payload}");
        assert_eq!(payload["revision"], 3);
        let rollback = r#"{"action":"rollback","revision":2,"expected_version":3,"reason":"undo"}"#;
        let (status, rolled, _) =
            run_command(&path, WriteAction::Rollback, rollback, clock.clone());
        assert_eq!(status, 200, "{rolled}");
        assert_eq!(rolled["revision"], 4);
        assert_eq!(rolled["parent_revision"], 3);
        assert_eq!(rolled["rolled_back_from"], 3);
        assert_eq!(rolled["restored_revision"], 2);
        assert_eq!(rolled["document"]["seats"]["seat-a"]["model"], "m");
        // A pinned identity change is refused.
        let pinned = r#"{"action":"save","document":{"schema":"brigade.fleet_policy.v1","seats":{"seat-a":{"provider":"p","model":"m","pinned":true}}},"expected_version":4,"reason":"pin"}"#;
        let (status, payload, _) = run_command(&path, WriteAction::Save, pinned, clock.clone());
        assert_eq!(status, 200, "{payload}");
        assert_eq!(payload["revision"], 5);
        let changed = r#"{"action":"save","document":{"schema":"brigade.fleet_policy.v1","seats":{"seat-a":{"provider":"p","model":"m2","pinned":true}}},"expected_version":5,"reason":"change"}"#;
        let (status, refused, _) = run_command(&path, WriteAction::Save, changed, clock.clone());
        assert_eq!(status, 400);
        assert!(
            refused["error"]["message"]
                .as_str()
                .unwrap()
                .contains("pinned-seat-change")
        );
        // Rollback may not remove a pinned seat either.
        let remove = r#"{"action":"rollback","revision":1,"expected_version":5,"reason":"undo"}"#;
        let (status, refused, _) = run_command(&path, WriteAction::Rollback, remove, clock.clone());
        assert_eq!(status, 400);
        assert!(
            refused["error"]["message"]
                .as_str()
                .unwrap()
                .contains("pinned-seat-removed")
        );
        // Unknown revision and bad memory precheck.
        let unknown = r#"{"action":"rollback","revision":99,"expected_version":5,"reason":"x"}"#;
        let (status, payload, _) = run_command(&path, WriteAction::Rollback, unknown, clock);
        assert_eq!(status, 400);
        assert_eq!(
            payload["error"]["message"],
            "fleet policy revision 99 does not exist"
        );
        let memory = r#"{"action":"save","document":{"memory":{"auto_apply":true}}}"#;
        let (status, payload, _) = run_command(&path, WriteAction::Save, memory, None);
        assert_eq!(status, 422);
        assert_eq!(payload["error"]["code"], "invalid-memory-policy");
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(clock_path);
    }

    #[test]
    fn save_sweeps_only_idle_sessions() {
        let path = temp_db("sweep");
        let clock_path = path.with_extension("clock");
        std::fs::write(&clock_path, "1767225600").unwrap();
        {
            let conn = Connection::open(&path).unwrap();
            for (session, stamp) in [
                ("old-session", "2020-01-01T00:00:00+00:00"),
                ("recent-session", "2025-12-31T00:00:00+00:00"),
            ] {
                conn.execute(
                    "INSERT INTO fleet_policy_sessions (session_id, consumer, owner_node, repo_identity, revision, digest, source, loaded_at, refresh_state, updated_at) VALUES (?1, 't3-fleet', 'node-a', 'repo/public', 1, 'sha256:x', 'startup', ?2, 'none', ?2)",
                    rusqlite::params![session, stamp],
                )
                .unwrap();
            }
        }
        let body = r#"{"action":"save","document":{"schema":"brigade.fleet_policy.v1"},"expected_version":1,"reason":"save"}"#;
        let (status, payload, conn) = run_command(
            &path,
            WriteAction::Save,
            body,
            Some(clock_path.to_string_lossy().into_owned()),
        );
        assert_eq!(status, 200, "{payload}");
        let mut stmt = conn
            .prepare("SELECT session_id FROM fleet_policy_sessions ORDER BY session_id")
            .unwrap();
        let rows: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(rows, vec!["recent-session"]);
        drop(stmt);
        drop(conn);
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(clock_path);
    }

    #[test]
    fn verifier_sidecar_refuses_flagged_principals() {
        let path = temp_db("verifier");
        let sidecar = path.with_file_name(VERIFIER_SIDECAR);
        let document = r#"{"schema":"brigade.fleet_policy.v1","memory":{"curation_owner":"hub","evidence_freshness_seconds":60,"tier0_op_classes":["append_evidence"],"reflect_principals":["p","q"]}}"#;
        let body = format!(
            r#"{{"action":"save","document":{document},"expected_version":1,"reason":"memory"}}"#
        );
        // A flagged verifier listed as a reflect principal refuses the save.
        std::fs::write(
            &sidecar,
            r#"{"schema":"brigade.memory-verifiers.v1","verifiers":["p"],"generation":0}"#,
        )
        .unwrap();
        let (status, payload, _) = run_command(&path, WriteAction::Save, &body, None);
        assert_eq!(status, 409, "{payload}");
        assert_eq!(payload["error"]["code"], VERIFIER_LISTED);
        assert!(
            payload["error"]["message"]
                .as_str()
                .unwrap()
                .contains("lists verifier principal(s) p")
        );
        // A generation mismatch is stale.
        std::fs::write(
            &sidecar,
            r#"{"schema":"brigade.memory-verifiers.v1","verifiers":["p"],"generation":1}"#,
        )
        .unwrap();
        let (status, payload, _) = run_command(&path, WriteAction::Save, &body, None);
        assert_eq!(status, 409);
        assert_eq!(payload["error"]["code"], VERIFIER_STALE);
        // Malformed sidecar is unreadable.
        std::fs::write(&sidecar, b"{not json").unwrap();
        let (status, payload, _) = run_command(&path, WriteAction::Save, &body, None);
        assert_eq!(status, 409);
        assert_eq!(payload["error"]["code"], VERIFIER_UNREADABLE);
        let _ = std::fs::remove_file(sidecar);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn parse_body_preserves_integer_lexemes_and_python_number_kinds() {
        let body = crate::policy_write::parse_body(
            br#"{"neg_zero":-0,"big":100000000000000000000,"neg_big":-100000000000000000000,"u64":18446744073709551615,"float":-0.0,"exp":1e20}"#,
        )
        .unwrap();
        assert_eq!(body.get("neg_zero"), Some(&PyValue::Int(0)));
        assert_eq!(
            body.get("big"),
            Some(&PyValue::BigInt("100000000000000000000".into()))
        );
        assert_eq!(
            body.get("neg_big"),
            Some(&PyValue::BigInt("-100000000000000000000".into()))
        );
        assert_eq!(body.get("u64"), Some(&PyValue::UInt(18446744073709551615)));
        assert!(
            matches!(body.get("float"), Some(PyValue::Float(v)) if *v == 0.0 && v.is_sign_negative())
        );
        assert!(matches!(body.get("exp"), Some(PyValue::Float(v)) if *v == 1e20));
        assert_eq!(
            body.to_json(),
            r#"{"neg_zero": 0, "big": 100000000000000000000, "neg_big": -100000000000000000000, "u64": 18446744073709551615, "float": -0.0, "exp": 1e+20}"#
        );
    }
}
