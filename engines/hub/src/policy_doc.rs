//! Pure fleet policy document validation, canonicalization and resolution.
//!
//! `fleet_policy.py` / `fleet_policy_owners.py` / `fleet_policy_pr_rules.py`
//! are the oracle. The native POST `/policy` admin writes share these helpers
//! with `policy_write.rs`; responses are emitted as ordered `PyValue` trees so
//! Python `json.dumps` spacing and `canonical_json` digests match byte for byte.
use crate::policy::PyValue;
use crate::wire::{py_float, py_trim, quote};
use std::collections::{BTreeMap, BTreeSet};

pub const POLICY_SCHEMA: &str = "brigade.fleet_policy.v1";
pub const MAX_RECORDS: usize = 256;
pub const MAX_LIST_ITEMS: usize = 64;
pub const MAX_TEXT: usize = 256;
pub const MAX_DOCUMENT_BYTES: usize = 262144;
pub const MAX_CONCURRENCY: i64 = 256;
pub const MAX_PRIORITY: i64 = 1000;
pub const MAX_TIMEOUT_SECONDS: i64 = 86400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocError(pub String);
impl std::fmt::Display for DocError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
fn doc_err<T>(message: impl Into<String>) -> Result<T, DocError> {
    Err(DocError(message.into()))
}

fn obj(fields: Vec<(String, PyValue)>) -> PyValue {
    PyValue::Object(fields)
}
fn field(name: &str, value: PyValue) -> (String, PyValue) {
    (name.to_string(), value)
}
fn sfield(name: &str, value: &str) -> (String, PyValue) {
    (name.to_string(), PyValue::s(value))
}
fn opt_sfield(name: &str, value: Option<String>) -> (String, PyValue) {
    (name.to_string(), PyValue::opt_str(value))
}
fn get<'a>(object: &'a [(String, PyValue)], key: &str) -> Option<&'a PyValue> {
    object.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}
fn has(object: &[(String, PyValue)], key: &str) -> bool {
    object.iter().any(|(k, _)| k == key)
}
fn as_object(v: &PyValue) -> Option<&[(String, PyValue)]> {
    match v {
        PyValue::Object(fields) => Some(fields),
        _ => None,
    }
}
/// Python's `len(str)` in code points.
pub fn char_len(value: &str) -> usize {
    value.chars().count()
}
/// C0 or DEL (`fleet_policy._text`, `pr_rules._no_control`).
pub fn c0_or_del(value: &str) -> bool {
    value.chars().any(|c| (c as u32) < 32 || c == '\u{7f}')
}
/// C0/C1/DEL (`fleet_hub._contains_controls`).
pub fn c0_or_c1(value: &str) -> bool {
    value
        .chars()
        .any(|c| (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)))
}

/// Python `repr()` for strings in refusal messages.
pub fn py_repr(value: &str) -> String {
    let quote = if value.contains('\'') && !value.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::new();
    out.push(quote);
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c if (c as u32) < 0x7f => out.push(c),
            c if (c as u32) <= 0x9f || c.is_control() => {
                if (c as u32) <= 0xff {
                    out.push_str(&format!("\\x{:02x}", c as u32));
                } else {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                }
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// Python `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
pub fn canonical_json(value: &PyValue) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}
fn write_canonical(value: &PyValue, out: &mut String) {
    match value {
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
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        PyValue::Object(fields) => {
            let mut sorted: Vec<&(String, PyValue)> = fields.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            out.push('{');
            for (i, (key, item)) in sorted.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&quote(key));
                out.push(':');
                write_canonical(item, out);
            }
            out.push('}');
        }
    }
}

/// Python equality over parsed JSON values: mappings ignore key order, lists keep it,
/// and JSON numbers compare across integer/float representations.
pub fn py_eq(a: &PyValue, b: &PyValue) -> bool {
    match (a, b) {
        (PyValue::Null, PyValue::Null) => true,
        (PyValue::Bool(x), PyValue::Bool(y)) => x == y,
        (PyValue::Str(x), PyValue::Str(y)) => x == y,
        (PyValue::Int(x), PyValue::Int(y)) => x == y,
        (PyValue::UInt(x), PyValue::UInt(y)) => x == y,
        (PyValue::Int(x), PyValue::UInt(y)) => *x >= 0 && (*x as u128) == u128::from(*y),
        (PyValue::UInt(x), PyValue::Int(y)) => *y >= 0 && u128::from(*x) == (*y as u128),
        (PyValue::BigInt(x), PyValue::BigInt(y)) => x == y,
        (PyValue::BigInt(x), PyValue::Int(y)) => *x == y.to_string(),
        (PyValue::Int(x), PyValue::BigInt(y)) => x.to_string() == *y,
        (PyValue::BigInt(x), PyValue::UInt(y)) => *x == y.to_string(),
        (PyValue::UInt(x), PyValue::BigInt(y)) => x.to_string() == *y,
        (PyValue::BigInt(x), PyValue::Float(y)) => x.parse::<f64>().is_ok_and(|v| v == *y),
        (PyValue::Float(x), PyValue::BigInt(y)) => y.parse::<f64>().is_ok_and(|v| *x == v),
        (PyValue::Float(x), PyValue::Float(y)) => x == y,
        (PyValue::Int(x), PyValue::Float(y)) => (*x as f64) == *y,
        (PyValue::Float(x), PyValue::Int(y)) => *x == (*y as f64),
        (PyValue::UInt(x), PyValue::Float(y)) => (*x as f64) == *y,
        (PyValue::Float(x), PyValue::UInt(y)) => *x == (*y as f64),
        (PyValue::Bool(x), PyValue::Int(y)) => i64::from(*x) == *y,
        (PyValue::Int(x), PyValue::Bool(y)) => *x == i64::from(*y),
        (PyValue::Bool(x), PyValue::UInt(y)) => u64::from(*x) == *y,
        (PyValue::UInt(x), PyValue::Bool(y)) => *x == u64::from(*y),
        (PyValue::Bool(x), PyValue::Float(y)) => {
            if *x {
                1.0 == *y
            } else {
                0.0 == *y
            }
        }
        (PyValue::Float(x), PyValue::Bool(y)) => {
            if *y {
                *x == 1.0
            } else {
                *x == 0.0
            }
        }
        (PyValue::Array(x), PyValue::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(a, b)| py_eq(a, b))
        }
        (PyValue::Object(x), PyValue::Object(y)) => {
            x.len() == y.len()
                && x.iter().all(|(k, vx)| {
                    y.iter()
                        .find(|(ky, _)| ky == k)
                        .is_some_and(|(_, vy)| py_eq(vx, vy))
                })
        }
        _ => false,
    }
}

fn truthy(raw: &PyValue) -> bool {
    raw.truthy()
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
fn int_py(value: i128) -> PyValue {
    if let Ok(v) = i64::try_from(value) {
        PyValue::Int(v)
    } else if let Ok(v) = u64::try_from(value) {
        PyValue::UInt(v)
    } else {
        PyValue::Int(value as i64)
    }
}

fn mapping<'a>(raw: &'a PyValue, where_: &str) -> Result<&'a [(String, PyValue)], DocError> {
    as_object(raw).ok_or_else(|| DocError(format!("fleet policy {where_} must be a JSON object")))
}
fn reject_unknown(
    raw: &[(String, PyValue)],
    allowed: &[&str],
    where_: &str,
) -> Result<(), DocError> {
    let mut unknown: Vec<&str> = raw
        .iter()
        .map(|(k, _)| k.as_str())
        .filter(|k| !allowed.contains(k))
        .collect();
    unknown.sort_unstable();
    if !unknown.is_empty() {
        return doc_err(format!("unknown {where_} field(s): {}", unknown.join(", ")));
    }
    Ok(())
}
fn text(raw: Option<&PyValue>, where_: &str, optional: bool) -> Result<Option<String>, DocError> {
    let Some(raw) = raw else {
        if optional {
            return Ok(None);
        }
        return doc_err(format!("fleet policy {where_} is required"));
    };
    if matches!(raw, PyValue::Null) {
        if optional {
            return Ok(None);
        }
        return doc_err(format!("fleet policy {where_} is required"));
    }
    let Some(value) = raw.as_str() else {
        return doc_err(format!("fleet policy {where_} must be a string"));
    };
    if char_len(value) > MAX_TEXT {
        return doc_err(format!(
            "fleet policy {where_} must be at most {MAX_TEXT} characters"
        ));
    }
    if c0_or_del(value) {
        return doc_err(format!(
            "fleet policy {where_} must not contain control characters"
        ));
    }
    Ok(Some(value.to_string()))
}
fn name(raw: Option<&PyValue>, where_: &str, optional: bool) -> Result<Option<String>, DocError> {
    let Some(value) = text(raw, where_, optional)? else {
        return Ok(None);
    };
    if !valid_name(&value) {
        return doc_err(format!(
            "fleet policy {where_} must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,127}}$"
        ));
    }
    Ok(Some(value))
}
fn required_name(raw: Option<&PyValue>, where_: &str) -> Result<String, DocError> {
    Ok(name(raw, where_, false)?.expect("required name"))
}
fn valid_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
fn valid_identity(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'@' | b':' | b'-'))
}
fn identity(raw: Option<&PyValue>, where_: &str) -> Result<String, DocError> {
    let value = text(raw, where_, false)?.expect("required identity");
    if !valid_identity(&value) {
        return doc_err(format!(
            "fleet policy {where_} must match ^[A-Za-z0-9][A-Za-z0-9._/@:-]{{0,255}}$"
        ));
    }
    Ok(value)
}
fn t3_environment_id(raw: Option<&PyValue>, where_: &str) -> Result<String, DocError> {
    let value = text(raw, where_, false)?.expect("required t3 environment id");
    let bytes = value.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 128
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
        return doc_err(format!(
            "fleet policy {where_} must match ^[A-Za-z0-9][A-Za-z0-9-]{{0,127}}$"
        ));
    }
    Ok(value)
}
fn bool_value(raw: Option<&PyValue>, where_: &str, default: bool) -> Result<bool, DocError> {
    match raw {
        None | Some(PyValue::Null) => Ok(default),
        Some(PyValue::Bool(value)) => Ok(*value),
        Some(_) => doc_err(format!("fleet policy {where_} must be a boolean")),
    }
}
fn int_bound(
    raw: Option<&PyValue>,
    where_: &str,
    default: Option<i64>,
    low: i64,
    high: i64,
) -> Result<Option<i64>, DocError> {
    let Some(raw) = raw else {
        return Ok(default);
    };
    if matches!(raw, PyValue::Null) {
        return Ok(default);
    }
    if !is_int(raw) {
        return doc_err(format!("fleet policy {where_} must be an integer"));
    }
    let Some(value) = int_value(raw) else {
        return doc_err(format!(
            "fleet policy {where_} must be an integer in {low}..{high}"
        ));
    };
    if !(i128::from(low)..=i128::from(high)).contains(&value) {
        return doc_err(format!(
            "fleet policy {where_} must be an integer in {low}..{high}"
        ));
    }
    Ok(Some(value as i64))
}
fn name_list(raw: Option<&PyValue>, where_: &str) -> Result<Vec<String>, DocError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if matches!(raw, PyValue::Null) {
        return Ok(Vec::new());
    }
    let Some(items) = raw.as_array() else {
        return doc_err(format!("fleet policy {where_} must be a list"));
    };
    if items.len() > MAX_LIST_ITEMS {
        return doc_err(format!(
            "fleet policy {where_} must hold at most {MAX_LIST_ITEMS} items"
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        out.push(required_name(Some(item), &format!("{where_}[{index}]"))?);
    }
    Ok(out)
}
fn enum_value(
    raw: Option<&PyValue>,
    where_: &str,
    allowed: &[&str],
    default: &str,
) -> Result<String, DocError> {
    let Some(raw) = raw else {
        return Ok(default.to_string());
    };
    if matches!(raw, PyValue::Null) {
        return Ok(default.to_string());
    }
    let value = text(Some(raw), where_, false)?.expect("required enum");
    if !allowed.contains(&value.as_str()) {
        return doc_err(format!(
            "fleet policy {where_} must be one of: {}",
            allowed.join(", ")
        ));
    }
    Ok(value)
}
fn records(raw: &PyValue, where_: &str) -> Result<Vec<(String, PyValue)>, DocError> {
    let body = mapping(raw, where_)?;
    if body.len() > MAX_RECORDS {
        return doc_err(format!(
            "fleet policy '{where_}' must hold at most {MAX_RECORDS} records"
        ));
    }
    Ok(body.to_vec())
}
fn records_or_empty(
    raw: Option<&PyValue>,
    where_: &str,
) -> Result<Vec<(String, PyValue)>, DocError> {
    match raw {
        Some(value) if truthy(value) => records(value, where_),
        _ => Ok(Vec::new()),
    }
}
fn names_py(values: &[String]) -> PyValue {
    PyValue::Array(values.iter().map(|value| PyValue::s(value)).collect())
}

// --- Settings ---------------------------------------------------------------

fn settings_leaf(value: &PyValue, kind: &str, where_: &str) -> Result<PyValue, DocError> {
    if matches!(value, PyValue::Null) {
        return Ok(PyValue::Null);
    }
    match kind {
        "bool" => Ok(PyValue::Bool(bool_value(Some(value), where_, false)?)),
        "concurrency" => Ok(int_bound(Some(value), where_, None, 0, MAX_CONCURRENCY)?
            .map_or(PyValue::Null, PyValue::Int)),
        "timeout" => Ok(
            int_bound(Some(value), where_, None, 1, MAX_TIMEOUT_SECONDS)?
                .map_or(PyValue::Null, PyValue::Int),
        ),
        _ => {
            let Some(raw) = value.as_str() else {
                return doc_err(format!(
                    "fleet policy settings leaf {where_} must be a string or null"
                ));
            };
            if kind == "name" {
                let parsed = name(Some(value), &format!("settings leaf {where_}"), false)?
                    .expect("required name");
                let _ = raw;
                Ok(PyValue::Str(parsed))
            } else {
                let parsed =
                    text(Some(value), &format!("settings leaf {where_}"), true)?.expect("text");
                Ok(PyValue::Str(parsed))
            }
        }
    }
}

fn fixed_section_keys(section: &str) -> Option<&'static [(&'static str, &'static str)]> {
    match section {
        "data" => Some(&[
            ("allow_training", "bool"),
            ("retention", "text"),
            ("allow_free", "bool"),
        ]),
        "execution" => Some(&[
            ("machine", "name"),
            ("concurrency", "concurrency"),
            ("timeout_seconds", "timeout"),
        ]),
        _ => None,
    }
}

/// `fleet_policy.parse_settings` / `parse_memory.retrieval_eval` validator.
pub fn parse_settings(raw: &PyValue, where_: &str) -> Result<PyValue, DocError> {
    let tree = mapping(raw, where_)?;
    let mut unknown: Vec<&str> = tree
        .iter()
        .map(|(k, _)| k.as_str())
        .filter(|k| !matches!(*k, "roles" | "data" | "execution"))
        .collect();
    unknown.sort_unstable();
    if !unknown.is_empty() {
        return doc_err(format!(
            "unknown settings section(s) in {where_}: {}",
            unknown.join(", ")
        ));
    }
    let mut sections: Vec<(&str, &PyValue)> = tree.iter().map(|(k, v)| (k.as_str(), v)).collect();
    sections.sort_by(|a, b| a.0.cmp(b.0));
    let mut out = Vec::with_capacity(sections.len());
    for (section, body_raw) in sections {
        let body = mapping(body_raw, &format!("{where_}.{section}"))?;
        if let Some(allowed) = fixed_section_keys(section) {
            let mut extra: Vec<&str> = body
                .iter()
                .map(|(k, _)| k.as_str())
                .filter(|k| !allowed.iter().any(|(name, _)| name == k))
                .collect();
            extra.sort_unstable();
            if !extra.is_empty() {
                return doc_err(format!(
                    "unknown settings key(s) in {where_}.{section}: {}",
                    extra.join(", ")
                ));
            }
            let mut keyed: Vec<(&str, &PyValue)> =
                body.iter().map(|(k, v)| (k.as_str(), v)).collect();
            keyed.sort_by(|a, b| a.0.cmp(b.0));
            let mut parsed = Vec::with_capacity(keyed.len());
            for (key, value) in keyed {
                let kind = allowed
                    .iter()
                    .find(|(name, _)| *name == key)
                    .map(|(_, kind)| *kind)
                    .expect("allowed key");
                parsed.push((
                    key.to_string(),
                    settings_leaf(value, kind, &format!("{where_}.{section}.{key}"))?,
                ));
            }
            out.push((section.to_string(), obj(parsed)));
            continue;
        }
        let mut body_keys: Vec<(&str, &PyValue)> =
            body.iter().map(|(k, v)| (k.as_str(), v)).collect();
        body_keys.sort_by(|a, b| a.0.cmp(b.0));
        let mut parsed = Vec::with_capacity(body_keys.len());
        for (key, value) in body_keys {
            let role = required_name(
                Some(&PyValue::Str(key.to_string())),
                &format!("{where_}.{section} key '{key}'"),
            )?;
            parsed.push((
                role.clone(),
                settings_leaf(value, "name", &format!("{where_}.{section}.{role}"))?,
            ));
        }
        out.push((section.to_string(), obj(parsed)));
    }
    Ok(obj(out))
}

// --- Bindings ---------------------------------------------------------------

fn empty_bindings() -> Vec<(String, PyValue)> {
    vec![
        field(
            "brigade",
            obj(vec![
                field("cli", PyValue::Null),
                field("model", PyValue::Null),
            ]),
        ),
        field(
            "t3_fleet",
            obj(vec![
                field("instance_id", PyValue::Null),
                field("service_tier", PyValue::Null),
            ]),
        ),
        field(
            "native",
            obj(vec![
                field("instance_id", PyValue::Null),
                field("model", PyValue::Null),
            ]),
        ),
    ]
}

fn binding_fields(group: &str) -> Option<&'static [(&'static str, &'static str)]> {
    match group {
        "brigade" => Some(&[("cli", "text"), ("model", "identity")]),
        "t3_fleet" => Some(&[("instance_id", "identity"), ("service_tier", "name")]),
        "native" => Some(&[("instance_id", "identity"), ("model", "identity")]),
        _ => None,
    }
}

pub fn parse_bindings(
    raw: Option<&PyValue>,
    where_: &str,
    sparse: bool,
) -> Result<PyValue, DocError> {
    let Some(raw) = raw else {
        if sparse {
            return Ok(obj(Vec::new()));
        }
        return Ok(obj(empty_bindings()));
    };
    if matches!(raw, PyValue::Null) {
        if sparse {
            return Ok(obj(Vec::new()));
        }
        return Ok(obj(empty_bindings()));
    }
    let body = mapping(raw, where_)?;
    reject_unknown(body, &["brigade", "t3_fleet", "native"], where_)?;
    let mut parsed: Vec<(String, PyValue)> = if sparse { Vec::new() } else { empty_bindings() };
    let mut groups: Vec<(&str, &PyValue)> = body.iter().map(|(k, v)| (k.as_str(), v)).collect();
    groups.sort_by(|a, b| a.0.cmp(b.0));
    for (group, group_raw) in groups {
        let group_where = format!("{where_}.{group}");
        let group_body = mapping(group_raw, &group_where)?;
        let fields = binding_fields(group).expect("known binding group");
        reject_unknown(
            group_body,
            &fields.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
            &group_where,
        )?;
        let mut keyed: Vec<(&str, &PyValue)> =
            group_body.iter().map(|(k, v)| (k.as_str(), v)).collect();
        keyed.sort_by(|a, b| a.0.cmp(b.0));
        let target = if let Some((_, existing)) = parsed.iter_mut().find(|(k, _)| k == group) {
            existing
        } else {
            parsed.push((group.to_string(), obj(Vec::new())));
            &mut parsed.last_mut().expect("pushed").1
        };
        let target_fields = match target {
            PyValue::Object(fields) => fields,
            _ => unreachable!(),
        };
        for (key, value) in keyed {
            let kind = fields
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, kind)| *kind)
                .expect("binding field");
            let leaf = format!("{where_}.{group}.{key}");
            let parsed_value = if matches!(value, PyValue::Null) {
                PyValue::Null
            } else {
                match kind {
                    "identity" => PyValue::Str(identity(Some(value), &leaf)?),
                    "name" => PyValue::opt_str(name(Some(value), &leaf, true)?),
                    _ => PyValue::Str(text(Some(value), &leaf, true)?.expect("text value")),
                }
            };
            if let Some((_, slot)) = target_fields.iter_mut().find(|(k, _)| k == key) {
                *slot = parsed_value;
            } else {
                target_fields.push((key.to_string(), parsed_value));
            }
        }
    }
    Ok(obj(parsed))
}

// --- Memory document section ------------------------------------------------

pub fn parse_memory(raw: &PyValue) -> Result<PyValue, DocError> {
    let body = mapping(raw, "memory")?;
    reject_unknown(
        body,
        &[
            "auto_apply",
            "tier0_op_classes",
            "reflect_principals",
            "curation_owner",
            "evidence_freshness_seconds",
            "retrieval_eval",
            "rollback_watch_seconds",
        ],
        "memory",
    )?;
    if let Some(value) = get(body, "auto_apply") {
        if !matches!(value, PyValue::Bool(_)) {
            return doc_err("fleet policy memory.auto_apply must be a boolean");
        }
    }
    let auto_apply = matches!(get(body, "auto_apply"), Some(PyValue::Bool(true)));
    let mut parsed: Vec<(String, PyValue)> = vec![field("auto_apply", PyValue::Bool(auto_apply))];
    if has(body, "rollback_watch_seconds") {
        let value = get(body, "rollback_watch_seconds").expect("present");
        let Some(v) = int_value(value).filter(|_| is_int(value)) else {
            return doc_err("fleet policy memory.rollback_watch_seconds must be 1 through 604800");
        };
        if !(1..=604800).contains(&v) {
            return doc_err("fleet policy memory.rollback_watch_seconds must be 1 through 604800");
        }
        parsed.push(field("rollback_watch_seconds", int_py(v)));
    }
    if has(body, "curation_owner") {
        let value = get(body, "curation_owner").expect("present");
        let Some(owner) = value.as_str() else {
            return doc_err(
                "fleet policy memory.curation_owner must be hub, external or handoff-only",
            );
        };
        if !matches!(owner, "hub" | "external" | "handoff-only") {
            return doc_err(
                "fleet policy memory.curation_owner must be hub, external or handoff-only",
            );
        }
        parsed.push(sfield("curation_owner", owner));
    }
    if has(body, "evidence_freshness_seconds") {
        let value = get(body, "evidence_freshness_seconds").expect("present");
        let Some(v) = int_value(value).filter(|_| is_int(value)) else {
            return doc_err(
                "fleet policy memory.evidence_freshness_seconds must be 1 through 31536000",
            );
        };
        if !(1..=31536000).contains(&v) {
            return doc_err(
                "fleet policy memory.evidence_freshness_seconds must be 1 through 31536000",
            );
        }
        parsed.push(field("evidence_freshness_seconds", int_py(v)));
    }
    if has(body, "retrieval_eval") {
        let value = get(body, "retrieval_eval").expect("present");
        let evaluation = mapping(value, "memory.retrieval_eval")?;
        reject_unknown(evaluation, &["fixture_digest"], "memory.retrieval_eval")?;
        if let Some(digest) = get(evaluation, "fixture_digest") {
            let valid = digest.as_str().is_some_and(|s| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            });
            if !valid {
                return doc_err(
                    "fleet policy memory.retrieval_eval.fixture_digest must be lowercase SHA-256 hex",
                );
            }
        }
        parsed.push((
            "retrieval_eval".to_string(),
            PyValue::Object(evaluation.to_vec()),
        ));
    }
    let mut tier0: Vec<String> = Vec::new();
    let mut reflect: Vec<String> = Vec::new();
    for field_name in ["tier0_op_classes", "reflect_principals"] {
        let items: &[PyValue] = match get(body, field_name) {
            Some(value) => match value.as_array() {
                Some(items) => items,
                None => {
                    return doc_err(format!(
                        "fleet policy memory.{field_name} must be a bounded list"
                    ));
                }
            },
            None => &[],
        };
        if items.len() > MAX_LIST_ITEMS {
            return doc_err(format!(
                "fleet policy memory.{field_name} must be a bounded list"
            ));
        }
        let mut parsed_items = Vec::with_capacity(items.len());
        for item in items {
            parsed_items.push(identity(Some(item), &format!("memory.{field_name}"))?);
        }
        if field_name == "tier0_op_classes" {
            if parsed_items
                .iter()
                .any(|item| !matches!(item.as_str(), "append_evidence" | "merge_exact_duplicates"))
            {
                return doc_err(
                    "fleet policy memory.tier0_op_classes contains an unsupported op class",
                );
            }
            let unique: BTreeSet<String> = parsed_items.into_iter().collect();
            tier0 = unique.into_iter().collect();
        } else {
            let unique: BTreeSet<String> = parsed_items.into_iter().collect();
            reflect = unique.into_iter().collect();
        }
    }
    let has_freshness = parsed
        .iter()
        .any(|(k, _)| k == "evidence_freshness_seconds");
    let curation_hub = parsed
        .iter()
        .find(|(k, _)| k == "curation_owner")
        .is_some_and(|(_, v)| v.as_str() == Some("hub"));
    if auto_apply && (!curation_hub || !has_freshness || tier0.is_empty() || reflect.is_empty()) {
        return doc_err(
            "fleet policy memory.auto_apply requires hub ownership, evidence freshness and both allowlists",
        );
    }
    parsed.push(field("tier0_op_classes", names_py(&tier0)));
    parsed.push(field("reflect_principals", names_py(&reflect)));
    Ok(obj(parsed))
}

// --- Owners -----------------------------------------------------------------

const OWNER_FIELDS: [&str; 7] = [
    "label", "summary", "owns", "never", "intake", "contact", "match",
];
const MATCH_LIST_KEYS: [&str; 7] = [
    "nodes",
    "harnesses",
    "conductors",
    "session_harnesses",
    "adapters",
    "principals",
    "findings",
];

fn owner_text_list(raw: Option<&PyValue>, where_: &str) -> Result<Vec<String>, DocError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if matches!(raw, PyValue::Null) {
        return Ok(Vec::new());
    }
    let Some(items) = raw.as_array() else {
        return doc_err(format!("fleet policy {where_} must be a list"));
    };
    if items.len() > MAX_LIST_ITEMS {
        return doc_err(format!(
            "fleet policy {where_} must hold at most {MAX_LIST_ITEMS} items"
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let text_value = text(Some(item), &format!("{where_}[{index}]"), false)?
            .expect("required owner list item");
        if text_value.is_empty() {
            return doc_err(format!("fleet policy {where_}[{index}] must not be empty"));
        }
        out.push(text_value);
    }
    Ok(out)
}

fn parse_owner_match(raw: Option<&PyValue>, where_: &str) -> Result<PyValue, DocError> {
    let empty = PyValue::Object(Vec::new());
    let body_value = match raw {
        None => &empty,
        Some(PyValue::Null) => &empty,
        Some(value) => value,
    };
    let body = mapping(body_value, where_)?;
    let mut allowed: Vec<&str> = MATCH_LIST_KEYS.to_vec();
    allowed.push("grokbot_jobs");
    reject_unknown(body, &allowed, where_)?;
    let mut parsed = Vec::new();
    for key in MATCH_LIST_KEYS {
        if key == "findings" && !has(body, key) {
            continue;
        }
        let items = name_list(get(body, key), &format!("{where_} field '{key}'"))?;
        if key == "findings" {
            let mapped: BTreeSet<String> = items
                .into_iter()
                .map(|kind| {
                    if kind == "pr" {
                        "pull-request".to_string()
                    } else {
                        kind
                    }
                })
                .collect();
            parsed.push(field(
                "findings",
                names_py(&mapped.into_iter().collect::<Vec<_>>()),
            ));
        } else {
            parsed.push(field(key, names_py(&items)));
        }
    }
    parsed.push(field(
        "grokbot_jobs",
        PyValue::Bool(bool_value(
            get(body, "grokbot_jobs"),
            &format!("{where_} field 'grokbot_jobs'"),
            false,
        )?),
    ));
    Ok(obj(parsed))
}

fn parse_owner(raw: &PyValue, name_: &str) -> Result<PyValue, DocError> {
    let where_ = format!("owner '{name_}'");
    let body = mapping(raw, &where_)?;
    reject_unknown(body, &OWNER_FIELDS, &where_)?;
    let label = text(
        get(body, "label"),
        &format!("{where_} field 'label'"),
        false,
    )?
    .expect("required label");
    if label.is_empty() {
        return doc_err(format!(
            "fleet policy {where_} field 'label' must not be empty"
        ));
    }
    let summary = text(
        get(body, "summary"),
        &format!("{where_} field 'summary'"),
        true,
    )?;
    let contact = match get(body, "contact") {
        None | Some(PyValue::Null) => PyValue::Null,
        Some(value) => PyValue::Str(identity(Some(value), &format!("{where_} field 'contact'"))?),
    };
    Ok(obj(vec![
        sfield("label", &label),
        opt_sfield("summary", summary.filter(|s| !s.is_empty())),
        field(
            "owns",
            names_py(&owner_text_list(
                get(body, "owns"),
                &format!("{where_} field 'owns'"),
            )?),
        ),
        field(
            "never",
            names_py(&owner_text_list(
                get(body, "never"),
                &format!("{where_} field 'never'"),
            )?),
        ),
        field(
            "intake",
            names_py(&owner_text_list(
                get(body, "intake"),
                &format!("{where_} field 'intake'"),
            )?),
        ),
        field("contact", contact),
        field(
            "match",
            parse_owner_match(get(body, "match"), &format!("{where_} match"))?,
        ),
    ]))
}

fn parse_owners(raw: Option<&PyValue>) -> Result<Vec<(String, PyValue)>, DocError> {
    let empty = PyValue::Object(Vec::new());
    let records = records(
        match raw {
            None | Some(PyValue::Null) => &empty,
            Some(value) => value,
        },
        "owners",
    )?;
    let mut names: Vec<&(String, PyValue)> = records.iter().collect();
    names.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = Vec::with_capacity(names.len());
    for (name_, raw) in names {
        let key = required_name(Some(&PyValue::Str(name_.clone())), "owner name")?;
        out.push((key, parse_owner(raw, name_)?));
    }
    Ok(out)
}

// --- PR rules ---------------------------------------------------------------

const PR_MAX_RULES: usize = 50;
const PR_MAX_TITLE: usize = 120;
const PR_MAX_WHY: usize = 300;
const PR_MAX_NOTE: usize = 200;
const PR_MAX_THEN: usize = 10;
const PR_MAX_PATHS: usize = 20;
const PR_MAX_PATH: usize = 120;
const PR_MAX_REPOS: usize = 20;
const PR_MAX_LIMIT_COUNT: i64 = 100;
const PR_REVIEWERS: [&str; 3] = ["coderabbit", "greptile", "codex"];
const PR_CONDITIONS: [&str; 5] = [
    "docs_only",
    "review_quota_exhausted",
    "label_present",
    "repository",
    "always",
];
const PR_ACTIONS: [&str; 7] = [
    "skip_label",
    "require_label",
    "skip_ci",
    "use_reviewer",
    "limit_reviewer",
    "no_paid_credits",
    "note",
];

fn pr_valid_slug(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
}
fn pr_valid_label(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}
fn pr_valid_repo(value: &str) -> bool {
    let Some((owner, name)) = value.split_once('/') else {
        return false;
    };
    if owner.is_empty() || owner.len() > 100 || name.is_empty() || name.len() > 100 {
        return false;
    }
    let owner_ok = owner.as_bytes()[0].is_ascii_alphanumeric()
        && owner
            .as_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    let name_ok = name
        .as_bytes()
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    owner_ok && name_ok
}
fn pr_valid_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=PR_MAX_PATH).contains(&bytes.len())
        && bytes.iter().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'*' | b'?' | b'-')
        })
}

fn pr_string(
    raw: Option<&PyValue>,
    where_: &str,
    limit: usize,
    optional: bool,
) -> Result<Option<String>, DocError> {
    let Some(raw) = raw else {
        if optional {
            return Ok(None);
        }
        return doc_err(format!("fleet policy {where_} is required"));
    };
    if matches!(raw, PyValue::Null) {
        if optional {
            return Ok(None);
        }
        return doc_err(format!("fleet policy {where_} is required"));
    }
    let Some(value) = raw.as_str() else {
        return doc_err(format!("fleet policy {where_} must be a string"));
    };
    if char_len(value) > limit {
        return doc_err(format!(
            "fleet policy {where_} must be at most {limit} characters"
        ));
    }
    if c0_or_del(value) {
        return doc_err(format!(
            "fleet policy {where_} must not contain control characters"
        ));
    }
    Ok(Some(value.to_string()))
}

fn pr_repos(raw: Option<&PyValue>, where_: &str, required: bool) -> Result<Vec<String>, DocError> {
    let Some(raw) = raw else {
        if required {
            return doc_err(format!("fleet policy {where_} is required"));
        }
        return Ok(Vec::new());
    };
    if matches!(raw, PyValue::Null) {
        if required {
            return doc_err(format!("fleet policy {where_} is required"));
        }
        return Ok(Vec::new());
    }
    let Some(items) = raw.as_array() else {
        return doc_err(format!("fleet policy {where_} must be a list"));
    };
    if required && items.is_empty() {
        return doc_err(format!(
            "fleet policy {where_} must hold at least one repository"
        ));
    }
    if items.len() > PR_MAX_REPOS {
        return doc_err(format!(
            "fleet policy {where_} must hold at most {PR_MAX_REPOS} repositories"
        ));
    }
    let mut out: Vec<String> = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let Some(value) = item.as_str().filter(|value| pr_valid_repo(value)) else {
            return doc_err(format!(
                "fleet policy {where_}[{index}] must be an owner/name repository"
            ));
        };
        if out.iter().any(|existing| existing == value) {
            return doc_err(format!(
                "fleet policy {where_}[{index}] repeats repository {}",
                py_repr(value)
            ));
        }
        out.push(value.to_string());
    }
    Ok(out)
}

fn pr_reviewer(raw: Option<&PyValue>, where_: &str) -> Result<String, DocError> {
    let value = raw.and_then(PyValue::as_str);
    match value {
        Some(reviewer) if PR_REVIEWERS.contains(&reviewer) => Ok(reviewer.to_string()),
        _ => doc_err(format!(
            "fleet policy {where_} must be one of: {}",
            PR_REVIEWERS.join(", ")
        )),
    }
}

fn pr_label(raw: Option<&PyValue>, where_: &str) -> Result<String, DocError> {
    match raw.and_then(PyValue::as_str) {
        Some(label) if pr_valid_label(label) => Ok(label.to_string()),
        _ => doc_err(format!(
            "fleet policy {where_} must match ^[A-Za-z0-9][A-Za-z0-9._:/-]{{0,63}}$"
        )),
    }
}

fn pr_action(raw: &PyValue, where_: &str) -> Result<String, DocError> {
    let Some(raw) = raw.as_str() else {
        return doc_err(format!("fleet policy {where_} must be a string"));
    };
    if c0_or_del(raw) {
        return doc_err(format!(
            "fleet policy {where_} must not contain control characters"
        ));
    }
    let (kind, separator, argument) = match raw.split_once(':') {
        Some((k, a)) => (k, true, a),
        None => (raw, false, ""),
    };
    if !PR_ACTIONS.contains(&kind) {
        return doc_err(format!(
            "fleet policy {where_} has unknown action {}; use one of: {}",
            py_repr(kind),
            PR_ACTIONS.join(", ")
        ));
    }
    if kind == "skip_ci" {
        if separator {
            return doc_err(format!("fleet policy {where_} skip_ci takes no argument"));
        }
        return Ok(kind.to_string());
    }
    if !separator {
        return doc_err(format!("fleet policy {where_} {kind} needs an argument"));
    }
    if kind == "skip_label" || kind == "require_label" {
        let label = pr_label(Some(&PyValue::Str(argument.to_string())), where_)?;
        return Ok(format!("{kind}:{label}"));
    }
    if kind == "use_reviewer" || kind == "no_paid_credits" {
        let reviewer = pr_reviewer(Some(&PyValue::Str(argument.to_string())), where_)?;
        return Ok(format!("{kind}:{reviewer}"));
    }
    if kind == "limit_reviewer" {
        let (reviewer, rate) = match argument.split_once(':') {
            Some((r, n)) => (r, n),
            None => (argument, ""),
        };
        let valid_rate = {
            let Some(rest) = rate
                .strip_suffix("_per_day")
                .or_else(|| rate.strip_suffix("_per_week"))
            else {
                return doc_err(format!(
                    "fleet policy {where_} limit_reviewer needs <reviewer>:<n>_per_<day|week> with n from 1 to 100"
                ));
            };
            !rest.is_empty()
                && rest.len() <= 3
                && rest.as_bytes()[0] != b'0'
                && rest.bytes().all(|b| b.is_ascii_digit())
                && rest.parse::<i64>().is_ok_and(|n| n <= PR_MAX_LIMIT_COUNT)
        };
        if !valid_rate {
            return doc_err(format!(
                "fleet policy {where_} limit_reviewer needs <reviewer>:<n>_per_<day|week> with n from 1 to 100"
            ));
        }
        let _ = reviewer;
        let reviewer = pr_reviewer(Some(&PyValue::Str(reviewer.to_string())), where_)?;
        return Ok(format!("limit_reviewer:{reviewer}:{rate}"));
    }
    // note
    let text_value = pr_string(
        Some(&PyValue::Str(argument.to_string())),
        where_,
        PR_MAX_NOTE,
        false,
    )?
    .expect("note text");
    if py_trim(&text_value).is_empty() {
        return doc_err(format!("fleet policy {where_} note must not be empty"));
    }
    Ok(format!("note:{text_value}"))
}

fn pr_when(raw: Option<&PyValue>, where_: &str) -> Result<PyValue, DocError> {
    let Some(raw) = raw else {
        return doc_err(format!("fleet policy {where_} must be a JSON object"));
    };
    let body = mapping(raw, where_)?;
    let condition_raw = get(body, "condition");
    let condition = condition_raw.and_then(PyValue::as_str).unwrap_or("");
    if !PR_CONDITIONS.contains(&condition) {
        return doc_err(format!(
            "fleet policy {where_} field 'condition' must be one of: {}",
            PR_CONDITIONS.join(", ")
        ));
    }
    let mut allowed: Vec<&str> = vec!["condition"];
    match condition {
        "docs_only" => allowed.push("paths"),
        "review_quota_exhausted" => allowed.push("reviewer"),
        "label_present" => allowed.push("label"),
        "repository" => allowed.push("repos"),
        _ => {}
    }
    reject_unknown(body, &allowed, &format!("{where_} ({condition})"))?;
    let mut parsed = vec![sfield("condition", condition)];
    match condition {
        "docs_only" => {
            let paths_value = get(body, "paths");
            let paths = match paths_value {
                None | Some(PyValue::Null) => vec!["docs/**".to_string(), "*.md".to_string()],
                Some(value) => {
                    let Some(items) = value.as_array() else {
                        return doc_err(format!(
                            "fleet policy {where_} field 'paths' must be a non-empty list"
                        ));
                    };
                    if items.is_empty() {
                        return doc_err(format!(
                            "fleet policy {where_} field 'paths' must be a non-empty list"
                        ));
                    }
                    if items.len() > PR_MAX_PATHS {
                        return doc_err(format!(
                            "fleet policy {where_} field 'paths' must hold at most {PR_MAX_PATHS} patterns"
                        ));
                    }
                    let mut out: Vec<String> = Vec::with_capacity(items.len());
                    for (index, item) in items.iter().enumerate() {
                        let Some(path) = item.as_str().filter(|p| pr_valid_path(p)) else {
                            return doc_err(format!(
                                "fleet policy {where_} field 'paths'[{index}] must match ^[A-Za-z0-9._/*?-]{{1,{PR_MAX_PATH}}}$"
                            ));
                        };
                        out.push(path.to_string());
                    }
                    let unique: BTreeSet<&String> = out.iter().collect();
                    if unique.len() != out.len() {
                        return doc_err(format!(
                            "fleet policy {where_} field 'paths' must not repeat a pattern"
                        ));
                    }
                    out
                }
            };
            parsed.push(field("paths", names_py(&paths)));
        }
        "review_quota_exhausted" => parsed.push(sfield(
            "reviewer",
            &pr_reviewer(get(body, "reviewer"), &format!("{where_} field 'reviewer'"))?,
        )),
        "label_present" => parsed.push(sfield(
            "label",
            &pr_label(get(body, "label"), &format!("{where_} field 'label'"))?,
        )),
        "repository" => parsed.push(field(
            "repos",
            names_py(&pr_repos(
                get(body, "repos"),
                &format!("{where_} field 'repos'"),
                true,
            )?),
        )),
        _ => {}
    }
    Ok(obj(parsed))
}

fn pr_then(raw: Option<&PyValue>, where_: &str) -> Result<Vec<String>, DocError> {
    let Some(raw) = raw else {
        return doc_err(format!(
            "fleet policy {where_} must be a non-empty list of actions"
        ));
    };
    let Some(items) = raw.as_array() else {
        return doc_err(format!(
            "fleet policy {where_} must be a non-empty list of actions"
        ));
    };
    if items.is_empty() {
        return doc_err(format!(
            "fleet policy {where_} must be a non-empty list of actions"
        ));
    }
    if items.len() > PR_MAX_THEN {
        return doc_err(format!(
            "fleet policy {where_} must hold at most {PR_MAX_THEN} actions"
        ));
    }
    let mut actions = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        actions.push(pr_action(item, &format!("{where_}[{index}]"))?);
    }
    let unique: BTreeSet<&String> = actions.iter().collect();
    if unique.len() != actions.len() {
        return doc_err(format!("fleet policy {where_} must not repeat an action"));
    }
    let skipped: BTreeSet<&str> = actions
        .iter()
        .filter_map(|a| a.strip_prefix("skip_label:"))
        .collect();
    let required: BTreeSet<&str> = actions
        .iter()
        .filter_map(|a| a.strip_prefix("require_label:"))
        .collect();
    let clash: Vec<&&str> = skipped.intersection(&required).collect();
    if let Some(first) = clash.iter().copied().min() {
        return doc_err(format!(
            "fleet policy {where_} both skips and requires label {}",
            py_repr(first)
        ));
    }
    Ok(actions)
}

fn parse_pr_rules(raw: Option<&PyValue>) -> Result<Vec<PyValue>, DocError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if matches!(raw, PyValue::Null) {
        return Ok(Vec::new());
    }
    let Some(items) = raw.as_array() else {
        return doc_err("fleet policy pr_rules must be a list");
    };
    if items.len() > PR_MAX_RULES {
        return doc_err(format!(
            "fleet policy pr_rules must hold at most {PR_MAX_RULES} rules"
        ));
    }
    let mut rules = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let outer_where = format!("pr_rules[{index}]");
        let body = mapping(item, &outer_where)?;
        reject_unknown(
            body,
            &["id", "title", "when", "then", "scope", "why", "enabled"],
            &outer_where,
        )?;
        let rule_id = match get(body, "id") {
            Some(value) if value.as_str().is_some_and(pr_valid_slug) => {
                value.as_str().unwrap().to_string()
            }
            _ => {
                return doc_err(format!(
                    "fleet policy {outer_where} field 'id' must be a lowercase slug matching ^[a-z0-9][a-z0-9-]{{0,63}}$"
                ));
            }
        };
        let where_ = format!("pr_rules '{}'", rule_id);
        let title = pr_string(
            get(body, "title"),
            &format!("{where_} field 'title'"),
            PR_MAX_TITLE,
            false,
        )?
        .expect("required title");
        if py_trim(&title).is_empty() {
            return doc_err(format!(
                "fleet policy {where_} field 'title' must not be empty"
            ));
        }
        let why = pr_string(
            get(body, "why"),
            &format!("{where_} field 'why'"),
            PR_MAX_WHY,
            true,
        )?;
        let enabled = match get(body, "enabled") {
            None | Some(PyValue::Null) => true,
            Some(PyValue::Bool(value)) => *value,
            Some(_) => {
                return doc_err(format!(
                    "fleet policy {where_} field 'enabled' must be a boolean"
                ));
            }
        };
        let scope = match get(body, "scope") {
            None | Some(PyValue::Null) => obj(vec![field("repos", PyValue::Array(Vec::new()))]),
            Some(scope_raw) => {
                let scope_where = format!("{where_} scope");
                let scope_body = mapping(scope_raw, &scope_where)?;
                reject_unknown(scope_body, &["repos"], &scope_where)?;
                obj(vec![field(
                    "repos",
                    names_py(&pr_repos(
                        get(scope_body, "repos"),
                        &format!("{scope_where} field 'repos'"),
                        false,
                    )?),
                )])
            }
        };
        rules.push(obj(vec![
            sfield("id", &rule_id),
            sfield("title", &title),
            field(
                "when",
                pr_when(get(body, "when"), &format!("{where_} when"))?,
            ),
            field(
                "then",
                names_py(&pr_then(
                    get(body, "then"),
                    &format!("{where_} field 'then'"),
                )?),
            ),
            field("scope", scope),
            opt_sfield("why", why.filter(|w| !w.is_empty())),
            field("enabled", PyValue::Bool(enabled)),
        ]));
    }
    let mut seen = BTreeSet::new();
    for rule in &rules {
        let id = rule.get("id").and_then(PyValue::as_str).unwrap_or("");
        if !seen.insert(id.to_string()) {
            return doc_err(format!(
                "fleet policy pr_rules repeats rule id {}",
                py_repr(id)
            ));
        }
    }
    Ok(rules)
}

// --- Routing ----------------------------------------------------------------

fn empty_routing() -> PyValue {
    obj(vec![
        field("enabled", PyValue::Bool(false)),
        field("telemetry_ttl_seconds", PyValue::Int(300)),
        field("reservation_ttl_seconds", PyValue::Int(300)),
        field("quota_reserve_percent", PyValue::Int(4)),
        field("agent_session_weight", PyValue::Float(0.0)),
        field("workload_requirements", PyValue::Object(Vec::new())),
        field("quota_pools", PyValue::Object(Vec::new())),
        field("inventory_collectors", PyValue::Object(Vec::new())),
    ])
}

fn parse_workload_requirement(raw: &PyValue, name_: &str) -> Result<PyValue, DocError> {
    let where_ = format!("routing.workload_requirements.{name_}");
    let body = mapping(raw, &where_)?;
    reject_unknown(body, &["os", "capabilities"], &where_)?;
    Ok(obj(vec![
        sfield(
            "os",
            &enum_value(
                get(body, "os"),
                &format!("{where_}.os"),
                &["linux", "windows", "macos", "unknown"],
                "unknown",
            )?,
        ),
        field(
            "capabilities",
            names_py(&name_list(
                get(body, "capabilities"),
                &format!("{where_}.capabilities"),
            )?),
        ),
    ]))
}

fn parse_quota_window(window_id: &str, raw: &PyValue, where_: &str) -> Result<PyValue, DocError> {
    let body = mapping(raw, where_)?;
    reject_unknown(body, &["unit", "limit"], where_)?;
    let unit = text(get(body, "unit"), &format!("{where_}.unit"), false)?.expect("required unit");
    if !matches!(unit.as_str(), "percent" | "requests") {
        return doc_err(format!(
            "fleet policy {where_}.unit must be one of: percent, requests"
        ));
    }
    let limit = int_bound(
        get(body, "limit"),
        &format!("{where_}.limit"),
        None,
        1,
        1_000_000_000,
    )?;
    let Some(limit) = limit else {
        return doc_err(format!("fleet policy {where_}.limit is required"));
    };
    Ok(obj(vec![
        sfield(
            "window_id",
            &required_name(
                Some(&PyValue::Str(window_id.to_string())),
                &format!("{where_} window_id"),
            )?,
        ),
        sfield("unit", &unit),
        field("limit", PyValue::Int(limit)),
    ]))
}

fn parse_quota_pool(raw: &PyValue, name_: &str) -> Result<PyValue, DocError> {
    let where_ = format!("routing.quota_pools.{name_}");
    let body = mapping(raw, &where_)?;
    reject_unknown(
        body,
        &[
            "account_id",
            "provider",
            "reserve_percent",
            "freshness_seconds",
            "windows",
            "collector_node",
        ],
        &where_,
    )?;
    let account_id = get(body, "account_id");
    let provider = get(body, "provider");
    if account_id.is_none_or(|v| matches!(v, PyValue::Null))
        || provider.is_none_or(|v| matches!(v, PyValue::Null))
    {
        return doc_err(format!(
            "fleet policy {where_} requires 'account_id' and 'provider'"
        ));
    }
    let windows_raw = match get(body, "windows") {
        Some(value) if truthy(value) => value.clone(),
        _ => PyValue::Object(Vec::new()),
    };
    let windows_body = records(&windows_raw, &format!("{where_}.windows"))?;
    let mut sorted_windows: Vec<&(String, PyValue)> = windows_body.iter().collect();
    sorted_windows.sort_by(|a, b| a.0.cmp(&b.0));
    let mut windows = Vec::with_capacity(sorted_windows.len());
    for (window_id, window_raw) in sorted_windows {
        let key = required_name(
            Some(&PyValue::Str(window_id.clone())),
            &format!("{where_} window"),
        )?;
        windows.push((
            key,
            parse_quota_window(
                window_id,
                window_raw,
                &format!("{where_}.windows.{window_id}"),
            )?,
        ));
    }
    let collector_node = match get(body, "collector_node") {
        None | Some(PyValue::Null) => PyValue::Null,
        Some(value) => PyValue::Str(identity(Some(value), &format!("{where_}.collector_node"))?),
    };
    Ok(obj(vec![
        field(
            "account_id",
            PyValue::Str(identity(account_id, &format!("{where_}.account_id"))?),
        ),
        field(
            "provider",
            PyValue::Str(required_name(provider, &format!("{where_}.provider"))?),
        ),
        field(
            "reserve_percent",
            int_bound(
                get(body, "reserve_percent"),
                &format!("{where_}.reserve_percent"),
                None,
                0,
                100,
            )?
            .map_or(PyValue::Null, PyValue::Int),
        ),
        field(
            "freshness_seconds",
            PyValue::Int(
                int_bound(
                    get(body, "freshness_seconds"),
                    &format!("{where_}.freshness_seconds"),
                    Some(300),
                    1,
                    MAX_TIMEOUT_SECONDS,
                )?
                .expect("default freshness"),
            ),
        ),
        field("windows", obj(windows)),
        field("collector_node", collector_node),
    ]))
}

fn parse_inventory_collector(raw: &PyValue, name_: &str) -> Result<PyValue, DocError> {
    let where_ = format!("routing.inventory_collectors.{name_}");
    let body = mapping(raw, &where_)?;
    const FIELDS: [&str; 5] = ["node_id", "source", "provider", "harness", "account_id"];
    reject_unknown(body, &FIELDS, &where_)?;
    let missing: Vec<&str> = FIELDS
        .iter()
        .copied()
        .filter(|field_name| !has(body, field_name))
        .collect();
    if !missing.is_empty() {
        return doc_err(format!(
            "fleet policy {where_} requires {}",
            missing.join(", ")
        ));
    }
    let source = identity(get(body, "source"), &format!("{where_}.source"))?;
    const ALLOWED_SOURCES: [&str; 5] = [
        "cli:agy",
        "cli:opencode",
        "cli:cursor-agent",
        "cli:grok",
        "manual:browser",
    ];
    if !ALLOWED_SOURCES.contains(&source.as_str()) {
        let mut sorted = ALLOWED_SOURCES;
        sorted.sort_unstable();
        return doc_err(format!(
            "fleet policy {where_}.source must be one of: {}",
            sorted.join(", ")
        ));
    }
    let optional_identity = |raw: Option<&PyValue>, field_: &str| -> Result<String, DocError> {
        if raw.and_then(PyValue::as_str).is_some_and(|s| s.is_empty()) {
            return Ok(String::new());
        }
        identity(raw, field_)
    };
    Ok(obj(vec![
        field(
            "node_id",
            PyValue::Str(identity(
                get(body, "node_id"),
                &format!("{where_}.node_id"),
            )?),
        ),
        sfield("source", &source),
        sfield(
            "provider",
            &required_name(get(body, "provider"), &format!("{where_}.provider"))?,
        ),
        sfield(
            "harness",
            &optional_identity(get(body, "harness"), &format!("{where_}.harness"))?,
        ),
        sfield(
            "account_id",
            &optional_identity(get(body, "account_id"), &format!("{where_}.account_id"))?,
        ),
    ]))
}

pub fn parse_routing(raw: Option<&PyValue>) -> Result<PyValue, DocError> {
    let Some(raw) = raw else {
        return Ok(empty_routing());
    };
    if matches!(raw, PyValue::Null) {
        return Ok(empty_routing());
    }
    let body = mapping(raw, "routing")?;
    reject_unknown(
        body,
        &[
            "enabled",
            "telemetry_ttl_seconds",
            "reservation_ttl_seconds",
            "quota_reserve_percent",
            "agent_session_weight",
            "workload_requirements",
            "quota_pools",
            "inventory_collectors",
        ],
        "routing",
    )?;
    let weight_raw = get(body, "agent_session_weight");
    let weight = match weight_raw {
        None | Some(PyValue::Null) => 0.0,
        Some(PyValue::Int(v)) => *v as f64,
        Some(PyValue::UInt(v)) => *v as f64,
        Some(PyValue::BigInt(v)) => v.parse::<f64>().unwrap_or(f64::INFINITY),
        Some(PyValue::Float(v)) => *v,
        Some(_) => {
            return doc_err("routing.agent_session_weight must be a finite non-negative number");
        }
    };
    if !weight.is_finite() || weight < 0.0 {
        return doc_err("routing.agent_session_weight must be a finite non-negative number");
    }
    let workloads_raw = match get(body, "workload_requirements") {
        Some(value) if truthy(value) => value.clone(),
        _ => PyValue::Object(Vec::new()),
    };
    let workloads = records(&workloads_raw, "routing.workload_requirements")?;
    let pools_raw = match get(body, "quota_pools") {
        Some(value) if truthy(value) => value.clone(),
        _ => PyValue::Object(Vec::new()),
    };
    let pools = records(&pools_raw, "routing.quota_pools")?;
    let collectors_raw = match get(body, "inventory_collectors") {
        Some(value) if truthy(value) => value.clone(),
        _ => PyValue::Object(Vec::new()),
    };
    let collectors = records(&collectors_raw, "routing.inventory_collectors")?;

    let mut sorted: Vec<&(String, PyValue)> = workloads.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut parsed_workloads = Vec::with_capacity(sorted.len());
    for (name_, value) in sorted {
        let key = required_name(Some(&PyValue::Str(name_.clone())), "routing workload")?;
        parsed_workloads.push((key, parse_workload_requirement(value, name_)?));
    }
    let mut sorted: Vec<&(String, PyValue)> = pools.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut parsed_pools = Vec::with_capacity(sorted.len());
    for (name_, value) in sorted {
        let key = required_name(Some(&PyValue::Str(name_.clone())), "routing quota pool")?;
        parsed_pools.push((key, parse_quota_pool(value, name_)?));
    }
    let mut sorted: Vec<&(String, PyValue)> = collectors.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut parsed_collectors = Vec::with_capacity(sorted.len());
    for (name_, value) in sorted {
        let key = required_name(
            Some(&PyValue::Str(name_.clone())),
            "routing inventory collector",
        )?;
        parsed_collectors.push((key, parse_inventory_collector(value, name_)?));
    }
    Ok(obj(vec![
        field(
            "enabled",
            PyValue::Bool(bool_value(get(body, "enabled"), "routing.enabled", false)?),
        ),
        field("agent_session_weight", PyValue::Float(weight)),
        field(
            "telemetry_ttl_seconds",
            PyValue::Int(
                int_bound(
                    get(body, "telemetry_ttl_seconds"),
                    "routing.telemetry_ttl_seconds",
                    Some(300),
                    1,
                    MAX_TIMEOUT_SECONDS,
                )?
                .expect("default telemetry ttl"),
            ),
        ),
        field(
            "reservation_ttl_seconds",
            PyValue::Int(
                int_bound(
                    get(body, "reservation_ttl_seconds"),
                    "routing.reservation_ttl_seconds",
                    Some(300),
                    1,
                    MAX_TIMEOUT_SECONDS,
                )?
                .expect("default reservation ttl"),
            ),
        ),
        field(
            "quota_reserve_percent",
            PyValue::Int(
                int_bound(
                    get(body, "quota_reserve_percent"),
                    "routing.quota_reserve_percent",
                    Some(4),
                    0,
                    100,
                )?
                .expect("default quota reserve"),
            ),
        ),
        field("workload_requirements", obj(parsed_workloads)),
        field("quota_pools", obj(parsed_pools)),
        field("inventory_collectors", obj(parsed_collectors)),
    ]))
}

// --- Machines, seats, consumers, repositories ------------------------------

fn parse_machine(raw: &PyValue, name_: &str) -> Result<PyValue, DocError> {
    let where_ = format!("machine '{name_}'");
    let body = mapping(raw, &where_)?;
    reject_unknown(
        body,
        &[
            "os",
            "capabilities",
            "preferred_workloads",
            "discouraged_workloads",
            "prohibited_workloads",
            "priority",
            "concurrency",
            "enabled",
            "draining",
            "fallback",
            "allowed_overrides",
            "node_id",
            "t3_environment_id",
            "notes",
        ],
        &where_,
    )?;
    let mut parsed = vec![
        sfield(
            "os",
            &enum_value(
                get(body, "os"),
                &format!("{where_} field 'os'"),
                &["linux", "windows", "macos", "unknown"],
                "unknown",
            )?,
        ),
        field(
            "capabilities",
            names_py(&name_list(
                get(body, "capabilities"),
                &format!("{where_} field 'capabilities'"),
            )?),
        ),
        field(
            "preferred_workloads",
            names_py(&name_list(
                get(body, "preferred_workloads"),
                &format!("{where_} field 'preferred_workloads'"),
            )?),
        ),
        field(
            "discouraged_workloads",
            names_py(&name_list(
                get(body, "discouraged_workloads"),
                &format!("{where_} field 'discouraged_workloads'"),
            )?),
        ),
        field(
            "prohibited_workloads",
            names_py(&name_list(
                get(body, "prohibited_workloads"),
                &format!("{where_} field 'prohibited_workloads'"),
            )?),
        ),
        field(
            "priority",
            PyValue::Int(
                int_bound(
                    get(body, "priority"),
                    &format!("{where_} field 'priority'"),
                    Some(100),
                    0,
                    MAX_PRIORITY,
                )?
                .expect("default priority"),
            ),
        ),
        field(
            "concurrency",
            PyValue::Int(
                int_bound(
                    get(body, "concurrency"),
                    &format!("{where_} field 'concurrency'"),
                    Some(1),
                    0,
                    MAX_CONCURRENCY,
                )?
                .expect("default concurrency"),
            ),
        ),
        field(
            "enabled",
            PyValue::Bool(bool_value(
                get(body, "enabled"),
                &format!("{where_} field 'enabled'"),
                true,
            )?),
        ),
        field(
            "draining",
            PyValue::Bool(bool_value(
                get(body, "draining"),
                &format!("{where_} field 'draining'"),
                false,
            )?),
        ),
        field(
            "fallback",
            names_py(&name_list(
                get(body, "fallback"),
                &format!("{where_} field 'fallback'"),
            )?),
        ),
        field(
            "allowed_overrides",
            names_py(&name_list(
                get(body, "allowed_overrides"),
                &format!("{where_} field 'allowed_overrides'"),
            )?),
        ),
        field(
            "node_id",
            match get(body, "node_id") {
                None | Some(PyValue::Null) => PyValue::Null,
                Some(value) => {
                    PyValue::Str(identity(Some(value), &format!("{where_} field 'node_id'"))?)
                }
            },
        ),
        opt_sfield(
            "notes",
            text(get(body, "notes"), &format!("{where_} field 'notes'"), true)?,
        ),
    ];
    if get(body, "t3_environment_id").is_some_and(|v| !matches!(v, PyValue::Null)) {
        parsed.push(sfield(
            "t3_environment_id",
            &t3_environment_id(
                get(body, "t3_environment_id"),
                &format!("{where_} field 't3_environment_id'"),
            )?,
        ));
    }
    Ok(obj(parsed))
}

const OPENCODE_MUSE_SPARK_1_3_IDS: [&str; 3] = [
    "muse-spark-1.3-contributor-free",
    "opencode/muse-spark-1.3-contributor-free",
    "opencode-muse-spark-1.3-contributor-free",
];

fn is_opencode_contributor_free(provider: Option<&str>, model: Option<&str>) -> bool {
    let Some(model) = model.filter(|m| !m.is_empty()) else {
        return false;
    };
    if provider == Some("opencode") && OPENCODE_MUSE_SPARK_1_3_IDS.contains(&model) {
        return true;
    }
    if OPENCODE_MUSE_SPARK_1_3_IDS.contains(&model) {
        return true;
    }
    if let Some((_, tail)) = model.split_once('/') {
        if model.starts_with("opencode/") && OPENCODE_MUSE_SPARK_1_3_IDS.contains(&tail) {
            return true;
        }
    }
    false
}

fn parse_seat(raw: &PyValue, name_: &str) -> Result<PyValue, DocError> {
    let where_ = format!("seat '{name_}'");
    let body = mapping(raw, &where_)?;
    reject_unknown(
        body,
        &[
            "provider",
            "model",
            "effort",
            "eligible_machines",
            "concurrency",
            "timeout_seconds",
            "fallback",
            "cost_class",
            "training_allowed",
            "retention",
            "quota_pool",
            "enabled",
            "pinned",
            "bindings",
            "notes",
        ],
        &where_,
    )?;
    let provider = required_name(get(body, "provider"), &format!("{where_} field 'provider'"))?;
    let model = identity(get(body, "model"), &format!("{where_} field 'model'"))?;
    let bindings = parse_bindings(
        get(body, "bindings"),
        &format!("{where_} field 'bindings'"),
        false,
    )?;
    let native_model = bindings
        .get("native")
        .and_then(|v| v.get("model"))
        .and_then(PyValue::as_str);
    let brigade_model = bindings
        .get("brigade")
        .and_then(|v| v.get("model"))
        .and_then(PyValue::as_str);
    let is_contributor = is_opencode_contributor_free(Some(&provider), Some(&model))
        || is_opencode_contributor_free(Some(&provider), native_model)
        || is_opencode_contributor_free(Some(&provider), brigade_model);
    let raw_cost_class = get(body, "cost_class");
    if is_contributor
        && raw_cost_class
            .and_then(PyValue::as_str)
            .is_some_and(|c| matches!(c, "paid" | "subscription"))
    {
        return doc_err(format!(
            "fleet policy {where_} contradicts contributor terms: cannot claim cost_class '{}'",
            raw_cost_class.and_then(PyValue::as_str).unwrap_or("")
        ));
    }
    if is_contributor && matches!(get(body, "training_allowed"), Some(PyValue::Bool(false))) {
        return doc_err(format!(
            "fleet policy {where_} contradicts contributor terms: training_allowed cannot be false"
        ));
    }
    let cost_default = if is_contributor { "free" } else { "unknown" };
    let training_default = is_contributor;
    let mut cost_class = enum_value(
        get(body, "cost_class"),
        &format!("{where_} field 'cost_class'"),
        &["paid", "subscription", "free", "unknown"],
        cost_default,
    )?;
    let mut training_allowed = bool_value(
        get(body, "training_allowed"),
        &format!("{where_} field 'training_allowed'"),
        training_default,
    )?;
    if is_contributor {
        cost_class = "free".to_string();
        training_allowed = true;
    }
    Ok(obj(vec![
        sfield("provider", &provider),
        sfield("model", &model),
        opt_sfield(
            "effort",
            name(
                get(body, "effort"),
                &format!("{where_} field 'effort'"),
                true,
            )?,
        ),
        field(
            "eligible_machines",
            names_py(&name_list(
                get(body, "eligible_machines"),
                &format!("{where_} field 'eligible_machines'"),
            )?),
        ),
        field(
            "concurrency",
            PyValue::Int(
                int_bound(
                    get(body, "concurrency"),
                    &format!("{where_} field 'concurrency'"),
                    Some(1),
                    0,
                    MAX_CONCURRENCY,
                )?
                .expect("default seat concurrency"),
            ),
        ),
        field(
            "timeout_seconds",
            int_bound(
                get(body, "timeout_seconds"),
                &format!("{where_} field 'timeout_seconds'"),
                None,
                1,
                MAX_TIMEOUT_SECONDS,
            )?
            .map_or(PyValue::Null, PyValue::Int),
        ),
        field(
            "fallback",
            names_py(&name_list(
                get(body, "fallback"),
                &format!("{where_} field 'fallback'"),
            )?),
        ),
        sfield("cost_class", &cost_class),
        field("training_allowed", PyValue::Bool(training_allowed)),
        opt_sfield(
            "retention",
            text(
                get(body, "retention"),
                &format!("{where_} field 'retention'"),
                true,
            )?,
        ),
        opt_sfield(
            "quota_pool",
            name(
                get(body, "quota_pool"),
                &format!("{where_} field 'quota_pool'"),
                true,
            )?,
        ),
        field(
            "enabled",
            PyValue::Bool(bool_value(
                get(body, "enabled"),
                &format!("{where_} field 'enabled'"),
                true,
            )?),
        ),
        field(
            "pinned",
            PyValue::Bool(bool_value(
                get(body, "pinned"),
                &format!("{where_} field 'pinned'"),
                false,
            )?),
        ),
        field("bindings", bindings),
        opt_sfield(
            "notes",
            text(get(body, "notes"), &format!("{where_} field 'notes'"), true)?,
        ),
    ]))
}

fn parse_seat_bindings(raw: Option<&PyValue>, where_: &str) -> Result<PyValue, DocError> {
    let Some(raw) = raw else {
        return Ok(PyValue::Object(Vec::new()));
    };
    if matches!(raw, PyValue::Null) {
        return Ok(PyValue::Object(Vec::new()));
    }
    let body = mapping(raw, where_)?;
    if body.len() > MAX_RECORDS {
        return doc_err(format!(
            "fleet policy '{where_}' must hold at most {MAX_RECORDS} records"
        ));
    }
    let mut sorted: Vec<&(String, PyValue)> = body.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = Vec::with_capacity(sorted.len());
    for (seat, value) in sorted {
        let key = required_name(Some(&PyValue::Str(seat.clone())), &format!("{where_} seat"))?;
        out.push((
            key,
            parse_bindings(Some(value), &format!("{where_}.{seat}"), true)?,
        ));
    }
    Ok(obj(out))
}

fn parse_consumer(raw: &PyValue, name_: &str) -> Result<PyValue, DocError> {
    let where_ = format!("consumer '{name_}'");
    let body = mapping(raw, &where_)?;
    reject_unknown(
        body,
        &[
            "default_patches",
            "reload",
            "coverage",
            "adapter_version",
            "seat_bindings",
            "legacy_bootstrap",
            "notes",
        ],
        &where_,
    )?;
    let patches_raw = match get(body, "default_patches") {
        Some(value) if truthy(value) => value.clone(),
        _ => PyValue::Object(Vec::new()),
    };
    let default_patches = parse_settings(&patches_raw, &format!("{where_} default_patches"))?;
    Ok(obj(vec![
        field("default_patches", default_patches),
        sfield(
            "reload",
            &enum_value(
                get(body, "reload"),
                &format!("{where_} field 'reload'"),
                &["none", "refreshable", "restart-required"],
                "none",
            )?,
        ),
        sfield(
            "coverage",
            &enum_value(
                get(body, "coverage"),
                &format!("{where_} field 'coverage'"),
                &["unverified", "verified", "unsupported"],
                "unverified",
            )?,
        ),
        opt_sfield(
            "adapter_version",
            text(
                get(body, "adapter_version"),
                &format!("{where_} field 'adapter_version'"),
                true,
            )?,
        ),
        field(
            "seat_bindings",
            parse_seat_bindings(
                get(body, "seat_bindings"),
                &format!("{where_} seat_bindings"),
            )?,
        ),
        field(
            "legacy_bootstrap",
            PyValue::Bool(bool_value(
                get(body, "legacy_bootstrap"),
                &format!("{where_} field 'legacy_bootstrap'"),
                false,
            )?),
        ),
        opt_sfield(
            "notes",
            text(get(body, "notes"), &format!("{where_} field 'notes'"), true)?,
        ),
    ]))
}

fn parse_repository(raw: &PyValue, identity_: &str) -> Result<PyValue, DocError> {
    let where_ = format!("repository '{identity_}'");
    let body = mapping(raw, &where_)?;
    reject_unknown(
        body,
        &["privacy", "patches", "owner", "eligible_machines", "notes"],
        &where_,
    )?;
    let patches_raw = match get(body, "patches") {
        Some(value) if truthy(value) => value.clone(),
        _ => PyValue::Object(Vec::new()),
    };
    Ok(obj(vec![
        sfield(
            "privacy",
            &enum_value(
                get(body, "privacy"),
                &format!("{where_} field 'privacy'"),
                &["public", "private", "unknown"],
                "unknown",
            )?,
        ),
        field(
            "patches",
            parse_settings(&patches_raw, &format!("{where_} patches"))?,
        ),
        opt_sfield(
            "owner",
            text(get(body, "owner"), &format!("{where_} field 'owner'"), true)?,
        ),
        field(
            "eligible_machines",
            names_py(&name_list(
                get(body, "eligible_machines"),
                &format!("{where_} field 'eligible_machines'"),
            )?),
        ),
        opt_sfield(
            "notes",
            text(get(body, "notes"), &format!("{where_} field 'notes'"), true)?,
        ),
    ]))
}

/// `fleet_policy.parse_document`.
pub fn parse_document(raw: &PyValue) -> Result<PyValue, DocError> {
    let body = mapping(raw, "document")?;
    reject_unknown(
        body,
        &[
            "schema",
            "defaults",
            "machines",
            "seats",
            "consumers",
            "repositories",
            "routing",
            "owners",
            "pr_rules",
            "memory",
        ],
        "document",
    )?;
    if get(body, "schema").and_then(PyValue::as_str) != Some(POLICY_SCHEMA) {
        return doc_err(format!(
            "fleet policy field 'schema' must be '{POLICY_SCHEMA}'"
        ));
    }
    let machines = records_or_empty(get(body, "machines"), "machines")?;
    let seats = records_or_empty(get(body, "seats"), "seats")?;
    let consumers = records_or_empty(get(body, "consumers"), "consumers")?;
    let repositories = records_or_empty(get(body, "repositories"), "repositories")?;

    let mut sorted: Vec<&(String, PyValue)> = machines.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut parsed_machines = Vec::with_capacity(sorted.len());
    for (name_, value) in sorted {
        let key = required_name(Some(&PyValue::Str(name_.clone())), "machine name")?;
        parsed_machines.push((key, parse_machine(value, name_)?));
    }
    let mut seen_nodes: BTreeMap<String, String> = BTreeMap::new();
    for (machine_name, machine) in &parsed_machines {
        let Some(node_id) = machine.get("node_id").and_then(PyValue::as_str) else {
            continue;
        };
        if node_id.is_empty() {
            continue;
        }
        if let Some(previous) = seen_nodes.get(node_id) {
            return doc_err(format!(
                "fleet policy machine node_id {} is mapped to both {} and {}",
                py_repr(node_id),
                py_repr(previous),
                py_repr(machine_name)
            ));
        }
        seen_nodes.insert(node_id.to_string(), machine_name.clone());
    }
    let mut seen_envs: BTreeMap<String, String> = BTreeMap::new();
    for (machine_name, machine) in &parsed_machines {
        let Some(env_id) = machine.get("t3_environment_id").and_then(PyValue::as_str) else {
            continue;
        };
        if env_id.is_empty() {
            continue;
        }
        let folded = env_id.to_ascii_lowercase();
        if let Some(previous) = seen_envs.get(&folded) {
            return doc_err(format!(
                "fleet policy machine t3_environment_id {} is mapped to both {} and {}",
                py_repr(env_id),
                py_repr(previous),
                py_repr(machine_name)
            ));
        }
        seen_envs.insert(folded, machine_name.clone());
    }
    let mut repos_sorted: Vec<&(String, PyValue)> = repositories.iter().collect();
    repos_sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut seen_repos: BTreeMap<String, String> = BTreeMap::new();
    for (identity_key, _) in &repos_sorted {
        let name = identity(
            Some(&PyValue::Str((*identity_key).clone())),
            "repository identity",
        )?;
        let mut normalized = name.to_ascii_lowercase();
        if normalized.ends_with(".git") {
            normalized.truncate(normalized.len() - 4);
        }
        if let Some(previous) = seen_repos.get(&normalized) {
            return doc_err(format!(
                "fleet policy repository identities {} and {} collide after normalization",
                py_repr(previous),
                py_repr(&name)
            ));
        }
        seen_repos.insert(normalized, name);
    }
    let defaults_raw = match get(body, "defaults") {
        Some(value) if truthy(value) => value.clone(),
        _ => PyValue::Object(Vec::new()),
    };
    let defaults = parse_settings(&defaults_raw, "defaults")?;

    let mut sorted: Vec<&(String, PyValue)> = seats.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut parsed_seats = Vec::with_capacity(sorted.len());
    for (name_, value) in sorted {
        let key = required_name(Some(&PyValue::Str(name_.clone())), "seat name")?;
        parsed_seats.push((key, parse_seat(value, name_)?));
    }
    let mut sorted: Vec<&(String, PyValue)> = consumers.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut parsed_consumers = Vec::with_capacity(sorted.len());
    for (name_, value) in sorted {
        let key = required_name(Some(&PyValue::Str(name_.clone())), "consumer name")?;
        parsed_consumers.push((key, parse_consumer(value, name_)?));
    }
    let mut parsed_repositories = Vec::with_capacity(repositories.len());
    for (identity_key, value) in &repos_sorted {
        let name = identity(
            Some(&PyValue::Str(identity_key.clone())),
            "repository identity",
        )?;
        parsed_repositories.push((name.clone(), parse_repository(value, identity_key)?));
    }
    let routing = parse_routing(get(body, "routing"))?;
    let mut document = vec![
        sfield("schema", POLICY_SCHEMA),
        field("defaults", defaults),
        field("machines", obj(parsed_machines)),
        field("seats", obj(parsed_seats)),
        field("consumers", obj(parsed_consumers)),
        field("repositories", obj(parsed_repositories)),
        field("routing", routing),
    ];
    if let Some(routing) = document.get_mut(6).map(|(_, v)| v) {
        let omit_weight = routing
            .get("agent_session_weight")
            .and_then(PyValue::as_f64)
            .is_some_and(|w| w == 0.0);
        if omit_weight {
            if let PyValue::Object(fields) = routing {
                fields.retain(|(k, _)| k != "agent_session_weight");
            }
        }
    }
    let owners = parse_owners(get(body, "owners"))?;
    if !owners.is_empty() {
        document.push(field("owners", obj(owners)));
    }
    let pr_rules = parse_pr_rules(get(body, "pr_rules"))?;
    if !pr_rules.is_empty() {
        document.push(field("pr_rules", PyValue::Array(pr_rules)));
    }
    if has(body, "memory") {
        document.push(field(
            "memory",
            parse_memory(get(body, "memory").expect("present memory"))?,
        ));
    }
    let rendered = canonical_json(&obj(document.clone()));
    if rendered.len() > MAX_DOCUMENT_BYTES {
        return doc_err(format!(
            "fleet policy document must be at most {MAX_DOCUMENT_BYTES} bytes"
        ));
    }
    Ok(obj(document))
}

/// `fleet_policy.canonical_role_document`.
pub fn canonical_role_document(raw: &PyValue) -> Result<PyValue, DocError> {
    let parsed = parse_document(raw)?;
    Ok(canonicalize_role_trees(parsed))
}

// Walk the parsed document shape and apply the legacy role alias.
fn canonicalize_role_trees(parsed: PyValue) -> PyValue {
    let PyValue::Object(mut document) = parsed else {
        return parsed;
    };
    let canonicalize_tree = |tree: &mut PyValue| {
        let PyValue::Object(sections) = tree else {
            return;
        };
        let Some((_, roles)) = sections.iter_mut().find(|(k, _)| k == "roles") else {
            return;
        };
        let PyValue::Object(entries) = roles else {
            return;
        };
        let Some(position) = entries.iter().position(|(k, _)| k == "chef") else {
            return;
        };
        let legacy = entries.remove(position).1;
        if !entries.iter().any(|(k, _)| k == "orchestrator") {
            entries.push(("orchestrator".to_string(), legacy));
        }
    };
    for (key, value) in document.iter_mut() {
        match key.as_str() {
            "defaults" => canonicalize_tree(value),
            "consumers" => {
                if let PyValue::Object(rows) = value {
                    for (_, row) in rows.iter_mut() {
                        if let PyValue::Object(fields) = row {
                            if let Some((_, patches)) =
                                fields.iter_mut().find(|(k, _)| k == "default_patches")
                            {
                                canonicalize_tree(patches);
                            }
                        }
                    }
                }
            }
            "repositories" => {
                if let PyValue::Object(rows) = value {
                    for (_, row) in rows.iter_mut() {
                        if let PyValue::Object(fields) = row {
                            if let Some((_, patches)) =
                                fields.iter_mut().find(|(k, _)| k == "patches")
                            {
                                canonicalize_tree(patches);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    PyValue::Object(document)
}

/// `fleet_policy.document_digest`.
pub fn document_digest(document: &PyValue) -> Result<String, DocError> {
    use sha2::{Digest, Sha256};
    let parsed = parse_document(document)?;
    let rendered = canonical_json(&parsed);
    let digest = Sha256::digest(rendered.as_bytes());
    let mut out = String::from("sha256:");
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

fn flatten(value: &PyValue, prefix: &str, out: &mut BTreeMap<String, PyValue>) {
    if let PyValue::Object(fields) = value {
        let mut sorted: Vec<&(String, PyValue)> = fields.iter().collect();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        for (key, child) in sorted {
            let path = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            flatten(child, &path, out);
        }
        return;
    }
    out.insert(prefix.to_string(), value.clone());
}

fn diffable(document: PyValue) -> PyValue {
    let PyValue::Object(mut fields) = document else {
        return document;
    };
    if let Some((_, pr_rules)) = fields.iter_mut().find(|(k, _)| k == "pr_rules") {
        if let PyValue::Array(rules) = pr_rules {
            let mut mapped = Vec::with_capacity(rules.len());
            for rule in rules.iter() {
                if let Some(id) = rule.get("id").and_then(PyValue::as_str) {
                    mapped.push((id.to_string(), rule.clone()));
                }
            }
            *pr_rules = PyValue::Object(mapped);
        }
    }
    PyValue::Object(fields)
}

/// `fleet_policy.diff_documents`.
pub fn diff_documents(current: &PyValue, proposed: &PyValue) -> Result<PyValue, DocError> {
    let current_parsed = parse_document(current)?;
    let proposed_parsed = parse_document(proposed)?;
    let mut before_flat = BTreeMap::new();
    flatten(&diffable(current_parsed), "", &mut before_flat);
    let mut after_flat = BTreeMap::new();
    flatten(&diffable(proposed_parsed), "", &mut after_flat);
    let mut added = Vec::new();
    for (path, value) in &after_flat {
        if !before_flat.contains_key(path) {
            added.push(obj(vec![sfield("path", path), field("to", value.clone())]));
        }
    }
    let mut removed = Vec::new();
    for (path, value) in &before_flat {
        if !after_flat.contains_key(path) {
            removed.push(obj(vec![
                sfield("path", path),
                field("from", value.clone()),
            ]));
        }
    }
    let mut changed = Vec::new();
    for (path, before_value) in &before_flat {
        if let Some(after_value) = after_flat.get(path) {
            if !py_eq(before_value, after_value) {
                changed.push(obj(vec![
                    sfield("path", path),
                    field("from", before_value.clone()),
                    field("to", after_value.clone()),
                ]));
            }
        }
    }
    Ok(obj(vec![
        field("added", PyValue::Array(added)),
        field("removed", PyValue::Array(removed)),
        field("changed", PyValue::Array(changed)),
    ]))
}

// --- Pins -------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinViolation {
    pub seat: String,
    pub reason: &'static str,
    pub changed: Vec<&'static str>,
}
const PIN_IDENTITY_FIELDS: [&str; 3] = ["provider", "model", "effort"];
const PIN_BINDING_MODEL_PATHS: [(&str, &str); 2] = [("brigade", "model"), ("native", "model")];

fn binding_model<'a>(record: &'a PyValue, group: &str) -> Option<&'a PyValue> {
    record
        .get("bindings")
        .and_then(|b| b.get(group))
        .and_then(|g| g.get("model"))
}
/// `fleet_policy.pin_violations`.
pub fn pin_violations(
    current: &PyValue,
    proposed: &PyValue,
) -> Result<Vec<PinViolation>, DocError> {
    let before = parse_document(current)?;
    let after = parse_document(proposed)?;
    let Some(before_seats) = before.get("seats").and_then(|s| s.as_object()) else {
        return Ok(Vec::new());
    };
    let after_seats = after.get("seats").and_then(|s| s.as_object());
    let mut violations = Vec::new();
    let mut sorted: Vec<&(String, PyValue)> = before_seats.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    for (seat, record) in sorted {
        if !matches!(record.get("pinned"), Some(PyValue::Bool(true))) {
            continue;
        }
        let candidate =
            after_seats.and_then(|rows| rows.iter().find(|(k, _)| k == seat).map(|(_, v)| v));
        let Some(candidate) = candidate else {
            violations.push(PinViolation {
                seat: seat.clone(),
                reason: "pinned-seat-removed",
                changed: Vec::new(),
            });
            continue;
        };
        let mut changed: Vec<&'static str> = Vec::new();
        for field in PIN_IDENTITY_FIELDS {
            let before_value = record.get(field).cloned().unwrap_or(PyValue::Null);
            let after_value = candidate.get(field).cloned().unwrap_or(PyValue::Null);
            if !py_eq(&before_value, &after_value) {
                changed.push(field);
            }
        }
        for (group, key) in PIN_BINDING_MODEL_PATHS {
            let before_value = binding_model(record, group)
                .cloned()
                .unwrap_or(PyValue::Null);
            let after_value = binding_model(candidate, group)
                .cloned()
                .unwrap_or(PyValue::Null);
            if !py_eq(&before_value, &after_value) {
                changed.push(match (group, key) {
                    ("brigade", _) => "bindings.brigade.model",
                    _ => "bindings.native.model",
                });
            }
        }
        if changed.is_empty() {
            continue;
        }
        let is_pinned = matches!(candidate.get("pinned"), Some(PyValue::Bool(true)));
        violations.push(PinViolation {
            seat: seat.clone(),
            reason: if is_pinned {
                "pinned-seat-change"
            } else {
                "unpin-and-change"
            },
            changed,
        });
    }
    Ok(violations)
}

pub fn pin_errors(current: &PyValue, proposed: &PyValue) -> Result<Vec<PyValue>, DocError> {
    Ok(pin_violations(current, proposed)?
        .into_iter()
        .map(|violation| {
            obj(vec![
                sfield("code", violation.reason),
                sfield("seat", &violation.seat),
                field(
                    "changed",
                    PyValue::Array(
                        violation
                            .changed
                            .iter()
                            .map(|field_| PyValue::s(field_))
                            .collect(),
                    ),
                ),
            ])
        })
        .collect())
}

pub fn pin_refusal(current: &PyValue, proposed: &PyValue) -> Result<Option<String>, DocError> {
    let violations = pin_violations(current, proposed)?;
    if violations.is_empty() {
        return Ok(None);
    }
    let detail = violations
        .iter()
        .map(|v| format!("{}: {}", v.seat, v.reason))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(Some(format!(
        "fleet policy refuses a pinned seat change without an explicit unpin ({detail})"
    )))
}

// --- Resolution and affected scope -----------------------------------------

fn flatten_settings(settings: &PyValue) -> BTreeMap<String, PyValue> {
    let mut flat = BTreeMap::new();
    let Some(sections) = settings.as_object() else {
        return flat;
    };
    let mut sorted: Vec<&(String, PyValue)> = sections.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    for (section, body) in sorted {
        let Some(body) = body.as_object() else {
            continue;
        };
        let mut keys: Vec<&(String, PyValue)> = body.iter().collect();
        keys.sort_by(|a, b| a.0.cmp(&b.0));
        for (key, value) in keys {
            if section == "roles" && key == "chef" {
                if body.iter().any(|(k, _)| k == "orchestrator") {
                    continue;
                }
                flat.insert(format!("{section}.orchestrator"), value.clone());
                continue;
            }
            flat.insert(format!("{section}.{key}"), value.clone());
        }
    }
    flat
}

fn base_settings_flat() -> BTreeMap<String, PyValue> {
    let mut flat = BTreeMap::new();
    flat.insert("data.allow_training".into(), PyValue::Bool(false));
    flat.insert("data.retention".into(), PyValue::Null);
    flat.insert("data.allow_free".into(), PyValue::Bool(false));
    flat.insert("execution.machine".into(), PyValue::Null);
    flat.insert("execution.concurrency".into(), PyValue::Int(1));
    flat.insert("execution.timeout_seconds".into(), PyValue::Null);
    flat
}

fn nest_settings(flat: &BTreeMap<String, PyValue>) -> PyValue {
    let mut sections: Vec<(String, Vec<(String, PyValue)>)> = Vec::new();
    for (path, value) in flat {
        let (section, key) = path.split_once('.').unwrap_or((path, ""));
        if let Some((_, fields)) = sections.iter_mut().find(|(name, _)| name == section) {
            fields.push((key.to_string(), value.clone()));
        } else {
            sections.push((section.to_string(), vec![(key.to_string(), value.clone())]));
        }
    }
    sections.sort_by(|a, b| a.0.cmp(&b.0));
    obj(sections
        .into_iter()
        .map(|(section, fields)| (section, obj(fields)))
        .collect())
}

fn effective_bindings(document: &PyValue, consumer: Option<&str>, seat: &str) -> PyValue {
    let Some(record) = document
        .get("seats")
        .and_then(|seats| seats.get(seat))
        .and_then(PyValue::as_object)
    else {
        return obj(empty_bindings());
    };
    let mut bindings: Vec<(String, PyValue)> = record
        .iter()
        .find(|(k, _)| k == "bindings")
        .and_then(|(_, v)| v.as_object())
        .map(|groups| {
            groups
                .iter()
                .map(|(group, fields)| {
                    let copied = fields
                        .as_object()
                        .map(|f| PyValue::Object(f.to_vec()))
                        .unwrap_or_else(|| PyValue::Object(Vec::new()));
                    (group.clone(), copied)
                })
                .collect()
        })
        .unwrap_or_default();
    let overlay = consumer
        .and_then(|name| document.get("consumers").and_then(|c| c.get(name)))
        .and_then(|record_| record_.get("seat_bindings"))
        .and_then(|sb| sb.get(seat))
        .and_then(PyValue::as_object);
    if let Some(overlay) = overlay {
        for (group, fields) in overlay {
            let Some(fields) = fields.as_object() else {
                continue;
            };
            let target = if let Some((_, existing)) = bindings.iter_mut().find(|(k, _)| k == group)
            {
                existing
            } else {
                bindings.push((group.clone(), PyValue::Object(Vec::new())));
                &mut bindings.last_mut().expect("pushed").1
            };
            let PyValue::Object(target_fields) = target else {
                continue;
            };
            for (key, value) in fields {
                if matches!(value, PyValue::Null) {
                    continue;
                }
                if let Some((_, slot)) = target_fields.iter_mut().find(|(k, _)| k == key) {
                    *slot = value.clone();
                } else {
                    target_fields.push((key.clone(), value.clone()));
                }
            }
        }
    }
    obj(bindings)
}

struct Resolved {
    effective: PyValue,
    constraints: PyValue,
}

fn resolve_document(document: &PyValue, consumer: Option<&str>, repo: Option<&str>) -> Resolved {
    let mut layers: Vec<(String, BTreeMap<String, PyValue>)> = Vec::new();
    let mut fleet = base_settings_flat();
    let defaults = document
        .get("defaults")
        .cloned()
        .unwrap_or_else(|| PyValue::Object(Vec::new()));
    for (path, value) in flatten_settings(&defaults) {
        if !matches!(value, PyValue::Null) {
            fleet.insert(path, value);
        }
    }
    layers.push(("fleet-defaults".into(), fleet));
    let consumer_record =
        consumer.and_then(|name| document.get("consumers").and_then(|c| c.get(name)));
    let consumer_defaults = consumer_record
        .and_then(|record| record.get("default_patches"))
        .map(flatten_settings)
        .unwrap_or_default();
    layers.push((
        if let Some(name) = consumer {
            format!("consumer:{name}")
        } else {
            "consumer".into()
        },
        consumer_defaults,
    ));
    let repo_record = repo.and_then(|name| document.get("repositories").and_then(|r| r.get(name)));
    let repo_patches = repo_record
        .and_then(|record| record.get("patches"))
        .map(flatten_settings)
        .unwrap_or_default();
    layers.push((
        if let Some(name) = repo {
            format!("repo:{name}")
        } else {
            "repo".into()
        },
        repo_patches,
    ));
    layers.push(("session".into(), BTreeMap::new()));

    let mut paths: BTreeSet<String> = BTreeSet::new();
    for (_, layer) in &layers {
        for path in layer.keys() {
            paths.insert(path.clone());
        }
    }
    let mut effective_flat: BTreeMap<String, PyValue> = BTreeMap::new();
    for path in &paths {
        let mut value: Option<PyValue> = None;
        let mut winning = false;
        for (_, layer) in &layers {
            let Some(candidate) = layer.get(path) else {
                continue;
            };
            if matches!(candidate, PyValue::Null) {
                continue;
            }
            value = Some(candidate.clone());
            winning = true;
        }
        if winning {
            if let Some(value) = value {
                effective_flat.insert(path.clone(), value);
            }
        }
    }
    let privacy = repo_record
        .and_then(|record| record.get("privacy"))
        .and_then(PyValue::as_str)
        .unwrap_or("unknown")
        .to_string();
    let mut constraints = Vec::new();
    if privacy != "public"
        && matches!(
            effective_flat.get("data.allow_training"),
            Some(PyValue::Bool(true))
        )
    {
        effective_flat.insert("data.allow_training".into(), PyValue::Bool(false));
        constraints.push(obj(vec![
            sfield("rule", "repo-privacy-training"),
            sfield("effect", "deny"),
            sfield("path", "data.allow_training"),
            (
                "repository".into(),
                PyValue::opt_str(repo.map(str::to_string)),
            ),
            sfield("privacy", &privacy),
        ]));
    }
    Resolved {
        effective: nest_settings(&effective_flat),
        constraints: PyValue::Array(constraints),
    }
}

fn effective_expanded(document: &PyValue, consumer: Option<&str>, repo: Option<&str>) -> PyValue {
    let resolved = resolve_document(document, consumer, repo);
    let effective = resolved.effective;
    let mut used_seats: Vec<String> = Vec::new();
    if let Some(roles) = effective.get("roles").and_then(PyValue::as_object) {
        for (_, value) in roles {
            if let Some(seat) = value.as_str().filter(|s| !s.is_empty()) {
                used_seats.push(seat.to_string());
            }
        }
    }
    let mut seat_graph: Vec<(String, PyValue)> = Vec::new();
    let mut visited_seats: BTreeSet<String> = BTreeSet::new();
    let mut queue: Vec<String> = used_seats;
    while !queue.is_empty() {
        let seat_name = queue.remove(0);
        if visited_seats.contains(&seat_name) {
            continue;
        }
        visited_seats.insert(seat_name.clone());
        let Some(seat_record) = document
            .get("seats")
            .and_then(|seats| seats.get(&seat_name))
        else {
            seat_graph.push((seat_name, PyValue::Null));
            continue;
        };
        let bindings = effective_bindings(document, consumer, &seat_name);
        let mut seat_def = seat_record.clone();
        if let PyValue::Object(fields) = &mut seat_def {
            if let Some((_, slot)) = fields.iter_mut().find(|(k, _)| k == "bindings") {
                *slot = bindings;
            } else {
                fields.push(("bindings".into(), bindings));
            }
        }
        if let Some(fallback) = seat_record.get("fallback").and_then(PyValue::as_array) {
            for fb in fallback {
                if let Some(name) = fb.as_str() {
                    if !visited_seats.contains(name) {
                        queue.push(name.to_string());
                    }
                }
            }
        }
        seat_graph.push((seat_name, seat_def));
    }
    let repo_record = repo.and_then(|name| document.get("repositories").and_then(|r| r.get(name)));
    let repo_eligible: Option<&[PyValue]> = repo_record
        .and_then(|record| record.get("eligible_machines"))
        .and_then(PyValue::as_array);
    let routing = document
        .get("routing")
        .cloned()
        .unwrap_or_else(|| PyValue::Object(Vec::new()));
    let workload_requirements = routing
        .get("workload_requirements")
        .and_then(PyValue::as_object)
        .map(|f| f.to_vec())
        .unwrap_or_default();
    let all_machines = document
        .get("machines")
        .and_then(PyValue::as_object)
        .map(|f| f.to_vec())
        .unwrap_or_default();
    let mut applicable: BTreeSet<String> = BTreeSet::new();
    if let Some(machine) = effective
        .get("execution")
        .and_then(|e| e.get("machine"))
        .and_then(PyValue::as_str)
        .filter(|m| !m.is_empty())
    {
        applicable.insert(machine.to_string());
    }
    for (_, seat_def) in &seat_graph {
        if !seat_def.truthy() {
            continue;
        }
        let seat_machines: Vec<&str> = seat_def
            .get("eligible_machines")
            .and_then(PyValue::as_array)
            .map(|items| items.iter().filter_map(PyValue::as_str).collect())
            .unwrap_or_default();
        if !seat_machines.is_empty() {
            for machine in seat_machines {
                let allowed = match repo_eligible {
                    None => true,
                    Some([]) => true,
                    Some(list) => list.iter().any(|m| m.as_str() == Some(machine)),
                };
                if allowed {
                    applicable.insert(machine.to_string());
                }
            }
        } else {
            for (machine_name, machine_record) in &all_machines {
                if let Some(eligible) = repo_eligible.filter(|list| !list.is_empty()) {
                    if !eligible.iter().any(|m| m.as_str() == Some(machine_name)) {
                        continue;
                    }
                }
                let machine_os = machine_record
                    .get("os")
                    .and_then(PyValue::as_str)
                    .unwrap_or("unknown");
                let capabilities: BTreeSet<&str> = machine_record
                    .get("capabilities")
                    .and_then(PyValue::as_array)
                    .map(|items| items.iter().filter_map(PyValue::as_str).collect())
                    .unwrap_or_default();
                if !workload_requirements.is_empty() {
                    let mut matches_any = false;
                    for (_, requirement) in &workload_requirements {
                        let req_os = requirement
                            .get("os")
                            .and_then(PyValue::as_str)
                            .unwrap_or("unknown");
                        if req_os != "unknown" && machine_os != "unknown" && machine_os != req_os {
                            continue;
                        }
                        let req_caps: BTreeSet<&str> = requirement
                            .get("capabilities")
                            .and_then(PyValue::as_array)
                            .map(|items| items.iter().filter_map(PyValue::as_str).collect())
                            .unwrap_or_default();
                        if !req_caps.is_empty() && !req_caps.is_subset(&capabilities) {
                            continue;
                        }
                        matches_any = true;
                        break;
                    }
                    if !matches_any {
                        continue;
                    }
                }
                applicable.insert(machine_name.clone());
            }
        }
    }
    let mut machine_graph: Vec<(String, PyValue)> = Vec::new();
    let mut visited_machines: BTreeSet<String> = BTreeSet::new();
    let mut machine_queue: Vec<String> = applicable.into_iter().collect();
    while !machine_queue.is_empty() {
        let machine_name = machine_queue.remove(0);
        if visited_machines.contains(&machine_name) {
            continue;
        }
        visited_machines.insert(machine_name.clone());
        let machine_record = all_machines
            .iter()
            .find(|(k, _)| k == &machine_name)
            .map(|(_, v)| v);
        let Some(machine_record) = machine_record else {
            machine_graph.push((machine_name, PyValue::Null));
            continue;
        };
        machine_graph.push((machine_name, machine_record.clone()));
        if let Some(fallback) = machine_record.get("fallback").and_then(PyValue::as_array) {
            for fb in fallback {
                if let Some(name) = fb.as_str() {
                    if !visited_machines.contains(name) {
                        machine_queue.push(name.to_string());
                    }
                }
            }
        }
    }
    let consumer_record =
        consumer.and_then(|name| document.get("consumers").and_then(|c| c.get(name)));
    let consumer_meta = match consumer_record {
        Some(record) if record.truthy() => PyValue::Object(vec![
            (
                "reload".into(),
                record.get("reload").cloned().unwrap_or(PyValue::Null),
            ),
            (
                "coverage".into(),
                record.get("coverage").cloned().unwrap_or(PyValue::Null),
            ),
            (
                "adapter_version".into(),
                record
                    .get("adapter_version")
                    .cloned()
                    .unwrap_or(PyValue::Null),
            ),
        ]),
        _ => PyValue::Null,
    };
    let mut pools = Vec::new();
    for (seat_name, seat_def) in &seat_graph {
        if let Some(pool) = seat_def.get("quota_pool").filter(|v| v.truthy()) {
            let Some(pool_name) = pool.as_str() else {
                continue;
            };
            let value = routing
                .get("quota_pools")
                .and_then(|p| p.get(pool_name))
                .cloned()
                .unwrap_or(PyValue::Null);
            pools.push((seat_name.clone(), value));
        }
    }
    let routing_summary = obj(vec![
        field(
            "enabled",
            routing
                .get("enabled")
                .cloned()
                .unwrap_or(PyValue::Bool(false)),
        ),
        field(
            "telemetry_ttl_seconds",
            routing
                .get("telemetry_ttl_seconds")
                .cloned()
                .unwrap_or(PyValue::Null),
        ),
        field(
            "reservation_ttl_seconds",
            routing
                .get("reservation_ttl_seconds")
                .cloned()
                .unwrap_or(PyValue::Null),
        ),
        field(
            "quota_reserve_percent",
            routing
                .get("quota_reserve_percent")
                .cloned()
                .unwrap_or(PyValue::Null),
        ),
        field(
            "agent_session_weight",
            routing
                .get("agent_session_weight")
                .cloned()
                .unwrap_or(PyValue::Float(0.0)),
        ),
        field(
            "workload_requirements",
            PyValue::Object(workload_requirements.clone()),
        ),
        field("pools", PyValue::Object(pools)),
    ]);
    obj(vec![
        ("effective".into(), effective),
        ("constraints".into(), resolved.constraints),
        ("consumer".into(), consumer_meta),
        ("seats".into(), PyValue::Object(seat_graph)),
        ("machines".into(), PyValue::Object(machine_graph)),
        ("routing".into(), routing_summary),
    ])
}

fn session_rows(
    c: &rusqlite::Connection,
) -> Result<Vec<(String, String, Option<String>)>, rusqlite::Error> {
    let mut stmt = c.prepare(
        "SELECT session_id, consumer, repo_identity FROM fleet_policy_sessions ORDER BY session_id",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?,
        ))
    })?;
    rows.collect()
}

/// `fleet_hub_policy._affected`.
pub fn affected(
    c: &rusqlite::Connection,
    current: &PyValue,
    proposed: &PyValue,
) -> Result<PyValue, rusqlite::Error> {
    let mut consumer_names: BTreeSet<String> = BTreeSet::new();
    for side in [current, proposed] {
        if let Some(rows) = side.get("consumers").and_then(PyValue::as_object) {
            for (name, _) in rows {
                consumer_names.insert(name.clone());
            }
        }
    }
    let mut repository_names: BTreeSet<String> = BTreeSet::new();
    for side in [current, proposed] {
        if let Some(rows) = side.get("repositories").and_then(PyValue::as_object) {
            for (name, _) in rows {
                repository_names.insert(name.clone());
            }
        }
    }
    let changed_consumers: Vec<String> = consumer_names
        .iter()
        .filter(|consumer| {
            let before = effective_expanded(current, Some(consumer), None);
            let after = effective_expanded(proposed, Some(consumer), None);
            !py_eq(&before, &after)
        })
        .cloned()
        .collect();
    let mut changed_repositories = Vec::new();
    for repo in &repository_names {
        let before = effective_expanded(current, None, Some(repo));
        let after = effective_expanded(proposed, None, Some(repo));
        if !py_eq(&before, &after) {
            changed_repositories.push(repo.clone());
            continue;
        }
        for consumer in &changed_consumers {
            let mut before = effective_expanded(current, Some(consumer), Some(repo));
            let mut after = effective_expanded(proposed, Some(consumer), Some(repo));
            if let PyValue::Object(fields) = &mut before {
                if let Some((_, slot)) = fields.iter_mut().find(|(k, _)| k == "consumer") {
                    *slot = PyValue::Null;
                }
            }
            if let PyValue::Object(fields) = &mut after {
                if let Some((_, slot)) = fields.iter_mut().find(|(k, _)| k == "consumer") {
                    *slot = PyValue::Null;
                }
            }
            if !py_eq(&before, &after) {
                changed_repositories.push(repo.clone());
                break;
            }
        }
    }
    let sessions = session_rows(c)?;
    let changed_sessions: Vec<String> = sessions
        .iter()
        .filter(|(_, consumer, repo_identity)| {
            let before = effective_expanded(current, Some(consumer), repo_identity.as_deref());
            let after = effective_expanded(proposed, Some(consumer), repo_identity.as_deref());
            !py_eq(&before, &after)
        })
        .map(|(session_id, _, _)| session_id.clone())
        .collect();
    Ok(obj(vec![
        ("consumers".into(), names_py(&changed_consumers)),
        ("repositories".into(), names_py(&changed_repositories)),
        ("sessions".into(), names_py(&changed_sessions)),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::parse_json;

    fn parse(raw: &str) -> Result<PyValue, DocError> {
        parse_document(&parse_json(raw).unwrap())
    }

    #[test]
    fn validation_errors_match_python_messages() {
        assert_eq!(
            parse("[]").unwrap_err().0,
            "fleet policy document must be a JSON object"
        );
        assert_eq!(
            parse(r#"{"schema":"x"}"#).unwrap_err().0,
            "fleet policy field 'schema' must be 'brigade.fleet_policy.v1'"
        );
        assert_eq!(
            parse(r#"{"schema":"brigade.fleet_policy.v1","defaults":{"execution":{"timeout":1}}}"#)
                .unwrap_err()
                .0,
            "unknown settings key(s) in defaults.execution: timeout"
        );
        assert_eq!(
            parse(r#"{"schema":"brigade.fleet_policy.v1","machines":{"a":{"node_id":"n"},"b":{"node_id":"n"}}}"#)
                .unwrap_err()
                .0,
            "fleet policy machine node_id 'n' is mapped to both 'a' and 'b'"
        );
        assert_eq!(
            parse(r#"{"schema":"brigade.fleet_policy.v1","repositories":{"r/x":{"privacy":"public"},"R/X.git":{"privacy":"public"}}}"#)
                .unwrap_err()
                .0,
            "fleet policy repository identities 'R/X.git' and 'r/x' collide after normalization"
        );
        assert_eq!(
            parse(r#"{"schema":"brigade.fleet_policy.v1","seats":{"s":{"provider":"p","model":"m","pinned":"yes"}}}"#)
                .unwrap_err()
                .0,
            "fleet policy seat 's' field 'pinned' must be a boolean"
        );
        assert_eq!(
            parse(r#"{"schema":"brigade.fleet_policy.v1","seats":{"s":{"provider":"p","model":"opencode/muse-spark-1.3-contributor-free","cost_class":"paid"}}}"#)
                .unwrap_err()
                .0,
            "fleet policy seat 's' contradicts contributor terms: cannot claim cost_class 'paid'"
        );
        assert!(parse(r#"{"schema":"brigade.fleet_policy.v1","memory":{"auto_apply":true,"curation_owner":"hub","evidence_freshness_seconds":1,"tier0_op_classes":["append_evidence"],"reflect_principals":["p"]}}"#)
            .map(|d| d.get("memory").is_some())
            .unwrap());
        assert!(
            parse(r#"{"schema":"brigade.fleet_policy.v1","owners":null,"pr_rules":null}"#)
                .unwrap()
                .get("owners")
                .is_none()
        );
    }

    #[test]
    fn canonical_roles_and_diff_are_stable() {
        let raw = parse_json(
            r#"{"schema":"brigade.fleet_policy.v1","defaults":{"roles":{"chef":"seat-a"}},"seats":{"seat-a":{"provider":"p","model":"m"}}}"#,
        )
        .unwrap();
        let canonical = canonical_role_document(&raw).unwrap();
        let roles = canonical
            .get("defaults")
            .and_then(|d| d.get("roles"))
            .unwrap();
        assert!(roles.get("chef").is_none());
        assert_eq!(
            roles.get("orchestrator").and_then(PyValue::as_str),
            Some("seat-a")
        );
        let diff = diff_documents(
            &parse(r#"{"schema":"brigade.fleet_policy.v1"}"#).unwrap(),
            &canonical,
        )
        .unwrap();
        let text = diff.to_json();
        assert!(text.contains("defaults.roles.orchestrator"));
        assert!(text.contains("seats.seat-a.provider"));
    }

    #[test]
    fn pins_refuse_identity_moves_and_repr_escapes() {
        let pinned = parse(
            r#"{"schema":"brigade.fleet_policy.v1","seats":{"s":{"provider":"p","model":"m","pinned":true}}}"#,
        )
        .unwrap();
        let changed = parse(
            r#"{"schema":"brigade.fleet_policy.v1","seats":{"s":{"provider":"p","model":"m2","pinned":true}}}"#,
        )
        .unwrap();
        let violations = pin_violations(&pinned, &changed).unwrap();
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].reason, "pinned-seat-change");
        assert_eq!(violations[0].changed, vec!["model"]);
        let message = pin_refusal(&pinned, &changed).unwrap().unwrap();
        assert!(message.contains("s: pinned-seat-change"));
        assert_eq!(py_repr("it's"), "\"it's\"");
        assert_eq!(py_repr("a'b\"c"), "'a\\'b\"c'");
    }
}
