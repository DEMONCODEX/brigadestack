//! Python-compatible query string, limit, cursor and path-segment parsing.

use super::{WErr, WResult, compact_json, py_object};
use crate::policy::PyValue;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

/// Python `parse_qs(query, keep_blank_values=True)` reduced to last value per
/// key, keeping first-occurrence insertion order.
#[derive(Clone, Debug, Default)]
pub struct Query(Vec<(String, String)>);

impl Query {
    pub fn parse(raw: Option<&str>) -> Self {
        let mut fields: Vec<(String, String)> = Vec::new();
        let Some(raw) = raw else {
            return Self(fields);
        };
        for field in raw.split('&') {
            if field.is_empty() {
                continue;
            }
            let (name, value) = match field.split_once('=') {
                Some((name, value)) => (name, value),
                None => (field, ""),
            };
            let key = unquote_plus(name);
            let value = unquote_plus(value);
            if let Some((_, existing)) = fields.iter_mut().find(|(entry, _)| *entry == key) {
                *existing = value;
            } else {
                fields.push((key, value));
            }
        }
        Self(fields)
    }
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
    /// `_validate_query`: the first unknown key in insertion order refuses.
    pub fn validate(&self, allowed: &[&str]) -> WResult<()> {
        for (key, _) in &self.0 {
            if !allowed.contains(&key.as_str()) {
                return Err(WErr::unknown_field(key));
            }
        }
        Ok(())
    }
}

pub fn unquote_plus(raw: &str) -> String {
    unquote_bytes(raw, true)
}

/// Python `urllib.parse.unquote` for one path segment (no plus translation).
pub fn unquote_path_segment(raw: &str) -> String {
    unquote_bytes(raw, false)
}

fn unquote_bytes(raw: &str, plus: bool) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        if plus && byte == b'+' {
            out.push(b' ');
            i += 1;
        } else if byte == b'%' && i + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((high << 4) | low);
                i += 3;
                continue;
            }
            out.push(byte);
            i += 1;
        } else {
            out.push(byte);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// `worklore_http._bounded_limit`: only the digit count is checked here; the
/// store owns the numeric range and message.
pub fn precheck_limit_len(value: Option<&str>, maximum: usize) -> WResult<()> {
    if let Some(raw) = value {
        if raw.chars().count() > 10 {
            return Err(WErr::field_bound(&format!(
                "limit must be an integer from 1 to {maximum}"
            )));
        }
    }
    Ok(())
}

pub fn parse_limit(value: Option<&str>, default: usize, maximum: usize) -> WResult<usize> {
    let raw = match value {
        Some(value) => value,
        None => return Ok(default),
    };
    if raw.chars().count() > 10 || raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WErr::field_bound(&format!(
            "limit must be an integer from 1 to {maximum}"
        )));
    }
    let parsed: usize = raw
        .parse()
        .map_err(|_| WErr::field_bound(&format!("limit must be an integer from 1 to {maximum}")))?;
    if parsed < 1 || parsed > maximum {
        return Err(WErr::field_bound(&format!(
            "limit must be an integer from 1 to {maximum}"
        )));
    }
    Ok(parsed)
}

/// `_bounded_cursor`: refuse an oversized cursor before decoding.
pub fn bounded_cursor(value: Option<&str>, maximum_chars: usize) -> WResult<Option<&str>> {
    match value {
        None => Ok(None),
        Some(raw) => {
            if raw.chars().count() > maximum_chars {
                return Err(WErr::field_bound("cursor is invalid"));
            }
            Ok(Some(raw))
        }
    }
}

pub fn parse_bool(value: &str, field: &str) -> WResult<bool> {
    match value.to_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(WErr::field_bound(&format!("{field} must be a boolean"))),
    }
}

/// Decoded page cursor.
#[derive(Clone, Debug)]
pub struct Cursor {
    fields: Vec<(String, String)>,
}

impl Cursor {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
    /// `_cursor_seq`: a non-negative decimal sequence string.
    pub fn seq(&self) -> WResult<i64> {
        let raw = self.get("seq").unwrap_or("");
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(WErr::field_bound("cursor is invalid"));
        }
        raw.parse::<i64>()
            .map_err(|_| WErr::field_bound("request field is out of bounds"))
    }
}

pub fn decode_cursor(value: &str, kind: &str, fields: &[&str]) -> WResult<Cursor> {
    let invalid = || WErr::field_bound("cursor is invalid");
    if value.is_empty() || !value.is_ascii() {
        return Err(invalid());
    }
    let translated: String = value
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .map(|ch| match ch {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    let padding = (4 - translated.len() % 4) % 4;
    let padded = format!("{translated}{}", "=".repeat(padding));
    let bytes = STANDARD.decode(padded.as_bytes()).map_err(|_| invalid())?;
    let text = String::from_utf8(bytes).map_err(|_| invalid())?;
    let payload: PyValue = serde_json::from_str(&text).map_err(|_| invalid())?;
    let PyValue::Object(entries) = payload else {
        return Err(invalid());
    };
    let lookup = |name: &str| {
        entries
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    };
    match lookup("kind") {
        Some(PyValue::Str(found)) if found == kind => {}
        _ => return Err(invalid()),
    }
    let Some(PyValue::Object(values)) = lookup("values") else {
        return Err(invalid());
    };
    if values.len() != fields.len() {
        return Err(invalid());
    }
    let mut decoded = Vec::with_capacity(fields.len());
    for field in fields {
        let Some((_, PyValue::Str(value))) = values.iter().find(|(key, _)| key == field) else {
            return Err(invalid());
        };
        decoded.push(((*field).to_string(), value.clone()));
    }
    Ok(Cursor { fields: decoded })
}

/// `_encode_cursor`: compact sorted-key JSON with ASCII escapes, then URL-safe
/// base64 without padding.
pub fn encode_cursor(kind: &str, values: &[(&str, String)]) -> String {
    let entries: Vec<(String, PyValue)> = values
        .iter()
        .map(|(key, value)| ((*key).to_string(), PyValue::s(value)))
        .collect();
    let payload = py_object(vec![
        ("kind", PyValue::s(kind)),
        ("values", PyValue::Object(entries)),
    ]);
    let json = compact_json(&payload, true, true);
    URL_SAFE_NO_PAD.encode(json.as_bytes())
}

/// `safe_text`'s query-relevant checks for `work_id` and `event_type`.
pub fn require_text<'a>(value: &'a str, field: &str, max_len: usize) -> WResult<&'a str> {
    if contains_controls(value) {
        return Err(WErr::field_bound(&format!(
            "{field} must not contain control characters"
        )));
    }
    let length = value.chars().count();
    if length < 1 || length > max_len {
        return Err(WErr::field_bound(&format!(
            "{field} must be 1 to {max_len} characters"
        )));
    }
    if contains_private_path(value) {
        return Err(WErr::new(
            "private-data",
            format!("{field} must not contain a private home path"),
        ));
    }
    if contains_credential(value) {
        return Err(WErr::new(
            "private-data",
            format!("{field} must not contain a credential-shaped value"),
        ));
    }
    Ok(value)
}

pub fn assert_no_private_data(value: &str, field: &str) -> WResult<()> {
    if contains_private_path(value) {
        return Err(WErr::new(
            "private-data",
            format!("{field} must not contain a private home path"),
        ));
    }
    if contains_credential(value) {
        return Err(WErr::new(
            "private-data",
            format!("{field} must not contain a credential-shaped value"),
        ));
    }
    Ok(())
}

pub fn contains_controls(value: &str) -> bool {
    value
        .chars()
        .any(|ch| ch < '\u{20}' || ('\u{7f}'..='\u{9f}').contains(&ch))
}

fn contains_private_path(value: &str) -> bool {
    let lowered = value.to_lowercase();
    for marker in [
        "%userprofile%",
        "%homepath%",
        "%homedrive%",
        "%appdata%",
        "%localappdata%",
        "$env:userprofile",
    ] {
        if lowered.contains(marker) {
            return true;
        }
    }
    let bytes = value.as_bytes();
    for (index, _) in value.match_indices(['/', '\\']) {
        let base_start =
            if index >= 2 && bytes[index - 1] == b':' && bytes[index - 2].is_ascii_alphabetic() {
                index - 2
            } else {
                index
            };
        if base_start > 0 {
            let before = bytes[base_start - 1];
            if before.is_ascii_alphanumeric() || before == b'_' || before == b'-' {
                continue;
            }
        }
        let rest = &bytes[index + 1..];
        for keyword in [b"home".as_slice(), b"users", b"root"] {
            if rest.len() >= keyword.len() && rest[..keyword.len()].eq_ignore_ascii_case(keyword) {
                let after = rest.get(keyword.len()).copied();
                if after.is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-')) {
                    return true;
                }
            }
        }
    }
    false
}

fn run_len(bytes: &[u8], start: usize, allowed: impl Fn(u8) -> bool) -> usize {
    bytes[start..].iter().take_while(|b| allowed(**b)).count()
}

fn word_boundary_before(bytes: &[u8], index: usize) -> bool {
    index == 0 || !(bytes[index - 1].is_ascii_alphanumeric() || bytes[index - 1] == b'_')
}

fn word_boundary_after(bytes: &[u8], end: usize) -> bool {
    end >= bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
}

fn contains_credential(value: &str) -> bool {
    let bytes = value.as_bytes();
    let len = bytes.len();
    for index in 0..len {
        let rest = &bytes[index..];
        // gh[pousr]_[A-Za-z0-9]{16,}
        if rest.len() >= 4
            && rest[0] == b'g'
            && rest[1] == b'h'
            && matches!(rest[2], b'p' | b'o' | b'u' | b's' | b'r')
            && rest[3] == b'_'
            && run_len(bytes, index + 4, |b| b.is_ascii_alphanumeric()) >= 16
        {
            return true;
        }
        if rest.starts_with(b"github_pat_")
            && run_len(bytes, index + 11, |b| {
                b.is_ascii_alphanumeric() || b == b'_'
            }) >= 20
        {
            return true;
        }
        // xox[abopsr]-[A-Za-z0-9-]{10,}
        if rest.len() >= 5
            && rest.starts_with(b"xox")
            && matches!(rest[3], b'a' | b'b' | b'o' | b'p' | b's' | b'r')
            && rest[4] == b'-'
            && run_len(bytes, index + 5, |b| b.is_ascii_alphanumeric() || b == b'-') >= 10
        {
            return true;
        }
        if word_boundary_before(bytes, index) {
            if rest.starts_with(b"sk-")
                && run_len(bytes, index + 3, |b| {
                    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
                }) >= 20
            {
                return true;
            }
            if rest.len() >= 20
                && (rest.starts_with(b"AKIA") || rest.starts_with(b"ASIA"))
                && rest[4..20]
                    .iter()
                    .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
                && word_boundary_after(bytes, index + 20)
            {
                return true;
            }
            if rest.starts_with(b"AIza")
                && run_len(bytes, index + 4, |b| {
                    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
                }) >= 30
            {
                return true;
            }
            if rest.starts_with(b"glpat-")
                && run_len(bytes, index + 6, |b| {
                    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
                }) >= 16
            {
                return true;
            }
            if rest.starts_with(b"eyJ") && jwt_like(bytes, index + 3) {
                return true;
            }
        }
        // PEM private key header.
        if rest.starts_with(b"-----BEGIN ") {
            let mut cursor = index + 11;
            while cursor < len && (bytes[cursor] == b' ' || bytes[cursor].is_ascii_uppercase()) {
                cursor += 1;
            }
            if bytes[cursor..].starts_with(b"PRIVATE KEY-----") {
                return true;
            }
        }
        // URL userinfo: //[^\s/@]+:[^\s/@]+@
        if rest.starts_with(b"//") {
            let mut cursor = index + 2;
            let first_start = cursor;
            while cursor < len
                && !bytes[cursor].is_ascii_whitespace()
                && bytes[cursor] != b'/'
                && bytes[cursor] != b'@'
            {
                if bytes[cursor] == b':' && cursor > first_start {
                    let second = cursor + 1;
                    let mut end = second;
                    while end < len
                        && !bytes[end].is_ascii_whitespace()
                        && bytes[end] != b'/'
                        && bytes[end] != b'@'
                    {
                        end += 1;
                    }
                    if end > second && end < len && bytes[end] == b'@' {
                        return true;
                    }
                }
                cursor += 1;
            }
        }
        // Credential-like assignment, case-insensitive keyword.
        for keyword in [
            "api_key",
            "api-key",
            "apikey",
            "secret",
            "password",
            "passwd",
            "access_token",
            "access-token",
            "accesstoken",
            "auth_token",
            "auth-token",
            "authtoken",
            "token",
        ] {
            let key_bytes = keyword.as_bytes();
            if rest.len() >= key_bytes.len()
                && rest[..key_bytes.len()].eq_ignore_ascii_case(key_bytes)
                && assignment_tail(bytes, index + key_bytes.len())
            {
                return true;
            }
        }
    }
    false
}

fn jwt_like(bytes: &[u8], start: usize) -> bool {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let mut cursor = start;
    let first = run_len(bytes, cursor, allowed);
    if first < 8 {
        return false;
    }
    cursor += first;
    if bytes.get(cursor) != Some(&b'.') {
        return false;
    }
    cursor += 1;
    let second = run_len(bytes, cursor, allowed);
    if second < 8 {
        return false;
    }
    cursor += second;
    if bytes.get(cursor) != Some(&b'.') {
        return false;
    }
    cursor += 1;
    run_len(bytes, cursor, allowed) >= 8
}

fn assignment_tail(bytes: &[u8], start: usize) -> bool {
    let mut cursor = start;
    if matches!(bytes.get(cursor), Some(b'"' | b'\'')) {
        cursor += 1;
    }
    while cursor < bytes.len() && (bytes[cursor].is_ascii_whitespace() || bytes[cursor] >= 0x80) {
        cursor += 1;
    }
    if !matches!(bytes.get(cursor), Some(b':' | b'=')) {
        return false;
    }
    cursor += 1;
    while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
        cursor += 1;
    }
    if matches!(bytes.get(cursor), Some(b'"' | b'\'')) {
        cursor += 1;
    }
    let value_len = run_len(bytes, cursor, |b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
    });
    value_len >= 16
}
