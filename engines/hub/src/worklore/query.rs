//! Python-compatible query string, limit, cursor and path-segment parsing.

use super::{WErr, WResult, compact_json, py_object};
use crate::policy::PyValue;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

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

/// Unicode decimal digits (category Nd) zero code points from Python 3.12's
/// Unicode 15.0 tables. Each block is 0..=9 contiguous, matching `int()`'s
/// acceptance of `str.isdecimal()` digits.
const DECIMAL_ZEROS: [u32; 68] = [
    0x30, 0x660, 0x6F0, 0x7C0, 0x966, 0x9E6, 0xA66, 0xAE6, 0xB66, 0xBE6, 0xC66, 0xCE6, 0xD66,
    0xDE6, 0xE50, 0xED0, 0xF20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90,
    0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0, 0xFF10,
    0x104A0, 0x10D30, 0x11066, 0x110F0, 0x11136, 0x111D0, 0x112F0, 0x11450, 0x114D0, 0x11650,
    0x116C0, 0x11730, 0x118E0, 0x11950, 0x11C50, 0x11D50, 0x11DA0, 0x11F50, 0x16A60, 0x16AC0,
    0x16B50, 0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6, 0x1E140, 0x1E2F0, 0x1E4F0, 0x1E950,
    0x1FBF0,
];

/// Characters where Python `str.isdigit()` is true but `int()` rejects them
/// (Unicode `No`/`Nl` digit-like code points), so the HTTP adapter maps them
/// to the generic out-of-bounds refusal.
const NON_DECIMAL_DIGITS: [(u32, u32); 20] = [
    (0xB2, 0xB3),
    (0xB9, 0xB9),
    (0x1369, 0x1371),
    (0x19DA, 0x19DA),
    (0x2070, 0x2070),
    (0x2074, 0x2079),
    (0x2080, 0x2089),
    (0x2460, 0x2468),
    (0x2474, 0x247C),
    (0x2488, 0x2490),
    (0x24EA, 0x24EA),
    (0x24F5, 0x24FD),
    (0x24FF, 0x24FF),
    (0x2776, 0x277E),
    (0x2780, 0x2788),
    (0x278A, 0x2792),
    (0x10A40, 0x10A43),
    (0x10E60, 0x10E68),
    (0x11052, 0x1105A),
    (0x1F100, 0x1F10A),
];

pub fn py_decimal_value(ch: char) -> Option<u32> {
    let code = ch as u32;
    DECIMAL_ZEROS
        .iter()
        .find(|&&zero| code >= zero && code <= zero + 9)
        .map(|&zero| code - zero)
}

/// Python `str.isdigit()`.
pub fn py_is_digit(ch: char) -> bool {
    py_decimal_value(ch).is_some()
        || NON_DECIMAL_DIGITS
            .iter()
            .any(|&(low, high)| ch as u32 >= low && ch as u32 <= high)
}

/// Python `int(raw)` for a non-empty string whose characters all satisfy
/// `str.isdigit()`. Returns `None` for non-decimal digits or integers wider
/// than SQLite's 64-bit binding range.
pub fn parse_py_digit_int(raw: &str) -> Option<i64> {
    if raw.is_empty() || !raw.chars().all(py_is_digit) {
        return None;
    }
    let mut value: i64 = 0;
    for ch in raw.chars() {
        let digit = py_decimal_value(ch)?;
        value = value.checked_mul(10)?.checked_add(i64::from(digit))?;
    }
    Some(value)
}

/// `_cursor_seq` / `_burn_cursor_key`: `str.isdigit()` failure is
/// `cursor is invalid`; a digit-like value `int()` cannot parse or bind is
/// the generic out-of-bounds refusal.
pub fn cursor_int(raw: &str) -> WResult<i64> {
    if raw.is_empty() || !raw.chars().all(py_is_digit) {
        return Err(WErr::field_bound("cursor is invalid"));
    }
    parse_py_digit_int(raw).ok_or_else(|| WErr::field_bound("request field is out of bounds"))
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
    let limit_error =
        || WErr::field_bound(&format!("limit must be an integer from 1 to {maximum}"));
    if raw.chars().count() > 10 || raw.is_empty() || !raw.chars().all(py_is_digit) {
        return Err(limit_error());
    }
    // Python calls `int(value)` after `isdigit()`; digit-like characters
    // outside category Nd escape as ValueError -> "request field is out of
    // bounds" in `worklore_http.handle`.
    let Some(parsed) = parse_py_digit_int(raw) else {
        return Err(WErr::field_bound("request field is out of bounds"));
    };
    if parsed < 1 || parsed > maximum as i64 {
        return Err(limit_error());
    }
    Ok(parsed as usize)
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
    /// `_cursor_seq`: a non-negative decimal sequence string with Python's
    /// Unicode-digit `isdigit()`/`int()` acceptance.
    pub fn seq(&self) -> WResult<i64> {
        cursor_int(self.get("seq").unwrap_or(""))
    }
}

/// Python `base64.b64decode` (non-strict) after URL-safe alphabet translation:
/// discard non-alphabet bytes, then apply padding rules and decode while
/// ignoring non-zero trailing bits.
fn py_b64decode(padded: &str) -> Option<Vec<u8>> {
    let mut filtered: Vec<u8> = Vec::with_capacity(padded.len());
    for byte in padded.bytes() {
        let mapped = match byte {
            b'-' => b'+',
            b'_' => b'/',
            other => other,
        };
        if mapped.is_ascii_alphanumeric() || matches!(mapped, b'+' | b'/' | b'=') {
            filtered.push(mapped);
        }
    }
    let pad_start = filtered.iter().position(|&byte| byte == b'=');
    let data_end = pad_start.unwrap_or(filtered.len());
    let data = &filtered[..data_end];
    let pad_count = if pad_start.is_some() {
        filtered[data_end..]
            .iter()
            .filter(|&&byte| byte == b'=')
            .count()
    } else {
        0
    };
    let remainder = data.len() % 4;
    if remainder == 1 {
        return None;
    }
    if pad_count == 0 {
        if remainder != 0 {
            return None;
        }
    } else {
        let needed = (4 - remainder) % 4;
        if pad_count < needed {
            return None;
        }
    }
    let mut out = Vec::with_capacity(data.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &byte in data {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

pub fn decode_cursor(value: &str, kind: &str, fields: &[&str]) -> WResult<Cursor> {
    let invalid = || WErr::field_bound("cursor is invalid");
    if value.is_empty() || !value.is_ascii() {
        return Err(invalid());
    }
    // Python computes padding from the raw value length before b64decode
    // discards non-alphabet characters, so whitespace is not stripped first.
    let padding = (4 - value.len() % 4) % 4;
    let padded = format!("{value}{}", "=".repeat(padding));
    let bytes = py_b64decode(&padded).ok_or_else(invalid)?;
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
        // PEM private key header: -----BEGIN [A-Z ]*PRIVATE KEY-----
        if rest.starts_with(b"-----BEGIN ") {
            let mut cursor = index + 11;
            while cursor < len {
                if bytes[cursor..].starts_with(b"PRIVATE KEY-----") {
                    return true;
                }
                if !(bytes[cursor] == b' ' || bytes[cursor].is_ascii_uppercase()) {
                    break;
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
                && assignment_tail(&value[index + key_bytes.len()..])
            {
                return true;
            }
        }
    }
    contains_url_userinfo(value)
}

/// URL userinfo: `//[^\s/@]+:[^\s/@]+@` with Python `\s` semantics.
fn contains_url_userinfo(value: &str) -> bool {
    if !value.contains("//") {
        return false;
    }
    let chars: Vec<char> = value.chars().collect();
    for index in 0..chars.len().saturating_sub(1) {
        if chars[index] != '/' || chars[index + 1] != '/' {
            continue;
        }
        let mut cursor = index + 2;
        let first_start = cursor;
        while cursor < chars.len() {
            let ch = chars[cursor];
            if crate::wire::py_space(ch) || ch == '/' || ch == '@' {
                break;
            }
            if ch == ':' && cursor > first_start {
                let second = cursor + 1;
                let mut end = second;
                while end < chars.len() {
                    let next = chars[end];
                    if crate::wire::py_space(next) || next == '/' || next == '@' {
                        break;
                    }
                    end += 1;
                }
                if end > second && end < chars.len() && chars[end] == '@' {
                    return true;
                }
            }
            cursor += 1;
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

fn assignment_tail(tail: &str) -> bool {
    let mut chars = tail.chars().peekable();
    if matches!(chars.peek(), Some('"' | '\'')) {
        chars.next();
    }
    while matches!(chars.peek(), Some(&ch) if crate::wire::py_space(ch)) {
        chars.next();
    }
    if !matches!(chars.next(), Some(':' | '=')) {
        return false;
    }
    while matches!(chars.peek(), Some(&ch) if crate::wire::py_space(ch)) {
        chars.next();
    }
    if matches!(chars.peek(), Some('"' | '\'')) {
        chars.next();
    }
    let mut value_len = 0;
    for ch in chars {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/' | '+' | '=') {
            value_len += 1;
        } else {
            break;
        }
    }
    value_len >= 16
}

#[cfg(test)]
mod tests {
    use super::*;

    fn burn_cursor() -> String {
        encode_cursor(
            "burn",
            &[
                ("burn_rank", "2".into()),
                ("spend_by", "".into()),
                ("ready_at", "t".into()),
                ("work_id", "w".into()),
            ],
        )
    }

    #[test]
    fn credential_patterns_match_python_shapes() {
        let pem = |label: &str| format!("-----BEGIN {label}PRIVATE KEY-----");
        for label in ["", "RSA ", "ENCRYPTED ", " "] {
            let value = pem(label);
            assert!(contains_credential(&value), "{value}");
        }
        for value in [
            "-----BEGIN PUBLIC KEY-----",
            "-----BEGIN CERTIFICATE-----",
            "-----BEGIN private key-----",
        ] {
            assert!(!contains_credential(value), "{value}");
        }
        let nbsp = '\u{00a0}';
        assert!(contains_credential(&format!(
            "token:{nbsp}{}",
            "a".repeat(16)
        )));
        assert!(contains_credential(&format!(
            "token{nbsp}:{}",
            "a".repeat(16)
        )));
        assert!(contains_credential("//user:pass@host/path"));
        assert!(!contains_credential(&format!(
            "//user:pass{nbsp}@host/path"
        )));
        assert!(!contains_credential(&format!(
            "//user{nbsp}:pass@host/path"
        )));
        assert!(!contains_credential(&format!("tokené:{}", "a".repeat(16))));
    }

    #[test]
    fn limits_accept_python_digits_and_map_errors() {
        assert_eq!(parse_limit(Some("1"), 50, 100).unwrap(), 1);
        assert_eq!(parse_limit(Some("١"), 50, 100).unwrap(), 1);
        assert_eq!(parse_limit(Some("２"), 50, 100).unwrap(), 2);
        assert_eq!(parse_limit(Some("０٥"), 50, 100).unwrap(), 5);
        let error = parse_limit(Some("²"), 50, 100).unwrap_err();
        assert_eq!(error.message, "request field is out of bounds");
        let error = parse_limit(Some("½"), 50, 100).unwrap_err();
        assert_eq!(error.message, "limit must be an integer from 1 to 100");
        let error = parse_limit(Some("101"), 50, 100).unwrap_err();
        assert_eq!(error.message, "limit must be an integer from 1 to 100");
        let error = parse_limit(Some("99999999999"), 50, 100).unwrap_err();
        assert_eq!(error.message, "limit must be an integer from 1 to 100");
        let error = parse_limit(Some("²"), 20, 50).unwrap_err();
        assert_eq!(error.message, "request field is out of bounds");
    }

    #[test]
    fn cursor_int_accepts_unicode_decimal_digits() {
        assert_eq!(cursor_int("٢٥").unwrap(), 25);
        assert_eq!(cursor_int("１２").unwrap(), 12);
        assert_eq!(
            cursor_int("²").unwrap_err().message,
            "request field is out of bounds"
        );
        assert_eq!(cursor_int("½").unwrap_err().message, "cursor is invalid");
        assert_eq!(cursor_int("").unwrap_err().message, "cursor is invalid");
        assert_eq!(
            cursor_int("999999999999999999999999999999")
                .unwrap_err()
                .message,
            "request field is out of bounds"
        );
    }

    #[test]
    fn cursor_base64_matches_python_non_strict_decoding() {
        let encoded = burn_cursor();
        assert_eq!(encoded.len() % 4, 2);
        assert!(
            decode_cursor(
                &encoded,
                "burn",
                &["burn_rank", "spend_by", "ready_at", "work_id"]
            )
            .is_ok()
        );
        let padded = format!("{encoded}==");
        assert!(
            decode_cursor(
                &padded,
                "burn",
                &["burn_rank", "spend_by", "ready_at", "work_id"]
            )
            .is_ok()
        );
        let with_space = format!("{} {}", &encoded[..4], &encoded[4..]);
        assert!(
            decode_cursor(
                &with_space,
                "burn",
                &["burn_rank", "spend_by", "ready_at", "work_id"]
            )
            .is_err()
        );
        let with_newline = format!("{}\n{}", &encoded[..4], &encoded[4..]);
        assert!(
            decode_cursor(
                &with_newline,
                "burn",
                &["burn_rank", "spend_by", "ready_at", "work_id"]
            )
            .is_err()
        );
        // A cursor whose unpadded length is 3 mod 4 accepts extra padding.
        let items = compact_json(
            &py_object(vec![
                ("kind", PyValue::s("items")),
                (
                    "values",
                    PyValue::Object(vec![
                        ("created_at".into(), PyValue::s("x")),
                        ("work_id".into(), PyValue::s("y")),
                    ]),
                ),
            ]),
            true,
            true,
        );
        let items = URL_SAFE_NO_PAD.encode(items.as_bytes());
        assert!(decode_cursor(&items, "items", &["created_at", "work_id"]).is_ok());
        assert!(decode_cursor(&format!("{items}=="), "items", &["created_at", "work_id"]).is_ok());
        assert!(decode_cursor(&format!("{items}\n"), "items", &["created_at", "work_id"]).is_err());
    }
}
