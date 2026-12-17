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
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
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

/// Python `base64.urlsafe_b64decode` / non-strict `binascii.a2b_base64`:
/// translate URL-safe characters, discard non-alphabet bytes, ignore misplaced
/// and leading `=` padding, and stop as soon as a padding sequence completes
/// the current quad (CPython 3.12 `binascii_a2b_base64_impl`).
fn py_b64decode(padded: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(padded.len() * 3 / 4);
    let mut quad_pos = 0u8;
    let mut leftchar = 0u8;
    let mut pads = 0u32;
    for &byte in padded.as_bytes() {
        let translated = match byte {
            b'-' => b'+',
            b'_' => b'/',
            other => other,
        };
        if translated == b'=' {
            if quad_pos >= 2 {
                pads += 1;
                if u32::from(quad_pos) + pads >= 4 {
                    return Some(out);
                }
            }
            continue;
        }
        let value = match translated {
            b'A'..=b'Z' => translated - b'A',
            b'a'..=b'z' => translated - b'a' + 26,
            b'0'..=b'9' => translated - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        pads = 0;
        match quad_pos {
            0 => {
                quad_pos = 1;
                leftchar = value;
            }
            1 => {
                quad_pos = 2;
                out.push((leftchar << 2) | (value >> 4));
                leftchar = value & 0x0f;
            }
            2 => {
                quad_pos = 3;
                out.push((leftchar << 4) | (value >> 2));
                leftchar = value & 0x03;
            }
            _ => {
                quad_pos = 0;
                out.push((leftchar << 6) | value);
                leftchar = 0;
            }
        }
    }
    if quad_pos != 0 {
        return None;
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

/// Python `_ABSOLUTE_PATH_RE = re.compile(r"(?<![\w./-])(?:/|[A-Za-z]:[\\/]|\\\\")`
/// applied to ownership metadata.
pub fn contains_absolute_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    for (index, ch) in value.char_indices() {
        let blocked = value[..index]
            .chars()
            .next_back()
            .is_some_and(|prev| py_word_char(prev) || matches!(prev, '.' | '/' | '-'));
        if blocked {
            continue;
        }
        if ch == '/' || (ch == '\\' && bytes.get(index + 1) == Some(&b'\\')) {
            return true;
        }
        if ch.is_ascii_alphabetic()
            && bytes.get(index + 1) == Some(&b':')
            && matches!(bytes.get(index + 2), Some(b'/' | b'\\'))
        {
            return true;
        }
    }
    false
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
    let lookbehind_allows = |base_start: usize| {
        base_start == 0 || {
            let before = bytes[base_start - 1];
            !(before.is_ascii_alphanumeric() || before == b'_' || before == b'-')
        }
    };
    for (index, _) in value.match_indices(['/', '\\']) {
        // The regex `(?:[A-Za-z]:)?[\\/]...`: the optional drive prefix only
        // participates when its own lookbehind passes. If it does not (as in
        // `ab:/home/alice`), the slash is still tried without the prefix. // <!-- content-guard: allow home-path -->
        let has_drive =
            index >= 2 && bytes[index - 1] == b':' && bytes[index - 2].is_ascii_alphabetic();
        let allowed = (has_drive && lookbehind_allows(index - 2)) || lookbehind_allows(index);
        if !allowed {
            continue;
        }
        let rest = &value[index + 1..];
        for keyword in ["home", "users", "root"] {
            let Some(consumed) = py_ci_prefix_len(rest, keyword) else {
                continue;
            };
            let after = rest[consumed..].chars().next();
            if after.is_none_or(|ch| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')) {
                return true;
            }
        }
    }
    false
}

fn run_len(bytes: &[u8], start: usize, allowed: impl Fn(u8) -> bool) -> usize {
    bytes[start..].iter().take_while(|b| allowed(**b)).count()
}

/// Python 3.12 Unicode 15.0 `\w` ranges: categories L* and N* plus `_`.
/// CPython's `\b` uses this Unicode definition, not ASCII word characters.
#[rustfmt::skip]
const PY_WORD_RANGES: &[(u32, u32)] = &[
    (0x30, 0x39), (0x41, 0x5A), (0x5F, 0x5F), (0x61, 0x7A), (0xAA, 0xAA), (0xB2, 0xB3), (0xB5, 0xB5),
    (0xB9, 0xBA), (0xBC, 0xBE), (0xC0, 0xD6), (0xD8, 0xF6), (0xF8, 0x2C1), (0x2C6, 0x2D1),
    (0x2E0, 0x2E4), (0x2EC, 0x2EC), (0x2EE, 0x2EE), (0x370, 0x374), (0x376, 0x377), (0x37A, 0x37D),
    (0x37F, 0x37F), (0x386, 0x386), (0x388, 0x38A), (0x38C, 0x38C), (0x38E, 0x3A1), (0x3A3, 0x3F5),
    (0x3F7, 0x481), (0x48A, 0x52F), (0x531, 0x556), (0x559, 0x559), (0x560, 0x588), (0x5D0, 0x5EA),
    (0x5EF, 0x5F2), (0x620, 0x64A), (0x660, 0x669), (0x66E, 0x66F), (0x671, 0x6D3), (0x6D5, 0x6D5),
    (0x6E5, 0x6E6), (0x6EE, 0x6FC), (0x6FF, 0x6FF), (0x710, 0x710), (0x712, 0x72F), (0x74D, 0x7A5),
    (0x7B1, 0x7B1), (0x7C0, 0x7EA), (0x7F4, 0x7F5), (0x7FA, 0x7FA), (0x800, 0x815), (0x81A, 0x81A),
    (0x824, 0x824), (0x828, 0x828), (0x840, 0x858), (0x860, 0x86A), (0x870, 0x887), (0x889, 0x88E),
    (0x8A0, 0x8C9), (0x904, 0x939), (0x93D, 0x93D), (0x950, 0x950), (0x958, 0x961), (0x966, 0x96F),
    (0x971, 0x980), (0x985, 0x98C), (0x98F, 0x990), (0x993, 0x9A8), (0x9AA, 0x9B0), (0x9B2, 0x9B2),
    (0x9B6, 0x9B9), (0x9BD, 0x9BD), (0x9CE, 0x9CE), (0x9DC, 0x9DD), (0x9DF, 0x9E1), (0x9E6, 0x9F1),
    (0x9F4, 0x9F9), (0x9FC, 0x9FC), (0xA05, 0xA0A), (0xA0F, 0xA10), (0xA13, 0xA28), (0xA2A, 0xA30),
    (0xA32, 0xA33), (0xA35, 0xA36), (0xA38, 0xA39), (0xA59, 0xA5C), (0xA5E, 0xA5E), (0xA66, 0xA6F),
    (0xA72, 0xA74), (0xA85, 0xA8D), (0xA8F, 0xA91), (0xA93, 0xAA8), (0xAAA, 0xAB0), (0xAB2, 0xAB3),
    (0xAB5, 0xAB9), (0xABD, 0xABD), (0xAD0, 0xAD0), (0xAE0, 0xAE1), (0xAE6, 0xAEF), (0xAF9, 0xAF9),
    (0xB05, 0xB0C), (0xB0F, 0xB10), (0xB13, 0xB28), (0xB2A, 0xB30), (0xB32, 0xB33), (0xB35, 0xB39),
    (0xB3D, 0xB3D), (0xB5C, 0xB5D), (0xB5F, 0xB61), (0xB66, 0xB6F), (0xB71, 0xB77), (0xB83, 0xB83),
    (0xB85, 0xB8A), (0xB8E, 0xB90), (0xB92, 0xB95), (0xB99, 0xB9A), (0xB9C, 0xB9C), (0xB9E, 0xB9F),
    (0xBA3, 0xBA4), (0xBA8, 0xBAA), (0xBAE, 0xBB9), (0xBD0, 0xBD0), (0xBE6, 0xBF2), (0xC05, 0xC0C),
    (0xC0E, 0xC10), (0xC12, 0xC28), (0xC2A, 0xC39), (0xC3D, 0xC3D), (0xC58, 0xC5A), (0xC5D, 0xC5D),
    (0xC60, 0xC61), (0xC66, 0xC6F), (0xC78, 0xC7E), (0xC80, 0xC80), (0xC85, 0xC8C), (0xC8E, 0xC90),
    (0xC92, 0xCA8), (0xCAA, 0xCB3), (0xCB5, 0xCB9), (0xCBD, 0xCBD), (0xCDD, 0xCDE), (0xCE0, 0xCE1),
    (0xCE6, 0xCEF), (0xCF1, 0xCF2), (0xD04, 0xD0C), (0xD0E, 0xD10), (0xD12, 0xD3A), (0xD3D, 0xD3D),
    (0xD4E, 0xD4E), (0xD54, 0xD56), (0xD58, 0xD61), (0xD66, 0xD78), (0xD7A, 0xD7F), (0xD85, 0xD96),
    (0xD9A, 0xDB1), (0xDB3, 0xDBB), (0xDBD, 0xDBD), (0xDC0, 0xDC6), (0xDE6, 0xDEF), (0xE01, 0xE30),
    (0xE32, 0xE33), (0xE40, 0xE46), (0xE50, 0xE59), (0xE81, 0xE82), (0xE84, 0xE84), (0xE86, 0xE8A),
    (0xE8C, 0xEA3), (0xEA5, 0xEA5), (0xEA7, 0xEB0), (0xEB2, 0xEB3), (0xEBD, 0xEBD), (0xEC0, 0xEC4),
    (0xEC6, 0xEC6), (0xED0, 0xED9), (0xEDC, 0xEDF), (0xF00, 0xF00), (0xF20, 0xF33), (0xF40, 0xF47),
    (0xF49, 0xF6C), (0xF88, 0xF8C), (0x1000, 0x102A), (0x103F, 0x1049), (0x1050, 0x1055),
    (0x105A, 0x105D), (0x1061, 0x1061), (0x1065, 0x1066), (0x106E, 0x1070), (0x1075, 0x1081),
    (0x108E, 0x108E), (0x1090, 0x1099), (0x10A0, 0x10C5), (0x10C7, 0x10C7), (0x10CD, 0x10CD),
    (0x10D0, 0x10FA), (0x10FC, 0x1248), (0x124A, 0x124D), (0x1250, 0x1256), (0x1258, 0x1258),
    (0x125A, 0x125D), (0x1260, 0x1288), (0x128A, 0x128D), (0x1290, 0x12B0), (0x12B2, 0x12B5),
    (0x12B8, 0x12BE), (0x12C0, 0x12C0), (0x12C2, 0x12C5), (0x12C8, 0x12D6), (0x12D8, 0x1310),
    (0x1312, 0x1315), (0x1318, 0x135A), (0x1369, 0x137C), (0x1380, 0x138F), (0x13A0, 0x13F5),
    (0x13F8, 0x13FD), (0x1401, 0x166C), (0x166F, 0x167F), (0x1681, 0x169A), (0x16A0, 0x16EA),
    (0x16EE, 0x16F8), (0x1700, 0x1711), (0x171F, 0x1731), (0x1740, 0x1751), (0x1760, 0x176C),
    (0x176E, 0x1770), (0x1780, 0x17B3), (0x17D7, 0x17D7), (0x17DC, 0x17DC), (0x17E0, 0x17E9),
    (0x17F0, 0x17F9), (0x1810, 0x1819), (0x1820, 0x1878), (0x1880, 0x1884), (0x1887, 0x18A8),
    (0x18AA, 0x18AA), (0x18B0, 0x18F5), (0x1900, 0x191E), (0x1946, 0x196D), (0x1970, 0x1974),
    (0x1980, 0x19AB), (0x19B0, 0x19C9), (0x19D0, 0x19DA), (0x1A00, 0x1A16), (0x1A20, 0x1A54),
    (0x1A80, 0x1A89), (0x1A90, 0x1A99), (0x1AA7, 0x1AA7), (0x1B05, 0x1B33), (0x1B45, 0x1B4C),
    (0x1B50, 0x1B59), (0x1B83, 0x1BA0), (0x1BAE, 0x1BE5), (0x1C00, 0x1C23), (0x1C40, 0x1C49),
    (0x1C4D, 0x1C7D), (0x1C80, 0x1C88), (0x1C90, 0x1CBA), (0x1CBD, 0x1CBF), (0x1CE9, 0x1CEC),
    (0x1CEE, 0x1CF3), (0x1CF5, 0x1CF6), (0x1CFA, 0x1CFA), (0x1D00, 0x1DBF), (0x1E00, 0x1F15),
    (0x1F18, 0x1F1D), (0x1F20, 0x1F45), (0x1F48, 0x1F4D), (0x1F50, 0x1F57), (0x1F59, 0x1F59),
    (0x1F5B, 0x1F5B), (0x1F5D, 0x1F5D), (0x1F5F, 0x1F7D), (0x1F80, 0x1FB4), (0x1FB6, 0x1FBC),
    (0x1FBE, 0x1FBE), (0x1FC2, 0x1FC4), (0x1FC6, 0x1FCC), (0x1FD0, 0x1FD3), (0x1FD6, 0x1FDB),
    (0x1FE0, 0x1FEC), (0x1FF2, 0x1FF4), (0x1FF6, 0x1FFC), (0x2070, 0x2071), (0x2074, 0x2079),
    (0x207F, 0x2089), (0x2090, 0x209C), (0x2102, 0x2102), (0x2107, 0x2107), (0x210A, 0x2113),
    (0x2115, 0x2115), (0x2119, 0x211D), (0x2124, 0x2124), (0x2126, 0x2126), (0x2128, 0x2128),
    (0x212A, 0x212D), (0x212F, 0x2139), (0x213C, 0x213F), (0x2145, 0x2149), (0x214E, 0x214E),
    (0x2150, 0x2189), (0x2460, 0x249B), (0x24EA, 0x24FF), (0x2776, 0x2793), (0x2C00, 0x2CE4),
    (0x2CEB, 0x2CEE), (0x2CF2, 0x2CF3), (0x2CFD, 0x2CFD), (0x2D00, 0x2D25), (0x2D27, 0x2D27),
    (0x2D2D, 0x2D2D), (0x2D30, 0x2D67), (0x2D6F, 0x2D6F), (0x2D80, 0x2D96), (0x2DA0, 0x2DA6),
    (0x2DA8, 0x2DAE), (0x2DB0, 0x2DB6), (0x2DB8, 0x2DBE), (0x2DC0, 0x2DC6), (0x2DC8, 0x2DCE),
    (0x2DD0, 0x2DD6), (0x2DD8, 0x2DDE), (0x2E2F, 0x2E2F), (0x3005, 0x3007), (0x3021, 0x3029),
    (0x3031, 0x3035), (0x3038, 0x303C), (0x3041, 0x3096), (0x309D, 0x309F), (0x30A1, 0x30FA),
    (0x30FC, 0x30FF), (0x3105, 0x312F), (0x3131, 0x318E), (0x3192, 0x3195), (0x31A0, 0x31BF),
    (0x31F0, 0x31FF), (0x3220, 0x3229), (0x3248, 0x324F), (0x3251, 0x325F), (0x3280, 0x3289),
    (0x32B1, 0x32BF), (0x3400, 0x4DBF), (0x4E00, 0xA48C), (0xA4D0, 0xA4FD), (0xA500, 0xA60C),
    (0xA610, 0xA62B), (0xA640, 0xA66E), (0xA67F, 0xA69D), (0xA6A0, 0xA6EF), (0xA717, 0xA71F),
    (0xA722, 0xA788), (0xA78B, 0xA7CA), (0xA7D0, 0xA7D1), (0xA7D3, 0xA7D3), (0xA7D5, 0xA7D9),
    (0xA7F2, 0xA801), (0xA803, 0xA805), (0xA807, 0xA80A), (0xA80C, 0xA822), (0xA830, 0xA835),
    (0xA840, 0xA873), (0xA882, 0xA8B3), (0xA8D0, 0xA8D9), (0xA8F2, 0xA8F7), (0xA8FB, 0xA8FB),
    (0xA8FD, 0xA8FE), (0xA900, 0xA925), (0xA930, 0xA946), (0xA960, 0xA97C), (0xA984, 0xA9B2),
    (0xA9CF, 0xA9D9), (0xA9E0, 0xA9E4), (0xA9E6, 0xA9FE), (0xAA00, 0xAA28), (0xAA40, 0xAA42),
    (0xAA44, 0xAA4B), (0xAA50, 0xAA59), (0xAA60, 0xAA76), (0xAA7A, 0xAA7A), (0xAA7E, 0xAAAF),
    (0xAAB1, 0xAAB1), (0xAAB5, 0xAAB6), (0xAAB9, 0xAABD), (0xAAC0, 0xAAC0), (0xAAC2, 0xAAC2),
    (0xAADB, 0xAADD), (0xAAE0, 0xAAEA), (0xAAF2, 0xAAF4), (0xAB01, 0xAB06), (0xAB09, 0xAB0E),
    (0xAB11, 0xAB16), (0xAB20, 0xAB26), (0xAB28, 0xAB2E), (0xAB30, 0xAB5A), (0xAB5C, 0xAB69),
    (0xAB70, 0xABE2), (0xABF0, 0xABF9), (0xAC00, 0xD7A3), (0xD7B0, 0xD7C6), (0xD7CB, 0xD7FB),
    (0xF900, 0xFA6D), (0xFA70, 0xFAD9), (0xFB00, 0xFB06), (0xFB13, 0xFB17), (0xFB1D, 0xFB1D),
    (0xFB1F, 0xFB28), (0xFB2A, 0xFB36), (0xFB38, 0xFB3C), (0xFB3E, 0xFB3E), (0xFB40, 0xFB41),
    (0xFB43, 0xFB44), (0xFB46, 0xFBB1), (0xFBD3, 0xFD3D), (0xFD50, 0xFD8F), (0xFD92, 0xFDC7),
    (0xFDF0, 0xFDFB), (0xFE70, 0xFE74), (0xFE76, 0xFEFC), (0xFF10, 0xFF19), (0xFF21, 0xFF3A),
    (0xFF41, 0xFF5A), (0xFF66, 0xFFBE), (0xFFC2, 0xFFC7), (0xFFCA, 0xFFCF), (0xFFD2, 0xFFD7),
    (0xFFDA, 0xFFDC), (0x10000, 0x1000B), (0x1000D, 0x10026), (0x10028, 0x1003A), (0x1003C, 0x1003D),
    (0x1003F, 0x1004D), (0x10050, 0x1005D), (0x10080, 0x100FA), (0x10107, 0x10133), (0x10140, 0x10178),
    (0x1018A, 0x1018B), (0x10280, 0x1029C), (0x102A0, 0x102D0), (0x102E1, 0x102FB), (0x10300, 0x10323),
    (0x1032D, 0x1034A), (0x10350, 0x10375), (0x10380, 0x1039D), (0x103A0, 0x103C3), (0x103C8, 0x103CF),
    (0x103D1, 0x103D5), (0x10400, 0x1049D), (0x104A0, 0x104A9), (0x104B0, 0x104D3), (0x104D8, 0x104FB),
    (0x10500, 0x10527), (0x10530, 0x10563), (0x10570, 0x1057A), (0x1057C, 0x1058A), (0x1058C, 0x10592),
    (0x10594, 0x10595), (0x10597, 0x105A1), (0x105A3, 0x105B1), (0x105B3, 0x105B9), (0x105BB, 0x105BC),
    (0x10600, 0x10736), (0x10740, 0x10755), (0x10760, 0x10767), (0x10780, 0x10785), (0x10787, 0x107B0),
    (0x107B2, 0x107BA), (0x10800, 0x10805), (0x10808, 0x10808), (0x1080A, 0x10835), (0x10837, 0x10838),
    (0x1083C, 0x1083C), (0x1083F, 0x10855), (0x10858, 0x10876), (0x10879, 0x1089E), (0x108A7, 0x108AF),
    (0x108E0, 0x108F2), (0x108F4, 0x108F5), (0x108FB, 0x1091B), (0x10920, 0x10939), (0x10980, 0x109B7),
    (0x109BC, 0x109CF), (0x109D2, 0x10A00), (0x10A10, 0x10A13), (0x10A15, 0x10A17), (0x10A19, 0x10A35),
    (0x10A40, 0x10A48), (0x10A60, 0x10A7E), (0x10A80, 0x10A9F), (0x10AC0, 0x10AC7), (0x10AC9, 0x10AE4),
    (0x10AEB, 0x10AEF), (0x10B00, 0x10B35), (0x10B40, 0x10B55), (0x10B58, 0x10B72), (0x10B78, 0x10B91),
    (0x10BA9, 0x10BAF), (0x10C00, 0x10C48), (0x10C80, 0x10CB2), (0x10CC0, 0x10CF2), (0x10CFA, 0x10D23),
    (0x10D30, 0x10D39), (0x10E60, 0x10E7E), (0x10E80, 0x10EA9), (0x10EB0, 0x10EB1), (0x10F00, 0x10F27),
    (0x10F30, 0x10F45), (0x10F51, 0x10F54), (0x10F70, 0x10F81), (0x10FB0, 0x10FCB), (0x10FE0, 0x10FF6),
    (0x11003, 0x11037), (0x11052, 0x1106F), (0x11071, 0x11072), (0x11075, 0x11075), (0x11083, 0x110AF),
    (0x110D0, 0x110E8), (0x110F0, 0x110F9), (0x11103, 0x11126), (0x11136, 0x1113F), (0x11144, 0x11144),
    (0x11147, 0x11147), (0x11150, 0x11172), (0x11176, 0x11176), (0x11183, 0x111B2), (0x111C1, 0x111C4),
    (0x111D0, 0x111DA), (0x111DC, 0x111DC), (0x111E1, 0x111F4), (0x11200, 0x11211), (0x11213, 0x1122B),
    (0x1123F, 0x11240), (0x11280, 0x11286), (0x11288, 0x11288), (0x1128A, 0x1128D), (0x1128F, 0x1129D),
    (0x1129F, 0x112A8), (0x112B0, 0x112DE), (0x112F0, 0x112F9), (0x11305, 0x1130C), (0x1130F, 0x11310),
    (0x11313, 0x11328), (0x1132A, 0x11330), (0x11332, 0x11333), (0x11335, 0x11339), (0x1133D, 0x1133D),
    (0x11350, 0x11350), (0x1135D, 0x11361), (0x11400, 0x11434), (0x11447, 0x1144A), (0x11450, 0x11459),
    (0x1145F, 0x11461), (0x11480, 0x114AF), (0x114C4, 0x114C5), (0x114C7, 0x114C7), (0x114D0, 0x114D9),
    (0x11580, 0x115AE), (0x115D8, 0x115DB), (0x11600, 0x1162F), (0x11644, 0x11644), (0x11650, 0x11659),
    (0x11680, 0x116AA), (0x116B8, 0x116B8), (0x116C0, 0x116C9), (0x11700, 0x1171A), (0x11730, 0x1173B),
    (0x11740, 0x11746), (0x11800, 0x1182B), (0x118A0, 0x118F2), (0x118FF, 0x11906), (0x11909, 0x11909),
    (0x1190C, 0x11913), (0x11915, 0x11916), (0x11918, 0x1192F), (0x1193F, 0x1193F), (0x11941, 0x11941),
    (0x11950, 0x11959), (0x119A0, 0x119A7), (0x119AA, 0x119D0), (0x119E1, 0x119E1), (0x119E3, 0x119E3),
    (0x11A00, 0x11A00), (0x11A0B, 0x11A32), (0x11A3A, 0x11A3A), (0x11A50, 0x11A50), (0x11A5C, 0x11A89),
    (0x11A9D, 0x11A9D), (0x11AB0, 0x11AF8), (0x11C00, 0x11C08), (0x11C0A, 0x11C2E), (0x11C40, 0x11C40),
    (0x11C50, 0x11C6C), (0x11C72, 0x11C8F), (0x11D00, 0x11D06), (0x11D08, 0x11D09), (0x11D0B, 0x11D30),
    (0x11D46, 0x11D46), (0x11D50, 0x11D59), (0x11D60, 0x11D65), (0x11D67, 0x11D68), (0x11D6A, 0x11D89),
    (0x11D98, 0x11D98), (0x11DA0, 0x11DA9), (0x11EE0, 0x11EF2), (0x11F02, 0x11F02), (0x11F04, 0x11F10),
    (0x11F12, 0x11F33), (0x11F50, 0x11F59), (0x11FB0, 0x11FB0), (0x11FC0, 0x11FD4), (0x12000, 0x12399),
    (0x12400, 0x1246E), (0x12480, 0x12543), (0x12F90, 0x12FF0), (0x13000, 0x1342F), (0x13441, 0x13446),
    (0x14400, 0x14646), (0x16800, 0x16A38), (0x16A40, 0x16A5E), (0x16A60, 0x16A69), (0x16A70, 0x16ABE),
    (0x16AC0, 0x16AC9), (0x16AD0, 0x16AED), (0x16B00, 0x16B2F), (0x16B40, 0x16B43), (0x16B50, 0x16B59),
    (0x16B5B, 0x16B61), (0x16B63, 0x16B77), (0x16B7D, 0x16B8F), (0x16E40, 0x16E96), (0x16F00, 0x16F4A),
    (0x16F50, 0x16F50), (0x16F93, 0x16F9F), (0x16FE0, 0x16FE1), (0x16FE3, 0x16FE3), (0x17000, 0x187F7),
    (0x18800, 0x18CD5), (0x18D00, 0x18D08), (0x1AFF0, 0x1AFF3), (0x1AFF5, 0x1AFFB), (0x1AFFD, 0x1AFFE),
    (0x1B000, 0x1B122), (0x1B132, 0x1B132), (0x1B150, 0x1B152), (0x1B155, 0x1B155), (0x1B164, 0x1B167),
    (0x1B170, 0x1B2FB), (0x1BC00, 0x1BC6A), (0x1BC70, 0x1BC7C), (0x1BC80, 0x1BC88), (0x1BC90, 0x1BC99),
    (0x1D2C0, 0x1D2D3), (0x1D2E0, 0x1D2F3), (0x1D360, 0x1D378), (0x1D400, 0x1D454), (0x1D456, 0x1D49C),
    (0x1D49E, 0x1D49F), (0x1D4A2, 0x1D4A2), (0x1D4A5, 0x1D4A6), (0x1D4A9, 0x1D4AC), (0x1D4AE, 0x1D4B9),
    (0x1D4BB, 0x1D4BB), (0x1D4BD, 0x1D4C3), (0x1D4C5, 0x1D505), (0x1D507, 0x1D50A), (0x1D50D, 0x1D514),
    (0x1D516, 0x1D51C), (0x1D51E, 0x1D539), (0x1D53B, 0x1D53E), (0x1D540, 0x1D544), (0x1D546, 0x1D546),
    (0x1D54A, 0x1D550), (0x1D552, 0x1D6A5), (0x1D6A8, 0x1D6C0), (0x1D6C2, 0x1D6DA), (0x1D6DC, 0x1D6FA),
    (0x1D6FC, 0x1D714), (0x1D716, 0x1D734), (0x1D736, 0x1D74E), (0x1D750, 0x1D76E), (0x1D770, 0x1D788),
    (0x1D78A, 0x1D7A8), (0x1D7AA, 0x1D7C2), (0x1D7C4, 0x1D7CB), (0x1D7CE, 0x1D7FF), (0x1DF00, 0x1DF1E),
    (0x1DF25, 0x1DF2A), (0x1E030, 0x1E06D), (0x1E100, 0x1E12C), (0x1E137, 0x1E13D), (0x1E140, 0x1E149),
    (0x1E14E, 0x1E14E), (0x1E290, 0x1E2AD), (0x1E2C0, 0x1E2EB), (0x1E2F0, 0x1E2F9), (0x1E4D0, 0x1E4EB),
    (0x1E4F0, 0x1E4F9), (0x1E7E0, 0x1E7E6), (0x1E7E8, 0x1E7EB), (0x1E7ED, 0x1E7EE), (0x1E7F0, 0x1E7FE),
    (0x1E800, 0x1E8C4), (0x1E8C7, 0x1E8CF), (0x1E900, 0x1E943), (0x1E94B, 0x1E94B), (0x1E950, 0x1E959),
    (0x1EC71, 0x1ECAB), (0x1ECAD, 0x1ECAF), (0x1ECB1, 0x1ECB4), (0x1ED01, 0x1ED2D), (0x1ED2F, 0x1ED3D),
    (0x1EE00, 0x1EE03), (0x1EE05, 0x1EE1F), (0x1EE21, 0x1EE22), (0x1EE24, 0x1EE24), (0x1EE27, 0x1EE27),
    (0x1EE29, 0x1EE32), (0x1EE34, 0x1EE37), (0x1EE39, 0x1EE39), (0x1EE3B, 0x1EE3B), (0x1EE42, 0x1EE42),
    (0x1EE47, 0x1EE47), (0x1EE49, 0x1EE49), (0x1EE4B, 0x1EE4B), (0x1EE4D, 0x1EE4F), (0x1EE51, 0x1EE52),
    (0x1EE54, 0x1EE54), (0x1EE57, 0x1EE57), (0x1EE59, 0x1EE59), (0x1EE5B, 0x1EE5B), (0x1EE5D, 0x1EE5D),
    (0x1EE5F, 0x1EE5F), (0x1EE61, 0x1EE62), (0x1EE64, 0x1EE64), (0x1EE67, 0x1EE6A), (0x1EE6C, 0x1EE72),
    (0x1EE74, 0x1EE77), (0x1EE79, 0x1EE7C), (0x1EE7E, 0x1EE7E), (0x1EE80, 0x1EE89), (0x1EE8B, 0x1EE9B),
    (0x1EEA1, 0x1EEA3), (0x1EEA5, 0x1EEA9), (0x1EEAB, 0x1EEBB), (0x1F100, 0x1F10C), (0x1FBF0, 0x1FBF9),
    (0x20000, 0x2A6DF), (0x2A700, 0x2B739), (0x2B740, 0x2B81D), (0x2B820, 0x2CEA1), (0x2CEB0, 0x2EBE0),
    (0x2F800, 0x2FA1D), (0x30000, 0x3134A), (0x31350, 0x323AF),
];

pub(super) fn py_word_char(ch: char) -> bool {
    let code = ch as u32;
    PY_WORD_RANGES
        .binary_search_by(|&(low, high)| {
            if code < low {
                std::cmp::Ordering::Greater
            } else if code > high {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

fn word_boundary_before(value: &str, index: usize) -> bool {
    value[..index]
        .chars()
        .next_back()
        .is_none_or(|ch| !py_word_char(ch))
}

fn word_boundary_after(value: &str, end: usize) -> bool {
    value[end..]
        .chars()
        .next()
        .is_none_or(|ch| !py_word_char(ch))
}

/// Python `re.IGNORECASE` one-character equivalence for ASCII letters.
fn py_re_i_eq(pattern: char, input: char) -> bool {
    if pattern == input {
        return true;
    }
    if !pattern.is_ascii_alphabetic() {
        return false;
    }
    if input.eq_ignore_ascii_case(&pattern) {
        return true;
    }
    matches!(
        (pattern.to_ascii_lowercase(), input),
        ('i', '\u{0130}' | '\u{0131}') | ('k', '\u{212a}') | ('s', '\u{017f}')
    )
}

fn py_ci_prefix_len(rest: &str, keyword: &str) -> Option<usize> {
    let mut chars = rest.chars();
    let mut consumed = 0usize;
    for pattern in keyword.chars() {
        let input = chars.next()?;
        if !py_re_i_eq(pattern, input) {
            return None;
        }
        consumed += input.len_utf8();
    }
    Some(consumed)
}

fn contains_credential(value: &str) -> bool {
    let bytes = value.as_bytes();
    let len = bytes.len();
    for (index, _) in value.char_indices() {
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
        if word_boundary_before(value, index) {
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
                && word_boundary_after(value, index + 20)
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
            if let Some(consumed) = py_ci_prefix_len(&value[index..], keyword) {
                if assignment_tail(&value[index + consumed..]) {
                    return true;
                }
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
        if ch.is_ascii_alphanumeric()
            || matches!(ch, '_' | '-' | '.' | '/' | '+' | '=')
            || matches!(ch, '\u{0130}' | '\u{0131}' | '\u{017f}' | '\u{212a}')
        {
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

    #[test]
    fn private_path_matches_python_optional_drive_prefix() {
        for value in [
            "ab:/home/alice",  // <!-- content-guard: allow home-path -->
            "/home/alice",     // <!-- content-guard: allow home-path -->
            "a:/home/alice",   // <!-- content-guard: allow home-path -->
            "ab:/home",        // <!-- content-guard: allow home-path -->
            "a:/users/x",      // <!-- content-guard: allow home-path -->
            "ab:/root/x",      // <!-- content-guard: allow home-path -->
            "C:\\Users\\x",    // <!-- content-guard: allow windows-home-path -->
            "ab:\\home\\x",    // <!-- content-guard: allow home-path -->
            "/u\u{017f}ers/x", // <!-- content-guard: allow home-path -->
        ] {
            assert!(contains_private_path(value), "{value:?}");
        }
        for value in [
            "/workspace/home",
            "/homelab",
            "/home-x",
            "ab:/home-x",
            "a_/home",
            "http://example.com/home",
        ] {
            assert!(!contains_private_path(value), "{value:?}");
        }
    }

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
        // Python `re.IGNORECASE` Unicode folding for keyword and value class.
        assert!(contains_credential("\u{017f}ecret:aaaaaaaaaaaaaaaa"));
        assert!(contains_credential(&format!(
            "\u{017f}ecret:{}",
            "a".repeat(16)
        )));
        assert!(contains_credential(&format!(
            "secret:{}",
            "\u{017f}".repeat(16)
        )));
        assert!(contains_credential(&format!(
            "secret:{}",
            "\u{212a}".repeat(16)
        )));
        assert!(contains_credential(&format!(
            "api_\u{212a}ey:{}",
            "a".repeat(16)
        )));
        assert!(contains_credential(&format!(
            "to\u{212a}en:{}",
            "a".repeat(16)
        )));
        assert!(contains_credential(&format!(
            "ap\u{0130}_key:{}",
            "a".repeat(16)
        )));
        assert!(contains_credential(&format!(
            "ap\u{0131}_key:{}",
            "a".repeat(16)
        )));
        // Python `\b` Unicode word boundaries (L*, N*, underscore).
        let akia = format!("AKIA{}", "A".repeat(16));
        let sk = format!("sk-{}", "a".repeat(20));
        assert!(contains_credential(&akia));
        assert!(contains_credential(&sk));
        assert!(!contains_credential(&format!("é{akia}")));
        assert!(!contains_credential(&format!("é{sk}")));
        assert!(!contains_credential(&format!("{akia}é")));
        assert!(!contains_credential(&format!("{akia}٢")));
        assert!(!contains_credential(&format!("{akia}²")));
        assert!(!contains_credential(&format!("²{sk}")));
        assert!(contains_credential(&format!("\u{0345}{akia}")));
        assert!(contains_credential(&format!("-{akia}-")));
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

        let events = encode_cursor(
            "events",
            &[("occurred_at", "x".into()), ("seq", "1".into())],
        );
        assert_eq!(events.len(), 75);
        let fields = ["occurred_at", "seq"];
        for variant in [
            format!("=={events}"),
            format!("{}=={}", &events[..1], &events[1..]),
            format!("{}=={}", &events[..4], &events[4..]),
            format!("{}=={}", &events[..5], &events[5..]),
            format!("{}!!{}", &events[..10], &events[10..]),
            format!("{events}!!"),
            format!("{events}==!!"),
        ] {
            let decoded = decode_cursor(&variant, "events", &fields);
            assert!(
                decoded.is_ok(),
                "expected Python non-strict acceptance for {variant}"
            );
            assert_eq!(decoded.unwrap().get("seq"), Some("1"));
        }
        // Leading single `=` is ignored but leaves 3 mod 4 data characters.
        assert!(decode_cursor(&format!("={events}"), "events", &fields).is_err());
        // Misplaced padding completing a quad stops before the rest of the
        // payload, so JSON decoding still fails.
        let truncated = format!("{}={}", &events[..3], &events[3..]);
        assert!(decode_cursor(&truncated, "events", &fields).is_err());
        let padded = format!("{truncated}{}", "=".repeat((4 - truncated.len() % 4) % 4));
        // `events` starts with `eyJ`, so the early stop yields `b"{\""`.
        assert_eq!(py_b64decode(&padded), Some(b"{\"".to_vec()));
    }
}
