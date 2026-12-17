//! Bounded read-only prepared handoff context, matching
//! `worklore_prepared_handoff` and the `fleet_dot` report allowlist it reuses.

use super::campaigns::{ownership_node, ownership_reference, safe_text_value};
use super::liveness;
use super::ownership;
use super::query::{self, contains_absolute_path};
use super::store::{self, query as sql_query, sql_text};
use super::{WErr, WResult, parse_datetime_with_tz, py_object, py_text, utc_now};
use crate::policy::PyValue;
use crate::wire::{iso_us, py_float, py_trim, quote};
use rusqlite::Connection;
use std::collections::HashSet;

type V<T> = Result<T, ()>;

const ITEM_FIELDS: [&str; 8] = [
    "work_id",
    "version",
    "title",
    "kind",
    "status",
    "acceptance",
    "effective_acceptance",
    "blocker",
];
const OWNERSHIP_FIELDS: [&str; 8] = [
    "state",
    "revision",
    "generation",
    "owner_node",
    "offered_to",
    "last_seq",
    "updated_at",
    "liveness",
];
const CHECKPOINT_FIELDS: [&str; 5] = [
    "repo_identity",
    "write_scope",
    "source_revision",
    "next_action",
    "evidence_refs",
];
const CHECKPOINT_LABELS: [(&str, &str); 3] = [
    (
        "conflict_check_freshness",
        "historical-checkpoint-admission",
    ),
    ("evidence_verification", "reported-unverified"),
    ("checkpoint_current_item_version_binding", "unavailable"),
];
const REPORT_LABELS: [(&str, &str); 2] = [
    ("evidence_verification", "reported-unverified"),
    ("provider_lifecycle", "unobserved"),
];
const RUN_LABELS: [(&str, &str); 2] = [
    ("coverage", "recorded-execution-events"),
    ("ownership_generation_binding", "unavailable"),
];
const LABELS: [(&str, &str); 6] = [
    ("schema", "brigade.prepared_handoff.v1"),
    ("consistency", "single-db-snapshot"),
    ("visibility", "fleet-trust"),
    ("authority", "read-only-context"),
    ("person_attribution", "unrecorded"),
    ("historical_human_attribution", "unrecorded"),
];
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
const STATUSES: [&str; 11] = [
    "captured",
    "defining",
    "ready",
    "claimed",
    "running",
    "verifying",
    "deferred",
    "blocked",
    "completed",
    "canceled",
    "archived",
];
const LIVENESS_VALUES: [&str; 5] = [
    "live-owner",
    "idle-owner",
    "expired-observation",
    "terminal-execution",
    "unknown",
];
const FRESHNESS_VALUES: [&str; 5] = ["recent", "stale", "future", "unknown", "unassessed"];
const OWNERSHIP_STATES: [&str; 4] = ["unowned", "offered", "owned", "handoff-pending"];
const CONFLICT_CHECKS: [&str; 2] = ["not-performed", "path-admission"];
const NEXT_ACTION_KINDS: [&str; 6] = [
    "implement",
    "verify",
    "await-review",
    "await-checks",
    "await-merge",
    "blocked",
];
const EVIDENCE_KINDS: [&str; 4] = ["receipt", "github-pr", "github-check-run", "worklore-event"];
const REPORT_STORAGE_FIELDS: [&str; 3] = [
    "reporter_node",
    "evidence_verification",
    "provider_lifecycle",
];
const DOT_FIELDS: [&str; 18] = [
    "version",
    "session_id",
    "agent_label",
    "parent_session_id",
    "repo_identity",
    "work_id",
    "source",
    "source_scope",
    "ownership_revision",
    "generation",
    "coverage",
    "observed_at",
    "sequence",
    "task",
    "progress",
    "blocker",
    "result",
    "evidence_refs",
];
const DOT_CLOUD_FIELDS: [&str; 10] = [
    "version",
    "provider",
    "agent_label",
    "parent_session_id",
    "work_id",
    "observed_at",
    "sequence",
    "source",
    "source_scope",
    "coverage",
];
const RUN_LIMIT: usize = 50;

fn internal() -> WErr {
    WErr::new("internal-error", "internal error")
}

fn object_exact<'a>(value: &'a PyValue, allowed: &[&str]) -> V<&'a [(String, PyValue)]> {
    let Some(fields) = value.as_object() else {
        return Err(());
    };
    if fields
        .iter()
        .any(|(key, _)| !allowed.contains(&key.as_str()))
    {
        return Err(());
    }
    if allowed
        .iter()
        .any(|name| !fields.iter().any(|(key, _)| key == name))
    {
        return Err(());
    }
    Ok(fields)
}

fn field<'a>(fields: &'a [(String, PyValue)], name: &str) -> &'a PyValue {
    &fields
        .iter()
        .find(|(key, _)| key == name)
        .expect("object_exact checked the field")
        .1
}

fn choice(raw: &PyValue, allowed: &[&str]) -> V<String> {
    match raw {
        PyValue::Str(text) if allowed.contains(&text.as_str()) => Ok(text.clone()),
        _ => Err(()),
    }
}

fn integer(raw: &PyValue, minimum: i64, maximum: i64) -> V<i64> {
    let parsed = match raw {
        PyValue::Int(value) => *value,
        PyValue::UInt(value) => i64::try_from(*value).map_err(|_| ())?,
        PyValue::BigInt(text) => text.parse::<i64>().map_err(|_| ())?,
        _ => return Err(()),
    };
    if parsed < minimum || parsed > maximum {
        return Err(());
    }
    Ok(parsed)
}

fn array(raw: &PyValue, maximum: usize) -> V<&[PyValue]> {
    match raw {
        PyValue::Array(items) if items.len() <= maximum => Ok(items),
        _ => Err(()),
    }
}

fn safe_text(raw: &PyValue, field_name: &str, max_len: usize, min_len: usize) -> V<String> {
    safe_text_value(raw, field_name, max_len, min_len).map_err(|_| ())
}

fn ownership_text(raw: &PyValue, field_name: &str, max_len: usize, min_len: usize) -> V<String> {
    let text = safe_text(raw, field_name, max_len, min_len)?;
    if contains_absolute_path(&text) {
        return Err(());
    }
    if text.contains('\u{2028}') || text.contains('\u{2029}') {
        return Err(());
    }
    if min_len > 0 && py_trim(&text).is_empty() {
        return Err(());
    }
    Ok(text)
}

fn node(raw: &PyValue) -> V<String> {
    ownership_node(raw).map_err(|_| ())
}

fn reference(raw: &PyValue) -> V<String> {
    ownership_reference(raw).map_err(|_| ())
}

fn path_text(raw: &PyValue, field_name: &str, maximum: usize) -> V<String> {
    let text = ownership_text(raw, field_name, maximum, 1)?;
    if text
        .chars()
        .any(|c| matches!(c, '\\' | ':' | '*' | '?' | '[' | ']'))
    {
        return Err(());
    }
    if text.split('/').any(|part| matches!(part, "" | "." | "..")) {
        return Err(());
    }
    Ok(text)
}

fn source_revision(raw: &PyValue) -> V<String> {
    let text = ownership_text(raw, "source_revision", 40, 1)?;
    let bytes = text.as_bytes();
    if bytes.len() != 40
        || !bytes
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(());
    }
    Ok(text)
}

fn valid_repo_path(text: &str) -> bool {
    !text.is_empty()
        && text.split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

fn regex_lower(value: &str) -> Vec<char> {
    let mut out = Vec::with_capacity(value.chars().count());
    for ch in value.chars() {
        // Python `re.IGNORECASE` Unicode simple-case equivalence for ASCII
        // pattern letters: `i` also matches U+0130/U+0131, `s` U+017F, `k`
        // U+212A.
        let mapped = match ch {
            '\u{0130}' | '\u{0131}' => 'i',
            '\u{017f}' => 's',
            '\u{212a}' => 'k',
            _ => ch,
        };
        for lowered in mapped.to_lowercase() {
            out.push(lowered);
        }
    }
    out
}

fn word_char(ch: char) -> bool {
    crate::memory::text::is_word(ch)
}

fn has_secret_assignment(lower: &[char]) -> bool {
    let patterns: [&[char]; 6] = [
        &['t', 'o', 'k', 'e', 'n'],
        &['s', 'e', 'c', 'r', 'e', 't'],
        &['p', 'a', 's', 's', 'w', 'o', 'r', 'd'],
        &['a', 'p', 'i', '_', 'k', 'e', 'y'],
        &['a', 'p', 'i', '-', 'k', 'e', 'y'],
        &['a', 'p', 'i', 'k', 'e', 'y'],
    ];
    let mut start = 0;
    while start < lower.len() {
        let mut matched = None;
        for p in patterns {
            if start + p.len() <= lower.len() && lower[start..start + p.len()] == *p {
                matched = Some(start + p.len());
                break;
            }
        }
        if let Some(mut pos) = matched {
            while pos < lower.len() && crate::wire::py_space(lower[pos]) {
                pos += 1;
            }
            if pos < lower.len() && (lower[pos] == ':' || lower[pos] == '=') {
                return true;
            }
        }
        start += 1;
    }
    false
}

fn has_auth_header(lower: &[char]) -> bool {
    let mut start = 0;
    while start < lower.len() {
        let prev_word = start > 0 && word_char(lower[start - 1]);
        if !prev_word {
            for pattern in ["bearer", "basic"] {
                let p: Vec<char> = pattern.chars().collect();
                if start + p.len() <= lower.len() && lower[start..start + p.len()] == p[..] {
                    let mut pos = start + p.len();
                    let ws_start = pos;
                    while pos < lower.len() && crate::wire::py_space(lower[pos]) {
                        pos += 1;
                    }
                    if pos > ws_start && pos < lower.len() && !crate::wire::py_space(lower[pos]) {
                        return true;
                    }
                }
            }
            for pattern in [
                "authorization",
                "proxy-authorization",
                "cookie",
                "set-cookie",
            ] {
                let p: Vec<char> = pattern.chars().collect();
                if start + p.len() <= lower.len() && lower[start..start + p.len()] == p[..] {
                    let mut pos = start + p.len();
                    while pos < lower.len() && crate::wire::py_space(lower[pos]) {
                        pos += 1;
                    }
                    if pos < lower.len() && lower[pos] == ':' {
                        return true;
                    }
                }
            }
        }
        start += 1;
    }
    false
}

fn contains_tilde_path(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    for (index, &ch) in chars.iter().enumerate() {
        if ch != '~' {
            continue;
        }
        let next_ok = chars
            .get(index + 1)
            .is_some_and(|next| matches!(next, '/' | '\\'));
        if !next_ok {
            continue;
        }
        let blocked = index > 0
            && chars
                .get(index - 1)
                .is_some_and(|prev| word_char(*prev) || matches!(prev, '.' | '/' | '-'));
        if !blocked {
            return true;
        }
    }
    false
}

/// `fleet_dot._text`: safe text, percent decoding, metadata secret rules and
/// the absolute-path check (with the HTTPS evidence-reference exception).
fn fleet_text(raw: &PyValue, field_name: &str, limit: usize, https_reference: bool) -> V<String> {
    let value = safe_text(raw, field_name, limit, 1)?;
    let decoded = query::unquote_path_segment(&value);
    let _ = safe_text(&PyValue::Str(decoded.clone()), field_name, limit, 1)?;
    if value.contains('%')
        || py_trim(&value).is_empty()
        || decoded
            .chars()
            .any(|c| matches!(c, '?' | '#' | '@' | '%' | '\\' | '\u{2028}' | '\u{2029}'))
    {
        return Err(());
    }
    let lower = regex_lower(&decoded);
    if has_secret_assignment(&lower) || has_auth_header(&lower) {
        return Err(());
    }
    let path_value = if https_reference && decoded.starts_with("https://") {
        String::new()
    } else {
        decoded
    };
    if contains_absolute_path(&path_value) || contains_tilde_path(&path_value) {
        return Err(());
    }
    Ok(value)
}

fn opaque(raw: &PyValue, field_name: &str) -> V<String> {
    let value = fleet_text(raw, field_name, 128, false)?;
    let bytes = value.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 128
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(());
    }
    Ok(value)
}

fn dot_integer(raw: &PyValue, minimum: i64) -> V<i64> {
    let maximum = (1i64 << 53) - 1;
    integer(raw, minimum, maximum)
}

fn timestamp(raw: &PyValue) -> V<String> {
    let text = safe_text(raw, "timestamp", 64, 1)?;
    let normalized = text.replace('Z', "+00:00");
    let Some((_, has_tz)) = parse_datetime_with_tz(&normalized) else {
        return Err(());
    };
    if !has_tz {
        return Err(());
    }
    Ok(text)
}

fn acceptance(raw: &PyValue) -> V<Vec<String>> {
    let items = array(raw, 20)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(safe_text(item, "acceptance", 400, 1)?);
    }
    Ok(out)
}

fn cidr_v4(value: u32, network: u32, prefix: u32) -> bool {
    if prefix == 0 {
        true
    } else {
        let shift = 32 - prefix;
        value >> shift == network >> shift
    }
}

fn v4_u32(octets: [u8; 4]) -> u32 {
    u32::from_be_bytes(octets)
}

/// Python 3.12 `IPv4Address.is_private` constants.
fn is_private_v4(octets: [u8; 4]) -> bool {
    let value = v4_u32(octets);
    let network =
        |a: u8, b: u8, c: u8, d: u8, prefix: u32| cidr_v4(value, v4_u32([a, b, c, d]), prefix);
    let private = network(0, 0, 0, 0, 8)
        || network(10, 0, 0, 0, 8)
        || network(127, 0, 0, 0, 8)
        || network(169, 254, 0, 0, 16)
        || network(172, 16, 0, 0, 12)
        || network(192, 0, 0, 0, 24)
        || network(192, 0, 0, 170, 31)
        || network(192, 0, 2, 0, 24)
        || network(192, 168, 0, 0, 16)
        || network(198, 18, 0, 0, 15)
        || network(198, 51, 100, 0, 24)
        || network(203, 0, 113, 0, 24)
        || network(240, 0, 0, 0, 4)
        || network(255, 255, 255, 255, 32);
    let exception = network(192, 0, 0, 9, 32) || network(192, 0, 0, 10, 32);
    private && !exception
}

/// Python 3.12 `IPv4Address.is_global` (special-use exceptions included).
fn is_global_v4(octets: [u8; 4]) -> bool {
    let shared = cidr_v4(v4_u32(octets), v4_u32([100, 64, 0, 0]), 10);
    !shared && !is_private_v4(octets)
}

const fn v6_u128(segments: [u16; 8]) -> u128 {
    ((segments[0] as u128) << 112)
        | ((segments[1] as u128) << 96)
        | ((segments[2] as u128) << 80)
        | ((segments[3] as u128) << 64)
        | ((segments[4] as u128) << 48)
        | ((segments[5] as u128) << 32)
        | ((segments[6] as u128) << 16)
        | (segments[7] as u128)
}

fn cidr_v6(value: u128, network: u128, prefix: u32) -> bool {
    if prefix == 0 {
        true
    } else {
        let shift = 128 - prefix;
        value >> shift == network >> shift
    }
}

/// Python 3.12 `IPv6Address.is_global`/`is_multicast`/`is_unspecified`, mapped
/// through the same IPv4-mapped rule as `IPv6Address.is_private`.
fn is_public_v6(segments: [u16; 8], multicast: bool) -> bool {
    let value = v6_u128(segments);
    if multicast || value == 0 {
        return false;
    }
    if (value >> 32) == 0xffff {
        // Python 3.12.4+ (CVE-2024-4032 follow-up): IPv4-mapped IPv6
        // delegates is_global/is_multicast/is_unspecified to the IPv4
        // address, so shared 100.64.0.0/10 and multicast 224.0.0.0/4 are
        // rejected here while 192.0.0.9/.10 stay global.
        let octets = (value as u32).to_be_bytes();
        return is_global_v4(octets) && !cidr_v4(v4_u32(octets), v4_u32([224, 0, 0, 0]), 4);
    }
    let private = cidr_v6(value, v6_u128([0, 0, 0, 0, 0, 0, 0, 1]), 128)
        || cidr_v6(value, v6_u128([0, 0, 0, 0, 0, 0, 0, 0]), 128)
        || cidr_v6(value, v6_u128([0, 0, 0, 0, 0, 0xffff, 0, 0]), 96)
        || cidr_v6(value, v6_u128([0x64, 0xff9b, 1, 0, 0, 0, 0, 0]), 48)
        || cidr_v6(value, v6_u128([0x100, 0, 0, 0, 0, 0, 0, 0]), 64)
        || cidr_v6(value, v6_u128([0x2001, 0, 0, 0, 0, 0, 0, 0]), 23)
        || cidr_v6(value, v6_u128([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0]), 32)
        || cidr_v6(value, v6_u128([0x2002, 0, 0, 0, 0, 0, 0, 0]), 16)
        || cidr_v6(value, v6_u128([0x3fff, 0, 0, 0, 0, 0, 0, 0]), 20)
        || cidr_v6(value, v6_u128([0xfc00, 0, 0, 0, 0, 0, 0, 0]), 7)
        || cidr_v6(value, v6_u128([0xfe80, 0, 0, 0, 0, 0, 0, 0]), 10);
    let exception = cidr_v6(value, v6_u128([0x2001, 1, 0, 0, 0, 0, 0, 1]), 128)
        || cidr_v6(value, v6_u128([0x2001, 1, 0, 0, 0, 0, 0, 2]), 128)
        || cidr_v6(value, v6_u128([0x2001, 3, 0, 0, 0, 0, 0, 0]), 32)
        || cidr_v6(value, v6_u128([0x2001, 4, 0x112, 0, 0, 0, 0, 0]), 48)
        || cidr_v6(value, v6_u128([0x2001, 0x20, 0, 0, 0, 0, 0, 0]), 28)
        || cidr_v6(value, v6_u128([0x2001, 0x30, 0, 0, 0, 0, 0, 0]), 28);
    !private || exception
}

fn public_evidence_host(host: &str) -> V<()> {
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        let global = match address {
            std::net::IpAddr::V4(v4) => {
                let octets = v4.octets();
                is_global_v4(octets)
                    && !cidr_v4(v4_u32(octets), v4_u32([224, 0, 0, 0]), 4)
                    && octets != [0, 0, 0, 0]
            }
            std::net::IpAddr::V6(v6) => {
                let multicast = (v6.segments()[0] & 0xff00) == 0xff00;
                is_public_v6(v6.segments(), multicast)
            }
        };
        return if global { Ok(()) } else { Err(()) };
    }
    let lower = host.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return Err(());
    }
    for label in &labels {
        let bytes = label.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 63
            || !bytes[0].is_ascii_alphanumeric()
            || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(());
        }
    }
    let last = labels[labels.len() - 1];
    if [
        "localhost", // <!-- content-guard: allow localhost-bare -->
        "local",
        "internal",
        "test",
        "invalid",
        "home",
        "lan",
    ]
    .contains(&last)
        || last.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(());
    }
    Ok(())
}

fn parse_https_port(raw: &str) -> V<Option<u16>> {
    if raw.is_empty() {
        return Ok(None);
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) || raw.len() > 4300 {
        return Err(());
    }
    let digits = raw.trim_start_matches('0');
    if digits.is_empty() {
        return Ok(Some(0));
    }
    if digits.len() > 5 {
        return Err(());
    }
    let port: u32 = digits.parse().map_err(|_| ())?;
    if port > 65535 {
        return Err(());
    }
    Ok(Some(port as u16))
}

fn valid_https_reference(reference: &str) -> V<()> {
    let rest = &reference["https://".len()..];
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(());
    }
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((host, after_close)) = after_open.split_once(']') else {
            return Err(());
        };
        let port = if after_close.is_empty() {
            None
        } else if let Some(port_text) = after_close.strip_prefix(':') {
            parse_https_port(port_text)?
        } else {
            return Err(());
        };
        (host.to_string(), port)
    } else if authority.contains(':') {
        let (host, port_text) = authority.split_once(':').unwrap();
        if host.is_empty() || port_text.contains(':') {
            return Err(());
        }
        (host.to_string(), parse_https_port(port_text)?)
    } else {
        (authority.to_string(), None)
    };
    if host.is_empty() {
        return Err(());
    }
    if let Some(port) = port {
        if port != 443 {
            return Err(());
        }
    }
    public_evidence_host(&host)
}

fn evidence_refs(raw: &PyValue) -> V<Vec<String>> {
    let items = match raw {
        PyValue::Array(items) if items.len() <= 8 => items,
        _ => return Err(()),
    };
    let mut out = Vec::with_capacity(items.len());
    for entry in items {
        let value = fleet_text(entry, "evidence_refs", 256, true)?;
        if value.starts_with("https://") {
            valid_https_reference(&value)?;
        } else if opaque(&PyValue::Str(value.clone()), "evidence_refs").is_err() {
            return Err(());
        }
        out.push(value);
    }
    Ok(out)
}

fn py_dumps(value: &PyValue, ensure_ascii: bool) -> String {
    let mut out = String::new();
    write_spaced(value, &mut out, ensure_ascii);
    out
}

fn write_json_string(text: &str, out: &mut String, ensure_ascii: bool) {
    if ensure_ascii {
        out.push_str(&quote(text));
    } else {
        // Python `json.dumps(..., ensure_ascii=False)` leaves Unicode as UTF-8
        // and escapes only JSON-mandated characters.
        out.push_str(&serde_json::to_string(text).unwrap_or_else(|_| quote(text)));
    }
}

fn write_spaced(value: &PyValue, out: &mut String, ensure_ascii: bool) {
    match value {
        PyValue::Null => out.push_str("null"),
        PyValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        PyValue::Int(v) => out.push_str(&v.to_string()),
        PyValue::UInt(v) => out.push_str(&v.to_string()),
        PyValue::BigInt(v) => out.push_str(v),
        PyValue::Float(v) => out.push_str(&py_float(*v)),
        PyValue::Str(s) => write_json_string(s, out, ensure_ascii),
        PyValue::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                write_spaced(item, out, ensure_ascii);
            }
            out.push(']');
        }
        PyValue::Object(fields) => {
            out.push('{');
            for (index, (key, item)) in fields.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                write_json_string(key, out, ensure_ascii);
                out.push_str(": ");
                write_spaced(item, out, ensure_ascii);
            }
            out.push('}');
        }
    }
}

fn validate_cloud_context(raw: &PyValue) -> V<PyValue> {
    let fields = object_subset(raw, &DOT_CLOUD_FIELDS)?;
    let get = |name: &str| {
        fields
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    };
    let version = get("version").ok_or(())?;
    let version = match integer(version, 1, 2) {
        Ok(1) => 1i64,
        Ok(2) => 2i64,
        _ => return Err(()),
    };
    if get("provider").and_then(py_text) != Some("dot") {
        return Err(());
    }
    let agent_label = opaque(get("agent_label").ok_or(())?, "agent_label")?;
    let sequence = dot_integer(get("sequence").ok_or(())?, 0)?;
    let source = get("source")
        .cloned()
        .unwrap_or_else(|| PyValue::s("explicit-metadata"));
    let scope = get("source_scope")
        .cloned()
        .unwrap_or_else(|| PyValue::s("explicit-session"));
    let source_text = source.as_str().ok_or(())?;
    let scope_text = scope.as_str().ok_or(())?;
    let valid_pair = match source_text {
        "explicit-metadata" => scope_text == "explicit-session",
        "cloud_threads" => matches!(
            scope_text,
            "caller-created-tasks" | "authorized-visible-threads"
        ),
        _ => false,
    };
    if !valid_pair {
        return Err(());
    }
    let coverage = get("coverage")
        .cloned()
        .unwrap_or_else(|| PyValue::s("explicitly-reported-sessions"));
    if coverage.as_str() != Some("explicitly-reported-sessions") {
        return Err(());
    }
    let stamp = fleet_text(get("observed_at").ok_or(())?, "observed_at", 64, false)?;
    let normalized = stamp.replace('Z', "+00:00");
    let Some((micros, has_tz)) = parse_datetime_with_tz(&normalized) else {
        return Err(());
    };
    if !has_tz {
        return Err(());
    }
    if version == 2 {
        // Ownership reports require version 1; reject v2 here as parse_report would
        // before any v2-only field handling.
        return Err(());
    }
    let mut context = py_object(vec![
        ("version", PyValue::Int(1)),
        ("provider", PyValue::s("dot")),
        ("agent_label", PyValue::s(&agent_label)),
        ("sequence", PyValue::Int(sequence)),
        ("source", PyValue::s(source_text)),
        ("source_scope", PyValue::s(scope_text)),
        ("coverage", PyValue::s("explicitly-reported-sessions")),
        ("observed_at", PyValue::s(&iso_us(micros))),
    ]);
    for name in ["parent_session_id", "work_id"] {
        if let Some(value) = get(name) {
            let parsed = opaque(value, name)?;
            context.set(name, PyValue::s(&parsed));
        }
    }
    Ok(context)
}

fn object_subset(raw: &PyValue, allowed: &[&str]) -> V<Vec<(String, PyValue)>> {
    let fields = raw.as_object().ok_or(())?;
    if fields
        .iter()
        .any(|(key, _)| !allowed.contains(&key.as_str()))
    {
        return Err(());
    }
    Ok(fields.to_vec())
}

fn valid_report_repo(raw: &PyValue) -> V<String> {
    let text = fleet_text(raw, "repo_identity", 512, false)?;
    let segments: Vec<&str> = text.split('/').collect();
    if segments.len() != 3 {
        return Err(());
    }
    let host_ok = {
        let bytes = segments[0].as_bytes();
        !bytes.is_empty()
            && !matches!(segments[0], "." | "..")
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    };
    if !host_ok || !valid_repo_path(&segments[1..].join("/")) {
        return Err(());
    }
    if segments[1].starts_with('.') {
        return Err(());
    }
    if matches!(segments[1], "." | "..") || matches!(segments[2], "." | "..") {
        return Err(());
    }
    let host = segments[0].to_ascii_lowercase();
    let mut path = format!("{}/{}", segments[1], segments[2]);
    if path.to_ascii_lowercase().ends_with(".git") {
        path.truncate(path.len() - 4);
    }
    let path = path.trim_matches('/').to_string();
    if path.is_empty() || path.starts_with('.') || path.split('/').any(|part| part == "..") {
        return Err(());
    }
    let path = if matches!(
        host.as_str(),
        "github.com" | "gist.github.com" | "gitlab.com" | "bitbucket.org"
    ) {
        path.to_ascii_lowercase()
    } else {
        path
    };
    let identity = format!("{host}/{path}");
    if identity != text {
        return Err(());
    }
    Ok(text)
}

/// `fleet_dot.validate_ownership_report`: validate and normalize one stored
/// ownership report envelope, keeping the envelope's fixed field order.
pub(super) fn ownership_report(raw: &PyValue) -> Result<PyValue, ()> {
    let fields = raw.as_object().ok_or(())?;
    if fields
        .iter()
        .find(|(key, _)| key == "provider")
        .map(|(_, value)| value)
        != Some(&PyValue::s("dot"))
    {
        return Err(());
    }
    if fields.iter().any(|(key, _)| {
        matches!(
            key.as_str(),
            "work_id" | "ownership_revision" | "generation"
        )
    }) {
        return Err(());
    }
    let version = fields
        .iter()
        .find(|(key, _)| key == "version")
        .map(|(_, value)| value)
        .ok_or(())?;
    if integer(version, 1, 1).is_err() {
        return Err(());
    }
    let without_provider: Vec<(String, PyValue)> = fields
        .iter()
        .filter(|(key, _)| key != "provider")
        .cloned()
        .collect();
    let parsed = without_provider_value(&PyValue::Object(without_provider))?;
    Ok(parsed)
}

/// `fleet_dot.parse_report` + `ownership_report_envelope` + final labels.
fn without_provider_value(raw: &PyValue) -> V<PyValue> {
    let fields = raw.as_object().ok_or(())?;
    if fields
        .iter()
        .any(|(key, _)| !DOT_FIELDS.contains(&key.as_str()))
    {
        return Err(());
    }
    let sized = py_dumps(raw, false);
    if sized.len() > 16 * 1024 {
        return Err(());
    }
    let get = |name: &str| {
        fields
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    };
    let session_id = opaque(get("session_id").ok_or(())?, "session_id")?;
    let cloud_source: Vec<(String, PyValue)> = fields
        .iter()
        .filter(|(key, _)| DOT_CLOUD_FIELDS.contains(&key.as_str()) && key != "provider")
        .cloned()
        .chain(std::iter::once(("provider".into(), PyValue::s("dot"))))
        .collect();
    let context = validate_cloud_context(&PyValue::Object(cloud_source))?;
    if context.get("parent_session_id").and_then(py_text) == Some(session_id.as_str()) {
        return Err(());
    }
    let repo = match get("repo_identity") {
        Some(value) => valid_report_repo(value)?,
        None => String::new(),
    };
    let mut summaries: Vec<(String, PyValue)> = Vec::new();
    for name in ["task", "progress", "blocker", "result"] {
        if let Some(value) = get(name) {
            let text = fleet_text(value, name, 400, false)?;
            summaries.push((name.into(), PyValue::s(&text)));
        }
    }
    let refs = match get("evidence_refs") {
        Some(value) => evidence_refs(value)?,
        None => Vec::new(),
    };
    let mut envelope: Vec<(String, PyValue)> = context
        .as_object()
        .unwrap()
        .iter()
        .filter(|(key, _)| key != "work_id")
        .cloned()
        .collect();
    envelope.push(("session_id".into(), PyValue::s(&session_id)));
    if !repo.is_empty() {
        envelope.push(("repo_identity".into(), PyValue::s(&repo)));
    }
    envelope.extend(summaries);
    envelope.push((
        "evidence_refs".into(),
        PyValue::Array(refs.into_iter().map(PyValue::Str).collect()),
    ));
    envelope.push((
        "evidence_verification".into(),
        PyValue::s("reported-unverified"),
    ));
    envelope.push(("provider_lifecycle".into(), PyValue::s("unobserved")));
    Ok(PyValue::Object(envelope))
}

/// `worklore_prepared_handoff._report_data`.
fn report_data(raw: &PyValue) -> V<PyValue> {
    let fields = raw.as_object().ok_or(())?;
    let filtered: Vec<(String, PyValue)> = fields
        .iter()
        .filter(|(key, _)| !matches!(key.as_str(), "evidence_verification" | "provider_lifecycle"))
        .cloned()
        .collect();
    let mut normalized = ownership_report(&PyValue::Object(filtered))?;
    let observed_at = fields
        .iter()
        .find(|(key, _)| key == "observed_at")
        .map(|(_, value)| value)
        .ok_or(())?;
    let stamp = timestamp(observed_at)?;
    normalized.set("observed_at", PyValue::s(&stamp));
    Ok(normalized)
}

struct ParsedCheckpoint {
    repo_identity: String,
    write_scope: Vec<String>,
    source_revision: String,
    next_action: PyValue,
    evidence: Vec<PyValue>,
}

fn parse_checkpoint(fields: &[(String, PyValue)], generation: i64) -> V<ParsedCheckpoint> {
    let repo_identity = path_text(field(fields, "repo_identity"), "repo_identity", 255)?;
    let repo_valid = !repo_identity.is_empty()
        && repo_identity.split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        });
    if !repo_valid {
        return Err(());
    }
    let scope_raw = array(field(fields, "write_scope"), 32)?;
    let mut write_scope = Vec::with_capacity(scope_raw.len());
    for item in scope_raw {
        write_scope.push(path_text(item, "write_scope", 256)?);
    }
    let distinct: HashSet<&String> = write_scope.iter().collect();
    if distinct.len() != write_scope.len() {
        return Err(());
    }
    let revision = source_revision(field(fields, "source_revision"))?;
    let next_fields = object_exact(field(fields, "next_action"), &["kind", "resume_condition"])?;
    let kind = ownership_text(field(next_fields, "kind"), "next_action.kind", 128, 1)?;
    if !NEXT_ACTION_KINDS.contains(&kind.as_str()) {
        return Err(());
    }
    let resume = ownership_text(
        field(next_fields, "resume_condition"),
        "resume_condition",
        512,
        0,
    )?;
    let next_action = py_object(vec![
        ("kind", PyValue::s(&kind)),
        ("resume_condition", PyValue::s(&resume)),
    ]);
    let evidence_raw = array(field(fields, "evidence_refs"), 20)?;
    let mut evidence = Vec::with_capacity(evidence_raw.len());
    for item in evidence_raw {
        let record = object_exact(item, &["kind", "ref", "source_revision"])?;
        let kind = ownership_text(field(record, "kind"), "evidence.kind", 128, 1)?;
        if !EVIDENCE_KINDS.contains(&kind.as_str()) {
            return Err(());
        }
        let reference = reference(field(record, "ref"))?;
        let source_revision = source_revision(field(record, "source_revision"))?;
        evidence.push(py_object(vec![
            ("kind", PyValue::s(&kind)),
            ("ref", PyValue::s(&reference)),
            ("source_revision", PyValue::s(&source_revision)),
        ]));
    }
    let _ = integer(&PyValue::Int(generation), 0, 9_999_999_999)?;
    Ok(ParsedCheckpoint {
        repo_identity,
        write_scope,
        source_revision: revision,
        next_action,
        evidence,
    })
}

fn validate_labels(fields: &[(String, PyValue)], expected: &[(&str, &str)]) -> V<()> {
    for (name, value) in expected {
        let Some((_, raw)) = fields.iter().find(|(key, _)| key == name) else {
            return Err(());
        };
        if choice(raw, &[value])? != *value {
            return Err(());
        }
    }
    Ok(())
}

/// `worklore_prepared_handoff.validate_prepared_handoff`.
fn validate_prepared_handoff(raw: &PyValue, work_id: &str) -> V<PyValue> {
    let top_allowed: Vec<&str> = LABELS
        .iter()
        .map(|(name, _)| *name)
        .chain([
            "observed_at",
            "item",
            "ownership",
            "checkpoint",
            "last_report",
            "run_refs",
        ])
        .collect();
    let top = object_exact(raw, &top_allowed)?;
    validate_labels(top, &LABELS)?;
    let observed_at = timestamp(field(top, "observed_at"))?;

    let item_fields = object_exact(field(top, "item"), &ITEM_FIELDS)?;
    let identifier = safe_text(field(item_fields, "work_id"), "work_id", 128, 1)?;
    if identifier != work_id {
        return Err(());
    }
    let version = integer(field(item_fields, "version"), 1, 9_999_999_999)?;
    let title = safe_text(field(item_fields, "title"), "title", 240, 1)?;
    let kind = choice(field(item_fields, "kind"), &KINDS)?;
    let status = choice(field(item_fields, "status"), &STATUSES)?;
    let item_acceptance = acceptance(field(item_fields, "acceptance"))?;
    let item_effective = acceptance(field(item_fields, "effective_acceptance"))?;
    let blocker = match field(item_fields, "blocker") {
        PyValue::Null => PyValue::Null,
        value => PyValue::Str(safe_text(value, "blocker", 2000, 0)?),
    };
    let item = py_object(vec![
        ("work_id", PyValue::s(&identifier)),
        ("version", PyValue::Int(version)),
        ("title", PyValue::s(&title)),
        ("kind", PyValue::s(&kind)),
        ("status", PyValue::s(&status)),
        (
            "acceptance",
            PyValue::Array(item_acceptance.into_iter().map(PyValue::Str).collect()),
        ),
        (
            "effective_acceptance",
            PyValue::Array(item_effective.into_iter().map(PyValue::Str).collect()),
        ),
        ("blocker", blocker),
    ]);

    let ownership_raw = object_exact(field(top, "ownership"), &OWNERSHIP_FIELDS)?;
    let state = choice(field(ownership_raw, "state"), &OWNERSHIP_STATES)?;
    let revision = integer(field(ownership_raw, "revision"), 0, 9_999_999_999)?;
    let generation = integer(field(ownership_raw, "generation"), 0, 9_999_999_999)?;
    let owner_node = match field(ownership_raw, "owner_node") {
        PyValue::Null => PyValue::Null,
        value => PyValue::Str(node(value)?),
    };
    let offered_to = match field(ownership_raw, "offered_to") {
        PyValue::Null => PyValue::Null,
        value => PyValue::Str(node(value)?),
    };
    let last_seq = match field(ownership_raw, "last_seq") {
        PyValue::Null => PyValue::Null,
        value => PyValue::Int(integer(value, 0, 9_999_999_999)?),
    };
    let updated_at = match field(ownership_raw, "updated_at") {
        PyValue::Null => PyValue::Null,
        value => PyValue::Str(timestamp(value)?),
    };
    let liveness_value = choice(field(ownership_raw, "liveness"), &LIVENESS_VALUES)?;
    let ownership = py_object(vec![
        ("state", PyValue::s(&state)),
        ("revision", PyValue::Int(revision)),
        ("generation", PyValue::Int(generation)),
        ("owner_node", owner_node),
        ("offered_to", offered_to),
        ("last_seq", last_seq),
        ("updated_at", updated_at),
        ("liveness", PyValue::s(&liveness_value)),
    ]);

    let checkpoint = match field(top, "checkpoint") {
        PyValue::Null => PyValue::Null,
        value => {
            let allowed: Vec<&str> = CHECKPOINT_FIELDS
                .iter()
                .copied()
                .chain(CHECKPOINT_LABELS.iter().map(|(name, _)| *name))
                .chain(["conflict_check"])
                .collect();
            let checkpoint_raw = object_exact(value, &allowed)?;
            validate_labels(checkpoint_raw, &CHECKPOINT_LABELS)?;
            let parsed = parse_checkpoint(checkpoint_raw, generation)?;
            let conflict = choice(field(checkpoint_raw, "conflict_check"), &CONFLICT_CHECKS)?;
            py_object(vec![
                ("repo_identity", PyValue::s(&parsed.repo_identity)),
                (
                    "write_scope",
                    PyValue::Array(parsed.write_scope.into_iter().map(PyValue::Str).collect()),
                ),
                ("source_revision", PyValue::s(&parsed.source_revision)),
                ("next_action", parsed.next_action),
                ("evidence_refs", PyValue::Array(parsed.evidence)),
                (
                    "conflict_check_freshness",
                    PyValue::s("historical-checkpoint-admission"),
                ),
                ("evidence_verification", PyValue::s("reported-unverified")),
                (
                    "checkpoint_current_item_version_binding",
                    PyValue::s("unavailable"),
                ),
                ("conflict_check", PyValue::s(&conflict)),
            ])
        }
    };

    let last_report = match field(top, "last_report") {
        PyValue::Null => PyValue::Null,
        value => {
            let report = object_exact(value, &["data", "reporter_node", "freshness"])?;
            if !matches!(field(report, "data"), PyValue::Object(_)) {
                return Err(());
            }
            validate_labels(field(report, "data").as_object().ok_or(())?, &REPORT_LABELS)?;
            let data = report_data(field(report, "data"))?;
            let reporter = node(field(report, "reporter_node"))?;
            let freshness = choice(field(report, "freshness"), &FRESHNESS_VALUES)?;
            py_object(vec![
                ("data", data),
                ("reporter_node", PyValue::s(&reporter)),
                ("freshness", PyValue::s(&freshness)),
            ])
        }
    };

    let run_allowed: Vec<&str> = ["items", "truncated"]
        .into_iter()
        .chain(RUN_LABELS.iter().map(|(name, _)| *name))
        .collect();
    let run_raw = object_exact(field(top, "run_refs"), &run_allowed)?;
    validate_labels(run_raw, &RUN_LABELS)?;
    let truncated = match field(run_raw, "truncated") {
        PyValue::Bool(value) => *value,
        _ => return Err(()),
    };
    let items_raw = array(field(run_raw, "items"), RUN_LIMIT)?;
    let mut run_items = Vec::with_capacity(items_raw.len());
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for raw_ref in items_raw {
        let entry = object_exact(raw_ref, &["node_id", "run_id"])?;
        let node_id = node(field(entry, "node_id"))?;
        let run_id = safe_text(field(entry, "run_id"), "run_id", 128, 1)?;
        if !seen.insert((node_id.clone(), run_id.clone())) {
            return Err(());
        }
        run_items.push(py_object(vec![
            ("node_id", PyValue::s(&node_id)),
            ("run_id", PyValue::s(&run_id)),
        ]));
    }
    let run_refs = py_object(vec![
        ("items", PyValue::Array(run_items)),
        ("truncated", PyValue::Bool(truncated)),
        ("coverage", PyValue::s("recorded-execution-events")),
        ("ownership_generation_binding", PyValue::s("unavailable")),
    ]);

    let mut out_fields: Vec<(&str, PyValue)> = LABELS
        .iter()
        .map(|(name, value)| (*name, PyValue::s(value)))
        .collect();
    out_fields.extend([
        ("observed_at", PyValue::s(&observed_at)),
        ("item", item),
        ("ownership", ownership),
        ("checkpoint", checkpoint),
        ("last_report", last_report),
        ("run_refs", run_refs),
    ]);
    Ok(py_object(out_fields))
}

/// `worklore_prepared_handoff.get_prepared_handoff`.
pub fn prepared_handoff(c: &Connection, work_id: &str, clock: Option<&str>) -> WResult<PyValue> {
    let item = store::get_item(c, work_id)?;
    let observed_at = utc_now(clock);
    let current = match ownership::prepared_current(c, work_id) {
        Ok(value) => value,
        Err(error) if error.code == "ownership-conflict" => return Err(error),
        Err(error) => {
            return Err(if error.code == "internal-error" {
                error
            } else {
                internal()
            });
        }
    };
    let generation_start = match ownership::generation_start_seq(c, work_id, &current) {
        Ok(value) => value,
        Err(error)
            if error.code == "field-bound" && error.message == "request field is out of bounds" =>
        {
            return Err(error);
        }
        Err(_) => return Err(internal()),
    };
    let facts = liveness::owner_facts(c, &current, work_id, &observed_at, generation_start);
    let ownership_view = py_object(vec![
        (
            "state",
            current.get("state").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "revision",
            current.get("revision").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "generation",
            current.get("generation").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "owner_node",
            current.get("owner_node").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "offered_to",
            current.get("offered_to").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "last_seq",
            current.get("last_seq").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "updated_at",
            current.get("updated_at").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "liveness",
            PyValue::s(liveness::derive_owner_liveness(&facts)),
        ),
    ]);
    let repo_identity = current
        .get("repo_identity")
        .cloned()
        .unwrap_or(PyValue::Null);
    let checkpoint = if matches!(repo_identity, PyValue::Null) {
        PyValue::Null
    } else {
        let mut fields = vec![
            ("repo_identity".to_string(), repo_identity),
            (
                "write_scope".to_string(),
                current.get("write_scope").cloned().unwrap_or(PyValue::Null),
            ),
            (
                "source_revision".to_string(),
                current
                    .get("source_revision")
                    .cloned()
                    .unwrap_or(PyValue::Null),
            ),
            (
                "next_action".to_string(),
                current.get("next_action").cloned().unwrap_or(PyValue::Null),
            ),
            (
                "evidence_refs".to_string(),
                current
                    .get("evidence_refs")
                    .cloned()
                    .unwrap_or(PyValue::Null),
            ),
            (
                "conflict_check".to_string(),
                current
                    .get("conflict_check")
                    .cloned()
                    .unwrap_or(PyValue::Null),
            ),
        ];
        for (name, value) in CHECKPOINT_LABELS {
            fields.push((name.to_string(), PyValue::s(value)));
        }
        PyValue::Object(fields)
    };
    let last_report_raw = current.get("last_report").cloned().unwrap_or(PyValue::Null);
    let last_report = if matches!(last_report_raw, PyValue::Null) {
        PyValue::Null
    } else {
        let saved = match &last_report_raw {
            PyValue::Object(fields) => fields,
            _ => return Err(internal()),
        };
        let filtered: Vec<(String, PyValue)> = saved
            .iter()
            .filter(|(key, _)| !REPORT_STORAGE_FIELDS.contains(&key.as_str()))
            .cloned()
            .collect();
        let data = report_data(&PyValue::Object(filtered)).map_err(|_| internal())?;
        let reporter_raw = saved
            .iter()
            .find(|(key, _)| key == "reporter_node")
            .map(|(_, value)| value)
            .ok_or_else(internal)?;
        let reporter = node(reporter_raw).map_err(|_| internal())?;
        let observed = saved
            .iter()
            .find(|(key, _)| key == "observed_at")
            .map(|(_, value)| value);
        let freshness = liveness::freshness_for(observed, &observed_at);
        py_object(vec![
            ("data", data),
            ("reporter_node", PyValue::s(&reporter)),
            ("freshness", PyValue::s(freshness)),
        ])
    };
    let rows = sql_query(
        c,
        "SELECT node_id, run_id, seq FROM work_events WHERE work_id=? \
         AND event_type='execution-linked' ORDER BY seq DESC LIMIT 51",
        &[sql_text(work_id)],
    )?;
    let mut refs = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for row in rows.iter().take(RUN_LIMIT) {
        let node_id = node(&row[0]).map_err(|_| internal())?;
        let run_id = safe_text(&row[1], "run_id", 128, 1).map_err(|_| internal())?;
        if seen.insert((node_id.clone(), run_id.clone())) {
            refs.push(py_object(vec![
                ("node_id", PyValue::s(&node_id)),
                ("run_id", PyValue::s(&run_id)),
            ]));
        }
    }
    let truncated = rows.len() > RUN_LIMIT;
    let run_refs = py_object(vec![
        ("items", PyValue::Array(refs)),
        ("truncated", PyValue::Bool(truncated)),
        ("coverage", PyValue::s("recorded-execution-events")),
        ("ownership_generation_binding", PyValue::s("unavailable")),
    ]);
    let item_view = {
        let fields = item.as_object().ok_or_else(internal)?;
        let mut selected: Vec<(String, PyValue)> = Vec::with_capacity(ITEM_FIELDS.len());
        for name in ITEM_FIELDS {
            let value = fields
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
                .unwrap_or(PyValue::Null);
            selected.push((name.to_string(), value));
        }
        PyValue::Object(selected)
    };
    let mut view_fields: Vec<(&str, PyValue)> = LABELS
        .iter()
        .map(|(name, value)| (*name, PyValue::s(value)))
        .collect();
    view_fields.extend([
        ("observed_at", PyValue::s(&observed_at)),
        ("item", item_view),
        ("ownership", ownership_view),
        ("checkpoint", checkpoint),
        ("last_report", last_report),
        ("run_refs", run_refs),
    ]);
    let raw_view = py_object(view_fields);
    validate_prepared_handoff(&raw_view, work_id).map_err(|_| internal())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepared_integer_and_choice_follow_python_types() {
        assert_eq!(integer(&PyValue::Int(3), 0, 10), Ok(3));
        assert!(integer(&PyValue::Bool(true), 0, 10).is_err());
        assert!(integer(&PyValue::Float(1.0), 0, 10).is_err());
        assert!(integer(&PyValue::Int(11), 0, 10).is_err());
        assert_eq!(choice(&PyValue::s("ready"), &STATUSES), Ok("ready".into()));
        assert!(choice(&PyValue::s("bogus"), &STATUSES).is_err());
        assert!(choice(&PyValue::Int(1), &STATUSES).is_err());
    }

    #[test]
    fn fleet_text_rejects_metadata_secrets_and_paths() {
        assert_eq!(
            fleet_text(&PyValue::s("receipt-a"), "ref", 128, false),
            Ok("receipt-a".into())
        );
        for secret in [
            "token: abcdef",
            "mysecret=abc",
            "my token: short",
            "xsecret=abc",
            "ap\u{0131}_key: x",
            "ap\u{0130}_key: x",
            "ap\u{0131}key=x",
            "\u{017f}ecret=x",
            "api_\u{212a}ey=x",
            "token\u{00a0}: x",
            "Bearer abc",
            "cookie: x",
            "author\u{0131}zation: x",
        ] {
            assert!(
                fleet_text(&PyValue::s(secret), "ref", 128, false).is_err(),
                "{secret:?}"
            );
        }
        for allowed in ["tokenizer ready", "b e a r e r x", "monkey=1"] {
            assert_eq!(
                fleet_text(&PyValue::s(allowed), "ref", 128, false),
                Ok(allowed.into()),
                "{allowed:?}"
            );
        }
        assert!(fleet_text(&PyValue::s("/home/alice/x"), "ref", 128, false).is_err()); // <!-- content-guard: allow home-path -->
        assert!(fleet_text(&PyValue::s("~/secret"), "ref", 128, false).is_err());
        assert!(fleet_text(&PyValue::s("a%20b"), "ref", 128, false).is_err());
        assert_eq!(
            fleet_text(
                &PyValue::s("https://example.com/check/1"),
                "evidence_refs",
                256,
                true
            ),
            Ok("https://example.com/check/1".into())
        );
    }

    #[test]
    fn evidence_hosts_must_look_public() {
        for host in [
            "example.com",
            "192.0.0.9",
            "192.0.0.10",
            "192.88.99.0",
            "192.88.99.1",
            "192.88.99.255",
            "127.example.com",
            "8.8.8.8",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
            "2001:3::1",
            "2001:4:112::1",
            "2001:20::1",
            "2001:30::1",
            "64:ff9b::1",
        ] {
            assert!(public_evidence_host(host).is_ok(), "{host}");
        }
        for host in [
            "127.0.0.1",       // <!-- content-guard: allow loopback-ipv4 -->
            "10.0.0.1",        // <!-- content-guard: allow private-ipv4 -->
            "192.168.1.1",     // <!-- content-guard: allow private-ipv4 -->
            "192.0.0.1",       // <!-- content-guard: allow private-ipv4 -->
            "192.0.0.8",       // <!-- content-guard: allow private-ipv4 -->
            "192.0.0.11",      // <!-- content-guard: allow private-ipv4 -->
            "192.0.2.1",       // <!-- content-guard: allow private-ipv4 -->
            "198.18.0.1",      // <!-- content-guard: allow private-ipv4 -->
            "224.0.0.1",       // <!-- content-guard: allow private-ipv4 -->
            "240.0.0.1",       // <!-- content-guard: allow private-ipv4 -->
            "255.255.255.255", // <!-- content-guard: allow private-ipv4 -->
            "localhost",       // <!-- content-guard: allow localhost-bare -->
            "::",
            "::1",
            "::ffff:127.0.0.1",   // <!-- content-guard: allow loopback-ipv4 -->
            "::ffff:10.0.0.1",    // <!-- content-guard: allow private-ipv4 -->
            "::ffff:192.168.1.1", // <!-- content-guard: allow private-ipv4 -->
            "::ffff:192.0.0.8",
            "::ffff:240.0.0.1",
            "::ffff:100.64.0.1",
            "::ffff:224.0.0.1",
            "100::1",
            "2001::1",
            "2001:2::1",
            "2002:7f00:1::",
            "2001:db8::1",
            "3fff::1",
            "fc00::1",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "64:ff9b:1::1",
            "2001:1::3",
        ] {
            assert!(public_evidence_host(host).is_err(), "{host}");
        }
        assert!(public_evidence_host("3fff:ffff::1").is_ok());
        assert!(valid_https_reference("https://[::ffff:192.0.0.9]/x").is_ok());
        assert!(public_evidence_host("example.123").is_err());
        assert!(valid_https_reference("https://example.com/check/1").is_ok());
        assert!(valid_https_reference("https://192.0.0.9/x").is_ok());
        assert!(valid_https_reference("https://[::ffff:8.8.8.8]/x").is_ok());
        assert!(valid_https_reference("https://[::ffff:127.0.0.1]/x").is_err()); // <!-- content-guard: allow loopback-ipv4 -->
        assert!(valid_https_reference("https://[100::1]/x").is_err());
        assert!(valid_https_reference("https://example.com:8443/check").is_err());
    }

    #[test]
    fn https_ports_follow_python_urlsplit_spellings() {
        assert_eq!(parse_https_port(""), Ok(None));
        assert_eq!(parse_https_port("0"), Ok(Some(0)));
        assert_eq!(parse_https_port("443"), Ok(Some(443)));
        assert_eq!(parse_https_port("000443"), Ok(Some(443)));
        assert_eq!(parse_https_port("0000000000000000000443"), Ok(Some(443)));
        assert_eq!(
            parse_https_port(&format!("{}443", "0".repeat(4200))),
            Ok(Some(443))
        );
        assert!(parse_https_port("444").is_ok());
        assert!(parse_https_port("65535").is_ok());
        assert!(parse_https_port("65536").is_err());
        assert!(parse_https_port("999999999999999999999").is_err());
        assert!(parse_https_port("44x").is_err());
        assert!(parse_https_port(&"9".repeat(5000)).is_err());
        assert!(parse_https_port(&format!("{}443", "0".repeat(5000))).is_err());

        assert!(valid_https_reference("https://example.com/x").is_ok());
        assert!(valid_https_reference("https://example.com:443/x").is_ok());
        assert!(valid_https_reference("https://example.com:000443/x").is_ok());
        assert!(valid_https_reference("https://example.com:/x").is_ok());
        assert!(valid_https_reference("https://[::ffff:192.0.0.9]:000443/x").is_ok());
        assert!(valid_https_reference("https://example.com:65536/x").is_err());
        assert!(valid_https_reference("https://example.com:999999999999999999999/x").is_err());
        assert!(valid_https_reference("https://example.com:44x/x").is_err());
    }

    #[test]
    fn report_repo_identity_is_canonical() {
        assert_eq!(
            valid_report_repo(&PyValue::s("github.com/Owner/Repo")),
            Err(())
        );
        assert_eq!(
            valid_report_repo(&PyValue::s("github.com/owner/repo")),
            Ok("github.com/owner/repo".into())
        );
        assert_eq!(
            valid_report_repo(&PyValue::s("git.example.com/owner/repo")),
            Ok("git.example.com/owner/repo".into())
        );
    }
}
