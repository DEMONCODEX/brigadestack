//! Rust mirror of Python `fleet_admin_stats.validate` and `_store_weeks` for
//! pre-v51 `admin_stats_snapshots` -> `admin_stats_weeks` migration backfill.

use rusqlite::{Connection, params};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

const SCHEMA: &str = "brigade.admin-stats.v2";
const LEGACY_SCHEMA: &str = "brigade.admin-stats.v1";
const MAX_COUNT: i64 = 1_000_000_000_000_000; // 10^15

const SOURCE_FIELDS: [&str; 3] = [
    "active_sources",
    "retained_2d_sources",
    "retained_3d_sources",
];
const WEEK_FIELDS: [&str; 7] = [
    "week",
    "partial",
    "active_sources",
    "retained_2d_sources",
    "retained_3d_sources",
    "versions",
    "upgrades",
];
const DAILY_FIELDS: [&str; 3] = ["day", "worker_requests", "worker_errors"];
const V1_FIELDS: [&str; 8] = [
    "schema",
    "snapshot_id",
    "taken_at",
    "source_set",
    "weeks",
    "daily",
    "downloads",
    "digest",
];
const V2_FIELDS: [&str; 9] = [
    "schema",
    "snapshot_id",
    "taken_at",
    "source_set",
    "weeks",
    "daily",
    "downloads",
    "cloudflare",
    "digest",
];
const CLOUDFLARE_FIELDS: [&str; 9] = [
    "collected_at",
    "credential",
    "worker_version",
    "worker_published_at",
    "repository_head",
    "d1_rows",
    "last_purge",
    "requests_24h",
    "errors_24h",
];

/// Backfill `admin_stats_weeks` from existing `admin_stats_snapshots` rows,
/// matching `fleet_admin_stats.ensure_schema(conn, prune=False)`.
pub(crate) fn backfill_weeks(conn: &Connection) -> Result<(), String> {
    let mut stmt = conn
        .prepare("SELECT payload_json FROM admin_stats_snapshots")
        .map_err(|e| format!("select admin_stats_snapshots: {e}"))?;
    let payloads: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|e| format!("query admin_stats_snapshots: {e}"))?
        .collect::<rusqlite::Result<_>>()
        .map_err(|e| format!("read admin_stats_snapshots: {e}"))?;
    for raw in payloads {
        let Ok(parsed) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Ok(validated) = validate(&parsed) else {
            continue;
        };
        store_weeks(conn, validated)?;
    }
    Ok(())
}

fn check_keys<'a>(value: &'a Value, fields: &[&str]) -> Result<&'a Map<String, Value>, ()> {
    let map = value.as_object().ok_or(())?;
    if map.len() != fields.len() {
        return Err(());
    }
    for &field in fields {
        if !map.contains_key(field) {
            return Err(());
        }
    }
    Ok(map)
}

fn check_count(value: &Value, sources: bool) -> Result<Option<i64>, ()> {
    match value {
        Value::Null => Ok(None),
        Value::Number(n) => {
            let v = n.as_i64().ok_or(())?;
            if !(0..=MAX_COUNT).contains(&v) || (sources && v < 5) {
                return Err(());
            }
            Ok(Some(v))
        }
        _ => Err(()),
    }
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 (Howard Hinnant's civil-from-days algorithm).
fn civil_to_days(year: i64, month: i64, day: i64) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_ascii_int(bytes: &[u8]) -> Result<i64, ()> {
    if bytes.is_empty() {
        return Err(());
    }
    let mut acc: i64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(());
        }
        acc = acc * 10 + i64::from(b - b'0');
    }
    Ok(acc)
}

fn parse_date_ymd(s: &str) -> Result<(i64, i64, i64), ()> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return Err(());
    }
    let year = parse_ascii_int(&b[0..4])?;
    let month = parse_ascii_int(&b[5..7])?;
    let day = parse_ascii_int(&b[8..10])?;
    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
    {
        return Err(());
    }
    Ok((year, month, day))
}

/// Exact `%Y-%m-%dT%H:%M:%SZ` validation (case-insensitive for `T`/`Z`, matching
/// Python `datetime.strptime`), returning days since epoch for the UTC date.
fn parse_stamp(value: &Value) -> Result<i64, ()> {
    let s = value.as_str().ok_or(())?;
    let b = s.as_bytes();
    if b.len() != 20
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
        || !matches!(b[19], b'Z' | b'z')
    {
        return Err(());
    }
    let (year, month, day) = parse_date_ymd(&s[0..10])?;
    let hour = parse_ascii_int(&b[11..13])?;
    let minute = parse_ascii_int(&b[14..16])?;
    let second = parse_ascii_int(&b[17..19])?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
        return Err(());
    }
    Ok(civil_to_days(year, month, day))
}

/// Exact `[0-9]{4}-W[0-9]{2}` ISO week validation, returning Monday's days since epoch.
fn parse_week(value: &Value) -> Result<i64, ()> {
    let s = value.as_str().ok_or(())?;
    let b = s.as_bytes();
    if b.len() != 8 || b[4] != b'-' || b[5] != b'W' {
        return Err(());
    }
    let iso_year = parse_ascii_int(&b[0..4])?;
    let iso_week = parse_ascii_int(&b[6..8])?;
    if !(1..=9999).contains(&iso_year) || iso_week < 1 {
        return Err(());
    }
    let jan4 = civil_to_days(iso_year, 1, 4);
    let jan4_wd = (jan4 + 3).rem_euclid(7); // Monday = 0
    let week1_mon = jan4 - jan4_wd;
    let next_jan4 = civil_to_days(iso_year + 1, 1, 4);
    let next_week1_mon = next_jan4 - (next_jan4 + 3).rem_euclid(7);
    let weeks_in_year = (next_week1_mon - week1_mon) / 7;
    if iso_week > weeks_in_year {
        return Err(());
    }
    Ok(week1_mon + (iso_week - 1) * 7)
}

/// Exact `[0-9]{1,6}(?:\.[0-9]{1,6}){1,3}(?:(?:a|b|rc|\.post)[0-9]{1,6}|\.dev[0-9]{1,8})?`.
fn check_version(value: &Value) -> Result<&str, ()> {
    let s = value.as_str().ok_or(())?;
    let b = s.as_bytes();
    let mut i = 0;
    let consume_digits = |b: &[u8], i: &mut usize, max_len: usize| -> Result<(), ()> {
        let start = *i;
        while *i < b.len() && b[*i].is_ascii_digit() {
            *i += 1;
        }
        let len = *i - start;
        if len == 0 || len > max_len {
            Err(())
        } else {
            Ok(())
        }
    };
    consume_digits(b, &mut i, 6)?;
    let mut dots = 0;
    while i < b.len() && b[i] == b'.' && dots < 3 {
        if i + 1 < b.len() && b[i + 1].is_ascii_digit() {
            i += 1;
            consume_digits(b, &mut i, 6)?;
            dots += 1;
        } else {
            break;
        }
    }
    if dots == 0 {
        return Err(());
    }
    if i < b.len() {
        let rest = &b[i..];
        if rest.starts_with(b"a") || rest.starts_with(b"b") {
            i += 1;
            consume_digits(b, &mut i, 6)?;
        } else if rest.starts_with(b"rc") {
            i += 2;
            consume_digits(b, &mut i, 6)?;
        } else if rest.starts_with(b".post") {
            i += 5;
            consume_digits(b, &mut i, 6)?;
        } else if rest.starts_with(b".dev") {
            i += 4;
            consume_digits(b, &mut i, 8)?;
        } else {
            return Err(());
        }
    }
    if i != b.len() {
        return Err(());
    }
    Ok(s)
}

fn check_rows(value: &Value, limit: usize) -> Result<&[Value], ()> {
    let arr = value.as_array().ok_or(())?;
    if arr.len() > limit {
        return Err(());
    }
    Ok(arr.as_slice())
}

fn check_cloudflare(value: &Value) -> Result<(), ()> {
    if value.is_null() {
        return Ok(());
    }
    let map = check_keys(value, &CLOUDFLARE_FIELDS)?;
    parse_stamp(&map["collected_at"])?;
    match map["credential"].as_str() {
        Some("available" | "unavailable" | "unknown") => {}
        _ => return Err(()),
    }
    for key in ["worker_version", "repository_head"] {
        let v = &map[key];
        if !v.is_null() {
            let s = v.as_str().ok_or(())?;
            if s.is_empty()
                || s.len() > 128
                || !s
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
            {
                return Err(());
            }
        }
    }
    for key in ["worker_published_at", "last_purge"] {
        let v = &map[key];
        if !v.is_null() {
            parse_stamp(v)?;
        }
    }
    for key in ["d1_rows", "requests_24h", "errors_24h"] {
        check_count(&map[key], false)?;
    }
    Ok(())
}

fn suppress_week(row: &mut Map<String, Value>) -> Result<(), ()> {
    let totals = [
        check_count(&row["active_sources"], false)?,
        check_count(&row["retained_2d_sources"], false)?,
        check_count(&row["retained_3d_sources"], false)?,
    ];
    for i in 0..totals.len() {
        for j in (i + 1)..totals.len() {
            if let (Some(a), Some(b)) = (totals[i], totals[j]) {
                if a < b {
                    return Err(());
                }
            }
        }
    }
    let mut version_counts: Vec<Option<i64>> = Vec::new();
    let mut upgrade_counts: Vec<Option<i64>> = Vec::new();
    for cell in row["versions"].as_array().ok_or(())? {
        let c = check_count(&cell.as_object().ok_or(())?["active_sources"], false)?;
        version_counts.push(c);
    }
    for cell in row["upgrades"].as_array().ok_or(())? {
        let c = check_count(&cell.as_object().ok_or(())?["active_sources"], false)?;
        upgrade_counts.push(c);
    }
    let total = totals[0];
    if let Some(t) = total {
        for c in version_counts.iter().chain(upgrade_counts.iter()).flatten() {
            if *c > t {
                return Err(());
            }
        }
    }
    for field in SOURCE_FIELDS {
        if let Some(v) = check_count(&row[field], false)? {
            if v < 5 {
                row.insert(field.into(), Value::Null);
            }
        }
    }
    for field in ["versions", "upgrades"] {
        let filtered: Vec<Value> = row[field]
            .as_array()
            .ok_or(())?
            .iter()
            .filter(|cell| {
                cell.as_object()
                    .and_then(|o| o.get("active_sources"))
                    .and_then(|v| check_count(v, false).ok().flatten())
                    .is_some_and(|c| c >= 5)
            })
            .cloned()
            .collect();
        row.insert(field.into(), Value::Array(filtered));
    }
    let totals = [
        check_count(&row["active_sources"], false)?,
        check_count(&row["retained_2d_sources"], false)?,
        check_count(&row["retained_3d_sources"], false)?,
    ];
    let mut pairs: Vec<(Option<i64>, Option<i64>)> = Vec::new();
    for i in 0..totals.len() {
        for j in (i + 1)..totals.len() {
            pairs.push((totals[i], totals[j]));
        }
    }
    let mut versions_by_name: HashMap<String, Option<i64>> = HashMap::new();
    let mut visible_versions: Vec<Option<i64>> = Vec::new();
    for cell in row["versions"].as_array().ok_or(())? {
        let obj = cell.as_object().ok_or(())?;
        let name = obj["version"].as_str().ok_or(())?.to_owned();
        let count = check_count(&obj["active_sources"], false)?;
        pairs.push((totals[0], count));
        versions_by_name.insert(name, count);
        visible_versions.push(count);
    }
    for cell in row["upgrades"].as_array().ok_or(())? {
        let obj = cell.as_object().ok_or(())?;
        let count = check_count(&obj["active_sources"], false)?;
        for field in ["from_version", "to_version"] {
            let name = obj[field].as_str().ok_or(())?;
            let parent = versions_by_name.get(name).copied().flatten();
            pairs.push((parent, count));
        }
    }
    let mut hidden = pairs
        .iter()
        .any(|(a, b)| matches!((a, b), (Some(a), Some(b)) if *a > *b && (*a - *b) < 5));
    for obs in [&version_counts, &visible_versions] {
        if let Some(t) = total {
            if obs.iter().all(Option::is_some) {
                let sum: i64 = obs.iter().flatten().sum();
                if sum > t && (sum - t) < 5 {
                    hidden = true;
                }
            }
        }
    }
    if hidden {
        for field in SOURCE_FIELDS {
            row.insert(field.into(), Value::Null);
        }
        row.insert("versions".into(), Value::Array(Vec::new()));
        row.insert("upgrades".into(), Value::Array(Vec::new()));
    }
    Ok(())
}

/// Serialize a JSON value with sorted object keys matching Python's `json.dumps`.
fn write_py_json(value: &Value, compact: bool, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_py_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push_str(if compact { "," } else { ", " });
                }
                write_py_json(item, compact, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(if compact { "," } else { ", " });
                }
                write_py_string(key, out);
                out.push_str(if compact { ":" } else { ": " });
                write_py_json(&map[key], compact, out);
            }
            out.push('}');
        }
    }
}

fn write_py_string(s: &str, out: &mut String) {
    use std::fmt::Write as _;
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if !c.is_ascii() => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{:04x}", unit);
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn snapshot_digest(map: &Map<String, Value>) -> String {
    let mut body = Map::new();
    for (k, v) in map {
        if k != "digest" && k != "snapshot_id" {
            body.insert(k.clone(), v.clone());
        }
    }
    let mut encoded = String::new();
    write_py_json(&Value::Object(body), true, &mut encoded);
    let hash = Sha256::digest(encoded.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in hash {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn validate(value: &Value) -> Result<&Map<String, Value>, ()> {
    let map = value.as_object().ok_or(())?;
    let schema = map.get("schema").and_then(Value::as_str).ok_or(())?;
    let legacy = schema == LEGACY_SCHEMA;
    if schema != SCHEMA && !legacy {
        return Err(());
    }
    check_keys(value, if legacy { &V1_FIELDS } else { &V2_FIELDS })?;
    let taken_days = parse_stamp(&map["taken_at"])?;
    let taken_date = &map["taken_at"].as_str().ok_or(())?[0..10];
    let sources_arr = check_rows(&map["source_set"], 4)?;
    let mut sources: HashSet<&str> = HashSet::new();
    for item in sources_arr {
        let s = item.as_str().ok_or(())?;
        if !matches!(s, "d1" | "worker" | "downloads" | "cloudflare") || !sources.insert(s) {
            return Err(());
        }
    }
    let mut seen_weeks: HashSet<&str> = HashSet::new();
    let weeks = check_rows(&map["weeks"], 60)?;
    for row in weeks {
        let row_map = check_keys(row, &WEEK_FIELDS)?;
        let start = parse_week(&row_map["week"])?;
        let week_str = row_map["week"].as_str().ok_or(())?;
        if !seen_weeks.insert(week_str) || start > taken_days {
            return Err(());
        }
        let partial = row_map["partial"].as_bool().ok_or(())?;
        if !partial && start + 7 > taken_days {
            return Err(());
        }
        for field in SOURCE_FIELDS {
            check_count(&row_map[field], true)?;
        }
        let mut versions: HashSet<&str> = HashSet::new();
        for cell in check_rows(&row_map["versions"], 100)? {
            let cell_map = check_keys(cell, &["version", "active_sources"])?;
            let ver = check_version(&cell_map["version"])?;
            check_count(&cell_map["active_sources"], true)?;
            if !versions.insert(ver) {
                return Err(());
            }
        }
        let mut pairs: HashSet<(&str, &str)> = HashSet::new();
        for cell in check_rows(&row_map["upgrades"], 200)? {
            let cell_map = check_keys(cell, &["from_version", "to_version", "active_sources"])?;
            let from_v = check_version(&cell_map["from_version"])?;
            let to_v = check_version(&cell_map["to_version"])?;
            check_count(&cell_map["active_sources"], true)?;
            if from_v == to_v || !pairs.insert((from_v, to_v)) {
                return Err(());
            }
        }
        let mut suppressed = row_map.clone();
        suppress_week(&mut suppressed)?;
        if suppressed != *row_map {
            return Err(());
        }
    }
    let mut seen_days: HashSet<&str> = HashSet::new();
    let daily = check_rows(&map["daily"], 400)?;
    for row in daily {
        let row_map = check_keys(row, &DAILY_FIELDS)?;
        let day_str = row_map["day"].as_str().ok_or(())?;
        parse_date_ymd(day_str)?;
        if day_str > taken_date || !seen_days.insert(day_str) {
            return Err(());
        }
        for field in &DAILY_FIELDS[1..] {
            check_count(&row_map[*field], false)?;
        }
    }
    let downloads = check_keys(&map["downloads"], &["pypi", "npm"])?;
    let mut has_downloads = false;
    for count in downloads.values() {
        if check_count(count, false)?.is_some() {
            has_downloads = true;
        }
    }
    if !legacy {
        check_cloudflare(&map["cloudflare"])?;
        if !map["cloudflare"].is_null() && !sources.contains("cloudflare") {
            return Err(());
        }
    }
    if (!weeks.is_empty() && !sources.contains("d1"))
        || (!daily.is_empty() && !sources.contains("worker"))
        || (has_downloads && !sources.contains("downloads"))
    {
        return Err(());
    }
    let digest = snapshot_digest(map);
    let stored_digest = map["digest"].as_str().ok_or(())?;
    let stored_id = map["snapshot_id"].as_str().ok_or(())?;
    if stored_digest != digest || stored_id != digest {
        return Err(());
    }
    Ok(map)
}

fn store_weeks(conn: &Connection, value: &Map<String, Value>) -> Result<(), String> {
    let taken_at = value["taken_at"]
        .as_str()
        .ok_or("validated snapshot missing taken_at")?;
    let weeks = value["weeks"]
        .as_array()
        .ok_or("validated snapshot missing weeks")?;
    for week in weeks {
        let week_obj = week.as_object().ok_or("validated week not object")?;
        let week_key = week_obj["week"]
            .as_str()
            .ok_or("validated week missing week key")?;
        let partial = i64::from(
            week_obj["partial"]
                .as_bool()
                .ok_or("validated week missing partial")?,
        );
        let mut downloads = Map::new();
        downloads.insert("pypi".into(), Value::Null);
        downloads.insert("npm".into(), Value::Null);
        let canonical_taken_at = taken_at.to_ascii_uppercase();
        let mut payload = Map::new();
        payload.insert("schema".into(), Value::String(SCHEMA.into()));
        payload.insert("taken_at".into(), Value::String(canonical_taken_at));
        payload.insert(
            "source_set".into(),
            Value::Array(vec![Value::String("d1".into())]),
        );
        payload.insert("weeks".into(), Value::Array(vec![week.clone()]));
        payload.insert("daily".into(), Value::Array(Vec::new()));
        payload.insert("downloads".into(), Value::Object(downloads));
        payload.insert("cloudflare".into(), Value::Null);
        let digest = snapshot_digest(&payload);
        payload.insert("digest".into(), Value::String(digest.clone()));
        payload.insert("snapshot_id".into(), Value::String(digest));
        let mut encoded = String::new();
        write_py_json(&Value::Object(payload), false, &mut encoded);
        conn.execute(
            "INSERT INTO admin_stats_weeks VALUES (?, ?, ?, ?) \
             ON CONFLICT(week) DO UPDATE SET partial=excluded.partial, \
                 taken_at=excluded.taken_at, payload_json=excluded.payload_json \
             WHERE excluded.partial < admin_stats_weeks.partial OR \
                 (excluded.partial = admin_stats_weeks.partial AND \
                  (excluded.taken_at, excluded.payload_json) > \
                  (admin_stats_weeks.taken_at, admin_stats_weeks.payload_json))",
            params![week_key, partial, taken_at, encoded],
        )
        .map_err(|e| format!("backfill admin_stats_weeks: {e}"))?;
    }
    Ok(())
}
