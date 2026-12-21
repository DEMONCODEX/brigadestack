//! Bounded clone-local push-gate telemetry and summary statistics.
//!
//! Mirrors `src/brigade/work_cmd/push_gate_log.py` (schema `brigade.push_gate.v1`).

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use brigade_memory::fsio::FileLock;
use serde_json::{Map as JsonMap, Value as JsonValue, json};

pub const SCHEMA: &str = "brigade.push_gate.v1";
pub const RECORD_LIMIT: usize = 5000;
const LINE_LIMIT: usize = 32_768;
const BYTE_LIMIT: usize = 2 * 1024 * 1024;
const LOCK_DEADLINE: Duration = Duration::from_millis(500);

static LOG_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn log_path(common: &Path) -> PathBuf {
    common.join("brigade").join("push-gate.jsonl")
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

fn parse_ascii_i64(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn parse_ascii_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Validate an ISO 8601 `YYYY-MM-DD` date string.
pub fn is_valid_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    if !b[0..4].iter().all(u8::is_ascii_digit)
        || !b[5..7].iter().all(u8::is_ascii_digit)
        || !b[8..10].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let Ok(year) = s[0..4].parse::<i64>() else {
        return false;
    };
    let Ok(month) = s[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = s[8..10].parse::<u32>() else {
        return false;
    };
    if year < 1 || !(1..=12).contains(&month) {
        return false;
    }
    (1..=days_in_month(year, month)).contains(&day)
}

/// Parse a timezone-aware ISO 8601 timestamp into `(utc_secs, utc_nanos)`.
pub fn parse_aware_iso_timestamp(s: &str) -> Option<(i64, u32)> {
    if s.len() < 20 || !s.is_ascii() {
        return None;
    }
    if !is_valid_iso_date(&s[0..10]) {
        return None;
    }
    let sep = s.as_bytes()[10];
    if !matches!(sep, b'T' | b't' | b' ') {
        return None;
    }
    let year = parse_ascii_i64(&s[0..4])?;
    let month = parse_ascii_u32(&s[5..7])?;
    let day = parse_ascii_u32(&s[8..10])?;
    let rest = &s[11..];
    if rest.len() < 8 || rest.as_bytes()[2] != b':' || rest.as_bytes()[5] != b':' {
        return None;
    }
    let hour = parse_ascii_u32(&rest[0..2])?;
    let minute = parse_ascii_u32(&rest[3..5])?;
    let second = parse_ascii_u32(&rest[6..8])?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let mut after = &rest[8..];
    let mut nanos: u32 = 0;
    if let Some(frac_rest) = after.strip_prefix('.') {
        let digits_len = frac_rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len == 0 {
            return None;
        }
        let frac_str = &frac_rest[..digits_len.min(9)];
        let mut val: u32 = parse_ascii_u32(frac_str)?;
        for _ in frac_str.len()..9 {
            val = val.checked_mul(10)?;
        }
        nanos = val;
        after = &frac_rest[digits_len..];
    }

    let offset_secs: i64 = if after == "Z" || after == "z" {
        0
    } else if after.starts_with('+') || after.starts_with('-') {
        let sign: i64 = if after.starts_with('+') { 1 } else { -1 };
        let tz = &after[1..];
        let (tz_h, tz_m) = if tz.len() == 5 && tz.as_bytes()[2] == b':' {
            (parse_ascii_u32(&tz[0..2])?, parse_ascii_u32(&tz[3..5])?)
        } else if tz.len() == 4 {
            (parse_ascii_u32(&tz[0..2])?, parse_ascii_u32(&tz[2..4])?)
        } else {
            return None;
        };
        if tz_h > 23 || tz_m > 59 {
            return None;
        }
        sign * (i64::from(tz_h) * 3600 + i64::from(tz_m) * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let local_secs =
        days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    Some((local_secs - offset_secs, nanos))
}

/// Format `(utc_secs, utc_nanos)` the way Python's `datetime.astimezone(UTC).isoformat()` does.
pub fn format_utc_iso_py(secs: i64, nanos: u32) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    let micros = nanos / 1000;
    if micros == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}+00:00")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}+00:00")
    }
}

pub fn now_utc_parts() -> (i64, u32) {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(_) => (0, 0),
    }
}

fn read_lines(path: &Path) -> Result<VecDeque<Vec<u8>>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(VecDeque::with_capacity(RECORD_LIMIT.min(64)));
        }
        Err(err) => return Err(err.to_string()),
    };
    let parent_is_symlink = path
        .parent()
        .and_then(|p| fs::symlink_metadata(p).ok())
        .is_some_and(|m| m.file_type().is_symlink());
    if parent_is_symlink || !meta.file_type().is_file() {
        return Err(
            "push-gate log requires a regular file in the common Git directory".to_string(),
        );
    }
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let total_len = file.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
    let start = total_len.saturating_sub(BYTE_LIMIT as u64);
    file.seek(SeekFrom::Start(start))
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    file.take(BYTE_LIMIT as u64)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    let slice = if start > 0 {
        match raw.iter().position(|&b| b == b'\n') {
            Some(pos) => &raw[pos + 1..],
            None => &[][..],
        }
    } else {
        &raw[..]
    };

    let mut lines = VecDeque::new();
    let mut cursor = 0usize;
    while cursor < slice.len() {
        let line_end = match slice[cursor..].iter().position(|&b| b == b'\n') {
            Some(rel) => cursor + rel + 1,
            None => slice.len(),
        };
        let line = &slice[cursor..line_end];
        cursor = line_end;
        if line.len() <= LINE_LIMIT {
            if lines.len() == RECORD_LIMIT {
                lines.pop_front();
            }
            lines.push_back(line.to_vec());
        }
    }
    Ok(lines)
}

fn json_to_ascii_line(row: &JsonValue) -> Result<Vec<u8>, String> {
    let raw = serde_json::to_string(row).map_err(|e| e.to_string())?;
    let mut out = String::with_capacity(raw.len() + 1);
    for ch in raw.chars() {
        if ch.is_ascii() {
            out.push(ch);
        } else {
            let mut buf = [0u16; 2];
            for unit in ch.encode_utf16(&mut buf) {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "\\u{unit:04x}");
            }
        }
    }
    out.push('\n');
    Ok(out.into_bytes())
}

fn write_bytes_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "log path has no parent".to_string())?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("push-gate.jsonl");
    let pid = std::process::id();
    let seq = LOG_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.{pid}.{seq}.tmp"));
    {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        if let Err(err) = f.write_all(data).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&tmp);
            return Err(err.to_string());
        }
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.to_string());
    }
    Ok(())
}

pub fn append_rows(path: &Path, rows: &[JsonValue]) -> Result<(), String> {
    if rows.is_empty() {
        return Ok(());
    }
    let parent = path
        .parent()
        .ok_or_else(|| "push-gate log path has no parent".to_string())?;
    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    if fs::symlink_metadata(parent)
        .map_err(|e| e.to_string())?
        .file_type()
        .is_symlink()
    {
        return Err("push-gate log directory is a symlink".to_string());
    }
    let lock_path = path.with_extension("lock");
    let _lock = FileLock::acquire(&lock_path, LOCK_DEADLINE).map_err(|e| e.to_string())?;
    let mut lines = read_lines(path)?;
    let max_line = LINE_LIMIT.min(BYTE_LIMIT);
    for row in rows {
        let line = json_to_ascii_line(row)?;
        if line.len() <= max_line {
            if lines.len() == RECORD_LIMIT {
                lines.pop_front();
            }
            lines.push_back(line);
        }
    }
    let mut total_bytes: usize = lines.iter().map(Vec::len).sum();
    while total_bytes > BYTE_LIMIT {
        if let Some(removed) = lines.pop_front() {
            total_bytes -= removed.len();
        } else {
            break;
        }
    }
    let mut body = Vec::with_capacity(total_bytes);
    for line in &lines {
        body.extend_from_slice(line);
    }
    write_bytes_atomic(path, &body)
}

pub fn read_rows(path: &Path) -> Result<Vec<JsonMap<String, JsonValue>>, String> {
    let lines = read_lines(path)?;
    let mut rows = Vec::new();
    for line in lines {
        let Ok(JsonValue::Object(obj)) = serde_json::from_slice::<JsonValue>(&line) else {
            continue;
        };
        let schema_ok = obj.get("schema").and_then(JsonValue::as_str) == Some(SCHEMA);
        let result_ok = obj.get("result").and_then(JsonValue::as_str).is_some();
        let would_block_ok = obj
            .get("would_block")
            .and_then(JsonValue::as_bool)
            .is_some();
        let duration_ok = obj.get("duration_ms").and_then(JsonValue::as_u64).is_some();
        let time_ok = obj
            .get("time")
            .and_then(JsonValue::as_str)
            .and_then(parse_aware_iso_timestamp)
            .is_some();
        if schema_ok && result_ok && would_block_ok && duration_ok && time_ok {
            rows.push(obj);
        }
    }
    Ok(rows)
}

fn summarize_rows(rows: &[&JsonMap<String, JsonValue>]) -> JsonValue {
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut durations: Vec<u64> = Vec::with_capacity(rows.len());
    let mut blocks: u64 = 0;
    let mut blocked: u64 = 0;

    for row in rows {
        if let Some(res) = row.get("result").and_then(JsonValue::as_str) {
            *counts.entry(res.to_string()).or_insert(0) += 1;
        }
        if let Some(d) = row.get("duration_ms").and_then(JsonValue::as_u64) {
            durations.push(d);
        }
        if row.get("would_block").and_then(JsonValue::as_bool) == Some(true) {
            blocks += 1;
        }
        if row.get("blocked").and_then(JsonValue::as_bool) == Some(true) {
            blocked += 1;
        }
    }
    durations.sort_unstable();

    let total = rows.len() as u64;
    let would_block_share = if total > 0 {
        blocks as f64 / total as f64
    } else {
        0.0
    };
    let gate_errors = counts.get("gate_error").copied().unwrap_or(0);
    let median_ms = if durations.is_empty() {
        JsonValue::Null
    } else {
        let n = durations.len();
        if n % 2 == 1 {
            json!(durations[n / 2])
        } else {
            let sum = u128::from(durations[n / 2 - 1]) + u128::from(durations[n / 2]);
            json!(sum as f64 / 2.0)
        }
    };
    let p95_ms = if durations.is_empty() {
        JsonValue::Null
    } else {
        let idx = (durations.len() * 95).div_ceil(100).saturating_sub(1);
        json!(durations[idx])
    };

    let mut results_obj = JsonMap::new();
    for (k, v) in counts {
        results_obj.insert(k, json!(v));
    }

    json!({
        "total": total,
        "results": JsonValue::Object(results_obj),
        "would_block": blocks,
        "would_block_share": would_block_share,
        "blocked": blocked,
        "gate_errors": gate_errors,
        "median_ms": median_ms,
        "p95_ms": p95_ms,
    })
}

pub fn build_report(rows: &[JsonMap<String, JsonValue>], since: Option<&str>) -> JsonValue {
    let mut days: BTreeMap<String, Vec<&JsonMap<String, JsonValue>>> = BTreeMap::new();
    let mut filtered: Vec<&JsonMap<String, JsonValue>> = Vec::new();
    for row in rows {
        let Some(time) = row.get("time").and_then(JsonValue::as_str) else {
            continue;
        };
        let day = match time.get(..10) {
            Some(day) if is_valid_iso_date(day) => day,
            _ => continue,
        };
        if since.is_none_or(|s| day >= s) {
            filtered.push(row);
            days.entry(day.to_string()).or_default().push(row);
        }
    }
    let mut summary = match summarize_rows(&filtered) {
        JsonValue::Object(m) => m,
        _ => JsonMap::new(),
    };
    let mut days_obj = JsonMap::new();
    for (day, items) in days {
        days_obj.insert(day, summarize_rows(&items));
    }
    summary.insert("days".to_string(), JsonValue::Object(days_obj));
    JsonValue::Object(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_aware_timestamps_and_rejects_naive() {
        assert_eq!(
            parse_aware_iso_timestamp("2026-12-21T10:15:30+00:00"),
            Some((1_797_848_130, 0))
        );
        assert_eq!(
            parse_aware_iso_timestamp("2026-12-21T12:15:30.250000+02:00"),
            Some((1_797_848_130, 250_000_000))
        );
        assert_eq!(
            parse_aware_iso_timestamp("2026-12-21T10:15:30Z"),
            Some((1_797_848_130, 0))
        );
        assert_eq!(parse_aware_iso_timestamp("2026-12-21T10:15:30"), None);
    }

    #[test]
    fn validates_iso_dates() {
        assert!(is_valid_iso_date("2026-12-21"));
        assert!(is_valid_iso_date("2024-02-29"));
        assert!(!is_valid_iso_date("2025-02-29"));
        assert!(!is_valid_iso_date("2026-13-01"));
        assert!(!is_valid_iso_date("not-a-date"));
    }

    #[test]
    fn malformed_and_non_ascii_timestamps_are_rejected_without_panics() {
        for bad in [
            "012345678\u{e9}0123456789",
            "+026-+1-+1T+0:+0:+0++0:+0",
            "2026-01-01T00:00:00+a\u{e9}a",
            "2026-01-01T00:00:00+00:00extra",
            "\u{0}26-01-01T00:00:00+00:00",
        ] {
            assert!(parse_aware_iso_timestamp(bad).is_none(), "bad={bad:?}");
        }
        assert!(!is_valid_iso_date("+026-+1-+1"));
        assert_eq!(
            parse_aware_iso_timestamp("2026-01-01T00:00:00.123456789123+00:00"),
            parse_aware_iso_timestamp("2026-01-01T00:00:00.123456789+00:00")
        );
        let mut row = JsonMap::new();
        row.insert("schema".into(), json!(SCHEMA));
        row.insert("time".into(), json!("012345678\u{e9}0123456789"));
        row.insert("result".into(), json!("ok"));
        row.insert("would_block".into(), json!(false));
        row.insert("duration_ms".into(), json!(1));
        let report = build_report(&[row], None);
        assert_eq!(report["total"], json!(0));
    }

    #[test]
    fn report_handles_even_medians_and_large_durations() {
        let mk = |res: &str, ms: u64| {
            let mut m = JsonMap::new();
            m.insert("schema".into(), json!(SCHEMA));
            m.insert("time".into(), json!("2026-12-20T12:00:00+00:00"));
            m.insert("result".into(), json!(res));
            m.insert("would_block".into(), json!(false));
            m.insert("duration_ms".into(), json!(ms));
            m
        };
        let rep = build_report(&[mk("ok", 20), mk("ok", 30)], None);
        assert_eq!(rep["median_ms"].as_f64(), Some(25.0));
        assert!(rep["median_ms"].is_f64());
        let rep = build_report(&[mk("ok", u64::MAX), mk("ok", 1)], None);
        assert!(rep["median_ms"].as_f64().is_some());
    }

    #[test]
    fn report_aggregates_median_p95_and_since() {
        let mk = |day: &str, res: &str, wb: bool, blk: Option<bool>, ms: u64| {
            let mut m = JsonMap::new();
            m.insert("schema".into(), json!(SCHEMA));
            m.insert("time".into(), json!(format!("{day}T12:00:00+00:00")));
            m.insert("result".into(), json!(res));
            m.insert("would_block".into(), json!(wb));
            m.insert("duration_ms".into(), json!(ms));
            if let Some(b) = blk {
                m.insert("blocked".into(), json!(b));
            }
            m
        };
        let rows = vec![
            mk("2026-12-19", "ok", false, None, 10),
            mk("2026-12-20", "missing_receipt", true, Some(true), 20),
            mk("2026-12-20", "gate_error", false, Some(false), 31),
        ];
        let rep = build_report(&rows, Some("2026-12-20"));
        assert_eq!(rep["total"], json!(2));
        assert_eq!(rep["would_block"], json!(1));
        assert_eq!(rep["blocked"], json!(1));
        assert_eq!(rep["gate_errors"], json!(1));
        assert_eq!(rep["median_ms"], json!(25.5));
        assert_eq!(rep["p95_ms"], json!(31));
        assert!(rep["days"].get("2026-12-19").is_none());
        assert!(rep["days"].get("2026-12-20").is_some());
    }
}
