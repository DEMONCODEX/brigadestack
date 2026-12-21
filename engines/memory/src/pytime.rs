//! The few `datetime` and `time` behaviors the local state files depend on.
use std::time::{SystemTime, UNIX_EPOCH};

/// Days since 1970-01-01 for a proleptic Gregorian date.
pub(crate) fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
pub(crate) fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}
pub(crate) fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        _ => 28,
    }
}

/// Seconds since the epoch, now.
pub fn now_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}
fn now_micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

/// Broken-down UTC time for whole seconds since the epoch.
fn fields(seconds: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = seconds.div_euclid(86_400);
    let rem = seconds.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    (y, m, d, rem / 3600, rem % 3600 / 60, rem % 60)
}

/// `localio.utc_now_iso_z`: `datetime.now(timezone.utc).isoformat()` with `Z`.
pub fn utc_now_iso_z() -> String {
    iso_z_from_micros(now_micros())
}
/// `datetime.isoformat()` in UTC with a `Z` suffix: the fraction is omitted when it is zero.
pub fn iso_z_from_micros(micros: i64) -> String {
    let (y, m, d, hh, mm, ss) = fields(micros.div_euclid(1_000_000));
    let frac = micros.rem_euclid(1_000_000);
    let mut out = format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}");
    if frac != 0 {
        out.push_str(&format!(".{frac:06}"));
    }
    out.push('Z');
    out
}
/// `time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(value))`.
pub fn iso_offset_from_seconds(value: f64) -> String {
    let (y, m, d, hh, mm, ss) = fields(value.floor() as i64);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}+00:00")
}
/// `time.strftime("%Y%m%d-%H%M%S", time.gmtime(value))`, the draft file name stamp.
pub fn compact_stamp_from_seconds(value: f64) -> String {
    let (y, m, d, hh, mm, ss) = fields(value.floor() as i64);
    format!("{y:04}{m:02}{d:02}-{hh:02}{mm:02}{ss:02}")
}

fn digits(s: &str, n: usize) -> Option<i64> {
    (s.len() == n && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok())?
}

/// `date.fromisoformat` on Python 3.11+: `YYYY-MM-DD`, `YYYYMMDD`,
/// `YYYY-Www`, `YYYY-Www-D`, `YYYYWww` and `YYYYWwwD`. Returns the days
/// since the epoch.
pub fn parse_iso_date(text: &str) -> Option<i64> {
    if !text.is_ascii() {
        return None;
    }
    let year = digits(text.get(..4)?, 4)?;
    if year < 1 {
        return None;
    }
    let rest = &text[4..];
    let dashed = rest.starts_with('-');
    let rest = rest.strip_prefix('-').unwrap_or(rest);
    if let Some(week) = rest.strip_prefix('W') {
        let number = digits(week.get(..2)?, 2)?;
        let tail = &week[2..];
        let day = match tail {
            "" => 1,
            _ => {
                let tail = if dashed {
                    tail.strip_prefix('-')?
                } else {
                    tail
                };
                digits(tail, 1)?
            }
        };
        // ISO week 1 holds January 4th.
        let jan4 = days_from_civil(year, 1, 4);
        let weekday = (jan4 + 3).rem_euclid(7); // Monday is 0
        let week1 = jan4 - weekday;
        let dec28 = days_from_civil(year, 12, 28);
        let weeks = (dec28 - week1) / 7 + 1;
        if !(1..=weeks).contains(&number) || !(1..=7).contains(&day) {
            return None;
        }
        let days = week1 + (number - 1) * 7 + day - 1;
        return (civil_from_days(days).0 <= 9999).then_some(days);
    }
    let (month, day) = if dashed {
        let (m, d) = rest.split_once('-')?;
        (digits(m, 2)?, digits(d, 2)?)
    } else {
        (digits(rest.get(..2)?, 2)?, digits(rest.get(2..)?, 2)?)
    };
    ((1..=12).contains(&month) && (1..=days_in_month(year, month)).contains(&day))
        .then(|| days_from_civil(year, month, day))
}

/// `memory_care_dates._parse_date`: the date part of an ISO date or timestamp.
pub fn parse_card_date(value: &str) -> Option<i64> {
    let text = crate::pytext::py_trim(value);
    if text.is_empty() {
        return None;
    }
    parse_iso_date(text.split_once('T').map_or(text, |(date, _)| date))
}

/// `memory_cmd._parse_search_log_ts`: an ISO timestamp as microseconds since
/// the epoch, a missing offset meaning UTC. Covers what `isoformat()` writes:
/// a date, then optionally `T` or a space, `HH:MM[:SS[.fraction]]` and an
/// offset or `Z`.
pub fn parse_timestamp_micros(value: &str) -> Option<i64> {
    let text = crate::pytext::py_trim(value);
    if text.is_empty() || !text.is_ascii() {
        return None;
    }
    let (date, time) = match text
        .char_indices()
        .find(|(i, c)| *i >= 8 && matches!(c, 'T' | ' '))
    {
        Some((i, _)) => (&text[..i], Some(&text[i + 1..])),
        None => (text, None),
    };
    let days = parse_iso_date(date)?;
    let mut micros = days * 86_400_000_000;
    let Some(time) = time else {
        return Some(micros);
    };
    let (clock, offset) = match time.find(['+', '-', 'Z']) {
        Some(i) => (&time[..i], Some(&time[i..])),
        None => (time, None),
    };
    let (hms, fraction) = match clock.split_once(['.', ',']) {
        Some((hms, fraction)) => (hms, Some(fraction)),
        None => (clock, None),
    };
    let parts: Vec<&str> = hms.split(':').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let hh = digits(parts[0], 2)?;
    let mm = parts.get(1).map_or(Some(0), |p| digits(p, 2))?;
    let ss = parts.get(2).map_or(Some(0), |p| digits(p, 2))?;
    if hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    micros += (hh * 3600 + mm * 60 + ss) * 1_000_000;
    if let Some(fraction) = fraction {
        if fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let padded = format!("{:0<6}", &fraction[..fraction.len().min(6)]);
        micros += padded.parse::<i64>().ok()?;
    }
    if let Some(offset) = offset {
        if offset != "Z" {
            let sign = if offset.starts_with('-') { -1 } else { 1 };
            let body = &offset[1..];
            let (oh, om) = match body.split_once(':') {
                Some((h, m)) => (digits(h, 2)?, digits(m.get(..2)?, 2)?),
                None if body.len() == 4 => (digits(&body[..2], 2)?, digits(&body[2..], 2)?),
                None => (digits(body, 2)?, 0),
            };
            if oh > 23 || om > 59 {
                return None;
            }
            micros -= sign * (oh * 3600 + om * 60) * 1_000_000;
        }
    }
    Some(micros)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_like_python() {
        assert_eq!(iso_z_from_micros(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            iso_z_from_micros(1_797_594_120_123_456),
            "2026-12-18T11:42:00.123456Z"
        );
        assert_eq!(
            iso_offset_from_seconds(1_797_594_120.9),
            "2026-12-18T11:42:00+00:00"
        );
        assert_eq!(
            compact_stamp_from_seconds(1_797_594_120.0),
            "20261218-114200"
        );
    }

    #[test]
    fn parses_dates_and_timestamps() {
        assert!(parse_card_date("2026-11-08").is_some());
        assert!(parse_card_date(" 2026-11-08T10:00:00Z ").is_some());
        assert!(parse_card_date("20261108").is_some());
        assert!(parse_card_date("2026-W45-7").is_some());
        assert!(parse_card_date("2026-02-30").is_none());
        assert!(parse_card_date("next week").is_none());
        assert!(parse_card_date("2026-1-8").is_none());
        let base = parse_timestamp_micros("2026-12-18T11:42:00Z").unwrap();
        assert_eq!(base, 1_797_594_120_000_000);
        assert_eq!(parse_timestamp_micros("2026-12-18T11:42:00"), Some(base));
        assert_eq!(
            parse_timestamp_micros("2026-12-18T12:42:00+01:00"),
            Some(base)
        );
        assert_eq!(
            parse_timestamp_micros("2026-12-18T11:42:00.5+00:00"),
            Some(base + 500_000)
        );
        assert_eq!(parse_timestamp_micros("nope"), None);
    }
}
