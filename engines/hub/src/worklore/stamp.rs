//! Python 3.12 `datetime.fromisoformat`-compatible parsing for Worklore
//! timestamps. The policy route keeps its own parser; Worklore's burn and
//! campaign eligibility rules depend on Python's full ISO-8601 acceptance set
//! (basic and week dates, hour-only times, basic datetimes, fraction
//! truncation) and strict rejection of invalid calendar dates and lowercase
//! `z`.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Stamp {
    pub micros: i64,
    pub has_tz: bool,
}

fn ascii_digits(chars: &[char]) -> Option<i64> {
    if chars.is_empty() {
        return None;
    }
    let mut value: i64 = 0;
    for &ch in chars {
        if !ch.is_ascii_digit() {
            return None;
        }
        value = value
            .checked_mul(10)?
            .checked_add(i64::from(ch as u8 - b'0'))?;
    }
    Some(value)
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

/// `_find_isoformat_datetime_separator` from CPython 3.12.
fn find_separator(chars: &[char]) -> Option<usize> {
    let len = chars.len();
    if len < 7 {
        return None;
    }
    if len == 7 {
        return Some(7);
    }
    if chars[4] == '-' {
        if chars[5] == 'W' {
            if len > 8 && chars[8] == '-' {
                if len == 9 {
                    return None;
                }
                if len > 10 && chars[10].is_ascii_digit() {
                    return Some(8);
                }
                return Some(10);
            }
            return Some(8);
        }
        return Some(10);
    }
    if chars[4] == 'W' {
        let mut idx = 7usize;
        while idx < len && chars[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx < 9 {
            return Some(idx);
        }
        if idx % 2 == 0 {
            return Some(7);
        }
        return Some(8);
    }
    Some(8)
}

fn weekday_monday_zero(days: i64) -> i64 {
    // 1970-01-01 was a Thursday (Monday=0 -> 3).
    (days + 3).rem_euclid(7)
}

fn iso_week_to_days(year: i64, week: i64, day: i64) -> Option<i64> {
    if !(1..=9999).contains(&year) {
        return None;
    }
    if !(1..=53).contains(&week) {
        return None;
    }
    if week == 53 {
        let jan1 = weekday_monday_zero(crate::wire::days_from_civil(year, 1, 1));
        if !(jan1 == 3 || (jan1 == 2 && is_leap(year))) {
            return None;
        }
    }
    if !(1..=7).contains(&day) {
        return None;
    }
    let jan1_days = crate::wire::days_from_civil(year, 1, 1);
    let first_weekday = weekday_monday_zero(jan1_days);
    let week1_monday = jan1_days - first_weekday + if first_weekday > 3 { 7 } else { 0 };
    let days = week1_monday + (week - 1) * 7 + (day - 1);
    if days < crate::wire::days_from_civil(1, 1, 1)
        || days > crate::wire::days_from_civil(9999, 12, 31)
    {
        return None;
    }
    Some(days)
}

/// `_parse_isoformat_date`, reduced to days since 1970-01-01.
fn parse_date(chars: &[char]) -> Option<i64> {
    if !matches!(chars.len(), 7 | 8 | 10) {
        return None;
    }
    let year = ascii_digits(&chars[0..4])?;
    if !(1..=9999).contains(&year) {
        return None;
    }
    let has_sep = chars[4] == '-';
    let mut pos = 4 + usize::from(has_sep);
    if chars.get(pos).copied() == Some('W') {
        pos += 1;
        let week = ascii_digits(chars.get(pos..pos + 2)?)?;
        pos += 2;
        let mut day = 1;
        if chars.len() > pos {
            if (chars.get(pos).copied() == Some('-')) != has_sep {
                return None;
            }
            if has_sep {
                pos += 1;
            }
            day = ascii_digits(chars.get(pos..pos + 1)?)?;
            pos += 1;
        }
        if pos != chars.len() {
            return None;
        }
        return iso_week_to_days(year, week, day);
    }
    let expected_len = if has_sep { 10 } else { 8 };
    if chars.len() != expected_len {
        return None;
    }
    let month = ascii_digits(chars.get(pos..pos + 2)?)?;
    pos += 2;
    if (chars.get(pos).copied() == Some('-')) != has_sep {
        return None;
    }
    if has_sep {
        pos += 1;
    }
    let day = ascii_digits(chars.get(pos..pos + 2)?)?;
    pos += 2;
    if pos != chars.len() {
        return None;
    }
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    Some(crate::wire::days_from_civil(year, month, day))
}

fn byte_or_zero(input: &[u8], pos: usize) -> u8 {
    input.get(pos).copied().unwrap_or(0)
}

/// `parse_hh_mm_ss_ff` from CPython 3.12's `_datetimemodule.c`. Returns the
/// parsed hour/minute/second, microseconds, and whether the C parser returned
/// a non-zero success code (trailing non-NUL data before `end`).
fn parse_hh_mm_ss_ff(input: &[u8], start: usize, end: usize) -> Option<([i64; 3], i64, bool)> {
    let mut vals = [0i64; 3];
    let mut micros = 0i64;
    let mut pos = start;
    let mut has_separator = true;
    for index in 0..3 {
        for _ in 0..2 {
            let byte = *input.get(pos)?;
            if !byte.is_ascii_digit() {
                return None;
            }
            vals[index] = vals[index] * 10 + i64::from(byte - b'0');
            pos += 1;
        }
        let marker = byte_or_zero(input, pos);
        pos += 1;
        if index == 0 {
            has_separator = marker == b':';
        }
        if pos >= end {
            return Some((vals, micros, marker != 0));
        } else if has_separator && marker == b':' {
            continue;
        } else if marker == b'.' || marker == b',' {
            break;
        } else if !has_separator {
            pos -= 1;
        } else {
            return None;
        }
    }
    // CPython's loop only falls through to the fraction parser with pos < end.
    if pos >= end {
        return None;
    }
    let to_parse = (end - pos).min(6);
    if to_parse == 0 {
        return None;
    }
    for _ in 0..to_parse {
        let byte = *input.get(pos)?;
        if !byte.is_ascii_digit() {
            return None;
        }
        micros = micros * 10 + i64::from(byte - b'0');
        pos += 1;
    }
    if to_parse < 6 {
        let correction = [100000i64, 10000, 1000, 100, 10];
        micros *= correction[to_parse - 1];
    }
    while pos < input.len() && input[pos].is_ascii_digit() {
        pos += 1;
    }
    Some((vals, micros, byte_or_zero(input, pos) != 0))
}

/// `parse_isoformat_time` from CPython 3.12's `_datetimemodule.c`.
fn parse_time(time: &str) -> Option<(i64, i64, i64, i64, Option<i64>)> {
    let bytes = time.as_bytes();
    let len = bytes.len();
    let mut tzinfo_pos = 0usize;
    loop {
        let byte = byte_or_zero(bytes, tzinfo_pos);
        if matches!(byte, b'Z' | b'+' | b'-') {
            break;
        }
        tzinfo_pos += 1;
        if tzinfo_pos >= len {
            break;
        }
    }
    let (time_vals, micros, time_rv_nonzero) = parse_hh_mm_ss_ff(bytes, 0, tzinfo_pos)?;
    let [hour, minute, second] = time_vals;
    let tz = if tzinfo_pos == len {
        if time_rv_nonzero {
            return None;
        }
        None
    } else if bytes.get(tzinfo_pos) == Some(&b'Z') {
        if byte_or_zero(bytes, tzinfo_pos + 1) != 0 {
            return None;
        }
        Some(0)
    } else {
        let sign = if bytes[tzinfo_pos] == b'-' {
            -1i64
        } else {
            1i64
        };
        let (tz_vals, tz_micros, tz_rv_nonzero) = parse_hh_mm_ss_ff(bytes, tzinfo_pos + 1, len)?;
        if tz_rv_nonzero {
            return None;
        }
        let [tz_hour, tz_minute, tz_second] = tz_vals;
        let seconds = tz_hour
            .checked_mul(3600)?
            .checked_add(tz_minute.checked_mul(60)?)?
            .checked_add(tz_second)?;
        // CPython's tzinfo_from_isoformat_results returns UTC before
        // applying tzusec when the whole-second offset is zero.
        if seconds == 0 {
            Some(0)
        } else {
            let total = seconds
                .checked_mul(1_000_000)?
                .checked_add(tz_micros)?
                .checked_mul(sign)?;
            if total.abs() >= 24 * 3600 * 1_000_000 {
                return None;
            }
            Some(total)
        }
    };
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
        return None;
    }
    Some((hour, minute, second, micros, tz))
}

/// Parse like `datetime.fromisoformat` in CPython 3.12, returning UTC
/// microseconds since the epoch and whether the value carried a timezone.
pub(super) fn parse_py_datetime(raw: &str) -> Option<Stamp> {
    let chars: Vec<char> = raw.chars().collect();
    let separator = find_separator(&chars)?;
    let date_end = separator.min(chars.len());
    let days = parse_date(&chars[..date_end])?;
    let (hour, minute, second, micros, tz) = if separator < chars.len() {
        let time_char = separator + 1;
        let time_byte = raw
            .char_indices()
            .nth(time_char)
            .map_or(raw.len(), |(offset, _)| offset);
        parse_time(&raw[time_byte..])?
    } else {
        (0, 0, 0, 0, None)
    };
    let local = (days * 86400 + hour * 3600 + minute * 60 + second)
        .checked_mul(1_000_000)?
        .checked_add(micros)?;
    Some(Stamp {
        micros: local.checked_sub(tz.unwrap_or(0))?,
        has_tz: tz.is_some(),
    })
}

/// `worklore_validate.as_datetime`: replace a trailing uppercase `Z` with
/// `+00:00`, parse, and treat naive values as UTC.
pub(crate) fn parse_as_datetime_us(raw: &str) -> Option<i64> {
    if let Some(prefix) = raw.strip_suffix('Z') {
        let normalized = format!("{prefix}+00:00");
        parse_py_datetime(&normalized).map(|stamp| stamp.micros)
    } else {
        parse_py_datetime(raw).map(|stamp| stamp.micros)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_python_fromisoformat_forms() {
        let cases: &[(&str, i64)] = &[
            ("20250101", 1_735_689_600_000_000),
            ("2025-W01-3", 1_735_689_600_000_000),
            ("2025W013", 1_735_689_600_000_000),
            ("2025-W01", 1_735_516_800_000_000),
            ("2025-01-01T12", 1_735_732_800_000_000),
            ("20250101T120000", 1_735_732_800_000_000),
            ("2025-01-01T12:00:00.123456789", 1_735_732_800_123_456),
            ("2025-01-01T12:00:00+02:30", 1_735_723_800_000_000),
            ("2025-01-01T12:00:00.5-01:00", 1_735_736_400_500_000),
            ("2025-01-01T12:00:00Z", 1_735_732_800_000_000),
            ("2025-01-01X12:00", 1_735_732_800_000_000),
            ("2025-01-01T12:00:00,5", 1_735_732_800_500_000),
            ("2025-01-01T12:00:00+02:00:30", 1_735_725_570_000_000),
            ("2025-01-01 05:56,74", 1_735_710_960_740_000),
            ("2025-01-01T12:00:00.+02:00", 1_735_725_600_000_000),
            ("2025-01-01T12:34+02.5", 1_735_727_639_500_000),
            // CPython C parser shapes from the independent re-review.
            ("2025-01-01T12:00:00 Z", 1_735_732_800_000_000),
            ("2025-01-01T12 Z", 1_735_732_800_000_000),
            ("2025-01-01T12 +02:00", 1_735_725_600_000_000),
            ("20250101T120Z", 1_735_732_800_000_000),
            ("2025-01-01T120Z", 1_735_732_800_000_000),
            ("2025-01-01T120+02:00", 1_735_725_600_000_000),
            ("20250101T120+02:00", 1_735_725_600_000_000),
            ("2025-01-01T12:34:56:123456", 1_735_734_896_123_456),
            ("2025-01-01T12:34:56:123456+02:30", 1_735_725_896_123_456),
            ("2025-01-01T12:34:56:123Z", 1_735_734_896_123_000),
            ("2025-01-01T12:00:00.123456.789Z", 1_735_732_800_123_456),
            (
                "2025-01-01T12:00:00.123456.789+02:00",
                1_735_725_600_123_456,
            ),
            ("20250101T12345678", 1_735_734_896_780_000),
            ("2025-01-01T12-01", 1_735_736_400_000_000),
            ("2025-01-01T123000+02:00", 1_735_727_400_000_000),
            ("2025-01-01T12:34:56:123456.789Z", 1_735_734_896_123_456),
            ("2025-01-01T12:34.5+02:00", 1_735_727_640_500_000),
            ("2025-01-01T12.5Z", 1_735_732_800_500_000),
            ("2025-01-01T12:00:00+02:00.5", 1_735_725_599_500_000),
            // CPython returns UTC before applying tzusec when tzoffset == 0.
            ("2026-01-01X12:00:+00,5", 1_767_268_800_000_000),
            ("2025-01-01T12:00:00+00.5", 1_735_732_800_000_000),
            ("2025-01-01T12:00:00-00:00:00.5", 1_735_732_800_000_000),
        ];
        for &(raw, expected) in cases {
            assert_eq!(parse_as_datetime_us(raw), Some(expected), "{raw}");
        }
    }

    #[test]
    fn rejects_python_fromisoformat_refusals() {
        for raw in [
            "2025-02-30",
            "2025-02-30T00:00:00",
            "2025-01-01T12:00:00z",
            "2025-01-01T12:00:60",
            "2025-01-01T24:00:00",
            "2025-01-01T12:00:00+24:00",
            "2025-01-01T",
            "2025-01-01 ",
            "2025-W53-1",
            "2025-W01-8",
            "2025-001",
            "2025011",
            "٠٢٥-01-01",
            "2025-01-01T12:3",
            "2025-01-01T12:00:00.",
            "2025-01-01T12Z0200",
            "2025-01-01T12:00:00+02Z",
            "2025-01-01T12:00:00 :123",
            "2025-01-01T12  Z",
            "2025-01-01T12:00:00.123456.789",
            "2025-01-01T12:34:56.123456.789",
            "2025-01-01T12:00:00 Z ",
            "2025-01-01T12:00:00Z ",
            "2025-01-01T12:00:00 \u{00a0}Z",
            "20250101T120000Z ",
            "2025-01-01T12:00:00+020",
        ] {
            assert_eq!(parse_as_datetime_us(raw), None, "{raw}");
        }
        assert!(!parse_py_datetime("2025-01-01T12:00:00").unwrap().has_tz);
        assert!(parse_py_datetime("2025-01-01T12:00:00Z").unwrap().has_tz);
        assert!(
            parse_py_datetime("2025-01-01T12:00:00+00:00")
                .unwrap()
                .has_tz
        );
        assert_eq!(parse_py_datetime("2025-01-01T12:00:00z"), None);
    }
}
