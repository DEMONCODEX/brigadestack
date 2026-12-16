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

/// Parse up to three two-digit clock components with consistent `:` separation,
/// plus an optional `.`/`,` fraction after any component (CPython's C parser
/// accepts the fraction there and always stores it as fractional seconds).
fn parse_clock_components(chars: &[char]) -> Option<([i64; 3], i64, usize)> {
    let len = chars.len();
    let mut comps = [0i64; 3];
    let mut micros = 0i64;
    let mut pos = 0usize;
    let mut count = 0usize;
    let mut has_sep: Option<bool> = None;
    loop {
        if pos + 2 > len {
            return None;
        }
        comps[count] = ascii_digits(&chars[pos..pos + 2])?;
        pos += 2;
        count += 1;
        if pos < len && matches!(chars[pos], '.' | ',') {
            pos += 1;
            let start = pos;
            while pos < len && chars[pos].is_ascii_digit() {
                pos += 1;
            }
            let digits = &chars[start..pos];
            if digits.is_empty() {
                // CPython accepts an empty fraction only when a timezone
                // follows (e.g. "12:00:00.+02:00"), never at end of input.
                if pos >= len {
                    return None;
                }
            } else {
                let parsed = ascii_digits(&digits[..digits.len().min(6)])?;
                micros = if digits.len() >= 6 {
                    parsed
                } else {
                    parsed * [100000, 10000, 1000, 100, 10][digits.len() - 1]
                };
            }
            break;
        }
        if pos >= len {
            break;
        }
        if chars[pos] == ':' {
            if has_sep == Some(false) || count >= 3 {
                return None;
            }
            has_sep = Some(true);
            pos += 1;
            continue;
        }
        if chars[pos].is_ascii_digit() {
            if has_sep == Some(true) || count >= 3 {
                break;
            }
            if has_sep.is_none() {
                has_sep = Some(false);
            }
            continue;
        }
        break;
    }
    Some((comps, micros, pos))
}

fn parse_time(chars: &[char]) -> Option<(i64, i64, i64, i64, Option<i64>)> {
    if chars.len() < 2 {
        return None;
    }
    let ([hour, minute, second], micros, mut pos) = parse_clock_components(chars)?;
    let mut tz: Option<i64> = None;
    if pos < chars.len() {
        let marker = chars[pos];
        if marker == 'Z' {
            if pos + 1 != chars.len() {
                return None;
            }
            tz = Some(0);
            pos = chars.len();
        } else if marker == '+' || marker == '-' {
            let sign = if marker == '-' { -1i64 } else { 1 };
            pos += 1;
            let ([tz_hour, tz_minute, tz_second], tz_micros, end) =
                parse_clock_components(&chars[pos..])?;
            if end != chars.len() - pos {
                return None;
            }
            let seconds = tz_hour
                .checked_mul(3600)?
                .checked_add(tz_minute.checked_mul(60)?)?
                .checked_add(tz_second)?;
            let total = seconds
                .checked_mul(1_000_000)?
                .checked_add(tz_micros)?
                .checked_mul(sign)?;
            if total.abs() >= 24 * 3600 * 1_000_000 {
                return None;
            }
            tz = Some(total);
            pos = chars.len();
        } else {
            return None;
        }
    }
    if pos != chars.len() {
        return None;
    }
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
        // CPython rejects a trailing separator with no time component.
        if separator + 1 >= chars.len() {
            return None;
        }
        parse_time(&chars[separator + 1..])?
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
pub(super) fn parse_as_datetime_us(raw: &str) -> Option<i64> {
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
