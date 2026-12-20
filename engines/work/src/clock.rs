//! UTC timestamps in the form `datetime.now(timezone.utc).isoformat()` writes,
//! and the ISO-8601 forms `datetime.fromisoformat` reads back.

use std::time::{SystemTime, UNIX_EPOCH};

/// An instant as microseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp(pub i64);

impl Timestamp {
    pub fn now() -> Timestamp {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Timestamp(i64::try_from(elapsed.as_micros()).unwrap_or(i64::MAX))
    }

    /// `datetime.isoformat()` for a UTC datetime: microseconds are omitted when zero.
    pub fn isoformat(self) -> String {
        let (date, time) = self.date_time();
        let micros = self.0.rem_euclid(1_000_000);
        if micros == 0 {
            format!("{date}T{time}+00:00")
        } else {
            format!("{date}T{time}.{micros:06}+00:00")
        }
    }

    /// `strftime("%Y%m%d-%H%M%S")`, the prefix of generated task ids.
    pub fn compact(self) -> String {
        let (date, time) = self.date_time();
        format!("{}-{}", date.replace('-', ""), time.replace(':', ""))
    }

    fn date_time(self) -> (String, String) {
        let seconds = self.0.div_euclid(1_000_000);
        let days = seconds.div_euclid(86_400);
        let rem = seconds.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        (
            format!("{year:04}-{month:02}-{day:02}"),
            format!("{:02}:{:02}:{:02}", rem / 3600, rem % 3600 / 60, rem % 60),
        )
    }

    /// Hours from `earlier` to `self`, as Python's `timedelta.total_seconds() / 3600`.
    pub fn hours_since(self, earlier: Timestamp) -> f64 {
        (self.0 - earlier.0) as f64 / 1_000_000.0 / 3600.0
    }

    /// `localio.parse_iso_datetime`: `Z` is accepted, a naive value is read as UTC.
    ///
    /// Follows CPython's `datetime.fromisoformat` (3.11+) step for step,
    /// including its leniencies: extended and basic calendar dates, ISO week
    /// dates, any single separator character, basic or extended times, `.` or
    /// `,` fractions, and a UTC offset.
    pub fn parse_iso(text: &str) -> Option<Timestamp> {
        let normalized = text.replace('Z', "+00:00");
        let bytes = normalized.as_bytes();
        let len = bytes.len();
        if len < 7 {
            return None;
        }
        let split = date_time_separator(bytes);
        let mut micros = parse_date(bytes, split.min(len))? * 86_400_000_000;
        if len <= split {
            return Some(Timestamp(micros));
        }
        // Skip the separator: one character, whatever it is.
        let mut start = split + 1;
        if bytes[split] >= 0x80 {
            while start < len && bytes[start] & 0xC0 == 0x80 {
                start += 1;
            }
        }
        let offset_at = (start..len)
            .find(|index| matches!(bytes[*index], b'+' | b'-'))
            .unwrap_or(len);
        let (clock, trailing) = parse_clock(bytes, start, offset_at)?;
        if clock[0] > 23 || clock[1] > 59 || clock[2] > 59 {
            return None;
        }
        micros += clock_micros(clock);
        if offset_at == len {
            return (!trailing).then_some(Timestamp(micros));
        }
        let (offset, trailing) = parse_clock(bytes, offset_at + 1, len)?;
        if trailing {
            return None;
        }
        let seconds = offset[0] * 3600 + offset[1] * 60 + offset[2];
        // A zero-second offset is UTC whatever its fraction says.
        if seconds != 0 {
            let offset_micros = seconds * 1_000_000 + offset[3];
            // `timezone` requires an offset strictly inside one day.
            if offset_micros >= 86_400_000_000 {
                return None;
            }
            micros -= if bytes[offset_at] == b'-' {
                -offset_micros
            } else {
                offset_micros
            };
        }
        Some(Timestamp(micros))
    }
}

/// The byte at `index`, or NUL past the end, as the C parser reads its buffer.
fn at(bytes: &[u8], index: usize) -> u8 {
    bytes.get(index).copied().unwrap_or(0)
}

/// `parse_digits`: exactly `count` ASCII digits starting at `pos`.
fn digits(bytes: &[u8], pos: usize, count: usize) -> Option<i64> {
    (pos..pos + count).try_fold(0i64, |total, index| {
        let byte = at(bytes, index);
        byte.is_ascii_digit()
            .then(|| total * 10 + i64::from(byte - b'0'))
    })
}

/// `_find_isoformat_datetime_separator`: where the date part ends.
fn date_time_separator(bytes: &[u8]) -> usize {
    let len = bytes.len();
    if len == 7 {
        return 7;
    }
    if bytes[4] == b'-' {
        if bytes[5] != b'W' {
            return 10;
        }
        // `YYYY-Www` or `YYYY-Www-D`.
        if len > 8 && bytes[8] == b'-' && !(len > 10 && bytes[10].is_ascii_digit()) {
            return 10;
        }
        return 8;
    }
    if bytes[4] == b'W' {
        // `YYYYWww` or `YYYYWwwD`, told apart by how many digits follow.
        let mut index = 7;
        while index < len && index < 9 && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index < 9 {
            return index;
        }
        return if index % 2 == 0 { 7 } else { 8 };
    }
    8
}

/// `parse_isoformat_date` on `bytes[..len]`: days since the Unix epoch.
fn parse_date(bytes: &[u8], len: usize) -> Option<i64> {
    let year = digits(bytes, 0, 4)?;
    if !(1..=9999).contains(&year) {
        return None;
    }
    let has_sep = at(bytes, 4) == b'-';
    let mut pos = 4 + usize::from(has_sep);
    if at(bytes, pos) == b'W' {
        pos += 1;
        let week = digits(bytes, pos, 2)?;
        pos += 2;
        let mut weekday = 1;
        if pos < len {
            if has_sep {
                if at(bytes, pos) != b'-' {
                    return None;
                }
                pos += 1;
            }
            weekday = digits(bytes, pos, 1)?;
        }
        return iso_week_date(year, week, weekday);
    }
    let month = digits(bytes, pos, 2)?;
    pos += 2;
    if has_sep {
        if at(bytes, pos) != b'-' {
            return None;
        }
        pos += 1;
    }
    let day = digits(bytes, pos, 2)?;
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    Some(days_from_civil(year, month, day))
}

/// `iso_to_ymd`.
fn iso_week_date(year: i64, week: i64, weekday: i64) -> Option<i64> {
    let jan1 = days_from_civil(year, 1, 1);
    // Monday is 0. 1970-01-01 was a Thursday.
    let jan1_weekday = (jan1 + 3).rem_euclid(7);
    if !(1..=53).contains(&week) || !(1..=7).contains(&weekday) {
        return None;
    }
    if week == 53 && !(jan1_weekday == 3 || (jan1_weekday == 2 && is_leap(year))) {
        return None;
    }
    let mut week1_monday = jan1 - jan1_weekday;
    if jan1_weekday > 3 {
        week1_monday += 7;
    }
    let days = week1_monday + (week - 1) * 7 + weekday - 1;
    let (result_year, _, _) = civil_from_days(days);
    (1..=9999).contains(&result_year).then_some(days)
}

/// `parse_hh_mm_ss_ff` on `bytes[start..end]`: `[hour, minute, second,
/// microsecond]`, not range-checked, and whether unparsed text follows.
fn parse_clock(bytes: &[u8], start: usize, end: usize) -> Option<([i64; 4], bool)> {
    let mut parts = [0i64; 4];
    let mut pos = start;
    let mut has_sep = true;
    for index in 0..3 {
        parts[index] = digits(bytes, pos, 2)?;
        pos += 2;
        let next = at(bytes, pos);
        pos += 1;
        if index == 0 {
            has_sep = next == b':';
        }
        if pos >= end {
            return Some((parts, next != 0));
        }
        if has_sep && next == b':' {
            continue;
        }
        if next == b'.' || next == b',' {
            break;
        }
        if has_sep {
            return None;
        }
        pos -= 1;
    }
    let used = (end - pos).min(6);
    parts[3] = digits(bytes, pos, used)? * 10i64.pow((6 - used) as u32);
    pos += used;
    // Digits beyond microsecond precision are dropped.
    while at(bytes, pos).is_ascii_digit() {
        pos += 1;
    }
    Some((parts, at(bytes, pos) != 0))
}

fn clock_micros(parts: [i64; 4]) -> i64 {
    (parts[0] * 3600 + parts[1] * 60 + parts[2]) * 1_000_000 + parts[3]
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if is_leap(year) => 29,
        _ => 28,
    }
}

// Howard Hinnant's civil-date algorithms (proleptic Gregorian calendar).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isoformat_matches_python() {
        assert_eq!(Timestamp(0).isoformat(), "1970-01-01T00:00:00+00:00");
        assert_eq!(
            Timestamp(1_797_594_120_123_456).isoformat(),
            "2026-12-18T11:42:00.123456+00:00"
        );
        assert_eq!(
            Timestamp(1_797_594_120_000_000).compact(),
            "20261218-114200"
        );
        assert_eq!(
            Timestamp(951_782_400_000_000).isoformat(),
            "2000-02-29T00:00:00+00:00"
        );
    }

    #[test]
    fn parse_round_trips_and_handles_offsets() {
        let stamp = Timestamp(1_797_594_120_123_456);
        assert_eq!(Timestamp::parse_iso(&stamp.isoformat()), Some(stamp));
        assert_eq!(
            Timestamp::parse_iso("2026-12-18T06:42:00.123456-05:00"),
            Some(stamp)
        );
        assert_eq!(
            Timestamp::parse_iso("2026-12-18T11:42:00.123456Z"),
            Some(stamp)
        );
        assert_eq!(
            Timestamp::parse_iso("2026-12-18T11:42:00.123456"),
            Some(stamp)
        );
        assert_eq!(
            Timestamp::parse_iso("2026-12-18 11:42"),
            Some(Timestamp(1_797_594_120_000_000))
        );
        assert_eq!(
            Timestamp::parse_iso("1970-01-02"),
            Some(Timestamp(86_400_000_000))
        );
        assert_eq!(
            Timestamp::parse_iso("1970-01-01T00:00:00+0100"),
            Some(Timestamp(-3_600_000_000))
        );
        // Spellings `datetime.fromisoformat` accepts on Python 3.11+.
        let feb1 = Timestamp::parse_iso("2026-02-01");
        for same in ["20260201", "2026-W05-7", "2026W057", "2026-02-01X00:00"] {
            assert_eq!(Timestamp::parse_iso(same), feb1, "{same}");
        }
        assert_eq!(
            Timestamp::parse_iso("2026W05"),
            Timestamp::parse_iso("2026-01-26")
        );
        assert_eq!(Timestamp::parse_iso("20261218T114200,123456Z"), Some(stamp));
        for bad in [
            "",
            "yesterday",
            "2026-13-01",
            "2026-02-30",
            "2026-12-18T25:00:00",
            "2026-12-18T1",
            "2026-02-01T",
            "2026W541",
            "2026-W05-8",
            "2026020",
            "2026-02-01T12:00:00+24:00",
            "2026-12-18T11:42:00+5",
        ] {
            assert_eq!(Timestamp::parse_iso(bad), None, "{bad}");
        }
        assert!((Timestamp(7_200_000_000).hours_since(Timestamp(0)) - 2.0).abs() < 1e-12);
    }
}
