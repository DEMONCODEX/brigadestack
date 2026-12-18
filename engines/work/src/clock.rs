//! UTC timestamps in the form `datetime.now(timezone.utc).isoformat()` writes,
//! and the ISO-8601 subset `datetime.fromisoformat` reads back.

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
    /// Supports `YYYY-MM-DD`, an optional `T` or space separated
    /// `HH[:MM[:SS[.fraction]]]`, and an optional `+HH:MM[:SS]` / `+HHMM` offset.
    pub fn parse_iso(text: &str) -> Option<Timestamp> {
        if text.is_empty() || !text.is_ascii() {
            return None;
        }
        let normalized = text.replace('Z', "+00:00");
        let bytes = normalized.as_bytes();
        if bytes.len() < 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            return None;
        }
        let year = number(&normalized[0..4])?;
        let month = number(&normalized[5..7])?;
        let day = number(&normalized[8..10])?;
        if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
            return None;
        }
        if day < 1 || day > days_in_month(year, month) {
            return None;
        }
        let mut micros = days_from_civil(year, month, day) * 86_400_000_000;
        if bytes.len() == 10 {
            return Some(Timestamp(micros));
        }
        if bytes[10] != b'T' && bytes[10] != b' ' {
            return None;
        }
        let rest = &normalized[11..];
        let (clock, offset) = match rest.find(['+', '-']) {
            Some(index) => (&rest[..index], Some(&rest[index..])),
            None => (rest, None),
        };
        micros += parse_clock(clock)?;
        if let Some(offset) = offset {
            let sign = if offset.starts_with('-') { -1 } else { 1 };
            let body = &offset[1..];
            let offset_micros = if body.len() == 4 && !body.contains(':') {
                parse_clock(&format!("{}:{}", &body[..2], &body[2..]))?
            } else {
                if body.len() < 5 {
                    return None;
                }
                parse_clock(body)?
            };
            micros -= sign * offset_micros;
        }
        Some(Timestamp(micros))
    }
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn parse_clock(text: &str) -> Option<i64> {
    let (main, fraction) = match text.split_once('.') {
        Some((main, fraction)) => (main, Some(fraction)),
        None => (text, None),
    };
    let parts: Vec<&str> = main.split(':').collect();
    if parts.is_empty() || parts.len() > 3 || parts.iter().any(|part| part.len() != 2) {
        return None;
    }
    let hour = number(parts[0])?;
    let minute = parts.get(1).map_or(Some(0), |part| number(part))?;
    let second = parts.get(2).map_or(Some(0), |part| number(part))?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let mut micros = (hour * 3600 + minute * 60 + second) * 1_000_000;
    if let Some(fraction) = fraction {
        if parts.len() != 3 || fraction.is_empty() || number(fraction).is_none() {
            return None;
        }
        let mut digits: String = fraction.chars().take(6).collect();
        while digits.len() < 6 {
            digits.push('0');
        }
        micros += number(&digits)?;
    }
    Some(micros)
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
        for bad in [
            "",
            "yesterday",
            "2026-13-01",
            "2026-02-30",
            "2026-12-18T25:00:00",
            "2026-12-18X11:00",
            "2026-12-18T11:42:00+5",
        ] {
            assert_eq!(Timestamp::parse_iso(bad), None, "{bad}");
        }
        assert!((Timestamp(7_200_000_000).hours_since(Timestamp(0)) - 2.0).abs() < 1e-12);
    }
}
