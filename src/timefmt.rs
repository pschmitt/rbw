//! RFC 3339 timestamps and human-readable durations, on jiff.
//!
//! These replace the `humantime` functions rbw used, with the same output:
//! the vault, the audit log and scripts see the timestamps exactly as
//! before.

use std::time::{Duration, SystemTime};

/// Digits after the second.
#[derive(Clone, Copy)]
enum Precision {
    /// None when the time is a whole second, else nanoseconds.
    Smart,
    Seconds,
    Millis,
}

fn format(time: SystemTime, precision: Precision) -> String {
    // Out of jiff's range (years beyond -9999..=9999): the nearest end.
    let timestamp = jiff::Timestamp::try_from(time).unwrap_or_else(|_| {
        if time < SystemTime::UNIX_EPOCH {
            jiff::Timestamp::MIN
        } else {
            jiff::Timestamp::MAX
        }
    });
    let seconds = timestamp.strftime("%Y-%m-%dT%H:%M:%S");
    let nanos = timestamp.subsec_nanosecond();
    match precision {
        Precision::Seconds => format!("{seconds}Z"),
        Precision::Smart if nanos == 0 => format!("{seconds}Z"),
        Precision::Smart => format!("{seconds}.{nanos:09}Z"),
        Precision::Millis => {
            format!("{seconds}.{:03}Z", nanos / 1_000_000)
        }
    }
}

/// `2026-12-19T10:00:00Z`, or with nanoseconds
/// (`2026-12-19T10:00:00.123456789Z`) when there are any.
pub fn format_rfc3339(time: SystemTime) -> String {
    format(time, Precision::Smart)
}

/// `2026-12-19T10:00:00Z`.
pub fn format_rfc3339_seconds(time: SystemTime) -> String {
    format(time, Precision::Seconds)
}

/// `2026-12-19T10:00:00.123Z`.
pub fn format_rfc3339_millis(time: SystemTime) -> String {
    format(time, Precision::Millis)
}

/// An RFC 3339 timestamp with an offset (`Z`, `+00:00`, ...), such as the
/// Bitwarden API returns.
pub fn parse_rfc3339(s: &str) -> Result<SystemTime, jiff::Error> {
    SystemTime::try_from(s.parse::<jiff::Timestamp>()?)
}

/// Like [`parse_rfc3339`], but the offset may be left out, which means UTC,
/// and a space may stand for the `T`.
pub fn parse_rfc3339_weak(s: &str) -> Result<SystemTime, jiff::Error> {
    parse_rfc3339(s).or_else(|_| {
        let civil = s.parse::<jiff::civil::DateTime>()?;
        SystemTime::try_from(jiff::tz::TimeZone::UTC.to_timestamp(civil)?)
    })
}

/// How long ago a span such as `90d`, `1year`, `2 weeks`, `1h 30m` or
/// `P90D` reaches back from now. Years, months and weeks are calendar
/// units, counted back in UTC; `0` alone is no time.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    if s.trim() == "0" {
        return Ok(Duration::ZERO);
    }
    let span = s
        .parse::<jiff::Span>()
        .map_err(|e| format!("invalid duration {s:?}: {e}"))?;
    let now =
        jiff::Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::UTC);
    let then = now
        .checked_sub(span)
        .map_err(|e| format!("duration {s:?} is out of range: {e}"))?;
    Duration::try_from(now.duration_since(&then))
        .map_err(|_| format!("duration {s:?} is negative"))
}

/// `1year 2months 3days 4h 5m 6s 7ms 8us 9ns`, leaving out what is zero
/// (`0s` for no time at all). A year is 365.25 days, a month 30.44 days.
pub fn format_duration(duration: Duration) -> String {
    let secs = duration.as_secs();
    let nanos = u64::from(duration.subsec_nanos());
    if secs == 0 && nanos == 0 {
        return "0s".to_string();
    }
    let years = secs / 31_557_600;
    let year_secs = secs % 31_557_600;
    let months = year_secs / 2_630_016;
    let month_secs = year_secs % 2_630_016;
    let day_secs = month_secs % 86_400;
    let items = [
        (years, "year", true),
        (months, "month", true),
        (month_secs / 86_400, "day", true),
        (day_secs / 3600, "h", false),
        (day_secs % 3600 / 60, "m", false),
        (day_secs % 60, "s", false),
        (nanos / 1_000_000, "ms", false),
        (nanos / 1000 % 1000, "us", false),
        (nanos % 1000, "ns", false),
    ];
    items
        .iter()
        .filter(|(value, _, _)| *value > 0)
        .map(|&(value, unit, plural)| {
            let s = if plural && value > 1 { "s" } else { "" };
            format!("{value}{unit}{s}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64, nanos: u32) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::new(secs, nanos)
    }

    #[test]
    fn formats_like_humantime() {
        let whole = at(1_766_138_400, 0);
        let fraction = at(1_766_138_400, 123_456_789);
        assert_eq!(format_rfc3339(whole), "2025-12-19T10:00:00Z");
        assert_eq!(
            format_rfc3339(fraction),
            "2025-12-19T10:00:00.123456789Z"
        );
        assert_eq!(
            format_rfc3339(at(0, 1)),
            "1970-01-01T00:00:00.000000001Z"
        );
        assert_eq!(format_rfc3339_seconds(fraction), "2025-12-19T10:00:00Z");
        assert_eq!(
            format_rfc3339_millis(fraction),
            "2025-12-19T10:00:00.123Z"
        );
        assert_eq!(format_rfc3339_millis(whole), "2025-12-19T10:00:00.000Z");
    }

    #[test]
    fn parses_api_and_stored_timestamps() {
        let expected = at(1_766_138_400, 123_456_700);
        for s in [
            "2025-12-19T10:00:00.1234567Z",
            "2025-12-19T10:00:00.1234567+00:00",
            "2025-12-19T11:00:00.1234567+01:00",
        ] {
            assert_eq!(parse_rfc3339(s).unwrap(), expected, "{s}");
        }
        assert!(parse_rfc3339("2025-12-19T10:00:00").is_err());
        for s in [
            "2025-12-19T10:00:00.1234567",
            "2025-12-19 10:00:00.1234567",
            "2025-12-19T10:00:00.1234567Z",
        ] {
            assert_eq!(parse_rfc3339_weak(s).unwrap(), expected, "{s}");
        }
        assert_eq!(
            parse_rfc3339_weak("2025-12-19T10:00:00").unwrap(),
            at(1_766_138_400, 0)
        );
        assert!(parse_rfc3339_weak("yesterday").is_err());
        let now = SystemTime::now();
        assert_eq!(parse_rfc3339(&format_rfc3339(now)).unwrap(), now);
    }

    #[test]
    fn parses_durations() {
        let day = Duration::from_hours(24);
        assert_eq!(parse_duration("90d").unwrap(), day * 90);
        assert_eq!(parse_duration("2 weeks").unwrap(), day * 14);
        assert_eq!(parse_duration("1h30m").unwrap(), Duration::from_mins(90));
        assert_eq!(
            parse_duration("1h 30m").unwrap(),
            Duration::from_mins(90)
        );
        assert_eq!(parse_duration("P90D").unwrap(), day * 90);
        assert_eq!(parse_duration("0").unwrap(), Duration::ZERO);
        let year = parse_duration("1year").unwrap();
        assert!(year == day * 365 || year == day * 366, "{year:?}");
        assert!(parse_duration("6months").unwrap() >= day * 181);
        assert!(parse_duration("").is_err());
        assert!(parse_duration("90").is_err());
        assert!(parse_duration("soon").is_err());
        assert!(parse_duration("-1d").is_err());
    }

    #[test]
    fn formats_durations_like_humantime() {
        assert_eq!(format_duration(Duration::ZERO), "0s");
        assert_eq!(format_duration(Duration::from_secs(2017)), "33m 37s");
        assert_eq!(
            format_duration(Duration::from_secs(90_061)),
            "1day 1h 1m 1s"
        );
        assert_eq!(
            format_duration(Duration::from_hours(2 * 8766 + 2 * 24)),
            "2years 2days"
        );
        assert_eq!(
            format_duration(Duration::new(1, 2_003_004)),
            "1s 2ms 3us 4ns"
        );
    }
}
