//! UTC timestamps, elapsed durations and time of day.
//!
//! [`UtcDateTime`] is the only timestamp type in the workspace. It wraps
//! [`jiff::civil::DateTime`] read as UTC rather than [`jiff::Timestamp`],
//! because the latter ends at 9999-12-30T22:00:00Z and so cannot hold
//! `99991231235959Z`, the RFC 5280 §4.1.2.5 "no well-defined expiration date".
//!
//! Its text forms are a storage and wire contract: the audit hash chain covers
//! the exact characters of [`UtcDateTime::to_rfc3339`], and services of
//! different versions exchange the serde form during a rolling upgrade. The
//! expected bytes are pinned in `timestamp_contract_tests` here and in the
//! other crates.
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: AU-8 (Time Stamps), AU-9(3) / AU-10 (hash chain input),
//!   SC-17 (certificate validity), SI-10 (timestamp parsing), SA-22
//!   (maintained dependency, RUSTSEC-2026-0543)
//! - NIAP PP-CA: FPT_STM.1, FAU_STG.4
//! - RFC 3339 §5.6; RFC 5280 §4.1.2.5

mod parse;
mod pg;

pub use jiff::civil::Weekday;
pub use parse::ParseError;

use jiff::SignedDuration;
use jiff::civil;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::fmt;
use std::ops::{Add, Sub};
use std::time::SystemTime;

const EPOCH: civil::DateTime = civil::DateTime::constant(1970, 1, 1, 0, 0, 0, 0);

/// Elapsed time with nanosecond resolution. A day is always 86,400 seconds;
/// there is no calendar arithmetic.
///
/// Limited to ±`i64::MAX` milliseconds. The plain constructors panic beyond
/// that, so use the `try_*` forms for values that are not bounded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Duration(SignedDuration);

impl Duration {
    const MAX_SECS: i64 = i64::MAX / 1000;

    /// `days` × 86,400 s, or `None` when out of range.
    pub const fn try_days(days: i64) -> Option<Self> {
        Self::try_units(days, 86_400)
    }

    /// `hours` × 3,600 s, or `None` when out of range.
    pub const fn try_hours(hours: i64) -> Option<Self> {
        Self::try_units(hours, 3_600)
    }

    const fn try_units(n: i64, secs_per_unit: i64) -> Option<Self> {
        match n.checked_mul(secs_per_unit) {
            Some(secs) if secs >= -Self::MAX_SECS && secs <= Self::MAX_SECS => {
                Some(Self(SignedDuration::from_secs(secs)))
            }
            _ => None,
        }
    }

    /// # Panics
    /// When out of range; see [`Duration::try_days`].
    #[track_caller]
    pub const fn days(days: i64) -> Self {
        Self::try_days(days).expect("Duration::days out of bounds")
    }

    /// # Panics
    /// When out of range; see [`Duration::try_hours`].
    #[track_caller]
    pub const fn hours(hours: i64) -> Self {
        Self::try_hours(hours).expect("Duration::hours out of bounds")
    }

    /// # Panics
    /// When out of range.
    #[track_caller]
    pub const fn minutes(minutes: i64) -> Self {
        Self::try_units(minutes, 60).expect("Duration::minutes out of bounds")
    }

    /// # Panics
    /// When out of range.
    #[track_caller]
    pub const fn seconds(seconds: i64) -> Self {
        Self::try_units(seconds, 1).expect("Duration::seconds out of bounds")
    }

    pub const fn microseconds(microseconds: i64) -> Self {
        Self(SignedDuration::from_micros(microseconds))
    }

    /// Whole days, truncated toward zero.
    pub const fn num_days(&self) -> i64 {
        self.num_seconds() / 86_400
    }

    /// Whole seconds, truncated toward zero.
    pub const fn num_seconds(&self) -> i64 {
        self.0.as_secs()
    }
}

/// A UTC date and time with nanosecond resolution, from year -9999 through
/// 9999-12-31T23:59:59.999999999.
///
/// `Default` is the Unix epoch.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcDateTime(civil::DateTime);

impl UtcDateTime {
    /// 1970-01-01T00:00:00Z
    pub const UNIX_EPOCH: Self = Self(EPOCH);

    /// The current system time.
    ///
    /// # Panics
    /// When the system clock is outside the representable years.
    pub fn now() -> Self {
        Self::try_from(SystemTime::now()).expect("system clock out of range")
    }

    /// From Unix seconds plus `nanos` (below one second), or `None` when out of
    /// range.
    pub fn from_timestamp(secs: i64, nanos: u32) -> Option<Self> {
        let nanos = i32::try_from(nanos).ok().filter(|n| *n < 1_000_000_000)?;
        // `SignedDuration::new` panics on overflow; adding the parts does not.
        Self::UNIX_EPOCH
            .checked_add(Duration(SignedDuration::from_secs(secs)))?
            .checked_add(Duration(SignedDuration::new(0, nanos)))
    }

    /// Unix seconds, rounded toward negative infinity.
    pub fn timestamp(&self) -> i64 {
        let since_epoch = self.0.duration_since(EPOCH);
        since_epoch.as_secs() - i64::from(since_epoch.subsec_nanos() < 0)
    }

    /// Parse the RFC 3339 profile (four-digit year, mandatory offset; `t`, `z`
    /// and a space separator are accepted), converting to UTC.
    ///
    /// `FromStr` and serde accept more spellings; see [`ParseError`].
    pub fn parse_from_rfc3339(s: &str) -> Result<Self, ParseError> {
        parse::rfc3339(s)
    }

    /// `2026-12-27T01:02:03.123+00:00`, with 0, 3, 6 or 9 fraction digits.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIST 800-53: AU-9(3) - this exact text is an audit hash input
    /// - NIAP PP-CA: FAU_STG.4
    pub fn to_rfc3339(&self) -> String {
        format!("{}+00:00", self.text('T'))
    }

    /// `2026-12-27T01:02:03.123000Z`, always with six fraction digits
    /// (truncated).
    pub fn to_rfc3339_micros(&self) -> String {
        format!(
            "{}.{:06}Z",
            WholeSeconds(self.0, 'T'),
            self.nanosecond() / 1_000
        )
    }

    /// `2026-12-27`
    pub fn to_date_string(&self) -> String {
        DateText(self.0.date()).to_string()
    }

    /// Drop everything below one microsecond (Postgres `timestamptz`
    /// precision).
    pub fn trunc_to_micros(self) -> Self {
        let below = i64::from(self.nanosecond() % 1_000);
        Self(self.0 - SignedDuration::from_nanos(below))
    }

    /// `None` when the result is out of range.
    pub fn checked_add(self, rhs: Duration) -> Option<Self> {
        self.0.checked_add(rhs.0).ok().map(Self)
    }

    /// `None` when the result is out of range.
    pub fn checked_sub(self, rhs: Duration) -> Option<Self> {
        self.0.checked_sub(rhs.0).ok().map(Self)
    }

    /// The first or last representable instant when the result is out of range.
    pub fn saturating_sub(self, rhs: Duration) -> Self {
        self.checked_sub(rhs)
            .unwrap_or(Self(if rhs.0.is_negative() {
                civil::DateTime::MAX
            } else {
                civil::DateTime::MIN
            }))
    }

    pub fn year(&self) -> i16 {
        self.0.year()
    }

    /// 1..=12
    pub fn month(&self) -> i8 {
        self.0.month()
    }

    /// 1..=31
    pub fn day(&self) -> i8 {
        self.0.day()
    }

    pub fn hour(&self) -> i8 {
        self.0.hour()
    }

    pub fn minute(&self) -> i8 {
        self.0.minute()
    }

    pub fn second(&self) -> i8 {
        self.0.second()
    }

    /// 0..=999,999,999
    fn nanosecond(&self) -> i32 {
        self.0.subsec_nanosecond()
    }

    pub fn weekday(&self) -> Weekday {
        self.0.weekday()
    }

    /// ISO 8601 week-numbering year and week (1..=53).
    pub fn iso_week(&self) -> (i16, i8) {
        let iso = self.0.iso_week_date();
        (iso.year(), iso.week())
    }

    /// The time of day (UTC).
    pub fn time(&self) -> TimeOfDay {
        TimeOfDay(self.0.time())
    }

    fn text(&self, separator: char) -> DateTimeText {
        DateTimeText(self.0, separator)
    }
}

/// `YYYY-MM-DD`; years outside 0..=9999 get an explicit sign (ISO 8601).
struct DateText(civil::Date);

impl fmt::Display for DateText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let year = self.0.year();
        if year >= 0 {
            write!(f, "{year:04}")?;
        } else {
            write!(f, "{year:+05}")?;
        }
        write!(f, "-{:02}-{:02}", self.0.month(), self.0.day())
    }
}

/// Date, separator and `HH:MM:SS`.
struct WholeSeconds(civil::DateTime, char);

impl fmt::Display for WholeSeconds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(dt, separator) = self;
        write!(
            f,
            "{}{separator}{:02}:{:02}:{:02}",
            DateText(dt.date()),
            dt.hour(),
            dt.minute(),
            dt.second()
        )
    }
}

/// [`WholeSeconds`] and 0, 3, 6 or 9 fraction digits; no offset.
struct DateTimeText(civil::DateTime, char);

impl fmt::Display for DateTimeText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(dt, separator) = self;
        write!(f, "{}", WholeSeconds(*dt, *separator))?;
        match dt.subsec_nanosecond() {
            0 => Ok(()),
            n if n % 1_000_000 == 0 => write!(f, ".{:03}", n / 1_000_000),
            n if n % 1_000 == 0 => write!(f, ".{:06}", n / 1_000),
            n => write!(f, ".{n:09}"),
        }
    }
}

/// `2026-12-27 01:02:03.123 UTC`
impl fmt::Display for UtcDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} UTC", self.text(' '))
    }
}

/// `2026-12-27T01:02:03.123Z`
impl fmt::Debug for UtcDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}Z", self.text('T'))
    }
}

impl Default for UtcDateTime {
    fn default() -> Self {
        Self::UNIX_EPOCH
    }
}

impl std::str::FromStr for UtcDateTime {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, ParseError> {
        parse::lenient(s)
    }
}

/// `"2026-12-27T01:02:03.123Z"`, with 0, 3, 6 or 9 fraction digits.
impl Serialize for UtcDateTime {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{}Z", self.text('T')))
    }
}

impl<'de> Deserialize<'de> for UtcDateTime {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = UtcDateTime;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an RFC 3339 formatted date and time string")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<UtcDateTime, E> {
                value.parse().map_err(E::custom)
            }
        }

        deserializer.deserialize_str(Visitor)
    }
}

/// # Panics
/// When the result is out of range; use [`UtcDateTime::checked_add`] when the
/// operand is not bounded.
impl Add<Duration> for UtcDateTime {
    type Output = Self;

    #[track_caller]
    fn add(self, rhs: Duration) -> Self {
        self.checked_add(rhs)
            .expect("`UtcDateTime + Duration` overflowed")
    }
}

/// # Panics
/// When the result is out of range; use [`UtcDateTime::checked_sub`] when the
/// operand is not bounded.
impl Sub<Duration> for UtcDateTime {
    type Output = Self;

    #[track_caller]
    fn sub(self, rhs: Duration) -> Self {
        self.checked_sub(rhs)
            .expect("`UtcDateTime - Duration` overflowed")
    }
}

impl Sub for UtcDateTime {
    type Output = Duration;

    fn sub(self, rhs: Self) -> Duration {
        Duration(self.0.duration_since(rhs.0))
    }
}

/// A timestamp from another type does not fit [`UtcDateTime`] (or the reverse).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("timestamp is out of range")]
pub struct OutOfRange;

impl TryFrom<SystemTime> for UtcDateTime {
    type Error = OutOfRange;

    fn try_from(t: SystemTime) -> Result<Self, OutOfRange> {
        let (elapsed, before_epoch) = match t.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(d) => (d, false),
            Err(e) => (e.duration(), true),
        };
        let elapsed = Duration(SignedDuration::try_from(elapsed).map_err(|_| OutOfRange)?);
        if before_epoch {
            Self::UNIX_EPOCH.checked_sub(elapsed)
        } else {
            Self::UNIX_EPOCH.checked_add(elapsed)
        }
        .ok_or(OutOfRange)
    }
}

impl TryFrom<::time::OffsetDateTime> for UtcDateTime {
    type Error = OutOfRange;

    fn try_from(t: ::time::OffsetDateTime) -> Result<Self, OutOfRange> {
        Self::from_timestamp(t.unix_timestamp(), t.nanosecond()).ok_or(OutOfRange)
    }
}

impl TryFrom<UtcDateTime> for ::time::OffsetDateTime {
    type Error = OutOfRange;

    fn try_from(t: UtcDateTime) -> Result<Self, OutOfRange> {
        let nanos = i128::from(t.timestamp()) * 1_000_000_000 + i128::from(t.nanosecond());
        Self::from_unix_timestamp_nanos(nanos).map_err(|_| OutOfRange)
    }
}

/// A wall-clock time of day (UTC by convention).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimeOfDay(civil::Time);

impl TimeOfDay {
    /// `None` unless `hour` is 0..=23 and `minute` and `second` are 0..=59.
    pub const fn from_hms(hour: i8, minute: i8, second: i8) -> Option<Self> {
        if hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59 {
            return None;
        }
        Some(Self(civil::Time::constant(hour, minute, second, 0)))
    }
}

/// `09:00:00` (fraction digits only when there is a fraction)
impl fmt::Display for TimeOfDay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// `H:M` or `H:M:S`, one or two digits each. `:60` reads as `:59`.
impl std::str::FromStr for TimeOfDay {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, ParseError> {
        parse::time_of_day(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> UtcDateTime {
        s.parse().expect(s)
    }

    #[test]
    fn default_is_the_unix_epoch() {
        assert_eq!(UtcDateTime::default().timestamp(), 0);
        assert_eq!(UtcDateTime::default(), UtcDateTime::UNIX_EPOCH);
    }

    #[test]
    fn from_timestamp_range() {
        for (secs, nanos, text) in [
            (0, 0, "1970-01-01T00:00:00+00:00"),
            (-1, 750_000_000, "1969-12-31T23:59:59.750+00:00"),
            (
                253_402_300_799,
                999_999_999,
                "9999-12-31T23:59:59.999999999+00:00",
            ),
            (-377_705_116_800, 0, "-9999-01-01T00:00:00+00:00"),
        ] {
            let t = UtcDateTime::from_timestamp(secs, nanos).unwrap();
            assert_eq!(t.to_rfc3339(), text);
            assert_eq!(t.timestamp(), secs);
        }
        for (secs, nanos) in [
            (253_402_300_800, 0),
            (-377_705_116_801, 0),
            (0, 1_000_000_000),
            (0, u32::MAX),
            (i64::MAX, 999_999_999),
            (i64::MIN, 0),
        ] {
            assert_eq!(UtcDateTime::from_timestamp(secs, nanos), None);
        }
    }

    /// Out-of-range arithmetic is reported, never wrapped or clamped silently.
    #[test]
    fn arithmetic_limits() {
        let last = at("9999-12-31T23:59:59.999999999Z");
        let first = UtcDateTime::from_timestamp(-377_705_116_800, 0).unwrap();
        assert_eq!(last.checked_add(Duration::microseconds(1)), None);
        assert_eq!(first.checked_sub(Duration::microseconds(1)), None);
        assert_eq!(
            UtcDateTime::UNIX_EPOCH.checked_add(Duration::days(100_000_000)),
            None
        );
        assert_eq!(first + (last - first), last);
        assert_eq!(last - (last - first), first);
        assert_eq!(last.saturating_sub(Duration::days(100_000_000)), first);
        assert_eq!(first.saturating_sub(Duration::days(-100_000_000)), last);
        assert_eq!(
            last.saturating_sub(Duration::days(1)),
            last - Duration::days(1)
        );

        assert!(Duration::try_days(i64::MAX).is_none());
        assert!(Duration::try_days(i64::MIN).is_none());
        assert!(Duration::try_hours(i64::MAX / 3_600).is_none());
        assert!(Duration::try_days(106_751_991_167).is_some());
        assert!(Duration::try_days(106_751_991_168).is_none());
    }

    #[test]
    #[should_panic(expected = "overflowed")]
    fn operator_overflow_panics() {
        let _ = at("9999-12-31T23:59:59Z") + Duration::seconds(1);
    }

    #[test]
    fn micros_text_and_truncation() {
        for (input, micros, truncated) in [
            (
                "2026-12-27T01:02:03Z",
                "2026-12-27T01:02:03.000000Z",
                "2026-12-27T01:02:03+00:00",
            ),
            (
                "2026-12-27T01:02:03.000000999Z",
                "2026-12-27T01:02:03.000000Z",
                "2026-12-27T01:02:03+00:00",
            ),
            (
                "1969-12-31T23:59:59.123456789Z",
                "1969-12-31T23:59:59.123456Z",
                "1969-12-31T23:59:59.123456+00:00",
            ),
        ] {
            assert_eq!(at(input).to_rfc3339_micros(), micros);
            assert_eq!(at(input).trunc_to_micros().to_rfc3339(), truncated);
        }
    }

    #[test]
    fn system_time_conversion() {
        let std = std::time::Duration::new(1, 250_000_000);
        let t = UtcDateTime::try_from(SystemTime::UNIX_EPOCH + std).unwrap();
        assert_eq!(t.to_rfc3339(), "1970-01-01T00:00:01.250+00:00");
        let t = UtcDateTime::try_from(SystemTime::UNIX_EPOCH - std).unwrap();
        assert_eq!(t.to_rfc3339(), "1969-12-31T23:59:58.750+00:00");
    }

    #[test]
    fn offset_date_time_conversion_is_exact() {
        for s in [
            "0001-01-01T00:00:00.000000001Z",
            "1969-12-31T23:59:59.999999999Z",
            "2026-12-27T01:02:03.123456789Z",
            "9999-12-31T23:59:59.999999999Z",
        ] {
            let t = at(s);
            let other = ::time::OffsetDateTime::try_from(t).unwrap();
            assert_eq!(other.unix_timestamp(), t.timestamp());
            assert_eq!(UtcDateTime::try_from(other), Ok(t));
        }
        let offset = ::time::UtcOffset::from_hms(5, 30, 0).unwrap();
        let other = ::time::OffsetDateTime::UNIX_EPOCH.to_offset(offset);
        assert_eq!(UtcDateTime::try_from(other), Ok(UtcDateTime::UNIX_EPOCH));
    }

    /// A leap second reads as the next second, the instant Postgres has always
    /// stored for it. There is no `:60` in this type.
    #[test]
    fn leap_second_input() {
        for s in ["2016-12-31T23:59:60Z", "2016-12-31T23:59:60.000Z"] {
            assert_eq!(at(s).to_rfc3339(), "2017-01-01T00:00:00+00:00");
            assert_eq!(UtcDateTime::parse_from_rfc3339(s), Ok(at(s)));
        }
        assert!("9999-12-31T23:59:60Z".parse::<UtcDateTime>().is_err());
        assert_eq!(
            "23:59:60".parse(),
            Ok(TimeOfDay::from_hms(23, 59, 59).unwrap())
        );
    }

    /// Dates that leave the supported years when converted to UTC are errors.
    #[test]
    fn out_of_range_input() {
        for s in [
            "9999-12-31T23:59:59-00:01",
            "+10000-01-01T00:00:00Z",
            "-10000-01-01T00:00:00Z",
            "+99999999999999999999-01-01T00:00:00Z",
        ] {
            assert_eq!(s.parse::<UtcDateTime>(), Err(ParseError::OutOfRange), "{s}");
        }
    }

    /// The text reaches API clients through JSON body rejections.
    #[test]
    fn parse_error_text() {
        let error = |s: &str| s.parse::<UtcDateTime>().unwrap_err().to_string();
        assert_eq!(error("2026-13-01T00:00:00Z"), "input is out of range");
        assert_eq!(error("x"), "input contains invalid characters");
        assert_eq!(error("2026-06-10"), "premature end of input");
        assert_eq!(error("2026-06-10T12:34:56ZZ"), "trailing input");
    }
}
