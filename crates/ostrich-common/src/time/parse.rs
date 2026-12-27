//! Timestamp parsing.
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: SI-10 - untrusted text (JSON bodies, query parameters, ACME
//!   `notBefore`) is range-checked field by field; nothing here panics on it
//! - RFC 3339 §5.6

use super::{Duration, TimeOfDay, UtcDateTime};
use jiff::civil;

/// Why a timestamp was rejected.
///
/// The strict RFC 3339 parser and the lenient one behind `FromStr` / serde
/// report the same errors. The lenient one also accepts one-digit fields,
/// spaces around fields, `UTC`, offsets without a colon and signed years.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("input is out of range")]
    OutOfRange,
    #[error("input contains invalid characters")]
    Invalid,
    #[error("premature end of input")]
    TooShort,
    #[error("trailing input")]
    TooLong,
}

use ParseError::{Invalid, OutOfRange, TooLong, TooShort};

/// Take a number of 1 to `max` digits.
fn number(s: &str, max: usize) -> Result<(i64, &str), ParseError> {
    let len = s.bytes().take(max).take_while(u8::is_ascii_digit).count();
    if len == 0 {
        return Err(if s.is_empty() { TooShort } else { Invalid });
    }
    let (digits, rest) = s.split_at(len);
    Ok((digits.parse().map_err(|_| OutOfRange)?, rest))
}

/// Take a one- or two-digit field, after optional spaces, and check its range.
fn field(s: &str, min: i64, max: i64) -> Result<(i8, &str), ParseError> {
    let (value, rest) = number(s.trim_start(), 2)?;
    if value < min || value > max {
        return Err(OutOfRange);
    }
    Ok((i8::try_from(value).map_err(|_| OutOfRange)?, rest))
}

fn literal(s: &str, expected: char) -> Result<&str, ParseError> {
    s.strip_prefix(expected)
        .ok_or(if s.is_empty() { TooShort } else { Invalid })
}

/// Take an optional `.` and fraction as nanoseconds. Digits past the ninth are
/// dropped.
fn fraction(s: &str) -> Result<(i32, &str), ParseError> {
    let Some(s) = s.strip_prefix('.') else {
        return Ok((0, s));
    };
    let (value, rest) = number(s, 9)?;
    let missing = 9 - (s.len() - rest.len());
    let nanos = value * 10_i64.pow(missing as u32);
    Ok((
        i32::try_from(nanos).map_err(|_| OutOfRange)?,
        rest.trim_start_matches(|c: char| c.is_ascii_digit()),
    ))
}

/// Take `Z`, or a sign, two hour digits, a separator accepted by `separator`
/// and two minute digits. Returns seconds east of UTC.
fn offset(
    s: &str,
    separator: impl Fn(&str) -> Result<&str, ParseError>,
) -> Result<(i64, &str), ParseError> {
    if let Some(rest) = s.strip_prefix(['Z', 'z']) {
        return Ok((0, rest));
    }
    let two_digits = |s: &str| match s.as_bytes() {
        [a @ b'0'..=b'9', b @ b'0'..=b'9', ..] => Ok(i64::from((a - b'0') * 10 + (b - b'0'))),
        [_, _, ..] => Err(Invalid),
        _ => Err(TooShort),
    };
    // RFC 3339 has only '-'; ISO 8601 prefers U+2212.
    let (sign, s) = if let Some(rest) = s.strip_prefix('+') {
        (1, rest)
    } else if let Some(rest) = s.strip_prefix(['-', '\u{2212}']) {
        (-1, rest)
    } else {
        return Err(if s.is_empty() { TooShort } else { Invalid });
    };
    let hours = two_digits(s)?;
    let s = separator(&s[2..])?;
    let minutes = two_digits(s)?;
    if hours > 23 || minutes > 59 {
        return Err(OutOfRange);
    }
    Ok((sign * (hours * 3_600 + minutes * 60), &s[2..]))
}

/// Combine local fields and an offset. `second` 60 (a leap second) becomes the
/// next second.
fn to_utc(
    date: civil::Date,
    (hour, minute, second, nanos): (i8, i8, i8, i32),
    offset: i64,
) -> Result<UtcDateTime, ParseError> {
    let leap = i64::from(second == 60);
    let time = civil::Time::new(hour, minute, second.min(59), nanos).map_err(|_| OutOfRange)?;
    UtcDateTime(date.to_datetime(time))
        .checked_add(Duration::seconds(leap - offset))
        .ok_or(OutOfRange)
}

/// Strict: fixed-width fields, `T`/`t`/space, mandatory offset with a colon.
pub(super) fn rfc3339(s: &str) -> Result<UtcDateTime, ParseError> {
    let head = s.as_bytes().first_chunk::<19>().ok_or(TooShort)?;
    let digit = |i: usize| match head[i] {
        c @ b'0'..=b'9' => Ok(i16::from(c - b'0')),
        _ => Err(Invalid),
    };
    let two = |i: usize| Ok((digit(i)? * 10 + digit(i + 1)?) as i8);
    let is = |i: usize, c: u8| if head[i] == c { Ok(()) } else { Err(Invalid) };

    let year = digit(0)? * 1000 + digit(1)? * 100 + digit(2)? * 10 + digit(3)?;
    is(4, b'-')?;
    let month = two(5)?;
    is(7, b'-')?;
    let date = civil::Date::new(year, month, two(8)?).map_err(|_| OutOfRange)?;
    if !matches!(head[10], b'T' | b't' | b' ') {
        return Err(Invalid);
    }
    let hour = two(11)?;
    is(13, b':')?;
    let minute = two(14)?;
    is(16, b':')?;
    let second = two(17)?;
    if second > 60 {
        return Err(OutOfRange);
    }

    // The first 19 bytes are ASCII, so 19 is a character boundary.
    let (nanos, rest) = fraction(&s[19..])?;
    let (offset, rest) = offset(rest, |s| literal(s, ':'))?;
    if !rest.is_empty() {
        return Err(TooLong);
    }
    to_utc(date, (hour, minute, second, nanos), offset)
}

/// Lenient: see [`ParseError`].
pub(super) fn lenient(s: &str) -> Result<UtcDateTime, ParseError> {
    let s = s.trim_start();
    let (year, s) = if let Some(s) = s.strip_prefix('-') {
        let (year, s) = number(s, usize::MAX)?;
        (-year, s)
    } else if let Some(s) = s.strip_prefix('+') {
        number(s, usize::MAX)?
    } else {
        number(s, 4)?
    };
    let year = i16::try_from(year).map_err(|_| OutOfRange)?;
    let (month, s) = field(literal(s.trim_start(), '-')?, 1, 12)?;
    let (day, s) = field(literal(s.trim_start(), '-')?, 1, 31)?;

    let s = s
        .strip_prefix(['T', 't', ' '])
        .ok_or(if s.is_empty() { TooShort } else { Invalid })?;

    let (hour, s) = field(s, 0, 23)?;
    let (minute, s) = field(literal(s.trim_start(), ':')?, 0, 59)?;
    let (second, s) = field(literal(s.trim_start(), ':')?, 0, 60)?;
    let (nanos, s) = fraction(s)?;
    let s = s.trim_start();
    let (offset, rest) = match s.as_bytes().first_chunk::<3>() {
        // Three ASCII letters, so 3 is a character boundary.
        Some(utc) if utc.eq_ignore_ascii_case(b"UTC") => (0, &s[3..]),
        _ => offset(s, |s| {
            Ok(s.trim_start_matches(|c: char| c == ':' || c.is_whitespace()))
        })?,
    };
    if !rest.trim_start().is_empty() {
        return Err(TooLong);
    }
    let date = civil::Date::new(year, month, day).map_err(|_| OutOfRange)?;
    to_utc(date, (hour, minute, second, nanos), offset)
}

/// `H:M` or `H:M:S`.
pub(super) fn time_of_day(s: &str) -> Result<TimeOfDay, ParseError> {
    let (hour, s) = field(s, 0, 23)?;
    let (minute, s) = field(literal(s, ':')?, 0, 59)?;
    let (second, s) = if s.is_empty() {
        (0, s)
    } else {
        field(literal(s, ':')?, 0, 60)?
    };
    if !s.is_empty() {
        return Err(TooLong);
    }
    TimeOfDay::from_hms(hour, minute, second.min(59)).ok_or(OutOfRange)
}
