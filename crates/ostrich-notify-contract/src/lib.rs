//! Shared message contract for the certificate-expiry notify pipeline.
//!
//! These types and subject constants are the single source of truth exchanged
//! over NATS JetStream between the CA expiry-notify **producer** (ca-server) and
//! the **notify-service** scheduler/sender. Depending on this crate from both
//! sides means a rename of a field or subject is a compile error on both ends,
//! instead of a silently-dropped message at runtime.

use ostrich_common::time::{TimeOfDay, UtcDateTime, Weekday};
use serde::{Deserialize, Serialize};

/// JetStream stream + subjects.
pub const STREAM_NAME: &str = "NOTIFY";
/// Producer → scheduler: one schedule per certificate (the agreed schema).
pub const SUBJECT_NOTIFY: &str = "cert.expiry.notify";
/// Scheduler → sender: a ready-to-deliver email.
pub const SUBJECT_EMAIL: &str = "email.send";

/// A certificate-expiry notification schedule, published to [`SUBJECT_NOTIFY`].
///
/// The producer re-publishes the current desired state per certificate on each
/// scan; a renewed/revoked certificate either stops appearing (and is aged out)
/// or is sent once with `tombstone = true` to deactivate it immediately.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotifyMessage {
    /// Certificate subject DN — the schedule's identity key.
    pub certificate: String,
    pub valid_from: UtcDateTime,
    pub valid_to: UtcDateTime,
    #[serde(default)]
    pub notification_emails: Vec<String>,
    /// "daily" | "weekly" | "monthly" — sets the send cadence (one send per
    /// day/ISO-week/calendar-month) and derives send days when
    /// `notification_days` is empty.
    #[serde(default = "default_frequency")]
    pub notification_frequency: String,
    /// "HH:MM:SS" (optionally trailing "Z"); the time of day (UTC) to send.
    #[serde(default = "default_time")]
    pub notification_time: String,
    /// Days to send, e.g. ["Monday","Wednesday"]; empty = derive from frequency.
    #[serde(default)]
    pub notification_days: Vec<String>,
    #[serde(default = "default_subject")]
    pub notification_subject: String,
    #[serde(default)]
    pub notification_body: String,
    /// Start notifying once the certificate is within this many days of expiry.
    #[serde(default = "default_days_before")]
    pub notify_days_before_expiration: i64,
    /// Deactivate this schedule (certificate renewed/revoked).
    #[serde(default)]
    pub tombstone: bool,
}

fn default_frequency() -> String {
    "weekly".to_string()
}
fn default_time() -> String {
    "09:00:00Z".to_string()
}
fn default_subject() -> String {
    "Certificate Expiration Notification".to_string()
}
fn default_days_before() -> i64 {
    90
}

/// A ready-to-send email, published to [`SUBJECT_EMAIL`] and consumed by the
/// sender. Free of scheduling concerns — the sender just delivers it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailJob {
    pub to: Vec<String>,
    pub subject: String,
    pub body: String,
    /// Source certificate (for logging / audit).
    pub certificate: String,
    /// De-dup window this job belongs to (e.g. "2026-06-30" / "2026-W26" / "2026-06").
    pub window_key: String,
}

const DEFAULT_TIME_OF_DAY: TimeOfDay = TimeOfDay::from_hms(9, 0, 0).expect("valid time of day");

/// Parse the schema's `notification_time` ("HH:MM:SS[Z]") to a UTC time-of-day,
/// defaulting to 09:00:00 on anything unparseable.
pub fn parse_time(s: &str) -> TimeOfDay {
    let t = s.trim().trim_end_matches('Z');
    t.parse().unwrap_or(DEFAULT_TIME_OF_DAY)
}

/// Parse a weekday name ("Monday", "Mon", case-insensitive).
pub fn parse_weekday(s: &str) -> Option<Weekday> {
    match s.trim().to_ascii_lowercase().as_str() {
        "mon" | "monday" => Some(Weekday::Monday),
        "tue" | "tuesday" => Some(Weekday::Tuesday),
        "wed" | "wednesday" => Some(Weekday::Wednesday),
        "thu" | "thursday" => Some(Weekday::Thursday),
        "fri" | "friday" => Some(Weekday::Friday),
        "sat" | "saturday" => Some(Weekday::Saturday),
        "sun" | "sunday" => Some(Weekday::Sunday),
        _ => None,
    }
}

/// The set of weekdays a schedule sends on: explicit `notification_days`, or
/// derived from `frequency` when none are given (daily → every day; weekly and
/// monthly → Monday). Cadence (once per day/week/month) is enforced separately
/// by [`period_key`] + the dedup ledger, so a multi-day list under `weekly`
/// still sends only once per week (on the first matching day).
pub fn send_weekdays(days: &[String], frequency: &str) -> Vec<Weekday> {
    let explicit: Vec<Weekday> = days.iter().filter_map(|d| parse_weekday(d)).collect();
    if !explicit.is_empty() {
        return explicit;
    }
    match frequency.to_ascii_lowercase().as_str() {
        "daily" => vec![
            Weekday::Monday,
            Weekday::Tuesday,
            Weekday::Wednesday,
            Weekday::Thursday,
            Weekday::Friday,
            Weekday::Saturday,
            Weekday::Sunday,
        ],
        // weekly/monthly fall back to Monday; cadence is enforced by period_key.
        _ => vec![Weekday::Monday],
    }
}

/// The dedup-window key for a schedule's cadence at `now`. This is what actually
/// enforces "once per period": the scheduler claims one (certificate, window)
/// slot per period, so the first eligible send-day in the period wins and the
/// rest are no-ops.
///
/// - `daily`   → calendar day  ("2026-06-30"): one send per day
/// - `weekly`  → ISO year-week ("2026-W26"):  one send per week
/// - `monthly` → calendar month("2026-06"):   one send per month
pub fn period_key(frequency: &str, now: UtcDateTime) -> String {
    match frequency.to_ascii_lowercase().as_str() {
        "weekly" => {
            let (year, week) = now.iso_week();
            format!("{year}-W{week:02}")
        }
        "monthly" => format!("{}-{:02}", now.year(), now.month()),
        // daily (and any unrecognized cadence) → per-day.
        _ => now.to_date_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_schema_example() {
        let raw = r#"{
            "certificate": "cn=example.com, o=Example Organization, c=US",
            "valid_from": "2024-01-01T00:00:00Z",
            "valid_to": "2025-01-01T00:00:00Z",
            "notification_emails": ["john.willman.1@us.af.mil"],
            "notification_frequency": "weekly",
            "notification_time": "09:00:00Z",
            "notification_days": ["Monday", "Wednesday", "Friday"],
            "notification_subject": "Certificate Expiration Notification",
            "notification_body": "renew it",
            "notify_days_before_expiration": 90
        }"#;
        let m: NotifyMessage = serde_json::from_str(raw).unwrap();
        assert_eq!(m.notify_days_before_expiration, 90);
        assert_eq!(parse_time(&m.notification_time), DEFAULT_TIME_OF_DAY);
        assert_eq!(
            send_weekdays(&m.notification_days, &m.notification_frequency),
            vec![Weekday::Monday, Weekday::Wednesday, Weekday::Friday]
        );
        assert!(!m.tombstone);
    }

    #[test]
    fn empty_days_derive_from_frequency() {
        assert_eq!(send_weekdays(&[], "daily").len(), 7);
        assert_eq!(send_weekdays(&[], "weekly"), vec![Weekday::Monday]);
        assert_eq!(send_weekdays(&[], "monthly"), vec![Weekday::Monday]);
    }

    #[test]
    fn period_key_distinguishes_cadence() {
        // 2026-06-29 (Mon) .. 2026-07-05 (Sun) is one ISO week.
        let mon: UtcDateTime = "2026-06-29T12:00:00Z".parse().unwrap();
        let thu: UtcDateTime = "2026-07-02T08:00:00Z".parse().unwrap();

        // daily → per-day; weekly → ISO week; monthly → calendar month.
        assert_eq!(period_key("daily", mon), "2026-06-29");
        assert_eq!(period_key("monthly", mon), "2026-06");

        // Two different calendar days in the same ISO week share a weekly key
        // (→ once/week) but get distinct daily keys (→ once/day).
        assert_eq!(period_key("weekly", mon), period_key("weekly", thu));
        assert_ne!(period_key("daily", mon), period_key("daily", thu));

        // Different days in the same month share a monthly key (→ once/month),
        // even across an ISO-week boundary.
        let early: UtcDateTime = "2026-06-05T08:00:00Z".parse().unwrap();
        assert_eq!(period_key("monthly", early), period_key("monthly", mon));
        assert_ne!(period_key("weekly", early), period_key("weekly", mon));
    }

    /// Literals recorded before the RUSTSEC-2026-0543 library change:
    /// fix the code, never the literal.
    /// NIST 800-53: AU-8, SA-11 - old and new services read each other's
    /// messages during a rolling upgrade.
    #[test]
    fn notify_message_json_is_unchanged() {
        let json = r#"{"certificate":"CN=a","valid_from":"2026-12-27T01:02:03.123450Z","valid_to":"9999-12-31T23:59:59Z","notification_emails":["a@example.mil"],"notification_frequency":"weekly","notification_time":"09:00:00Z","notification_days":["Monday"],"notification_subject":"s","notification_body":"b","notify_days_before_expiration":90,"tombstone":false}"#;
        let m: NotifyMessage = serde_json::from_str(json).unwrap();
        assert_eq!(serde_json::to_string(&m).unwrap(), json);
        assert_eq!(
            m.valid_from.to_rfc3339(),
            "2026-12-27T01:02:03.123450+00:00"
        );
    }

    /// (input, time of day) - recorded as above.
    #[test]
    fn parse_time_vectors() {
        for (input, time) in [
            ("09:00:00Z", "09:00:00"),
            ("23:59:59", "23:59:59"),
            ("00:00:00Z", "00:00:00"),
            (" 17:30Z ", "17:30:00"),
            ("7:5", "07:05:00"),
            ("7:5:9", "07:05:09"),
            ("7: 5: 9", "07:05:09"),
            // Unparseable: the 09:00 default.
            ("", "09:00:00"),
            ("17", "09:00:00"),
            ("24:00:00", "09:00:00"),
            ("12:60", "09:00:00"),
            ("12:30:61", "09:00:00"),
            ("12:30:15.5", "09:00:00"),
            ("12:30:15 ", "12:30:15"),
            ("12 :30", "09:00:00"),
            ("123:30", "09:00:00"),
            ("12:345", "09:00:00"),
            ("+7:05", "09:00:00"),
            ("5pm", "09:00:00"),
        ] {
            assert_eq!(parse_time(input).to_string(), time, "{input:?}");
        }
    }

    /// Recorded as above.
    #[test]
    fn parse_weekday_vectors() {
        for (input, day) in [
            ("Monday", Some(Weekday::Monday)),
            ("tue", Some(Weekday::Tuesday)),
            ("WEDNESDAY", Some(Weekday::Wednesday)),
            (" Thu ", Some(Weekday::Thursday)),
            ("Friday", Some(Weekday::Friday)),
            ("saturday", Some(Weekday::Saturday)),
            ("SUN", Some(Weekday::Sunday)),
            ("Tues", None),
            ("Mo", None),
            ("Mondays", None),
            ("1", None),
            ("", None),
        ] {
            assert_eq!(parse_weekday(input), day, "{input:?}");
        }
    }

    /// Dedup keys are stored: a changed key re-sends or suppresses a notice.
    /// Recorded as above.
    #[test]
    fn period_key_vectors() {
        for (now, daily, weekly, monthly) in [
            (
                "2026-06-30T23:59:59.999Z",
                "2026-06-30",
                "2026-W27",
                "2026-06",
            ),
            ("2026-12-31T00:00:00Z", "2026-12-31", "2026-W53", "2026-12"),
            // ISO week-year differs from the calendar year.
            ("2027-01-01T00:00:00Z", "2027-01-01", "2026-W53", "2027-01"),
            ("2027-01-04T00:00:00Z", "2027-01-04", "2027-W01", "2027-01"),
            ("2024-12-30T12:00:00Z", "2024-12-30", "2025-W01", "2024-12"),
        ] {
            let now = now.parse().unwrap();
            assert_eq!(period_key("daily", now), daily);
            assert_eq!(period_key("weekly", now), weekly);
            assert_eq!(period_key("monthly", now), monthly);
        }
    }
}
