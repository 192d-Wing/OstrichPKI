//! Timestamp text and arithmetic contract.
//!
//! The expected values are literals recorded before the timestamp library was
//! replaced (RUSTSEC-2026-0543). They are the wire, storage and
//! audit-hash contract: if one fails, fix the code, never the literal.
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: AU-8 (Time Stamps), AU-9(3) (audit hash chain input),
//!   SI-10 (which timestamps are accepted), SA-11
//! - NIAP PP-CA: FPT_STM.1, FAU_STG.4
//! - RFC 3339 §5.6; RFC 5280 §4.1.2.5

use crate::Session;
use crate::auth::user::{AuthenticatedUser, UserAccount};
use crate::types::Validity;
use crate::util::time::{format_rfc3339, parse_rfc3339};
use crate::util::trusted_time::{
    TimeError, TimeSourceConfig, TimeSourceType, TrustedTimestamp, validity_period_from,
};

/// Deserialize a `Validity` whose `not_before` is `s` (the serde reader).
fn from_json(s: &str) -> Option<Validity> {
    serde_json::from_value(serde_json::json!({
        "not_before": s,
        "not_after": "9999-12-31T23:59:59Z",
    }))
    .ok()
}

/// (input, `to_rfc3339`, serde JSON, `Display`, `Debug`)
const FORMATS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "2026-12-27T01:02:03Z",
        "2026-12-27T01:02:03+00:00",
        "2026-12-27T01:02:03Z",
        "2026-12-27 01:02:03 UTC",
        "2026-12-27T01:02:03Z",
    ),
    (
        "2026-12-27T01:02:03.5Z",
        "2026-12-27T01:02:03.500+00:00",
        "2026-12-27T01:02:03.500Z",
        "2026-12-27 01:02:03.500 UTC",
        "2026-12-27T01:02:03.500Z",
    ),
    (
        "2026-12-27T01:02:03.120Z",
        "2026-12-27T01:02:03.120+00:00",
        "2026-12-27T01:02:03.120Z",
        "2026-12-27 01:02:03.120 UTC",
        "2026-12-27T01:02:03.120Z",
    ),
    (
        "2026-12-27T01:02:03.123450Z",
        "2026-12-27T01:02:03.123450+00:00",
        "2026-12-27T01:02:03.123450Z",
        "2026-12-27 01:02:03.123450 UTC",
        "2026-12-27T01:02:03.123450Z",
    ),
    (
        "2026-12-27T01:02:03.000001Z",
        "2026-12-27T01:02:03.000001+00:00",
        "2026-12-27T01:02:03.000001Z",
        "2026-12-27 01:02:03.000001 UTC",
        "2026-12-27T01:02:03.000001Z",
    ),
    (
        "2026-12-27T01:02:03.123456780Z",
        "2026-12-27T01:02:03.123456780+00:00",
        "2026-12-27T01:02:03.123456780Z",
        "2026-12-27 01:02:03.123456780 UTC",
        "2026-12-27T01:02:03.123456780Z",
    ),
    // RFC 5280 §4.1.2.5 "no well-defined expiration date".
    (
        "9999-12-31T23:59:59Z",
        "9999-12-31T23:59:59+00:00",
        "9999-12-31T23:59:59Z",
        "9999-12-31 23:59:59 UTC",
        "9999-12-31T23:59:59Z",
    ),
    (
        "9999-12-31T23:59:59.999999999Z",
        "9999-12-31T23:59:59.999999999+00:00",
        "9999-12-31T23:59:59.999999999Z",
        "9999-12-31 23:59:59.999999999 UTC",
        "9999-12-31T23:59:59.999999999Z",
    ),
    (
        "1969-12-31T23:59:59.750Z",
        "1969-12-31T23:59:59.750+00:00",
        "1969-12-31T23:59:59.750Z",
        "1969-12-31 23:59:59.750 UTC",
        "1969-12-31T23:59:59.750Z",
    ),
    (
        "0001-01-01T00:00:00Z",
        "0001-01-01T00:00:00+00:00",
        "0001-01-01T00:00:00Z",
        "0001-01-01 00:00:00 UTC",
        "0001-01-01T00:00:00Z",
    ),
];

#[test]
fn output_formats() {
    for (input, rfc3339, json, display, debug) in FORMATS {
        let v = from_json(input).expect(input);
        assert_eq!(format_rfc3339(&v.not_before), *rfc3339);
        assert_eq!(v.not_before.to_rfc3339(), *rfc3339);
        assert_eq!(
            serde_json::to_string(&v).unwrap(),
            format!(r#"{{"not_before":"{json}","not_after":"9999-12-31T23:59:59Z"}}"#)
        );
        assert_eq!(v.not_before.to_string(), *display);
        assert_eq!(format!("{:?}", v.not_before), *debug);
    }
}

/// (input, accepted by the strict RFC 3339 parser, accepted by serde / FromStr)
const PARSING: &[(&str, Option<&str>, Option<&str>)] = &[
    (
        "2026-06-10T12:34:56Z",
        Some("2026-06-10T12:34:56+00:00"),
        Some("2026-06-10T12:34:56+00:00"),
    ),
    (
        "2026-06-10T12:34:56+00:00",
        Some("2026-06-10T12:34:56+00:00"),
        Some("2026-06-10T12:34:56+00:00"),
    ),
    (
        "2026-06-10T12:34:56-00:00",
        Some("2026-06-10T12:34:56+00:00"),
        Some("2026-06-10T12:34:56+00:00"),
    ),
    (
        "2026-06-10T00:34:56.25+05:30",
        Some("2026-06-09T19:04:56.250+00:00"),
        Some("2026-06-09T19:04:56.250+00:00"),
    ),
    (
        "2026-12-31T20:00:00-08:00",
        Some("2027-01-01T04:00:00+00:00"),
        Some("2027-01-01T04:00:00+00:00"),
    ),
    (
        "2026-06-10T12:34:56+23:59",
        Some("2026-06-09T12:35:56+00:00"),
        Some("2026-06-09T12:35:56+00:00"),
    ),
    // Digits past the ninth are dropped, not rounded.
    (
        "2026-06-10T12:34:56.1234567899Z",
        Some("2026-06-10T12:34:56.123456789+00:00"),
        Some("2026-06-10T12:34:56.123456789+00:00"),
    ),
    (
        "2026-06-10t12:34:56z",
        Some("2026-06-10T12:34:56+00:00"),
        Some("2026-06-10T12:34:56+00:00"),
    ),
    (
        "2026-06-10 12:34:56Z",
        Some("2026-06-10T12:34:56+00:00"),
        Some("2026-06-10T12:34:56+00:00"),
    ),
    // U+2212 MINUS SIGN offset.
    (
        "2026-06-10T12:34:56\u{2212}01:00",
        Some("2026-06-10T13:34:56+00:00"),
        Some("2026-06-10T13:34:56+00:00"),
    ),
    (
        "2024-02-29T00:00:00Z",
        Some("2024-02-29T00:00:00+00:00"),
        Some("2024-02-29T00:00:00+00:00"),
    ),
    (
        "0000-02-29T00:00:00Z",
        Some("0000-02-29T00:00:00+00:00"),
        Some("0000-02-29T00:00:00+00:00"),
    ),
    // Lenient forms: serde / FromStr only (ACME notBefore uses FromStr).
    (
        "2026-06-10 12:34:56 UTC",
        None,
        Some("2026-06-10T12:34:56+00:00"),
    ),
    (
        "2026-06-10T12:34:56 utc",
        None,
        Some("2026-06-10T12:34:56+00:00"),
    ),
    (
        "2026-06-10T12:34:56+0530",
        None,
        Some("2026-06-10T07:04:56+00:00"),
    ),
    (
        "2026-06-10T12:34:56 +05:30",
        None,
        Some("2026-06-10T07:04:56+00:00"),
    ),
    (
        "2026-06-10T12:34:56+05 30",
        None,
        Some("2026-06-10T07:04:56+00:00"),
    ),
    ("2026-6-1T2:3:4Z", None, Some("2026-06-01T02:03:04+00:00")),
    (
        " 2026 - 06 - 10T 12 : 34 : 56 Z ",
        None,
        Some("2026-06-10T12:34:56+00:00"),
    ),
    (
        "+2026-06-10T12:34:56Z",
        None,
        Some("2026-06-10T12:34:56+00:00"),
    ),
    (
        "26-06-10T12:34:56Z",
        None,
        Some("0026-06-10T12:34:56+00:00"),
    ),
    (
        "-0001-06-10T12:34:56Z",
        None,
        Some("-0001-06-10T12:34:56+00:00"),
    ),
    // Rejected by both.
    ("", None, None),
    ("2026-06-10", None, None),
    ("2026-06-10T12:34:56", None, None),
    ("2026-06-10T12:34Z", None, None),
    ("2026-06-10T12:34:56+05", None, None),
    ("2026-06-10T12:34:56+5:30", None, None),
    ("2026-06-10T12:34:56+05:60", None, None),
    ("2026-06-10T12:34:56+24:00", None, None),
    ("2026-06-10T12:34:56.Z", None, None),
    ("2026-06-10T12:34:56,5Z", None, None),
    ("2026-06-10T12:34:56ZZ", None, None),
    ("2026-06-10T12:34:56Z[UTC]", None, None),
    ("2026-06-10T12:34:56+00:00[UTC]", None, None),
    ("2026-02-29T00:00:00Z", None, None),
    ("2026-13-01T00:00:00Z", None, None),
    ("2026-00-01T00:00:00Z", None, None),
    ("2026-06-31T00:00:00Z", None, None),
    ("2026-06-10T24:00:00Z", None, None),
    ("2026-06-10T12:60:00Z", None, None),
    ("2026-06-10T12:34:61Z", None, None),
    ("20260610T123456Z", None, None),
    ("2026-W24-3T12:34:56Z", None, None),
    ("2026-06-10_12:34:56Z", None, None),
    ("2026-06-10T12:34:56 GMT", None, None),
    ("1781094896", None, None),
    ("not a date", None, None),
    ("2026-06-10T12:34:5\u{e9}Z", None, None),
];

#[test]
fn accepted_and_rejected_inputs() {
    for (input, strict, lenient) in PARSING {
        assert_eq!(
            parse_rfc3339(input).ok().map(|t| t.to_rfc3339()).as_deref(),
            *strict,
            "strict parse of {input:?}"
        );
        assert_eq!(
            from_json(input)
                .map(|v| v.not_before.to_rfc3339())
                .as_deref(),
            *lenient,
            "lenient parse of {input:?}"
        );
    }
}

#[test]
fn unix_seconds_round_toward_negative_infinity() {
    for (input, secs) in [
        ("1970-01-01T00:00:00Z", 0),
        ("2026-06-10T12:34:56.999999Z", 1_781_094_896),
        ("9999-12-31T23:59:59Z", 253_402_300_799),
        ("1969-12-31T23:59:59.750Z", -1),
        ("0001-01-01T00:00:00Z", -62_135_596_800),
    ] {
        let t = from_json(input).expect(input).not_before;
        assert_eq!(t.timestamp(), secs, "{input}");
    }
}

/// Days are 86,400 s; leap days are counted, and the fraction is kept.
#[test]
fn day_arithmetic() {
    for (start, days, end) in [
        ("2024-02-28T12:00:00Z", 1, "2024-02-29T12:00:00+00:00"),
        (
            "2024-01-31T00:00:00.123456Z",
            365,
            "2025-01-30T00:00:00.123456+00:00",
        ),
        (
            "2026-12-27T23:59:59.999999999Z",
            3650,
            "2036-12-24T23:59:59.999999999+00:00",
        ),
        ("2049-12-31T23:59:59Z", 1, "2050-01-01T23:59:59+00:00"),
        ("9999-12-30T23:59:59Z", 1, "9999-12-31T23:59:59+00:00"),
        ("2026-12-27T00:00:00Z", 0, "2026-12-27T00:00:00+00:00"),
    ] {
        let start = from_json(start).unwrap().not_before;
        let (not_before, not_after) = validity_period_from(start, days);
        assert_eq!(not_before, start);
        assert_eq!(not_after.to_rfc3339(), end);
        let elapsed = not_after - not_before;
        assert_eq!(elapsed.num_days(), i64::from(days));
        assert_eq!(elapsed.num_seconds(), i64::from(days) * 86_400);
    }
}

/// Partial units truncate toward zero in both directions.
#[test]
fn elapsed_units_truncate_toward_zero() {
    let a = from_json("2026-06-10T00:00:00Z").unwrap().not_before;
    let b = from_json("2026-06-11T23:59:59.999Z").unwrap().not_before;
    assert_eq!(((b - a).num_days(), (b - a).num_seconds()), (1, 172_799));
    assert_eq!(((a - b).num_days(), (a - b).num_seconds()), (-1, -172_799));
}

#[test]
fn error_text_uses_display_format() {
    let at = |s: &str| from_json(s).unwrap().not_before;
    let e = TimeError::ClockSkewExceeded {
        expected: at("2026-06-10T12:34:56.120Z"),
        actual: at("2026-06-10T12:30:00Z"),
        skew_seconds: 296,
    };
    assert_eq!(
        e.to_string(),
        "Clock skew exceeded: expected 2026-06-10 12:34:56.120 UTC, \
         actual 2026-06-10 12:30:00 UTC, skew 296s"
    );
    let e = TimeError::TimeWentBackward {
        current: at("2026-06-10T12:30:00Z"),
        last_known: at("1970-01-01T00:00:00Z"),
    };
    assert_eq!(
        e.to_string(),
        "Time went backward: current 2026-06-10 12:30:00 UTC, \
         last known 1970-01-01 00:00:00 UTC"
    );
}

/// Parse, then re-serialize: must reproduce the literal byte for byte.
fn assert_json_round_trip<T: serde::Serialize + serde::de::DeserializeOwned>(json: &str) {
    let value: T = serde_json::from_str(json).expect(json);
    assert_eq!(serde_json::to_string(&value).unwrap(), json);
}

#[test]
fn json_payloads() {
    assert_json_round_trip::<Session>(
        r#"{"id":"00000000-0000-0000-0000-000000000001","token":"t","user_id":"alice","status":"Active","ip_address":"192.0.2.1","user_agent":null,"created_at":"2026-12-27T01:02:03.123456789Z","last_activity":"2026-12-27T01:02:03.120Z","expires_at":"2026-12-27T09:02:03Z","metadata":null}"#,
    );
    assert_json_round_trip::<TrustedTimestamp>(
        r#"{"timestamp":"2026-12-27T01:02:03.123450Z","is_trusted":true,"source":"System","accuracy_ms":null,"untrusted_reason":null}"#,
    );
    assert_json_round_trip::<TimeSourceConfig>(
        r#"{"source_type":"Ntp","ntp_servers":["ntp.example"],"max_skew_seconds":60,"allow_system_fallback":false,"check_interval_seconds":300,"last_sync":"2026-12-27T01:02:03Z"}"#,
    );
    let user: AuthenticatedUser = serde_json::from_str(
        r#"{"id":"00000000-0000-0000-0000-000000000001","username":"alice","display_name":null,"email":null,"roles":[],"auth_method":"Password","authenticated_at":"2026-12-27T01:02:03.500Z","session_token":null,"certificate_subject":null,"source_ip":null}"#,
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(&user).unwrap()["authenticated_at"],
        "2026-12-27T01:02:03.500Z"
    );
    let mut account = UserAccount::new("alice", vec![]);
    account.locked_until = Some(from_json("2026-12-27T01:02:03.000001Z").unwrap().not_before);
    let json = serde_json::to_value(&account).unwrap();
    assert_eq!(json["locked_until"], "2026-12-27T01:02:03.000001Z");
    assert_eq!(json["last_login_at"], serde_json::Value::Null);

    let trusted =
        TrustedTimestamp::from_datetime(account.locked_until.unwrap(), TimeSourceType::Ntp);
    assert_eq!(trusted.to_rfc3339(), "2026-12-27T01:02:03.000001+00:00");
    assert_eq!(trusted.unix_timestamp(), 1_798_333_323);
}
