//! Timestamp byte contract for this crate.
//!
//! The expected values are literals recorded before the timestamp library was
//! replaced (RUSTSEC-2026-0543). If one fails, fix the code, never the literal.
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: AU-8, SA-11
//! - RFC 8555 §7.1.3, §7.1.4, §8 (`expires`, `notBefore`, `notAfter`,
//!   `validated` are RFC 3339 dates read by third-party clients)

use crate::{Authorization, Order};

/// Parse, then re-serialize: must reproduce the literal byte for byte.
fn assert_json_round_trip<T: serde::Serialize + serde::de::DeserializeOwned>(json: &str) {
    let value: T = serde_json::from_str(json).expect(json);
    assert_eq!(serde_json::to_string(&value).unwrap(), json);
}

#[test]
fn order_and_authorization_json() {
    assert_json_round_trip::<Order>(
        r#"{"status":"pending","expires":"2027-01-03T01:02:03.123456Z","identifiers":[{"type":"dns","value":"a.example"}],"notBefore":"2026-12-27T01:02:03Z","notAfter":"9999-12-31T23:59:59Z","authorizations":["https://acme/authz/1"],"finalize":"https://acme/order/1/finalize"}"#,
    );
    assert_json_round_trip::<Authorization>(
        r#"{"status":"valid","expires":"2027-01-03T01:02:03.120Z","identifier":{"type":"dns","value":"a.example"},"challenges":[{"type":"http-01","status":"valid","url":"https://acme/chall/1","token":"t","validated":"2026-12-27T01:02:03.500Z"}]}"#,
    );
}

/// Fields skipped by serde come back as the Unix epoch.
#[test]
fn skipped_timestamps_default_to_the_epoch() {
    let order: Order = serde_json::from_str(
        r#"{"status":"pending","identifiers":[],"authorizations":[],"finalize":""}"#,
    )
    .unwrap();
    assert_eq!(order.created_at.to_rfc3339(), "1970-01-01T00:00:00+00:00");
    assert_eq!(order.updated_at.timestamp(), 0);
    assert!(order.expires.is_none());
}
