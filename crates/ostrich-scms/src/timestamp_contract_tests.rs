//! Timestamp byte contract for this crate.
//!
//! The expected values are literals recorded before the timestamp library was
//! replaced (RUSTSEC-2026-0543). If one fails, fix the code, never the literal.
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: AU-3, AU-8, SA-11
//! - NIAP PP-CA: FPT_STM.1

use crate::TokenEvent;

/// Parse, then re-serialize: must reproduce the literal byte for byte.
fn assert_json_round_trip<T: serde::Serialize + serde::de::DeserializeOwned>(json: &str) {
    let value: T = serde_json::from_str(json).expect(json);
    assert_eq!(serde_json::to_string(&value).unwrap(), json);
}

#[test]
fn token_json() {
    assert_json_round_trip::<TokenEvent>(
        r#"{"id":"00000000-0000-0000-0000-000000000001","token_id":"00000000-0000-0000-0000-000000000002","event_type":"init","actor":"u","details":null,"occurred_at":"2026-12-27T01:02:03.120Z"}"#,
    );
    let mut token = crate::Token::new("s".to_string(), uuid::Uuid::nil(), "l".to_string());
    token.expires_at = Some("2026-12-27T01:02:03.123450Z".parse().unwrap());
    let json = serde_json::to_value(&token).unwrap();
    assert_eq!(json["expires_at"], "2026-12-27T01:02:03.123450Z");
}
