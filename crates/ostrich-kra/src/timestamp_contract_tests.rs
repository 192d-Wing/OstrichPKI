//! Timestamp byte contract for this crate.
//!
//! The expected values are literals recorded before the timestamp library was
//! replaced (RUSTSEC-2026-0543). If one fails, fix the code, never the literal.
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: AU-8, SC-12, SA-11

use crate::RecoveryShare;
use crate::recovery::RecoverySession;

/// Parse, then re-serialize: must reproduce the literal byte for byte.
fn assert_json_round_trip<T: serde::Serialize + serde::de::DeserializeOwned>(json: &str) {
    let value: T = serde_json::from_str(json).expect(json);
    assert_eq!(serde_json::to_string(&value).unwrap(), json);
}

#[test]
fn recovery_json() {
    assert_json_round_trip::<RecoveryShare>(
        r#"{"index":1,"value":[1],"agent_id":"00000000-0000-0000-0000-000000000001","submitted_at":"2026-12-27T01:02:03.120Z"}"#,
    );
    assert_json_round_trip::<RecoverySession>(
        r#"{"id":"00000000-0000-0000-0000-000000000001","escrow_id":"00000000-0000-0000-0000-000000000002","status":"Pending","threshold":2,"shares_collected":0,"requestor":"u","justification":"j","approved_by":null,"created_at":"2026-12-27T01:02:03.123456Z","completed_at":"2026-12-28T00:00:00Z"}"#,
    );
}
