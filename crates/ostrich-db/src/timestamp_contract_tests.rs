//! Timestamp byte contract for this crate.
//!
//! The expected values are literals recorded before the timestamp library was
//! replaced (RUSTSEC-2026-0543). If one fails, fix the code, never the literal.
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: AU-8, SA-11 (REST / rolling-upgrade JSON unchanged)
//! - NIAP PP-CA: FPT_STM.1

use crate::models::{
    ApprovalRequestRecord, AuditEvent, BulkEnrollmentJobRecord, Certificate, Crl, NamespaceRecord,
    SystemConfigRecord,
};

/// Parse, then re-serialize: must reproduce the literal byte for byte.
fn assert_json_round_trip<T: serde::Serialize + serde::de::DeserializeOwned>(json: &str) {
    let value: T = serde_json::from_str(json).expect(json);
    assert_eq!(serde_json::to_string(&value).unwrap(), json);
}

#[test]
fn json_payloads() {
    assert_json_round_trip::<Certificate>(
        r#"{"id":"00000000-0000-0000-0000-000000000001","ca_id":"00000000-0000-0000-0000-000000000002","serial_number":[1,2],"subject_dn":"CN=a","issuer_dn":"CN=ca","not_before":"2026-12-27T01:02:03Z","not_after":"9999-12-31T23:59:59Z","der_encoded":[48],"pem_encoded":"","revoked":true,"revocation_time":"2026-12-28T01:02:03.500Z","revocation_reason":1,"issuer_service":null,"requestor":null,"profile_name":null,"metadata":null,"request_id":null,"created_at":"2026-12-27T01:02:03.123456Z","updated_at":"2026-12-27T01:02:03.123450Z"}"#,
    );
    assert_json_round_trip::<Crl>(
        r#"{"id":"00000000-0000-0000-0000-000000000001","ca_id":"00000000-0000-0000-0000-000000000002","crl_number":7,"this_update":"2049-12-31T23:59:59Z","next_update":"2050-01-01T00:00:00Z","der_encoded":[48],"pem_encoded":"","is_delta":false,"base_crl_number":null,"created_at":"2026-12-27T01:02:03.100Z"}"#,
    );
    assert_json_round_trip::<AuditEvent>(
        r#"{"id":"00000000-0000-0000-0000-000000000001","event_type":"system","actor":"a","target":"t","action":"x","outcome":"success","details":null,"ip_address":null,"user_agent":null,"session_id":null,"previous_hash":null,"event_hash":[1],"timestamp":"2026-12-27T01:02:03.000001Z","signature":null,"signing_key_id":null}"#,
    );
    assert_json_round_trip::<SystemConfigRecord>(
        r#"{"key":"k","value":"v","description":null,"updated_by":"u","updated_at":"2026-12-27T01:02:03.120Z"}"#,
    );
    assert_json_round_trip::<NamespaceRecord>(
        r#"{"id":"00000000-0000-0000-0000-000000000001","pattern":"*.example","allow":true,"description":null,"created_by":"u","created_at":"2026-12-27T01:02:03Z"}"#,
    );
    assert_json_round_trip::<ApprovalRequestRecord>(
        r#"{"id":"00000000-0000-0000-0000-000000000001","request_type":"issuance","csr_id":null,"certificate_id":null,"requestor_id":"00000000-0000-0000-0000-000000000002","requestor_username":"u","requestor_roles":[],"status":"pending","request_details":{},"created_at":"2026-12-27T01:02:03.123456Z","expires_at":"2027-01-03T01:02:03.123456Z","approved_at":"2026-12-28T00:00:00Z","completed_at":null,"metadata":null}"#,
    );
    assert_json_round_trip::<BulkEnrollmentJobRecord>(
        r#"{"id":"00000000-0000-0000-0000-000000000001","bulk_identifier":"b","submitter_id":"00000000-0000-0000-0000-000000000002","submitter_username":"u","profile_name":"p","status":"completed","total_count":1,"succeeded_count":1,"failed_count":0,"created_at":"2026-12-27T01:02:03.500Z","completed_at":"2026-12-27T01:02:04Z"}"#,
    );
}
