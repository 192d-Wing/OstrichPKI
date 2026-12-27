//! Timestamp byte contract for this crate.
//!
//! The expected values are literals recorded before the timestamp library was
//! replaced (RUSTSEC-2026-0543). If one fails, fix the code, never the literal.
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: AU-8, SC-17, SA-11
//! - NIAP PP-CA: FPT_STM.1

use crate::approval::ApprovalRequest;
use crate::issuance::IssuedCertificate;
use crate::rest::{ApprovalDecisionInfo, ApprovalRequestInfo, ApprovalRequestResponse};
use crate::revocation::GeneratedCrl;
use ostrich_db::models::{ApprovalDecisionRecord, ApprovalRequestRecord};

/// Parse, then re-serialize: must reproduce the literal byte for byte.
fn assert_json_round_trip<T: serde::Serialize + serde::de::DeserializeOwned>(json: &str) {
    let value: T = serde_json::from_str(json).expect(json);
    assert_eq!(serde_json::to_string(&value).unwrap(), json);
}

const APPROVAL: &str = r#"{"id":"00000000-0000-0000-0000-000000000001","request_type":"issuance","csr_id":null,"certificate_id":null,"requestor_id":"00000000-0000-0000-0000-000000000002","requestor_username":"u","requestor_roles":[],"status":"pending","request_details":{},"created_at":"2026-12-27T01:02:03.120Z","expires_at":"2027-01-03T01:02:03Z","approved_at":null,"completed_at":"2026-12-28T00:00:00.000001Z","decisions":[{"id":"00000000-0000-0000-0000-000000000003","request_id":"00000000-0000-0000-0000-000000000001","approver_id":"00000000-0000-0000-0000-000000000004","approver_username":"a","approver_roles":[],"decision":"approved","reason":null,"justification":null,"decided_at":"2026-12-27T01:02:03.123456789Z","metadata":null}],"metadata":null}"#;

#[test]
fn service_json() {
    assert_json_round_trip::<ApprovalRequest>(APPROVAL);
    assert_json_round_trip::<IssuedCertificate>(
        r#"{"certificate_id":"00000000-0000-0000-0000-000000000001","serial_number":[1],"der_encoded":[48],"pem_encoded":"","not_before":"2026-12-27T01:02:03.500Z","not_after":"9999-12-31T23:59:59Z"}"#,
    );
    assert_json_round_trip::<GeneratedCrl>(
        r#"{"crl_number":1,"this_update":"2026-12-27T01:02:03Z","next_update":"2026-12-28T01:02:03.123450Z","revoked_count":0,"der_encoded":[48],"pem_encoded":""}"#,
    );
}

/// REST DTOs carry `to_rfc3339` strings (`+00:00`, not `Z`).
#[test]
fn rest_dto_json() {
    let request: ApprovalRequest = serde_json::from_str(APPROVAL).unwrap();
    assert_eq!(
        serde_json::to_string(&ApprovalRequestResponse::from(request)).unwrap(),
        r#"{"id":"00000000-0000-0000-0000-000000000001","request_type":"issuance","requestor_username":"u","status":"pending","created_at":"2026-12-27T01:02:03.120+00:00","expires_at":"2027-01-03T01:02:03+00:00"}"#
    );
    let record: ApprovalRequestRecord = serde_json::from_str(
        r#"{"id":"00000000-0000-0000-0000-000000000001","request_type":"issuance","csr_id":null,"certificate_id":null,"requestor_id":"00000000-0000-0000-0000-000000000002","requestor_username":"u","requestor_roles":[],"status":"pending","request_details":{},"created_at":"2026-12-27T01:02:03.123450Z","expires_at":"2027-01-03T01:02:03.500Z","approved_at":null,"completed_at":null,"metadata":null}"#,
    )
    .unwrap();
    assert_eq!(
        serde_json::to_string(&ApprovalRequestInfo::from(record)).unwrap(),
        r#"{"id":"00000000-0000-0000-0000-000000000001","request_type":"issuance","requestor_username":"u","status":"pending","created_at":"2026-12-27T01:02:03.123450+00:00","expires_at":"2027-01-03T01:02:03.500+00:00"}"#
    );
    let record: ApprovalDecisionRecord = serde_json::from_str(
        r#"{"id":"00000000-0000-0000-0000-000000000001","request_id":"00000000-0000-0000-0000-000000000002","approver_id":"00000000-0000-0000-0000-000000000003","approver_username":"a","approver_roles":[],"decision":"approved","reason":null,"justification":null,"decided_at":"2026-12-27T01:02:03Z","metadata":null}"#,
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(ApprovalDecisionInfo::from(record)).unwrap()["decided_at"],
        "2026-12-27T01:02:03+00:00"
    );
}

/// The error text is returned to callers and logged.
#[test]
fn approval_expired_error_text() {
    let e = crate::Error::ApprovalRequestExpired {
        expired_at: "2026-12-27T01:02:03.120Z".parse().unwrap(),
    };
    assert_eq!(
        e.to_string(),
        "Approval request expired at 2026-12-27 01:02:03.120 UTC"
    );
}
