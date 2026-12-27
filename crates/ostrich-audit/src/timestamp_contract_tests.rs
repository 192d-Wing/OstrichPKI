//! Timestamp byte contract for this crate.
//!
//! The expected values are literals recorded before the timestamp library was
//! replaced (RUSTSEC-2026-0543). If one fails, fix the code, never the literal.
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: AU-9(3), AU-10 (records written before the change must still
//!   verify), AU-3, AU-8, SA-11
//! - NIAP PP-CA: FAU_STG.4, FPT_STM.1

use crate::{AuditEvent, AuditSink, EventOutcome, EventType, MemoryAuditSink};
use uuid::Uuid;

fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn event(id: u128, timestamp: &str) -> AuditEvent {
    AuditEvent {
        id: Uuid::from_u128(id),
        event_type: EventType::CertificateIssuance,
        actor: "ca-admin".to_string(),
        target: "cert:01".to_string(),
        action: "issue".to_string(),
        outcome: EventOutcome::Success,
        details: Some(serde_json::json!({"profile": "tls", "serial": 1})),
        ip_address: Some("192.0.2.1".to_string()),
        user_agent: Some("curl/8".to_string()),
        session_id: Some("sess-1".to_string()),
        previous_hash: None,
        event_hash: Vec::new(),
        timestamp: timestamp.parse().expect(timestamp),
        signature: None,
        signing_key_id: None,
    }
}

/// Digests also computed independently of Rust (SHA-256 over the field bytes
/// with the timestamp spelled as `to_rfc3339` prints it).
#[test]
fn event_hash_vectors() {
    for (timestamp, digest) in [
        (
            "2026-12-27T01:02:03Z",
            "800155c347fe575bcc65978e93d957466cd08a6499513a0971b627f8fdabd9c0",
        ),
        (
            "2026-12-27T01:02:03.120Z",
            "87e6061b7fdd73f1852d4993d6795928887def09926085c3a3a80fb5d704373a",
        ),
        (
            "2026-12-27T01:02:03.123456Z",
            "a55de663487c6dc0b872725b0bc168354889afb99af97da3dab9e7759f1691e8",
        ),
        (
            "2026-12-27T01:02:03.123450Z",
            "491cc53fef16354e05a1f4c0b0a605737e8a735f2cd899ee66c47973821a3af3",
        ),
        (
            "2026-12-27T01:02:03.123456780Z",
            "87198fede45fd6f826e493568d409a0c5ad14c1a0cf6e5e38efa7e8fdbb08323",
        ),
        (
            "9999-12-31T23:59:59Z",
            "4d37172369f5f67db8f0e2fa50cefd222cd8c24132d8de0d4f6425f3b3eb2912",
        ),
    ] {
        assert_eq!(
            hex(event(1, timestamp).compute_hash()),
            digest,
            "{timestamp}"
        );
    }
}

/// Sink path: truncation to microseconds, the +1 µs bump behind a later chain
/// head, the `occurred_at` text, and the link between the two hashes.
#[tokio::test]
async fn two_event_chain_vectors() {
    let sink = MemoryAuditSink::new();
    let mut first = event(1, "2026-12-27T01:02:03.500000999Z");
    sink.record(&mut first).await.unwrap();
    assert_eq!(
        first.timestamp.to_rfc3339(),
        "2026-12-27T01:02:03.500+00:00"
    );
    assert_eq!(
        hex(&first.event_hash),
        "b0c55cfebe0c53f061d2830cf9b58d671b8aafd0ae4e1615e2412f366f4a2d02"
    );

    let mut second = event(2, "2026-12-27T01:02:03.120Z");
    sink.record(&mut second).await.unwrap();
    assert_eq!(
        second.timestamp.to_rfc3339(),
        "2026-12-27T01:02:03.500001+00:00"
    );
    assert_eq!(
        second.details.as_ref().unwrap()["occurred_at"],
        "2026-12-27T01:02:03.120000Z"
    );
    assert_eq!(second.previous_hash, Some(first.event_hash));
    assert_eq!(
        hex(&second.event_hash),
        "7fc650d7384c22a614cbd3aa0bae66d5d57ab9b9c02b31fb52c6c728e6e1c9b0"
    );
    assert!(sink.verify_integrity().await.unwrap());
}

/// `occurred_at` always has six digits, also for a whole second.
#[tokio::test]
async fn occurred_at_text() {
    for (original, text) in [
        ("2026-12-27T01:02:03Z", "2026-12-27T01:02:03.000000Z"),
        ("2026-12-27T01:02:03.000007Z", "2026-12-27T01:02:03.000007Z"),
        (
            "2026-12-27T01:02:03.123456789Z",
            "2026-12-27T01:02:03.123456Z",
        ),
    ] {
        let sink = MemoryAuditSink::new();
        sink.record(&mut event(1, "2026-12-27T02:00:00Z"))
            .await
            .unwrap();
        let mut late = event(2, original);
        sink.record(&mut late).await.unwrap();
        assert_eq!(late.details.unwrap()["occurred_at"], text);
        assert_eq!(
            late.timestamp.to_rfc3339(),
            "2026-12-27T02:00:00.000001+00:00"
        );
    }
}

#[test]
fn json_payload() {
    let e = event(1, "2026-12-27T01:02:03.120Z");
    assert_eq!(
        serde_json::to_string(&e).unwrap(),
        r#"{"id":"00000000-0000-0000-0000-000000000001","event_type":"certificate_issuance","actor":"ca-admin","target":"cert:01","action":"issue","outcome":"success","details":{"profile":"tls","serial":1},"ip_address":"192.0.2.1","user_agent":"curl/8","session_id":"sess-1","previous_hash":null,"event_hash":[],"timestamp":"2026-12-27T01:02:03.120Z","signature":null,"signing_key_id":null}"#
    );
}
