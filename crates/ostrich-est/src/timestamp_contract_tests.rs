//! Timestamp byte contract for this crate.
//!
//! The expected values are literals recorded before the timestamp library was
//! replaced (RUSTSEC-2026-0543). If one fails, fix the code, never the literal.
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: AU-8, IA-5(2), SI-10, SA-11
//! - RFC 7030 §3.3.2, RFC 5280 §4.1.2.5 (client certificate dates)

use crate::Enrollment;

/// Parse, then re-serialize: must reproduce the literal byte for byte.
fn assert_json_round_trip<T: serde::Serialize + serde::de::DeserializeOwned>(json: &str) {
    let value: T = serde_json::from_str(json).expect(json);
    assert_eq!(serde_json::to_string(&value).unwrap(), json);
}

#[test]
fn enrollment_json() {
    assert_json_round_trip::<Enrollment>(
        r#"{"id":"00000000-0000-0000-0000-000000000001","client_id":"c","csr":[48],"status":"pending","certificate_id":null,"rejection_reason":null,"created_at":"2026-12-27T01:02:03.120Z","updated_at":"2026-12-27T01:02:03.123456789Z","processed_at":"2026-12-27T01:02:04Z"}"#,
    );
}

/// A device certificate with "no well-defined expiration date"
/// (99991231235959Z) is accepted and its date kept exactly.
#[test]
fn client_certificate_without_expiry() {
    use ostrich_common::types::{DistinguishedName, SerialNumber};
    let mut spki = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00".to_vec();
    spki.extend_from_slice(&[0; 32]);
    let mut content = ostrich_x509::CertificateBuilder::new()
        .serial_number(SerialNumber::from_bytes(vec![1]).unwrap())
        .subject(DistinguishedName::new_cn("device"))
        .issuer(DistinguishedName::new_cn("ca"))
        .public_key(spki)
        .validity(
            "2020-01-01T00:00:00Z".parse().unwrap(),
            "9999-12-31T23:59:59Z".parse().unwrap(),
        )
        .build_tbs()
        .unwrap()
        .to_der()
        .unwrap();
    // Dummy signature: `from_der` checks dates, not the signature.
    content.extend_from_slice(b"\x30\x05\x06\x03\x2b\x65\x70\x03\x02\x00\x00");
    let mut der = vec![0x30, 0x82, (content.len() >> 8) as u8, content.len() as u8];
    der.extend_from_slice(&content);

    let cert = crate::MtlsClientCert::from_der(der).unwrap();
    assert_eq!(cert.not_before.to_rfc3339(), "2020-01-01T00:00:00+00:00");
    assert_eq!(cert.not_after.to_rfc3339(), "9999-12-31T23:59:59+00:00");
}
