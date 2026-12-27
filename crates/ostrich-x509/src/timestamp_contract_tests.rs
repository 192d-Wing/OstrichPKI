//! Timestamp byte contract for this crate.
//!
//! The expected values are literals recorded before the timestamp library was
//! replaced (RUSTSEC-2026-0543). If one fails, fix the code, never the literal.
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: SC-17, SI-10, SA-11
//! - NIAP PP-CA: FDP_CER_EXT.1, FPT_STM.1
//! - RFC 5280 §4.1.2.5 (validity), §5.1.2.4-6 (CRL times)

use crate::builder::{CertificateBuilder, CrlBuilder};
use crate::parser::parse_certificate;
use ostrich_common::types::{DistinguishedName, SerialNumber};

/// Ed25519 SubjectPublicKeyInfo (RFC 8410 §4) with an all-zero key.
fn spki() -> Vec<u8> {
    let mut der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    der.extend_from_slice(&[0; 32]);
    der
}

fn tbs_with_validity(not_before: &str, not_after: &str) -> crate::Result<Vec<u8>> {
    CertificateBuilder::new()
        .serial_number(SerialNumber::from_bytes(vec![1]).unwrap())
        .subject(DistinguishedName::new_cn("a"))
        .issuer(DistinguishedName::new_cn("ca"))
        .public_key(spki())
        .validity(not_before.parse().unwrap(), not_after.parse().unwrap())
        .build_tbs()?
        .to_der()
}

fn count(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .filter(|w| *w == needle)
        .count()
}

/// Dates through 2049 are UTCTime, later ones GeneralizedTime; seconds are
/// truncated, not rounded.
#[test]
fn certificate_validity_der() {
    for (not_before, not_after, validity) in [
        (
            "2026-12-27T01:02:03.999999999Z",
            "2049-12-31T23:59:59.999Z",
            &b"\x30\x1e\x17\x0d261227010203Z\x17\x0d491231235959Z"[..],
        ),
        (
            "1970-01-01T00:00:00Z",
            "2050-01-01T00:00:00Z",
            &b"\x30\x20\x17\x0d700101000000Z\x18\x0f20500101000000Z"[..],
        ),
        (
            "2050-01-01T00:00:00Z",
            "9999-12-31T23:59:59Z",
            &b"\x30\x22\x18\x0f20500101000000Z\x18\x0f99991231235959Z"[..],
        ),
    ] {
        let der = tbs_with_validity(not_before, not_after).unwrap();
        assert_eq!(count(&der, validity), 1, "{not_before} .. {not_after}");
    }
}

/// The encoder takes Unix seconds, so a date before 1970 is an error.
#[test]
fn certificate_validity_before_1970_is_rejected() {
    assert!(tbs_with_validity("1969-12-31T23:59:59Z", "2030-01-01T00:00:00Z").is_err());
}

/// A validity that ends after year 9999 cannot be encoded: an error, never a
/// clamped date.
#[test]
fn validity_past_year_9999_is_an_error() {
    for days in [2_950_000, 5_000_000, 90_000_000] {
        let der = CertificateBuilder::new()
            .serial_number(SerialNumber::from_bytes(vec![1]).unwrap())
            .subject(DistinguishedName::new_cn("a"))
            .issuer(DistinguishedName::new_cn("ca"))
            .public_key(spki())
            .validity_days(days)
            .build_tbs()
            .and_then(|tbs| tbs.to_der());
        assert!(der.is_err(), "{days}");

        let mut profile = crate::CertificateProfile::tls_server(1);
        profile.validity_days = days;
        let der = CertificateBuilder::from_profile(&profile)
            .serial_number(SerialNumber::from_bytes(vec![1]).unwrap())
            .subject(DistinguishedName::new_cn("a"))
            .issuer(DistinguishedName::new_cn("ca"))
            .public_key(spki())
            .build_tbs()
            .and_then(|tbs| tbs.to_der());
        assert!(der.is_err(), "{days}");
    }
    let crl = CrlBuilder::new()
        .issuer(DistinguishedName::new_cn("ca"))
        .next_update_hours(100_000_000)
        .build_tbs()
        .and_then(|tbs| tbs.to_der());
    assert!(crl.is_err());
}

#[test]
fn crl_times_der() {
    let der = CrlBuilder::new()
        .issuer(DistinguishedName::new_cn("ca"))
        .this_update("2049-12-31T12:00:00.500Z".parse().unwrap())
        .next_update_hours(24)
        .crl_number(1)
        .add_revoked(
            vec![1],
            "2026-12-27T01:02:03.123456Z".parse().unwrap(),
            None,
        )
        .add_revoked(vec![2], "2050-01-01T00:00:00Z".parse().unwrap(), None)
        .build_tbs()
        .unwrap()
        .to_der()
        .unwrap();
    assert_eq!(
        count(&der, b"\x17\x0d491231120000Z\x18\x0f20500101120000Z"),
        1
    );
    assert_eq!(count(&der, b"\x02\x01\x01\x17\x0d261227010203Z"), 1);
    assert_eq!(count(&der, b"\x02\x01\x02\x18\x0f20500101000000Z"), 1);
}

fn seq(content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut der = vec![0x30, 0x82, (len >> 8) as u8, len as u8];
    der.extend_from_slice(content);
    der
}

/// A certificate whose Validity SEQUENCE is exactly `validity` (dummy
/// signature: the parser does not verify it).
fn certificate(validity: &[u8]) -> Vec<u8> {
    let tbs = tbs_with_validity("2050-01-01T00:00:00Z", "9999-12-31T23:59:59Z").unwrap();
    let placeholder = b"\x30\x22\x18\x0f20500101000000Z\x18\x0f99991231235959Z";
    let at = tbs
        .windows(placeholder.len())
        .position(|w| w == placeholder)
        .unwrap();
    // Skip the outer SEQUENCE header (short or long-form length).
    let header = 2 + if tbs[1] < 0x80 {
        0
    } else {
        usize::from(tbs[1] & 0x7f)
    };
    let mut content = tbs[header..at].to_vec();
    content.extend_from_slice(validity);
    content.extend_from_slice(&tbs[at + placeholder.len()..]);
    let mut cert = seq(&content);
    cert.extend_from_slice(b"\x30\x05\x06\x03\x2b\x65\x70\x03\x02\x00\x00");
    seq(&cert)
}

/// `99991231235959Z` ("no well-defined expiration date") is read exactly, and
/// dates before 1970 are accepted.
#[test]
fn parsed_certificate_dates() {
    for (validity, not_before, not_after) in [
        (
            &b"\x30\x20\x17\x0d261227010203Z\x18\x0f99991231235959Z"[..],
            "2026-12-27T01:02:03+00:00",
            "9999-12-31T23:59:59+00:00",
        ),
        (
            &b"\x30\x1e\x17\x0d500101000000Z\x17\x0d491231235959Z"[..],
            "1950-01-01T00:00:00+00:00",
            "2049-12-31T23:59:59+00:00",
        ),
        (
            &b"\x30\x22\x18\x0f00010101000000Z\x18\x0f20500101000000Z"[..],
            "0001-01-01T00:00:00+00:00",
            "2050-01-01T00:00:00+00:00",
        ),
    ] {
        let parsed = parse_certificate(&certificate(validity)).unwrap();
        assert_eq!(parsed.not_before.to_rfc3339(), not_before);
        assert_eq!(parsed.not_after.to_rfc3339(), not_after);
    }
}

#[test]
fn trust_anchor_json() {
    let mut anchor = crate::validation::TrustAnchor::new("CN=root".to_string(), vec![1], None);
    anchor.created_at = "2026-12-27T01:02:03.120Z".parse().unwrap();
    assert_eq!(
        serde_json::to_value(&anchor).unwrap()["created_at"],
        "2026-12-27T01:02:03.120Z"
    );
}
