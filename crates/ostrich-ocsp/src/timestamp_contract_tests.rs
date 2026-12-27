//! Timestamp byte contract for this crate.
//!
//! The expected values are literals recorded before the timestamp library was
//! replaced (RUSTSEC-2026-0543). If one fails, fix the code, never the literal.
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: SC-17, SA-11
//! - NIAP PP-CA: FDP_OCSPG_EXT.1, FPT_STM.1
//! - RFC 6960 §4.2.2.1 (thisUpdate, nextUpdate, producedAt)

use crate::response::{CertStatus, SingleResponse, encode_tbs_response_data};

fn response(this_update: &str, next_update: Option<&str>, revoked: &str) -> SingleResponse {
    SingleResponse {
        serial_number: vec![1],
        issuer_name_hash: vec![2],
        issuer_key_hash: vec![3],
        hash_algorithm: "2.16.840.1.101.3.4.2.1".to_string(),
        cert_status: CertStatus::Revoked {
            revocation_time: revoked.parse().unwrap(),
            revocation_reason: Some(1),
        },
        this_update: this_update.parse().unwrap(),
        next_update: next_update.map(|t| t.parse().unwrap()),
    }
}

/// The whole ResponseData: GeneralizedTime always, fractions dropped.
#[test]
fn response_data_der() {
    let der = encode_tbs_response_data(
        &[0x30, 0x00],
        "2026-12-27T01:02:03.999999999Z".parse().unwrap(),
        &[response(
            "2026-12-27T01:02:03.500Z",
            Some("2050-01-01T00:00:00Z"),
            "1999-12-31T23:59:59.999Z",
        )],
        None,
    )
    .unwrap();
    let expected = [
        &b"\x30\x6f\xa1\x02\x30\x00"[..],
        b"\x18\x0f20261227010203Z",
        b"\x30\x58\x30\x56",
        b"\x30\x18\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00",
        b"\x04\x01\x02\x04\x01\x03\x02\x01\x01",
        b"\xa1\x16\x18\x0f19991231235959Z\xa0\x03\x0a\x01\x01",
        b"\x18\x0f20261227010203Z",
        b"\xa0\x11\x18\x0f20500101000000Z",
    ]
    .concat();
    assert_eq!(hex::encode(der), hex::encode(expected));
}

#[test]
fn far_dates_der() {
    let der = encode_tbs_response_data(
        &[0x30, 0x00],
        "0001-01-01T00:00:00Z".parse().unwrap(),
        &[response(
            "1969-12-31T23:59:59Z",
            Some("9999-12-31T23:59:59Z"),
            "1970-01-01T00:00:00Z",
        )],
        None,
    )
    .unwrap();
    for time in [
        &b"\x18\x0f00010101000000Z"[..],
        b"\x18\x0f19691231235959Z\xa0\x11\x18\x0f99991231235959Z",
        b"\x18\x0f19700101000000Z",
    ] {
        assert!(der.windows(time.len()).any(|w| w == time));
    }
}

#[test]
fn json_payload() {
    let json = r#"{"serial_number":[1],"issuer_name_hash":[2],"issuer_key_hash":[3],"hash_algorithm":"2.16.840.1.101.3.4.2.1","cert_status":{"Revoked":{"revocation_time":"2026-12-26T00:00:00Z","revocation_reason":1}},"this_update":"2026-12-27T01:02:03.120Z","next_update":"2026-12-28T01:02:03.123456789Z"}"#;
    let value: SingleResponse = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_string(&value).unwrap(), json);
}
