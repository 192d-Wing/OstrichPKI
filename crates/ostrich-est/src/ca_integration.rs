//! CA service integration for EST
//!
//! RFC 7030 - EST enrollment via CA service
//!
//! # Compliance Mapping
//!
//! ## NIAP PP-CA v2.1 SFRs
//!
//! - **FTP_ITC.1**: Inter-TSF trusted channel
//!   - gRPC communication with CA service uses mTLS
//!   - Mutual authentication between EST and CA services
//!
//! - **FCS_COP.1**: Cryptographic operations
//!   - CSR parsing and signature verification
//!   - Certificate encoding (DER/PKCS#7)
//!
//! - **FAU_GEN.1**: Audit data generation
//!   - Enrollment requests logged with requestor identity
//!   - Certificate issuance events tracked
//!
//! - **FMT_SMF.1**: Security management functions
//!   - Certificate enrollment workflow management
//!   - Enrollment status tracking
//!
//! - **FDP_ITC.1**: Import of user data without security attributes
//!   - CSR data imported from EST client
//!   - Subject information extracted for certificate issuance
//!
//! ## NIST 800-53 Rev 5 Controls
//!
//! - **SC-8**: Transmission confidentiality (gRPC with mTLS)
//! - **SC-12**: Cryptographic key establishment and management
//! - **AU-3**: Audit record content (requestor tracking)
//!
//! ## RFC Compliance
//!
//! - **RFC 7030 S4.2**: Simple Enroll and Re-enroll
//! - **RFC 5280**: X.509 certificate profile

use crate::{Error, Result};
use der::Encode;
use ostrich_common::{CaGrpcClient, GrpcClientConfig};
use ostrich_db::DatabasePool;
use ostrich_protocol::certificate_authority_service_client::CertificateAuthorityServiceClient;
use ostrich_protocol::{
    DistinguishedName as ProtoDistinguishedName, IssueCertificateRequest,
    SubjectAltName as ProtoSubjectAltName,
};
use uuid::Uuid;
use x509_cert::der::Decode;
use x509_cert::request::CertReq;
use x509_parser::der_parser::asn1_rs::FromDer;

/// Message for an EST client identifier the CA would refuse as requestor.
pub(crate) const CLIENT_ID_NOT_ISSUABLE: &str = "the EST client identifier cannot be used for \
     certificate issuance: it must be 1 to 250 printable ASCII characters (no spaces or \
     control characters)";

/// The CA gRPC requestor for EST client `client_id` (`est::<client_id>`),
/// checked with the same rule the CA applies
/// ([`ostrich_common::grpc_tls::validate_requestor`]: at most
/// `MAX_REQUESTOR_LEN` = 255 bytes in total, id of printable ASCII
/// `0x21..=0x7E`), so an unusable identifier gets a clear EST error
/// ([`Error::Forbidden`], HTTP 403 per RFC 7030 §4.2.3) before any CA call
/// instead of an opaque CA denial (RFC-007).
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: SI-10 (input validation), SI-11 (clear client error), AU-3
/// - NIAP PP-CA: FAU_GEN.2
/// - RFC 7030 §4.2.3 (enrollment error response)
pub fn ca_requestor(client_id: &str) -> Result<String> {
    let requestor = format!("est::{client_id}");
    match ostrich_common::grpc_tls::validate_requestor(
        ostrich_common::GrpcClientIdentity::EST,
        &requestor,
    ) {
        Ok(Some(bound)) => Ok(bound),
        _ => Err(Error::Forbidden(CLIENT_ID_NOT_ISSUABLE.to_string())),
    }
}

/// Whether a gRPC endpoint targets the local loopback interface.
///
/// Used to decide whether a plaintext CA channel is acceptable: loopback traffic
/// does not leave the host, so it is the only case (besides an explicit dev
/// override) where running without mTLS is tolerated. Anything that does not
/// clearly resolve to loopback is treated as remote (fail secure).
fn endpoint_is_loopback(endpoint: &str) -> bool {
    // Strip scheme, any userinfo, and the port/path to isolate the host.
    let after_scheme = endpoint.split("://").last().unwrap_or(endpoint);
    let host_port = after_scheme.split('/').next().unwrap_or(after_scheme);
    let host_port = host_port.rsplit('@').next().unwrap_or(host_port);
    // IPv6 literal: [::1]:port
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };

    matches!(host, "localhost" | "127.0.0.1" | "::1") || host.starts_with("127.")
}

/// CA client for EST service
///
/// COMPLIANCE MAPPING:
/// - NIAP PP-CA: FTP_ITC.1 - Inter-TSF trusted channel (mTLS to CA)
/// - NIAP PP-CA: FMT_SMF.1 - Security management (enrollment workflow)
/// - NIST 800-53: SC-12 - Cryptographic key management via CA
/// - RFC 7030 S4.2 - Certificate enrollment operations
pub struct EstCaClient {
    grpc_client: CaGrpcClient,
    db_pool: DatabasePool,
}

impl EstCaClient {
    /// Create a new EST CA client.
    ///
    /// COMPLIANCE MAPPING:
    /// - NIAP PP-CA: FTP_ITC.1.1 - Initiate trusted channel to CA service
    /// - NIAP PP-CA: FTP_ITC.1.2 - Establish mTLS mutual authentication
    /// - NIST 800-53: SC-8(1) - Establish mTLS connection to CA
    /// - NIST 800-53: SC-23 - Session authenticity
    ///
    /// SECURITY (C1 / SC-8 / AC-17 / FTP_ITC.1): the EST→CA gRPC channel carries
    /// issuance requests, so it MUST be mutually authenticated in production. This
    /// constructor fails closed: a non-loopback endpoint without TLS client
    /// material is rejected unless `allow_insecure` is explicitly set (a
    /// dev/E2E escape hatch). In release builds both `allow_insecure` and the
    /// loopback exception are refused (see `plaintext_policy`). Previously the channel silently degraded to
    /// plaintext with only a warning, letting anyone on the network path read
    /// CSRs and forge issuance calls directly to the CA.
    ///
    /// With TLS material the channel is TLS 1.3 mutual TLS on the aws-lc-rs
    /// FIPS provider (`fips()` asserted) via `CaGrpcClient`. The CA itself
    /// refuses plaintext gRPC in release builds, so the loopback/dev plaintext
    /// path only works against a debug-build CA started with
    /// `CA_GRPC_INSECURE_DEV_PLAINTEXT` (or an in-process test server).
    pub async fn new(
        mut config: GrpcClientConfig,
        db_pool: DatabasePool,
        allow_insecure: bool,
    ) -> Result<Self> {
        let has_tls_material = !config.client_cert_pem.is_empty()
            && !config.client_key_pem.is_empty()
            && !config.ca_cert_pem.is_empty();
        let is_loopback = endpoint_is_loopback(&config.endpoint);

        let allow_plaintext = plaintext_policy(
            &config.endpoint,
            has_tls_material,
            is_loopback,
            allow_insecure,
            !cfg!(debug_assertions),
        )?;

        if !has_tls_material {
            tracing::warn!(
                endpoint = %config.endpoint,
                allow_insecure,
                "EST→CA gRPC channel is NOT mutually authenticated (loopback/dev only); \
                 configure CA mTLS for production (NIST 800-53: SC-8, AC-17)"
            );
        }

        // Plaintext is only ever used when no TLS material is configured;
        // `CaGrpcClient::new` still rejects partial material and an https://
        // endpoint without material.
        config.allow_plaintext = allow_plaintext;

        let grpc_client = CaGrpcClient::new(config)
            .await
            .map_err(|e| Error::Internal(format!("Failed to create CA client: {}", e)))?;

        Ok(Self {
            grpc_client,
            db_pool,
        })
    }

    /// Enroll a new certificate via EST
    ///
    /// RFC 7030 S4.2.1 - Simple Enroll
    ///
    /// COMPLIANCE MAPPING:
    /// - NIAP PP-CA: FCS_COP.1 - Cryptographic operation (CSR parsing)
    /// - NIAP PP-CA: FDP_ITC.1 - Import user data (CSR subject info)
    /// - NIAP PP-CA: FAU_GEN.1 - Audit data generation (enrollment event)
    /// - NIAP PP-CA: FMT_SMF.1.1 - Security management function (enrollment)
    /// - NIST 800-53: AU-2 - Auditable event (certificate issuance)
    /// - RFC 7030 S4.2.1 - CSR validation and certificate issuance
    ///
    /// # Arguments
    /// * `enrollment_id` - EST enrollment UUID
    /// * `csr_der` - DER-encoded CSR from client
    /// * `client_id` - EST client identifier (for audit)
    /// * `profile_name` - Certificate profile to use
    ///
    /// # Returns
    /// Certificate ID assigned by CA
    pub async fn enroll(
        &self,
        enrollment_id: Uuid,
        csr_der: &[u8],
        client_id: &str,
        profile_name: &str,
        // Extra issuance metadata (e.g. label-derived CC/S/A, requested
        // validity) recorded with the certificate for audit/provenance.
        extra_metadata: &[(String, String)],
    ) -> Result<Uuid> {
        // Parse CSR to extract subject and public key
        let csr = CertReq::from_der(csr_der)
            .map_err(|e| Error::InvalidCsr(format!("Failed to parse CSR: {}", e)))?;

        // NOTE: CSR signature verification is performed by the REST handlers
        // (rest.rs:268-276 for simpleenroll, rest.rs:360-368 for simplereenroll)
        // before this function is called. This ensures proof-of-possession
        // before forwarding to the CA service.

        // Extract subject from CSR
        let subject = csr.info.subject;
        let proto_subject = Self::convert_subject_to_proto(&subject)?;

        // Parse CSR to extract SANs (using the full parser with extension support)
        let parsed_csr = ostrich_x509::parser::parse_csr(csr_der)
            .map_err(|e| Error::InvalidCsr(format!("Failed to parse CSR for SANs: {}", e)))?;

        // Convert SANs to proto format
        let subject_alt_names = Self::convert_sans_to_proto(&parsed_csr.subject_alternative_names)?;

        // Extract public key
        let public_key_der = csr
            .info
            .public_key
            .to_der()
            .map_err(|e| Error::InvalidCsr(format!("Failed to encode public key: {}", e)))?;

        // Prepare metadata for audit trail
        let mut metadata = std::collections::HashMap::new();
        metadata.insert("est_enrollment_id".to_string(), enrollment_id.to_string());
        metadata.insert("est_client_id".to_string(), client_id.to_string());
        // Label-derived issuance metadata (CC/S/A, requested validity, ...).
        for (k, v) in extra_metadata {
            metadata.insert(k.clone(), v.clone());
        }

        // Create gRPC request
        let request = IssueCertificateRequest {
            profile_name: profile_name.to_string(),
            subject: Some(proto_subject),
            subject_alt_names,
            public_key: public_key_der,
            requestor: ca_requestor(client_id)?,
            metadata,
            // Forward the CSR so the CA verifies proof-of-possession (RFC 2986).
            csr_der: csr_der.to_vec(),
            // Tie the issued certificate to this EST enrollment (FDP_CER_EXT.2).
            request_id: enrollment_id.to_string(),
            not_before: None,
            not_after: None,
        };

        // H3 - issue_certificate is a NON-IDEMPOTENT mutation, so it must NOT be
        // blanket-retried: a retry after the CA already committed (e.g. the
        // response was lost to a timeout) would mint a DUPLICATE certificate.
        // `request_id` (the enrollment id) is supplied so the CA can dedupe, but
        // we still issue exactly one client-side attempt and surface transient
        // failures to the caller rather than silently re-driving the mutation.
        let channel = self.grpc_client.channel();
        let mut client = CertificateAuthorityServiceClient::new(channel);
        let response = client
            .issue_certificate(tonic::Request::new(request))
            .await
            .map_err(|e| Error::Internal(format!("CA service call failed: {}", e)))?;

        let issued = response.into_inner();

        // Parse certificate ID
        let certificate_id = Uuid::parse_str(&issued.certificate_id)
            .map_err(|_| Error::Internal("Invalid certificate ID from CA".to_string()))?;

        // L2 - record the certificate id and the "issued" status in a single
        // atomic UPDATE, so a partial failure cannot leave the enrollment with a
        // certificate id but a non-"issued" status.
        let est_repo = ostrich_db::repository::EstRepository::new(self.db_pool.clone());
        est_repo
            .mark_enrollment_issued(enrollment_id, certificate_id, profile_name)
            .await
            .map_err(Error::Database)?;

        Ok(certificate_id)
    }

    /// Convert X.509 Name to proto DistinguishedName
    ///
    /// RFC 5280 §4.1.2.4 - Issuer/Subject name conversion
    /// RFC 4514 - LDAP DN string representation
    ///
    /// COMPLIANCE MAPPING:
    /// - NIAP PP-CA FDP_ITC.1: Import user data (subject DN)
    /// - RFC 5280 §4.1.2.4: Subject/Issuer name field parsing
    /// - RFC 4514: DN attribute extraction and conversion
    fn convert_subject_to_proto(name: &x509_cert::name::Name) -> Result<ProtoDistinguishedName> {
        // Encode the Name to DER so we can parse it with x509-parser
        use der::Encode;
        let name_der = name
            .to_der()
            .map_err(|e| Error::InvalidCsr(format!("Failed to encode subject DN: {}", e)))?;

        // Parse with x509-parser to use our DN parser
        use x509_parser::x509::X509Name;
        let (_, parsed_name) = X509Name::from_der(&name_der)
            .map_err(|e| Error::InvalidCsr(format!("Failed to parse subject DN: {}", e)))?;

        // Use our DN parser
        let dn = ostrich_x509::parser::parse_distinguished_name(&parsed_name)
            .map_err(|e| Error::InvalidCsr(format!("Failed to extract DN attributes: {}", e)))?;

        Ok(ProtoDistinguishedName {
            common_name: dn.common_name,
            organization: dn.organization,
            organizational_unit: dn.organizational_unit,
            locality: dn.locality,
            state_or_province: dn.state_or_province,
            country: dn.country,
            serial_number: dn.serial_number,
        })
    }

    /// Convert parsed SANs to proto SubjectAltName format
    ///
    /// RFC 5280 §4.2.1.6 - SubjectAltName extension
    /// RFC 7030 §3.5 - EST enrollment with SANs
    ///
    /// COMPLIANCE MAPPING:
    /// - RFC 5280 §4.2.1.6: SubjectAltName conversion
    /// - RFC 7030 §3.5: EST CSR attribute processing
    /// - NIAP PP-CA FDP_ITC.1: Import user data (SAN extraction)
    fn convert_sans_to_proto(sans: &[String]) -> Result<Vec<ProtoSubjectAltName>> {
        use ostrich_protocol::subject_alt_name::Name;

        let mut proto_sans = Vec::new();

        for san in sans {
            let proto_san = if let Some(dns) = san.strip_prefix("DNS:") {
                ProtoSubjectAltName {
                    name: Some(Name::DnsName(dns.to_string())),
                }
            } else if let Some(email) = san.strip_prefix("email:") {
                ProtoSubjectAltName {
                    name: Some(Name::Rfc822Name(email.to_string())),
                }
            } else if let Some(uri) = san.strip_prefix("URI:") {
                ProtoSubjectAltName {
                    name: Some(Name::Uri(uri.to_string())),
                }
            } else if let Some(ip) = san.strip_prefix("IP:") {
                ProtoSubjectAltName {
                    name: Some(Name::IpAddress(ip.to_string())),
                }
            } else if let Some(dn) = san.strip_prefix("DirName:") {
                ProtoSubjectAltName {
                    name: Some(Name::DirectoryName(dn.to_string())),
                }
            } else {
                // Unknown SAN type, skip
                continue;
            };

            proto_sans.push(proto_san);
        }

        Ok(proto_sans)
    }

    /// Get issued certificate from CA
    ///
    /// COMPLIANCE MAPPING:
    /// - NIAP PP-CA: FCS_COP.1 - Cryptographic operation (certificate encoding)
    /// - NIAP PP-CA: FDP_ETC.1 - Export of user data (certificate retrieval)
    /// - RFC 7030 S4.2.3 - Certificate retrieval
    /// - RFC 7030 S4.1.3 - PKCS#7/CMS response format
    /// - RFC 5652 S5 - CMS SignedData (degenerate certs-only)
    ///
    /// # Arguments
    /// * `certificate_id` - Certificate ID from CA
    ///
    /// # Returns
    /// PKCS#7 (CMS) encoded certificate (RFC 7030 S4.1.3)
    pub async fn get_certificate(&self, certificate_id: Uuid) -> Result<Vec<u8>> {
        // Fetch certificate from database
        let cert_repo = ostrich_db::repository::CertificateRepository::new(self.db_pool.clone());
        let certificate = cert_repo
            .find_by_id(certificate_id)
            .await
            .map_err(Error::Database)?
            .ok_or_else(|| Error::NotFound)?;

        // RFC 7030 §4.1.3 - Response is PKCS#7 (CMS) signed-data
        // Wrap certificate in PKCS#7 certs-only structure
        let certs = vec![certificate.der_encoded];
        crate::rest::encode_certs_only_pkcs7(&certs)
    }
}

/// Decide whether the EST→CA channel may fall back to plaintext.
///
/// Debug builds: plaintext (no TLS material) is allowed to a loopback endpoint
/// or with `allow_insecure`; otherwise it is refused. Release builds: the
/// `allow_insecure` flag and the loopback exception are both refused, so a
/// release EST server always uses mTLS to the CA.
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: SC-8, AC-17, CM-6 (no development escape hatch in release
///   builds), SI-17 (fail secure)
/// - NIAP PP-CA: FTP_ITC.1
fn plaintext_policy(
    endpoint: &str,
    has_tls_material: bool,
    is_loopback: bool,
    allow_insecure: bool,
    release_build: bool,
) -> Result<bool> {
    if release_build {
        if allow_insecure {
            return Err(Error::Internal(
                "--ca-insecure / caInsecure is a development escape hatch and is not \
                 available in release builds; configure CA mTLS (client cert/key + CA cert)"
                    .to_string(),
            ));
        }
        if !has_tls_material {
            return Err(Error::Internal(format!(
                "refusing a plaintext gRPC channel to CA endpoint '{endpoint}' in a release \
                 build (the loopback exception is debug-only); configure CA mTLS (client \
                 cert/key + CA cert)"
            )));
        }
        return Ok(false);
    }
    if !has_tls_material && !is_loopback && !allow_insecure {
        // NIST 800-53: SI-17 - fail secure rather than expose a plaintext
        // issuance channel to a non-loopback CA endpoint.
        return Err(Error::Internal(format!(
            "refusing to open a plaintext gRPC channel to non-loopback CA endpoint '{endpoint}'; \
             configure CA mTLS (client cert/key + CA cert) or set --ca-insecure for \
             development only"
        )));
    }
    Ok(allow_insecure || is_loopback)
}

#[cfg(test)]
mod tests {
    /// RFC-007 / SEC-002: EST identifiers the CA would refuse are caught
    /// before the CA call with a clear 403.
    #[test]
    fn ca_requestor_matches_ca_rule() {
        use super::{CLIENT_ID_NOT_ISSUABLE, ca_requestor};
        assert_eq!(ca_requestor("device-42").unwrap(), "est::device-42");
        assert_eq!(
            ca_requestor("user@example.mil").unwrap(),
            "est::user@example.mil"
        );
        let max = "a".repeat(250);
        assert_eq!(ca_requestor(&max).unwrap().len(), 255);
        for bad in [
            "a".repeat(251),
            "a".repeat(255),
            String::new(),
            "has space".to_string(),
            "line\nbreak".to_string(),
            "bidi\u{202E}".to_string(),
            "sep\u{2028}".to_string(),
            "ünïcode".to_string(),
        ] {
            let err = ca_requestor(&bad).expect_err("refused");
            assert_eq!(err.status_code(), axum::http::StatusCode::FORBIDDEN);
            assert!(err.to_string().contains(CLIENT_ID_NOT_ISSUABLE), "{err}");
        }
    }

    use super::*;

    /// CM-6 / SC-8: release builds refuse `allow_insecure` and the loopback
    /// plaintext exception; debug builds keep the dev behaviour.
    #[test]
    fn plaintext_policy_is_debug_only() {
        let ep = "http://127.0.0.1:50051";
        // release
        assert!(
            plaintext_policy(ep, false, true, false, true).is_err(),
            "loopback"
        );
        assert!(
            plaintext_policy(ep, false, false, true, true).is_err(),
            "insecure"
        );
        assert!(
            plaintext_policy(ep, true, false, true, true).is_err(),
            "flag + mTLS"
        );
        assert_eq!(
            plaintext_policy(ep, true, true, false, true).ok(),
            Some(false)
        );
        // debug
        assert_eq!(
            plaintext_policy(ep, false, true, false, false).ok(),
            Some(true)
        );
        assert_eq!(
            plaintext_policy(ep, false, false, true, false).ok(),
            Some(true)
        );
        assert!(plaintext_policy(ep, false, false, false, false).is_err());
        assert_eq!(
            plaintext_policy(ep, true, false, false, false).ok(),
            Some(false)
        );
    }

    #[test]
    fn test_endpoint_is_loopback() {
        assert!(endpoint_is_loopback("http://localhost:50051"));
        assert!(endpoint_is_loopback("https://127.0.0.1:50051"));
        assert!(endpoint_is_loopback("http://[::1]:50051"));
        assert!(endpoint_is_loopback("http://127.5.6.7:50051/path"));
        assert!(!endpoint_is_loopback("https://ca.internal:50051"));
        assert!(!endpoint_is_loopback("http://10.0.0.5:50051"));
        assert!(!endpoint_is_loopback("https://ca-service:50051"));
        // userinfo must not let a remote host masquerade as loopback
        assert!(!endpoint_is_loopback("http://localhost@evil.com:50051"));
    }

    #[test]
    fn test_convert_sans_to_proto() {
        // Test DNS name conversion
        let sans = vec!["DNS:example.com".to_string()];
        let result = EstCaClient::convert_sans_to_proto(&sans).unwrap();
        assert_eq!(result.len(), 1);

        // Test email conversion
        let sans = vec!["email:user@example.com".to_string()];
        let result = EstCaClient::convert_sans_to_proto(&sans).unwrap();
        assert_eq!(result.len(), 1);

        // Test unknown SAN type is skipped
        let sans = vec!["unknown:value".to_string()];
        let result = EstCaClient::convert_sans_to_proto(&sans).unwrap();
        assert_eq!(result.len(), 0);
    }
}
