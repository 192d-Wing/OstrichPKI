//! CA service integration for ACME
//!
//! RFC 8555 §7.4 - Order finalization and certificate issuance
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: SC-8 - Transmission confidentiality (gRPC with mTLS)
//! - NIST 800-53: AU-3 - Audit record content (requestor tracking)
//! - RFC 8555 §7.4 - Finalize order after challenges validated

use crate::{Error, Result};
use der::Encode;
use ostrich_common::time::UtcDateTime;
use ostrich_common::{CaGrpcClient, GrpcClientConfig};
use ostrich_db::DatabasePool;
use ostrich_protocol::certificate_authority_service_client::CertificateAuthorityServiceClient;
use ostrich_protocol::{
    CertificateProfile as ProtoCertificateProfile, DistinguishedName as ProtoDistinguishedName,
    IssueCertificateRequest, IssueCertificateResponse, ListProfilesRequest,
    SubjectAltName as ProtoSubjectAltName,
};
use ostrich_x509::validity::RequestedValidity;
use uuid::Uuid;
use x509_cert::der::Decode;
use x509_cert::request::CertReq;
use x509_parser::der_parser::asn1_rs::FromDer;

/// Profile every ACME certificate is issued under. TODO: Make configurable
const ACME_PROFILE: &str = "acme-default";

/// Whether an issued certificate carries the validity the order asked for.
/// A CA that predates the request fields ignores them and answers with the
/// profile's validity (rolling upgrade).
fn issued_as_requested(requested: &RequestedValidity, issued: &IssueCertificateResponse) -> bool {
    let matches = |want: Option<UtcDateTime>, got: i64| want.is_none_or(|t| t.timestamp() == got);
    matches(requested.not_before, issued.not_before)
        && matches(requested.not_after, issued.not_after)
}

/// Check a requested validity against the ACME profile among `profiles`.
fn check_against_profile(
    requested: &RequestedValidity,
    profiles: &[ProtoCertificateProfile],
    now: UtcDateTime,
) -> Result<()> {
    let profile = profiles
        .iter()
        .find(|p| p.name == ACME_PROFILE)
        .ok_or_else(|| Error::ServerInternal("ACME certificate profile not found".to_string()))?;
    requested
        .resolve(now, profile.validity_days)
        .map(|_| ())
        .map_err(|e| Error::Malformed(e.to_string()))
}

/// Upper bound on one request for a certificate, connect retries included.
pub(crate) const ISSUANCE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// The requestor the CA records for an ACME account's certificates.
pub(crate) fn ca_requestor(account_id: &str) -> String {
    format!("acme::{account_id}")
}

/// Ask the CA for one certificate. Issuance is not idempotent, so a request
/// the CA may have received is never sent again.
///
/// NIST 800-53: SC-17, SI-17; NIAP PP-CA: FDP_CER_EXT.1
async fn issue_once(
    ca: &CaGrpcClient,
    request: IssueCertificateRequest,
) -> ostrich_common::Result<IssueCertificateResponse> {
    let channel = ca.channel();
    ca.with_connect_retry(|| {
        let mut client = CertificateAuthorityServiceClient::new(channel.clone());
        let request = request.clone();
        async move { client.issue_certificate(request).await }
    })
    .await
    .map(tonic::Response::into_inner)
}

/// CA client for ACME service
///
/// COMPLIANCE MAPPING:
/// - NIST 800-53: SC-12 - Cryptographic key management via CA
pub struct AcmeCaClient {
    grpc_client: CaGrpcClient,
    db_pool: DatabasePool,
}

impl AcmeCaClient {
    /// Create a new ACME CA client
    ///
    /// The channel is TLS 1.3 mutual TLS on the aws-lc-rs FIPS provider when
    /// `config` carries client cert/key and CA PEMs; plaintext only when none
    /// are set and `config.allow_plaintext` (dev). Validation is in
    /// `CaGrpcClient::new` (fail closed).
    ///
    /// NIST 800-53: SC-8(1) - Establish mTLS connection to CA
    /// NIAP PP-CA: FCS_TLSC_EXT.2, FTP_ITC.1
    pub async fn new(config: GrpcClientConfig, db_pool: DatabasePool) -> Result<Self> {
        let grpc_client = CaGrpcClient::new(config)
            .await
            .map_err(|e| Error::ServerInternal(format!("Failed to create CA client: {}", e)))?;

        Ok(Self {
            grpc_client,
            db_pool,
        })
    }

    /// Refuse a requested validity the CA would not issue (no-op when the
    /// order requested none).
    ///
    /// RFC 8555 §7.4 - the server returns an error if it cannot fulfil the
    /// order as specified. The CA enforces the same rule at issuance.
    ///
    /// NIST 800-53: SI-10, SC-17
    pub async fn check_requested_validity(&self, requested: &RequestedValidity) -> Result<()> {
        if requested.is_empty() {
            return Ok(());
        }
        let channel = self.grpc_client.channel();
        let response = self
            .grpc_client
            .with_retry(|| {
                let mut client = CertificateAuthorityServiceClient::new(channel.clone());
                async move {
                    client
                        .list_profiles(tonic::Request::new(ListProfilesRequest {}))
                        .await
                }
            })
            .await
            .map_err(|e| Error::ServerInternal(format!("CA service call failed: {}", e)))?;
        check_against_profile(
            requested,
            &response.into_inner().profiles,
            UtcDateTime::now(),
        )
    }

    /// Finalize ACME order and issue certificate
    ///
    /// RFC 8555 §7.4 - Order finalization
    ///
    /// COMPLIANCE MAPPING:
    /// - RFC 8555 §7.4 - CSR validation and certificate issuance
    /// - NIST 800-53: AU-2 - Auditable event (certificate issuance)
    ///
    /// # Arguments
    /// * `order_id` - ACME order UUID
    /// * `csr_der` - DER-encoded CSR from client
    /// * `account_id` - ACME account identifier (for audit)
    /// * `requested` - validity bounds the order asked for
    ///
    /// # Returns
    /// Certificate ID assigned by CA
    pub async fn finalize_order(
        &self,
        order_id: Uuid,
        csr_der: &[u8],
        account_id: &str,
        requested: &RequestedValidity,
    ) -> Result<Uuid> {
        // Parse CSR to extract subject and public key
        let csr = CertReq::from_der(csr_der)
            .map_err(|e| Error::BadCsr(format!("Failed to parse CSR: {}", e)))?;

        // NOTE: CSR signature verification is performed by the REST handler
        // (rest.rs:806-814) before this function is called. This ensures
        // proof-of-possession before forwarding to the CA service.

        // Parse CSR to extract SANs (using the full parser with extension support)
        let parsed_csr = ostrich_x509::parser::parse_csr(csr_der)
            .map_err(|e| Error::BadCsr(format!("Failed to parse CSR for SANs: {}", e)))?;

        // Convert SANs to proto format
        let subject_alt_names = Self::convert_sans_to_proto(&parsed_csr.subject_alternative_names)?;

        // Extract subject from CSR. ACME CSRs commonly carry an empty subject and
        // convey identifiers only through the SAN (RFC 8555 §7.4). When the subject
        // DN is empty, derive the subject CN from a DNS SAN so the issued
        // certificate still carries a non-empty subject for clients that read the
        // CN. The SAN remains non-critical (RFC 5280 §4.2.1.6).
        let proto_subject =
            Self::resolve_proto_subject(&csr.info.subject, &parsed_csr.subject_alternative_names)?;

        // Extract public key
        let public_key_der = csr
            .info
            .public_key
            .to_der()
            .map_err(|e| Error::BadCsr(format!("Failed to encode public key: {}", e)))?;

        // Prepare metadata for audit trail
        let mut metadata = std::collections::HashMap::new();
        metadata.insert("acme_order_id".to_string(), order_id.to_string());
        metadata.insert("acme_account_id".to_string(), account_id.to_string());

        // Create gRPC request
        let request = IssueCertificateRequest {
            profile_name: ACME_PROFILE.to_string(),
            subject: Some(proto_subject),
            subject_alt_names,
            public_key: public_key_der,
            requestor: ca_requestor(account_id),
            metadata,
            // Forward the CSR so the CA verifies proof-of-possession (RFC 2986).
            csr_der: csr_der.to_vec(),
            // Tie the issued certificate to this ACME order (FDP_CER_EXT.2).
            request_id: order_id.to_string(),
            not_before: requested.not_before.map(|t| t.timestamp()),
            not_after: requested.not_after.map(|t| t.timestamp()),
        };

        let issued = tokio::time::timeout(ISSUANCE_TIMEOUT, issue_once(&self.grpc_client, request))
            .await
            .map_err(|_| Error::ServerInternal("CA service call timed out".to_string()))?
            .map_err(|e| Error::ServerInternal(format!("CA service call failed: {}", e)))?;

        // Parse certificate ID
        let certificate_id = Uuid::parse_str(&issued.certificate_id)
            .map_err(|_| Error::ServerInternal("Invalid certificate ID from CA".to_string()))?;

        // RFC 8555 §7.4 - never deliver a certificate whose contents differ
        // from the order. NIST 800-53: SI-7, SC-24
        if !issued_as_requested(requested, &issued) {
            tracing::error!(
                %order_id,
                %certificate_id,
                "CA ignored the requested validity (is it older than this service?); \
                 certificate withheld, revoke it"
            );
            return Err(Error::CertificateWithheld(certificate_id));
        }

        // Store the certificate on the order and make it "valid"
        let acme_repo = ostrich_db::repository::AcmeRepository::new(self.db_pool.clone());
        acme_repo
            .complete_order(order_id, certificate_id, csr_der)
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
    /// - RFC 5280 §4.1.2.4: Subject/Issuer name field parsing
    /// - RFC 4514: DN attribute extraction and conversion
    /// - NIAP PP-CA FDP_ITC.1: Import user data (subject DN)
    fn convert_subject_to_proto(name: &x509_cert::name::Name) -> Result<ProtoDistinguishedName> {
        // Encode the Name to DER so we can parse it with x509-parser
        use der::Encode;
        let name_der = name
            .to_der()
            .map_err(|e| Error::BadCsr(format!("Failed to encode subject DN: {}", e)))?;

        // Parse with x509-parser to use our DN parser
        use x509_parser::x509::X509Name;
        let (_, parsed_name) = X509Name::from_der(&name_der)
            .map_err(|e| Error::BadCsr(format!("Failed to parse subject DN: {}", e)))?;

        // Use our DN parser
        let dn = ostrich_x509::parser::parse_distinguished_name(&parsed_name)
            .map_err(|e| Error::BadCsr(format!("Failed to extract DN attributes: {}", e)))?;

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

    /// Build the proto subject for issuance.
    ///
    /// When the CSR subject DN is empty (the common ACME case, RFC 8555 §7.4),
    /// derive the subject CN from a DNS SAN (RFC 5280 §4.1.2.6 - subject conveyed
    /// via subjectAltName). If no DNS SAN is usable as a CN, the (empty) subject
    /// is forwarded as-is and the CA enforces whether an empty subject is
    /// permitted. A non-empty subject is converted unchanged.
    fn resolve_proto_subject(
        subject: &x509_cert::name::Name,
        sans: &[String],
    ) -> Result<ProtoDistinguishedName> {
        if subject.0.is_empty()
            && let Some(cn) = Self::derived_cn_from_sans(sans)
        {
            return Ok(ProtoDistinguishedName {
                common_name: Some(cn),
                ..Default::default()
            });
        }
        Self::convert_subject_to_proto(subject)
    }

    /// First DNS SAN usable as an X.509 common name, if any.
    ///
    /// A CN attribute is `SIZE(1..ub-common-name)` with `ub-common-name = 64`
    /// (RFC 5280 Appendix A / X.520), so only a DNS SAN whose length is in
    /// `1..=64` is a valid CN. SANs outside that range are skipped rather than
    /// emitted as a non-conformant (over-long or empty) CN; if none qualifies the
    /// subject is left empty. DNS names are ASCII (A-labels for IDNs), so byte
    /// length equals character count here.
    fn derived_cn_from_sans(sans: &[String]) -> Option<String> {
        const UB_COMMON_NAME: usize = 64;
        sans.iter()
            .filter_map(|san| san.strip_prefix("DNS:"))
            .find(|dns| (1..=UB_COMMON_NAME).contains(&dns.len()))
            .map(str::to_string)
    }

    /// Convert parsed SANs to proto SubjectAltName format
    ///
    /// RFC 5280 §4.2.1.6 - SubjectAltName extension
    ///
    /// COMPLIANCE MAPPING:
    /// - RFC 5280 §4.2.1.6: SubjectAltName conversion
    /// - RFC 8555 §7.1.4: ACME identifier validation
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
    /// RFC 8555 §7.4.2 - Download certificate
    ///
    /// # Arguments
    /// * `certificate_id` - Certificate ID from CA
    ///
    /// # Returns
    /// PEM-encoded certificate chain
    pub async fn get_certificate(&self, certificate_id: Uuid) -> Result<String> {
        // Fetch certificate from database
        let cert_repo = ostrich_db::repository::CertificateRepository::new(self.db_pool.clone());
        let certificate = cert_repo
            .find_by_id(certificate_id)
            .await
            .map_err(Error::Database)?
            .ok_or_else(|| Error::NotFound)?;

        // Return PEM-encoded certificate
        // RFC 8555 §7.4.2 - Certificate response format
        Ok(certificate.pem_encoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// What the stand-in CA does with a request it has received.
    #[derive(Clone, Copy)]
    enum Answer {
        Never,
        Unavailable,
    }

    /// A CA on `addr` that counts requests. Dropping the runtime stops it and
    /// closes its connections.
    fn serve(
        addr: std::net::SocketAddr,
        answer: Answer,
    ) -> (
        tokio::runtime::Runtime,
        std::net::SocketAddr,
        Arc<AtomicUsize>,
    ) {
        let listener = std::net::TcpListener::bind(addr).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let app = axum::Router::new().fallback(move || {
            seen.fetch_add(1, Ordering::SeqCst);
            async move {
                if matches!(answer, Answer::Never) {
                    std::future::pending::<()>().await;
                }
                [("content-type", "application/grpc"), ("grpc-status", "14")]
            }
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("runtime");
        runtime.spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).expect("listener");
            axum::serve(listener, app).await.expect("serve");
        });
        (runtime, addr, count)
    }

    async fn client(addr: std::net::SocketAddr) -> CaGrpcClient {
        CaGrpcClient::new(GrpcClientConfig {
            endpoint: format!("http://{addr}"),
            allow_plaintext: true,
            request_timeout_ms: 300,
            retry_initial_backoff_ms: 300,
            ..Default::default()
        })
        .await
        .expect("connect")
    }

    /// SC-17 (POAM-2026-10-23-65): once the CA has the request, no error
    /// makes ACME send it again.
    #[tokio::test]
    async fn issuance_is_not_repeated_after_the_ca_has_the_request() {
        for answer in [Answer::Never, Answer::Unavailable] {
            let (ca, addr, count) = serve(([127, 0, 0, 1], 0).into(), answer);
            let e = issue_once(&client(addr).await, Default::default())
                .await
                .expect_err("no certificate");
            assert_eq!(count.load(Ordering::SeqCst), 1, "{e}");
            ca.shutdown_background();
        }
    }

    /// SC-17 (POAM-2026-10-23-65): nor does losing the connection, even when
    /// the CA is back in time for another attempt.
    #[tokio::test]
    async fn issuance_is_not_repeated_after_the_connection_breaks() {
        let (ca, addr, count) = serve(([127, 0, 0, 1], 0).into(), Answer::Never);
        let client = client(addr).await;
        let call = tokio::spawn(async move { issue_once(&client, Default::default()).await });
        while count.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::task::spawn_blocking(move || ca.shutdown_timeout(Duration::from_secs(1)))
            .await
            .expect("stop the CA");
        let (ca, _, count) = serve(addr, Answer::Unavailable);
        let e = call.await.expect("call").expect_err("no certificate");
        assert_eq!(count.load(Ordering::SeqCst), 0, "{e}");
        ca.shutdown_background();
    }

    /// A CA that restarts does not fail the order: a request that could not
    /// be sent is retried, and arrives once.
    #[tokio::test]
    async fn issuance_waits_for_a_ca_that_cannot_be_reached() {
        let (ca, addr, _) = serve(([127, 0, 0, 1], 0).into(), Answer::Unavailable);
        let client = client(addr).await;
        ca.shutdown_background();
        tokio::time::sleep(Duration::from_millis(200)).await;

        let restart = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            serve(addr, Answer::Unavailable)
        });
        let issued = issue_once(&client, Default::default()).await;
        let (ca, _, count) = restart.await.expect("restart");
        assert_eq!(count.load(Ordering::SeqCst), 1, "{issued:?}");
        ca.shutdown_background();
    }

    fn at(s: &str) -> Option<UtcDateTime> {
        Some(s.parse().expect("test date"))
    }

    /// RFC 8555 §7.4: a certificate that differs from the order is withheld.
    #[test]
    fn issued_validity_must_match_the_order() {
        let requested = RequestedValidity {
            not_before: at("2026-12-27T00:00:00Z"),
            not_after: at("2026-12-28T00:00:00Z"),
        };
        let start = 1_798_329_600;
        let issued = |not_before, not_after| IssueCertificateResponse {
            not_before,
            not_after,
            ..Default::default()
        };
        assert!(issued_as_requested(
            &requested,
            &issued(start, start + 86_400)
        ));
        // An older CA ignores the fields and uses the profile's 90 days.
        assert!(!issued_as_requested(
            &requested,
            &issued(start, start + 90 * 86_400)
        ));
        assert!(!issued_as_requested(
            &requested,
            &issued(start + 1, start + 86_400)
        ));
        // Bounds that were not requested are the CA's to choose.
        assert!(issued_as_requested(
            &RequestedValidity::default(),
            &issued(1, 2)
        ));
    }

    #[test]
    fn requested_validity_is_checked_against_the_acme_profile() {
        let profile = |name: &str, validity_days| ProtoCertificateProfile {
            name: name.to_string(),
            validity_days,
            ..Default::default()
        };
        let now = at("2026-12-27T00:00:00Z").unwrap();
        let requested = RequestedValidity {
            not_before: None,
            not_after: at("2027-02-27T00:00:00Z"),
        };
        let check = |profiles: &[_]| check_against_profile(&requested, profiles, now);
        assert!(check(&[profile("other", 1), profile(ACME_PROFILE, 90)]).is_ok());
        assert!(matches!(
            check(&[profile("other", 397), profile(ACME_PROFILE, 30)]),
            Err(Error::Malformed(_))
        ));
        assert!(matches!(
            check(&[profile("other", 397)]),
            Err(Error::ServerInternal(_))
        ));
    }

    #[test]
    fn test_convert_sans_to_proto() {
        // Test DNS name conversion
        let sans = vec!["DNS:example.com".to_string()];
        let result = AcmeCaClient::convert_sans_to_proto(&sans).unwrap();
        assert_eq!(result.len(), 1);

        // Test email conversion
        let sans = vec!["email:user@example.com".to_string()];
        let result = AcmeCaClient::convert_sans_to_proto(&sans).unwrap();
        assert_eq!(result.len(), 1);

        // Test unknown SAN type is skipped
        let sans = vec!["unknown:value".to_string()];
        let result = AcmeCaClient::convert_sans_to_proto(&sans).unwrap();
        assert_eq!(result.len(), 0);
    }

    #[test]
    fn test_derived_cn_prefers_first_usable_dns() {
        // First DNS SAN is returned even when a non-DNS SAN precedes it.
        let sans = vec![
            "IP:192.0.2.1".to_string(),
            "DNS:example.com".to_string(),
            "DNS:www.example.com".to_string(),
        ];
        assert_eq!(
            AcmeCaClient::derived_cn_from_sans(&sans),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn test_derived_cn_none_without_dns() {
        // No DNS SAN → no derived subject CN.
        let sans = vec!["IP:192.0.2.1".to_string(), "email:a@b.com".to_string()];
        assert_eq!(AcmeCaClient::derived_cn_from_sans(&sans), None);
        assert_eq!(AcmeCaClient::derived_cn_from_sans(&[]), None);
    }

    #[test]
    fn test_derived_cn_skips_over_long_dns() {
        // A DNS SAN longer than ub-common-name (64) is not a valid CN and must be
        // skipped in favour of the next usable DNS SAN.
        let long = format!("DNS:{}.example.com", "a".repeat(64)); // 64 + 12 > 64
        let sans = vec![long, "DNS:short.example.com".to_string()];
        assert_eq!(
            AcmeCaClient::derived_cn_from_sans(&sans),
            Some("short.example.com".to_string())
        );

        // ...and if every DNS SAN is over-long, no CN is derived.
        let only_long = vec![format!("DNS:{}.example.com", "a".repeat(64))];
        assert_eq!(AcmeCaClient::derived_cn_from_sans(&only_long), None);
    }

    #[test]
    fn test_derived_cn_skips_empty_dns() {
        // An empty dNSName ("DNS:") would produce a zero-length CN (invalid,
        // CN is SIZE(1..64)); it must be skipped.
        let sans = vec!["DNS:".to_string(), "DNS:host.example.com".to_string()];
        assert_eq!(
            AcmeCaClient::derived_cn_from_sans(&sans),
            Some("host.example.com".to_string())
        );
        assert_eq!(
            AcmeCaClient::derived_cn_from_sans(&["DNS:".to_string()]),
            None
        );
    }

    #[test]
    fn test_resolve_proto_subject_empty_derives_cn() {
        // Empty subject + usable DNS SAN → CN derived from the DNS SAN.
        let empty = x509_cert::name::Name::default();
        let sans = vec!["DNS:host.example.com".to_string()];
        let proto = AcmeCaClient::resolve_proto_subject(&empty, &sans).unwrap();
        assert_eq!(proto.common_name, Some("host.example.com".to_string()));
        assert_eq!(proto.organization, None);
    }

    #[test]
    fn test_resolve_proto_subject_empty_no_dns_stays_empty() {
        // Empty subject + no usable DNS SAN → subject forwarded empty (no CN).
        let empty = x509_cert::name::Name::default();
        let sans = vec!["IP:192.0.2.1".to_string()];
        let proto = AcmeCaClient::resolve_proto_subject(&empty, &sans).unwrap();
        assert_eq!(proto.common_name, None);
    }
}
