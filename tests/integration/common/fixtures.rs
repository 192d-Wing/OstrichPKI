//! Test fixtures for integration tests
//!
//! Provides pre-generated keys, certificates, and CSRs for testing
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: SA-11 (Developer Security Testing)

use rsa::pkcs1v15::SigningKey;
use rsa::signature::{SignatureEncoding, Signer};
// rsa 0.10 uses digest 0.11; the workspace `sha2` is still digest 0.10.
use rsa::sha2::Sha256;
use rsa::{PrivateKey, PublicKey};

/// Generate a test RSA key pair
pub fn generate_test_rsa_keypair() -> (PrivateKey, PublicKey) {
    let mut rng = rand::rng();
    let private_key = PrivateKey::new(&mut rng, 2048).expect("Failed to generate RSA key");
    let public_key = private_key.to_public_key();
    (private_key, public_key)
}

/// Generate a test RSA-2048 public key as DER-encoded SubjectPublicKeyInfo
///
/// COMPLIANCE MAPPING:
/// - FIPS 186-5: RSA key generation (test fixture)
/// - RFC 5280 §4.1.2.7 - SubjectPublicKeyInfo encoding
pub fn generate_test_rsa_spki() -> Vec<u8> {
    use rsa::pkcs8::EncodePublicKey;
    let (_, public_key) = generate_test_rsa_keypair();
    public_key
        .to_public_key_der()
        .expect("Failed to encode RSA SubjectPublicKeyInfo")
        .as_bytes()
        .to_vec()
}

/// Generate a test ECDSA P-256 public key as DER-encoded SubjectPublicKeyInfo
///
/// The throwaway key is generated through the `CryptoProvider` abstraction
/// (software provider, AWS-LC FIPS module) and its SPKI exported by the
/// provider; the private key is dropped with the provider.
///
/// COMPLIANCE MAPPING:
/// - FIPS 186-5: ECDSA P-256 key generation (test fixture)
/// - RFC 5480: ECC SubjectPublicKeyInfo format
pub async fn generate_test_p256_spki() -> Vec<u8> {
    use ostrich_crypto::{CryptoProviderFactory, KeyType};
    let provider = CryptoProviderFactory::create_software_provider();
    let key = provider
        .generate_key_pair(KeyType::EcP256, "test-p256-fixture", false)
        .await
        .expect("Failed to generate P-256 key");
    provider
        .export_public_key(&key)
        .await
        .expect("Failed to export P-256 SubjectPublicKeyInfo")
}

/// Generate a test Ed25519 public key as DER-encoded SubjectPublicKeyInfo
///
/// COMPLIANCE MAPPING:
/// - FIPS 186-5: EdDSA (Ed25519) key generation (test fixture)
/// - RFC 8410: Ed25519 algorithm identifier in SubjectPublicKeyInfo
pub fn generate_test_ed25519_spki() -> Vec<u8> {
    use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    let key_pair = Ed25519KeyPair::generate().expect("Failed to generate Ed25519 key");
    let spki: PublicKeyX509Der<'_> = key_pair
        .public_key()
        .as_der()
        .expect("Failed to encode Ed25519 SubjectPublicKeyInfo");
    spki.as_ref().to_vec()
}

/// Placeholder ML-DSA-65 SubjectPublicKeyInfo (FIPS 204)
///
/// Hand-encoded DER using the ML-DSA-65 OID (2.16.840.1.101.3.4.3.18) with a
/// dummy key body. No workspace crate can generate real ML-DSA keys yet, so
/// this fixture exists only to exercise the CA's rejection path. Replace with
/// a real ML-DSA keypair when FIPS 204 support lands.
///
/// COMPLIANCE MAPPING:
/// - FIPS 204: ML-DSA-65 algorithm identifier (negative-path fixture)
/// - draft-ietf-lamps-dilithium-certificates: ML-DSA in X.509
pub fn ml_dsa_65_placeholder_spki() -> Vec<u8> {
    let mut spki = vec![
        0x30, 0x30, // SEQUENCE, 48 bytes (SubjectPublicKeyInfo)
        0x30, 0x0b, // SEQUENCE, 11 bytes (AlgorithmIdentifier)
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
        0x12, // OID 2.16.840.1.101.3.4.3.18 (id-ml-dsa-65)
        0x03, 0x21, 0x00, // BIT STRING, 33 bytes, 0 unused bits
    ];
    spki.extend(std::iter::repeat_n(0xAA, 32)); // dummy key body
    spki
}

/// Generate a test certificate signing request (CSR)
#[allow(dead_code)]
pub fn generate_test_csr(_common_name: &str) -> Vec<u8> {
    // TODO: Implement CSR generation (Phase 14)
    // For now, return empty vec as placeholder
    vec![]
}

/// Test certificate chain fixture
pub struct TestCertificateChain {
    pub root_ca_cert_pem: String,
    pub root_ca_key_pem: String,
    pub intermediate_ca_cert_pem: String,
    pub intermediate_ca_key_pem: String,
    pub end_entity_cert_pem: String,
    pub end_entity_key_pem: String,
}

impl TestCertificateChain {
    /// Load test certificate chain from fixtures directory
    pub fn load() -> Result<Self, std::io::Error> {
        let fixtures_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("integration")
            .join("fixtures")
            .join("certs");

        Ok(Self {
            root_ca_cert_pem: std::fs::read_to_string(fixtures_dir.join("root-ca.pem"))?,
            root_ca_key_pem: std::fs::read_to_string(fixtures_dir.join("root-ca-key.pem"))?,
            intermediate_ca_cert_pem: std::fs::read_to_string(
                fixtures_dir.join("intermediate-ca.pem"),
            )?,
            intermediate_ca_key_pem: std::fs::read_to_string(
                fixtures_dir.join("intermediate-ca-key.pem"),
            )?,
            end_entity_cert_pem: std::fs::read_to_string(fixtures_dir.join("client.pem"))?,
            end_entity_key_pem: std::fs::read_to_string(fixtures_dir.join("client-key.pem"))?,
        })
    }

    /// Create new test certificate chain (for test setup)
    pub fn generate() -> Self {
        // TODO: Implement test certificate chain generation (Phase 14)
        // For now, return placeholder
        Self {
            root_ca_cert_pem: String::new(),
            root_ca_key_pem: String::new(),
            intermediate_ca_cert_pem: String::new(),
            intermediate_ca_key_pem: String::new(),
            end_entity_cert_pem: String::new(),
            end_entity_key_pem: String::new(),
        }
    }
}

/// JWK (JSON Web Key) test fixture for ACME
pub struct TestJwk {
    pub private_key: PrivateKey,
    pub public_key: PublicKey,
    pub jwk_json: serde_json::Value,
}

impl TestJwk {
    /// Generate a new test JWK
    pub fn generate() -> Self {
        let (private_key, public_key) = generate_test_rsa_keypair();

        // Export public key components for JWK
        use rsa::traits::PublicKeyParts;
        let n = public_key.n_bytes();
        let e = public_key.e_bytes();

        use base64::Engine;
        let jwk_json = serde_json::json!({
            "kty": "RSA",
            "n": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(n),
            "e": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(e),
        });

        Self {
            private_key,
            public_key,
            jwk_json,
        }
    }

    /// Sign data using this JWK (for JWS)
    /// Returns RS256 signature
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        let signing_key = SigningKey::<Sha256>::new(self.private_key.clone());
        let signature = signing_key.sign(data);
        signature.to_vec()
    }

    /// Create a JWS (JSON Web Signature) for ACME requests
    /// RFC 7515 - JSON Web Signature
    pub fn create_jws(
        &self,
        url: &str,
        nonce: &str,
        payload: &serde_json::Value,
        key_id: Option<&str>,
    ) -> serde_json::Value {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;

        // Build protected header
        let protected = if let Some(kid) = key_id {
            // Use key ID for existing accounts
            serde_json::json!({
                "alg": "RS256",
                "kid": kid,
                "nonce": nonce,
                "url": url
            })
        } else {
            // Use JWK for new account registration
            serde_json::json!({
                "alg": "RS256",
                "jwk": self.jwk_json,
                "nonce": nonce,
                "url": url
            })
        };

        let protected_b64 = b64.encode(protected.to_string().as_bytes());
        let payload_b64 = if payload.is_null() {
            String::new() // Empty payload for POST-as-GET
        } else {
            b64.encode(payload.to_string().as_bytes())
        };

        // Sign protected.payload
        let signing_input = format!("{}.{}", protected_b64, payload_b64);
        let signature = self.sign(signing_input.as_bytes());
        let signature_b64 = b64.encode(&signature);

        serde_json::json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": signature_b64
        })
    }

    /// Get the JWK thumbprint (for account key binding)
    /// RFC 7638 - JSON Web Key Thumbprint
    pub fn thumbprint(&self) -> String {
        use base64::Engine;
        use sha2::Digest;

        // Canonical JWK for thumbprint (alphabetically sorted, minimal)
        let canonical = serde_json::json!({
            "e": self.jwk_json["e"],
            "kty": "RSA",
            "n": self.jwk_json["n"]
        });

        let hash = sha2::Sha256::digest(canonical.to_string().as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::traits::PublicKeyParts;

    #[test]
    fn test_generate_rsa_keypair() {
        let (private_key, public_key) = generate_test_rsa_keypair();
        // Verify keypair components are valid (2048 bits = 256 bytes)
        assert!(private_key.size() >= 256);
        assert!(public_key.size() >= 256);
    }

    #[test]
    fn test_generate_test_jwk() {
        let jwk = TestJwk::generate();
        assert_eq!(jwk.jwk_json["kty"], "RSA");
        assert!(jwk.jwk_json["n"].is_string());
        assert!(jwk.jwk_json["e"].is_string());
    }

    #[test]
    fn test_jwk_sign() {
        let jwk = TestJwk::generate();
        let data = b"test data";
        let signature = jwk.sign(data);
        // RS256 signature should be 256 bytes for 2048-bit key
        assert_eq!(signature.len(), 256);
    }

    #[test]
    fn test_jwk_create_jws() {
        let jwk = TestJwk::generate();
        let payload = serde_json::json!({"test": "value"});
        let jws = jwk.create_jws("https://example.com/test", "test-nonce", &payload, None);

        assert!(jws["protected"].is_string());
        assert!(jws["payload"].is_string());
        assert!(jws["signature"].is_string());
    }

    #[test]
    fn test_jwk_thumbprint() {
        let jwk = TestJwk::generate();
        let thumbprint = jwk.thumbprint();
        // SHA-256 base64url encoded should be 43 characters
        assert_eq!(thumbprint.len(), 43);
    }

    /// RFC 8410 §4: an Ed25519 SubjectPublicKeyInfo is a fixed 12-byte header
    /// (id-Ed25519, parameters absent) followed by the 32-byte key.
    #[test]
    fn ed25519_spki_fixture_is_rfc8410() {
        const HEADER: [u8; 12] = [
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        let spki = generate_test_ed25519_spki();
        assert_eq!(spki.len(), 44);
        assert_eq!(spki[..12], HEADER);
    }
}
