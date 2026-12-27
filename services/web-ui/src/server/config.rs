//! Web UI Configuration
//!
//! COMPLIANCE MAPPING:
//! - NIST 800-53: CM-2 (Baseline Configuration)
//! - NIST 800-53: CM-6 (Configuration Settings)

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Authentication mode for the Web UI.
///
/// - `Oidc`: human SSO via an external IdP (Keycloak). Convenient, but places
///   the IdP in the admin auth path.
/// - `Internal`: authenticate directly against the CA's own account store
///   (argon2id + RBAC, `POST /api/v1/auth/login`). No external IdP — the CA is
///   the sole authority for admin authentication, keeping the trust boundary
///   self-contained (preferred for high-assurance / ATO deployments).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    #[default]
    Oidc,
    Internal,
}

/// Main configuration for the Web UI service
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WebUiConfig {
    /// Authentication mode: external OIDC SSO or the CA's internal accounts.
    #[serde(default)]
    pub auth_mode: AuthMode,

    /// OIDC/OAuth configuration for Keycloak (used only in `oidc` mode)
    pub oidc: OidcConfig,

    /// Backend service URLs for API proxying
    pub backend: BackendConfig,

    /// Session configuration
    pub session: SessionConfig,

    /// Content Security Policy configuration
    pub csp: CspConfig,

    /// Static file serving configuration
    pub static_files: StaticFilesConfig,
}

/// OAuth/OIDC configuration for Keycloak integration
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OidcConfig {
    /// OIDC Issuer URL (e.g., https://keycloak.example.com/realms/ostrich)
    pub issuer_url: String,

    /// OAuth Client ID
    pub client_id: String,

    /// OAuth Client Secret (optional for public clients)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,

    /// Redirect URI for OAuth callback
    pub redirect_uri: String,

    /// OAuth scopes to request
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,

    /// Claim name for extracting roles from ID token
    #[serde(default = "default_roles_claim")]
    pub roles_claim: String,
}

fn default_scopes() -> Vec<String> {
    vec![
        "openid".to_string(),
        "profile".to_string(),
        "email".to_string(),
    ]
}

fn default_roles_claim() -> String {
    "realm_access.roles".to_string()
}

/// Backend service URLs for API proxying
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackendConfig {
    /// CA service URL
    pub ca_url: String,

    /// ACME service URL
    pub acme_url: String,

    /// OCSP service URL
    pub ocsp_url: String,

    /// SCMS service URL
    pub scms_url: String,

    /// KRA service URL
    pub kra_url: String,

    /// Audit service URL (or database connection)
    pub audit_url: String,

    /// EST service URL (RFC 7030 enrollment server)
    #[serde(default = "default_est_url")]
    pub est_url: String,

    /// CA bundle (PEM) used to verify the backend server certificates when a
    /// backend URL is `https://`. The CA's REST API serves an internal-CA
    /// certificate that the public web-PKI roots would reject, so its issuing
    /// (intermediate) CA must be supplied here as a trust anchor. When unset,
    /// only the platform roots are trusted (adequate for plain-`http://` dev).
    ///
    /// NIST 800-53: SC-8 (transmission confidentiality)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_cert: Option<String>,

    /// Optional client certificate (PEM) presented to the backends for mTLS.
    /// web-ui authenticates admins with a session-bound bearer token, so a
    /// client certificate is not required against an `optional_mtls` CA; supply
    /// this (with `tls_client_key`) only for a CA that mandates client certs.
    ///
    /// NIST 800-53: AC-17 (mTLS remote access)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_cert: Option<String>,
    /// Client private key (PEM) for the backend mTLS channel. Required iff
    /// `tls_client_cert` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_key: Option<String>,
}

fn default_est_url() -> String {
    "http://localhost:8087".to_string()
}

/// Session management configuration
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionConfig {
    /// Session cookie name
    #[serde(default = "default_cookie_name")]
    pub cookie_name: String,

    /// Session inactivity timeout in seconds (default: 15 minutes)
    #[serde(default = "default_inactivity_timeout")]
    pub inactivity_timeout_secs: i64,

    /// Session absolute timeout in seconds (default: 8 hours)
    #[serde(default = "default_absolute_timeout")]
    pub absolute_timeout_secs: i64,

    /// Whether cookies should be marked as secure (HTTPS only)
    #[serde(default = "default_secure_cookies")]
    pub secure_cookies: bool,
}

fn default_cookie_name() -> String {
    "ostrich_session".to_string()
}

fn default_inactivity_timeout() -> i64 {
    900 // 15 minutes (NIAP PP-CA FTA_SSL.1 requirement)
}

fn default_absolute_timeout() -> i64 {
    28800 // 8 hours
}

fn default_secure_cookies() -> bool {
    true
}

/// Content Security Policy configuration
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CspConfig {
    /// Nonce length in bytes (default: 16 = 128 bits)
    #[serde(default = "default_nonce_length")]
    pub nonce_length: usize,

    /// Additional allowed script sources
    #[serde(default)]
    pub additional_script_src: Vec<String>,

    /// Additional allowed style sources
    #[serde(default)]
    pub additional_style_src: Vec<String>,

    /// Additional allowed connect sources (for API calls)
    #[serde(default)]
    pub additional_connect_src: Vec<String>,
}

fn default_nonce_length() -> usize {
    16 // 128 bits
}

impl Default for CspConfig {
    fn default() -> Self {
        Self {
            nonce_length: default_nonce_length(),
            additional_script_src: Vec::new(),
            additional_style_src: Vec::new(),
            additional_connect_src: Vec::new(),
        }
    }
}

/// Static file serving configuration
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StaticFilesConfig {
    /// Directory containing compiled WASM and static assets
    #[serde(default = "default_static_dir")]
    pub directory: String,

    /// URL path prefix for static files
    #[serde(default = "default_static_prefix")]
    pub url_prefix: String,
}

fn default_static_dir() -> String {
    "dist".to_string()
}

fn default_static_prefix() -> String {
    "/static".to_string()
}

impl Default for StaticFilesConfig {
    fn default() -> Self {
        Self {
            directory: default_static_dir(),
            url_prefix: default_static_prefix(),
        }
    }
}

impl WebUiConfig {
    /// Load configuration from a JSON file
    pub async fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();

        // Check if file exists
        if !path.exists() {
            tracing::warn!(
                path = %path.display(),
                "Configuration file not found, using defaults"
            );
            return Ok(Self::default());
        }

        let content = tokio::fs::read_to_string(path)
            .await
            .with_context(|| format!("Failed to read config file: {}", path.display()))?;

        let config: Self = serde_json::from_str(&content)
            .with_context(|| format!("Failed to parse config file: {}", path.display()))?;
        ostrich_common::auth::session::validate_session_timeouts(
            config.session.inactivity_timeout_secs,
            config.session.absolute_timeout_secs,
        )
        .with_context(|| format!("Invalid config file: {}", path.display()))?;

        Ok(config)
    }
}

impl Default for WebUiConfig {
    fn default() -> Self {
        Self {
            auth_mode: AuthMode::default(),
            oidc: OidcConfig {
                issuer_url: "http://localhost:8081/realms/ostrich".to_string(),
                client_id: "ostrich-web-ui".to_string(),
                client_secret: None,
                redirect_uri: "http://localhost:8080/auth/callback".to_string(),
                scopes: default_scopes(),
                roles_claim: default_roles_claim(),
            },
            backend: BackendConfig {
                ca_url: "http://localhost:8081".to_string(),
                acme_url: "http://localhost:8082".to_string(),
                ocsp_url: "http://localhost:8083".to_string(),
                scms_url: "http://localhost:8084".to_string(),
                kra_url: "http://localhost:8085".to_string(),
                audit_url: "http://localhost:8086".to_string(),
                est_url: default_est_url(),
                tls_ca_cert: None,
                tls_client_cert: None,
                tls_client_key: None,
            },
            session: SessionConfig {
                cookie_name: default_cookie_name(),
                inactivity_timeout_secs: default_inactivity_timeout(),
                absolute_timeout_secs: default_absolute_timeout(),
                secure_cookies: false, // Development default
            },
            csp: CspConfig::default(),
            static_files: StaticFilesConfig::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = WebUiConfig::default();
        assert_eq!(config.session.inactivity_timeout_secs, 900);
        assert_eq!(config.csp.nonce_length, 16);
    }

    #[test]
    fn test_deserialize_config() {
        let json = r#"{
            "oidc": {
                "issuerUrl": "https://keycloak.example.com/realms/ostrich",
                "clientId": "web-ui",
                "redirectUri": "https://pki.example.com/auth/callback"
            },
            "backend": {
                "caUrl": "https://ca.internal:8080",
                "acmeUrl": "https://acme.internal:8080",
                "ocspUrl": "https://ocsp.internal:8080",
                "scmsUrl": "https://scms.internal:8080",
                "kraUrl": "https://kra.internal:8080",
                "auditUrl": "https://audit.internal:8080"
            },
            "session": {
                "cookieName": "session",
                "inactivityTimeoutSecs": 600,
                "absoluteTimeoutSecs": 14400,
                "secureCookies": true
            },
            "csp": {
                "nonceLength": 32
            },
            "staticFiles": {
                "directory": "/var/www/ostrich",
                "urlPrefix": "/static"
            }
        }"#;

        let config: WebUiConfig = serde_json::from_str(json).unwrap();
        assert_eq!(
            config.oidc.issuer_url,
            "https://keycloak.example.com/realms/ostrich"
        );
        assert_eq!(config.session.inactivity_timeout_secs, 600);
        assert_eq!(config.csp.nonce_length, 32);
    }

    /// A timeout that would disable the lock (or overflow) stops startup.
    #[tokio::test]
    async fn load_refuses_unusable_session_timeouts() {
        let dir = std::env::temp_dir();
        for (name, inactivity, absolute, ok) in [
            ("ok", 1800i64, 28800i64, true),
            ("huge", 1800, 252_000_000_000, false),
            ("zero", 0, 28800, false),
        ] {
            let mut json = serde_json::to_value(WebUiConfig::default()).expect("json");
            json["session"]["inactivityTimeoutSecs"] = inactivity.into();
            json["session"]["absoluteTimeoutSecs"] = absolute.into();
            let path = dir.join(format!("ostrich-web-ui-{}-{name}.json", std::process::id()));
            std::fs::write(&path, json.to_string()).expect("write config");
            let loaded = WebUiConfig::load(&path).await;
            std::fs::remove_file(&path).ok();
            assert_eq!(loaded.is_ok(), ok, "{name}: {:?}", loaded.err());
        }
    }
}
