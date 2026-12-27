// NIST 800-53: SC-13 - Cryptographic protection
// RFC 5280: X.509 PKI Certificate and CRL Profile
// NIAP PP-CA: FIA_AFL.1, FTA_SSL.1 - Authentication and session management

pub mod auth;
pub mod config;
pub mod error;
pub mod grpc_client;
pub mod grpc_tls;
pub mod health;
pub mod oid;
pub mod test_constants;
pub mod time;
pub mod tls;
pub mod types;
pub mod util;

#[cfg(test)]
mod timestamp_contract_tests;
#[cfg(test)]
mod timestamp_pg_codec_tests;

// Re-exports for convenience
pub use auth::{
    AuthLockout, InMemorySessionStore, LockoutConfig, Session, SessionConfig, SessionError,
    SessionManager, SessionStore,
};
pub use error::{Error, Result};
pub use grpc_client::{CaGrpcClient, CircuitBreaker, GrpcClientConfig, read_private_key_pem};
pub use grpc_tls::{
    AuthorizedGrpcPeer, ClientSubjectAllowlist, GrpcClientIdentity, GrpcClientRegistry,
    GrpcClientRole, GrpcMethodRule, GrpcPeerInfo, GrpcServerMode, GrpcServerOptions,
    RequestorRejection, SubjectAllowlistLayer, validate_requestor,
};
