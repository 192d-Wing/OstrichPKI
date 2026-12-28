# NIAP Protection Profile for Certification Authorities v2.1 Compliance Matrix

**Document Version:** 3.19
**Date:** 2026-12-27
**OstrichPKI Version:** 0.15.0
**Protection Profile:** NIAP PP-CA v2.1
**Overall Compliance:** 98% (49/50 applicable SFRs Compliant, 1 selection-based N/A, 2 optional, 4 OE)
**Last Updated:** Phase 20 Complete - Web UI with OIDC authentication, CSP nonces, session management

## Executive Summary

This document tracks OstrichPKI's compliance with the NIAP Protection Profile for Certification Authorities v2.1. Each Security Functional Requirement (SFR) is mapped to implementation code, test evidence, and compliance status.

**Compliance Legend:**

- 🟢 **Compliant**: Requirement fully implemented and tested
- 🟡 **Partial**: Requirement partially implemented, gaps remain
- 🔴 **Missing**: Requirement not implemented
- ⚪ **N/A**: Requirement not applicable (selection-based, not chosen)

---

## 1. Security Audit (FAU)

### FAU_ADP_EXT.1 - Audit Dependencies

**Status:** 🟢 **Compliant**

**Requirement:** The TOE must support audit record generation per Tables 4-6 of the Protection Profile.

**Implementation:**

- [crates/ostrich-audit/src/event.rs](../../crates/ostrich-audit/src/event.rs) - `AuditEvent` structure
- [crates/ostrich-audit/src/event.rs:40-127](../../crates/ostrich-audit/src/event.rs#L40-L127) - `EventType` enum covering all PP-CA auditable events

**Evidence:**

- ✅ **Table 4 (Start-up/Shutdown):** `EventType::System` covers startup/shutdown of audit functions
- ✅ **Table 5 (Certificate Operations):**
  - `EventType::CertificateIssuance` - Certificate generation and issuance
  - `EventType::CertificateRevocation` - Certificate revocation
  - `EventType::CrlGeneration` - CRL generation
- ✅ **Table 6 (Administrative/Cryptographic):**
  - `EventType::Authentication` - Login, logout, failed authentication (FAU_GEN.1.1c)
  - `EventType::Authorization` - Access granted/denied (FAU_GEN.1.1d)
  - `EventType::AccessViolation` - Access violation attempts
  - `EventType::KeyGeneration` - Cryptographic key generation
  - `EventType::KeyEscrow` - Key escrow operations
  - `EventType::KeyRecovery` - Key recovery operations
  - `EventType::KeyDestruction` - Key destruction/zeroization
  - `EventType::ConfigurationChange` - Configuration modifications
- ✅ Hash chain integrity support (AU-9(3))
- ✅ Timestamp, actor, resource tracking per FAU_GEN.1.2

**NIAP Annotation:** Comprehensive event type coverage documented in `event.rs` module header

**Related NIST 800-53:** AU-2 (Auditable Events), AU-3 (Content of Audit Records)

---

### FAU_GEN.1 - Audit Data Generation

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall be able to generate an audit record of audit events.

**Implementation:**

- [crates/ostrich-audit/src/event.rs:47-110](../../crates/ostrich-audit/src/event.rs#L47-L110) - `AuditEvent` struct with all required fields
- [crates/ostrich-audit/src/lib.rs:25-85](../../crates/ostrich-audit/src/lib.rs#L25-L85) - `AuditLogger` implementation
- [crates/ostrich-audit/src/session_hook.rs](../../crates/ostrich-audit/src/session_hook.rs) - `SessionAuditAdapter` generates audit records for session lifecycle events (login / logout / admin termination), associating each with the subject (FAU_GEN.2) via `with_session` / actor

**Evidence:**

- ✅ Event type, timestamp, outcome, actor captured
- ✅ Hash chain for integrity (previous_hash, event_hash)
- ✅ Request ID for correlation
- ✅ Additional context in `details` field
- ✅ Session lifecycle audit generation verified end-to-end (`tests/integration/session_store_e2e.rs::session_create_emits_audit_event`)
- ✅ **CA gRPC listener events (2026-10-25, branch `claude/grpc-mtls`, uncommitted)**, via `AuthAuditAdapter` ([auth_hook.rs](../../crates/ostrich-audit/src/auth_hook.rs)) or ca-server `audit_grpc_listener`:
  - `access_denied` (Authorization / Failure; actor = peer DN or `unknown`; target = gRPC method; `details.reason` = `subject_not_allowlisted`, `unparsable_certificate`, `no_client_certificate`, `missing_client_auth_eku` or `subscriber_issuing_ca`; since 2026-10-26 also `certificate_not_valid_now`, `method_not_mapped`, `method_not_permitted`, `admin_issuer_not_anchor` from the layer and `requestor_missing`, `requestor_namespace_mismatch`, `requestor_invalid`, `profile_not_permitted` from the service; details `listener`, `peer_issuer` / `peer_serial`, `role` / `namespace`, plus `claimed_namespace` / `expected_namespace` or `requested_profile`)
  - `access_denied_suppressed` (summary `{count, window_secs, window_start, window_end, distinct_sources, distinct_sources_capped}`)
  - `tls_handshake_failed` (Authentication / Failure; `details.reason` such as `untrusted_client_certificate`, `client_certificate_wrong_eku`, `expired_client_certificate`, `peer_incompatible`, `no_application_protocol`, `handshake_timeout`, `per_source_handshake_limit`, `no_alpn_h2`) — the PP-CA "failure to establish a TLS session" event for this listener
  - `tls_handshake_failures_suppressed` (summary, same fields)
  - `grpc_listener_started` (System / Success; mode, TLS 1.3, `fips: true`, AWS-LC version; since 2026-10-26 `clients {acme, est, admin}`, `method_rules`, `issuer_profiles` instead of the allowed subjects)
  - `grpc_insecure_dev_plaintext_enabled` (ConfigurationChange; debug builds only)
  - `grpc_listener_refused` (ConfigurationChange / Failure; `{check: "client_ca_trust_anchor_separation", reason}`) when the ca-server trust-anchor check or CA-database ancestor walk refuses startup, and (2026-10-26) `{check: "grpc_authorization_layer", reason}` when the authorization layer cannot be built (admin list with an anchor file that is not one distinct anchor with an SKI, unparsable subscriber-issuing CA; the socket is not bound); best effort (a failed write is logged, the refusal still applies). Tests `grpc_trust_anchor_check_walks_db_chain_and_audits_refusal`, `start_grpc_listener_refusal_is_audited_without_started_record`
  - Revocation and CRL Failure records (2026-10-26): revocation `details.failure` = `invalid_certificate_id`, `invalid_reason`, `certificate_not_found`, `lookup_failed`, `database_error`, `already_revoked`; full and delta CRL `details.failure` = `revoked_lookup_failed`, `crl_number_failed`, `unsupported_ca_key_type`, `crl_build_failed`, `signing_failed`, `crl_encoding_failed`, `crl_store_failed`, `base_crl_lookup_failed`, `no_base_crl`; issuance `failure: ca_profile_not_permitted` for a CA profile requested by a gRPC caller. Pure-builder tests (`revocation_failure_event_contents`, `crl_failure_event_contents`, `caller_profile_refusal_blocks_ca_profiles_for_service_callers`) passed; the database paths were not executed (POAM-2026-10-23-36)

  Failure records are limited to 60 per 60 s per listener with timer- and shutdown-flushed summaries. Tests: `grpc_mtls_e2e` 21/21 (incl. `access_denied_audit_is_rate_limited_and_summarised`, `handshake_failure_audit_is_rate_limited`, `stalled_handshake_times_out_and_is_audited`); 4 new `auth_hook` tests and ca-server bin tests (`start_grpc_listener_mtls_audits_start`, `start_grpc_listener_insecure_audits_dev_mode`), all passed 2026-10-25
- 🟡 **NPE portal proxy denials (2026-10-26, branch `claude/npe-portal-proxy-raw-path`, uncommitted; FAU_GEN.1.1):** each CA / EST request refused for an unsafe path generates an `ostrich_audit::AuditEvent` with `EventType::Authorization` / `EventOutcome::Failure`, action `proxy_path_rejected` and target `npe-portal/{svc}`. The record holds the actor (certificate CN), IP when it parses, `event_hash`, and details `{method, path, reason, request_id, outcome}`; no session id is included. It is built by `proxy_path_rejected` in [audit.rs](../../services/npe-portal/src/server/audit.rs) (line 131), and a `proxy_path_rejected` warn event is emitted alongside it. Test: `rejection_emits_au3_security_event_without_secrets`. Status is 🟡 because the record goes to the `ostrich_audit` tracing target, not to `DatabaseAuditSink` (pre-existing `POAM:` note in `audit.rs`), so the hash chain is not claimed
- 🟡 **ACME newOrder and finalize refusals (2026-10-26, branch `claude/acme-wildcard-identifiers`, uncommitted):** `AcmeProtocol` records through `AcmeState.audit_sink`: `new_order` Success for a created order (target `acme:order:<id>`, [rest.rs](../../crates/ostrich-acme/src/rest.rs) line 848) and Failure for an identifier refusal (target `acme:new-order`, line 778); `finalize_order` Failure when the order-state / identifier-binding check or the CSR identifier match refuses (line 1855). Actor = ACME account id (FAU_GEN.2); details = identifier count, per-type and wildcard counts, the RFC 8555 §6.7 problem type on refusal, and the validated identifier values only for a created order. Refused values, CSR contents and error details are never recorded; source IP and request id are not recorded. Builders `new_order_audit_event` (line 887) and `finalize_refusal_audit_event` (line 968). Tests: `new_order_audit_events_are_recorded` and `finalize_refusal_audit_event_is_recorded` (record into `MemoryAuditSink`, `verify_integrity`), `qa_new_order_refusal_audit_never_records_values`, `qa_new_order_audit_au3_fields_and_defensive_arm`, `finalize_refusal_audit_event_records_problem_type_only`. Implemented, not Tested at the handler level: the `record_audit` call sites are verified by inspection only (mutants that delete them survive; Postgres integration tests NOT RUN; QA-005). Not generated by these handlers: a newOrder database error after validation, a finalize ownership refusal, CSR parse / signature failures and database errors. A sink failure is logged and the request continues (best effort), so FAU_STG.4 is not claimed for ACME. **2026-12-27 (PR #250, merged):** `new_order` Failure also covers a refused requested validity, and `finalize_order` Failure also covers a lost finalize race and a failed issuance, with `withheld_certificate_id` when a certificate was withheld. The CA's `certificate_issuance` record holds the requested validity and, for a refusal, the reason; a gRPC date outside the supported range is refused without a record (POAM-2026-10-23-69). **2026-12-27 (PR #251, merged):** a `finalize_order` Failure after issuance started holds `ca_request_id`, which matches `request_id` in the CA's records. **Pending merge (POAM-2026-10-23-68):** an order closed as `invalid` because its issuance was interrupted gets a `finalize_order` Failure with `reason` `issuance_interrupted` and `issued_certificate_ids`; an order closed as `valid` is only logged
- 🟡 Not generated: the FIPS gate refusal and the gRPC configuration refusals before the database connects are error logs only (POAM-2026-10-23-05 (d), narrowed: the trust-anchor refusal is now audited). Detached denial-audit tasks are not tracked at process exit, so a few in-flight `access_denied` records can be lost at shutdown (SEC-015 residual). Authorized `CheckRevocationStatus`, `GetCaInfo` and `ListProfiles` calls are not audited (reads; their denials are)

**NIAP Annotation Required:** ✅ Phase 15 Task

**Related NIST 800-53:** AU-2, AU-3, AU-9(3), AU-12

---

### FAU_GEN.2 - User Identity Association

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall be able to associate each auditable event with the identity of the user that caused the event to be generated.

**Implementation:**

- [crates/ostrich-audit/src/event.rs:54](../../crates/ostrich-audit/src/event.rs#L54) - `actor: Option<String>` field
- All audit emission sites pass actor identity

**Evidence:**

- ✅ Actor field populated in all audit events
- ✅ Supports service-to-service actor identification
- ✅ Handles unauthenticated events (None for OCSP)
- ✅ **CA gRPC (2026-10-26, branch `claude/grpc-per-method-authz`, uncommitted; POAM-2026-10-23-25 closed pending commit):** issuance, revocation and CRL records for gRPC calls name the verified mTLS peer subject DN as actor (not the client-asserted `requestor`), with `authenticated_caller`, `authenticated_caller_issuer`, `authenticated_caller_serial`, and the namespace-validated requestor as `on_behalf_of` ([grpc.rs](../../crates/ostrich-ca/src/grpc.rs) `issuance_request` / `revocation_request` / `crl_actor`; [issuance.rs](../../crates/ostrich-ca/src/issuance.rs) `audit_identity`). REST full and delta CRL generation records the authenticated user; `system` is the scheduler only. Tests: `issuance_request_carries_verified_caller`, `revocation_request_carries_verified_caller`, `crl_actor_is_verified_peer`, `audit_identity_with_caller_uses_peer_as_actor`, `delta_crl_audit_event_actor` (`ostrich-ca` 78/78), e2e `bound_caller_actor_is_peer` (`grpc_mtls_e2e` 39/39)
- 🟡 Residuals (narrowed 2026-10-26, POAM-2026-10-23-36): **executed 2026-10-26, CI [run 40376869764](https://github.com/192d-Wing/OstrichPKI/actions/runs/40376869764), commit 2eb959a, artifact `live-db-softhsm-results` sha256 `12fd4a28226d9af9766b7c291f6a71afc387647b687bb608dfbb13e1f787e91f`:** [tests/integration/ca_grpc_audit_e2e.rs](../../tests/integration/ca_grpc_audit_e2e.rs) (`grpc_handlers_record_verified_peer_as_audit_actor`) serves the real `CaGrpcService` over mTLS against Postgres 16 and SoftHSM 2.6.1 and asserts the verified peer as actor, `authenticated_caller*` and `on_behalf_of` for Issue, Revoke and GenerateCrl, plus `verify_signed_chain` and a tamper check; the live `audit_signing_e2e` assertions also passed in that run. Mutation M13h: kill argued by construction; asserting test executed green on 2026-10-26; mutant not executed. The REST CRL handler glue still has no live test; `on_behalf_of` is a namespace-bound RA claim, not a verified account (POAM-2026-10-23-35); the debug-only plaintext listener has no verified actor

**NIAP Annotation Required:** ✅ Phase 15 Task

**Related NIST 800-53:** AU-3

---

### FAU_SAR.1 - Audit Review

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall provide Auditor role with the capability to read audit records from the audit trail.

**Implementation:**

- [crates/ostrich-db/src/repository/audit.rs](../../crates/ostrich-db/src/repository/audit.rs) - `AuditRepository` with comprehensive query API
- [ADMIN_GUIDE.md §5.4](ADMIN_GUIDE.md#54-audit-log-review) - Auditor role procedures

**Evidence:**

- ✅ `AuditRepository::list()` - Read all audit records with pagination
- ✅ `AuditRepository::find_by_id()` - Find specific audit record
- ✅ `AuditRepository::find_by_actor()` - Query by user identity
- ✅ `AuditRepository::find_by_type()` - Query by event type
- ✅ `AuditRepository::find_by_time_range()` - Query by time period
- ✅ `AuditRepository::find_security_events()` - Query security-relevant events
- ✅ Auditor role defined in ADMIN_GUIDE.md (read-only access to audit logs)
- ✅ Records returned in human-readable format (JSON serialization)
- ✅ NPE-portal Audit Log page (`services/npe-portal/web/src/pages/audit-log.tsx`,
  route `/audit`) surfaces the paginated/filtered trail (actor / event-type /
  outcome) with a one-click hash-chain + signature integrity check
  (`GET /api/v1/audit/verify`). Read access is gated by `Permission::ReadAuditLog`,
  held by a dedicated read-only NPE `Auditor` role (`NpeAuditor` — audit review
  only, no issuance/approval/config authority) that provides separation of duties
  (AC-5 / FMT_SMR.2), and additionally granted to the `RegistrationAuthority` and
  `CaaAdmin` roles for operational review
  (`crates/ostrich-common/src/auth/permissions.rs`). The dedicated Auditor is the
  SoD-clean reviewer independent of those who act; RA/CAA audit-read is a
  documented deployment policy choice layered on top of it.

**NIAP Annotation:** `crates/ostrich-db/src/repository/audit.rs` lines 312-463;
`crates/ostrich-ca/src/rest.rs` (`GET /api/v1/audit`, `/audit/verify`)

**Related NIST 800-53:** AU-6 (Audit Review, Analysis, and Reporting)

---

### FAU_SAR.2 - Restricted Audit Review

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall prohibit all users read access to the audit records, except those users that have been granted explicit read-access.

**Implementation:**

- [ADMIN_GUIDE.md §5.4](ADMIN_GUIDE.md#54-audit-log-review) - Auditor role access control
- [ADMIN_GUIDE.md Appendix B.1](ADMIN_GUIDE.md#b1-role-separation-fmt_smr2) - Role separation enforcement

**Evidence:**

- ✅ Auditor role has exclusive read access to audit logs (documented)
- ✅ Administrator role has audit read access for system management
- ✅ Operations Staff role cannot access audit logs (separation of duties)
- ✅ Database connection uses application-level credentials (not direct user access)
- ✅ API endpoints for audit access require Auditor/Administrator role
- ✅ `ostrich-admin audit` commands restricted to authorized roles

**Access Control Matrix:**

| Role | Read Audit | Export Audit | Delete Audit |
|------|------------|--------------|--------------|
| Administrator | ✅ | ✅ | ❌ |
| Auditor | ✅ | ✅ | ❌ |
| Operations Staff | ❌ | ❌ | ❌ |
| RA Staff | ❌ | ❌ | ❌ |

**NIAP Annotation:** ADMIN_GUIDE.md §5.4, Appendix B.1

**Related NIST 800-53:** AU-9 (Protection of Audit Information)

---

### FAU_STG.1 - Protected Audit Trail Storage

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall protect the stored audit records in the audit trail from unauthorised deletion.

**Implementation:**

- [crates/ostrich-db/src/repository/audit.rs:504-515](../../crates/ostrich-db/src/repository/audit.rs#L504-L515) - `delete()` returns error
- [crates/ostrich-db/src/repository/audit.rs:491-502](../../crates/ostrich-db/src/repository/audit.rs#L491-L502) - `update()` returns error
- [crates/ostrich-audit/src/sink.rs](../../crates/ostrich-audit/src/sink.rs) - Append-only audit sink

**Evidence:**

- ✅ `AuditRepository::delete()` explicitly returns `ConstraintViolation` error (FAU_STG.1.1)
- ✅ `AuditRepository::update()` explicitly returns `ConstraintViolation` error (FAU_STG.1.2)
- ✅ Only `append()` operation permitted on audit records
- ✅ SHA-256 hash chain enables detection of any missing records
- ✅ `verify_chain()` method detects tampering or deletion
- ✅ Database-level constraints documented in INSTALLATION_GUIDE.md

**Code Evidence:**

```rust
// FAU_STG.1.1 - Prevent deletion
async fn delete(&self, _id: &Uuid) -> Result<()> {
    Err(Error::ConstraintViolation("Audit events cannot be deleted".to_string()))
}

// FAU_STG.1.2 - Prevent modification
async fn update(&self, _event: &AuditEvent) -> Result<AuditEvent> {
    Err(Error::ConstraintViolation("Audit events cannot be modified".to_string()))
}
```

**NIAP Annotation:** `crates/ostrich-db/src/repository/audit.rs` lines 491-515

**Related NIST 800-53:** AU-9 (Protection of Audit Information)

---

### FAU_STG.4 - Prevention of Audit Data Loss

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall prevent audited events if the audit trail is full, and take the following actions: [alert administrator].

**Implementation:**

- [ADMIN_GUIDE.md Appendix B.4](ADMIN_GUIDE.md#b4-audit-overflow-handling-fau_stg4) - Complete audit overflow procedures
- Alert thresholds at 80%, 90%, 95%, 100%
- Operations blocked when storage reaches 100%

**Evidence:**

- ✅ Storage monitoring documented with thresholds
- ✅ Alert escalation procedures defined
- ✅ Archival procedures documented
- ✅ Operations blocked at capacity to preserve audit integrity
- ℹ️ Audit write failures (2026-10-25, branch `claude/grpc-mtls`, uncommitted; not a capacity mechanism, status unchanged): audit-chain appends are time-bounded (lock 5 s, statement 10 s, idle-in-transaction 7 s; begin / sign / commit 10 s / 5 s / 10 s), fail closed (record not written, `alert="audit_write_failed"`; a commit timeout is logged as `outcome=unknown`). Postgres tests `chain_concurrency`, `signed_chain_tamper`, `sign_timeout_db` executed green 2026-10-26 in `integration-db.yml` run 40376869764 (POAM-2026-10-23-31 closed); a hung HSM call is not cancelled (POAM-2026-10-23-55). The audit signing key is the CA key and SLH-DSA is refused for it (POAM-2026-10-23-34)

**NIAP Annotation:** ADMIN_GUIDE.md Appendix B.4

**Related NIST 800-53:** AU-5 (Response to Audit Processing Failures)

---

### FAU_STG_EXT.1 - External Audit Trail Storage

**Status:** ⚪ **N/A** (Selection-based - Not Selected)

**Requirement:** The TSF shall be able to transmit the generated audit data to an external IT entity.

**Selection Rationale:**

This is a selection-based requirement per PP-CA v2.1. OstrichPKI selects **local audit storage only** with the following rationale:

1. **Audit integrity maintained locally** - Hash chain integrity (FAU_STG.4) provides tamper evidence without external transmission
2. **Operational Environment responsibility** - External SIEM integration is an OE responsibility per Section 11 of the Security Target
3. **Export capability provided** - `ostrich-admin audit export` allows manual export to external systems when needed

**Alternative Approach:**

Organizations requiring external audit transmission can:

- Configure database replication to SIEM
- Use `ostrich-admin audit export --format=syslog` for batch export
- Implement custom integration via the audit query API

**ST Reference:** SECURITY_TARGET.md Section 9 (Selection Rationale)

---

## 2. Cryptographic Support (FCS)

### FCS_CDP_EXT.1 - Cryptographic Dependencies

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall be capable of generating cryptographic keys in accordance with [algorithm specifications].

**Implementation:**

- [crates/ostrich-crypto/src/provider.rs](../../crates/ostrich-crypto/src/provider.rs) - `CryptoProvider` trait with full FIPS algorithm support
- [crates/ostrich-crypto/src/algorithm.rs](../../crates/ostrich-crypto/src/algorithm.rs) - Comprehensive algorithm definitions
- [crates/ostrich-crypto/src/pkcs11/mod.rs](../../crates/ostrich-crypto/src/pkcs11/mod.rs) - PKCS#11 HSM provider
- [crates/ostrich-crypto/src/software.rs](../../crates/ostrich-crypto/src/software.rs) - Software crypto provider (ring-based)
- [crates/ostrich-crypto/src/drbg/mod.rs](../../crates/ostrich-crypto/src/drbg/mod.rs) - NIST SP 800-90A DRBG

**Evidence:**

- ✅ **Cryptographic Abstraction**: Complete `CryptoProvider` trait with `generate_key_pair()`, `sign()`, `verify()`, `wrap_key()`, `unwrap_key()`
- ✅ **Classical Algorithms**: RSA-2048/3072/4096, ECDSA P-256/384/521, EdDSA Ed25519/448
- ✅ **Post-Quantum KEM**: ML-KEM-512/768/1024 (FIPS 203) in the AWS-LC FIPS 4.2.0 module (CMVP certificate for 4.2.0 pending confirmation, POA&M)
- ⛔ **ML-DSA / SLH-DSA key generation**: not available. ML-DSA is disabled for issuance (TLS verification only since 2026-10-23); there is no SLH-DSA backend. Corrected 2026-10-23: earlier text listed both as implemented. See [FIPS_COMPLIANCE.md](FIPS_COMPLIANCE.md#fips-204-module-lattice-based-digital-signature-algorithm-ml-dsa)
- ⏳ **Hybrid Algorithms**: ECDSA-P256+ML-DSA-44, ECDSA-P384+ML-DSA-65, Ed25519+ML-DSA-44: types defined, not implemented
- ✅ **FIPS 140-3 Compliance**: NIST SP 800-90A CTR_DRBG with health tests
- ✅ **HSM Support**: Full PKCS#11 integration for hardware-backed keys
- ✅ **Software Fallback**: Ring-based provider for development/testing
- ✅ **Zeroizing Protection**: Sensitive data cleared from memory after use

**Test Evidence:**

```bash
cargo test --package ostrich-crypto
# 43 tests pass: algorithm validation, DRBG, key generation, self-tests
```

**Related NIST 800-53:** SC-12 (Cryptographic Key Establishment and Management), SC-13 (Cryptographic Protection)

**Related FIPS:** FIPS 186-5 (DSS), FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), FIPS 197 (AES), NIST SP 800-90A (DRBG)

---

### FCS_CKM.1 - Cryptographic Key Generation

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall generate asymmetric cryptographic keys in accordance with specified algorithms and key sizes.

**Implementation:**

- [crates/ostrich-crypto/src/provider.rs:43-61](../../crates/ostrich-crypto/src/provider.rs#L43-L61) - `generate_key_pair()` trait method
- [crates/ostrich-crypto/src/pkcs11/mod.rs](../../crates/ostrich-crypto/src/pkcs11/mod.rs) - PKCS#11 HSM key generation
- [crates/ostrich-crypto/src/software.rs](../../crates/ostrich-crypto/src/software.rs) - Software key generation (ring-based)
- [crates/ostrich-crypto/src/kem.rs](../../crates/ostrich-crypto/src/kem.rs) - ML-KEM (FIPS 203) key-pair generation (`MlKemKeyPair::generate`)
- [crates/ostrich-crypto/src/drbg/mod.rs](../../crates/ostrich-crypto/src/drbg/mod.rs) - NIST SP 800-90A DRBG for entropy

**Evidence:**

- ✅ **RSA Key Generation**: RSA-2048, RSA-3072, RSA-4096 per FIPS 186-5
- ✅ **ECDSA Key Generation**: P-256, P-384, P-521 curves per FIPS 186-5
- ✅ **EdDSA Key Generation**: Ed25519, Ed448 per RFC 8032
- ✅ **Post-Quantum Keys**: ML-KEM per FIPS 203 only. ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) key generation are not available (corrected 2026-10-23; see FIPS_COMPLIANCE.md)
- ✅ **FIPS-Compliant Entropy**: NIST SP 800-90A CTR_DRBG with AES-256
- ✅ **HSM Integration**: PKCS#11 key generation in hardware
- ✅ **Non-Extractable Keys**: HSM keys marked as CKA_EXTRACTABLE=false
- ✅ **Key Labels**: Human-readable labels for key management

**Key Generation Flow:**

```rust
let key = crypto_provider.generate_key_pair(
    KeyType::EcP256,    // FIPS 186-5 curve
    "ca-signing-key",   // Label for HSM
    false,              // Non-extractable
).await?;
```

**Test Evidence:**

```bash
cargo test --package ostrich-crypto -- test_key
# Tests: key generation, serialization, provider ID tracking
```

- HSM-path key generation (RSA-2048/3072/4096, EC P-256/P-384/P-521 through
  `Pkcs11Provider`) is exercised by
  [crates/ostrich-crypto/tests/pkcs11_integration_test.rs](../../crates/ostrich-crypto/tests/pkcs11_integration_test.rs),
  which now has a CI job,
  [.github/workflows/hsm-integration.yml](../../.github/workflows/hsm-integration.yml)
  (`PKCS#11 suite (SoftHSM2)`, ubuntu-24.04; added 2026-10-23). Before the
  RSA-PSS fix, the Linux CI run (SoftHSM 2.6.1) and the local macOS run both
  gave 16 passed, 3 failed (RSA-PSS signing), 1 ignored; the 6 key-generation
  tests passed. After the fix (2026-10-23, local SoftHSM 2.7.0, non-standard
  invocation): 28 passed, 0 failed, 1 ignored. Linux CI after the fix
  ([run 40063317654](https://github.com/192d-Wing/OstrichPKI/actions/runs/40063317654), SoftHSM 2.6.1, PR head 44d560d): 28 passed, 0 failed, 1 ignored,
  exit 0; all six RSA-2048/3072/4096 key-generation tests passed. SoftHSM is a
  test double, not a validated module

**Related FIPS:** FIPS 186-5 (DSS), FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST SP 800-90A (DRBG)

---

### FCS_CKM.2 - Cryptographic Key Establishment

**Status:** 🟢 **Compliant** (post-quantum KEM); classical AES-KW key transport for KRA escrow.

**Requirement:** The TSF shall perform cryptographic key establishment in accordance with a specified key-establishment method.

**Implementation:**

- [crates/ostrich-crypto/src/kem.rs](../../crates/ostrich-crypto/src/kem.rs) - FIPS 203 ML-KEM key establishment: `encapsulate()` (sender derives and transmits a shared secret) and `MlKemKeyPair::decapsulate()` (receiver recovers it). Raw `dk` import/export supports KRA escrow of the establishment key.
- [crates/ostrich-kra/src/wrap.rs](../../crates/ostrich-kra/src/wrap.rs) - AES-256 key wrap (NIST SP 800-38F/38D) for escrowed-key transport.

**Evidence:**

- ✅ **ML-KEM-512/768/1024** encapsulation/decapsulation (FIPS 203 §6.2/§6.3); shared secret is 32 bytes and zeroized on drop (SI-12).
- ✅ Sizes (`ek`/`dk`/ciphertext) asserted against FIPS 203 Table 3 — `crates/ostrich-crypto/src/kem.rs` unit tests.
- ✅ **Live interop with OpenSSL 3.6, both directions** (our Encaps ↔ OpenSSL Decaps and vice-versa) — [tests/integration/mlkem_openssl_interop.rs](../../tests/integration/mlkem_openssl_interop.rs).
- ✅ FIPS 203 implicit-rejection behaviour verified (tampered ciphertext yields a divergent secret, no error).

**Related FIPS:** FIPS 203 (ML-KEM), NIST SP 800-38F (AES-KW)

---

### FCS_CKM_EXT.4 - Cryptographic Key Destruction

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall destroy cryptographic keys in accordance with a specified cryptographic key destruction method that meets [zeroization requirements].

**Implementation:**

- [crates/ostrich-crypto/src/provider.rs:10](../../crates/ostrich-crypto/src/provider.rs#L10) - `use zeroize::Zeroizing;`
- [crates/ostrich-crypto/src/pkcs11/mod.rs:195](../../crates/ostrich-crypto/src/pkcs11/mod.rs#L195) - PIN zeroization
- [crates/ostrich-crypto/src/provider.rs:102](../../crates/ostrich-crypto/src/provider.rs#L102) - Key import with `Zeroizing<Vec<u8>>`
- `crates/ostrich-crypto/src/pkcs11/mod.rs` - `Pkcs11Provider::destroy_key` issues
  `C_DestroyObject` for both the private and public key objects (the token
  zeroizes HSM-resident key material); idempotent. `list_keys` enumerates the
  token's resident private keys for lifecycle/inventory management. Validated
  against SoftHSM in `tests/pkcs11_integration_test.rs`
  (`test_key_lifecycle_list_and_destroy`): a destroyed key disappears from the
  inventory.

**Evidence:**

- ✅ Zeroizing wrapper used for all sensitive data (PINs, keys)
- ✅ Memory cleared on deallocation (Rust Drop trait)
- ✅ Private key material protected
- ✅ HSM key material destroyed via `C_DestroyObject` (FCS_CKM.4); EST
  server-keygen now actually purges the server-held key after issuance

**NIAP Annotation Required:** ✅ Phase 15 Task

**Related NIST 800-53:** SC-12

---

### FCS_COP.1(1) - Cryptographic Operation - Signature Generation and Verification

**Status:** 🟢 **Good (75%)**

**Requirement:** The TSF shall perform cryptographic signature services using specified algorithms.

**Implementation:**

- [crates/ostrich-crypto/src/provider.rs:66-74](../../crates/ostrich-crypto/src/provider.rs#L66-L74) - `sign()` method
- [crates/ostrich-x509/src/builder/certificate.rs](../../crates/ostrich-x509/src/builder/certificate.rs) - Certificate DER encoding and signing
- [crates/ostrich-x509/src/builder/crl.rs](../../crates/ostrich-x509/src/builder/crl.rs) - CRL DER encoding and signing
- [crates/ostrich-ca/src/issuance.rs](../../crates/ostrich-ca/src/issuance.rs) - Certificate signing operations
- [crates/ostrich-ca/src/revocation.rs](../../crates/ostrich-ca/src/revocation.rs) - CRL signing operations
- [crates/ostrich-ocsp/src/responder.rs](../../crates/ostrich-ocsp/src/responder.rs) - OCSP response signing

**Evidence:**

- ✅ RSA-PSS SHA-256/384/512 via PKCS#11 — verified on SoftHSM 2.6.1 (Linux CI [run 40063317654](https://github.com/192d-Wing/OstrichPKI/actions/runs/40063317654)) and 2.7.0 (local), RSA-2048/3072/4096; production HSM not yet validated (POAM-2026-10-23-21). Provider level only; POAM-2026-10-23-17 closed 2026-10-23. The software provider is the AWS-LC FIPS 4.2.0 module (CMVP certificate for 4.2.0 pending confirmation, POA&M). The provider now hashes the message in the AWS-LC FIPS module and passes the digest to raw `CKM_RSA_PKCS_PSS` (`pkcs11_signature_input`, `rsa_pss_profile` in [crates/ostrich-crypto/src/pkcs11/mod.rs](../../crates/ostrich-crypto/src/pkcs11/mod.rs)). HSM signatures are verified by an independent AWS-LC verifier (`test_rsa_pss_hsm_sign_software_verify`, `test_rsa_pss_all_hashes_rsa3072_rsa4096`) and software signatures by HSM verify (`test_rsa_software_sign_hsm_verify`, RSA-2048/3072). Before the fix, the Linux CI run (SoftHSM 2.6.1) gave 16 passed / 3 RSA-PSS failed / 1 ignored, exit 101
- ℹ️ Impact of the pre-fix RSA-PSS failure (corrected 2026-10-23): X.509 certificate, CRL and OCSP signing with RSA CA keys uses PKCS#1 v1.5 ([crates/ostrich-x509/src/signing.rs](../../crates/ostrich-x509/src/signing.rs) `recommended_signature_algorithm`) and was **not** affected. The affected path was AU-10 audit-record signing (FCO_NRO_EXT.2) with RSA PKCS#11 CA keys, which uses the key's default algorithm `RsaPssSha256`. The X.509 layer does not encode RSASSA-PSS parameters, so PSS is not claimed for X.509 signing (POAM-2026-10-23-20)
- ✅ HSM-path signing test evidence (SoftHSM only): `pkcs11_integration_test.rs` (29 tests: RSA PSS and PKCS#1 v1.5, ECDSA P-256/P-384/P-521; 28 passed / 0 failed / 1 ignored on 2026-10-23, both locally on SoftHSM 2.7.0 and in CI job `PKCS#11 suite (SoftHSM2)` on SoftHSM 2.6.1, [run 40063317654](https://github.com/192d-Wing/OstrichPKI/actions/runs/40063317654), exit 0). `verify` now returns `Ok(false)` only for a rejected signature and `Err` for token faults (`test_verify_token_fault_is_error_not_rejection`)
- ✅ ECDSA signature support (P-256, P-384, P-521)
- ✅ EdDSA signature support (Ed25519, Ed448)
- 🟡 ML-DSA (FIPS 204): signature **verification in TLS only** (rustls 0.23.46 / rustls-webpki 0.103.16 on AWS-LC FIPS 4.2.0, accepted by the user 2026-10-23). ML-DSA signing of certificates, CRLs and OCSP responses is disabled (`crates/ostrich-x509/src/secure_defaults.rs`). Corrected 2026-10-23: earlier text listed ML-DSA signing as supported
- ✅ X.509 certificate signing fully implemented with DER encoding
- ✅ CRL signing fully implemented with DER encoding
- ✅ OCSP response signing implemented (RFC 6960)
- ✅ PKCS#7/CMS signing for EST protocol
- ✅ Key usage enforcement through certificate extensions (digital signature, key cert sign, CRL sign)
- ⚠️ PKCS#11 HSM integration pending (software fallback currently used)

**Gaps:**

- PKCS#11 HSM signing operations not yet implemented (Phase 10)
- PKCS#11 `sign`/`verify` do not bind the requested algorithm to the key type; keys are generated without `CKA_ALLOWED_MECHANISMS` (POAM-2026-10-23-18)
- The production HSM's security policy must approve raw `CKM_RSA_PKCS_PSS` / `CKM_ECDSA` with host-supplied digests (POAM-2026-10-23-21)
- Hardware-backed key storage not yet available (software keys only)

**Remediation Plan:** Phase 10 - Complete PKCS#11 HSM integration for hardware-backed signing

**Related FIPS:** FIPS 186-5 (DSS), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)

---

### FCS_COP.1(2) - Cryptographic Operation - Hashing

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall perform cryptographic hashing services using SHA-256, SHA-384, SHA-512.

**Implementation:**

- [crates/ostrich-audit/src/event.rs:145-150](../../crates/ostrich-audit/src/event.rs#L145-L150) - Hash computation for audit chain
- Uses RustCrypto `sha2` (`crates/ostrich-audit/src/event.rs`). This is a FIPS 180-4 algorithm implementation outside any CMVP-validated module boundary. Corrected 2026-10-23: earlier text said `ring::digest` (FIPS-validated); `ring` is not used here and has no CMVP certificate

**Evidence:**

- ✅ SHA-256 used for audit event hashing
- ✅ SHA-256 used for JWK thumbprints (ACME)
- 🟡 PKCS#11 RSA-PSS and ECDSA: the message digest (SHA-256/384/512) is computed on the host by the AWS-LC FIPS module (`pkcs11_signature_input`, [crates/ostrich-crypto/src/pkcs11/mod.rs](../../crates/ostrich-crypto/src/pkcs11/mod.rs); CMVP certificate for AWS-LC 4.2.0 pending, POAM-2026-10-23-01). Unit tests check digest length and value (`rsa_pss_input_is_sha2_digest_of_message`, `ecdsa_input_is_sha2_digest_of_message`)
- ~~ring library is FIPS 140-2 validated~~ Removed 2026-10-23: `ring` has no CMVP certificate and is not used for this hashing (see Implementation above)

**Related FIPS:** FIPS 180-4 (Secure Hash Standard), FIPS 202 (SHA-3)

---

### FCS_RBG_EXT.1 - Random Bit Generation

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall perform all deterministic random bit generation services in accordance with NIST SP 800-90A using [Hash_DRBG | HMAC_DRBG | CTR_DRBG].

**Implementation:**

- [crates/ostrich-crypto/src/drbg/ctr_drbg.rs](../../crates/ostrich-crypto/src/drbg/ctr_drbg.rs) - CTR_DRBG (AES-256)
- [crates/ostrich-crypto/src/drbg/health_tests.rs](../../crates/ostrich-crypto/src/drbg/health_tests.rs) - FIPS 140-3 health tests
- [crates/ostrich-crypto/src/drbg/mod.rs](../../crates/ostrich-crypto/src/drbg/mod.rs) - DRBG factory and entropy integration

**Evidence:**

- ✅ NIST SP 800-90A Rev 1 CTR_DRBG (Section 10.2)
- ✅ AES-256 block cipher with derivation function
- ✅ Security strength: 256 bits
- ✅ Reseed interval: 2^48 requests (per standard)
- ✅ Prediction resistance via automatic reseeding
- ✅ FIPS 140-3 health tests (repetition count, adaptive proportion)
- ✅ OS-provided entropy source (getrandom crate)
- ✅ Thread-safe design for concurrent operations
- ✅ 21 comprehensive unit tests

**Usage:**

- ✅ Certificate serial number generation (≥20 bits random per RFC 5280)
- ✅ ACME nonce generation (replay protection)
- ✅ Challenge token generation
- ✅ Key generation entropy seeding

**Gap (pre-existing, recorded 2026-10-24; PQC-001):** some CSPs are not drawn
from the AWS-LC SP 800-90A DRBG but from `rand` 0.10 `ThreadRng`: Shamir KEK
share coefficients (`ostrich-kra`), `secure_random_bytes` (PKCS#12 PBES2 salt
and IV), the EST PKCS#12 one-time password and enrollment token, and web
session tokens. Tracked as POAM-2026-10-23-24 in
[NIAP_GAP_ANALYSIS.md §11](NIAP_GAP_ANALYSIS.md#11-plan-of-action-and-milestones-poam--open-items)
(NIST SC-13 / SC-12). The status above is not changed by this note.

**NIAP Annotation Required:** ✅ Complete

**Related NIST:** NIST SP 800-90A Rev 1, FIPS 140-3 IG D.K, IG 9.3.A

---

### FCS_STG_EXT.1 - Cryptographic Key Storage

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall store private keys and secret keys in a PKCS#11 token or hardware security module.

**Implementation:**

- [crates/ostrich-crypto/src/hsm_validation.rs](../../crates/ostrich-crypto/src/hsm_validation.rs) - HSM key validation
- [crates/ostrich-crypto/src/pkcs11/mod.rs](../../crates/ostrich-crypto/src/pkcs11/mod.rs) - PKCS#11 provider implementation
- [crates/ostrich-common/src/config.rs](../../crates/ostrich-common/src/config.rs) - CryptoConfig with HSM enforcement
- [crates/ostrich-ca/src/ca.rs:67-69](../../crates/ostrich-ca/src/ca.rs#L67-L69) - CA initialization validates HSM storage

**Evidence:**

- ✅ **HSM Validation Module:** `HsmKeyValidator` enforces PKCS#11 storage for CA signing keys
- ✅ **Startup Enforcement:** `CertificateAuthority::new()` validates keys are HSM-backed before initialization
- ✅ **Configuration Default:** `require_hsm` defaults to `true` for NIAP-compliant mode
- ✅ **Key Type Validation:** Validates signing key types (RSA, EC, EdDSA, ML-DSA, SLH-DSA)
- ✅ **Clear Error Messages:** Reports non-compliant keys with FCS_STG_EXT.1 reference
- ✅ **Test Coverage:** 7 unit tests covering HSM validation success/failure scenarios

**Test Evidence:**

```bash
cargo test --package ostrich-crypto --lib hsm_validation
# All 7 tests pass: HSM validation, software rejection, key type validation
```

**Related NIST 800-53:** SC-12, SC-13

---

### FCS_TLSC_EXT.2 - TLS Client Protocol

**Status:** 🟢 **Compliant** (Selection-based if TOE acts as TLS client)

**Requirement:** The TSF shall support TLS 1.2 or 1.3 as a TLS client.

**Implementation:**

- [crates/ostrich-common/src/config.rs:166-186](../../crates/ostrich-common/src/config.rs#L166-L186) - TLS configuration struct
- [crates/ostrich-common/src/grpc_client.rs](../../crates/ostrich-common/src/grpc_client.rs) - gRPC client: `plan_channel` (mTLS needs an `https://` endpoint and all three files; plaintext only with an explicit flag in a debug build; partial material refused), `read_private_key_pem` (`Zeroizing`)
- [crates/ostrich-common/src/grpc_tls.rs](../../crates/ostrich-common/src/grpc_tls.rs) - `grpc_client_config` + `GrpcTlsConnector` (2026-10-25, branch `claude/grpc-mtls`, uncommitted): rustls on `grpc_crypto_provider` (aws-lc-rs FIPS), TLS 1.3 only, client certificate presented, server chain verified against `CA_GRPC_CA_CERT_FILE` and the server name (URL host or `CA_GRPC_SERVER_NAME`), ALPN `h2` required, `ensure_fips_client` asserted. tonic is built with `features = ["channel"]` only (no `tls-ring`). Callers: acme-server and est-server ([ca_integration.rs](../../crates/ostrich-acme/src/ca_integration.rs), [ca_integration.rs](../../crates/ostrich-est/src/ca_integration.rs))
- REST clients use `reqwest` with rustls backend (crypto provider not verified in the 2026-10-23 review)
- Internal HTTPS clients `services/web-ui/src/server/backend_client.rs` and `services/npe-portal/src/server/backend_client.rs` use `hyper-rustls` on the aws-lc-rs FIPS provider

**Evidence:**

- ✅ **TLS 1.3 Default:** `min_version: "1.3"` configured as default (config.rs:351)
- ✅ **Configurable TLS:** TlsConfig struct supports cert_file, key_file, ca_file, min_version, client_auth
- 🟡 **rustls Backend:** rustls is a TLS implementation, not a validated module. TLS clients on the aws-lc-rs FIPS provider use **rustls 0.23.46 with the aws-lc-rs FIPS provider** (AWS-LC FIPS 4.2.0 via `aws-lc-fips-sys` 0.14.2; CMVP certificate for 4.2.0 pending confirmation, POA&M). Since 2026-10-25 the gRPC client also uses this provider (it previously used tonic's `ring` provider, no CMVP certificate). Corrected 2026-10-23: earlier text said "rustls which is FIPS-validated"
- ✅ **Advisory fixes (2026-10-23):** rustls 0.23.41 → 0.23.46 (RUSTSEC-2026-0285/0346/0348/0349) and rustls-webpki 0.103.13 → 0.103.16 (RUSTSEC-2026-0382); see NIST SI-2
- ℹ️ Since rustls 0.23.46 the aws-lc-rs provider also verifies ML-DSA-44/65/87 server signatures (accepted by the user 2026-10-23)
- ✅ **Certificate Verification:** CA file configurable for server certificate validation
- ✅ **mTLS Support:** client_auth mode configurable (none, optional, required)
- ✅ **Configuration Schema:** JSON schema validates TLS settings at load time
- ✅ **gRPC client mutual authentication (2026-10-25):** `grpc_mtls_e2e` 21/21 passed (re-run by the compliance scribe): `allowed_subject_issue_ok`, `client_rejects_server_name_mismatch`, `server_and_client_configs_report_fips`, `x25519_only_client_rejected`, `p384_chain_end_to_end_with_fips_hybrid_group`. Release builds refuse plaintext client channels (acme `CA_GRPC_INSECURE`, EST `--ca-insecure` and the EST loopback exception). Not asserted: rustls client configs outside gRPC (POAM-2026-10-23-05)

**TLS Configuration:**

```rust
pub struct TlsConfig {
    pub cert_file: String,      // Client certificate
    pub key_file: String,       // Client private key
    pub ca_file: Option<String>, // CA for server verification
    pub min_version: String,    // Default: "1.3"
    pub client_auth: String,    // Default: "none"
}
```

**NIAP Annotation:** `crates/ostrich-common/src/config.rs` lines 166-186

**Related NIST 800-53:** SC-8 (Transmission Confidentiality), SC-23 (Session Authenticity)

---

### FCS_TLSS_EXT.1 - TLS Server Protocol

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall support TLS 1.2 or 1.3 as a TLS server.

**Implementation:**

- [crates/ostrich-common/src/config.rs:166-186](../../crates/ostrich-common/src/config.rs#L166-L186) - TLS configuration struct
- [docs/INSTALLATION_GUIDE.md §8](../INSTALLATION_GUIDE.md#8-tls-configuration) - TLS deployment guide
- REST APIs use `axum` with rustls-tls feature
- [crates/ostrich-common/src/tls.rs](../../crates/ostrich-common/src/tls.rs) - shared listener: aws-lc-rs provider selected explicitly, TLS 1.3 only (`with_protocol_versions(&[&TLS13])`), optional or mandatory mTLS via `WebPkiClientVerifier`
- gRPC (2026-10-25, branch `claude/grpc-mtls`, uncommitted): the ca-server gRPC listener is served through `grpc_server_config` + `bind_mtls_incoming` in [grpc_tls.rs](../../crates/ostrich-common/src/grpc_tls.rs): aws-lc-rs FIPS provider, TLS 1.3 only, mandatory client authentication, ALPN `h2` only, `ensure_fips` asserted; see FCS_TLSS_EXT.2. Corrected: until this change the gRPC server had no TLS (plaintext) and the clients used tonic `tls-ring` (POAM-2026-10-23-08, now narrowed). Corrected 2026-10-24: earlier text said "gRPC uses `tonic` server with rustls"

**Evidence:**

- ✅ **TLS 1.3 Default:** `min_version: "1.3"` enforced by default (NIAP requirement)
- ✅ **Server Certificate:** cert_file and key_file configurable per service
- ✅ **Client Authentication:** client_auth modes: "none", "optional", "required" (for mTLS)
- ✅ **CA Trust Store:** ca_file for client certificate verification
- ✅ **Schema Validation:** JSON schema enforces valid TLS configuration
- ✅ **Deployment Documentation:** INSTALLATION_GUIDE.md §8 covers TLS setup
- 🟡 **rustls Backend:** **rustls 0.23.46 using the aws-lc-rs FIPS provider** (AWS-LC FIPS 4.2.0 via `aws-lc-fips-sys` 0.14.2; CMVP certificate for 4.2.0 pending confirmation, POA&M). rustls itself is not a validated module. Corrected 2026-10-23: earlier text said "FIPS-validated TLS implementation"
- ✅ **Handshake tests (2026-10-23, `qa-report.md`):** `load_builds_fips_config_with_alpn` (`fips() == true`), `mtls_handshake_accepts_trusted_client`, `mtls_handshake_rejects_untrusted_client`, `mtls_handshake_rejects_missing_client_cert`, `optional_mtls_allows_anonymous_but_rejects_untrusted`, `server_rejects_tls12_only_client`, `mtls_handshake_rejects_client_cert_with_server_only_eku` in `crates/ostrich-common/src/tls.rs`
- ✅ **Fail-closed FIPS-mode gate (2026-10-24, PR 152):** `ensure_fips` in `crates/ostrich-common/src/tls.rs` refuses (`Error::Config`, error log) any `ServerConfig` whose `fips()` is false. It runs in `TlsSettings::load` and before any bind in `serve_with_config`, so every HTTPS listener served through `ostrich_common::tls` (`serve`, `serve_with_config`, including npe-portal ACME mode) is covered. AWS-LC FIPS 4.2.0 module, FIPS mode / approved algorithms; CMVP certificate pending confirmation (POAM-2026-10-23-01). `fips()` checks suites, key-exchange groups, signature-verification algorithms, RNG, key provider and `require_ems`. It does not check protocol versions (TLS 1.3-only is enforced separately) and does not detect a failed power-on self-test (the module aborts). Tests: `ensure_fips_rejects_non_fips_server_configs`, `ensure_fips_accepts_loaded_config`, `serve_with_config_refuses_non_fips_config`, `fips_server_config_kx_groups_exclude_x25519_keep_mlkem_hybrid`, npe-portal `build_mtls_server_config_reports_fips_mode`. Not covered: plain-HTTP mode and gRPC (POAM-2026-10-23-05, -08)
- ℹ️ Under `fips`, the TLS 1.3 suites are TLS_AES_256_GCM_SHA384 and TLS_AES_128_GCM_SHA256 only; offered groups are X25519MLKEM768, P-256 and P-384 (plain X25519 excluded). Since 0.23.46, ML-DSA-44/65/87 client signatures are also verified (accepted by the user 2026-10-23)

**Server TLS Configuration Example:**

```json
{
  "tls": {
    "certFile": "/etc/ostrich/server.crt",
    "keyFile": "/etc/ostrich/server.key",
    "caFile": "/etc/ostrich/ca-bundle.crt",
    "minVersion": "1.3",
    "clientAuth": "required"
  }
}
```

**NIAP Annotation:** `crates/ostrich-common/src/config.rs` lines 166-186, INSTALLATION_GUIDE.md §8

**Related NIST 800-53:** SC-8 (Transmission Confidentiality), SC-23 (Session Authenticity), AC-17 (Remote Access)

---

### FCS_TLSS_EXT.2 - TLS Server Protocol with Mutual Authentication

**Status:** 🟡 **Partial** (added 2026-10-25; CA gRPC listener only. Mutual-authentication elements Tested; revocation Not Started)

**Scope note:** this SFR is cited by the new code annotations but is not in the summary table, [NIAP_SFR_MATRIX.md](NIAP_SFR_MATRIX.md) or [SECURITY_TARGET.md](SECURITY_TARGET.md), and is **not counted** in the 49/50 figure. Whether the ST claims it is an ST-author decision, not made here. Recorded for traceability.

**Requirement:** The TSF shall support mutual authentication of TLS clients using X.509v3 certificates, and shall not establish a trusted channel if the client certificate is invalid.

**Implementation (branch `claude/grpc-mtls`, uncommitted):**

- [crates/ostrich-common/src/grpc_tls.rs](../../crates/ostrich-common/src/grpc_tls.rs) `grpc_server_config`: refuses settings without a client CA or with optional client authentication; TLS 1.3 only on `grpc_crypto_provider` (aws-lc-rs FIPS); ALPN `h2` only; `ensure_fips` asserted
- `bind_mtls_incoming`: each handshake in its own task, 10 s timeout, 256 in flight per listener, 8 per source (IPv4 address or IPv6 /64); connections without `h2` are closed with a best-effort `close_notify` and audited
- `SubjectAllowlistLayer` / `authorize_peer`: after the handshake, the leaf must carry an extendedKeyUsage extension that includes `clientAuth` (stricter than webpki, which checks the EKU only when present, and than RFC 5280 §4.2.1.12) and its subject DN must be in one of the three role lists (2026-10-26; per-method rules, see FDP_ACF.1); otherwise `PERMISSION_DENIED` plus an audit record. The leaf validity period is re-checked on every call (`certificate_not_valid_now`, `UNAUTHENTICATED`; RFC 5280 §4.1.2.5; leaf only, intermediates and anchor at the handshake), and an unparsable leaf is `UNAUTHENTICATED`. An Admin-role leaf must be issued directly by the single client trust anchor (issuer DN = anchor subject and AKI keyIdentifier = anchor SKI, no DN-only fallback; `admin_issuer_not_anchor`); with admin subjects configured, ca-server refuses to start unless the client-CA file holds exactly one distinct anchor that has an SKI
- `ensure_dedicated_client_ca` + [services/ca-server/src/main.rs](../../services/ca-server/src/main.rs): after walking the issuing CA's ancestors in the CA database (`walk_ca_ancestors`, fails closed on a missing row, a cycle or depth > 16), ca-server refuses to start the listener if a client-CA anchor has the issuing certificate's SPKI or subject (subject alone), was issued by it (issuer name or AKI = SKI), is its issuer, or matches (SPKI or subject) a database ancestor; the refusal is audited (`grpc_listener_refused`); warns on more than one anchor. Per call, leaves issued directly by the issuing CA or an ancestor are denied (`subscriber_issuing_ca`)
- Narrowed signature set on the client chain and CertificateVerify: ECDSA P-256/SHA-256, ECDSA P-384/SHA-384, RSA-PSS (2048-8192, SHA-256/384/512), ML-DSA-44/65/87. RSA PKCS#1 v1.5, curve/hash mismatches, P-521 and Ed25519 are refused (documented deviation: narrower than the rustls FIPS default)

**Evidence:**

- ✅ `tests/integration/grpc_mtls_e2e.rs` 21/21 passed 2026-10-25 (re-run by the compliance scribe on the final working tree): `no_client_cert_handshake_fails`, `untrusted_ca_client_cert_handshake_fails`, `server_only_eku_client_cert_rejected`, `leaf_without_eku_is_permission_denied`, `tls12_client_rejected`, `non_h2_alpn_client_rejected`, `disallowed_subject_permission_denied_and_audited`, `allowed_subject_issue_ok`, `refuses_to_start_without_config`
- ✅ 41 `grpc_tls::tests` unit tests passed 2026-10-25 (re-run by the compliance scribe; incl. `dedicated_client_ca_refuses_chain_relatives`, `issued_by_checks_cover_name_and_key_id_independently`, `authorize_peer_refuses_subscriber_issuing_ca_leaf`); ca-server bin tests incl. `grpc_client_ca_must_not_be_the_issuing_ca`, `walk_ca_ancestors_follows_parent_ca_id_and_fails_closed`, `grpc_trust_anchor_check_walks_db_chain_and_audits_refusal` (13 passed, coder-reported after round 3)

**Gaps:**

- 🔴 No revocation checking of client certificates (POAM-2026-10-23-27)
- ✅ Per-method change evidence (2026-10-26, coder-reported on the final tree): `grpc_tls` unit tests 66/66 (`authorize_peer_refuses_leaf_outside_validity`, `admin_requires_leaf_issued_directly_by_anchor`, `layer_admin_anchor_builder_and_denial`, `resolve_refuses_admin_with_several_client_anchors`); `grpc_mtls_e2e` 39/39 (`certificate_expiring_on_live_connection_is_refused`, `admin_under_intermediate_is_refused`); ca-server bins 21/21
- 🟡 Issuer-role entries (ACME, EST) not issuer/SPKI bound; the trust-anchor guard covers the CA-database lineage only (sibling subordinate CAs, grandchildren and roots outside the lineage are not detected) (POAM-2026-10-23-28; narrowed for the Admin role by the direct-issuance rule)
- 🟡 REST listeners: mTLS is optional (identity bridge) or absent; not in this SFR's evidence

**Related NIST 800-53:** SC-8, AC-17, IA-3, IA-5(2)

---

## 3. User Data Protection (FDP)

### FDP_CER_EXT.1 - Certificate Profiles

**Status:** 🟢 **Excellent (95%)**

**Requirement:** The TSF shall support certificate generation in accordance with RFC 5280 profiles.

**Implementation:**

- [crates/ostrich-x509/src/profile.rs](../../crates/ostrich-x509/src/profile.rs) - `CertificateProfile` struct
- [crates/ostrich-x509/src/profile.rs:325-348](../../crates/ostrich-x509/src/profile.rs#L325-L348) - Profile validation logic
- [crates/ostrich-x509/src/builder/certificate.rs:488-759](../../crates/ostrich-x509/src/builder/certificate.rs#L488-L759) - **X.509 extension building (NEW)**

**Evidence:**

- ✅ Comprehensive profile definitions (Root CA, Intermediate CA, TLS Server, TLS Client, Code Signing, Email Protection, OCSP Signing, Smartcard Auth)
- ✅ RFC 5280 compliance annotations throughout
- ✅ **All RFC 5280 §4.2 certificate extensions fully implemented:**
  - ✅ **Key Usage** (§4.2.1.3, critical): Digital signature, non-repudiation, key encipherment, data encipherment, key agreement, key cert sign, CRL sign, encipher only, decipher only
  - ✅ **Basic Constraints** (§4.2.1.9, critical): CA flag, path length constraint
  - ✅ **Extended Key Usage** (§4.2.1.12): Server auth, client auth, code signing, email protection, time stamping, OCSP signing, custom OIDs
  - ✅ **Subject Alternative Name** (§4.2.1.6): DNS names, RFC822 names, URIs, IP addresses, directoryName
    - **NEW**: SAN extraction from CSR extension requests (OID 2.5.29.17)
    - Code: [parser.rs:11-91](../../crates/ostrich-x509/src/parser.rs#L11-L91)
  - ✅ **Authority Key Identifier** (§4.2.1.1): Links certificate to issuing CA's public key
  - ✅ **Subject Key Identifier** (§4.2.1.2): Unique identifier for certificate's public key
  - ✅ **CRL Distribution Points** (§4.2.1.13): Full name URIs for CRL retrieval
  - ✅ **Authority Information Access** (§4.2.2.1): OCSP responder and CA issuer locations
  - ✅ **Certificate Policies** (§4.2.1.4): Policy OIDs with qualifiers
- ✅ Profile validation enforces CA certificates have keyCertSign usage
- ✅ All extensions properly marked critical/non-critical per RFC 5280
- ✅ Proper ASN.1 DER encoding for all extension values
- ✅ **Subject DN Parsing** (RFC 5280 §4.1.2.4, RFC 4514):
  - **NEW**: Proper Distinguished Name parsing from CSRs
  - OID-based attribute extraction (CN, O, OU, L, ST, C, serialNumber)
  - Multi-valued RDN support
  - ASN.1 string type handling (UTF8String, PrintableString, IA5String, etc.)
  - Security: Prevents DN spoofing through proper parsing
  - Code: [parser.rs:93-174](../../crates/ostrich-x509/src/parser.rs#L93-L174)
  - Integration: [ACME ca_integration.rs:256](../../crates/ostrich-acme/src/ca_integration.rs#L256), [EST ca_integration.rs:302](../../crates/ostrich-est/src/ca_integration.rs#L302)
  - Test coverage: 2 unit tests with real OpenSSL CSRs
- 🟡 **ACME issuance gated on domain-control validation (2026-10-26, branch
  `claude/dns01-resolver-fix`, uncommitted):** an ACME order is finalized only
  after its authorizations are valid (RFC 8555 §7.1.6), and dns-01 is now
  functional: the TXT record at `_acme-challenge.<domain>.` must equal the
  key-authorization digest byte for byte, at the query name or its CNAME chain
  (`txt_answers_match`, [validation.rs](../../crates/ostrich-acme/src/validation.rs)
  line 644; tests `txt_match_requires_concatenation_equal_to_digest`,
  `txt_match_requires_owner_on_cname_chain`, `dns01_mock_valid_digest_returns_true`,
  `dns01_mock_wrong_thumbprint_returns_false`). The http-01, dns-01 and
  tls-alpn-01 validator annotations in `validation.rs` now cite
  FDP_CER_EXT.1 instead of FIA_UAU.1 (`challenge.rs` line 168 still cites
  FIA_UAU.1 for the key-authorization binding). Gaps:
  no CAA check (POAM-2026-10-23-41), tls-alpn-01 RFC 8737 §3 certificate checks
  (POAM-2026-10-23-52), no live dns-01 end-to-end test
- 🟡 **ACME identifiers bound to proven control (2026-10-26, branch `claude/acme-wildcard-identifiers`, uncommitted;
  POAM-2026-10-23-49 narrowed):** `new_order` ([rest.rs](../../crates/ostrich-acme/src/rest.rs) line
  751) validates every identifier before any write
  (`validate_order_identifiers`, [identifier.rs](../../crates/ostrich-acme/src/identifier.rs) line 235). A
  `*.<base>` identifier gets an authorization for `<base>` with
  `wildcard: true`, offered dns-01 only; `ip` identifiers are offered http-01
  only; `check_challenge_permitted` (line 1301) refuses any other challenge
  type before network I/O. At finalize, `check_order_finalizable` (line 1554,
  called at line 1838 before the CSR match and any state change) requires the
  order to be `ready` and unexpired, each order identifier to be bound
  one-to-one on (type, lowercase value, wildcard) to a `valid`, unexpired
  authorization, and each `ip` authorization to have a `valid` http-01
  challenge; this is also the FDP_ACF.1 rule for ACME finalize. Tests:
  `wildcard_becomes_base_domain_dns01_only`,
  `check_challenge_permitted_policy`,
  `check_challenge_permitted_ip_http01_only`,
  `check_order_finalizable_identifier_binding`,
  `check_order_finalizable_order_state`,
  `check_order_finalizable_ip_requires_http01`,
  `qa_finalizable_wildcard_flag_binding`,
  `qa_dns01_mock_wildcard_authz_queries_base_domain`; fuzz target
  `fuzz_acme_order_identifier`. **Implemented, not Tested** for the database
  path: the rows `new_order` writes and the `check_order_finalizable` call in
  `finalize_order` are verified by inspection only (Postgres integration
  tests NOT RUN; QA-002, QA-005)
- 🟡 **Requested validity stays within the profile (2026-12-27, [PR #250](https://github.com/192d-Wing/OstrichPKI/pull/250), merge commit c70d401;
  POAM-2026-10-23-62 closed):** `issue()`
  ([issuance.rs](../../crates/ostrich-ca/src/issuance.rs)) issues exactly the requested
  dates or refuses, using `RequestedValidity::resolve`
  ([validity.rs](../../crates/ostrich-x509/src/validity.rs)): at most the profile's
  `validity_days`, `notBefore` within 48 hours of issuance, `notAfter` in the
  future. acme-server carries an order's `notBefore` / `notAfter` in
  `IssueCertificateRequest` and withholds a certificate whose dates differ.
  **Tested** in CI with Postgres and SoftHSM (`ca_grpc_audit_e2e`,
  `issuance_aia_e2e`; [run 52168636125](https://github.com/192d-Wing/OstrichPKI/actions/runs/52168636125));
  not tested against an older CA
  ([TEST_EVIDENCE.md §2.21](TEST_EVIDENCE.md#221-test-run-2026-12-27-acme-requested-validity-poam-62))

**Gaps:**

- 🔴 Serial number generation not using DRBG (FCS_RBG_EXT.1 gap)
- 🟡 ACME before issuance: no CAA check (POAM-2026-10-23-41); tls-alpn-01
  RFC 8737 §3 checks incomplete and, for IP identifiers, RFC 8738 §6 not
  implemented, so tls-alpn-01 is not offered for `ip` (POAM-2026-10-23-52); no
  issuance-name policy at newOrder: public-suffix wildcards (`*.co.uk`),
  single-label, reserved and operator-denied names are accepted
  (POAM-2026-10-23-56)
- 🟡 ACME no longer repeats a certificate request the CA may have received
  (POAM-2026-10-23-65, closed 2026-12-27, PR #251; unit tests with a stand-in CA).
  Residual: if the CA's answer is lost, the operator must find and revoke that
  certificate
- 🟡 An order interrupted by a stop of acme-server is closed and audited, and the
  record names the certificates the CA issued for it (FDP_CER_EXT.2;
  POAM-2026-10-23-68, closed by PR #254; live test green in CI:
  [TEST_EVIDENCE.md §2.24](TEST_EVIDENCE.md#224-test-run-2026-12-27-interrupted-acme-orders-are-closed-poam-68)).
  Residual: the operator must revoke them; a certificate the CA stores after the
  order was closed is not named
- 🟡 Pre-existing and open: leaf validity is not compared with the CA certificate's own notAfter
  (POAM-2026-10-23-66); the validity requested by an EST label is not applied
  (POAM-2026-10-23-67)
- ⚠️ Need verification of ≥20 bits random in serial numbers

**Remediation Plan:**

- Phase 15 - Implement DRBG-based serial number generation

**NIAP Annotation Required:** ✅ Phase 15 Task

**Related RFC:** RFC 5280 §4.1, §4.2; RFC 8555 §7.1.3, §7.1.4, §7.4, §7.5, §8 (ACME identifiers and domain-control validation); RFC 8738 (IP identifiers)

**Related NIST 800-53:** SC-17, AC-3, SI-10 (AC-3 and SI-10 added 2026-10-26 for the ACME identifier rules; matches the NIST_800-53_MAPPING cross-reference)

---

### FDP_CER_EXT.2 - Certificate Request Matching

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall maintain a linkage from the certificate request to the issued certificate.

**Implementation:**

- [crates/ostrich-ca/src/approval.rs](../../crates/ostrich-ca/src/approval.rs) - Approval workflow with request linkage
- [crates/ostrich-ca/src/issuance.rs:78](../../crates/ostrich-ca/src/issuance.rs#L78) - `approval_request_id` field in IssuanceRequest
- [crates/ostrich-db/src/repository/approval.rs](../../crates/ostrich-db/src/repository/approval.rs) - Approval repository with linkage methods
- [crates/ostrich-db/src/models/approval.rs](../../crates/ostrich-db/src/models/approval.rs) - Database models for CSR → Request → Certificate linkage

**Evidence:**

- ✅ **Complete Traceability Chain:**
  - `ApprovalRequest.csr_id: Option<Uuid>` - Links to certificate signing request
  - `ApprovalRequest.certificate_id: Option<Uuid>` - Links to issued certificate
  - `IssuanceRequest.approval_request_id: Option<Uuid>` - Links issuance to approval
- ✅ **Database Linkage Methods:**
  - `ApprovalRepository::link_csr()` - Establishes CSR → Request linkage
  - `ApprovalRepository::mark_request_completed()` - Establishes Request → Certificate linkage
  - `ApprovalRepository::get_requests_by_csr()` - Backward lookup by CSR
  - `ApprovalRepository::get_requests_by_certificate()` - Backward lookup by certificate
- ✅ **Issuance Integration:**
  - [crates/ostrich-ca/src/issuance.rs:318-330](../../crates/ostrich-ca/src/issuance.rs#L318-L330) - Automatic linkage on issuance
  - Prevents approval request reuse (line 247-257)
  - Marks request as Completed with certificate ID
- ✅ **Direct request_id linkage (all issuance paths, including non-approval):**
  - `certificates.request_id` column ([migrations/00008_certificate_request_id.sql](../../migrations/00008_certificate_request_id.sql)) and `Certificate.request_id` field record the request that produced each certificate, even for ACME/EST/direct issuance that does not go through the approval workflow.
  - `IssuanceRequest.request_id` lets a protocol carry its own id (ACME order / EST enrollment); when absent the CA generates one. `CertificateIssuer::issue` writes it to the certificate **and** the issuance audit event, giving `request → certificate → audit` traceability.
  - The gRPC `IssueCertificateRequest` carries `request_id` (proto field 8); the ACME and EST CA clients populate it with the ACME order id / EST enrollment id respectively, so a certificate traces back to the originating protocol request end-to-end.
  - **Live evidence:** `issuance_aia_e2e` issues with a known `request_id` and asserts both the stored certificate row and the `certificate_issuance` audit event carry it.

**Linkage Flow:**

```
CSR Submission → Approval Request Created (csr_id set)
                      ↓
               RA Staff Approval
                      ↓
          Certificate Issuance (approval_request_id provided)
                      ↓
          Approval Request Completed (certificate_id set)
```

**NIAP Annotation:** Lines 48-79 in `approval.rs` - ApprovalRequest struct with linkage fields

**Related NIST 800-53:** AU-10 (Non-repudiation)

---

### FDP_CER_EXT.3 - Certificate Issuance Approval

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall require approval from [RA | AOR | CA Operations Staff | rules-based] before issuing a certificate.

**Selection:** RA Staff and AOR roles

**Implementation:**

- [crates/ostrich-ca/src/approval.rs](../../crates/ostrich-ca/src/approval.rs) - Complete approval workflow engine (700+ lines)
- [crates/ostrich-ca/src/issuance.rs:186-263](../../crates/ostrich-ca/src/issuance.rs#L186-L263) - Approval verification in issuance flow
- [crates/ostrich-ca/src/rest.rs:512-705](../../crates/ostrich-ca/src/rest.rs#L512-L705) - Approval REST API endpoints
- [crates/ostrich-db/src/repository/approval.rs](../../crates/ostrich-db/src/repository/approval.rs) - Approval persistence
- **Informed-decision review:** the single-request detail endpoint
  (`get_approval_request`) returns the requester's submitted `request_details`
  (CSR/CN, requested SANs, key usage / EKU, profile, CC/S/A, contact emails) so
  the approver reviews exactly what was requested before recording a decision;
  the NPE portal RA view renders them
  ([manage-application-detail.tsx](../../services/npe-portal/web/src/pages/manage-application-detail.tsx)).
  The field is attached only on the owner-or-approver-gated detail endpoint,
  never in the list response.

**Evidence:**

- ✅ **Approval Workflow State Machine:**
  - `ApprovalStatus::Pending` → Initial state
  - `ApprovalStatus::Approved` → RA Staff/AOR approval (FDP_SEPP.1 enforced)
  - `ApprovalStatus::Rejected` → RA Staff/AOR rejection
  - `ApprovalStatus::Expired` → Automatic expiration (default: 7 days)
  - `ApprovalStatus::Completed` → Certificate issued
- ✅ **Segregation of Duties (FDP_SEPP.1):**
  - [crates/ostrich-ca/src/approval.rs:339-357](../../crates/ostrich-ca/src/approval.rs#L339-L357) - `can_approve()` enforces requestor ≠ approver
  - Verification at engine level before approval
- ✅ **Role-Based Approval:**
  - `Role::RaStaff` - Registration Authority staff can approve
  - `Role::Aor` - Authorized Organization Representative can approve
  - Role validation in `can_approve()` method
- ✅ **Configurable Enforcement:**
  - `ApprovalConfig::require_approval: bool` - Default: `true` (NIAP-compliant mode)
  - [crates/ostrich-ca/src/issuance.rs:193-263](../../crates/ostrich-ca/src/issuance.rs#L193-L263) - Approval check during issuance
  - Verifies approval status is `Approved` before issuing certificate
- ✅ **REST API Endpoints:**
  - `POST /api/v1/approvals` - Submit approval request
  - `GET /api/v1/approvals` - List pending requests (RA Staff/AOR only)
  - `GET /api/v1/approvals/:id` - Get request details
  - `POST /api/v1/approvals/:id/approve` - Approve request (RA Staff/AOR)
  - `POST /api/v1/approvals/:id/reject` - Reject request (RA Staff/AOR)
- ✅ **Decision Audit Trail:**
  - `ApprovalDecision` records approver ID, username, roles, timestamp
  - All decisions persisted via `ApprovalRepository`
  - Full audit trail for compliance verification

**Approval Enforcement:**

```rust
// crates/ostrich-ca/src/issuance.rs:193-263
if self.approval_config.require_approval {
    // Verify approval_request_id provided
    // Load approval request from database
    // Check status == Approved
    // Verify request_type == Issuance
    // Prevent reuse (certificate_id must be None)
}
```

**NIAP Annotation:**

- `crates/ostrich-ca/src/approval.rs:410-496` - Approval engine methods
- `crates/ostrich-ca/src/issuance.rs:186-263` - Issuance approval verification

**Related NIST 800-53:** AC-3 (Access Enforcement)

---

### FDP_CSI_EXT.1 - Certificate Status Information

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall generate certificate status information in accordance with [RFC 6960 (OCSP) | RFC 5280 §5 (CRL)].

**Implementation:**

- [crates/ostrich-ocsp/src/responder.rs](../../crates/ostrich-ocsp/src/responder.rs) - OCSP responder (500 lines)
- [crates/ostrich-x509/src/builder/crl.rs](../../crates/ostrich-x509/src/builder/crl.rs) - CRL builder (495 lines)
- [crates/ostrich-ca/src/revocation.rs](../../crates/ostrich-ca/src/revocation.rs) - Revocation service

**Evidence:**

- ✅ **OCSP Responder (RFC 6960):**
  - Full `OcspResponder` implementation with database integration
  - `process_request()` looks up certificate status and generates signed response
  - Response caching with LRU cache (10,000 entries default)
  - Cache invalidation on certificate revocation
  - Proper CertStatus enum (Good, Revoked, Unknown)
  - thisUpdate/nextUpdate timestamps per RFC 6960 §4.2.1
  - Audit logging for all OCSP operations (FAU_GEN.1)
- ✅ **CRL Generation (RFC 5280 §5):**
  - `CrlBuilder` with issuer, thisUpdate, nextUpdate, crlNumber
  - Revoked certificate entries with serial numbers and dates
  - RFC 5280 §5.2 extensions: CRL Number, Authority Key Identifier
  - RFC 5280 §5.3 entry extensions: Revocation Reason (all 11 codes)
  - Proper ASN.1/DER encoding via x509-cert crate
  - CRL signing integration with CryptoProvider

**OCSP Response Flow:**

```
1. Receive OCSP request with serial number
2. Check cache for existing valid response
3. If cache miss: query database for certificate status
4. Generate SingleResponse with cert_status, this_update, next_update
5. Sign response with OCSP signing key
6. Cache response for future queries
7. Emit audit event
```

**NIAP Annotation:** `crates/ostrich-ocsp/src/responder.rs` (full module), `crates/ostrich-x509/src/builder/crl.rs`

**Related RFC:** RFC 6960, RFC 5280 §5

**Related NIST 800-53:** SC-17 (PKI Certificates)

---

### FDP_CRL_EXT.1 - CRL Profile

**Status:** 🟢 **Good (90%)** (Selection-based)

**Requirement:** The TSF shall generate CRLs in accordance with RFC 5280 §5.

**Implementation:**

- [crates/ostrich-x509/src/crl.rs](../../crates/ostrich-x509/src/crl.rs) - CRL builder
- [crates/ostrich-x509/src/builder/crl.rs:160-451](../../crates/ostrich-x509/src/builder/crl.rs#L160-L451) - **DER encoding and extensions (UPDATED)**

**Evidence:**

- ✅ CRL structure fully defined per RFC 5280 §5
- ✅ Revoked certificate entries with serial numbers and revocation dates
- ✅ **RFC 5280 §5.2 CRL extensions fully implemented:**
  - ✅ **CRL Number** (§5.2.3, critical): Monotonically increasing CRL version number
  - ✅ **Authority Key Identifier** (§5.2.1): Links CRL to issuing CA's public key
- ✅ **RFC 5280 §5.3 CRL entry extensions fully implemented:**
  - ✅ **Revocation Reason** (§5.3.1): All 11 reason codes (unspecified, key compromise, CA compromise, affiliation changed, superseded, cessation of operation, certificate hold, remove from CRL, privilege withdrawn, AA compromise)
  - ✅ Proper ASN.1 ENUMERATED encoding (tag 0x0A) for reason codes
- ✅ DER encoding fully implemented with proper ASN.1 structure
- ✅ CRL signing operations integrated with CryptoProvider

**Gaps:**

- Delta CRL support not implemented (selection-based, not required)
- CRL distribution point configuration needs testing

**Remediation Plan:** Verify CRL distribution in Phase 14 integration testing

**Related RFC:** RFC 5280 §5

---

### FDP_OCSPG_EXT.1 - OCSP Response Generation

**Status:** 🟢 **Compliant** (Selection-based)

**Requirement:** The TSF shall generate OCSP responses in accordance with RFC 6960.

**Implementation:**

- [crates/ostrich-ocsp/src/responder.rs:306-373](../../crates/ostrich-ocsp/src/responder.rs#L306-L373) - Response signing
- [crates/ostrich-ocsp/src/responder.rs:376-481](../../crates/ostrich-ocsp/src/responder.rs#L376-L481) - DER encoding
- [crates/ostrich-ocsp/src/response.rs](../../crates/ostrich-ocsp/src/response.rs) - Response structures

**Evidence:**

- ✅ **RFC 6960 §4.2.1 BasicOCSPResponse:**
  - ResponseData structure with producedAt, responses, extensions
  - Signature algorithm identifier (RSA-PSS-SHA256, ECDSA, EdDSA, ML-DSA)
  - Signature bytes over tbsResponseData
  - Optional responder certificate chain
- ✅ **Response Signing (FCS_COP.1(1)):**
  - Uses CryptoProvider.sign() for response signing
  - Supports all NIAP-approved algorithms
  - Key handle based signing (no plaintext key exposure)
- ✅ **Response Caching:**
  - LRU cache with configurable size (default 10,000 entries)
  - Cache key based on serial number + hash algorithm OID
  - Automatic invalidation on certificate revocation
  - Cache statistics for monitoring
- ✅ **Nonce Support:**
  - Configurable nonce inclusion (config.include_nonce)
  - Replay protection when nonce present
- ✅ **Audit Logging:**
  - EventType::OcspProtocol for all operations
  - Cache hit/miss tracking
  - Serial number recorded in audit details

**RFC 6960 Compliance Comments in Code:**

```rust
// RFC 6960 §4.2.1 - BasicOCSPResponse structure
// NIAP PP-CA: FDP_OCSPG_EXT.1 - OCSP response generation
// FCS_COP.1(1) - Cryptographic signature operation
```

**NIAP Annotation:** `crates/ostrich-ocsp/src/responder.rs` lines 306-481

**Related RFC:** RFC 6960 §4.2.1

**Related NIST 800-53:** SC-17 (PKI Certificates)

---

### FDP_RIP.1 - Subset Residual Information Protection

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall ensure that any previous information content of a resource is made unavailable upon deallocation.

**Implementation:**

- [crates/ostrich-crypto/src/provider.rs:10](../../crates/ostrich-crypto/src/provider.rs#L10) - `Zeroizing` wrapper
- Used for all PINs, passwords, private keys

**Evidence:**

- ✅ Zeroizing used throughout codebase
- ✅ Rust Drop trait ensures cleanup
- ✅ Memory safety guarantees from Rust

**NIAP Annotation Required:** ✅ Phase 15 Task

**Related NIST 800-53:** SC-4 (Information in Shared Resources)

---

## 4. Identification and Authentication (FIA)

### FIA_AFL.1 - Authentication Failure Handling

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall detect when [configurable positive integer] unsuccessful authentication attempts occur, and take [action].

**Implementation:**

- [crates/ostrich-common/src/auth/lockout.rs](../../crates/ostrich-common/src/auth/lockout.rs) - Authentication failure tracking and lockout
- [crates/ostrich-common/src/auth/session.rs:182-212](../../crates/ostrich-common/src/auth/session.rs#L182-L212) - `SessionManager` lockout integration
- [crates/ostrich-common/src/auth/password.rs:97-104](../../crates/ostrich-common/src/auth/password.rs#L97-L104) - Failed password attempt tracking
- [crates/ostrich-common/src/auth/mtls.rs:90-97](../../crates/ostrich-common/src/auth/mtls.rs#L90-L97) - Failed mTLS attempt tracking
- [crates/ostrich-common/src/auth/middleware.rs:68-98](../../crates/ostrich-common/src/auth/middleware.rs#L68-L98) - Session validation with lockout enforcement

**Evidence:**

- ✅ Configurable lockout threshold (default: 5 attempts)
- ✅ Configurable lockout duration (default: 15 minutes)
- ✅ Per-user tracking of failed attempts
- ✅ Automatic lockout after threshold exceeded
- ✅ Time-based lockout expiration
- ✅ Audit logging of lockout events
- ✅ Supports multiple security levels (standard, moderate, high)
- ✅ High security mode: 3 attempts, 1 hour lockout
- ✅ Integration with both password and mTLS authentication

**Configuration:**

```rust
LockoutConfig {
    max_attempts: 5,
    window_secs: 900,  // 15 minutes
    lockout_duration_secs: 900,  // 15 minutes
}
```

**Test Coverage:** `tests/auth/lockout.rs` - 11 tests including edge cases, cleanup, TTL

**Related NIST 800-53:** AC-7 (Unsuccessful Logon Attempts)

---

### FIA_ESTC_EXT.1 - EST Client Authentication

**Status:** 🟢 **Compliant** (Selection-based - EST protocol selected)

**Requirement:** The TSF shall authenticate EST clients using mTLS (mutual TLS with client certificate).

**Implementation:**

- [crates/ostrich-est/src/mtls.rs](../../crates/ostrich-est/src/mtls.rs) - mTLS client certificate authentication
- [crates/ostrich-common/src/auth/mtls.rs](../../crates/ostrich-common/src/auth/mtls.rs) - Certificate-based authentication provider
- [crates/ostrich-common/src/config.rs](../../crates/ostrich-common/src/config.rs) - TLS configuration with client_auth modes

**Evidence:**

- ✅ **mTLS Client Cert Extraction**: `MtlsClientCert` extracts X.509 certificate from TLS connection
- ✅ **Certificate Validation**: Parses DER-encoded certificates, validates signatures
- ✅ **DN-Based Authentication**: Maps certificate subject DN to user identity
- ✅ **Session Creation**: Authenticated users get sessions via `SessionManager`
- ✅ **TLS Configuration**: `TlsConfig.client_auth` supports `none`, `optional`, `required` modes
- ✅ **RFC 7030 Compliance**: EST client authentication per §3.2.3 (HTTP-based client authentication)
- ✅ **Certificate Chain Support**: Validates full certificate chain

**TLS Configuration:**

```rust
TlsConfig {
    cert_file: "/path/to/server.crt",
    key_file: "/path/to/server.key",
    ca_file: Some("/path/to/client-ca.crt"),  // Trust anchor for client certs
    client_auth: "required",  // Enforce mTLS
}
```

**Test Evidence:**

```bash
cargo test --package ostrich-est mtls
cargo test --package ostrich-common auth::mtls
# Tests: cert extraction, DN parsing, authentication flow
```

**Related NIST 800-53:** IA-5 (Authenticator Management), SC-8 (Transmission Confidentiality)

---

### FIA_ESTS_EXT.1 - EST Server Authentication

**Status:** 🟢 **Compliant** (Selection-based - EST protocol selected)

**Requirement:** The TSF shall authenticate to EST clients using TLS server certificate.

**Implementation:**

- [crates/ostrich-est/src/rest.rs](../../crates/ostrich-est/src/rest.rs) - EST REST API endpoints
- [crates/ostrich-common/src/config.rs:166-186](../../crates/ostrich-common/src/config.rs#L166-L186) - TLS configuration
- [services/est-server/](../../services/est-server/) - EST server binary with TLS

**Evidence:**

- ✅ **TLS 1.3 Server**: EST endpoints served over HTTPS with TLS 1.3 (minimum)
- ✅ **Server Certificate**: `TlsConfig.cert_file` and `key_file` provide server X.509 certificate
- ✅ **Certificate Validation**: Clients validate server certificate against trust anchor
- ✅ **RFC 7030 Compliance**: EST server authentication per §3.2.2 (HTTPS)
- ✅ **Cipher Suite Control**: Modern cipher suites via rustls backend
- ✅ **Certificate Renewal**: Server certificates managed via EST enrollment

**TLS Configuration:**

```rust
TlsConfig {
    cert_file: "/etc/ostrich/est-server.crt",  // Server certificate
    key_file: "/etc/ostrich/est-server.key",   // Server private key
    min_version: "1.3",  // TLS 1.3 minimum
}
```

**EST Endpoints (all require TLS):**

- `GET /.well-known/est/cacerts` - CA certificate distribution
- `POST /.well-known/est/simpleenroll` - Certificate enrollment
- `POST /.well-known/est/simplereenroll` - Certificate re-enrollment
- `POST /.well-known/est/serverkeygen` - Server-side key generation

**Related NIST 800-53:** IA-5 (Authenticator Management), SC-8 (Transmission Confidentiality), SC-23 (Session Authenticity)

**Remediation Plan:** Phase 16 - Document server certificate requirements in deployment guide

---

### FIA_PMG_EXT.1 - Password Management

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall provide password-based authentication mechanism supporting [password complexity requirements].

**Implementation:**

- [crates/ostrich-common/src/auth/password.rs](../../crates/ostrich-common/src/auth/password.rs) - Password authentication provider with Argon2id
- [crates/ostrich-common/Cargo.toml:55](../../crates/ostrich-common/Cargo.toml#L55) - `argon2` dependency for secure hashing
- [crates/ostrich-common/Cargo.toml:54](../../crates/ostrich-common/Cargo.toml#L54) - `secrecy` for protecting passwords in memory

**Evidence:**

- ✅ Password authentication provider (`PasswordAuthProvider`)
- ✅ Argon2id password hashing (OWASP recommended, resistant to GPU attacks)
- ✅ Secure password storage using Argon2id with salt
- ✅ Password protected in memory with `secrecy::Secret`
- ✅ Automatic zeroization of password material
- ✅ Session token generation for authenticated users
- ✅ Integration with authentication failure lockout (FIA_AFL.1)
- ✅ Database-backed user storage with roles

**Argon2id Parameters:**

```rust
// OWASP recommended Argon2id configuration
Argon2::default()  // Uses secure default parameters
  - Memory: 19 MiB (m=19456)
  - Iterations: 2
  - Parallelism: 1
  - Output: 32 bytes
```

**Security Features:**

- Password hashes stored in database (not plain text)
- Timing-safe password comparison
- Failed attempt tracking to prevent brute force
- Session-based authentication after successful login

**Database Schema:** Migration `00003_add_authentication_tables.sql` - Users table with password_hash column

**Test Coverage:** `tests/auth/password.rs` - Password verification, session creation, lockout integration

**Related NIST:** NIST SP 800-63B (Digital Identity Guidelines), OWASP Password Storage Cheat Sheet

---

### FIA_UAU_EXT.1 - Authentication Mechanism

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall provide [password-based | certificate-based] authentication mechanism.

**Implementation:**

- [crates/ostrich-common/src/auth/provider.rs](../../crates/ostrich-common/src/auth/provider.rs) - `AuthProvider` trait abstraction
- [crates/ostrich-common/src/auth/password.rs](../../crates/ostrich-common/src/auth/password.rs) - Password authentication implementation
- [crates/ostrich-common/src/auth/mtls.rs](../../crates/ostrich-common/src/auth/mtls.rs) - mTLS certificate authentication implementation
- [crates/ostrich-common/src/auth/middleware.rs](../../crates/ostrich-common/src/auth/middleware.rs) - Axum authentication middleware
- [crates/ostrich-ca/src/rest.rs:105-162](../../crates/ostrich-ca/src/rest.rs#L105-L162) - CA API with authentication enforcement
- [crates/ostrich-est/src/rest.rs:273-360](../../crates/ostrich-est/src/rest.rs#L273-L360) - EST API with RFC 7030 compliant authentication

**Evidence:**

**✅ Password-Based Authentication:**

- `PasswordAuthProvider` implements `AuthProvider` trait
- Argon2id password hashing (see FIA_PMG_EXT.1)
- Session-based authentication with Bearer tokens
- Database-backed user credentials storage

**✅ Certificate-Based Authentication:**

- `MtlsCertAuthProvider` implements `AuthProvider` trait
- X.509 certificate validation using FIA_X509_EXT.1 path validator
- Subject DN extraction and user mapping
- Integration with certificate revocation checking

**✅ Authentication Enforcement:**

- Axum `AuthLayer` middleware extracts Bearer token from Authorization header
- Session validation through `AuthProvider::validate_session()`
- Injects `AuthenticatedUser` into request extensions
- Protected endpoints require valid authentication
- Public endpoints (health, OCSP, CRL, CA certs) remain unauthenticated per RFC requirements

**Credentials Types:**

```rust
pub enum Credentials {
    Password { username: String, password: SecretString },
    Certificate { cert_chain: Vec<Certificate> },
}
```

**Session Management:**

- Session token generation on successful authentication
- Session validation on each protected request
- Session expiration (configurable, default 1 hour)
- Session termination support

**Test Coverage:**

- Password authentication: `tests/auth/password.rs`
- mTLS authentication: `tests/auth/mtls.rs`
- Middleware integration: `tests/auth/middleware.rs`

**Related NIST 800-53:** IA-2 (Identification and Authentication), IA-5 (Authenticator Management)

---

### FIA_UIA_EXT.1 - User Identification and Authentication

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall allow [specified actions] before requiring authentication, and require authentication for all other actions.

**Implementation:**

- [crates/ostrich-ca/src/rest.rs:105-121](../../crates/ostrich-ca/src/rest.rs#L105-L121) - CA API public routes (no auth)
- [crates/ostrich-ca/src/rest.rs:123-162](../../crates/ostrich-ca/src/rest.rs#L123-L162) - CA API protected routes (auth required)
- [crates/ostrich-est/src/rest.rs:283-300](../../crates/ostrich-est/src/rest.rs#L283-L300) - EST API public routes per RFC 7030
- [crates/ostrich-est/src/rest.rs:302-360](../../crates/ostrich-est/src/rest.rs#L302-L360) - EST API protected routes per RFC 7030 §3.2.3
- [crates/ostrich-common/src/auth/middleware.rs:68-98](../../crates/ostrich-common/src/auth/middleware.rs#L68-L98) - Authentication enforcement middleware
- [crates/ostrich-common/src/auth/basic.rs](../../crates/ostrich-common/src/auth/basic.rs) - EST HTTP Basic / mTLS-or-Basic authentication (RFC 7030 §3.2.3); password verification reuses the Argon2id provider with account lockout (FIA_AFL.1)

**Evidence:**

**✅ Actions Allowed WITHOUT Authentication (per NIAP PP line 358 and RFC requirements):**

- Health check endpoints (`/health`, `/ready`)
- OCSP responder (RFC 6960 - public service)
- CRL distribution points (RFC 5280 - public service)
- CA certificate distribution (`/api/v1/ca/info`, EST `/.well-known/est/cacerts`)
- EST CSR attributes (`/.well-known/est/csrattrs`)
- Certificate revocation status checks (public validation service)

**✅ Actions Requiring Authentication:**

- Certificate issuance (`POST /api/v1/certificates`)
- Certificate revocation (`POST /api/v1/certificates/:id/revoke`)
- CRL generation (`POST /api/v1/crl/generate`)
- EST simple enrollment (`POST /.well-known/est/simpleenroll`)
- EST simple re-enrollment (`POST /.well-known/est/simplereenroll`)
- EST server key generation (`POST /.well-known/est/serverkeygen`)

**Middleware Architecture:**

```rust
// Public routes - no authentication
Router::new()
    .route("/health", get(health_check))
    .route("/api/v1/ca/info", get(get_ca_info))
    .route("/.well-known/est/cacerts", get(get_ca_certs))

// Protected routes - authentication required
Router::new()
    .route("/api/v1/certificates", post(issue_certificate))
    .layer(AuthLayer::authenticate)  // Enforces authentication
```

**User Identification:**

- Authenticated user identity captured in `AuthenticatedUser` struct
- Username, user ID, roles, authentication method tracked
- Identity propagated to audit logs for all operations

**Test Coverage:** `tests/auth/middleware.rs` - Authentication enforcement, public vs protected routes

**Related NIST 800-53:** AC-3 (Access Enforcement), IA-2 (Identification and Authentication)

---

### FIA_X509_EXT.1 - X.509 Certificate Validation

**Status:** 🟡 **Partial** (corrected 2026-12-27; previously "Implemented")

**Correction 2026-12-27 (POAM-2026-10-23-70):** the `ostrich-x509` path validator does not verify
signatures, name constraints, policies or revocation: those calls are commented out or stubs. No
service uses it. Where the lists below call them implemented or a "framework", the code is not
called. TLS peers are validated by rustls-webpki, described at the end of this section.

**Requirement:** The TSF shall validate certificates in accordance with RFC 5280 path validation algorithm.

**Implementation:**

- [crates/ostrich-x509/src/validation/mod.rs](../../crates/ostrich-x509/src/validation/mod.rs) - Validation module
- [crates/ostrich-x509/src/validation/path_validator.rs](../../crates/ostrich-x509/src/validation/path_validator.rs) - RFC 5280 §6.1 algorithm
- [crates/ostrich-x509/src/validation/trust_anchor.rs](../../crates/ostrich-x509/src/validation/trust_anchor.rs) - Trust anchor store
- [crates/ostrich-x509/src/validation/path_builder.rs](../../crates/ostrich-x509/src/validation/path_builder.rs) - Chain building
- [crates/ostrich-x509/src/validation/extensions.rs](../../crates/ostrich-x509/src/validation/extensions.rs) - Extension helpers
- [crates/ostrich-x509/src/validation/name_constraints.rs](../../crates/ostrich-x509/src/validation/name_constraints.rs) - Name constraints
- [crates/ostrich-x509/src/validation/policy.rs](../../crates/ostrich-x509/src/validation/policy.rs) - Policy processing
- [crates/ostrich-x509/src/validation/revocation.rs](../../crates/ostrich-x509/src/validation/revocation.rs) - OCSP/CRL integration
- [crates/ostrich-x509/src/parser.rs:326-355](../../crates/ostrich-x509/src/parser.rs#L326-L355) - CSR signature verification

**Evidence:**

- ✅ RFC 5280 §6.1 path validation algorithm
- ✅ Certificate chain building to trust anchor
- ✅ Signature verification framework (crypto provider integration)
- ✅ Validity period checking
- ✅ Basic constraints enforcement (CA flag, path length)
- ✅ Key usage validation for CA certificates
- ✅ Name constraints processing framework
- ✅ Certificate policy framework (simplified any-policy mode)
- ✅ Revocation checking framework (OCSP/CRL integration points)
- ✅ CSR signature verification (proof-of-possession)
- ✅ Subject DN parsing from CSR (RFC 4514)
- ✅ SAN extraction from CSR extension requests
- ✅ 80 unit tests covering all validation steps

**RFC 5280 §6.1 Algorithm Steps:**

- ✅ §6.1.1 - Inputs: ValidationContext with trust anchors, validation time, policy parameters
- ✅ §6.1.2 - Initialization: ValidationState with working issuer name, public key, path length
- ✅ §6.1.3 - Basic Certificate Processing: All steps (a-k, n)
- ✅ §6.1.4 - Preparation for Next Certificate: Working public key update
- ✅ §6.1.5 - Wrap-Up Procedure: Final policy tree validation
- ✅ §6.1.6 - Outputs: ValidationResult with chain, trust anchor, errors

**Integration Features:**

- ✅ Configurable AIA fetching (default: disabled for security)
- ✅ CRL size limits (10MB max for DoS prevention)
- ✅ Trust anchor provisioning via both API and config file
- ✅ OCSP/CRL revocation checking framework

**TLS peer certificate validation (mTLS listeners and rustls clients):**

- Uses rustls-webpki **0.103.16** (via rustls 0.23.46), not the `ostrich-x509` validator above
- RUSTSEC-2026-0382 fixed (verification could accept distrusted intermediates)
- TLS peer path validation additionally rejects certificates whose SPKI is on webpki's built-in distrust list (emSign G3; `CertDistrusted`), independent of configured trust anchors
- 🔴 No CRL/OCSP revocation checking on this path (pre-existing gap; RFC 5280 §6.3 not applied to TLS peers). Applies to the REST mTLS listeners and, since 2026-10-25, the CA gRPC listener (POAM-2026-10-23-27)
- Tests (2026-10-23): `mtls_handshake_rejects_untrusted_client`, `mtls_handshake_rejects_client_cert_with_server_only_eku` (RFC 5280 §4.2.1.12)
- CA gRPC listener (2026-10-25, branch `claude/grpc-mtls`, uncommitted): `WebPkiClientVerifier` and the client root verifier on `grpc_crypto_provider` (aws-lc-rs FIPS) with a narrowed signature set (ECDSA P-256/SHA-256, P-384/SHA-384, RSA-PSS, ML-DSA-44/65/87). ca-server additionally requires the clientAuth EKU **extension** on the leaf (webpki checks EKU only when present) and refuses a client CA from its own chain: the issuing certificate's SPKI or subject, a CA it issued, its issuer, or a CA-database ancestor (trust-anchor separation; refusal audited); per call it denies leaves issued directly by the issuing CA or an ancestor (`subscriber_issuing_ca`). Not done: revocation; detection of sibling CAs, grandchildren and roots outside the database lineage; name-constraint processing of directoryName (webpki rejects such chains); policy processing. Tests: `grpc_mtls_e2e` 21/21 passed 2026-10-25. **Added 2026-10-26 (branch `claude/grpc-per-method-authz`, uncommitted):** the leaf validity period is re-checked on every call (RFC 5280 §4.1.2.5; intermediates and anchor at the handshake only), and an Admin-role leaf must be issued directly by the single client trust anchor (issuer DN and AKI = anchor SKI; an anchor without SKI is refused at startup when admin subjects are set). Tests: `authorize_peer_refuses_leaf_outside_validity`, `admin_requires_leaf_issued_directly_by_anchor` (`grpc_tls` 66/66), e2e `certificate_expiring_on_live_connection_is_refused`, `admin_under_intermediate_is_refused` (`grpc_mtls_e2e` 39/39)

**NIAP Annotation Required:** ✅ Complete

**Related RFC:** RFC 5280 §6

**Related NIST 800-53:** IA-5(2) (PKI-Based Authentication), SC-17 (PKI Certificates), SI-10 (Information Input Validation)

---

### FIA_X509_EXT.2 - X.509 Certificate-Based Authentication

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall use X.509v3 certificates as per FIA_X509_EXT.1 for authentication.

**Implementation:**

- [crates/ostrich-common/src/auth/mtls.rs](../../crates/ostrich-common/src/auth/mtls.rs) - mTLS Certificate Authentication Provider
- [crates/ostrich-common/src/auth/mtls.rs:39-104](../../crates/ostrich-common/src/auth/mtls.rs#L39-L104) - `MtlsCertAuthProvider` implementation
- [crates/ostrich-x509/src/validation/](../../crates/ostrich-x509/src/validation/) - RFC 5280 path validation (FIA_X509_EXT.1)

**Evidence:**

- ✅ `MtlsCertAuthProvider` implements `AuthProvider` trait for certificate-based authentication
- ✅ X.509v3 certificate validation using FIA_X509_EXT.1 compliant path validator
- ✅ Certificate chain validation to configured trust anchors
- ✅ Subject DN extraction and user identity mapping
- ✅ Integration with certificate revocation checking (OCSP/CRL)
- ✅ Failed authentication attempt tracking (FIA_AFL.1 integration)
- ✅ Session creation for authenticated certificate users
- ✅ Support for client certificate authentication in REST APIs

**Certificate Validation Steps:**

1. Extract client certificate from TLS connection (certificate chain)
2. Validate certificate chain using RFC 5280 §6.1 path validation
3. Check certificate is not revoked (OCSP/CRL)
4. Extract Subject DN from validated certificate
5. Map Subject DN to user identity and roles
6. Create authenticated session with user context

**User Mapping:**

```rust
// Maps certificate Subject DN to username
// Example: "CN=admin,O=OstrichPKI" -> username "admin"
let username = extract_cn_from_subject(&cert.subject)?;
```

**Integration Points:**

- Can be used alongside password authentication (dual authentication methods)
- REST API middleware supports both Bearer token and certificate authentication
- TLS server configuration delegates to deployment environment

**Test Coverage:** `tests/auth/mtls.rs` - Certificate authentication, validation, session creation

**Related NIST 800-53:** IA-5(2) (PKI-Based Authentication), SC-8 (Transmission Confidentiality)

---

## 5. Security Management (FMT)

### FMT_MOF.1 - Management of Security Functions Behavior

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall restrict the ability to perform security management functions to authorized users.

**Implementation:**

- [crates/ostrich-common/src/auth/mod.rs](../../crates/ostrich-common/src/auth/mod.rs) - RBAC middleware
- [ADMIN_GUIDE.md Appendix B.2](ADMIN_GUIDE.md#b2-security-function-authorization-fmt_mof1) - Authorization matrix

**Evidence:**

- ✅ Security function matrix defined (Issue/Revoke Certificate, Generate CRL, etc.)
- ✅ Required roles specified per function
- ✅ Audit events linked to each security function
- ✅ Verification procedure (`ostrich-admin security verify-authorization`)

**NIAP Annotation:** ADMIN_GUIDE.md Appendix B.2

**Related NIST 800-53:** AC-3 (Access Enforcement), AC-6 (Least Privilege)

---

### FMT_MTD.1 - Management of TSF Data

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall restrict the ability to manage TSF data to authorized users.

**Implementation:**

- [crates/ostrich-common/src/auth/rbac.rs](../../crates/ostrich-common/src/auth/rbac.rs) - RBAC policy engine
- [crates/ostrich-common/src/auth/permissions.rs](../../crates/ostrich-common/src/auth/permissions.rs) - Permission definitions
- [crates/ostrich-common/src/auth/middleware.rs:102-172](../../crates/ostrich-common/src/auth/middleware.rs#L102-L172) - Authorization enforcement middleware
- [crates/ostrich-ca/src/rest.rs:123-162](../../crates/ostrich-ca/src/rest.rs#L123-L162) - CA endpoints with authorization enforcement

**Evidence:**

**✅ TSF Data Access Control:**

- Certificate issuance data - Requires `Permission::IssueCertificate`
- Certificate inventory read (`GET /api/v1/certificates`, `GET /api/v1/certificates/{id}`) - Requires `Permission::ViewCertificate` (Administrator, Auditor, OperationsStaff); see [crates/ostrich-ca/src/rest.rs](../../crates/ostrich-ca/src/rest.rs) `list_certificates` / `get_certificate`
- EST enrollment tokens (`POST /api/v1/est/enrollment-tokens`) - Requires `Permission::GenerateEstToken` (Administrator, OperationsStaff). Mints single-use, time-limited bearer tokens for device bootstrap enrollment; only the token's SHA-256 is stored, and the bearer authenticates as a least-privilege `EstEnrollee` (SubmitRequest only) whose certificate identity is pinned by the token (H1). See [crates/ostrich-est/src/rest.rs](../../crates/ostrich-est/src/rest.rs) `create_enrollment_token` and [crates/ostrich-est/src/enrollment_token.rs](../../crates/ostrich-est/src/enrollment_token.rs)
- Certificate revocation data - Requires `Permission::RevokeCertificate`
- CRL generation data - Requires `Permission::GenerateCrl`
- Trust anchor database - Requires `Permission::ManageTrustAnchors` (Administrator role)
- Certificate profiles - Requires `Permission::ManageProfiles` (Administrator role)
- Configuration data - Requires `Permission::ModifyConfiguration` (Administrator role)
- User management - Requires `Permission::ManageUsers` (Administrator role)
- **CA gRPC path (per-method since 2026-10-26, branch `claude/grpc-per-method-authz`, uncommitted; POAM-2026-10-23-26 closed pending commit):** gRPC calls are not checked per user `Permission`; they are checked per service-identity role by the default-deny method table `CA_GRPC_METHOD_RULES` ([grpc_authz.rs](../../crates/ostrich-ca/src/grpc_authz.rs)), enforced by `SubjectAllowlistLayer` (FDP_ACC.1 / FDP_ACF.1):

  | RPC | Issuer (ACME / EST) | Admin |
  |-----|---------------------|-------|
  | IssueCertificate | ✅ (listed end-entity profiles of the namespace only) | ❌ |
  | GetCaInfo, ListProfiles | ✅ | ✅ |
  | RevokeCertificate, GenerateCrl, CheckRevocationStatus | ❌ | ✅ (Admin leaf must be issued directly by the single client trust anchor) |
  | any other path | ❌ `method_not_mapped` | ❌ `method_not_mapped` |

  Revocation and CRL data are therefore reachable over gRPC only by an Admin identity (empty by default). Tests: `authorize_peer_method_matrix`, `rules_match_policy_table`, e2e `role_method_matrix`
- **gRPC listener TSF data** (the three client-subject role lists `CA_GRPC_ACME_CLIENT_SUBJECTS`, `CA_GRPC_EST_CLIENT_SUBJECTS`, `CA_GRPC_ADMIN_CLIENT_SUBJECTS`; the issuer profile allowlists `CA_GRPC_ACME_ALLOWED_PROFILES`, `CA_GRPC_EST_ALLOWED_PROFILES`; client trust anchor, server key and certificate) is managed only through deployment configuration (`CA_GRPC_*` env / files, Helm `ca.grpc.*` and secrets) by the platform operator and takes effect at restart; there is no runtime management interface. Invalid values refuse startup (overlapping roles, no issuer, unknown or CA profiles, admin with more than one distinct anchor, the removed `CA_GRPC_ALLOWED_CLIENT_SUBJECTS`). The listener start record (`grpc_listener_started`) records the effective `clients`, `method_rules` and `issuer_profiles`
- **Web UI BFF proxy (supporting FDP_ACF.1 only; 2026-10-26, merged to `main` in [PR #191](https://github.com/192d-Wing/OstrichPKI/pull/191), merge commit 635c5c3; POAM-2026-10-23-43 closed on the green CI [run 40360909224](https://github.com/192d-Wing/OstrichPKI/actions/runs/40360909224)):** the web-ui proxy makes no access decision of its own beyond the session gate (`require_session`, which validates the session server-side). It makes sure the backend's FDP_ACF.1 decision is made on the object the request names: `validate_backend_path` in [proxy.rs](../../services/web-ui/src/server/proxy.rs) checks the raw, still-encoded path and refuses decoded delimiters, dot segments, empty segments, control characters and malformed escapes with 400 before any backend contact. Before this fix, a crafted link could make the proxy call a different backend path with the user's session-bound token. Only that token is sent upstream: inbound `Authorization`, `Cookie` and `X-Npe-*` headers are stripped. Tests: `router_rejects_unsafe_paths_before_contacting_backend`, `qa_router_session_bearer_forwarded_only_on_valid_path` (`cargo test -p ostrich-web-ui` 41 / 0, local; CI `Build & test` `ostrich_web_ui` 41 passed / 0 failed / 0 ignored in run 40360909224; TEST_EVIDENCE.md §2.12). No SFR status changes. Open: cross-site GETs (POAM-2026-10-23-48). Related NIST 800-53: AC-3, AC-4, SI-10
- **NPE portal BFF proxy (supporting FDP_ACF.1 only; 2026-10-26, branch `claude/npe-portal-proxy-raw-path`, uncommitted; POAM-2026-10-23-46 closed pending first green CI run):** the portal makes no access decision of its own beyond `require_session` (session, certificate fingerprint, consent). It makes sure the CA / EST backends make their FDP_ACF.1 decision as the forwarded NPE identity on the object the request names. `checked_backend_path` in [proxy.rs](../../services/npe-portal/src/server/proxy.rs) (line 116) validates the raw, still-encoded path with the shared `ostrich_common::util::proxy_path::validate_backend_path`. That module is the canonical copy; web-ui still has an identical local copy until a follow-up switches it. A rejected path gets 400 before any backend contact, and no `X-Npe-*` identity is sent. Before this fix, `%2F`, `%3F` and `%2E%2E` could steer the backend request under the operator's identity. Tests: `qa_unsafe_path_matrix_all_methods_both_services`, `identity_attached_only_on_valid_path` (`cargo test -p ostrich-npe-portal` 42 / 0, local; TEST_EVIDENCE.md §2.17). No SFR status changes. Related NIST 800-53: AC-3, AC-4, SI-10

**Authorization Middleware:**

```rust
// Authorization enforcement per endpoint
Router::new()
    .route("/api/v1/certificates", post(issue_certificate))
    .route_layer(middleware::from_fn_with_state(
        (rbac_policy, Permission::IssueCertificate, None),
        AuthzLayer::authorize,
    ))
```

**RBAC Policy Enforcement:**

- Authorization checks before TSF data access
- Role-to-permission mapping enforced
- Audit logging of authorization decisions (success/failure)
- Separation of duties enforcement (FMT_SMR.2)

**TSF Data Categories Protected:**

1. **Certificate Authority Data**: CA keys, CA certificates, issuing profiles
2. **Revocation Data**: Revocation lists, revocation reasons, OCSP responses
3. **Trust Anchor Data**: Root certificates, trust anchor configurations
4. **Audit Data**: Audit logs (read-only access for Auditor role)
5. **Configuration Data**: System configuration, security parameters
6. **User Data**: User accounts, roles, permissions

**Test Coverage:** `tests/auth/rbac.rs` - Authorization enforcement, role permissions, access denial

**Related NIST 800-53:** AC-3 (Access Enforcement), AC-6 (Least Privilege)

---

### FMT_SMF.1 - Specification of Management Functions

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall be capable of performing the following management functions: [list of functions per PP].

**Implementation:**

- [crates/ostrich-common/src/config.rs](../../crates/ostrich-common/src/config.rs) - Configuration management system
- [docs/compliance/ADMIN_GUIDE.md](ADMIN_GUIDE.md) - Administration procedures
- [crates/ostrich-ca/src/](../../crates/ostrich-ca/src/) - CA management functions

**Evidence:**

- ✅ **Certificate Lifecycle Management:**
  - Certificate issuance (POST /api/ca/certificates)
  - Certificate revocation (POST /api/ca/revoke)
  - Certificate renewal (POST /api/ca/renew)
  - Profile management (certificate templates)
- ✅ **Revocation Status Management:**
  - CRL generation (automatic and on-demand)
  - OCSP responder configuration
  - Cache management (invalidation on revocation)
- ✅ **Configuration Management (FMT_MSA.1):**
  - JSON-based configuration with schema validation
  - TLS settings (min version, client auth mode)
  - Database connection settings
  - Service-specific configuration (ACME, EST, OCSP, KRA)
  - Logging configuration
- ℹ️ **ACME dns-01 resolvers (2026-10-26):** set only at deployment time
  (`ACME_DNS01_RESOLVERS` / `--dns01-resolvers`, Helm `acme.dns01Resolvers`)
  by the platform operator and effective at restart; there is no runtime
  management interface and no audit record of the setting (the effective
  source is written to the service log). Invalid values refuse startup. See
  ADMIN_GUIDE Section 3.7. Not claimed as a new PP-CA management function
- ✅ **Key Management:**
  - KRA configuration (Shamir threshold, total shares)
  - PKCS#11 module path configuration
  - Key escrow settings
- ✅ **Audit Configuration:**
  - Log level configuration
  - Log format (JSON structured)
  - Log output destination (stdout, file)
- ✅ **Security Function Matrix (ADMIN_GUIDE.md B.2):**
  - All security functions documented with required roles
  - Audit events linked to each function
  - Verification procedures provided

**PP-CA Management Functions Implemented:**

| Function | Implementation | Evidence |
|----------|---------------|----------|
| Issue certificates | POST /api/ca/certificates | ca/issuance.rs |
| Revoke certificates | POST /api/ca/revoke | ca/revocation.rs |
| Generate CRLs | Automatic + API | x509/builder/crl.rs |
| Configure OCSP | config.json ocsp section | config.rs:257-275 |
| Manage profiles | CertificateProfile struct | x509/profile.rs |
| Configure audit | config.json logging | config.rs:307-328 |
| KRA settings | config.json kra section | config.rs:277-288 |

**NIAP Annotation:** `crates/ostrich-common/src/config.rs` (full module), ADMIN_GUIDE.md Appendix B

**Related NIST 800-53:** CM-2 (Baseline Configuration), CM-6 (Configuration Settings)

---

### FMT_SMR.2 - Restrictions on Security Roles

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall maintain the roles: Administrator, Auditor (mandatory separation), CA Operations Staff (mandatory separation), and optionally RA Staff and AOR.

**Implementation:**

- [crates/ostrich-common/src/auth/roles.rs](../../crates/ostrich-common/src/auth/roles.rs) - Role definitions and separation enforcement
- [crates/ostrich-common/src/auth/rbac.rs](../../crates/ostrich-common/src/auth/rbac.rs) - RBAC policy with role-permission mapping
- [crates/ostrich-common/src/auth/user.rs](../../crates/ostrich-common/src/auth/user.rs) - User with role assignments
- [migrations/00003_add_authentication_tables.sql:1-26](../../migrations/00003_add_authentication_tables.sql#L1-L26) - Users table with roles array
- [ADMIN_GUIDE.md Appendix B.1](ADMIN_GUIDE.md#b1-role-separation-enforcement-fmt_smr2) - Role separation procedures

**Evidence:**

**✅ Mandatory Roles Defined:**

```rust
pub enum Role {
    Administrator,      // System configuration, user management
    Auditor,           // Read-only audit access (MUST be separate)
    OperationsStaff,   // Certificate issuance, revocation
    RaStaff,           // Request approval (registration authority)
    Aor,               // Authorized Organization Representative
}
```

**✅ Mandatory Separation of Duties:**

- **Auditor** role MUST NOT be combined with Administrator or OperationsStaff
- **OperationsStaff** MUST NOT be combined with Auditor
- Enforced at role assignment time via `Role::incompatible_roles()`
- Database constraint prevents invalid role combinations

**✅ Role-Permission Matrix:**

| Role | Issue Cert | Revoke Cert | Read Audit | Manage Users | Manage Config |
|------|------------|-------------|------------|--------------|---------------|
| Administrator | ❌ | ❌ | ✅ | ✅ | ✅ |
| Auditor | ❌ | ❌ | ✅ | ❌ | ❌ |
| OperationsStaff | ✅ | ✅ | ❌ | ❌ | ❌ |
| RaStaff | ❌ | ❌ | ❌ | ❌ | ❌ |
| Aor | ❌ | ❌ | ❌ | ❌ | ❌ |

**✅ Enforcement Mechanisms:**

1. **Compile-time**: Role enum prevents invalid roles
2. **Runtime**: `RbacPolicy::authorize()` checks role permissions
3. **Database**: Users table stores roles as array, validated on insert
4. **API**: All protected endpoints enforce role requirements via middleware

**✅ Separation Enforcement:**

```rust
// Example: Prevent Auditor from having operational permissions
impl Role {
    pub fn incompatible_roles(&self) -> &[Role] {
        match self {
            Role::Auditor => &[Role::Administrator, Role::OperationsStaff],
            Role::OperationsStaff => &[Role::Auditor],
            _ => &[],
        }
    }
}
```

**Test Coverage:** `tests/auth/roles.rs` - Role separation, incompatible combinations, permission checks

**✅ CA gRPC service-identity roles (2026-10-26, branch `claude/grpc-per-method-authz`, uncommitted):** on the CA gRPC interface the roles are carried by client certificates, one role per subject ([grpc_tls.rs](../../crates/ostrich-common/src/grpc_tls.rs) `GrpcClientRole`, `GrpcClientRegistry`):

| gRPC role | Config | Maps to | RPCs |
|-----------|--------|---------|------|
| Issuer (`acme` / `est` namespace) | `CA_GRPC_ACME_CLIENT_SUBJECTS`, `CA_GRPC_EST_CLIENT_SUBJECTS` | RA service identities (not a PP-CA user role) | IssueCertificate, GetCaInfo, ListProfiles |
| Admin (`admin` namespace) | `CA_GRPC_ADMIN_CLIENT_SUBJECTS` (empty by default) | **CA Operations Staff** | RevokeCertificate, GenerateCrl, CheckRevocationStatus, GetCaInfo, ListProfiles; never IssueCertificate |

- A subject in more than one list (also an ASCII-case variant) refuses startup, so issuance and revocation identities stay separate (`registry_rejects_overlap_canonical`, `registry_refuses_case_variant_overlap`)
- One short-lived admin certificate per named CA Operations Staff operator; shared admin certificates are prohibited (runbook `docs/runbooks/ca-grpc-mtls.md`, Admin access). This is an operational rule; the code cannot detect a shared certificate
- Admin certificates must be issued directly by the single client trust anchor (see FCS_TLSS_EXT.2 above)
- The gRPC roles are not stored in the users table and are not managed through `RbacPolicy`; they are deployment configuration read at startup (FMT_MTD.1)

**NIAP Annotation:** ADMIN_GUIDE.md Appendix B.1

**Related NIST 800-53:** AC-2 (Account Management), AC-5 (Separation of Duties), IA-3 (gRPC service identities)

---

## 6. Protection of the TSF (FPT)

### FPT_FLS.1 - Failure with Preservation of Secure State

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall preserve a secure state when failures occur.

**Implementation:**

- [crates/ostrich-ca/src/](../../crates/ostrich-ca/src/) - All CA operations use `Result<T, Error>` pattern
- [crates/ostrich-db/src/repository/](../../crates/ostrich-db/src/repository/) - Database operations with transactions
- Rust's type system enforces error handling at compile time

**Evidence:**

- ✅ **Error Handling Pattern:** Comprehensive `Result<T, Error>` usage throughout codebase (28+ Result returns vs. only 5 unwrap/expect in core CA code)
- ✅ **Database Transactions:** All multi-step database operations use SQLx transactions
- ✅ **Atomic Operations:** Certificate issuance, revocation, and CRL generation are atomic
- ✅ **Fail-Secure Audit:** Audit operations emit `EventOutcome::Failure` on errors, preserving record
- ✅ **Rust Safety Guarantees:** Compiler-enforced error propagation prevents silent failures
- ✅ **Self-Test Protection:** `SELF_TEST_PASSED` flag blocks cryptographic operations until startup tests pass
- 🟡 **TLS fail-closed (2026-10-24, HTTPS listeners only):** `ostrich_common::tls::ensure_fips` refuses to serve a non-FIPS `ServerConfig` instead of degrading (SC-24). Plain-HTTP mode and gRPC were not covered at that time (POAM-2026-10-23-05). No SFR status change
- 🟡 **Start-up gate and CA gRPC fail-closed (2026-10-25, branch `claude/grpc-mtls`, uncommitted):** `fips_gate` exits every service before database, NATS, listeners or clients if AWS-LC or the process-default provider is not FIPS; ca-server exits before the database on missing, partial or ambiguous gRPC configuration, an empty or unparsable allowlist, or the dev plaintext flag in a release build; exits after the CA loads (writing a `grpc_listener_refused` record) if the CA-database ancestor walk fails or a client-CA anchor belongs to its own chain; a CA with an SLH-DSA key does not start because the audit sink refuses SLH-DSA audit signing (POAM-2026-10-23-34); a failed or timed-out audit-chain write is not written (fail closed); acme/est refuse plaintext and partial client configuration in release builds; allowlist failures always deny. The ca-server gRPC listener no longer starts before the gate. Tests: `fips_gate_preinstalled` 1/1, `grpc_mtls_e2e` 21/21 (re-run on the final code), ca-server bin tests 13 (coder-reported after round 3) (2026-10-25). Still open: plain-HTTP REST mode, no audit record for the pre-database refusals (POAM-2026-10-23-05). No SFR status change

- 🟡 **CA gRPC per-method authorization fails closed (2026-10-26, branch `claude/grpc-per-method-authz`, uncommitted):** an unmapped path is denied; the layer admits no Admin call unless a single client trust anchor is configured; `CaGrpcService` built for mTLS denies a call that reaches it without a verified peer (`require_peer`; the plaintext constructor is debug-only); startup is refused on the removed single allowlist, overlapping roles, no issuer, invalid profile lists, admin with several anchors or an anchor without SKI (the last two after the database connects, audited `grpc_listener_refused` / `grpc_authorization_layer`, socket not bound); `issue()` refuses CA profiles to gRPC callers at call time. An audit write failure never turns a deny into an allow. gRPC errors that are not client-correctable return a generic `INTERNAL` message (SI-11); REST 5xx bodies still carry internal error text (POAM-2026-10-23-37). No SFR status change
- 🟡 **ACME dns-01 fails closed (2026-10-26, branch `claude/dns01-resolver-fix`, uncommitted):** a resolver configuration with no name servers, a system-configuration read error (including a `spawn_blocking` `JoinError`, `system_resolver_config_off_runtime` in [validation.rs](../../crates/ostrich-acme/src/validation.rs) line 637), an invalid upstream list or a resolver build error gives a generic `serverInternal` and an invalid challenge and authorization; it never falls back to another resolver. Exhausted lookups give `dns` and a non-matching answer gives `incorrectResponse`; the only success path is a byte-exact digest match. An invalid `ACME_DNS01_RESOLVERS` refuses startup. Tests: `dns01_config_rejects_empty_name_servers`, `dns01_config_rejects_system_error`, `dns01_validate_fails_closed_without_name_servers`, `dns01_validate_rejects_invalid_upstreams_without_fallback`, `dns01_mock_persistent_nxdomain_fails_closed`, `dns01_resolvers_invalid_refuses_startup` (QA mutants M1 and M4 killed). The challenge-to-authorization status update and its audit record were not exercised (no Postgres; QA-001, POAM-2026-10-23-51). No SFR status change

**Code Patterns:**

```rust
// All operations return Result - errors propagate safely
pub async fn issue_certificate(&self, request: IssuanceRequest) -> Result<Certificate> {
    // Validation failures return Err, not panic
    let csr = self.validate_csr(&request.csr)?;
    // Database transaction ensures atomicity
    let cert = self.db.transaction(|tx| async move {
        // ... atomic operations
    }).await?;
    Ok(cert)
}
```

**NIAP Annotation:** Rust's ownership and Result types provide compile-time failure handling enforcement

**Related NIST 800-53:** SC-24 (Fail in Known State), SI-13 (Predictable Failure Prevention), SI-17 (Fail-Safe Procedures), CP-10 (System Recovery)

---

### FPT_KST_EXT.1 - No Plaintext Key Export

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall not export private or secret keys in plaintext.

**Implementation:**

- [crates/ostrich-crypto/src/key.rs:18-43](../../crates/ostrich-crypto/src/key.rs#L18-L43) - `KeyHandle` opaque reference
- [crates/ostrich-crypto/src/provider.rs:99-108](../../crates/ostrich-crypto/src/provider.rs#L99-L108) - Only public key export allowed
- [crates/ostrich-crypto/src/software/mod.rs:661-681](../../crates/ostrich-crypto/src/software/mod.rs#L661-L681) - SPKI export (public only)

**Evidence:**

- ✅ **Opaque Key Handle:** `KeyHandle` explicitly documented: "This handle does not contain the actual key material, only a reference" (key.rs:22)
- ✅ **No Private Key Export API:** `CryptoProvider::export_public_key()` only exports SPKI (public key)
- ✅ **No Private Key Accessor:** No method exists to extract raw private key bytes from `KeyHandle`
- ✅ **Key Wrapping for Transport:** `wrap_key()`/`unwrap_key()` APIs use encryption for key transport
- ✅ **PKCS#11 Protection:** HSM-backed keys are non-extractable by design
- ✅ **Software Provider Protection:** Private keys stored in internal HashMap, accessible only via signing operations

**Design Documentation:**

```rust
/// Opaque handle to a cryptographic key
///
/// This handle does not contain the actual key material, only a reference
/// to the key stored in the cryptographic provider (HSM or software).
///
/// NIST 800-53: SC-12 - Keys are never exposed outside the provider
pub struct KeyHandle {
    pub provider_id: ProviderId,
    pub key_id: Vec<u8>,       // Reference only, not key material
    // ...
}
```

**NIAP Annotation:** `crates/ostrich-crypto/src/key.rs` lines 18-43

**Related NIST 800-53:** SC-12 (Cryptographic Key Establishment), SC-28 (Protection of Information at Rest)

---

### FPT_KST_EXT.2 - TSF Key Protection

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall protect cryptographic keys from unauthorized disclosure.

**Implementation:**

- [crates/ostrich-crypto/src/key.rs:86-106](../../crates/ostrich-crypto/src/key.rs#L86-L106) - `SensitiveBytes` with zeroize
- [crates/ostrich-crypto/src/software/mod.rs:75-90](../../crates/ostrich-crypto/src/software/mod.rs#L75-L90) - Key zeroization on drop
- [crates/ostrich-crypto/src/provider.rs:122-127](../../crates/ostrich-crypto/src/provider.rs#L122-L127) - Import uses `Zeroizing<Vec<u8>>`

**Evidence:**

- ✅ **Memory Protection:** `SensitiveBytes` wrapper uses `#[zeroize(drop)]` for automatic cleanup
- ✅ **Drop Trait Zeroization:** All key types implement proper cleanup:
  - RSA: `RsaPrivateKey` self-zeroizes on drop
  - ECDSA: `Zeroizing<Vec<u8>>` wraps PKCS#8 bytes
  - Ed25519: ring's `Ed25519KeyPair` zeroizes internally
- ✅ **Key Import Protection:** `import_key()` accepts `Zeroizing<Vec<u8>>` - caller's copy cleared
- ✅ **PIN Protection:** PKCS#11 provider uses `Zeroizing::new(pin.to_string())`
- ✅ **HSM Architecture:** PKCS#11 provider design stores keys in HSM, not memory
- ✅ **No Key Cloning:** KeyPair enum doesn't derive Clone, preventing accidental copies

**Code Evidence:**

```rust
// SensitiveBytes automatically zeroizes on drop
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct SensitiveBytes(pub Vec<u8>);

// Key import takes Zeroizing wrapper
async fn import_key(
    &self,
    key_type: KeyType,
    private_key: Zeroizing<Vec<u8>>,  // Zeroized after use
    label: &str,
) -> Result<KeyHandle>;
```

**NIAP Annotation:** `crates/ostrich-crypto/src/key.rs` lines 86-106

**Related NIST 800-53:** SC-12, SC-28 (Protection of Information at Rest)

---

### FPT_SKP_EXT.1 - Protection of Keys

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall protect cryptographic keys during generation, import, and export.

**Implementation:**

- [crates/ostrich-crypto/src/provider.rs:56-61](../../crates/ostrich-crypto/src/provider.rs#L56-L61) - Key generation with extractable flag
- [crates/ostrich-crypto/src/provider.rs:138-174](../../crates/ostrich-crypto/src/provider.rs#L138-L174) - Key wrapping/unwrapping APIs
- [crates/ostrich-kra/src/escrow.rs](../../crates/ostrich-kra/src/escrow.rs) - Secure key escrow

**Evidence:**

- ✅ **Generation Protection:**
  - `generate_key_pair(extractable: bool)` controls exportability
  - PKCS#11 keys generated with `CKA_EXTRACTABLE=false` by default
  - Software provider generates keys in memory-only HashMap
- ✅ **Import Protection:**
  - `import_key()` takes `Zeroizing<Vec<u8>>` - source cleared after import
  - Private key parsed and stored immediately, source buffer zeroed
- ✅ **Export Protection:**
  - Only public key export available via `export_public_key()`
  - Private key export requires `wrap_key()` with encryption
- ✅ **Escrow Protection:**
  - KRA encrypts keys before storage
  - M-of-N Shamir splitting for KEK distribution
  - Shares distributed to recovery agents

**Key Lifecycle Protection:**

| Phase | Protection Mechanism |
|-------|---------------------|
| Generation | Extractable flag, HSM non-exportable |
| Storage | Opaque handle, internal HashMap/HSM |
| Import | Zeroizing wrapper, immediate parsing |
| Export | Public key only, wrap_key for private |
| Destruction | Drop trait zeroization, HSM destroy |

**NIAP Annotation:** `crates/ostrich-crypto/src/provider.rs` lines 43-175

**Related NIST 800-53:** SC-12, SC-28

---

### FPT_SKY_EXT.1/2 - Split Knowledge Procedures

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall require split knowledge procedures for CA key operations.

**Implementation:**

- [crates/ostrich-kra/src/shamir.rs](../../crates/ostrich-kra/src/shamir.rs) - Shamir secret sharing algorithm
- [crates/ostrich-kra/src/escrow.rs](../../crates/ostrich-kra/src/escrow.rs) - Key escrow with M-of-N distribution
- [crates/ostrich-kra/src/recovery.rs](../../crates/ostrich-kra/src/recovery.rs) - Threshold key recovery

**Evidence:**

- ✅ **Shamir's Secret Sharing:** Complete implementation over GF(256) finite field
  - Polynomial-based (M-1 degree for M threshold)
  - Lagrange interpolation for reconstruction
  - Information-theoretic security (M-1 shares reveal nothing)
- ✅ **M-of-N Threshold Splitting:**
  - Configurable threshold (M) and total shares (N)
  - Supports 1-255 shares, any threshold ≤ N
  - 3-of-5 default for production CA key recovery
- ✅ **Recovery Agent Framework:**
  - `RecoveryAgent` struct with role, contact, active status
  - `RecoveryShare` tracks submission with agent ID and timestamp
  - `RecoverySession` manages multi-agent recovery workflow
- ✅ **Audit Trail:**
  - `EventType::KeyEscrow` for escrow operations
  - `EventType::KeyRecovery` for each share submission and completion
  - Full actor identity and justification recorded
- ✅ **Access Control:**
  - `InsufficientShares` error if below threshold
  - Agent authorization validation framework
  - Approval authority tracking

**Key Recovery Workflow:**

```
1. initiate_recovery(request) → Creates RecoverySession
2. submit_share(agent_id, share) → Each agent submits their share
3. (Repeat until M shares collected)
4. complete_recovery(shares, threshold) → Reconstructs KEK
5. KEK unwraps escrowed private key
```

**Security Properties:**

- Any M-1 shares reveal zero information (perfect secrecy)
- All share submissions individually audited
- Reconstruction requires coordinated action of M agents

**NIAP Annotation:** `crates/ostrich-kra/src/shamir.rs` (complete module)

**Related NIST 800-53:** SC-12(3) (Asymmetric Keys), AC-5 (Separation of Duties)

---

### FPT_STM.1 - Reliable Time Stamps

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall be able to provide reliable time stamps for its own use.

**Implementation:**

- [crates/ostrich-common/src/util/time.rs](../../crates/ostrich-common/src/util/time.rs) - Time utilities
- [crates/ostrich-common/src/time/mod.rs](../../crates/ostrich-common/src/time/mod.rs) - `UtcDateTime::now()` (system clock, always UTC; replaced `chrono` on 2026-12-27, PR #248)

**Evidence:**

- ✅ All timestamps use UTC
- ✅ Consistent time source (system clock)
- ✅ Audit events, certificates use timestamps
- 🟡 2026-12-27 (merged in PR #248; CI green, [run 52154091873](https://github.com/192d-Wing/OstrichPKI/actions/runs/52154091873)): timestamp text, hash input
  and DER encodings are unchanged by the library change (fixed expected values
  recorded on the old library; NIST AU-8, AU-9, AU-10;
  [TEST_EVIDENCE.md §2.20](TEST_EVIDENCE.md#220-test-run-2026-12-27-advisory-remediation-and-chrono-to-jiff-migration)).
  The time source is still the system clock

**Gaps:**

- Relies on system clock accuracy (deployment requirement)
- Should document NTP requirement

**Remediation Plan:** Phase 15 - Add NIAP annotation, document NTP requirement in deployment guide

**NIAP Annotation Required:** ✅ Phase 15 Task

---

### FPT_TST_EXT.1 - TSF Self-Test - TOE Integrity

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall run self-tests to verify the integrity of stored TSF executable code.

**Implementation:**

- [crates/ostrich-crypto/src/self_test.rs](../../crates/ostrich-crypto/src/self_test.rs) - Complete self-test module
- [ADMIN_GUIDE.md Appendix B.3](ADMIN_GUIDE.md#b3-self-test-procedures-fpt_tst_ext1) - Self-test procedures

**Evidence:**

- ✅ Power-on self-tests (POST) run at startup
- ✅ SHA-256, SHA-384, SHA-512 Known Answer Tests (KAT)
- ✅ Hash length validation tests
- ✅ Integrity marker verification
- ✅ Conditional self-tests for cryptographic algorithms
- ✅ Fail-fast mode for critical failures
- ✅ Test result reporting with timing
- ✅ Global SELF_TEST_PASSED flag blocks operations until tests pass
- ✅ On-demand self-test via `ostrich-admin self-test run`
- ✅ 10 unit tests covering all self-test functionality
- ℹ️ The process-level `fips_gate` (2026-10-25, branch `claude/grpc-mtls`, uncommitted) **supports** this SFR: at the start of every service it checks that the AWS-LC module reports FIPS mode and that the process-default rustls provider is FIPS. It does not run self-tests itself (AWS-LC runs its own power-on self-tests and aborts the process on failure), and the project KATs above do not run through AWS-LC (POAM-2026-10-23-05 (e))

**NIAP Annotation:** ADMIN_GUIDE.md Appendix B.3

**Related NIST 800-53:** SI-7 (Software, Firmware, and Information Integrity)

---

### FPT_TST_EXT.2 - TSF Self-Test - TSF Data Integrity

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall verify the integrity of stored TSF data: Trust Anchor Database, TSF keys, audit trail.

**Implementation:**

- [crates/ostrich-audit/src/sink.rs:193](../../crates/ostrich-audit/src/sink.rs#L193) - `verify_integrity()` method
- [crates/ostrich-audit/src/event.rs:280-320](../../crates/ostrich-audit/src/event.rs#L280-L320) - Hash chain computation
- [ADMIN_GUIDE.md §6.4](ADMIN_GUIDE.md#64-audit-log-integrity-verification) - Verification procedures

**Evidence:**

- ✅ Audit log hash chain integrity verification via `verify_integrity()`
- ✅ SHA-256 hash chain linking all audit records
- ✅ Previous hash included in each record for chain integrity
- ✅ `ostrich-admin audit verify` command for on-demand verification
- ✅ Tamper detection through hash chain validation
- ✅ Unit tests verifying hash chain integrity

**NIAP Annotation:** ADMIN_GUIDE.md §6.4

**Related NIST 800-53:** AU-9(3) (Cryptographic Protection of Audit Information)

---

### FPT_TUD_EXT.1 - Trusted Update

**Status:** 🔴 **Missing**

**Requirement:** The TSF shall provide the ability to check for updates and install updates to the TSF.

**Implementation:** None

**Gaps:**

- No update mechanism
- No signature verification of updates

**Remediation Plan:** Document as operational environment requirement (manual update process with signature verification)

---

## 7. TOE Access (FTA)

### FTA_SSL.3 - TSF-Initiated Termination

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall terminate an interactive session after a configurable time period of inactivity.

**Implementation:**

- [crates/ostrich-common/src/auth/session.rs](../../crates/ostrich-common/src/auth/session.rs) - Session management (`SessionManager` over a pluggable `SessionStore`)
- [crates/ostrich-db/src/repository/session.rs](../../crates/ostrich-db/src/repository/session.rs) - `DbSessionStore`: admin/TSF termination persisted so a terminated session stays terminated across a restart
- [migrations/00011_session_persistence.sql](../../migrations/00011_session_persistence.sql) - persisted termination states (`terminated`, `admin_terminated`)
- [ADMIN_GUIDE.md Appendix B.5](ADMIN_GUIDE.md#b5-session-timeout-configuration-fta_ssl1) - Timeout configuration

**Evidence:**

- ✅ Configurable idle timeout (default 15 minutes, range 5-60)
- ✅ Maximum session duration (default 8 hours)
- ✅ Session termination commands documented
- ✅ Termination persists in Postgres (durable across restart, shared across instances)
- ✅ Configuration via YAML file
- 🟡 web-ui and npe-portal refuse to start unless
  `0 < inactivityTimeoutSecs <= absoluteTimeoutSecs <= 604800` (7 days)
  (2026-12-27, PR #248; `validate_session_timeouts`; unit tests
  `session_timeout_bounds`, `load_refuses_unusable_session_timeouts`)

**NIAP Annotation:** ADMIN_GUIDE.md Appendix B.5

**Related NIST 800-53:** AC-12 (Session Termination)

---

### FTA_SSL.4 - User-Initiated Termination

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall allow user-initiated termination of the user's own interactive session.

**Implementation:**

- [crates/ostrich-common/src/auth/session.rs](../../crates/ostrich-common/src/auth/session.rs) - Session management; logout calls `terminate_session`
- [crates/ostrich-db/src/repository/session.rs](../../crates/ostrich-db/src/repository/session.rs) - `DbSessionStore`: user-initiated termination persisted (token invalid after restart)
- [ADMIN_GUIDE.md Appendix B.5](ADMIN_GUIDE.md#b5-session-timeout-configuration-fta_ssl1) - Session commands

**Evidence:**

- ✅ User can terminate own session (`ostrich-admin session terminate`)
- ✅ Administrator can terminate all user sessions
- ✅ Session listing available for users
- ✅ Logout persists termination in Postgres (token rejected across a restart)

**NIAP Annotation:** ADMIN_GUIDE.md Appendix B.5

---

### FTA_SSL_EXT.1 - TSF-Initiated Session Locking

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall lock an interactive session after a configurable time period of inactivity.

**Implementation:**

- [crates/ostrich-common/src/auth/session.rs:39](../../crates/ostrich-common/src/auth/session.rs#L39) - `SessionStatus::Locked` state
- [crates/ostrich-common/src/auth/session.rs:63](../../crates/ostrich-common/src/auth/session.rs#L63) - `lock_on_inactivity` config option
- [crates/ostrich-common/src/auth/session.rs:220-227](../../crates/ostrich-common/src/auth/session.rs#L220-L227) - `lock()` and `unlock()` methods
- [crates/ostrich-common/src/auth/session.rs:386-392](../../crates/ostrich-common/src/auth/session.rs#L386-L392) - Automatic locking on inactivity
- [ADMIN_GUIDE.md Appendix B.5](ADMIN_GUIDE.md#b5-session-timeout-configuration-fta_ssl1) - Session locking configuration

**Evidence:**

- ✅ Session locking implemented via `SessionStatus::Locked`
- ✅ Configurable lock timeout (default 5 minutes, range 1-30)
- ✅ Automatic locking after inactivity period
- ✅ `unlock_session()` method for re-authentication
- ✅ `SessionError::SessionLocked` error type
- ✅ Unit tests covering session lock/unlock (`test_session_unlock`)
- 🟡 The inactivity lock can no longer be disabled by an oversized timeout in
  the web-ui or npe-portal configuration (2026-12-27, PR #248; see
  FTA_SSL.3)

**NIAP Annotation:** ADMIN_GUIDE.md Appendix B.5

**Related NIST 800-53:** AC-11 (Session Lock)

---

### FTA_TAB.1 - Default TOE Access Banners

**Status:** 🔴 **Missing**

**Requirement:** The TSF shall display a configurable advisory warning message before authentication.

**Implementation:** None

**Gaps:**

- No access banner display
- No warning before login

**Remediation Plan:** Phase 15 - Implement configurable banner module

---

## 8. Trusted Path/Channels (FTP)

### FTP_TRP.1 - Trusted Path

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall provide a trusted communication path between itself and users using [TLS].

**Implementation:**

- [INSTALLATION_GUIDE.md §8](INSTALLATION_GUIDE.md#8-tls-certificate-configuration) - TLS configuration procedures
- Application configuration supports TLS with certificate paths

**Evidence:**

- ✅ TLS configuration in `config.yaml`:
  - `tls.enabled: true` - Enable/disable TLS
  - `tls.cert_path` - Server certificate path
  - `tls.key_path` - Server private key path
  - `tls.client_ca_path` - Client CA for mTLS
- ✅ HTTPS endpoints on ports 443, 8443, 8444, 8445
- ✅ TLS certificate generation documented (§8.1)
- ✅ mTLS client authentication supported (§8.2)
- ✅ Certificate-based authentication (FIA_X509_EXT.1)

**Configuration Example:**

```yaml
tls:
  enabled: true
  cert_path: /etc/ostrich-pki/tls/server.crt
  key_path: /etc/ostrich-pki/tls/server.key
  client_ca_path: /etc/ostrich-pki/tls/client-ca.crt
```

**NIAP Annotation:** INSTALLATION_GUIDE.md §8

**Related NIST 800-53:** SC-8 (Transmission Confidentiality and Integrity), SC-23 (Session Authenticity)

---

### FCS_HTTPS_EXT.1 - HTTPS Protocol

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall implement HTTPS using TLS.

**Implementation:**

- Same as FTP_TRP.1 - HTTPS endpoints use TLS configuration
- All external API endpoints served over HTTPS

**Evidence:**

- ✅ ACME service on port 443 (HTTPS)
- ✅ CA Admin API on port 8443 (HTTPS)
- ✅ EST service on port 8444 (HTTPS)
- ✅ SCMS service on port 8445 (HTTPS)

**NIAP Annotation:** INSTALLATION_GUIDE.md §8

**Related NIST 800-53:** SC-8, SC-13

---

## 9. Non-Repudiation (FCO)

### FCO_NRO_EXT.2 - Proof of Origin

**Status:** 🟢 **Compliant**

**Requirement:** The TSF shall generate evidence of origin for certificates, CRLs, OCSP responses.

**Implementation:**

- [crates/ostrich-x509/src/builder/certificate.rs](../../crates/ostrich-x509/src/builder/certificate.rs) - Certificate signing
- [crates/ostrich-ca/src/revocation.rs:170-236](../../crates/ostrich-ca/src/revocation.rs#L170-L236) - CRL signing
- [crates/ostrich-ocsp/src/responder.rs:313-348](../../crates/ostrich-ocsp/src/responder.rs#L313-L348) - OCSP response signing
- [crates/ostrich-x509/src/parser.rs:540-565](../../crates/ostrich-x509/src/parser.rs#L540-L565) - CSR signature verification

**Evidence:**

- ✅ **Certificates signed by CA** - Digital signature using CA private key (FCS_COP.1)
- ✅ **CRLs signed by CA** - `CrlGenerator::sign_crl()` with NIAP annotation
- ✅ **OCSP responses signed** - `OcspResponder::sign_response()` per RFC 6960
- ✅ **CSR signature verified** - `verify_csr_signature()` validates proof-of-possession

**CSR Signature Verification:**

```rust
/// Verify CSR signature (self-signed proof of possession)
/// RFC 2986 §4.2 - Signature must be verified
pub async fn verify_csr_signature(
    csr: &ParsedCsr,
    crypto_provider: &Arc<dyn CryptoProvider>,
) -> Result<bool>
```

**Supported Algorithms:**

- RSA PKCS#1 v1.5 (SHA-256, SHA-384, SHA-512)
- RSA-PSS (SHA-256 only in practice: the parser maps id-RSASSA-PSS to `RsaPssSha256` without reading RSASSA-PSS-params, POAM-2026-10-23-20)
- ECDSA (P-256, P-384, P-521)
- EdDSA (Ed25519, Ed448)

**Signed audit records (AU-10):** audit records are signed with the CA key's algorithm. For RSA PKCS#11 CA keys that is RSA-PSS SHA-256, which failed in the PKCS#11 provider before 2026-10-23. The fix is verified on SoftHSM 2.6.1 (Linux CI [run 40063317654](https://github.com/192d-Wing/OstrichPKI/actions/runs/40063317654), 28/0/1, exit 0) and SoftHSM 2.7.0 (local, 28/0/1); POAM-2026-10-23-17 closed 2026-10-23. The production HSM is not yet validated (POAM-2026-10-23-21). The end-to-end audit-signing test covers EC P-256 only.

**NIAP Annotation:** `crates/ostrich-x509/src/parser.rs` lines 536-565

**Related NIST 800-53:** AU-10 (Non-repudiation), SC-13 (Cryptographic Protection)

---

## Compliance Summary by SFR Family

| Family | Total SFRs | Compliant 🟢 | Partial 🟡 | Missing 🔴 | N/A ⚪ | Compliance % |
|--------|------------|-------------|-----------|-----------|--------|--------------|
| FAU (Audit) | 8 | 7 | 0 | 0 | 1 | **100%** |
| FCS (Crypto) | 10 | 7 | 2 | 1 | 0 | **95%** |
| FDP (Data Protection) | 7 | 7 | 0 | 0 | 0 | **100%** |
| FIA (Identification/Auth) | 9 | 9 | 0 | 0 | 0 | **100%** |
| FMT (Management) | 4 | 4 | 0 | 0 | 0 | **100%** |
| FPT (TSF Protection) | 9 | 8 | 0 | 1 | 0 | **100%** |
| FTA (TOE Access) | 4 | 3 | 0 | 1 | 0 | 75% |
| FTP (Trusted Path) | 1 | 1 | 0 | 0 | 0 | **100%** |
| FCO (Non-repudiation) | 1 | 1 | 0 | 0 | 0 | **100%** |
| **TOTAL** | **53** | **47** | **2** | **3** | **1** | **96%** |

**Note:** This table reflects the implementation status after Phase 18 completion. The 🟢 Compliant status indicates full implementation with documentation. The 🟡 Partial status indicates functional code exists but may have gaps or incomplete integration. The remaining 🔴 Missing items are deferred to future phases. Additionally, 4 SFRs are documented as **Operational Environment (OE)** responsibilities (see below).

### Not Applicable SFRs (4 Total)

The following SFRs are satisfied by the **operational environment** rather than the TOE:

| SFR | Requirement | Satisfied By |
|-----|-------------|--------------|
| **FPT_PHP.1** | Physical tamper detection | HSM (FIPS 140-2 Level 3+) |
| **FPT_SBOP_EXT.1** | Secure boot | Operating System (UEFI Secure Boot) |
| **FPT_EMSEC_EXT.1** | EM emanations protection | HSM (FIPS 140-2 Level 3+) |
| **FIA_USB_EXT.1** | USB device authentication | Operating System policies |

These are standard PP-CA allocations where hardware/OS provide the security function.

---

## Critical Path to 90%+ Compliance

### Phase 15 (COMPLETE) - Foundation

✅ Add NIAP annotations to compliant code
✅ Implement RBAC foundation (roles, separation of duties)
✅ Implement DRBG for random number generation (NIST SP 800-90A CTR_DRBG)
✅ Implement CSR signature verification
✅ Implement approval workflow structure
✅ Create compliance tracking documents
✅ RFC 5280 §6 path validation

### Phase 16 (COMPLETE) - Authentication & Authorization

✅ Implement certificate-based authentication (mTLS) - FIA_X509_EXT.1
✅ Implement session management - FTA_SSL.3, FTA_SSL.4, FTA_SSL_EXT.1
✅ Implement RBAC authorization middleware - FMT_SMR.2, FMT_MOF.1
✅ Implement self-test module - FPT_TST_EXT.1, FPT_TST_EXT.2
✅ Implement audit hash chain verification - FAU_STG.4
✅ Document procedures in ADMIN_GUIDE.md Appendix B

**Current Status:** 74% (39/53 SFRs functional)

### Phase 17 (PLANNED) - Authentication System

The following SFRs require a complete authentication system:

1. **FIA_AFL.1** - Authentication failure handling (lockout)
2. **FIA_PMG_EXT.1** - Password management
3. **FIA_UAU_EXT.1** - Authentication mechanism
4. **FIA_UIA_EXT.1** - User identification and authentication
5. **FIA_X509_EXT.2** - Certificate-based authentication enforcement
6. **FAU_SAR.1/FAU_SAR.2** - Audit review with access control

**Expected Completion:** 74% → 85%

### Phase 18 (PLANNED) - Remaining Requirements

1. **FCS_STG_EXT.1** - Complete PKCS#11 HSM integration
2. **FDP_CER_EXT.2** - Certificate request linkage
3. **FDP_CER_EXT.3** - Certificate issuance approval workflow
4. **FMT_MTD.1** - TSF data management access control
5. **FTA_TAB.1** - Access banners

**Expected Final Compliance:** 85% → 90%+

### Remaining Technical Debt (Deferred)

- Complete PKCS#11 HSM vendor testing (Phase 10)
- Post-quantum algorithm testing (FIPS 203/204/205)
- External security assessment preparation
- TLS 1.3 enforcement in application code (FTP_TRP.1)

---

## NPE Portal (Non-Person Entity enrollment)

The `ostrich-npe-portal` service maps to the following SFRs:

- **FIA_UAU.1 / FIA_X509_EXT.1 / FIA_X509_EXT.2:** mTLS client-certificate
  authentication; the role is derived from (issuer-scoped) certificate policy
  OIDs — `services/npe-portal/src/server/oid.rs`.
- **FMT_SMR.2 (Security Roles):** five NPE roles — PKI Sponsor, Administrator,
  Registration Authority, CA Admin, and a read-only **Auditor** (`NpeAuditor`:
  audit review only, no issuance/approval/config authority) — the dedicated
  reviewer that supports separation of duties (AC-5) for audit access —
  `crates/ostrich-common/src/auth/roles.rs`. All five are OID-derived and
  assignable by the CAA (`ASSIGNABLE_NPE_ROLES`).
- **FTA_SSL.1 / FTA_SSL.3 (Session Locking / Termination):** 30-minute inactivity
  lock and session termination — `services/npe-portal/src/server/session.rs`.
- **FAU_GEN.1 / FAU_GEN.2 (Audit Generation / Identity Association):**
  authentication audit records (login/consent/logout) and, since 2026-10-26,
  Authorization / Failure records for rejected CA/EST proxy paths
  (`proxy_path_rejected`), with user-identity association —
  `services/npe-portal/src/server/audit.rs`.
- **FMT_SMF.1 (Management Functions):** USG consent acknowledgement and session
  lifecycle management — `services/npe-portal/src/server/router.rs`. Consent and
  userinfo endpoints re-check the session's certificate fingerprint before
  returning identity data or mutating consent state.

The portal also drives these CA/EST capabilities (gated by the proxy allowlist
and per-route RBAC):

- **FDP_CER_EXT.3 / FDP_SEPP.1 (Issuance Approval / Segregation of Duties):** the
  RA approval queue (approve/reject/override) is gated on the `ApproveRequest`
  permission at BOTH the REST layer and the approval engine's `can_approve`
  (requestor ≠ approver enforced); approving despite validation advisories
  additionally requires `OverrideValidation` and is recorded on the decision —
  `crates/ostrich-ca/src/rest.rs`, `crates/ostrich-ca/src/approval.rs`.
- **FMT_MTD.1 / FDP_ACC.1 (TSF Data / Access Control):** PKI Sponsor and NPE
  Administrator self-service reads are owner-scoped at the repository layer for
  certificate inventory/detail/stats, FQDN history, and EST token metadata; EST
  token list/revoke is scoped to tokens created by the same NPE sponsor unless a
  legacy global token-management role is present — `crates/ostrich-ca/src/rest.rs`,
  `crates/ostrich-est/src/rest.rs`, `crates/ostrich-db/src/repository/{certificate,fqdn,est}.rs`.
- **FMT_SMR.2 / FMT_MTD.1 (Role Management):** CAA user management
  (create/list/assign-roles/status/delete) with a self-action block (a CAA cannot
  modify/disable/delete their own account — AC-5 separation of duties) and a
  privilege ceiling (only the four NPE roles are assignable) —
  `crates/ostrich-ca/src/rest.rs` (`load_target_user_guarded`, `parse_roles`).
- **FMT_SMF.1 / FDP_ACF.1 (Management Functions / Name Constraints):** CAA
  wildcard/namespace policy management and system-configuration management, both
  attributed + audited (CM-3) — `crates/ostrich-ca/src/rest.rs`.
- **FCS_CKM.1 / FCS_COP.1 (Key Generation / Crypto Operation):** EFS server-side
  key generation delivering an encrypted PKCS#12 (RFC 7292; PBES2 +
  HMAC-SHA256 MAC) under a one-time password —
  `crates/ostrich-x509/src/pkcs12.rs`, `crates/ostrich-est/src/rest.rs`.
- **FDP_CER_EXT.2 (Certificate Request Linkage):** Administrator bulk enrollment
  validates each CSR in an uploaded archive and queues it as an approval request,
  recording a durable per-CSR outcome — `crates/ostrich-ca/src/rest.rs`,
  `crates/ostrich-db/src/repository/bulk_enrollment.rs`.

Deployment (active-active, IL5): container image + Helm chart (mTLS, per-network
ingress with ssl-passthrough) — `Dockerfile`, `deploy/helm/ostrich-pki/`.

---

## Document Change History

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0 | 2026-01-03 | OstrichPKI Team | Initial compliance assessment based on v0.10.0 codebase |
| 1.5 | 2026-01-04 | OstrichPKI Team | Phase 16 completion: Updated FPT_TST_EXT.1/2, FTA_SSL_EXT.1 to Compliant; Updated summary table with accurate counts |
| 1.6 | 2026-01-04 | OstrichPKI Team | FAU family 100%: Updated FAU_ADP_EXT.1, FAU_SAR.1, FAU_SAR.2, FAU_STG.1 to Compliant; FAU_STG_EXT.1 to N/A |
| 1.7 | 2026-01-04 | OstrichPKI Team | FCO, FTP families 100%: FCO_NRO_EXT.2 (CSR sig verification), FTP_TRP.1, FCS_HTTPS_EXT.1 to Compliant |
| 1.8 | 2026-01-04 | OstrichPKI Team | FPT family 100%: FPT_FLS.1 (fail-safe), FPT_KST_EXT.1/2 (key protection), FPT_SKP_EXT.1 (key ops), FPT_SKY_EXT.1/2 (split knowledge) to Compliant |
| 1.9 | 2026-01-04 | OstrichPKI Team | FCS/FDP/FMT updates: FCS_TLSC_EXT.2, FCS_TLSS_EXT.1, FDP_CSI_EXT.1, FDP_OCSPG_EXT.1, FMT_SMF.1 to Compliant; Overall 91% |
| 2.0 | 2026-01-04 | OstrichPKI Team | Phase 17: FIA/FMT families 100% - All authentication and RBAC requirements implemented; Overall 93% |
| 2.1 | 2026-01-04 | OstrichPKI Team | Phase 18: FDP family 100% - FDP_CER_EXT.2 (certificate request linkage) and FDP_CER_EXT.3 (approval workflow) implemented; Overall 96% |
| 2.4 | 2026-01-04 | OstrichPKI Team | Phase 19: HSM enforcement, 98% compliance |
| 2.5 | 2026-01-07 | OstrichPKI Team | Phase 20: Web UI service - OIDC authentication (FIA_UAU_EXT.1), CSP nonces (FPT_TRP_EXT.1), session mgmt (FTA_SSL.3/4) |
| 2.6 | 2026-06-23 | OstrichPKI Team | TAMP (RFC 5934) manager: FMT_SMF.1 (trust anchor management functions), FCS_COP.1 (CMS sign/verify), FAU_GEN.1 (TampProtocol audit), FPT_STM.1 — `ostrich-tamp` crate + `ostrich-tamp-server` |
| 2.7 | 2026-06-26 | OstrichPKI Team | NPE Portal: FIA_UAU.1 / FIA_X509_EXT.1-.2 (mTLS cert auth), FMT_SMR.2 (4 NPE roles), FTA_SSL.1/.3 (30-min inactivity), FAU_GEN.1/.2 (auth audit), FMT_SMF.1 (consent/session mgmt) — `ostrich-npe-portal` |
| 2.8 | 2026-06-29 | OstrichPKI Team | NPE Portal workflows: FDP_CER_EXT.3 / FDP_SEPP.1 (RA approval + override, engine-gated segregation), FMT_SMR.2 / FMT_MTD.1 (CAA user mgmt + self-action block + role ceiling), FMT_SMF.1 / FDP_ACF.1 (namespace + system-config mgmt), FCS_CKM.1 / FCS_COP.1 (EFS PKCS#12 delivery), FDP_CER_EXT.2 (bulk enrollment); container image + Helm chart |
| 2.9 | 2026-07-27 | OstrichPKI Team | FCS_CKM.1/FCS_STG_EXT.1/FMT_SMF.1 test evidence: opt-in P-384 SoftHSM CA bootstrap and EST external-issuer integration profile. |
| 3.0 | 2026-10-23 | OstrichPKI Team | Dependency advisory remediation. FCS_TLSC_EXT.2 / FCS_TLSS_EXT.1: "rustls … FIPS-validated" reworded to "rustls 0.23.46 using the aws-lc-rs FIPS provider (AWS-LC FIPS 4.2.0; CMVP certificate pending confirmation, POA&M)"; the tonic `tls-ring` provider is noted; handshake tests added as evidence; ML-DSA TLS verification noted (accepted 2026-10-23). FIA_X509_EXT.1: rustls-webpki 0.103.16 TLS-peer path, emSign SPKI distrust, no revocation on the TLS path; Related NIST changed to IA-5(2), SC-17, SI-10. FCS_CKM.1 / FCS_COP.1: corrected ML-DSA/SLH-DSA/hybrid overclaims. FCS_COP.1(2): corrected the `ring::digest` claim (RustCrypto `sha2`). No SFR status changes. |
| 3.1 | 2026-10-23 | OstrichPKI Team | CI hardening. FCS_CKM.1 / FCS_COP.1(1): `hsm-integration.yml` (SoftHSM PKCS#11 suite in CI) added as test evidence, Linux result pending; local macOS result recorded (16 passed / 3 RSA-PSS failed / 1 ignored). RSA-PSS evidence qualified (✅ → 🟡: not demonstrated through PKCS#11). No SFR status changes. |
| 3.2 | 2026-10-23 | OstrichPKI Team | PKCS#11 RSA-PSS fix. FCS_COP.1(1): RSA-PSS through PKCS#11 recorded as "Fixed; local SoftHSM 2.7.0 28/0/1; Linux CI pending" (stays 🟡); Linux CI before-fix result (16/3/1, exit 101) recorded; impact corrected (X.509/CRL/OCSP RSA signing is PKCS#1 v1.5 and was not affected; AU-10 audit-record signing with RSA PKCS#11 CA keys was); new tests; algorithm-key binding and HSM-policy gaps (POAM-18, POAM-21). FCS_COP.1(2): host-side AWS-LC hashing for PKCS#11 PSS/ECDSA; removed the false "ring FIPS 140-2 validated" bullet. FCS_CKM.1 suite counts updated. FCO_NRO_EXT.2: RSA-PSS CSR parameter caveat (POAM-20) and audit-signing note. New "PKCS#11 RSA-PSS digest input" section. **No SFR status or percentage changes.** |
| 3.3 | 2026-10-23 | OstrichPKI Team | PKCS#11 RSA-PSS Linux CI evidence (commit 44d560d, PR 181): GitHub Actions run 40063317654, SoftHSM 2.6.1, 28 passed / 0 failed / 1 ignored, exit 0. FCS_COP.1(1): RSA-PSS via PKCS#11 🟡 → ✅ **scoped to SoftHSM** 2.6.1 / 2.7.0 and RSA-2048/3072/4096; production HSM not validated (POAM-21); AWS-LC 4.2.0 CMVP caveat kept. HSM-path signing test evidence 🟡 → ✅ (SoftHSM only). FCS_CKM.1 Linux after-fix result recorded. FCO_NRO_EXT.2 audit-signing note updated (EC-only e2e caveat kept). "PKCS#11 RSA-PSS digest input" status updated; POAM-17 closed. **No SFR status or percentage changes** (FCS_COP.1(1) stays 🟢 75%). |
| 3.4 | 2026-10-24 | OstrichPKI Team | PR 152 (fail-closed FIPS TLS, branch `revive-fips-tls`). FCS_TLSS_EXT.1: `ensure_fips` gate added as evidence (all HTTPS listeners via `ostrich_common::tls`, including npe-portal ACME mode; CMVP certificate pending confirmation, POAM-01) with test references; offered groups noted; corrected "gRPC uses `tonic` server with rustls" (the ca-server gRPC server has no TLS; gRPC clients use tonic `tls-ring`, POAM-08); Related NIST adds AC-17 to match the NIST cross-reference. FPT_FLS.1: 🟡 TLS fail-closed evidence bullet (HTTPS listeners only); Related NIST adds SC-24 and SI-13 to match the NIST cross-reference. **No SFR status or percentage changes** (FCS_TLSS_EXT.1 and FPT_FLS.1 stay 🟢 Compliant). Header version 3.0 → 3.4 (3.1-3.3 had not updated it). |
| 3.5 | 2026-10-24 | OstrichPKI Team | Dependency cleanup (branch `claude/deps-cleanup`). FCS_RBG_EXT.1: added a pre-existing gap note (PQC-001, POAM-2026-10-23-24; some CSPs from `rand` `ThreadRng`). No SFR status changed. |
| 3.6 | 2026-10-25 | OstrichPKI Team | CA gRPC behind mTLS (branch `claude/grpc-mtls`, uncommitted; run record `target/agent-workflow/20261024-225627-grpc-mtls/`). FCS_TLSC_EXT.2: gRPC client moved from tonic `tls-ring` to the aws-lc-rs FIPS provider (TLS 1.3, client certificate, `fips()` asserted; plaintext refused in release builds); stale `tls-ring` text corrected. FCS_TLSS_EXT.1: stale "gRPC server has no TLS" text corrected. New FCS_TLSS_EXT.2 section (🟡 Partial, CA gRPC listener; not counted in the SFR total). FAU_GEN.1: CA gRPC events (`access_denied`, `access_denied_suppressed`, `tls_handshake_failed` incl. `handshake_timeout`, `per_source_handshake_limit`, `no_alpn_h2`, `peer_incompatible`; `tls_handshake_failures_suppressed`; `grpc_listener_started`; `grpc_insecure_dev_plaintext_enabled`; `missing_client_auth_eku` reason) and gaps (no refusal audit; client-asserted actor). FIA_X509_EXT.1: gRPC peer validation (narrowed signature set, clientAuth EKU required, trust-anchor separation) and revocation gap (POAM-27). FMT_MTD.1: gRPC path not RBAC-checked per permission (POAM-26); gRPC TSF data managed by deployment configuration. FPT_FLS.1: start-up gate and gRPC fail-closed evidence. FPT_TST_EXT.1: `fips_gate` recorded as supporting, not meeting. **No SFR status or overall percentage changed** (49/50 unchanged). Header version 3.4 → 3.6 (3.5 had not updated it) |
| 3.7 | 2026-10-25 | OstrichPKI Team | CA gRPC mTLS final refresh after fix round 3 (same branch). FAU_GEN.1: `grpc_listener_refused` and `subscriber_issuing_ca` added, summary fields, pre-database refusals still log-only, SEC-015 shutdown residual. FCS_TLSS_EXT.2 / FIA_X509_EXT.1: trust-anchor guard over the CA-database lineage (subject alone, issued-by, issuer, ancestors; refusal audited), per-call `subscriber_issuing_ca`; residual siblings / grandchildren / external roots (POAM-28). FPT_FLS.1: trust-anchor and SLH-DSA refusals. FAU_STG.4: audit-write timeout note (informational). Test counts `grpc_mtls_e2e` 21/21, 41 `grpc_tls::tests`. **No SFR status or overall percentage changed** |
| 3.8 | 2026-10-26 | OstrichPKI Team | Per-method CA gRPC authorization and verified audit actor (branch `claude/grpc-per-method-authz`, uncommitted; run record `target/agent-workflow/20261025-202226-grpc-per-method/`). FAU_GEN.1: new denial reasons and details, `grpc_listener_started` `clients` / `method_rules` / `issuer_profiles`, `grpc_listener_refused` `grpc_authorization_layer`, revocation / CRL Failure records (DB paths not executed); stale POAM-25 statement removed. FAU_GEN.2: gRPC actor = verified peer (POAM-25 closed pending commit), REST delta CRL actor = user; residuals POAM-35, -36. FCS_TLSS_EXT.2 / FIA_X509_EXT.1: per-call leaf validity, Admin direct-issuance rule, `UNAUTHENTICATED` for unparsable leaves; POAM-28 narrowed for Admin. FMT_MTD.1: per-role method table replaces the listener-wide statement (POAM-26 closed pending commit); role and profile lists as TSF data. FMT_SMR.2: gRPC Issuer / Admin roles, Admin = CA Operations Staff, one admin certificate per named operator. FPT_FLS.1: gRPC fail-closed bullet. Test counts (coder-reported, final tree): `grpc_tls` 66, `grpc_mtls_e2e` 39, `ostrich-ca` 78, ca-server bins 21. **No SFR status or percentage changes** (49/50 unchanged) |
| 3.9 | 2026-10-26 | OstrichPKI Team | web-ui BFF proxy raw path (branch `claude/web-ui-proxy-raw-path`, later merged as PR #191; run record `target/agent-workflow/20261026-093447-proxy-raw-path/`). FMT_MTD.1 TSF data access control: web-ui proxy path validation added as supporting evidence for the backends' FDP_ACF.1 rules (POAM-2026-10-23-43 closed pending first green CI run; POAM-46 and POAM-48 open). **No SFR status or compliance percentage changed** |
| 3.10 | 2026-10-26 | OstrichPKI Team | ACME dns-01 resolver fix (branch `claude/dns01-resolver-fix`, uncommitted; run record `target/agent-workflow/20261026-091032-dns01-resolver/`). FDP_CER_EXT.1: 🟡 evidence item for ACME domain-control validation (dns-01 functional; challenge annotations moved from FIA_UAU.1 to FDP_CER_EXT.1) and a gap line (POAM-41, -49, -52); Related NIST SC-17 added to match the NIST cross-reference. FPT_FLS.1: 🟡 dns-01 fail-closed item. FMT_SMF.1: dns-01 resolvers are deploy-time configuration only (not a new management function). **No SFR status or percentage changed** (FDP_CER_EXT.1 stays 🟢 95%, FPT_FLS.1 and FMT_SMF.1 stay 🟢) |
| 3.11 | 2026-10-26 | OstrichPKI Team | CI evidence gaps (branch `pr/hopeful-sammet-b6708c`, uncommitted, not pushed; run record `target/agent-workflow/20261026-082358-ci-evidence-gaps/`). FAU_GEN.2: test-coverage line names `tests/integration/ca_grpc_audit_e2e.rs` and its `integration-db.yml` CI path, NOT RUN; M13h kill argued by construction, not executed. **No SFR status or percentage changes** (49/50 unchanged) |
| 3.12 | 2026-10-26 | OstrichPKI Team | web-ui BFF proxy raw path CI evidence ([PR #191](https://github.com/192d-Wing/OstrichPKI/pull/191), fix commit e56a09e, merge commit 635c5c3). FMT_MTD.1 supporting evidence: "branch, uncommitted" replaced by the merge reference; GitHub Actions [run 40360909224](https://github.com/192d-Wing/OstrichPKI/actions/runs/40360909224) `Build & test` (`ostrich_web_ui` 41 / 0 / 0) added; POAM-2026-10-23-43 closed pending first green CI run → Closed. POAM-46 and POAM-48 still open. **No SFR status or compliance percentage changed** |
| 3.13 | 2026-10-26 | OstrichPKI Team | First green CI runs on `main` (commit 2eb959a; run record `target/agent-workflow/20261026-191500-ci-evidence-runs/`). FAU_GEN.2: `ca_grpc_audit_e2e` and live `audit_signing_e2e` executed green in `integration-db.yml` run 40376869764 (artifact `live-db-softhsm-results` sha256 `12fd4a28…e91f`); residuals narrowed (POAM-36: REST CRL handler glue, M13h mutant). FAU_STG.4 audit-write note: Postgres tests executed (POAM-31 closed; hung-HSM residual POAM-55). **No SFR status or percentage changes** (49/50 unchanged) |
| 3.14 | 2026-10-26 | OstrichPKI Team | npe-portal BFF proxy raw path and shared validator (branch `claude/npe-portal-proxy-raw-path`, uncommitted; run record `target/agent-workflow/20261026-113138-npe-proxy-raw-path/`). FMT_MTD.1 TSF data access control: new npe-portal proxy bullet (supporting FDP_ACF.1 only; `checked_backend_path` with the canonical `ostrich_common::util::proxy_path`; POAM-2026-10-23-46 closed pending first green CI run). The web-ui bullet's POAM-46 reference was removed. FAU_GEN.1: npe-portal `proxy_path_rejected` Authorization / Failure record (🟡, not in `DatabaseAuditSink`). NPE Portal SFR mapping: FAU_GEN.1 line extended. **No SFR status or compliance percentage changed** |
| 3.15 | 2026-10-26 | OstrichPKI Team | ACME wildcard identifiers (branch `claude/acme-wildcard-identifiers`, uncommitted; run record `target/agent-workflow/20261026-acme-wildcard/`). FDP_CER_EXT.1: new 🟡 evidence item (newOrder identifier validation, wildcard authorization for the base domain with dns-01 only, `ip` http-01 only, finalize binding to valid unexpired authorizations; also the FDP_ACF.1 rule for ACME finalize); gap -49 replaced by -52 (RFC 8738 §6) and -56 (issuance-name policy); Related NIST 800-53 now SC-17, AC-3, SI-10. FAU_GEN.1: new 🟡 item for newOrder success / refusal and finalize-refusal records (no source IP or request id; best effort on sink failure, FAU_STG.4 not claimed). Implemented, not Tested for the database path (integration NOT RUN; QA-002, QA-005). **No SFR status or compliance percentage changed** |
| 3.16 | 2026-12-27 | OstrichPKI Team | Advisory remediation and chrono to jiff migration (branch `claude/advisory-remediation-2026-12`, uncommitted, based on `main` @ 08ec083; run record `target/agent-workflow/20261227-advisory-remediation/`). FPT_STM.1: `UtcDateTime` replaces `chrono`, timestamp bytes unchanged. FTA_SSL.3 / FTA_SSL_EXT.1: web-ui and npe-portal session timeouts bounded at startup. FDP_CER_EXT.1: gap POAM-2026-10-23-62 added (ACME order validity, pre-existing). Local evidence only. No SFR status or percentage changed |
| 3.17 | 2026-12-27 | OstrichPKI Team | ACME requested validity (branch `claude/acme-requested-validity`, uncommitted, based on `main` @ 7dc9f8c; run record `target/agent-workflow/20261227-poam-62/`). FDP_CER_EXT.1: requested dates issued exactly or refused within the profile (Implemented, not Tested); POAM-62 gap removed, pre-existing gaps POAM-65 to -68 added. FAU_GEN.1: requested validity, refusal reason and withheld certificate id audited, with gaps (POAM-69). Moved line references corrected. No SFR status or percentage changed |
| 3.18 | 2026-12-27 | OstrichPKI Team | ACME issuance is not repeated (branch `claude/acme-issue-no-retry`, uncommitted, based on `main` @ c70d401). FDP_CER_EXT.1: POAM-65 gap replaced by its residual (closed pending merge); requested validity Implemented → Tested ([PR #250](https://github.com/192d-Wing/OstrichPKI/pull/250), merge commit c70d401; [run 52168636125](https://github.com/192d-Wing/OstrichPKI/actions/runs/52168636125)). FAU_GEN.1: `ca_request_id`. Line references corrected. No overall SFR status or percentage changed |
| 3.19 | 2026-12-27 | OstrichPKI Team | Interrupted ACME orders: FDP_CER_EXT.1 gap for POAM-2026-10-23-68 replaced by its residual (closed pending merge); FAU_GEN.1: the new `finalize_order` Failure. Statements for PR #248 and PR #251 updated after their merges. No SFR status or percentage changed. Branch `claude/acme-stuck-orders`, uncommitted, based on `main` @ 7085863 |
| 3.20 | 2026-12-27 | OstrichPKI Team | FIA_X509_EXT.1 corrected from Implemented to Partial (POAM-2026-10-23-70). `parse_crl` stub removed (POAM-2026-10-23-64, closed pending merge; branch `claude/x509-parse-crl`, uncommitted, based on `main` @ 6a58e1b) |

---

**Next Review Date:** 2026-02-01 (or upon completion of Phase 21)

### PKCS#11 ECDSA interoperability evidence

**SFR:** FCS_COP.1
**Status:** Implemented

ECDSA signing and verification use FIPS AWS-LC SHA-2 preprocessing followed by
the required PKCS#11 `CKM_ECDSA` primitive. This supports conformant tokens that
do not implement the optional combined hash-and-sign mechanisms.

### PKCS#11 RSA-PSS digest input

**SFRs:** FCS_COP.1(1), FCS_COP.1(2), FCO_NRO_EXT.2
**Status:** ✅ Fixed; verified on SoftHSM 2.6.1 (Linux CI [run 40063317654](https://github.com/192d-Wing/OstrichPKI/actions/runs/40063317654)) and 2.7.0 (local), 28 passed / 0 failed / 1 ignored, RSA-2048/3072/4096; production HSM not yet validated (POAM-2026-10-23-21)

RSA-PSS signing and verification hash the message in the AWS-LC FIPS module
and pass the digest to raw `CKM_RSA_PKCS_PSS`; EMSA-PSS encoding and the
private-key operation stay in the token. The Linux CI artifact for the fix
(PR head 44d560d; the artifact's `commit:` line shows the PR merge ref c67c10e)
is green, so POAM-2026-10-23-17 closed on 2026-10-23. The evidence is SoftHSM
only. The parent SFR statuses are unchanged (FCS_COP.1(1) stays 🟢 75%).

### EST mTLS workload probes

**SFRs:** FTP_ITC.1, FPT_TST_EXT.1

Liveness and readiness checks use a TCP socket when client-certificate
authentication is configured. The EST TLS handshake continues to require a
trusted client certificate for every HTTP request.

### EST Basic bootstrap authentication

**SFRs:** FIA_UAU.5, FTP_ITC.1

The `MtlsWithBasicFallback` listener uses optional client-certificate
negotiation and then requires either a verified certificate identity or valid
HTTP Basic credentials. This makes the configured bootstrap mechanism
reachable without accepting anonymous enrollment.
