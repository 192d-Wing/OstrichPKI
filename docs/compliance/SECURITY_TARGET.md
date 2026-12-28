# OstrichPKI Security Target

**Document Version:** 1.10
**Document Date:** January 2026 (revised 2026-12-27)
**Protection Profile:** NIAP Protection Profile for Certification Authorities (PP-CA) v2.1
**Common Criteria Version:** 3.1 Release 5
**Assurance Level:** EAL2+ (ALC_FLR.2)
**Compliance Status:** 93%+ (Documentation Complete)

---

## 1. Security Target Introduction

### 1.1 ST Reference

| Property | Value |
|----------|-------|
| **ST Title** | OstrichPKI Security Target |
| **ST Version** | 1.0 |
| **ST Date** | January 2026 |
| **ST Author** | OstrichPKI Development Team |
| **TOE Reference** | OstrichPKI v1.0 |
| **TOE Developer** | OstrichPKI Project |
| **Keywords** | PKI, Certificate Authority, X.509, ACME, EST, OCSP, CRL |

### 1.2 TOE Reference

| Property | Value |
|----------|-------|
| **TOE Name** | OstrichPKI |
| **TOE Version** | 1.0 |
| **TOE Type** | Public Key Infrastructure / Certificate Authority |

### 1.3 TOE Overview

OstrichPKI is a comprehensive Public Key Infrastructure (PKI) system written in Rust, designed for government and enterprise environments requiring high security assurance. The system provides:

- **Certificate Authority (CA)** - X.509 certificate issuance, revocation, and lifecycle management
- **ACME Service** - RFC 8555 compliant automated certificate management
- **EST Service** - RFC 7030 compliant enrollment over secure transport
- **OCSP Responder** - RFC 6960 compliant real-time certificate status
- **CRL Service** - RFC 5280 compliant certificate revocation lists
- **Key Recovery Agent (KRA)** - Secure key escrow with Shamir secret sharing
- **SCMS Service** - Smartcard/token lifecycle management
- **Audit Service** - Tamper-evident logging with hash chain integrity

**Security Focus:**

- NIST 800-53 Rev 5 control compliance
- FIPS 140-3 cryptographic module integration (via PKCS#11 HSM)
- Post-quantum cryptography readiness (ML-DSA, ML-KEM per FIPS 203/204/205)
- Crypto-agility for algorithm migration

### 1.4 TOE Description

#### 1.4.1 Physical Scope

The TOE consists of:

1. **Software Components:**
   - OstrichPKI executable binaries (Rust compiled)
   - Configuration files
   - Database schemas (PostgreSQL)
   - Container images (Docker)

2. **External Interfaces:**
   - REST APIs (ACME, EST, SCMS, Health)
   - gRPC APIs (inter-service communication). The CA gRPC API (`ostrich.ca.v1.CertificateAuthorityService`, port 50051) is TLS 1.3 mutually authenticated since 2026-10-25 (branch `claude/grpc-mtls`). Since 2026-10-26 (branch `claude/grpc-per-method-authz`, uncommitted) each client certificate subject holds one role: Issuer (acme-server, est-server: IssueCertificate for listed end-entity profiles, GetCaInfo, ListProfiles) or Admin (CA Operations Staff, empty by default: RevokeCertificate, GenerateCrl, CheckRevocationStatus and the two reads, never IssueCertificate; leaf issued directly by the single client trust anchor). Any other method is denied. The audit actor is the verified client certificate subject. Client-certificate revocation is not checked (POAM-2026-10-23-27). The plaintext dev listener exists only in debug builds; release builds refuse it; callers are acme-server and est-server. Client-certificate revocation is not checked (POAM-2026-10-23-27)
   - PKCS#11 interface (HSM communication)
   - PostgreSQL database connection

3. **Excluded from TOE (Operational Environment):**
   - Hardware Security Module (HSM) - FIPS 140-2 Level 2+ validated
   - PostgreSQL database server
   - Operating system and container runtime
   - Network infrastructure (firewalls, load balancers)
   - NTP time source

#### 1.4.2 Logical Scope

The TOE provides the following security functions:

| Security Function | Description |
|-------------------|-------------|
| **Certificate Management** | Issue, renew, revoke X.509 certificates per RFC 5280 |
| **Cryptographic Operations** | Key generation, signing, verification via HSM |
| **Access Control** | Role-based access control for CA operations |
| **Audit** | Security event logging with integrity protection |
| **Identification & Authentication** | mTLS client certificate authentication |
| **Certificate Status** | OCSP responses and CRL generation |
| **Secure Communication** | TLS 1.3 for all external interfaces |

#### 1.4.3 Microservice Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        External Clients                          │
│            (ACME clients, EST clients, Browsers)                 │
└─────────────────────────┬───────────────────────────────────────┘
                          │ TLS 1.3
┌─────────────────────────▼───────────────────────────────────────┐
│                     API Gateway / Load Balancer                  │
└─────────────────────────┬───────────────────────────────────────┘
                          │
    ┌─────────┬───────────┼───────────┬─────────┐
    │         │           │           │         │
    ▼         ▼           ▼           ▼         ▼
┌───────┐ ┌───────┐ ┌─────────┐ ┌───────┐ ┌───────┐
│ ACME  │ │  EST  │ │   CA    │ │ OCSP  │ │ SCMS  │
│Service│ │Service│ │ Service │ │Service│ │Service│
└───┬───┘ └───┬───┘ └────┬────┘ └───┬───┘ └───┬───┘
    │         │          │          │         │
    └─────────┴────┬─────┴──────────┴─────────┘
                   │ gRPC + mTLS
    ┌──────────────┼──────────────┐
    │              │              │
    ▼              ▼              ▼
┌───────┐    ┌─────────┐    ┌─────────┐
│ Audit │    │Database │    │   HSM   │
│Service│    │(PostgreSQL)│  │(PKCS#11)│
└───────┘    └─────────┘    └─────────┘
```

Diagram note (2026-10-25): "gRPC + mTLS" holds for the RA → CA issuance API
(acme-server / est-server → ca-server). The database is reached over the
PostgreSQL protocol and the HSM over PKCS#11, not gRPC; audit records are
written by each service to PostgreSQL through `ostrich-audit`, not to a
separate audit service. Network policy for the CA gRPC port is an
operational-environment control (OE.NETWORK).

---

## 2. Conformance Claims

### 2.1 CC Conformance Claim

This Security Target claims conformance to:

- **Common Criteria for Information Technology Security Evaluation:**
  - Part 1: Introduction and General Model, Version 3.1 Revision 5
  - Part 2: Security Functional Components, Version 3.1 Revision 5
  - Part 3: Security Assurance Components, Version 3.1 Revision 5

### 2.2 PP Claim

This Security Target claims **strict conformance** to:

- **Protection Profile for Certification Authorities**
  - Version 2.1 FINAL
  - NIAP Publication Date: November 2023

### 2.3 Package Claim

None beyond those included in the PP-CA v2.1.

### 2.4 Conformance Rationale

The TOE satisfies all mandatory requirements of PP-CA v2.1:

| Requirement | Conformance |
|-------------|-------------|
| All mandatory SFRs | Implemented |
| All mandatory SARs | Implemented |
| Selection-based SFRs | As applicable |
| Optional SFRs | None claimed |

---

## 3. Security Problem Definition

### 3.1 Threats

The following threats are addressed by the TOE (from PP-CA v2.1):

#### T.MASQUERADE

**Threat Agent:** Unauthorized entity
**Action:** Attempts to impersonate an authorized user or CA administrator
**Asset:** CA operations, certificate issuance authority
**Adverse Effect:** Unauthorized certificate issuance, revocation, or CA configuration

**Countermeasures:**

- mTLS client certificate authentication (FIA_X509_EXT.1)
- Strong authentication before any CA operation (FIA_UAU.2)
- Role-based access control (FMT_SMR.2)

#### T.MODIFY_DATA

**Threat Agent:** Unauthorized entity or insider
**Action:** Attempts to modify TSF data, certificates, or audit records
**Asset:** Certificates, CRLs, audit logs, configuration
**Adverse Effect:** Invalid certificates accepted, security events hidden

**Countermeasures:**

- Cryptographic integrity protection for audit logs (FAU_STG.1.2)
- Access control for configuration changes (FMT_MOF.1)
- Digital signatures on certificates and CRLs (FCS_COP.1)

#### T.DISCLOSURE

**Threat Agent:** Unauthorized entity
**Action:** Attempts to access private keys or sensitive data
**Asset:** CA private keys, user private keys (if escrowed), audit data
**Adverse Effect:** Key compromise, certificate forgery, privacy violation

**Countermeasures:**

- Private key protection in HSM (FPT_SKP_EXT.1)
- Encrypted storage for sensitive data (FCS_COP.1)
- Access control for audit log access (FAU_SAR.1)

#### T.UNDETECTED_ACTIONS

**Threat Agent:** Malicious administrator or attacker
**Action:** Attempts to perform security-relevant actions without audit trail
**Asset:** Audit data completeness
**Adverse Effect:** Security violations undetectable, forensics impossible

**Countermeasures:**

- Comprehensive audit event generation (FAU_GEN.1)
- Audit record integrity protection (FAU_STG.1)
- User identity association with audit events (FAU_GEN.2)

#### T.TSF_FAILURE

**Threat Agent:** Software defect, hardware failure, attack
**Action:** Causes the TOE to enter a failed state
**Asset:** TOE security functions
**Adverse Effect:** Security functions disabled, insecure state persists

**Countermeasures:**

- Self-tests at startup and on-demand (FPT_TST_EXT.1)
- Failure with preservation of secure state (FPT_FLS.1)
- Cryptographic algorithm verification (FCS_COP.1)

#### T.EXPIRED_CERTIFICATE

**Threat Agent:** Relying party
**Action:** Accepts expired or revoked certificate
**Asset:** Certificate validity, trust relationships
**Adverse Effect:** Authentication bypass, unauthorized access

**Countermeasures:**

- Certificate path validation (FIA_X509_EXT.1)
- Real-time revocation status (OCSP)
- CRL distribution (FDP_CER_EXT.2)

### 3.2 Organizational Security Policies

#### P.AUTHORIZED_USERS

Only authorized administrators and operators shall access CA functions. Access shall be based on defined security roles.

**Implementation:** FMT_SMR.2, FMT_MOF.1, FIA_UAU.2

#### P.ACCOUNTABILITY

All security-relevant actions shall be attributed to a responsible user and recorded in tamper-evident audit logs.

**Implementation:** FAU_GEN.1, FAU_GEN.2, FAU_STG.1

#### P.CRYPTOGRAPHY

The TOE shall use FIPS-validated cryptographic algorithms for all security functions.

**Implementation:** FCS_CKM.1, FCS_COP.1, FCS_RBG_EXT.1

#### P.CERTIFICATE_VALIDITY

Certificates shall only be issued after proper validation of the request. Revocation information shall be available in real-time.

**Implementation:** FDP_CER_EXT.1, FIA_X509_EXT.1, OCSP service

### 3.3 Assumptions

#### A.PHYSICAL

The TOE operates in a physically protected environment. Physical access to TOE servers and HSM is restricted to authorized personnel.

#### A.TRUSTED_ADMIN

TOE administrators are competent, appropriately trained, and follow all guidance documentation. Administrators are not malicious but may make errors.

#### A.NETWORK

The network provides adequate protection against denial of service and unauthorized network access. Firewalls and network segmentation are properly configured.

#### A.HSM

The Hardware Security Module (HSM) used for CA key protection is FIPS 140-2 Level 2 or higher validated and properly configured.

#### A.TIME_SOURCE

A reliable time source (e.g., authenticated NTP) is available and the TOE is configured to use it.

#### A.DATABASE

The PostgreSQL database is properly secured with access control, encryption at rest, and regular backups.

#### A.DNS_RESOLVER

The recursive DNS resolver(s) that the ACME service uses for dns-01 challenge validation (configured with `ACME_DNS01_RESOLVERS`, or the host's system resolvers when unset) validate DNSSEC and are reached over a trusted network segment. The TOE does not validate DNSSEC, does not check the AD bit, and does not authenticate its DNS traffic (no TSIG or DoT). Added 2026-10-26 (POAM-2026-10-23-41).

---

## 4. Security Objectives

### 4.1 Security Objectives for the TOE

#### O.AUDIT

The TOE shall generate audit records for security-relevant events and protect audit records from unauthorized modification or deletion.

**Addressed by:** FAU_GEN.1, FAU_GEN.2, FAU_SAR.1, FAU_STG.1, FAU_STG.3, FAU_STG.4

#### O.ACCESS_CONTROL

The TOE shall restrict access to security functions based on authenticated user identity and assigned roles.

**Addressed by:** FMT_SMR.2, FMT_MOF.1, FIA_UAU.2, FMT_MTD.1

#### O.CRYPTOGRAPHY

The TOE shall use FIPS-validated cryptographic algorithms for key generation, signatures, hashing, and random number generation.

**Addressed by:** FCS_CKM.1, FCS_CKM.4, FCS_COP.1, FCS_RBG_EXT.1

#### O.CERTIFICATE_MANAGEMENT

The TOE shall properly generate, validate, and revoke X.509 certificates in accordance with RFC 5280.

**Addressed by:** FDP_CER_EXT.1, FDP_CER_EXT.2, FIA_X509_EXT.1

#### O.SECURE_COMMUNICATION

The TOE shall protect communications using TLS 1.3 with mutual authentication where required.

**Addressed by:** FTP_ITC.1, FTP_TRP.1

#### O.SELF_TEST

The TOE shall verify the correct operation of its security functions through self-testing.

**Addressed by:** FPT_TST_EXT.1, FCS_COP.1 (KAT)

#### O.FAILURE_HANDLING

The TOE shall preserve a secure state upon failure and prevent further operation until the failure is resolved.

**Addressed by:** FPT_FLS.1

### 4.2 Security Objectives for the Operational Environment

#### OE.PHYSICAL

The operational environment shall provide physical protection for the TOE and HSM.

#### OE.PERSONNEL

TOE administrators shall be appropriately vetted, trained, and monitored.

#### OE.NETWORK

The operational environment shall provide network security including firewalls, intrusion detection, and network segmentation.

#### OE.HSM

The operational environment shall provide a FIPS 140-2 Level 2+ validated HSM for CA key protection.

#### OE.TIME

The operational environment shall provide a reliable and authenticated time source.

#### OE.BACKUP

The operational environment shall provide secure backup and recovery capabilities.

#### OE.DNS_RESOLVER

The operational environment shall provide DNSSEC-validating recursive DNS resolution for ACME dns-01 validation on a trusted network segment, with a bounded negative-cache TTL (RFC 2308). Upholds A.DNS_RESOLVER; NIST 800-53 SC-21 is inherited from this resolver and is not implemented in the TOE. Added 2026-10-26.

---

## 5. Extended Components Definition

This Security Target defines the following extended components per PP-CA v2.1:

### FCS_RBG_EXT.1 - Random Bit Generation (Extended)

**Family Behavior:** Defines requirements for cryptographically secure random bit generation.

**Component Definition:**

- FCS_RBG_EXT.1.1: The TSF shall generate random bits using NIST SP 800-90A compliant DRBG.
- FCS_RBG_EXT.1.2: The TSF shall reseed the DRBG before reaching implementation-defined limits.

### FPT_TST_EXT.1 - TSF Self-Testing (Extended)

**Family Behavior:** Defines requirements for TOE self-testing at startup and on-demand.

**Component Definition:**

- FPT_TST_EXT.1.1: The TSF shall run self-tests at startup and on administrator demand.
- FPT_TST_EXT.1.2: The TSF shall verify cryptographic algorithms using known-answer tests.

### FIA_X509_EXT.1 - X.509 Certificate Validation (Extended)

**Family Behavior:** Defines requirements for X.509 certificate path validation per RFC 5280.

**Component Definition:**

- FIA_X509_EXT.1.1: The TSF shall validate certificate paths to a trust anchor.
- FIA_X509_EXT.1.2: The TSF shall verify certificate fields, extensions, and signatures.

---

## 6. Security Requirements

### 6.1 Security Functional Requirements

The following SFRs are implemented by OstrichPKI:

#### 6.1.1 Security Audit (FAU)

| SFR ID | Name | Implementation Status |
|--------|------|----------------------|
| FAU_GEN.1 | Audit Data Generation | Implemented |
| FAU_GEN.2 | User Identity Association | Implemented |
| FAU_SAR.1 | Audit Review | Implemented |
| FAU_STG.1 | Protected Audit Trail Storage | Implemented |
| FAU_STG.3 | Action in Case of Possible Audit Data Loss | Implemented |
| FAU_STG.4 | Prevention of Audit Data Loss | Implemented |

**Implementation Evidence:**

- Audit event generation: [crates/ostrich-audit/src/lib.rs](crates/ostrich-audit/src/lib.rs)
- Audit sink implementations: [crates/ostrich-audit/src/sink.rs](crates/ostrich-audit/src/sink.rs)
- Database audit repository: [crates/ostrich-db/src/repository/audit.rs](crates/ostrich-db/src/repository/audit.rs)
- Audit models: [crates/ostrich-db/src/models/audit.rs](crates/ostrich-db/src/models/audit.rs)

#### 6.1.2 Cryptographic Support (FCS)

| SFR ID | Name | Implementation Status |
|--------|------|----------------------|
| FCS_CKM.1 | Cryptographic Key Generation | Implemented (HSM) |
| FCS_CKM.4 | Cryptographic Key Destruction | Implemented (HSM) |
| FCS_COP.1(1) | Cryptographic Operation (Signing) | Implemented |
| FCS_COP.1(2) | Cryptographic Operation (Hashing) | Implemented |
| FCS_COP.1(3) | Cryptographic Operation (Encryption) | Implemented |
| FCS_RBG_EXT.1 | Random Bit Generation | Implemented |

**Cryptographic Algorithms Supported:**

| Algorithm | Standard | Key Size | Usage |
|-----------|----------|----------|-------|
| RSA | FIPS 186-5 | 2048, 3072, 4096 | Signatures |
| ECDSA | FIPS 186-5 | P-256, P-384, P-521 | Signatures |
| EdDSA | RFC 8032 | Ed25519, Ed448 | Signatures |
| ML-DSA | FIPS 204 | ML-DSA-44/65/87 | Post-quantum signatures |
| SHA-2 | FIPS 180-4 | 256, 384, 512 | Hashing |
| AES | FIPS 197 | 256 | Encryption |
| HMAC | FIPS 198-1 | SHA-256/384/512 | MACs |

**Implementation Evidence:**

- Crypto provider trait: [crates/ostrich-crypto/src/provider.rs](crates/ostrich-crypto/src/provider.rs)
- PKCS#11 provider: [crates/ostrich-pkcs11/src/provider.rs](crates/ostrich-pkcs11/src/provider.rs)
- Algorithm definitions: [crates/ostrich-crypto/src/algorithm.rs](crates/ostrich-crypto/src/algorithm.rs)

#### 6.1.3 User Data Protection (FDP)

| SFR ID | Name | Implementation Status |
|--------|------|----------------------|
| FDP_CER_EXT.1 | Certificate Generation | Implemented |
| FDP_CER_EXT.2 | CRL Generation | Implemented |

**Implementation Evidence:**

- Certificate builder: [crates/ostrich-x509/src/builder.rs](crates/ostrich-x509/src/builder.rs)
- CRL builder: [crates/ostrich-x509/src/crl.rs](crates/ostrich-x509/src/crl.rs)
- Certificate profiles: [crates/ostrich-x509/src/profile.rs](crates/ostrich-x509/src/profile.rs)

#### 6.1.4 Identification and Authentication (FIA)

| SFR ID | Name | Implementation Status |
|--------|------|----------------------|
| FIA_X509_EXT.1 | X.509 Certificate Validation | Partial (no revocation, POAM-2026-10-23-27) |
| FIA_UAU.2 | User Authentication Before Any Action | Implemented |
| FIA_AFL.1 | Authentication Failure Handling | Implemented |

**Implementation Evidence:**

- Certificate validation: rustls, configured in [crates/ostrich-common/src/tls.rs](crates/ostrich-common/src/tls.rs)
- mTLS authentication: [crates/ostrich-common/src/tls.rs](crates/ostrich-common/src/tls.rs)

#### 6.1.5 Security Management (FMT)

| SFR ID | Name | Implementation Status |
|--------|------|----------------------|
| FMT_SMR.2 | Restrictions on Security Roles | Implemented |
| FMT_MOF.1 | Management of Security Functions | Implemented |
| FMT_MSA.1 | Management of Security Attributes | Implemented |
| FMT_MSA.2 | Secure Security Attributes | Implemented |
| FMT_MTD.1 | Management of TSF Data | Implemented |
| FMT_SMF.1 | Specification of Management Functions | Implemented |

**Implementation Evidence:**

- RBAC definitions: [crates/ostrich-rbac/src/lib.rs](crates/ostrich-rbac/src/lib.rs)
- Authorization middleware: [crates/ostrich-common/src/auth.rs](crates/ostrich-common/src/auth.rs)

#### 6.1.6 Protection of the TSF (FPT)

| SFR ID | Name | Implementation Status |
|--------|------|----------------------|
| FPT_TST_EXT.1 | TSF Self-Testing | Implemented |
| FPT_FLS.1 | Failure with Preservation of Secure State | Implemented |
| FPT_STM.1 | Reliable Time Stamps | Implemented |
| FPT_SKP_EXT.1 | Protection of TSF Private Keys | Implemented (HSM) |

**Implementation Evidence:**

- Self-tests: [crates/ostrich-crypto/src/self_test.rs](crates/ostrich-crypto/src/self_test.rs)
- Time source: [crates/ostrich-common/src/time.rs](crates/ostrich-common/src/time.rs)

#### 6.1.7 TOE Access (FTA)

| SFR ID | Name | Implementation Status |
|--------|------|----------------------|
| FTA_SSL.1 | TSF-Initiated Session Locking | Implemented |
| FTA_TSE.1 | TOE Session Establishment | Implemented |

#### 6.1.8 Trusted Path/Channels (FTP)

| SFR ID | Name | Implementation Status |
|--------|------|----------------------|
| FTP_ITC.1 | Inter-TSF Trusted Channel | Implemented |
| FTP_TRP.1 | Trusted Path | Implemented |

**Implementation Evidence:**

- TLS configuration: All services configured for TLS 1.3
- mTLS enforcement: [crates/ostrich-est/src/tls.rs](crates/ostrich-est/src/tls.rs)

### 6.2 Security Assurance Requirements

This ST claims EAL2 augmented with ALC_FLR.2 (Flaw Remediation):

| SAR ID | Name | Level |
|--------|------|-------|
| ADV_ARC.1 | Security Architecture Description | EAL2 |
| ADV_FSP.2 | Security-Enforcing Functional Specification | EAL2 |
| ADV_TDS.1 | Basic Design | EAL2 |
| AGD_OPE.1 | Operational User Guidance | EAL2 |
| AGD_PRE.1 | Preparative Procedures | EAL2 |
| ALC_CMC.2 | Use of a CM System | EAL2 |
| ALC_CMS.2 | Parts of the TOE CM Coverage | EAL2 |
| ALC_DEL.1 | Delivery Procedures | EAL2 |
| ALC_FLR.2 | Flaw Reporting Procedures | Augmentation |
| ATE_COV.1 | Evidence of Coverage | EAL2 |
| ATE_FUN.1 | Functional Testing | EAL2 |
| ATE_IND.2 | Independent Testing - Sample | EAL2 |
| AVA_VAN.2 | Vulnerability Analysis | EAL2 |

---

## 7. TOE Summary Specification

### 7.1 Security Audit

**FAU_GEN.1 - Audit Data Generation:**

The TOE generates audit records for all security-relevant events including:

- Service startup and shutdown
- Authentication attempts (success and failure)
- Certificate issuance, renewal, and revocation
- CRL generation
- Configuration changes
- Access control decisions
- Cryptographic operations

Each audit record contains:

- Timestamp (from reliable time source)
- Event type
- Actor identity (user, service, or client certificate DN)
- Event outcome (success/failure)
- Relevant data (certificate serial number, etc.)

**FAU_STG.1 - Protected Audit Trail Storage:**

Audit records are protected using:

- Hash chain integrity (each record linked to previous)
- Database append-only constraints
- Role-based access control (only Auditor role can read)
- No delete operation available

### 7.2 Cryptographic Support

**FCS_CKM.1 - Key Generation:**

CA signing keys are generated in the HSM using:

- PKCS#11 interface
- NIST-approved algorithms (RSA, ECDSA, EdDSA, ML-DSA)
- Key sizes meeting minimum requirements (RSA-2048, P-256, etc.)

**FCS_COP.1 - Cryptographic Operations:**

All cryptographic operations are performed by:

- HSM for signing operations (CA key never leaves HSM)
- Software cryptographic library for verification
- FIPS-validated algorithms only

### 7.3 User Data Protection

**FDP_CER_EXT.1 - Certificate Generation:**

Certificates are generated following RFC 5280:

- X.509 v3 format
- DER encoding
- Required extensions (keyUsage, basicConstraints, etc.)
- Signature using CA key via HSM

**FDP_CER_EXT.2 - CRL Generation:**

CRLs are generated following RFC 5280 Section 5:

- X.509 v2 CRL format
- thisUpdate and nextUpdate timestamps
- List of revoked certificates with reason codes
- Signature using CA key via HSM

### 7.4 Identification and Authentication

**FIA_X509_EXT.1 - Certificate Validation:**

Certificate path validation implements RFC 5280 Section 6:

- Build path to trust anchor
- Verify signatures
- Check validity periods
- Verify revocation status (OCSP, CRL)
- Check name constraints
- Check policy constraints

**FIA_UAU.2 - User Authentication:**

Users are authenticated using mTLS:

- Client certificate required
- Certificate validated per FIA_X509_EXT.1
- Role extracted from certificate attributes
- All actions require valid session

### 7.5 Security Management

**FMT_SMR.2 - Security Roles:**

The TOE implements five security roles:

1. **Administrator** - System configuration, user management
2. **Operations Staff** - Certificate issuance/revocation
3. **Auditor** - Audit log review (read-only)
4. **RA Staff** - Certificate request approval
5. **AOR** - Policy decisions

Role separation is enforced:

- Administrator cannot issue certificates
- Auditor cannot perform CA operations
- All role assignments require dual authorization

### 7.6 Protection of the TSF

**FPT_TST_EXT.1 - Self-Testing:**

The TOE performs self-tests:

- At startup: Cryptographic KAT, integrity check
- Periodically: DRBG health test, HSM connectivity
- On-demand: Full test suite via admin API

Test failure results in:

- Audit event generated
- TOE enters failed state
- All operations denied until resolved

**FPT_FLS.1 - Failure Handling:**

On critical failure:

- Current state preserved
- Audit record written (if possible)
- Sensitive data zeroized
- Service enters maintenance mode
- Administrator notification sent

### 7.7 Trusted Path/Channels

**FTP_ITC.1 - Inter-TSF Trusted Channel:**

All inter-service communication uses:

- TLS 1.3 minimum version
- mTLS with client certificate authentication
- Approved cipher suites only (AES-256-GCM, ChaCha20-Poly1305)

**FTP_TRP.1 - Trusted Path:**

External client communication uses:

- HTTPS with TLS 1.3
- Server certificate validation
- Client certificate for administrative access

---

## 8. Rationale

### 8.1 Security Objectives Rationale

Each security objective is traced to threats and policies:

| Objective | Addresses Threats | Addresses Policies |
|-----------|------------------|-------------------|
| O.AUDIT | T.UNDETECTED_ACTIONS | P.ACCOUNTABILITY |
| O.ACCESS_CONTROL | T.MASQUERADE, T.MODIFY_DATA | P.AUTHORIZED_USERS |
| O.CRYPTOGRAPHY | T.DISCLOSURE | P.CRYPTOGRAPHY |
| O.CERTIFICATE_MANAGEMENT | T.EXPIRED_CERTIFICATE | P.CERTIFICATE_VALIDITY |
| O.SECURE_COMMUNICATION | T.DISCLOSURE, T.MODIFY_DATA | P.CRYPTOGRAPHY |
| O.SELF_TEST | T.TSF_FAILURE | P.CRYPTOGRAPHY |
| O.FAILURE_HANDLING | T.TSF_FAILURE | P.ACCOUNTABILITY |

### 8.2 Security Requirements Rationale

Each SFR traces to a security objective:

| SFR | Objective |
|-----|-----------|
| FAU_* | O.AUDIT |
| FCS_* | O.CRYPTOGRAPHY |
| FDP_CER_EXT.* | O.CERTIFICATE_MANAGEMENT |
| FIA_* | O.ACCESS_CONTROL, O.CERTIFICATE_MANAGEMENT |
| FMT_* | O.ACCESS_CONTROL |
| FPT_TST_EXT.1 | O.SELF_TEST |
| FPT_FLS.1 | O.FAILURE_HANDLING |
| FPT_STM.1 | O.AUDIT |
| FTP_* | O.SECURE_COMMUNICATION |

### 8.3 Dependency Rationale

All SFR dependencies are satisfied per PP-CA v2.1 analysis.

---

## 9. References

### Standards

- Common Criteria for IT Security Evaluation v3.1 R5
- NIAP Protection Profile for Certification Authorities v2.1
- RFC 5280 - Internet X.509 PKI Certificate and CRL Profile
- RFC 6960 - OCSP
- RFC 8555 - ACME
- RFC 7030 - EST
- FIPS 140-3 - Security Requirements for Cryptographic Modules
- FIPS 186-5 - Digital Signature Standard
- FIPS 203 - ML-KEM
- FIPS 204 - ML-DSA
- FIPS 205 - SLH-DSA
- NIST SP 800-90A - DRBG
- NIST SP 800-53 Rev 5 - Security Controls

### Project Documentation

- [ROADMAP.md](../../ROADMAP.md) - Implementation roadmap
- [NIAP_COMPLIANCE.md](NIAP_COMPLIANCE.md) - Detailed SFR implementation
- [NIAP_GAP_ANALYSIS.md](NIAP_GAP_ANALYSIS.md) - Gap analysis
- [NIST_800-53_MAPPING.md](NIST_800-53_MAPPING.md) - NIST control mapping
- [RFC_COMPLIANCE.md](RFC_COMPLIANCE.md) - RFC compliance status

---

**Document History:**

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0 | January 2026 | OstrichPKI Team | Initial Security Target |
| 1.1 | January 2026 | OstrichPKI Team | Added Assurance Measures (Section 10), Operational Environment (Section 11) |
| 1.2 | 2026-10-23 | OstrichPKI Team | ALC_FLR.2 / AVA_VAN.2: `cargo audit` evidence marked advisory (non-blocking); 2026-10-23 scan result recorded; `cargo deny` noted as not effective (POA&M) |
| 1.3 | 2026-10-23 | OstrichPKI Team | CI hardening. ALC_FLR.2 / AVA_VAN.2: dependency gate fails on new advisories; `cargo deny` passes locally; not yet a required check, AO timeframes still pending. ALC_CMC.2: branch-protection claim corrected to "planned, not configured" (verified via GitHub API). ALC_CMS.2: `rust-toolchain.toml` added as a configuration item. No assurance-level change |
| 1.4 | 2026-10-24 | OstrichPKI Team | Dependency cleanup. ALC_FLR.2 / AVA_VAN.2: latest local `cargo audit --deny warnings` result recorded (exit 0, 614 crates, 3 accepted advisories; RUSTSEC-2026-0097 and RUSTSEC-2026-0387 no longer ignored). No assurance claim changed |
| 1.5 | 2026-10-25 | OstrichPKI Team | TOE interfaces: CA gRPC issuance API recorded as TLS 1.3 mTLS with a client-subject allowlist (uncommitted branch `claude/grpc-mtls`); revocation gap noted (POAM-27). Architecture diagram note: "gRPC + mTLS" scoped to RA → CA; database, HSM and audit paths corrected; CA gRPC NetworkPolicy mapped to OE.NETWORK. No SFR claim or assurance level changed. Header version 1.3 → 1.5 (1.4 had not updated it) |
| 1.6 | 2026-10-26 | OstrichPKI Team | TOE interfaces: CA gRPC API per-role, per-method authorization (Issuer / Admin = CA Operations Staff, default deny), verified client subject as audit actor, Admin leaf issued directly by the single anchor (uncommitted branch `claude/grpc-per-method-authz`). No SFR claim or status change |
| 1.7 | 2026-10-26 | OstrichPKI Team | Dependabot alert remediation. ALC_FLR.2: dependency-gate claim qualified to RustSec advisories; npm gate limits and unscanned npe-portal SPA noted. AVA_VAN.2: 2026-10-26 local result recorded. No assurance claim changed |
| 1.8 | 2026-10-26 | OstrichPKI Team | web-ui react-router v7 migration (branch `claude/react-router-v7`, uncommitted). ALC_FLR.2: remediation record added (GHSA-wrjc-x8rr-h8h6 and GHSA-337j-9hxr-rhxg, POAM-39 closed pending commit, proposed window missed). AVA_VAN.2: full web-ui `pnpm audit` 0 recorded; new POA&M items 43 (BFF proxy path decoding) and 44 (no web-ui test runner). No assurance claim changed |
| 1.9 | 2026-10-26 | OstrichPKI Team | ACME dns-01 resolver fix (uncommitted branch `claude/dns01-resolver-fix`). Added assumption A.DNS_RESOLVER and objective OE.DNS_RESOLVER (DNSSEC-validating recursive resolver on a trusted segment; SC-21 inherited, not in the TOE; POAM-41) and a port 53 row in Section 11.3. Proposed by the compliance scribe; not yet reviewed against the PP-CA assumption set. No SFR or assurance claim changed |
| 1.10 | 2026-12-27 | OstrichPKI Team | AVA_VAN.2: CI result of the dependency gate for `rsa` 0.10.0 (PR #252). No SFR claim or status changed |

---

## 10. Assurance Measures

This section describes how OstrichPKI satisfies each Security Assurance Requirement (SAR).

### 10.1 Development (ADV)

#### ADV_ARC.1 - Security Architecture Description

**Assurance Measure:** The OstrichPKI architecture documentation describes:

- Security domain separation between microservices
- TSF self-protection mechanisms (memory safety via Rust, zeroization)
- Non-bypassability of security functions (middleware-enforced authorization)

**Evidence:**
- Architecture diagrams in [SECURITY_TARGET.md](SECURITY_TARGET.md) Section 1.4.3
- Rust memory safety guarantees documented
- Access control middleware in `crates/ostrich-common/src/auth.rs`

#### ADV_FSP.2 - Security-Enforcing Functional Specification

**Assurance Measure:** Complete functional specifications for all TSFIs:

- REST API specifications (OpenAPI 3.0)
- gRPC service definitions (Protocol Buffers)
- CLI interface documentation

**Evidence:**
- API documentation in `docs/api/`
- Proto files in `proto/`
- CLI help text via `ostrich-admin --help`

#### ADV_TDS.1 - Basic Design

**Assurance Measure:** High-level design documentation describing:

- TSF subsystems and their interactions
- Security function implementation approach
- Data flow between components

**Evidence:**
- Architecture documentation in this Security Target
- Module documentation via `cargo doc`

### 10.2 Guidance Documents (AGD)

#### AGD_OPE.1 - Operational User Guidance

**Assurance Measure:** Comprehensive operational guidance for administrators:

**Evidence:**
- [ADMIN_GUIDE.md](ADMIN_GUIDE.md) - 907 lines of administrative procedures
- Role-based operations documented
- Security monitoring procedures
- Backup and recovery procedures

#### AGD_PRE.1 - Preparative Procedures

**Assurance Measure:** Complete installation and configuration guidance:

**Evidence:**
- [INSTALLATION_GUIDE.md](INSTALLATION_GUIDE.md) - 845 lines of installation procedures
- Secure delivery verification
- HSM initialization
- Post-installation security hardening

#### AGD_USR.1 - User Operational Guidance

**Assurance Measure:** End-user guidance for certificate subscribers:

**Evidence:**
- [USER_GUIDE.md](USER_GUIDE.md) - Certificate enrollment procedures
- ACME client configuration
- EST enrollment procedures
- Security best practices

### 10.3 Life-Cycle Support (ALC)

#### ALC_CMC.2 - Use of a CM System

**Assurance Measure:** Version control and configuration management:

- Git repository with full history
- Semantic versioning (SemVer)
- Tagged releases with signatures
- Branch protection for main branch (**planned, not configured**: on 2026-10-23 the GitHub API reported `main` as "Branch not protected" and no rulesets; POA&M POAM-2026-10-23-14)

**Evidence:**

- GitHub repository (branch protection not yet configured; see above)
- Release tags with GPG signatures
- CHANGELOG.md tracking all changes

#### ALC_CMS.2 - Parts of the TOE CM Coverage

**Assurance Measure:** CM coverage for:

- TOE implementation (source code)
- Documentation
- Test suites
- Build scripts

**Evidence:**

- All files tracked in Git
- `Cargo.toml` dependency versions locked
- `Cargo.lock` for reproducible builds
- [rust-toolchain.toml](../../rust-toolchain.toml) pins the Rust toolchain (1.99.1) as a configuration item; the CI job `Toolchain pin consistency` checks that the Dockerfile and GitLab `rust:` images match it (CI hardening, 2026-10-23; not yet merged)

#### ALC_DEL.1 - Delivery Procedures

**Assurance Measure:** Secure delivery of TOE:

- SHA-256 checksums for all releases
- GPG signatures on release artifacts
- SBOM (Software Bill of Materials) generation

**Evidence:**
- Release artifacts on GitHub with checksums
- GPG public key published
- SBOM generated via `cargo-sbom`

#### ALC_FLR.2 - Flaw Remediation Procedures

**Assurance Measure:** Security vulnerability handling:

- SECURITY.md with disclosure policy
- CVE tracking and response
- Security advisories published
- Patch release procedures

**Evidence:**

- SECURITY.md in repository root
- GitHub Security Advisories enabled
- Dependabot for dependency vulnerabilities
- Dependency gate ([.github/workflows/audit.yml](../../.github/workflows/audit.yml), jobs `cargo audit` and `cargo deny`; CI hardening 2026-10-23, not yet merged): `cargo audit --deny warnings` and `cargo deny check` fail the workflow on any new **RustSec** advisory, on every pull request, on push to `main` and weekly. `.cargo/audit.toml` (mirrored in `deny.toml`) is the only exception path. GitHub-only advisories (no RustSec alias) are found by Dependabot and do not fail CI. The web-ui npm gate (`pnpm audit --prod --audit-level=high`) does not cover development/build dependencies or medium/low advisories, and the npe-portal SPA is not scanned (POA&M POAM-2026-10-23-40, -42). The gate is not yet a required status check, so a failure does not by itself block a merge (POA&M). Flaw-remediation time periods are proposed and pending AO approval. See NIST SI-2 / RA-5 in [NIST_800-53_MAPPING.md](NIST_800-53_MAPPING.md)
- Remediation record, 2026-10-26 (web-ui react-router v7 migration; branch `claude/react-router-v7`, uncommitted; local only): GHSA-wrjc-x8rr-h8h6 (CWE-601) and GHSA-337j-9hxr-rhxg (CWE-915), Dependabot alerts 27 and 28, fixed only in react-router 7.18.0, were remediated by replacing `react-router-dom` ^6.30.6 with `react-router` ^7.18.1 (7.18.4). Published 2026-07-23 and remediated on day 95, past the proposed 90-day window for medium advisories. A same-origin navigation guard was added as defence in depth (SI-10). POA&M POAM-2026-10-23-39 closed pending commit; follow-ups POAM-2026-10-23-43 and -44

### 10.4 Tests (ATE)

#### ATE_COV.1 - Evidence of Coverage

**Assurance Measure:** Test coverage for security functions:

- Unit tests: 274+ tests across all crates
- Integration tests for security scenarios
- Coverage reports generated

**Evidence:**
- Test files in each crate's `src/` directory
- `cargo test` execution with results
- Coverage via `cargo llvm-cov`

#### ATE_FUN.1 - Functional Testing

**Assurance Measure:** Testing of all TSF:

- Positive tests (correct behavior)
- Negative tests (error handling)
- Boundary condition tests

**Evidence:**
- Test cases documented in [TEST_EVIDENCE.md](TEST_EVIDENCE.md)
- CI/CD pipeline with automated testing
- Test results in GitHub Actions

#### ATE_IND.2 - Independent Testing - Sample

**Assurance Measure:** Support for independent testing:

- Test environment setup documentation
- Test data generation scripts
- Reproducible test execution

**Evidence:**
- Docker Compose for test environment
- Test fixtures and vectors
- CI/CD configuration files

### 10.5 Vulnerability Assessment (AVA)

#### AVA_VAN.2 - Vulnerability Analysis

**Assurance Measure:** Vulnerability analysis including:

- Public vulnerability search
- Dependency vulnerability scanning
- Security-focused code review

**Evidence:**

- Dependabot alerts enabled
- `cargo audit --deny warnings` in the CI dependency gate — fails the workflow on new advisories; not yet a required check (POA&M). Last recorded result: 0 vulnerabilities, 0 warnings on 2026-10-23 (642 crates; local run) after remediating 18 vulnerabilities and 4 warnings found on `main`. Latest local result: 2026-10-24 (dependency cleanup, not yet in CI), exit 0, 614 crates, with 3 accepted advisories (RUSTSEC-2023-0071, RUSTSEC-2024-0436, RUSTSEC-2025-0134). 2026-12-27 (`rsa` 0.10.0, PR #252; green in CI on `main` @ 7085863, [run 52178334766](https://github.com/192d-Wing/OstrichPKI/actions/runs/52178334766)): local exit 0, 614 crates, with 2 accepted advisories (RUSTSEC-2024-0436, RUSTSEC-2025-0134)
- 2026-10-26 (Dependabot alert remediation; local only, first CI run pending): 19 of 21 open Dependabot alerts remediated by lockfile updates, including 3 hickory-resolver GHSAs that `cargo audit` did not report (no RustSec alias). `cargo audit --deny warnings` exit 0 (1378 advisories, 614 crates); full web-ui `pnpm audit` 28 → 2 moderate. The 2 remaining react-router v6 advisories are on the POA&M (POAM-2026-10-23-39)
- 2026-10-26, later (web-ui react-router v7 migration; local only, CI not run): full web-ui `pnpm audit` "No known vulnerabilities found" after the move to `react-router` 7.18.4 (POAM-2026-10-23-39 closed pending commit). The CI npm gate form is unchanged (`--prod --audit-level=high`, POAM-2026-10-23-42)
- `cargo deny check` (cargo-deny 0.20.2) passes locally on 2026-10-23 (`advisories ok, bans ok, licenses ok, sources ok`) with crate-scoped license exceptions; first CI run pending (POA&M POAM-2026-10-23-06, closed pending CI)
- Security review checklist

---

## 11. Operational Environment Requirements

### 11.1 Hardware Requirements

| Component | Requirement | Rationale |
|-----------|-------------|-----------|
| CPU | x86_64 or ARM64 | Supported architectures |
| RAM | 8 GB minimum | Database and HSM operations |
| Storage | 100 GB SSD | Audit logs, certificates |
| HSM | FIPS 140-2 Level 2+ | CA key protection |

### 11.2 Software Requirements

| Component | Requirement | Rationale |
|-----------|-------------|-----------|
| OS | RHEL 8/9, Ubuntu 22.04+ | Supported platforms |
| PostgreSQL | 14+ | Certificate database |
| NTP | chrony or ntpd | Reliable timestamps |
| Firewall | iptables/nftables | Network protection |

### 11.3 Network Requirements

| Port | Protocol | Direction | Purpose |
|------|----------|-----------|---------|
| 443 | HTTPS | Inbound | ACME, OCSP |
| 8443 | HTTPS | Internal | CA Admin |
| 8444 | HTTPS | Internal | EST |
| 5432 | TCP | Internal | PostgreSQL |
| 123 | UDP | Outbound | NTP |
| 53 | UDP, TCP | Outbound | ACME dns-01 TXT lookups to the DNSSEC-validating recursive resolver (A.DNS_RESOLVER) |

### 11.4 Administrator Responsibilities

1. **Physical Security**: Protect TOE hardware and HSM
2. **Network Security**: Configure firewalls, monitor traffic
3. **Time Synchronization**: Ensure NTP is operational
4. **Backup**: Regular backups per documented procedures
5. **Monitoring**: Review audit logs, respond to alerts
6. **Updates**: Apply security patches promptly
7. **Access Control**: Enforce separation of duties

---

**Prepared for NIAP Common Criteria Evaluation**
