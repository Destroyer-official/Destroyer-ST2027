//! Secure-core policy: single source of fail-closed truth.
//!
//! The Rust core is ALWAYS strict. There are no environment-variable
//! downgrades, no TOFU mode, no legacy ratchet version, no argv secrets,
//! and no unauthenticated KEX. Lab flexibility lives in the Python
//! reference/backup tree (`noise_pq.py`, `double_ratchet.py`,
//! `trust_anchor.py`, `ts_attest.py`); this crate is the production gate.
//!
//! Research grounding:
//! - CNSA 2.0: ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204),
//!   AES-256-GCM, SHA-384 (SHA-512 allowed for HKDF internals).
//! - Hybrid KEM pairing (`SecP384r1` + `ML-KEM-1024`, inspired by RFC 10024 TLS 1.3
//!   hybrid principles; note RFC 10024 itself governs TLS 1.3 only, whereas our custom
//!   UDP/stream `kex_auth` protocol binds its own transcript + HKDF-SHA384 schedule):
//!   session safe while AT LEAST ONE KEM half holds; classical-only refused (`ClassicalOnlyRefused`).
//! - Signal PQXDH analyses (Fiedler/Guenther PKC 2025; Bhargavan USENIX
//!   2024): KEM ciphertext must bind the encapsulation key; transcript
//!   hashes must cover every transmitted bundle.
//! - Signal SPQR / Triple Ratchet research motivates fresh-KEM healing.
//!   This crate uses a project-specific construction, not SPQR/Triple
//!   Ratchet itself; fresh encapsulation alone does not prove equivalent PCS.
//! - RATS RFC 9334: verifier trust comes from a trust-anchor store
//!   independent of the evidence; self-supplied keys prove nothing.
//! - liboqs upstream supports ONLY 0.16.0 (<0.16 unsupported;
//!   HQC CVE-2024-54137/2025-52473, XMSS CVE-2026-44518/46344). The Rust
//!   core uses pure-Rust `ml-kem`/`ml-dsa` crates and never loads `oqs.dll`.
//! - `ml-dsa` crate floor: CVE-2026-22705 (Decompose timing side-channel,
//!   fixed ≥0.1.0-rc.3) and the hint-duplicate regression (fixed
//!   ≥0.1.0-rc.4). Locked `ml-dsa 0.1.1` satisfies both; downgrading the
//!   pin below 0.1.0-rc.4 is a version-floor violation — treat
//!   `cargo audit`/`cargo deny` findings on these crates as release
//!   blockers, and re-check NVD/RustSec before every release cut.
//!
//! Every error is deliberately coarse (`CoreError`) — no oracle detail.

use core::fmt;

/// Fail-closed error. Display strings are fixed and coarse so callers
/// cannot be used as verification oracles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreError {
    /// Authentication material missing or invalid (PSK and/or ML-DSA).
    AuthRequired,
    /// Classical-only operation requested (never permitted here).
    ClassicalOnlyRefused,
    /// Legacy / reused-KEM ratchet requested (fresh-KEM v2 only).
    LegacyRatchetRefused,
    /// Malformed public key, ciphertext, signature, or envelope.
    Malformed,
    /// Signature verification failed (no detail: invalid vs. wrong key).
    BadSignature,
    /// Unknown device identity (kid not enrolled).
    UnknownIdentity,
    /// Enrolled key mismatch (not the enrolled device).
    KeyMismatch,
    /// Stale evidence (outside freshness window).
    Stale,
    /// Nonce mismatch (challenge not bound).
    NonceMismatch,
    /// OS randomness unavailable.
    OsRandom,
    /// Key file permission / ACL hardening failed.
    FilePermissions,
    /// Payload exceeds largest quantum.
    Oversize,
    /// Zero-Trust continuous risk score dropped below threshold or RBAC unauthorized.
    ZeroTrustViolation,
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::AuthRequired => write!(f, "authentication required (PSK and/or ML-DSA)"),
            CoreError::ClassicalOnlyRefused => write!(f, "classical-only refused"),
            CoreError::LegacyRatchetRefused => {
                write!(f, "legacy KEM-reuse ratchet refused (fresh v2 only)")
            }
            CoreError::Malformed => write!(f, "malformed cryptographic input"),
            CoreError::BadSignature => write!(f, "signature verification failed"),
            CoreError::UnknownIdentity => write!(f, "unknown device identity"),
            CoreError::KeyMismatch => write!(f, "device key mismatch"),
            CoreError::Stale => write!(f, "stale evidence"),
            CoreError::NonceMismatch => write!(f, "nonce mismatch"),
            CoreError::OsRandom => write!(f, "OS randomness unavailable"),
            CoreError::FilePermissions => write!(f, "key file permission hardening failed"),
            CoreError::Oversize => write!(f, "payload exceeds largest quantum"),
            CoreError::ZeroTrustViolation => {
                write!(f, "zero-trust continuous verification failure")
            }
        }
    }
}

impl std::error::Error for CoreError {}

/// ML-KEM-1024 sizes (FIPS 203 Table 3). Pinned, never negotiated.
pub const MLKEM1024_PK: usize = 1568;
/// ML-KEM-1024 ciphertext size.
pub const MLKEM1024_CT: usize = 1568;
/// ML-DSA-87 sizes (FIPS 204). Public 2592, secret 4896, signature 4627.
pub const MLDSA87_PK: usize = 2592;
pub const MLDSA87_SK: usize = 4896;
/// ML-DSA-87 signature size.
pub const MLDSA87_SIG: usize = 4627;
/// P-384 uncompressed SEC1 public key size (97 bytes; CNSA 2.0 L5 hybrid).
pub const P384_PK: usize = 97;
/// P-384 ECDH shared secret size (48 bytes; x-coordinate).
pub const P384_SS: usize = 48;
/// Attestation freshness window, seconds (matches `ts_attest.py`).
pub const FRESHNESS_S: f64 = 300.0;
/// Attestation nonce length, bytes.
pub const NONCE_LEN: usize = 32;
/// SAS length, bytes (first 16 of SHA-384 transcript).
pub const SAS_LEN: usize = 16;
/// Maximum skipped message keys (Signal default).
pub const MAX_SKIPPED_KEYS: usize = 1000;
/// KEX transcript hash length (SHA-384).
pub const TRANSCRIPT_LEN: usize = 48;

/// Domain separators. Every KDF/signature context is domain-separated;
/// cross-protocol and cross-role reflection is refused by construction.
pub const DOMAIN_KEX_SESSION: &[u8] = b"ST2027-KEX-v2::session";
/// Responder signature domain (role-separated).
pub const DOMAIN_SIG_RESPONDER: &[u8] = b"ST2027-KEX-v2::sig-responder";
/// Initiator signature domain (role-separated).
pub const DOMAIN_SIG_INITIATOR: &[u8] = b"ST2027-KEX-v2::sig-initiator";
/// Ratchet chain domain.
pub const DOMAIN_RATCHET_CHAIN: &[u8] = b"ST2027-RATCHET-v2::chain";
/// Ratchet root domain.
pub const DOMAIN_RATCHET_ROOT: &[u8] = b"ST2027-RATCHET-v2::root";
/// Handshake signature auth binding domain.
pub const DOMAIN_AUTH_BINDING: &[u8] = b"ST2027-KEX-v2::auth-binding";
/// Responder confirmation tag domain.
pub const DOMAIN_CONFIRM_RESPONDER: &[u8] = b"ST2027-RESPONDER-CONFIRM";
/// Initiator confirmation tag domain.
pub const DOMAIN_CONFIRM_INITIATOR: &[u8] = b"ST2027-INITIATOR-CONFIRM";
/// Domain separator for in-band continuous epoch ratchet root derivation.
pub const DOMAIN_EPOCH_RATCHET_ROOT: &[u8] = b"ST2027-EPOCH-RATCHET::root";
/// Domain separator for in-band epoch rekey authentication tag key derivation.
pub const DOMAIN_EPOCH_AUTH_KEY: &[u8] = b"ST2027-EPOCH-REKEY-AUTH::key";
/// Default packet threshold for automatic in-band epoch rollover (N = 10,000 packets).
pub const ROLLOVER_PACKET_THRESHOLD: u64 = 10_000;
/// Default byte threshold for automatic in-band epoch rollover (M = 10 MB = 10,485,760 bytes).
pub const ROLLOVER_BYTE_THRESHOLD: u64 = 10 * 1024 * 1024;

/// Canonical truthy set for production posture. Keep in sync with Python `production_gate.TRUTHY`.
/// Any spelling accepted by Python is accepted here.
pub fn is_production_env() -> bool {
    const PROD_VARS: [&str; 2] = ["P2P_PRODUCTION", "SECURE_P2P_PRODUCTION"];
    for var in PROD_VARS {
        if let Ok(val) = std::env::var(var) {
            let norm = val.trim().to_lowercase();
            if norm == "1"
                || norm == "true"
                || norm == "yes"
                || norm == "on"
                || norm == "t"
                || norm == "y"
                || norm == "2"
                || norm == "enabled"
                || norm == "enable"
                || norm == "prod"
                || norm == "production"
                || norm == "true prod"
            {
                return true;
            }
            if norm == "0" || norm == "false" || norm == "no" || norm == "off" || norm.is_empty() {
                continue;
            }
            // Fail-closed on any unrecognized non-empty value (F-11 remediation)
            eprintln!(
                "[CRITICAL] rust_data_plane: {} has unrecognized value {:?}. Treating as PRODUCTION (fail-closed).",
                var, val
            );
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display_is_coarse() {
        // No key material, no offsets, no distinguishing detail.
        assert_eq!(
            format!("{}", CoreError::BadSignature),
            "signature verification failed"
        );
        assert_eq!(format!("{}", CoreError::KeyMismatch), "device key mismatch");
        assert!(format!("{}", CoreError::AuthRequired).len() > 8);
    }

    #[test]
    fn pinned_sizes_match_fips() {
        assert_eq!(MLKEM1024_PK, 1568);
        assert_eq!(MLKEM1024_CT, 1568);
        assert_eq!(MLDSA87_PK, 2592);
        assert_eq!(MLDSA87_SIG, 4627);
        assert_eq!(P384_PK, 97);
        assert_eq!(P384_SS, 48);
        assert_eq!(TRANSCRIPT_LEN, 48);
    }

    #[test]
    fn domains_are_separated() {
        assert_ne!(DOMAIN_SIG_RESPONDER, DOMAIN_SIG_INITIATOR);
        assert_ne!(DOMAIN_KEX_SESSION, DOMAIN_RATCHET_ROOT);
        assert_ne!(DOMAIN_AUTH_BINDING, DOMAIN_KEX_SESSION);
        assert_ne!(DOMAIN_CONFIRM_RESPONDER, DOMAIN_CONFIRM_INITIATOR);
        assert_ne!(DOMAIN_EPOCH_RATCHET_ROOT, DOMAIN_RATCHET_ROOT);
        assert_ne!(DOMAIN_EPOCH_AUTH_KEY, DOMAIN_EPOCH_RATCHET_ROOT);
        assert_eq!(ROLLOVER_PACKET_THRESHOLD, 10_000);
        assert_eq!(ROLLOVER_BYTE_THRESHOLD, 10_485_760);
    }

    #[test]
    fn test_is_production_env_canonical_parsing() {
        // Test truthy values
        for val in &["1", "true", "yes", "on", "enabled", "production", "prod", "TRUE", "Yes", "ON"] {
            std::env::set_var("P2P_PRODUCTION", val);
            assert!(is_production_env(), "Failed for value {}", val);
            std::env::remove_var("P2P_PRODUCTION");

            std::env::set_var("SECURE_P2P_PRODUCTION", val);
            assert!(is_production_env(), "Failed for SECURE_P2P_PRODUCTION {}", val);
            std::env::remove_var("SECURE_P2P_PRODUCTION");
        }

        // Test falsey values
        for val in &["0", "false", "no", "off", "", "FALSE", "NO", "Off"] {
            std::env::set_var("P2P_PRODUCTION", val);
            assert!(!is_production_env(), "Should be false for value {}", val);
            std::env::remove_var("P2P_PRODUCTION");
        }

        // Test unrecognized non-empty value (fail-closed)
        std::env::set_var("P2P_PRODUCTION", "some_typo_value");
        assert!(is_production_env(), "Unrecognized non-empty must fail closed to true");
        std::env::remove_var("P2P_PRODUCTION");
    }
}
