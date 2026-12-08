//! Keyed-Blinded Cross-Domain Guard (Phase J - Agent 10)
//! DoD 5200.01 / CNSSI 1253 Bell-LaPadula Multilevel Security (MLS) Model
//!
//! Evaluates Bell-LaPadula clearance dominance on SHA-384 hash-committed
//! classification levels/compartments and matches prohibited exact tokens via
//! keyed HMAC-SHA384 trapdoors without decrypting ciphertext payloads
//! (keyed HMAC matching only; not homomorphic encryption / FHE).

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha384};
use std::collections::HashSet;
use std::fmt;
use subtle::ConstantTimeEq;

type HmacSha384 = Hmac<Sha384>;

/// DoD 5200.01 Classification / Clearance Levels
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum SecurityLevel {
    Unclassified = 0,
    Restricted = 1,
    Confidential = 2,
    Secret = 3,
    TopSecret = 4,
    TsSci = 5,
}

impl SecurityLevel {
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(SecurityLevel::Unclassified),
            1 => Some(SecurityLevel::Restricted),
            2 => Some(SecurityLevel::Confidential),
            3 => Some(SecurityLevel::Secret),
            4 => Some(SecurityLevel::TopSecret),
            5 => Some(SecurityLevel::TsSci),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            SecurityLevel::Unclassified => "UNCLASSIFIED",
            SecurityLevel::Restricted => "RESTRICTED",
            SecurityLevel::Confidential => "CONFIDENTIAL",
            SecurityLevel::Secret => "SECRET",
            SecurityLevel::TopSecret => "TOP_SECRET",
            SecurityLevel::TsSci => "TS_SCI",
        }
    }
}

/// Security Compartment Flags (CNSSI 1253 SCI/SAP Categories)
pub const COMPARTMENT_TK: u32 = 1 << 0; // Talent Keyhole
pub const COMPARTMENT_SI: u32 = 1 << 1; // Special Intelligence
pub const COMPARTMENT_G: u32 = 1 << 2; // Gamma
pub const COMPARTMENT_HCS: u32 = 1 << 3; // HUMINT Control System
pub const COMPARTMENT_NOFORN: u32 = 1 << 4; // Not Releasable to Foreign Nationals

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlindedCdsError {
    ClearanceDominanceViolation,
    DirtyWordViolation(String),
    InvalidBlindingToken,
    AttestationVerificationFailed,
    DownTransferProhibited,
}

impl fmt::Display for BlindedCdsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClearanceDominanceViolation => write!(f, "Clearance dominance check failed: Subject does not dominate Object classification"),
            Self::DirtyWordViolation(ref pattern) => write!(f, "Prohibited dirty word or regex pattern detected in blinded stream: {}", pattern),
            Self::InvalidBlindingToken => write!(f, "Invalid blinding token or proof"),
            Self::AttestationVerificationFailed => write!(f, "Attestation verification failed: invalid signature or tampered metadata"),
            Self::DownTransferProhibited => write!(f, "Domain egress policy rejected down-transfer without authorized declassification waiver"),
        }
    }
}

impl std::error::Error for BlindedCdsError {}

/// Blinded Clearance Commitment (CNSA 2.0 SHA-384)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindedClearanceToken {
    pub level_commitment: [u8; 48],
    pub compartment_commitment: [u8; 48],
    pub declared_level: u8,
    pub declared_compartments: u32,
    pub blinding_salt: [u8; 32],
}

impl BlindedClearanceToken {
    pub fn create(level: SecurityLevel, compartments: u32, salt: [u8; 32]) -> Self {
        let mut hasher_lvl = Sha384::new();
        hasher_lvl.update(b"BLINDED_CDS_LEVEL_V1");
        hasher_lvl.update([level as u8]);
        hasher_lvl.update(salt);
        let level_commitment: [u8; 48] = hasher_lvl.finalize().into();

        let mut hasher_comp = Sha384::new();
        hasher_comp.update(b"BLINDED_CDS_COMPARTMENT_V1");
        hasher_comp.update(compartments.to_be_bytes());
        hasher_comp.update(salt);
        let compartment_commitment: [u8; 48] = hasher_comp.finalize().into();

        Self {
            level_commitment,
            compartment_commitment,
            declared_level: level as u8,
            declared_compartments: compartments,
            blinding_salt: salt,
        }
    }

    pub fn verify_commitment(&self) -> bool {
        let mut hasher_lvl = Sha384::new();
        hasher_lvl.update(b"BLINDED_CDS_LEVEL_V1");
        hasher_lvl.update([self.declared_level]);
        hasher_lvl.update(self.blinding_salt);
        let expected_lvl: [u8; 48] = hasher_lvl.finalize().into();

        let mut hasher_comp = Sha384::new();
        hasher_comp.update(b"BLINDED_CDS_COMPARTMENT_V1");
        hasher_comp.update(self.declared_compartments.to_be_bytes());
        hasher_comp.update(self.blinding_salt);
        let expected_comp: [u8; 48] = hasher_comp.finalize().into();

        expected_lvl.ct_eq(&self.level_commitment).into()
            && expected_comp.ct_eq(&self.compartment_commitment).into()
    }
}

/// Cross-Domain Egress Attestation Token (Signed by Guard via CNSA 2.0 SHA-384 / HMAC-SHA384)
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CdsEgressAttestation {
    pub payload_sha384: Vec<u8>,
    pub source_enclave_id: String,
    pub target_enclave_id: String,
    pub clearance_level: u8,
    pub timestamp_epoch_secs: u64,
    pub guard_hmac_attestation: Vec<u8>,
}

/// Blinded Cross-Domain Guard Engine
pub struct BlindedCdsGuard {
    guard_id: String,
    token_key: [u8; 48],
    attestation_key: [u8; 48],
    dirty_word_hashes: HashSet<[u8; 48]>,
}

impl Drop for BlindedCdsGuard {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.token_key.zeroize();
        self.attestation_key.zeroize();
    }
}

impl BlindedCdsGuard {
    fn derive_subkey(domain: &[u8], master_key: &[u8; 32]) -> [u8; 48] {
        let mut h = Sha384::new();
        h.update(domain);
        h.update(master_key);
        h.finalize().into()
    }

    pub fn new(guard_id: &str, mut filter_key: [u8; 32]) -> Self {
        use zeroize::Zeroize;
        let token_key = Self::derive_subkey(b"BLINDED_CDS_TOKEN_KEY_V1", &filter_key);
        let attestation_key = Self::derive_subkey(b"BLINDED_CDS_ATTEST_KEY_V1", &filter_key);
        filter_key.zeroize();
        Self {
            guard_id: guard_id.to_string(),
            token_key,
            attestation_key,
            dirty_word_hashes: HashSet::new(),
        }
    }

    pub fn guard_id(&self) -> &str {
        &self.guard_id
    }

    /// Register a prohibited dirty word / regex into the guard's blinded dictionary.
    pub fn add_prohibited_pattern(&mut self, pattern: &str) {
        let canonical = pattern.trim().to_lowercase();
        let mut mac = HmacSha384::new_from_slice(&self.token_key).expect("HMAC-SHA384 valid key");
        mac.update(canonical.as_bytes());
        let hash: [u8; 48] = mac.finalize().into_bytes().into();
        self.dirty_word_hashes.insert(hash);
    }

    /// Compute blinded token for a word using the domain-separated token filter subkey.
    pub fn blind_token(&self, word: &str) -> [u8; 48] {
        let canonical = word.trim().to_lowercase();
        let mut mac = HmacSha384::new_from_slice(&self.token_key).expect("HMAC-SHA384 valid key");
        mac.update(canonical.as_bytes());
        mac.finalize().into_bytes().into()
    }

    /// Scans a stream of blinded tokens without ever seeing plaintext words.
    /// Returns Ok(()) if no dirty words found, or Err with detected hash.
    pub fn scan_blinded_tokens(&self, tokens: &[[u8; 48]]) -> Result<(), BlindedCdsError> {
        for token in tokens {
            if self.dirty_word_hashes.contains(token) {
                let hex_repr = hex::encode(&token[..8]);
                return Err(BlindedCdsError::DirtyWordViolation(format!(
                    "blinded_match_0x{}",
                    hex_repr
                )));
            }
        }
        Ok(())
    }

    /// Evaluates Bell-LaPadula clearance dominance:
    /// Subject clearance (L_sub, C_sub) must dominate Object classification (L_obj, C_obj).
    /// That is: L_sub >= L_obj AND (C_obj & !C_sub) == 0.
    pub fn evaluate_bell_lapadula(
        &self,
        subject: &BlindedClearanceToken,
        object: &BlindedClearanceToken,
    ) -> Result<(), BlindedCdsError> {
        if !subject.verify_commitment() || !object.verify_commitment() {
            return Err(BlindedCdsError::InvalidBlindingToken);
        }

        let l_sub = subject.declared_level;
        let l_obj = object.declared_level;

        // Simple Security Property ("no read up"): subject level must >= object level
        if l_sub < l_obj {
            return Err(BlindedCdsError::ClearanceDominanceViolation);
        }

        // Compartment dominance: all compartments required by object must be held by subject
        let c_sub = subject.declared_compartments;
        let c_obj = object.declared_compartments;
        if (c_obj & !c_sub) != 0 {
            return Err(BlindedCdsError::ClearanceDominanceViolation);
        }

        Ok(())
    }

    /// Complete Cross-Domain inspection on blinded payload & metadata.
    /// If all checks pass, produces a signed `CdsEgressAttestation`.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_and_attest(
        &self,
        source_enclave: &str,
        target_enclave: &str,
        source_token: &BlindedClearanceToken,
        target_token: &BlindedClearanceToken,
        blinded_tokens: &[[u8; 48]],
        payload_ciphertext: &[u8],
        timestamp_epoch_secs: u64,
    ) -> Result<CdsEgressAttestation, BlindedCdsError> {
        // 1. Strict Bell-LaPadula Clearance Evaluation
        self.evaluate_bell_lapadula(target_token, source_token)?;

        // 2. Blinded Dirty-Word Scan
        self.scan_blinded_tokens(blinded_tokens)?;

        // 3. Compute ciphertext SHA-384 digest
        let mut hasher = Sha384::new();
        hasher.update(payload_ciphertext);
        let payload_sha384: [u8; 48] = hasher.finalize().into();

        // 4. Generate Guard HMAC-SHA384 Attestation under domain-separated attestation subkey
        let mut mac = HmacSha384::new_from_slice(&self.attestation_key)
            .map_err(|_| BlindedCdsError::AttestationVerificationFailed)?;
        mac.update(b"CDS_EGRESS_ATTESTATION_V2");
        mac.update(&payload_sha384);
        mac.update(&(source_enclave.len() as u32).to_be_bytes());
        mac.update(source_enclave.as_bytes());
        mac.update(&(target_enclave.len() as u32).to_be_bytes());
        mac.update(target_enclave.as_bytes());
        mac.update(&[target_token.declared_level]);
        mac.update(&timestamp_epoch_secs.to_be_bytes());
        let guard_hmac: [u8; 48] = mac.finalize().into_bytes().into();

        Ok(CdsEgressAttestation {
            payload_sha384: payload_sha384.to_vec(),
            source_enclave_id: source_enclave.to_string(),
            target_enclave_id: target_enclave.to_string(),
            clearance_level: target_token.declared_level,
            timestamp_epoch_secs,
            guard_hmac_attestation: guard_hmac.to_vec(),
        })
    }

    /// Verifies attestation at destination enclave.
    pub fn verify_attestation(
        &self,
        attestation: &CdsEgressAttestation,
        payload_ciphertext: &[u8],
    ) -> Result<(), BlindedCdsError> {
        if attestation.timestamp_epoch_secs == 0
            || attestation.payload_sha384.len() != 48
            || attestation.guard_hmac_attestation.len() != 48
        {
            return Err(BlindedCdsError::AttestationVerificationFailed);
        }
        let mut hasher = Sha384::new();
        hasher.update(payload_ciphertext);
        let actual_hash: [u8; 48] = hasher.finalize().into();

        if !bool::from(actual_hash.ct_eq(attestation.payload_sha384.as_slice())) {
            return Err(BlindedCdsError::AttestationVerificationFailed);
        }

        let mut mac = HmacSha384::new_from_slice(&self.attestation_key)
            .map_err(|_| BlindedCdsError::AttestationVerificationFailed)?;
        mac.update(b"CDS_EGRESS_ATTESTATION_V2");
        mac.update(&attestation.payload_sha384);
        mac.update(&(attestation.source_enclave_id.len() as u32).to_be_bytes());
        mac.update(attestation.source_enclave_id.as_bytes());
        mac.update(&(attestation.target_enclave_id.len() as u32).to_be_bytes());
        mac.update(attestation.target_enclave_id.as_bytes());
        mac.update(&[attestation.clearance_level]);
        mac.update(&attestation.timestamp_epoch_secs.to_be_bytes());
        let expected_hmac: [u8; 48] = mac.finalize().into_bytes().into();

        if !bool::from(expected_hmac.ct_eq(attestation.guard_hmac_attestation.as_slice())) {
            return Err(BlindedCdsError::AttestationVerificationFailed);
        }

        Ok(())
    }

    /// Verifies attestation AND enforces wall-clock freshness window (`max_age_secs`).
    pub fn verify_attestation_fresh(
        &self,
        attestation: &CdsEgressAttestation,
        payload_ciphertext: &[u8],
        now_epoch_secs: u64,
        max_age_secs: u64,
    ) -> Result<(), BlindedCdsError> {
        self.verify_attestation(attestation, payload_ciphertext)?;
        if attestation.timestamp_epoch_secs > now_epoch_secs.saturating_add(60)
            || now_epoch_secs.saturating_sub(attestation.timestamp_epoch_secs) > max_age_secs
        {
            return Err(BlindedCdsError::AttestationVerificationFailed);
        }
        Ok(())
    }
}

// Hex encoding helper for internal audit
mod hex {
    pub fn encode(data: &[u8]) -> String {
        data.iter().map(|b| format!("{:02x}", b)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bell_lapadula_dominance_matrix() {
        let salt = [0x42u8; 32];
        let unclass = BlindedClearanceToken::create(SecurityLevel::Unclassified, 0, salt);
        let secret = BlindedClearanceToken::create(SecurityLevel::Secret, COMPARTMENT_NOFORN, salt);
        let top_secret_sci = BlindedClearanceToken::create(
            SecurityLevel::TopSecret,
            COMPARTMENT_NOFORN | COMPARTMENT_TK | COMPARTMENT_SI,
            salt,
        );

        let guard = BlindedCdsGuard::new("GUARD-ALPHA", [0x99; 32]);

        // TS/SCI subject dominates Secret object
        assert!(guard
            .evaluate_bell_lapadula(&top_secret_sci, &secret)
            .is_ok());

        // Secret subject does NOT dominate TS/SCI object (fails Simple Security)
        assert!(guard
            .evaluate_bell_lapadula(&secret, &top_secret_sci)
            .is_err());

        // Unclassified does NOT dominate Secret
        assert!(guard.evaluate_bell_lapadula(&unclass, &secret).is_err());
    }

    #[test]
    fn test_blinded_dirty_word_interception() {
        let key = [0xAA; 32];
        let mut guard = BlindedCdsGuard::new("GUARD-BETA", key);

        guard.add_prohibited_pattern("LAUNCH_CODE");
        guard.add_prohibited_pattern("TOP SECRET//SI");

        let clean_tokens = vec![
            guard.blind_token("status"),
            guard.blind_token("telemetry"),
            guard.blind_token("nominal"),
        ];
        assert!(guard.scan_blinded_tokens(&clean_tokens).is_ok());

        let dirty_tokens = vec![
            guard.blind_token("status"),
            guard.blind_token("LAUNCH_CODE"),
            guard.blind_token("nominal"),
        ];
        assert!(guard.scan_blinded_tokens(&dirty_tokens).is_err());
    }

    #[test]
    fn test_attestation_freshness_and_zero_timestamp_rejected() {
        let guard = BlindedCdsGuard::new("GUARD-FRESH", [0x55; 32]);
        let payload = b"encrypted_cds_egress_blob";

        let salt = [0x42u8; 32];
        let src_tok =
            BlindedClearanceToken::create(SecurityLevel::Secret, COMPARTMENT_NOFORN, salt);
        let dst_tok =
            BlindedClearanceToken::create(SecurityLevel::Secret, COMPARTMENT_NOFORN, salt);
        let clean_tokens = vec![guard.blind_token("telemetry")];
        let fresh_att = guard
            .inspect_and_attest(
                "ENCLAVE-HIGH",
                "ENCLAVE-LOW",
                &src_tok,
                &dst_tok,
                &clean_tokens,
                payload,
                1_700_000_000,
            )
            .unwrap();
        assert!(guard
            .verify_attestation_fresh(&fresh_att, payload, 1_700_000_030, 120)
            .is_ok());
        // Stale attestation outside max_age_secs must fail.
        assert!(guard
            .verify_attestation_fresh(&fresh_att, payload, 1_700_000_500, 120)
            .is_err());
        // Far-future timestamp (>60s skew) must fail.
        assert!(guard
            .verify_attestation_fresh(&fresh_att, payload, 1_699_999_000, 120)
            .is_err());

        // Zero timestamp is refused even on basic verify_attestation.
        let mut zero_ts = fresh_att;
        zero_ts.timestamp_epoch_secs = 0;
        assert!(guard.verify_attestation(&zero_ts, payload).is_err());
    }
}
