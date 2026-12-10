//! Multi-Assumption Post-Quantum KEX Combiner (Zero Fallback).
//!
//! Construction:
//! Combines ML-KEM-1024 (lattice-based, NIST FIPS 203, Cat-5),
//! Classic McEliece 8192128f (code-based, NIST Level 5), and an out-of-band
//! Hardware Pre-Shared Key (H-PSK, 256-bit).
//!
//! Security Invariant: Strict Triple-PRF AND-combiner.
//! K_master = HKDF-Extract(
//!     salt = SHA-384("ST2027-TRIPLE-KEX-v1" || Transcript),
//!     IKM  = SS_ML-KEM || SS_McEliece || K_H-PSK
//! )
//!
//! Zero fallback:
//! If either ciphertext or the PSK is missing or invalid, the combiner fails
//! closed immediately. Classical-only or unhybridized operation is strictly
//! refused. All secret buffers enforce `ZeroizeOnDrop` and branchless
//! constant-time comparisons.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::ct::ct_eq;

type HmacSha384 = Hmac<Sha384>;

/// Domain separator for the Triple-KEX master key extraction.
pub const DOMAIN_TRIPLE_KEX: &[u8] = b"ST2027-TRIPLE-KEX-v1";
/// Domain separator for Initiator -> Responder traffic key expansion.
pub const DOMAIN_EXPAND_I2R: &[u8] = b"ST2027-TRIPLE-KEX-I2R-v1";
/// Domain separator for Responder -> Initiator traffic key expansion.
pub const DOMAIN_EXPAND_R2I: &[u8] = b"ST2027-TRIPLE-KEX-R2I-v1";
/// Domain separator for key confirmation root expansion.
pub const DOMAIN_EXPAND_CONFIRM: &[u8] = b"ST2027-TRIPLE-KEX-CONFIRM-v1";
/// Domain separator for initiator key confirmation tag.
pub const DOMAIN_CONFIRM_INITIATOR: &[u8] = b"ST2027-TRIPLE-KEX-CONFIRM-INITIATOR-v1";
/// Domain separator for responder key confirmation tag.
pub const DOMAIN_CONFIRM_RESPONDER: &[u8] = b"ST2027-TRIPLE-KEX-CONFIRM-RESPONDER-v1";

/// ML-KEM-1024 public key length (FIPS 203).
pub const MLKEM1024_PK_LEN: usize = 1568;
/// ML-KEM-1024 ciphertext length.
pub const MLKEM1024_CT_LEN: usize = 1568;
/// ML-KEM-1024 shared secret length.
pub const MLKEM1024_SS_LEN: usize = 32;

/// Classic McEliece 8192128f public key length (Level 5 Goppa code).
pub const MCELIECE8192128F_PK_LEN: usize = 1357824;
/// Classic McEliece 8192128f ciphertext length.
pub const MCELIECE8192128F_CT_LEN: usize = 208;
/// Classic McEliece 8192128f shared secret length.
pub const MCELIECE8192128F_SS_LEN: usize = 32;

/// Hardware PSK length (256-bit entropy).
pub const HPSK_LEN: usize = 32;

/// Combined ciphertext length (1568 + 208 = 1776 bytes).
pub const COMBINED_CT_LEN: usize = MLKEM1024_CT_LEN + MCELIECE8192128F_CT_LEN;

/// Combined shared secrets length (32 + 32 + 32 = 96 bytes).
pub const COMBINED_SS_LEN: usize = MLKEM1024_SS_LEN + MCELIECE8192128F_SS_LEN + HPSK_LEN;

/// Master key length from HKDF-SHA384 extract (HashLen = 48 bytes).
pub const MASTER_KEY_LEN: usize = 48;

/// Errors emitted by the Triple-KEX Combiner. Coarse and fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CombinerError {
    /// Missing or null ciphertext component.
    MissingCiphertext,
    /// Ciphertext length does not match pinned algorithm specification.
    InvalidCiphertextLength,
    /// Missing or null public key component.
    MissingPublicKey,
    /// Public key length does not match pinned algorithm specification.
    InvalidPublicKeyLength,
    /// Missing or null Hardware PSK.
    MissingPsk,
    /// Hardware PSK length does not match 32 bytes.
    InvalidPskLength,
    /// Key material or secret is all zeros (zero entropy / degenerate).
    AllZeroKeyMaterial,
    /// KEM decapsulation failed.
    DecapsulationFailed,
    /// Key confirmation tag mismatch (tampering or MITM detected).
    BadConfirmationTag,
    /// HKDF subkey expansion failed.
    ExpansionFailed,
    /// Fallback to classical or unhybridized cipher refused (Zero Fallback).
    ZeroFallbackRefused,
}

impl core::fmt::Display for CombinerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CombinerError::MissingCiphertext => write!(f, "missing ciphertext component (fail-closed)"),
            CombinerError::InvalidCiphertextLength => {
                write!(f, "invalid ciphertext length (fail-closed)")
            }
            CombinerError::MissingPublicKey => write!(f, "missing public key component (fail-closed)"),
            CombinerError::InvalidPublicKeyLength => {
                write!(f, "invalid public key length (fail-closed)")
            }
            CombinerError::MissingPsk => write!(f, "hardware PSK missing (zero fallback refused)"),
            CombinerError::InvalidPskLength => write!(f, "invalid hardware PSK length (want 32 bytes)"),
            CombinerError::AllZeroKeyMaterial => {
                write!(f, "all-zero key material rejected (fail-closed)")
            }
            CombinerError::DecapsulationFailed => write!(f, "KEM decapsulation failed (fail-closed)"),
            CombinerError::BadConfirmationTag => {
                write!(f, "key confirmation tag verification failed (fail-closed)")
            }
            CombinerError::ExpansionFailed => write!(f, "HKDF expansion failed"),
            CombinerError::ZeroFallbackRefused => {
                write!(f, "zero fallback invariant violated: all three legs required")
            }
        }
    }
}

impl std::error::Error for CombinerError {}

/// Branchless constant-time check: returns true iff buffer is all zeros.
#[inline(never)]
pub fn ct_is_all_zeros(buf: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in buf {
        acc |= b;
    }
    core::hint::black_box(acc) == 0
}

/// Out-of-band Hardware Pre-Shared Key (32 bytes).
/// Protected with `ZeroizeOnDrop` so secret bytes are wiped from RAM on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HardwarePsk {
    key: [u8; HPSK_LEN],
}

impl core::fmt::Debug for HardwarePsk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HardwarePsk([REDACTED])")
    }
}

impl HardwarePsk {
    pub fn new(key: [u8; HPSK_LEN]) -> Result<Self, CombinerError> {
        if ct_is_all_zeros(&key) {
            return Err(CombinerError::AllZeroKeyMaterial);
        }
        Ok(Self { key })
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, CombinerError> {
        if slice.len() != HPSK_LEN {
            return Err(CombinerError::InvalidPskLength);
        }
        let mut key = [0u8; HPSK_LEN];
        key.copy_from_slice(slice);
        Self::new(key)
    }

    pub fn as_bytes(&self) -> &[u8; HPSK_LEN] {
        &self.key
    }
}

/// Triple-KEX Public Key: ML-KEM-1024 public key (1568B) and Classic McEliece 8192128f (1357824B).
/// McEliece public key is heap-boxed to prevent kernel/userland thread stack overflows.
#[derive(Clone)]
pub struct TripleKexPublicKey {
    pub mlkem_pk: Box<[u8; MLKEM1024_PK_LEN]>,
    pub mceliece_pk: Box<[u8; MCELIECE8192128F_PK_LEN]>,
}

impl core::fmt::Debug for TripleKexPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "TripleKexPublicKey {{ mlkem_pk: [{} bytes], mceliece_pk: [{} bytes] }}",
            MLKEM1024_PK_LEN, MCELIECE8192128F_PK_LEN
        )
    }
}

impl PartialEq for TripleKexPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.mlkem_pk.as_ref() == other.mlkem_pk.as_ref()
            && self.mceliece_pk.as_ref() == other.mceliece_pk.as_ref()
    }
}

impl Eq for TripleKexPublicKey {}

impl TripleKexPublicKey {
    pub fn new(
        mlkem_pk: Box<[u8; MLKEM1024_PK_LEN]>,
        mceliece_pk: Box<[u8; MCELIECE8192128F_PK_LEN]>,
    ) -> Result<Self, CombinerError> {
        if ct_is_all_zeros(mlkem_pk.as_ref()) || ct_is_all_zeros(mceliece_pk.as_ref()) {
            return Err(CombinerError::AllZeroKeyMaterial);
        }
        Ok(Self {
            mlkem_pk,
            mceliece_pk,
        })
    }

    pub fn from_slices(mlkem: &[u8], mceliece: &[u8]) -> Result<Self, CombinerError> {
        if mlkem.len() != MLKEM1024_PK_LEN || mceliece.len() != MCELIECE8192128F_PK_LEN {
            return Err(CombinerError::InvalidPublicKeyLength);
        }
        let mut ml_box = Box::new([0u8; MLKEM1024_PK_LEN]);
        ml_box.copy_from_slice(mlkem);

        let mut mc_vec = vec![0u8; MCELIECE8192128F_PK_LEN];
        mc_vec.copy_from_slice(mceliece);
        let mc_box: Box<[u8; MCELIECE8192128F_PK_LEN]> = match mc_vec.into_boxed_slice().try_into() {
            Ok(b) => b,
            Err(_) => return Err(CombinerError::InvalidPublicKeyLength),
        };

        Self::new(ml_box, mc_box)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MLKEM1024_PK_LEN + MCELIECE8192128F_PK_LEN);
        out.extend_from_slice(self.mlkem_pk.as_ref());
        out.extend_from_slice(self.mceliece_pk.as_ref());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CombinerError> {
        if bytes.len() != MLKEM1024_PK_LEN + MCELIECE8192128F_PK_LEN {
            return Err(CombinerError::InvalidPublicKeyLength);
        }
        Self::from_slices(
            &bytes[..MLKEM1024_PK_LEN],
            &bytes[MLKEM1024_PK_LEN..],
        )
    }
}

/// Triple-KEX Ciphertext: ML-KEM-1024 ciphertext (1568B) and McEliece 8192128f ciphertext (208B).
/// Fixed wire length: 1776 bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TripleKexCiphertext {
    pub mlkem_ct: [u8; MLKEM1024_CT_LEN],
    pub mceliece_ct: [u8; MCELIECE8192128F_CT_LEN],
}

impl TripleKexCiphertext {
    pub fn new(
        mlkem_ct: [u8; MLKEM1024_CT_LEN],
        mceliece_ct: [u8; MCELIECE8192128F_CT_LEN],
    ) -> Result<Self, CombinerError> {
        if ct_is_all_zeros(&mlkem_ct) || ct_is_all_zeros(&mceliece_ct) {
            return Err(CombinerError::AllZeroKeyMaterial);
        }
        Ok(Self {
            mlkem_ct,
            mceliece_ct,
        })
    }

    pub fn from_slices(mlkem: &[u8], mceliece: &[u8]) -> Result<Self, CombinerError> {
        if mlkem.len() != MLKEM1024_CT_LEN || mceliece.len() != MCELIECE8192128F_CT_LEN {
            return Err(CombinerError::InvalidCiphertextLength);
        }
        let mut ml = [0u8; MLKEM1024_CT_LEN];
        ml.copy_from_slice(mlkem);
        let mut mc = [0u8; MCELIECE8192128F_CT_LEN];
        mc.copy_from_slice(mceliece);
        Self::new(ml, mc)
    }

    pub fn to_bytes(&self) -> [u8; COMBINED_CT_LEN] {
        let mut out = [0u8; COMBINED_CT_LEN];
        out[..MLKEM1024_CT_LEN].copy_from_slice(&self.mlkem_ct);
        out[MLKEM1024_CT_LEN..].copy_from_slice(&self.mceliece_ct);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CombinerError> {
        if bytes.len() != COMBINED_CT_LEN {
            return Err(CombinerError::InvalidCiphertextLength);
        }
        Self::from_slices(
            &bytes[..MLKEM1024_CT_LEN],
            &bytes[MLKEM1024_CT_LEN..],
        )
    }
}

/// Secret material holder for the three shared secrets before combination.
/// Protected with `ZeroizeOnDrop`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct TripleSharedSecrets {
    pub mlkem_ss: [u8; MLKEM1024_SS_LEN],
    pub mceliece_ss: [u8; MCELIECE8192128F_SS_LEN],
    pub h_psk: [u8; HPSK_LEN],
}

impl core::fmt::Debug for TripleSharedSecrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "TripleSharedSecrets([REDACTED])")
    }
}

impl TripleSharedSecrets {
    pub fn new(
        mlkem_ss: [u8; MLKEM1024_SS_LEN],
        mceliece_ss: [u8; MCELIECE8192128F_SS_LEN],
        h_psk: [u8; HPSK_LEN],
    ) -> Result<Self, CombinerError> {
        if ct_is_all_zeros(&mlkem_ss)
            || ct_is_all_zeros(&mceliece_ss)
            || ct_is_all_zeros(&h_psk)
        {
            return Err(CombinerError::AllZeroKeyMaterial);
        }
        Ok(Self {
            mlkem_ss,
            mceliece_ss,
            h_psk,
        })
    }
}

/// Master Key (48 bytes) resulting from HKDF-SHA384 Extract.
/// Protected with `ZeroizeOnDrop`. Constant-time comparison supported.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey {
    key: [u8; MASTER_KEY_LEN],
}

impl core::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MasterKey([REDACTED])")
    }
}

impl MasterKey {
    pub fn new(key: [u8; MASTER_KEY_LEN]) -> Result<Self, CombinerError> {
        if ct_is_all_zeros(&key) {
            return Err(CombinerError::AllZeroKeyMaterial);
        }
        Ok(Self { key })
    }

    pub fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.key
    }

    /// Constant-time branchless comparison.
    pub fn ct_eq(&self, other: &MasterKey) -> bool {
        ct_eq(&self.key, &other.key) && self.key.ct_eq(&other.key).into()
    }
}

/// Multi-Assumption Post-Quantum KEX Combiner (TripleKex).
pub struct TripleKex;

impl TripleKex {
    /// Derive $K_{\text{master}} = \text{HKDF-Extract}(\text{SHA384}(\text{"ST2027-TRIPLE-KEX-v1"} \parallel \text{Transcript}), SS_{\text{ML-KEM}} \parallel SS_{\text{McEliece}} \parallel K_{\text{H-PSK}})$.
    ///
    /// Strict Triple-PRF AND-combiner:
    /// - `ss_mlkem` must be non-zero 32 bytes
    /// - `ss_mceliece` must be non-zero 32 bytes
    /// - `h_psk` must be non-zero 32 bytes
    ///
    /// If ANY input is missing or invalid, fails closed immediately with `CombinerError`. Zero fallback.
    pub fn derive_master_key(
        transcript: &[u8],
        ss_mlkem: &[u8; MLKEM1024_SS_LEN],
        ss_mceliece: &[u8; MCELIECE8192128F_SS_LEN],
        h_psk: &[u8; HPSK_LEN],
    ) -> Result<MasterKey, CombinerError> {
        // Enforce constant-time non-zero checks on all secret inputs (zero fallback refused)
        if ct_is_all_zeros(ss_mlkem)
            || ct_is_all_zeros(ss_mceliece)
            || ct_is_all_zeros(h_psk)
        {
            return Err(CombinerError::AllZeroKeyMaterial);
        }

        // Salt = SHA-384("ST2027-TRIPLE-KEX-v1" || Transcript)
        let mut hasher = Sha384::new();
        hasher.update(DOMAIN_TRIPLE_KEX);
        hasher.update(transcript);
        let salt = hasher.finalize();

        // IKM = SS_ML-KEM || SS_McEliece || K_H-PSK (96 bytes)
        let mut ikm = Zeroizing::new([0u8; COMBINED_SS_LEN]);
        ikm[..MLKEM1024_SS_LEN].copy_from_slice(ss_mlkem);
        ikm[MLKEM1024_SS_LEN..MLKEM1024_SS_LEN + MCELIECE8192128F_SS_LEN]
            .copy_from_slice(ss_mceliece);
        ikm[MLKEM1024_SS_LEN + MCELIECE8192128F_SS_LEN..].copy_from_slice(h_psk);

        // HKDF-Extract(salt, IKM) -> PRK (48 bytes for SHA-384)
        let (mut prk, _) = Hkdf::<Sha384>::extract(Some(&salt[..]), &ikm[..]);
        let mut k_master = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        k_master.copy_from_slice(&prk);
        prk.zeroize();

        MasterKey::new(*k_master)
    }

    /// Derive from encapsulated `TripleSharedSecrets`.
    pub fn derive_from_shared_secrets(
        transcript: &[u8],
        secrets: &TripleSharedSecrets,
    ) -> Result<MasterKey, CombinerError> {
        Self::derive_master_key(
            transcript,
            &secrets.mlkem_ss,
            &secrets.mceliece_ss,
            &secrets.h_psk,
        )
    }

    /// Expand MasterKey (48 bytes) into role-separated transport and confirmation keys:
    /// - `initiator_traffic_key`: 32 bytes (AES-256-GCM / FrameKey)
    /// - `responder_traffic_key`: 32 bytes (AES-256-GCM / FrameKey)
    /// - `confirmation_key`: 32 bytes (HMAC-SHA384 mutual confirmation tag key)
    pub fn expand_session_keys(
        master_key: &MasterKey,
        transcript_binding: &[u8],
    ) -> Result<TripleSessionKeys, CombinerError> {
        let hk = Hkdf::<Sha384>::from_prk(master_key.as_bytes())
            .map_err(|_| CombinerError::ExpansionFailed)?;

        let mut i2r_info = Vec::with_capacity(DOMAIN_EXPAND_I2R.len() + transcript_binding.len());
        i2r_info.extend_from_slice(DOMAIN_EXPAND_I2R);
        i2r_info.extend_from_slice(transcript_binding);

        let mut r2i_info = Vec::with_capacity(DOMAIN_EXPAND_R2I.len() + transcript_binding.len());
        r2i_info.extend_from_slice(DOMAIN_EXPAND_R2I);
        r2i_info.extend_from_slice(transcript_binding);

        let mut conf_info = Vec::with_capacity(DOMAIN_EXPAND_CONFIRM.len() + transcript_binding.len());
        conf_info.extend_from_slice(DOMAIN_EXPAND_CONFIRM);
        conf_info.extend_from_slice(transcript_binding);

        let mut i2r_key = Zeroizing::new([0u8; 32]);
        hk.expand(&i2r_info, &mut i2r_key[..])
            .map_err(|_| CombinerError::ExpansionFailed)?;

        let mut r2i_key = Zeroizing::new([0u8; 32]);
        hk.expand(&r2i_info, &mut r2i_key[..])
            .map_err(|_| CombinerError::ExpansionFailed)?;

        let mut conf_key = Zeroizing::new([0u8; 32]);
        hk.expand(&conf_info, &mut conf_key[..])
            .map_err(|_| CombinerError::ExpansionFailed)?;

        Ok(TripleSessionKeys {
            initiator_traffic_key: *i2r_key,
            responder_traffic_key: *r2i_key,
            confirmation_key: *conf_key,
        })
    }

    /// Compute mutual key confirmation tag via HMAC-SHA384(confirmation_key, role_label || transcript).
    pub fn compute_confirmation_tag(
        confirmation_key: &[u8; 32],
        role_label: &[u8],
        transcript_binding: &[u8],
    ) -> Result<[u8; 32], CombinerError> {
        if ct_is_all_zeros(confirmation_key) {
            return Err(CombinerError::AllZeroKeyMaterial);
        }
        let mut mac = HmacSha384::new_from_slice(confirmation_key)
            .map_err(|_| CombinerError::ExpansionFailed)?;
        mac.update(role_label);
        mac.update(transcript_binding);
        let full = mac.finalize().into_bytes();
        let mut tag = [0u8; 32];
        tag.copy_from_slice(&full[..32]);
        Ok(tag)
    }

    /// Constant-time branchless verification of peer key confirmation tag.
    pub fn verify_confirmation_tag(
        confirmation_key: &[u8; 32],
        role_label: &[u8],
        transcript_binding: &[u8],
        expected_tag: &[u8; 32],
    ) -> Result<(), CombinerError> {
        let computed = Self::compute_confirmation_tag(confirmation_key, role_label, transcript_binding)?;
        if !ct_eq(&computed, expected_tag) || !bool::from(computed.ct_eq(expected_tag)) {
            return Err(CombinerError::BadConfirmationTag);
        }
        Ok(())
    }
}

/// Role-separated transport traffic keys and confirmation key.
/// Zeroized automatically on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TripleSessionKeys {
    pub initiator_traffic_key: [u8; 32],
    pub responder_traffic_key: [u8; 32],
    pub confirmation_key: [u8; 32],
}

impl core::fmt::Debug for TripleSessionKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "TripleSessionKeys([REDACTED])")
    }
}

impl TripleSessionKeys {
    /// Constant-time branchless comparison across all three derived session keys.
    pub fn ct_eq(&self, other: &TripleSessionKeys) -> bool {
        let ok = self
            .initiator_traffic_key
            .ct_eq(&other.initiator_traffic_key)
            & self
                .responder_traffic_key
                .ct_eq(&other.responder_traffic_key)
            & self.confirmation_key.ct_eq(&other.confirmation_key);
        bool::from(ok)
    }
}

impl PartialEq for TripleSessionKeys {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for TripleSessionKeys {}

/// HQC-256 (NIST FIPS Level 5 code-based KEM backup) public key size in bytes.
pub const HQC256_PK_LEN: usize = hqc_kem::hqc256::PUBLIC_KEY_SIZE;
/// HQC-256 secret key size in bytes.
pub const HQC256_SK_LEN: usize = hqc_kem::hqc256::SECRET_KEY_SIZE;
/// HQC-256 ciphertext size in bytes.
pub const HQC256_CT_LEN: usize = hqc_kem::hqc256::CIPHERTEXT_SIZE;
/// HQC-256 shared secret size in bytes.
pub const HQC256_SS_LEN: usize = hqc_kem::hqc256::SHARED_SECRET_SIZE;
/// Classic McEliece 8192128f secret key size in bytes.
pub const MCELIECE8192128F_SK_LEN: usize = classic_mceliece_rust::CRYPTO_SECRETKEYBYTES;

/// Domain tag for NIST SP 800-227 IND-CCA2 `KeyCombine`.
pub const DOMAIN_SP800_227_COMBINE: &[u8] = b"ST2027-SP800-227-KEYCOMBINE-v1";

/// Errors returned by hedged code-based KEM operations (`HQC-256` / `Classic McEliece 8192128f`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeKemError {
    InvalidPublicKeyLength,
    InvalidSecretKeyLength,
    InvalidCiphertextLength,
    RandomnessFailed,
    EncapsulationFailed,
    ZeroSharedSecret,
}

impl core::fmt::Display for CodeKemError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CodeKemError::InvalidPublicKeyLength => write!(f, "invalid code-based KEM public key length"),
            CodeKemError::InvalidSecretKeyLength => write!(f, "invalid code-based KEM secret key length"),
            CodeKemError::InvalidCiphertextLength => write!(f, "invalid code-based KEM ciphertext length"),
            CodeKemError::RandomnessFailed => write!(f, "OS CSPRNG entropy failure"),
            CodeKemError::EncapsulationFailed => write!(f, "code-based KEM encapsulation failed"),
            CodeKemError::ZeroSharedSecret => write!(f, "refused all-zero KEM shared secret"),
        }
    }
}

impl std::error::Error for CodeKemError {}

/// OS CSPRNG adapter backed strictly by `getrandom::fill` for `classic-mceliece-rust`.
struct OsRandomRng;

impl rand::RngCore for OsRandomRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        getrandom::fill(&mut buf).expect("OS CSPRNG unavailable");
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        getrandom::fill(&mut buf).expect("OS CSPRNG unavailable");
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::fill(dest).expect("OS CSPRNG unavailable");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        getrandom::fill(dest).map_err(|_| {
            rand::Error::from(core::num::NonZeroU32::new(1).expect("non-zero error code"))
        })
    }
}

impl rand::CryptoRng for OsRandomRng {}

/// NIST SP 800-227 IND-CCA2 `KeyCombine` combiner across primary KEM (e.g. `ML-KEM-1024`),
/// orthogonal code-based backup KEM (`HQC-256` or `Classic McEliece 8192128f`), and optional OOB PSK.
///
/// Binds both public keys and ciphertexts inside a SHA-512 domain-separated HKDF salt so
/// ciphertext malleability or multi-target re-encapsulation collapses under IND-CCA2 security.
pub fn sp800_227_key_combine(
    context: &[u8],
    ss_primary: &[u8],
    ss_backup: &[u8],
    psk_oob: Option<&[u8]>,
    public_key_binding: &[u8],
    ciphertext_binding: &[u8],
) -> Result<Zeroizing<[u8; 64]>, CombinerError> {
    use sha2::{Digest, Sha512};

    if ss_primary.len() < 32
        || ss_backup.len() < 32
        || ct_is_all_zeros(ss_primary)
        || ct_is_all_zeros(ss_backup)
    {
        return Err(CombinerError::AllZeroKeyMaterial);
    }
    if let Some(psk) = psk_oob {
        if psk.len() < 32 || ct_is_all_zeros(psk) {
            return Err(CombinerError::AllZeroKeyMaterial);
        }
    }

    let mut salt_hasher = Sha512::new();
    salt_hasher.update(DOMAIN_SP800_227_COMBINE);
    salt_hasher.update((context.len() as u64).to_be_bytes());
    salt_hasher.update(context);
    salt_hasher.update((public_key_binding.len() as u64).to_be_bytes());
    salt_hasher.update(public_key_binding);
    salt_hasher.update((ciphertext_binding.len() as u64).to_be_bytes());
    salt_hasher.update(ciphertext_binding);
    let salt = salt_hasher.finalize();

    let psk_slice = psk_oob.unwrap_or(&[]);
    let mut ikm = Zeroizing::new(Vec::with_capacity(
        ss_primary.len() + ss_backup.len() + psk_slice.len(),
    ));
    ikm.extend_from_slice(ss_primary);
    ikm.extend_from_slice(ss_backup);
    ikm.extend_from_slice(psk_slice);

    let hk = Hkdf::<Sha512>::new(Some(&salt[..]), &ikm);
    let mut info = Vec::with_capacity(32 + context.len());
    info.extend_from_slice(b"ST2027-SP800-227-OKM-64");
    info.extend_from_slice(context);

    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(&info, &mut *okm)
        .map_err(|_| CombinerError::ExpansionFailed)?;
    if ct_is_all_zeros(&*okm) {
        return Err(CombinerError::AllZeroKeyMaterial);
    }
    Ok(okm)
}

/// Pure-Rust `HQC-256` decapsulation key wrapper (`ZeroizeOnDrop`).
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Hqc256Keypair {
    sk_bytes: Vec<u8>,
    #[zeroize(skip)]
    pk_bytes: Vec<u8>,
}

impl Hqc256Keypair {
    /// Generate a fresh CSPRNG-seeded `HQC-256` keypair `(pk_bytes, keypair)`.
    pub fn generate() -> Result<(Vec<u8>, Self), CodeKemError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).map_err(|_| CodeKemError::RandomnessFailed)?;
        let (ek, dk) = hqc_kem::hqc256::generate_key_deterministic(&seed);
        let pk_bytes = ek.as_ref().to_vec();
        let sk_bytes = dk.as_ref().to_vec();
        Ok((pk_bytes.clone(), Self { sk_bytes, pk_bytes }))
    }

    pub fn from_bytes(sk_bytes: &[u8]) -> Result<Self, CodeKemError> {
        if sk_bytes.len() != HQC256_SK_LEN {
            return Err(CodeKemError::InvalidSecretKeyLength);
        }
        let dk = hqc_kem::hqc256::DecapsulationKey::try_from(sk_bytes)
            .map_err(|_| CodeKemError::InvalidSecretKeyLength)?;
        let pk_bytes = dk.encapsulation_key().as_ref().to_vec();
        Ok(Self {
            sk_bytes: sk_bytes.to_vec(),
            pk_bytes,
        })
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.pk_bytes.clone()
    }

    pub fn secret_key_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.sk_bytes.clone())
    }

    pub fn encapsulate(pk_bytes: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), CodeKemError> {
        if pk_bytes.len() != HQC256_PK_LEN {
            return Err(CodeKemError::InvalidPublicKeyLength);
        }
        let ek = hqc_kem::hqc256::EncapsulationKey::try_from(pk_bytes)
            .map_err(|_| CodeKemError::InvalidPublicKeyLength)?;
        let mut msg = Zeroizing::new([0u8; 32]);
        let mut salt = Zeroizing::new([0u8; 16]);
        getrandom::fill(&mut *msg).map_err(|_| CodeKemError::RandomnessFailed)?;
        getrandom::fill(&mut *salt).map_err(|_| CodeKemError::RandomnessFailed)?;
        let (ct, ss) = ek
            .encapsulate_deterministic(&msg[..], &salt)
            .map_err(|_| CodeKemError::EncapsulationFailed)?;
        let mut out_ss = Zeroizing::new([0u8; 32]);
        out_ss.copy_from_slice(&ss.as_ref()[..32]);
        if ct_is_all_zeros(&*out_ss) {
            return Err(CodeKemError::ZeroSharedSecret);
        }
        Ok((ct.as_ref().to_vec(), out_ss))
    }

    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, CodeKemError> {
        if ct_bytes.len() != HQC256_CT_LEN {
            return Err(CodeKemError::InvalidCiphertextLength);
        }
        let ct = hqc_kem::hqc256::Ciphertext::try_from(ct_bytes)
            .map_err(|_| CodeKemError::InvalidCiphertextLength)?;
        let dk = hqc_kem::hqc256::DecapsulationKey::try_from(self.sk_bytes.as_slice())
            .map_err(|_| CodeKemError::InvalidSecretKeyLength)?;
        let ss = dk.decapsulate(&ct);
        let mut out_ss = Zeroizing::new([0u8; 32]);
        out_ss.copy_from_slice(&ss.as_ref()[..32]);
        Ok(out_ss)
    }
}

/// Heap-backed `Classic McEliece 8192128f` keypair (`ZeroizeOnDrop`) avoiding large stack frames.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct McEliece8192128fKeypair {
    sk: Vec<u8>,
    #[zeroize(skip)]
    pk: Vec<u8>,
}

impl McEliece8192128fKeypair {
    /// Generate a fresh `Classic McEliece 8192128f` keypair on heap.
    pub fn generate() -> Result<(Vec<u8>, Self), CodeKemError> {
        use classic_mceliece_rust::keypair_boxed;
        let mut rng = OsRandomRng;
        let (pk, sk) = keypair_boxed(&mut rng);
        let pk_vec = pk.as_ref().to_vec();
        let sk_vec = sk.as_ref().to_vec();
        Ok((
            pk_vec.clone(),
            Self {
                sk: sk_vec,
                pk: pk_vec,
            },
        ))
    }

    pub fn from_secret_bytes(sk_bytes: &[u8], pk_bytes: &[u8]) -> Result<Self, CodeKemError> {
        if sk_bytes.len() != MCELIECE8192128F_SK_LEN {
            return Err(CodeKemError::InvalidSecretKeyLength);
        }
        if pk_bytes.len() != MCELIECE8192128F_PK_LEN {
            return Err(CodeKemError::InvalidPublicKeyLength);
        }
        Ok(Self {
            sk: sk_bytes.to_vec(),
            pk: pk_bytes.to_vec(),
        })
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        &self.pk
    }

    pub fn secret_key_bytes(&self) -> &[u8] {
        &self.sk
    }

    pub fn encapsulate(pk_bytes: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), CodeKemError> {
        use classic_mceliece_rust::{
            encapsulate_boxed, PublicKey, CRYPTO_PUBLICKEYBYTES,
        };
        if pk_bytes.len() != CRYPTO_PUBLICKEYBYTES {
            return Err(CodeKemError::InvalidPublicKeyLength);
        }
        let pk_box: Box<[u8; CRYPTO_PUBLICKEYBYTES]> = pk_bytes
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .map_err(|_| CodeKemError::InvalidPublicKeyLength)?;
        let pk = PublicKey::from(pk_box);
        let mut rng = OsRandomRng;
        let (ct, ss) = encapsulate_boxed(&pk, &mut rng);
        let mut out_ss = Zeroizing::new([0u8; 32]);
        out_ss.copy_from_slice(ss.as_array());
        if ct_is_all_zeros(&*out_ss) {
            return Err(CodeKemError::ZeroSharedSecret);
        }
        Ok((ct.as_ref().to_vec(), out_ss))
    }

    pub fn decapsulate_with_sk_bytes(
        sk_bytes: &[u8],
        ct_bytes: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CodeKemError> {
        use classic_mceliece_rust::{
            decapsulate_boxed, Ciphertext, SecretKey, CRYPTO_CIPHERTEXTBYTES,
            CRYPTO_SECRETKEYBYTES,
        };
        if sk_bytes.len() != CRYPTO_SECRETKEYBYTES {
            return Err(CodeKemError::InvalidSecretKeyLength);
        }
        if ct_bytes.len() != CRYPTO_CIPHERTEXTBYTES {
            return Err(CodeKemError::InvalidCiphertextLength);
        }
        let sk_box: Box<[u8; CRYPTO_SECRETKEYBYTES]> = sk_bytes
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .map_err(|_| CodeKemError::InvalidSecretKeyLength)?;
        let sk = SecretKey::from(sk_box);
        let ct_arr: [u8; CRYPTO_CIPHERTEXTBYTES] = ct_bytes
            .try_into()
            .map_err(|_| CodeKemError::InvalidCiphertextLength)?;
        let ct = Ciphertext::from(ct_arr);
        let ss = decapsulate_boxed(&ct, &sk);
        let mut out_ss = Zeroizing::new([0u8; 32]);
        out_ss.copy_from_slice(ss.as_array());
        Ok(out_ss)
    }

    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, CodeKemError> {
        Self::decapsulate_with_sk_bytes(&self.sk, ct_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_triple_kex_derivation_deterministic() {
        let transcript = b"TEST-TRANSCRIPT-SESSION-ALPHA";
        let ss_mlkem = [0x11u8; 32];
        let ss_mceliece = [0x22u8; 32];
        let h_psk = [0x33u8; 32];

        let k1 = TripleKex::derive_master_key(transcript, &ss_mlkem, &ss_mceliece, &h_psk).unwrap();
        let k2 = TripleKex::derive_master_key(transcript, &ss_mlkem, &ss_mceliece, &h_psk).unwrap();

        assert_eq!(k1.as_bytes(), k2.as_bytes());
        assert!(k1.ct_eq(&k2));
        assert_eq!(k1.as_bytes().len(), 48);
    }

    #[test]
    fn test_cross_language_known_vector() {
        let transcript = b"TEST-TRANSCRIPT-VECTOR-999";
        let ss_mlkem = [0x11u8; 32];
        let ss_mceliece = [0x22u8; 32];
        let h_psk = [0x33u8; 32];

        let k = TripleKex::derive_master_key(transcript, &ss_mlkem, &ss_mceliece, &h_psk).unwrap();
        let hex_str = k.as_bytes().iter().map(|b| format!("{:02x}", b)).collect::<String>();
        assert_eq!(
            hex_str,
            "cfb1aaa2081c4549345df71afdb4726974b29662980a3834f444338e9c514f5b626b80f908476ab80557ab6bfd1c8712"
        );
    }

    #[test]
    fn test_triple_kex_zero_fallback_refused_all_zero_inputs() {
        let transcript = b"TEST-TRANSCRIPT";
        let zero_32 = [0u8; 32];
        let valid_32 = [0x42u8; 32];

        // Zero ML-KEM
        assert_eq!(
            TripleKex::derive_master_key(transcript, &zero_32, &valid_32, &valid_32).unwrap_err(),
            CombinerError::AllZeroKeyMaterial
        );

        // Zero McEliece
        assert_eq!(
            TripleKex::derive_master_key(transcript, &valid_32, &zero_32, &valid_32).unwrap_err(),
            CombinerError::AllZeroKeyMaterial
        );

        // Zero PSK
        assert_eq!(
            TripleKex::derive_master_key(transcript, &valid_32, &valid_32, &zero_32).unwrap_err(),
            CombinerError::AllZeroKeyMaterial
        );
    }

    #[test]
    fn test_triple_kex_any_secret_change_alters_master() {
        let transcript = b"TEST-TRANSCRIPT";
        let ss_ml = [0x01u8; 32];
        let ss_mc = [0x02u8; 32];
        let h_psk = [0x03u8; 32];

        let base = TripleKex::derive_master_key(transcript, &ss_ml, &ss_mc, &h_psk).unwrap();

        // Mutate ML-KEM
        let mut ss_ml_mut = ss_ml;
        ss_ml_mut[0] ^= 0x80;
        let diff_ml = TripleKex::derive_master_key(transcript, &ss_ml_mut, &ss_mc, &h_psk).unwrap();
        assert_ne!(base.as_bytes(), diff_ml.as_bytes());

        // Mutate McEliece
        let mut ss_mc_mut = ss_mc;
        ss_mc_mut[0] ^= 0x80;
        let diff_mc = TripleKex::derive_master_key(transcript, &ss_ml, &ss_mc_mut, &h_psk).unwrap();
        assert_ne!(base.as_bytes(), diff_mc.as_bytes());

        // Mutate PSK
        let mut psk_mut = h_psk;
        psk_mut[0] ^= 0x80;
        let diff_psk = TripleKex::derive_master_key(transcript, &ss_ml, &ss_mc, &psk_mut).unwrap();
        assert_ne!(base.as_bytes(), diff_psk.as_bytes());

        // Mutate transcript
        let diff_tr = TripleKex::derive_master_key(b"DIFFERENT", &ss_ml, &ss_mc, &h_psk).unwrap();
        assert_ne!(base.as_bytes(), diff_tr.as_bytes());
    }

    #[test]
    fn test_triple_kex_ciphertext_wire_roundtrip() {
        let ml_ct = [0xAAu8; MLKEM1024_CT_LEN];
        let mc_ct = [0xBBu8; MCELIECE8192128F_CT_LEN];

        let ct = TripleKexCiphertext::new(ml_ct, mc_ct).unwrap();
        let bytes = ct.to_bytes();
        assert_eq!(bytes.len(), COMBINED_CT_LEN);

        let parsed = TripleKexCiphertext::from_bytes(&bytes).unwrap();
        assert_eq!(ct, parsed);

        // Truncated fails closed
        assert_eq!(
            TripleKexCiphertext::from_bytes(&bytes[..COMBINED_CT_LEN - 1]).unwrap_err(),
            CombinerError::InvalidCiphertextLength
        );
    }

    #[test]
    fn test_hardware_psk_validation() {
        assert!(HardwarePsk::from_slice(&[0u8; 31]).is_err());
        assert!(HardwarePsk::from_slice(&[0u8; 33]).is_err());
        assert!(HardwarePsk::from_slice(&[0u8; 32]).is_err()); // all zeros
        assert!(HardwarePsk::from_slice(&[0xFFu8; 32]).is_ok());
    }

    #[test]
    fn test_session_keys_expansion_and_confirmation() {
        let transcript = b"TEST-TRANSCRIPT";
        let ss_ml = [0x01u8; 32];
        let ss_mc = [0x02u8; 32];
        let h_psk = [0x03u8; 32];

        let master = TripleKex::derive_master_key(transcript, &ss_ml, &ss_mc, &h_psk).unwrap();
        let session_keys = TripleKex::expand_session_keys(&master, transcript).unwrap();

        assert_ne!(session_keys.initiator_traffic_key, session_keys.responder_traffic_key);
        assert_ne!(session_keys.initiator_traffic_key, session_keys.confirmation_key);

        let init_tag = TripleKex::compute_confirmation_tag(
            &session_keys.confirmation_key,
            DOMAIN_CONFIRM_INITIATOR,
            transcript,
        ).unwrap();

        let resp_tag = TripleKex::compute_confirmation_tag(
            &session_keys.confirmation_key,
            DOMAIN_CONFIRM_RESPONDER,
            transcript,
        ).unwrap();

        assert_ne!(init_tag, resp_tag);

        assert!(TripleKex::verify_confirmation_tag(
            &session_keys.confirmation_key,
            DOMAIN_CONFIRM_INITIATOR,
            transcript,
            &init_tag,
        ).is_ok());

        let mut bad_tag = init_tag;
        bad_tag[0] ^= 0xFF;
        assert_eq!(
            TripleKex::verify_confirmation_tag(
                &session_keys.confirmation_key,
                DOMAIN_CONFIRM_INITIATOR,
                transcript,
                &bad_tag,
            ).unwrap_err(),
            CombinerError::BadConfirmationTag
        );
    }

    #[test]
    fn test_public_key_debug_and_eq() {
        let mut ml = vec![0x42u8; MLKEM1024_PK_LEN];
        let mc = vec![0x43u8; MCELIECE8192128F_PK_LEN];

        let pk1 = TripleKexPublicKey::from_slices(&ml, &mc).unwrap();
        let pk2 = TripleKexPublicKey::from_slices(&ml, &mc).unwrap();

        assert_eq!(pk1, pk2);
        assert_eq!(format!("{:?}", pk1), "TripleKexPublicKey { mlkem_pk: [1568 bytes], mceliece_pk: [1357824 bytes] }");

        ml[0] ^= 0x01;
        let pk3 = TripleKexPublicKey::from_slices(&ml, &mc).unwrap();
        assert_ne!(pk1, pk3);
    }

    #[test]
    fn test_triple_session_keys_ct_eq() {
        let transcript = b"SESSION-CT-EQ-TEST";
        let ss_ml = [0x55u8; 32];
        let ss_mc = [0x66u8; 32];
        let h_psk = [0x77u8; 32];

        let master = TripleKex::derive_master_key(transcript, &ss_ml, &ss_mc, &h_psk).unwrap();
        let k1 = TripleKex::expand_session_keys(&master, transcript).unwrap();
        let k2 = TripleKex::expand_session_keys(&master, transcript).unwrap();

        assert!(k1.ct_eq(&k2));
        assert_eq!(k1, k2);

        let mut k3 = k1.clone();
        k3.initiator_traffic_key[0] ^= 0x01;
        assert!(!k1.ct_eq(&k3));
        assert_ne!(k1, k3);
    }

    #[test]
    fn test_sp800_227_key_combine_binds_pk_ct_and_psk() {
        let ss1 = [0x11u8; 32];
        let ss2 = [0x22u8; 32];
        let psk = [0x33u8; 32];
        let pk = b"pk-mlkem-pk-hqc";
        let ct = b"ct-mlkem-ct-hqc";
        let k1 = sp800_227_key_combine(b"CTX", &ss1, &ss2, Some(&psk), pk, ct).unwrap();
        let k2 = sp800_227_key_combine(b"CTX", &ss1, &ss2, Some(&psk), pk, ct).unwrap();
        assert_eq!(&*k1, &*k2);
        // Changing CT changes derived key (IND-CCA2 binding)
        let k3 = sp800_227_key_combine(b"CTX", &ss1, &ss2, Some(&psk), pk, b"ct-mut").unwrap();
        assert_ne!(&*k1, &*k3);
        // Zero secret fails closed
        assert_eq!(
            sp800_227_key_combine(b"CTX", &[0u8; 32], &ss2, Some(&psk), pk, ct).unwrap_err(),
            CombinerError::AllZeroKeyMaterial
        );
    }

    #[test]
    fn test_hqc256_roundtrip_and_implicit_rejection() {
        let (pk, sk) = Hqc256Keypair::generate().expect("HQC-256 keygen");
        assert_eq!(pk.len(), HQC256_PK_LEN);
        assert_eq!(sk.secret_key_bytes().len(), HQC256_SK_LEN);
        let (ct, ss_enc) = Hqc256Keypair::encapsulate(&pk).expect("HQC-256 encap");
        assert_eq!(ct.len(), HQC256_CT_LEN);
        let ss_dec = sk.decapsulate(&ct).expect("HQC-256 decap");
        assert_eq!(&*ss_enc, &*ss_dec);

        // Tampered ciphertext returns different non-zero implicit-rejection secret
        let mut bad_ct = ct;
        bad_ct[17] ^= 0x80;
        let ss_bad = sk.decapsulate(&bad_ct).expect("implicit rejection");
        assert_ne!(&*ss_bad, &*ss_enc);
        assert!(!ct_is_all_zeros(&*ss_bad));
    }

    #[test]
    fn test_mceliece_8192128f_roundtrip_and_tamper() {
        let (pk, sk) = McEliece8192128fKeypair::generate().expect("McEliece keygen");
        assert_eq!(pk.len(), MCELIECE8192128F_PK_LEN);
        assert_eq!(sk.secret_key_bytes().len(), MCELIECE8192128F_SK_LEN);
        let (ct, ss_enc) = McEliece8192128fKeypair::encapsulate(&pk).expect("McEliece encap");
        assert_eq!(ct.len(), MCELIECE8192128F_CT_LEN);
        let ss_dec = sk.decapsulate(&ct).expect("McEliece decap");
        assert_eq!(&*ss_enc, &*ss_dec);

        let mut bad_ct = ct;
        bad_ct[0] ^= 0x01;
        let ss_bad = sk.decapsulate(&bad_ct).expect("implicit rejection");
        assert_ne!(&*ss_bad, &*ss_enc);
    }
}
