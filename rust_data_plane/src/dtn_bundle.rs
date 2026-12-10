//! Asynchronous DTN & 0-RTT Post-Quantum Mesh (RFC 9171 BPv7 + ML-KEM-1024)
//!
//! Provides delay-tolerant networking (DTN) bundle encapsulation for contested,
//! disrupted space-to-ground, and subterranean links. Implements RFC 9171
//! Bundle Protocol Version 7 (BPv7) with zero-round-trip (0-RTT) post-quantum
//! cryptographic envelopes (FIPS 203 ML-KEM-1024 + FIPS 204 ML-DSA-87).
//!
//! Invariants:
//! 1. No interactive handshake required (0-RTT simplex forward security).
//! 2. Hop limits strictly enforced to prevent routing loops in store-and-forward mesh.
//! 3. Cryptographic lifetime binding: expired bundles are dropped fail-closed.
//! 4. Source authenticity: primary + security headers bound and signed with ML-DSA-87.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, KeyExport, SharedKey},
    Ciphertext, DecapsulationKey, Kem, MlKem1024, Seed,
};
use sha2::Sha512;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroize;

use crate::auth::{AuthSigner, Mldsa87SigningKey, Mldsa87VerifyingKey};
use crate::ct::ct_eq;
use crate::kem::{MLKEM_CT, MLKEM_PK};
use crate::policy::{CoreError, MLDSA87_PK, MLDSA87_SIG};

/// RFC 9171 Magic Wire Header for Post-Quantum DTN Bundles.
pub const DTN_MAGIC: &[u8; 6] = b"BP7PQC";
/// Wire Magic for Key-Private Sealed-Sender Anonymous DTN Envelopes (hides sender/receiver/size).
pub const DTN_ANON_MAGIC: &[u8; 6] = b"BP7AN1";
/// Minimum quantized bucket size for Sealed-Sender Anonymous DTN Envelopes (16 KiB).
pub const DTN_ANON_MIN_BUCKET: usize = 16 * 1024;
/// Fixed outer overhead for `BP7AN1`: `magic(6) + MLKEM1024_CT(1568) + nonce(12) + GCM_TAG(16)`.
const ANON_OUTER_OVERHEAD: usize = 6 + MLKEM_CT + 12 + 16;

/// RFC 9171 Bundle Protocol Version.
pub const BP_VERSION_7: u8 = 7;

/// Processing control flags (RFC 9171 Section 4.2.3).
pub const FLAG_IS_FRAGMENT: u64 = 0x0001;
pub const FLAG_ADMIN_RECORD: u64 = 0x0002;
pub const FLAG_NOT_FRAGMENTED: u64 = 0x0004;
pub const FLAG_ACK_REQUESTED: u64 = 0x0020;
pub const FLAG_STATUS_REPORT: u64 = 0x0040;
pub const FLAG_CUSTODY_TRANSFER: u64 = 0x0800;

/// Default bundle lifetime: 86400 seconds (24 hours).
pub const DEFAULT_BUNDLE_LIFETIME_MS: u64 = 86_400_000;

/// Default hop limit for mesh propagation.
pub const DEFAULT_HOP_LIMIT: u32 = 32;

/// Domain separation tags.
const DOMAIN_0RTT_KDF: &[u8] = b"RFC9171-BPv7-0RTT-MLKEM1024-AES256GCM";
const DOMAIN_0RTT_SIGN: &[u8] = b"RFC9171-BPv7-0RTT-SIGNATURE-MLDSA87:";
const DOMAIN_ANON_SEAL_KDF: &[u8] = b"BP7AN1-SEALED-SENDER-MLKEM1024-V1";

/// ML-KEM-1024 Keypair container for DTN node identity.
pub struct DtnMlKemKeypair {
    pub dk: DecapsulationKey<MlKem1024>,
    pub ek_bytes: Vec<u8>,
}

impl DtnMlKemKeypair {
    /// Generate a fresh ML-KEM-1024 keypair.
    pub fn generate() -> Result<Self, CoreError> {
        let (dk, ek) = MlKem1024::generate_keypair();
        let ek_bytes = ek.to_bytes().to_vec();
        if ek_bytes.len() != MLKEM_PK {
            return Err(CoreError::Malformed);
        }
        Ok(Self { dk, ek_bytes })
    }

    /// Reconstruct an ML-KEM-1024 decapsulation key strictly from a 64-byte FIPS 203 seed.
    pub fn decapsulation_key_from_seed(
        seed_bytes: &[u8],
    ) -> Result<DecapsulationKey<MlKem1024>, CoreError> {
        if seed_bytes.len() != 64 {
            return Err(CoreError::Malformed);
        }
        let mut seed = Seed::default();
        seed.copy_from_slice(seed_bytes);
        let dk = DecapsulationKey::<MlKem1024>::from_seed(seed);
        seed.zeroize();
        Ok(dk)
    }

    /// Export the 64-byte FIPS 203 ML-KEM-1024 seed bytes wrapped in `Zeroizing`.
    pub fn dk_seed_bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        zeroize::Zeroizing::new(self.dk.to_bytes().as_slice().to_vec())
    }
}

/// RFC 9171 Creation Timestamp (ms since 2000-01-01T00:00:00Z, sequence).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DtnCreationTimestamp {
    pub time_ms: u64,
    pub sequence: u64,
}

/// RFC 9171 Primary Block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtnPrimaryBlock {
    pub version: u8,
    pub flags: u64,
    pub crc_type: u8,
    pub destination_eid: String,
    pub source_eid: String,
    pub report_to_eid: String,
    pub creation_time: DtnCreationTimestamp,
    pub lifetime_ms: u64,
}

impl DtnPrimaryBlock {
    /// Compute SHA3-256 canonical hash of the primary block for transcript binding.
    pub fn transcript_hash(&self) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update([self.version, self.crc_type]);
        hasher.update(self.flags.to_be_bytes());
        hasher.update((self.destination_eid.len() as u16).to_be_bytes());
        hasher.update(self.destination_eid.as_bytes());
        hasher.update((self.source_eid.len() as u16).to_be_bytes());
        hasher.update(self.source_eid.as_bytes());
        hasher.update((self.report_to_eid.len() as u16).to_be_bytes());
        hasher.update(self.report_to_eid.as_bytes());
        hasher.update(self.creation_time.time_ms.to_be_bytes());
        hasher.update(self.creation_time.sequence.to_be_bytes());
        hasher.update(self.lifetime_ms.to_be_bytes());
        hasher.finalize().into()
    }
}

/// RFC 9171 Hop Count Canonical Block (Block Type 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtnHopCountBlock {
    pub hop_limit: u32,
    pub hop_count: u32,
}

/// RFC 9171 Bundle Age Canonical Block (Block Type 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtnBundleAgeBlock {
    pub age_ms: u64,
}

/// 0-RTT Post-Quantum Security Block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dtn0RttSecurityBlock {
    pub kem_ct: Vec<u8>,           // 1568 bytes (ML-KEM-1024)
    pub nonce: [u8; 12],           // 12 bytes AES-GCM nonce
    pub ciphertext: Vec<u8>,       // Encrypted payload + 16B auth tag
    pub sender_mldsa_pub: Vec<u8>, // 2592 bytes (ML-DSA-87 public key)
    pub mldsa_signature: Vec<u8>,  // 4627 bytes (ML-DSA-87 signature)
}

/// Custody Transfer Signal / Admin Record Status (RFC 9171 Section 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CustodySignalStatus {
    CustodyAccepted = 0x01,
    CustodyRefused = 0x02,
    DeliveredToApplication = 0x03,
    LifetimeExpired = 0x04,
    HopLimitExceeded = 0x05,
    DepletedStorage = 0x06,
}

/// Represents an RFC 9171 Post-Quantum DTN Bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtnBundle {
    pub primary: DtnPrimaryBlock,
    pub hop_count: DtnHopCountBlock,
    pub bundle_age: DtnBundleAgeBlock,
    pub previous_node: Option<String>,
    pub security: Option<Dtn0RttSecurityBlock>,
    pub payload: Option<Vec<u8>>,
}

impl DtnBundle {
    /// Constructs a unique Bundle ID string: `<source_eid>/<time_ms>-<sequence>`.
    pub fn bundle_id(&self) -> String {
        format!(
            "{}/{}-{}",
            self.primary.source_eid,
            self.primary.creation_time.time_ms,
            self.primary.creation_time.sequence
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn seal_0rtt_with<F>(
        source_eid: &str,
        destination_eid: &str,
        report_to_eid: &str,
        creation_time_ms: u64,
        sequence: u64,
        lifetime_ms: u64,
        hop_limit: u32,
        recipient_mlkem_pk: &[u8],
        sender_mldsa_pk: &[u8],
        sign_fn: F,
        payload: &[u8],
    ) -> Result<Self, CoreError>
    where
        F: FnOnce(&[u8]) -> Result<Vec<u8>, CoreError>,
    {
        if recipient_mlkem_pk.len() != MLKEM_PK {
            return Err(CoreError::Malformed);
        }
        if sender_mldsa_pk.len() != MLDSA87_PK {
            return Err(CoreError::Malformed);
        }
        if hop_limit == 0 {
            return Err(CoreError::Malformed);
        }

        // 1. Construct Primary Block
        let primary = DtnPrimaryBlock {
            version: BP_VERSION_7,
            flags: FLAG_NOT_FRAGMENTED | FLAG_CUSTODY_TRANSFER | FLAG_STATUS_REPORT,
            crc_type: 3, // SHA3
            destination_eid: destination_eid.to_string(),
            source_eid: source_eid.to_string(),
            report_to_eid: report_to_eid.to_string(),
            creation_time: DtnCreationTimestamp {
                time_ms: creation_time_ms,
                sequence,
            },
            lifetime_ms: if lifetime_ms == 0 {
                DEFAULT_BUNDLE_LIFETIME_MS
            } else {
                lifetime_ms
            },
        };

        let primary_hash = primary.transcript_hash();

        // 2. Perform 0-RTT ML-KEM-1024 Encapsulation to recipient's static public key
        let (kem_ct, shared_secret) =
            crate::kem::encapsulate_mlkem(recipient_mlkem_pk).map_err(|_| CoreError::Malformed)?;

        // 3. HKDF-SHA512 Key Derivation bound to Primary Block Hash
        let hk = Hkdf::<Sha512>::new(Some(&primary_hash), shared_secret.as_slice());
        let mut okm = [0u8; 44]; // 32 bytes AES-256 key + 12 bytes nonce
        hk.expand(DOMAIN_0RTT_KDF, &mut okm)
            .map_err(|_| CoreError::Malformed)?;

        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&okm[..32]);
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&okm[32..44]);
        okm.zeroize();

        // 4. Encrypt payload with AES-256-GCM
        let cipher = Aes256Gcm::new_from_slice(&key_bytes).map_err(|_| CoreError::Malformed)?;
        let nonce = Nonce::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: payload,
                    aad: &primary_hash,
                },
            )
            .map_err(|_| CoreError::Malformed)?;
        key_bytes.zeroize();

        // 5. ML-DSA-87 Digital Signature over (Domain || Primary Hash || KEM CT || Nonce || Ciphertext)
        let mut sig_msg = Vec::with_capacity(32 + MLKEM_CT + 12 + ciphertext.len());
        sig_msg.extend_from_slice(&primary_hash);
        sig_msg.extend_from_slice(&kem_ct);
        sig_msg.extend_from_slice(&nonce_bytes);
        sig_msg.extend_from_slice(&ciphertext);

        let signature = sign_fn(&sig_msg)?;
        if signature.len() != MLDSA87_SIG {
            return Err(CoreError::Malformed);
        }

        let security = Dtn0RttSecurityBlock {
            kem_ct,
            nonce: nonce_bytes,
            ciphertext,
            sender_mldsa_pub: sender_mldsa_pk.to_vec(),
            mldsa_signature: signature,
        };

        Ok(Self {
            primary,
            hop_count: DtnHopCountBlock {
                hop_limit,
                hop_count: 0,
            },
            bundle_age: DtnBundleAgeBlock { age_ms: 0 },
            previous_node: None,
            security: Some(security),
            payload: None, // Sealed in security block
        })
    }

    /// Creates an asynchronous 0-RTT post-quantum encrypted bundle using ML-KEM-1024 and ML-DSA-87.
    #[allow(clippy::too_many_arguments)]
    pub fn create_0rtt(
        source_eid: &str,
        destination_eid: &str,
        report_to_eid: &str,
        creation_time_ms: u64,
        sequence: u64,
        lifetime_ms: u64,
        hop_limit: u32,
        recipient_mlkem_pk: &[u8],
        sender_mldsa_sk: &Mldsa87SigningKey,
        sender_mldsa_pk: &[u8],
        payload: &[u8],
    ) -> Result<Self, CoreError> {
        Self::seal_0rtt_with(
            source_eid,
            destination_eid,
            report_to_eid,
            creation_time_ms,
            sequence,
            lifetime_ms,
            hop_limit,
            recipient_mlkem_pk,
            sender_mldsa_pk,
            |msg| Ok(sender_mldsa_sk.sign(DOMAIN_0RTT_SIGN, msg)),
            payload,
        )
    }

    /// Creates an asynchronous 0-RTT post-quantum encrypted bundle using hardware-agnostic `AuthSigner`
    /// (PKCS#11 HSM, TPM 2.0 PCR-unsealed key, or ML-DSA-87 signing key).
    #[allow(clippy::too_many_arguments)]
    pub fn create_0rtt_with_signer(
        source_eid: &str,
        destination_eid: &str,
        report_to_eid: &str,
        creation_time_ms: u64,
        sequence: u64,
        lifetime_ms: u64,
        hop_limit: u32,
        recipient_mlkem_pk: &[u8],
        signer: &AuthSigner,
        payload: &[u8],
    ) -> Result<Self, CoreError> {
        let sender_pk = signer.verifying_bytes();
        Self::seal_0rtt_with(
            source_eid,
            destination_eid,
            report_to_eid,
            creation_time_ms,
            sequence,
            lifetime_ms,
            hop_limit,
            recipient_mlkem_pk,
            &sender_pk,
            |msg| signer.sign(DOMAIN_0RTT_SIGN, msg),
            payload,
        )
    }

    /// Opens an incoming 0-RTT post-quantum bundle AND enforces constant-time
    /// pinning of the sender's 2592-byte ML-DSA-87 verifying key BEFORE decapsulation.
    pub fn open_0rtt_pinned(
        &self,
        recipient_dk: &DecapsulationKey<MlKem1024>,
        expected_sender_mldsa_pk: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        self.open_0rtt_pinned_common(recipient_dk, expected_sender_mldsa_pk, None)
    }

    /// Opens an incoming 0-RTT post-quantum bundle while enforcing BOTH pinned sender
    /// authentication AND wall-clock expiration (`current_time_ms > creation_time + lifetime_ms`).
    pub fn open_0rtt_pinned_at(
        &self,
        recipient_dk: &DecapsulationKey<MlKem1024>,
        expected_sender_mldsa_pk: &[u8],
        current_time_ms: u64,
    ) -> Result<Vec<u8>, CoreError> {
        self.open_0rtt_pinned_common(recipient_dk, expected_sender_mldsa_pk, Some(current_time_ms))
    }

    fn open_0rtt_pinned_common(
        &self,
        recipient_dk: &DecapsulationKey<MlKem1024>,
        expected_sender_mldsa_pk: &[u8],
        current_time_ms: Option<u64>,
    ) -> Result<Vec<u8>, CoreError> {
        if expected_sender_mldsa_pk.len() != MLDSA87_PK {
            return Err(CoreError::Malformed);
        }
        if let Some(now_ms) = current_time_ms {
            if self.primary.lifetime_ms == 0 {
                return Err(CoreError::Stale);
            }
            let expiration = self
                .primary
                .creation_time
                .time_ms
                .saturating_add(self.primary.lifetime_ms);
            if now_ms > expiration {
                return Err(CoreError::Stale);
            }
        }
        let sec = self.security.as_ref().ok_or(CoreError::Malformed)?;
        if sec.sender_mldsa_pub.len() != MLDSA87_PK {
            return Err(CoreError::Malformed);
        }
        if !ct_eq(&sec.sender_mldsa_pub, expected_sender_mldsa_pk) {
            return Err(CoreError::KeyMismatch);
        }
        self.open_0rtt_inner(recipient_dk)
    }

    /// Opens an incoming 0-RTT post-quantum bundle using the recipient's ML-KEM-1024 decapsulation key.
    ///
    /// In production (`is_production_env()`), callers MUST use `open_0rtt_pinned` so sender
    /// identity keys cannot be self-asserted.
    pub fn open_0rtt(
        &self,
        recipient_dk: &DecapsulationKey<MlKem1024>,
    ) -> Result<Vec<u8>, CoreError> {
        if crate::policy::is_production_env() {
            return Err(CoreError::AuthRequired);
        }
        self.open_0rtt_inner(recipient_dk)
    }

    fn open_0rtt_inner(
        &self,
        recipient_dk: &DecapsulationKey<MlKem1024>,
    ) -> Result<Vec<u8>, CoreError> {
        let sec = self.security.as_ref().ok_or(CoreError::Malformed)?;
        if sec.kem_ct.len() != MLKEM_CT
            || sec.sender_mldsa_pub.len() != MLDSA87_PK
            || sec.mldsa_signature.len() != MLDSA87_SIG
        {
            return Err(CoreError::Malformed);
        }
        if self.primary.lifetime_ms > 0 && self.bundle_age.age_ms > self.primary.lifetime_ms {
            return Err(CoreError::Stale);
        }

        // 1. Verify ML-DSA-87 signature first (authenticate sender before decapsulation)
        let sender_vk = Mldsa87VerifyingKey::from_bytes(&sec.sender_mldsa_pub)?;
        let primary_hash = self.primary.transcript_hash();

        let mut sig_msg = Vec::with_capacity(32 + MLKEM_CT + 12 + sec.ciphertext.len());
        sig_msg.extend_from_slice(&primary_hash);
        sig_msg.extend_from_slice(&sec.kem_ct);
        sig_msg.extend_from_slice(&sec.nonce);
        sig_msg.extend_from_slice(&sec.ciphertext);

        sender_vk.verify(DOMAIN_0RTT_SIGN, &sig_msg, &sec.mldsa_signature)?;

        // 2. Decapsulate ML-KEM-1024 shared secret
        let ct_arr: [u8; MLKEM_CT] = sec
            .kem_ct
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::Malformed)?;
        let ct: Ciphertext<MlKem1024> = ct_arr.into();
        let shared_secret: SharedKey<MlKem1024> = recipient_dk.decapsulate(&ct);

        // 3. HKDF-SHA512 Key Derivation
        let hk = Hkdf::<Sha512>::new(Some(&primary_hash), shared_secret.as_slice());
        let mut okm = zeroize::Zeroizing::new([0u8; 44]);
        hk.expand(DOMAIN_0RTT_KDF, &mut okm[..])
            .map_err(|_| CoreError::Malformed)?;

        let mut key_bytes = zeroize::Zeroizing::new([0u8; 32]);
        key_bytes.copy_from_slice(&okm[..32]);
        let mut expected_nonce = [0u8; 12];
        expected_nonce.copy_from_slice(&okm[32..44]);
        okm.zeroize();

        // Constant-time Nonce verification
        if !ct_eq(&sec.nonce, &expected_nonce) {
            return Err(CoreError::NonceMismatch);
        }

        // 4. Decrypt payload with AES-256-GCM
        let cipher =
            Aes256Gcm::new_from_slice(&key_bytes[..]).map_err(|_| CoreError::Malformed)?;
        let nonce = Nonce::from(sec.nonce);
        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &sec.ciphertext,
                    aad: &primary_hash,
                },
            )
            .map_err(|_| CoreError::Malformed)?;

        Ok(plaintext)
    }

    /// Advances hop count and verifies store-and-forward routing constraints:
    /// - Checks whether lifetime has expired.
    /// - Increments hop count and verifies `hop_count <= hop_limit`.
    /// - Updates bundle age and previous node EID.
    pub fn process_hop(
        &mut self,
        current_time_ms: u64,
        hop_transit_time_ms: u64,
        current_node_eid: &str,
    ) -> Result<(), CoreError> {
        // 1. Lifetime check
        let expiration = self
            .primary
            .creation_time
            .time_ms
            .saturating_add(self.primary.lifetime_ms);
        if current_time_ms > expiration {
            return Err(CoreError::Stale);
        }

        // 2. Hop limit check
        if self.hop_count.hop_count >= self.hop_count.hop_limit {
            return Err(CoreError::Oversize); // Hop limit exceeded
        }

        // 3. Advance state
        self.hop_count.hop_count = self.hop_count.hop_count.saturating_add(1);
        self.bundle_age.age_ms = self.bundle_age.age_ms.saturating_add(hop_transit_time_ms);
        self.previous_node = Some(current_node_eid.to_string());

        Ok(())
    }

    /// Creates an RFC 9171 Administrative Record Custody Signal.
    pub fn create_custody_signal(
        reporting_node_eid: &str,
        subject_bundle: &DtnBundle,
        status: CustodySignalStatus,
        current_time_ms: u64,
    ) -> Self {
        let mut payload = Vec::with_capacity(64);
        payload.push(status as u8);
        payload.extend_from_slice(&subject_bundle.primary.creation_time.time_ms.to_be_bytes());
        payload.extend_from_slice(&subject_bundle.primary.creation_time.sequence.to_be_bytes());
        let src_bytes = subject_bundle.primary.source_eid.as_bytes();
        payload.extend_from_slice(&(src_bytes.len() as u16).to_be_bytes());
        payload.extend_from_slice(src_bytes);

        let primary = DtnPrimaryBlock {
            version: BP_VERSION_7,
            flags: FLAG_ADMIN_RECORD | FLAG_NOT_FRAGMENTED,
            crc_type: 0,
            destination_eid: subject_bundle.primary.report_to_eid.clone(),
            source_eid: reporting_node_eid.to_string(),
            report_to_eid: reporting_node_eid.to_string(),
            creation_time: DtnCreationTimestamp {
                time_ms: current_time_ms,
                sequence: 1,
            },
            lifetime_ms: DEFAULT_BUNDLE_LIFETIME_MS,
        };

        Self {
            primary,
            hop_count: DtnHopCountBlock {
                hop_limit: 16,
                hop_count: 0,
            },
            bundle_age: DtnBundleAgeBlock { age_ms: 0 },
            previous_node: None,
            security: None,
            payload: Some(payload),
        }
    }

    /// Serializes the bundle into RFC 9171 Post-Quantum Wire Format with checked length bounds.
    pub fn try_to_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let dst = self.primary.destination_eid.as_bytes();
        let src = self.primary.source_eid.as_bytes();
        let rep = self.primary.report_to_eid.as_bytes();
        let dst_len = u16::try_from(dst.len()).map_err(|_| CoreError::Oversize)?;
        let src_len = u16::try_from(src.len()).map_err(|_| CoreError::Oversize)?;
        let rep_len = u16::try_from(rep.len()).map_err(|_| CoreError::Oversize)?;
        let pn_len = match &self.previous_node {
            Some(pn) => Some(u16::try_from(pn.len()).map_err(|_| CoreError::Oversize)?),
            None => None,
        };
        let body_len = if let Some(ref sec) = self.security {
            u32::try_from(sec.ciphertext.len()).map_err(|_| CoreError::Oversize)?
        } else {
            let pl = self.payload.as_deref().unwrap_or(&[]);
            u32::try_from(pl.len()).map_err(|_| CoreError::Oversize)?
        };

        let mut out = Vec::with_capacity(1024);
        out.extend_from_slice(DTN_MAGIC);
        out.push(self.primary.version);
        out.extend_from_slice(&self.primary.flags.to_be_bytes());
        out.push(self.primary.crc_type);

        // Destination EID
        out.extend_from_slice(&dst_len.to_be_bytes());
        out.extend_from_slice(dst);

        // Source EID
        out.extend_from_slice(&src_len.to_be_bytes());
        out.extend_from_slice(src);

        // Report-To EID
        out.extend_from_slice(&rep_len.to_be_bytes());
        out.extend_from_slice(rep);

        // Creation Time & Lifetime
        out.extend_from_slice(&self.primary.creation_time.time_ms.to_be_bytes());
        out.extend_from_slice(&self.primary.creation_time.sequence.to_be_bytes());
        out.extend_from_slice(&self.primary.lifetime_ms.to_be_bytes());

        // Canonical Blocks
        out.extend_from_slice(&self.hop_count.hop_limit.to_be_bytes());
        out.extend_from_slice(&self.hop_count.hop_count.to_be_bytes());
        out.extend_from_slice(&self.bundle_age.age_ms.to_be_bytes());

        // Previous Node
        if let (Some(pn), Some(pl_len)) = (&self.previous_node, pn_len) {
            out.push(1);
            out.extend_from_slice(&pl_len.to_be_bytes());
            out.extend_from_slice(pn.as_bytes());
        } else {
            out.push(0);
        }

        // Security Block or Raw Payload
        if let Some(ref sec) = self.security {
            out.push(1); // 1 = 0-RTT Security Block present
            out.extend_from_slice(&sec.kem_ct);
            out.extend_from_slice(&sec.nonce);
            out.extend_from_slice(&body_len.to_be_bytes());
            out.extend_from_slice(&sec.ciphertext);
            out.extend_from_slice(&sec.sender_mldsa_pub);
            out.extend_from_slice(&sec.mldsa_signature);
        } else {
            out.push(0); // 0 = Plain payload
            let pl = self.payload.as_deref().unwrap_or(&[]);
            out.extend_from_slice(&body_len.to_be_bytes());
            out.extend_from_slice(pl);
        }

        Ok(out)
    }

    /// Serializes the bundle into RFC 9171 Post-Quantum Wire Format.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.try_to_bytes()
            .expect("DTN bundle field exceeds u16/u32 wire length bounds")
    }

    /// Wrap this bundle in a key-private (`ML-KEM-1024` IK-CCA) fixed-bucket **Sealed-Sender**
    /// anonymous wire envelope (`BP7AN1`), hiding `source_eid`, `destination_eid`, timestamp,
    /// `sender_mldsa_pub`, and exact message length under AES-256-GCM before storing or relaying.
    pub fn to_anonymous_bytes(
        &self,
        recipient_mlkem_pk: &[u8],
        bucket_bytes_opt: Option<usize>,
    ) -> Result<Vec<u8>, CoreError> {
        if recipient_mlkem_pk.len() != MLKEM_PK {
            return Err(CoreError::Malformed);
        }
        let inner = zeroize::Zeroizing::new(self.try_to_bytes()?);
        let min_needed = ANON_OUTER_OVERHEAD
            .checked_add(4)
            .and_then(|n| n.checked_add(inner.len()))
            .ok_or(CoreError::Oversize)?;
        let total_len = match bucket_bytes_opt {
            Some(b) => {
                if b < min_needed || b > 32 * 1024 * 1024 {
                    return Err(CoreError::Oversize);
                }
                b
            }
            None => {
                let auto = min_needed
                    .checked_next_power_of_two()
                    .ok_or(CoreError::Oversize)?;
                let target = auto.max(DTN_ANON_MIN_BUCKET);
                if target > 32 * 1024 * 1024 {
                    return Err(CoreError::Oversize);
                }
                target
            }
        };

        let pt_len = total_len - ANON_OUTER_OVERHEAD;
        let mut pt = zeroize::Zeroizing::new(vec![0u8; pt_len]);
        getrandom::fill(pt.as_mut_slice()).map_err(|_| CoreError::Malformed)?;
        pt[0..4].copy_from_slice(&(inner.len() as u32).to_be_bytes());
        pt[4..4 + inner.len()].copy_from_slice(&inner);

        let (kem_ct, shared_secret) =
            crate::kem::encapsulate_mlkem(recipient_mlkem_pk).map_err(|_| CoreError::Malformed)?;
        let hk = Hkdf::<Sha512>::new(Some(&kem_ct), shared_secret.as_slice());
        let mut okm = zeroize::Zeroizing::new([0u8; 44]);
        hk.expand(DOMAIN_ANON_SEAL_KDF, &mut *okm)
            .map_err(|_| CoreError::Malformed)?;

        let mut key_bytes = zeroize::Zeroizing::new([0u8; 32]);
        key_bytes.copy_from_slice(&okm[0..32]);
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&okm[32..44]);

        let mut aad = [0u8; 14];
        aad[0..6].copy_from_slice(DTN_ANON_MAGIC);
        aad[6..14].copy_from_slice(&(total_len as u64).to_be_bytes());

        let cipher = Aes256Gcm::new_from_slice(&*key_bytes).map_err(|_| CoreError::Malformed)?;
        let ct = cipher
            .encrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: &pt,
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::Malformed)?;

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(DTN_ANON_MAGIC);
        out.extend_from_slice(&kem_ct);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        if out.len() != total_len {
            return Err(CoreError::Malformed);
        }
        Ok(out)
    }

    /// Decapsulate, authenticate, and verify a key-private `BP7AN1` anonymous DTN envelope,
    /// enforcing pinned sender `ML-DSA-87` verifying key before releasing inner bundle + plaintext.
    pub fn from_anonymous_bytes_pinned(
        wire: &[u8],
        recipient_dk: &DecapsulationKey<MlKem1024>,
        expected_sender_mldsa_pk: &[u8],
    ) -> Result<(Self, Vec<u8>), CoreError> {
        if expected_sender_mldsa_pk.len() != MLDSA87_PK {
            return Err(CoreError::Malformed);
        }
        if wire.len() < ANON_OUTER_OVERHEAD + 4
            || wire.len() > 32 * 1024 * 1024
            || &wire[..6] != DTN_ANON_MAGIC
        {
            return Err(CoreError::Malformed);
        }
        let kem_ct_slice = &wire[6..6 + MLKEM_CT];
        let nonce_slice = &wire[6 + MLKEM_CT..18 + MLKEM_CT];
        let ct = &wire[18 + MLKEM_CT..];

        let ct_arr: [u8; MLKEM_CT] = kem_ct_slice.try_into().map_err(|_| CoreError::Malformed)?;
        let shared_secret: SharedKey<MlKem1024> = recipient_dk.decapsulate(&ct_arr.into());
        let hk = Hkdf::<Sha512>::new(Some(kem_ct_slice), shared_secret.as_slice());
        let mut okm = zeroize::Zeroizing::new([0u8; 44]);
        hk.expand(DOMAIN_ANON_SEAL_KDF, &mut *okm)
            .map_err(|_| CoreError::Malformed)?;

        let mut key_bytes = zeroize::Zeroizing::new([0u8; 32]);
        key_bytes.copy_from_slice(&okm[0..32]);
        let mut derived_nonce = [0u8; 12];
        derived_nonce.copy_from_slice(&okm[32..44]);

        let mut aad = [0u8; 14];
        aad[0..6].copy_from_slice(DTN_ANON_MAGIC);
        aad[6..14].copy_from_slice(&(wire.len() as u64).to_be_bytes());

        // Run AES-256-GCM decrypt unconditionally BEFORE comparing wire nonce bytes so
        // probing arbitrary/decoy packets cannot exploit a pre-AEAD nonce timing shortcut.
        let cipher = Aes256Gcm::new_from_slice(&*key_bytes).map_err(|_| CoreError::Malformed)?;
        let pt = zeroize::Zeroizing::new(
            cipher
                .decrypt(&Nonce::from(derived_nonce), Payload { msg: ct, aad: &aad })
                .map_err(|_| CoreError::Malformed)?,
        );
        if !ct_eq(nonce_slice, &derived_nonce) {
            return Err(CoreError::Malformed);
        }
        if pt.len() < 4 {
            return Err(CoreError::Malformed);
        }
        let inner_len =
            u32::from_be_bytes(pt[0..4].try_into().map_err(|_| CoreError::Malformed)?) as usize;
        if inner_len == 0
            || 4usize
                .checked_add(inner_len)
                .is_none_or(|end| end > pt.len())
        {
            return Err(CoreError::Malformed);
        }
        let bundle = Self::from_bytes(&pt[4..4 + inner_len])?;
        let plaintext = bundle.open_0rtt_pinned(recipient_dk, expected_sender_mldsa_pk)?;
        Ok((bundle, plaintext))
    }

    /// Deserializes a bundle from RFC 9171 Post-Quantum Wire Format.
    pub fn from_bytes(wire: &[u8]) -> Result<Self, CoreError> {
        let mut offset = 0usize;

        fn take_slice<'a>(
            wire: &'a [u8],
            offset: &mut usize,
            len: usize,
        ) -> Result<&'a [u8], CoreError> {
            let end = offset.checked_add(len).ok_or(CoreError::Malformed)?;
            if end > wire.len() {
                return Err(CoreError::Malformed);
            }
            let slice = &wire[*offset..end];
            *offset = end;
            Ok(slice)
        }

        fn take_u8(wire: &[u8], offset: &mut usize) -> Result<u8, CoreError> {
            Ok(take_slice(wire, offset, 1)?[0])
        }

        fn take_u16(wire: &[u8], offset: &mut usize) -> Result<u16, CoreError> {
            let bytes: [u8; 2] = take_slice(wire, offset, 2)?
                .try_into()
                .map_err(|_| CoreError::Malformed)?;
            Ok(u16::from_be_bytes(bytes))
        }

        fn take_u32(wire: &[u8], offset: &mut usize) -> Result<u32, CoreError> {
            let bytes: [u8; 4] = take_slice(wire, offset, 4)?
                .try_into()
                .map_err(|_| CoreError::Malformed)?;
            Ok(u32::from_be_bytes(bytes))
        }

        fn take_u64(wire: &[u8], offset: &mut usize) -> Result<u64, CoreError> {
            let bytes: [u8; 8] = take_slice(wire, offset, 8)?
                .try_into()
                .map_err(|_| CoreError::Malformed)?;
            Ok(u64::from_be_bytes(bytes))
        }

        if wire.len() < 50 || take_slice(wire, &mut offset, 6)? != DTN_MAGIC {
            return Err(CoreError::Malformed);
        }

        let version = take_u8(wire, &mut offset)?;
        if version != BP_VERSION_7 {
            return Err(CoreError::Malformed);
        }

        let flags = take_u64(wire, &mut offset)?;
        let crc_type = take_u8(wire, &mut offset)?;

        // Destination EID
        let dst_len = take_u16(wire, &mut offset)? as usize;
        let destination_eid = std::str::from_utf8(take_slice(wire, &mut offset, dst_len)?)
            .map_err(|_| CoreError::Malformed)?
            .to_string();

        // Source EID
        let src_len = take_u16(wire, &mut offset)? as usize;
        let source_eid = std::str::from_utf8(take_slice(wire, &mut offset, src_len)?)
            .map_err(|_| CoreError::Malformed)?
            .to_string();

        // Report-To EID
        let rep_len = take_u16(wire, &mut offset)? as usize;
        let report_to_eid = std::str::from_utf8(take_slice(wire, &mut offset, rep_len)?)
            .map_err(|_| CoreError::Malformed)?
            .to_string();

        // Creation Time & Lifetime
        let time_ms = take_u64(wire, &mut offset)?;
        let sequence = take_u64(wire, &mut offset)?;
        let lifetime_ms = take_u64(wire, &mut offset)?;
        if lifetime_ms == 0 {
            return Err(CoreError::Malformed);
        }

        // Canonical Blocks
        let hop_limit = take_u32(wire, &mut offset)?;
        let hop_count = take_u32(wire, &mut offset)?;
        if hop_limit == 0 || hop_count > hop_limit {
            return Err(CoreError::Malformed);
        }
        let age_ms = take_u64(wire, &mut offset)?;

        // Previous Node
        let pn_flag = take_u8(wire, &mut offset)?;
        let previous_node = match pn_flag {
            0 => None,
            1 => {
                let pn_len = take_u16(wire, &mut offset)? as usize;
                let pn = std::str::from_utf8(take_slice(wire, &mut offset, pn_len)?)
                    .map_err(|_| CoreError::Malformed)?
                    .to_string();
                Some(pn)
            }
            _ => return Err(CoreError::Malformed),
        };

        // Security Block or Payload
        let sec_flag = take_u8(wire, &mut offset)?;
        let (security, payload) = match sec_flag {
            1 => {
                let kem_ct = take_slice(wire, &mut offset, MLKEM_CT)?.to_vec();
                let nonce: [u8; 12] = take_slice(wire, &mut offset, 12)?
                    .try_into()
                    .map_err(|_| CoreError::Malformed)?;
                let ct_len = take_u32(wire, &mut offset)? as usize;
                let ciphertext = take_slice(wire, &mut offset, ct_len)?.to_vec();
                let sender_mldsa_pub = take_slice(wire, &mut offset, MLDSA87_PK)?.to_vec();
                let mldsa_signature = take_slice(wire, &mut offset, MLDSA87_SIG)?.to_vec();

                (
                    Some(Dtn0RttSecurityBlock {
                        kem_ct,
                        nonce,
                        ciphertext,
                        sender_mldsa_pub,
                        mldsa_signature,
                    }),
                    None,
                )
            }
            0 => {
                let pl_len = take_u32(wire, &mut offset)? as usize;
                let payload = take_slice(wire, &mut offset, pl_len)?.to_vec();
                (None, Some(payload))
            }
            _ => return Err(CoreError::Malformed),
        };

        if offset != wire.len() {
            return Err(CoreError::Malformed);
        }

        Ok(Self {
            primary: DtnPrimaryBlock {
                version,
                flags,
                crc_type,
                destination_eid,
                source_eid,
                report_to_eid,
                creation_time: DtnCreationTimestamp { time_ms, sequence },
                lifetime_ms,
            },
            hop_count: DtnHopCountBlock {
                hop_limit,
                hop_count,
            },
            bundle_age: DtnBundleAgeBlock { age_ms },
            previous_node,
            security,
            payload,
        })
    }
}

/// Generate a computationally indistinguishable `BP7AN1` anonymous decoy envelope
/// (`[DTN_ANON_MAGIC | valid fresh ML-KEM-1024 ct | CSPRNG bytes]`) of exact `bucket_bytes` size
/// for dead-drop / bulletin-board cover padding.
pub fn generate_anonymous_decoy(bucket_bytes: usize) -> Result<Vec<u8>, CoreError> {
    if !(DTN_ANON_MIN_BUCKET..=32 * 1024 * 1024).contains(&bucket_bytes) {
        return Err(CoreError::Oversize);
    }
    let ephem = DtnMlKemKeypair::generate()?;
    let (kem_ct, _) =
        crate::kem::encapsulate_mlkem(&ephem.ek_bytes).map_err(|_| CoreError::Malformed)?;
    let mut out = vec![0u8; bucket_bytes];
    out[0..6].copy_from_slice(DTN_ANON_MAGIC);
    out[6..6 + MLKEM_CT].copy_from_slice(&kem_ct);
    getrandom::fill(&mut out[6 + MLKEM_CT..]).map_err(|_| CoreError::Malformed)?;
    Ok(out)
}

/// Wire magic for hardened 2027+ `BP7AN2` dual-KEM + dual-PQ-sig fixed 96 KiB sealed bundle.
pub const DTN_ANON_V2_MAGIC: &[u8; 6] = b"BP7AN2";
/// Uniform fixed wire container size for `BP7AN2` (`96 KiB = 98,304 B`).
pub const DTN_ANON_V2_BUCKET_BYTES: usize = 98_304;
const BP7AN2_ETM_OVERHEAD: usize =
    crate::aead::ETM_NONCE_LEN + crate::aead::ETM_TAG_LEN;
const BP7AN2_INNER_HDR_BYTES: usize = 1
    + 4
    + MLDSA87_PK
    + MLDSA87_SIG
    + crate::auth::SLHDSA256S_PK
    + crate::auth::SLHDSA256S_SIG;
const BP7AN2_PLAINTEXT_FRAME_BYTES: usize = DTN_ANON_V2_BUCKET_BYTES
    - 6
    - MLKEM_CT
    - crate::kex_combiner::HQC256_CT_LEN
    - BP7AN2_ETM_OVERHEAD;
/// Maximum canonical `DtnBundle` bytes inside a single fixed 96 KiB `BP7AN2` container.
pub const BP7AN2_MAX_INNER_BUNDLE_BYTES: usize =
    BP7AN2_PLAINTEXT_FRAME_BYTES - BP7AN2_INNER_HDR_BYTES;
const BP7AN2_FLAG_OTP_MASKED: u8 = 0x01;
const BP7AN2_SIGN_DOMAIN: &[u8] = b"ST2027-BP7AN2-INNER-SIGN-v1";

impl DtnBundle {
    /// Construct an unsealed plaintext `DtnBundle` (ready for inner `BP7AN2` envelope sealing).
    #[allow(clippy::too_many_arguments)]
    pub fn new_plaintext(
        source_eid: &str,
        destination_eid: &str,
        report_to_eid: &str,
        creation_time_ms: u64,
        sequence: u64,
        lifetime_ms: u64,
        hop_limit: u32,
        payload: &[u8],
    ) -> Result<Self, CoreError> {
        if hop_limit == 0 || lifetime_ms == 0 {
            return Err(CoreError::Malformed);
        }
        Ok(Self {
            primary: DtnPrimaryBlock {
                version: BP_VERSION_7,
                flags: FLAG_NOT_FRAGMENTED,
                crc_type: 0,
                destination_eid: destination_eid.to_string(),
                source_eid: source_eid.to_string(),
                report_to_eid: report_to_eid.to_string(),
                creation_time: DtnCreationTimestamp {
                    time_ms: creation_time_ms,
                    sequence,
                },
                lifetime_ms,
            },
            hop_count: DtnHopCountBlock {
                hop_limit,
                hop_count: 0,
            },
            bundle_age: DtnBundleAgeBlock { age_ms: 0 },
            previous_node: None,
            security: None,
            payload: Some(payload.to_vec()),
        })
    }

    /// Seal a plaintext `DtnBundle` into an exact uniform `98,304 B` (`96 KiB`) `BP7AN2` envelope:
    /// - Inner dual signatures: `ML-DSA-87` + FIPS 205 `SLH-DSA-SHA2-256s` (`Sign-then-Encrypt`).
    /// - Optional physical One-Time Pad (`otp_pad`) XOR-masking over the inner bundle.
    /// - Dual KEM (`ML-KEM-1024` + NIST Level 5 `HQC-256`) + optional 32+ byte OOB PSK combined
    ///   via NIST SP 800-227 IND-CCA2 `KeyCombine`.
    /// - Symmetric framing: Encrypt-then-MAC `AES-256-CTR + HMAC-SHA-384`.
    pub fn seal_anonymous_v2(
        &self,
        recipient_mlkem_ek: &[u8],
        recipient_hqc_ek: &[u8],
        sender_mldsa_signer: &crate::auth::AuthSigner,
        sender_slh_sk: &crate::auth::SlhDsa256sSigningKey,
        psk_oob: Option<&[u8]>,
        otp_pad: Option<&[u8]>,
    ) -> Result<Vec<u8>, CoreError> {
        use zeroize::Zeroizing;

        if self.security.is_some() || self.payload.is_none() {
            return Err(CoreError::Malformed);
        }
        let inner_wire = self.try_to_bytes()?;
        if inner_wire.len() > BP7AN2_MAX_INNER_BUNDLE_BYTES {
            return Err(CoreError::Oversize);
        }

        let mldsa_pk_vec = sender_mldsa_signer.verifying_bytes();
        if mldsa_pk_vec.len() != MLDSA87_PK {
            return Err(CoreError::Malformed);
        }
        let mldsa_sig = sender_mldsa_signer.sign(BP7AN2_SIGN_DOMAIN, &inner_wire)?;
        if mldsa_sig.len() != MLDSA87_SIG {
            return Err(CoreError::Malformed);
        }

        let slh_vk = sender_slh_sk.verifying_key().to_bytes();
        if slh_vk.len() != crate::auth::SLHDSA256S_PK {
            return Err(CoreError::Malformed);
        }
        let slh_sig = sender_slh_sk.sign(BP7AN2_SIGN_DOMAIN, &inner_wire)?;
        if slh_sig.len() != crate::auth::SLHDSA256S_SIG {
            return Err(CoreError::Malformed);
        }

        let mut flags = 0u8;
        let mut stored_inner = Zeroizing::new(inner_wire);
        if let Some(otp) = otp_pad {
            if otp.len() < stored_inner.len() {
                return Err(CoreError::Malformed);
            }
            flags |= BP7AN2_FLAG_OTP_MASKED;
            for (b, k) in stored_inner.iter_mut().zip(otp.iter()) {
                *b ^= *k;
            }
        }

        let mut frame = Zeroizing::new(vec![0u8; BP7AN2_PLAINTEXT_FRAME_BYTES]);
        frame[0] = flags;
        frame[1..5].copy_from_slice(&(stored_inner.len() as u32).to_be_bytes());
        let mut off = 5;
        frame[off..off + MLDSA87_PK].copy_from_slice(&mldsa_pk_vec);
        off += MLDSA87_PK;
        frame[off..off + MLDSA87_SIG].copy_from_slice(&mldsa_sig);
        off += MLDSA87_SIG;
        frame[off..off + crate::auth::SLHDSA256S_PK].copy_from_slice(&slh_vk);
        off += crate::auth::SLHDSA256S_PK;
        frame[off..off + crate::auth::SLHDSA256S_SIG].copy_from_slice(&slh_sig);
        off += crate::auth::SLHDSA256S_SIG;
        frame[off..off + stored_inner.len()].copy_from_slice(&stored_inner);
        off += stored_inner.len();
        if off < BP7AN2_PLAINTEXT_FRAME_BYTES {
            getrandom::fill(&mut frame[off..]).map_err(|_| CoreError::OsRandom)?;
        }

        let (mlkem_ct, ss_mlkem) = crate::kem::encapsulate_mlkem(recipient_mlkem_ek)
            .map_err(|_| CoreError::Malformed)?;
        if mlkem_ct.len() != MLKEM_CT {
            return Err(CoreError::Malformed);
        }
        let (hqc_ct, ss_hqc) = crate::kex_combiner::Hqc256Keypair::encapsulate(recipient_hqc_ek)
            .map_err(|_| CoreError::Malformed)?;
        if hqc_ct.len() != crate::kex_combiner::HQC256_CT_LEN {
            return Err(CoreError::Malformed);
        }

        let mut pk_bind = Vec::with_capacity(recipient_mlkem_ek.len() + recipient_hqc_ek.len());
        pk_bind.extend_from_slice(recipient_mlkem_ek);
        pk_bind.extend_from_slice(recipient_hqc_ek);
        let mut ct_bind = Vec::with_capacity(mlkem_ct.len() + hqc_ct.len());
        ct_bind.extend_from_slice(&mlkem_ct);
        ct_bind.extend_from_slice(&hqc_ct);

        let okm = crate::kex_combiner::sp800_227_key_combine(
            b"BP7AN2-SEALING-v1",
            ss_mlkem.as_slice(),
            &*ss_hqc,
            psk_oob,
            &pk_bind,
            &ct_bind,
        )
        .map_err(|_| CoreError::Malformed)?;
        let mut etm_key = Zeroizing::new([0u8; 32]);
        etm_key.copy_from_slice(&okm[..32]);

        let etm_blob = crate::aead::seal_etm_blob(&etm_key, &ct_bind, &frame)
            .map_err(|_| CoreError::Malformed)?;

        let mut out = Vec::with_capacity(DTN_ANON_V2_BUCKET_BYTES);
        out.extend_from_slice(DTN_ANON_V2_MAGIC);
        out.extend_from_slice(&mlkem_ct);
        out.extend_from_slice(&hqc_ct);
        out.extend_from_slice(&etm_blob);
        if out.len() != DTN_ANON_V2_BUCKET_BYTES {
            return Err(CoreError::Malformed);
        }
        Ok(out)
    }

    /// Open and fail-closed verify a `98,304 B` (`96 KiB`) `BP7AN2` envelope with pinned keys.
    ///
    /// Executes BOTH `ML-KEM-1024` and `HQC-256` decapsulation + SP 800-227 `KeyCombine` +
    /// constant-time `HMAC-SHA-384` verification before revealing whether authentication passed.
    #[allow(clippy::too_many_arguments)]
    pub fn open_anonymous_v2_pinned(
        wire: &[u8],
        recipient_mlkem_dk: &DecapsulationKey<MlKem1024>,
        recipient_mlkem_ek: &[u8],
        recipient_hqc_sk: &crate::kex_combiner::Hqc256Keypair,
        sender_mldsa_pk_pin: &[u8],
        sender_slh_pk_pin: &[u8],
        psk_oob: Option<&[u8]>,
        otp_pad: Option<&[u8]>,
    ) -> Result<(Self, Vec<u8>), CoreError> {
        use zeroize::Zeroizing;

        if wire.len() != DTN_ANON_V2_BUCKET_BYTES || !ct_eq(&wire[..6], DTN_ANON_V2_MAGIC) {
            return Err(CoreError::Malformed);
        }
        if sender_mldsa_pk_pin.len() != MLDSA87_PK
            || sender_slh_pk_pin.len() != crate::auth::SLHDSA256S_PK
            || recipient_mlkem_ek.len() != crate::kem::MLKEM_PK
        {
            return Err(CoreError::Malformed);
        }

        let mlkem_ct = &wire[6..6 + MLKEM_CT];
        let hqc_ct = &wire[6 + MLKEM_CT..6 + MLKEM_CT + crate::kex_combiner::HQC256_CT_LEN];
        let etm_blob = &wire[6 + MLKEM_CT + crate::kex_combiner::HQC256_CT_LEN..];

        // Constant-order dual KEM decapsulation: run both even when one might reject implicitly.
        let mlkem_ct_arr: [u8; MLKEM_CT] = mlkem_ct.try_into().map_err(|_| CoreError::Malformed)?;
        let mlkem_ct_typed: Ciphertext<MlKem1024> = mlkem_ct_arr.into();
        let ss_mlkem: SharedKey<MlKem1024> = recipient_mlkem_dk.decapsulate(&mlkem_ct_typed);
        let ss_hqc = recipient_hqc_sk
            .decapsulate(hqc_ct)
            .map_err(|_| CoreError::Malformed)?;

        let recipient_hqc_ek = recipient_hqc_sk.public_key_bytes();
        let mut pk_bind = Vec::with_capacity(recipient_mlkem_ek.len() + recipient_hqc_ek.len());
        pk_bind.extend_from_slice(recipient_mlkem_ek);
        pk_bind.extend_from_slice(&recipient_hqc_ek);
        let mut ct_bind = Vec::with_capacity(mlkem_ct.len() + hqc_ct.len());
        ct_bind.extend_from_slice(mlkem_ct);
        ct_bind.extend_from_slice(hqc_ct);

        let okm = crate::kex_combiner::sp800_227_key_combine(
            b"BP7AN2-SEALING-v1",
            ss_mlkem.as_slice(),
            &*ss_hqc,
            psk_oob,
            &pk_bind,
            &ct_bind,
        )
        .map_err(|_| CoreError::Malformed)?;
        let mut etm_key = Zeroizing::new([0u8; 32]);
        etm_key.copy_from_slice(&okm[..32]);

        let frame = Zeroizing::new(
            crate::aead::open_etm_blob(&etm_key, &ct_bind, etm_blob)
                .map_err(|_| CoreError::BadSignature)?,
        );
        if frame.len() != BP7AN2_PLAINTEXT_FRAME_BYTES {
            return Err(CoreError::Malformed);
        }

        let flags = frame[0];
        let inner_len = u32::from_be_bytes(
            frame[1..5]
                .try_into()
                .map_err(|_| CoreError::Malformed)?,
        ) as usize;
        if inner_len == 0 || inner_len > BP7AN2_MAX_INNER_BUNDLE_BYTES {
            return Err(CoreError::Malformed);
        }

        let mut off = 5;
        let mldsa_pk = &frame[off..off + MLDSA87_PK];
        off += MLDSA87_PK;
        let mldsa_sig = &frame[off..off + MLDSA87_SIG];
        off += MLDSA87_SIG;
        let slh_pk = &frame[off..off + crate::auth::SLHDSA256S_PK];
        off += crate::auth::SLHDSA256S_PK;
        let slh_sig = &frame[off..off + crate::auth::SLHDSA256S_SIG];
        off += crate::auth::SLHDSA256S_SIG;

        if !ct_eq(mldsa_pk, sender_mldsa_pk_pin) || !ct_eq(slh_pk, sender_slh_pk_pin) {
            return Err(CoreError::BadSignature);
        }

        let mut inner_wire = Zeroizing::new(frame[off..off + inner_len].to_vec());
        if (flags & BP7AN2_FLAG_OTP_MASKED) != 0 {
            let otp = otp_pad.ok_or(CoreError::AuthRequired)?;
            if otp.len() < inner_wire.len() {
                return Err(CoreError::Malformed);
            }
            for (b, k) in inner_wire.iter_mut().zip(otp.iter()) {
                *b ^= *k;
            }
        }

        let mldsa_vk = crate::auth::Mldsa87VerifyingKey::from_bytes(mldsa_pk)?;
        mldsa_vk.verify(BP7AN2_SIGN_DOMAIN, &inner_wire, mldsa_sig)?;
        let slh_vk = crate::auth::SlhDsa256sVerifyingKey::from_bytes(slh_pk)?;
        slh_vk.verify(BP7AN2_SIGN_DOMAIN, &inner_wire, slh_sig)?;

        let bundle = DtnBundle::from_bytes(&inner_wire)?;
        if bundle.security.is_some() {
            return Err(CoreError::Malformed);
        }
        let payload = bundle.payload.clone().ok_or(CoreError::Malformed)?;
        Ok((bundle, payload))
    }
}

/// Generate a uniform `98,304 B` (`96 KiB`) `BP7AN2` decoy envelope computationally
/// indistinguishable from a real dual-KEM `BP7AN2` sealed bundle.
pub fn generate_anonymous_v2_decoy() -> Result<Vec<u8>, CoreError> {
    let ephem_ml = DtnMlKemKeypair::generate()?;
    let (mlkem_ct, _) =
        crate::kem::encapsulate_mlkem(&ephem_ml.ek_bytes).map_err(|_| CoreError::Malformed)?;
    let (hqc_ek, _) =
        crate::kex_combiner::Hqc256Keypair::generate().map_err(|_| CoreError::Malformed)?;
    let (hqc_ct, _) = crate::kex_combiner::Hqc256Keypair::encapsulate(&hqc_ek)
        .map_err(|_| CoreError::Malformed)?;
        let mut out = vec![0u8; DTN_ANON_V2_BUCKET_BYTES];
    out[0..6].copy_from_slice(DTN_ANON_V2_MAGIC);
    out[6..6 + MLKEM_CT].copy_from_slice(&mlkem_ct);
    out[6 + MLKEM_CT..6 + MLKEM_CT + crate::kex_combiner::HQC256_CT_LEN]
        .copy_from_slice(&hqc_ct);
    getrandom::fill(&mut out[6 + MLKEM_CT + crate::kex_combiner::HQC256_CT_LEN..])
        .map_err(|_| CoreError::OsRandom)?;
    Ok(out)
}

/// Wire magic for authenticated multi-epoch `BP7AN2` payload shards.
pub const DTN_V2_SHARD_MAGIC: &[u8; 8] = b"BP2SHARD";
/// Plaintext chunk capacity per `BP7AN2` shard (`32 KiB`, leaving >12 KiB EID headroom inside 96 KiB bundle).
pub const DTN_V2_SHARD_DATA_CAP: usize = 32_768;
/// Header layout: `magic(8) | transfer_id(16) | idx(4) | total_shards(4) | total_len(8) | sha384(48)`.
pub const DTN_V2_SHARD_HDR_BYTES: usize = 8 + 16 + 4 + 4 + 8 + 48;
/// Maximum shards supported per transfer (256 MiB logical cap per transfer).
pub const DTN_V2_MAX_SHARDS: usize = 8192;

/// Split an arbitrary-size payload into fixed-capacity authenticated shard payloads suitable
/// for independent `98,304 B` `BP7AN2` sealing across consecutive mix epochs.
pub fn shard_payload_v2(payload: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
    use sha2::{Digest, Sha384};

    let mut transfer_id = [0u8; 16];
    getrandom::fill(&mut transfer_id).map_err(|_| CoreError::OsRandom)?;

    let mut h = Sha384::new();
    h.update(payload);
    let digest: [u8; 48] = h.finalize().into();

    let total_shards = payload.len().max(1).div_ceil(DTN_V2_SHARD_DATA_CAP);
    if total_shards > DTN_V2_MAX_SHARDS {
        return Err(CoreError::Oversize);
    }
    let total_len = payload.len() as u64;

    let mut out = Vec::with_capacity(total_shards);
    for idx in 0..total_shards {
        let start = idx * DTN_V2_SHARD_DATA_CAP;
        let end = (start + DTN_V2_SHARD_DATA_CAP).min(payload.len());
        let chunk = &payload[start..end];
        let mut frame = Vec::with_capacity(DTN_V2_SHARD_HDR_BYTES + chunk.len());
        frame.extend_from_slice(DTN_V2_SHARD_MAGIC);
        frame.extend_from_slice(&transfer_id);
        frame.extend_from_slice(&(idx as u32).to_be_bytes());
        frame.extend_from_slice(&(total_shards as u32).to_be_bytes());
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&digest);
        frame.extend_from_slice(chunk);
        out.push(frame);
    }
    Ok(out)
}

/// Verify shard headers, deduplicate/check completeness, reassemble in order, and verify
/// the whole-payload SHA-384 digest in constant time.
pub fn reassemble_shards_v2(shards: &[Vec<u8>]) -> Result<Vec<u8>, CoreError> {
    use sha2::{Digest, Sha384};

    if shards.is_empty() || shards.len() > DTN_V2_MAX_SHARDS {
        return Err(CoreError::Malformed);
    }
    let first = &shards[0];
    if first.len() < DTN_V2_SHARD_HDR_BYTES || &first[..8] != DTN_V2_SHARD_MAGIC {
        return Err(CoreError::Malformed);
    }
    let transfer_id = &first[8..24];
    let total_shards = u32::from_be_bytes(first[28..32].try_into().unwrap()) as usize;
    let total_len = u64::from_be_bytes(first[32..40].try_into().unwrap()) as usize;
    let expected_digest = &first[40..88];

    if total_shards == 0
        || total_shards > DTN_V2_MAX_SHARDS
        || shards.len() != total_shards
        || total_len > DTN_V2_MAX_SHARDS * DTN_V2_SHARD_DATA_CAP
    {
        return Err(CoreError::Malformed);
    }

    let mut ordered: Vec<Option<&[u8]>> = vec![None; total_shards];
    for shard in shards {
        if shard.len() < DTN_V2_SHARD_HDR_BYTES || &shard[..8] != DTN_V2_SHARD_MAGIC {
            return Err(CoreError::Malformed);
        }
        if !ct_eq(&shard[8..24], transfer_id)
            || u32::from_be_bytes(shard[28..32].try_into().unwrap()) as usize != total_shards
            || u64::from_be_bytes(shard[32..40].try_into().unwrap()) as usize != total_len
            || !ct_eq(&shard[40..88], expected_digest)
        {
            return Err(CoreError::Malformed);
        }
        let idx = u32::from_be_bytes(shard[24..28].try_into().unwrap()) as usize;
        if idx >= total_shards || ordered[idx].is_some() {
            return Err(CoreError::Malformed);
        }
        ordered[idx] = Some(&shard[DTN_V2_SHARD_HDR_BYTES..]);
    }

    let mut restored = Vec::with_capacity(total_len);
    for slot in ordered {
        let chunk = slot.ok_or(CoreError::Malformed)?;
        if chunk.len() > DTN_V2_SHARD_DATA_CAP {
            return Err(CoreError::Oversize);
        }
        restored.extend_from_slice(chunk);
    }
    if restored.len() != total_len {
        return Err(CoreError::Malformed);
    }
    let mut h = Sha384::new();
    h.update(&restored);
    let actual_digest: [u8; 48] = h.finalize().into();
    if !ct_eq(&actual_digest, expected_digest) {
        return Err(CoreError::BadSignature);
    }
    Ok(restored)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_0rtt_bundle_roundtrip() {
        // Setup recipient ML-KEM-1024 keypair
        let recipient_keypair = DtnMlKemKeypair::generate().unwrap();

        // Setup sender ML-DSA-87 signing keypair
        let (sender_sk, sender_vk) = Mldsa87SigningKey::generate().unwrap();
        let sender_pk = sender_vk.to_bytes();

        let payload = b"STRATCOM-EAM-DIRECTIVE-ALPHA-7782";

        let bundle = DtnBundle::create_0rtt(
            "dtn://norad-silo-01/command",
            "dtn://stratcom-sub-04/ops",
            "dtn://norad-silo-01/reports",
            1700000000000,
            42,
            3600000,
            16,
            &recipient_keypair.ek_bytes,
            &sender_sk,
            &sender_pk,
            payload,
        )
        .unwrap();

        // Serialize to wire
        let wire = bundle.to_bytes();

        // Deserialize from wire
        let deserialized = DtnBundle::from_bytes(&wire).unwrap();
        assert_eq!(
            deserialized.primary.source_eid,
            "dtn://norad-silo-01/command"
        );
        assert_eq!(
            deserialized.primary.destination_eid,
            "dtn://stratcom-sub-04/ops"
        );
        assert_eq!(deserialized.hop_count.hop_limit, 16);
        assert_eq!(deserialized.hop_count.hop_count, 0);

        // Open 0-RTT envelope
        let decrypted = deserialized.open_0rtt(&recipient_keypair.dk).unwrap();
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn test_hop_limit_enforcement() {
        let recipient_keypair = DtnMlKemKeypair::generate().unwrap();
        let (sender_sk, sender_vk) = Mldsa87SigningKey::generate().unwrap();

        let mut bundle = DtnBundle::create_0rtt(
            "dtn://ground-station-1",
            "dtn://sat-relay-9",
            "dtn://ground-station-1/rep",
            1700000000000,
            1,
            3600000,
            2, // Hop limit 2
            &recipient_keypair.ek_bytes,
            &sender_sk,
            &sender_vk.to_bytes(),
            b"test",
        )
        .unwrap();

        assert!(bundle
            .process_hop(1700000001000, 50, "dtn://relay-node-1")
            .is_ok());
        assert_eq!(bundle.hop_count.hop_count, 1);

        assert!(bundle
            .process_hop(1700000002000, 60, "dtn://relay-node-2")
            .is_ok());
        assert_eq!(bundle.hop_count.hop_count, 2);

        // Third hop must fail closed because hop_count (2) >= hop_limit (2)
        let res = bundle.process_hop(1700000003000, 40, "dtn://relay-node-3");
        assert!(res.is_err());
    }

    #[test]
    fn test_lifetime_expiration() {
        let recipient_keypair = DtnMlKemKeypair::generate().unwrap();
        let (sender_sk, sender_vk) = Mldsa87SigningKey::generate().unwrap();

        let mut bundle = DtnBundle::create_0rtt(
            "dtn://ground-station-1",
            "dtn://sat-relay-9",
            "dtn://ground-station-1/rep",
            1700000000000,
            1,
            5000, // 5 second lifetime
            10,
            &recipient_keypair.ek_bytes,
            &sender_sk,
            &sender_vk.to_bytes(),
            b"test",
        )
        .unwrap();

        // 6 seconds later -> expired
        let res = bundle.process_hop(1700000006000, 10, "dtn://relay-node-1");
        assert_eq!(res, Err(CoreError::Stale));
    }

    #[test]
    fn test_tampered_ciphertext_fails() {
        let recipient_keypair = DtnMlKemKeypair::generate().unwrap();
        let (sender_sk, sender_vk) = Mldsa87SigningKey::generate().unwrap();

        let mut bundle = DtnBundle::create_0rtt(
            "dtn://ground-station-1",
            "dtn://sat-relay-9",
            "dtn://ground-station-1/rep",
            1700000000000,
            1,
            60000,
            10,
            &recipient_keypair.ek_bytes,
            &sender_sk,
            &sender_vk.to_bytes(),
            b"test",
        )
        .unwrap();

        // Tamper with ciphertext
        if let Some(ref mut sec) = bundle.security {
            sec.ciphertext[0] ^= 0xFF;
        }

        let res = bundle.open_0rtt(&recipient_keypair.dk);
        assert!(res.is_err());
    }

    #[test]
    fn test_dk_serialization() {
        let (dk, _ek) = MlKem1024::generate_keypair();
        let seed = dk.to_bytes();
        assert_eq!(seed.len(), 64);
        let dk2 = DecapsulationKey::<MlKem1024>::new(&seed);
        assert_eq!(dk2.to_bytes().as_slice(), seed.as_slice());
        let dk3 = DtnMlKemKeypair::decapsulation_key_from_seed(seed.as_slice()).unwrap();
        assert_eq!(dk3.to_bytes().as_slice(), seed.as_slice());
    }

    #[test]
    fn test_open_0rtt_pinned_rejects_spoofed_sender() {
        let recipient = DtnMlKemKeypair::generate().unwrap();
        let (good_sk, good_vk) = Mldsa87SigningKey::generate().unwrap();
        let (attacker_sk, _attacker_vk) = Mldsa87SigningKey::generate().unwrap();

        let forged = DtnBundle::create_0rtt_with_signer(
            "dtn://spoof",
            "dtn://dest",
            "dtn://spoof/rep",
            1700000000000,
            7,
            60000,
            8,
            &recipient.ek_bytes,
            &AuthSigner::SoftwareOrTpmUnsealed(attacker_sk),
            b"spoofed payload",
        )
        .unwrap();

        assert_eq!(
            forged.open_0rtt_pinned(&recipient.dk, &good_vk.to_bytes()),
            Err(CoreError::KeyMismatch)
        );

        let authentic = DtnBundle::create_0rtt_with_signer(
            "dtn://alpha",
            "dtn://bravo",
            "dtn://alpha/rep",
            1700000000000,
            8,
            60000,
            8,
            &recipient.ek_bytes,
            &AuthSigner::SoftwareOrTpmUnsealed(good_sk),
            b"authentic 0rtt dead-drop",
        )
        .unwrap();

        assert_eq!(
            authentic
                .open_0rtt_pinned(&recipient.dk, &good_vk.to_bytes())
                .unwrap(),
            b"authentic 0rtt dead-drop"
        );
    }

    #[test]
    fn test_anonymous_sealed_sender_hides_metadata_and_indistinguishable_decoy() {
        let recipient = DtnMlKemKeypair::generate().unwrap();
        let recipient2 = DtnMlKemKeypair::generate().unwrap();
        let (sender_sk, sender_vk) = Mldsa87SigningKey::generate().unwrap();
        let (attacker_sk, attacker_vk) = Mldsa87SigningKey::generate().unwrap();
        let sender_pk = sender_vk.to_bytes();

        let short = DtnBundle::create_0rtt_with_signer(
            "dtn://secret-station-alpha",
            "dtn://secret-sub-bravo",
            "dtn://secret-station-alpha/rep",
            1700000000123,
            99,
            60000,
            8,
            &recipient.ek_bytes,
            &AuthSigner::SoftwareOrTpmUnsealed(sender_sk),
            b"X",
        )
        .unwrap();
        let long = DtnBundle::create_0rtt_with_signer(
            "dtn://other",
            "dtn://dest2",
            "dtn://other/rep",
            1700000000123,
            100,
            60000,
            8,
            &recipient.ek_bytes,
            &AuthSigner::SoftwareOrTpmUnsealed(attacker_sk),
            &[0x41u8; 900],
        )
        .unwrap();

        let w_short = short.to_anonymous_bytes(&recipient.ek_bytes, None).unwrap();
        let w_long = long.to_anonymous_bytes(&recipient.ek_bytes, None).unwrap();
        let decoy = generate_anonymous_decoy(DTN_ANON_MIN_BUCKET).unwrap();

        // Identical fixed 16384B wire buckets across distinct payload lengths and decoys.
        assert_eq!(w_short.len(), DTN_ANON_MIN_BUCKET);
        assert_eq!(w_long.len(), DTN_ANON_MIN_BUCKET);
        assert_eq!(decoy.len(), DTN_ANON_MIN_BUCKET);
        assert_eq!(&w_short[..6], DTN_ANON_MAGIC);
        assert_eq!(&decoy[..6], DTN_ANON_MAGIC);

        // Zero plaintext leakage of EIDs, inner magic, or sender ML-DSA-87 public key.
        assert!(!w_short.windows(DTN_MAGIC.len()).any(|w| w == DTN_MAGIC));
        assert!(!w_short
            .windows(24)
            .any(|w| w == b"dtn://secret-station-alp"));
        assert!(!w_short.windows(22).any(|w| w == b"dtn://secret-sub-bravo"));
        assert!(!w_short.windows(64).any(|w| w == &sender_pk[..64]));

        // Authorized recipient + pinned sender opens cleanly.
        let (opened_bundle, pt) =
            DtnBundle::from_anonymous_bytes_pinned(&w_short, &recipient.dk, &sender_pk).unwrap();
        assert_eq!(pt, b"X");
        assert_eq!(
            opened_bundle.primary.source_eid,
            "dtn://secret-station-alpha"
        );

        // Wrong recipient dk fails closed; wrong pinned sender PK fails closed; decoy fails closed.
        assert!(
            DtnBundle::from_anonymous_bytes_pinned(&w_short, &recipient2.dk, &sender_pk).is_err()
        );
        assert!(DtnBundle::from_anonymous_bytes_pinned(
            &w_short,
            &recipient.dk,
            &attacker_vk.to_bytes()
        )
        .is_err());
        assert!(DtnBundle::from_anonymous_bytes_pinned(&decoy, &recipient.dk, &sender_pk).is_err());
    }

    #[test]
    fn from_bytes_rejects_malformed_and_truncated_inputs_without_panic() {
        let recipient = DtnMlKemKeypair::generate().unwrap();
        let (sender_sk, _sender_vk) = Mldsa87SigningKey::generate().unwrap();
        let signer = AuthSigner::SoftwareOrTpmUnsealed(sender_sk);

        assert!(DtnBundle::create_0rtt_with_signer(
            "dtn://src",
            "dtn://dst",
            "dtn://rep",
            1_700_000_000_000,
            1,
            60_000,
            0,
            &recipient.ek_bytes,
            &signer,
            b"hop-zero",
        )
        .is_err());

        let valid = DtnBundle::create_0rtt_with_signer(
            "dtn://src",
            "dtn://dst",
            "dtn://rep",
            1_700_000_000_000,
            2,
            60_000,
            8,
            &recipient.ek_bytes,
            &signer,
            b"corpus",
        )
        .unwrap();
        let wire = valid.to_bytes();

        for prefix_len in 0..wire.len() {
            assert!(
                DtnBundle::from_bytes(&wire[..prefix_len]).is_err(),
                "truncated prefix_len={prefix_len} must return Err without panic"
            );
        }

        let mut trailing = wire.clone();
        trailing.push(0xAA);
        assert!(DtnBundle::from_bytes(&trailing).is_err());

        // Set hop_count (bytes at primary + 4..8 before age) > hop_limit by crafting clean payload bundle.
        let mut hop_bad = valid.clone();
        hop_bad.hop_count.hop_limit = 2;
        hop_bad.hop_count.hop_count = 3;
        let hop_bad_wire = hop_bad.to_bytes();
        assert!(DtnBundle::from_bytes(&hop_bad_wire).is_err());

        let mut hop_zero = valid.clone();
        hop_zero.hop_count.hop_limit = 0;
        let hop_zero_wire = hop_zero.to_bytes();
        assert!(DtnBundle::from_bytes(&hop_zero_wire).is_err());

        // Find pn_flag offset (after EIDs + 24 bytes creation/lifetime + 16 bytes hop/age) and test invalid flag = 2.
        let pn_flag_off = 6 + 1 + 8 + 1 + (2 + 9) + (2 + 9) + (2 + 9) + 24 + 16;
        let mut bad_pn_flag = wire.clone();
        bad_pn_flag[pn_flag_off] = 2;
        assert!(DtnBundle::from_bytes(&bad_pn_flag).is_err());

        let mut bad_sec_flag = wire;
        bad_sec_flag[pn_flag_off + 1] = 2;
        assert!(DtnBundle::from_bytes(&bad_sec_flag).is_err());
    }

    #[test]
    fn bp7an2_seal_open_roundtrip_otp_and_tamper_guards() {
        let recipient_ml = DtnMlKemKeypair::generate().unwrap();
        let recipient_ml2 = DtnMlKemKeypair::generate().unwrap();
        let (hqc_ek, hqc_sk) = crate::kex_combiner::Hqc256Keypair::generate().unwrap();
        let (sender_mldsa_sk, sender_mldsa_vk) = Mldsa87SigningKey::generate().unwrap();
        let signer = AuthSigner::SoftwareOrTpmUnsealed(sender_mldsa_sk);
        let (sender_slh_sk, sender_slh_vk) = crate::auth::SlhDsa256sSigningKey::generate().unwrap();
        let (_, attacker_slh_vk) = crate::auth::SlhDsa256sSigningKey::generate().unwrap();
        let psk = [0x9Au8; 32];
        let otp = [0x5Cu8; 1024];

        let bundle = DtnBundle::new_plaintext(
            "dtn://secret-silo-01",
            "dtn://secret-sub-09",
            "dtn://secret-silo-01",
            1_700_000_000_000,
            7,
            60_000,
            8,
            b"STRATEGIC-EAM-2027-V2",
        )
        .unwrap();

        let wire = bundle
            .seal_anonymous_v2(
                &recipient_ml.ek_bytes,
                &hqc_ek,
                &signer,
                &sender_slh_sk,
                Some(&psk),
                Some(&otp),
            )
            .unwrap();
        assert_eq!(wire.len(), DTN_ANON_V2_BUCKET_BYTES);
        assert!(wire.starts_with(DTN_ANON_V2_MAGIC));
        assert!(!wire.windows(16).any(|w| w == b"dtn://secret-sil"));
        assert!(!wire.windows(32).any(|w| w == &sender_slh_vk.to_bytes()[..32]));

        let (opened, pt) = DtnBundle::open_anonymous_v2_pinned(
            &wire,
            &recipient_ml.dk,
            &recipient_ml.ek_bytes,
            &hqc_sk,
            &sender_mldsa_vk.to_bytes(),
            &sender_slh_vk.to_bytes(),
            Some(&psk),
            Some(&otp),
        )
        .unwrap();
        assert_eq!(pt, b"STRATEGIC-EAM-2027-V2");
        assert_eq!(opened.primary.source_eid, "dtn://secret-silo-01");

        // Wrong OTP fails parsing/signature
        assert!(DtnBundle::open_anonymous_v2_pinned(
            &wire,
            &recipient_ml.dk,
            &recipient_ml.ek_bytes,
            &hqc_sk,
            &sender_mldsa_vk.to_bytes(),
            &sender_slh_vk.to_bytes(),
            Some(&psk),
            None,
        )
        .is_err());

        // Wrong PSK fails MAC
        assert!(DtnBundle::open_anonymous_v2_pinned(
            &wire,
            &recipient_ml.dk,
            &recipient_ml.ek_bytes,
            &hqc_sk,
            &sender_mldsa_vk.to_bytes(),
            &sender_slh_vk.to_bytes(),
            Some(&[0x11u8; 32]),
            Some(&otp),
        )
        .is_err());

        // Wrong recipient ML-KEM dk or wrong SLH-DSA pin fails closed
        assert!(DtnBundle::open_anonymous_v2_pinned(
            &wire,
            &recipient_ml2.dk,
            &recipient_ml2.ek_bytes,
            &hqc_sk,
            &sender_mldsa_vk.to_bytes(),
            &sender_slh_vk.to_bytes(),
            Some(&psk),
            Some(&otp),
        )
        .is_err());
        assert!(DtnBundle::open_anonymous_v2_pinned(
            &wire,
            &recipient_ml.dk,
            &recipient_ml.ek_bytes,
            &hqc_sk,
            &sender_mldsa_vk.to_bytes(),
            &attacker_slh_vk.to_bytes(),
            Some(&psk),
            Some(&otp),
        )
        .is_err());

        // Decoy fails closed identically to tampered ciphertext
        let decoy = generate_anonymous_v2_decoy().unwrap();
        assert_eq!(decoy.len(), DTN_ANON_V2_BUCKET_BYTES);
        assert!(DtnBundle::open_anonymous_v2_pinned(
            &decoy,
            &recipient_ml.dk,
            &recipient_ml.ek_bytes,
            &hqc_sk,
            &sender_mldsa_vk.to_bytes(),
            &sender_slh_vk.to_bytes(),
            Some(&psk),
            Some(&otp),
        )
        .is_err());
    }

    #[test]
    fn test_bp7an2_shard_and_reassemble_large_file() {
        let mut big_doc = vec![0u8; 75_000];
        getrandom::fill(&mut big_doc).unwrap();
        let shards = shard_payload_v2(&big_doc).unwrap();
        assert_eq!(shards.len(), 3); // ceil(75000 / 32768) = 3

        let recipient_ml = DtnMlKemKeypair::generate().unwrap();
        let (hqc_ek, hqc_sk) = crate::kex_combiner::Hqc256Keypair::generate().unwrap();
        let (s_mldsa_sk, s_mldsa_vk) = Mldsa87SigningKey::generate().unwrap();
        let signer = crate::auth::AuthSigner::SoftwareOrTpmUnsealed(s_mldsa_sk);
        let (s_slh_sk, s_slh_vk) = crate::auth::SlhDsa256sSigningKey::generate().unwrap();

        let mut opened_shards = Vec::new();
        for (idx, shard) in shards.iter().enumerate().rev() {
            let bundle = DtnBundle::new_plaintext(
                "dtn://red/doc",
                "dtn://drop/shard",
                "dtn://red/rep",
                1_790_000_000_000,
                idx as u64 + 1,
                3_600_000,
                5,
                shard,
            )
            .unwrap();
            let sealed = bundle
                .seal_anonymous_v2(&recipient_ml.ek_bytes, &hqc_ek, &signer, &s_slh_sk, None, None)
                .unwrap();
            assert_eq!(sealed.len(), DTN_ANON_V2_BUCKET_BYTES);
            let (_b, pt) = DtnBundle::open_anonymous_v2_pinned(
                &sealed,
                &recipient_ml.dk,
                &recipient_ml.ek_bytes,
                &hqc_sk,
                &s_mldsa_vk.to_bytes(),
                &s_slh_vk.to_bytes(),
                None,
                None,
            )
            .unwrap();
            opened_shards.push(pt);
        }

        let restored = reassemble_shards_v2(&opened_shards).unwrap();
        assert_eq!(restored, big_doc);

        // Missing shard or tampered byte fails closed
        assert!(reassemble_shards_v2(&opened_shards[..2]).is_err());
        let mut tampered = opened_shards.clone();
        tampered[0][DTN_V2_SHARD_HDR_BYTES] ^= 0x5A;
        assert!(reassemble_shards_v2(&tampered).is_err());
    }
}
