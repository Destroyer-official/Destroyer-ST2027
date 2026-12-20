//! Data-plane AEAD: AES-256-GCM (CNSA 2.0 suite) over framed packets.
//!
//! Wire frame: `[masked_header: 11B | ciphertext | tag: 16B]`, where
//! `masked_header = (seq: u64 BE | len: u16 BE | ftype: u8) XOR
//! SHA384("ST2027-HEADER-MASK-v2" || hp_key || tag)[..11]`.
//! The 16-byte GHASH tag covers the UNMASKED header + ciphertext
//! (AAD = unmasked header, recovered via the tag-derived mask before
//! verification). seq/len/ftype are pseudorandom on the wire; only the
//! quantum size class (256/512/1232) remains observable.
//! Nonce discipline: `seq_BE(8) || dir(1) || 0x00(3)` — strictly monotonic
//! per (key, direction); reuse is impossible while the replay window owns seq.
//! Any tag failure ⇒ caller MUST drop silently (no reply, no log above debug).
//!
//! Keys are `ZeroizeOnDrop` and never cross the FFI boundary.

use aes_gcm::{
    aead::{Aead, Key, KeyInit, Nonce, Payload},
    Aes256Gcm,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::frame::{
    FTYPE_ATTESTATION_EVIDENCE, FTYPE_CHAFF, FTYPE_DOC, FTYPE_IN_BAND_EPOCH_REKEY, FTYPE_MSG,
    FTYPE_REKEY, FTYPE_REVOCATION,
};

/// Send/receive direction bit mixed into the nonce (domain separation).
pub const DIR_SEND: u8 = 0x00;
/// Send/receive direction bit mixed into the nonce (domain separation).
pub const DIR_RECV: u8 = 0x01;

/// 256-bit frame key with derived header protection key. Zeroized on drop.
/// Fields are private: the cipher key and `hp_key` never leave this module
/// except inside sealed AEAD calls (no accessor — behavioral tests cover
/// determinism through seal/open roundtrips instead).
#[derive(Clone, ZeroizeOnDrop)]
pub struct FrameKey(Key<Aes256Gcm>, [u8; 32]);

impl FrameKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self::from_slice(&bytes)
    }

    /// Construct FrameKey directly from a borrowed 32-byte secret slice,
    /// deriving a dedicated header-protection key (HKDF-SHA384) for whitening.
    pub fn from_slice(slice: &[u8; 32]) -> Self {
        use hkdf::Hkdf;
        use sha2::Sha384;
        let cipher = Key::<Aes256Gcm>::from(*slice);
        let hk = Hkdf::<Sha384>::new(None, slice);
        let mut hp_key = [0u8; 32];
        hk.expand(b"destroyer/header-protection/v2", &mut hp_key)
            .expect("HKDF-SHA384 expand with 32-byte output cannot fail");
        FrameKey(cipher, hp_key)
    }

    /// Derive a frame key from a 32-byte ratchet secret via HKDF-SHA512.
    /// `info` MUST be domain-separated per use (e.g. b"destroyer/frame/v1").
    pub fn derive(secret: &[u8; 32], info: &[u8]) -> Self {
        use hkdf::Hkdf;
        use sha2::Sha512;
        let hk = Hkdf::<Sha512>::new(None, secret);
        let mut okm = [0u8; 32];
        hk.expand(info, &mut okm)
            .expect("HKDF-SHA512 expand with 32-byte output cannot fail");
        let key = FrameKey::from_slice(&okm);
        okm.zeroize_inner();
        key
    }
}

/// Zeroizing helper for local arrays (avoids trait import at call sites).
trait ZeroizeInner {
    fn zeroize_inner(&mut self);
}
impl ZeroizeInner for [u8; 32] {
    fn zeroize_inner(&mut self) {
        use zeroize::Zeroize;
        self.zeroize();
    }
}

/// Build the 12-byte nonce for (seq, direction). Never reuse under one key.
pub fn make_nonce(seq: u64, dir: u8) -> Nonce<Aes256Gcm> {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&seq.to_be_bytes());
    n[8] = dir;
    Nonce::<Aes256Gcm>::from(n)
}

/// Compute 11-byte whitening mask from header protection key and 16-byte GHASH tag.
/// Guarantees that wire sequence numbers, lengths, and type flags (MSG vs CHAFF)
/// are cryptographically masked and indistinguishable from random bytes.
fn compute_header_mask(hp_key: &[u8; 32], tag: &[u8; 16]) -> [u8; 11] {
    use sha2::{Digest, Sha384};
    let mut hasher = Sha384::new();
    hasher.update(b"ST2027-HEADER-MASK-v2");
    hasher.update(hp_key);
    hasher.update(tag);
    let digest = hasher.finalize();
    let mut mask = [0u8; 11];
    mask.copy_from_slice(&digest[..11]);
    mask
}

fn is_valid_frame_type(ftype: u8) -> bool {
    matches!(
        ftype,
        FTYPE_MSG
            | FTYPE_CHAFF
            | FTYPE_REKEY
            | FTYPE_IN_BAND_EPOCH_REKEY
            | FTYPE_ATTESTATION_EVIDENCE
            | FTYPE_REVOCATION
            | FTYPE_DOC
            | crate::frame::FTYPE_CLOSE
    )
}

/// Seal a payload into a complete wire frame (whitened header + ct + tag).
pub fn seal(
    key: &FrameKey,
    seq: u64,
    dir: u8,
    ftype: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>, aes_gcm::aead::Error> {
    if !is_valid_frame_type(ftype) {
        return Err(aes_gcm::aead::Error);
    }
    let payload_len = u16::try_from(plaintext.len()).map_err(|_| aes_gcm::aead::Error)?;
    let cipher = Aes256Gcm::new(&key.0);
    let nonce = make_nonce(seq, dir);
    let mut header = [0u8; 11];
    header[..8].copy_from_slice(&seq.to_be_bytes());
    header[8..10].copy_from_slice(&payload_len.to_be_bytes());
    header[10] = ftype;
    let ct = cipher.encrypt(
        &nonce,
        Payload {
            msg: plaintext,
            aad: &header,
        },
    )?;
    // Header Whitening: mask header with PRF(hp_key, tag) so seq, len, ftype
    // are pseudorandom on the wire (no cleartext field leakage). The wire
    // confidentiality/authenticity property comes from AES-256-GCM itself;
    // any empirical entropy of the masked header is a sanity check only,
    // never the security argument (F-16).
    let tag: &[u8; 16] = ct[ct.len() - 16..]
        .try_into()
        .map_err(|_| aes_gcm::aead::Error)?;
    let mask = compute_header_mask(&key.1, tag);
    let mut masked_header = header;
    for i in 0..11 {
        masked_header[i] ^= mask[i];
    }
    let mut frame = Vec::with_capacity(masked_header.len() + ct.len());
    frame.extend_from_slice(&masked_header);
    frame.extend_from_slice(&ct); // ct includes the 16-byte tag
    Ok(frame)
}

/// Seal pre-padded plaintext where the header length is the TRUE payload
/// length (padding stripped on open). `padded` must already be quantum-sized.
#[allow(dead_code)]
pub fn seal_with_len(
    key: &FrameKey,
    seq: u64,
    dir: u8,
    ftype: u8,
    true_len: u16,
    padded: &[u8],
) -> Result<Vec<u8>, aes_gcm::aead::Error> {
    if !is_valid_frame_type(ftype) {
        return Err(aes_gcm::aead::Error);
    }
    if (true_len as usize) > padded.len() {
        return Err(aes_gcm::aead::Error);
    }
    let cipher = Aes256Gcm::new(&key.0);
    let nonce = make_nonce(seq, dir);
    let mut header = [0u8; 11];
    header[..8].copy_from_slice(&seq.to_be_bytes());
    header[8..10].copy_from_slice(&true_len.to_be_bytes());
    header[10] = ftype;
    let ct = cipher.encrypt(
        &nonce,
        Payload {
            msg: padded,
            aad: &header,
        },
    )?;
    // Header Whitening: mask header with PRF(hp_key, tag)
    let tag: &[u8; 16] = ct[ct.len() - 16..]
        .try_into()
        .map_err(|_| aes_gcm::aead::Error)?;
    let mask = compute_header_mask(&key.1, tag);
    let mut masked_header = header;
    for i in 0..11 {
        masked_header[i] ^= mask[i];
    }
    let mut frame = Vec::with_capacity(masked_header.len() + ct.len());
    frame.extend_from_slice(&masked_header);
    frame.extend_from_slice(&ct); // ct includes the 16-byte tag
    Ok(frame)
}

/// Open + authenticate a wire frame. Returns (ftype, plaintext) or drops (Err).
/// Kept for exact-length frames; padded frames use [`open_indexed`].
pub fn open(
    key: &FrameKey,
    dir: u8,
    frame: &[u8],
) -> Result<(u8, Zeroizing<Vec<u8>>), aes_gcm::aead::Error> {
    let (_seq, ftype, pt) = open_indexed(key, dir, frame)?;
    Ok((ftype, Zeroizing::new(pt)))
}

/// Peek and unmask the sequence number from a wire frame using the session key.
/// Returns None on truncated frames. The result MUST be treated as
/// unauthenticated: call `replay.check(seq)` (read-only), then
/// `open_indexed` for authentication, then `replay.mark(seq)` only on
/// success. Never trust the peeked value for anything else.
pub fn peek_seq(key: &FrameKey, frame: &[u8]) -> Option<u64> {
    if frame.len() < 11 + 16 {
        return None;
    }
    let tag: &[u8; 16] = frame[frame.len() - 16..].try_into().ok()?;
    let mask = compute_header_mask(&key.1, tag);
    let mut b = [0u8; 8];
    for i in 0..8 {
        b[i] = frame[i] ^ mask[i];
    }
    Some(u64::from_be_bytes(b))
}

/// Open + authenticate, returning (seq, ftype, true-plaintext).
/// Unmasks the header via PRF(hp_key, tag), verifies AEAD authentication
/// against the unmasked header AAD, and truncates padding.
pub fn open_indexed(
    key: &FrameKey,
    dir: u8,
    frame: &[u8],
) -> Result<(u64, u8, Vec<u8>), aes_gcm::aead::Error> {
    use aes_gcm::aead::Error as AeadError;
    if frame.len() < 11 + 16 {
        return Err(AeadError);
    }
    let (masked_header, ct) = frame.split_at(11);
    let tag: &[u8; 16] = frame[frame.len() - 16..]
        .try_into()
        .map_err(|_| AeadError)?;
    let mask = compute_header_mask(&key.1, tag);
    let mut header = [0u8; 11];
    for i in 0..11 {
        header[i] = masked_header[i] ^ mask[i];
    }
    let seq = u64::from_be_bytes(header[..8].try_into().map_err(|_| AeadError)?);
    let cipher = Aes256Gcm::new(&key.0);
    let pt = cipher.decrypt(
        &make_nonce(seq, dir),
        Payload {
            msg: ct,
            aad: &header,
        },
    )?;
    // Validate ftype and length ONLY after AES-256-GCM tag verification succeeds
    // so an oracle cannot recover the header whitening mask via timing.
    let ftype = header[10];
    if !is_valid_frame_type(ftype) {
        return Err(AeadError);
    }
    let len = u16::from_be_bytes([header[8], header[9]]) as usize;
    if len > pt.len() || len > crate::frame::MAX_PAYLOAD {
        return Err(AeadError);
    }
    Ok((seq, ftype, pt[..len].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> FrameKey {
        FrameKey::from_bytes([0x42u8; 32])
    }

    #[test]
    fn nist_gcm_empty_vector_pins_backend() {
        // NIST SP 800-38D test case 1 (all-zero key/nonce/plaintext/AAD):
        // C empty, T as below. Expected value cross-verified with the
        // independent Python `cryptography` (OpenSSL) implementation —
        // never hand-trusted: a from-memory constant was caught wrong
        // by this very test during the legacy-cipher migration.
        use aes_gcm::aead::Aead;
        let key = Key::<Aes256Gcm>::from([0u8; 32]);
        let nonce = Nonce::<Aes256Gcm>::from([0u8; 12]);
        let cipher = Aes256Gcm::new(&key);
        let ct = cipher
            .encrypt(&nonce, Payload { msg: b"", aad: b"" })
            .unwrap();
        assert_eq!(ct, hex_to_bytes("530f8afbc74536b9a963b4f1c4cb738b"));
        let pt = cipher
            .decrypt(&nonce, Payload { msg: &ct, aad: b"" })
            .unwrap();
        assert!(pt.is_empty());
    }

    #[test]
    fn roundtrip_msg_and_chaff() {
        let key = test_key();
        for (seq, ftype, pt) in [
            (1u64, FTYPE_MSG, b"hello".as_slice()),
            (2u64, FTYPE_CHAFF, b"".as_slice()),
            (3u64, FTYPE_REKEY, b"rekey_step_data".as_slice()),
            (
                4u64,
                FTYPE_ATTESTATION_EVIDENCE,
                b"cert_chain_der".as_slice(),
            ),
            (5u64, FTYPE_REVOCATION, b"crl_der_bytes".as_slice()),
            (1_000_000u64, FTYPE_MSG, &[7u8; 1205][..]),
        ] {
            let frame = seal(&key, seq, DIR_SEND, ftype, pt).unwrap();
            let (t, out) = open(&key, DIR_SEND, &frame).unwrap();
            assert_eq!(t, ftype);
            assert_eq!(&out[..], pt);
        }
    }

    #[test]
    fn tampered_tag_header_or_type_drops() {
        let key = test_key();
        let frame = seal(&key, 9, DIR_SEND, FTYPE_MSG, b"data").unwrap();
        // Flip a tag byte.
        let mut bad = frame.clone();
        let n = bad.len();
        bad[n - 1] ^= 0x01;
        assert!(open(&key, DIR_SEND, &bad).is_err());
        // Flip a header byte.
        let mut bad = frame.clone();
        bad[3] ^= 0x80;
        assert!(open(&key, DIR_SEND, &bad).is_err());
        // Wrong direction bit.
        assert!(open(&key, DIR_RECV, &frame).is_err());
        // Unknown type byte (re-seal manually is overkill; corrupt + fix tag is
        // infeasible — instead assert short-frame rejection).
        assert!(open(&key, DIR_SEND, &frame[..10]).is_err());
    }

    #[test]
    fn dir_separation_changes_nonce() {
        assert_ne!(make_nonce(7, DIR_SEND), make_nonce(7, DIR_RECV));
        assert_ne!(make_nonce(7, DIR_SEND), make_nonce(8, DIR_SEND));
    }

    #[test]
    fn hkdf_derive_is_deterministic_and_salted_by_info() {
        // Determinism + info-sensitivity through behavior (fields are
        // private by design, so no byte-level key comparison here).
        let secret = [9u8; 32];
        let a = FrameKey::derive(&secret, b"destroyer/frame/v1");
        let b = FrameKey::derive(&secret, b"destroyer/frame/v1");
        let c = FrameKey::derive(&secret, b"destroyer/frame/v2");
        let f1 = seal(&a, 5, DIR_SEND, FTYPE_MSG, b"probe").unwrap();
        assert!(open(&b, DIR_SEND, &f1).is_ok());
        assert!(open(&c, DIR_SEND, &f1).is_err());
    }

    #[test]
    fn header_whitening_masks_seq_and_ftype_on_wire() {
        let key = test_key();
        let frame = seal(&key, 42, DIR_SEND, FTYPE_MSG, b"top-secret-payload").unwrap();
        // Cleartext ftype was 0x01. On wire byte 10 MUST be whitened.
        assert_ne!(frame[10], FTYPE_MSG, "ftype must be masked on wire");
        // Cleartext seq was 42. Byte 7 on wire MUST NOT be 42.
        assert_ne!(frame[7], 42, "seq must be masked on wire");
        // peek_seq with key unmasks seq 42 correctly:
        assert_eq!(peek_seq(&key, &frame), Some(42));
        // Wrong key yields wrong unmasked seq:
        let wrong_key = FrameKey::from_bytes([0x99u8; 32]);
        assert_ne!(peek_seq(&wrong_key, &frame), Some(42));
    }

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    #[test]
    fn in_band_epoch_rekey_frame_roundtrip() {
        let key = test_key();
        let payload = b"EPOCH_REKEY_PAYLOAD_TEST_1588_BYTES";
        let frame = seal(&key, 101, DIR_SEND, FTYPE_IN_BAND_EPOCH_REKEY, payload).unwrap();
        let (seq, ftype, pt) = open_indexed(&key, DIR_SEND, &frame).unwrap();
        assert_eq!(seq, 101);
        assert_eq!(ftype, FTYPE_IN_BAND_EPOCH_REKEY);
        assert_eq!(&pt, payload);
    }

    #[test]
    fn etm_ctr_hmac_roundtrip_and_frame_cap() {
        let secret = [0x5Au8; 32];
        let k = FrameKeyEtM::from_slice(&secret);
        let wire = seal_ctr_hmac(&k, 7, DIR_SEND, FTYPE_MSG, b"classified-etm-payload").unwrap();
        // Verify independent nonce-derived header protection hides plaintext seq/ftype
        assert_ne!(wire[16 + 7], 7);
        assert_ne!(wire[16 + 10], FTYPE_MSG);
        let (seq, ftype, pt) = open_ctr_hmac(&k, DIR_SEND, &wire).unwrap();
        assert_eq!(seq, 7);
        assert_eq!(ftype, FTYPE_MSG);
        assert_eq!(&pt, b"classified-etm-payload");

        // Tamper HMAC tag -> reject
        let mut bad_tag = wire.clone();
        let n = bad_tag.len();
        bad_tag[n - 1] ^= 0x01;
        assert!(open_ctr_hmac(&k, DIR_SEND, &bad_tag).is_err());

        // Tamper masked header -> reject
        let mut bad_hdr = wire.clone();
        bad_hdr[16] ^= 0x80;
        assert!(open_ctr_hmac(&k, DIR_SEND, &bad_hdr).is_err());

        // Wrong direction -> reject
        assert!(open_ctr_hmac(&k, DIR_RECV, &wire).is_err());

        // Enforce hard <= 10_000 frame cap per key
        assert!(seal_ctr_hmac(&k, ETM_MAX_FRAMES_PER_KEY, DIR_SEND, FTYPE_MSG, b"over").is_err());
    }

    #[test]
    fn etm_blob_large_payload_roundtrip_and_aad_binding() {
        let key = [0x3Cu8; 32];
        let pt = vec![0xA5u8; 98_304];
        let blob = seal_etm_blob(&key, b"BP7AN2-TEST", &pt).unwrap();
        let out = open_etm_blob(&key, b"BP7AN2-TEST", &blob).unwrap();
        assert_eq!(out, pt);
        assert!(open_etm_blob(&key, b"WRONG-AAD", &blob).is_err());
        let mut bad = blob;
        bad[20] ^= 0x01;
        assert!(open_etm_blob(&key, b"BP7AN2-TEST", &bad).is_err());
    }
}

/// Hard per-key frame limit for Encrypt-then-MAC (`<= 10_000` frames) enforcing CNSA 2.0 rekey discipline.
pub const ETM_MAX_FRAMES_PER_KEY: u64 = 10_000;
/// Full HMAC-SHA-384 tag length in bytes (384 bits).
pub const ETM_TAG_LEN: usize = 48;
/// Independent CSPRNG wire nonce length for AES-256-CTR + Header PRF (128 bits).
pub const ETM_NONCE_LEN: usize = 16;

/// Symmetric AEAD profile selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadProfile {
    Aes256Gcm,
    Aes256CtrHmacSha384,
}

/// Independent Encryption + HMAC-SHA-384 + Nonce-Keyed Header-Protection key set.
#[derive(Clone, ZeroizeOnDrop)]
pub struct FrameKeyEtM {
    enc_key: [u8; 32],
    mac_key: [u8; 48],
    hp_key: [u8; 32],
}

impl FrameKeyEtM {
    pub fn from_slice(secret: &[u8; 32]) -> Self {
        use hkdf::Hkdf;
        use sha2::Sha512;
        let hk = Hkdf::<Sha512>::new(None, secret);
        let mut enc_key = [0u8; 32];
        let mut mac_key = [0u8; 48];
        let mut hp_key = [0u8; 32];
        hk.expand(b"ST2027-ETM-AES256CTR-ENC-v3", &mut enc_key)
            .expect("HKDF-SHA512 enc_key");
        hk.expand(b"ST2027-ETM-HMACSHA384-MAC-v3", &mut mac_key)
            .expect("HKDF-SHA512 mac_key");
        hk.expand(b"ST2027-ETM-HDRMASK-HP-v3", &mut hp_key)
            .expect("HKDF-SHA512 hp_key");
        Self {
            enc_key,
            mac_key,
            hp_key,
        }
    }
}

fn compute_header_mask_v3(hp_key: &[u8; 32], wire_nonce: &[u8; ETM_NONCE_LEN]) -> [u8; 11] {
    use sha2::{Digest, Sha512};
    let mut h = Sha512::new();
    h.update(b"ST2027-ETM-HDR-v3");
    h.update(hp_key);
    h.update(wire_nonce);
    let d = h.finalize();
    let mut out = [0u8; 11];
    out.copy_from_slice(&d[..11]);
    out
}

/// Encrypt-then-MAC (`AES-256-CTR` + `HMAC-SHA-384`) with independent CSPRNG nonce-keyed header protection.
/// Enforces `seq < ETM_MAX_FRAMES_PER_KEY` (10,000 frames) per key epoch.
pub fn seal_ctr_hmac(
    key: &FrameKeyEtM,
    seq: u64,
    dir: u8,
    ftype: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>, aes_gcm::aead::Error> {
    use aes::Aes256;
    use ctr::cipher::{KeyIvInit, StreamCipher};
    use ctr::Ctr128BE;
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha384;

    if seq >= ETM_MAX_FRAMES_PER_KEY || !is_valid_frame_type(ftype) {
        return Err(aes_gcm::aead::Error);
    }
    let payload_len = u16::try_from(plaintext.len()).map_err(|_| aes_gcm::aead::Error)?;
    let mut wire_nonce = [0u8; ETM_NONCE_LEN];
    getrandom::fill(&mut wire_nonce).map_err(|_| aes_gcm::aead::Error)?;

    let mut header = [0u8; 11];
    header[..8].copy_from_slice(&seq.to_be_bytes());
    header[8..10].copy_from_slice(&payload_len.to_be_bytes());
    header[10] = ftype;

    let mut ct = plaintext.to_vec();
    let mut cipher = Ctr128BE::<Aes256>::new(&key.enc_key.into(), &wire_nonce.into());
    cipher.apply_keystream(&mut ct);

    let mut mac = <Hmac<Sha384> as KeyInit>::new_from_slice(&key.mac_key)
        .map_err(|_| aes_gcm::aead::Error)?;
    mac.update(b"ST2027-ETM-TAG-v3");
    mac.update(&[dir]);
    mac.update(&wire_nonce);
    mac.update(&header);
    mac.update(&ct);
    let tag = mac.finalize().into_bytes();

    let mask = compute_header_mask_v3(&key.hp_key, &wire_nonce);
    let mut masked_header = header;
    for i in 0..11 {
        masked_header[i] ^= mask[i];
    }

    let mut out = Vec::with_capacity(ETM_NONCE_LEN + 11 + ct.len() + ETM_TAG_LEN);
    out.extend_from_slice(&wire_nonce);
    out.extend_from_slice(&masked_header);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Open and authenticate an Encrypt-then-MAC (`AES-256-CTR` + `HMAC-SHA-384`) wire frame.
/// Verifies HMAC-SHA-384 in constant time BEFORE inspecting header lengths/types or decrypting.
pub fn open_ctr_hmac(
    key: &FrameKeyEtM,
    expected_dir: u8,
    wire: &[u8],
) -> Result<(u64, u8, Vec<u8>), aes_gcm::aead::Error> {
    use aes::Aes256;
    use ctr::cipher::{KeyIvInit, StreamCipher};
    use ctr::Ctr128BE;
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha384;

    let min_len = ETM_NONCE_LEN + 11 + ETM_TAG_LEN;
    if wire.len() < min_len {
        return Err(aes_gcm::aead::Error);
    }
    let wire_nonce: [u8; ETM_NONCE_LEN] = wire[..ETM_NONCE_LEN]
        .try_into()
        .map_err(|_| aes_gcm::aead::Error)?;
    let masked_header = &wire[ETM_NONCE_LEN..ETM_NONCE_LEN + 11];
    let ct = &wire[ETM_NONCE_LEN + 11..wire.len() - ETM_TAG_LEN];
    let tag = &wire[wire.len() - ETM_TAG_LEN..];

    let mask = compute_header_mask_v3(&key.hp_key, &wire_nonce);
    let mut header = [0u8; 11];
    for i in 0..11 {
        header[i] = masked_header[i] ^ mask[i];
    }

    let mut mac = <Hmac<Sha384> as KeyInit>::new_from_slice(&key.mac_key)
        .map_err(|_| aes_gcm::aead::Error)?;
    mac.update(b"ST2027-ETM-TAG-v3");
    mac.update(&[expected_dir]);
    mac.update(&wire_nonce);
    mac.update(&header);
    mac.update(ct);
    mac.verify_slice(tag).map_err(|_| aes_gcm::aead::Error)?;

    let seq = u64::from_be_bytes(header[..8].try_into().map_err(|_| aes_gcm::aead::Error)?);
    if seq >= ETM_MAX_FRAMES_PER_KEY {
        return Err(aes_gcm::aead::Error);
    }
    let ftype = header[10];
    if !is_valid_frame_type(ftype) {
        return Err(aes_gcm::aead::Error);
    }
    let len = u16::from_be_bytes([header[8], header[9]]) as usize;
    if len > ct.len() {
        return Err(aes_gcm::aead::Error);
    }

    let mut pt = ct.to_vec();
    let mut cipher = Ctr128BE::<Aes256>::new(&key.enc_key.into(), &wire_nonce.into());
    cipher.apply_keystream(&mut pt);
    pt.truncate(len);
    Ok((seq, ftype, pt))
}

/// Seal arbitrary-length binary container using `AES-256-CTR + HMAC-SHA-384` (Encrypt-then-MAC).
/// Output wire layout: `[wire_nonce: 16B | ciphertext: N B | hmac_sha384: 48B]`.
pub fn seal_etm_blob(
    secret: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, aes_gcm::aead::Error> {
    use aes::Aes256;
    use ctr::cipher::{KeyIvInit, StreamCipher};
    use ctr::Ctr128BE;
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha384;

    let keys = FrameKeyEtM::from_slice(secret);
    let mut wire_nonce = [0u8; ETM_NONCE_LEN];
    getrandom::fill(&mut wire_nonce).map_err(|_| aes_gcm::aead::Error)?;

    let mut ct = plaintext.to_vec();
    let mut cipher = Ctr128BE::<Aes256>::new(&keys.enc_key.into(), &wire_nonce.into());
    cipher.apply_keystream(&mut ct);

    let mut mac = <Hmac<Sha384> as KeyInit>::new_from_slice(&keys.mac_key)
        .map_err(|_| aes_gcm::aead::Error)?;
    mac.update(b"ST2027-ETM-BLOB-v3");
    mac.update(&(aad.len() as u64).to_be_bytes());
    mac.update(aad);
    mac.update(&wire_nonce);
    mac.update(&ct);
    let tag = mac.finalize().into_bytes();

    let mut out = Vec::with_capacity(ETM_NONCE_LEN + ct.len() + ETM_TAG_LEN);
    out.extend_from_slice(&wire_nonce);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Verify HMAC-SHA-384 in constant time and decrypt an EtM binary container blob.
pub fn open_etm_blob(
    secret: &[u8; 32],
    aad: &[u8],
    blob: &[u8],
) -> Result<Vec<u8>, aes_gcm::aead::Error> {
    use aes::Aes256;
    use ctr::cipher::{KeyIvInit, StreamCipher};
    use ctr::Ctr128BE;
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha384;

    if blob.len() < ETM_NONCE_LEN + ETM_TAG_LEN {
        return Err(aes_gcm::aead::Error);
    }
    let keys = FrameKeyEtM::from_slice(secret);
    let wire_nonce: [u8; ETM_NONCE_LEN] = blob[..ETM_NONCE_LEN]
        .try_into()
        .map_err(|_| aes_gcm::aead::Error)?;
    let ct = &blob[ETM_NONCE_LEN..blob.len() - ETM_TAG_LEN];
    let tag = &blob[blob.len() - ETM_TAG_LEN..];

    let mut mac = <Hmac<Sha384> as KeyInit>::new_from_slice(&keys.mac_key)
        .map_err(|_| aes_gcm::aead::Error)?;
    mac.update(b"ST2027-ETM-BLOB-v3");
    mac.update(&(aad.len() as u64).to_be_bytes());
    mac.update(aad);
    mac.update(&wire_nonce);
    mac.update(ct);
    mac.verify_slice(tag).map_err(|_| aes_gcm::aead::Error)?;

    let mut pt = ct.to_vec();
    let mut cipher = Ctr128BE::<Aes256>::new(&keys.enc_key.into(), &wire_nonce.into());
    cipher.apply_keystream(&mut pt);
    Ok(pt)
}
