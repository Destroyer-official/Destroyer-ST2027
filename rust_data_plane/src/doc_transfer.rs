//! Sensitive Document Framing & Authenticated Document Sealing.
//!
//! Provides two distinct layers:
//! 1. Keyed Authenticated Sealing (`DOCV2:` via [`seal_document_authenticated`] and
//!    [`open_document_authenticated`]): uses AES-256-GCM with an HKDF-SHA384
//!    domain-separated subkey (`ST2027-DOCV2-AEAD-KEY`), random 96-bit nonce, and
//!    filename/version AAD binding for standalone at-rest or untrusted-transit
//!    confidentiality + cryptographic integrity.
//! 2. Unkeyed Transport Checksum Framing (`DOC:` via [`package_document`] and
//!    [`unpack_and_verify_document`]): SHA-384 accidental-corruption framing
//!    ONLY for use inside an already AES-256-GCM encrypted P2P session stream
//!    (`FTYPE_DOC`). Unkeyed digests do NOT provide confidentiality or defense
//!    against an active attacker.

use crate::policy::CoreError;
use aes_gcm::{
    aead::{Aead, Key, KeyInit, Nonce, Payload},
    Aes256Gcm,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha384};
use zeroize::Zeroizing;

/// Document transfer metadata envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocTransferMeta {
    pub filename: String,
    pub size_bytes: usize,
    pub sha384_hex: String,
}

/// Helper hex encode
fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Base64 helper
const B64_CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };

        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);

        out.push(B64_CHARS[((n >> 18) & 63) as usize] as char);
        out.push(B64_CHARS[((n >> 12) & 63) as usize] as char);

        if i + 1 < input.len() {
            out.push(B64_CHARS[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }

        if i + 2 < input.len() {
            out.push(B64_CHARS[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }

        i += 3;
    }
    out
}

fn base64_val(c: u8) -> Result<u32, ()> {
    match c {
        b'A'..=b'Z' => Ok((c - b'A') as u32),
        b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
        b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(()),
    }
}

fn base64_decode(input: &str) -> Result<Vec<u8>, ()> {
    let raw = input.as_bytes();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if !raw.len().is_multiple_of(4) {
        return Err(());
    }
    let pad_count = raw.iter().rev().take_while(|&&b| b == b'=').count();
    if pad_count > 2 {
        return Err(());
    }
    let data = &raw[..raw.len() - pad_count];
    if data.contains(&b'=') {
        return Err(());
    }
    let mut out = Vec::with_capacity((raw.len() / 4) * 3 - pad_count);
    for (chunk_idx, chunk) in raw.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (chunk_idx + 1) * 4 == raw.len();
        let b0 = base64_val(chunk[0])?;
        let b1 = base64_val(chunk[1])?;
        if is_last && pad_count == 2 {
            if chunk[2] != b'=' || chunk[3] != b'=' || (b1 & 0x0F) != 0 {
                return Err(());
            }
            let n = (b0 << 18) | (b1 << 12);
            out.push(((n >> 16) & 0xFF) as u8);
        } else if is_last && pad_count == 1 {
            let b2 = base64_val(chunk[2])?;
            if chunk[3] != b'=' || (b2 & 0x03) != 0 {
                return Err(());
            }
            let n = (b0 << 18) | (b1 << 12) | (b2 << 6);
            out.push(((n >> 16) & 0xFF) as u8);
            out.push(((n >> 8) & 0xFF) as u8);
        } else {
            let b2 = base64_val(chunk[2])?;
            let b3 = base64_val(chunk[3])?;
            let n = (b0 << 18) | (b1 << 12) | (b2 << 6) | b3;
            out.push(((n >> 16) & 0xFF) as u8);
            out.push(((n >> 8) & 0xFF) as u8);
            out.push((n & 0xFF) as u8);
        }
    }
    Ok(out)
}

/// Require a portable leaf name, even when the sender runs on Unix.
pub fn is_safe_doc_filename(filename: &str) -> bool {
    let stem = filename.split('.').next().unwrap_or_default().to_ascii_uppercase();
    if filename.starts_with('.') || filename.ends_with('.')
        || matches!(stem.as_str(), "AUX" | "CON" | "NUL" | "PRN")
        || matches!(stem.as_bytes(), [b'C', b'O', b'M', b'0'..=b'9'] | [b'L', b'P', b'T', b'0'..=b'9'])
    {
        return false;
    }
    if filename.is_empty() || filename.len() > 128 || filename == "." || filename == ".." {
        return false;
    }
    filename
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Compute SHA-384 integrity digest as lowercase hex string.
pub fn compute_sha384_hex(content: &[u8]) -> String {
    let mut hasher = Sha384::new();
    hasher.update(content);
    let digest = hasher.finalize();
    hex_encode(&digest)
}

fn sanitize_doc_filename(filename: &str) -> String {
    let sanitized: String = filename
        .bytes()
        .take(128)
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
                b as char
            } else {
                '_'
            }
        })
        .collect();
    if is_safe_doc_filename(&sanitized) {
        sanitized
    } else {
        "document.bin".to_string()
    }
}

fn hex_decode_fixed(hex: &str, out: &mut [u8]) -> Result<(), CoreError> {
    let s = hex.trim();
    if s.len() != out.len() * 2 {
        return Err(CoreError::Malformed);
    }
    for (i, chunk) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = core::str::from_utf8(chunk).map_err(|_| CoreError::Malformed)?;
        out[i] = u8::from_str_radix(pair, 16).map_err(|_| CoreError::Malformed)?;
    }
    Ok(())
}

fn derive_docv2_aead_key(key: &[u8; 32], per_doc_nonce: &[u8; 12]) -> Zeroizing<[u8; 32]> {
    let mut salt = [0u8; 18 + 12];
    salt[..18].copy_from_slice(b"ST2027-DOCV2-SALT:");
    salt[18..].copy_from_slice(per_doc_nonce);
    let hk = Hkdf::<Sha384>::new(Some(&salt), key);
    let mut subkey = Zeroizing::new([0u8; 32]);
    hk.expand(b"ST2027-DOCV2-AEAD-KEY", subkey.as_mut())
        .expect("HKDF-SHA384 expand with 32-byte output cannot fail");
    subkey
}

fn docv2_aad(filename: &str) -> Vec<u8> {
    format!("ST2027-DOCV2:{}:{}", filename.len(), filename).into_bytes()
}

/// Cryptographically seal (AES-256-GCM encrypt + authenticate) a document under a
/// 32-byte secret key into a standalone authenticated envelope:
/// `DOCV2:<safe_filename>:<nonce_hex>:<base64_ciphertext_and_tag>`
///
/// Uses a per-document HKDF-SHA384 subkey salted with the 96-bit nonce so
/// repeated documents under the same root key never hit SP 800-38D's 2^32 limit.
/// Plaintext SHA-384 is NOT exposed unencrypted on the wire.
pub fn seal_document_authenticated(
    key: &[u8; 32],
    filename: &str,
    content: &[u8],
) -> Result<(DocTransferMeta, Vec<u8>), CoreError> {
    let safe_filename = sanitize_doc_filename(filename);
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes).map_err(|_| CoreError::OsRandom)?;
    let subkey = derive_docv2_aead_key(key, &nonce_bytes);
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*subkey));
    let nonce = Nonce::<Aes256Gcm>::from(nonce_bytes);
    let aad = docv2_aad(&safe_filename);

    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: content,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::Malformed)?;

    let sha384_hex = compute_sha384_hex(content);
    let wire = format!(
        "DOCV2:{}:{}:{}",
        safe_filename,
        hex_encode(&nonce_bytes),
        base64_encode(&ct)
    )
    .into_bytes();

    Ok((
        DocTransferMeta {
            filename: safe_filename,
            size_bytes: content.len(),
            sha384_hex,
        },
        wire,
    ))
}

/// Open and authenticate a `DOCV2:` AES-256-GCM sealed document envelope fail-closed.
/// Rejects wrong key, ciphertext/tag tampering, or modified filename metadata.
pub fn open_document_authenticated(
    key: &[u8; 32],
    payload: &[u8],
) -> Result<(DocTransferMeta, Vec<u8>), CoreError> {
    let s = core::str::from_utf8(payload).map_err(|_| CoreError::Malformed)?;
    let s = s.trim();
    if !s.starts_with("DOCV2:") {
        return Err(CoreError::Malformed);
    }
    let parts: Vec<&str> = s.splitn(4, ':').collect();
    if parts.len() != 4 || parts[0] != "DOCV2" {
        return Err(CoreError::Malformed);
    }
    let raw_name = parts[1];
    if !is_safe_doc_filename(raw_name) {
        return Err(CoreError::Malformed);
    }
    let mut nonce_bytes = [0u8; 12];
    hex_decode_fixed(parts[2], &mut nonce_bytes)?;
    let ct = base64_decode(parts[3]).map_err(|_| CoreError::Malformed)?;
    if ct.len() < 16 {
        return Err(CoreError::Malformed);
    }

    let subkey = derive_docv2_aead_key(key, &nonce_bytes);
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*subkey));
    let nonce = Nonce::<Aes256Gcm>::from(nonce_bytes);
    let aad = docv2_aad(raw_name);

    let pt = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ct.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::BadSignature)?;

    let sha384_hex = compute_sha384_hex(&pt);
    Ok((
        DocTransferMeta {
            filename: raw_name.to_string(),
            size_bytes: pt.len(),
            sha384_hex,
        },
        pt,
    ))
}

/// Package a file into an unkeyed wire document transfer checksum envelope:
/// `DOC:<filename>:<sha384_hex>:<base64_content>`
///
/// Transport framing for inside an already-AEAD-encrypted `FTYPE_DOC` session
/// ONLY. Does NOT authenticate or encrypt against active attackers standalone.
pub fn package_document(filename: &str, content: &[u8]) -> (DocTransferMeta, Vec<u8>) {
    let safe_filename = sanitize_doc_filename(filename);
    let sha384_hex = compute_sha384_hex(content);
    let b64_content = Zeroizing::new(base64_encode(content));
    let payload = format!("DOC:{}:{}:{}", safe_filename, sha384_hex, *b64_content).into_bytes();

    let meta = DocTransferMeta {
        filename: safe_filename,
        size_bytes: content.len(),
        sha384_hex,
    };
    (meta, payload)
}

/// Unpack and verify an inbound document payload:
/// Verifies the SHA-384 digest matches the reconstructed payload fail-closed.
pub fn unpack_and_verify_document(payload: &[u8]) -> Result<(DocTransferMeta, Vec<u8>), CoreError> {
    let s = core::str::from_utf8(payload).map_err(|_| CoreError::Malformed)?;
    if !s.starts_with("DOC:") {
        return Err(CoreError::Malformed);
    }

    let parts: Vec<&str> = s.splitn(4, ':').collect();
    if parts.len() < 4 {
        return Err(CoreError::Malformed);
    }

    let raw_name = parts[1];
    if !is_safe_doc_filename(raw_name) {
        return Err(CoreError::Malformed);
    }
    let filename = raw_name.to_string();
    let expected_sha384 = parts[2].trim().to_lowercase();
    let b64_data = parts[3];

    let mut content = Zeroizing::new(base64_decode(b64_data).map_err(|_| CoreError::Malformed)?);
    let actual_sha384 = compute_sha384_hex(&content);

    // Constant-time check on SHA-384 hash hex string
    if !crate::ct::ct_eq(actual_sha384.as_bytes(), expected_sha384.as_bytes()) {
        return Err(CoreError::BadSignature);
    }

    let meta = DocTransferMeta {
        filename,
        size_bytes: content.len(),
        sha384_hex: actual_sha384,
    };

    Ok((meta, std::mem::take(&mut *content)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_names_are_not_portable_document_targets() {
        for name in ["CON", "prn.bin", "Com3.log", "lpt1", "AUX", "nul.txt", "file.", ".hidden", " data"] {
            assert!(!is_safe_doc_filename(name));
            let wire = format!("DOC:{name}:{}:", compute_sha384_hex(&[]));
            assert!(unpack_and_verify_document(wire.as_bytes()).is_err());
        }
        for name in ["contact.txt", "ledger-2027.pdf", "com10.txt"] {
            assert!(is_safe_doc_filename(name));
        }
    }

    #[test]
    fn package_and_unpack_roundtrip() {
        let content = b"TOP SECRET // OPERATION OMEGA TACTICAL FLIGHT PLAN // DEFCON-1";
        let (meta, wire) = package_document("flight_plan.pdf", content);
        assert_eq!(meta.filename, "flight_plan.pdf");
        assert_eq!(meta.size_bytes, content.len());

        let (meta2, unpacked) = unpack_and_verify_document(&wire).expect("unpack");
        assert_eq!(meta2, meta);
        assert_eq!(unpacked, content);
    }

    #[test]
    fn tampered_document_fails_verification() {
        let content = b"GENUINE MILITARY DIRECTIVE";
        let (_meta, wire) = package_document("order.txt", content);

        let mut tampered = wire.clone();
        tampered.push(b'A'); // Corrupt payload

        assert!(unpack_and_verify_document(&tampered).is_err());
    }

    #[test]
    fn traversal_document_filename_rejected() {
        let content = b"PAYLOAD";
        let digest = compute_sha384_hex(content);
        let b64 = base64_encode(content);
        for bad_name in [
            "../evil.txt",
            "..\\evil.txt",
            "/etc/passwd",
            "C:\\Windows\\win.ini",
            "..",
            ".",
            "",
        ] {
            let wire = format!("DOC:{}:{}:{}", bad_name, digest, b64).into_bytes();
            assert_eq!(
                unpack_and_verify_document(&wire).unwrap_err(),
                CoreError::Malformed,
                "unsafe filename must fail closed: {:?}",
                bad_name
            );
        }
    }

    #[test]
    fn docv2_authenticated_seal_open_roundtrip_and_tamper_refused() {
        let key_a = [0x42u8; 32];
        let key_b = [0x99u8; 32];
        let pt = b"AUTHENTICATED PAYLOAD UNDER AES-256-GCM";

        let (meta, wire) = seal_document_authenticated(&key_a, "orders.txt", pt).expect("seal");
        assert!(wire.starts_with(b"DOCV2:orders.txt:"));
        assert_eq!(meta.filename, "orders.txt");
        assert_eq!(meta.size_bytes, pt.len());

        // Plaintext bytes and SHA-384 digest must not appear cleartext in wire envelope.
        let wire_str = core::str::from_utf8(&wire).unwrap();
        assert!(!wire_str.contains(&meta.sha384_hex));
        assert!(!wire_str.contains("AUTHENTICATED PAYLOAD"));

        let (meta2, opened) = open_document_authenticated(&key_a, &wire).expect("open");
        assert_eq!(meta2, meta);
        assert_eq!(opened, pt);

        // Wrong key must fail closed with BadSignature.
        assert_eq!(
            open_document_authenticated(&key_b, &wire).unwrap_err(),
            CoreError::BadSignature
        );

        // Filename substitution must fail AAD verification with BadSignature.
        let renamed = wire_str.replacen("DOCV2:orders.txt:", "DOCV2:fake.txt:", 1);
        assert_eq!(
            open_document_authenticated(&key_a, renamed.as_bytes()).unwrap_err(),
            CoreError::BadSignature
        );

        // Bit-flip in interior ciphertext/tag bytes (avoiding trailing '=' padding chars) must fail verification.
        let mut flipped = wire.clone();
        let b64_start = wire_str.rfind(':').unwrap() + 1;
        let idx = b64_start + 20;
        flipped[idx] = if flipped[idx] == b'A' { b'B' } else { b'A' };
        assert_eq!(
            open_document_authenticated(&key_a, &flipped).unwrap_err(),
            CoreError::BadSignature
        );
    }
}
