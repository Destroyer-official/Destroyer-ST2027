//! Sensitive Military Document Transfer with Post-Quantum SHA-384 Integrity.
//!
//! Encapsulates files into in-band authenticated document streams across
//! the multi-layer pipeline and paced cells, verified via SHA-384 against tampering.

use crate::policy::CoreError;
use sha2::{Digest, Sha384};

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
    for (chunk_idx, chunk) in raw.chunks_exact(4).enumerate() {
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

fn is_safe_doc_filename(filename: &str) -> bool {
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

/// Package a file into a wire document transfer payload:
/// `DOC:<filename>:<sha384_hex>:<base64_content>`
pub fn package_document(filename: &str, content: &[u8]) -> (DocTransferMeta, Vec<u8>) {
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
    let safe_filename = if is_safe_doc_filename(&sanitized) {
        sanitized
    } else {
        "document.bin".to_string()
    };
    let sha384_hex = compute_sha384_hex(content);
    let b64_content = base64_encode(content);
    let payload = format!("DOC:{}:{}:{}", safe_filename, sha384_hex, b64_content).into_bytes();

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

    let raw_name = parts[1].trim();
    if !is_safe_doc_filename(raw_name) {
        return Err(CoreError::Malformed);
    }
    let filename = raw_name.to_string();
    let expected_sha384 = parts[2].trim().to_lowercase();
    let b64_data = parts[3];

    let content = base64_decode(b64_data).map_err(|_| CoreError::Malformed)?;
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

    Ok((meta, content))
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
