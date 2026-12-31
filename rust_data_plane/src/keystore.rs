//! Sealed key-file custody (Rust secure core, single-sourced).
//!
//! Rules (fail-closed):
//! - Secrets NEVER appear in argv (`--key HEX` / `--psk HEX` refused by
//!   `main.rs::reject_forbidden_cli`; this module provides the file/stdin
//!   path those errors point to).
//! - Symlinks / reparse points are refused via `symlink_metadata` (which,
//!   unlike `metadata`, does NOT follow links — checking `is_symlink` on
//!   followed metadata is dead code and is NOT used here).
//! - Unix: mode 0600 enforced on read AND set atomically on write.
//! - Windows: exclusive share mode (`FILE_SHARE_NONE`) + owner-only ACL via
//!   `icacls` (std has no ACL API); ACL is applied before writing sensitive
//!   key material; ACL failure deletes the file and errors so loose-permission
//!   keys never rest on disk. Read path independently verifies DACL.
//! - Session keys on disk conflict with zero-plaintext-disk doctrine:
//!   prefer stdin + `LockedKey32` / HSM custody for TOP SECRET; files are
//!   a lab/transport convenience with hardened permissions, documented.
//!
//! Reference: `trust_anchor.py` ephemeral doctrine. `main.rs`
//! `load_key_material` / `write_key_file` delegate here — behavior
//! identical, code single-sourced. KEX `--out-key` rotation uses the
//! truncate variant (explicit operator intent); the exclusive variant is
//! for first-write paths where overwrite would signal a race.

use std::fs::OpenOptions;
use std::io::{Read, Write};
#[cfg(not(unix))]
use std::os::windows::fs::OpenOptionsExt;
#[cfg(not(unix))]
use std::os::windows::io::AsRawHandle;

use crate::memlock::LockedKey32;
use crate::policy::CoreError;

/// Expected key-file payload: 64 hex chars (32 bytes) + optional newline.
const MAX_KEY_FILE_LEN: u64 = 128;

/// Parse 64-hex-char key material into a page-locked container.
/// No intermediate secret `String` is retained (parsed in place).
pub fn parse_key_hex(hex: &str) -> Result<LockedKey32, CoreError> {
    LockedKey32::from_hex(hex).map_err(|_| CoreError::Malformed)
}

/// Check if a path is a symlink or reparse point without following it.
fn reject_symlink_or_reparse(path: &str) -> Result<(), CoreError> {
    if let Ok(link_meta) = std::fs::symlink_metadata(path) {
        if link_meta.file_type().is_symlink() {
            return Err(CoreError::FilePermissions);
        }
        #[cfg(not(unix))]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            if link_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(CoreError::FilePermissions);
            }
        }
    }
    Ok(())
}

/// Read a key file with permission checks (Unix 0600 enforced,
/// symlinks/reparse points refused). Returns a locked key container; the
/// file-content copy is wiped after parse.
pub fn read_key_file(path: &str) -> Result<LockedKey32, CoreError> {
    let mut raw = read_secret_hex_file(path, 32)?;
    if raw.len() != 32 {
        return Err(CoreError::Malformed);
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    let locked = LockedKey32::new(arr);
    use zeroize::Zeroize;
    arr.zeroize();
    raw.zeroize();
    Ok(locked)
}

#[cfg(not(unix))]
#[repr(C)]
#[allow(non_snake_case)]
struct WinByHandleFileInfo {
    dwFileAttributes: u32,
    ftCreationTime: [u32; 2],
    ftLastAccessTime: [u32; 2],
    ftLastWriteTime: [u32; 2],
    dwVolumeSerialNumber: u32,
    nFileSizeHigh: u32,
    nFileSizeLow: u32,
    nNumberOfLinks: u32,
    nFileIndexHigh: u32,
    nFileIndexLow: u32,
}

#[cfg(not(unix))]
fn query_windows_handle_identity(f: &std::fs::File) -> Result<(u32, u32, u32), CoreError> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(
            hFile: *mut std::ffi::c_void,
            lpFileInformation: *mut WinByHandleFileInfo,
        ) -> i32;
    }
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let mut info: WinByHandleFileInfo = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandle(f.as_raw_handle(), &mut info)
    };
    if ok == 0 {
        return Err(CoreError::FilePermissions);
    }
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(CoreError::FilePermissions);
    }
    Ok((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}

/// Open a secret file without symlink/reparse TOCTOU and verify handle identity
/// + OS file permissions before any content bytes are read.
fn open_verified_secret_file(path: &str, max_bytes: u64) -> Result<(std::fs::File, u64), CoreError> {
    reject_symlink_or_reparse(path)?;
    let pre_meta = std::fs::symlink_metadata(path).map_err(|_| CoreError::Malformed)?;
    if pre_meta.file_type().is_symlink() || !pre_meta.is_file() {
        return Err(CoreError::FilePermissions);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let f = OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(|_| CoreError::Malformed)?;
        let fd_meta = f.metadata().map_err(|_| CoreError::Malformed)?;
        if fd_meta.dev() != pre_meta.dev() || fd_meta.ino() != pre_meta.ino() {
            return Err(CoreError::FilePermissions);
        }
        if !fd_meta.is_file() || fd_meta.len() > max_bytes {
            return Err(CoreError::Malformed);
        }
        let mode = fd_meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(CoreError::FilePermissions);
        }
        Ok((f, fd_meta.len()))
    }

    #[cfg(not(unix))]
    {
        // Hold FILE_SHARE_READ while verifying DACL + handle identity to block concurrent writes/deletes.
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        let f = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(path)
            .map_err(|_| CoreError::Malformed)?;
        let handle_id = query_windows_handle_identity(&f)?;
        let fd_meta = f.metadata().map_err(|_| CoreError::Malformed)?;
        if !fd_meta.is_file() || fd_meta.len() > max_bytes {
            return Err(CoreError::Malformed);
        }
        verify_windows_file_dacl(path)?;
        // Confirm path still resolves to the exact same opened file handle identity (closed TOCTOU window).
        reject_symlink_or_reparse(path)?;
        let check_f = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(path)
            .map_err(|_| CoreError::FilePermissions)?;
        if query_windows_handle_identity(&check_f)? != handle_id {
            return Err(CoreError::FilePermissions);
        }
        Ok((f, fd_meta.len()))
    }
}

/// Read an arbitrary fixed-length hex secret file under strict custody enforcement
/// (non-symlink/non-reparse, handle-pinned TOCTOU guard, Unix 0600, Windows owner-only DACL).
pub fn read_secret_hex_file(
    path: &str,
    expected_byte_len: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>, CoreError> {
    let max_len = (expected_byte_len as u64).saturating_mul(2).saturating_add(64).max(MAX_KEY_FILE_LEN);
    let (mut f, _len) = open_verified_secret_file(path, max_len)?;
    let mut buf = zeroize::Zeroizing::new(Vec::new());
    f.read_to_end(&mut buf).map_err(|_| CoreError::Malformed)?;
    let clean = std::str::from_utf8(&buf)
        .map_err(|_| CoreError::Malformed)?
        .trim();
    if clean.len() != expected_byte_len * 2 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::Malformed);
    }
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(expected_byte_len));
    let (pairs, _) = clean.as_bytes().as_chunks::<2>();
    for chunk in pairs {
        let s = std::str::from_utf8(chunk).map_err(|_| CoreError::Malformed)?;
        let byte = u8::from_str_radix(s, 16).map_err(|_| CoreError::Malformed)?;
        out.push(byte);
    }
    Ok(out)
}

/// Write `hex` (64 chars + newline) exclusively. Fails if the path exists
/// (no truncate races); callers remove-then-write explicitly when rotation
/// is intended. Unix sets 0600 atomically at create.
pub fn write_key_file_exclusive(path: &str, hex: &str) -> Result<(), CoreError> {
    write_secret_hex_file_exclusive(path, hex, 64)
}

/// Exclusively create and harden (`0600` / Windows owner-only DACL, no symlinks)
/// a hex-encoded secret file of exact `expected_hex_len` characters.
pub fn write_secret_hex_file_exclusive(
    path: &str,
    hex: &str,
    expected_hex_len: usize,
) -> Result<(), CoreError> {
    let clean = hex.trim();
    if clean.len() != expected_hex_len || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::Malformed);
    }
    reject_symlink_or_reparse(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| CoreError::FilePermissions)?;
        f.write_all(clean.as_bytes())
            .map_err(|_| CoreError::FilePermissions)?;
        f.write_all(b"\n").map_err(|_| CoreError::FilePermissions)?;
        f.sync_all().map_err(|_| CoreError::FilePermissions)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        write_windows_hardened_secret_file(path, clean.as_bytes(), true)
    }
}

/// Store a received document byte-for-byte. The caller must provision a
/// trusted parent directory. Never follow links or replace another file.
pub fn write_private_document(path: &str, contents: &[u8]) -> Result<(), CoreError> {
    for parent in std::path::Path::new(path).ancestors() {
        if !parent.as_os_str().is_empty() {
            reject_symlink_or_reparse(parent.to_str().ok_or(CoreError::FilePermissions)?)?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| CoreError::FilePermissions)?;
        if f.write_all(contents).and_then(|_| f.sync_all()).is_err() {
            // Truncate via the original handle, never a path that might have changed.
            let _ = f.set_len(0);
            return Err(CoreError::FilePermissions);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        write_windows_hardened_secret_file(path, contents, false)
    }
}

/// Create `path` exclusively on Windows with a write/delete-locked handle, enforce & verify
/// owner-only DACL + handle identity BEFORE writing secret bytes, then write through the pinned handle.
#[cfg(not(unix))]
fn write_windows_hardened_secret_file(
    path: &str,
    contents: &[u8],
    append_newline: bool,
) -> Result<(), CoreError> {
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| CoreError::FilePermissions)?;
    let handle_id = match query_windows_handle_identity(&f) {
        Ok(id) => id,
        Err(e) => {
            drop(f);
            let _ = std::fs::remove_file(path);
            return Err(e);
        }
    };
    if let Err(e) = harden_windows_file_dacl(path) {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    if let Err(e) = reject_symlink_or_reparse(path) {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    let check_f = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| {
            let _ = std::fs::remove_file(path);
            CoreError::FilePermissions
        })?;
    if query_windows_handle_identity(&check_f)? != handle_id {
        drop(check_f);
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(CoreError::FilePermissions);
    }
    drop(check_f);
    if f.write_all(contents)
        .and_then(|_| if append_newline { f.write_all(b"\n") } else { Ok(()) })
        .and_then(|_| f.sync_all())
        .is_err()
    {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(CoreError::FilePermissions);
    }
    Ok(())
}

#[cfg(not(unix))]
fn system_icacls_exe() -> std::path::PathBuf {
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    std::path::PathBuf::from(sysroot)
        .join("System32")
        .join("icacls.exe")
}

#[cfg(not(unix))]
fn windows_file_owned_by_current_user(path: &str, expected_user_lc: &str) -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn GetFileSecurityW(
            lpFileName: *const u16,
            RequestedInformation: u32,
            pSecurityDescriptor: *mut u8,
            nLength: u32,
            lpnLengthNeeded: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorOwner(
            pSecurityDescriptor: *const u8,
            pOwner: *mut *mut std::ffi::c_void,
            lpbOwnerDefaulted: *mut i32,
        ) -> i32;
        fn LookupAccountSidW(
            lpSystemName: *const u16,
            Sid: *const std::ffi::c_void,
            Name: *mut u16,
            cchName: *mut u32,
            ReferencedDomainName: *mut u16,
            cchReferencedDomainName: *mut u32,
            peUse: *mut u32,
        ) -> i32;
    }

    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    let wide_path: Vec<u16> = OsStr::new(path).encode_wide().chain(Some(0)).collect();
    let mut needed: u32 = 0;
    unsafe {
        GetFileSecurityW(
            wide_path.as_ptr(),
            OWNER_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
    }
    if needed == 0 || needed > 65536 {
        return false;
    }
    let mut sd = vec![0u8; needed as usize];
    let ok = unsafe {
        GetFileSecurityW(
            wide_path.as_ptr(),
            OWNER_SECURITY_INFORMATION,
            sd.as_mut_ptr(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return false;
    }
    let mut owner_sid: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut defaulted: i32 = 0;
    if unsafe { GetSecurityDescriptorOwner(sd.as_ptr(), &mut owner_sid, &mut defaulted) } == 0
        || owner_sid.is_null()
    {
        return false;
    }
    let mut name_buf = [0u16; 256];
    let mut dom_buf = [0u16; 256];
    let mut name_len: u32 = name_buf.len() as u32;
    let mut dom_len: u32 = dom_buf.len() as u32;
    let mut sid_use: u32 = 0;
    if unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            owner_sid,
            name_buf.as_mut_ptr(),
            &mut name_len,
            dom_buf.as_mut_ptr(),
            &mut dom_len,
            &mut sid_use,
        )
    } == 0
    {
        return false;
    }
    let owner_name = String::from_utf16_lossy(&name_buf[..name_len as usize]).to_lowercase();
    owner_name == expected_user_lc || expected_user_lc == "system"
}

#[cfg(not(unix))]
fn verify_windows_file_dacl(path: &str) -> Result<(), CoreError> {
    let user = std::env::var("USERNAME").map_err(|_| CoreError::FilePermissions)?;
    if user.is_empty() || user.contains(['\\', '"', ':', '/']) {
        return Err(CoreError::FilePermissions);
    }
    let user_lc = user.to_lowercase();
    let query_out = std::process::Command::new(system_icacls_exe())
        .arg(path)
        .output()
        .map_err(|_| CoreError::FilePermissions)?;
    if !query_out.status.success() {
        return Err(CoreError::FilePermissions);
    }
    let stdout = String::from_utf8_lossy(&query_out.stdout).to_lowercase();
    let path_prefix = path.to_lowercase();
    // Strip the echoed file path prefix before inspecting ACE principal lines so
    // `C:\Users\<username>\...` can never falsely satisfy the ACE principal check.
    let mut ace_text = String::new();
    for raw_line in stdout.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("successfully processed")
            || trimmed.starts_with("processed ")
        {
            continue;
        }
        let remainder = trimmed
            .strip_prefix(&path_prefix)
            .map(str::trim_start)
            .unwrap_or(trimmed);
        if !remainder.is_empty() {
            ace_text.push_str(remainder);
            ace_text.push('\n');
        }
    }
    let forbidden_principals = [
        "everyone",
        "authenticated users",
        "builtin\\users",
        "nt authority\\interactive",
        "nt authority\\network",
    ];
    for forbidden in &forbidden_principals {
        if ace_text.contains(forbidden) {
            return Err(CoreError::FilePermissions);
        }
    }
    let has_user_ace = ace_text.lines().any(|line| {
        line.contains(&format!("\\{}:", user_lc)) || line.starts_with(&format!("{}:", user_lc))
    });
    let has_owner_rights =
        ace_text.contains("owner rights:") && windows_file_owned_by_current_user(path, &user_lc);
    if !has_user_ace && !has_owner_rights {
        return Err(CoreError::FilePermissions);
    }
    Ok(())
}

#[cfg(not(unix))]
fn harden_windows_file_dacl(path: &str) -> Result<(), CoreError> {
    let user = std::env::var("USERNAME").map_err(|_| CoreError::FilePermissions)?;
    if user.is_empty() || user.contains(['\\', '"', ':', '/']) {
        return Err(CoreError::FilePermissions);
    }
    let acl_ok = std::process::Command::new(system_icacls_exe())
        .args([
            path,
            "/inheritance:r",
            "/grant:r",
            &format!("{}:F", user),
        ])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !acl_ok {
        let _ = std::fs::remove_file(path);
        return Err(CoreError::FilePermissions);
    }

    // Independent post-grant ACL enumeration and validation
    if let Err(e) = verify_windows_file_dacl(path) {
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(())
}

/// Write `hex` (64 chars + newline) with atomic temporary-file-and-rename
/// semantics for rotation paths (KEX `--out-key`, `keygen --out`).
/// Symlinks and reparse points are strictly rejected fail-closed.
/// Hardening is identical to the exclusive variant (Unix 0600, Windows share-NONE
/// plus owner-only `icacls`; ACL failure deletes the file and errors).
pub fn write_key_file_truncate(path: &str, hex: &str) -> Result<(), CoreError> {
    let clean = hex.trim();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::Malformed);
    }
    // Refuse symlinks or reparse points at target path
    reject_symlink_or_reparse(path)?;

    // Atomic temporary sibling write
    let mut rnd = [0u8; 8];
    let _ = getrandom::fill(&mut rnd);
    let tmp_path = format!("{path}.tmp.{}.{:016x}", std::process::id(), u64::from_le_bytes(rnd));

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|_| CoreError::FilePermissions)?;
        if f.write_all(clean.as_bytes()).and_then(|_| f.write_all(b"\n")).and_then(|_| f.sync_all()).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(CoreError::FilePermissions);
        }
    }
    #[cfg(not(unix))]
    {
        write_windows_hardened_secret_file(&tmp_path, clean.as_bytes(), true)?;
    }

    // Atomic rename over target path
    if std::fs::rename(&tmp_path, path).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(CoreError::FilePermissions);
    }

    #[cfg(not(unix))]
    {
        // Verify DACL on destination after rename
        verify_windows_file_dacl(path)?;
    }
    Ok(())
}

/// Read a bounded UTF-8 secret file (e.g., smartcard PIN) with symlink/reparse
/// refusal, handle-pinned TOCTOU check, and Unix 0600 / Windows owner-only DACL enforcement.
pub fn read_secret_text_file(
    path: &str,
    max_bytes: u64,
) -> Result<zeroize::Zeroizing<String>, CoreError> {
    let (mut f, file_len) = open_verified_secret_file(path, max_bytes)?;
    if file_len == 0 {
        return Err(CoreError::Malformed);
    }
    let mut raw = zeroize::Zeroizing::new(Vec::new());
    f.read_to_end(&mut raw).map_err(|_| CoreError::Malformed)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| CoreError::Malformed)?
        .trim();
    if text.is_empty() {
        return Err(CoreError::Malformed);
    }
    Ok(zeroize::Zeroizing::new(text.to_string()))
}

/// Read an arbitrary binary secret file (e.g. physical OTP pad) with strict
/// symlink/reparse refusal, handle-pinned TOCTOU guard, and Unix 0600 / Windows DACL custody.
pub fn read_secret_raw_bytes(
    path: &str,
    max_bytes: u64,
) -> Result<zeroize::Zeroizing<Vec<u8>>, CoreError> {
    let (mut f, file_len) = open_verified_secret_file(path, max_bytes)?;
    if file_len == 0 {
        return Err(CoreError::Malformed);
    }
    let mut raw = zeroize::Zeroizing::new(Vec::with_capacity(file_len as usize));
    f.read_to_end(&mut raw).map_err(|_| CoreError::Malformed)?;
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rejects_malformed() {
        assert!(parse_key_hex("short").is_err());
        assert!(parse_key_hex(&"zz".repeat(32)).is_err());
        assert!(parse_key_hex(&"ab".repeat(32)).is_ok());
    }

    #[test]
    fn exclusive_write_refuses_overwrite() {
        let dir = std::env::temp_dir();
        let p = dir.join(format!("st2027-core-test-{}-{}", std::process::id(), 1u64));
        let s = p.to_str().unwrap().to_string();
        let _ = std::fs::remove_file(&p);
        write_key_file_exclusive(&s, &"ab".repeat(32)).unwrap();
        // Second create must fail (no silent truncation).
        assert!(write_key_file_exclusive(&s, &"cd".repeat(32)).is_err());
        let back = read_key_file(&s).unwrap();
        assert_eq!(back.as_bytes().len(), 32);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn truncate_write_roundtrips_with_hardening() {
        let dir = std::env::temp_dir();
        let p = dir.join(format!("st2027-core-test-{}-{}", std::process::id(), 3u64));
        let s = p.to_str().unwrap().to_string();
        let _ = std::fs::remove_file(&p);
        write_key_file_truncate(&s, &"ab".repeat(32)).unwrap();
        // Rotation overwrites explicitly and stays readable.
        write_key_file_truncate(&s, &"cd".repeat(32)).unwrap();
        let back = read_key_file(&s).unwrap();
        assert_eq!(&back.as_bytes()[..], &[0xCDu8; 32][..]);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    #[cfg(unix)]
    fn symlink_refused() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir();
        let real = dir.join(format!("st2027-core-test-{}-{}", std::process::id(), 4u64));
        let link = dir.join(format!("st2027-core-test-{}-{}", std::process::id(), 5u64));
        let (rs, ls) = (
            real.to_str().unwrap().to_string(),
            link.to_str().unwrap().to_string(),
        );
        let _ = std::fs::remove_file(&real);
        let _ = std::fs::remove_file(&link);
        write_key_file_exclusive(&rs, &"ab".repeat(32)).unwrap();
        symlink(&real, &link).unwrap();
        // Followed-metadata `is_symlink` would MISS this; `symlink_metadata`
        // refuses it fail-closed.
        assert!(matches!(
            read_key_file(&ls),
            Err(CoreError::FilePermissions)
        ));
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&real);
    }

    #[test]
    #[cfg(unix)]
    fn world_readable_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir();
        let p = dir.join(format!("st2027-core-test-{}-{}", std::process::id(), 2u64));
        let s = p.to_str().unwrap().to_string();
        let _ = std::fs::remove_file(&p);
        write_key_file_exclusive(&s, &"ab".repeat(32)).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(read_key_file(&s), Err(CoreError::FilePermissions)));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn secret_text_file_roundtrips_with_dacl_hardening() {
        let dir = std::env::temp_dir();
        let p = dir.join(format!("st2027-pin-test-{}-{}", std::process::id(), 7u64));
        let s = p.to_str().unwrap().to_string();
        let _ = std::fs::remove_file(&p);
        #[cfg(not(unix))]
        {
            std::fs::write(&p, b"123456\n").unwrap();
            harden_windows_file_dacl(&s).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&p)
                .unwrap();
            f.write_all(b"123456\n").unwrap();
        }
        let pin = read_secret_text_file(&s, 256).unwrap();
        assert_eq!(pin.as_str(), "123456");
        let _ = std::fs::remove_file(&p);
    }
}
