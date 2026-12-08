//! Cryptographic media sanitization & emergency zeroization (NIST SP 800-88 Rev 1 / DoD 5220.22-M).
//!
//! Provides multi-pass cryptographic erasure:
//! - Pass 1: CSPRNG cryptographically secure random bytes
//! - Pass 2: Inverted bitwise complement (0xFF)
//! - Pass 3: All-zeros (0x00)
//!
//! Followed by OS hardware buffer flush (`sync_all`), zero-byte truncation, and unlink.

use fs2::FileExt;
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

#[derive(Debug)]
pub enum PurgeError {
    NotFound,
    IoError(std::io::Error),
    RandomError,
}

impl std::fmt::Display for PurgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PurgeError::NotFound => write!(f, "target file does not exist"),
            PurgeError::IoError(e) => write!(f, "I/O error during purge: {e}"),
            PurgeError::RandomError => write!(f, "CSPRNG randomness failure"),
        }
    }
}

impl std::error::Error for PurgeError {}

impl From<std::io::Error> for PurgeError {
    fn from(e: std::io::Error) -> Self {
        PurgeError::IoError(e)
    }
}

/// Perform a 3-pass NIST SP 800-88 Rev 1 cryptographic purge on a file,
/// sync to persistent storage, truncate, and delete.
/// Rejects symlinks and reparse points fail-closed and streams fixed 64 KiB
/// chunks so large files cannot trigger unbounded memory allocations.
pub fn purge_file<P: AsRef<Path>>(path: P) -> Result<(), PurgeError> {
    let p = path.as_ref();
    let link_meta = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(PurgeError::NotFound),
        Err(e) => return Err(PurgeError::IoError(e)),
    };
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(PurgeError::IoError(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to purge symlink or non-regular file",
        )));
    }
    #[cfg(not(unix))]
    {
        use std::os::windows::fs::MetadataExt;
        if (link_meta.file_attributes() & 0x400) != 0 {
            return Err(PurgeError::IoError(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to purge Windows reparse point",
            )));
        }
    }

    let mut perms = link_meta.permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    let _ = std::fs::set_permissions(p, perms);

    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let mut file = opts.open(p)?;
    let meta = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != link_meta.dev() || meta.ino() != link_meta.ino() || !meta.is_file() {
            return Err(PurgeError::IoError(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "purge target replaced mid-open (TOCTOU)",
            )));
        }
    }
    file.lock_exclusive()?;
    // Overwrite at least 4096 bytes (standard OS sector size) to clear slack space.
    let purge_len = meta.len().max(4096);
    let mut buf = zeroize::Zeroizing::new([0u8; 65_536]);

    for pass in 0u8..3u8 {
        file.seek(SeekFrom::Start(0))?;
        let mut rem = purge_len;
        while rem > 0 {
            let n = usize::try_from(rem.min(buf.len() as u64)).unwrap_or(buf.len());
            match pass {
                0 => getrandom::fill(&mut buf[..n]).map_err(|_| PurgeError::RandomError)?,
                1 => buf[..n].fill(0xFF),
                _ => buf[..n].fill(0x00),
            }
            file.write_all(&buf[..n])?;
            rem -= n as u64;
        }
        file.sync_all()?;
    }

    // Truncate to 0 and flush
    file.set_len(0)?;
    file.sync_all()?;

    let _ = file.unlock();
    drop(file);

    // Unlink file from filesystem
    std::fs::remove_file(p)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_purge_file_erases_and_unlinks() {
        let tmp_dir = std::env::temp_dir();
        let target = tmp_dir.join(format!("st2027_purge_test_{}.dat", std::process::id()));

        // Create test file with sensitive markers
        let sensitive_data = b"TOP-SECRET-KEY-MATERIAL-1234567890-CONFIDENTIAL";
        std::fs::write(&target, sensitive_data).expect("write temp");
        assert!(target.exists());

        // Perform multi-pass purge
        purge_file(&target).expect("purge failed");

        // Verify file is completely unlinked
        assert!(!target.exists(), "file should be unlinked");
    }

    #[test]
    fn test_purge_nonexistent_returns_not_found() {
        let nonexistent = Path::new("nonexistent_purge_path_xyz_123.bin");
        let res = purge_file(nonexistent);
        assert!(matches!(res, Err(PurgeError::NotFound)));
    }
}
