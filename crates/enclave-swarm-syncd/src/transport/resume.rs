//! Resumable L2 downloads. A download interrupted by sleep, a key wipe, a
//! deadline or a lost seed keeps the encrypted Bao stream segments it had
//! received, exactly as seeds serve them (ciphertext and key index, both
//! under the namespace key). A later download replays that prefix through
//! the same Bao verification and decryption and fetches only the rest.
//!
//! Nothing here is trusted: replayed bytes are verified against the signed
//! roots like network bytes, and plaintext exists only in the CAS session,
//! which an interrupted download aborts as before. Cached bytes are never
//! attributed to a seed; a Bao failure near the cache boundary discards the
//! cache instead.
use enclave_core::error::EnclaveResult;
use enclave_core::{err, fail};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use super::quic::SEGMENT;

/// Partial streams older than this are discarded when a download starts.
const STALE_SECS: u64 = 7 * 24 * 3600;

/// The verified-by-replay prefix of one encoded stream.
#[derive(Debug)]
pub struct SegmentCache {
    file: std::fs::File,
    path: PathBuf,
    total: u64,
    segments: u64,
    /// Segments present when this download began.
    initial: u64,
}

fn canonical_root(root: &str) -> bool {
    root.len() == 64 && root.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl SegmentCache {
    /// Open (or start) the cache of `root`, whose encoded stream is `total`
    /// bytes. A torn trailing segment is dropped.
    pub fn open(dir: &Path, root: &str, total: u64) -> EnclaveResult<Self> {
        if !canonical_root(root) {
            fail!(EINVAL, "RESUME_ROOT");
        }
        enclave_core::fsutil::private_dir(dir)?;
        let path = dir.join(format!("{root}.part"));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|e| err!(EIO, "RESUME_OPEN", "{e}"))?;
        let len = file.metadata().map_err(|e| err!(EIO, "RESUME_STAT", "{e}"))?.len();
        let full = SEGMENT as u64;
        let kept = if len >= total { total } else { len - len % full };
        if kept != len {
            file.set_len(kept).map_err(|e| err!(EIO, "RESUME_TRUNCATE", "{e}"))?;
        }
        let segments = if kept == total { total.div_ceil(full) } else { kept / full };
        Ok(Self { file, path, total, segments, initial: segments })
    }
    /// Segments held.
    pub fn segments(&self) -> u64 {
        self.segments
    }
    /// Segments held when this download began.
    pub fn initial(&self) -> u64 {
        self.initial
    }
    /// Cached segment `index`.
    pub fn read(&self, index: u64) -> EnclaveResult<Vec<u8>> {
        if index >= self.segments {
            fail!(EINVAL, "RESUME_INDEX");
        }
        let offset = index * SEGMENT as u64;
        let mut bytes = vec![0; (self.total - offset).min(SEGMENT as u64) as usize];
        self.file.read_exact_at(&mut bytes, offset).map_err(|e| err!(EIO, "RESUME_READ", "{e}"))?;
        Ok(bytes)
    }
    /// Append segment `index` when it extends the contiguous prefix.
    pub fn append(&mut self, index: u64, bytes: &[u8]) -> EnclaveResult<()> {
        if index != self.segments {
            return Ok(());
        }
        let offset = index * SEGMENT as u64;
        if offset >= self.total {
            fail!(EINVAL, "RESUME_INDEX");
        }
        let expected = (self.total - offset).min(SEGMENT as u64) as usize;
        if bytes.len() != expected {
            fail!(EINVAL, "RESUME_SEGMENT_LENGTH");
        }
        self.file.write_all_at(bytes, offset).map_err(|e| err!(EIO, "RESUME_WRITE", "{e}"))?;
        self.segments += 1;
        Ok(())
    }
    /// Delete the cache (completed download, or a prefix that failed replay).
    pub fn discard(self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Remove partial streams untouched for longer than `STALE_SECS`.
pub fn prune(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let stale = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age.as_secs() > STALE_SECS);
        if stale && entry.file_name().to_string_lossy().ends_with(".part") {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("mc-resume-{:x}", enclave_core::rng::u64()));
        enclave_core::fsutil::private_dir(&d).unwrap();
        d
    }

    #[test]
    fn prefix_survives_reopen_and_a_torn_tail_is_dropped() {
        let d = dir();
        let root = "ab".repeat(32);
        let total = SEGMENT as u64 * 2 + 100;
        let mut cache = SegmentCache::open(&d, &root, total).unwrap();
        cache.append(0, &vec![1; SEGMENT]).unwrap();
        cache.append(2, &[3; 100]).unwrap(); // not contiguous: ignored
        assert_eq!(cache.segments(), 1);
        drop(cache);
        // A torn write leaves part of segment 1.
        let path = d.join(format!("{root}.part"));
        std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all_at(&[2; 10], SEGMENT as u64).unwrap();
        let mut cache = SegmentCache::open(&d, &root, total).unwrap();
        assert_eq!((cache.segments(), cache.initial()), (1, 1));
        assert_eq!(cache.read(0).unwrap(), vec![1; SEGMENT]);
        cache.append(1, &vec![2; SEGMENT]).unwrap();
        cache.append(2, &[3; 100]).unwrap();
        assert_eq!(cache.read(2).unwrap(), vec![3; 100]);
        assert!(cache.append(3, &[0; 1]).unwrap_err().is("RESUME_INDEX"));
        assert_eq!(cache.segments(), 3);
        cache.discard();
        assert!(!path.exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn wrong_length_and_non_canonical_roots_refuse() {
        let d = dir();
        assert!(SegmentCache::open(&d, "../etc", 10).unwrap_err().is("RESUME_ROOT"));
        assert!(SegmentCache::open(&d, &"AB".repeat(32), 10).unwrap_err().is("RESUME_ROOT"));
        let mut cache = SegmentCache::open(&d, &"cd".repeat(32), SEGMENT as u64 * 2).unwrap();
        assert!(cache.append(0, &[0; 5]).unwrap_err().is("RESUME_SEGMENT_LENGTH"));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
