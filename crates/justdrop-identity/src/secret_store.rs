//! DPAPI-protected secret storage and portable test backends.
//!
//! **Hard Security Redline**: This module stores only already-exchanged short-lived
//! opaque session tokens and identity certificates/private keys. Plaintext Apple ID
//! passwords are NEVER accepted or persisted anywhere in `justdrop-identity`.

use crate::error::{IdentityError, Result};
use std::collections::HashMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

/// Application-specific DPAPI additional entropy bound to JustDrop identity blobs.
pub const DPAPI_ENTROPY: &[u8] = b"JustDrop.Identity.v1";

/// Human-readable DPAPI blob description attached to encrypted records on Windows.
pub const DPAPI_BLOB_DESCRIPTION: &str = "JustDrop Identity Store v1";

/// Subdirectory under `%LOCALAPPDATA%` where DPAPI-encrypted identity blobs are stored.
pub const IDENTITY_SUBDIR_COMPONENTS: [&str; 2] = ["JustDrop", "identity"];

/// File extension used for DPAPI ciphertext blobs.
#[cfg(windows)]
const DPAPI_FILE_EXTENSION: &str = "dpapi";

/// File extension and header magic for [`TestFileSecretStore`] (test-only, NOT encrypted).
const TEST_FILE_EXTENSION: &str = "jdtest";
const TEST_FILE_MAGIC: &[u8; 8] = b"JDTEST01";

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Platform-abstracted secret storage trait for encrypted session persistence.
///
/// Returned plaintext bytes are always wrapped in [`Zeroizing<Vec<u8>>`] so secret
/// material is scrubbed from memory when dropped.
pub trait SecretStore: Send + Sync {
    /// Persists `plaintext` under `key`, atomically replacing any existing value.
    fn store(&self, key: &str, plaintext: &[u8]) -> Result<()>;

    /// Loads and decrypts the secret stored under `key`, returning `Ok(None)` if absent.
    fn load(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>>;

    /// Securely wipes and removes the secret stored under `key` (idempotent if absent).
    fn delete(&self, key: &str) -> Result<()>;
}

/// Validates a secret store key so it cannot cause path traversal or illegal Windows filenames.
pub fn validate_secret_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > 128 {
        return Err(IdentityError::InvalidSecretKey {
            reason: "key length must be between 1 and 128 bytes".to_string(),
        });
    }
    if key.starts_with('.') || key.ends_with('.') || key.contains("..") {
        return Err(IdentityError::InvalidSecretKey {
            reason: "key cannot start/end with '.' or contain '..'".to_string(),
        });
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(IdentityError::InvalidSecretKey {
            reason: "key may contain only ASCII letters, digits, '_', '-', and '.'".to_string(),
        });
    }

    let stem = key.split('.').next().unwrap_or(key).to_ascii_uppercase();
    let is_reserved = matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_reserved {
        return Err(IdentityError::InvalidSecretKey {
            reason: "key uses a reserved Windows device name".to_string(),
        });
    }
    Ok(())
}

/// Resolves the default Windows DPAPI identity storage directory
/// (`%LOCALAPPDATA%\JustDrop\identity`).
pub fn default_dpapi_identity_dir() -> Result<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA").ok_or_else(|| IdentityError::SecretStore {
        reason: "LOCALAPPDATA environment variable is not set".to_string(),
    })?;
    let mut path = PathBuf::from(base);
    for component in IDENTITY_SUBDIR_COMPONENTS {
        path.push(component);
    }
    Ok(path)
}

/// Atomically writes `data` to `target_path` by writing to a unique sibling temporary
/// file, flushing to disk (`sync_all`), and renaming into place.
fn atomic_write_file(target_path: &Path, data: &[u8]) -> Result<()> {
    let parent = target_path
        .parent()
        .ok_or_else(|| IdentityError::SecretStore {
            reason: "target secret path has no parent directory".to_string(),
        })?;
    fs::create_dir_all(parent).map_err(|source| IdentityError::Io {
        operation: "create_dir_all",
        source,
    })?;

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| IdentityError::SecretStore {
            reason: "target secret filename is invalid".to_string(),
        })?;

    let pid = std::process::id();
    let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.{pid}.{seq}.tmp"));

    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(IdentityError::Io {
            operation: "write temporary secret blob",
            source,
        });
    }

    if let Err(source) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(IdentityError::Io {
            operation: "atomic rename secret blob",
            source,
        });
    }

    Ok(())
}

/// Best-effort overwrites a secret file with zeroes before deleting it.
fn secure_delete_file(target_path: &Path) -> Result<()> {
    match fs::metadata(target_path) {
        Ok(meta) => {
            let len = usize::try_from(meta.len()).unwrap_or(0);
            if len > 0
                && let Ok(mut file) = OpenOptions::new().write(true).open(target_path)
            {
                let zeros = vec![0u8; len.min(64 * 1024)];
                let mut remaining = len;
                while remaining > 0 {
                    let chunk = remaining.min(zeros.len());
                    if file.write_all(&zeros[..chunk]).is_err() {
                        break;
                    }
                    remaining -= chunk;
                }
                let _ = file.sync_all();
            }
            match fs::remove_file(target_path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(source) => Err(IdentityError::Io {
                    operation: "remove secret blob",
                    source,
                }),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(IdentityError::Io {
            operation: "stat secret blob for deletion",
            source,
        }),
    }
}

/// Portable, thread-safe in-memory [`SecretStore`] backed by [`Zeroizing<Vec<u8>>`].
///
/// Suitable for ephemeral sessions and cross-platform CI tests.
#[derive(Default)]
pub struct InMemorySecretStore {
    entries: RwLock<HashMap<String, Zeroizing<Vec<u8>>>>,
}

impl fmt::Debug for InMemorySecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.entries.read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("InMemorySecretStore")
            .field("entry_count", &count)
            .finish()
    }
}

impl InMemorySecretStore {
    /// Creates an empty in-memory secret store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of stored secrets.
    pub fn len(&self) -> usize {
        self.entries.read().map(|g| g.len()).unwrap_or(0)
    }

    /// Returns `true` if no secrets are currently stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` if an entry exists for `key`.
    pub fn contains_key(&self, key: &str) -> bool {
        self.entries
            .read()
            .map(|g| g.contains_key(key))
            .unwrap_or(false)
    }
}

impl SecretStore for InMemorySecretStore {
    fn store(&self, key: &str, plaintext: &[u8]) -> Result<()> {
        validate_secret_key(key)?;
        let mut guard = self
            .entries
            .write()
            .map_err(|_| IdentityError::SecretStore {
                reason: "in-memory secret store lock poisoned".to_string(),
            })?;
        guard.insert(key.to_string(), Zeroizing::new(plaintext.to_vec()));
        Ok(())
    }

    fn load(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        validate_secret_key(key)?;
        let guard = self
            .entries
            .read()
            .map_err(|_| IdentityError::SecretStore {
                reason: "in-memory secret store lock poisoned".to_string(),
            })?;
        Ok(guard.get(key).cloned())
    }

    fn delete(&self, key: &str) -> Result<()> {
        validate_secret_key(key)?;
        let mut guard = self
            .entries
            .write()
            .map_err(|_| IdentityError::SecretStore {
                reason: "in-memory secret store lock poisoned".to_string(),
            })?;
        // Removing drops the `Zeroizing<Vec<u8>>`, zeroizing its heap buffer.
        let _ = guard.remove(key);
        Ok(())
    }
}

/// **TEST-ONLY** file-backed [`SecretStore`] for cross-platform CI testing of atomic
/// persistence, restart reload, and secure file deletion without Windows DPAPI.
///
/// **WARNING**: This store does **NOT** encrypt data at rest and MUST NEVER be used in
/// production Windows builds (use [`DpapiSecretStore`] on Windows instead).
pub struct TestFileSecretStore {
    root_dir: PathBuf,
}

impl fmt::Debug for TestFileSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestFileSecretStore")
            .field("root_dir", &self.root_dir)
            .finish()
    }
}

impl TestFileSecretStore {
    /// Creates a **test-only** file secret store rooted at `root_dir`.
    pub fn new_test_only(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
        }
    }

    /// Returns the filesystem path where `key` is stored (after key validation).
    pub fn blob_path(&self, key: &str) -> Result<PathBuf> {
        validate_secret_key(key)?;
        Ok(self.root_dir.join(format!("{key}.{TEST_FILE_EXTENSION}")))
    }
}

impl SecretStore for TestFileSecretStore {
    fn store(&self, key: &str, plaintext: &[u8]) -> Result<()> {
        let path = self.blob_path(key)?;
        let mut framed =
            Zeroizing::new(Vec::with_capacity(TEST_FILE_MAGIC.len() + plaintext.len()));
        framed.extend_from_slice(TEST_FILE_MAGIC);
        framed.extend_from_slice(plaintext);
        atomic_write_file(&path, &framed)
    }

    fn load(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = self.blob_path(key)?;
        let raw = match fs::read(&path) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(IdentityError::Io {
                    operation: "read test secret blob",
                    source,
                });
            }
        };

        if raw.len() < TEST_FILE_MAGIC.len() || &raw[..TEST_FILE_MAGIC.len()] != TEST_FILE_MAGIC {
            return Err(IdentityError::SecretStore {
                reason: "corrupted test secret file header".to_string(),
            });
        }

        Ok(Some(Zeroizing::new(raw[TEST_FILE_MAGIC.len()..].to_vec())))
    }

    fn delete(&self, key: &str) -> Result<()> {
        let path = self.blob_path(key)?;
        secure_delete_file(&path)
    }
}

/// Real Windows DPAPI-protected [`SecretStore`] (`CryptProtectData` / `CryptUnprotectData`).
///
/// - **Current User Scope**: never sets `CRYPTPROTECT_LOCAL_MACHINE`, binding ciphertext to
///   the current interactive Windows user's DPAPI master key.
/// - **Non-interactive**: always passes `CRYPTPROTECT_UI_FORBIDDEN`.
/// - **Application Entropy**: binds records to [`DPAPI_ENTROPY`] (`b"JustDrop.Identity.v1"`).
/// - **Memory Hygiene**: zeroizes `LocalAlloc` buffers allocated by DPAPI before releasing
///   them with `LocalFree`.
/// - **Atomic Disk Persistence**: writes ciphertext blobs under
///   `%LOCALAPPDATA%\JustDrop\identity\` via temp-file + `sync_all` + atomic rename.
#[cfg(windows)]
pub struct DpapiSecretStore {
    root_dir: PathBuf,
    entropy: Vec<u8>,
}

#[cfg(windows)]
impl fmt::Debug for DpapiSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpapiSecretStore")
            .field("root_dir", &self.root_dir)
            .field("entropy_len", &self.entropy.len())
            .finish()
    }
}

#[cfg(windows)]
impl DpapiSecretStore {
    /// Creates a DPAPI secret store using the default directory
    /// `%LOCALAPPDATA%\JustDrop\identity` and [`DPAPI_ENTROPY`].
    pub fn new() -> Result<Self> {
        let root_dir = default_dpapi_identity_dir()?;
        Ok(Self::with_dir(root_dir))
    }

    /// Creates a DPAPI secret store rooted at a custom directory with [`DPAPI_ENTROPY`].
    pub fn with_dir(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            entropy: DPAPI_ENTROPY.to_vec(),
        }
    }

    /// Returns the root directory storing `.dpapi` ciphertext blobs.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Returns the `.dpapi` blob path for `key` after key validation.
    pub fn blob_path(&self, key: &str) -> Result<PathBuf> {
        validate_secret_key(key)?;
        Ok(self.root_dir.join(format!("{key}.{DPAPI_FILE_EXTENSION}")))
    }

    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        use windows::Win32::Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
        };
        use windows::core::PCWSTR;

        let data_len = u32::try_from(plaintext.len()).map_err(|_| IdentityError::SecretStore {
            reason: "secret payload exceeds DPAPI u32 size limit".to_string(),
        })?;
        let entropy_len =
            u32::try_from(self.entropy.len()).map_err(|_| IdentityError::SecretStore {
                reason: "DPAPI entropy exceeds u32 size limit".to_string(),
            })?;

        let data_in = CRYPT_INTEGER_BLOB {
            cbData: data_len,
            pbData: plaintext.as_ptr() as *mut u8,
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy_len,
            pbData: self.entropy.as_ptr() as *mut u8,
        };
        let desc_wide: Vec<u16> = DPAPI_BLOB_DESCRIPTION
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut data_out = CRYPT_INTEGER_BLOB::default();

        // SAFETY: `data_in` and `entropy_blob` point to valid immutable byte slices that
        // DPAPI only reads; `desc_wide` is NUL-terminated UTF-16; `data_out` receives a
        // LocalAlloc buffer managed by `LocalBlobGuard`.
        let call_res = unsafe {
            CryptProtectData(
                &data_in,
                PCWSTR::from_raw(desc_wide.as_ptr()),
                Some(&entropy_blob),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };

        if let Err(err) = call_res {
            return Err(IdentityError::Dpapi {
                operation: "CryptProtectData",
                code: err.code().0 as u32,
            });
        }

        let guard = LocalBlobGuard { blob: data_out };
        Ok(guard.as_slice().to_vec())
    }

    fn unprotect(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        use windows::Win32::Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
        };

        let data_len = u32::try_from(ciphertext.len()).map_err(|_| IdentityError::SecretStore {
            reason: "DPAPI ciphertext exceeds u32 size limit".to_string(),
        })?;
        let entropy_len =
            u32::try_from(self.entropy.len()).map_err(|_| IdentityError::SecretStore {
                reason: "DPAPI entropy exceeds u32 size limit".to_string(),
            })?;

        let data_in = CRYPT_INTEGER_BLOB {
            cbData: data_len,
            pbData: ciphertext.as_ptr() as *mut u8,
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy_len,
            pbData: self.entropy.as_ptr() as *mut u8,
        };

        let mut data_out = CRYPT_INTEGER_BLOB::default();

        // SAFETY: `data_in` and `entropy_blob` reference live slices read-only by DPAPI;
        // `data_out` receives a LocalAlloc plaintext buffer that `LocalBlobGuard` zeroizes
        // and frees via `LocalFree` on drop.
        let call_res = unsafe {
            CryptUnprotectData(
                &data_in,
                None,
                Some(&entropy_blob),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };

        if let Err(err) = call_res {
            return Err(IdentityError::Dpapi {
                operation: "CryptUnprotectData",
                code: err.code().0 as u32,
            });
        }

        let guard = LocalBlobGuard { blob: data_out };
        Ok(Zeroizing::new(guard.as_slice().to_vec()))
    }
}

#[cfg(windows)]
impl SecretStore for DpapiSecretStore {
    fn store(&self, key: &str, plaintext: &[u8]) -> Result<()> {
        let path = self.blob_path(key)?;
        let ciphertext = self.protect(plaintext)?;
        atomic_write_file(&path, &ciphertext)
    }

    fn load(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = self.blob_path(key)?;
        let ciphertext = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(IdentityError::Io {
                    operation: "read DPAPI ciphertext blob",
                    source,
                });
            }
        };
        let plaintext = self.unprotect(&ciphertext)?;
        Ok(Some(plaintext))
    }

    fn delete(&self, key: &str) -> Result<()> {
        let path = self.blob_path(key)?;
        secure_delete_file(&path)
    }
}

/// RAII guard for a Win32 `CRYPT_INTEGER_BLOB` allocated by DPAPI via `LocalAlloc`.
///
/// Zeroizes the buffer using volatile writes (`zeroize::Zeroize`) before calling `LocalFree`.
#[cfg(windows)]
struct LocalBlobGuard {
    blob: windows::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB,
}

#[cfg(windows)]
impl LocalBlobGuard {
    fn as_slice(&self) -> &[u8] {
        if self.blob.pbData.is_null() || self.blob.cbData == 0 {
            &[]
        } else {
            // SAFETY: DPAPI returned `pbData` valid for `cbData` bytes until `LocalFree`.
            unsafe { std::slice::from_raw_parts(self.blob.pbData, self.blob.cbData as usize) }
        }
    }
}

#[cfg(windows)]
impl Drop for LocalBlobGuard {
    fn drop(&mut self) {
        use core::ffi::c_void;
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        use zeroize::Zeroize;

        if !self.blob.pbData.is_null() {
            if self.blob.cbData > 0 {
                // SAFETY: `pbData` is exclusively owned by this guard and valid for `cbData` bytes.
                let slice = unsafe {
                    std::slice::from_raw_parts_mut(self.blob.pbData, self.blob.cbData as usize)
                };
                slice.zeroize();
            }
            // SAFETY: DPAPI allocates `pbData` with `LocalAlloc`; freeing once on drop is required.
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.blob.pbData.cast::<c_void>())));
            }
            self.blob.pbData = core::ptr::null_mut();
            self.blob.cbData = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_validation_blocks_traversal_and_reserved_names() {
        assert!(validate_secret_key("apple_id_session_v1").is_ok());
        assert!(validate_secret_key("key-01.bin").is_ok());

        for bad in [
            "",
            "../evil",
            "a/b",
            "a\\b",
            ".hidden",
            "trailing.",
            "has..dots",
            "CON",
            "nul.dpapi",
            "COM1",
            "space key",
        ] {
            assert!(
                validate_secret_key(bad).is_err(),
                "expected key '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn in_memory_store_roundtrip_and_delete() {
        let store = InMemorySecretStore::new();
        assert!(store.load("session").unwrap().is_none());

        store.store("session", b"opaque-token-bytes").unwrap();
        assert!(store.contains_key("session"));
        let loaded = store.load("session").unwrap().unwrap();
        assert_eq!(loaded.as_slice(), b"opaque-token-bytes");

        // Debug output must never leak stored secret contents.
        let debug_str = format!("{store:?}");
        assert!(!debug_str.contains("opaque-token-bytes"));

        store.delete("session").unwrap();
        assert!(store.load("session").unwrap().is_none());
        assert!(store.is_empty());
    }

    #[test]
    fn test_file_store_atomic_roundtrip_and_wipe() {
        let tmp = tempfile::tempdir().unwrap();
        let store = TestFileSecretStore::new_test_only(tmp.path());

        assert!(store.load("apple_id_session_v1").unwrap().is_none());

        store
            .store("apple_id_session_v1", b"first-session-blob")
            .unwrap();
        assert_eq!(
            store
                .load("apple_id_session_v1")
                .unwrap()
                .unwrap()
                .as_slice(),
            b"first-session-blob"
        );

        // Atomic overwrite
        store
            .store("apple_id_session_v1", b"rotated-session-blob")
            .unwrap();
        assert_eq!(
            store
                .load("apple_id_session_v1")
                .unwrap()
                .unwrap()
                .as_slice(),
            b"rotated-session-blob"
        );

        let path = store.blob_path("apple_id_session_v1").unwrap();
        assert!(path.exists());

        store.delete("apple_id_session_v1").unwrap();
        assert!(!path.exists());
        assert!(store.load("apple_id_session_v1").unwrap().is_none());

        // Idempotent second delete
        store.delete("apple_id_session_v1").unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_store_encrypts_at_rest_roundtrips_and_deletes() {
        let tmp = tempfile::tempdir().unwrap();
        let store = DpapiSecretStore::with_dir(tmp.path());
        let plaintext = b"justdrop-dpapi-roundtrip-opaque-session-token";

        assert!(store.load("apple_id_session_v1").unwrap().is_none());
        store.store("apple_id_session_v1", plaintext).unwrap();

        let blob_path = store.blob_path("apple_id_session_v1").unwrap();
        let on_disk = fs::read(&blob_path).unwrap();
        assert!(!on_disk.is_empty());
        assert!(
            !on_disk
                .windows(plaintext.len())
                .any(|window| window == plaintext),
            "DPAPI blob on disk must never contain plaintext bytes"
        );

        let decrypted = store.load("apple_id_session_v1").unwrap().unwrap();
        assert_eq!(decrypted.as_slice(), plaintext);

        store.delete("apple_id_session_v1").unwrap();
        assert!(!blob_path.exists());
        assert!(store.load("apple_id_session_v1").unwrap().is_none());
    }
}
