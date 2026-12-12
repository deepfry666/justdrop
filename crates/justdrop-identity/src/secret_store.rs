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
#[cfg(windows)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

/// Maximum accepted secret blob size on disk (16 MiB) to guard against OOM on corrupted files.
const MAX_SECRET_BLOB_BYTES: u64 = 16 * 1024 * 1024;

/// Application-specific DPAPI additional entropy bound to JustDrop identity blobs.
pub const DPAPI_ENTROPY: &[u8] = b"JustDrop.Identity.v1";

/// Human-readable DPAPI blob description attached to encrypted records on Windows.
pub const DPAPI_BLOB_DESCRIPTION: &str = "JustDrop Identity Store v1";

/// Subdirectory under `%LOCALAPPDATA%` (interactive user) or `%ProgramData%` (Windows service /
/// SYSTEM account) where DPAPI-encrypted identity blobs are stored.
pub const IDENTITY_SUBDIR_COMPONENTS: [&str; 2] = ["JustDrop", "identity"];

/// Fallback Windows ProgramData root used when running as a service / SYSTEM account and
/// `%ProgramData%` is not present in the environment.
pub const DEFAULT_WINDOWS_PROGRAM_DATA: &str = r"C:\ProgramData";

/// Restrictive SDDL applied to the machine-scoped service identity directory on Windows:
/// Protected DACL granting Full Control ONLY to `LocalSystem` (`SY`) and Built-in
/// Administrators (`BA`), removing inherited read access from unprivileged `Users`.
#[cfg(windows)]
const SERVICE_IDENTITY_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// DPAPI protection scope for [`DpapiSecretStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpapiScope {
    /// Current interactive Windows user's DPAPI master key (`0`).
    CurrentUser,
    /// Machine-wide DPAPI master key (`CRYPTPROTECT_LOCAL_MACHINE`), paired with a restrictive
    /// `SYSTEM` + `Administrators`-only directory ACL for `LocalSystem` service execution.
    LocalMachine,
}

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
    let invalid = |reason: &str| IdentityError::InvalidSecretKey {
        reason: reason.to_string(),
    };
    if key.is_empty() || key.len() > 128 {
        return Err(invalid("key length must be between 1 and 128 bytes"));
    }
    if key.starts_with('.') || key.ends_with('.') || key.contains("..") {
        return Err(invalid("key cannot start/end with '.' or contain '..'"));
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(invalid(
            "key may contain only ASCII letters, digits, '_', '-', and '.'",
        ));
    }

    let stem = key.split('.').next().unwrap_or(key);
    let stem_bytes = stem.as_bytes();
    let is_reserved = stem.eq_ignore_ascii_case("CON")
        || stem.eq_ignore_ascii_case("PRN")
        || stem.eq_ignore_ascii_case("AUX")
        || stem.eq_ignore_ascii_case("NUL")
        || stem.eq_ignore_ascii_case("CONIN$")
        || stem.eq_ignore_ascii_case("CONOUT$")
        || (stem_bytes.len() == 4
            && (stem_bytes[..3].eq_ignore_ascii_case(b"COM")
                || stem_bytes[..3].eq_ignore_ascii_case(b"LPT"))
            && stem_bytes[3].is_ascii_digit());
    if is_reserved {
        return Err(invalid("key uses a reserved Windows device name"));
    }
    Ok(())
}

/// Resolves the service-account DPAPI identity directory
/// (`%ProgramData%\JustDrop\identity`, falling back to `C:\ProgramData\JustDrop\identity`).
pub fn default_service_dpapi_identity_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .or_else(|| std::env::var_os("PROGRAMDATA"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_WINDOWS_PROGRAM_DATA));
    let mut path = base;
    for component in IDENTITY_SUBDIR_COMPONENTS {
        path.push(component);
    }
    path
}

/// Pure heuristic helper determining whether the supplied environment values indicate a
/// Windows service/SYSTEM context (missing `LOCALAPPDATA`, `systemprofile` path, or
/// built-in service account username).
pub(crate) fn is_service_context_env(
    local_appdata: Option<&str>,
    username: Option<&str>,
    userprofile: Option<&str>,
) -> bool {
    let is_service_path = |raw: &str| {
        let lower = raw.to_ascii_lowercase();
        lower.contains("systemprofile")
            || lower.contains("serviceprofiles\\localservice")
            || lower.contains("serviceprofiles\\networkservice")
    };
    let Some(local) = local_appdata.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    if is_service_path(local)
        || userprofile
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some_and(is_service_path)
    {
        return true;
    }
    username
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|u| {
            let u_upper = u.to_ascii_uppercase();
            matches!(
                u_upper.as_str(),
                "SYSTEM" | "LOCAL SERVICE" | "NETWORK SERVICE"
            ) || u_upper.ends_with('$')
        })
}

/// Resolves the default DPAPI identity storage directory and corresponding scope:
/// - Interactive user with valid `%LOCALAPPDATA%` -> `%LOCALAPPDATA%\JustDrop\identity` (`CurrentUser`).
/// - Windows `LocalSystem` / service account or unavailable `%LOCALAPPDATA%` ->
///   `%ProgramData%\JustDrop\identity` (`LocalMachine` + restrictive ACL).
pub fn resolve_default_dpapi_location() -> (PathBuf, DpapiScope) {
    #[cfg(windows)]
    let running_as_service_sid = is_current_process_service_account();
    #[cfg(not(windows))]
    let running_as_service_sid = false;

    let local_appdata_os = std::env::var_os("LOCALAPPDATA");
    let local_appdata_str = local_appdata_os
        .as_ref()
        .and_then(|v| v.to_str())
        .map(str::to_string);
    let username = std::env::var("USERNAME").ok();
    let userprofile = std::env::var("USERPROFILE").ok();

    let Some(local_appdata) = local_appdata_os.filter(|_| {
        !running_as_service_sid
            && !is_service_context_env(
                local_appdata_str.as_deref(),
                username.as_deref(),
                userprofile.as_deref(),
            )
    }) else {
        return (
            default_service_dpapi_identity_dir(),
            DpapiScope::LocalMachine,
        );
    };

    let mut path = PathBuf::from(local_appdata);
    for component in IDENTITY_SUBDIR_COMPONENTS {
        path.push(component);
    }
    (path, DpapiScope::CurrentUser)
}

/// Resolves the default Windows DPAPI identity storage directory
/// (`%LOCALAPPDATA%\JustDrop\identity` for interactive users, or
/// `%ProgramData%\JustDrop\identity` when running as SYSTEM/service or when `%LOCALAPPDATA%`
/// is unavailable).
pub fn default_dpapi_identity_dir() -> Result<PathBuf> {
    Ok(resolve_default_dpapi_location().0)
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

/// Reads a secret blob from disk after verifying its size does not exceed `MAX_SECRET_BLOB_BYTES`.
fn read_bounded_secret_file(path: &Path, operation: &'static str) -> Result<Option<Vec<u8>>> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(IdentityError::Io { operation, source }),
    };
    if meta.len() > MAX_SECRET_BLOB_BYTES {
        return Err(IdentityError::SecretStore {
            reason: format!(
                "secret blob exceeds maximum allowed size ({MAX_SECRET_BLOB_BYTES} bytes)"
            ),
        });
    }
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(IdentityError::Io { operation, source }),
    }
}

/// Best-effort overwrites a secret file with zeroes before deleting it.
fn secure_delete_file(target_path: &Path) -> Result<()> {
    static ZEROS: [u8; 4096] = [0u8; 4096];
    match fs::metadata(target_path) {
        Ok(meta) => {
            let len = usize::try_from(meta.len()).unwrap_or(0);
            if len > 0
                && let Ok(mut file) = OpenOptions::new().write(true).open(target_path)
            {
                let mut remaining = len;
                while remaining > 0 {
                    let chunk = remaining.min(ZEROS.len());
                    if file.write_all(&ZEROS[..chunk]).is_err() {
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

impl InMemorySecretStore {
    fn lock_poisoned() -> IdentityError {
        IdentityError::SecretStore {
            reason: "in-memory secret store lock poisoned".to_string(),
        }
    }
}

impl SecretStore for InMemorySecretStore {
    fn store(&self, key: &str, plaintext: &[u8]) -> Result<()> {
        validate_secret_key(key)?;
        let mut guard = self.entries.write().map_err(|_| Self::lock_poisoned())?;
        guard.insert(key.to_string(), Zeroizing::new(plaintext.to_vec()));
        Ok(())
    }

    fn load(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        validate_secret_key(key)?;
        let guard = self.entries.read().map_err(|_| Self::lock_poisoned())?;
        Ok(guard.get(key).cloned())
    }

    fn delete(&self, key: &str) -> Result<()> {
        validate_secret_key(key)?;
        let mut guard = self.entries.write().map_err(|_| Self::lock_poisoned())?;
        // Removing drops the `Zeroizing<Vec<u8>>`, zeroizing its heap buffer.
        let _ = guard.remove(key);
        Ok(())
    }
}

/// **TEST-ONLY** file-backed [`SecretStore`] for cross-platform CI testing of atomic
/// persistence, restart reload, and secure file deletion without Windows DPAPI.
///
/// **WARNING**: This store does **NOT** encrypt data at rest and MUST NEVER be used in
/// production Windows builds (use `DpapiSecretStore` on Windows instead).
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
        let Some(raw) = read_bounded_secret_file(&path, "read test secret blob")? else {
            return Ok(None);
        };
        let raw = Zeroizing::new(raw);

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
/// - **Scope Selection**:
///   - Interactive user mode ([`DpapiScope::CurrentUser`]): binds ciphertext to the current
///     Windows user's DPAPI master key under `%LOCALAPPDATA%\JustDrop\identity\`.
///   - Service / `LocalSystem` mode ([`DpapiScope::LocalMachine`]): uses
///     `CRYPTPROTECT_LOCAL_MACHINE` under `%ProgramData%\JustDrop\identity\` (or a custom
///     directory via [`Self::for_service_dir`]) hardened with a `SYSTEM` + `Administrators`-only
///     DACL so credentials persist reliably across SCM service restarts instead of falling back
///     to volatile in-memory storage.
/// - **Non-interactive**: always passes `CRYPTPROTECT_UI_FORBIDDEN`.
/// - **Application Entropy**: binds records to [`DPAPI_ENTROPY`] (`b"JustDrop.Identity.v1"`).
/// - **Memory Hygiene**: zeroizes `LocalAlloc` buffers allocated by DPAPI before releasing
///   them with `LocalFree`.
/// - **Atomic Disk Persistence**: writes ciphertext blobs via temp-file + `sync_all` + atomic rename.
#[cfg(windows)]
pub struct DpapiSecretStore {
    root_dir: PathBuf,
    entropy: Vec<u8>,
    scope: DpapiScope,
    acl_hardened: AtomicBool,
}

#[cfg(windows)]
impl fmt::Debug for DpapiSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpapiSecretStore")
            .field("root_dir", &self.root_dir)
            .field("entropy_len", &self.entropy.len())
            .field("scope", &self.scope)
            .finish()
    }
}

#[cfg(windows)]
impl DpapiSecretStore {
    /// Creates a DPAPI secret store using the resolved default location:
    /// - `%LOCALAPPDATA%\JustDrop\identity` (`CurrentUser`) for interactive users;
    /// - `%ProgramData%\JustDrop\identity` (`LocalMachine` + restrictive ACL) when running as
    ///   `LocalSystem`/service account or when `%LOCALAPPDATA%` is unavailable.
    pub fn new() -> Result<Self> {
        let (root_dir, scope) = resolve_default_dpapi_location();
        match scope {
            DpapiScope::LocalMachine => Ok(Self::for_service_dir(root_dir)),
            DpapiScope::CurrentUser => Ok(Self::with_dir(root_dir)),
        }
    }

    /// Creates a Current-User-scoped DPAPI secret store rooted at a custom directory with
    /// [`DPAPI_ENTROPY`].
    pub fn with_dir(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            entropy: DPAPI_ENTROPY.to_vec(),
            scope: DpapiScope::CurrentUser,
            acl_hardened: AtomicBool::new(false),
        }
    }

    /// Creates a service-scoped (`CRYPTPROTECT_LOCAL_MACHINE`) DPAPI secret store rooted at
    /// `root_dir` with [`DPAPI_ENTROPY`], applying a restrictive `SYSTEM` + `Administrators`
    /// ACL to `root_dir` before writing secrets.
    pub fn for_service_dir(root_dir: impl Into<PathBuf>) -> Self {
        let root_dir = root_dir.into();
        let hardened = match ensure_service_identity_dir_acl(&root_dir) {
            Ok(()) => true,
            Err(err) => {
                tracing::warn!(
                    dir = %root_dir.display(),
                    error = %err,
                    "could not pre-harden service identity directory ACL during initialization"
                );
                false
            }
        };
        Self {
            root_dir,
            entropy: DPAPI_ENTROPY.to_vec(),
            scope: DpapiScope::LocalMachine,
            acl_hardened: AtomicBool::new(hardened),
        }
    }

    /// Returns the active [`DpapiScope`] used when encrypting new blobs.
    pub const fn scope(&self) -> DpapiScope {
        self.scope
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

    fn to_dpapi_blob(
        bytes: &[u8],
        label: &str,
    ) -> Result<windows::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB> {
        let cb_data = u32::try_from(bytes.len()).map_err(|_| IdentityError::SecretStore {
            reason: format!("{label} exceeds DPAPI u32 size limit"),
        })?;
        Ok(windows::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB {
            cbData: cb_data,
            pbData: bytes.as_ptr() as *mut u8,
        })
    }

    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        use windows::Win32::Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
            CryptProtectData,
        };
        use windows::core::PCWSTR;

        let data_in = Self::to_dpapi_blob(plaintext, "secret payload")?;
        let entropy_blob = Self::to_dpapi_blob(&self.entropy, "DPAPI entropy")?;
        static DESC_WIDE: std::sync::LazyLock<Vec<u16>> = std::sync::LazyLock::new(|| {
            DPAPI_BLOB_DESCRIPTION
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect()
        });

        let mut data_out = CRYPT_INTEGER_BLOB::default();
        let mut flags = CRYPTPROTECT_UI_FORBIDDEN;
        if self.scope == DpapiScope::LocalMachine {
            flags |= CRYPTPROTECT_LOCAL_MACHINE;
        }

        // SAFETY: `data_in` and `entropy_blob` point to valid immutable byte slices that
        // DPAPI only reads; `DESC_WIDE` is NUL-terminated UTF-16; `data_out` receives a
        // LocalAlloc buffer managed by `LocalBlobGuard`.
        let call_res = unsafe {
            CryptProtectData(
                &data_in,
                PCWSTR::from_raw(DESC_WIDE.as_ptr()),
                Some(&entropy_blob),
                None,
                None,
                flags,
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

        let data_in = Self::to_dpapi_blob(ciphertext, "DPAPI ciphertext")?;
        let entropy_blob = Self::to_dpapi_blob(&self.entropy, "DPAPI entropy")?;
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
        if self.scope == DpapiScope::LocalMachine
            && (!self.acl_hardened.load(Ordering::Acquire) || !self.root_dir.is_dir())
        {
            // Fail closed: never persist `CRYPTPROTECT_LOCAL_MACHINE` secrets unless the
            // directory ACL is restricted to SYSTEM + Administrators (`CI-01`).
            ensure_service_identity_dir_acl(&self.root_dir)?;
            self.acl_hardened.store(true, Ordering::Release);
        }
        let ciphertext = self.protect(plaintext)?;
        atomic_write_file(&path, &ciphertext)
    }

    fn load(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = self.blob_path(key)?;
        let Some(ciphertext) = read_bounded_secret_file(&path, "read DPAPI ciphertext blob")?
        else {
            return Ok(None);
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

/// Checks whether the current Windows process token belongs to `LocalSystem`, `LocalService`,
/// or `NetworkService` (cached per process since the primary token user never changes).
#[cfg(windows)]
fn is_current_process_service_account() -> bool {
    static CACHED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CACHED.get_or_init(|| {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::Security::{
            GetTokenInformation, IsWellKnownSid, TOKEN_QUERY, TOKEN_USER, TokenUser,
            WinLocalServiceSid, WinLocalSystemSid, WinNetworkServiceSid,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let mut token = HANDLE::default();
        // SAFETY: `GetCurrentProcess()` returns a valid pseudo-handle; `token` is closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
            return false;
        }

        let mut required_len: u32 = 0;
        let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut required_len) };
        let is_service = if required_len as usize >= std::mem::size_of::<TOKEN_USER>() {
            let mut buf = vec![0u8; required_len as usize];
            let ok = unsafe {
                GetTokenInformation(
                    token,
                    TokenUser,
                    Some(buf.as_mut_ptr().cast()),
                    required_len,
                    &mut required_len,
                )
            }
            .is_ok();
            if ok {
                let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
                let sid = user.User.Sid;
                unsafe {
                    IsWellKnownSid(sid, WinLocalSystemSid).as_bool()
                        || IsWellKnownSid(sid, WinLocalServiceSid).as_bool()
                        || IsWellKnownSid(sid, WinNetworkServiceSid).as_bool()
                }
            } else {
                false
            }
        } else {
            false
        };

        unsafe {
            let _ = CloseHandle(token);
        }
        is_service
    })
}

/// Creates `dir` if missing and applies a protected DACL restricting access to `SYSTEM` and
/// Built-in `Administrators` so machine-scoped DPAPI blobs cannot be read by non-admin users.
#[cfg(windows)]
fn ensure_service_identity_dir_acl(dir: &Path) -> Result<()> {
    use core::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetNamedSecurityInfoW,
    };
    use windows::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows::core::{PCWSTR, PWSTR};

    fs::create_dir_all(dir).map_err(|source| IdentityError::Io {
        operation: "create service identity directory",
        source,
    })?;

    let sddl_wide: Vec<u16> = SERVICE_IDENTITY_DIR_SDDL
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut sd = PSECURITY_DESCRIPTOR::default();

    // SAFETY: `sddl_wide` is NUL-terminated UTF-16; `sd` is freed via `LocalFree` below.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .map_err(|e| IdentityError::SecretStore {
        reason: format!("failed to parse service identity directory SDDL: {e}"),
    })?;

    let mut dacl_present = windows::core::BOOL(0);
    let mut dacl_ptr: *mut ACL = core::ptr::null_mut();
    let mut dacl_defaulted = windows::core::BOOL(0);

    let dacl_res = unsafe {
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl_ptr, &mut dacl_defaulted)
    };

    let apply_res = if dacl_res.is_ok() && dacl_present.as_bool() && !dacl_ptr.is_null() {
        let mut path_wide: Vec<u16> = dir
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let status = unsafe {
            SetNamedSecurityInfoW(
                PWSTR(path_wide.as_mut_ptr()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(dacl_ptr.cast_const()),
                None,
            )
        };
        if status == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(IdentityError::SecretStore {
                reason: format!(
                    "failed to apply restrictive ACL to service identity directory (Win32 error {})",
                    status.0
                ),
            })
        }
    } else {
        Err(IdentityError::SecretStore {
            reason: "parsed service identity SDDL did not contain a valid DACL".to_string(),
        })
    };

    if !sd.0.is_null() {
        // SAFETY: `sd.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(sd.0.cast::<c_void>())));
        }
    }

    apply_res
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
            "COM0",
            "COM1",
            "LPT0",
            "CONIN$",
            "CONOUT$",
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

    #[test]
    fn service_account_env_detection_triggers_local_machine_programdata_fallback() {
        // Missing or empty LOCALAPPDATA (typical Session 0 LocalSystem) -> service context
        assert!(is_service_context_env(None, None, None));
        assert!(is_service_context_env(Some("   "), Some("Alice"), None));

        // systemprofile / serviceprofiles paths -> service context
        assert!(is_service_context_env(
            Some(r"C:\Windows\system32\config\systemprofile\AppData\Local"),
            Some("Alice"),
            None
        ));
        assert!(is_service_context_env(
            Some(r"C:\Windows\ServiceProfiles\LocalService\AppData\Local"),
            None,
            None
        ));
        assert!(is_service_context_env(
            Some(r"C:\Users\Alice\AppData\Local"),
            Some("SYSTEM"),
            None
        ));
        assert!(is_service_context_env(
            Some(r"C:\Users\Alice\AppData\Local"),
            Some("WORKSTATION$"),
            None
        ));

        // Normal interactive user -> CurrentUser context
        assert!(!is_service_context_env(
            Some(r"C:\Users\Alice\AppData\Local"),
            Some("Alice"),
            Some(r"C:\Users\Alice")
        ));

        let svc_dir = default_service_dpapi_identity_dir();
        let text = svc_dir.to_string_lossy();
        assert!(
            text.ends_with("JustDrop/identity") || text.ends_with(r"JustDrop\identity"),
            "unexpected service DPAPI dir: {text}"
        );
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
