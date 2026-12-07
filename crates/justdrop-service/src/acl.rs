//! Strict Windows SDDL ACL policy validation and `SECURITY_ATTRIBUTES` construction
//! for the `\\.\pipe\JustDrop.Control.v1` Named Pipe.
//!
//! Security redline (`docs/ARCHITECTURE.md` §5):
//! - Access is restricted strictly to **SYSTEM (`SY`)**, **Built-in Administrators (`BA`)**,
//!   and the local **Interactive User (`IU`)**.
//! - Protected DACL (`D:P`) is mandatory so permissive parent ACEs can never be inherited.
//! - Zero access for Anonymous (`AN`), Everyone (`WD`), Guests (`BG`/`LG`), Network (`NU`),
//!   Authenticated Users (`AU`), Built-in Users (`BU`), or AppContainers (`AC`).

use crate::error::{Result, ServiceError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Safe Win32 Named Pipe access mask for Interactive User (`IU`):
/// `FILE_GENERIC_READ (0x00120089) | FILE_GENERIC_WRITE (0x00120116) = 0x0012019F`.
///
/// Includes `0x0004` (`FILE_APPEND_DATA` / `FILE_CREATE_PIPE_INSTANCE`) because Win32 maps
/// `GENERIC_WRITE` (requested by WinUI `PipeDirection.InOut`, Tokio `ClientOptions::open`,
/// `WindowsNamedPipeClient::connect`, and PowerShell clients) to `0x00120116`.
///
/// Server-side pipe spoofing is prevented by `FILE_FLAG_FIRST_PIPE_INSTANCE` on initial bind,
/// `PIPE_REJECT_REMOTE_CLIENTS`, keeping a continuous replacement listener active, and
/// client-side `verify_pipe_owner_is_privileged` (`S-1-5-18` / `S-1-5-32-544`), while this
/// mask strictly withholds `DELETE`, `WRITE_DAC`, `WRITE_OWNER`, and `GENERIC_ALL` from `IU`.
pub const IU_SAFE_PIPE_RIGHTS_MASK: u32 = 0x0012_019F;

/// Default strict SDDL applied to `\\.\pipe\JustDrop.Control.v1`.
///
/// - `D:P` — Protected DACL (no inherited ACEs)
/// - `(A;;GA;;;SY)` — Allow `GENERIC_ALL` to Local SYSTEM
/// - `(A;;GA;;;BA)` — Allow `GENERIC_ALL` to Built-in Administrators
/// - `(A;;0x0012019F;;;IU)` — Allow `FILE_GENERIC_READ | FILE_GENERIC_WRITE` to Interactive User
pub const CONTROL_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019F;;;IU)";

/// Explicitly forbidden SIDs / trustee abbreviations that must NEVER appear in an Allow ACE
/// on the JustDrop Control Pipe.
pub const FORBIDDEN_ALLOW_TRUSTEES: &[&str] = &[
    "WD",           // Everyone / World (S-1-1-0)
    "S-1-1-0",      // Everyone
    "AN",           // Anonymous Logon (S-1-5-7)
    "S-1-5-7",      // Anonymous Logon
    "BG",           // Built-in Guests (S-1-5-32-546)
    "S-1-5-32-546", // Built-in Guests
    "LG",           // Local Guest
    "NU",           // Network (S-1-5-2)
    "S-1-5-2",      // Network
    "AU",           // Authenticated Users (includes network/service/batch logons)
    "S-1-5-11",     // Authenticated Users
    "BU",           // Built-in Users (broader than Interactive User)
    "S-1-5-32-545", // Built-in Users
    "DU",           // Domain Users
    "AC",           // All Application Packages
    "S-1-15-2-1",   // All Application Packages
    "LW",           // Low Mandatory Level
];

/// Canonical trustee identities permitted in Allow ACEs on the Control Pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AllowedTrustee {
    /// Local SYSTEM (`SY` / `S-1-5-18`).
    System,
    /// Built-in Administrators (`BA` / `S-1-5-32-544`).
    Administrators,
    /// Local Interactive User (`IU` / `S-1-5-4`).
    InteractiveUser,
}

impl AllowedTrustee {
    fn parse(sid: &str) -> Option<Self> {
        match sid.to_ascii_uppercase().as_str() {
            "SY" | "S-1-5-18" => Some(Self::System),
            "BA" | "S-1-5-32-544" => Some(Self::Administrators),
            "IU" | "S-1-5-4" => Some(Self::InteractiveUser),
            _ => None,
        }
    }
}

/// Parsed SDDL Access Control Entry (ACE).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedAce {
    /// ACE type (e.g. `"A"` for Access Allowed, `"D"` for Access Denied).
    pub ace_type: String,
    /// ACE inheritance/audit flags.
    pub ace_flags: String,
    /// Rights specification (e.g. `"GA"`, `"GRGW"`).
    pub rights: String,
    /// Optional object GUID.
    pub object_guid: String,
    /// Optional inherited object GUID.
    pub inherit_object_guid: String,
    /// Account SID or well-known SDDL abbreviation (e.g. `"SY"`, `"BA"`, `"IU"`).
    pub account_sid: String,
}

/// Result of validating a Control Pipe SDDL string against JustDrop's strict ACL policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedSddl {
    /// Original normalized SDDL string.
    pub sddl: String,
    /// DACL flags extracted after `D:` (guaranteed to contain `P`).
    pub dacl_flags: String,
    /// Parsed ACEs in order.
    pub aces: Vec<ParsedAce>,
    /// Canonical set of trustees granted Allow access.
    pub allowed_trustees: BTreeSet<AllowedTrustee>,
}

/// Parses and validates an SDDL string against JustDrop's strict local-only Control Pipe policy.
///
/// Rejects:
/// - Missing `D:` DACL section or missing `P` (Protected) flag
/// - Malformed or empty ACE lists, or unexpected sections (`S:`/`O:`/`G:` tampering)
/// - Any Allow ACE referencing `WD` (Everyone), `AN` (Anonymous), `BG`/`LG` (Guest),
///   `NU` (Network), `AU` (Authenticated Users), `BU` (Built-in Users), `AC`, or any
///   trustee outside `{SY, BA, IU}`
/// - Granting administrative/DACL-modification rights (`GA`, `WD`, `WO`, `SD`) to `IU`
/// - Missing required trustees (`SY`, `BA`, `IU`)
pub fn validate_control_pipe_sddl(sddl: &str) -> Result<ValidatedSddl> {
    let trimmed = sddl.trim();
    if trimmed.is_empty() {
        return Err(sddl_violation("SDDL string must not be empty"));
    }

    let Some(rest) = trimmed.strip_prefix("D:") else {
        return Err(sddl_violation(
            "SDDL must begin with a DACL section ('D:') and contain no untrusted prefix",
        ));
    };

    let Some(first_paren) = rest.find('(') else {
        return Err(sddl_violation(
            "SDDL DACL must contain explicit ACE entries",
        ));
    };

    let dacl_flags = &rest[..first_paren];
    if !dacl_flags.contains('P') {
        return Err(sddl_violation(
            "SDDL DACL must include the 'P' (Protected) flag to block inherited permissive ACEs",
        ));
    }
    if !dacl_flags
        .chars()
        .all(|c| matches!(c, 'P' | 'A' | 'R' | 'I'))
    {
        return Err(sddl_violation(format!(
            "unexpected DACL flags '{dacl_flags}'"
        )));
    }

    let aces_str = &rest[first_paren..];
    let aces = parse_ace_list(aces_str)?;
    if aces.is_empty() {
        return Err(sddl_violation("SDDL DACL contains zero ACE entries"));
    }

    let mut allowed_trustees = BTreeSet::new();

    for ace in &aces {
        let ace_type_upper = ace.ace_type.to_ascii_uppercase();
        let sid_upper = ace.account_sid.to_ascii_uppercase();

        if sid_upper.is_empty() {
            return Err(sddl_violation("ACE has an empty account SID"));
        }

        let is_allow = matches!(ace_type_upper.as_str(), "A" | "OA" | "XA");
        let is_deny = matches!(ace_type_upper.as_str(), "D" | "OD" | "XD");

        if !is_allow && !is_deny {
            return Err(sddl_violation(format!(
                "unsupported ACE type '{}' in Control Pipe SDDL",
                ace.ace_type
            )));
        }

        if is_allow {
            if FORBIDDEN_ALLOW_TRUSTEES
                .iter()
                .any(|&f| f.eq_ignore_ascii_case(&sid_upper))
            {
                return Err(sddl_violation(format!(
                    "forbidden trustee '{sid_upper}' granted Allow access in SDDL"
                )));
            }

            let Some(trustee) = AllowedTrustee::parse(&sid_upper) else {
                return Err(sddl_violation(format!(
                    "trustee '{sid_upper}' is not in the strict allowlist (SY, BA, IU)"
                )));
            };

            validate_rights_for_trustee(trustee, &ace.rights)?;
            allowed_trustees.insert(trustee);
        }
    }

    for required in [
        AllowedTrustee::System,
        AllowedTrustee::Administrators,
        AllowedTrustee::InteractiveUser,
    ] {
        if !allowed_trustees.contains(&required) {
            return Err(sddl_violation(format!(
                "Control Pipe SDDL is missing required trustee {required:?}"
            )));
        }
    }

    Ok(ValidatedSddl {
        sddl: trimmed.to_string(),
        dacl_flags: dacl_flags.to_string(),
        aces,
        allowed_trustees,
    })
}

fn parse_ace_list(mut s: &str) -> Result<Vec<ParsedAce>> {
    let mut aces = Vec::new();
    while !s.is_empty() {
        if !s.starts_with('(') {
            return Err(sddl_violation(format!(
                "unexpected trailing token in SDDL DACL: '{s}'"
            )));
        }
        let Some(end_idx) = s.find(')') else {
            return Err(sddl_violation("unclosed '(' in SDDL ACE"));
        };
        let inner = &s[1..end_idx];
        if inner.contains('(') {
            return Err(sddl_violation("nested '(' is invalid inside an SDDL ACE"));
        }
        let parts: Vec<&str> = inner.split(';').collect();
        if parts.len() != 6 {
            return Err(sddl_violation(format!(
                "malformed ACE '({inner})': expected 6 ';'-separated fields, got {}",
                parts.len()
            )));
        }
        aces.push(ParsedAce {
            ace_type: parts[0].trim().to_string(),
            ace_flags: parts[1].trim().to_string(),
            rights: parts[2].trim().to_string(),
            object_guid: parts[3].trim().to_string(),
            inherit_object_guid: parts[4].trim().to_string(),
            account_sid: parts[5].trim().to_string(),
        });
        s = &s[end_idx + 1..];
    }
    Ok(aces)
}

fn validate_rights_for_trustee(trustee: AllowedTrustee, rights: &str) -> Result<()> {
    let r = rights.trim().to_ascii_uppercase();
    if r.is_empty() {
        return Err(sddl_violation(format!(
            "empty rights field for trustee {trustee:?}"
        )));
    }

    // Interactive User (IU) MUST NOT be granted administrative, delete, execute, or
    // DACL/owner modification rights (`GA`, `FA`, `SD`, `WD`, `WO`, or any bit outside
    // `FILE_GENERIC_READ | FILE_GENERIC_WRITE = 0x0012019F`).
    if trustee == AllowedTrustee::InteractiveUser {
        if let Some(hex) = r.strip_prefix("0X") {
            let mask = u32::from_str_radix(hex, 16).map_err(|_| {
                sddl_violation(format!(
                    "malformed hex rights mask '{r}' for Interactive User (IU)"
                ))
            })?;
            if mask == 0 {
                return Err(sddl_violation(
                    "Interactive User (IU) rights mask must be non-zero",
                ));
            }
            if (mask & !IU_SAFE_PIPE_RIGHTS_MASK) != 0 {
                return Err(sddl_violation(format!(
                    "Interactive User (IU) rights mask '{r}' exceeds safe pipe read/write mask 0x{IU_SAFE_PIPE_RIGHTS_MASK:08X}"
                )));
            }
            return Ok(());
        }

        if !r.len().is_multiple_of(2) {
            return Err(sddl_violation(format!(
                "malformed symbolic rights '{r}' for Interactive User (IU)"
            )));
        }
        for chunk in r.as_bytes().as_chunks::<2>().0 {
            let code = std::str::from_utf8(chunk).unwrap_or("");
            if !matches!(code, "GR" | "FR" | "GW" | "FW") {
                return Err(sddl_violation(format!(
                    "Interactive User (IU) must not be granted '{code}' (only read/write pipe rights or 0x0012019F are allowed)"
                )));
            }
        }
    }

    Ok(())
}

/// Hardened SDDL expected on `%ProgramData%\JustDrop` (`SYSTEM` + `Administrators` Full Control,
/// `Users` Read & Execute only, protected DACL blocking inherited `CREATOR OWNER` write ACEs).
pub const PROGRAMDATA_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

/// Strictly private SDDL for `%ProgramData%\JustDrop\.outbound_staging` (`SYSTEM` + `Administrators`
/// ONLY — zero Built-in Users read access so staged copies of a user's files cannot be read by
/// other local users during an outbound transfer, Issue #1).
pub const PRIVATE_STAGING_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// User-writable SDDL for fallback shared receive directories created by `LocalSystem`
/// (`SYSTEM` + `Administrators` Full Control, `Interactive User` Modify = `0x001301BF` so
/// standard users can move, rename, and delete files received via AirDrop).
pub const USER_WRITABLE_RECEIVE_DIR_SDDL: &str =
    "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301BF;;;IU)";

/// Ensures a fallback receive directory exists, is not a symlink/reparse point, and on Windows
/// grants `Interactive User` Modify permissions so standard users are never locked out of their
/// own received files.
pub fn ensure_user_writable_receive_dir(path: &std::path::Path) -> Result<()> {
    if !path.exists() {
        std::fs::create_dir_all(path)
            .map_err(|e| ServiceError::io("create default receive directory", e))?;
    }
    justdrop_core::verify_no_reparse_or_symlink(path, path)?;

    #[cfg(windows)]
    {
        apply_hardened_dacl(path, USER_WRITABLE_RECEIVE_DIR_SDDL, false)?;
    }

    Ok(())
}

/// Verifies that a privileged service data directory is not a symlink/reparse point and
/// (on Windows under `%ProgramData%`) is owned by SYSTEM or Administrators with no
/// unprivileged write ACEs (Issue #10).
pub fn verify_hardened_service_dir(path: &std::path::Path) -> Result<()> {
    justdrop_core::verify_no_reparse_or_symlink(path, path)?;

    #[cfg(windows)]
    {
        verify_windows_dir_owner_and_dacl(path)?;
    }

    Ok(())
}

/// Ensures a privileged service data directory (`%ProgramData%\JustDrop`) exists, is NOT a
/// symlink/reparse point, is owned by `SYSTEM` or `Administrators` (failing closed if planted
/// by a standard user), strips inherited `ProgramData` write ACEs by applying
/// [`PROGRAMDATA_DIR_SDDL`] with `PROTECTED_DACL_SECURITY_INFORMATION`, and verifies the
/// resulting owner and DACL (Issue #10).
pub fn ensure_hardened_service_dir(path: &std::path::Path) -> Result<()> {
    if !path.exists() {
        std::fs::create_dir_all(path)
            .map_err(|e| ServiceError::io("create service data directory", e))?;
    }
    justdrop_core::verify_no_reparse_or_symlink(path, path)?;

    #[cfg(windows)]
    {
        apply_hardened_dacl(path, PROGRAMDATA_DIR_SDDL, true)?;
        verify_windows_dir_owner_and_dacl(path)?;
    }

    Ok(())
}

/// Ensures a strictly private service staging directory (`.outbound_staging`) exists, is NOT a
/// symlink/reparse point, and on Windows has a protected `SYSTEM` + `Administrators`-only DACL
/// (`PRIVATE_STAGING_DIR_SDDL`, zero `Users` read access, Issue #1).
pub fn ensure_private_staging_dir(path: &std::path::Path) -> Result<()> {
    if !path.exists() {
        std::fs::create_dir_all(path)
            .map_err(|e| ServiceError::io("create private staging directory", e))?;
    }
    justdrop_core::verify_no_reparse_or_symlink(path, path)?;

    #[cfg(windows)]
    {
        apply_hardened_dacl(path, PRIVATE_STAGING_DIR_SDDL, false)?;
    }

    Ok(())
}

#[cfg(windows)]
fn apply_hardened_dacl(
    path: &std::path::Path,
    sddl: &str,
    only_under_programdata: bool,
) -> Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows::core::{BOOL, PCWSTR, PWSTR};

    if only_under_programdata {
        let path_upper = path.to_string_lossy().to_ascii_uppercase();
        if !path_upper.contains(r"\PROGRAMDATA\") {
            return Ok(());
        }
    }

    let wide_path: Vec<u16> = OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // Step 1: Verify existing owner is SYSTEM or Administrators BEFORE modifying DACL.
    // Never bless a directory planted by an unprivileged user!
    if only_under_programdata {
        let mut owner_sid = PSID::default();
        let mut existing_sd = PSECURITY_DESCRIPTOR::default();
        let err = unsafe {
            GetNamedSecurityInfoW(
                PCWSTR(wide_path.as_ptr()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(&mut owner_sid),
                None,
                None,
                None,
                &mut existing_sd,
            )
        };
        if err.is_err() {
            return Err(sddl_violation(format!(
                "GetNamedSecurityInfoW owner check failed for '{}': {err:?}",
                path.display()
            )));
        }
        let owner_str = {
            let mut pwstr = PWSTR::null();
            let s = if unsafe { ConvertSidToStringSidW(owner_sid, &mut pwstr) }.is_ok()
                && !pwstr.is_null()
            {
                let out = unsafe { pwstr.to_string().ok() };
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(pwstr.0.cast())));
                }
                out.unwrap_or_default()
            } else {
                String::new()
            };
            if !existing_sd.0.is_null() {
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(existing_sd.0)));
                }
            }
            s
        };
        if !matches!(owner_str.as_str(), "S-1-5-18" | "S-1-5-32-544") {
            return Err(sddl_violation(format!(
                "refusing to harden ProgramData directory '{}' owned by untrusted SID '{owner_str}'",
                path.display()
            )));
        }
    }

    // Step 2: Apply protected DACL from `sddl`, stripping inherited ACEs.
    let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut new_sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide_sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut new_sd,
            None,
        )
        .map_err(|e| sddl_violation(format!("parse directory SDDL failed: {e}")))?;
    }

    let mut dacl_present = BOOL(0);
    let mut new_dacl: *mut ACL = std::ptr::null_mut();
    let mut dacl_defaulted = BOOL(0);
    let dacl_res = unsafe {
        GetSecurityDescriptorDacl(
            new_sd,
            &mut dacl_present,
            &mut new_dacl,
            &mut dacl_defaulted,
        )
    };
    let set_res = if dacl_res.is_ok() && dacl_present.as_bool() && !new_dacl.is_null() {
        let mut wide_mut = wide_path;
        unsafe {
            SetNamedSecurityInfoW(
                PWSTR(wide_mut.as_mut_ptr()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(new_dacl),
                None,
            )
        }
    } else {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(new_sd.0)));
        }
        return Err(sddl_violation("directory SDDL did not yield a valid DACL"));
    };

    unsafe {
        let _ = LocalFree(Some(HLOCAL(new_sd.0)));
    }

    if set_res.is_err() {
        return Err(sddl_violation(format!(
            "SetNamedSecurityInfoW failed to harden '{}': {set_res:?}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn verify_windows_dir_owner_and_dacl(path: &std::path::Path) -> Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID,
    };
    use windows::core::{PCWSTR, PWSTR};

    // Only enforce strict SYSTEM/Admin ownership for paths under ProgramData (allow temp/test dirs).
    let path_upper = path.to_string_lossy().to_ascii_uppercase();
    let is_programdata = path_upper.contains(r"\PROGRAMDATA\");
    if !is_programdata {
        return Ok(());
    }

    let wide: Vec<u16> = OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut owner_sid = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();

    // SAFETY: `wide` is NUL-terminated UTF-16; `sd` is freed via `LocalFree` below.
    let err = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner_sid),
            None,
            Some(&mut dacl),
            None,
            &mut sd,
        )
    };
    if err.is_err() {
        return Err(sddl_violation(format!(
            "GetNamedSecurityInfoW('{}') failed: {err:?}",
            path.display()
        )));
    }

    struct SdGuard(PSECURITY_DESCRIPTOR);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            if !self.0.0.is_null() {
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(self.0.0)));
                }
            }
        }
    }
    let _sd_guard = SdGuard(sd);

    let sid_to_string = |sid: PSID| -> Option<String> {
        let mut pwstr = PWSTR::null();
        if unsafe { ConvertSidToStringSidW(sid, &mut pwstr) }.is_ok() && !pwstr.is_null() {
            let s = unsafe { pwstr.to_string().ok() };
            unsafe {
                let _ = LocalFree(Some(HLOCAL(pwstr.0.cast())));
            }
            s
        } else {
            None
        }
    };

    // 1. Owner MUST be LocalSystem (S-1-5-18) or Built-in Administrators (S-1-5-32-544).
    let owner_str = sid_to_string(owner_sid).unwrap_or_default();
    if !matches!(owner_str.as_str(), "S-1-5-18" | "S-1-5-32-544") {
        return Err(sddl_violation(format!(
            "ProgramData directory '{}' has untrusted owner SID '{owner_str}' (expected SYSTEM or Administrators)",
            path.display()
        )));
    }

    // 2. Reject any Allow ACE granting write/delete/DACL rights to non-admin SIDs.
    const WRITE_DANGEROUS_MASK: u32 = 0x4000_0000 // GENERIC_WRITE
        | 0x1000_0000 // GENERIC_ALL
        | 0x0000_0002 // FILE_WRITE_DATA / FILE_ADD_FILE
        | 0x0000_0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
        | 0x0000_0040 // FILE_DELETE_CHILD
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000; // WRITE_OWNER

    if !dacl.is_null() {
        let mut info = ACL_SIZE_INFORMATION::default();
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        }
        .is_ok()
        {
            for idx in 0..info.AceCount {
                let mut ace_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
                if unsafe { GetAce(dacl, idx, &mut ace_ptr) }.is_ok() && !ace_ptr.is_null() {
                    let hdr = unsafe { &*(ace_ptr as *const ACE_HEADER) };
                    // ACCESS_ALLOWED_ACE_TYPE == 0
                    if hdr.AceType == 0 {
                        let ace = unsafe { &*(ace_ptr as *const ACCESS_ALLOWED_ACE) };
                        let ace_sid = PSID((&ace.SidStart as *const u32).cast_mut().cast());
                        let sid_str = sid_to_string(ace_sid).unwrap_or_default();
                        let is_privileged = matches!(sid_str.as_str(), "S-1-5-18" | "S-1-5-32-544");
                        if !is_privileged && (ace.Mask & WRITE_DANGEROUS_MASK) != 0 {
                            return Err(sddl_violation(format!(
                                "ProgramData directory '{}' grants write access (0x{:08X}) to non-admin SID '{sid_str}'",
                                path.display(),
                                ace.Mask
                            )));
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

fn sddl_violation(reason: impl Into<String>) -> ServiceError {
    ServiceError::SddlPolicyViolation {
        reason: reason.into(),
    }
}

/// Windows RAII wrapper holding a Win32 `PSECURITY_DESCRIPTOR` parsed via
/// `ConvertStringSecurityDescriptorToSecurityDescriptorW` and freed via `LocalFree`.
#[cfg(windows)]
pub struct WindowsSecurityAttributes {
    security_descriptor: windows::Win32::Security::PSECURITY_DESCRIPTOR,
}

#[cfg(windows)]
impl WindowsSecurityAttributes {
    /// Validates `sddl` against JustDrop's strict ACL policy and converts it into a
    /// Win32 security descriptor via `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    pub fn from_sddl(sddl: &str) -> Result<Self> {
        validate_control_pipe_sddl(sddl)?;

        use windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows::Win32::Security::PSECURITY_DESCRIPTOR;
        use windows::core::PCWSTR;

        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd = PSECURITY_DESCRIPTOR::default();

        // SAFETY: `wide` is a valid NUL-terminated UTF-16 string and `sd` is an out-pointer
        // owned by `WindowsSecurityAttributes` and freed via `LocalFree` in `Drop`.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .map_err(|e| ServiceError::SddlPolicyViolation {
                reason: format!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {e}"),
            })?;
        }

        if sd.0.is_null() {
            return Err(ServiceError::SddlPolicyViolation {
                reason:
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW returned null descriptor"
                        .into(),
            });
        }

        Ok(Self {
            security_descriptor: sd,
        })
    }

    /// Builds a [`windows::Win32::Security::SECURITY_ATTRIBUTES`] referencing the owned
    /// security descriptor (`bInheritHandle = FALSE`).
    pub fn as_security_attributes(&self) -> windows::Win32::Security::SECURITY_ATTRIBUTES {
        use windows::Win32::Security::SECURITY_ATTRIBUTES;
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.security_descriptor.0,
            bInheritHandle: false.into(),
        }
    }
}

#[cfg(windows)]
impl Drop for WindowsSecurityAttributes {
    fn drop(&mut self) {
        if !self.security_descriptor.0.is_null() {
            use windows::Win32::Foundation::{HLOCAL, LocalFree};
            // SAFETY: `security_descriptor.0` was allocated by
            // `ConvertStringSecurityDescriptorToSecurityDescriptorW` and must be freed once
            // with `LocalFree`.
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.security_descriptor.0)));
            }
            self.security_descriptor.0 = std::ptr::null_mut();
        }
    }
}

// SAFETY: The Win32 self-relative security descriptor buffer is immutable after creation and
// freed exclusively in `Drop`.
#[cfg(windows)]
unsafe impl Send for WindowsSecurityAttributes {}
#[cfg(windows)]
unsafe impl Sync for WindowsSecurityAttributes {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_control_pipe_sddl_grants_generic_read_write_to_interactive_user() {
        const FILE_GENERIC_READ: u32 = 0x0012_0089;
        const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
        const DELETE: u32 = 0x0001_0000;
        const WRITE_DAC: u32 = 0x0004_0000;
        const WRITE_OWNER: u32 = 0x0008_0000;

        assert_eq!(
            IU_SAFE_PIPE_RIGHTS_MASK,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE
        );
        assert_eq!(IU_SAFE_PIPE_RIGHTS_MASK & 0x0004, 0x0004);
        assert_eq!(
            IU_SAFE_PIPE_RIGHTS_MASK & (DELETE | WRITE_DAC | WRITE_OWNER),
            0
        );
        assert!(CONTROL_PIPE_SDDL.contains("0x0012019F"));

        let validated = validate_control_pipe_sddl(CONTROL_PIPE_SDDL)
            .expect("default CONTROL_PIPE_SDDL must validate");
        assert_eq!(validated.aces.len(), 3);
        assert!(validated.dacl_flags.contains('P'));

        // Symbolic GRGW maps to FILE_GENERIC_READ | FILE_GENERIC_WRITE and is accepted.
        assert!(validate_control_pipe_sddl("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)").is_ok());
        // Narrower read-only mask 0x00120089 is also accepted.
        assert!(
            validate_control_pipe_sddl("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00120089;;;IU)").is_ok()
        );

        // Escalated rights for IU (DELETE / WRITE_DAC / WRITE_OWNER / GA / FA) MUST be rejected.
        for bad in [
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0013019F;;;IU)", // adds DELETE
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0016019F;;;IU)", // adds WRITE_DAC
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x001A019F;;;IU)", // adds WRITE_OWNER
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)",
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;FA;;;IU)",
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGWSD;;;IU)",
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019F;;;WD)",
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019F;;;AU)",
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019F;;;BU)",
        ] {
            assert!(
                validate_control_pipe_sddl(bad).is_err(),
                "expected SDDL violation for '{bad}'"
            );
        }
    }
}
