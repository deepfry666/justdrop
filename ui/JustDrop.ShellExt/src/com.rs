//! Native Windows COM `IExplorerCommand` implementation for `JustDrop.ShellExt`.
//!
//! Exports `DllMain`, `DllGetClassObject`, and `DllCanUnloadNow` for registration via the
//! Windows 11 Sparse MSIX `AppxManifest.xml` (`com:SurrogateServer` +
//! `desktop4:FileExplorerContextMenus`) as well as the Windows 10 `ExplorerCommandHandler`
//! registry fallback.

use crate::JUSTDROP_SHELL_EXT_GUID_PARTS;
use crate::dispatch::windows_dispatch::dispatch_shell_send;
use crate::dispatch::{
    DispatchError, MAX_SELECTED_PATHS, SelectionCache, SelectionClassification, ShellSendRequest,
    classify_selection_with, collect_unique_valid_paths_with, quick_exceeds_limit_probe_with,
};
use crate::i18n::{
    AppLanguagePreference, fallback_locale_for_windows_langid, format_invoke_error_dialog,
    menu_title_for_selection, menu_tooltip_for_selection, read_language_preference_from_file,
    resolve_app_exe_path, resolve_effective_locale, resolve_icon_resource_path, settings_json_path,
};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};
use windows::Win32::Foundation::{
    CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER,
    ERROR_CANCELLED, HMODULE, S_FALSE, S_OK,
};
use windows::Win32::Globalization::{
    GetUserDefaultLocaleName, GetUserDefaultUILanguage, LCIDToLocaleName,
};
use windows::Win32::System::Com::{
    CoTaskMemAlloc, CoTaskMemFree, IBindCtx, IClassFactory, IClassFactory_Impl,
};
use windows::Win32::System::LibraryLoader::{DisableThreadLibraryCalls, GetModuleFileNameW};
use windows::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows::Win32::UI::Shell::{
    ECF_DEFAULT, ECS_DISABLED, ECS_ENABLED, ECS_HIDDEN, FOLDERID_LocalAppData,
    IEnumExplorerCommand, IExplorerCommand, IExplorerCommand_Impl, IShellItemArray,
    KF_FLAG_DEFAULT, SHGetKnownFolderPath, SIGDN_FILESYSPATH,
};
use windows::Win32::UI::WindowsAndMessaging::{
    MB_ICONERROR, MB_ICONWARNING, MB_OK, MB_SETFOREGROUND, MessageBoxW,
};
use windows::core::{
    BOOL, Error, GUID, HRESULT, IUnknown, Interface, PCWSTR, PWSTR, Ref, Result, implement,
};

/// Active COM object + `IClassFactory::LockServer` reference count for `DllCanUnloadNow`.
static DLL_REF_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Saved module handle from `DllMain(DLL_PROCESS_ATTACH)` used to resolve sibling `JustDrop.App.exe`.
static DLL_MODULE_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

/// Cached directory containing this DLL (immutable for the lifetime of the loaded module).
static MODULE_DIR_CACHE: OnceLock<PathBuf> = OnceLock::new();

/// Cached `%LOCALAPPDATA%` path from `SHGetKnownFolderPath` (immutable per user Explorer session).
static LOCAL_APP_DATA_CACHE: OnceLock<String> = OnceLock::new();

/// Stat-validated cache for `%LOCALAPPDATA%\JustDrop\settings.json` language preference.
static SETTINGS_LANG_CACHE: Mutex<Option<(u64, Option<SystemTime>, AppLanguagePreference)>> =
    Mutex::new(None);

/// Canonical Windows `GUID` for `JustDropExplorerCommand`, constructed directly from the shared
/// cross-platform [`JUSTDROP_SHELL_EXT_GUID_PARTS`] constant.
pub const JUSTDROP_SHELL_EXT_GUID: GUID = GUID::from_values(
    JUSTDROP_SHELL_EXT_GUID_PARTS.data1,
    JUSTDROP_SHELL_EXT_GUID_PARTS.data2,
    JUSTDROP_SHELL_EXT_GUID_PARTS.data3,
    JUSTDROP_SHELL_EXT_GUID_PARTS.data4,
);

/// Maximum UTF-16 buffer length accepted when querying the DLL module path.
const MAX_EXTENDED_PATH_UTF16: usize = 32_768;

/// Windows `LOCALE_NAME_MAX_LENGTH` (85 UTF-16 code units including NUL).
const LOCALE_NAME_BUF_LEN: usize = 85;

/// Standard Win32/COM `E_PENDING` (`0x8000000A`) returned by `IExplorerCommand::GetState`
/// when `fOkToBeSlow == FALSE` and enumerating the selection should move to a worker thread.
const E_PENDING: HRESULT = HRESULT(0x8000_000A_u32 as i32);

/// Short TTL for sharing a definitive `GetState` classification with `GetTitle`/`GetToolTip`
/// within the same File Explorer context-menu query.
const SELECTION_CACHE_TTL: Duration = Duration::from_secs(2);

/// Short TTL for avoiding duplicate `settings.json` reads between back-to-back `GetTitle` and
/// `GetToolTip` calls while still picking up in-app language changes on the next right-click.
const LOCALE_CACHE_TTL: Duration = Duration::from_millis(500);

struct CoTaskMemGuard(PWSTR);

impl Drop for CoTaskMemGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated with `CoTaskMemAlloc` by Shell COM APIs.
            unsafe {
                CoTaskMemFree(Some(self.0.0 as *const c_void));
            }
            self.0 = PWSTR::null();
        }
    }
}

fn increment_dll_ref_count() {
    DLL_REF_COUNT.fetch_add(1, Ordering::AcqRel);
}

fn decrement_dll_ref_count() {
    let mut current = DLL_REF_COUNT.load(Ordering::Acquire);
    while current > 0 {
        match DLL_REF_COUNT.compare_exchange_weak(
            current,
            current - 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(observed) => current = observed,
        }
    }
}

pub(crate) fn encode_wide_nul(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Allocates a NUL-terminated UTF-16 string via `CoTaskMemAlloc` for Shell COM out-parameters,
/// writing directly into the COM buffer with zero intermediate heap `Vec<u16>` allocation.
fn alloc_co_task_mem_utf16(text: &str) -> Result<PWSTR> {
    let unit_len = text
        .encode_utf16()
        .count()
        .checked_add(1)
        .ok_or_else(|| Error::from(E_OUTOFMEMORY))?;
    let byte_len = unit_len
        .checked_mul(std::mem::size_of::<u16>())
        .ok_or_else(|| Error::from(E_OUTOFMEMORY))?;

    // SAFETY: `CoTaskMemAlloc` returns either null or a writable buffer of `byte_len` bytes.
    let raw = unsafe { CoTaskMemAlloc(byte_len) } as *mut u16;
    if raw.is_null() {
        return Err(Error::from(E_OUTOFMEMORY));
    }

    // SAFETY: `raw` points to `unit_len` writable `u16` elements (`encode_utf16().count() + 1`).
    unsafe {
        let mut cursor = raw;
        for unit in text.encode_utf16() {
            cursor.write(unit);
            cursor = cursor.add(1);
        }
        cursor.write(0);
    }

    Ok(PWSTR(raw))
}

/// Resolves the current user's `%LOCALAPPDATA%` folder, preferring the trusted Win32 Shell API
/// `SHGetKnownFolderPath(FOLDERID_LocalAppData)` over process environment variables to guard
/// against `LOCALAPPDATA` spoofing or UNC path injection.
pub(crate) fn current_local_app_data() -> Option<String> {
    if let Some(cached) = LOCAL_APP_DATA_CACHE.get() {
        return Some(cached.clone());
    }

    // SAFETY: `FOLDERID_LocalAppData` is a static Win32 known-folder GUID; the returned `PWSTR`
    // is allocated with `CoTaskMemAlloc` and freed unconditionally by `CoTaskMemGuard`.
    if let Ok(raw_pwstr) =
        unsafe { SHGetKnownFolderPath(&FOLDERID_LocalAppData, KF_FLAG_DEFAULT, None) }
    {
        let guard = CoTaskMemGuard(raw_pwstr);
        if !guard.0.is_null()
            && let Ok(known) = unsafe { guard.0.to_string() }
        {
            let trimmed = known.trim();
            if !trimmed.is_empty() {
                let value = trimmed.to_string();
                let _ = LOCAL_APP_DATA_CACHE.set(value.clone());
                return Some(value);
            }
        }
    }

    std::env::var("LOCALAPPDATA")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Queries the current Windows UI display language (preferring `GetUserDefaultUILanguage` +
/// `LCIDToLocaleName` over regional format `GetUserDefaultLocaleName`).
fn current_windows_ui_locale() -> String {
    // SAFETY: `GetUserDefaultUILanguage` takes no pointers and returns the user's UI `LANGID`.
    let ui_lang_id = unsafe { GetUserDefaultUILanguage() };
    if ui_lang_id != 0 {
        let mut buf = [0u16; LOCALE_NAME_BUF_LEN];
        // SAFETY: `buf` is valid writable UTF-16 memory of length `LOCALE_NAME_BUF_LEN`.
        let len = unsafe { LCIDToLocaleName(u32::from(ui_lang_id), Some(&mut buf), 0) };
        if len > 1 {
            let slice_len = ((len - 1) as usize).min(buf.len());
            return String::from_utf16_lossy(&buf[..slice_len]);
        }
        if let Some(fallback) = fallback_locale_for_windows_langid(ui_lang_id) {
            return fallback.to_string();
        }
    }

    let mut buf = [0u16; LOCALE_NAME_BUF_LEN];
    // SAFETY: `buf` is valid writable UTF-16 memory of length `LOCALE_NAME_BUF_LEN`.
    let len = unsafe { GetUserDefaultLocaleName(&mut buf) };
    if len <= 1 {
        return "en-US".to_string();
    }
    let slice_len = ((len - 1) as usize).min(buf.len());
    String::from_utf16_lossy(&buf[..slice_len])
}

fn read_cached_language_preference(path: &Path) -> AppLanguagePreference {
    let Ok(meta) = std::fs::metadata(path) else {
        if let Ok(mut guard) = SETTINGS_LANG_CACHE.lock() {
            *guard = None;
        }
        return AppLanguagePreference::System;
    };
    if !meta.is_file() {
        return AppLanguagePreference::System;
    }

    let sig = (meta.len(), meta.modified().ok());
    if let Ok(guard) = SETTINGS_LANG_CACHE.lock()
        && let Some((len, mtime, pref)) = *guard
        && len == sig.0
        && mtime == sig.1
    {
        return pref;
    }

    let pref = read_language_preference_from_file(path);
    if let Ok(mut guard) = SETTINGS_LANG_CACHE.lock() {
        *guard = Some((sig.0, sig.1, pref));
    }
    pref
}

/// Resolves the effective display locale for the File Explorer context menu by reading
/// `%LOCALAPPDATA%\JustDrop\settings.json` (`language`) first and falling back to Windows UI
/// display language when set to `"System"` or unavailable.
fn current_effective_locale() -> String {
    let pref = settings_json_path(current_local_app_data().as_deref())
        .map(|path| read_cached_language_preference(&path))
        .unwrap_or(AppLanguagePreference::System);

    match pref {
        AppLanguagePreference::ZhCn | AppLanguagePreference::EnUs => {
            resolve_effective_locale(pref, "").to_string()
        }
        AppLanguagePreference::System => {
            let system_locale = current_windows_ui_locale();
            resolve_effective_locale(pref, &system_locale).to_string()
        }
    }
}

fn current_module_dir() -> Option<PathBuf> {
    if let Some(cached) = MODULE_DIR_CACHE.get() {
        return Some(cached.clone());
    }

    let raw_hmodule = DLL_MODULE_HANDLE.load(Ordering::Acquire);
    if raw_hmodule.is_null() {
        return None;
    }
    let hmodule = HMODULE(raw_hmodule);
    let mut capacity: usize = 260;

    loop {
        let mut buf = vec![0u16; capacity];
        // SAFETY: `hmodule` is the saved `HMODULE` of this DLL and `buf` is valid writable memory.
        let written = unsafe { GetModuleFileNameW(Some(hmodule), &mut buf) } as usize;
        if written == 0 {
            return None;
        }
        if written < capacity {
            let full_path = String::from_utf16_lossy(&buf[..written]);
            let dir = PathBuf::from(full_path).parent().map(PathBuf::from)?;
            let _ = MODULE_DIR_CACHE.set(dir.clone());
            return Some(dir);
        }
        if capacity >= MAX_EXTENDED_PATH_UTF16 {
            return None;
        }
        capacity = (capacity * 2).min(MAX_EXTENDED_PATH_UTF16);
    }
}

/// Reads the local filesystem path of item `idx` inside `items`, returning `None` for virtual
/// non-filesystem Shell items (e.g. Recycle Bin, Control Panel).
fn shell_item_filesystem_path(items: &IShellItemArray, idx: usize) -> Option<String> {
    let idx_u32 = u32::try_from(idx).ok()?;
    // SAFETY: `items` is a valid COM `IShellItemArray` interface pointer.
    let item = unsafe { items.GetItemAt(idx_u32) }.ok()?;
    // SAFETY: `SIGDN_FILESYSPATH` returns a `CoTaskMemAlloc`-allocated UTF-16 path when the shell
    // item backs onto a real filesystem entry.
    let raw_pwstr = unsafe { item.GetDisplayName(SIGDN_FILESYSPATH) }.ok()?;
    let guard = CoTaskMemGuard(raw_pwstr);
    if guard.0.is_null() {
        return None;
    }

    // SAFETY: `guard.0` is a valid NUL-terminated UTF-16 string owned until `guard` drops.
    unsafe { guard.0.to_string() }.ok()
}

fn show_invoke_error_dialog(app_exe: &Path, error: &DispatchError) {
    let locale = current_effective_locale();
    let content = format_invoke_error_dialog(&locale, error, app_exe);
    let title_wide = encode_wide_nul(&content.title);
    let body_wide = encode_wide_nul(&content.message);
    let icon_flag = if content.is_warning {
        MB_ICONWARNING
    } else {
        MB_ICONERROR
    };

    // SAFETY: `title_wide` and `body_wide` are valid NUL-terminated UTF-16 buffers for the call.
    unsafe {
        let _ = MessageBoxW(
            None,
            PCWSTR(body_wide.as_ptr()),
            PCWSTR(title_wide.as_ptr()),
            MB_OK | MB_SETFOREGROUND | icon_flag,
        );
    }
}

/// Windows File Explorer top-level context menu command (`IExplorerCommand`).
#[implement(IExplorerCommand)]
pub struct JustDropExplorerCommand {
    /// Short-lived cache sharing definitive `GetState` classifications with `GetTitle`/`GetToolTip`.
    selection_cache: Mutex<SelectionCache>,
    /// Short-lived locale cache avoiding duplicate `settings.json` reads between `GetTitle` & `GetToolTip`.
    locale_cache: Mutex<Option<(String, Instant)>>,
}

impl JustDropExplorerCommand {
    /// Creates a new `JustDropExplorerCommand` and increments [`DLL_REF_COUNT`].
    pub fn new() -> Self {
        increment_dll_ref_count();
        Self {
            selection_cache: Mutex::new(SelectionCache::new()),
            locale_cache: Mutex::new(None),
        }
    }

    fn cached_effective_locale(&self) -> String {
        let now = Instant::now();
        if let Ok(guard) = self.locale_cache.lock()
            && let Some((ref locale, recorded_at)) = *guard
            && now.saturating_duration_since(recorded_at) <= LOCALE_CACHE_TTL
        {
            return locale.clone();
        }

        let resolved = current_effective_locale();
        if let Ok(mut guard) = self.locale_cache.lock() {
            *guard = Some((resolved.clone(), now));
        }
        resolved
    }

    fn lookup_cached_selection(
        &self,
        items_token: usize,
        count: usize,
    ) -> Option<SelectionClassification> {
        let now = Instant::now();
        self.selection_cache
            .lock()
            .ok()
            .and_then(|cache| cache.get(items_token, count, now, SELECTION_CACHE_TTL))
    }

    fn store_cached_selection(
        &self,
        items_token: usize,
        count: usize,
        classification: SelectionClassification,
    ) {
        let now = Instant::now();
        if let Ok(mut cache) = self.selection_cache.lock() {
            cache.store(items_token, count, classification, now);
        }
    }

    /// UI-thread-safe check for `GetTitle`/`GetToolTip`:
    /// 1. `count <= 256` -> `false` in O(1) (0 COM queries).
    /// 2. Cache hit from `GetState(..., TRUE)` -> exact cached answer (0 COM queries).
    /// 3. Cache miss when `count > 256` -> fast probe capped at [`crate::dispatch::FAST_TITLE_PROBE_LIMIT`]
    ///    (1 COM query for normal filesystem selections), never blocking the Explorer UI thread
    ///    with 257..1024-item enumeration.
    fn selection_exceeds_limit_fast(&self, items: Option<&IShellItemArray>) -> bool {
        let Some(items) = items else {
            return false;
        };
        // SAFETY: `items` is a valid COM `IShellItemArray` interface pointer.
        let Ok(count) = (unsafe { items.GetCount() }) else {
            return false;
        };
        let count = count as usize;
        if count <= MAX_SELECTED_PATHS {
            return false;
        }

        let token = items.as_raw() as usize;
        if let Some(cached) = self.lookup_cached_selection(token, count) {
            return matches!(cached, SelectionClassification::TooMany { .. });
        }

        quick_exceeds_limit_probe_with(count, |idx| shell_item_filesystem_path(items, idx))
    }
}

impl Default for JustDropExplorerCommand {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for JustDropExplorerCommand {
    fn drop(&mut self) {
        decrement_dll_ref_count();
    }
}

impl IExplorerCommand_Impl for JustDropExplorerCommand_Impl {
    fn GetTitle(&self, psiitemarray: Ref<IShellItemArray>) -> Result<PWSTR> {
        let locale = self.cached_effective_locale();
        let exceeds_limit = self.selection_exceeds_limit_fast(psiitemarray.as_ref());
        alloc_co_task_mem_utf16(menu_title_for_selection(&locale, exceeds_limit))
    }

    fn GetIcon(&self, _psiitemarray: Ref<IShellItemArray>) -> Result<PWSTR> {
        let dir = current_module_dir();
        let icon_spec = resolve_icon_resource_path(dir.as_deref());
        alloc_co_task_mem_utf16(&icon_spec)
    }

    fn GetToolTip(&self, psiitemarray: Ref<IShellItemArray>) -> Result<PWSTR> {
        let locale = self.cached_effective_locale();
        let exceeds_limit = self.selection_exceeds_limit_fast(psiitemarray.as_ref());
        alloc_co_task_mem_utf16(menu_tooltip_for_selection(&locale, exceeds_limit))
    }

    fn GetCanonicalName(&self) -> Result<GUID> {
        Ok(JUSTDROP_SHELL_EXT_GUID)
    }

    fn GetState(&self, psiitemarray: Ref<IShellItemArray>, foktobeslow: BOOL) -> Result<u32> {
        let Some(items) = psiitemarray.as_ref() else {
            return Ok(ECS_HIDDEN.0 as u32);
        };

        // SAFETY: `items` is a valid COM `IShellItemArray` interface pointer.
        let count = unsafe { items.GetCount() }? as usize;
        let token = items.as_raw() as usize;
        let classification = if let Some(cached) = self.lookup_cached_selection(token, count) {
            cached
        } else {
            let computed = classify_selection_with(count, foktobeslow.as_bool(), |idx| {
                shell_item_filesystem_path(items, idx)
            });
            self.store_cached_selection(token, count, computed);
            computed
        };

        match classification {
            SelectionClassification::Empty => Ok(ECS_HIDDEN.0 as u32),
            SelectionClassification::Valid => Ok(ECS_ENABLED.0 as u32),
            SelectionClassification::TooMany { .. } => Ok(ECS_DISABLED.0 as u32),
            SelectionClassification::Pending => Err(Error::from(E_PENDING)),
        }
    }

    fn Invoke(&self, psiitemarray: Ref<IShellItemArray>, _pbc: Ref<IBindCtx>) -> Result<()> {
        let app_exe = resolve_app_exe_path(current_module_dir().as_deref());
        let Some(items) = psiitemarray.as_ref() else {
            show_invoke_error_dialog(&app_exe, &DispatchError::EmptySelection);
            // Returning ERROR_CANCELLED after presenting our own localized dialog tells
            // Windows Explorer not to pop up a second generic COM error dialog.
            return Err(Error::from(ERROR_CANCELLED.to_hresult()));
        };

        // SAFETY: `items` is a valid COM `IShellItemArray` interface pointer.
        let count = match unsafe { items.GetCount() } {
            Ok(c) => c as usize,
            Err(err) => {
                show_invoke_error_dialog(&app_exe, &DispatchError::Io(err.to_string()));
                return Err(Error::from(ERROR_CANCELLED.to_hresult()));
            }
        };

        let paths =
            collect_unique_valid_paths_with(count, |idx| shell_item_filesystem_path(items, idx));
        let request = match ShellSendRequest::from_explorer_paths(paths) {
            Ok(req) => req,
            Err(err) => {
                show_invoke_error_dialog(&app_exe, &err);
                return Err(Error::from(ERROR_CANCELLED.to_hresult()));
            }
        };

        if let Err(err) = dispatch_shell_send(&app_exe, &request) {
            show_invoke_error_dialog(&app_exe, &err);
            return Err(Error::from(ERROR_CANCELLED.to_hresult()));
        }

        Ok(())
    }

    fn GetFlags(&self) -> Result<u32> {
        Ok(ECF_DEFAULT.0 as u32)
    }

    fn EnumSubCommands(&self) -> Result<IEnumExplorerCommand> {
        Err(Error::from(E_NOTIMPL))
    }
}

/// COM `IClassFactory` creating [`JustDropExplorerCommand`] instances.
#[implement(IClassFactory)]
pub struct JustDropClassFactory;

impl JustDropClassFactory {
    /// Creates a new `JustDropClassFactory` and increments [`DLL_REF_COUNT`].
    pub fn new() -> Self {
        increment_dll_ref_count();
        Self
    }
}

impl Default for JustDropClassFactory {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for JustDropClassFactory {
    fn drop(&mut self) {
        decrement_dll_ref_count();
    }
}

impl IClassFactory_Impl for JustDropClassFactory_Impl {
    // Trait method signature is generated by `windows::Win32::System::Com::IClassFactory_Impl`
    // without `unsafe`; raw pointers are validated non-null before any dereference.
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn CreateInstance(
        &self,
        punkouter: Ref<IUnknown>,
        riid: *const GUID,
        ppvobject: *mut *mut c_void,
    ) -> Result<()> {
        if ppvobject.is_null() || riid.is_null() {
            return Err(Error::from(E_POINTER));
        }

        // SAFETY: `ppvobject` was verified non-null above; initialize to null per COM rules.
        unsafe {
            *ppvobject = ptr::null_mut();
        }

        if punkouter.is_some() {
            return Err(Error::from(CLASS_E_NOAGGREGATION));
        }

        let command: IExplorerCommand = JustDropExplorerCommand::new().into();
        // SAFETY: `riid` and `ppvobject` are valid COM pointers verified non-null above.
        unsafe { command.query(riid, ppvobject) }.ok()
    }

    fn LockServer(&self, flock: BOOL) -> Result<()> {
        if flock.as_bool() {
            increment_dll_ref_count();
        } else {
            decrement_dll_ref_count();
        }
        Ok(())
    }
}

/// Standard Win32 DLL entry point storing the DLL's `HMODULE` for sibling binary discovery.
///
/// # Safety
/// Invoked directly by the Windows loader according to Win32 `DllMain` ABI rules.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(
    hinst_dll: HMODULE,
    fdw_reason: u32,
    _lpv_reserved: *mut c_void,
) -> BOOL {
    if fdw_reason == DLL_PROCESS_ATTACH {
        DLL_MODULE_HANDLE.store(hinst_dll.0, Ordering::Release);
        // SAFETY: `hinst_dll` is the valid module handle provided by the Windows loader.
        unsafe {
            let _ = DisableThreadLibraryCalls(hinst_dll);
        }
    }
    BOOL(1)
}

/// Standard COM in-process server export returning [`JustDropClassFactory`] for
/// [`JUSTDROP_SHELL_EXT_GUID`].
///
/// # Safety
/// `rclsid`, `riid`, and `ppv` must follow the Windows COM `DllGetClassObject` contract.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() {
        return E_POINTER;
    }

    // SAFETY: `ppv` was checked non-null; initialize to null before any fallible checks.
    unsafe {
        *ppv = ptr::null_mut();
    }

    if rclsid.is_null() || riid.is_null() {
        return E_POINTER;
    }

    // SAFETY: `rclsid` was checked non-null and points to a `GUID` provided by COM.
    let requested_clsid = unsafe { *rclsid };
    if requested_clsid != JUSTDROP_SHELL_EXT_GUID {
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    let factory: IClassFactory = JustDropClassFactory::new().into();
    // SAFETY: `riid` and `ppv` were checked non-null and follow COM `IUnknown::QueryInterface`.
    unsafe { factory.query(riid, ppv) }
}

/// Standard COM DLL unload check returning `S_OK` when no active COM objects or server locks exist.
#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> HRESULT {
    if DLL_REF_COUNT.load(Ordering::Acquire) == 0 {
        S_OK
    } else {
        S_FALSE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClsidParts, JUSTDROP_SHELL_EXT_CLSID};

    #[test]
    fn windows_guid_matches_canonical_clsid_constant() {
        let from_u128 = GUID::from_u128(0xC4D7_E291_6B3F_4A8D_9E12_5F0A_8B7C_3D41);
        assert_eq!(JUSTDROP_SHELL_EXT_GUID, from_u128);
        let parts = ClsidParts::parse(JUSTDROP_SHELL_EXT_CLSID).unwrap();
        assert_eq!(JUSTDROP_SHELL_EXT_GUID.data1, parts.data1);
        assert_eq!(JUSTDROP_SHELL_EXT_GUID.data2, parts.data2);
        assert_eq!(JUSTDROP_SHELL_EXT_GUID.data3, parts.data3);
        assert_eq!(JUSTDROP_SHELL_EXT_GUID.data4, parts.data4);
    }
}
