//! Native Windows COM `IExplorerCommand` implementation for `JustDrop.ShellExt`.
//!
//! Exports `DllMain`, `DllGetClassObject`, and `DllCanUnloadNow` for registration via the
//! Windows 11 Sparse MSIX `AppxManifest.xml` (`com:SurrogateServer` +
//! `desktop4:FileExplorerContextMenus`) as well as the Windows 10 `ExplorerCommandHandler`
//! registry fallback.

use crate::JUSTDROP_SHELL_EXT_GUID_PARTS;
use crate::dispatch::windows_dispatch::dispatch_shell_send;
use crate::dispatch::{DispatchError, MAX_SELECTED_PATHS, ShellSendRequest};
use crate::i18n::{
    menu_title_for_locale, menu_tooltip_for_locale, resolve_app_exe_path,
    resolve_icon_resource_path,
};
use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use windows::Win32::Foundation::{
    CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_FAIL, E_INVALIDARG, E_NOTIMPL,
    E_OUTOFMEMORY, E_POINTER, HMODULE, S_FALSE, S_OK,
};
use windows::Win32::Globalization::GetUserDefaultLocaleName;
use windows::Win32::System::Com::{
    CoTaskMemAlloc, CoTaskMemFree, IBindCtx, IClassFactory, IClassFactory_Impl,
};
use windows::Win32::System::LibraryLoader::{DisableThreadLibraryCalls, GetModuleFileNameW};
use windows::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows::Win32::UI::Shell::{
    ECF_DEFAULT, ECS_DISABLED, ECS_ENABLED, ECS_HIDDEN, IEnumExplorerCommand, IExplorerCommand,
    IExplorerCommand_Impl, IShellItemArray, SIGDN_FILESYSPATH,
};
use windows::core::{
    BOOL, Error, GUID, HRESULT, IUnknown, Interface, PWSTR, Ref, Result, implement,
};

/// Active COM object + `IClassFactory::LockServer` reference count for `DllCanUnloadNow`.
static DLL_REF_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Saved module handle from `DllMain(DLL_PROCESS_ATTACH)` used to resolve sibling `JustDrop.App.exe`.
static DLL_MODULE_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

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

/// Allocates a NUL-terminated UTF-16 string via `CoTaskMemAlloc` for Shell COM out-parameters.
fn alloc_co_task_mem_utf16(text: &str) -> Result<PWSTR> {
    let utf16: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = utf16
        .len()
        .checked_mul(std::mem::size_of::<u16>())
        .ok_or_else(|| Error::from(E_OUTOFMEMORY))?;

    // SAFETY: `CoTaskMemAlloc` returns either null or a writable buffer of `byte_len` bytes.
    let raw = unsafe { CoTaskMemAlloc(byte_len) } as *mut u16;
    if raw.is_null() {
        return Err(Error::from(E_OUTOFMEMORY));
    }

    // SAFETY: `raw` points to `utf16.len()` writable `u16` elements and does not overlap `utf16`.
    unsafe {
        ptr::copy_nonoverlapping(utf16.as_ptr(), raw, utf16.len());
    }

    Ok(PWSTR(raw))
}

fn current_user_locale() -> String {
    let mut buf = [0u16; LOCALE_NAME_BUF_LEN];
    // SAFETY: `buf` is valid writable UTF-16 memory of length `LOCALE_NAME_BUF_LEN`.
    let len = unsafe { GetUserDefaultLocaleName(&mut buf) };
    if len <= 1 {
        return "en-US".to_string();
    }
    let slice_len = ((len - 1) as usize).min(buf.len());
    String::from_utf16_lossy(&buf[..slice_len])
}

fn current_module_dir() -> Option<PathBuf> {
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
            return PathBuf::from(full_path).parent().map(PathBuf::from);
        }
        if capacity >= MAX_EXTENDED_PATH_UTF16 {
            return None;
        }
        capacity = (capacity * 2).min(MAX_EXTENDED_PATH_UTF16);
    }
}

/// Extracts up to `max_items` local filesystem paths from a Windows Shell `IShellItemArray`.
///
/// Non-filesystem virtual Shell items (e.g. Recycle Bin, Control Panel) fail
/// `IShellItem::GetDisplayName(SIGDN_FILESYSPATH)` and are skipped cleanly.
fn extract_filesystem_paths(items: &IShellItemArray, max_items: usize) -> Result<Vec<String>> {
    // SAFETY: `items` is a valid COM `IShellItemArray` interface pointer.
    let count = unsafe { items.GetCount() }? as usize;
    let bounded_count = count.min(max_items);
    let mut paths = Vec::with_capacity(bounded_count.min(MAX_SELECTED_PATHS));

    for idx in 0..bounded_count {
        // SAFETY: `idx < count` for the valid `IShellItemArray`.
        let item = match unsafe { items.GetItemAt(idx as u32) } {
            Ok(item) => item,
            Err(_) => continue,
        };

        // SAFETY: `SIGDN_FILESYSPATH` returns a `CoTaskMemAlloc`-allocated UTF-16 path if the
        // shell item backs onto a real filesystem entry.
        let raw_pwstr = match unsafe { item.GetDisplayName(SIGDN_FILESYSPATH) } {
            Ok(pwstr) => pwstr,
            Err(_) => continue,
        };
        let guard = CoTaskMemGuard(raw_pwstr);
        if guard.0.is_null() {
            continue;
        }

        // SAFETY: `guard.0` is a valid NUL-terminated UTF-16 string owned until `guard` drops.
        if let Ok(path) = unsafe { guard.0.to_string() } {
            paths.push(path);
        }
    }

    Ok(paths)
}

/// Windows File Explorer top-level context menu command (`IExplorerCommand`).
#[implement(IExplorerCommand)]
pub struct JustDropExplorerCommand;

impl JustDropExplorerCommand {
    /// Creates a new `JustDropExplorerCommand` and increments [`DLL_REF_COUNT`].
    pub fn new() -> Self {
        increment_dll_ref_count();
        Self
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
    fn GetTitle(&self, _psiitemarray: Ref<IShellItemArray>) -> Result<PWSTR> {
        let locale = current_user_locale();
        alloc_co_task_mem_utf16(menu_title_for_locale(&locale))
    }

    fn GetIcon(&self, _psiitemarray: Ref<IShellItemArray>) -> Result<PWSTR> {
        let dir = current_module_dir();
        let icon_spec = resolve_icon_resource_path(dir.as_deref());
        alloc_co_task_mem_utf16(&icon_spec)
    }

    fn GetToolTip(&self, _psiitemarray: Ref<IShellItemArray>) -> Result<PWSTR> {
        let locale = current_user_locale();
        alloc_co_task_mem_utf16(menu_tooltip_for_locale(&locale))
    }

    fn GetCanonicalName(&self) -> Result<GUID> {
        Ok(JUSTDROP_SHELL_EXT_GUID)
    }

    fn GetState(&self, psiitemarray: Ref<IShellItemArray>, _foktobeslow: BOOL) -> Result<u32> {
        let Some(items) = psiitemarray.as_ref() else {
            return Ok(ECS_HIDDEN.0 as u32);
        };

        let paths = extract_filesystem_paths(items, MAX_SELECTED_PATHS + 1)?;
        match ShellSendRequest::from_explorer_paths(paths) {
            Ok(_) => Ok(ECS_ENABLED.0 as u32),
            Err(DispatchError::TooManyPaths { .. }) => Ok(ECS_DISABLED.0 as u32),
            Err(_) => Ok(ECS_HIDDEN.0 as u32),
        }
    }

    fn Invoke(&self, psiitemarray: Ref<IShellItemArray>, _pbc: Ref<IBindCtx>) -> Result<()> {
        let Some(items) = psiitemarray.as_ref() else {
            return Err(Error::from(E_INVALIDARG));
        };

        let paths = extract_filesystem_paths(items, MAX_SELECTED_PATHS + 1)?;
        let request =
            ShellSendRequest::from_explorer_paths(paths).map_err(|_| Error::from(E_INVALIDARG))?;
        let app_exe = resolve_app_exe_path(current_module_dir().as_deref());

        dispatch_shell_send(&app_exe, &request).map_err(|_| Error::from(E_FAIL))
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
