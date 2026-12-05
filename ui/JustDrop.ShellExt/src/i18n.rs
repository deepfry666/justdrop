//! Bilingual (zh-CN / en-US) shell menu labels, tooltips, and icon resource resolution.

use std::path::{Path, PathBuf};

/// Chinese context menu title shown in Windows 11 File Explorer.
pub const MENU_TITLE_ZH: &str = "使用 JustDrop 发送";

/// English fallback context menu title shown in Windows 11 File Explorer.
pub const MENU_TITLE_EN: &str = "Send with JustDrop";

/// Chinese context menu tooltip.
pub const MENU_TOOLTIP_ZH: &str = "通过 JustDrop 隔空投送选中的文件或文件夹";

/// English fallback context menu tooltip.
pub const MENU_TOOLTIP_EN: &str = "Send selected files or folders with JustDrop";

/// Sibling desktop tray application executable name.
pub const APP_EXECUTABLE_NAME: &str = "JustDrop.App.exe";

/// Default icon resource reference (`<exe>,<icon-index>`) when the module directory is unavailable.
pub const DEFAULT_ICON_RESOURCE: &str = "JustDrop.App.exe,0";

/// Returns `true` if the BCP-47 / Windows locale name represents a Chinese locale (`zh`, `zh-*`, `zh_*`).
pub fn is_chinese_locale(locale: &str) -> bool {
    let trimmed = locale.trim();
    if trimmed.len() < 2 {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let is_zh_prefix = bytes[0].eq_ignore_ascii_case(&b'z') && bytes[1].eq_ignore_ascii_case(&b'h');
    if !is_zh_prefix {
        return false;
    }
    bytes.len() == 2 || bytes[2] == b'-' || bytes[2] == b'_'
}

/// Returns the localized File Explorer context menu label for the given locale tag.
pub fn menu_title_for_locale(locale: &str) -> &'static str {
    if is_chinese_locale(locale) {
        MENU_TITLE_ZH
    } else {
        MENU_TITLE_EN
    }
}

/// Returns the localized File Explorer context menu tooltip for the given locale tag.
pub fn menu_tooltip_for_locale(locale: &str) -> &'static str {
    if is_chinese_locale(locale) {
        MENU_TOOLTIP_ZH
    } else {
        MENU_TOOLTIP_EN
    }
}

/// Resolves the sibling `JustDrop.App.exe` executable path from the shell extension DLL directory.
pub fn resolve_app_exe_path(module_dir: Option<&Path>) -> PathBuf {
    match module_dir {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(APP_EXECUTABLE_NAME),
        _ => PathBuf::from(APP_EXECUTABLE_NAME),
    }
}

/// Resolves the icon resource string (`<path>\JustDrop.App.exe,0`) for `IExplorerCommand::GetIcon`.
///
/// When `module_dir` is `None` or empty, returns [`DEFAULT_ICON_RESOURCE`] (`JustDrop.App.exe,0`).
pub fn resolve_icon_resource_path(module_dir: Option<&Path>) -> String {
    match module_dir {
        Some(dir) if !dir.as_os_str().is_empty() => {
            let exe = dir.join(APP_EXECUTABLE_NAME);
            format!("{},0", exe.to_string_lossy())
        }
        _ => DEFAULT_ICON_RESOURCE.to_string(),
    }
}

/// Resolves a Windows-style icon resource string (`C:\...\JustDrop.App.exe,0`) regardless of host OS.
pub fn resolve_windows_icon_resource_path(module_dir: Option<&str>) -> String {
    match module_dir.map(str::trim) {
        Some(dir) if !dir.is_empty() => {
            let clean = dir.trim_end_matches(['\\', '/']);
            if clean.is_empty() {
                DEFAULT_ICON_RESOURCE.to_string()
            } else {
                format!(r"{clean}\{APP_EXECUTABLE_NAME},0")
            }
        }
        _ => DEFAULT_ICON_RESOURCE.to_string(),
    }
}
