//! Bilingual (zh-CN / en-US) shell menu labels, tooltips, settings-driven language resolution,
//! localized error dialogs, and icon resource resolution.

use crate::dispatch::DispatchError;
use serde::Deserialize;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Chinese context menu title shown in Windows File Explorer.
pub const MENU_TITLE_ZH: &str = "使用 JustDrop 发送";

/// English fallback context menu title shown in Windows File Explorer.
pub const MENU_TITLE_EN: &str = "Send with JustDrop";

/// Chinese context menu title shown when the user selects more than 256 items.
pub const MENU_TITLE_TOO_MANY_ZH: &str =
    "使用 JustDrop 发送（最多一次选择 256 个项目，建议右键整个文件夹发送）";

/// English context menu title shown when the user selects more than 256 items.
pub const MENU_TITLE_TOO_MANY_EN: &str =
    "Send with JustDrop (max 256 items — right-click a folder instead)";

/// Chinese context menu tooltip.
pub const MENU_TOOLTIP_ZH: &str = "通过 JustDrop 隔空投送选中的文件或文件夹";

/// English fallback context menu tooltip.
pub const MENU_TOOLTIP_EN: &str = "Send selected files or folders with JustDrop";

/// Chinese context menu tooltip shown when the user selects more than 256 items.
pub const MENU_TOOLTIP_TOO_MANY_ZH: &str = "最多一次选择 256 个项目，建议右键整个文件夹发送";

/// English context menu tooltip shown when the user selects more than 256 items.
pub const MENU_TOOLTIP_TOO_MANY_EN: &str =
    "Up to 256 items can be selected at once. Right-click a folder to send it instead.";

/// Sibling desktop tray application executable name.
pub const APP_EXECUTABLE_NAME: &str = "JustDrop.App.exe";

/// Default icon resource reference (`<exe>,<icon-index>`) when the module directory is unavailable.
pub const DEFAULT_ICON_RESOURCE: &str = "JustDrop.App.exe,0";

/// Directory name under `%LOCALAPPDATA%` storing `JustDrop.App` user preferences.
pub const SETTINGS_DIR_NAME: &str = "JustDrop";

/// Settings filename written by `JustDrop.App` (`%LOCALAPPDATA%\JustDrop\settings.json`).
pub const SETTINGS_FILE_NAME: &str = "settings.json";

/// Upper bound on `settings.json` size read inside the shell extension (256 KiB).
pub const MAX_SETTINGS_JSON_BYTES: u64 = 256 * 1024;

/// Win32 `PRIMARYLANGID` constant for Chinese (`LANG_CHINESE = 0x04`).
const WIN32_PRIMARY_LANG_CHINESE: u16 = 0x0004;

/// Language preference synchronized with `JustDrop.App` (`settings.json` `language` field).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppLanguagePreference {
    /// Follow the current Windows UI display language.
    System,
    /// Force Simplified Chinese (`zh-CN`).
    ZhCn,
    /// Force English (`en-US`).
    EnUs,
}

#[derive(Debug, Deserialize)]
struct PartialAppSettings {
    #[serde(default)]
    language: Option<serde_json::Value>,
}

/// Localized modal error/warning dialog text displayed when `IExplorerCommand::Invoke` fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorDialogContent {
    /// Window caption for `MessageBoxW`.
    pub title: String,
    /// User-friendly body text explaining the issue and next steps.
    pub message: String,
    /// `true` for selection warnings (`MB_ICONWARNING`), `false` for launch errors (`MB_ICONERROR`).
    pub is_warning: bool,
}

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

/// Returns `true` if a Win32 `LANGID` (such as from `GetUserDefaultUILanguage`) has primary
/// language `LANG_CHINESE` (`0x04`, covering `zh-CN`, `zh-TW`, `zh-HK`, `zh-SG`, `zh-MO`).
pub fn is_chinese_windows_langid(langid: u16) -> bool {
    langid != 0 && (langid & 0x03FF) == WIN32_PRIMARY_LANG_CHINESE
}

/// Maps a non-zero Win32 UI `LANGID` to a fallback locale tag when `LCIDToLocaleName` is unavailable.
pub fn fallback_locale_for_windows_langid(langid: u16) -> Option<&'static str> {
    if langid == 0 {
        None
    } else if is_chinese_windows_langid(langid) {
        Some("zh-CN")
    } else {
        Some("en-US")
    }
}

/// Parses the `language` preference from `JustDrop.App`'s `settings.json` bytes.
///
/// Accepts `"ZhCn"`, `"EnUs"`, and `"System"` (case-insensitive, plus common BCP-47 tags and
/// legacy integer enum ordinals `0=System, 1=ZhCn, 2=EnUs`). Strips an optional UTF-8 BOM.
/// Any missing, malformed, or unrecognized value falls back cleanly to [`AppLanguagePreference::System`].
pub fn parse_language_preference_from_json(bytes: &[u8]) -> AppLanguagePreference {
    let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let Ok(parsed) = serde_json::from_slice::<PartialAppSettings>(stripped) else {
        return AppLanguagePreference::System;
    };

    match parsed.language {
        Some(serde_json::Value::String(raw)) => match raw.trim().to_ascii_lowercase().as_str() {
            "zhcn" | "zh-cn" | "zh_cn" | "zh-hans" | "zh-hans-cn" | "zh" => {
                AppLanguagePreference::ZhCn
            }
            "enus" | "en-us" | "en_us" | "en" => AppLanguagePreference::EnUs,
            _ => AppLanguagePreference::System,
        },
        Some(serde_json::Value::Number(num)) => match num.as_u64() {
            Some(1) => AppLanguagePreference::ZhCn,
            Some(2) => AppLanguagePreference::EnUs,
            _ => AppLanguagePreference::System,
        },
        _ => AppLanguagePreference::System,
    }
}

/// Reads and parses `JustDrop.App`'s `settings.json` file in a single bounded open/read pass
/// (`Read::take(MAX_SETTINGS_JSON_BYTES + 1)` to eliminate metadata-vs-read TOCTOU), returning
/// [`AppLanguagePreference::System`] if the file does not exist, is not a regular file, exceeds
/// [`MAX_SETTINGS_JSON_BYTES`], or cannot be parsed.
pub fn read_language_preference_from_file(path: &Path) -> AppLanguagePreference {
    let Ok(file) = File::open(path) else {
        return AppLanguagePreference::System;
    };
    if let Ok(meta) = file.metadata()
        && !meta.is_file()
    {
        return AppLanguagePreference::System;
    }

    let mut bytes = Vec::new();
    let mut limited = file.take(MAX_SETTINGS_JSON_BYTES.saturating_add(1));
    if limited.read_to_end(&mut bytes).is_err() {
        return AppLanguagePreference::System;
    }
    if bytes.is_empty() || (bytes.len() as u64) > MAX_SETTINGS_JSON_BYTES {
        return AppLanguagePreference::System;
    }
    parse_language_preference_from_json(&bytes)
}

/// Builds `%LOCALAPPDATA%\JustDrop\settings.json` from a local `LOCALAPPDATA` directory path.
///
/// Rejects empty strings, embedded NUL bytes, and UNC network paths (`\\server\...` / `//server/...`)
/// so a tampered environment variable can never force `explorer.exe` to perform blocking SMB I/O.
pub fn settings_json_path(local_app_data: Option<&str>) -> Option<PathBuf> {
    let base = local_app_data?.trim();
    if base.is_empty() || base.contains('\0') || base.starts_with(r"\\") || base.starts_with("//") {
        return None;
    }
    Some(
        PathBuf::from(base)
            .join(SETTINGS_DIR_NAME)
            .join(SETTINGS_FILE_NAME),
    )
}

/// Resolves the effective locale tag given an in-app [`AppLanguagePreference`] and a Windows UI
/// fallback locale tag.
pub fn resolve_effective_locale(preference: AppLanguagePreference, system_locale: &str) -> &str {
    match preference {
        AppLanguagePreference::ZhCn => "zh-CN",
        AppLanguagePreference::EnUs => "en-US",
        AppLanguagePreference::System => {
            let trimmed = system_locale.trim();
            if trimmed.is_empty() { "en-US" } else { trimmed }
        }
    }
}

/// Returns the localized File Explorer context menu label for the given locale tag.
pub fn menu_title_for_locale(locale: &str) -> &'static str {
    if is_chinese_locale(locale) {
        MENU_TITLE_ZH
    } else {
        MENU_TITLE_EN
    }
}

/// Returns the localized context menu label explaining that the 256-item limit was exceeded.
pub fn menu_title_too_many_for_locale(locale: &str) -> &'static str {
    if is_chinese_locale(locale) {
        MENU_TITLE_TOO_MANY_ZH
    } else {
        MENU_TITLE_TOO_MANY_EN
    }
}

/// Returns the localized context menu label for either a normal selection or an over-limit (>256) selection.
pub fn menu_title_for_selection(locale: &str, exceeds_limit: bool) -> &'static str {
    if exceeds_limit {
        menu_title_too_many_for_locale(locale)
    } else {
        menu_title_for_locale(locale)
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

/// Returns the localized tooltip explaining that the 256-item limit was exceeded.
pub fn menu_tooltip_too_many_for_locale(locale: &str) -> &'static str {
    if is_chinese_locale(locale) {
        MENU_TOOLTIP_TOO_MANY_ZH
    } else {
        MENU_TOOLTIP_TOO_MANY_EN
    }
}

/// Returns the localized tooltip for either a normal selection or an over-limit (>256) selection.
pub fn menu_tooltip_for_selection(locale: &str, exceeds_limit: bool) -> &'static str {
    if exceeds_limit {
        menu_tooltip_too_many_for_locale(locale)
    } else {
        menu_tooltip_for_locale(locale)
    }
}

/// Formats a user-friendly bilingual dialog for `IExplorerCommand::Invoke` failures so Explorer
/// never fails silently with a bare `E_FAIL`.
pub fn format_invoke_error_dialog(
    locale: &str,
    error: &DispatchError,
    app_exe: &Path,
) -> ErrorDialogContent {
    let zh = is_chinese_locale(locale);
    match error {
        DispatchError::TooManyPaths { max, .. } => {
            if zh {
                ErrorDialogContent {
                    title: "JustDrop — 选择项目过多".to_string(),
                    message: format!(
                        "最多一次选择 {max} 个项目，建议右键整个文件夹发送。\n\n提示：将文件放进文件夹后，直接右键该文件夹并选择「使用 JustDrop 发送」。"
                    ),
                    is_warning: true,
                }
            } else {
                ErrorDialogContent {
                    title: "JustDrop — Too Many Items Selected".to_string(),
                    message: format!(
                        "You can select up to {max} items at once. Right-click a folder to send it instead.\n\nTip: Right-click the parent folder and choose \"Send with JustDrop\"."
                    ),
                    is_warning: true,
                }
            }
        }
        DispatchError::EmptySelection
        | DispatchError::EmptyPath { .. }
        | DispatchError::PathContainsNul { .. } => {
            if zh {
                ErrorDialogContent {
                    title: "JustDrop — 无法发送所选项目".to_string(),
                    message: "未能从当前选择中读取到有效的本地文件或文件夹（暂不支持回收站或虚拟项目）。\n\n请选择本地磁盘中的文件或文件夹后重试。".to_string(),
                    is_warning: true,
                }
            } else {
                ErrorDialogContent {
                    title: "JustDrop — Cannot Send Selection".to_string(),
                    message: "No valid local files or folders were found in the current selection (virtual items such as Recycle Bin are not supported).\n\nPlease select local files or folders and try again.".to_string(),
                    is_warning: true,
                }
            }
        }
        DispatchError::AppExecutableNotFound { path } => {
            if zh {
                ErrorDialogContent {
                    title: "JustDrop — 未找到主程序".to_string(),
                    message: format!(
                        "未找到 JustDrop 主程序：\n{path}\n\n程序可能已被移动、卸载或被安全软件隔离。请先从开始菜单启动 JustDrop，或重新安装 JustDrop 后重试。"
                    ),
                    is_warning: false,
                }
            } else {
                ErrorDialogContent {
                    title: "JustDrop — Application Not Found".to_string(),
                    message: format!(
                        "Could not find JustDrop.App.exe:\n{path}\n\nThe application may have been moved, uninstalled, or quarantined by security software. Please launch JustDrop from the Start Menu or reinstall JustDrop and try again."
                    ),
                    is_warning: false,
                }
            }
        }
        _ => {
            let exe_display = app_exe.display();
            if zh {
                ErrorDialogContent {
                    title: "JustDrop — 无法启动发送".to_string(),
                    message: format!(
                        "无法连接到 JustDrop 或启动主程序。\n\n请先从开始菜单或系统托盘打开 JustDrop，然后再重新右键发送；如问题持续，请尝试重新安装 JustDrop。\n\n主程序路径：{exe_display}"
                    ),
                    is_warning: false,
                }
            } else {
                ErrorDialogContent {
                    title: "JustDrop — Unable to Launch".to_string(),
                    message: format!(
                        "Unable to connect to or start JustDrop.\n\nPlease open JustDrop from the Start Menu or system tray and try again. If the issue persists, try reinstalling JustDrop.\n\nExpected application path: {exe_display}"
                    ),
                    is_warning: false,
                }
            }
        }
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
