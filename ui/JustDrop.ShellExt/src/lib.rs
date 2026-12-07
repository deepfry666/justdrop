//! JustDrop Windows 11 File Explorer Top-Level Context Menu Extension (`JustDrop.ShellExt`).
//!
//! This crate builds both:
//! - A native Windows COM `cdylib` (`JustDrop.ShellExt.dll`) implementing `IExplorerCommand`,
//!   `IClassFactory`, `DllGetClassObject`, and `DllCanUnloadNow` for Windows 11 Sparse MSIX
//!   registration and Windows 10 `ExplorerCommandHandler` fallback; and
//! - A cross-platform `rlib` exposing selection validation, bilingual i18n, CLSID parity checks,
//!   and single-instance activation payload framing so unit tests run natively on macOS/Linux CI.

pub mod dispatch;
pub mod i18n;

#[cfg(windows)]
pub mod com;

/// Canonical braced COM CLSID string for `JustDropExplorerCommand`.
///
/// Must match `AppxManifest.xml` (`desktop5:Verb/@Clsid` and `com:Class/@Id`) and
/// `win10-fallback.reg`.
pub const JUSTDROP_SHELL_EXT_CLSID: &str = "{C4D7E291-6B3F-4A8D-9E12-5F0A8B7C3D41}";

/// Canonical bare (unbraced) COM CLSID UUID string used in AppX XML `ST_GUID` attributes.
pub const JUSTDROP_SHELL_EXT_CLSID_BARE: &str = "C4D7E291-6B3F-4A8D-9E12-5F0A8B7C3D41";

/// Structured binary representation of a Windows COM `GUID` (RFC 4122 / Win32 layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClsidParts {
    /// First 32-bit field (`Data1`).
    pub data1: u32,
    /// Second 16-bit field (`Data2`).
    pub data2: u16,
    /// Third 16-bit field (`Data3`).
    pub data3: u16,
    /// Final 8 bytes (`Data4`).
    pub data4: [u8; 8],
}

/// Structured GUID components for [`JUSTDROP_SHELL_EXT_CLSID`].
pub const JUSTDROP_SHELL_EXT_GUID_PARTS: ClsidParts = ClsidParts {
    data1: 0xC4D7_E291,
    data2: 0x6B3F,
    data3: 0x4A8D,
    data4: [0x9E, 0x12, 0x5F, 0x0A, 0x8B, 0x7C, 0x3D, 0x41],
};

impl ClsidParts {
    /// Formats this GUID as an uppercase bare UUID (`XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`).
    pub fn to_bare_string(&self) -> String {
        format!(
            "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            self.data1,
            self.data2,
            self.data3,
            self.data4[0],
            self.data4[1],
            self.data4[2],
            self.data4[3],
            self.data4[4],
            self.data4[5],
            self.data4[6],
            self.data4[7],
        )
    }

    /// Formats this GUID as an uppercase braced COM CLSID (`{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`).
    pub fn to_braced_string(&self) -> String {
        format!("{{{}}}", self.to_bare_string())
    }

    /// Parses either a braced (`{...}`) or bare (`XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`) CLSID.
    pub fn parse(input: &str) -> Option<Self> {
        let trimmed = input.trim();
        let bare = if let Some(inner) = trimmed.strip_prefix('{') {
            inner.strip_suffix('}')?
        } else {
            trimmed
        };

        let mut parts = bare.split('-');
        let p1 = parts.next()?;
        let p2 = parts.next()?;
        let p3 = parts.next()?;
        let p4 = parts.next()?;
        let p5 = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        if p1.len() != 8 || p2.len() != 4 || p3.len() != 4 || p4.len() != 4 || p5.len() != 12 {
            return None;
        }

        let data1 = u32::from_str_radix(p1, 16).ok()?;
        let data2 = u16::from_str_radix(p2, 16).ok()?;
        let data3 = u16::from_str_radix(p3, 16).ok()?;
        let mut data4 = [0u8; 8];
        data4[0] = u8::from_str_radix(&p4[0..2], 16).ok()?;
        data4[1] = u8::from_str_radix(&p4[2..4], 16).ok()?;
        for i in 0..6 {
            let offset = i * 2;
            data4[2 + i] = u8::from_str_radix(&p5[offset..offset + 2], 16).ok()?;
        }

        Some(Self {
            data1,
            data2,
            data3,
            data4,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::{
        ACTIVATION_PIPE_BUSY_MAX_RETRIES, ACTIVATION_PIPE_PATH, ACTIVATION_PIPE_WAIT_TIMEOUT_MS,
        ACTIVATION_PROTOCOL_VERSION, ACTIVATION_SOURCE_EXPLORER, DispatchError,
        FAST_STATE_PROBE_LIMIT, FAST_TITLE_PROBE_LIMIT, MAX_SELECTED_PATHS,
        MAX_VIRTUAL_ITEMS_TO_SKIP, PipeOpenAttempt, SelectionCache, SelectionClassification,
        ShellSendRequest, WIN32_ERROR_PIPE_BUSY, classify_selection_with,
        collect_unique_valid_paths_with, format_cold_start_command_line,
        open_activation_pipe_with_retry, quick_exceeds_limit_probe_with, validate_selected_paths,
        write_temp_manifest,
    };
    use crate::i18n::{
        AppLanguagePreference, DEFAULT_ICON_RESOURCE, MAX_SETTINGS_JSON_BYTES, MENU_TITLE_EN,
        MENU_TITLE_TOO_MANY_EN, MENU_TITLE_TOO_MANY_ZH, MENU_TITLE_ZH, MENU_TOOLTIP_EN,
        MENU_TOOLTIP_TOO_MANY_EN, MENU_TOOLTIP_TOO_MANY_ZH, MENU_TOOLTIP_ZH,
        fallback_locale_for_windows_langid, format_invoke_error_dialog, is_chinese_locale,
        is_chinese_windows_langid, menu_title_for_locale, menu_title_for_selection,
        menu_tooltip_for_locale, menu_tooltip_for_selection, parse_language_preference_from_json,
        read_language_preference_from_file, resolve_app_exe_path, resolve_effective_locale,
        resolve_icon_resource_path, resolve_windows_icon_resource_path, settings_json_path,
    };
    use std::path::Path;

    #[test]
    fn clsid_string_and_guid_parts_match_exactly() {
        assert_eq!(
            JUSTDROP_SHELL_EXT_GUID_PARTS.to_braced_string(),
            JUSTDROP_SHELL_EXT_CLSID
        );
        assert_eq!(
            JUSTDROP_SHELL_EXT_GUID_PARTS.to_bare_string(),
            JUSTDROP_SHELL_EXT_CLSID_BARE
        );
        assert_eq!(
            ClsidParts::parse(JUSTDROP_SHELL_EXT_CLSID),
            Some(JUSTDROP_SHELL_EXT_GUID_PARTS)
        );
        assert_eq!(
            ClsidParts::parse(JUSTDROP_SHELL_EXT_CLSID_BARE),
            Some(JUSTDROP_SHELL_EXT_GUID_PARTS)
        );
        assert_eq!(
            ClsidParts::parse("{c4d7e291-6b3f-4a8d-9e12-5f0a8b7c3d41}"),
            Some(JUSTDROP_SHELL_EXT_GUID_PARTS)
        );
        assert_eq!(ClsidParts::parse("{not-a-guid}"), None);
        assert_eq!(
            ClsidParts::parse("{C4D7E291-6B3F-4A8D-9E12-5F0A8B7C3D41"),
            None
        );
    }

    #[test]
    fn bilingual_labels_and_tooltips_select_correctly() {
        for zh_locale in [
            "zh",
            "zh-CN",
            "zh-Hans",
            "zh-Hans-CN",
            "zh-TW",
            "ZH-hk",
            "zh_CN",
        ] {
            assert!(is_chinese_locale(zh_locale), "expected zh for {zh_locale}");
            assert_eq!(menu_title_for_locale(zh_locale), MENU_TITLE_ZH);
            assert_eq!(menu_tooltip_for_locale(zh_locale), MENU_TOOLTIP_ZH);
        }

        for non_zh in ["", "en", "en-US", "en-GB", "ja-JP", "zhx-CN", "de-DE"] {
            assert!(!is_chinese_locale(non_zh), "expected non-zh for {non_zh}");
            assert_eq!(menu_title_for_locale(non_zh), MENU_TITLE_EN);
            assert_eq!(menu_tooltip_for_locale(non_zh), MENU_TOOLTIP_EN);
        }
    }

    #[test]
    fn icon_and_app_exe_resolution_works() {
        assert_eq!(resolve_icon_resource_path(None), DEFAULT_ICON_RESOURCE);
        assert_eq!(
            resolve_icon_resource_path(Some(Path::new(""))),
            DEFAULT_ICON_RESOURCE
        );
        assert_eq!(resolve_app_exe_path(None), Path::new("JustDrop.App.exe"));
        assert_eq!(
            resolve_windows_icon_resource_path(None),
            "JustDrop.App.exe,0"
        );
        assert_eq!(
            resolve_windows_icon_resource_path(Some(r"C:\Program Files\JustDrop\")),
            r"C:\Program Files\JustDrop\JustDrop.App.exe,0"
        );
        assert_eq!(
            resolve_windows_icon_resource_path(Some(r"C:\Program Files\JustDrop")),
            r"C:\Program Files\JustDrop\JustDrop.App.exe,0"
        );
    }

    #[test]
    fn validate_selected_paths_deduplicates_and_enforces_limits() {
        let deduped = validate_selected_paths([
            r"C:\Users\Alice\Photo.jpg",
            r"c:\users\alice\photo.jpg",
            r"C:\Users\Alice\Notes.pdf",
            r"  C:\Users\Alice\Notes.pdf  ",
        ])
        .expect("valid paths should succeed");

        assert_eq!(
            deduped,
            vec![
                r"C:\Users\Alice\Photo.jpg".to_string(),
                r"C:\Users\Alice\Notes.pdf".to_string(),
            ]
        );

        // Exactly 256 unique items is allowed.
        let exact_max: Vec<String> = (0..MAX_SELECTED_PATHS)
            .map(|i| format!(r"C:\Data\file_{i}.bin"))
            .collect();
        assert_eq!(
            validate_selected_paths(&exact_max).unwrap().len(),
            MAX_SELECTED_PATHS
        );

        // 257 unique items is rejected.
        let mut over_max = exact_max;
        over_max.push(r"C:\Data\file_overflow.bin".to_string());
        assert_eq!(
            validate_selected_paths(&over_max),
            Err(DispatchError::TooManyPaths {
                count: MAX_SELECTED_PATHS + 1,
                max: MAX_SELECTED_PATHS,
            })
        );
    }

    #[test]
    fn validate_selected_paths_rejects_empty_and_nul_bytes() {
        let empty: [&str; 0] = [];
        assert_eq!(
            validate_selected_paths(empty),
            Err(DispatchError::EmptySelection)
        );
        assert_eq!(
            validate_selected_paths([""]),
            Err(DispatchError::EmptyPath { index: 0 })
        );
        assert_eq!(
            validate_selected_paths([r"C:\ok.txt", "   "]),
            Err(DispatchError::EmptyPath { index: 1 })
        );
        assert_eq!(
            validate_selected_paths([r"C:\ok.txt", "C:\\bad\0path.txt"]),
            Err(DispatchError::PathContainsNul { index: 1 })
        );
    }

    #[test]
    fn activation_json_and_pipe_frame_roundtrip() {
        assert_eq!(ACTIVATION_PIPE_PATH, r"\\.\pipe\JustDrop.App.Activation.v1");

        let req = ShellSendRequest::from_explorer_paths([
            r"C:\Users\Alice\IMG_2048.png",
            r"C:\Users\Alice\Docs",
        ])
        .expect("valid request");
        assert_eq!(req.version, ACTIVATION_PROTOCOL_VERSION);
        assert_eq!(req.source, ACTIVATION_SOURCE_EXPLORER);

        let json_bytes = req.to_json_bytes().expect("serialize JSON");
        let parsed_json = ShellSendRequest::from_json_bytes(&json_bytes).expect("parse JSON");
        assert_eq!(parsed_json, req);

        // Ensure JSON contains expected schema keys matching JustDrop.App contract.
        let value: serde_json::Value = serde_json::from_slice(&json_bytes).unwrap();
        assert_eq!(value["version"], 1);
        assert_eq!(value["source"], "explorer");
        assert_eq!(value["paths"][0], r"C:\Users\Alice\IMG_2048.png");

        // Length-prefixed Named Pipe frame roundtrip.
        let frame = req.encode_pipe_frame().expect("encode pipe frame");
        assert_eq!(
            u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize,
            json_bytes.len()
        );
        let decoded = ShellSendRequest::decode_pipe_frame(&frame).expect("decode pipe frame");
        assert_eq!(decoded, req);

        // Truncated or version-mismatched frames are rejected.
        assert!(ShellSendRequest::decode_pipe_frame(&frame[..frame.len() - 1]).is_err());
        let bad_ver = br#"{"version":99,"paths":["C:\\a.txt"],"source":"explorer"}"#;
        assert_eq!(
            ShellSendRequest::from_json_bytes(bad_ver),
            Err(DispatchError::InvalidProtocolVersion {
                expected: 1,
                got: 99
            })
        );
    }

    #[test]
    fn temp_manifest_and_cold_start_command_line_work() {
        let req = ShellSendRequest::from_explorer_paths([r"C:\Users\Alice\clip.mp4"]).unwrap();
        let base_dir =
            std::env::temp_dir().join(format!("justdrop-shellext-test-{}", std::process::id()));
        let manifest_path = write_temp_manifest(&req, &base_dir).expect("write temp manifest");
        let raw = std::fs::read(&manifest_path).expect("read written manifest");
        let parsed = ShellSendRequest::from_json_bytes(&raw).expect("parse written manifest");
        assert_eq!(parsed, req);

        let cmd = format_cold_start_command_line(
            r"C:\Program Files\JustDrop\JustDrop.App.exe",
            r"C:\Users\Alice\AppData\Local\JustDrop\Activation\justdrop-send-1.json",
        )
        .expect("format safe command line");
        assert_eq!(
            cmd,
            "\"C:\\Program Files\\JustDrop\\JustDrop.App.exe\" --send-manifest \"C:\\Users\\Alice\\AppData\\Local\\JustDrop\\Activation\\justdrop-send-1.json\""
        );
        assert!(!cmd.to_ascii_lowercase().contains("cmd.exe"));

        // Injection attempts via quotes, NUL, newlines, or trailing backslash are rejected.
        assert!(format_cold_start_command_line("JustDrop.App.exe\" & calc", "a.json").is_err());
        assert!(format_cold_start_command_line("JustDrop.App.exe", "a.json\0extra").is_err());
        assert!(format_cold_start_command_line("JustDrop.App.exe", "a.json\n--evil").is_err());
        assert!(format_cold_start_command_line("JustDrop.App.exe", r"C:\dir\").is_err());

        let _ = std::fs::remove_file(&manifest_path);
        let _ = std::fs::remove_dir(&base_dir);
    }

    /// Lightweight strict XML well-formedness checker (verifies balanced open/close/self-closing
    /// tags, XML declaration, and attribute quoting without adding any third-party XML crate).
    fn assert_xml_well_formed(xml: &str) {
        assert!(
            xml.trim_start().starts_with("<?xml"),
            "XML must start with declaration"
        );
        let bytes = xml.as_bytes();
        let mut i = 0;
        let mut stack: Vec<String> = Vec::new();
        let mut root_count = 0usize;

        while i < bytes.len() {
            if bytes[i] != b'<' {
                i += 1;
                continue;
            }
            if xml[i..].starts_with("<!--") {
                let end = xml[i + 4..].find("-->").expect("unterminated XML comment");
                i += 4 + end + 3;
                continue;
            }
            if xml[i..].starts_with("<?") {
                let end = xml[i + 2..]
                    .find("?>")
                    .expect("unterminated processing instruction");
                i += 2 + end + 2;
                continue;
            }
            let close_gt = xml[i + 1..].find('>').expect("unterminated XML tag");
            let tag_inner = xml[i + 1..i + 1 + close_gt].trim();
            i = i + 1 + close_gt + 1;

            if let Some(closing) = tag_inner.strip_prefix('/') {
                let tag_name = closing.trim();
                let popped = stack.pop().expect("unexpected closing XML tag");
                assert_eq!(
                    popped, tag_name,
                    "mismatched XML closing tag: expected </{popped}>, got </{tag_name}>"
                );
            } else {
                let self_closing = tag_inner.ends_with('/');
                let body = tag_inner.strip_suffix('/').unwrap_or(tag_inner).trim();
                let tag_name = body
                    .split(|c: char| c.is_whitespace())
                    .next()
                    .expect("empty XML tag name");
                assert!(!tag_name.is_empty(), "empty XML tag name");
                // Ensure quotes inside tag attributes are balanced.
                assert_eq!(
                    body.bytes().filter(|&b| b == b'"').count() % 2,
                    0,
                    "unbalanced quotes in XML tag <{tag_name}>"
                );
                if stack.is_empty() {
                    root_count += 1;
                }
                if !self_closing {
                    stack.push(tag_name.to_string());
                }
            }
        }

        assert!(stack.is_empty(), "unclosed XML tags remain: {stack:?}");
        assert_eq!(root_count, 1, "XML must have exactly one root element");
    }

    #[test]
    fn appx_manifest_is_well_formed_and_matches_clsid_and_dll() {
        let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("AppxManifest.xml");
        let xml = std::fs::read_to_string(&manifest_path)
            .expect("AppxManifest.xml must exist next to Cargo.toml");

        assert_xml_well_formed(&xml);

        // Must declare File Explorer context menus and COM server extensions.
        assert!(xml.contains(r#"Category="windows.fileExplorerContextMenus""#));
        assert!(xml.contains(r#"Category="windows.comServer""#));
        assert!(xml.contains(r#"<uap10:AllowExternalContent>true</uap10:AllowExternalContent>"#));

        // Must reference exact CLSID (bare ST_GUID attribute form) and DLL filename.
        let expected_clsid_attr = format!(r#"Clsid="{JUSTDROP_SHELL_EXT_CLSID_BARE}""#);
        let expected_class_id_attr = format!(r#"Id="{JUSTDROP_SHELL_EXT_CLSID_BARE}""#);
        assert!(
            xml.contains(&expected_clsid_attr),
            "AppxManifest.xml missing {expected_clsid_attr}"
        );
        assert!(
            xml.contains(&expected_class_id_attr),
            "AppxManifest.xml missing {expected_class_id_attr}"
        );
        assert!(
            xml.contains(r#"Path="JustDrop.ShellExt.dll""#),
            "AppxManifest.xml missing JustDrop.ShellExt.dll"
        );
        // Must cover both files ("*") and folders ("Directory").
        assert!(xml.contains(r#"<desktop5:ItemType Type="*">"#));
        assert!(xml.contains(r#"<desktop5:ItemType Type="Directory">"#));
    }

    #[test]
    fn win10_fallback_reg_matches_clsid_and_dll() {
        let reg_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("win10-fallback.reg");
        let reg = std::fs::read_to_string(&reg_path)
            .expect("win10-fallback.reg must exist next to Cargo.toml");

        assert!(reg.contains("Windows Registry Editor Version 5.00"));
        assert!(reg.contains(JUSTDROP_SHELL_EXT_CLSID));
        assert!(reg.contains("JustDrop.ShellExt.dll"));
        assert!(reg.contains("ExplorerCommandHandler"));
        assert!(reg.contains(r"HKEY_CURRENT_USER\Software\Classes\*\shell\JustDropSend"));
        assert!(reg.contains(r"HKEY_CURRENT_USER\Software\Classes\Directory\shell\JustDropSend"));
        assert_eq!(
            reg.matches(r#""NeverDefault"="""#).count(),
            2,
            "both * and Directory classic verbs must declare NeverDefault"
        );
        assert!(reg.contains("register-sparse-package.ps1"));
        assert!(reg.contains("unregister-sparse-package.ps1"));
    }

    #[test]
    fn too_many_selection_labels_and_tooltips_are_clear_and_bilingual() {
        assert_eq!(menu_title_for_selection("zh-CN", false), MENU_TITLE_ZH);
        assert_eq!(menu_title_for_selection("en-US", false), MENU_TITLE_EN);
        assert_eq!(menu_tooltip_for_selection("zh-CN", false), MENU_TOOLTIP_ZH);
        assert_eq!(menu_tooltip_for_selection("en-US", false), MENU_TOOLTIP_EN);

        let zh_title = menu_title_for_selection("zh-CN", true);
        let en_title = menu_title_for_selection("en-US", true);
        let zh_tip = menu_tooltip_for_selection("zh-CN", true);
        let en_tip = menu_tooltip_for_selection("en-US", true);

        assert_eq!(zh_title, MENU_TITLE_TOO_MANY_ZH);
        assert_eq!(en_title, MENU_TITLE_TOO_MANY_EN);
        assert_eq!(zh_tip, MENU_TOOLTIP_TOO_MANY_ZH);
        assert_eq!(en_tip, MENU_TOOLTIP_TOO_MANY_EN);

        assert!(zh_title.contains("256") && zh_title.contains("文件夹"));
        assert!(zh_tip.contains("256") && zh_tip.contains("文件夹"));
        assert!(en_title.contains("256") && en_title.to_ascii_lowercase().contains("folder"));
        assert!(en_tip.contains("256") && en_tip.to_ascii_lowercase().contains("folder"));
    }

    #[test]
    fn settings_json_language_preference_parsing_and_fallback_work() {
        assert_eq!(
            parse_language_preference_from_json(br#"{"language":"ZhCn","auto_start":true}"#),
            AppLanguagePreference::ZhCn
        );
        assert_eq!(
            parse_language_preference_from_json(br#"{"language":"EnUs"}"#),
            AppLanguagePreference::EnUs
        );
        assert_eq!(
            parse_language_preference_from_json(br#"{"language":"System"}"#),
            AppLanguagePreference::System
        );
        // UTF-8 BOM + case-insensitive / BCP-47 tags + integer ordinals.
        let mut bom_zh = vec![0xEF, 0xBB, 0xBF];
        bom_zh.extend_from_slice(br#"{"language": "zh-CN"}"#);
        assert_eq!(
            parse_language_preference_from_json(&bom_zh),
            AppLanguagePreference::ZhCn
        );
        assert_eq!(
            parse_language_preference_from_json(br#"{"language": "en-us"}"#),
            AppLanguagePreference::EnUs
        );
        assert_eq!(
            parse_language_preference_from_json(br#"{"language": 1}"#),
            AppLanguagePreference::ZhCn
        );
        assert_eq!(
            parse_language_preference_from_json(br#"{"language": 2}"#),
            AppLanguagePreference::EnUs
        );
        assert_eq!(
            parse_language_preference_from_json(br#"{"language": 0}"#),
            AppLanguagePreference::System
        );
        // Missing, null, unknown, or malformed JSON falls back safely to System.
        assert_eq!(
            parse_language_preference_from_json(br#"{}"#),
            AppLanguagePreference::System
        );
        assert_eq!(
            parse_language_preference_from_json(br#"{"language":null}"#),
            AppLanguagePreference::System
        );
        assert_eq!(
            parse_language_preference_from_json(br#"{"language":"fr-FR"}"#),
            AppLanguagePreference::System
        );
        assert_eq!(
            parse_language_preference_from_json(b"{not valid json"),
            AppLanguagePreference::System
        );

        // Effective locale resolution prioritizes explicit app settings over Windows UI locale.
        assert_eq!(
            resolve_effective_locale(AppLanguagePreference::ZhCn, "en-US"),
            "zh-CN"
        );
        assert_eq!(
            resolve_effective_locale(AppLanguagePreference::EnUs, "zh-CN"),
            "en-US"
        );
        assert_eq!(
            resolve_effective_locale(AppLanguagePreference::System, "zh-TW"),
            "zh-TW"
        );
        assert_eq!(
            resolve_effective_locale(AppLanguagePreference::System, "ja-JP"),
            "ja-JP"
        );
        assert_eq!(
            resolve_effective_locale(AppLanguagePreference::System, "   "),
            "en-US"
        );

        // Win32 UI LANGID primary-language detection.
        for zh_langid in [0x0804_u16, 0x0404, 0x0C04, 0x1004, 0x1404] {
            assert!(is_chinese_windows_langid(zh_langid));
            assert_eq!(fallback_locale_for_windows_langid(zh_langid), Some("zh-CN"));
        }
        for non_zh_langid in [0x0409_u16, 0x0809, 0x0411, 0x0407] {
            assert!(!is_chinese_windows_langid(non_zh_langid));
            assert_eq!(
                fallback_locale_for_windows_langid(non_zh_langid),
                Some("en-US")
            );
        }
        assert!(!is_chinese_windows_langid(0));
        assert_eq!(fallback_locale_for_windows_langid(0), None);

        // Path construction & file reading (rejecting UNC paths, NUL bytes, directories, oversized files).
        assert_eq!(settings_json_path(None), None);
        assert_eq!(settings_json_path(Some("   ")), None);
        assert_eq!(settings_json_path(Some(r"\\attacker\share")), None);
        assert_eq!(settings_json_path(Some("//attacker/share")), None);
        assert_eq!(settings_json_path(Some("C:\\Users\\Alice\0bad")), None);
        let expected_path = Path::new("/tmp/localappdata")
            .join("JustDrop")
            .join("settings.json");
        assert_eq!(
            settings_json_path(Some(" /tmp/localappdata ")),
            Some(expected_path)
        );

        let dir = std::env::temp_dir().join(format!(
            "justdrop-shellext-settings-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        assert_eq!(
            read_language_preference_from_file(&dir),
            AppLanguagePreference::System
        );
        let settings_file = dir.join("settings.json");
        std::fs::write(&settings_file, br#"{"language":"ZhCn"}"#).unwrap();
        assert_eq!(
            read_language_preference_from_file(&settings_file),
            AppLanguagePreference::ZhCn
        );
        std::fs::write(&settings_file, br#"{"language":"EnUs"}"#).unwrap();
        assert_eq!(
            read_language_preference_from_file(&settings_file),
            AppLanguagePreference::EnUs
        );
        let oversized = vec![b' '; (MAX_SETTINGS_JSON_BYTES as usize) + 1];
        std::fs::write(&settings_file, &oversized).unwrap();
        assert_eq!(
            read_language_preference_from_file(&settings_file),
            AppLanguagePreference::System
        );
        let _ = std::fs::remove_file(&settings_file);
        assert_eq!(
            read_language_preference_from_file(&settings_file),
            AppLanguagePreference::System
        );
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn selection_classification_short_circuits_and_respects_ok_to_be_slow() {
        // 0 items -> Empty with zero item queries.
        let mut queries = 0usize;
        assert_eq!(
            classify_selection_with(0, false, |_| {
                queries += 1;
                None
            }),
            SelectionClassification::Empty
        );
        assert_eq!(queries, 0);

        // Normal selection (<= 256) short-circuits on the very first valid file.
        let mut queries = 0usize;
        assert_eq!(
            classify_selection_with(200, false, |idx| {
                queries += 1;
                Some(format!(r"C:\Photos\img_{idx}.jpg"))
            }),
            SelectionClassification::Valid
        );
        assert_eq!(queries, 1);

        // When fOkToBeSlow == false and first FAST_STATE_PROBE_LIMIT items are virtual, return Pending.
        let mut queries = 0usize;
        assert_eq!(
            classify_selection_with(200, false, |_| {
                queries += 1;
                None
            }),
            SelectionClassification::Pending
        );
        assert_eq!(queries, FAST_STATE_PROBE_LIMIT);

        // When fOkToBeSlow == true, continues past virtual items until a valid file is found.
        let mut queries = 0usize;
        assert_eq!(
            classify_selection_with(200, true, |idx| {
                queries += 1;
                if idx == 20 {
                    Some(r"C:\Docs\report.pdf".to_string())
                } else {
                    None
                }
            }),
            SelectionClassification::Valid
        );
        assert_eq!(queries, 21);

        // > 256 items with fOkToBeSlow == false immediately returns Pending with 0 item queries.
        let mut queries = 0usize;
        assert_eq!(
            classify_selection_with(5_000, false, |_| {
                queries += 1;
                Some(r"C:\Photos\x.jpg".to_string())
            }),
            SelectionClassification::Pending
        );
        assert_eq!(queries, 0);

        // > 256 unique items with fOkToBeSlow == true short-circuits on the 257th unique file.
        let mut queries = 0usize;
        assert_eq!(
            classify_selection_with(10_000, true, |idx| {
                queries += 1;
                Some(format!(r"C:\Photos\img_{idx}.jpg"))
            }),
            SelectionClassification::TooMany {
                max: MAX_SELECTED_PATHS
            }
        );
        assert_eq!(queries, MAX_SELECTED_PATHS + 1);

        // > 256 raw items containing case-insensitive duplicates that dedup to <= 256 -> Valid.
        assert_eq!(
            classify_selection_with(300, true, |idx| {
                let unique_id = idx % 100;
                if idx % 2 == 0 {
                    Some(format!(r"C:\Photos\IMG_{unique_id}.JPG"))
                } else {
                    Some(format!(r"c:\photos\img_{unique_id}.jpg"))
                }
            }),
            SelectionClassification::Valid
        );

        // Virtual items mixed before 257 unique real files still detect TooMany accurately.
        let mut queries = 0usize;
        assert_eq!(
            classify_selection_with(260, true, |idx| {
                queries += 1;
                if idx < 3 {
                    None
                } else {
                    Some(format!(r"C:\Files\item_{idx}.dat"))
                }
            }),
            SelectionClassification::TooMany {
                max: MAX_SELECTED_PATHS
            }
        );
        assert_eq!(queries, 260);

        // Pathological virtual-only huge folder is bounded by MAX_VIRTUAL_ITEMS_TO_SKIP.
        let mut queries = 0usize;
        assert_eq!(
            classify_selection_with(50_000, true, |_| {
                queries += 1;
                None
            }),
            SelectionClassification::Empty
        );
        assert_eq!(queries, MAX_VIRTUAL_ITEMS_TO_SKIP);

        // collect_unique_valid_paths_with stops at 257 unique paths and feeds TooManyPaths into ShellSendRequest.
        let mut collect_queries = 0usize;
        let collected = collect_unique_valid_paths_with(10_000, |idx| {
            collect_queries += 1;
            if idx == 0 {
                None // virtual item skipped
            } else {
                Some(format!(r"C:\Batch\f_{idx}.png"))
            }
        });
        assert_eq!(collected.len(), MAX_SELECTED_PATHS + 1);
        assert_eq!(collect_queries, MAX_SELECTED_PATHS + 2);
        assert_eq!(
            ShellSendRequest::from_explorer_paths(collected),
            Err(DispatchError::TooManyPaths {
                count: MAX_SELECTED_PATHS + 1,
                max: MAX_SELECTED_PATHS,
            })
        );
    }

    #[test]
    fn activation_pipe_retry_handles_pipe_busy_and_fails_fast_on_cold_start() {
        assert_eq!(WIN32_ERROR_PIPE_BUSY, 231);
        assert_eq!(ACTIVATION_PIPE_BUSY_MAX_RETRIES, 3);
        assert_eq!(ACTIVATION_PIPE_WAIT_TIMEOUT_MS, 200);

        // Immediate success -> zero WaitNamedPipeW calls.
        let mut waits = Vec::new();
        let res = open_activation_pipe_with_retry(
            ACTIVATION_PIPE_BUSY_MAX_RETRIES,
            ACTIVATION_PIPE_WAIT_TIMEOUT_MS,
            |_| PipeOpenAttempt::Opened(42_u32),
            |ms| {
                waits.push(ms);
                true
            },
        );
        assert_eq!(res, Ok(42_u32));
        assert!(waits.is_empty());

        // Succeeds after 2 ERROR_PIPE_BUSY attempts.
        let mut attempts = 0usize;
        let mut waits = Vec::new();
        let res = open_activation_pipe_with_retry(
            ACTIVATION_PIPE_BUSY_MAX_RETRIES,
            ACTIVATION_PIPE_WAIT_TIMEOUT_MS,
            |attempt| {
                attempts += 1;
                if attempt < 2 {
                    PipeOpenAttempt::Busy("ERROR_PIPE_BUSY".into())
                } else {
                    PipeOpenAttempt::Opened(99_u32)
                }
            },
            |ms| {
                waits.push(ms);
                true
            },
        );
        assert_eq!(res, Ok(99_u32));
        assert_eq!(attempts, 3);
        assert_eq!(waits, vec![200, 200]);

        // Succeeds on final retry (attempt index == max_retries).
        let mut waits = Vec::new();
        let res = open_activation_pipe_with_retry(
            ACTIVATION_PIPE_BUSY_MAX_RETRIES,
            ACTIVATION_PIPE_WAIT_TIMEOUT_MS,
            |attempt| {
                if attempt < ACTIVATION_PIPE_BUSY_MAX_RETRIES {
                    PipeOpenAttempt::Busy("ERROR_PIPE_BUSY".into())
                } else {
                    PipeOpenAttempt::Opened("connected")
                }
            },
            |ms| {
                waits.push(ms);
                true
            },
        );
        assert_eq!(res, Ok("connected"));
        assert_eq!(waits, vec![200, 200, 200]);

        // Exhausting all retries returns an error mentioning retries.
        let mut attempts = 0usize;
        let mut waits = Vec::new();
        let err = open_activation_pipe_with_retry::<(), _, _>(
            ACTIVATION_PIPE_BUSY_MAX_RETRIES,
            ACTIVATION_PIPE_WAIT_TIMEOUT_MS,
            |_| {
                attempts += 1;
                PipeOpenAttempt::Busy("pipe busy".into())
            },
            |ms| {
                waits.push(ms);
                false
            },
        )
        .unwrap_err();
        assert_eq!(attempts, ACTIVATION_PIPE_BUSY_MAX_RETRIES + 1);
        assert_eq!(waits, vec![200, 200, 200]);
        assert!(err.to_string().contains("WaitNamedPipeW"));

        // Non-busy failure (e.g. ERROR_FILE_NOT_FOUND when app is not running) fails immediately
        // with zero wait delay so cold-start fallback is instant.
        let mut waits = Vec::new();
        let err = open_activation_pipe_with_retry::<(), _, _>(
            ACTIVATION_PIPE_BUSY_MAX_RETRIES,
            ACTIVATION_PIPE_WAIT_TIMEOUT_MS,
            |_| PipeOpenAttempt::Failed("ERROR_FILE_NOT_FOUND".into()),
            |ms| {
                waits.push(ms);
                true
            },
        )
        .unwrap_err();
        assert!(waits.is_empty());
        assert!(err.to_string().contains("ERROR_FILE_NOT_FOUND"));
    }

    #[test]
    fn invoke_error_dialogs_are_localized_and_actionable() {
        let exe = Path::new(r"C:\Apps\JustDrop\JustDrop.App.exe");

        let too_many_zh = format_invoke_error_dialog(
            "zh-CN",
            &DispatchError::TooManyPaths {
                count: 257,
                max: MAX_SELECTED_PATHS,
            },
            exe,
        );
        assert!(too_many_zh.is_warning);
        assert!(too_many_zh.title.contains("JustDrop"));
        assert!(too_many_zh.message.contains("256"));
        assert!(too_many_zh.message.contains("文件夹"));

        let too_many_en = format_invoke_error_dialog(
            "en-US",
            &DispatchError::TooManyPaths {
                count: 257,
                max: MAX_SELECTED_PATHS,
            },
            exe,
        );
        assert!(too_many_en.is_warning);
        assert!(too_many_en.message.contains("256"));
        assert!(too_many_en.message.to_ascii_lowercase().contains("folder"));

        let missing_zh = format_invoke_error_dialog(
            "zh-CN",
            &DispatchError::AppExecutableNotFound {
                path: exe.display().to_string(),
            },
            exe,
        );
        assert!(!missing_zh.is_warning);
        assert!(missing_zh.message.contains("JustDrop.App.exe"));
        assert!(!missing_zh.message.contains("0x8000"));

        let missing_en = format_invoke_error_dialog(
            "en-US",
            &DispatchError::AppExecutableNotFound {
                path: exe.display().to_string(),
            },
            exe,
        );
        assert!(!missing_en.is_warning);
        assert!(missing_en.message.contains("JustDrop.App.exe"));

        let failed_zh = format_invoke_error_dialog(
            "zh-CN",
            &DispatchError::ActivationFailed {
                pipe_error: "pipe missing".into(),
                spawn_error: "access denied".into(),
            },
            exe,
        );
        assert!(!failed_zh.is_warning);
        assert!(failed_zh.message.contains("JustDrop.App.exe"));
        assert!(!failed_zh.message.contains("E_FAIL"));
    }

    #[test]
    fn powershell_scripts_implement_dynamic_hkcu_fallback_and_cleanup() {
        let scripts_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts");
        let register = std::fs::read_to_string(scripts_dir.join("register-sparse-package.ps1"))
            .expect("register-sparse-package.ps1 must exist");
        let unregister = std::fs::read_to_string(scripts_dir.join("unregister-sparse-package.ps1"))
            .expect("unregister-sparse-package.ps1 must exist");

        for (name, script) in [
            ("register-sparse-package.ps1", &register),
            ("unregister-sparse-package.ps1", &unregister),
        ] {
            // Pure ASCII avoids Windows PowerShell 5.1 UTF-8-without-BOM codepage parse bugs.
            assert!(
                script.is_ascii(),
                "{name} must remain ASCII-only for PS 5.1"
            );
            assert!(
                script.contains(JUSTDROP_SHELL_EXT_CLSID),
                "{name} must reference canonical CLSID"
            );
            assert!(
                script.contains(r"Software\Classes\*\shell\JustDropSend"),
                "{name} must handle file wildcard verb key"
            );
            assert!(
                script.contains(r"Software\Classes\Directory\shell\JustDropSend"),
                "{name} must handle directory verb key"
            );
            assert!(
                script.contains("[Microsoft.Win32.Registry]::CurrentUser"),
                "{name} must use .NET RegistryKey to avoid PowerShell '*' wildcard expansion"
            );
            // Braces must be balanced.
            assert_eq!(
                script.matches('{').count(),
                script.matches('}').count(),
                "{name} has unbalanced braces"
            );
            // Executable statements must never hardcode C:\Program Files\JustDrop.
            let code_lines: Vec<&str> = script
                .lines()
                .filter(|line| {
                    let t = line.trim();
                    !t.is_empty() && !t.starts_with('#') && !t.starts_with('.')
                })
                .collect();
            let in_block_comment_stripped = {
                let mut out = Vec::new();
                let mut in_comment = false;
                for line in script.lines() {
                    let t = line.trim();
                    if t.starts_with("<#") {
                        in_comment = true;
                        continue;
                    }
                    if in_comment {
                        if t.ends_with("#>") {
                            in_comment = false;
                        }
                        continue;
                    }
                    if !t.starts_with('#') {
                        out.push(line);
                    }
                }
                out.join("\n")
            };
            assert!(!code_lines.is_empty());
            assert!(
                !in_block_comment_stripped.contains(r"C:\Program Files\JustDrop"),
                "{name} must not hardcode C:\\Program Files\\JustDrop in executable code"
            );
        }

        // register script must write dynamic $DllPath under InprocServer32, set NeverDefault,
        // and clean up stale fallback on MSIX success.
        assert!(register.contains("InprocServer32"));
        assert!(register.contains("ExplorerCommandHandler"));
        assert!(register.contains("MultiSelectModel"));
        assert!(register.contains("NeverDefault"));
        assert!(register.contains("Register-ClassicContextMenuFallback"));
        assert!(register.contains("Remove-ClassicContextMenuFallback"));

        // unregister script must remove both Sparse MSIX and HKCU fallback keys.
        assert!(unregister.contains("Remove-AppxPackage"));
        assert!(unregister.contains("DeleteSubKeyTree"));
    }

    #[test]
    fn quick_title_probe_and_selection_cache_prevent_ui_thread_stalls() {
        use std::time::{Duration, Instant};

        // <= 256 items: O(1) false with 0 probes.
        let mut probes = 0usize;
        assert!(!quick_exceeds_limit_probe_with(256, |_| {
            probes += 1;
            Some(r"C:\Photos\a.jpg".to_string())
        }));
        assert_eq!(probes, 0);

        // > 256 real files: short-circuits on the very first valid file (1 probe).
        let mut probes = 0usize;
        assert!(quick_exceeds_limit_probe_with(10_000, |idx| {
            probes += 1;
            Some(format!(r"C:\Photos\img_{idx}.jpg"))
        }));
        assert_eq!(probes, 1);

        // > 256 virtual-only items: bounded by FAST_TITLE_PROBE_LIMIT (never 257..1024).
        let mut probes = 0usize;
        assert!(!quick_exceeds_limit_probe_with(10_000, |_| {
            probes += 1;
            None
        }));
        assert_eq!(probes, FAST_TITLE_PROBE_LIMIT);

        // SelectionCache ignores Pending, returns hits within TTL, and invalidates on mismatch/expiry.
        let mut cache = SelectionCache::new();
        let t0 = Instant::now();
        let ttl = Duration::from_secs(2);

        cache.store(0x1234, 500, SelectionClassification::Pending, t0);
        assert_eq!(cache.get(0x1234, 500, t0, ttl), None);

        cache.store(
            0x1234,
            500,
            SelectionClassification::TooMany {
                max: MAX_SELECTED_PATHS,
            },
            t0,
        );
        assert_eq!(
            cache.get(0x1234, 500, t0 + Duration::from_millis(500), ttl),
            Some(SelectionClassification::TooMany {
                max: MAX_SELECTED_PATHS
            })
        );
        // Pending must not clobber a previously stored definitive entry.
        cache.store(
            0x1234,
            500,
            SelectionClassification::Pending,
            t0 + Duration::from_millis(600),
        );
        assert_eq!(
            cache.get(0x1234, 500, t0 + Duration::from_millis(700), ttl),
            Some(SelectionClassification::TooMany {
                max: MAX_SELECTED_PATHS
            })
        );
        // Token mismatch, count mismatch, or expired TTL misses cleanly.
        assert_eq!(cache.get(0x9999, 500, t0, ttl), None);
        assert_eq!(cache.get(0x1234, 501, t0, ttl), None);
        assert_eq!(
            cache.get(0x1234, 500, t0 + Duration::from_secs(3), ttl),
            None
        );
    }
}
