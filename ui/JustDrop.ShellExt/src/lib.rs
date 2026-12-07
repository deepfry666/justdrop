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
        ACTIVATION_PIPE_PATH, ACTIVATION_PROTOCOL_VERSION, ACTIVATION_SOURCE_EXPLORER,
        DispatchError, MAX_SELECTED_PATHS, ShellSendRequest, activation_pipe_retry_delay_ms,
        format_cold_start_command_line, validate_selected_paths, write_temp_manifest,
    };
    use crate::i18n::{
        DEFAULT_ICON_RESOURCE, MENU_TITLE_EN, MENU_TITLE_ZH, MENU_TOOLTIP_EN, MENU_TOOLTIP_ZH,
        is_chinese_locale, menu_title_for_locale, menu_tooltip_for_locale, resolve_app_exe_path,
        resolve_icon_resource_path, resolve_windows_icon_resource_path,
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
        assert!(reg.contains(
            r"HKEY_CURRENT_USER\Software\Classes\AllFilesystemObjects\shell\JustDropSend"
        ));
    }

    #[test]
    fn activation_pipe_retry_policy_handles_busy_not_found_and_access_denied() {
        // ERROR_PIPE_BUSY (231) backs off across 4 retries before fallback.
        assert_eq!(activation_pipe_retry_delay_ms(0, 231), Some(40));
        assert_eq!(activation_pipe_retry_delay_ms(1, 231), Some(80));
        assert_eq!(activation_pipe_retry_delay_ms(2, 231), Some(140));
        assert_eq!(activation_pipe_retry_delay_ms(3, 231), Some(200));
        assert_eq!(activation_pipe_retry_delay_ms(4, 231), None);

        // ERROR_FILE_NOT_FOUND (2) retries once briefly then falls back fast.
        assert_eq!(activation_pipe_retry_delay_ms(0, 2), Some(40));
        assert_eq!(activation_pipe_retry_delay_ms(1, 2), None);

        // ERROR_ACCESS_DENIED (5) falls back immediately without spinning.
        assert_eq!(activation_pipe_retry_delay_ms(0, 5), None);
    }
}
