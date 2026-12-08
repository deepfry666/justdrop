// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.IO;
using System.Text.Json.Serialization;

namespace JustDrop.App.Models;

public enum ThemePreference
{
    System,
    Light,
    Dark,
}

public enum AccentColorPreference
{
    JustDropBlue,
    WindowsSystemAccent,
}

public enum LanguagePreference
{
    System,
    ZhCn,
    EnUs,
}

public enum TransferCardCorner
{
    BottomRight,
    BottomLeft,
    TopRight,
    TopLeft,
}

/// <summary>
/// Persisted desktop UI preferences stored in <c>%LOCALAPPDATA%\JustDrop\settings.json</c>.
/// Never stores Apple ID passwords or credentials (all secrets belong in DPAPI via <c>justdrop-identity</c>).
/// </summary>
public sealed class AppSettings
{
    [JsonPropertyName("device_name")]
    public string DeviceName { get; set; } = Environment.MachineName;

    [JsonPropertyName("device_name_customized")]
    public bool DeviceNameCustomized { get; set; }

    [JsonPropertyName("auto_start")]
    public bool AutoStart { get; set; }

    [JsonPropertyName("save_directory")]
    public string SaveDirectory { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        "Downloads",
        "JustDrop");

    [JsonPropertyName("auto_open_folder_on_complete")]
    public bool AutoOpenFolderOnComplete { get; set; }

    [JsonPropertyName("auto_copy_image_to_clipboard")]
    public bool AutoCopyImageToClipboard { get; set; } = true;

    [JsonPropertyName("theme")]
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public ThemePreference Theme { get; set; } = ThemePreference.System;

    [JsonPropertyName("accent_color")]
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public AccentColorPreference AccentColor { get; set; } = AccentColorPreference.JustDropBlue;

    [JsonPropertyName("language")]
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public LanguagePreference Language { get; set; } = LanguagePreference.System;

    [JsonPropertyName("default_visibility")]
    public ServiceVisibilityMode DefaultVisibility { get; set; } = ServiceVisibilityMode.Off;

    [JsonPropertyName("transfer_card_corner")]
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public TransferCardCorner TransferCardCorner { get; set; } = TransferCardCorner.BottomRight;

    [JsonPropertyName("allow_pcie_takeover")]
    public bool AllowPcieTakeover { get; set; }

    [JsonPropertyName("allow_experimental_tier3")]
    public bool AllowExperimentalTier3 { get; set; }

    [JsonPropertyName("auto_release_enabled")]
    public bool AutoReleaseEnabled { get; set; } = true;

    [JsonPropertyName("auto_release_idle_secs")]
    public ulong AutoReleaseIdleSecs { get; set; } = 300;

    [JsonPropertyName("auto_release_synced")]
    public bool AutoReleaseSynced { get; set; }

    [JsonPropertyName("compact_progress_capsule")]
    public bool CompactProgressCapsule { get; set; } = true;

    [JsonPropertyName("apple_id_signed_in")]
    public bool AppleIdSignedIn { get; set; }

    [JsonPropertyName("apple_id_account_hint")]
    public string? AppleIdAccountHint { get; set; }

    [JsonPropertyName("apple_id_own_device_count")]
    public int AppleIdOwnDeviceCount { get; set; }

    [JsonPropertyName("apple_id_contact_count")]
    public int AppleIdContactCount { get; set; }

    [JsonPropertyName("auto_accept_own_devices")]
    public bool AutoAcceptOwnDevices { get; set; }

    [JsonPropertyName("minimize_to_tray_on_close")]
    public bool MinimizeToTrayOnClose { get; set; } = true;

    [JsonPropertyName("window_width")]
    public int? WindowWidth { get; set; }

    [JsonPropertyName("window_height")]
    public int? WindowHeight { get; set; }

    [JsonPropertyName("window_maximized")]
    public bool WindowMaximized { get; set; }

    [JsonPropertyName("onboarding_dismissed")]
    public bool OnboardingDismissed { get; set; }
}
