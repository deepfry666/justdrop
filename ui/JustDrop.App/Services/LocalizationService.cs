// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using JustDrop.App.Models;

namespace JustDrop.App.Services;

/// <summary>
/// Runtime bilingual localization engine supporting instant <c>zh-CN</c> / <c>en-US</c>
/// switching (<c>docs/UI_DESIGN.md</c> §3) for unpackaged WinUI 3 deployments without restart.
/// Captures the original OS UI culture at startup so switching back to <see cref="LanguagePreference.System"/>
/// always restores the true Windows display language.
/// </summary>
public sealed class LocalizationService
{
    private static readonly Regex RawWin32HexRegex = new(@"0x[0-9A-Fa-f]{6,8}", RegexOptions.Compiled);
    // Capture the original Windows display language once before ApplyPreference mutates CurrentUICulture.
    private static readonly CultureInfo InitialSystemUiCulture = CultureInfo.CurrentUICulture;

    private readonly Dictionary<string, IReadOnlyDictionary<string, string>> _tables = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _fallbackCache = new();
    private string _activeLocale = "zh-CN";

    public static LocalizationService? Current { get; private set; }

    public event EventHandler<string>? LanguageChanged;

    public string CurrentLocale => _activeLocale;
    public bool IsChinese => _activeLocale.StartsWith("zh", StringComparison.OrdinalIgnoreCase);

    public LocalizationService()
    {
        Current = this;
        LoadTablesFromDisk();
        ApplyPreference(LanguagePreference.System, notify: false);
    }

    public static string GetCurrentOrFallback(string key, string fallback) =>
        Current is not null ? Current.Get(key) : fallback;

    public void ApplyPreference(LanguagePreference preference, bool notify = true)
    {
        var nextLocale = preference switch
        {
            LanguagePreference.ZhCn => "zh-CN",
            LanguagePreference.EnUs => "en-US",
            _ => InitialSystemUiCulture.Name.StartsWith("zh", StringComparison.OrdinalIgnoreCase)
                ? "zh-CN"
                : "en-US",
        };

        var changed = !string.Equals(_activeLocale, nextLocale, StringComparison.OrdinalIgnoreCase);
        _activeLocale = nextLocale;

        var culture = CultureInfo.GetCultureInfo(nextLocale);
        CultureInfo.CurrentUICulture = culture;
        CultureInfo.DefaultThreadCurrentUICulture = culture;

        if (changed && notify)
        {
            LanguageChanged?.Invoke(this, _activeLocale);
        }
    }

    public string Get(string key)
    {
        if (_tables.TryGetValue(_activeLocale, out var table) && table.TryGetValue(key, out var value))
        {
            return value;
        }
        if (_tables.TryGetValue("en-US", out var fallback) && fallback.TryGetValue(key, out var enValue))
        {
            return enValue;
        }
        return _fallbackCache.GetOrAdd(key, static k => k);
    }

    public string Format(string key, params object[] args)
    {
        var template = Get(key);
        try
        {
            return string.Format(CultureInfo.CurrentUICulture, template, args);
        }
        catch (FormatException)
        {
            return template;
        }
    }

    public UserFriendlyError FromRpcError(RpcError error)
    {
        var (what, why, fix) = error.ResolveLocalized(IsChinese);
        return new UserFriendlyError
        {
            Code = error.Code,
            TechnicalMessage = error.Message ?? string.Empty,
            WhatHappened = SanitizeErrorText(what),
            Why = SanitizeErrorText(why),
            HowToFix = SanitizeErrorText(fix),
            SourceRpcError = error,
        };
    }

    public UserFriendlyError CreateThreePartError(ServiceErrorCode code, string whatKey, string whyKey, string fixKey) =>
        new()
        {
            Code = code,
            WhatHappened = Get(whatKey),
            Why = Get(whyKey),
            HowToFix = Get(fixKey),
            WhatKey = whatKey,
            WhyKey = whyKey,
            FixKey = fixKey,
        };

    /// <summary>
    /// Re-resolves a previously emitted <see cref="UserFriendlyError"/> when the active language changes.
    /// </summary>
    public UserFriendlyError? RelocalizeError(UserFriendlyError? error)
    {
        if (error is null)
            return null;

        if (error.SourceRpcError is not null)
            return FromRpcError(error.SourceRpcError);

        if (!string.IsNullOrWhiteSpace(error.WhatKey)
            && !string.IsNullOrWhiteSpace(error.WhyKey)
            && !string.IsNullOrWhiteSpace(error.FixKey))
        {
            return CreateThreePartError(error.Code, error.WhatKey, error.WhyKey, error.FixKey);
        }

        return error;
    }

    /// <summary>
    /// Strips raw Win32 hex codes (e.g. <c>0x80070490</c>) from user-visible error prose
    /// per <c>docs/UI_DESIGN.md</c> §3.
    /// </summary>
    public static string SanitizeErrorText(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return string.Empty;
        return RawWin32HexRegex.Replace(text, string.Empty).Replace("()", string.Empty).Trim();
    }

    public static string FormatBytes(ulong bytes)
    {
        string[] units = { "B", "KB", "MB", "GB", "TB" };
        double size = bytes;
        var idx = 0;
        while (size >= 1024.0 && idx < units.Length - 1)
        {
            size /= 1024.0;
            idx++;
        }
        return idx == 0
            ? $"{size:0} {units[idx]}"
            : $"{size:0.0} {units[idx]}";
    }

    public static string FormatTransferRate(double bytesPerSecond)
    {
        if (bytesPerSecond <= 0)
            return "0.0 MB/s";
        if (bytesPerSecond >= 1024 * 1024)
            return $"{bytesPerSecond / (1024 * 1024):0.0} MB/s";
        if (bytesPerSecond >= 1024)
            return $"{bytesPerSecond / 1024:0.0} KB/s";
        return $"{bytesPerSecond:0} B/s";
    }

    public string FormatEta(TimeSpan? eta)
    {
        if (eta is null)
            return string.Empty;

        if (eta.Value.TotalSeconds < 1)
            return Format("TransferEtaSecondsFmt", 1);

        var totalSeconds = (int)Math.Ceiling(eta.Value.TotalSeconds);
        if (totalSeconds < 60)
            return Format("TransferEtaSecondsFmt", totalSeconds);

        var mins = totalSeconds / 60;
        var secs = totalSeconds % 60;
        return Format("TransferEtaMinutesFmt", mins, secs);
    }

    public static string FormatCountdown(TimeSpan remaining)
    {
        if (remaining < TimeSpan.Zero)
            remaining = TimeSpan.Zero;
        return $"{(int)remaining.TotalMinutes:00}:{remaining.Seconds:00}";
    }

    private void LoadTablesFromDisk()
    {
        var baseDir = AppContext.BaseDirectory;
        foreach (var locale in new[] { "zh-CN", "en-US" })
        {
            var path = Path.Combine(baseDir, "Strings", locale, "Resources.resw");
            if (!File.Exists(path))
            {
                // Dev-tree fallback when running directly from build output folder
                var devPath = Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "Strings", locale, "Resources.resw"));
                if (File.Exists(devPath))
                    path = devPath;
            }

            if (File.Exists(path))
            {
                _tables[locale] = ParseReswFile(path);
            }
            else
            {
                _tables[locale] = new Dictionary<string, string>(StringComparer.Ordinal);
            }
        }
    }

    private static IReadOnlyDictionary<string, string> ParseReswFile(string path)
    {
        var dict = new Dictionary<string, string>(StringComparer.Ordinal);
        var doc = XDocument.Load(path);
        if (doc.Root is null)
            return dict;

        foreach (var data in doc.Root.Elements("data"))
        {
            var name = data.Attribute("name")?.Value;
            var value = data.Element("value")?.Value;
            if (!string.IsNullOrEmpty(name) && value is not null)
            {
                dict[name] = value;
            }
        }
        return dict;
    }
}
