// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Diagnostics;

namespace JustDrop.App.Services;

/// <summary>
/// Strict input and URL validation helpers protecting shell execution and RPC parameters.
/// </summary>
public static class SafeUrlHelper
{
    public const int MaxUrlLength = 4096;
    public const int MaxDeviceNameLength = 63;

    /// <summary>
    /// Validates that <paramref name="raw"/> is a strictly well-formed absolute <c>http://</c>
    /// or <c>https://</c> web URL with a valid DNS/IP host and zero control characters,
    /// internal whitespace, BiDi overrides, backslashes, or shell metacharacters.
    /// Rejects dangerous schemes and paths such as <c>file://</c>, <c>javascript:</c>,
    /// <c>ms-msdt:</c>, <c>http:\\evil</c>, and UNC paths.
    /// </summary>
    public static bool TryValidateHttpUrl(string? raw, out Uri? uri)
    {
        uri = null;
        if (string.IsNullOrWhiteSpace(raw))
            return false;

        var trimmed = raw.Trim();
        if (trimmed.Length == 0 || trimmed.Length > MaxUrlLength)
            return false;

        if (!trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            && !trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        foreach (var ch in trimmed)
        {
            if (char.IsControl(ch)
                || char.IsWhiteSpace(ch)
                || IsBidiOrInvisibleFormatChar(ch)
                || ch is '\\' or '"' or '<' or '>' or '`' or '|')
            {
                return false;
            }
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var parsed))
            return false;

        if (!string.Equals(parsed.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
            && !string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (parsed.IsFile || parsed.IsUnc)
            return false;

        if (parsed.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6))
            return false;

        if (string.IsNullOrWhiteSpace(parsed.Host)
            || parsed.Host.StartsWith('.')
            || parsed.Host.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        uri = parsed;
        return true;
    }

    /// <summary>
    /// Opens <paramref name="rawUrl"/> in the default system browser ONLY after strict
    /// <c>http://</c> / <c>https://</c> scheme and character validation.
    /// </summary>
    public static bool TryOpenInBrowser(string? rawUrl)
    {
        if (!TryValidateHttpUrl(rawUrl, out var uri) || uri is null)
            return false;

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = uri.AbsoluteUri,
                UseShellExecute = true,
            });
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Validates a custom AirDrop device name matching <c>SetDeviceName</c> rules
    /// (1..=63 trimmed characters with no control characters or BiDi override characters).
    /// </summary>
    public static bool TryValidateDeviceName(string? raw, out string trimmed)
    {
        trimmed = (raw ?? string.Empty).Trim();
        if (trimmed.Length == 0 || trimmed.Length > MaxDeviceNameLength)
            return false;

        foreach (var ch in trimmed)
        {
            if (char.IsControl(ch) || IsBidiOrInvisibleFormatChar(ch))
                return false;
        }

        return true;
    }

    private static bool IsBidiOrInvisibleFormatChar(char ch) =>
        ch is '\u061C'
            or '\u200E'
            or '\u200F'
            or '\uFEFF'
            or '\u2028'
            or '\u2029'
            || (ch >= '\u202A' && ch <= '\u202E')
            || (ch >= '\u2066' && ch <= '\u2069');
}
