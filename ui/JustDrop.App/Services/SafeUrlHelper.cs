// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Diagnostics;
using System.Text.RegularExpressions;

namespace JustDrop.App.Services;

/// <summary>
/// Strict input and URL validation helpers protecting shell execution and RPC parameters,
/// while gracefully supporting real-world share snippets (Bilibili / Xiaohongshu / WeChat),
/// bare domains, and pipe characters (<c>|</c>) via safe percent-encoding.
/// </summary>
public static class SafeUrlHelper
{
    public const int MaxUrlLength = 4096;
    public const int MaxDeviceNameLength = 63;

    private static readonly Regex EmbeddedHttpUrlRegex = new(
        @"https?://[^\s<>""'`\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF\u3000-\u303F\u4E00-\u9FFF\uFF00-\uFFEF]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex BareDomainRegex = new(
        @"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?::\d{1,5})?(?:/[^\s<>""'`]*)?$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>
    /// Validates that <paramref name="raw"/> is a strictly well-formed absolute <c>http://</c>
    /// or <c>https://</c> web URL with a valid DNS/IP host and zero control characters,
    /// internal whitespace, BiDi overrides, backslashes, or dangerous shell metacharacters.
    /// Legal pipe characters (<c>|</c>) in query strings/paths are automatically percent-encoded
    /// to <c>%7C</c> so legitimate web links are never silently dropped.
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

        // Percent-encode '|' in URLs so valid links with pipe parameters pass safely without shell risk.
        var normalized = trimmed.Contains('|', StringComparison.Ordinal)
            ? trimmed.Replace("|", "%7C", StringComparison.Ordinal)
            : trimmed;

        if (normalized.Length > MaxUrlLength)
            return false;

        foreach (var ch in normalized)
        {
            if (char.IsControl(ch)
                || char.IsWhiteSpace(ch)
                || IsBidiOrInvisibleFormatChar(ch)
                || ch is '\\' or '"' or '<' or '>' or '`')
            {
                return false;
            }
        }

        if (!Uri.TryCreate(normalized, UriKind.Absolute, out var parsed))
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
    /// Extracts and validates an <c>http://</c> or <c>https://</c> URL from user-typed input,
    /// clipboard text, or Chinese social-app share snippets (e.g., Bilibili, Xiaohongshu, WeChat).
    /// Automatically prepends <c>https://</c> for bare domains (e.g., <c>b23.tv/abc</c>) while
    /// rejecting non-web schemes (<c>javascript:</c>, <c>file:</c>, etc.).
    /// </summary>
    public static bool TryExtractHttpUrl(string? raw, out Uri? uri)
    {
        uri = null;
        if (string.IsNullOrWhiteSpace(raw))
            return false;

        var trimmed = raw.Trim();

        // 1. Direct valid http/https URL
        if (TryValidateHttpUrl(trimmed, out uri))
            return true;

        // 2. Embedded http/https URL inside share text (e.g. "【标题】 https://b23.tv/xxx 复制打开")
        foreach (Match match in EmbeddedHttpUrlRegex.Matches(trimmed))
        {
            var candidate = TrimTrailingSharePunctuation(match.Value);
            if (TryValidateHttpUrl(candidate, out uri))
                return true;
        }

        // 3. Bare domain without scheme (only when single token without explicit non-http scheme)
        var stripped = TrimTrailingSharePunctuation(trimmed);
        if (!stripped.Contains("://", StringComparison.Ordinal)
            && !stripped.Contains(' ', StringComparison.Ordinal)
            && BareDomainRegex.IsMatch(stripped))
        {
            if (TryValidateHttpUrl("https://" + stripped, out uri))
                return true;
        }

        return false;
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
            using var _ = Process.Start(new ProcessStartInfo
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
    /// Opens a safe, explicitly allowlisted Windows Settings URI (such as <c>ms-settings:bluetooth</c>).
    /// </summary>
    public static bool TryOpenWindowsSettings(string settingsUri)
    {
        if (!string.Equals(settingsUri, "ms-settings:bluetooth", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(settingsUri, "ms-settings:network-wifi", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        try
        {
            using var _ = Process.Start(new ProcessStartInfo
            {
                FileName = settingsUri,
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

    private static string TrimTrailingSharePunctuation(string candidate)
    {
        var end = candidate.Length;
        while (end > 0)
        {
            var ch = candidate[end - 1];
            if (ch is '。' or '，' or '！' or '？' or '；' or '：'
                or '）' or '】' or '》' or '」' or '』' or '”' or '’'
                or ',' or '.' or ';' or '!' or '?' or '\'' or '"')
            {
                end--;
                continue;
            }

            if (ch == ')' && CountChar(candidate, '(', end) < CountChar(candidate, ')', end))
            {
                end--;
                continue;
            }

            if (ch == ']' && CountChar(candidate, '[', end) < CountChar(candidate, ']', end))
            {
                end--;
                continue;
            }

            break;
        }

        return candidate[..end];
    }

    private static int CountChar(string text, char target, int length)
    {
        var count = 0;
        for (var i = 0; i < length; i++)
        {
            if (text[i] == target) count++;
        }
        return count;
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
