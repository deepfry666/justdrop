// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Buffers;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace JustDrop.App.Services;

/// <summary>
/// Deserialized representation of <c>update-manifest.json</c> published by GitHub Releases CI
/// (schema v1, mirroring <c>crates/justdrop-service/src/updater.rs</c>).
/// </summary>
public sealed class UpdateManifestDto
{
    [JsonPropertyName("schema_version")]
    public int SchemaVersion { get; set; }

    [JsonPropertyName("version")]
    public string Version { get; set; } = string.Empty;

    [JsonPropertyName("channel")]
    public string Channel { get; set; } = "preview";

    [JsonPropertyName("published_at_utc")]
    public string PublishedAtUtc { get; set; } = string.Empty;

    [JsonPropertyName("download_url")]
    public string DownloadUrl { get; set; } = string.Empty;

    [JsonPropertyName("sha256")]
    public string Sha256 { get; set; } = string.Empty;

    [JsonPropertyName("size_bytes")]
    public long SizeBytes { get; set; }

    [JsonPropertyName("min_windows_build")]
    public int MinWindowsBuild { get; set; } = 19041;

    [JsonPropertyName("release_notes_en")]
    public string ReleaseNotesEn { get; set; } = string.Empty;

    [JsonPropertyName("release_notes_zh")]
    public string ReleaseNotesZh { get; set; } = string.Empty;

    [JsonPropertyName("mandatory")]
    public bool Mandatory { get; set; }
}

public sealed class UpdateCheckOutcome
{
    public bool IsUpdateAvailable { get; init; }
    public string CurrentVersion { get; init; } = string.Empty;
    public string LatestVersion { get; init; } = string.Empty;
    public UpdateManifestDto? Manifest { get; init; }
    public string? ReleasePageUrl { get; init; }
    public bool IsDomesticMirror { get; init; }
}

public readonly record struct UpdateDownloadProgress(long BytesReceived, long TotalBytes)
{
    public double Percent => TotalBytes > 0
        ? Math.Clamp((double)BytesReceived / TotalBytes * 100.0, 0.0, 100.0)
        : 0.0;
}

/// <summary>
/// Strict SemVer 2.0 version parser and comparer matching <c>crates/justdrop-service/src/updater.rs</c>.
/// </summary>
public sealed class SemVerVersion : IComparable<SemVerVersion>, IEquatable<SemVerVersion>
{
    private readonly string[] _prerelease;

    public ulong Major { get; }
    public ulong Minor { get; }
    public ulong Patch { get; }
    public bool IsPrerelease => _prerelease.Length > 0;

    private SemVerVersion(ulong major, ulong minor, ulong patch, string[] prerelease)
    {
        Major = major;
        Minor = minor;
        Patch = patch;
        _prerelease = prerelease;
    }

    public static bool TryParse(string? input, out SemVerVersion? parsed)
    {
        parsed = null;
        if (string.IsNullOrWhiteSpace(input))
            return false;

        var s = input.Trim();
        if (s.StartsWith('v') || s.StartsWith('V'))
            s = s[1..];

        var plusIdx = s.IndexOf('+');
        if (plusIdx >= 0)
            s = s[..plusIdx];

        string core;
        string? pre = null;
        var dashIdx = s.IndexOf('-');
        if (dashIdx >= 0)
        {
            core = s[..dashIdx];
            pre = s[(dashIdx + 1)..];
            if (string.IsNullOrEmpty(pre))
                return false;
        }
        else
        {
            core = s;
        }

        var parts = core.Split('.');
        if (parts.Length != 3
            || !ulong.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var major)
            || !ulong.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var minor)
            || !ulong.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var patch))
        {
            return false;
        }

        var preParts = Array.Empty<string>();
        if (pre is not null)
        {
            preParts = pre.Split('.');
            foreach (var ident in preParts)
            {
                if (string.IsNullOrEmpty(ident))
                    return false;
                foreach (var ch in ident)
                {
                    if (!char.IsAsciiLetterOrDigit(ch) && ch != '-')
                        return false;
                }
            }
        }

        parsed = new SemVerVersion(major, minor, patch, preParts);
        return true;
    }

    public int CompareTo(SemVerVersion? other)
    {
        if (other is null) return 1;
        var cmp = Major.CompareTo(other.Major);
        if (cmp != 0) return cmp;
        cmp = Minor.CompareTo(other.Minor);
        if (cmp != 0) return cmp;
        cmp = Patch.CompareTo(other.Patch);
        if (cmp != 0) return cmp;

        // Per SemVer 2.0 §11.3: normal release > prerelease.
        if (!IsPrerelease && !other.IsPrerelease) return 0;
        if (!IsPrerelease && other.IsPrerelease) return 1;
        if (IsPrerelease && !other.IsPrerelease) return -1;

        var len = Math.Min(_prerelease.Length, other._prerelease.Length);
        for (var i = 0; i < len; i++)
        {
            var a = _prerelease[i];
            var b = other._prerelease[i];
            var aNum = ulong.TryParse(a, NumberStyles.None, CultureInfo.InvariantCulture, out var av);
            var bNum = ulong.TryParse(b, NumberStyles.None, CultureInfo.InvariantCulture, out var bv);

            if (aNum && bNum)
            {
                cmp = av.CompareTo(bv);
            }
            else if (aNum)
            {
                // Per SemVer 2.0 §11.4.3: numeric identifiers always have lower precedence than non-numeric.
                cmp = -1;
            }
            else if (bNum)
            {
                cmp = 1;
            }
            else
            {
                cmp = string.CompareOrdinal(a, b);
            }

            if (cmp != 0) return cmp;
        }

        return _prerelease.Length.CompareTo(other._prerelease.Length);
    }

    public bool Equals(SemVerVersion? other) => other is not null && CompareTo(other) == 0;
    public override bool Equals(object? obj) => obj is SemVerVersion other && Equals(other);
    public override int GetHashCode() => HashCode.Combine(Major, Minor, Patch, string.Join('.', _prerelease));

    public override string ToString() =>
        IsPrerelease ? $"{Major}.{Minor}.{Patch}-{string.Join('.', _prerelease)}" : $"{Major}.{Minor}.{Patch}";
}

/// <summary>
/// Built-in GitHub Releases auto-updater: queries public releases, validates <c>update-manifest.json</c>,
/// streams the Inno Setup installer with live progress, strictly verifies size and SHA-256 digest,
/// and launches a clean in-place upgrade.
/// </summary>
public sealed class UpdateService
{
    private const string RepoOwner = "deepfry666";
    private const string RepoName = "justdrop";
    private const string MirrorManifestUrl = "https://download.imfourj.cn/justdrop/latest.json";
    private const string AllowedMirrorDownloadPrefix = "https://download.imfourj.cn/justdrop/releases/";
    private const string ReleasesApiUrl = $"https://api.github.com/repos/{RepoOwner}/{RepoName}/releases?per_page=15";
    private const string AllowedGitHubDownloadPrefix = $"https://github.com/{RepoOwner}/{RepoName}/releases/download/";
    private const int ErrorCancelledWin32 = 1223;

    private static readonly HttpClient SharedHttp = CreateHttpClient();

    public static string CurrentAppVersion { get; } = ResolveCurrentAppVersion();

    public static bool IsCurrentBuildPrerelease =>
        SemVerVersion.TryParse(CurrentAppVersion, out var v) && v is not null && v.IsPrerelease;

    private static HttpClient CreateHttpClient()
    {
        var client = new HttpClient
        {
            Timeout = TimeSpan.FromMinutes(10),
        };
        client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("JustDrop", "1.0"));
        client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        return client;
    }

    private static string ResolveCurrentAppVersion()
    {
        var attr = typeof(UpdateService).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(attr))
        {
            var trimmed = attr.Trim();
            var plusIdx = trimmed.IndexOf('+');
            if (plusIdx >= 0)
                trimmed = trimmed[..plusIdx];
            if (SemVerVersion.TryParse(trimmed, out var parsed) && parsed is not null)
                return parsed.ToString();
        }

        var ver = typeof(UpdateService).Assembly.GetName().Version;
        if (ver is not null)
            return $"{ver.Major}.{ver.Minor}.{Math.Max(0, ver.Build)}";

        return "0.1.0-alpha.1";
    }

    public async Task<UpdateCheckOutcome> CheckForUpdatesAsync(
        bool? includePrereleases = null,
        CancellationToken ct = default)
    {
        var allowPre = includePrereleases ?? IsCurrentBuildPrerelease;
        if (!SemVerVersion.TryParse(CurrentAppVersion, out var currentVer) || currentVer is null)
        {
            SemVerVersion.TryParse("0.1.0-alpha.1", out currentVer);
        }

        // 1. Prefer domestic accelerator mirror (download.imfourj.cn) for fast, reliable access in China.
        try
        {
            var mirrorOutcome = await TryCheckMirrorAsync(currentVer, allowPre, ct).ConfigureAwait(false);
            if (mirrorOutcome is not null)
                return mirrorOutcome;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Mirror unreachable or temporarily unavailable; seamlessly fall back to GitHub Releases API.
        }

        // 2. Fallback to public GitHub Releases API.
        return await CheckGitHubReleasesAsync(currentVer, allowPre, ct).ConfigureAwait(false);
    }

    private static async Task<UpdateCheckOutcome?> TryCheckMirrorAsync(
        SemVerVersion? currentVer,
        bool allowPre,
        CancellationToken ct)
    {
        using var reqCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        reqCts.CancelAfter(TimeSpan.FromSeconds(10));

        using var resp = await SharedHttp.GetAsync(MirrorManifestUrl, reqCts.Token).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
            return null;

        await using var stream = await resp.Content.ReadAsStreamAsync(reqCts.Token).ConfigureAwait(false);
        var manifest = await JsonSerializer.DeserializeAsync<UpdateManifestDto>(stream, cancellationToken: reqCts.Token)
            .ConfigureAwait(false);
        if (manifest is null)
            return null;

        var manifestVer = ValidateManifest(manifest);
        if (!allowPre && (manifestVer.IsPrerelease || !string.Equals(manifest.Channel, "stable", StringComparison.OrdinalIgnoreCase)))
        {
            // Mirror latest.json currently advertises a prerelease/non-stable build; return null
            // so CheckForUpdatesAsync falls back to GitHub Releases API to find the latest stable release.
            return null;
        }

        var isNewer = currentVer is not null && manifestVer.CompareTo(currentVer) > 0;
        return new UpdateCheckOutcome
        {
            IsUpdateAvailable = isNewer,
            CurrentVersion = CurrentAppVersion,
            LatestVersion = manifestVer.ToString(),
            Manifest = isNewer ? manifest : null,
            ReleasePageUrl = $"https://github.com/{RepoOwner}/{RepoName}/releases/tag/v{manifestVer}",
            IsDomesticMirror = IsMirrorUrl(manifest.DownloadUrl),
        };
    }

    private static async Task<UpdateCheckOutcome> CheckGitHubReleasesAsync(
        SemVerVersion? currentVer,
        bool allowPre,
        CancellationToken ct)
    {
        using var reqCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        reqCts.CancelAfter(TimeSpan.FromSeconds(20));

        using var response = await SharedHttp.GetAsync(ReleasesApiUrl, reqCts.Token).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();

        await using var stream = await response.Content.ReadAsStreamAsync(reqCts.Token).ConfigureAwait(false);
        var releases = await JsonSerializer.DeserializeAsync<List<GitHubReleaseDto>>(stream, cancellationToken: reqCts.Token)
            .ConfigureAwait(false) ?? new List<GitHubReleaseDto>();

        GitHubReleaseDto? bestRelease = null;
        SemVerVersion? bestVer = null;
        string? bestManifestUrl = null;

        foreach (var rel in releases)
        {
            if (rel.Draft) continue;
            if (!allowPre && rel.Prerelease) continue;
            if (!SemVerVersion.TryParse(rel.TagName, out var tagVer) || tagVer is null) continue;
            if (!allowPre && tagVer.IsPrerelease) continue;

            var manifestAsset = rel.Assets.Find(a =>
                string.Equals(a.Name, "update-manifest.json", StringComparison.OrdinalIgnoreCase)
                && IsAllowedReleaseDownloadUrl(a.BrowserDownloadUrl));
            if (manifestAsset is null) continue;

            if (bestVer is null || tagVer.CompareTo(bestVer) > 0)
            {
                bestVer = tagVer;
                bestRelease = rel;
                bestManifestUrl = manifestAsset.BrowserDownloadUrl;
            }
        }

        if (bestRelease is null || bestVer is null || string.IsNullOrWhiteSpace(bestManifestUrl))
        {
            return new UpdateCheckOutcome
            {
                IsUpdateAvailable = false,
                CurrentVersion = CurrentAppVersion,
                LatestVersion = CurrentAppVersion,
            };
        }

        using var manifestResp = await SharedHttp.GetAsync(bestManifestUrl, reqCts.Token).ConfigureAwait(false);
        manifestResp.EnsureSuccessStatusCode();
        await using var manifestStream = await manifestResp.Content.ReadAsStreamAsync(reqCts.Token).ConfigureAwait(false);
        var manifest = await JsonSerializer.DeserializeAsync<UpdateManifestDto>(manifestStream, cancellationToken: reqCts.Token)
            .ConfigureAwait(false);

        if (manifest is null)
            throw new InvalidDataException("Empty update-manifest.json payload.");

        var manifestVer = ValidateManifest(manifest);
        if (!allowPre && (manifestVer.IsPrerelease || !string.Equals(manifest.Channel, "stable", StringComparison.OrdinalIgnoreCase)))
        {
            return new UpdateCheckOutcome
            {
                IsUpdateAvailable = false,
                CurrentVersion = CurrentAppVersion,
                LatestVersion = CurrentAppVersion,
            };
        }

        var isNewer = currentVer is not null && manifestVer.CompareTo(currentVer) > 0;
        return new UpdateCheckOutcome
        {
            IsUpdateAvailable = isNewer,
            CurrentVersion = CurrentAppVersion,
            LatestVersion = manifestVer.ToString(),
            Manifest = isNewer ? manifest : null,
            ReleasePageUrl = bestRelease.HtmlUrl,
            IsDomesticMirror = false,
        };
    }

    public async Task<string> DownloadAndVerifyInstallerAsync(
        UpdateManifestDto manifest,
        IProgress<UpdateDownloadProgress>? progress = null,
        CancellationToken ct = default)
    {
        var parsedVer = ValidateManifest(manifest);
        var expectedHashBytes = Convert.FromHexString(manifest.Sha256);

        var updatesDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "JustDrop",
            "updates");
        Directory.CreateDirectory(updatesDir);

        var fileName = $"JustDrop-Setup-{parsedVer}-x64.exe";
        var finalPath = Path.Combine(updatesDir, fileName);
        if (File.Exists(finalPath) && await VerifyExistingFileAsync(finalPath, manifest.SizeBytes, expectedHashBytes, ct).ConfigureAwait(false))
        {
            progress?.Report(new UpdateDownloadProgress(manifest.SizeBytes, manifest.SizeBytes));
            return finalPath;
        }

        var candidates = new List<string> { manifest.DownloadUrl };
        if (IsMirrorUrl(manifest.DownloadUrl))
        {
            candidates.Add($"{AllowedGitHubDownloadPrefix}v{parsedVer}/{fileName}");
        }

        Exception? lastException = null;
        foreach (var downloadUrl in candidates)
        {
            var partPath = $"{finalPath}.part";
            TryDeleteFile(partPath);
            try
            {
                await DownloadAndVerifyToPathAsync(downloadUrl, partPath, manifest.SizeBytes, expectedHashBytes, progress, ct)
                    .ConfigureAwait(false);
                File.Move(partPath, finalPath, overwrite: true);
                return finalPath;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                TryDeleteFile(partPath);
                throw;
            }
            catch (Exception ex)
            {
                TryDeleteFile(partPath);
                lastException = ex;
            }
        }

        throw lastException ?? new IOException("Failed to download update installer.");
    }

    private static async Task DownloadAndVerifyToPathAsync(
        string downloadUrl,
        string partPath,
        long expectedSize,
        byte[] expectedHashBytes,
        IProgress<UpdateDownloadProgress>? progress,
        CancellationToken ct)
    {
        using var resp = await SharedHttp.GetAsync(downloadUrl, HttpCompletionOption.ResponseHeadersRead, ct)
            .ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();

        var totalBytes = resp.Content.Headers.ContentLength ?? expectedSize;
        long received = 0;
        long lastProgressTickMs = 0;

        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = ArrayPool<byte>.Shared.Rent(81920);
        try
        {
            await using var remote = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            await using var local = new FileStream(partPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);
            int read;
            while ((read = await remote.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false)) > 0)
            {
                await local.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                hasher.AppendData(buffer, 0, read);
                received += read;
                var nowTick = Environment.TickCount64;
                if (progress is not null && (nowTick - lastProgressTickMs >= 66 || (totalBytes > 0 && received >= totalBytes)))
                {
                    lastProgressTickMs = nowTick;
                    progress.Report(new UpdateDownloadProgress(received, totalBytes));
                }
            }
            await local.FlushAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
        progress?.Report(new UpdateDownloadProgress(received, totalBytes));

        if (expectedSize > 0 && received != expectedSize)
        {
            throw new InvalidDataException(
                $"Downloaded installer size mismatch: expected {expectedSize} bytes, got {received} bytes.");
        }

        var actualHash = hasher.GetHashAndReset();
        if (!CryptographicOperations.FixedTimeEquals(actualHash, expectedHashBytes))
        {
            throw new InvalidDataException("Downloaded installer SHA-256 verification failed.");
        }
    }

    /// <summary>
    /// Launches the SHA-256 verified Inno Setup installer in streamlined upgrade mode
    /// (<c>/SP- /SILENT /CLOSEAPPLICATIONS</c>). Returns <c>false</c> if the user cancelled UAC.
    /// </summary>
    public static bool LaunchVerifiedInstaller(string verifiedInstallerPath)
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = verifiedInstallerPath,
                Arguments = "/SP- /SILENT /CLOSEAPPLICATIONS",
                UseShellExecute = true,
            });
            return process is not null;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorCancelledWin32)
        {
            return false;
        }
    }

    private static SemVerVersion ValidateManifest(UpdateManifestDto manifest)
    {
        if (manifest.SchemaVersion != 1)
            throw new InvalidDataException($"Unsupported update manifest schema_version {manifest.SchemaVersion}.");

        if (!SemVerVersion.TryParse(manifest.Version, out var ver) || ver is null)
            throw new InvalidDataException($"Invalid semantic version '{manifest.Version}' in update manifest.");

        if (!IsAllowedReleaseDownloadUrl(manifest.DownloadUrl))
            throw new InvalidDataException("Update download URL must be a trusted HTTPS GitHub Release URL.");

        if (!IsValidSha256Hex(manifest.Sha256))
            throw new InvalidDataException("Invalid SHA-256 checksum in update manifest.");

        if (manifest.SizeBytes <= 0)
            throw new InvalidDataException("Invalid installer size in update manifest.");

        return ver;
    }

    public static bool IsMirrorUrl(string? url) =>
        !string.IsNullOrWhiteSpace(url)
        && url.StartsWith(AllowedMirrorDownloadPrefix, StringComparison.OrdinalIgnoreCase);

    private static bool IsAllowedReleaseDownloadUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
            return false;
        var matchesAllowed =
            url.StartsWith(AllowedMirrorDownloadPrefix, StringComparison.OrdinalIgnoreCase)
            || url.StartsWith(AllowedGitHubDownloadPrefix, StringComparison.OrdinalIgnoreCase);
        if (!matchesAllowed)
            return false;
        return Uri.TryCreate(url, UriKind.Absolute, out var uri)
            && uri.Scheme == Uri.UriSchemeHttps;
    }

    private static bool IsValidSha256Hex(string? hex)
    {
        if (string.IsNullOrWhiteSpace(hex) || hex.Length != 64)
            return false;
        foreach (var ch in hex)
        {
            if (!Uri.IsHexDigit(ch))
                return false;
        }
        return true;
    }

    private static async Task<bool> VerifyExistingFileAsync(
        string path,
        long expectedSize,
        byte[] expectedHash,
        CancellationToken ct)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || (expectedSize > 0 && info.Length != expectedSize))
                return false;

            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true);
            var buffer = ArrayPool<byte>.Shared.Rent(81920);
            try
            {
                int read;
                while ((read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false)) > 0)
                {
                    hasher.AppendData(buffer, 0, read);
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
            var actualHash = hasher.GetHashAndReset();
            return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
        }
        catch
        {
            return false;
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch
        {
            // Ignore cleanup fault
        }
    }

    private sealed class GitHubReleaseDto
    {
        [JsonPropertyName("tag_name")]
        public string TagName { get; set; } = string.Empty;

        [JsonPropertyName("html_url")]
        public string? HtmlUrl { get; set; }

        [JsonPropertyName("draft")]
        public bool Draft { get; set; }

        [JsonPropertyName("prerelease")]
        public bool Prerelease { get; set; }

        [JsonPropertyName("assets")]
        public List<GitHubReleaseAssetDto> Assets { get; set; } = new();
    }

    private sealed class GitHubReleaseAssetDto
    {
        [JsonPropertyName("name")]
        public string Name { get; set; } = string.Empty;

        [JsonPropertyName("browser_download_url")]
        public string BrowserDownloadUrl { get; set; } = string.Empty;
    }
}
