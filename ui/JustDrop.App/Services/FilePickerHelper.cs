// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace JustDrop.App.Services;

/// <summary>
/// Extracted drag-and-drop payload supporting files/folders and web links.
/// </summary>
public readonly record struct DroppedPayload(List<string>? FilePaths, string? Url)
{
    public bool HasFiles => FilePaths is { Count: > 0 };
    public bool HasUrl => !string.IsNullOrWhiteSpace(Url);
}

/// <summary>
/// Shared drag-and-drop, WinUI 3 <see cref="FileOpenPicker"/> / <see cref="FolderPicker"/>,
/// directory size calculation, and clipboard URL helpers used across <c>OverviewPage</c>,
/// <c>QuickFlyoutWindow</c>, <c>SendRadarWindow</c>, and <c>SettingsPage</c>.
/// </summary>
public static class FilePickerHelper
{
    private const int MaxPemFileBytes = 256 * 1024;
    private const int MaxDirectoryWalkEntries = 20_000;

    /// <summary>
    /// Returns <c>true</c> when the drag package contains local storage items, a web link,
    /// or text that may carry an HTTP(S) URL.
    /// </summary>
    public static bool CanAcceptDragData(DataPackageView dataView)
    {
        try
        {
            return dataView.Contains(StandardDataFormats.StorageItems)
                || dataView.Contains(StandardDataFormats.WebLink)
                || dataView.Contains(StandardDataFormats.Text);
        }
        catch
        {
            return false;
        }
    }

    public static void HandleFileDragOver(DragEventArgs e)
    {
        try
        {
            e.AcceptedOperation = CanAcceptDragData(e.DataView)
                ? DataPackageOperation.Copy
                : DataPackageOperation.None;
        }
        catch
        {
            e.AcceptedOperation = DataPackageOperation.None;
        }
    }

    public static async Task<List<string>?> ExtractDroppedPathsAsync(DragEventArgs e)
    {
        try
        {
            if (!e.DataView.Contains(StandardDataFormats.StorageItems))
                return null;

            var items = await e.DataView.GetStorageItemsAsync();
            if (items is null || items.Count == 0)
                return null;

            var paths = new List<string>(items.Count);
            foreach (var item in items)
            {
                var path = item?.Path;
                if (string.IsNullOrWhiteSpace(path))
                    continue;
                if (File.Exists(path) || Directory.Exists(path))
                    paths.Add(path);
            }
            return paths.Count > 0 ? paths : null;
        }
        catch
        {
            // Ignore virtual Shell/archive drop items or WinRT DataView exceptions
            return null;
        }
    }

    /// <summary>
    /// Extracts either dropped local file/folder paths or a validated web URL from
    /// <see cref="StandardDataFormats.StorageItems"/>, <see cref="StandardDataFormats.WebLink"/>,
    /// or <see cref="StandardDataFormats.Text"/>.
    /// </summary>
    public static async Task<DroppedPayload> ExtractDroppedPayloadAsync(DragEventArgs e)
    {
        try
        {
            if (e.DataView.Contains(StandardDataFormats.StorageItems))
            {
                var paths = await ExtractDroppedPathsAsync(e);
                if (paths is { Count: > 0 })
                    return new DroppedPayload(paths, null);
            }
        }
        catch
        {
            // Ignore malformed StorageItems drag payload
        }

        try
        {
            if (e.DataView.Contains(StandardDataFormats.WebLink))
            {
                var webUri = await e.DataView.GetWebLinkAsync();
                if (SafeUrlHelper.TryValidateHttpUrl(webUri?.AbsoluteUri, out var validated) && validated is not null)
                    return new DroppedPayload(null, validated.AbsoluteUri);
            }
        }
        catch
        {
            // Fall through to text format
        }

        try
        {
            if (e.DataView.Contains(StandardDataFormats.Text))
            {
                var text = await e.DataView.GetTextAsync();
                if (SafeUrlHelper.TryExtractHttpUrl(text, out var extracted) && extracted is not null)
                    return new DroppedPayload(null, extracted.AbsoluteUri);
            }
        }
        catch
        {
            // Ignore malformed text payload
        }

        return default;
    }

    public static async Task<List<string>?> PickMultipleFilesAsync(nint ownerHwnd)
    {
        if (ownerHwnd == 0)
            return null;

        try
        {
            var picker = new FileOpenPicker();
            picker.FileTypeFilter.Add("*");
            InitializeWithWindow.Initialize(picker, ownerHwnd);

            var files = await picker.PickMultipleFilesAsync();
            if (files is null || files.Count == 0)
                return null;

            var paths = new List<string>(files.Count);
            foreach (var file in files)
            {
                if (!string.IsNullOrWhiteSpace(file?.Path))
                    paths.Add(file.Path);
            }
            return paths.Count > 0 ? paths : null;
        }
        catch
        {
            // WinRT file pickers can throw COMException (e.g., when elevated or owner window closed)
            return null;
        }
    }

    public static async Task<string?> PickSingleFolderAsync(nint ownerHwnd)
    {
        if (ownerHwnd == 0)
            return null;

        try
        {
            var picker = new FolderPicker();
            picker.FileTypeFilter.Add("*");
            InitializeWithWindow.Initialize(picker, ownerHwnd);

            var folder = await picker.PickSingleFolderAsync();
            return folder is not null && !string.IsNullOrWhiteSpace(folder.Path)
                ? folder.Path
                : null;
        }
        catch
        {
            return null;
        }
    }

    public static async Task<string?> PickPemFileTextAsync(nint ownerHwnd)
    {
        if (ownerHwnd == 0)
            return null;

        try
        {
            var picker = new FileOpenPicker();
            picker.FileTypeFilter.Add(".pem");
            picker.FileTypeFilter.Add(".crt");
            picker.FileTypeFilter.Add(".cer");
            picker.FileTypeFilter.Add(".key");
            picker.FileTypeFilter.Add(".txt");
            InitializeWithWindow.Initialize(picker, ownerHwnd);

            var file = await picker.PickSingleFileAsync();
            if (file is null || string.IsNullOrWhiteSpace(file.Path))
                return null;

            var info = new FileInfo(file.Path);
            if (!info.Exists || info.Length == 0 || info.Length > MaxPemFileBytes)
                return null;

            return await File.ReadAllTextAsync(file.Path);
        }
        catch
        {
            return null;
        }
    }

    public static async Task<string?> TryReadClipboardUrlAsync()
    {
        try
        {
            var content = Clipboard.GetContent();
            if (content.Contains(StandardDataFormats.WebLink))
            {
                var webUri = await content.GetWebLinkAsync();
                if (SafeUrlHelper.TryValidateHttpUrl(webUri?.AbsoluteUri, out var validated) && validated is not null)
                    return validated.AbsoluteUri;
            }

            if (content.Contains(StandardDataFormats.Text))
            {
                var text = await content.GetTextAsync();
                if (SafeUrlHelper.TryExtractHttpUrl(text, out var extracted) && extracted is not null)
                    return extracted.AbsoluteUri;
            }
        }
        catch
        {
            // Clipboard unavailable or locked by another application
        }

        return null;
    }

    /// <summary>
    /// Computes the combined byte size across files and directories (bounded to avoid UI stalls
    /// on huge trees), skipping reparse-point loops safely.
    /// </summary>
    public static Task<(ulong TotalBytes, int FileCount, int FolderCount, bool Truncated)> CalculatePathsStatsAsync(
        IReadOnlyList<string> paths,
        CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            ulong totalBytes = 0;
            var fileCount = 0;
            var folderCount = 0;
            var visitedEntries = 0;
            var truncated = false;

            var dirStack = new Stack<string>();
            foreach (var path in paths)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    if (Directory.Exists(path))
                    {
                        folderCount++;
                        dirStack.Push(path);
                    }
                    else if (File.Exists(path))
                    {
                        fileCount++;
                        totalBytes += (ulong)Math.Max(0L, new FileInfo(path).Length);
                    }
                }
                catch
                {
                    // Skip transient or inaccessible entry
                }
            }

            while (dirStack.Count > 0)
            {
                ct.ThrowIfCancellationRequested();
                var dir = dirStack.Pop();
                try
                {
                    var dirInfo = new DirectoryInfo(dir);
                    foreach (var entry in dirInfo.EnumerateFileSystemInfos())
                    {
                        ct.ThrowIfCancellationRequested();
                        visitedEntries++;
                        if (visitedEntries > MaxDirectoryWalkEntries)
                        {
                            truncated = true;
                            return (totalBytes, fileCount, folderCount, truncated);
                        }

                        if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
                            continue;

                        if (entry is FileInfo fi)
                        {
                            fileCount++;
                            totalBytes += (ulong)Math.Max(0L, fi.Length);
                        }
                        else if (entry is DirectoryInfo subDir)
                        {
                            dirStack.Push(subDir.FullName);
                        }
                    }
                }
                catch
                {
                    // Ignore inaccessible subdirectories
                }
            }

            return (totalBytes, fileCount, folderCount, truncated);
        }, ct);
    }
}
