// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace JustDrop.App.Services;

/// <summary>
/// Shared drag-and-drop, WinUI 3 <see cref="FileOpenPicker"/> / <see cref="FolderPicker"/>,
/// and clipboard URL helpers used across <c>OverviewPage</c>, <c>QuickFlyoutWindow</c>,
/// <c>SendRadarWindow</c>, and <c>SettingsPage</c>.
/// </summary>
public static class FilePickerHelper
{
    private const int MaxPemFileBytes = 256 * 1024;

    public static void HandleFileDragOver(DragEventArgs e)
    {
        try
        {
            e.AcceptedOperation = e.DataView.Contains(StandardDataFormats.StorageItems)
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
                if (SafeUrlHelper.TryValidateHttpUrl(text, out var validated) && validated is not null)
                    return validated.AbsoluteUri;
            }
        }
        catch
        {
            // Clipboard unavailable or locked by another application
        }

        return null;
    }
}
