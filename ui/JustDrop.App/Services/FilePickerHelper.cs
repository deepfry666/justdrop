// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace JustDrop.App.Services;

/// <summary>
/// Shared drag-and-drop and WinUI 3 <see cref="FileOpenPicker"/> helpers used by both
/// <c>OverviewPage</c> and <c>QuickFlyoutWindow</c>.
/// </summary>
public static class FilePickerHelper
{
    public static void HandleFileDragOver(DragEventArgs e)
    {
        e.AcceptedOperation = e.DataView.Contains(StandardDataFormats.StorageItems)
            ? DataPackageOperation.Copy
            : DataPackageOperation.None;
    }

    public static async Task<List<string>?> ExtractDroppedPathsAsync(DragEventArgs e)
    {
        if (!e.DataView.Contains(StandardDataFormats.StorageItems))
            return null;

        var items = await e.DataView.GetStorageItemsAsync();
        var paths = new List<string>(items.Count);
        foreach (var item in items)
        {
            if (!string.IsNullOrWhiteSpace(item.Path))
                paths.Add(item.Path);
        }
        return paths;
    }

    public static async Task<List<string>?> PickMultipleFilesAsync(nint ownerHwnd)
    {
        var picker = new FileOpenPicker();
        picker.FileTypeFilter.Add("*");
        InitializeWithWindow.Initialize(picker, ownerHwnd);

        var files = await picker.PickMultipleFilesAsync();
        if (files is null || files.Count == 0)
            return null;

        var paths = new List<string>(files.Count);
        foreach (var file in files)
            paths.Add(file.Path);
        return paths;
    }
}
