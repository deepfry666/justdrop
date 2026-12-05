// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using JustDrop.App.Models;
using JustDrop.App.Services;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using Windows.Storage.Streams;

namespace JustDrop.App.ViewModels;

/// <summary>
/// ViewModel for the 3-stage ephemeral screen-edge <c>TransferCardWindow</c>:
/// Stage 1 Incoming Offer, Stage 2 Active Progress Capsule (tabular numerals + hover Cancel),
/// and Stage 3 Completed Toast (Open Folder / Copy Image to Clipboard + 4s auto-fade).
/// </summary>
public sealed partial class TransferCardViewModel : ObservableObject
{
    private readonly AppStateStore _store;
    private readonly WindowLifecycleService _windows;

    [ObservableProperty]
    private ActiveTransferState? _transfer;

    [ObservableProperty]
    private bool _copiedBadgeVisible;

    public LocalizationService Loc => _store.Localization;

    public bool IsIncomingOffer => Transfer?.Stage == TransferCardStage.IncomingOffer;
    public bool IsInProgress => Transfer?.Stage == TransferCardStage.InProgress;
    public bool IsCompleted => Transfer?.Stage == TransferCardStage.Completed;
    public bool IsFailed => Transfer?.Stage == TransferCardStage.Failed;

    public bool ShowCopyImageButton =>
        IsCompleted && _store.Settings.AutoCopyImageToClipboard && Transfer?.FirstImagePath is not null;

    public string HeaderText
    {
        get
        {
            if (Transfer is null) return Loc.Get("TransferCardTitle");
            return Transfer.Direction == TransferDirection.Incoming
                ? Loc.Format("TransferFromDeviceFmt", Transfer.PeerName)
                : Loc.Format("TransferToDeviceFmt", Transfer.PeerName);
        }
    }

    public string FileSummaryText
    {
        get
        {
            if (Transfer is null) return string.Empty;
            var first = Transfer.FileNames.FirstOrDefault() ?? "AirDrop";
            var sizeText = LocalizationService.FormatBytes(Transfer.TotalBytes);
            return Transfer.FileNames.Count <= 1
                ? Loc.Format("TransferFileSummarySingleFmt", first, sizeText)
                : Loc.Format("TransferFileSummaryMultiFmt", first, Transfer.FileNames.Count, sizeText);
        }
    }

    public double ProgressPercent => Transfer?.ProgressPercent ?? 0.0;
    public string RateText => LocalizationService.FormatTransferRate(Transfer?.BytesPerSecond ?? 0.0);
    public string EtaText => Loc.FormatEta(Transfer?.EstimatedRemaining);

    public string CompletedSavedText =>
        Loc.Format("TransferCompletedSavedFmt", _store.Settings.SaveDirectory);

    public string FailureMessageText =>
        Transfer?.FailureReason ?? Loc.Get("TransferFailedTitle");

    public string DeviceGlyphKey => (Transfer?.DeviceKind ?? AppleDeviceKind.IPhone) switch
    {
        AppleDeviceKind.IPad => "DeviceGlyphIPadPathData",
        AppleDeviceKind.Mac => "DeviceGlyphMacPathData",
        _ => "DeviceGlyphIPhonePathData",
    };

    public string AcceptLabel => Loc.Get("TransferBtnAccept");
    public string DeclineLabel => Loc.Get("TransferBtnDecline");
    public string CancelLabel => Loc.Get("TransferBtnCancel");
    public string OpenFolderLabel => Loc.Get("TransferBtnOpenFolder");
    public string CopyImageLabel => CopiedBadgeVisible ? Loc.Get("TransferCopiedToast") : Loc.Get("TransferBtnCopyImage");

    public TransferCardViewModel(AppStateStore store, WindowLifecycleService windows)
    {
        _store = store;
        _windows = windows;
    }

    public void Bind(ActiveTransferState state)
    {
        Transfer = state;
        CopiedBadgeVisible = false;
        OnPropertyChanged(string.Empty);
    }

    [RelayCommand]
    private async Task AcceptAsync()
    {
        if (Transfer is null) return;
        await _store.AcceptTransferAsync(Transfer.TransferId);
    }

    [RelayCommand]
    private async Task DeclineAsync()
    {
        if (Transfer is null) return;
        await _store.DeclineTransferAsync(Transfer.TransferId);
        _windows.CloseTransferCard();
    }

    [RelayCommand]
    private async Task CancelAsync()
    {
        if (Transfer is null) return;
        await _store.CancelTransferAsync(Transfer.TransferId);
        _windows.CloseTransferCard();
    }

    [RelayCommand]
    private void OpenFolder()
    {
        _store.OpenDownloadsFolder(Transfer?.CommittedPaths.FirstOrDefault());
        _windows.CloseTransferCard();
    }

    [RelayCommand]
    private async Task CopyImageAsync()
    {
        var imagePath = Transfer?.FirstImagePath;
        if (string.IsNullOrWhiteSpace(imagePath) || !File.Exists(imagePath))
            return;

        try
        {
            var file = await StorageFile.GetFileFromPathAsync(imagePath);
            var dataPackage = new DataPackage();
            dataPackage.SetBitmap(RandomAccessStreamReference.CreateFromFile(file));
            dataPackage.SetStorageItems(new[] { file });
            Clipboard.SetContent(dataPackage);
            Clipboard.Flush();

            CopiedBadgeVisible = true;
            OnPropertyChanged(nameof(CopyImageLabel));
        }
        catch
        {
            // Ignore clipboard contention errors
        }
    }
}
