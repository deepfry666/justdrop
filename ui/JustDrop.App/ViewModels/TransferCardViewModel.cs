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
/// ViewModel for the 4-stage ephemeral screen-edge <c>TransferCardWindow</c>:
/// Stage 1 Incoming Offer (with real byte size &amp; optional Base64 photo preview),
/// Stage 2 Active Progress (waiting-for-accept state, filename, percentage, speed/ETA, always-visible Cancel),
/// Stage 3 Completed Toast (strictly separating Incoming vs Outgoing actions, actual save folder, multi-URL open),
/// and Stage 4 Failed Notice (with explicit Close button).
/// </summary>
public sealed partial class TransferCardViewModel : ObservableObject, IDisposable
{
    private const int MaxMultiUrlsToOpen = 10;

    private readonly AppStateStore _store;
    private readonly WindowLifecycleService _windows;
    private bool _disposed;

    [ObservableProperty]
    private ActiveTransferState? _transfer;

    [ObservableProperty]
    private bool _copiedBadgeVisible;

    public LocalizationService Loc => _store.Localization;

    public bool IsIncomingOffer => Transfer?.Stage == TransferCardStage.IncomingOffer;
    public bool IsInProgress => Transfer?.Stage == TransferCardStage.InProgress;
    public bool IsCompleted => Transfer?.Stage == TransferCardStage.Completed;
    public bool IsFailed => Transfer?.Stage == TransferCardStage.Failed;

    public bool IsUrlTransfer => Transfer?.IsUrlTransfer == true;
    public bool IsIncoming => Transfer?.Direction == TransferDirection.Incoming;
    public bool IsOutgoing => Transfer?.Direction == TransferDirection.Outgoing;

    // Strictly show received-content actions ONLY for Incoming transfers!
    public bool ShowUrlActions => IsCompleted && IsUrlTransfer && IsIncoming;
    public bool ShowFileActions => IsCompleted && !IsUrlTransfer && IsIncoming;
    public bool ShowOutgoingCompletedClose => IsCompleted && IsOutgoing;

    public bool ShowCopyImageButton =>
        ShowFileActions && _store.Settings.AutoCopyImageToClipboard && Transfer?.FirstImagePath is not null;

    public bool IsProgressIndeterminate =>
        Transfer is { Stage: TransferCardStage.InProgress } t && (t.IsAwaitingTransferStart || t.TotalBytes == 0);

    public string CompletedBadgeGlyph => IsUrlTransfer ? "\uE71B" : "\uE73E";

    public string HeaderText
    {
        get
        {
            if (Transfer is null) return Loc.Get("TransferCardTitle");
            if (Transfer.IsUrlTransfer && Transfer.Direction == TransferDirection.Incoming)
                return Loc.Format("TransferUrlFromDeviceFmt", Transfer.PeerName);
            if (Transfer.Stage == TransferCardStage.Completed && Transfer.Direction == TransferDirection.Outgoing)
                return Loc.Format("TransferSentToDeviceFmt", Transfer.PeerName);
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
            if (Transfer.IsUrlTransfer)
            {
                var firstUrl = Transfer.PrimaryUrl ?? string.Empty;
                return Transfer.Urls.Count <= 1
                    ? firstUrl
                    : Loc.Format("TransferUrlSummaryMultiFmt", firstUrl, Transfer.Urls.Count);
            }

            var first = Transfer.FileNames.FirstOrDefault() ?? Loc.Get("TransferGenericItemName");
            if (Transfer.TotalBytes > 0)
            {
                var sizeText = LocalizationService.FormatBytes(Transfer.TotalBytes);
                return Transfer.FileNames.Count <= 1
                    ? Loc.Format("TransferFileSummarySingleFmt", first, sizeText)
                    : Loc.Format("TransferFileSummaryMultiFmt", first, Transfer.FileNames.Count, sizeText);
            }

            return Transfer.FileNames.Count <= 1
                ? first
                : Loc.Format("TransferFileSummaryNoSizeMultiFmt", first, Transfer.FileNames.Count);
        }
    }

    public double ProgressPercent => Transfer?.ProgressPercent ?? 0.0;

    public string ProgressStatusLine
    {
        get
        {
            if (Transfer is null) return string.Empty;
            if (Transfer.IsAwaitingTransferStart)
            {
                return Transfer.Direction == TransferDirection.Outgoing
                    ? Loc.Get("TransferWaitingAccept")
                    : Loc.Get("TransferConnecting");
            }

            var pct = (int)Math.Round(Transfer.ProgressPercent);
            var rate = LocalizationService.FormatTransferRate(Transfer.BytesPerSecond);
            if (Transfer.EstimatedRemaining.HasValue && Transfer.TotalBytes > Transfer.BytesTransferred)
            {
                var eta = Loc.FormatEta(Transfer.EstimatedRemaining);
                return $"{pct}% · {rate} · {eta}";
            }
            return $"{pct}% · {rate}";
        }
    }

    public string CompletedSavedText
    {
        get
        {
            if (Transfer is null)
                return Loc.Format("TransferCompletedSavedFmt", _store.Settings.SaveDirectory);
            if (Transfer.Direction == TransferDirection.Outgoing)
            {
                return Transfer.IsUrlTransfer
                    ? Loc.Get("TransferSentCompleted")
                    : $"{Loc.Get("TransferSentCompleted")} · {FileSummaryText}";
            }
            if (Transfer.IsUrlTransfer)
                return FileSummaryText;

            // Show the actual directory where files landed rather than assuming Settings.SaveDirectory
            var actualDir = Path.GetDirectoryName(Transfer.CommittedPaths.FirstOrDefault());
            var displayDir = !string.IsNullOrWhiteSpace(actualDir) ? actualDir : _store.Settings.SaveDirectory;
            return Loc.Format("TransferCompletedSavedFmt", displayDir);
        }
    }

    public string FailureMessageText =>
        string.IsNullOrWhiteSpace(Transfer?.FailureReason)
            ? Loc.Get("TransferFailedTitle")
            : Transfer!.FailureReason!;

    public string DeviceGlyphKey => (Transfer?.DeviceKind ?? AppleDeviceKind.IPhone) switch
    {
        AppleDeviceKind.IPad => "DeviceGlyphIPadPathData",
        AppleDeviceKind.Mac => "DeviceGlyphMacPathData",
        _ => "DeviceGlyphIPhonePathData",
    };

    public string AcceptLabel => Loc.Get("TransferBtnAccept");
    public string DeclineLabel => Loc.Get("TransferBtnDecline");
    public string CancelLabel => Loc.Get("TransferBtnCancel");
    public string CloseLabel => Loc.Get("RadarBtnCancel");
    public string OpenFolderLabel => Loc.Get("TransferBtnOpenFolder");
    public string CopyImageLabel => CopiedBadgeVisible ? Loc.Get("TransferCopiedToast") : Loc.Get("TransferBtnCopyImage");
    public string OpenBrowserLabel => Transfer is { Urls.Count: > 1 }
        ? Loc.Format("TransferBtnOpenAllBrowserFmt", Transfer.Urls.Count)
        : Loc.Get("TransferBtnOpenBrowser");
    public string CopyLinkLabel => CopiedBadgeVisible ? Loc.Get("TransferCopiedToast") : Loc.Get("TransferBtnCopyLink");

    public TransferCardViewModel(AppStateStore store, WindowLifecycleService windows)
    {
        _store = store;
        _windows = windows;
        _store.Localization.LanguageChanged += OnLanguageChanged;
    }

    public void Bind(ActiveTransferState state)
    {
        Transfer = state;
        CopiedBadgeVisible = false;
        OnPropertyChanged(string.Empty);
    }

    private void OnLanguageChanged(object? sender, string locale)
    {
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
        var targetId = Transfer.TransferId;
        await _store.DeclineTransferAsync(targetId);
        if (_store.ActiveTransfer is null || _store.ActiveTransfer.TransferId == targetId)
        {
            _windows.CloseTransferCard();
        }
    }

    [RelayCommand]
    private async Task CancelAsync()
    {
        if (Transfer is null) return;
        var targetId = Transfer.TransferId;
        await _store.CancelTransferAsync(targetId);
        if (_store.ActiveTransfer is null || _store.ActiveTransfer.TransferId == targetId)
        {
            _windows.CloseTransferCard();
        }
    }

    [RelayCommand]
    private void CloseCard()
    {
        _windows.CloseTransferCard();
    }

    [RelayCommand]
    private void OpenFolder()
    {
        _store.OpenDownloadsFolder(Transfer?.CommittedPaths.FirstOrDefault());
        _windows.CloseTransferCard();
    }

    [RelayCommand]
    private void OpenInBrowser()
    {
        if (Transfer is null || Transfer.Urls.Count == 0)
            return;

        var openedAny = false;
        foreach (var url in Transfer.Urls.Take(MaxMultiUrlsToOpen))
        {
            if (_store.OpenValidatedUrl(url))
                openedAny = true;
        }

        if (openedAny)
        {
            _windows.CloseTransferCard();
        }
    }

    [RelayCommand]
    private void CopyLink()
    {
        if (Transfer is null || Transfer.Urls.Count == 0)
            return;

        try
        {
            var text = string.Join(Environment.NewLine, Transfer.Urls);
            var dataPackage = new DataPackage();
            dataPackage.SetText(text);
            Clipboard.SetContent(dataPackage);
            Clipboard.Flush();

            CopiedBadgeVisible = true;
            OnPropertyChanged(nameof(CopyLinkLabel));
        }
        catch
        {
            // Ignore clipboard contention errors
        }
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

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _store.Localization.LanguageChanged -= OnLanguageChanged;
    }
}
