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
/// Stage 1 Incoming Offer (real byte size, Base64/path photo preview, stuck-accept error surfacing),
/// Stage 2 Active Progress Capsule (indeterminate waiting state, filename, %, rate/ETA, always-visible Cancel),
/// Stage 3 Completed Toast (strictly separating Incoming vs Outgoing actions, actual save folder, multi-URL open),
/// and Stage 4 Failed Notice (scrollable error reason with explicit Close).
/// </summary>
public sealed partial class TransferCardViewModel : ObservableObject, IDisposable
{
    private const int MaxMultiUrlsToOpen = 10;

    private readonly AppStateStore _store;
    private readonly WindowLifecycleService _windows;
    private TransferCardStage? _lastBoundStage;
    private ulong _lastBoundTotalBytes;
    private bool _disposed;

    [ObservableProperty]
    private ActiveTransferState? _transfer;

    [ObservableProperty]
    private bool _copiedBadgeVisible;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRespondToOffer))]
    private bool _isAccepting;

    public event EventHandler<TransferCardStage>? StageLocallyChanged;

    public LocalizationService Loc => _store.Localization;

    public bool IsIncomingOffer => Transfer?.Stage == TransferCardStage.IncomingOffer;
    public bool IsInProgress => Transfer?.Stage == TransferCardStage.InProgress;
    public bool IsCompleted => Transfer?.Stage == TransferCardStage.Completed;
    public bool IsFailed => Transfer?.Stage == TransferCardStage.Failed;
    public bool CanRespondToOffer => !IsAccepting;

    public bool IsUrlTransfer => Transfer?.IsUrlTransfer == true;
    public bool IsIncoming => Transfer?.Direction == TransferDirection.Incoming;
    public bool IsOutgoing => Transfer?.Direction == TransferDirection.Outgoing;

    // Strictly show received-content actions ONLY for completed Incoming transfers
    public bool ShowUrlActions => IsCompleted && IsIncoming && IsUrlTransfer;
    public bool ShowFileActions => IsCompleted && IsIncoming && !IsUrlTransfer;
    public bool HasCompletedActions => ShowUrlActions || ShowFileActions;

    public bool ShowCopyImageButton =>
        ShowFileActions && _store.Settings.AutoCopyImageToClipboard && Transfer?.FirstImagePath is not null;

    public bool IsProgressIndeterminate =>
        IsInProgress && (Transfer is null || Transfer.IsAwaitingTransferStart || Transfer.TotalBytes == 0);

    public string CompletedBadgeGlyph => IsUrlTransfer ? "\uE71B" : "\uE73E";

    public string HeaderText
    {
        get
        {
            if (Transfer is null) return Loc.Get("TransferCardTitle");

            if (Transfer.Direction == TransferDirection.Outgoing)
            {
                return Transfer.Stage switch
                {
                    TransferCardStage.Completed => Loc.Format("TransferSentToDeviceFmt", Transfer.PeerName),
                    TransferCardStage.Failed => Loc.Format("TransferSendFailedToDeviceFmt", Transfer.PeerName),
                    _ => Loc.Format("TransferToDeviceFmt", Transfer.PeerName),
                };
            }

            if (Transfer.Stage == TransferCardStage.Failed)
            {
                return Loc.Format("TransferReceiveFailedFromDeviceFmt", Transfer.PeerName);
            }

            if (Transfer.IsUrlTransfer)
            {
                return Loc.Format("TransferUrlFromDeviceFmt", Transfer.PeerName);
            }

            return Loc.Format("TransferFromDeviceFmt", Transfer.PeerName);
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
            if (Transfer is null)
                return Loc.Get("TransferPreparingStatus");

            if (Transfer.IsAwaitingTransferStart)
            {
                if (Transfer.Direction == TransferDirection.Outgoing)
                {
                    return Transfer.IsUrlTransfer
                        ? Loc.Get("TransferSendingLinkStatus")
                        : Loc.Get("TransferWaitingAccept");
                }
                return Loc.Get("TransferConnecting");
            }

            if (Transfer.BytesPerSecond <= 0)
            {
                return Transfer.Direction == TransferDirection.Outgoing
                    ? Loc.Get("TransferSendingStatus")
                    : Loc.Get("TransferReceivingStatus");
            }

            var rate = LocalizationService.FormatTransferRate(Transfer.BytesPerSecond);
            if (Transfer.TotalBytes == 0)
            {
                return rate;
            }

            var pct = (int)Math.Round(Transfer.ProgressPercent);
            if (Transfer.EstimatedRemaining is { } eta
                && eta.TotalSeconds >= 0.5
                && Transfer.TotalBytes > Transfer.BytesTransferred)
            {
                return $"{pct}% · {rate} · {Loc.FormatEta(eta)}";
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

            var actualDir = Path.GetDirectoryName(Transfer.CommittedPaths.FirstOrDefault());
            var displayDir = !string.IsNullOrWhiteSpace(actualDir) ? actualDir : _store.Settings.SaveDirectory;
            return Loc.Format("TransferCompletedSavedFmt", displayDir);
        }
    }

    public string FailureMessageText =>
        !string.IsNullOrWhiteSpace(Transfer?.FailureReason)
            ? Transfer.FailureReason
            : Loc.Get("TransferFailedTitle");

    public string DeviceGlyphKey => (Transfer?.DeviceKind ?? AppleDeviceKind.IPhone) switch
    {
        AppleDeviceKind.IPad => "DeviceGlyphIPadPathData",
        AppleDeviceKind.Mac => "DeviceGlyphMacPathData",
        _ => "DeviceGlyphIPhonePathData",
    };

    public string AcceptLabel => Loc.Get("TransferBtnAccept");
    public string DeclineLabel => Loc.Get("TransferBtnDecline");
    public string CancelLabel => Loc.Get("TransferBtnCancel");
    public string CloseLabel => Loc.Get("TransferBtnClose");
    public string OpenFolderLabel => Loc.Get("TransferBtnOpenFolder");
    public string CopyImageLabel => CopiedBadgeVisible ? Loc.Get("TransferCopiedToast") : Loc.Get("TransferBtnCopyImage");
    public string OpenBrowserLabel => Transfer is { Urls.Count: > 1 }
        ? Loc.Format("TransferBtnOpenAllBrowserFmt", Transfer.Urls.Count)
        : Loc.Get("TransferBtnOpenBrowser");
    public string CopyLinkLabel => CopiedBadgeVisible ? Loc.Get("TransferCopiedToast") : Loc.Get("TransferBtnCopyLink");

    public string ThumbnailAutomationName => Loc.Get("TransferThumbnailAutomation");
    public string DeclineAutomationName => Loc.Get("TransferDeclineAutomation");
    public string AcceptAutomationName => Loc.Get("TransferAcceptAutomation");
    public string CancelAutomationName => Loc.Get("TransferCancelAutomation");
    public string ProgressAutomationName => Loc.Get("TransferProgressAutomation");
    public string CloseAutomationName => Loc.Get("TransferCloseAutomation");
    public string CopyLinkAutomationName => Loc.Get("TransferCopyLinkAutomation");
    public string OpenBrowserAutomationName => Loc.Get("TransferOpenBrowserAutomation");
    public string CopyImageAutomationName => Loc.Get("TransferCopyImageAutomation");
    public string OpenFolderAutomationName => Loc.Get("TransferOpenFolderAutomation");

    public TransferCardViewModel(AppStateStore store, WindowLifecycleService windows)
    {
        _store = store;
        _windows = windows;
        _store.Localization.LanguageChanged += OnLanguageChanged;
    }

    public void Bind(ActiveTransferState state)
    {
        // Fast path for 10Hz in-progress ticks on the same transfer: update only progress
        // bindings instead of forcing a full 35-property visual-tree re-evaluation.
        if (ReferenceEquals(Transfer, state)
            && _lastBoundStage == state.Stage
            && state.Stage == TransferCardStage.InProgress)
        {
            if (_lastBoundTotalBytes != state.TotalBytes)
            {
                _lastBoundTotalBytes = state.TotalBytes;
                OnPropertyChanged(nameof(FileSummaryText));
            }
            OnPropertyChanged(nameof(ProgressPercent));
            OnPropertyChanged(nameof(ProgressStatusLine));
            OnPropertyChanged(nameof(IsProgressIndeterminate));
            return;
        }

        Transfer = state;
        _lastBoundStage = state.Stage;
        _lastBoundTotalBytes = state.TotalBytes;
        CopiedBadgeVisible = false;
        IsAccepting = false;
        OnPropertyChanged(string.Empty);
    }

    private void OnLanguageChanged(object? sender, string locale)
    {
        if (!_disposed)
            OnPropertyChanged(string.Empty);
    }

    [RelayCommand]
    private async Task AcceptAsync()
    {
        if (Transfer is null || IsAccepting) return;
        IsAccepting = true;
        try
        {
            var transfer = Transfer;
            var ok = await _store.AcceptTransferAsync(transfer.TransferId);
            if (!ok && ReferenceEquals(Transfer, transfer))
            {
                var err = _store.LastError;
                string reason;
                if (err?.Code == ServiceErrorCode.TransferNotFound)
                {
                    reason = Loc.Get("TransferOfferExpiredError");
                }
                else if (err is not null && !string.IsNullOrWhiteSpace(err.WhatHappened))
                {
                    reason = string.IsNullOrWhiteSpace(err.Why)
                        ? err.WhatHappened
                        : $"{err.WhatHappened} {err.Why}";
                }
                else
                {
                    reason = Loc.Get("TransferAcceptFailedFallback");
                }

                transfer.Stage = TransferCardStage.Failed;
                transfer.FailureReason = reason;
                _lastBoundStage = TransferCardStage.Failed;
                OnPropertyChanged(string.Empty);
                StageLocallyChanged?.Invoke(this, TransferCardStage.Failed);
            }
        }
        finally
        {
            IsAccepting = false;
        }
    }

    [RelayCommand]
    private async Task DeclineAsync()
    {
        if (Transfer is null || IsAccepting) return;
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
