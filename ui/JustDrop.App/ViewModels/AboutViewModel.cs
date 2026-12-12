// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.ComponentModel;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using JustDrop.App.Models;
using JustDrop.App.Services;

namespace JustDrop.App.ViewModels;

/// <summary>
/// ViewModel for <c>AboutPage</c>: dynamic build version, live update check with SHA-256 verified
/// one-click upgrade, plain-language privacy statement, open-source notices, and one-click
/// <c>RestoreWifi</c> with accurate <c>Succeeded</c> / <c>RebootRequired</c> &amp; error feedback.
/// </summary>
public sealed partial class AboutViewModel : ObservableObject, IDisposable
{
    private readonly AppStateStore _store;
    private readonly Action _requestGracefulShutdown;
    private readonly UpdateService _updater = new();
    private readonly CancellationTokenSource _cts = new();
    private UpdateManifestDto? _availableManifest;
    private string? _availableReleaseUrl;
    private bool _availableFromMirror;
    private bool _disposed;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRestoreWifi))]
    private bool _isRestoringWifi;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsUpdateBusy))]
    [NotifyPropertyChangedFor(nameof(CanCheckUpdates))]
    private bool _isCheckingUpdates;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsUpdateBusy))]
    [NotifyPropertyChangedFor(nameof(CanCheckUpdates))]
    [NotifyPropertyChangedFor(nameof(CanInstallUpdate))]
    [NotifyPropertyChangedFor(nameof(InstallButtonText))]
    private bool _isDownloadingUpdate;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanInstallUpdate))]
    private bool _hasAvailableUpdate;

    [ObservableProperty]
    private string _availableVersionTitle = string.Empty;

    [ObservableProperty]
    private string _availableUpdateDetail = string.Empty;

    [ObservableProperty]
    private double _downloadProgressPercent;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDownloadStatus))]
    private string _downloadStatusText = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasActionFeedback))]
    private string? _actionFeedbackMessage;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasActionWarning))]
    private string? _actionWarningMessage;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasUpdateError))]
    private string? _updateErrorMessage;

    public bool CanRestoreWifi => !IsRestoringWifi;
    public bool IsUpdateBusy => IsCheckingUpdates || IsDownloadingUpdate;
    public bool CanCheckUpdates => !IsUpdateBusy;
    public bool CanInstallUpdate => HasAvailableUpdate && !IsDownloadingUpdate;
    public bool HasDownloadStatus => !string.IsNullOrWhiteSpace(DownloadStatusText);
    public bool HasActionFeedback => !string.IsNullOrWhiteSpace(ActionFeedbackMessage);
    public bool HasActionWarning => !string.IsNullOrWhiteSpace(ActionWarningMessage);
    public bool HasUpdateError => !string.IsNullOrWhiteSpace(UpdateErrorMessage);
    public string InstallButtonText => IsDownloadingUpdate
        ? Loc.Get("AboutUpdateDownloadingBtn")
        : Loc.Get("AboutUpdateInstallBtn");

    public LocalizationService Loc => _store.Localization;
    public string VersionText => UpdateService.CurrentAppVersion;
    public UserFriendlyError? LastError => _store.LastError;
    public bool HasError => _store.LastError is not null;
    public string ErrorTitle => LastError?.WhatHappened ?? string.Empty;
    public string ErrorDetailMessage => LastError is null
        ? string.Empty
        : $"{LastError.Why}\n{LastError.HowToFix}";

    public AboutViewModel(AppStateStore store, Action? requestGracefulShutdown = null)
    {
        _store = store;
        _requestGracefulShutdown = requestGracefulShutdown ?? App.RequestGracefulShutdown;
        _store.Localization.LanguageChanged += OnLanguageChanged;
        _store.PropertyChanged += OnStorePropertyChanged;
    }

    private void OnLanguageChanged(object? sender, string locale)
    {
        RefreshAvailableUpdateStrings();
        OnPropertyChanged(string.Empty);
    }

    private void OnStorePropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(AppStateStore.LastError) or "")
        {
            OnPropertyChanged(nameof(LastError));
            OnPropertyChanged(nameof(HasError));
            OnPropertyChanged(nameof(ErrorTitle));
            OnPropertyChanged(nameof(ErrorDetailMessage));
        }
    }

    public void ClearActionFeedback() => ActionFeedbackMessage = null;
    public void ClearActionWarning() => ActionWarningMessage = null;
    public void ClearUpdateError() => UpdateErrorMessage = null;

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _cts.Cancel();
        _cts.Dispose();
        _store.Localization.LanguageChanged -= OnLanguageChanged;
        _store.PropertyChanged -= OnStorePropertyChanged;
    }

    private bool HasActiveTransferInFlight() =>
        _store.HasActiveTransfer
        || _store.CurrentTrayVisualState == TrayVisualState.ActiveTransfer
        || _store.ActiveTransfer is { Stage: TransferCardStage.InProgress or TransferCardStage.IncomingOffer };

    [RelayCommand]
    private async Task CheckForUpdatesAsync()
    {
        if (_disposed || IsUpdateBusy) return;

        IsCheckingUpdates = true;
        ActionFeedbackMessage = null;
        ActionWarningMessage = null;
        UpdateErrorMessage = null;
        DownloadStatusText = string.Empty;
        try
        {
            var outcome = await _updater.CheckForUpdatesAsync(ct: _cts.Token);
            if (_disposed) return;

            if (outcome.IsUpdateAvailable && outcome.Manifest is not null)
            {
                _availableManifest = outcome.Manifest;
                _availableReleaseUrl = outcome.ReleasePageUrl;
                _availableFromMirror = outcome.IsDomesticMirror;
                HasAvailableUpdate = true;
                RefreshAvailableUpdateStrings();
            }
            else
            {
                _availableManifest = null;
                _availableReleaseUrl = outcome.ReleasePageUrl;
                HasAvailableUpdate = false;
                ActionFeedbackMessage = Loc.Format("AboutUpdateUpToDateFmt", outcome.CurrentVersion);
            }
        }
        catch (OperationCanceledException) when (_disposed)
        {
            // Page navigated away during check
        }
        catch (TaskCanceledException)
        {
            UpdateErrorMessage = Loc.Get("AboutUpdateTimeout");
        }
        catch (Exception ex)
        {
            UpdateErrorMessage = Loc.Format("AboutUpdateCheckFailedFmt", LocalizationService.SanitizeErrorText(ex.Message));
        }
        finally
        {
            if (!_disposed)
                IsCheckingUpdates = false;
        }
    }

    [RelayCommand]
    private async Task DownloadAndInstallUpdateAsync()
    {
        if (_disposed || _availableManifest is null || IsDownloadingUpdate)
            return;

        // Idle-only install guard matching crates/justdrop-service/src/updater.rs
        if (HasActiveTransferInFlight())
        {
            UpdateErrorMessage = Loc.Get("AboutUpdateTransferBusy");
            return;
        }

        IsDownloadingUpdate = true;
        UpdateErrorMessage = null;
        ActionFeedbackMessage = null;
        ActionWarningMessage = null;
        DownloadProgressPercent = 0;
        DownloadStatusText = Loc.Format(
            "AboutUpdateDownloadingFmt",
            0,
            "0.0 MB",
            LocalizationService.FormatBytes((ulong)Math.Max(0, _availableManifest.SizeBytes)));

        try
        {
            var progress = new Progress<UpdateDownloadProgress>(p =>
            {
                if (_disposed) return;
                DownloadProgressPercent = p.Percent;
                var pct = (int)Math.Round(p.Percent);
                var received = LocalizationService.FormatBytes((ulong)Math.Max(0, p.BytesReceived));
                var total = LocalizationService.FormatBytes((ulong)Math.Max(0, p.TotalBytes));
                DownloadStatusText = Loc.Format("AboutUpdateDownloadingFmt", pct, received, total);
            });

            var installerPath = await _updater.DownloadAndVerifyInstallerAsync(_availableManifest, progress, _cts.Token);
            if (_disposed) return;

            // Re-check idle guard after download finishes so transfers started mid-download are never interrupted.
            if (HasActiveTransferInFlight())
            {
                DownloadStatusText = string.Empty;
                UpdateErrorMessage = Loc.Get("AboutUpdateTransferBusy");
                return;
            }

            DownloadProgressPercent = 100;
            DownloadStatusText = Loc.Get("AboutUpdateLaunching");

            var started = UpdateService.LaunchVerifiedInstaller(installerPath);
            if (!started)
            {
                DownloadStatusText = string.Empty;
                ActionFeedbackMessage = Loc.Get("AboutUpdateCancelled");
                return;
            }

            _requestGracefulShutdown();
        }
        catch (OperationCanceledException) when (_disposed)
        {
            // Page navigated away during download
        }
        catch (InvalidDataException)
        {
            DownloadStatusText = string.Empty;
            UpdateErrorMessage = Loc.Get("AboutUpdateVerifyFailed");
        }
        catch (Exception ex)
        {
            DownloadStatusText = string.Empty;
            UpdateErrorMessage = Loc.Format("AboutUpdateDownloadFailedFmt", LocalizationService.SanitizeErrorText(ex.Message));
        }
        finally
        {
            if (!_disposed)
                IsDownloadingUpdate = false;
        }
    }

    [RelayCommand]
    private void OpenReleasePage()
    {
        var url = !string.IsNullOrWhiteSpace(_availableReleaseUrl)
            ? _availableReleaseUrl
            : "https://github.com/deepfry666/justdrop/releases";
        SafeUrlHelper.TryOpenInBrowser(url);
    }

    [RelayCommand]
    private async Task RestoreWifiAsync()
    {
        if (IsRestoringWifi) return;

        IsRestoringWifi = true;
        ActionFeedbackMessage = null;
        ActionWarningMessage = null;
        UpdateErrorMessage = null;
        try
        {
            var report = await _store.RestoreWifiAsync(emitTrayNotification: false);
            if (_disposed) return;

            if (report is not null)
            {
                var summary = Loc.IsChinese ? report.SummaryZh : report.SummaryEn;
                if (report.Succeeded)
                {
                    if (report.RebootRequired)
                    {
                        ActionWarningMessage = string.IsNullOrWhiteSpace(summary)
                            ? Loc.Get("AboutRestoreWifiRebootHint")
                            : $"{summary}\n{Loc.Get("AboutRestoreWifiRebootHint")}";
                    }
                    else
                    {
                        ActionFeedbackMessage = string.IsNullOrWhiteSpace(summary)
                            ? Loc.Get("AboutRestoreWifiSuccess")
                            : summary;
                    }
                }
                else
                {
                    // Succeeded == false is surfaced via Store.LastError Error InfoBar
                    ActionFeedbackMessage = null;
                }
            }
            else if (_store.LastError is null)
            {
                UpdateErrorMessage = Loc.Get("AboutRestoreWifiFailedFallback");
            }
            OnPropertyChanged(nameof(LastError));
            OnPropertyChanged(nameof(HasError));
            OnPropertyChanged(nameof(ErrorTitle));
            OnPropertyChanged(nameof(ErrorDetailMessage));
        }
        finally
        {
            if (!_disposed)
                IsRestoringWifi = false;
        }
    }

    private void RefreshAvailableUpdateStrings()
    {
        if (_availableManifest is null)
        {
            AvailableVersionTitle = string.Empty;
            AvailableUpdateDetail = string.Empty;
            return;
        }

        AvailableVersionTitle = Loc.Format("AboutUpdateAvailableTitleFmt", _availableManifest.Version);
        var notes = Loc.IsChinese ? _availableManifest.ReleaseNotesZh : _availableManifest.ReleaseNotesEn;
        var size = LocalizationService.FormatBytes((ulong)Math.Max(0, _availableManifest.SizeBytes));
        var meta = _availableFromMirror
            ? Loc.Format("AboutUpdatePackageMetaMirrorFmt", size)
            : Loc.Format("AboutUpdatePackageMetaFmt", size);
        AvailableUpdateDetail = string.IsNullOrWhiteSpace(notes)
            ? meta
            : $"{notes} ({meta})";
    }
}
