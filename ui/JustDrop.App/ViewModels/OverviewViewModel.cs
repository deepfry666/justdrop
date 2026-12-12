// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using JustDrop.App.Models;
using JustDrop.App.Services;

namespace JustDrop.App.ViewModels;

/// <summary>
/// Presentation wrapper for a transfer history entry in <c>OverviewPage</c>,
/// exposing explicit success/failure visual state, localized status badge copy, and failure details.
/// </summary>
public sealed class TransferHistoryDisplayItem
{
    public TransferHistoryItem Source { get; init; } = null!;
    public string PeerName => Source.PeerName;
    public string Summary => Source.Summary;
    public string CompletedAtDisplay => Source.CompletedAtDisplay;
    public string DirectionGlyph => Source.DirectionGlyph;
    public string DeviceFontGlyph => Source.DeviceFontGlyph;
    public bool Succeeded => Source.Succeeded;
    public bool IsFailed => !Source.Succeeded;
    public string FailureDisplayText => Source.FailureDisplayText;
    public string FailedBadgeText { get; init; } = string.Empty;
}

/// <summary>
/// ViewModel for the single-screen responsive <c>OverviewPage</c>: natural device status,
/// gentle onboarding banner, visibility controls with live countdown, drag-drop / folder / link
/// send zone, and persisted transfer history with success/failure differentiation.
/// </summary>
public sealed partial class OverviewViewModel : ObservableObject, IDisposable
{
    private readonly AppStateStore _store;
    private readonly WindowLifecycleService _windows;
    private bool _disposed;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasNoticeBanner))]
    private string? _noticeBannerMessage;

    public AppStateStore Store => _store;
    public LocalizationService Loc => _store.Localization;
    public ObservableCollection<TransferHistoryItem> RecentTransfers => _store.RecentTransfers;
    public ObservableCollection<TransferHistoryDisplayItem> RecentTransferItems { get; } = new();

    public bool HasNoticeBanner => !string.IsNullOrWhiteSpace(NoticeBannerMessage);
    public bool IsAirDropEnabled => _store.IsAirDropEnabled;
    public bool IsRadioReady => _store.IsRadioReady;
    public bool AreAnimationsEnabled => _store.Theme.AreAnimationsEnabled;
    public string RadioStatusLabel => _store.BuildRadioModeLabel();

    public string ActiveDeviceDetail => Loc.Format("OverviewDeviceNameFmt", _store.Settings.DeviceName);

    public bool ShowBuiltInWifiNotice => _store.IsUsingBuiltInWifiMode;

    public bool ShowOnboardingCard =>
        !_store.Settings.OnboardingDismissed
        && !_store.IsAirDropEnabled
        && _store.IsServiceConnected
        && _store.LastError is null;

    public int SelectedVisibilityIndex => _store.VisibilityMode switch
    {
        ServiceVisibilityMode.ContactsOnly => 1,
        ServiceVisibilityMode.Everyone => 2,
        _ => 0,
    };

    public bool IsCountdownVisible => _store.IsEveryoneCountdownVisible;
    public string CountdownText => _store.EveryoneCountdownText;
    public bool HasNoRecentTransfers => _store.RecentTransfers.Count == 0;
    public bool HasRecentTransfers => _store.RecentTransfers.Count > 0;
    public bool HasError => _store.LastError is not null;
    public UserFriendlyError? CurrentError => _store.LastError;
    public string ErrorDetailMessage => CurrentError is null
        ? string.Empty
        : $"{CurrentError.Why}\n{CurrentError.HowToFix}";
    public bool IsPcieAuthorizationRequired => _store.IsPcieAuthorizationRequired;
    public bool IsExperimentalTier3AuthorizationRequired => _store.IsExperimentalTier3AuthorizationRequired;
    public bool ShowOpenCompatibilityAction =>
        _store.LastError?.Code == ServiceErrorCode.PreflightRejected
        || _store.IsPcieAuthorizationRequired
        || _store.IsExperimentalTier3AuthorizationRequired;

    public OverviewViewModel(AppStateStore store, WindowLifecycleService windows)
    {
        _store = store;
        _windows = windows;
        RebuildRecentTransferItems();
        _store.PropertyChanged += OnStorePropertyChanged;
        _store.RecentTransfers.CollectionChanged += OnRecentTransfersChanged;
        _store.Localization.LanguageChanged += OnLanguageChanged;
    }

    [RelayCommand]
    private async Task ToggleAirDropAsync(bool enabled)
    {
        if (enabled) _store.DismissOnboarding();
        if (!await _store.SetAirDropEnabledAsync(enabled))
            OnPropertyChanged(nameof(IsAirDropEnabled));
    }

    [RelayCommand]
    private async Task QuickStartEnableAsync()
    {
        _store.DismissOnboarding();
        await _store.SetAirDropEnabledAsync(true);
    }

    [RelayCommand]
    private void DismissOnboarding() => _store.DismissOnboarding();

    [RelayCommand]
    private Task AuthorizeAndEnablePcieAsync() => _store.AuthorizeAndEnablePcieAsync();

    [RelayCommand]
    private Task AuthorizeAndEnableExperimentalTier3Async() => _store.AuthorizeAndEnableExperimentalTier3Async();

    [RelayCommand]
    private void OpenCompatibility() => _windows.ShowMainWindow("Compatibility");

    [RelayCommand]
    private void OpenSettings() => _windows.ShowMainWindow("Settings");

    [RelayCommand]
    private async Task SetVisibilityAsync(string modeName)
    {
        var mode = modeName switch
        {
            "ContactsOnly" => ServiceVisibilityMode.ContactsOnly,
            "Everyone" => ServiceVisibilityMode.Everyone,
            _ => ServiceVisibilityMode.Off,
        };
        if (!await _store.SetVisibilityAsync(mode, promptContactsIfEmpty: false))
            OnPropertyChanged(nameof(SelectedVisibilityIndex));
    }

    [RelayCommand]
    private void OpenSaveFolder() => _store.OpenDownloadsFolder();

    public void ConfirmClearHistory() => _store.ClearTransferHistory();

    public void RevealTransferItem(TransferHistoryItem item)
    {
        if (!item.Succeeded)
        {
            // Never try to open source/incomplete files for failed transfers (UP-13)
            NoticeBannerMessage = Loc.Format("OverviewHistoryFailedNoticeFmt", item.FailureDisplayText);
            return;
        }

        if (item.IsUrlItem)
        {
            if (!_store.OpenValidatedUrl(item.PrimaryUrl))
            {
                NoticeBannerMessage = Loc.Get("OverviewHistoryLinkInvalidNotice");
            }
            return;
        }

        if (string.IsNullOrWhiteSpace(item.PrimaryPath))
        {
            _store.OpenDownloadsFolder();
            return;
        }

        if (!_store.OpenDownloadsFolder(item.PrimaryPath))
        {
            NoticeBannerMessage = Loc.Get("OverviewHistoryFileMissingNotice");
        }
    }

    public void SendDroppedFiles(IReadOnlyList<string> paths)
    {
        if (paths.Count > 0)
        {
            _windows.ShowSendRadar(paths);
        }
    }

    public void OpenSendLinkRadar(string? initialUrl)
    {
        IReadOnlyList<string>? initialUrls = string.IsNullOrWhiteSpace(initialUrl)
            ? null
            : new[] { initialUrl };
        _windows.ShowSendRadarForUrls(initialUrls);
    }

    private void OnStorePropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        switch (e.PropertyName)
        {
            case nameof(AppStateStore.EveryoneCountdownText):
                OnPropertyChanged(nameof(CountdownText));
                break;

            case nameof(AppStateStore.IsEveryoneCountdownVisible):
                OnPropertyChanged(nameof(IsCountdownVisible));
                break;

            case nameof(AppStateStore.VisibilityMode):
                OnPropertyChanged(nameof(SelectedVisibilityIndex));
                break;

            case nameof(AppStateStore.Settings):
                OnPropertyChanged(nameof(ActiveDeviceDetail));
                OnPropertyChanged(nameof(ShowOnboardingCard));
                OnPropertyChanged(nameof(ShowBuiltInWifiNotice));
                NotifyAuthActionProperties();
                break;

            case nameof(AppStateStore.LastError):
                OnPropertyChanged(nameof(HasError));
                OnPropertyChanged(nameof(CurrentError));
                OnPropertyChanged(nameof(ErrorDetailMessage));
                OnPropertyChanged(nameof(ShowOnboardingCard));
                NotifyAuthActionProperties();
                break;

            case nameof(AppStateStore.IsServiceConnected):
            case nameof(AppStateStore.RadioState):
            case nameof(AppStateStore.UnsupportedReason):
            case nameof(AppStateStore.IsAirDropEnabled):
            case nameof(AppStateStore.IsRadioReady):
            case nameof(AppStateStore.IsUsingBuiltInWifiMode):
            case nameof(AppStateStore.IsPcieAuthorizationRequired):
            case nameof(AppStateStore.IsExperimentalTier3AuthorizationRequired):
                OnPropertyChanged(nameof(IsAirDropEnabled));
                OnPropertyChanged(nameof(IsRadioReady));
                OnPropertyChanged(nameof(RadioStatusLabel));
                OnPropertyChanged(nameof(ShowBuiltInWifiNotice));
                OnPropertyChanged(nameof(ShowOnboardingCard));
                NotifyAuthActionProperties();
                break;

            case "":
            case null:
                OnPropertyChanged(string.Empty);
                break;
        }
    }

    private void NotifyAuthActionProperties()
    {
        OnPropertyChanged(nameof(IsPcieAuthorizationRequired));
        OnPropertyChanged(nameof(IsExperimentalTier3AuthorizationRequired));
        OnPropertyChanged(nameof(ShowOpenCompatibilityAction));
    }

    private void OnRecentTransfersChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        RebuildRecentTransferItems();
        OnPropertyChanged(nameof(HasNoRecentTransfers));
        OnPropertyChanged(nameof(HasRecentTransfers));
    }

    private void OnLanguageChanged(object? sender, string locale)
    {
        RebuildRecentTransferItems();
        OnPropertyChanged(string.Empty);
    }

    private void RebuildRecentTransferItems()
    {
        var failedBadge = Loc.Get("OverviewHistoryFailedBadge");
        RecentTransferItems.Clear();
        foreach (var item in _store.RecentTransfers)
        {
            RecentTransferItems.Add(new TransferHistoryDisplayItem
            {
                Source = item,
                FailedBadgeText = failedBadge,
            });
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _store.PropertyChanged -= OnStorePropertyChanged;
        _store.RecentTransfers.CollectionChanged -= OnRecentTransfersChanged;
        _store.Localization.LanguageChanged -= OnLanguageChanged;
    }
}
