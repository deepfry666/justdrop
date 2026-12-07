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
/// ViewModel for <c>OverviewPage</c>: radio status (USB / PCIe / Idle),
/// visibility controls with live 10-min countdown, drag-drop / folder / link send zone,
/// and persisted transfer history (up to 100 entries).
/// </summary>
public sealed partial class OverviewViewModel : ObservableObject, IDisposable
{
    private readonly AppStateStore _store;
    private readonly WindowLifecycleService _windows;
    private bool _disposed;

    public AppStateStore Store => _store;
    public LocalizationService Loc => _store.Localization;
    public ObservableCollection<TransferHistoryItem> RecentTransfers => _store.RecentTransfers;

    public bool IsAirDropEnabled => _store.IsAirDropEnabled;
    public bool IsRadioReady => _store.IsServiceConnected && _store.RadioState is RadioLifecycleState.RunningUsb or RadioLifecycleState.RunningPcie;
    public bool AreAnimationsEnabled => _store.Theme.AreAnimationsEnabled;
    public string RadioStatusLabel => _store.BuildRadioModeLabel();
    public string ActiveAdapterDetail => _store.ActiveRadio is not null
        ? $"{_store.ActiveRadio.AdapterName} · {_store.ActiveRadio.HardwareId}"
        : _store.Settings.DeviceName;

    public int SelectedVisibilityIndex => _store.VisibilityMode switch
    {
        ServiceVisibilityMode.ContactsOnly => 1,
        ServiceVisibilityMode.Everyone => 2,
        _ => 0,
    };

    public bool IsOffSelected => _store.VisibilityMode == ServiceVisibilityMode.Off;
    public bool IsContactsSelected => _store.VisibilityMode == ServiceVisibilityMode.ContactsOnly;
    public bool IsEveryoneSelected => _store.VisibilityMode == ServiceVisibilityMode.Everyone;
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
        _store.PropertyChanged += OnStorePropertyChanged;
        _store.RecentTransfers.CollectionChanged += OnRecentTransfersChanged;
        _store.Localization.LanguageChanged += OnLanguageChanged;
    }

    [RelayCommand]
    private async Task ToggleAirDropAsync(bool enabled)
    {
        await _store.SetAirDropEnabledAsync(enabled);
    }

    [RelayCommand]
    private async Task AuthorizeAndEnablePcieAsync()
    {
        await _store.AuthorizeAndEnablePcieAsync();
    }

    [RelayCommand]
    private async Task AuthorizeAndEnableExperimentalTier3Async()
    {
        await _store.AuthorizeAndEnableExperimentalTier3Async();
    }

    [RelayCommand]
    private void OpenCompatibility()
    {
        _windows.ShowMainWindow("Compatibility");
    }

    [RelayCommand]
    private async Task SetVisibilityAsync(string modeName)
    {
        var mode = modeName switch
        {
            "ContactsOnly" => ServiceVisibilityMode.ContactsOnly,
            "Everyone" => ServiceVisibilityMode.Everyone,
            _ => ServiceVisibilityMode.Off,
        };
        await _store.SetVisibilityAsync(mode);
    }

    [RelayCommand]
    private void OpenSaveFolder()
    {
        _store.OpenDownloadsFolder();
    }

    [RelayCommand]
    private void ClearHistory()
    {
        _store.ClearTransferHistory();
    }

    public void RevealTransferItem(TransferHistoryItem item)
    {
        if (item.IsUrlItem)
        {
            _store.OpenValidatedUrl(item.PrimaryUrl);
        }
        else
        {
            _store.OpenDownloadsFolder(item.PrimaryPath);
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

    private void OnStorePropertyChanged(object? sender, PropertyChangedEventArgs e) =>
        OnPropertyChanged(string.Empty);

    private void OnRecentTransfersChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        OnPropertyChanged(nameof(HasNoRecentTransfers));
        OnPropertyChanged(nameof(HasRecentTransfers));
    }

    private void OnLanguageChanged(object? sender, string locale) =>
        OnPropertyChanged(string.Empty);

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _store.PropertyChanged -= OnStorePropertyChanged;
        _store.RecentTransfers.CollectionChanged -= OnRecentTransfersChanged;
        _store.Localization.LanguageChanged -= OnLanguageChanged;
    }
}
