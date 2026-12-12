// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using JustDrop.App.Models;
using JustDrop.App.Services;

namespace JustDrop.App.ViewModels;

/// <summary>
/// ViewModel for the Acrylic <c>QuickFlyoutWindow</c> opened on tray left-click,
/// including pin-window state for Explorer drag-and-drop, actionable error/CTA banner,
/// live Everyone countdown, and synchronized visibility.
/// </summary>
public sealed partial class QuickFlyoutViewModel : ObservableObject, IDisposable
{
    private readonly AppStateStore _store;
    private readonly WindowLifecycleService _windows;
    private bool _disposed;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(PinGlyph))]
    [NotifyPropertyChangedFor(nameof(PinTooltip))]
    [NotifyPropertyChangedFor(nameof(PinAutomationName))]
    [NotifyPropertyChangedFor(nameof(DropZoneSubtitle))]
    private bool _isPinned;

    public AppStateStore Store => _store;
    public LocalizationService Loc => _store.Localization;

    public string DeviceName => _store.Settings.DeviceName;
    public bool IsAirDropEnabled => _store.IsAirDropEnabled;
    public bool IsRadioReady => _store.IsRadioReady;
    public bool AreAnimationsEnabled => _store.Theme.AreAnimationsEnabled;
    public int SelectedVisibilityIndex => _store.VisibilityMode switch
    {
        ServiceVisibilityMode.ContactsOnly => 1,
        ServiceVisibilityMode.Everyone => 2,
        _ => 0,
    };
    public bool IsCountdownVisible => _store.IsEveryoneCountdownVisible;
    public string CountdownText => _store.EveryoneCountdownText;
    public string RadioModeLabel => _store.BuildRadioModeLabel();
    public bool IsReceiveOnly => _store.ActiveRadio?.ReceiveOnly == true;

    public bool HasError => _store.LastError is not null;
    public bool IsPcieAuthorizationRequired => _store.IsPcieAuthorizationRequired;
    public bool IsExperimentalTier3AuthorizationRequired => _store.IsExperimentalTier3AuthorizationRequired;
    public bool ShowErrorBanner => HasError || IsPcieAuthorizationRequired || IsExperimentalTier3AuthorizationRequired;

    public string ErrorTitle
    {
        get
        {
            if (_store.LastError is { WhatHappened: var what } && !string.IsNullOrWhiteSpace(what))
                return what;
            if (IsPcieAuthorizationRequired)
                return Loc.Get("RadioStatePcieAuthRequired");
            if (IsExperimentalTier3AuthorizationRequired)
                return Loc.Get("RadioStateExperimentalTier3AuthRequired");
            return string.Empty;
        }
    }

    public string ErrorDetail
    {
        get
        {
            if (_store.LastError is { } err)
                return !string.IsNullOrWhiteSpace(err.HowToFix) ? err.HowToFix : err.Why;
            if (IsPcieAuthorizationRequired)
                return Loc.Get("FlyoutPcieAuthHint");
            if (IsExperimentalTier3AuthorizationRequired)
                return Loc.Get("FlyoutTier3AuthHint");
            return string.Empty;
        }
    }

    public bool ShowPcieAuthAction => IsPcieAuthorizationRequired;
    public bool ShowTier3AuthAction => !IsPcieAuthorizationRequired && IsExperimentalTier3AuthorizationRequired;
    public bool ShowIdentitySettingsAction =>
        !ShowPcieAuthAction
        && !ShowTier3AuthAction
        && _store.LastError?.Code == ServiceErrorCode.IdentityError;
    public bool ShowCompatAction =>
        !ShowPcieAuthAction
        && !ShowTier3AuthAction
        && !ShowIdentitySettingsAction
        && (_store.LastError?.Code == ServiceErrorCode.PreflightRejected
            || _store.RadioState == RadioLifecycleState.Unsupported);
    public bool ShowGenericErrorAction =>
        HasError
        && !ShowPcieAuthAction
        && !ShowTier3AuthAction
        && !ShowIdentitySettingsAction
        && !ShowCompatAction;
    public bool HasErrorAction =>
        ShowPcieAuthAction || ShowTier3AuthAction || ShowIdentitySettingsAction || ShowCompatAction || ShowGenericErrorAction;

    public string PinGlyph => IsPinned ? "\uE840" : "\uE718";
    public string PinTooltip => IsPinned ? Loc.Get("FlyoutUnpinTooltip") : Loc.Get("FlyoutPinTooltip");
    public string PinAutomationName => IsPinned ? Loc.Get("FlyoutUnpinAutomation") : Loc.Get("FlyoutPinAutomation");

    public string ToggleAutomationName => Loc.Get("FlyoutToggleAutomation");
    public string DropZoneAutomationName => Loc.Get("FlyoutDropZoneAutomation");
    public string SendFolderAutomationName => Loc.Get("FlyoutSendFolderAutomation");
    public string SendLinkAutomationName => Loc.Get("FlyoutSendLinkAutomation");

    public string AuthorizePcieLabel => Loc.Get("OverviewAuthorizePcieBtn");
    public string AuthorizeTier3Label => Loc.Get("OverviewAuthorizeExperimentalTier3Btn");
    public string OpenCompatActionLabel => Loc.Get("OverviewOpenCompatBtn");
    public string OpenSettingsActionLabel => Loc.Get("FlyoutOpenSettingsAction");
    public string ErrorActionLabel => Loc.Get("FlyoutErrorOpenMainBtn");

    public string VisibilityOffLabel => Loc.Get("VisibilityOff");
    public string VisibilityContactsLabel => Loc.Get("VisibilityContactsOnly");
    public string VisibilityEveryoneLabel => Loc.Get("VisibilityEveryone10Min");
    public string RadioReceiveOnlyLabel => Loc.Get("RadioReceiveOnlyBadge");
    public string DropZoneTitle => Loc.Get("FlyoutDropZoneTitle");
    public string DropZoneSubtitle => IsPinned
        ? Loc.Get("FlyoutDropZonePinnedSubtitle")
        : Loc.Get("FlyoutDropZoneSubtitle");
    public string SendFolderLabel => Loc.Get("FlyoutBtnSendFolder");
    public string SendLinkLabel => Loc.Get("FlyoutBtnSendLink");
    public string LinkCompatibilityLabel => Loc.Get("FlyoutLinkCompatibility");
    public string LinkHistoryLabel => Loc.Get("FlyoutLinkHistory");
    public string LinkSettingsLabel => Loc.Get("FlyoutLinkSettings");

    public QuickFlyoutViewModel(AppStateStore store, WindowLifecycleService windows)
    {
        _store = store;
        _windows = windows;
        _store.PropertyChanged += OnStorePropertyChanged;
        _store.Localization.LanguageChanged += OnLanguageChanged;
    }

    [RelayCommand]
    private void TogglePin() => IsPinned = !IsPinned;

    [RelayCommand]
    private async Task ToggleAirDropAsync(bool isOn)
    {
        if (!await _store.SetAirDropEnabledAsync(isOn))
            OnPropertyChanged(nameof(IsAirDropEnabled));
    }

    [RelayCommand]
    private async Task SelectVisibilityAsync(string modeName)
    {
        var mode = modeName switch
        {
            "ContactsOnly" => ServiceVisibilityMode.ContactsOnly,
            "Everyone" => ServiceVisibilityMode.Everyone,
            _ => ServiceVisibilityMode.Off,
        };
        if (!await _store.SetVisibilityAsync(mode))
            OnPropertyChanged(nameof(SelectedVisibilityIndex));
    }

    [RelayCommand]
    private Task AuthorizePcieAsync() => _store.AuthorizeAndEnablePcieAsync();

    [RelayCommand]
    private Task AuthorizeExperimentalTier3Async() => _store.AuthorizeAndEnableExperimentalTier3Async();

    [RelayCommand]
    private void OpenMainForError() => _windows.ShowMainWindow("Overview");

    [RelayCommand]
    private void OpenCompatibility() => _windows.ShowMainWindow("Compatibility");

    [RelayCommand]
    private void OpenHistory() => _windows.ShowMainWindow("Overview");

    [RelayCommand]
    private void OpenSettings() => _windows.ShowMainWindow("Settings");

    public void LaunchSendRadar(IReadOnlyList<string> paths)
    {
        if (paths.Count > 0)
            _windows.ShowSendRadar(paths);
    }

    public void LaunchSendLinkRadar(string? initialUrl) =>
        _windows.ShowSendRadarForUrls(string.IsNullOrWhiteSpace(initialUrl) ? null : new[] { initialUrl });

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

            case nameof(AppStateStore.ActiveRadio):
                OnPropertyChanged(nameof(IsReceiveOnly));
                break;

            case nameof(AppStateStore.Settings):
                OnPropertyChanged(nameof(DeviceName));
                NotifyErrorBannerProperties();
                break;

            case nameof(AppStateStore.LastError):
            case nameof(AppStateStore.UnsupportedReason):
            case nameof(AppStateStore.IsPcieAuthorizationRequired):
            case nameof(AppStateStore.IsExperimentalTier3AuthorizationRequired):
                OnPropertyChanged(nameof(RadioModeLabel));
                NotifyErrorBannerProperties();
                break;

            case nameof(AppStateStore.IsServiceConnected):
            case nameof(AppStateStore.RadioState):
            case nameof(AppStateStore.IsAirDropEnabled):
            case nameof(AppStateStore.IsRadioReady):
                OnPropertyChanged(nameof(IsAirDropEnabled));
                OnPropertyChanged(nameof(IsRadioReady));
                OnPropertyChanged(nameof(RadioModeLabel));
                OnPropertyChanged(nameof(IsReceiveOnly));
                NotifyErrorBannerProperties();
                break;

            case "":
            case null:
                OnPropertyChanged(string.Empty);
                break;
        }
    }

    private void NotifyErrorBannerProperties()
    {
        OnPropertyChanged(nameof(HasError));
        OnPropertyChanged(nameof(IsPcieAuthorizationRequired));
        OnPropertyChanged(nameof(IsExperimentalTier3AuthorizationRequired));
        OnPropertyChanged(nameof(ShowErrorBanner));
        OnPropertyChanged(nameof(ErrorTitle));
        OnPropertyChanged(nameof(ErrorDetail));
        OnPropertyChanged(nameof(ShowPcieAuthAction));
        OnPropertyChanged(nameof(ShowTier3AuthAction));
        OnPropertyChanged(nameof(ShowIdentitySettingsAction));
        OnPropertyChanged(nameof(ShowCompatAction));
        OnPropertyChanged(nameof(ShowGenericErrorAction));
        OnPropertyChanged(nameof(HasErrorAction));
    }

    private void OnLanguageChanged(object? sender, string locale) =>
        OnPropertyChanged(string.Empty);

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _store.PropertyChanged -= OnStorePropertyChanged;
        _store.Localization.LanguageChanged -= OnLanguageChanged;
    }
}
