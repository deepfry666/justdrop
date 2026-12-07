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
/// including pin-window state for drag-and-drop, inline error banner, and synchronized visibility.
/// </summary>
public sealed partial class QuickFlyoutViewModel : ObservableObject, IDisposable
{
    private readonly AppStateStore _store;
    private readonly WindowLifecycleService _windows;
    private bool _disposed;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(PinGlyph))]
    [NotifyPropertyChangedFor(nameof(PinTooltip))]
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
    public string ErrorHeadline => _store.LastError?.WhatHappened ?? string.Empty;
    public string ErrorActionLabel => Loc.Get("FlyoutErrorOpenMainBtn");

    public string PinGlyph => IsPinned ? "\uE77A" : "\uE718";
    public string PinTooltip => IsPinned ? Loc.Get("FlyoutUnpinTooltip") : Loc.Get("FlyoutPinTooltip");

    public string VisibilityOffLabel => Loc.Get("VisibilityOff");
    public string VisibilityContactsLabel => Loc.Get("VisibilityContactsOnly");
    public string VisibilityEveryoneLabel => Loc.Get("VisibilityEveryone10Min");
    public string RadioReceiveOnlyLabel => Loc.Get("RadioReceiveOnlyBadge");
    public string DropZoneTitle => Loc.Get("FlyoutDropZoneTitle");
    public string DropZoneSubtitle => IsPinned
        ? Loc.Get("FlyoutDropZoneSubtitlePinned")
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

    partial void OnIsPinnedChanged(bool value)
    {
        OnPropertyChanged(nameof(DropZoneSubtitle));
    }

    [RelayCommand]
    private void TogglePin()
    {
        IsPinned = !IsPinned;
    }

    [RelayCommand]
    private async Task ToggleAirDropAsync(bool isOn)
    {
        await _store.SetAirDropEnabledAsync(isOn);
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
        await _store.SetVisibilityAsync(mode);
    }

    [RelayCommand]
    private void OpenMainForError()
    {
        _windows.CloseQuickFlyout();
        _windows.ShowMainWindow("Overview");
    }

    [RelayCommand]
    private void OpenCompatibility()
    {
        _windows.CloseQuickFlyout();
        _windows.ShowMainWindow("Compatibility");
    }

    [RelayCommand]
    private void OpenHistory()
    {
        _windows.CloseQuickFlyout();
        _windows.ShowMainWindow("Overview");
    }

    [RelayCommand]
    private void OpenSettings()
    {
        _windows.CloseQuickFlyout();
        _windows.ShowMainWindow("Settings");
    }

    public void LaunchSendRadar(IReadOnlyList<string> paths)
    {
        if (paths.Count == 0) return;
        _windows.ShowSendRadar(paths);
    }

    public void LaunchSendLinkRadar(string? initialUrl)
    {
        IReadOnlyList<string>? initialUrls = string.IsNullOrWhiteSpace(initialUrl)
            ? null
            : new[] { initialUrl };
        _windows.ShowSendRadarForUrls(initialUrls);
    }

    private void OnStorePropertyChanged(object? sender, PropertyChangedEventArgs e) => RaiseAllProperties();

    private void OnLanguageChanged(object? sender, string locale) => RaiseAllProperties();

    private void RaiseAllProperties()
    {
        OnPropertyChanged(string.Empty);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _store.PropertyChanged -= OnStorePropertyChanged;
        _store.Localization.LanguageChanged -= OnLanguageChanged;
    }
}
