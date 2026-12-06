// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using JustDrop.App.Models;
using JustDrop.App.Services;

namespace JustDrop.App.ViewModels;

/// <summary>
/// ViewModel for <c>SettingsPage</c>: auto-start, save directory, auto-open/copy-image policy,
/// Theme (System/Light/Dark), Accent (Brand Blue / Windows Accent), live Language
/// (简体中文 / English), card corner, default visibility, PCIe opt-in, and Apple ID Contacts Only.
/// </summary>
public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly AppStateStore _store;

    public LocalizationService Loc => _store.Localization;

    public bool AutoStart
    {
        get => _store.Settings.AutoStart;
        set { _store.Settings.AutoStart = value; _store.SaveSettings(); OnPropertyChanged(); }
    }

    public string SaveDirectory
    {
        get => _store.Settings.SaveDirectory;
        set { _store.Settings.SaveDirectory = value; _store.SaveSettings(); OnPropertyChanged(); }
    }

    public bool AutoOpenFolderOnComplete
    {
        get => _store.Settings.AutoOpenFolderOnComplete;
        set { _store.Settings.AutoOpenFolderOnComplete = value; _store.SaveSettings(); OnPropertyChanged(); }
    }

    public bool AutoCopyImageToClipboard
    {
        get => _store.Settings.AutoCopyImageToClipboard;
        set { _store.Settings.AutoCopyImageToClipboard = value; _store.SaveSettings(); OnPropertyChanged(); }
    }

    public bool CompactProgressCapsule
    {
        get => _store.Settings.CompactProgressCapsule;
        set { _store.Settings.CompactProgressCapsule = value; _store.SaveSettings(); OnPropertyChanged(); }
    }

    public int ThemeIndex
    {
        get => (int)_store.Settings.Theme;
        set
        {
            if (value < 0 || value > 2) return;
            _store.Settings.Theme = (ThemePreference)value;
            _store.SaveSettings();
            OnPropertyChanged();
        }
    }

    public int AccentIndex
    {
        get => (int)_store.Settings.AccentColor;
        set
        {
            if (value < 0 || value > 1) return;
            _store.Settings.AccentColor = (AccentColorPreference)value;
            _store.SaveSettings();
            OnPropertyChanged();
        }
    }

    public int LanguageIndex
    {
        get => (int)_store.Settings.Language;
        set
        {
            if (value < 0 || value > 2) return;
            _store.Settings.Language = (LanguagePreference)value;
            _store.SaveSettings();
            OnPropertyChanged(string.Empty);
        }
    }

    public int CardCornerIndex
    {
        get => (int)_store.Settings.TransferCardCorner;
        set
        {
            if (value < 0 || value > 3) return;
            _store.Settings.TransferCardCorner = (TransferCardCorner)value;
            _store.SaveSettings();
            OnPropertyChanged();
        }
    }

    public int DefaultVisibilityIndex
    {
        get => (int)_store.Settings.DefaultVisibility;
        set
        {
            if (value < 0 || value > 2) return;
            _store.Settings.DefaultVisibility = (ServiceVisibilityMode)value;
            _store.SaveSettings();
            OnPropertyChanged();
        }
    }

    public bool AllowPcieTakeover
    {
        get => _store.Settings.AllowPcieTakeover;
        set
        {
            _store.Settings.AllowPcieTakeover = value;
            _store.SaveSettings();
            _store.NotifyAllowPcieTakeoverChanged();
            OnPropertyChanged();
        }
    }

    public bool AutoAcceptOwnDevices
    {
        get => _store.Settings.AutoAcceptOwnDevices;
        set { _store.Settings.AutoAcceptOwnDevices = value; _store.SaveSettings(); OnPropertyChanged(); }
    }

    public bool IsAppleIdSignedIn => _store.Settings.AppleIdSignedIn;

    public string AppleIdStatusText => _store.Settings.AppleIdSignedIn
        ? Loc.Format(
            "SettingsAppleIdSignedInFmt",
            _store.Settings.AppleIdAccountHint ?? "Apple ID",
            _store.Settings.AppleIdOwnDeviceCount,
            _store.Settings.AppleIdContactCount)
        : Loc.Get("SettingsAppleIdSignedOut");

    public SettingsViewModel(AppStateStore store)
    {
        _store = store;
        _store.Localization.LanguageChanged += (_, _) => OnPropertyChanged(string.Empty);
    }

    [RelayCommand]
    private async Task SignOutAppleIdAsync()
    {
        await _store.SignOutAppleIdAsync();
        OnPropertyChanged(nameof(IsAppleIdSignedIn));
        OnPropertyChanged(nameof(AppleIdStatusText));
        OnPropertyChanged(nameof(AutoAcceptOwnDevices));
    }
}
