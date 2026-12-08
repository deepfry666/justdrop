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
/// ViewModel for <c>SettingsPage</c>: device name with edit-protection &amp; validation,
/// registry-calibrated auto-start with rollback, close-to-tray preference, async validated
/// save directory with rollback surfacing, appearance/language, out-of-the-box Trusted Contacts,
/// collapsible network options, and collapsible developer Apple ID credentials with
/// <c>SetAutoAcceptOwnDevices</c> sync &amp; dialog deferral helpers.
/// </summary>
public sealed partial class SettingsViewModel : ObservableObject, IDisposable
{
    public static readonly ulong[] AutoReleaseIdlePresets = { 60, 180, 300, 600, 900, 1800, 3600 };

    private readonly AppStateStore _store;
    private bool _isDeviceNameDirty;
    private bool _isUpdatingDeviceNameFromStore;
    private string? _pendingSaveDirectory;
    private bool _isUpdatingAutoAccept;
    private bool _disposed;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSaveDeviceName))]
    [NotifyPropertyChangedFor(nameof(HasDeviceNameValidationError))]
    [NotifyPropertyChangedFor(nameof(DeviceNameValidationText))]
    private string _deviceNameInput;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSaveDeviceName))]
    private bool _isSavingDeviceName;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSuccessFeedback))]
    private string? _successFeedbackMessage;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasErrorFeedback))]
    private string? _errorFeedbackTitle;

    [ObservableProperty]
    private string _errorFeedbackDetail = string.Empty;

    public LocalizationService Loc => _store.Localization;
    public ObservableCollection<TrustedContactDto> TrustedContacts => _store.TrustedContacts;
    public ObservableCollection<OwnDeviceDto> OwnDevices => _store.OwnDevices;

    public bool HasSuccessFeedback => !string.IsNullOrWhiteSpace(SuccessFeedbackMessage);
    public bool HasErrorFeedback => !string.IsNullOrWhiteSpace(ErrorFeedbackTitle);
    public bool HasNoContacts => _store.TrustedContacts.Count == 0;
    public bool HasNoOwnDevices => _store.OwnDevices.Count == 0;

    public bool HasDeviceNameValidationError =>
        _isDeviceNameDirty && !SafeUrlHelper.TryValidateDeviceName(DeviceNameInput, out _);

    public string DeviceNameValidationText =>
        HasDeviceNameValidationError ? Loc.Get("SettingsDeviceNameInvalidWhy") : string.Empty;

    public bool CanSaveDeviceName =>
        !IsSavingDeviceName
        && SafeUrlHelper.TryValidateDeviceName(DeviceNameInput, out var trimmed)
        && !string.Equals(trimmed, _store.Settings.DeviceName, StringComparison.Ordinal);

    public bool AutoStart
    {
        get => _store.Settings.AutoStart;
        set
        {
            if (_store.Settings.AutoStart == value)
                return;

            ClearFeedback();
            if (!_store.SetAutoStart(value, out var error))
            {
                if (error is not null)
                    ShowRpcError(error);
                // Re-raise so ToggleSwitch snaps back to actual registry state
                OnPropertyChanged();
                return;
            }
            OnPropertyChanged();
        }
    }

    public int CloseBehaviorIndex
    {
        get => _store.Settings.MinimizeToTrayOnClose ? 0 : 1;
        set
        {
            if (value < 0 || value > 1) return;
            var minimize = value != 1;
            if (_store.Settings.MinimizeToTrayOnClose == minimize)
                return;
            _store.Settings.MinimizeToTrayOnClose = minimize;
            _store.SaveSettings();
            OnPropertyChanged();
        }
    }

    public string SaveDirectory
    {
        get => _store.Settings.SaveDirectory;
        set
        {
            if (string.Equals(_store.Settings.SaveDirectory, value, StringComparison.OrdinalIgnoreCase))
                return;
            ClearFeedback();
            _pendingSaveDirectory = value;
            _store.Settings.SaveDirectory = value;
            _store.SaveSettings();
            OnPropertyChanged();
        }
    }

    public bool AutoOpenFolderOnComplete
    {
        get => _store.Settings.AutoOpenFolderOnComplete;
        set
        {
            if (_store.Settings.AutoOpenFolderOnComplete == value) return;
            _store.Settings.AutoOpenFolderOnComplete = value;
            _store.SaveSettings();
            OnPropertyChanged();
        }
    }

    public bool AutoCopyImageToClipboard
    {
        get => _store.Settings.AutoCopyImageToClipboard;
        set
        {
            if (_store.Settings.AutoCopyImageToClipboard == value) return;
            _store.Settings.AutoCopyImageToClipboard = value;
            _store.SaveSettings();
            OnPropertyChanged();
        }
    }

    public bool CompactProgressCapsule
    {
        get => _store.Settings.CompactProgressCapsule;
        set
        {
            if (_store.Settings.CompactProgressCapsule == value) return;
            _store.Settings.CompactProgressCapsule = value;
            _store.SaveSettings();
            OnPropertyChanged();
        }
    }

    public int ThemeIndex
    {
        get => (int)_store.Settings.Theme;
        set
        {
            if (value < 0 || value > 2 || (int)_store.Settings.Theme == value) return;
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
            if (value < 0 || value > 1 || (int)_store.Settings.AccentColor == value) return;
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
            if (value < 0 || value > 2 || (int)_store.Settings.Language == value) return;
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
            if (value < 0 || value > 3 || (int)_store.Settings.TransferCardCorner == value) return;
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
            var mode = (ServiceVisibilityMode)value;
            if (_store.Settings.DefaultVisibility == mode) return;
            _store.Settings.DefaultVisibility = mode;
            _store.SaveSettings();
            OnPropertyChanged();
            _ = ApplyDefaultVisibilityAsync(mode);
        }
    }

    public bool AllowPcieTakeover
    {
        get => _store.Settings.AllowPcieTakeover;
        set
        {
            if (_store.Settings.AllowPcieTakeover == value)
                return;
            _store.Settings.AllowPcieTakeover = value;
            if (!value && _store.Settings.AllowExperimentalTier3)
            {
                _store.Settings.AllowExperimentalTier3 = false;
                OnPropertyChanged(nameof(AllowExperimentalTier3));
            }
            _store.SaveSettings();
            _store.NotifyAllowPcieTakeoverChanged();
            OnPropertyChanged();
        }
    }

    public bool AllowExperimentalTier3
    {
        get => _store.Settings.AllowExperimentalTier3;
        set
        {
            if (_store.Settings.AllowExperimentalTier3 == value)
                return;
            _store.Settings.AllowExperimentalTier3 = value;
            if (value && !_store.Settings.AllowPcieTakeover)
            {
                _store.Settings.AllowPcieTakeover = true;
                OnPropertyChanged(nameof(AllowPcieTakeover));
            }
            _store.SaveSettings();
            _store.NotifyAllowExperimentalTier3Changed();
            OnPropertyChanged();
        }
    }

    public bool AutoReleaseEnabled
    {
        get => _store.Settings.AutoReleaseEnabled;
        set
        {
            if (_store.Settings.AutoReleaseEnabled == value)
                return;
            _ = ApplyAutoReleasePolicyAsync(value, _store.Settings.AutoReleaseIdleSecs);
        }
    }

    public int AutoReleaseIdleIndex
    {
        get => MapIdleSecsToPresetIndex(_store.Settings.AutoReleaseIdleSecs);
        set
        {
            if (value < 0 || value >= AutoReleaseIdlePresets.Length)
                return;
            var secs = AutoReleaseIdlePresets[value];
            if (_store.Settings.AutoReleaseIdleSecs == secs)
                return;
            _ = ApplyAutoReleasePolicyAsync(_store.Settings.AutoReleaseEnabled, secs);
        }
    }

    public bool AutoAcceptOwnDevices
    {
        get => _store.Settings.AutoAcceptOwnDevices;
        set
        {
            if (_isUpdatingAutoAccept || _store.Settings.AutoAcceptOwnDevices == value)
                return;
            if (!IsAppleIdSignedIn && value)
            {
                OnPropertyChanged();
                return;
            }
            _ = ApplyAutoAcceptOwnDevicesAsync(value);
        }
    }

    public bool IsAppleIdSignedIn => _store.Settings.AppleIdSignedIn;

    public string AppleIdStatusText => _store.Settings.AppleIdSignedIn
        ? Loc.Format(
            "SettingsAppleIdSignedInFmt",
            _store.Settings.AppleIdAccountHint ?? "Apple ID",
            _store.Settings.AppleIdOwnDeviceCount,
            _store.TrustedContacts.Count)
        : Loc.Get("SettingsAppleIdSignedOut");

    public SettingsViewModel(AppStateStore store)
    {
        _store = store;
        _deviceNameInput = store.Settings.DeviceName;
        _store.Localization.LanguageChanged += OnLanguageChanged;
        _store.PropertyChanged += OnStorePropertyChanged;
        _store.TrustedContacts.CollectionChanged += OnContactsChanged;
        _store.OwnDevices.CollectionChanged += OnOwnDevicesChanged;
    }

    partial void OnDeviceNameInputChanged(string value)
    {
        if (!_isUpdatingDeviceNameFromStore)
        {
            _isDeviceNameDirty = !string.Equals(value?.Trim(), _store.Settings.DeviceName, StringComparison.Ordinal);
        }
    }

    public async Task RefreshIdentityAsync()
    {
        await _store.RefreshIdentityAndContactsAsync();
        OnPropertyChanged(nameof(IsAppleIdSignedIn));
        OnPropertyChanged(nameof(AppleIdStatusText));
        OnPropertyChanged(nameof(HasNoContacts));
        OnPropertyChanged(nameof(HasNoOwnDevices));
    }

    public async Task ChangeSaveDirectoryAsync(string folderPath)
    {
        if (string.IsNullOrWhiteSpace(folderPath))
            return;

        ClearFeedback();
        var result = await _store.SetSaveDirectoryAsync(folderPath);
        if (result.Success && result.Value is not null)
        {
            OnPropertyChanged(nameof(SaveDirectory));
            ShowSuccess(Loc.Format("SettingsSaveDirSavedFmt", result.Value.ReceiveDir));
        }
        else if (result.Error is not null)
        {
            if (result.Error.Code == ServiceErrorCode.ServiceOffline)
            {
                OnPropertyChanged(nameof(SaveDirectory));
                ShowSuccess(Loc.Format("SettingsSaveDirSavedOfflineFmt", folderPath));
            }
            else
            {
                // Rollback display to current valid SaveDirectory
                OnPropertyChanged(nameof(SaveDirectory));
                ShowRpcError(result.Error);
            }
        }
    }

    [RelayCommand]
    public async Task SaveDeviceNameAsync()
    {
        if (!SafeUrlHelper.TryValidateDeviceName(DeviceNameInput, out var trimmed))
        {
            _isDeviceNameDirty = true;
            OnPropertyChanged(nameof(HasDeviceNameValidationError));
            OnPropertyChanged(nameof(DeviceNameValidationText));
            ShowError(
                Loc.Get("SettingsDeviceNameInvalidWhat"),
                $"{Loc.Get("SettingsDeviceNameInvalidWhy")}\n{Loc.Get("SettingsDeviceNameInvalidFix")}");
            return;
        }

        IsSavingDeviceName = true;
        ClearFeedback();
        try
        {
            var result = await _store.SetDeviceNameAsync(trimmed);
            if (result.Success && result.Value is not null)
            {
                SetDeviceNameInputFromStore(result.Value.DeviceName);
                ShowSuccess(Loc.Format("SettingsDeviceNameSavedFmt", result.Value.DeviceName));
            }
            else if (result.Error is not null)
            {
                if (result.Error.Code == ServiceErrorCode.ServiceOffline)
                {
                    SetDeviceNameInputFromStore(trimmed);
                    ShowSuccess(Loc.Format("SettingsDeviceNameSavedOfflineFmt", trimmed));
                }
                else
                {
                    // Revert input back to accepted device name on backend rejection
                    SetDeviceNameInputFromStore(_store.Settings.DeviceName);
                    ShowRpcError(result.Error);
                }
            }
            OnPropertyChanged(nameof(CanSaveDeviceName));
        }
        finally
        {
            IsSavingDeviceName = false;
        }
    }

    private async Task ApplyAutoReleasePolicyAsync(bool enabled, ulong idleSecs)
    {
        ClearFeedback();
        var result = await _store.SetAutoReleasePolicyAsync(enabled, idleSecs);
        if (result.Success && result.Value is not null)
        {
            var mins = Math.Max(1UL, result.Value.IdleSecs / 60UL);
            ShowSuccess(result.Value.Enabled
                ? Loc.Format("SettingsAutoReleaseSavedOnFmt", mins)
                : Loc.Get("SettingsAutoReleaseSavedOff"));
        }
        else if (result.Error is not null && result.Error.Code != ServiceErrorCode.ServiceOffline)
        {
            ShowRpcError(result.Error);
        }
        OnPropertyChanged(nameof(AutoReleaseEnabled));
        OnPropertyChanged(nameof(AutoReleaseIdleIndex));
    }

    private async Task ApplyDefaultVisibilityAsync(ServiceVisibilityMode mode)
    {
        ClearFeedback();
        var modeLabel = FormatVisibilityLabel(mode);
        if (_store.IsServiceConnected)
        {
            var ok = await _store.SetVisibilityAsync(mode, promptContactsIfEmpty: false);
            if (ok)
            {
                ShowSuccess(Loc.Format("SettingsDefaultVisibilitySavedFmt", modeLabel));
            }
            else if (_store.LastError is not null)
            {
                ShowRpcError(_store.LastError);
            }
        }
        else
        {
            ShowSuccess(Loc.Format("SettingsDefaultVisibilitySavedOfflineFmt", modeLabel));
        }
    }

    private async Task ApplyAutoAcceptOwnDevicesAsync(bool enabled)
    {
        _isUpdatingAutoAccept = true;
        ClearFeedback();
        try
        {
            var result = await _store.SetAutoAcceptOwnDevicesAsync(enabled);
            if (result.Success && result.Value is not null)
            {
                var confirmed = result.Value.AutoAcceptOwnDevices;
                ShowSuccess(confirmed
                    ? Loc.Get("SettingsAutoAcceptSavedOn")
                    : Loc.Get("SettingsAutoAcceptSavedOff"));
            }
            else if (result.Error is not null)
            {
                ShowRpcError(result.Error);
            }
        }
        finally
        {
            _isUpdatingAutoAccept = false;
            OnPropertyChanged(nameof(AutoAcceptOwnDevices));
        }
    }

    private string FormatVisibilityLabel(ServiceVisibilityMode mode) => mode switch
    {
        ServiceVisibilityMode.ContactsOnly => Loc.Get("VisibilityContactsOnly"),
        ServiceVisibilityMode.Everyone => Loc.Get("VisibilityEveryone10Min"),
        _ => Loc.Get("VisibilityOff"),
    };

    private static string FormatDialogError(UserFriendlyError? error, LocalizationService loc)
    {
        if (error is null)
            return loc.Get("SettingsDialogOperationFailed");

        var parts = new List<string>(3);
        if (!string.IsNullOrWhiteSpace(error.WhatHappened)) parts.Add(error.WhatHappened);
        if (!string.IsNullOrWhiteSpace(error.Why)) parts.Add(error.Why);
        if (!string.IsNullOrWhiteSpace(error.HowToFix)) parts.Add(error.HowToFix);
        return parts.Count > 0 ? string.Join("\n", parts) : loc.Get("SettingsDialogOperationFailed");
    }

    public async Task<(bool Success, string? ErrorMessage)> SignInIdentityForDialogAsync(SignInIdentityParams parameters)
    {
        ClearFeedback();
        parameters.AutoAcceptOwnDevices ??= AutoAcceptOwnDevices;
        var result = await _store.SignInIdentityAsync(parameters);
        if (result.Success && result.Value is not null)
        {
            if (parameters.AutoAcceptOwnDevices.HasValue
                && _store.Settings.AutoAcceptOwnDevices != parameters.AutoAcceptOwnDevices.Value)
            {
                _store.Settings.AutoAcceptOwnDevices = parameters.AutoAcceptOwnDevices.Value;
                _store.SaveSettings();
            }
            OnPropertyChanged(nameof(IsAppleIdSignedIn));
            OnPropertyChanged(nameof(AppleIdStatusText));
            OnPropertyChanged(nameof(AutoAcceptOwnDevices));
            ShowSuccess(Loc.Get("SettingsAppleIdSignInSuccess"));
            return (true, null);
        }

        return (false, FormatDialogError(result.Error, Loc));
    }

    public async Task<bool> SignInIdentityAsync(SignInIdentityParams parameters)
    {
        var (ok, _) = await SignInIdentityForDialogAsync(parameters);
        if (!ok && _store.LastError is not null)
            ShowRpcError(_store.LastError);
        return ok;
    }

    [RelayCommand]
    private async Task SignOutAppleIdAsync()
    {
        ClearFeedback();
        await _store.SignOutAppleIdAsync();
        OnPropertyChanged(nameof(IsAppleIdSignedIn));
        OnPropertyChanged(nameof(AppleIdStatusText));
        OnPropertyChanged(nameof(AutoAcceptOwnDevices));
        OnPropertyChanged(nameof(HasNoContacts));
        OnPropertyChanged(nameof(HasNoOwnDevices));
        if (!IsAppleIdSignedIn)
        {
            ShowSuccess(Loc.Get("SettingsAppleIdSignOutSuccess"));
        }
        else if (_store.LastError is not null)
        {
            ShowRpcError(_store.LastError);
        }
    }

    public async Task<(bool Success, string? ErrorMessage)> AddContactForDialogAsync(
        string label,
        string identifier,
        string kind,
        string? defaultCountryCode = null)
    {
        ClearFeedback();
        var result = await _store.AddContactAsync(label, identifier, kind, defaultCountryCode);
        if (result.Success && result.Value is not null)
        {
            ShowSuccess(Loc.Format("SettingsContactAddedFmt", result.Value.Label));
            return (true, null);
        }

        return (false, FormatDialogError(result.Error, Loc));
    }

    public async Task<bool> AddContactAsync(
        string label,
        string identifier,
        string kind,
        string? defaultCountryCode = null)
    {
        var (ok, _) = await AddContactForDialogAsync(label, identifier, kind, defaultCountryCode);
        if (!ok && _store.LastError is not null)
            ShowRpcError(_store.LastError);
        return ok;
    }

    public async Task RemoveContactAsync(string hashHex)
    {
        if (string.IsNullOrWhiteSpace(hashHex))
            return;

        ClearFeedback();
        var result = await _store.RemoveContactAsync(hashHex);
        if (result.Success)
        {
            ShowSuccess(Loc.Get("SettingsContactRemoved"));
        }
        else if (result.Error is not null)
        {
            ShowRpcError(result.Error);
        }
    }

    public async Task<(bool Success, string? ErrorMessage)> RegisterOwnDeviceForDialogAsync(
        string deviceName,
        string certPem)
    {
        ClearFeedback();
        var result = await _store.RegisterOwnDeviceAsync(deviceName, certPem);
        if (result.Success && result.Value is not null)
        {
            ShowSuccess(Loc.Format("SettingsOwnDeviceAddedFmt", result.Value.DeviceName));
            return (true, null);
        }

        return (false, FormatDialogError(result.Error, Loc));
    }

    public async Task<bool> RegisterOwnDeviceAsync(string deviceName, string certPem)
    {
        var (ok, _) = await RegisterOwnDeviceForDialogAsync(deviceName, certPem);
        if (!ok && _store.LastError is not null)
            ShowRpcError(_store.LastError);
        return ok;
    }

    public async Task RemoveOwnDeviceAsync(string certFingerprintSha256)
    {
        if (string.IsNullOrWhiteSpace(certFingerprintSha256))
            return;

        ClearFeedback();
        var result = await _store.RemoveOwnDeviceAsync(certFingerprintSha256);
        if (result.Success)
        {
            ShowSuccess(Loc.Get("SettingsOwnDeviceRemoved"));
        }
        else if (result.Error is not null)
        {
            ShowRpcError(result.Error);
        }
    }

    public void ClearSuccessFeedback() => SuccessFeedbackMessage = null;

    public void ClearErrorFeedback()
    {
        ErrorFeedbackTitle = null;
        ErrorFeedbackDetail = string.Empty;
    }

    private void ClearFeedback()
    {
        _pendingSaveDirectory = null;
        SuccessFeedbackMessage = null;
        ErrorFeedbackTitle = null;
        ErrorFeedbackDetail = string.Empty;
    }

    private void ShowSuccess(string message)
    {
        ErrorFeedbackTitle = null;
        ErrorFeedbackDetail = string.Empty;
        SuccessFeedbackMessage = message;
    }

    private void ShowError(string title, string detail)
    {
        SuccessFeedbackMessage = null;
        ErrorFeedbackTitle = title;
        ErrorFeedbackDetail = detail;
    }

    private void ShowRpcError(UserFriendlyError error)
    {
        ShowError(error.WhatHappened, $"{error.Why}\n{error.HowToFix}");
    }

    private void SetDeviceNameInputFromStore(string value)
    {
        _isUpdatingDeviceNameFromStore = true;
        try
        {
            DeviceNameInput = value;
            _isDeviceNameDirty = false;
        }
        finally
        {
            _isUpdatingDeviceNameFromStore = false;
        }
        OnPropertyChanged(nameof(HasDeviceNameValidationError));
        OnPropertyChanged(nameof(DeviceNameValidationText));
        OnPropertyChanged(nameof(CanSaveDeviceName));
    }

    private static int MapIdleSecsToPresetIndex(ulong idleSecs)
    {
        var bestIdx = 2; // 300s (5m) default
        var bestDiff = ulong.MaxValue;
        for (var i = 0; i < AutoReleaseIdlePresets.Length; i++)
        {
            var preset = AutoReleaseIdlePresets[i];
            var diff = preset >= idleSecs ? preset - idleSecs : idleSecs - preset;
            if (diff < bestDiff)
            {
                bestDiff = diff;
                bestIdx = i;
            }
        }
        return bestIdx;
    }

    private void OnLanguageChanged(object? sender, string locale) =>
        OnPropertyChanged(string.Empty);

    private void OnStorePropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(AppStateStore.LastError) or nameof(AppStateStore.Settings) or "")
        {
            if (_pendingSaveDirectory is not null)
            {
                var rolledBack = !string.Equals(
                    _store.Settings.SaveDirectory,
                    _pendingSaveDirectory,
                    StringComparison.OrdinalIgnoreCase);

                if (_store.LastError is not null
                    && (rolledBack || e.PropertyName == nameof(AppStateStore.LastError)))
                {
                    ShowRpcError(_store.LastError);
                    _pendingSaveDirectory = null;
                }
                else if (e.PropertyName == nameof(AppStateStore.LastError) && _store.LastError is null)
                {
                    _pendingSaveDirectory = null;
                }
            }
        }

        if (e.PropertyName is nameof(AppStateStore.Settings) or "")
        {
            // Never overwrite user's in-progress device name edit during periodic status refreshes
            if (!IsSavingDeviceName
                && !_isDeviceNameDirty
                && !string.Equals(DeviceNameInput, _store.Settings.DeviceName, StringComparison.Ordinal))
            {
                SetDeviceNameInputFromStore(_store.Settings.DeviceName);
            }

            OnPropertyChanged(nameof(CanSaveDeviceName));
            OnPropertyChanged(nameof(SaveDirectory));
            OnPropertyChanged(nameof(AutoStart));
            OnPropertyChanged(nameof(CloseBehaviorIndex));
            OnPropertyChanged(nameof(DefaultVisibilityIndex));
            OnPropertyChanged(nameof(AllowPcieTakeover));
            OnPropertyChanged(nameof(AllowExperimentalTier3));
            OnPropertyChanged(nameof(AutoReleaseEnabled));
            OnPropertyChanged(nameof(AutoReleaseIdleIndex));
            OnPropertyChanged(nameof(IsAppleIdSignedIn));
            OnPropertyChanged(nameof(AppleIdStatusText));
            OnPropertyChanged(nameof(AutoAcceptOwnDevices));
        }
    }

    private void OnContactsChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        OnPropertyChanged(nameof(HasNoContacts));
        OnPropertyChanged(nameof(AppleIdStatusText));
    }

    private void OnOwnDevicesChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        OnPropertyChanged(nameof(HasNoOwnDevices));
        OnPropertyChanged(nameof(AppleIdStatusText));
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _store.Localization.LanguageChanged -= OnLanguageChanged;
        _store.PropertyChanged -= OnStorePropertyChanged;
        _store.TrustedContacts.CollectionChanged -= OnContactsChanged;
        _store.OwnDevices.CollectionChanged -= OnOwnDevicesChanged;
    }
}
