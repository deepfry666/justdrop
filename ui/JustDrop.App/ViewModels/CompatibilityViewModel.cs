// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using JustDrop.App.Models;
using JustDrop.App.Services;

namespace JustDrop.App.ViewModels;

/// <summary>
/// Presentation wrapper for an evaluated wireless adapter shown inside the collapsible
/// hardware details section on <c>CompatibilityPage</c>.
/// </summary>
public sealed class AdapterDisplayItem
{
    public string FriendlyName { get; init; } = string.Empty;
    public string Chipset { get; init; } = string.Empty;
    public bool ShowChipset { get; init; }
    public string HardwareIdDisplay { get; init; } = string.Empty;
    public string BusGlyph { get; init; } = "\uE701";
    public string TierBadgeText { get; init; } = string.Empty;
    public bool IsTier1 { get; init; }
    public bool IsTier2 { get; init; }
    public bool IsTier3 { get; init; }
    public bool IsTier4 { get; init; }
}

/// <summary>
/// ViewModel for <c>CompatibilityPage</c>: plain-language overall compatibility verdict,
/// quick Wi-Fi &amp; Bluetooth status cards (with direct <c>ms-settings:bluetooth</c> action when
/// Bluetooth is turned off), one-click enablement, exportable diagnostics with "Open Folder"
/// and write-error surfacing, offline empty state, and a default-collapsed hardware details expander.
/// </summary>
public sealed partial class CompatibilityViewModel : ObservableObject, IDisposable
{
    private enum PrimaryRadioActionKind
    {
        None,
        DedicatedUsb,
        BuiltInPcie,
        ExperimentalTier3Pcie,
    }

    private readonly AppStateStore _store;
    private PrimaryRadioActionKind _primaryActionKind = PrimaryRadioActionKind.None;
    private bool _disposed;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRunActions))]
    [NotifyPropertyChangedFor(nameof(CanExport))]
    [NotifyPropertyChangedFor(nameof(IsOfflineEmptyState))]
    private bool _isBusy;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanExport))]
    [NotifyPropertyChangedFor(nameof(IsOfflineEmptyState))]
    private bool _hasReport;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasAnyError))]
    [NotifyPropertyChangedFor(nameof(EffectiveErrorTitle))]
    [NotifyPropertyChangedFor(nameof(EffectiveErrorDetail))]
    private string? _localErrorTitle;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EffectiveErrorDetail))]
    private string _localErrorDetail = string.Empty;

    [ObservableProperty]
    private string _verdictBadgeText = string.Empty;

    [ObservableProperty]
    private string _verdictGlyph = "\uE950";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasVerdictNote))]
    private string _verdictNoteText = string.Empty;

    [ObservableProperty]
    private bool _isVerdictReady;

    [ObservableProperty]
    private bool _isVerdictWarning;

    [ObservableProperty]
    private bool _isVerdictError;

    [ObservableProperty]
    private bool _showPrimaryAction;

    [ObservableProperty]
    private bool _showBluetoothSettingsAction;

    [ObservableProperty]
    private bool _showStartBluetoothServiceAction;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasBleActionTip))]
    private string _bleActionTipText = string.Empty;

    [ObservableProperty]
    private bool _hasExperimentalTier3Adapter;

    [ObservableProperty]
    private string _primaryActionLabel = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CannotReceive))]
    private bool _canReceive;

    [ObservableProperty]
    private string _receiveStatusText = string.Empty;

    [ObservableProperty]
    private string _receiveDetailText = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CannotSend))]
    private bool _canSend;

    [ObservableProperty]
    private string _sendStatusText = string.Empty;

    [ObservableProperty]
    private string _sendDetailText = string.Empty;

    [ObservableProperty]
    private bool _hasBleActionSuccessFeedback;

    [ObservableProperty]
    private bool _hasBleActionWarningFeedback;

    [ObservableProperty]
    private string _bleActionFeedbackTitle = string.Empty;

    [ObservableProperty]
    private string _bleActionFeedbackMessage = string.Empty;

    [ObservableProperty]
    private string _wifiQuickSummaryText = string.Empty;

    [ObservableProperty]
    private string _osSummaryText = string.Empty;

    [ObservableProperty]
    private string _bleSummaryText = string.Empty;

    [ObservableProperty]
    private string _blePeripheralDisplay = string.Empty;

    [ObservableProperty]
    private string _bleOffloadDisplay = string.Empty;

    [ObservableProperty]
    private string _bleRadioText = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasExportFeedback))]
    private string? _exportFeedbackText;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasExportedFolder))]
    private string? _exportedFolderPath;

    public bool CanRunActions => !IsBusy;
    public bool CanExport => !IsBusy && HasReport;
    public bool IsOfflineEmptyState => !HasReport && !IsBusy;
    public bool HasAdaptersEmpty => HasReport && Adapters.Count == 0;
    public bool HasGuidance => HasReport && GuidanceItems.Count > 0;
    public bool HasRecommendedUsbSpecs => HasReport && RecommendedUsbSpecs.Count > 0;
    public bool HasVerdictNote => !string.IsNullOrWhiteSpace(VerdictNoteText);
    public bool HasBleActionTip => !string.IsNullOrWhiteSpace(BleActionTipText);
    public bool CannotReceive => !CanReceive;
    public bool CannotSend => !CanSend;
    public bool HasExportFeedback => !string.IsNullOrWhiteSpace(ExportFeedbackText);
    public bool HasExportedFolder => !string.IsNullOrWhiteSpace(ExportedFolderPath);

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
            }
            _store.SaveSettings();
            _store.NotifyAllowExperimentalTier3Changed();
            ApplyVerdictAndActionState(_store.LastDiagnostics);
            OnPropertyChanged();
        }
    }

    public ObservableCollection<AdapterDisplayItem> Adapters { get; } = new();
    public ObservableCollection<GuidanceItem> GuidanceItems { get; } = new();
    public ObservableCollection<RecommendedUsbSpec> RecommendedUsbSpecs { get; } = new();

    public LocalizationService Loc => _store.Localization;
    public UserFriendlyError? LastError => _store.LastError;
    public bool HasError => _store.LastError is not null;
    public string ErrorDetailMessage => LastError is null
        ? string.Empty
        : $"{LastError.Why}\n{LastError.HowToFix}";

    public bool HasAnyError => !string.IsNullOrWhiteSpace(LocalErrorTitle) || LastError is not null;
    public string EffectiveErrorTitle => !string.IsNullOrWhiteSpace(LocalErrorTitle)
        ? LocalErrorTitle
        : LastError?.WhatHappened ?? string.Empty;
    public string EffectiveErrorDetail => !string.IsNullOrWhiteSpace(LocalErrorTitle)
        ? LocalErrorDetail
        : ErrorDetailMessage;

    public CompatibilityViewModel(AppStateStore store)
    {
        _store = store;
        _store.Localization.LanguageChanged += OnLanguageChanged;
        _store.PropertyChanged += OnStorePropertyChanged;
        ApplyReport(_store.LastDiagnostics);
    }

    private void ClearLocalError()
    {
        LocalErrorTitle = null;
        LocalErrorDetail = string.Empty;
    }

    private void NotifyErrorProperties()
    {
        OnPropertyChanged(nameof(LastError));
        OnPropertyChanged(nameof(HasError));
        OnPropertyChanged(nameof(ErrorDetailMessage));
        OnPropertyChanged(nameof(HasAnyError));
        OnPropertyChanged(nameof(EffectiveErrorTitle));
        OnPropertyChanged(nameof(EffectiveErrorDetail));
    }

    [RelayCommand]
    public async Task RefreshDiagnosticsAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        ClearExportFeedback();
        ClearBleActionFeedback();
        ClearLocalError();
        try
        {
            var result = await _store.RunDiagnosticsAsync(
                m1UsbOnly: false,
                allowExperimentalTier3: _store.Settings.AllowExperimentalTier3);
            ApplyReport(result);
            NotifyErrorProperties();
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private async Task ExportRedactedDiagnosticsAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        ClearExportFeedback();
        ClearLocalError();
        try
        {
            var exported = await _store.ExportRedactedDiagnosticsAsync();
            if (exported is not null)
            {
                var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                if (string.IsNullOrWhiteSpace(baseDir))
                    baseDir = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);

                var targetDir = Path.Combine(
                    baseDir,
                    $"JustDrop-Diagnostics-{DateTime.Now:yyyyMMdd-HHmmss}");

                try
                {
                    Directory.CreateDirectory(targetDir);
                    await File.WriteAllTextAsync(Path.Combine(targetDir, "diagnostic-report.json"), exported.Json);
                    await File.WriteAllTextAsync(Path.Combine(targetDir, "diagnostic-summary.md"), exported.Markdown);
                    ExportedFolderPath = targetDir;
                    ExportFeedbackText = Loc.Format("CompatExportSuccessFmt", targetDir);
                }
                catch (Exception ex)
                {
                    ExportedFolderPath = null;
                    LocalErrorTitle = Loc.Get("CompatExportWriteFailedTitle");
                    LocalErrorDetail = Loc.Format(
                        "CompatExportWriteFailedDetailFmt",
                        targetDir,
                        LocalizationService.SanitizeErrorText(ex.Message));
                }
            }
            NotifyErrorProperties();
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private void OpenExportedFolder()
    {
        if (!string.IsNullOrWhiteSpace(ExportedFolderPath))
        {
            _store.OpenDownloadsFolder(ExportedFolderPath);
        }
    }

    [RelayCommand]
    private void OpenBluetoothSettings()
    {
        SafeUrlHelper.TryOpenWindowsSettings("ms-settings:bluetooth");
    }

    [RelayCommand]
    private async Task StartBluetoothServiceAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        ClearBleActionFeedback();
        ClearLocalError();
        try
        {
            var res = await _store.StartBluetoothServiceAsync();
            if (res.Success && res.Value is { } val)
            {
                if (val.DisabledByPolicy)
                {
                    HasBleActionWarningFeedback = true;
                    BleActionFeedbackTitle = Loc.Get("CompatBleStartDisabledTitle");
                    BleActionFeedbackMessage = Loc.Get("CompatBleStartDisabledMessage");
                }
                else if (val.Started)
                {
                    HasBleActionSuccessFeedback = true;
                    BleActionFeedbackTitle = Loc.Get("CompatBleStartSuccessTitle");
                    BleActionFeedbackMessage = val.AlreadyRunning
                        ? Loc.Get("CompatBleStartAlreadyRunningMessage")
                        : Loc.Get("CompatBleStartSuccessMessage");
                    var refreshed = await _store.RunDiagnosticsAsync(
                        m1UsbOnly: false,
                        allowExperimentalTier3: _store.Settings.AllowExperimentalTier3);
                    if (refreshed is not null)
                    {
                        ApplyReport(refreshed);
                    }
                }
                else
                {
                    HasBleActionWarningFeedback = true;
                    BleActionFeedbackTitle = Loc.Get("CompatBleStartFailedTitle");
                    BleActionFeedbackMessage = Loc.Get("CompatBleStartFailedMessage");
                }
            }
            else
            {
                HasBleActionWarningFeedback = true;
                BleActionFeedbackTitle = Loc.Get("CompatBleStartFailedTitle");
                BleActionFeedbackMessage = Loc.Get("CompatBleStartFailedMessage");
                NotifyErrorProperties();
            }
        }
        finally
        {
            IsBusy = false;
        }
    }

    public void ClearBleActionFeedback()
    {
        HasBleActionSuccessFeedback = false;
        HasBleActionWarningFeedback = false;
        BleActionFeedbackTitle = string.Empty;
        BleActionFeedbackMessage = string.Empty;
    }

    public void ClearExportFeedback()
    {
        ExportFeedbackText = null;
        ExportedFolderPath = null;
    }

    [RelayCommand]
    private async Task EnableRecommendedRadioAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        ClearLocalError();
        try
        {
            switch (_primaryActionKind)
            {
                case PrimaryRadioActionKind.ExperimentalTier3Pcie:
                    await _store.AuthorizeAndEnableExperimentalTier3Async();
                    break;
                case PrimaryRadioActionKind.BuiltInPcie:
                    await _store.AuthorizeAndEnablePcieAsync();
                    break;
                case PrimaryRadioActionKind.DedicatedUsb:
                    await _store.SetAirDropEnabledAsync(
                        true,
                        allowPcieOverride: false,
                        allowExperimentalTier3Override: false);
                    break;
                default:
                    break;
            }

            ApplyReport(_store.LastDiagnostics);
            OnPropertyChanged(nameof(AllowExperimentalTier3));
            NotifyErrorProperties();
        }
        finally
        {
            IsBusy = false;
        }
    }

    public string FormatTierBadge(string tier) => tier switch
    {
        "tier1" => Loc.Get("CompatTier1Badge"),
        "tier2" => Loc.Get("CompatTier2Badge"),
        "tier3" => Loc.Get("CompatTier3Badge"),
        _ => Loc.Get("CompatTier4Badge"),
    };

    private void OnLanguageChanged(object? sender, string locale)
    {
        ApplyReport(_store.LastDiagnostics);
        NotifyErrorProperties();
    }

    private void OnStorePropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(AppStateStore.LastError)
            or nameof(AppStateStore.RadioState)
            or nameof(AppStateStore.Settings)
            or nameof(AppStateStore.IsPcieAuthorizationRequired)
            or nameof(AppStateStore.IsExperimentalTier3AuthorizationRequired)
            or "")
        {
            ApplyVerdictAndActionState(_store.LastDiagnostics);
            OnPropertyChanged(nameof(AllowExperimentalTier3));
            NotifyErrorProperties();
        }
    }

    private void ApplyReport(DiagnosticsRpcResult? result)
    {
        Adapters.Clear();
        GuidanceItems.Clear();
        RecommendedUsbSpecs.Clear();

        HasReport = result is not null;
        ApplyVerdictAndActionState(result);

        if (result is null)
        {
            WifiQuickSummaryText = string.Empty;
            OsSummaryText = string.Empty;
            BleSummaryText = string.Empty;
            BleRadioText = string.Empty;
            BlePeripheralDisplay = string.Empty;
            BleOffloadDisplay = string.Empty;
            ShowBluetoothSettingsAction = false;
            ShowStartBluetoothServiceAction = false;
            BleActionTipText = string.Empty;
            CanReceive = false;
            ReceiveStatusText = string.Empty;
            ReceiveDetailText = string.Empty;
            CanSend = false;
            SendStatusText = string.Empty;
            SendDetailText = string.Empty;
            OnPropertyChanged(nameof(HasAdaptersEmpty));
            OnPropertyChanged(nameof(HasGuidance));
            OnPropertyChanged(nameof(HasRecommendedUsbSpecs));
            return;
        }

        var report = result.Report;
        var os = report.Os;
        OsSummaryText = $"{os.ProductName} (Build {os.Build}, {os.Arch})";

        WifiQuickSummaryText = report.RecommendedMode?.ToLowerInvariant() switch
        {
            "dedicated_usb" => Loc.Get("CompatWifiQuickUsb"),
            "built_in_on_demand" => Loc.Get("CompatWifiQuickBuiltIn"),
            "experimental_built_in" => Loc.Get("CompatWifiQuickCompat"),
            _ => Loc.Get("CompatWifiQuickUnsupported"),
        };

        var ble = report.Ble;
        var rootCause = ResolveBleRootCause(report);
        ShowStartBluetoothServiceAction = rootCause == "service_stopped";
        ShowBluetoothSettingsAction = rootCause == "radio_off";

        BleRadioText = rootCause switch
        {
            "ok" => Loc.Get("CompatBleRadioOn"),
            "radio_off" => Loc.Get("CompatBleRadioOff"),
            "service_stopped" => Loc.Get("CompatBleStatusServiceStopped"),
            "service_disabled_by_policy" => Loc.Get("CompatBleStatusPolicyDisabled"),
            "driver_missing" => Loc.Get("CompatBleStatusDriverMissing"),
            "device_disabled" => Loc.Get("CompatBleStatusDeviceDisabled"),
            "no_peripheral_role" => Loc.Get("CompatBleStatusUnsupported"),
            "no_hardware" => Loc.Get("CompatBleStatusNoHardware"),
            _ => Loc.Get("CompatBleStatusUnknown"),
        };
        BleSummaryText = rootCause switch
        {
            "ok" => Loc.Get("CompatBleSummaryOk"),
            "service_disabled_by_policy" => Loc.Get("CompatBleSummaryServiceDisabled"),
            "service_stopped" => Loc.Get("CompatBleSummaryServiceStopped"),
            "driver_missing" => Loc.Get("CompatBleSummaryDriverMissing"),
            "device_disabled" => Loc.Get("CompatBleSummaryDeviceDisabled"),
            "radio_off" => Loc.Get("CompatBleSummaryRadioOff"),
            "no_peripheral_role" => Loc.Get("CompatBleSummaryNoPeripheral"),
            "no_hardware" => Loc.Get("CompatBleSummaryNoHardware"),
            _ => Loc.Get("CompatBleSummaryUnknown"),
        };
        BleActionTipText = rootCause switch
        {
            "service_disabled_by_policy" => Loc.Get("CompatBleTipPolicyDisabled"),
            "driver_missing" => Loc.Get("CompatBleTipDriverMissing"),
            "device_disabled" => Loc.Get("CompatBleTipDeviceDisabled"),
            "no_peripheral_role" => Loc.Get("CompatBleTipNoPeripheral"),
            "no_hardware" => Loc.Get("CompatBleTipNoHardware"),
            "unknown" => Loc.Get("CompatBleTipUnknown"),
            _ => string.Empty,
        };

        var peripheralVal = ble.IsPeripheralRoleSupported ? Loc.Get("CompatBleSupported") : Loc.Get("CompatBleUnsupported");
        var offloadVal = ble.IsAdvertisementOffloadSupported ? Loc.Get("CompatBleSupported") : Loc.Get("CompatBleUnsupported");
        BlePeripheralDisplay = $"{Loc.Get("CompatBlePeripheralLabel")}: {peripheralVal}";
        BleOffloadDisplay = $"{Loc.Get("CompatBleOffloadLabel")}: {offloadVal}";

        foreach (var adapter in report.Adapters)
        {
            var tier = adapter.Tier?.ToLowerInvariant() ?? "tier4";
            var showChipset = !string.IsNullOrWhiteSpace(adapter.Chipset)
                && !string.Equals(adapter.Chipset.Trim(), adapter.FriendlyName.Trim(), StringComparison.OrdinalIgnoreCase);
            Adapters.Add(new AdapterDisplayItem
            {
                FriendlyName = adapter.FriendlyName,
                Chipset = adapter.Chipset,
                ShowChipset = showChipset,
                HardwareIdDisplay = adapter.HardwareIdDisplay,
                BusGlyph = adapter.BusGlyph,
                TierBadgeText = FormatTierBadge(tier),
                IsTier1 = tier == "tier1",
                IsTier2 = tier == "tier2",
                IsTier3 = tier == "tier3",
                IsTier4 = tier is not ("tier1" or "tier2" or "tier3"),
            });
        }

        foreach (var g in result.Guidance)
            GuidanceItems.Add(g);

        foreach (var spec in report.RecommendedUsbSpecs)
            RecommendedUsbSpecs.Add(spec);

        OnPropertyChanged(nameof(HasAdaptersEmpty));
        OnPropertyChanged(nameof(HasGuidance));
        OnPropertyChanged(nameof(HasRecommendedUsbSpecs));
    }

    private void ApplyVerdictAndActionState(DiagnosticsRpcResult? result)
    {
        if (result is null)
        {
            VerdictBadgeText = Loc.Get("RadioStateOffline");
            VerdictGlyph = "\uE7BA";
            VerdictNoteText = string.Empty;
            IsVerdictReady = false;
            IsVerdictWarning = true;
            IsVerdictError = false;
            ShowPrimaryAction = false;
            HasExperimentalTier3Adapter = false;
            PrimaryActionLabel = string.Empty;
            _primaryActionKind = PrimaryRadioActionKind.None;
            CanReceive = false;
            ReceiveStatusText = string.Empty;
            ReceiveDetailText = string.Empty;
            CanSend = false;
            SendStatusText = string.Empty;
            SendDetailText = string.Empty;
            return;
        }

        var report = result.Report;
        ApplyCapabilitySummary(report);
        var isBuiltInOnDemand = string.Equals(report.RecommendedMode, "built_in_on_demand", StringComparison.OrdinalIgnoreCase);
        var isExperimentalBuiltIn = string.Equals(report.RecommendedMode, "experimental_built_in", StringComparison.OrdinalIgnoreCase);
        var isDedicatedUsb = string.Equals(report.RecommendedMode, "dedicated_usb", StringComparison.OrdinalIgnoreCase);
        var isUnsupportedOs = string.Equals(report.Verdict, "unsupported_os", StringComparison.OrdinalIgnoreCase);
        var needsPcieAuth = isBuiltInOnDemand
            && report.Verdict is "ready" or "receive_only"
            && !_store.Settings.AllowPcieTakeover;

        HasExperimentalTier3Adapter = isExperimentalBuiltIn && !isUnsupportedOs;

        if (needsPcieAuth)
        {
            VerdictBadgeText = report.Verdict == "ready"
                ? Loc.Get("CompatVerdictPcieAuthRequired")
                : Loc.Get("CompatVerdictPcieAuthReceiveOnly");
            VerdictGlyph = "\uE7BA";
            VerdictNoteText = Loc.Get("CompatVerdictPcieAuthNote");
            IsVerdictReady = false;
            IsVerdictWarning = true;
            IsVerdictError = false;
        }
        else if (isExperimentalBuiltIn && !isUnsupportedOs)
        {
            if (_store.Settings.AllowExperimentalTier3)
            {
                VerdictBadgeText = report.Ble.CanInitiateSend
                    ? Loc.Get("CompatVerdictExperimentalTier3Ready")
                    : Loc.Get("CompatVerdictReceiveOnly");
                VerdictNoteText = Loc.Get("CompatVerdictExperimentalTier3AuthorizedNote");
            }
            else
            {
                VerdictBadgeText = report.Ble.CanInitiateSend
                    ? Loc.Get("CompatVerdictExperimentalTier3AuthRequired")
                    : Loc.Get("CompatVerdictExperimentalTier3AuthReceiveOnly");
                VerdictNoteText = Loc.Get("CompatVerdictExperimentalTier3Note");
            }
            VerdictGlyph = "\uE7BA";
            IsVerdictReady = false;
            IsVerdictWarning = true;
            IsVerdictError = false;
        }
        else
        {
            VerdictBadgeText = report.Verdict switch
            {
                "ready" => Loc.Get("CompatVerdictReady"),
                "receive_only" => Loc.Get("CompatVerdictReceiveOnly"),
                "experimental_available" => Loc.Get("CompatVerdictExperimentalAvailable"),
                "unsupported_os" => Loc.Get("CompatVerdictUnsupportedOs"),
                _ => Loc.Get("CompatVerdictNeedsAdapter"),
            };
            VerdictGlyph = report.Verdict switch
            {
                "ready" => "\uE73E",
                "receive_only" or "experimental_available" => "\uE7BA",
                _ => "\uEA39",
            };
            VerdictNoteText = string.Empty;
            IsVerdictReady = report.Verdict == "ready";
            IsVerdictWarning = report.Verdict is "receive_only" or "experimental_available";
            IsVerdictError = report.Verdict is not ("ready" or "receive_only" or "experimental_available");
        }

        if (_store.IsAirDropEnabled)
        {
            ShowPrimaryAction = false;
            PrimaryActionLabel = string.Empty;
            _primaryActionKind = PrimaryRadioActionKind.None;
        }
        else if (isDedicatedUsb && !report.ModeswitchRequired && report.Verdict is "ready" or "receive_only")
        {
            ShowPrimaryAction = true;
            PrimaryActionLabel = Loc.Get("CompatEnableUsbBtn");
            _primaryActionKind = PrimaryRadioActionKind.DedicatedUsb;
        }
        else if (isBuiltInOnDemand && report.Verdict is "ready" or "receive_only")
        {
            ShowPrimaryAction = true;
            PrimaryActionLabel = _store.Settings.AllowPcieTakeover
                ? Loc.Get("CompatEnablePcieAuthorizedBtn")
                : Loc.Get("CompatEnablePcieBtn");
            _primaryActionKind = PrimaryRadioActionKind.BuiltInPcie;
        }
        else if (isExperimentalBuiltIn && !isUnsupportedOs)
        {
            ShowPrimaryAction = true;
            PrimaryActionLabel = _store.Settings.AllowExperimentalTier3
                ? Loc.Get("CompatEnableExperimentalTier3AuthorizedBtn")
                : Loc.Get("CompatEnableExperimentalTier3Btn");
            _primaryActionKind = PrimaryRadioActionKind.ExperimentalTier3Pcie;
        }
        else
        {
            ShowPrimaryAction = false;
            PrimaryActionLabel = string.Empty;
            _primaryActionKind = PrimaryRadioActionKind.None;
        }
    }

    private static string ResolveBleRootCause(DiagnosticReport report)
    {
        var raw = !string.IsNullOrWhiteSpace(report.Ble.RootCause)
            ? report.Ble.RootCause
            : report.BleRootCause;
        return string.IsNullOrWhiteSpace(raw)
            ? (report.Ble.CanInitiateSend ? "ok" : "unknown")
            : raw.Trim().ToLowerInvariant();
    }

    private void ApplyCapabilitySummary(DiagnosticReport report)
    {
        var caps = report.Capabilities;
        var rootCause = ResolveBleRootCause(report);
        var isExperimentalBuiltIn = string.Equals(report.RecommendedMode, "experimental_built_in", StringComparison.OrdinalIgnoreCase);
        var isUnsupportedOs = string.Equals(report.Verdict, "unsupported_os", StringComparison.OrdinalIgnoreCase);

        bool canReceive;
        string? recvReason;
        bool canSend;
        string? sendReason;

        if (!isUnsupportedOs && isExperimentalBuiltIn)
        {
            if (_store.Settings.AllowExperimentalTier3)
            {
                canReceive = true;
                recvReason = null;
                sendReason = MapRootCauseToBlockedReason(rootCause);
                canSend = sendReason is null;
            }
            else
            {
                canReceive = false;
                recvReason = "experimental_opt_in_required";
                canSend = false;
                sendReason = MapRootCauseToBlockedReason(rootCause) ?? "experimental_opt_in_required";
            }
        }
        else
        {
            canReceive = caps.CanReceive;
            recvReason = caps.ReceiveBlockedReason;
            canSend = caps.CanSend;
            sendReason = caps.SendBlockedReason;
        }

        CanReceive = canReceive;
        ReceiveStatusText = canReceive
            ? Loc.Get("CompatCapabilityAvailable")
            : Loc.Get("CompatCapabilityUnavailable");
        ReceiveDetailText = canReceive
            ? Loc.Get("CompatCapReceiveReadyDetail")
            : FormatBlockedReason(recvReason, isReceive: true);

        CanSend = canSend;
        SendStatusText = canSend
            ? Loc.Get("CompatCapabilityAvailable")
            : Loc.Get("CompatCapabilityUnavailable");
        SendDetailText = canSend
            ? Loc.Get("CompatCapSendReadyDetail")
            : FormatBlockedReason(sendReason, isReceive: false);
    }

    private static string? MapRootCauseToBlockedReason(string rootCause) => rootCause switch
    {
        "ok" => null,
        "service_disabled_by_policy" => "ble_service_disabled_by_policy",
        "service_stopped" => "ble_service_stopped",
        "driver_missing" => "ble_driver_missing",
        "device_disabled" => "ble_device_disabled",
        "radio_off" => "ble_radio_off",
        "no_peripheral_role" => "ble_no_peripheral_role",
        "no_hardware" => "ble_no_hardware",
        _ => "ble_unknown",
    };

    private string FormatBlockedReason(string? reason, bool isReceive) => reason?.ToLowerInvariant() switch
    {
        "unsupported_os" => Loc.Get("CompatCapReasonUnsupportedOs"),
        "no_compatible_wifi_adapter" => Loc.Get("CompatCapReasonNoWifi"),
        "experimental_opt_in_required" => Loc.Get("CompatCapReasonExperimentalOptIn"),
        "modeswitch_required" => Loc.Get("CompatCapReasonModeswitch"),
        "ble_service_disabled_by_policy" => Loc.Get("CompatCapReasonBlePolicyDisabled"),
        "ble_service_stopped" => Loc.Get("CompatCapReasonBleServiceStopped"),
        "ble_driver_missing" => Loc.Get("CompatCapReasonBleDriverMissing"),
        "ble_device_disabled" => Loc.Get("CompatCapReasonBleDeviceDisabled"),
        "ble_radio_off" => Loc.Get("CompatCapReasonBleRadioOff"),
        "ble_no_peripheral_role" => Loc.Get("CompatCapReasonBleNoPeripheral"),
        "ble_no_hardware" => Loc.Get("CompatCapReasonBleNoHardware"),
        "ble_unknown" => Loc.Get("CompatCapReasonBleUnknown"),
        _ => isReceive
            ? Loc.Get("CompatCapReceiveBlockedFallback")
            : Loc.Get("CompatCapSendBlockedFallback"),
    };

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _store.Localization.LanguageChanged -= OnLanguageChanged;
        _store.PropertyChanged -= OnStorePropertyChanged;
    }
}
