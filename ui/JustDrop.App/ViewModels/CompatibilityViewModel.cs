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
    private bool _hasExperimentalTier3Adapter;

    [ObservableProperty]
    private string _primaryActionLabel = string.Empty;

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
        ClearLocalError();
        try
        {
            var result = await _store.RunDiagnosticsAsync(m1UsbOnly: false);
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
        BleSummaryText = ble.CanInitiateSend ? Loc.Get("CompatBleCanSend") : Loc.Get("CompatBleReceiveOnly");
        BleRadioText = ble.IsRadioOn ? Loc.Get("CompatBleRadioOn") : Loc.Get("CompatBleRadioOff");
        ShowBluetoothSettingsAction = !ble.IsRadioOn || ble.BluetoothServiceRunning == false;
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
            return;
        }

        var report = result.Report;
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
                "unsupported_os" => Loc.Get("CompatVerdictUnsupportedOs"),
                _ => Loc.Get("CompatVerdictNeedsAdapter"),
            };
            VerdictGlyph = report.Verdict switch
            {
                "ready" => "\uE73E",
                "receive_only" => "\uE7BA",
                _ => "\uEA39",
            };
            VerdictNoteText = string.Empty;
            IsVerdictReady = report.Verdict == "ready";
            IsVerdictWarning = report.Verdict == "receive_only";
            IsVerdictError = report.Verdict is not ("ready" or "receive_only");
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

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _store.Localization.LanguageChanged -= OnLanguageChanged;
        _store.PropertyChanged -= OnStorePropertyChanged;
    }
}
