// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.ObjectModel;
using System.IO;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using JustDrop.App.Models;
using JustDrop.App.Services;

namespace JustDrop.App.ViewModels;

/// <summary>
/// ViewModel for <c>CompatibilityPage</c>: one-click refresh calling <c>RunDiagnostics</c>,
/// 3-part verdict badge, Tier 1–4 wireless adapter cards, BLE capability card, and
/// one-click <c>ExportRedactedDiagnostics</c> (<c>docs/COMPATIBILITY.md</c> §3).
/// </summary>
public sealed partial class CompatibilityViewModel : ObservableObject
{
    private readonly AppStateStore _store;

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private string _verdictBadgeText = string.Empty;

    [ObservableProperty]
    private string _osSummaryText = string.Empty;

    [ObservableProperty]
    private string _bleSummaryText = string.Empty;

    [ObservableProperty]
    private string _blePeripheralText = string.Empty;

    [ObservableProperty]
    private string _bleOffloadText = string.Empty;

    [ObservableProperty]
    private string _bleRadioText = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasExportFeedback))]
    private string? _exportFeedbackText;

    public bool HasExportFeedback => !string.IsNullOrWhiteSpace(ExportFeedbackText);
    public bool HasRecommendedUsbSpecs => RecommendedUsbSpecs.Count > 0;

    public ObservableCollection<EvaluatedAdapter> Adapters { get; } = new();
    public ObservableCollection<GuidanceItem> GuidanceItems { get; } = new();
    public ObservableCollection<RecommendedUsbSpec> RecommendedUsbSpecs { get; } = new();

    public LocalizationService Loc => _store.Localization;
    public UserFriendlyError? LastError => _store.LastError;
    public bool HasError => _store.LastError is not null;

    public CompatibilityViewModel(AppStateStore store)
    {
        _store = store;
        _store.Localization.LanguageChanged += (_, _) => ApplyReport(_store.LastDiagnostics);
        if (_store.LastDiagnostics is not null)
        {
            ApplyReport(_store.LastDiagnostics);
        }
    }

    [RelayCommand]
    public async Task RefreshDiagnosticsAsync()
    {
        IsBusy = true;
        ExportFeedbackText = null;
        try
        {
            var result = await _store.RunDiagnosticsAsync(m1UsbOnly: false);
            ApplyReport(result);
            OnPropertyChanged(nameof(LastError));
            OnPropertyChanged(nameof(HasError));
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private async Task ExportRedactedDiagnosticsAsync()
    {
        IsBusy = true;
        try
        {
            var exported = await _store.ExportRedactedDiagnosticsAsync();
            if (exported is not null)
            {
                var targetDir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                    $"JustDrop-Diagnostics-{DateTime.Now:yyyyMMdd-HHmmss}");
                Directory.CreateDirectory(targetDir);
                await File.WriteAllTextAsync(Path.Combine(targetDir, "diagnostic-report.json"), exported.Json);
                await File.WriteAllTextAsync(Path.Combine(targetDir, "diagnostic-summary.md"), exported.Markdown);
                ExportFeedbackText = Loc.Format("CompatExportSuccessFmt", targetDir);
            }
            OnPropertyChanged(nameof(LastError));
            OnPropertyChanged(nameof(HasError));
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private async Task EnableRecommendedRadioAsync(bool allowPcie)
    {
        await _store.SetAirDropEnabledAsync(true, allowPcieOverride: allowPcie);
        OnPropertyChanged(nameof(LastError));
        OnPropertyChanged(nameof(HasError));
    }

    public string FormatTierLabel(string tier) => tier switch
    {
        "tier1" => Loc.Get("CompatTier1Label"),
        "tier2" => Loc.Get("CompatTier2Label"),
        "tier3" => Loc.Get("CompatTier3Label"),
        _ => Loc.Get("CompatTier4Label"),
    };

    private void ApplyReport(DiagnosticsRpcResult? result)
    {
        Adapters.Clear();
        GuidanceItems.Clear();
        RecommendedUsbSpecs.Clear();

        if (result is null)
        {
            VerdictBadgeText = Loc.Get("RadioStateOffline");
            return;
        }

        VerdictBadgeText = !string.IsNullOrWhiteSpace(result.VerdictBadge)
            ? result.VerdictBadge
            : result.Report.Verdict switch
            {
                "ready" => Loc.Get("CompatVerdictReady"),
                "receive_only" => Loc.Get("CompatVerdictReceiveOnly"),
                "unsupported_os" => Loc.Get("CompatVerdictUnsupportedOs"),
                _ => Loc.Get("CompatVerdictNeedsAdapter"),
            };

        var os = result.Report.Os;
        OsSummaryText = $"{os.ProductName} {os.Major}.{os.Minor}.{os.Build} ({os.Arch})";

        var ble = result.Report.Ble;
        BleSummaryText = ble.CanInitiateSend ? Loc.Get("CompatBleCanSend") : Loc.Get("CompatBleReceiveOnly");
        BleRadioText = ble.IsRadioOn ? Loc.Get("CompatBleRadioOn") : Loc.Get("CompatBleRadioOff");
        BlePeripheralText = ble.IsPeripheralRoleSupported ? Loc.Get("CompatBleSupported") : Loc.Get("CompatBleUnsupported");
        BleOffloadText = ble.IsAdvertisementOffloadSupported ? Loc.Get("CompatBleSupported") : Loc.Get("CompatBleUnsupported");

        foreach (var adapter in result.Report.Adapters)
            Adapters.Add(adapter);

        foreach (var g in result.Guidance)
            GuidanceItems.Add(g);

        foreach (var spec in result.Report.RecommendedUsbSpecs)
            RecommendedUsbSpecs.Add(spec);

        OnPropertyChanged(nameof(HasRecommendedUsbSpecs));
    }
}
