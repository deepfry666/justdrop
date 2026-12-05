// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using JustDrop.App.Models;
using JustDrop.App.Services;

namespace JustDrop.App.ViewModels;

/// <summary>
/// ViewModel for <c>AboutPage</c>: version (<c>0.1.0-alpha.1</c>), update check,
/// open-source license notices, privacy statement, and one-click <c>RestoreWifi</c>.
/// </summary>
public sealed partial class AboutViewModel : ObservableObject
{
    private readonly AppStateStore _store;

    [ObservableProperty]
    private bool _isRestoringWifi;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasActionFeedback))]
    private string? _actionFeedbackMessage;

    public bool HasActionFeedback => !string.IsNullOrWhiteSpace(ActionFeedbackMessage);

    public LocalizationService Loc => _store.Localization;
    public string VersionText => Loc.Get("AboutVersionValue");
    public UserFriendlyError? LastError => _store.LastError;
    public bool HasError => _store.LastError is not null;

    public AboutViewModel(AppStateStore store)
    {
        _store = store;
        _store.Localization.LanguageChanged += (_, _) => OnPropertyChanged(string.Empty);
    }

    [RelayCommand]
    private void CheckForUpdates()
    {
        ActionFeedbackMessage = Loc.Get("AboutUpdateUpToDate");
    }

    [RelayCommand]
    private async Task RestoreWifiAsync()
    {
        IsRestoringWifi = true;
        ActionFeedbackMessage = null;
        try
        {
            var report = await _store.RestoreWifiAsync();
            if (report is not null)
            {
                ActionFeedbackMessage = Loc.IsChinese ? report.SummaryZh : report.SummaryEn;
            }
            OnPropertyChanged(nameof(LastError));
            OnPropertyChanged(nameof(HasError));
        }
        finally
        {
            IsRestoringWifi = false;
        }
    }
}
