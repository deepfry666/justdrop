// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System.Collections.Generic;
using System.ComponentModel;
using System.Threading.Tasks;
using JustDrop.App.Models;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using WinRT.Interop;

namespace JustDrop.App.Views;

/// <summary>
/// Edge-to-edge Acrylic device-discovery radar launched from File Explorer right-click
/// ("Send with JustDrop"), tray drag-and-drop, Send Folder, or Send Link, featuring
/// concentric AirDrop pulse rings, per-device Apple icons, and staggered fade-in peer rows.
/// </summary>
public sealed partial class SendRadarWindow : Window
{
    private readonly AppStateStore _store;
    private bool _hasAnimatedIn;
    private bool _isDismissing;
    private bool _isClosed;

    public SendRadarViewModel ViewModel { get; }
    public bool IsDismissing => _isDismissing || _isClosed;

    public SendRadarWindow(
        AppStateStore store,
        WindowLifecycleService windows,
        IReadOnlyList<string> items,
        bool startInLinkMode = false)
    {
        _store = store;
        ViewModel = new SendRadarViewModel(store, windows, items, startInLinkMode);
        InitializeComponent();

        SystemBackdrop = new DesktopAcrylicBackdrop();
        _store.Theme.RegisterRoot(RootGrid);
        NativeWindowChrome.ConfigureOverlayWindow(this, _store.Theme.IsEffectiveDarkTheme(), showInSwitchers: true);
        _store.Theme.RegisterWindow(this, isMainWindow: false);

        ViewModel.PropertyChanged += OnViewModelPropertyChanged;
        RootGrid.Loaded += OnRootLoaded;
        Closed += OnWindowClosed;
    }

    public void LoadFiles(IReadOnlyList<string> filePaths)
    {
        ViewModel.SetFiles(filePaths);
    }

    public void SwitchToLinkMode(IReadOnlyList<string>? initialUrls = null)
    {
        ViewModel.SetLinkMode(initialUrls);
        UrlInputBox.Focus(FocusState.Programmatic);
    }

    private void OnRootLoaded(object sender, RoutedEventArgs e)
    {
        if (!_hasAnimatedIn)
        {
            _hasAnimatedIn = true;
            FluentMotion.AnimateOverlayEnter(
                RadarContent,
                _store.Theme.AreAnimationsEnabled,
                slideY: 14f,
                startScale: 0.965f,
                durationMs: 220);
        }

        if (ViewModel.IsLinkMode)
        {
            UrlInputBox.Focus(FocusState.Programmatic);
        }

        SyncRadarPulse();
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(SendRadarViewModel.IsScanning))
        {
            SyncRadarPulse();
        }
        else if (e.PropertyName == nameof(SendRadarViewModel.ShowFiveSecondHint) && ViewModel.ShowFiveSecondHint)
        {
            FluentMotion.AnimateStageCrossfade(FiveSecondHintBanner, _store.Theme.AreAnimationsEnabled, slideY: 6f);
        }
    }

    private void SyncRadarPulse()
    {
        var enabled = _store.Theme.AreAnimationsEnabled && ViewModel.IsScanning;
        if (enabled)
        {
            FluentMotion.StartPulseRing(RadarPulseRing1, animationsEnabled: true, durationMs: 2200, delayMs: 0, startScale: 0.85f, endScale: 1.95f, peakOpacity: 0.50f);
            FluentMotion.StartPulseRing(RadarPulseRing2, animationsEnabled: true, durationMs: 2200, delayMs: 1100, startScale: 0.85f, endScale: 1.95f, peakOpacity: 0.50f);
        }
        else
        {
            FluentMotion.StopPulseRing(RadarPulseRing1);
            FluentMotion.StopPulseRing(RadarPulseRing2);
        }
    }

    private void OnPeersContainerContentChanging(ListViewBase sender, ContainerContentChangingEventArgs args)
    {
        if (!args.InRecycleQueue && args.ItemContainer is UIElement container)
        {
            FluentMotion.AnimateListItemEntrance(container, args.ItemIndex, _store.Theme.AreAnimationsEnabled);
        }
    }

    private async Task DismissGracefullyAsync()
    {
        if (_isDismissing || _isClosed)
            return;

        _isDismissing = true;
        FluentMotion.StopPulseRing(RadarPulseRing1);
        FluentMotion.StopPulseRing(RadarPulseRing2);
        await FluentMotion.AnimateOverlayExitAsync(
            RadarContent,
            _store.Theme.AreAnimationsEnabled,
            slideY: 10f,
            durationMs: 145);
        if (!_isClosed)
        {
            Close();
        }
    }

    private void OnWindowClosed(object sender, WindowEventArgs args)
    {
        _isClosed = true;
        _isDismissing = true;
        _store.Theme.UnregisterWindow(this);
        ViewModel.PropertyChanged -= OnViewModelPropertyChanged;
        FluentMotion.StopPulseRing(RadarPulseRing1);
        FluentMotion.StopPulseRing(RadarPulseRing2);
        ViewModel.Dispose();
    }

    private async void OnPeerItemClicked(object sender, ItemClickEventArgs e)
    {
        if (e.ClickedItem is PeerInfo peer)
        {
            var sent = await ViewModel.TrySendToPeerAsync(peer);
            if (sent)
            {
                await DismissGracefullyAsync();
            }
        }
    }

    private async void OnPickFilesClicked(object sender, RoutedEventArgs e)
    {
        var paths = await FilePickerHelper.PickMultipleFilesAsync(WindowNative.GetWindowHandle(this));
        if (paths is not null && paths.Count > 0)
        {
            ViewModel.SetFiles(paths);
        }
    }

    private async void OnPickFolderClicked(object sender, RoutedEventArgs e)
    {
        var folderPath = await FilePickerHelper.PickSingleFolderAsync(WindowNative.GetWindowHandle(this));
        if (!string.IsNullOrWhiteSpace(folderPath))
        {
            ViewModel.SetFiles(new[] { folderPath });
        }
    }

    private async void OnSwitchToLinkModeClicked(object sender, RoutedEventArgs e)
    {
        var clipboardUrl = await FilePickerHelper.TryReadClipboardUrlAsync();
        SwitchToLinkMode(string.IsNullOrWhiteSpace(clipboardUrl) ? null : new[] { clipboardUrl });
    }

    private async void OnPasteLinkClicked(object sender, RoutedEventArgs e)
    {
        var clipboardUrl = await FilePickerHelper.TryReadClipboardUrlAsync();
        if (!string.IsNullOrWhiteSpace(clipboardUrl))
        {
            ViewModel.UrlInputText = clipboardUrl;
            ViewModel.UrlValidationError = null;
        }
        else
        {
            ViewModel.UrlValidationError = ViewModel.Loc.Get("RadarUrlInvalidHint");
        }
    }

    private async void OnCloseClicked(object sender, RoutedEventArgs e)
    {
        await DismissGracefullyAsync();
    }
}
