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

namespace JustDrop.App.Views;

/// <summary>
/// Edge-to-edge Acrylic device-discovery radar launched from File Explorer right-click
/// ("Send with JustDrop") or tray drag-and-drop, featuring concentric AirDrop pulse rings,
/// per-device Apple icons, and staggered fade-in peer rows.
/// </summary>
public sealed partial class SendRadarWindow : Window
{
    private readonly AppStateStore _store;
    private bool _hasAnimatedIn;
    private bool _isDismissing;

    public SendRadarViewModel ViewModel { get; }

    public SendRadarWindow(AppStateStore store, WindowLifecycleService windows, IReadOnlyList<string> filePaths)
    {
        _store = store;
        ViewModel = new SendRadarViewModel(store, windows, filePaths);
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
        if (_isDismissing)
            return;

        _isDismissing = true;
        FluentMotion.StopPulseRing(RadarPulseRing1);
        FluentMotion.StopPulseRing(RadarPulseRing2);
        await FluentMotion.AnimateOverlayExitAsync(
            RadarContent,
            _store.Theme.AreAnimationsEnabled,
            slideY: 10f,
            durationMs: 145);
        Close();
    }

    private void OnWindowClosed(object sender, WindowEventArgs args)
    {
        ViewModel.PropertyChanged -= OnViewModelPropertyChanged;
        FluentMotion.StopPulseRing(RadarPulseRing1);
        FluentMotion.StopPulseRing(RadarPulseRing2);
        ViewModel.Dispose();
    }

    private async void OnPeerItemClicked(object sender, ItemClickEventArgs e)
    {
        if (e.ClickedItem is PeerInfo peer)
        {
            await ViewModel.SendToPeerCommand.ExecuteAsync(peer);
            await DismissGracefullyAsync();
        }
    }

    private async void OnCloseClicked(object sender, RoutedEventArgs e)
    {
        await DismissGracefullyAsync();
    }
}
