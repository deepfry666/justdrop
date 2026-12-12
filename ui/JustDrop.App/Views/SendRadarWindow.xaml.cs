// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Numerics;
using System.Threading.Tasks;
using JustDrop.App.Models;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Hosting;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.System;
using WinRT.Interop;

namespace JustDrop.App.Views;

/// <summary>
/// Edge-to-edge Acrylic device-discovery radar launched from File Explorer right-click
/// ("Send with JustDrop"), tray drag-and-drop, Send Folder, or Send Link, featuring
/// concentric AirDrop pulse rings, flicker-free incremental peer rows, drag-and-drop file
/// additions, and Enter-to-send URL input.
/// </summary>
public sealed partial class SendRadarWindow : Window
{
    private readonly AppStateStore _store;
    private readonly HashSet<string> _animatedPeerKeys = new(StringComparer.OrdinalIgnoreCase);
    private bool _hasAnimatedIn;
    private bool _lastNoDevicesBannerVisible;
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
        ViewModel.DiscoveredPeers.CollectionChanged += OnDiscoveredPeersChanged;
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
        if (_isClosed) return;

        if (e.PropertyName == nameof(SendRadarViewModel.IsScanning))
        {
            SyncRadarPulse();
        }
        else if (e.PropertyName is nameof(SendRadarViewModel.ShowNoDevicesBanner) or nameof(SendRadarViewModel.ShowFiveSecondHint))
        {
            var visible = ViewModel.ShowNoDevicesBanner;
            if (visible && !_lastNoDevicesBannerVisible)
            {
                FluentMotion.AnimateStageCrossfade(FiveSecondHintBanner, _store.Theme.AreAnimationsEnabled, slideY: 6f);
            }
            _lastNoDevicesBannerVisible = visible;
        }
    }

    private void OnDiscoveredPeersChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (e.Action == NotifyCollectionChangedAction.Reset)
        {
            _animatedPeerKeys.Clear();
            return;
        }

        if (e.Action == NotifyCollectionChangedAction.Remove && e.OldItems is not null)
        {
            foreach (var obj in e.OldItems)
            {
                if (obj is PeerInfo removed)
                {
                    _animatedPeerKeys.Remove(SendRadarViewModel.GetPeerKey(removed));
                }
            }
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
        if (args.InRecycleQueue || args.ItemContainer is not UIElement container)
            return;

        if (args.Item is PeerInfo peer)
        {
            var key = SendRadarViewModel.GetPeerKey(peer);
            if (!string.IsNullOrEmpty(key) && _animatedPeerKeys.Add(key))
            {
                FluentMotion.AnimateListItemEntrance(container, args.ItemIndex, _store.Theme.AreAnimationsEnabled);
                return;
            }
        }

        var visual = ElementCompositionPreview.GetElementVisual(container);
        visual.Opacity = 1.0f;
        visual.Properties.InsertVector3("Translation", Vector3.Zero);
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
        ViewModel.DiscoveredPeers.CollectionChanged -= OnDiscoveredPeersChanged;
        FluentMotion.StopPulseRing(RadarPulseRing1);
        FluentMotion.StopPulseRing(RadarPulseRing2);
        ViewModel.Dispose();
    }

    private async void OnPeerItemClicked(object sender, ItemClickEventArgs e)
    {
        if (_isClosed || e.ClickedItem is not PeerInfo peer) return;
        var sent = await ViewModel.TrySendToPeerAsync(peer);
        if (sent && !_isClosed)
        {
            await DismissGracefullyAsync();
        }
    }

    private async void OnUrlInputKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (!_isClosed && e.Key == VirtualKey.Enter)
        {
            e.Handled = true;
            var sent = await ViewModel.TrySubmitUrlOnEnterAsync();
            if (sent && !_isClosed)
            {
                await DismissGracefullyAsync();
            }
        }
    }

    private void OnRadarDragOver(object sender, DragEventArgs e) =>
        FilePickerHelper.HandleFileDragOver(e);

    private async void OnRadarDrop(object sender, DragEventArgs e)
    {
        var payload = await FilePickerHelper.ExtractDroppedPayloadAsync(e);
        if (_isClosed) return;
        if (payload.HasFiles && payload.FilePaths is not null)
        {
            if (ViewModel.IsFileMode)
                ViewModel.AddFiles(payload.FilePaths);
            else
                ViewModel.SetFiles(payload.FilePaths);
        }
        else if (payload.HasUrl)
        {
            SwitchToLinkMode(new[] { payload.Url! });
        }
    }

    private async void PickFilesAndApply(bool append)
    {
        if (_isClosed) return;
        var paths = await FilePickerHelper.PickMultipleFilesAsync(WindowNative.GetWindowHandle(this));
        if (!_isClosed && paths is not null && paths.Count > 0)
        {
            if (append) ViewModel.AddFiles(paths);
            else ViewModel.SetFiles(paths);
        }
    }

    private void OnAddFilesClicked(object sender, RoutedEventArgs e) => PickFilesAndApply(append: true);

    private void OnPickFilesClicked(object sender, RoutedEventArgs e) => PickFilesAndApply(append: false);

    private async void OnPickFolderClicked(object sender, RoutedEventArgs e)
    {
        if (_isClosed) return;
        var folderPath = await FilePickerHelper.PickSingleFolderAsync(WindowNative.GetWindowHandle(this));
        if (!_isClosed && !string.IsNullOrWhiteSpace(folderPath))
        {
            ViewModel.SetFiles(new[] { folderPath });
        }
    }

    private async void OnSwitchToLinkModeClicked(object sender, RoutedEventArgs e)
    {
        if (_isClosed) return;
        var clipboardUrl = await FilePickerHelper.TryReadClipboardUrlAsync();
        if (!_isClosed)
        {
            SwitchToLinkMode(string.IsNullOrWhiteSpace(clipboardUrl) ? null : new[] { clipboardUrl });
        }
    }

    private async void OnPasteLinkClicked(object sender, RoutedEventArgs e)
    {
        if (_isClosed) return;
        var clipboardUrl = await FilePickerHelper.TryReadClipboardUrlAsync();
        if (_isClosed) return;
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
