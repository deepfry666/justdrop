// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.IO;
using System.Threading.Tasks;
using JustDrop.App.Models;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.Graphics;
using WinRT.Interop;

namespace JustDrop.App.Views;

/// <summary>
/// Screen-edge ephemeral Fluent 2 Acrylic card with DWM rounded corners, smooth stage crossfades
/// (Incoming Offer → Compact Progress Capsule → Spring-Popped Completed Toast), smooth hover-reveal
/// cancel button, and graceful 4-second auto-dismiss fade-out.
/// </summary>
public sealed partial class TransferCardWindow : Window
{
    private readonly AppStateStore _store;
    private readonly DispatcherTimer _autoDismissTimer = new();
    private TransferCardStage? _lastStage;
    private bool _isPointerHovering;
    private bool _hasAnimatedIn;
    private bool _isDismissing;
    private bool _isClosed;

    public TransferCardViewModel ViewModel { get; }
    public bool IsDismissing => _isDismissing || _isClosed;

    public TransferCardWindow(AppStateStore store, WindowLifecycleService windows)
    {
        _store = store;
        ViewModel = new TransferCardViewModel(store, windows);
        InitializeComponent();

        SystemBackdrop = new DesktopAcrylicBackdrop();
        _store.Theme.RegisterRoot(RootGrid);
        NativeWindowChrome.ConfigureOverlayWindow(this, _store.Theme.IsEffectiveDarkTheme());
        _store.Theme.RegisterWindow(this, isMainWindow: false);

        _autoDismissTimer.Interval = TimeSpan.FromSeconds(4);
        _autoDismissTimer.Tick += OnAutoDismissTick;

        ViewModel.StageLocallyChanged += OnStageLocallyChanged;
        RootGrid.Loaded += OnRootLoaded;
        Closed += OnWindowClosed;
    }

    private void OnWindowClosed(object sender, WindowEventArgs args)
    {
        _isClosed = true;
        _isDismissing = true;
        _autoDismissTimer.Stop();
        ViewModel.StageLocallyChanged -= OnStageLocallyChanged;
        ViewModel.Dispose();
        _store.Theme.UnregisterWindow(this);
    }

    public void BindTransfer(ActiveTransferState transfer)
    {
        _autoDismissTimer.Stop();
        var stageChanged = _lastStage != transfer.Stage;
        _lastStage = transfer.Stage;

        ViewModel.Bind(transfer);
        UpdateDeviceGlyphs();
        UpdateThumbnailPreview(transfer);

        if (stageChanged && _hasAnimatedIn)
        {
            AnimateStageTransition(transfer.Stage);
        }

        if (transfer.Stage == TransferCardStage.Failed)
        {
            ScheduleFailedHeightAdjustment(ViewModel.FailureMessageText);
        }

        ScheduleAutoDismissIfTerminal(transfer.Stage, transfer.IsUrlTransfer);
    }

    private void OnStageLocallyChanged(object? sender, TransferCardStage stage)
    {
        if (_isClosed) return;

        _autoDismissTimer.Stop();
        var stageChanged = _lastStage != stage;
        _lastStage = stage;

        if (stageChanged && _hasAnimatedIn)
        {
            AnimateStageTransition(stage);
        }

        if (stage == TransferCardStage.Failed)
        {
            ScheduleFailedHeightAdjustment(ViewModel.FailureMessageText);
        }

        ScheduleAutoDismissIfTerminal(stage, ViewModel.IsUrlTransfer);
    }

    private void ScheduleAutoDismissIfTerminal(TransferCardStage stage, bool isUrlTransfer)
    {
        if (stage is not (TransferCardStage.Completed or TransferCardStage.Failed))
            return;

        _autoDismissTimer.Interval = stage switch
        {
            TransferCardStage.Failed => TimeSpan.FromSeconds(7),
            TransferCardStage.Completed when isUrlTransfer => TimeSpan.FromSeconds(8),
            _ => TimeSpan.FromSeconds(4),
        };
        if (!_isPointerHovering)
        {
            _autoDismissTimer.Start();
        }
    }

    private void ScheduleFailedHeightAdjustment(string message)
    {
        if (string.IsNullOrWhiteSpace(message) || message.Length < 60)
            return;

        var targetDip = message.Length > 140 ? 196 : 172;
        DispatcherQueue.TryEnqueue(() =>
        {
            if (_isClosed || _lastStage != TransferCardStage.Failed)
                return;

            try
            {
                var hwnd = WindowNative.GetWindowHandle(this);
                var id = Win32Interop.GetWindowIdFromWindow(hwnd);
                var appWindow = AppWindow.GetFromWindowId(id);
                var scale = RootGrid.XamlRoot?.RasterizationScale is > 0 ? RootGrid.XamlRoot.RasterizationScale : 1.0;
                var targetHeightPx = (int)Math.Round(targetDip * scale);
                var currentSize = appWindow.Size;
                if (currentSize.Height >= targetHeightPx)
                    return;

                var pos = appWindow.Position;
                var deltaH = targetHeightPx - currentSize.Height;
                var isTopCorner = _store.Settings.TransferCardCorner is TransferCardCorner.TopLeft or TransferCardCorner.TopRight;
                var newY = isTopCorner ? pos.Y : pos.Y - deltaH;

                var displayArea = DisplayArea.GetFromWindowId(id, DisplayAreaFallback.Primary);
                if (displayArea is not null)
                {
                    var work = displayArea.WorkArea;
                    targetHeightPx = Math.Min(targetHeightPx, Math.Max(120, work.Height - 24));
                    newY = Math.Clamp(newY, work.Y, work.Y + work.Height - targetHeightPx);
                }

                appWindow.MoveAndResize(new RectInt32(pos.X, newY, currentSize.Width, targetHeightPx));
            }
            catch
            {
                // Non-fatal if window is closing concurrently
            }
        });
    }

    /// <summary>
    /// Smoothly fades and slides out the transfer card before closing.
    /// </summary>
    public async Task DismissGracefullyAsync()
    {
        if (_isDismissing || _isClosed)
            return;

        _isDismissing = true;
        _autoDismissTimer.Stop();
        await FluentMotion.AnimateOverlayExitAsync(
            CardBorder,
            _store.Theme.AreAnimationsEnabled,
            slideY: 12f,
            durationMs: 165);
        if (!_isClosed)
        {
            Close();
        }
    }

    private void OnRootLoaded(object sender, RoutedEventArgs e)
    {
        if (_hasAnimatedIn)
            return;

        _hasAnimatedIn = true;
        var slideY = _store.Settings.TransferCardCorner is TransferCardCorner.TopLeft or TransferCardCorner.TopRight
            ? -14f
            : 14f;
        FluentMotion.AnimateOverlayEnter(
            CardBorder,
            _store.Theme.AreAnimationsEnabled,
            slideY: slideY,
            startScale: 0.965f,
            durationMs: 240);

        if (_lastStage == TransferCardStage.Completed)
        {
            FluentMotion.AnimateSpringPop(CompletedCheckBadge, _store.Theme.AreAnimationsEnabled);
        }
    }

    private void AnimateStageTransition(TransferCardStage stage)
    {
        var enabled = _store.Theme.AreAnimationsEnabled;
        switch (stage)
        {
            case TransferCardStage.IncomingOffer:
                FluentMotion.AnimateStageCrossfade(StageOfferPanel, enabled);
                break;
            case TransferCardStage.InProgress:
                FluentMotion.AnimateStageCrossfade(StageProgressPanel, enabled);
                break;
            case TransferCardStage.Completed:
                FluentMotion.AnimateStageCrossfade(StageCompletedPanel, enabled);
                FluentMotion.AnimateSpringPop(CompletedCheckBadge, enabled);
                break;
            case TransferCardStage.Failed:
                FluentMotion.AnimateStageCrossfade(StageFailedPanel, enabled);
                break;
        }
    }

    private void UpdateDeviceGlyphs()
    {
        if (Application.Current.Resources.TryGetValue(ViewModel.DeviceGlyphKey, out var obj) && obj is string pathData)
        {
            OfferDeviceGlyph.Data = (Geometry)Microsoft.UI.Xaml.Markup.XamlBindingHelper.ConvertValue(typeof(Geometry), pathData);
            ProgressDeviceGlyph.Data = (Geometry)Microsoft.UI.Xaml.Markup.XamlBindingHelper.ConvertValue(typeof(Geometry), pathData);
        }
    }

    private void UpdateThumbnailPreview(ActiveTransferState transfer)
    {
        if (!string.IsNullOrWhiteSpace(transfer.ThumbnailPath) && File.Exists(transfer.ThumbnailPath))
        {
            OfferThumbnailImage.Source = new BitmapImage(new Uri(transfer.ThumbnailPath));
            ThumbnailPreviewBorder.Visibility = Visibility.Visible;
        }
        else
        {
            ThumbnailPreviewBorder.Visibility = Visibility.Collapsed;
        }
    }

    private void OnCardPointerEntered(object sender, PointerRoutedEventArgs e)
    {
        _isPointerHovering = true;
        _autoDismissTimer.Stop();
    }

    private void OnCardPointerExited(object sender, PointerRoutedEventArgs e)
    {
        _isPointerHovering = false;
        if (ViewModel.IsCompleted || ViewModel.IsFailed)
        {
            _autoDismissTimer.Start();
        }
    }

    private async void OnAutoDismissTick(object? sender, object e)
    {
        _autoDismissTimer.Stop();
        if (_isPointerHovering)
            return;

        await DismissGracefullyAsync();
    }
}
