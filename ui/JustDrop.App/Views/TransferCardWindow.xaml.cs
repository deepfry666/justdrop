// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.IO;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Threading.Tasks;
using JustDrop.App.Models;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.Storage.Streams;

namespace JustDrop.App.Views;

/// <summary>
/// Screen-edge ephemeral Fluent 2 Acrylic card with DWM rounded corners, smooth stage crossfades
/// (Incoming Offer → Progress Capsule → Completed / Failed Toast), Base64 thumbnail preview,
/// always-visible cancel action, and graceful auto-dismiss fade-out.
/// </summary>
public sealed partial class TransferCardWindow : Window
{
    private readonly AppStateStore _store;
    private readonly DispatcherTimer _autoDismissTimer = new();
    private TransferCardStage? _lastStage;
    private string? _lastThumbnailSignature;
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

        RootGrid.Loaded += OnRootLoaded;
        Closed += OnWindowClosed;
    }

    private void OnWindowClosed(object sender, WindowEventArgs args)
    {
        _isClosed = true;
        _isDismissing = true;
        _autoDismissTimer.Stop();
        _store.Theme.UnregisterWindow(this);
        ViewModel.Dispose();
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

        if (transfer.Stage == TransferCardStage.Completed)
        {
            _autoDismissTimer.Interval = transfer.IsUrlTransfer && transfer.Direction == TransferDirection.Incoming
                ? TimeSpan.FromSeconds(8)
                : TimeSpan.FromSeconds(4);
            if (!_isPointerHovering)
            {
                _autoDismissTimer.Start();
            }
        }
        else if (transfer.Stage == TransferCardStage.Failed)
        {
            _autoDismissTimer.Interval = TimeSpan.FromSeconds(7);
            if (!_isPointerHovering)
            {
                _autoDismissTimer.Start();
            }
        }
    }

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
        var sig = !string.IsNullOrWhiteSpace(transfer.ThumbnailBase64)
            ? $"b64:{transfer.TransferId}:{transfer.ThumbnailBase64.Length}"
            : !string.IsNullOrWhiteSpace(transfer.ThumbnailPath)
                ? $"path:{transfer.ThumbnailPath}"
                : null;

        if (string.Equals(sig, _lastThumbnailSignature, StringComparison.Ordinal))
            return;
        _lastThumbnailSignature = sig;

        if (!string.IsNullOrWhiteSpace(transfer.ThumbnailBase64))
        {
            _ = LoadBase64ThumbnailAsync(transfer.ThumbnailBase64, sig);
            return;
        }

        if (!string.IsNullOrWhiteSpace(transfer.ThumbnailPath) && File.Exists(transfer.ThumbnailPath))
        {
            OfferThumbnailImage.Source = new BitmapImage(new Uri(transfer.ThumbnailPath));
            ThumbnailPreviewBorder.Visibility = Visibility.Visible;
        }
        else
        {
            OfferThumbnailImage.Source = null;
            ThumbnailPreviewBorder.Visibility = Visibility.Collapsed;
        }
    }

    private async Task LoadBase64ThumbnailAsync(string base64, string? expectedSignature)
    {
        try
        {
            var bytes = Convert.FromBase64String(base64);
            if (bytes.Length == 0 || bytes.Length > 2 * 1024 * 1024)
            {
                ThumbnailPreviewBorder.Visibility = Visibility.Collapsed;
                return;
            }

            using var stream = new InMemoryRandomAccessStream();
            await stream.WriteAsync(bytes.AsBuffer());
            stream.Seek(0);

            var bitmap = new BitmapImage();
            await bitmap.SetSourceAsync(stream);

            if (!_isClosed && string.Equals(_lastThumbnailSignature, expectedSignature, StringComparison.Ordinal))
            {
                OfferThumbnailImage.Source = bitmap;
                ThumbnailPreviewBorder.Visibility = Visibility.Visible;
            }
        }
        catch
        {
            if (!_isClosed)
            {
                OfferThumbnailImage.Source = null;
                ThumbnailPreviewBorder.Visibility = Visibility.Collapsed;
            }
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
