// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.IO;
using JustDrop.App.Models;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using WinRT.Interop;

namespace JustDrop.App.Views;

/// <summary>
/// Screen-edge ephemeral Fluent 2 Acrylic card for Stage 1 Incoming Offer,
/// Stage 2 Active Progress Capsule, and Stage 3 Completed Toast (4s auto-fade).
/// </summary>
public sealed partial class TransferCardWindow : Window
{
    private readonly AppStateStore _store;
    private readonly DispatcherTimer _autoDismissTimer = new();
    private bool _isPointerHovering;

    public TransferCardViewModel ViewModel { get; }

    public TransferCardWindow(AppStateStore store, WindowLifecycleService windows)
    {
        _store = store;
        ViewModel = new TransferCardViewModel(store, windows);
        InitializeComponent();

        SystemBackdrop = new DesktopAcrylicBackdrop();
        _store.Theme.RegisterRoot(RootGrid);

        ConfigureOverlayChrome();
        _autoDismissTimer.Interval = TimeSpan.FromSeconds(4);
        _autoDismissTimer.Tick += OnAutoDismissTick;
    }

    public void BindTransfer(ActiveTransferState transfer)
    {
        _autoDismissTimer.Stop();
        ViewModel.Bind(transfer);
        UpdateDeviceGlyphs();
        UpdateThumbnailPreview(transfer);

        if (transfer.Stage is TransferCardStage.Completed or TransferCardStage.Failed)
        {
            _autoDismissTimer.Start();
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

    private void ConfigureOverlayChrome()
    {
        var hwnd = WindowNative.GetWindowHandle(this);
        var id = Win32Interop.GetWindowIdFromWindow(hwnd);
        var appWindow = AppWindow.GetFromWindowId(id);
        appWindow.IsShownInSwitchers = false;

        if (appWindow.Presenter is OverlappedPresenter presenter)
        {
            presenter.SetBorderAndTitleBar(hasBorder: false, hasTitleBar: false);
            presenter.IsResizable = false;
            presenter.IsMaximizable = false;
            presenter.IsMinimizable = false;
            presenter.IsAlwaysOnTop = true;
        }
    }

    private void OnCardPointerEntered(object sender, PointerRoutedEventArgs e)
    {
        _isPointerHovering = true;
        HoverCancelButton.Opacity = 1.0;
        _autoDismissTimer.Stop();
    }

    private void OnCardPointerExited(object sender, PointerRoutedEventArgs e)
    {
        _isPointerHovering = false;
        HoverCancelButton.Opacity = 0.0;
        if (ViewModel.IsCompleted || ViewModel.IsFailed)
        {
            _autoDismissTimer.Start();
        }
    }

    private void OnAutoDismissTick(object? sender, object e)
    {
        _autoDismissTimer.Stop();
        if (_isPointerHovering) return;

        // Respect UISettings.AnimationsEnabled: skip opacity fade when system animations are disabled.
        if (_store.Theme.AreAnimationsEnabled)
        {
            CardBorder.Opacity = 0.0;
        }
        Close();
    }
}
