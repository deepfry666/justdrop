// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.ComponentModel;
using System.Threading.Tasks;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.System;
using WinRT.Interop;

namespace JustDrop.App.Views;

/// <summary>
/// Edge-to-edge Windows 11 Acrylic quick-control flyout anchored above the system tray icon
/// with DWM native rounded corners, pin toggle for drag-and-drop workflows, inline error notice,
/// spring-animated segmented visibility control, and graceful slide/fade entrance &amp; dismissal.
/// </summary>
public sealed partial class QuickFlyoutWindow : Window
{
    private readonly AppStateStore _store;
    private SolidColorBrush? _dropActiveBgBrush;
    private SolidColorBrush? _dropActiveBorderBrush;
    public QuickFlyoutViewModel ViewModel { get; }
    public bool IsDismissing => _isDismissing;
    public event EventHandler? Dismissing;
    private bool _suppressToggleCallback;
    private bool _isDismissing;
    private bool _isClosed;
    private bool _hasAnimatedIn;
    private bool _isPickerOpen;
    private bool _lastHaloActive;
    private bool _lastHaloAnimEnabled;

    public QuickFlyoutWindow(AppStateStore store, WindowLifecycleService windows)
    {
        _store = store;
        ViewModel = new QuickFlyoutViewModel(store, windows);
        InitializeComponent();

        SystemBackdrop = new DesktopAcrylicBackdrop();
        _store.Theme.RegisterRoot(RootGrid);
        NativeWindowChrome.ConfigureOverlayWindow(this, _store.Theme.IsEffectiveDarkTheme());
        _store.Theme.RegisterWindow(this, isMainWindow: false);

        ApplyLocalizationLabels();
        _store.Localization.LanguageChanged += OnLanguageChanged;
        _store.PropertyChanged += OnStorePropertyChanged;
        _store.Theme.ThemeOrMotionChanged += OnThemeOrMotionChanged;

        RootGrid.Loaded += OnRootLoaded;
        Activated += OnWindowActivated;
        Closed += OnWindowClosed;
    }

    public async Task DismissGracefullyAsync()
    {
        if (_isDismissing || _isClosed)
            return;

        _isDismissing = true;
        Dismissing?.Invoke(this, EventArgs.Empty);
        FluentMotion.StopPulseRing(FlyoutStatusHalo);
        await FluentMotion.AnimateOverlayExitAsync(
            FlyoutContent,
            _store.Theme.AreAnimationsEnabled,
            slideY: 12f,
            durationMs: 140);
        if (!_isClosed)
        {
            Close();
        }
    }

    private void OnRootLoaded(object sender, RoutedEventArgs e)
    {
        if (!_hasAnimatedIn)
        {
            _hasAnimatedIn = true;
            FluentMotion.AnimateOverlayEnter(
                FlyoutContent,
                _store.Theme.AreAnimationsEnabled,
                slideY: 16f,
                startScale: 0.965f,
                durationMs: 220);
        }

        UpdateStatusHalo(forceRefresh: true);
    }

    private void OnLanguageChanged(object? sender, string locale)
    {
        if (!_isClosed)
            ApplyLocalizationLabels();
    }

    private void OnThemeOrMotionChanged(object? sender, EventArgs e)
    {
        if (!_isClosed)
            UpdateStatusHalo(forceRefresh: true);
    }

    private void OnStorePropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        // Only touch the breathing animation when radio state changes (never replay on 1s countdown ticks!)
        if (e.PropertyName is nameof(AppStateStore.RadioState)
            or nameof(AppStateStore.IsServiceConnected)
            or "")
        {
            UpdateStatusHalo(forceRefresh: false);
        }
    }

    private void ApplyLocalizationLabels()
    {
        VisibilityHeading.Text = ViewModel.Loc.Get("FlyoutVisibilityLabel");
    }

    private void UpdateStatusHalo(bool forceRefresh)
    {
        if (_isClosed) return;
        var shouldPulse = ViewModel.IsRadioReady;
        var animEnabled = _store.Theme.AreAnimationsEnabled;
        if (forceRefresh || _lastHaloActive != shouldPulse || _lastHaloAnimEnabled != animEnabled)
        {
            _lastHaloActive = shouldPulse;
            _lastHaloAnimEnabled = animEnabled;
            FluentMotion.StartStatusBreathing(FlyoutStatusHalo, shouldPulse, animEnabled);
        }
    }

    private void OnWindowActivated(object sender, WindowActivatedEventArgs args)
    {
        if (args.WindowActivationState == WindowActivationState.Deactivated
            && !_isPickerOpen
            && !ViewModel.IsPinned)
        {
            _ = DismissGracefullyAsync();
        }
    }

    private void OnPinToggleClicked(object sender, RoutedEventArgs e)
    {
        ViewModel.IsPinned = PinFlyoutButton.IsChecked == true;
    }

    private void OnRootKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Escape)
        {
            e.Handled = true;
            _ = DismissGracefullyAsync();
        }
    }

    private void OnWindowClosed(object sender, WindowEventArgs args)
    {
        _isClosed = true;
        _isDismissing = true;
        _store.Theme.UnregisterWindow(this);
        _store.Localization.LanguageChanged -= OnLanguageChanged;
        _store.PropertyChanged -= OnStorePropertyChanged;
        _store.Theme.ThemeOrMotionChanged -= OnThemeOrMotionChanged;
        FluentMotion.StopPulseRing(FlyoutStatusHalo);
        ViewModel.Dispose();
    }

    private async void OnAirDropToggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggleCallback || _isClosed) return;
        if (sender is ToggleSwitch toggle && toggle.IsOn != ViewModel.IsAirDropEnabled)
        {
            _suppressToggleCallback = true;
            try
            {
                await ViewModel.ToggleAirDropCommand.ExecuteAsync(toggle.IsOn);
            }
            catch
            {
                // Handled via Store.LastError
            }
            finally
            {
                if (!_isClosed)
                {
                    toggle.IsOn = ViewModel.IsAirDropEnabled;
                }
                _suppressToggleCallback = false;
            }
        }
    }

    private async void OnVisibilitySelectionRequested(object? sender, string modeName)
    {
        if (_isClosed) return;
        try
        {
            await ViewModel.SelectVisibilityCommand.ExecuteAsync(modeName);
        }
        catch
        {
            // Handled via Store.LastError
        }
        finally
        {
            if (!_isClosed)
            {
                VisibilitySegment.SelectedIndex = ViewModel.SelectedVisibilityIndex;
            }
        }
    }

    private void OnDropZoneDragEnter(object sender, DragEventArgs e)
    {
        if (FilePickerHelper.CanAcceptDragData(e.DataView))
        {
            SetDropHighlight(active: true);
        }
    }

    private void OnDropZoneDragOver(object sender, DragEventArgs e) =>
        FilePickerHelper.HandleFileDragOver(e);

    private void OnDropZoneDragLeave(object sender, DragEventArgs e)
    {
        SetDropHighlight(active: false);
    }

    private async void OnDropZoneDrop(object sender, DragEventArgs e)
    {
        SetDropHighlight(active: false);
        var payload = await FilePickerHelper.ExtractDroppedPayloadAsync(e);
        if (_isClosed) return;
        if (payload.HasFiles && payload.FilePaths is not null)
        {
            ViewModel.LaunchSendRadar(payload.FilePaths);
        }
        else if (payload.HasUrl)
        {
            ViewModel.LaunchSendLinkRadar(payload.Url);
        }
    }

    private void SetDropHighlight(bool active)
    {
        var animEnabled = _store.Theme.AreAnimationsEnabled;
        FluentMotion.AnimateSpringScale(DropSendButton, active ? 1.02f : 1.0f, animEnabled);
        FluentMotion.AnimateSpringScale(DropIconBadge, active ? 1.12f : 1.0f, animEnabled);

        if (active)
        {
            var accent = _store.Theme.ResolveActiveAccentColor();
            var isDark = _store.Theme.IsEffectiveDarkTheme();
            var bgColor = Windows.UI.Color.FromArgb(isDark ? (byte)0x28 : (byte)0x1A, accent.R, accent.G, accent.B);
            DropSendButton.Background = ThemeService.GetOrUpdateBrush(ref _dropActiveBgBrush, bgColor);
            DropSendButton.BorderBrush = ThemeService.GetOrUpdateBrush(ref _dropActiveBorderBrush, accent);
        }
        else
        {
            // Clear local values so JustDropFlyoutDropButtonStyle ThemeResources stay live
            DropSendButton.ClearValue(Button.BackgroundProperty);
            DropSendButton.ClearValue(Button.BorderBrushProperty);
        }
    }

    private async void OnPickFilesClicked(object sender, RoutedEventArgs e)
    {
        if (_isClosed) return;
        _isPickerOpen = true;
        try
        {
            var paths = await FilePickerHelper.PickMultipleFilesAsync(WindowNative.GetWindowHandle(this));
            if (!_isClosed && paths is not null)
                ViewModel.LaunchSendRadar(paths);
        }
        finally
        {
            _isPickerOpen = false;
        }
    }

    private async void OnPickFolderClicked(object sender, RoutedEventArgs e)
    {
        if (_isClosed) return;
        _isPickerOpen = true;
        try
        {
            var folderPath = await FilePickerHelper.PickSingleFolderAsync(WindowNative.GetWindowHandle(this));
            if (!_isClosed && !string.IsNullOrWhiteSpace(folderPath))
                ViewModel.LaunchSendRadar(new[] { folderPath });
        }
        finally
        {
            _isPickerOpen = false;
        }
    }

    private async void OnSendLinkClicked(object sender, RoutedEventArgs e)
    {
        if (_isClosed) return;
        var clipboardUrl = await FilePickerHelper.TryReadClipboardUrlAsync();
        if (!_isClosed)
            ViewModel.LaunchSendLinkRadar(clipboardUrl);
    }
}
