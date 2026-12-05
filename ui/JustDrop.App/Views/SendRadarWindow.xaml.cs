// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System.Collections.Generic;
using JustDrop.App.Models;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using WinRT.Interop;

namespace JustDrop.App.Views;

/// <summary>
/// Compact Acrylic device-discovery radar launched from File Explorer right-click
/// ("Send with JustDrop") or tray drag-and-drop.
/// </summary>
public sealed partial class SendRadarWindow : Window
{
    public SendRadarViewModel ViewModel { get; }

    public SendRadarWindow(AppStateStore store, WindowLifecycleService windows, IReadOnlyList<string> filePaths)
    {
        ViewModel = new SendRadarViewModel(store, windows, filePaths);
        InitializeComponent();

        SystemBackdrop = new DesktopAcrylicBackdrop();
        store.Theme.RegisterRoot(RootGrid);

        ConfigureRadarChrome();
        Closed += (_, _) => ViewModel.Dispose();
    }

    public void LoadFiles(IReadOnlyList<string> filePaths)
    {
        ViewModel.SetFiles(filePaths);
    }

    private void ConfigureRadarChrome()
    {
        var hwnd = WindowNative.GetWindowHandle(this);
        var id = Win32Interop.GetWindowIdFromWindow(hwnd);
        var appWindow = AppWindow.GetFromWindowId(id);

        if (appWindow.Presenter is OverlappedPresenter presenter)
        {
            presenter.SetBorderAndTitleBar(hasBorder: false, hasTitleBar: false);
            presenter.IsResizable = false;
            presenter.IsMaximizable = false;
            presenter.IsMinimizable = false;
            presenter.IsAlwaysOnTop = true;
        }
    }

    private async void OnPeerItemClicked(object sender, ItemClickEventArgs e)
    {
        if (e.ClickedItem is PeerInfo peer)
        {
            await ViewModel.SendToPeerCommand.ExecuteAsync(peer);
            Close();
        }
    }

    private void OnCloseClicked(object sender, RoutedEventArgs e)
    {
        Close();
    }
}
