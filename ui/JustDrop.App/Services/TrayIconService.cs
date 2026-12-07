// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.IO;
using System.Runtime.InteropServices;
using JustDrop.App.Models;

namespace JustDrop.App.Services;

/// <summary>
/// Ultra-lightweight native Win32 <c>Shell_NotifyIconW</c> system tray host with a hidden
/// message-only window. Maintains 3 visual icon states (Stopped / Ready / Active Transfer),
/// live transfer progress tooltips (<c>docs/UI_DESIGN.md</c> §2.1), left-click quick flyout
/// trigger, and native Win32 right-click context menu — with zero WinForms or heavy dependencies.
/// </summary>
public sealed class TrayIconService : IDisposable
{
    private const uint WmAppTrayCallback = 0x8000 + 42;
    private const uint WmDestroy = 0x0002;
    private const uint WmCommand = 0x0111;
    private const uint WmLButtonUp = 0x0202;
    private const uint WmRButtonUp = 0x0205;
    private const uint WmContextMenu = 0x007B;
    private const uint NinSelect = 0x0400;
    private const uint NinKeySelect = 0x0401;

    private const uint NimAdd = 0x00000000;
    private const uint NimModify = 0x00000001;
    private const uint NimDelete = 0x00000002;
    private const uint NimSetVersion = 0x00000004;
    private const uint NotifyIconVersion4 = 4;

    private const uint NifMessage = 0x00000001;
    private const uint NifIcon = 0x00000002;
    private const uint NifTip = 0x00000004;
    private const uint NifInfo = 0x00000010;
    private const uint NiifInfo = 0x00000001;
    private const uint NiifError = 0x00000003;

    private const uint MfString = 0x00000000;
    private const uint MfGrayed = 0x00000001;
    private const uint MfChecked = 0x00000008;
    private const uint MfPopup = 0x00000010;
    private const uint MfSeparator = 0x00000800;
    private const uint TpmRightButton = 0x0002;
    private const uint TpmBottomAlign = 0x0020;
    private const uint TpmReturnCmd = 0x0100;

    // Context menu command IDs
    private const uint CmdVisOff = 1001;
    private const uint CmdVisContacts = 1002;
    private const uint CmdVisEveryone = 1003;
    private const uint CmdOpenDownloads = 1004;
    private const uint CmdCompatibility = 1005;
    private const uint CmdRestoreWifi = 1006;
    private const uint CmdSettings = 1007;
    private const uint CmdOpenMain = 1008;
    private const uint CmdExit = 1009;

    // Stock Win32 icon fallbacks (used only if custom Assets\tray-*.ico files are absent)
    private static readonly IntPtr IdiApplication = new(32512);
    private static readonly IntPtr IdiShield = new(32518);
    private static readonly IntPtr IdiInformation = new(32516);
    private const uint ImageIcon = 1;
    private const uint LrLoadFromFile = 0x00000010;
    private const uint LrDefaultSize = 0x00000040;
    private const int SmCxSmIcon = 49;
    private const int SmCySmIcon = 50;

    private readonly AppStateStore _store;
    private readonly WndProcDelegate _wndProcDelegate;
    private IntPtr _hwnd;
    private uint _taskbarCreatedMsg;
    private IntPtr _iconStopped;
    private IntPtr _iconReady;
    private IntPtr _iconActive;
    private bool _ownsStoppedIcon;
    private bool _ownsReadyIcon;
    private bool _ownsActiveIcon;
    private bool _iconAdded;
    private bool _isVersion4;
    private bool _disposed;

    public event EventHandler<(int X, int Y)>? LeftClicked;
    public event EventHandler<ServiceVisibilityMode>? VisibilitySelected;
    public event EventHandler? OpenDownloadsRequested;
    public event EventHandler? OpenCompatibilityRequested;
    public event EventHandler? RestoreWifiRequested;
    public event EventHandler? OpenSettingsRequested;
    public event EventHandler? OpenMainWindowRequested;
    public event EventHandler? ExitRequested;

    public TrayIconService(AppStateStore store)
    {
        _store = store;
        _wndProcDelegate = WndProc;
        _store.TrayStateChanged += (_, _) => UpdateTrayVisual();
    }

    public void Initialize()
    {
        if (_hwnd != IntPtr.Zero) return;

        var className = "JustDropTrayMessageHost_" + Guid.NewGuid().ToString("N");
        var hInstance = GetModuleHandleW(null);

        var wc = new WndClassExW
        {
            cbSize = (uint)Marshal.SizeOf<WndClassExW>(),
            lpfnWndProc = _wndProcDelegate,
            hInstance = hInstance,
            lpszClassName = className,
        };

        RegisterClassExW(ref wc);

        _hwnd = CreateWindowExW(
            dwExStyle: 0,
            lpClassName: className,
            lpWindowName: "JustDropTrayHost",
            dwStyle: 0,
            x: 0,
            y: 0,
            nWidth: 0,
            nHeight: 0,
            hWndParent: IntPtr.Zero,
            hMenu: IntPtr.Zero,
            hInstance: hInstance,
            lpParam: IntPtr.Zero);

        _taskbarCreatedMsg = RegisterWindowMessageW("TaskbarCreated");

        (_iconStopped, _ownsStoppedIcon) = LoadCustomOrFallbackIcon("tray-stopped.ico", IdiApplication);
        (_iconReady, _ownsReadyIcon) = LoadCustomOrFallbackIcon("tray-ready.ico", IdiInformation);
        (_iconActive, _ownsActiveIcon) = LoadCustomOrFallbackIcon("tray-active.ico", IdiShield);

        RegisterTrayIcon();
    }

    private void RegisterTrayIcon()
    {
        if (_disposed || _hwnd == IntPtr.Zero) return;

        AddOrUpdateNotifyIcon(NimAdd);
        _iconAdded = true;

        var versionData = CreateBaseIconData();
        versionData.uTimeoutOrVersion = NotifyIconVersion4;
        _isVersion4 = Shell_NotifyIconW(NimSetVersion, ref versionData);
    }

    public void UpdateTrayVisual()
    {
        if (!_iconAdded || _disposed) return;
        AddOrUpdateNotifyIcon(NimModify);
    }

    /// <summary>
    /// Surfaces actionable feedback or error prose via a native Windows tray balloon (<c>NIF_INFO</c>)
    /// when a tray-invoked command fails or completes Wi-Fi recovery.
    /// </summary>
    public void ShowNotification(string title, string message, bool isError = false)
    {
        if (!_iconAdded || _disposed || _hwnd == IntPtr.Zero) return;

        var data = CreateBaseIconData();
        data.uFlags = NifInfo;
        data.szInfoTitle = TruncateString(title, 63);
        data.szInfo = TruncateString(message, 255);
        data.dwInfoFlags = isError ? NiifError : NiifInfo;
        Shell_NotifyIconW(NimModify, ref data);
    }

    private void AddOrUpdateNotifyIcon(uint message)
    {
        var data = CreateBaseIconData();
        data.uFlags = NifMessage | NifIcon | NifTip;
        data.uCallbackMessage = WmAppTrayCallback;
        data.hIcon = _store.CurrentTrayVisualState switch
        {
            TrayVisualState.ActiveTransfer => _iconActive,
            TrayVisualState.Ready => _iconReady,
            _ => _iconStopped,
        };
        data.szTip = TruncateTooltip(_store.BuildTrayTooltip());

        Shell_NotifyIconW(message, ref data);
    }

    private NotifyIconDataW CreateBaseIconData() => new()
    {
        cbSize = (uint)Marshal.SizeOf<NotifyIconDataW>(),
        hWnd = _hwnd,
        uID = 1,
        szTip = string.Empty,
        szInfo = string.Empty,
        szInfoTitle = string.Empty,
    };

    private IntPtr WndProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam)
    {
        if (_taskbarCreatedMsg != 0 && msg == _taskbarCreatedMsg)
        {
            // Recreate the tray icon cleanly after explorer.exe restarts.
            RegisterTrayIcon();
            return IntPtr.Zero;
        }

        if (msg == WmAppTrayCallback)
        {
            var notifyEvent = (uint)(lParam.ToInt64() & 0xFFFF);
            if (_isVersion4)
            {
                // Under NOTIFYICON_VERSION_4, NIN_SELECT fires on mouse left-click & Spacebar,
                // NIN_KEYSELECT fires on Win+B keyboard Enter, and WM_CONTEXTMENU fires once on
                // both right-click and Shift+F10 / Apps key (never handle WM_RBUTTONUP as well).
                if (notifyEvent is NinSelect or NinKeySelect)
                {
                    var (anchorX, anchorY) = ExtractAnchorPoint(wParam);
                    LeftClicked?.Invoke(this, (anchorX, anchorY));
                    return IntPtr.Zero;
                }
                if (notifyEvent == WmContextMenu)
                {
                    var (anchorX, anchorY) = ExtractAnchorPoint(wParam);
                    ShowNativeContextMenu(anchorX, anchorY);
                    return IntPtr.Zero;
                }
            }
            else
            {
                if (notifyEvent == WmLButtonUp)
                {
                    GetCursorPos(out var pt);
                    LeftClicked?.Invoke(this, (pt.X, pt.Y));
                    return IntPtr.Zero;
                }
                if (notifyEvent == WmRButtonUp)
                {
                    GetCursorPos(out var pt);
                    ShowNativeContextMenu(pt.X, pt.Y);
                    return IntPtr.Zero;
                }
            }
        }
        else if (msg == WmDestroy)
        {
            RemoveTrayIcon();
        }

        return DefWindowProcW(hWnd, msg, wParam, lParam);
    }

    private static (int X, int Y) ExtractAnchorPoint(IntPtr wParam)
    {
        var raw = wParam.ToInt64();
        var x = unchecked((short)(raw & 0xFFFF));
        var y = unchecked((short)((raw >> 16) & 0xFFFF));
        if (x == 0 && y == 0 && GetCursorPos(out var pt))
        {
            return (pt.X, pt.Y);
        }
        return (x, y);
    }

    private void ShowNativeContextMenu(int anchorX, int anchorY)
    {
        var loc = _store.Localization;
        var rootMenu = CreatePopupMenu();
        var visMenu = CreatePopupMenu();
        if (rootMenu == IntPtr.Zero || visMenu == IntPtr.Zero)
        {
            if (visMenu != IntPtr.Zero) DestroyMenu(visMenu);
            if (rootMenu != IntPtr.Zero) DestroyMenu(rootMenu);
            return;
        }

        var visMenuAttached = false;
        try
        {
            var connected = _store.IsServiceConnected;
            var offlineFlag = connected ? 0u : MfGrayed;
            var mode = _store.VisibilityMode;

            AppendMenuW(visMenu, MfString | offlineFlag | (connected && mode == ServiceVisibilityMode.Off ? MfChecked : 0u), new UIntPtr(CmdVisOff), loc.Get("TrayMenuVisibilityOff"));
            AppendMenuW(visMenu, MfString | offlineFlag | (connected && mode == ServiceVisibilityMode.ContactsOnly ? MfChecked : 0u), new UIntPtr(CmdVisContacts), loc.Get("TrayMenuVisibilityContacts"));
            AppendMenuW(visMenu, MfString | offlineFlag | (connected && mode == ServiceVisibilityMode.Everyone ? MfChecked : 0u), new UIntPtr(CmdVisEveryone), loc.Get("TrayMenuVisibilityEveryone"));

            visMenuAttached = AppendMenuW(rootMenu, MfPopup | offlineFlag, new UIntPtr((ulong)visMenu.ToInt64()), loc.Get("TrayMenuVisibility"));
            AppendMenuW(rootMenu, MfSeparator, UIntPtr.Zero, null);
            AppendMenuW(rootMenu, MfString, new UIntPtr(CmdOpenMain), loc.Get("TrayMenuOpenMainWindow"));
            AppendMenuW(rootMenu, MfString, new UIntPtr(CmdOpenDownloads), loc.Get("TrayMenuOpenDownloads"));
            AppendMenuW(rootMenu, MfString, new UIntPtr(CmdCompatibility), loc.Get("TrayMenuCompatibility"));
            AppendMenuW(rootMenu, MfString | offlineFlag, new UIntPtr(CmdRestoreWifi), loc.Get("TrayMenuRestoreWifi"));
            AppendMenuW(rootMenu, MfString, new UIntPtr(CmdSettings), loc.Get("TrayMenuSettings"));
            AppendMenuW(rootMenu, MfSeparator, UIntPtr.Zero, null);
            AppendMenuW(rootMenu, MfString, new UIntPtr(CmdExit), loc.Get("TrayMenuExit"));

            SetForegroundWindow(_hwnd);
            var cmd = TrackPopupMenuEx(rootMenu, TpmRightButton | TpmBottomAlign | TpmReturnCmd, anchorX, anchorY, _hwnd, IntPtr.Zero);
            PostMessageW(_hwnd, 0, IntPtr.Zero, IntPtr.Zero);

            switch (cmd)
            {
                case CmdVisOff:
                    if (connected) VisibilitySelected?.Invoke(this, ServiceVisibilityMode.Off);
                    break;
                case CmdVisContacts:
                    if (connected) VisibilitySelected?.Invoke(this, ServiceVisibilityMode.ContactsOnly);
                    break;
                case CmdVisEveryone:
                    if (connected) VisibilitySelected?.Invoke(this, ServiceVisibilityMode.Everyone);
                    break;
                case CmdOpenDownloads:
                    OpenDownloadsRequested?.Invoke(this, EventArgs.Empty);
                    break;
                case CmdCompatibility:
                    OpenCompatibilityRequested?.Invoke(this, EventArgs.Empty);
                    break;
                case CmdRestoreWifi:
                    if (connected) RestoreWifiRequested?.Invoke(this, EventArgs.Empty);
                    break;
                case CmdSettings:
                    OpenSettingsRequested?.Invoke(this, EventArgs.Empty);
                    break;
                case CmdOpenMain:
                    OpenMainWindowRequested?.Invoke(this, EventArgs.Empty);
                    break;
                case CmdExit:
                    ExitRequested?.Invoke(this, EventArgs.Empty);
                    break;
            }
        }
        finally
        {
            // DestroyMenu on rootMenu recursively destroys any attached popup submenu;
            // only destroy visMenu explicitly if attaching it failed.
            if (!visMenuAttached)
            {
                DestroyMenu(visMenu);
            }
            DestroyMenu(rootMenu);
        }
    }

    private void RemoveTrayIcon()
    {
        if (!_iconAdded) return;
        var data = CreateBaseIconData();
        Shell_NotifyIconW(NimDelete, ref data);
        _iconAdded = false;
    }

    private static string TruncateTooltip(string text) => TruncateString(text, 127);

    private static string TruncateString(string? text, int maxLength)
    {
        if (string.IsNullOrEmpty(text))
            return string.Empty;
        return text.Length <= maxLength ? text : text[..maxLength];
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        RemoveTrayIcon();
        ReleaseCustomIcon(ref _iconStopped, ref _ownsStoppedIcon);
        ReleaseCustomIcon(ref _iconReady, ref _ownsReadyIcon);
        ReleaseCustomIcon(ref _iconActive, ref _ownsActiveIcon);
        if (_hwnd != IntPtr.Zero)
        {
            DestroyWindow(_hwnd);
            _hwnd = IntPtr.Zero;
        }
    }

    private static (IntPtr Handle, bool Owned) LoadCustomOrFallbackIcon(string fileName, IntPtr fallbackId)
    {
        try
        {
            var iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", fileName);
            if (File.Exists(iconPath))
            {
                var cx = GetSystemMetrics(SmCxSmIcon);
                var cy = GetSystemMetrics(SmCySmIcon);
                var handle = LoadImageW(
                    IntPtr.Zero,
                    iconPath,
                    ImageIcon,
                    cx > 0 ? cx : 16,
                    cy > 0 ? cy : 16,
                    LrLoadFromFile | LrDefaultSize);
                if (handle != IntPtr.Zero)
                {
                    return (handle, true);
                }
            }
        }
        catch
        {
            // Fall through to stock icon
        }

        return (LoadIconW(IntPtr.Zero, fallbackId), false);
    }

    private static void ReleaseCustomIcon(ref IntPtr handle, ref bool owned)
    {
        if (owned && handle != IntPtr.Zero)
        {
            DestroyIcon(handle);
        }
        handle = IntPtr.Zero;
        owned = false;
    }

    // ========================================================================
    // Native Win32 P/Invoke Definitions
    // ========================================================================

    private delegate IntPtr WndProcDelegate(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential)]
    private struct PointStruct
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WndClassExW
    {
        public uint cbSize;
        public uint style;
        public WndProcDelegate lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public IntPtr hInstance;
        public IntPtr hIcon;
        public IntPtr hCursor;
        public IntPtr hbrBackground;
        public string? lpszMenuName;
        public string lpszClassName;
        public IntPtr hIconSm;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NotifyIconDataW
    {
        public uint cbSize;
        public IntPtr hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public IntPtr hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string szTip;
        public uint dwState;
        public uint dwStateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szInfo;
        public uint uTimeoutOrVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string szInfoTitle;
        public uint dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern bool Shell_NotifyIconW(uint dwMessage, ref NotifyIconDataW lpData);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern uint RegisterWindowMessageW(string lpString);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern ushort RegisterClassExW(ref WndClassExW lpwcx);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateWindowExW(
        uint dwExStyle, string lpClassName, string lpWindowName, uint dwStyle,
        int x, int y, int nWidth, int nHeight, IntPtr hWndParent, IntPtr hMenu,
        IntPtr hInstance, IntPtr lpParam);

    [DllImport("user32.dll")]
    private static extern bool DestroyWindow(IntPtr hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr DefWindowProcW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern IntPtr CreatePopupMenu();

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool AppendMenuW(IntPtr hMenu, uint uFlags, UIntPtr uIDNewItem, string? lpNewItem);

    [DllImport("user32.dll")]
    private static extern uint TrackPopupMenuEx(IntPtr hMenu, uint uFlags, int x, int y, IntPtr hwnd, IntPtr lptpm);

    [DllImport("user32.dll")]
    private static extern bool DestroyMenu(IntPtr hMenu);

    [DllImport("user32.dll")]
    private static extern bool GetCursorPos(out PointStruct lpPoint);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr LoadIconW(IntPtr hInstance, IntPtr lpIconName);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadImageW(IntPtr hInst, string name, uint type, int cx, int cy, uint fuLoad);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr GetModuleHandleW(string? lpModuleName);
}
