// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.IO;
using System.Runtime.InteropServices;
using JustDrop.App.Models;

namespace JustDrop.App.Services;

/// <summary>
/// Ultra-lightweight native Win32 <c>Shell_NotifyIconW</c> system tray host with a hidden
/// message window. Maintains 3 visual icon states (Stopped / Ready / Active Transfer),
/// live transfer progress tooltips, <c>TaskbarCreated</c> auto-recovery after Explorer restarts,
/// <c>NOTIFYICON_VERSION_4</c> single-trigger <c>WM_CONTEXTMENU</c> for the modern WinUI 3
/// Acrylic context menu, left-click / keyboard <c>NIN_SELECT</c> / <c>NIN_KEYSELECT</c> quick
/// flyout, and double-click main-window activation.
/// </summary>
public sealed class TrayIconService : IDisposable
{
    private const uint WmAppTrayCallback = 0x8000 + 42;
    /// <summary>
    /// Custom window message posted by the JustDrop installer/uninstaller to the hidden
    /// <c>JustDropTrayHost</c> window to trigger an immediate graceful shutdown (bypassing
    /// <c>MinimizeToTrayOnClose</c> so tray icon removal and window bounds saving run cleanly).
    /// </summary>
    public const uint WmAppGracefulExit = 0x8000 + 43;
    private const uint WmDestroy = 0x0002;
    private const uint WmLButtonUp = 0x0202;
    private const uint WmLButtonDblClk = 0x0203;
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
    private string? _windowClassName;
    private uint _taskbarCreatedMsg;
    private IntPtr _iconStopped;
    private IntPtr _iconReady;
    private IntPtr _iconActive;
    private bool _ownsStoppedIcon;
    private bool _ownsReadyIcon;
    private bool _ownsActiveIcon;
    private bool _iconAdded;
    private bool _isVersion4;
    private TrayVisualState? _lastVisualState;
    private string? _lastTooltip;
    private bool _disposed;

    public event EventHandler<(int X, int Y)>? LeftClicked;
    public event EventHandler? DoubleClicked;
    public event EventHandler<(int X, int Y)>? ContextMenuRequested;
    public event EventHandler? ExitRequested;

    public TrayIconService(AppStateStore store)
    {
        _store = store;
        _wndProcDelegate = WndProc;
        _store.TrayStateChanged += OnTrayStateChanged;
    }

    private void OnTrayStateChanged(object? sender, EventArgs e) => UpdateTrayVisual();

    public void Initialize()
    {
        if (_hwnd != IntPtr.Zero) return;

        _taskbarCreatedMsg = RegisterWindowMessageW("TaskbarCreated");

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
        _windowClassName = className;

        // Top-level invisible window (not HWND_MESSAGE) so Explorer's broadcast TaskbarCreated arrives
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

        (_iconStopped, _ownsStoppedIcon) = LoadCustomOrFallbackIcon("tray-stopped.ico", IdiApplication);
        (_iconReady, _ownsReadyIcon) = LoadCustomOrFallbackIcon("tray-ready.ico", IdiInformation);
        (_iconActive, _ownsActiveIcon) = LoadCustomOrFallbackIcon("tray-active.ico", IdiShield);

        RegisterTrayIcon();
    }

    private void RegisterTrayIcon()
    {
        if (_disposed || _hwnd == IntPtr.Zero) return;

        _lastVisualState = null;
        _lastTooltip = null;
        if (!AddOrUpdateNotifyIcon(NimAdd, forceAll: true))
            return;

        _iconAdded = true;
        var versionData = CreateBaseIconData();
        versionData.uTimeoutOrVersion = NotifyIconVersion4;
        _isVersion4 = Shell_NotifyIconW(NimSetVersion, ref versionData);
    }

    public void UpdateTrayVisual()
    {
        if (!_iconAdded || _disposed) return;
        AddOrUpdateNotifyIcon(NimModify, forceAll: false);
    }

    /// <summary>
    /// Displays a native Windows tray notification banner (<c>NIF_INFO</c>) used for
    /// tray-triggered actions and errors (such as "Restore Windows Wi-Fi").
    /// </summary>
    public void ShowBalloonNotification(string title, string message, bool isError = false)
    {
        if (!_iconAdded || _disposed || _hwnd == IntPtr.Zero)
            return;

        var data = CreateBaseIconData();
        data.uFlags = NifInfo;
        data.szInfoTitle = TruncateString(title, 63);
        data.szInfo = TruncateString(message, 255);
        data.dwInfoFlags = isError ? NiifError : NiifInfo;
        Shell_NotifyIconW(NimModify, ref data);
    }

    private bool AddOrUpdateNotifyIcon(uint message, bool forceAll)
    {
        var state = _store.CurrentTrayVisualState;
        var tip = TruncateString(_store.BuildTrayTooltip(), 127);
        var stateChanged = forceAll || _lastVisualState != state;
        var tipChanged = forceAll || !string.Equals(_lastTooltip, tip, StringComparison.Ordinal);

        if (!stateChanged && !tipChanged)
            return true;

        var data = CreateBaseIconData();
        if (forceAll)
        {
            data.uFlags |= NifMessage;
            data.uCallbackMessage = WmAppTrayCallback;
        }
        if (stateChanged)
        {
            data.uFlags |= NifIcon;
            data.hIcon = state switch
            {
                TrayVisualState.ActiveTransfer => _iconActive,
                TrayVisualState.Ready => _iconReady,
                _ => _iconStopped,
            };
        }
        if (tipChanged)
        {
            data.uFlags |= NifTip;
            data.szTip = tip;
        }

        if (!Shell_NotifyIconW(message, ref data))
            return false;

        _lastVisualState = state;
        _lastTooltip = tip;
        return true;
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
            // Explorer restarted: recreate tray icon cleanly
            _iconAdded = false;
            RegisterTrayIcon();
            return IntPtr.Zero;
        }

        if (msg == WmAppGracefulExit)
        {
            ExitRequested?.Invoke(this, EventArgs.Empty);
            return IntPtr.Zero;
        }

        if (msg == WmAppTrayCallback)
        {
            var notifyEvent = (uint)(lParam.ToInt64() & 0xFFFF);

            if (notifyEvent == WmLButtonDblClk)
            {
                DoubleClicked?.Invoke(this, EventArgs.Empty);
                return IntPtr.Zero;
            }

            if (_isVersion4)
            {
                // Under NOTIFYICON_VERSION_4, NIN_SELECT fires on mouse left-click & Spacebar,
                // NIN_KEYSELECT fires on Win+B keyboard Enter, and WM_CONTEXTMENU fires once on
                // both right-click and Shift+F10 / Apps key (never handle WM_RBUTTONUP as well).
                if (notifyEvent is NinSelect or NinKeySelect)
                {
                    var anchor = ExtractAnchorPoint(wParam);
                    LeftClicked?.Invoke(this, anchor);
                    return IntPtr.Zero;
                }

                if (notifyEvent == WmContextMenu)
                {
                    var anchor = ExtractAnchorPoint(wParam);
                    ContextMenuRequested?.Invoke(this, anchor);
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
                    ContextMenuRequested?.Invoke(this, (pt.X, pt.Y));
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

    private void RemoveTrayIcon()
    {
        if (!_iconAdded) return;
        var data = CreateBaseIconData();
        Shell_NotifyIconW(NimDelete, ref data);
        _iconAdded = false;
    }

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
        _store.TrayStateChanged -= OnTrayStateChanged;
        RemoveTrayIcon();
        ReleaseCustomIcon(ref _iconStopped, ref _ownsStoppedIcon);
        ReleaseCustomIcon(ref _iconReady, ref _ownsReadyIcon);
        ReleaseCustomIcon(ref _iconActive, ref _ownsActiveIcon);
        if (_hwnd != IntPtr.Zero)
        {
            DestroyWindow(_hwnd);
            _hwnd = IntPtr.Zero;
        }
        if (_windowClassName is not null)
        {
            UnregisterClassW(_windowClassName, GetModuleHandleW(null));
            _windowClassName = null;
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
    private static extern bool UnregisterClassW(string lpClassName, IntPtr hInstance);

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
    private static extern bool GetCursorPos(out PointStruct lpPoint);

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
