using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Drawing.Text;
using System.IO;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

[assembly: AssemblyTitle("AppNetLimiter Taskbar Network Speed Monitor")]
[assembly: AssemblyDescription("Real-Time Upload & Download Speed Toolbar (DeskBand) for Windows Taskbar")]
[assembly: AssemblyCompany("AppNetLimiter")]
[assembly: AssemblyProduct("AppNetLimiter")]
[assembly: AssemblyVersion("2.2.0.0")]
[assembly: AssemblyFileVersion("2.2.0.0")]
[assembly: ComVisible(false)]

namespace AppNetLimiterDeskBand
{
    #region Win32 & Shell COM Interop Definitions

    [StructLayout(LayoutKind.Sequential)]
    public struct POINTL
    {
        public int x;
        public int y;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct DESKBANDINFO
    {
        public uint dwMask;
        public POINTL ptMinSize;
        public POINTL ptMaxSize;
        public POINTL ptIntegral;
        public POINTL ptActual;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string wszTitle;
        public uint dwModeFlags;
        public uint crBkgnd;
    }

    internal static class DeskBandConstants
    {
        public const int S_OK = 0;
        public const int S_FALSE = 1;
        public const int E_FAIL = unchecked((int)0x80004005);
        public const int E_NOTIMPL = unchecked((int)0x80004001);
        public const int E_NOINTERFACE = unchecked((int)0x80004002);

        public const uint DBIM_MINSIZE = 0x0001;
        public const uint DBIM_MAXSIZE = 0x0002;
        public const uint DBIM_INTEGRAL = 0x0004;
        public const uint DBIM_ACTUAL = 0x0008;
        public const uint DBIM_TITLE = 0x0010;
        public const uint DBIM_MODEFLAGS = 0x0020;
        public const uint DBIM_BKCOLOR = 0x0040;

        public const uint DBIMF_NORMAL = 0x0000;
        public const uint DBIMF_FIXED = 0x0001;
        public const uint DBIMF_FIXEDBMP = 0x0004;
        public const uint DBIMF_VARIABLEHEIGHT = 0x0008;
        public const uint DBIMF_UNDELETEABLE = 0x0010;
        public const uint DBIMF_DEBOSSED = 0x0020;
        public const uint DBIMF_BKCOLOR = 0x0040;
        public const uint DBIMF_USECHEVRON = 0x0080;
        public const uint DBIMF_BREAK = 0x0100;
        public const uint DBIMF_ADDTOFRONT = 0x0200;
        public const uint DBIMF_TOPALIGN = 0x0400;
        public const uint DBIMF_NOGRIPPER = 0x0800;
        public const uint DBIMF_ALWAYSGRIPPER = 0x1000;
        public const uint DBIMF_NOMARGINS = 0x2000;
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("00000114-0000-0000-C000-000000000046")]
    public interface IOleWindow
    {
        [PreserveSig]
        int GetWindow(out IntPtr phwnd);

        [PreserveSig]
        int ContextSensitiveHelp([In, MarshalAs(UnmanagedType.Bool)] bool fEnterMode);
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("012dd920-7b26-11d0-8ca9-00a0c92dbfe8")]
    public interface IDockingWindow
    {
        [PreserveSig]
        int GetWindow(out IntPtr phwnd);

        [PreserveSig]
        int ContextSensitiveHelp([In, MarshalAs(UnmanagedType.Bool)] bool fEnterMode);

        [PreserveSig]
        int ShowDW([In, MarshalAs(UnmanagedType.Bool)] bool fShow);

        [PreserveSig]
        int CloseDW([In] uint dwReserved);

        [PreserveSig]
        int ResizeBorderDW(
            [In] IntPtr prcBorder,
            [In, MarshalAs(UnmanagedType.IUnknown)] object punkToolbarSite,
            [In, MarshalAs(UnmanagedType.Bool)] bool fReserved);
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("EB0FE172-1A3A-11D0-89B3-00A0C90A90AC")]
    public interface IDeskBand
    {
        [PreserveSig]
        int GetWindow(out IntPtr phwnd);

        [PreserveSig]
        int ContextSensitiveHelp([In, MarshalAs(UnmanagedType.Bool)] bool fEnterMode);

        [PreserveSig]
        int ShowDW([In, MarshalAs(UnmanagedType.Bool)] bool fShow);

        [PreserveSig]
        int CloseDW([In] uint dwReserved);

        [PreserveSig]
        int ResizeBorderDW(
            [In] IntPtr prcBorder,
            [In, MarshalAs(UnmanagedType.IUnknown)] object punkToolbarSite,
            [In, MarshalAs(UnmanagedType.Bool)] bool fReserved);

        [PreserveSig]
        int GetBandInfo([In] uint dwBandID, [In] uint dwViewMode, [In, Out] ref DESKBANDINFO pdbi);
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("79D16DE4-ABEE-4021-8D9D-9169B261D657")]
    public interface IDeskBand2
    {
        [PreserveSig]
        int GetWindow(out IntPtr phwnd);

        [PreserveSig]
        int ContextSensitiveHelp([In, MarshalAs(UnmanagedType.Bool)] bool fEnterMode);

        [PreserveSig]
        int ShowDW([In, MarshalAs(UnmanagedType.Bool)] bool fShow);

        [PreserveSig]
        int CloseDW([In] uint dwReserved);

        [PreserveSig]
        int ResizeBorderDW(
            [In] IntPtr prcBorder,
            [In, MarshalAs(UnmanagedType.IUnknown)] object punkToolbarSite,
            [In, MarshalAs(UnmanagedType.Bool)] bool fReserved);

        [PreserveSig]
        int GetBandInfo([In] uint dwBandID, [In] uint dwViewMode, [In, Out] ref DESKBANDINFO pdbi);

        [PreserveSig]
        int CanRenderComposited([Out, MarshalAs(UnmanagedType.Bool)] out bool pfCanRenderComposited);

        [PreserveSig]
        int SetCompositionState([In, MarshalAs(UnmanagedType.Bool)] bool fCompositionEnabled);

        [PreserveSig]
        int GetCompositionState([Out, MarshalAs(UnmanagedType.Bool)] out bool pfCompositionEnabled);
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("FC4801A3-2BA9-11CF-A229-00AA003D7352")]
    public interface IObjectWithSite
    {
        [PreserveSig]
        int SetSite([In, MarshalAs(UnmanagedType.IUnknown)] object pUnkSite);

        [PreserveSig]
        int GetSite([In] ref Guid riid, [Out, MarshalAs(UnmanagedType.IUnknown)] out object ppvSite);
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("0000010c-0000-0000-C000-000000000046")]
    public interface IPersist
    {
        [PreserveSig]
        int GetClassID(out Guid pClassID);
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("00000109-0000-0000-C000-000000000046")]
    public interface IPersistStream
    {
        [PreserveSig]
        int GetClassID(out Guid pClassID);

        [PreserveSig]
        int IsDirty();

        [PreserveSig]
        int Load([In, MarshalAs(UnmanagedType.Interface)] object pStm);

        [PreserveSig]
        int Save([In, MarshalAs(UnmanagedType.Interface)] object pStm, [In, MarshalAs(UnmanagedType.Bool)] bool fClearDirty);

        [PreserveSig]
        int GetSizeMax(out ulong pcbSize);
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    internal static class NativeMethods
    {
        public const int WM_WINDOWPOSCHANGED = 0x0047;
        public const uint SWP_NOMOVE = 0x0002;
        public const uint SWP_NOZORDER = 0x0004;
        public const uint SWP_NOACTIVATE = 0x0010;

        public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern IntPtr SetParent(IntPtr hWndChild, IntPtr hWndNewParent);

        [DllImport("user32.dll")]
        public static extern IntPtr GetParent(IntPtr hWnd);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern IntPtr FindWindowEx(IntPtr parentHandle, IntPtr childAfter, string className, string windowTitle);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool IsChild(IntPtr hWndParent, IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool EnumChildWindows(IntPtr hWndParent, EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetWindowPos(
            IntPtr hWnd,
            IntPtr hWndInsertAfter,
            int X,
            int Y,
            int cx,
            int cy,
            uint uFlags);
    }

    #endregion

    #region Real-Time Taskbar Speed Monitor Control

    internal sealed class TaskbarSpeedControl : UserControl
    {
        private struct NicSample
        {
            public long Sent;
            public long Recv;
        }

        private static readonly string[] VirtualAdapterKeywords = new string[]
        {
            "virtualbox",
            "vmware",
            "hyper-v",
            "vethernet",
            "radmin",
            "tailscale",
            "zerotier",
            "hamachi",
            "wireguard",
            "wintun",
            "tap-windows",
            "openvpn",
            "npcap",
            "loopback",
            "wan miniport",
            "wi-fi direct virtual",
            "teredo",
            "isatap",
            "6to4",
            "bluetooth"
        };

        private readonly Timer _timer;
        private readonly ToolTip _toolTip;
        private readonly ContextMenuStrip _menu;
        private readonly ToolStripMenuItem _liveSpeedHeaderItem;
        private readonly ToolStripMenuItem _totalsMenuItem;
        private readonly ToolStripMenuItem _peaksMenuItem;
        private readonly ToolStripMenuItem _adapterRootItem;
        private readonly ToolStripMenuItem _uploadTopItem;
        private readonly ToolStripMenuItem _showBytesItem;
        private readonly ToolStripMenuItem _fastRefreshItem;

        private readonly Dictionary<string, NicSample> _prevNicSamples = new Dictionary<string, NicSample>();
        private long _lastTickTimestamp = 0;

        // Persisted user display preferences
        private static readonly DateTime UnixEpoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        private volatile bool _adaptersDirty = true;
        private long _adapterTimestamp;
        private string _cachedMode;
        private string _cachedLabel;
        private NetworkInterface[] _cachedNics;
        private readonly HashSet<string> _targetIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private void OnAddressChanged(object sender, EventArgs args)
        {
            _adaptersDirty = true;
        }

        private string _adapterMode = "AUTO"; // "AUTO", "ALL", or specific NetworkInterface.Id
        private bool _uploadOnTop = true;
        private bool _showBytesUnit = false;
        private bool _fastRefresh = false;

        // Live metrics
        private double _ulBps = 0.0;
        private double _dlBps = 0.0;
        private double _peakUlBps = 0.0;
        private double _peakDlBps = 0.0;
        private long _sessionUlBytes = 0;
        private long _sessionDlBytes = 0;
        private string _activeAdapterLabel = "自動偵測";

        private string _ulText = "0.0 KB/s";
        private string _dlText = "0.0 KB/s";
        private string _lastTooltip = "";

        // Dynamic collision avoidance against third-party taskbar overlays (e.g. WirelessBattery next to '^')
        [DllImport("user32.dll")]
        private static extern uint GetDpiForWindow(IntPtr hWnd);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetWindowText(IntPtr hwnd, StringBuilder text, int capacity);

        internal static int Pixels(int logical, float dpiScale)
        {
            return (int)Math.Ceiling(logical * dpiScale);
        }

        internal float DisplayScale()
        {
            try
            {
                uint dpi = GetDpiForWindow(Handle);
                if (dpi > 0) return dpi / 96.0f;
            }
            catch (EntryPointNotFoundException) { }
            using (Graphics g = CreateGraphics()) return g.DpiX / 96.0f;
        }

        private long _lastInspection;
        private IntPtr _adjustedRebar;
        private int _originalWidth;
        private bool _resolvingOverlap = false;
        private int _foreignRightOverlap = 0;

        private Bitmap _backBuffer;
        private readonly SolidBrush _activeBar = new SolidBrush(Color.FromArgb(16, 185, 129));
        private readonly SolidBrush _idleBar = new SolidBrush(Color.FromArgb(71, 85, 105));
        private readonly SolidBrush _ulLabelBrush = new SolidBrush(Color.FromArgb(167, 139, 250));
        private readonly SolidBrush _dlLabelBrush = new SolidBrush(Color.FromArgb(56, 189, 248));
        private readonly SolidBrush _activeText = new SolidBrush(Color.FromArgb(248, 250, 252));
        private readonly SolidBrush _idleText = new SolidBrush(Color.FromArgb(203, 213, 225));
        private readonly StringFormat _sfLeft = new StringFormat {
            Alignment = StringAlignment.Near, LineAlignment = StringAlignment.Center, FormatFlags = StringFormatFlags.NoWrap };
        private readonly StringFormat _sfRight = new StringFormat {
            Alignment = StringAlignment.Far, LineAlignment = StringAlignment.Center, FormatFlags = StringFormatFlags.NoWrap };
        private float _fullWidth, _arrowWidth, _lineHeight, _metricsDpi;
        private readonly Font _labelFont;
        private readonly Font _speedFont;

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.Style |= 0x04000000; // WS_CLIPSIBLINGS
                return cp;
            }
        }

        public TaskbarSpeedControl()
        {
            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.UserPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.ResizeRedraw,
                true);

            BackColor = Color.FromArgb(255, 18, 20, 24);
            ForeColor = Color.White;
            Size = new Size(154, 40);
            Cursor = Cursors.Hand;

            _labelFont = new Font("Microsoft JhengHei UI", 8.25f, FontStyle.Bold, GraphicsUnit.Point);
            _speedFont = new Font("Segoe UI", 8.75f, FontStyle.Bold, GraphicsUnit.Point);

            LoadSettings();

            _toolTip = new ToolTip();
            _toolTip.InitialDelay = 200;
            _toolTip.ReshowDelay = 100;

            _menu = new ContextMenuStrip();
            _menu.Opening += OnMenuOpening;

            _liveSpeedHeaderItem = new ToolStripMenuItem("⚡ 即時網速監控");
            _liveSpeedHeaderItem.Font = new Font(_menu.Font, FontStyle.Bold);
            _liveSpeedHeaderItem.Enabled = false;
            _menu.Items.Add(_liveSpeedHeaderItem);

            _totalsMenuItem = new ToolStripMenuItem("累計流量：↑ 0 B  |  ↓ 0 B");
            _totalsMenuItem.Enabled = false;
            _menu.Items.Add(_totalsMenuItem);

            _peaksMenuItem = new ToolStripMenuItem("峰值速度：↑ 0.0 KB/s  |  ↓ 0.0 KB/s");
            _peaksMenuItem.Enabled = false;
            _menu.Items.Add(_peaksMenuItem);

            _menu.Items.Add(new ToolStripSeparator());

            _adapterRootItem = new ToolStripMenuItem("🌐 選擇監控網卡");
            _menu.Items.Add(_adapterRootItem);

            _uploadTopItem = new ToolStripMenuItem("🔼 上傳速度顯示於上方 (↑ 上傳 / ↓ 下載)");
            _uploadTopItem.Checked = _uploadOnTop;
            _uploadTopItem.Click += OnToggleUploadTop;
            _menu.Items.Add(_uploadTopItem);

            _showBytesItem = new ToolStripMenuItem("📏 低於 1 KB/s 時顯示 B/s");
            _showBytesItem.Checked = _showBytesUnit;
            _showBytesItem.Click += OnToggleShowBytes;
            _menu.Items.Add(_showBytesItem);

            _fastRefreshItem = new ToolStripMenuItem("⚡ 快速更新頻率 (每 0.5 秒)");
            _fastRefreshItem.Checked = _fastRefresh;
            _fastRefreshItem.Click += OnToggleFastRefresh;
            _menu.Items.Add(_fastRefreshItem);

            ToolStripMenuItem resetStatsItem = new ToolStripMenuItem("🔄 重置累計流量與峰值統計");
            resetStatsItem.Click += OnResetStatsClicked;
            _menu.Items.Add(resetStatsItem);

            _menu.Items.Add(new ToolStripSeparator());

            ToolStripMenuItem openMainItem = new ToolStripMenuItem("🖥 開啟 AppNetLimiter 視窗");
            openMainItem.Click += OnOpenMainClicked;
            _menu.Items.Add(openMainItem);

            ContextMenuStrip = _menu;
            MouseDoubleClick += OnControlDoubleClick;

            // Seed initial NIC byte counters immediately so first timer tick produces clean delta
            try { NetworkChange.NetworkAddressChanged += OnAddressChanged; }
            catch (NetworkInformationException) { } // Timed refresh still works.
            SampleNetworkSpeeds(true);

            _timer = new Timer();
            _timer.Interval = _fastRefresh ? 500 : 1000;
            _timer.Tick += OnTimerTick;
            _timer.Start();
        }

        private static string GetDataDir()
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            return Path.Combine(localAppData, "AppNetLimiter");
        }

        private static string GetSettingsPath()
        {
            return Path.Combine(GetDataDir(), "toolbar_settings.ini");
        }

        private void LoadSettings()
        {
            try
            {
                string path = GetSettingsPath();
                if (!File.Exists(path))
                {
                    return;
                }
                string[] lines = File.ReadAllLines(path, Encoding.UTF8);
                foreach (string raw in lines)
                {
                    if (string.IsNullOrEmpty(raw))
                    {
                        continue;
                    }
                    int idx = raw.IndexOf('=');
                    if (idx <= 0)
                    {
                        continue;
                    }
                    string k = raw.Substring(0, idx).Trim();
                    string v = raw.Substring(idx + 1).Trim();
                    if (k == "adapter_mode" && !string.IsNullOrEmpty(v))
                    {
                        _adapterMode = v;
                    }
                    else if (k == "upload_on_top")
                    {
                        _uploadOnTop = v != "0";
                    }
                    else if (k == "show_bytes_unit")
                    {
                        _showBytesUnit = v == "1";
                    }
                    else if (k == "fast_refresh")
                    {
                        _fastRefresh = v == "1";
                    }
                }
            }
            catch
            {
            }
        }

        private void SaveSettings()
        {
            string tmp = null;
            try
            {
                string dir = GetDataDir();
                if (!Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("adapter_mode=" + _adapterMode);
                sb.AppendLine("upload_on_top=" + (_uploadOnTop ? "1" : "0"));
                sb.AppendLine("show_bytes_unit=" + (_showBytesUnit ? "1" : "0"));
                sb.AppendLine("fast_refresh=" + (_fastRefresh ? "1" : "0"));
                string path = GetSettingsPath();
                tmp = path + ".tmp";
                File.WriteAllText(tmp, sb.ToString(), Encoding.UTF8);
                if (File.Exists(path)) File.Replace(tmp, path, null);
                else File.Move(tmp, path);
            }
            catch
            {
                try { if (tmp != null) File.Delete(tmp); } catch { }
            }
        }

        private static bool IsCandidateInterface(NetworkInterface ni)
        {
            if (ni == null)
            {
                return false;
            }
            if (ni.OperationalStatus != OperationalStatus.Up)
            {
                return false;
            }
            if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
            {
                return false;
            }
            return true;
        }

        private static bool IsVirtualOrOverlayAdapter(NetworkInterface ni)
        {
            string combined = ((ni.Name ?? "") + " " + (ni.Description ?? "")).ToLowerInvariant();
            for (int i = 0; i < VirtualAdapterKeywords.Length; i++)
            {
                if (combined.Contains(VirtualAdapterKeywords[i]))
                {
                    return true;
                }
            }
            return false;
        }

        private static bool HasDefaultGateway(NetworkInterface ni)
        {
            try
            {
                IPInterfaceProperties props = ni.GetIPProperties();
                if (props == null || props.GatewayAddresses == null)
                {
                    return false;
                }
                foreach (GatewayIPAddressInformation gw in props.GatewayAddresses)
                {
                    if (gw != null && gw.Address != null)
                    {
                        string addr = gw.Address.ToString();
                        if (!string.IsNullOrEmpty(addr) && addr != "0.0.0.0" && addr != "::")
                        {
                            return true;
                        }
                    }
                }
            }
            catch
            {
            }
            return false;
        }

        private List<NetworkInterface> SelectTargetInterfaces(NetworkInterface[] allInterfaces, out string label)
        {
            List<NetworkInterface> upCandidates = new List<NetworkInterface>();
            if (allInterfaces != null)
            {
                for (int i = 0; i < allInterfaces.Length; i++)
                {
                    if (IsCandidateInterface(allInterfaces[i]))
                    {
                        upCandidates.Add(allInterfaces[i]);
                    }
                }
            }

            if (_adapterMode == "ALL")
            {
                label = "所有連線介面";
                return upCandidates;
            }

            if (_adapterMode != "AUTO")
            {
                for (int i = 0; i < upCandidates.Count; i++)
                {
                    if (string.Equals(upCandidates[i].Id, _adapterMode, StringComparison.OrdinalIgnoreCase))
                    {
                        label = upCandidates[i].Name;
                        List<NetworkInterface> single = new List<NetworkInterface>(1);
                        single.Add(upCandidates[i]);
                        return single;
                    }
                }
                // Selected adapter went offline; fall back to AUTO smoothly
            }

            // AUTO mode: prefer physical adapters with default gateway, then physical adapters, then gateway adapters
            List<NetworkInterface> physicalWithGw = new List<NetworkInterface>();
            List<NetworkInterface> physicalAll = new List<NetworkInterface>();
            List<NetworkInterface> anyWithGw = new List<NetworkInterface>();

            for (int i = 0; i < upCandidates.Count; i++)
            {
                NetworkInterface ni = upCandidates[i];
                bool isVirt = IsVirtualOrOverlayAdapter(ni);
                bool hasGw = HasDefaultGateway(ni);
                if (!isVirt)
                {
                    physicalAll.Add(ni);
                    if (hasGw)
                    {
                        physicalWithGw.Add(ni);
                    }
                }
                if (hasGw)
                {
                    anyWithGw.Add(ni);
                }
            }

            List<NetworkInterface> chosen =
                physicalWithGw.Count > 0 ? physicalWithGw :
                physicalAll.Count > 0 ? physicalAll :
                anyWithGw.Count > 0 ? anyWithGw :
                upCandidates;

            if (chosen.Count == 1)
            {
                label = chosen[0].Name;
            }
            else if (chosen.Count > 1)
            {
                label = chosen[0].Name + " 等 " + chosen.Count.ToString() + " 張網卡";
            }
            else
            {
                label = "無活動網路連線";
            }
            return chosen;
        }

        private string FormatSpeed(double bytesPerSec)
        {
            if (bytesPerSec < 0.0 || double.IsNaN(bytesPerSec) || double.IsInfinity(bytesPerSec))
            {
                bytesPerSec = 0.0;
            }

            if (_showBytesUnit && bytesPerSec < 1024.0)
            {
                return string.Format("{0:0} B/s", bytesPerSec);
            }

            double kbps = bytesPerSec / 1024.0;
            if (kbps >= 1024.0 * 1024.0)
            {
                return string.Format("{0:0.00} GB/s", kbps / (1024.0 * 1024.0));
            }
            if (kbps >= 1024.0)
            {
                double mbps = kbps / 1024.0;
                return mbps >= 100.0
                    ? string.Format("{0:0.0} MB/s", mbps)
                    : string.Format("{0:0.00} MB/s", mbps);
            }
            if (kbps >= 100.0)
            {
                return string.Format("{0:0} KB/s", kbps);
            }
            return string.Format("{0:0.0} KB/s", kbps);
        }

        private static string FormatBytes(long totalBytes)
        {
            double val = Math.Max(0, totalBytes);
            string[] units = new string[] { "B", "KB", "MB", "GB", "TB" };
            for (int i = 0; i < units.Length; i++)
            {
                if (val < 1024.0 || i == units.Length - 1)
                {
                    return i == 0
                        ? string.Format("{0:0} {1}", val, units[i])
                        : string.Format("{0:0.0} {1}", val, units[i]);
                }
                val /= 1024.0;
            }
            return "0 B";
        }

        private void SampleNetworkSpeeds(bool seedOnly)
        {
            long nowTicks = Stopwatch.GetTimestamp();
            double elapsedSec = 0.0;
            if (_lastTickTimestamp > 0)
            {
                elapsedSec = (nowTicks - _lastTickTimestamp) / (double)Stopwatch.Frequency;
            }
            _lastTickTimestamp = nowTicks;

            long deltaUl = 0;
            long deltaDl = 0;
            string adapterLabel = "無活動網路連線";

            try
            {
                if (_adaptersDirty || _cachedMode != _adapterMode ||
                    nowTicks - _adapterTimestamp >= 10L * Stopwatch.Frequency)
                {
                    _adaptersDirty = false;
                    NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();
                    List<NetworkInterface> targets = SelectTargetInterfaces(interfaces, out _cachedLabel);
                    _cachedNics = Array.FindAll(interfaces, IsCandidateInterface);
                    _targetIds.Clear();
                    foreach (NetworkInterface target in targets)
                        _targetIds.Add(target.Id);
                    HashSet<string> current = new HashSet<string>();
                    foreach (NetworkInterface nic in _cachedNics)
                        current.Add(nic.Id);
                    foreach (string id in new List<string>(_prevNicSamples.Keys))
                        if (!current.Contains(id)) _prevNicSamples.Remove(id);
                    _cachedMode = _adapterMode;
                    _adapterTimestamp = nowTicks;
                }
                adapterLabel = _cachedLabel;
                NetworkInterface[] allNics = _cachedNics;

                // Update counters for all candidate interfaces so switching adapters has zero spike
                if (allNics != null)
                {
                    for (int i = 0; i < allNics.Length; i++)
                    {
                        NetworkInterface ni = allNics[i];
                        if (!IsCandidateInterface(ni))
                        {
                            _adaptersDirty = true;
                            _prevNicSamples.Remove(ni.Id);
                            continue;
                        }
                        try
                        {
                            IPInterfaceStatistics st = ni.GetIPStatistics();
                            long sent = st.BytesSent;
                            long recv = st.BytesReceived;

                            NicSample prev;
                            if (!seedOnly && _prevNicSamples.TryGetValue(ni.Id, out prev))
                            {
                                if (_targetIds.Contains(ni.Id) && sent >= prev.Sent && recv >= prev.Recv)
                                {
                                    deltaUl += (sent - prev.Sent);
                                    deltaDl += (recv - prev.Recv);
                                }
                            }

                            NicSample nextSample;
                            nextSample.Sent = sent;
                            nextSample.Recv = recv;
                            _prevNicSamples[ni.Id] = nextSample;
                        }
                        catch
                        {
                            _adaptersDirty = true;
                            _prevNicSamples.Remove(ni.Id);
                        }
                    }
                }
            }
            catch
            {
                _adaptersDirty = true;
                _prevNicSamples.Clear();
            }

            if (seedOnly)
            {
                _activeAdapterLabel = adapterLabel;
                _ulText = FormatSpeed(0.0);
                _dlText = FormatSpeed(0.0);
                return;
            }

            double newUlBps = elapsedSec > 0.05 ? (deltaUl / elapsedSec) : 0.0;
            double newDlBps = elapsedSec > 0.05 ? (deltaDl / elapsedSec) : 0.0;

            _sessionUlBytes += deltaUl;
            _sessionDlBytes += deltaDl;
            if (newUlBps > _peakUlBps)
            {
                _peakUlBps = newUlBps;
            }
            if (newDlBps > _peakDlBps)
            {
                _peakDlBps = newDlBps;
            }

            string newUlText = FormatSpeed(newUlBps);
            string newDlText = FormatSpeed(newDlBps);

            bool visualChanged =
                newUlText != _ulText ||
                newDlText != _dlText ||
                (newUlBps > 512.0) != (_ulBps > 512.0) ||
                (newDlBps > 512.0) != (_dlBps > 512.0);

            _ulBps = newUlBps;
            _dlBps = newDlBps;
            _ulText = newUlText;
            _dlText = newDlText;
            _activeAdapterLabel = adapterLabel;

            try
            {
                string tip = string.Format(
                    "即時網路速度 ({0})\n↑ 上傳速度: {1}\n↓ 下載速度: {2}\n累計流量: ↑ {3}  |  ↓ {4}",
                    _activeAdapterLabel,
                    _ulText,
                    _dlText,
                    FormatBytes(_sessionUlBytes),
                    FormatBytes(_sessionDlBytes));

                if (tip != _lastTooltip)
                {
                    _lastTooltip = tip;
                    _toolTip.SetToolTip(this, tip);
                }
            }
            catch
            {
            }

            if (visualChanged)
            {
                Invalidate();
            }
        }

        private void OnTimerTick(object sender, EventArgs e)
        {
            ResolveTaskbarWidgetOverlap();
            SampleNetworkSpeeds(false);
        }

        protected override void WndProc(ref Message m)
        {
            base.WndProc(ref m);
            if (m.Msg == NativeMethods.WM_WINDOWPOSCHANGED)
            {
                // Clicking '^' (Show hidden icons) causes Explorer to stretch ReBarWindow32 back to TrayNotifyWnd,
                // colliding with third-party tray-adjacent widgets like WirelessBattery. Reconcile immediately.
                ResolveTaskbarWidgetOverlap();
            }
        }

        private static string GetWndClassName(IntPtr hWnd, StringBuilder sb = null)
        {
            if (hWnd == IntPtr.Zero)
            {
                return "";
            }
            if (sb == null) sb = new StringBuilder(128);
            sb.Clear();
            int len = NativeMethods.GetClassName(hWnd, sb, sb.Capacity);
            return len > 0 ? sb.ToString() : "";
        }

        internal static int TargetWidth(int current, int original, int left, int notify, int widget)
        {
            if (widget == int.MaxValue)
                return original > 0 ? Math.Max(current, notify - left - 2) : current;
            int width = widget - left - 2;
            return width >= 160 && (original > 0 || width < current) ? width : current;
        }

        private void ResolveTaskbarWidgetOverlap()
        {
            if (_resolvingOverlap || !IsHandleCreated || !Visible)
            {
                return;
            }

            long now = Stopwatch.GetTimestamp();
            if (_lastInspection != 0 && now - _lastInspection < Stopwatch.Frequency * 2.5) return;
            _lastInspection = now;
            _resolvingOverlap = true;
            try
            {
                IntPtr rebarHwnd = IntPtr.Zero;
                IntPtr shellTrayHwnd = IntPtr.Zero;
                IntPtr cur = Handle;
                for (int depth = 0; depth < 10 && cur != IntPtr.Zero; depth++)
                {
                    cur = NativeMethods.GetParent(cur);
                    if (cur == IntPtr.Zero)
                    {
                        break;
                    }
                    string cls = GetWndClassName(cur);
                    if (cls == "ReBarWindow32")
                    {
                        rebarHwnd = cur;
                    }
                    else if (cls == "Shell_TrayWnd")
                    {
                        shellTrayHwnd = cur;
                        break;
                    }
                }

                if (shellTrayHwnd == IntPtr.Zero || rebarHwnd == IntPtr.Zero)
                {
                    return;
                }

                IntPtr notifyHwnd = NativeMethods.FindWindowEx(shellTrayHwnd, IntPtr.Zero, "TrayNotifyWnd", null);
                if (notifyHwnd == IntPtr.Zero)
                {
                    return;
                }

                RECT trayRect;
                RECT rebarRect;
                RECT notifyRect;
                if (!NativeMethods.GetWindowRect(shellTrayHwnd, out trayRect) ||
                    !NativeMethods.GetWindowRect(rebarHwnd, out rebarRect) ||
                    !NativeMethods.GetWindowRect(notifyHwnd, out notifyRect))
                {
                    return;
                }

                int trayW = trayRect.Right - trayRect.Left;
                int trayH = trayRect.Bottom - trayRect.Top;
                // Only adjust horizontal layout when Windows Taskbar is docked horizontally (top/bottom)
                if (trayW <= trayH * 2 || notifyRect.Left <= rebarRect.Left + 120)
                {
                    if (_foreignRightOverlap != 0)
                    {
                        _foreignRightOverlap = 0;
                        Invalidate();
                    }
                    return;
                }

                uint explorerPid;
                NativeMethods.GetWindowThreadProcessId(shellTrayHwnd, out explorerPid);

                List<RECT> externalWidgets = new List<RECT>();
                List<RECT> allForeignWidgets = new List<RECT>();
                HashSet<IntPtr> visited = new HashSet<IntPtr>();

                StringBuilder title = new StringBuilder(512);
                NativeMethods.EnumWindowsProc inspectWindow = delegate(IntPtr hWnd, IntPtr lParam)
                {
                    if (hWnd == IntPtr.Zero || hWnd == Handle || visited.Contains(hWnd))
                    {
                        return true;
                    }
                    visited.Add(hWnd);

                    if (!NativeMethods.IsWindowVisible(hWnd))
                    {
                        return true;
                    }

                    uint pid;
                    NativeMethods.GetWindowThreadProcessId(hWnd, out pid);
                    if (pid == 0 || pid == explorerPid)
                    {
                        return true;
                    }

                    string windowClass = GetWndClassName(hWnd, title).ToLowerInvariant();
                    title.Clear();
                    if (windowClass.Contains("tooltip") || windowClass.Contains("ime") ||
                        GetWindowText(hWnd, title, title.Capacity) <= 0 ||
                        String.IsNullOrWhiteSpace(title.ToString()) ||
                        title.ToString().IndexOf("AppNetLimiter", StringComparison.OrdinalIgnoreCase) >= 0)
                        return true;

                    // Skip nested sub-controls inside the same foreign widget window
                    IntPtr pHwnd = NativeMethods.GetParent(hWnd);
                    if (pHwnd != IntPtr.Zero && pHwnd != shellTrayHwnd && pHwnd != rebarHwnd)
                    {
                        uint pPid;
                        NativeMethods.GetWindowThreadProcessId(pHwnd, out pPid);
                        if (pPid == pid && NativeMethods.IsWindowVisible(pHwnd))
                        {
                            return true;
                        }
                    }

                    RECT r;
                    if (!NativeMethods.GetWindowRect(hWnd, out r))
                    {
                        return true;
                    }

                    int w = r.Right - r.Left;
                    int h = r.Bottom - r.Top;
                    if (w < 16 || w > 420 || h < 12 || h > trayH + 16)
                    {
                        return true;
                    }

                    int midY = (r.Top + r.Bottom) / 2;
                    if (midY < trayRect.Top || midY > trayRect.Bottom)
                    {
                        return true;
                    }

                    if (r.Left < trayRect.Left + 80 || Math.Abs(r.Right - notifyRect.Left) > 12 ||
                        r.Top < trayRect.Top - 2 || r.Bottom > trayRect.Bottom + 2 || h < trayH / 2)
                    {
                        return true;
                    }

                    allForeignWidgets.Add(r);
                    if (!NativeMethods.IsChild(rebarHwnd, hWnd))
                    {
                        externalWidgets.Add(r);
                    }
                    return true;
                };

                NativeMethods.EnumChildWindows(shellTrayHwnd, inspectWindow, IntPtr.Zero);
                NativeMethods.EnumWindows(inspectWindow, IntPtr.Zero);

                // Step 1: If Explorer stretched ReBarWindow32 over an external tray-adjacent widget (like WirelessBattery),
                // shrink ReBarWindow32 back to the left edge of that widget so our DeskBand shifts cleanly left of it.
                int minExternalLeft = int.MaxValue;
                for (int i = 0; i < externalWidgets.Count; i++)
                {
                    RECT r = externalWidgets[i];
                    if (r.Right >= rebarRect.Right - 180 && r.Left <= rebarRect.Right + 8)
                    {
                        if (r.Left < minExternalLeft)
                        {
                            minExternalLeft = r.Left;
                        }
                    }
                }

                if (_adjustedRebar != rebarHwnd) _originalWidth = 0;
                int current = rebarRect.Right - rebarRect.Left;
                int target = TargetWidth(current, _originalWidth, rebarRect.Left, notifyRect.Left, minExternalLeft);
                if (target != current && NativeMethods.SetWindowPos(rebarHwnd, IntPtr.Zero,
                    0, 0, target, rebarRect.Bottom - rebarRect.Top,
                    NativeMethods.SWP_NOMOVE | NativeMethods.SWP_NOZORDER | NativeMethods.SWP_NOACTIVATE))
                {
                    if (_originalWidth == 0) _originalWidth = current;
                    _adjustedRebar = rebarHwnd;
                    current = target;
                }
                if (minExternalLeft == int.MaxValue && current >= target)
                    _originalWidth = 0;

                // Step 2: Fallback right-side safe padding if a foreign widget still overlaps our control bounds
                RECT myRect;
                int newOverlap = 0;
                if (NativeMethods.GetWindowRect(Handle, out myRect))
                {
                    int myW = myRect.Right - myRect.Left;
                    for (int i = 0; i < allForeignWidgets.Count; i++)
                    {
                        RECT r = allForeignWidgets[i];
                        bool horizOverlap = r.Left < myRect.Right && r.Right > myRect.Left + 24;
                        bool vertOverlap = r.Bottom > myRect.Top + 2 && r.Top < myRect.Bottom - 2;
                        if (horizOverlap && vertOverlap)
                        {
                            int overlapPx = myRect.Right - r.Left + 6;
                            if (overlapPx > newOverlap)
                            {
                                newOverlap = overlapPx;
                            }
                        }
                    }
                    int maxReserve = Math.Max(0, myW - 76);
                    if (newOverlap > maxReserve)
                    {
                        newOverlap = maxReserve;
                    }
                }

                if (newOverlap != _foreignRightOverlap)
                {
                    _foreignRightOverlap = newOverlap;
                    Invalidate();
                }
            }
            catch
            {
            }
            finally
            {
                _resolvingOverlap = false;
            }
        }

        private void OnMenuOpening(object sender, System.ComponentModel.CancelEventArgs e)
        {
            try
            {
                _liveSpeedHeaderItem.Text = string.Format("⚡ ↑ 上傳 {0}   |   ↓ 下載 {1}", _ulText, _dlText);
                _totalsMenuItem.Text = string.Format(
                    "📊 本次累計：↑ {0}   |   ↓ {1}",
                    FormatBytes(_sessionUlBytes),
                    FormatBytes(_sessionDlBytes));
                _peaksMenuItem.Text = string.Format(
                    "🏆 最高峰值：↑ {0}   |   ↓ {1}",
                    FormatSpeed(_peakUlBps),
                    FormatSpeed(_peakDlBps));

                _uploadTopItem.Checked = _uploadOnTop;
                _showBytesItem.Checked = _showBytesUnit;
                _fastRefreshItem.Checked = _fastRefresh;

                RebuildAdapterSubmenu();
            }
            catch
            {
            }
        }

        private void RebuildAdapterSubmenu()
        {
            ToolStripItemCollection items = _adapterRootItem.DropDownItems;
            ToolStripItem[] oldItems = new ToolStripItem[items.Count];
            items.CopyTo(oldItems, 0);
            items.Clear();
            foreach (ToolStripItem item in oldItems) item.Dispose();

            ToolStripMenuItem autoItem = new ToolStripMenuItem("自動偵測主要網卡 (" + _activeAdapterLabel + ")");
            autoItem.Checked = (_adapterMode == "AUTO");
            autoItem.Click += delegate { SetAdapterMode("AUTO"); };
            _adapterRootItem.DropDownItems.Add(autoItem);

            ToolStripMenuItem allItem = new ToolStripMenuItem("所有連線介面總和");
            allItem.Checked = (_adapterMode == "ALL");
            allItem.Click += delegate { SetAdapterMode("ALL"); };
            _adapterRootItem.DropDownItems.Add(allItem);

            try
            {
                NetworkInterface[] nics = NetworkInterface.GetAllNetworkInterfaces();
                bool addedSep = false;
                if (nics != null)
                {
                    for (int i = 0; i < nics.Length; i++)
                    {
                        NetworkInterface ni = nics[i];
                        if (!IsCandidateInterface(ni))
                        {
                            continue;
                        }
                        if (!addedSep)
                        {
                            _adapterRootItem.DropDownItems.Add(new ToolStripSeparator());
                            addedSep = true;
                        }
                        string nicId = ni.Id;
                        string desc = string.Format("{0} ({1})", ni.Name, ni.Description);
                        if (desc.Length > 56)
                        {
                            desc = desc.Substring(0, 53) + "...";
                        }
                        ToolStripMenuItem nicItem = new ToolStripMenuItem(desc);
                        nicItem.Checked = string.Equals(_adapterMode, nicId, StringComparison.OrdinalIgnoreCase);
                        nicItem.Click += delegate { SetAdapterMode(nicId); };
                        _adapterRootItem.DropDownItems.Add(nicItem);
                    }
                }
            }
            catch
            {
            }
        }

        private void SetAdapterMode(string mode)
        {
            _adapterMode = mode;
            SaveSettings();
            SampleNetworkSpeeds(false);
            Invalidate();
        }

        private void OnToggleUploadTop(object sender, EventArgs e)
        {
            _uploadOnTop = !_uploadOnTop;
            _uploadTopItem.Checked = _uploadOnTop;
            SaveSettings();
            Invalidate();
        }

        private void OnToggleShowBytes(object sender, EventArgs e)
        {
            _showBytesUnit = !_showBytesUnit;
            _showBytesItem.Checked = _showBytesUnit;
            SaveSettings();
            _ulText = FormatSpeed(_ulBps);
            _dlText = FormatSpeed(_dlBps);
            Invalidate();
        }

        private void OnToggleFastRefresh(object sender, EventArgs e)
        {
            _fastRefresh = !_fastRefresh;
            _fastRefreshItem.Checked = _fastRefresh;
            _timer.Interval = _fastRefresh ? 500 : 1000;
            SaveSettings();
        }

        private void OnResetStatsClicked(object sender, EventArgs e)
        {
            _sessionUlBytes = 0;
            _sessionDlBytes = 0;
            _peakUlBps = 0.0;
            _peakDlBps = 0.0;
        }

        internal static bool ValidLauncher(string path)
        {
            return !String.IsNullOrWhiteSpace(path) && Path.IsPathRooted(path) &&
                !path.StartsWith(@"\\") && path.Length > 3 && path[1] == ':' &&
                (path[2] == '\\' || path[2] == '/') &&
                String.Equals(Path.GetExtension(path), ".exe", StringComparison.OrdinalIgnoreCase) &&
                String.Equals(Path.GetFileName(path), "AppNetLimiter.exe", StringComparison.OrdinalIgnoreCase) &&
                File.Exists(path);
        }

        private static void OpenOrWakeMainApp()
        {
            try
            {
                string dir = GetDataDir();
                if (!Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                // Check if main app telemetry is currently active (within last 4.5s)
                bool appOnline = false;
                string telPath = Path.Combine(dir, "telemetry.txt");
                if (File.Exists(telPath))
                {
                    try
                    {
                        string content;
                        using (FileStream fs = new FileStream(telPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                        using (StreamReader sr = new StreamReader(fs, Encoding.UTF8))
                        {
                            content = sr.ReadToEnd();
                        }
                        string[] parts = content.Split('|');
                        long unixMs;
                        if (parts.Length >= 2 && long.TryParse(parts[0], out unixMs))
                        {
                            long nowMs = (long)(DateTime.UtcNow - UnixEpoch).TotalMilliseconds;
                            if (Math.Abs(nowMs - unixMs) <= 4500)
                            {
                                appOnline = true;
                            }
                        }
                    }
                    catch
                    {
                    }
                }

                if (appOnline)
                {
                    string cmdFile = Path.Combine(dir, "ipc_cmd.txt");
                    byte[] bytes = Encoding.UTF8.GetBytes("SHOW|" + DateTime.UtcNow.Ticks.ToString());
                    using (FileStream fs = new FileStream(cmdFile, FileMode.Create, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
                    {
                        fs.Write(bytes, 0, bytes.Length);
                    }
                    return;
                }

                string launcherMeta = Path.Combine(dir, "launcher_path.txt");
                if (!File.Exists(launcherMeta))
                {
                    return;
                }
                string targetPath = File.ReadAllText(launcherMeta, Encoding.UTF8).Trim();
                if (!ValidLauncher(targetPath))
                {
                    return;
                }

                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = targetPath;
                psi.WorkingDirectory = Path.GetDirectoryName(targetPath);
                psi.UseShellExecute = false;
                using (Process p = Process.Start(psi)) { }
            }
            catch
            {
            }
        }

        private void OnOpenMainClicked(object sender, EventArgs e)
        {
            OpenOrWakeMainApp();
        }

        private void OnControlDoubleClick(object sender, MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left)
            {
                OpenOrWakeMainApp();
            }
        }

        protected override void OnPaintBackground(PaintEventArgs e)
        {
            // Rendered via opaque 32bpp PArgb backbuffer in OnPaint for crisp DWM taskbar composition
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            int w = Math.Max(1, Width);
            int h = Math.Max(1, Height);

            try
            {
                if (_backBuffer == null || _backBuffer.Width != w || _backBuffer.Height != h)
                {
                    if (_backBuffer != null)
                    {
                        _backBuffer.Dispose();
                    }
                    _backBuffer = new Bitmap(w, h, PixelFormat.Format32bppPArgb);
                }

                float dpiScale = DisplayScale();
                using (Graphics g = Graphics.FromImage(_backBuffer))
                {
                    // Opaque dark taskbar surface matching Windows 10 dark taskbar
                    g.Clear(Color.FromArgb(255, 19, 21, 25));
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

                    bool hasTraffic = (_ulBps > 512.0 || _dlBps > 512.0);
                    float margin = Math.Max(4 * dpiScale, h / 6f);
                    g.FillRectangle(hasTraffic ? _activeBar : _idleBar, 2 * dpiScale, margin,
                                    3 * dpiScale, Math.Max(1, h - margin * 2));

                    float textLeft = 8 * dpiScale;
                    float availTextWidth = Math.Max(1, w - textLeft - 5 * dpiScale - _foreignRightOverlap);
                    float rowH = h / 2f;
                    if (_metricsDpi != g.DpiY)
                    {
                        _fullWidth = Math.Max(g.MeasureString("↑ 上傳", _labelFont).Width,
                                              g.MeasureString("↓ 下載", _labelFont).Width);
                        _arrowWidth = Math.Max(g.MeasureString("↑", _labelFont).Width,
                                               g.MeasureString("↓", _labelFont).Width);
                        _lineHeight = Math.Max(_labelFont.GetHeight(g), _speedFont.GetHeight(g)) + 2;
                        _metricsDpi = g.DpiY;
                    }
                    float speed = Math.Max(g.MeasureString(_ulText, _speedFont).Width,
                                           g.MeasureString(_dlText, _speedFont).Width);
                    float scale = Math.Min(dpiScale, rowH / _lineHeight);
                    bool showFullLabel = (_fullWidth + speed + 4) * scale <= availTextWidth;
                    scale = Math.Min(scale, availTextWidth / ((showFullLabel ? _fullWidth : _arrowWidth) + speed + 4));
                    g.TranslateTransform(textLeft, 0);
                    g.ScaleTransform(scale, scale);
                    availTextWidth /= scale;
                    rowH /= scale;

                    string ulPrefix = showFullLabel ? "↑ 上傳" : "↑";
                    string dlPrefix = showFullLabel ? "↓ 下載" : "↓";

                    RectangleF topRow = new RectangleF(0, 1.0f, availTextWidth, rowH - 1.0f);
                    RectangleF botRow = new RectangleF(0, rowH, availTextWidth, rowH - 1.0f);

                    RectangleF ulRow = _uploadOnTop ? topRow : botRow;
                    RectangleF dlRow = _uploadOnTop ? botRow : topRow;

                    g.DrawString(ulPrefix, _labelFont, _ulLabelBrush, ulRow, _sfLeft);
                    g.DrawString(_ulText, _speedFont, _ulBps > 100 ? _activeText : _idleText, ulRow, _sfRight);
                    g.DrawString(dlPrefix, _labelFont, _dlLabelBrush, dlRow, _sfLeft);
                    g.DrawString(_dlText, _speedFont, _dlBps > 100 ? _activeText : _idleText, dlRow, _sfRight);
                }

                e.Graphics.CompositingMode = CompositingMode.SourceCopy;
                e.Graphics.DrawImageUnscaled(_backBuffer, 0, 0);
            }
            catch
            {
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && !IsDisposed)
            {
                NetworkChange.NetworkAddressChanged -= OnAddressChanged;
                RECT rect;
                if (_originalWidth > 0 && _adjustedRebar != IntPtr.Zero &&
                    GetWndClassName(_adjustedRebar) == "ReBarWindow32" &&
                    NativeMethods.GetWindowRect(_adjustedRebar, out rect) &&
                    rect.Right - rect.Left < _originalWidth)
                {
                    NativeMethods.SetWindowPos(_adjustedRebar, IntPtr.Zero, 0, 0,
                        _originalWidth, rect.Bottom - rect.Top,
                        NativeMethods.SWP_NOMOVE | NativeMethods.SWP_NOZORDER | NativeMethods.SWP_NOACTIVATE);
                    _originalWidth = 0;
                }
                if (_timer != null)
                {
                    _timer.Stop();
                    _timer.Dispose();
                }
                if (_toolTip != null)
                {
                    _toolTip.Dispose();
                }
                if (_menu != null)
                {
                    _liveSpeedHeaderItem.Font.Dispose();
                    _menu.Dispose();
                }
                if (_backBuffer != null)
                {
                    _backBuffer.Dispose();
                    _backBuffer = null;
                }
                _activeBar.Dispose();
                _idleBar.Dispose();
                _ulLabelBrush.Dispose();
                _dlLabelBrush.Dispose();
                _activeText.Dispose();
                _idleText.Dispose();
                _sfLeft.Dispose();
                _sfRight.Dispose();
                if (_labelFont != null)
                {
                    _labelFont.Dispose();
                }
                if (_speedFont != null)
                {
                    _speedFont.Dispose();
                }
            }
            base.Dispose(disposing);
        }
    }

    #endregion

    #region COM DeskBand Server Implementation

    [ComVisible(true)]
    [Guid("9A4E8C62-5D31-4B8F-9E27-C1804F62B9D1")]
    [ProgId("AppNetLimiter.DeskBand")]
    [ClassInterface(ClassInterfaceType.None)]
    public class DeskBand : IDeskBand2, IDeskBand, IDockingWindow, IOleWindow, IObjectWithSite, IPersistStream, IPersist
    {
        public static readonly Guid ClassGuid = new Guid("9A4E8C62-5D31-4B8F-9E27-C1804F62B9D1");
        public static readonly Guid CATID_DeskBand = new Guid("00021492-0000-0000-C000-000000000046");

        private object _site;
        private TaskbarSpeedControl _control;
        private bool _compositionEnabled = true;

        public DeskBand()
        {
            _control = new TaskbarSpeedControl();
            _control.CreateControl();
        }

        private void EnsureControl()
        {
            if (_control == null || _control.IsDisposed)
            {
                _control = new TaskbarSpeedControl();
                _control.CreateControl();
            }
        }

        // IOleWindow
        public int GetWindow(out IntPtr phwnd)
        {
            try
            {
                EnsureControl();
                phwnd = _control.Handle;
                return DeskBandConstants.S_OK;
            }
            catch
            {
                phwnd = IntPtr.Zero;
                return DeskBandConstants.E_FAIL;
            }
        }

        public int ContextSensitiveHelp(bool fEnterMode)
        {
            return DeskBandConstants.E_NOTIMPL;
        }

        // IDockingWindow
        public int ShowDW(bool fShow)
        {
            try
            {
                if (_control != null && !_control.IsDisposed)
                {
                    _control.Visible = fShow;
                }
                return DeskBandConstants.S_OK;
            }
            catch
            {
                return DeskBandConstants.S_OK;
            }
        }

        public int CloseDW(uint dwReserved)
        {
            try
            {
                if (_control != null && !_control.IsDisposed)
                {
                    _control.Visible = false;
                    _control.Dispose();
                    _control = null;
                }
            }
            catch
            {
            }
            return DeskBandConstants.S_OK;
        }

        public int ResizeBorderDW(IntPtr prcBorder, object punkToolbarSite, bool fReserved)
        {
            return DeskBandConstants.E_NOTIMPL;
        }

        // IDeskBand
        public int GetBandInfo(uint dwBandID, uint dwViewMode, ref DESKBANDINFO pdbi)
        {
            try
            {
                EnsureControl();
                float dpiScale = _control.DisplayScale();
                if ((pdbi.dwMask & DeskBandConstants.DBIM_MINSIZE) != 0)
                {
                    pdbi.ptMinSize.x = TaskbarSpeedControl.Pixels(136, dpiScale);
                    pdbi.ptMinSize.y = TaskbarSpeedControl.Pixels(30, dpiScale);
                }

                if ((pdbi.dwMask & DeskBandConstants.DBIM_MAXSIZE) != 0)
                {
                    pdbi.ptMaxSize.x = -1;
                    pdbi.ptMaxSize.y = -1;
                }

                if ((pdbi.dwMask & DeskBandConstants.DBIM_INTEGRAL) != 0)
                {
                    pdbi.ptIntegral.x = 1;
                    pdbi.ptIntegral.y = 1;
                }

                if ((pdbi.dwMask & DeskBandConstants.DBIM_ACTUAL) != 0)
                {
                    pdbi.ptActual.x = TaskbarSpeedControl.Pixels(154, dpiScale);
                    pdbi.ptActual.y = TaskbarSpeedControl.Pixels(40, dpiScale);
                }

                if ((pdbi.dwMask & DeskBandConstants.DBIM_TITLE) != 0)
                {
                    pdbi.wszTitle = "";
                    pdbi.dwMask &= ~DeskBandConstants.DBIM_TITLE;
                }

                if ((pdbi.dwMask & DeskBandConstants.DBIM_MODEFLAGS) != 0)
                {
                    pdbi.dwModeFlags = DeskBandConstants.DBIMF_NORMAL | DeskBandConstants.DBIMF_VARIABLEHEIGHT;
                }

                if ((pdbi.dwMask & DeskBandConstants.DBIM_BKCOLOR) != 0)
                {
                    pdbi.dwMask &= ~DeskBandConstants.DBIM_BKCOLOR;
                }

                return DeskBandConstants.S_OK;
            }
            catch
            {
                return DeskBandConstants.E_FAIL;
            }
        }

        // IDeskBand2
        public int CanRenderComposited(out bool pfCanRenderComposited)
        {
            pfCanRenderComposited = true;
            return DeskBandConstants.S_OK;
        }

        public int SetCompositionState(bool fCompositionEnabled)
        {
            _compositionEnabled = fCompositionEnabled;
            if (_control != null && !_control.IsDisposed)
            {
                _control.Invalidate();
            }
            return DeskBandConstants.S_OK;
        }

        public int GetCompositionState(out bool pfCompositionEnabled)
        {
            pfCompositionEnabled = _compositionEnabled;
            return DeskBandConstants.S_OK;
        }

        // IObjectWithSite
        public int SetSite(object pUnkSite)
        {
            try
            {
                if (_site != null && Marshal.IsComObject(_site))
                {
                    Marshal.ReleaseComObject(_site);
                }
                _site = pUnkSite;

                if (_site != null)
                {
                    EnsureControl();
                    IOleWindow oleWindow = _site as IOleWindow;
                    if (oleWindow != null)
                    {
                        IntPtr parentHwnd;
                        if (oleWindow.GetWindow(out parentHwnd) == DeskBandConstants.S_OK && parentHwnd != IntPtr.Zero)
                        {
                            NativeMethods.SetParent(_control.Handle, parentHwnd);
                        }
                    }
                }
                return DeskBandConstants.S_OK;
            }
            catch
            {
                return DeskBandConstants.S_OK;
            }
        }

        public int GetSite(ref Guid riid, out object ppvSite)
        {
            if (_site == null)
            {
                ppvSite = null;
                return DeskBandConstants.E_FAIL;
            }

            IntPtr pUnk = Marshal.GetIUnknownForObject(_site);
            try
            {
                IntPtr ppv;
                int hr = Marshal.QueryInterface(pUnk, ref riid, out ppv);
                if (hr == DeskBandConstants.S_OK && ppv != IntPtr.Zero)
                {
                    ppvSite = Marshal.GetObjectForIUnknown(ppv);
                    Marshal.Release(ppv);
                    return DeskBandConstants.S_OK;
                }
                ppvSite = null;
                return DeskBandConstants.E_NOINTERFACE;
            }
            finally
            {
                Marshal.Release(pUnk);
            }
        }

        // IPersist & IPersistStream
        public int GetClassID(out Guid pClassID)
        {
            pClassID = ClassGuid;
            return DeskBandConstants.S_OK;
        }

        public int IsDirty()
        {
            return DeskBandConstants.S_FALSE;
        }

        public int Load(object pStm)
        {
            return DeskBandConstants.S_OK;
        }

        public int Save(object pStm, bool fClearDirty)
        {
            return DeskBandConstants.S_OK;
        }

        public int GetSizeMax(out ulong pcbSize)
        {
            pcbSize = 0;
            return DeskBandConstants.S_OK;
        }
    }

    #endregion
}
