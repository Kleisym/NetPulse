using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

namespace NetPulse.Bypass
{
    /// <summary>
    /// NetPulse 6.5 — Full-Parity Adaptive Bypass &amp; Network Accelerator UI (Dark Cyber-Glass)
    /// and bespoke Dark Cyber-Glass system tray menu.
    /// Zero mode switching, zero idle UI timers/repaints while minimized to tray,
    /// cached DPI-aware GDI+ resources, full-parity anti-cheat compatibility, and live VPN symbiosis.
    /// </summary>
    public sealed class MainForm : Form
    {
        private enum UiServiceHealth
        {
            Unknown = 0,
            Checking = 1,
            Healthy = 2,
            Degraded = 3,
            Down = 4
        }

        private readonly BypassProxyEngine _engine;
        private readonly WinDivertEngine _winDivert;
        private readonly WintunHybridEngine _wintun;
        private readonly bool _autoStartOnLoad;
        private readonly bool _startMinimized;

        private volatile bool _bypassActive;
        private volatile bool _exitingCleanly;
        private volatile bool _autoSwitchedDueToAntiCheat;
        private volatile string _activeAntiCheatName = "";
        private volatile bool _vpnSyncActive;
        private volatile string _vpnSyncName = "";
        private volatile bool _transientResumeAttempted;
        private volatile bool _acceleratorEnabled = true;
        private volatile bool _advancedExpanded;
        private volatile bool _minimizedToTray;
        private bool _allowShowFromMinimizedStart = true;
        private bool _restoringFromTray;
        private int _startupInitialized;
        private int _transitionInFlight;
        private int _refreshInFlight;
        private int _uacElevationInProgress;
        private int _autostartUpdateInFlight;
        private int _probeInFlight;
        private int _eacCheckInFlight;
        private int _eacResumeRetryCount;
        private int _nextEacResumeTick;
        private bool _suppressCheckboxEvents;
        private string _lastTelemetryTip = "";
        private string _statusMessage = "Готов к запуску · Полный обход и ускорение сети";
        private Color _statusColor = TextSecondary;

        // 4-Service Live Health State: YouTube, Shorts, Discord, Telegram
        private UiServiceHealth _ytHealth = UiServiceHealth.Unknown;
        private UiServiceHealth _shortsHealth = UiServiceHealth.Unknown;
        private UiServiceHealth _discordHealth = UiServiceHealth.Unknown;
        private UiServiceHealth _tgHealth = UiServiceHealth.Unknown;
        private string _ytHint = "Ожидание";
        private string _shortsHint = "Ожидание";
        private string _discordHint = "Ожидание";
        private string _tgHint = "Ожидание";

        // Timers & bounded async UI log queue (paused completely while minimized to tray)
        private System.Windows.Forms.Timer _uiRefreshTimer;
        private System.Windows.Forms.Timer _eacWatcherTimer;
        private System.Threading.Timer _logFlushTimer;
        private int _logFlushScheduled;
        private readonly ConcurrentQueue<string> _pendingUiLogs = new ConcurrentQueue<string>();
        private int _pendingUiLogCount;
        private const int MaxQueuedLogs = 128;
        private const int MaxDisplayedLogs = 100;

        // Cached GDI+ resources (created once per DPI scale, disposed cleanly)
        private float _dpiScale = 1.0f;
        private bool _paintResourcesReady;
        private Font _fTitle;
        private Font _fBadge;
        private Font _fSubtitle;
        private Font _fPowerMain;
        private Font _fPowerMainCompact;
        private Font _fPowerSub;
        private Font _fPowerMeta;
        private Font _fHealthName;
        private Font _fHealthSub;
        private Font _fStatus;
        private Font _fDrawerBtn;
        private Font _fMono;

        private SolidBrush _bTextPrimary;
        private SolidBrush _bTextSecondary;
        private SolidBrush _bTextMuted;
        private SolidBrush _bCardBg;
        private SolidBrush _bCardHover;
        private SolidBrush _bEmerald;
        private SolidBrush _bCyan;
        private SolidBrush _bAmber;
        private SolidBrush _bRose;
        private SolidBrush _bEmeraldGlow;
        private SolidBrush _bCyanGlow;
        private SolidBrush _bAmberGlow;
        private SolidBrush _bRoseGlow;
        private Pen _pCardBorder;
        private Pen _pCardBorderHover;
        private Pen _pDivider;
        private Pen _pTopSheen;
        private StringFormat _sfCenter;
        private StringFormat _sfLeftTrim;
        private StringFormat _sfLeftMidTrim;

        // Interactive canvas hit regions (zero mode selector in v6.5)
        private Rectangle _powerBounds;
        private Rectangle _elevateBounds;
        private Rectangle _healthCardBounds;
        private Rectangle _telegramBtnBounds;
        private Rectangle _drawerToggleBounds;
        private int _hoverTarget; // 0=none, 1=power, 2=health, 3=drawer, 4=elevate, 5=telegram

        // Controls (Expandable Diagnostics & Settings Drawer + Tray)
        private Panel _advancedPanel;
        private CheckBox _autostartCheck;
        private CheckBox _acceleratorCheck;
        private Button _probeServicesBtn;
        private Button _refreshNetworkBtn;
        private Button _telegramConnectBtn;
        private Label _telemetryLabel;
        private ListBox _logListBox;
        private ToolTip _toolTip;

        private NotifyIcon _trayIcon;
        private ContextMenuStrip _trayMenu;
        private CyberGlassTrayRenderer _trayRenderer;
        private ToolStripMenuItem _trayHeaderItem;
        private ToolStripMenuItem _trayToggleItem;
        private ToolStripMenuItem _trayTelegramItem;
        private ToolStripMenuItem _trayProbeItem;
        private ToolStripMenuItem _trayRefreshItem;
        private ToolStripMenuItem _trayShowItem;
        private ToolStripMenuItem _trayAutostartItem;
        private ToolStripMenuItem _trayExitItem;
        private Icon _iconActive;
        private Icon _iconVpnSync;
        private Icon _iconIdle;

        // NetPulse 6.5 Cyber-Glass Palette
        private static readonly Color BgTop = Color.FromArgb(8, 13, 24);
        private static readonly Color BgBottom = Color.FromArgb(14, 22, 38);
        private static readonly Color CardBg = Color.FromArgb(17, 26, 44);
        private static readonly Color CardHover = Color.FromArgb(23, 35, 59);
        private static readonly Color CardBorder = Color.FromArgb(35, 50, 80);
        private static readonly Color CardBorderHover = Color.FromArgb(56, 86, 130);
        private static readonly Color DividerColor = Color.FromArgb(28, 42, 68);
        private static readonly Color EmeraldAccent = Color.FromArgb(0, 230, 168);
        private static readonly Color CyanAccent = Color.FromArgb(56, 189, 248);
        private static readonly Color AmberAccent = Color.FromArgb(251, 191, 36);
        private static readonly Color RoseAccent = Color.FromArgb(251, 113, 133);
        private static readonly Color TextPrimary = Color.FromArgb(241, 245, 249);
        private static readonly Color TextSecondary = Color.FromArgb(148, 163, 184);
        private static readonly Color TextMuted = Color.FromArgb(100, 116, 139);

        private const int CompactWidth = 468;
        private const int CompactHeight = 428;
        private const int ExpandedHeight = 668;
        private const int WM_SYSCOMMAND = 0x0112;
        private const int SC_MINIMIZE = 0xF020;

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        public MainForm(
            BypassProxyEngine engine,
            WinDivertEngine winDivert,
            WintunHybridEngine wintun,
            bool autoStartOnLoad = true,
            bool startMinimized = false)
        {
            _engine = engine;
            _winDivert = winDivert;
            _wintun = wintun;
            _autoStartOnLoad = autoStartOnLoad;
            _startMinimized = startMinimized;

            ComputeDpiScale();
            LoadAppIcons();
            EnsurePaintResources();

            try { SystemPowerCoordinator.RegisterResumeHandler(OnPowerResumeUi); } catch { }

            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.UserPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.ResizeRedraw,
                true);
            UpdateStyles();

            AutoScaleMode = AutoScaleMode.None;
            Text = NetPulseBuild.DisplayName;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = BgTop;
            ForeColor = TextPrimary;
            Font = _fStatus;
            Icon = _iconActive;
            KeyPreview = true;

            ApplyWindowHeight(false);
            ComputeLayoutRectangles();

            _allowShowFromMinimizedStart = !_startMinimized;
            _minimizedToTray = _startMinimized;

            BuildAdvancedDrawerControls();
            BuildTrayIcon();

            _uiRefreshTimer = new System.Windows.Forms.Timer { Interval = 1500 };
            _uiRefreshTimer.Tick += OnUiRefreshTick;

            _engine.OnLogEvent += OnEngineLog;
            _winDivert.OnLogEvent += OnEngineLog;
            _winDivert.OnAntiCheatHandoffRequired += OnRuntimeAntiCheatHandoffRequested;
            if (_wintun != null) _wintun.OnLogEvent += OnEngineLog;
            WinDivertEngine.OnIspGameThrottlingDetected += OnIspGameThrottlingDetectedHandler;
            NetworkAccelerator.OnVpnSymbiosisChanged += OnVpnSymbiosisChangedHandler;
            SyncVpnSnapshotLockFree();

            Shown += OnFormShown;
        }

        private int S(int px) => (int)Math.Round(px * _dpiScale);
        private float SF(float px) => px * _dpiScale;

        private bool IsUiPaused =>
            _exitingCleanly || IsDisposed || Disposing || !IsHandleCreated || !Visible ||
            WindowState == FormWindowState.Minimized ||
            ClientSize.Width <= 1 || ClientSize.Height <= 1;

        private bool IsWintunRunning() => _wintun != null && _wintun.IsRunning;

        private void ComputeDpiScale()
        {
            try
            {
                using (Graphics g = CreateGraphics())
                {
                    _dpiScale = Math.Max(1.0f, Math.Min(2.25f, g.DpiX / 96.0f));
                }
            }
            catch
            {
                _dpiScale = 1.0f;
            }

            try
            {
                Rectangle wa = Screen.PrimaryScreen.WorkingArea;
                if (wa.Height > 0 && (int)Math.Round(ExpandedHeight * _dpiScale) > wa.Height - 48)
                {
                    _dpiScale = Math.Max(0.78f, (wa.Height - 48) / (float)ExpandedHeight);
                }
            }
            catch { }
        }

        private void ComputeLayoutRectangles()
        {
            int margin = S(22);
            int width = ClientSize.Width > S(300) ? ClientSize.Width : S(CompactWidth);
            int contentW = Math.Max(S(260), width - margin * 2);

            _elevateBounds = new Rectangle(width - margin - S(98) - S(6) - S(56), S(19), S(56), S(24));
            _powerBounds = new Rectangle(margin, S(74), contentW, S(124));
            _healthCardBounds = new Rectangle(margin, S(212), contentW, S(64));
            _telegramBtnBounds = new Rectangle(margin, S(288), contentW, S(38));
            _drawerToggleBounds = new Rectangle(margin, S(368), contentW, S(38));
        }

        private void ApplyWindowHeight(bool expanded)
        {
            int targetH = S(expanded ? ExpandedHeight : CompactHeight);
            Size sz = new Size(S(CompactWidth), targetH);
            MinimumSize = Size.Empty;
            MaximumSize = Size.Empty;
            ClientSize = sz;
            Size outer = Size;
            MinimumSize = outer;
            MaximumSize = outer;
            if (expanded)
            {
                try
                {
                    Rectangle wa = Screen.FromControl(this).WorkingArea;
                    if (Bottom > wa.Bottom)
                    {
                        Top = Math.Max(wa.Top, wa.Bottom - Height);
                    }
                }
                catch { }
            }
            if (_advancedPanel != null)
            {
                _advancedPanel.Visible = expanded;
            }
        }

        private static Font CreateUiFont(float pt, FontStyle style = FontStyle.Regular, bool preferSemibold = false)
        {
            if (preferSemibold)
            {
                try
                {
                    var f = new Font("Segoe UI Semibold", pt, style);
                    if (string.Equals(f.Name, "Segoe UI Semibold", StringComparison.OrdinalIgnoreCase))
                        return f;
                    f.Dispose();
                }
                catch { }
                try { return new Font("Segoe UI", pt, FontStyle.Bold); } catch { }
            }
            try { return new Font("Segoe UI", pt, style); } catch { }
            return new Font(SystemFonts.MessageBoxFont.FontFamily, pt, style);
        }

        private static Font CreateMonoFont(float pt)
        {
            try
            {
                var f = new Font("Consolas", pt, FontStyle.Regular);
                if (string.Equals(f.Name, "Consolas", StringComparison.OrdinalIgnoreCase))
                    return f;
                f.Dispose();
            }
            catch { }
            return new Font(FontFamily.GenericMonospace, pt, FontStyle.Regular);
        }

        private void EnsurePaintResources()
        {
            if (_paintResourcesReady) return;

            _fTitle = CreateUiFont(14.5f, FontStyle.Bold);
            _fBadge = CreateUiFont(7.6f, FontStyle.Regular, true);
            _fSubtitle = CreateUiFont(7.8f);
            _fPowerMain = CreateUiFont(12.8f, FontStyle.Bold);
            _fPowerMainCompact = CreateUiFont(10.4f, FontStyle.Bold);
            _fPowerSub = CreateUiFont(8.1f);
            _fPowerMeta = CreateUiFont(7.45f);
            _fHealthName = CreateUiFont(8.5f, FontStyle.Regular, true);
            _fHealthSub = CreateUiFont(7.4f);
            _fStatus = CreateUiFont(8.15f);
            _fDrawerBtn = CreateUiFont(8.4f, FontStyle.Regular, true);
            _fMono = CreateMonoFont(8.0f);

            _bTextPrimary = new SolidBrush(TextPrimary);
            _bTextSecondary = new SolidBrush(TextSecondary);
            _bTextMuted = new SolidBrush(TextMuted);
            _bCardBg = new SolidBrush(CardBg);
            _bCardHover = new SolidBrush(CardHover);
            _bEmerald = new SolidBrush(EmeraldAccent);
            _bCyan = new SolidBrush(CyanAccent);
            _bAmber = new SolidBrush(AmberAccent);
            _bRose = new SolidBrush(RoseAccent);
            _bEmeraldGlow = new SolidBrush(Color.FromArgb(48, 0, 230, 168));
            _bCyanGlow = new SolidBrush(Color.FromArgb(48, 56, 189, 248));
            _bAmberGlow = new SolidBrush(Color.FromArgb(48, 251, 191, 36));
            _bRoseGlow = new SolidBrush(Color.FromArgb(48, 251, 113, 133));

            _pCardBorder = new Pen(CardBorder, SF(1.0f));
            _pCardBorderHover = new Pen(CardBorderHover, SF(1.0f));
            _pDivider = new Pen(DividerColor, SF(1.0f));
            _pTopSheen = new Pen(Color.FromArgb(26, 255, 255, 255), SF(1.0f));

            _sfCenter = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center, FormatFlags = StringFormatFlags.NoWrap, Trimming = StringTrimming.EllipsisCharacter };
            _sfLeftTrim = new StringFormat { Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap };
            _sfLeftMidTrim = new StringFormat { LineAlignment = StringAlignment.Center, Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap };

            _paintResourcesReady = true;
        }

        private void DisposePaintResources()
        {
            if (!_paintResourcesReady) return;
            _paintResourcesReady = false;

            try { _fTitle?.Dispose(); } catch { }
            try { _fBadge?.Dispose(); } catch { }
            try { _fSubtitle?.Dispose(); } catch { }
            try { _fPowerMain?.Dispose(); } catch { }
            try { _fPowerMainCompact?.Dispose(); } catch { }
            try { _fPowerSub?.Dispose(); } catch { }
            try { _fPowerMeta?.Dispose(); } catch { }
            try { _fHealthName?.Dispose(); } catch { }
            try { _fHealthSub?.Dispose(); } catch { }
            try { _fStatus?.Dispose(); } catch { }
            try { _fDrawerBtn?.Dispose(); } catch { }
            try { _fMono?.Dispose(); } catch { }

            try { _bTextPrimary?.Dispose(); } catch { }
            try { _bTextSecondary?.Dispose(); } catch { }
            try { _bTextMuted?.Dispose(); } catch { }
            try { _bCardBg?.Dispose(); } catch { }
            try { _bCardHover?.Dispose(); } catch { }
            try { _bEmerald?.Dispose(); } catch { }
            try { _bCyan?.Dispose(); } catch { }
            try { _bAmber?.Dispose(); } catch { }
            try { _bRose?.Dispose(); } catch { }
            try { _bEmeraldGlow?.Dispose(); } catch { }
            try { _bCyanGlow?.Dispose(); } catch { }
            try { _bAmberGlow?.Dispose(); } catch { }
            try { _bRoseGlow?.Dispose(); } catch { }

            try { _pCardBorder?.Dispose(); } catch { }
            try { _pCardBorderHover?.Dispose(); } catch { }
            try { _pDivider?.Dispose(); } catch { }
            try { _pTopSheen?.Dispose(); } catch { }

            try { _sfCenter?.Dispose(); } catch { }
            try { _sfLeftTrim?.Dispose(); } catch { }
            try { _sfLeftMidTrim?.Dispose(); } catch { }
        }

        private void LoadAppIcons()
        {
            try
            {
                using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("NetPulse.App.ico"))
                {
                    if (s != null)
                    {
                        _iconActive = new Icon(s);
                    }
                }
            }
            catch { }

            if (_iconActive == null)
            {
                _iconActive = CreatePulseIcon(1);
            }
            _iconVpnSync = CreatePulseIcon(2);
            _iconIdle = CreatePulseIcon(0);
        }

        private static Icon CreatePulseIcon(int visualState)
        {
            IntPtr hIcon = IntPtr.Zero;
            using (var bmp = new Bitmap(32, 32))
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);

                Color borderColor = visualState == 1 ? EmeraldAccent : (visualState == 2 ? CyanAccent : TextMuted);
                Color waveColor = visualState == 1 ? EmeraldAccent : CyanAccent;

                using (GraphicsPath path = CreateRoundedPath(new Rectangle(2, 2, 28, 28), 7))
                using (var bg = new LinearGradientBrush(new Rectangle(2, 2, 28, 28),
                    Color.FromArgb(14, 24, 42), Color.FromArgb(7, 13, 24), LinearGradientMode.ForwardDiagonal))
                using (var border = new Pen(borderColor, 2.0f))
                using (var wavePen = new Pen(waveColor, 2.5f))
                {
                    g.FillPath(bg, path);
                    g.DrawPath(border, path);
                    wavePen.StartCap = LineCap.Round;
                    wavePen.EndCap = LineCap.Round;
                    wavePen.LineJoin = LineJoin.Round;
                    g.DrawLines(wavePen, new PointF[]
                    {
                        new PointF(6f, 17.5f),
                        new PointF(11f, 17.5f),
                        new PointF(14f, 9f),
                        new PointF(18f, 23.5f),
                        new PointF(21.5f, 14.5f),
                        new PointF(26f, 14.5f)
                    });
                }

                hIcon = bmp.GetHicon();
                try
                {
                    using (Icon temp = Icon.FromHandle(hIcon))
                    {
                        return (Icon)temp.Clone();
                    }
                }
                finally
                {
                    if (hIcon != IntPtr.Zero)
                    {
                        try { DestroyIcon(hIcon); } catch { }
                    }
                }
            }
        }

        private void BuildAdvancedDrawerControls()
        {
            int margin = S(22);
            int contentW = ClientSize.Width - margin * 2;

            _advancedPanel = new Panel
            {
                Location = new Point(margin, S(416)),
                Size = new Size(contentW, S(236)),
                BackColor = Color.Transparent,
                Visible = false
            };

            _autostartCheck = new CheckBox
            {
                Text = "Автозапуск с Windows (тихий старт в трей)",
                Location = new Point(S(2), S(4)),
                Size = new Size(contentW - S(4), S(22)),
                BackColor = Color.Transparent,
                ForeColor = TextPrimary,
                Font = _fStatus,
                Checked = false,
                Cursor = Cursors.Hand
            };
            _autostartCheck.CheckedChanged += OnAutostartToggled;
            _advancedPanel.Controls.Add(_autostartCheck);

            _acceleratorCheck = new CheckBox
            {
                Text = "Ускоритель сети и игр (низкий пинг)",
                Location = new Point(S(2), S(30)),
                Size = new Size(contentW - S(4), S(22)),
                BackColor = Color.Transparent,
                ForeColor = TextSecondary,
                Font = _fStatus,
                Checked = true,
                Cursor = Cursors.Hand
            };
            _acceleratorCheck.CheckedChanged += OnAcceleratorToggled;
            _advancedPanel.Controls.Add(_acceleratorCheck);

            int btnGap = S(8);
            int btnW = (contentW - btnGap * 2) / 3;
            int btnH = S(32);

            _probeServicesBtn = CreateStyledButton(
                "Проверить всё",
                new Point(0, S(60)),
                new Size(btnW, btnH),
                Color.FromArgb(14, 54, 51),
                Color.FromArgb(26, 94, 86),
                Color.FromArgb(20, 72, 68));
            _probeServicesBtn.Click += OnProbeServicesClicked;
            _advancedPanel.Controls.Add(_probeServicesBtn);

            _refreshNetworkBtn = CreateStyledButton(
                "Обновить сеть",
                new Point(btnW + btnGap, S(60)),
                new Size(btnW, btnH),
                Color.FromArgb(16, 44, 70),
                Color.FromArgb(30, 82, 126),
                Color.FromArgb(23, 60, 95));
            _refreshNetworkBtn.Click += OnRefreshNetworkClicked;
            _advancedPanel.Controls.Add(_refreshNetworkBtn);

            _telegramConnectBtn = CreateStyledButton(
                "Подключить TG",
                new Point((btnW + btnGap) * 2, S(60)),
                new Size(contentW - (btnW + btnGap) * 2, btnH),
                Color.FromArgb(21, 37, 68),
                Color.FromArgb(40, 68, 118),
                Color.FromArgb(29, 51, 92));
            _telegramConnectBtn.Click += OnConnectTelegramClicked;
            _advancedPanel.Controls.Add(_telegramConnectBtn);

            _telemetryLabel = new Label
            {
                Location = new Point(S(2), S(100)),
                Size = new Size(contentW - S(4), S(18)),
                BackColor = Color.Transparent,
                ForeColor = TextMuted,
                Font = _fHealthSub,
                Text = "Ядро · DoH: " + (DohResolver.LastActiveProvider ?? "Авто") + " · 0 МБ · 0с"
            };
            _advancedPanel.Controls.Add(_telemetryLabel);

            _logListBox = new ListBox
            {
                Location = new Point(0, S(122)),
                Size = new Size(contentW, S(106)),
                BackColor = Color.FromArgb(10, 16, 29),
                ForeColor = Color.FromArgb(165, 198, 238),
                BorderStyle = BorderStyle.FixedSingle,
                Font = _fMono,
                IntegralHeight = false
            };
            _advancedPanel.Controls.Add(_logListBox);

            Controls.Add(_advancedPanel);

            _toolTip = new ToolTip { AutoPopDelay = 10000, InitialDelay = 450, ReshowDelay = 200 };
            _toolTip.SetToolTip(_autostartCheck,
                "Запускает NetPulse автоматически в системном трее при входе в Windows.");
            _toolTip.SetToolTip(_acceleratorCheck,
                "Ускоряет отклик сети и снижает задержки в играх, звонках и видео (все изменения полностью обратимы).");
            _toolTip.SetToolTip(_refreshNetworkBtn,
                "Обновляет подключение, очищает сетевые кэши и переподключает Telegram без перезапуска NetPulse.");
            _toolTip.SetToolTip(_telegramConnectBtn,
                "Открывает быстрое подключение Telegram Desktop к локальному мосту NetPulse (127.0.0.1:" + _engine.SocksPort + ").");
        }

        private Button CreateStyledButton(string text, Point location, Size size, Color backColor, Color borderColor, Color hoverColor)
        {
            var btn = new Button
            {
                Text = text,
                Location = location,
                Size = size,
                BackColor = backColor,
                ForeColor = TextPrimary,
                FlatStyle = FlatStyle.Flat,
                Font = _fDrawerBtn,
                Cursor = Cursors.Hand
            };
            btn.FlatAppearance.BorderColor = borderColor;
            btn.FlatAppearance.BorderSize = 1;
            btn.FlatAppearance.MouseOverBackColor = hoverColor;
            btn.FlatAppearance.MouseDownBackColor = backColor;
            return btn;
        }

        private void BuildTrayIcon()
        {
            _trayRenderer = new CyberGlassTrayRenderer(
                () => _bypassActive,
                () => _bypassActive && _vpnSyncActive,
                _dpiScale);
            _trayMenu = new ContextMenuStrip
            {
                Renderer = _trayRenderer,
                ShowImageMargin = true,
                ShowCheckMargin = false,
                ImageScalingSize = new Size(S(18), S(18)),
                BackColor = Color.FromArgb(13, 21, 38),
                ForeColor = TextPrimary,
                Font = _trayRenderer.RegularFont,
                Padding = new Padding(S(4), S(6), S(4), S(6)),
                DropShadowEnabled = true
            };

            _trayHeaderItem = new ToolStripMenuItem("○ " + NetPulseBuild.DisplayName + " · Выключен")
            {
                Tag = "header",
                Enabled = false,
                Font = _trayRenderer.SemiboldFont,
                Padding = new Padding(0, S(5), S(12), S(5))
            };

            _trayToggleItem = new ToolStripMenuItem("Включить защиту", null, (s, e) => ToggleBypassState())
            {
                Tag = "toggle",
                Font = _trayRenderer.SemiboldFont,
                Padding = new Padding(0, S(4), S(12), S(4))
            };

            _trayTelegramItem = new ToolStripMenuItem("Подключить Telegram", null, OnConnectTelegramClicked)
            {
                Tag = "telegram",
                Padding = new Padding(0, S(4), S(10), S(4))
            };

            _trayProbeItem = new ToolStripMenuItem("Проверить связь", null, (s, e) =>
            {
                ShowMainWindow();
                ProbeServicesAsync(silent: false);
            })
            {
                Tag = "probe",
                Padding = new Padding(0, S(4), S(10), S(4))
            };

            _trayRefreshItem = new ToolStripMenuItem("Обновить сеть", null, (s, e) => RefreshNetworkStateAsync())
            {
                Tag = "refresh",
                Padding = new Padding(0, S(4), S(10), S(4))
            };

            _trayShowItem = new ToolStripMenuItem("Открыть NetPulse", null, (s, e) => ShowMainWindow())
            {
                Tag = "open",
                Padding = new Padding(0, S(4), S(10), S(4))
            };

            _trayAutostartItem = new ToolStripMenuItem("Автозапуск с Windows", null, (s, e) =>
            {
                if (_autostartCheck != null && !_autostartCheck.IsDisposed)
                {
                    _autostartCheck.Checked = !_autostartCheck.Checked;
                }
                else
                {
                    SetAutostartAsync(!NetworkAccelerator.IsWindowsAutostartEnabled());
                }
            })
            {
                Tag = "autostart",
                CheckOnClick = false,
                Padding = new Padding(0, S(4), S(10), S(4))
            };

            _trayExitItem = new ToolStripMenuItem("Выход (восстановить сеть)", null, (s, e) => ExitApplicationCleanly())
            {
                Tag = "danger",
                Padding = new Padding(0, S(4), S(10), S(4))
            };

            _trayMenu.Items.Add(_trayHeaderItem);
            _trayMenu.Items.Add(new ToolStripSeparator());
            _trayMenu.Items.Add(_trayToggleItem);
            _trayMenu.Items.Add(_trayTelegramItem);
            _trayMenu.Items.Add(_trayProbeItem);
            _trayMenu.Items.Add(_trayRefreshItem);
            _trayMenu.Items.Add(_trayShowItem);
            _trayMenu.Items.Add(new ToolStripSeparator());
            _trayMenu.Items.Add(_trayAutostartItem);
            _trayMenu.Items.Add(_trayExitItem);

            _trayMenu.Opening += OnTrayMenuOpening;

            _trayIcon = new NotifyIcon
            {
                Icon = _iconIdle ?? _iconActive,
                Text = NetPulseBuild.DisplayName + " — Выключен",
                ContextMenuStrip = _trayMenu,
                Visible = true
            };
            _trayIcon.MouseClick += (s, e) =>
            {
                if (e.Button == MouseButtons.Left)
                {
                    ShowMainWindow();
                }
            };
            _trayIcon.DoubleClick += (s, e) => ShowMainWindow();
        }

        private string GetVpnSyncDisplayText()
        {
            string raw = _vpnSyncName;
            string vpnName = string.IsNullOrWhiteSpace(raw) ? "VPN" : raw.Trim();
            if (vpnName.Length > 26) vpnName = vpnName.Substring(0, 25) + "…";
            return "Синхронизация с VPN (" + vpnName + ")";
        }

        private void SyncVpnSnapshotLockFree()
        {
            try
            {
                bool vpnFull;
                uint[] vpnExcluded;
                string vpnName;
                string vpnFp;
                NetworkAccelerator.GetVpnSymbiosisState(out vpnFull, out vpnExcluded, out vpnName, out vpnFp);
                _vpnSyncActive = vpnFull;
                _vpnSyncName = vpnFull ? (string.IsNullOrWhiteSpace(vpnName) ? "VPN" : vpnName.Trim()) : "";
            }
            catch { }
        }

        private bool IsFullParityEngineActive() => (_winDivert != null && _winDivert.IsRunning) || IsWintunRunning();

        private string BuildActiveStatusMessage()
        {
            if (_vpnSyncActive)
            {
                return GetVpnSyncDisplayText() + " · Конфликты исключены";
            }
            if (_winDivert != null && _winDivert.IsRunning)
            {
                return _acceleratorEnabled
                    ? "Полная защита и ускоритель активны · Античиты и VPN совместимы"
                    : "Полная защита активна · Античиты и VPN совместимы";
            }
            if (IsWintunRunning())
            {
                if (_autoSwitchedDueToAntiCheat && !string.IsNullOrEmpty(_activeAntiCheatName))
                {
                    return "Полная защита активна (совместимость с " + _activeAntiCheatName + ") · Все сервисы и игры";
                }
                if (WinDivertNative.IsWindowsArm64())
                {
                    return "Полная защита ARM64 активна · Все сайты, игры и мессенджеры";
                }
                return _acceleratorEnabled
                    ? "Полная защита и ускоритель активны · Античиты и VPN совместимы"
                    : "Полная защита активна · Античиты и VPN совместимы";
            }
            return WinDivertNative.IsAdministrator()
                ? "Резервный прокси активен (нажмите «Обновить сеть» для драйвера)"
                : "Прокси для браузеров (нажмите «Админ» для полной защиты)";
        }

        private string BuildActiveTrayTooltip()
        {
            if (!_bypassActive) return NetPulseBuild.DisplayName + " — Выключен";
            if (_vpnSyncActive) return NetPulseBuild.DisplayName + " — " + GetVpnSyncDisplayText();
            return NetPulseBuild.DisplayName + " — Защита активна";
        }

        private void OnVpnSymbiosisChangedHandler(bool fullTunnelVpnActive, string activeVpnName)
        {
            if (_exitingCleanly || IsDisposed) return;

            string normalized = fullTunnelVpnActive
                ? (string.IsNullOrWhiteSpace(activeVpnName) ? "VPN" : activeVpnName.Trim())
                : "";
            bool prevActive = _vpnSyncActive;
            string prevName = _vpnSyncName ?? "";

            _vpnSyncActive = fullTunnelVpnActive;
            _vpnSyncName = normalized;

            if (prevActive != fullTunnelVpnActive || !string.Equals(prevName, normalized, StringComparison.Ordinal))
            {
                OnEngineLog(fullTunnelVpnActive
                    ? ("Синхронизация с VPN (" + normalized + ") активна — NetPulse работает без конфликтов.")
                    : "VPN отключён — полная защита NetPulse мгновенно восстановлена.");
            }

            SafeBeginInvoke(() =>
            {
                if (_exitingCleanly || IsDisposed) return;
                if (_bypassActive &&
                    Volatile.Read(ref _transitionInFlight) == 0 &&
                    Volatile.Read(ref _refreshInFlight) == 0)
                {
                    _statusMessage = BuildActiveStatusMessage();
                    _statusColor = _vpnSyncActive
                        ? CyanAccent
                        : (IsFullParityEngineActive() ? EmeraldAccent : AmberAccent);
                    SetTrayText(BuildActiveTrayTooltip());
                }
                UpdateTrayVisuals();
                RefreshTelemetrySummary();
                SafeInvalidate();
            });
        }

        private void OnTrayMenuOpening(object sender, System.ComponentModel.CancelEventArgs e)
        {
            if (_exitingCleanly || IsDisposed) return;

            SyncVpnSnapshotLockFree();

            long wsMb = 0;
            try
            {
                EngineHealthSnapshot snap = _engine.GetHealthSnapshot();
                if (snap != null) wsMb = snap.WorkingSetMb;
            }
            catch { }

            if (wsMb <= 0)
            {
                try
                {
                    using (Process proc = Process.GetCurrentProcess())
                    {
                        wsMb = Math.Max(1, proc.WorkingSet64 / (1024L * 1024L));
                    }
                }
                catch { }
            }

            if (_trayHeaderItem != null)
            {
                if (Volatile.Read(ref _refreshInFlight) != 0)
                {
                    _trayHeaderItem.Text = "◌ " + NetPulseBuild.DisplayName + " · Обновление сети...";
                }
                else if (Volatile.Read(ref _transitionInFlight) != 0)
                {
                    _trayHeaderItem.Text = "◌ " + NetPulseBuild.DisplayName + " · Запуск...";
                }
                else if (_bypassActive && _vpnSyncActive)
                {
                    _trayHeaderItem.Text = "● " + GetVpnSyncDisplayText() + " · " + wsMb + " МБ";
                }
                else if (_bypassActive)
                {
                    _trayHeaderItem.Text = "● " + NetPulseBuild.DisplayName + " · Защита активна (" + wsMb + " МБ)";
                }
                else
                {
                    _trayHeaderItem.Text = "○ " + NetPulseBuild.DisplayName + " · Выключен";
                }
            }

            if (_trayToggleItem != null)
            {
                _trayToggleItem.Text = _bypassActive ? "Выключить защиту" : "Включить защиту";
                _trayToggleItem.Enabled = Volatile.Read(ref _transitionInFlight) == 0;
            }

            if (_trayRefreshItem != null)
            {
                _trayRefreshItem.Enabled = Volatile.Read(ref _refreshInFlight) == 0 && Volatile.Read(ref _transitionInFlight) == 0;
            }

            if (_trayAutostartItem != null && _autostartCheck != null && !_autostartCheck.IsDisposed)
            {
                _trayAutostartItem.Checked = _autostartCheck.Checked;
            }
        }

        private void SetTrayText(string text)
        {
            if (_trayIcon == null) return;
            if (string.IsNullOrEmpty(text)) text = NetPulseBuild.DisplayName;
            if (text.Length > 63) text = text.Substring(0, 63);
            try { _trayIcon.Text = text; } catch { }
        }

        private void UpdateTrayVisuals()
        {
            if (_exitingCleanly || IsDisposed || Disposing || _trayIcon == null) return;
            try
            {
                Icon target = _bypassActive
                    ? (_vpnSyncActive ? (_iconVpnSync ?? _iconActive) : _iconActive)
                    : (_iconIdle ?? _iconActive);
                if (target != null && !ReferenceEquals(_trayIcon.Icon, target))
                {
                    _trayIcon.Icon = target;
                }
                if (target != null && !ReferenceEquals(Icon, target))
                {
                    Icon = target;
                }
            }
            catch { }

            if (_trayToggleItem != null)
            {
                _trayToggleItem.Text = _bypassActive ? "Выключить защиту" : "Включить защиту";
            }
        }

        protected override void SetVisibleCore(bool value)
        {
            if (!_allowShowFromMinimizedStart)
            {
                value = false;
                if (!IsHandleCreated && !_exitingCleanly && !IsDisposed && !Disposing)
                {
                    CreateHandle();
                    BeginInitialStartupOnce();
                }
            }
            base.SetVisibleCore(value);
        }

        private void BeginInitialStartupOnce()
        {
            if (Interlocked.CompareExchange(ref _startupInitialized, 1, 0) != 0)
                return;

            if (_startMinimized)
            {
                _minimizedToTray = true;
                // Never evict working set on minimize: paging out WinDivert packet buffers & JIT code pages
                // causes page-fault storms and kernel queue drops. Re-assert Win11 anti-throttle instead!
                NetworkAccelerator.OnWindowHiddenToTray(ensureHighPriority: IsFullParityEngineActive());
            }

            // Load Windows autostart status asynchronously (never block UI)
            ThreadPool.QueueUserWorkItem(_ =>
            {
                bool enabled = false;
                try { enabled = NetworkAccelerator.IsWindowsAutostartEnabled(); } catch { }
                SafeBeginInvoke(() =>
                {
                    if (_exitingCleanly || IsDisposed || Disposing) return;
                    _suppressCheckboxEvents = true;
                    try
                    {
                        if (_autostartCheck != null && !_autostartCheck.IsDisposed) _autostartCheck.Checked = enabled;
                        if (_trayAutostartItem != null) _trayAutostartItem.Checked = enabled;
                    }
                    finally
                    {
                        _suppressCheckboxEvents = false;
                    }
                });
            });

            if (_autoStartOnLoad && !_bypassActive)
            {
                StartBypassAsync(isAutoResume: false);
            }

            IspFingerprinter.StartBackgroundDiscovery(OnEngineLog);
        }

        private void OnFormShown(object sender, EventArgs e)
        {
            BeginInitialStartupOnce();
        }

        private void SafeBeginInvoke(Action action)
        {
            if (action == null || _exitingCleanly || IsDisposed || Disposing || !IsHandleCreated) return;
            try
            {
                BeginInvoke(action);
            }
            catch (ObjectDisposedException) { }
            catch (InvalidOperationException) { }
            catch { }
        }

        private void SafeInvalidate(Rectangle? region = null)
        {
            if (IsUiPaused) return;
            try
            {
                if (region.HasValue) Invalidate(region.Value);
                else Invalidate();
            }
            catch { }
        }

        private void UpdateUiRefreshTimerState()
        {
            if (_uiRefreshTimer == null) return;
            bool shouldRun = !IsUiPaused && _bypassActive;
            if (shouldRun && !_uiRefreshTimer.Enabled)
            {
                _uiRefreshTimer.Start();
            }
            else if (!shouldRun && _uiRefreshTimer.Enabled)
            {
                _uiRefreshTimer.Stop();
            }
        }

        private void OnUiRefreshTick(object sender, EventArgs e)
        {
            if (IsUiPaused || !_bypassActive)
            {
                UpdateUiRefreshTimerState();
                return;
            }

            RefreshTelemetrySummary();
            SafeInvalidate();
        }

        private void RefreshTelemetrySummary()
        {
            if (IsUiPaused) return;

            SyncVpnSnapshotLockFree();

            EngineHealthSnapshot snap = null;
            try { snap = _engine.GetHealthSnapshot(); } catch { }

            if (_bypassActive && snap != null)
            {
                if ((snap.TgPoolReadyCount > 0 || TelegramWssFront.LastTelegramProxyActivityTicks > 0) &&
                    _tgHealth == UiServiceHealth.Unknown)
                {
                    _tgHealth = UiServiceHealth.Healthy;
                    _tgHint = "WSS OK";
                }
                if (snap.YoutubeShortsReady && _shortsHealth == UiServiceHealth.Unknown)
                {
                    _shortsHealth = UiServiceHealth.Healthy;
                    _shortsHint = "Готов";
                }
            }

            if (_advancedExpanded && _telemetryLabel != null && !_telemetryLabel.IsDisposed)
            {
                long wsMb = snap != null ? snap.WorkingSetMb : 0;
                long upSec = snap != null ? snap.UptimeSeconds : 0;
                string upStr = upSec >= 3600
                    ? string.Format("{0}ч {1}м", upSec / 3600, (upSec % 3600) / 60)
                    : (upSec >= 60 ? string.Format("{0}м", upSec / 60) : (upSec + "с"));
                string coreStr = (_bypassActive && _vpnSyncActive)
                    ? GetVpnSyncDisplayText()
                    : (_winDivert.IsRunning
                        ? "Ядро"
                        : (IsWintunRunning() ? "Wintun" : (_bypassActive ? "Резервный прокси" : "Выключен")));
                string doh = (snap != null && !string.IsNullOrEmpty(snap.DohProvider))
                    ? snap.DohProvider
                    : (DohResolver.LastActiveProvider ?? "Авто");
                long heals = snap != null ? snap.SelfHealCount : _winDivert.SelfHealCount;
                string healSuffix = heals > 0 ? (" · Heal:" + heals) : "";

                _telemetryLabel.Text = (_bypassActive && _vpnSyncActive)
                    ? string.Format("{0} · {1} МБ · {2}", coreStr, wsMb, upStr)
                    : string.Format("{0} · DoH: {1} · {2} МБ · {3}{4}", coreStr, doh, wsMb, upStr, healSuffix);

                if (_toolTip != null && snap != null && !string.IsNullOrEmpty(snap.ActiveStrategySummary) &&
                    !string.Equals(_lastTelemetryTip, snap.ActiveStrategySummary, StringComparison.Ordinal))
                {
                    _lastTelemetryTip = snap.ActiveStrategySummary;
                    _toolTip.SetToolTip(_telemetryLabel, _lastTelemetryTip);
                }
            }
        }

        private bool TryStartWintunFullParity(out string wtErr)
        {
            wtErr = null;
            if (_wintun == null)
            {
                wtErr = "Wintun engine unavailable";
                return false;
            }
            bool started = _wintun.IsRunning || _wintun.Start(out wtErr);
            if (!started)
            {
                try { WintunHybridEngine.CleanupStaleAdapterIfPresent(); } catch { }
                Thread.Sleep(150);
                started = _wintun.Start(out wtErr);
            }
            if (!started)
            {
                try { WintunHybridEngine.CleanupStaleAdapterIfPresent(); } catch { }
                return false;
            }

            // Immediately self-verify real connectivity through Wintun (physical NIC uplink + unpoisoned DoH DNS).
            // If Wintun fails live verification, roll back ALL routes & NRPT immediately so internet NEVER drops!
            string verifyDiag;
            if (!_wintun.VerifyLiveConnectivity(out verifyDiag, 2500))
            {
                OnEngineLog("Wintun самопроверка не пройдена (" + verifyDiag + ") — немедленный откат маршрутов без потери сети.");
                try { _wintun.Stop(); } catch { }
                try { WintunHybridEngine.CleanupStaleAdapterIfPresent(); } catch { }
                wtErr = "Wintun self-check failed: " + verifyDiag;
                return false;
            }
            return true;
        }

        public void ToggleBypassState()
        {
            if (Volatile.Read(ref _uacElevationInProgress) != 0) return;
            if (Volatile.Read(ref _transitionInFlight) != 0) return;

            if (!_bypassActive)
            {
                StartBypassAsync(isAutoResume: false);
            }
            else
            {
                StopBypassAsync();
            }
        }

        private void StartBypassAsync(bool isAutoResume)
        {
            if (Interlocked.CompareExchange(ref _transitionInFlight, 1, 0) != 0)
                return;

            if (!isAutoResume)
            {
                _transientResumeAttempted = false;
                _autoSwitchedDueToAntiCheat = false;
                _activeAntiCheatName = "";
                _eacResumeRetryCount = 0;
            }

            bool accelEnabled = _acceleratorEnabled;

            _statusMessage = "Запуск полной защиты и ускорителя сети...";
            _statusColor = CyanAccent;
            SetTrayText(NetPulseBuild.DisplayName + " — Запуск...");
            SafeInvalidate();

            ThreadPool.QueueUserWorkItem(_ =>
            {
                bool activeResult = false;
                bool usedAntiCheat = false;
                string detectedAcName = "";
                bool startEacWatcher = false;
                string statusText = "";
                Color statusClr = EmeraldAccent;
                string trayText = NetPulseBuild.DisplayName + " — Защита активна";

                try
                {
                    try { NetworkAccelerator.RefreshVpnSymbiosisSnapshotNow(); } catch { }
                    SyncVpnSnapshotLockFree();

                    string accelSummary = NetworkAccelerator.Apply(accelEnabled);
                    OnEngineLog("Ускоритель: " + accelSummary);

                    // Local proxy stays ready on 127.0.0.1:10808/10809 in SmartPAC mode
                    _engine.SmartPacMode = true;
                    if (!_engine.IsRunning)
                    {
                        try { _engine.Start(BypassProxyEngine.DefaultSocksPort, BypassProxyEngine.DefaultHttpPort); } catch { }
                    }

                    if (WinDivertNative.IsAdministrator())
                    {
                        if (WinDivertNative.IsWindowsArm64())
                        {
                            if (_winDivert != null && _winDivert.IsRunning)
                            {
                                try { _winDivert.Stop(); } catch { }
                            }
                            string wtErr = null;
                            string pacErr = null;
                            if (TryStartWintunFullParity(out wtErr))
                            {
                                TryStartSystemPacProxy(out pacErr);
                                activeResult = true;
                                statusText = "Полная защита ARM64 активна · Все сайты, игры и мессенджеры";
                                statusClr = EmeraldAccent;
                                trayText = NetPulseBuild.DisplayName + " — Защита активна";
                            }
                            else if (TryStartSystemPacProxy(out pacErr))
                            {
                                activeResult = true;
                                statusText = "Резервный прокси активен (драйвер недоступен)";
                                statusClr = AmberAccent;
                                trayText = NetPulseBuild.DisplayName + " — Резервный прокси";
                                OnEngineLog("ARM64 Wintun failed -> fallback proxy: " + (wtErr ?? pacErr ?? ""));
                            }
                            else
                            {
                                statusText = "Ошибка запуска: " + (pacErr ?? wtErr ?? "проверьте права");
                                statusClr = RoseAccent;
                                trayText = NetPulseBuild.DisplayName + " — Ошибка";
                            }
                        }
                        else
                        {
                            string blockingAc;
                            bool acBlocking = WinDivertEngine.IsActiveGameAntiCheatBlockingWinDivert(out blockingAc);
                            if (acBlocking)
                            {
                                if (_winDivert != null && _winDivert.IsRunning)
                                {
                                    // Preserve Windows DNS cache across the sub-second handoff until Wintun's 10.254.254.1 DoH DNS is live!
                                    try { _winDivert.Stop(flushWindowsDnsCache: false); } catch { }
                                }
                                bool isTransientAc = WinDivertEngine.IsTransientGameAntiCheatActive();
                                detectedAcName = blockingAc ?? "";
                                string wtErr = null;
                                string pacErr = null;
                                if (TryStartWintunFullParity(out wtErr))
                                {
                                    TryStartSystemPacProxy(out pacErr);
                                    activeResult = true;
                                    usedAntiCheat = true;
                                    startEacWatcher = isTransientAc && !_transientResumeAttempted;
                                    statusText = "Полная защита активна (совместимость с " + blockingAc + ") · Все сервисы и игры";
                                    statusClr = EmeraldAccent;
                                    trayText = NetPulseBuild.DisplayName + " — Защита активна";
                                    OnEngineLog("Обнаружен " + blockingAc + " — включён полный WHQL-драйвер Wintun с DoH DNS (сеть проверена).");
                                }
                                else if (TryStartSystemPacProxy(out pacErr))
                                {
                                    try { WintunHybridEngine.CleanupStaleNrptRulesIfPresent(); } catch { }
                                    activeResult = true;
                                    usedAntiCheat = true;
                                    startEacWatcher = isTransientAc && !_transientResumeAttempted;
                                    statusText = "Резервный прокси активен (Wintun недоступен при " + blockingAc + ")";
                                    statusClr = AmberAccent;
                                    trayText = NetPulseBuild.DisplayName + " — Резервный прокси";
                                    OnEngineLog("Wintun не запустился при " + blockingAc + " (" + (wtErr ?? "unknown") + ") — все маршруты откачены, работает резервный прокси.");
                                }
                                else
                                {
                                    try { WintunHybridEngine.CleanupStaleNrptRulesIfPresent(); } catch { }
                                    statusText = "Ошибка запуска: " + (pacErr ?? wtErr ?? "порты заняты");
                                    statusClr = RoseAccent;
                                    trayText = NetPulseBuild.DisplayName + " — Ошибка";
                                }
                            }
                            else
                            {
                                if (IsWintunRunning())
                                {
                                    try { _wintun.Stop(); } catch { }
                                }
                                SystemProxyManager.DisableSystemProxy();

                                string wdErr = null;
                                bool wdOk = _winDivert.IsRunning;
                                if (wdOk)
                                {
                                    _winDivert.Mode = KernelBypassMode.Standard;
                                }
                                else
                                {
                                    wdOk = _winDivert.Start(KernelBypassMode.Standard, out wdErr);
                                }

                                if (wdOk)
                                {
                                    _engine.Profile = BypassProfile.SmartMultiSplit;
                                    activeResult = true;
                                    statusText = accelEnabled
                                        ? "Полная защита и ускоритель активны · Античиты и VPN совместимы"
                                        : "Полная защита активна · Античиты и VPN совместимы";
                                    statusClr = EmeraldAccent;
                                    trayText = NetPulseBuild.DisplayName + " — Защита активна";
                                }
                                else
                                {
                                    bool isTransientAc = WinDivertEngine.IsTransientGameAntiCheatActive();
                                    bool isAcErr = IsAntiCheatOrDriverConflict(wdErr) || isTransientAc;
                                    string wtErr = null;
                                    string pacErr = null;
                                    if (TryStartWintunFullParity(out wtErr))
                                    {
                                        TryStartSystemPacProxy(out pacErr);
                                        activeResult = true;
                                        usedAntiCheat = isAcErr;
                                        startEacWatcher = isTransientAc && !_transientResumeAttempted;
                                        statusText = accelEnabled
                                            ? "Полная защита и ускоритель активны · Античиты и VPN совместимы"
                                            : "Полная защита активна · Античиты и VPN совместимы";
                                        statusClr = EmeraldAccent;
                                        trayText = NetPulseBuild.DisplayName + " — Защита активна";
                                        OnEngineLog("Переход на полный WHQL-драйвер Wintun: " + (wdErr ?? ""));
                                    }
                                    else if (TryStartSystemPacProxy(out pacErr))
                                    {
                                        activeResult = true;
                                        usedAntiCheat = isAcErr;
                                        startEacWatcher = isTransientAc && !_transientResumeAttempted;
                                        statusText = "Резервный прокси активен (драйвер недоступен)";
                                        statusClr = AmberAccent;
                                        trayText = NetPulseBuild.DisplayName + " — Резервный прокси";
                                        OnEngineLog("Wintun не запустился (" + (wtErr ?? wdErr ?? "") + ") — резервный прокси.");
                                    }
                                    else
                                    {
                                        statusText = "Ошибка запуска: " + (pacErr ?? wtErr ?? wdErr ?? "проверьте права");
                                        statusClr = RoseAccent;
                                        trayText = NetPulseBuild.DisplayName + " — Ошибка";
                                    }
                                }
                            }
                        }
                    }
                    else
                    {
                        if (_winDivert != null && _winDivert.IsRunning) _winDivert.Stop();
                        if (IsWintunRunning()) _wintun.Stop();
                        string pacErr;
                        if (TryStartSystemPacProxy(out pacErr))
                        {
                            activeResult = true;
                            statusText = "Прокси для браузеров (нажмите «Админ» для полной защиты)";
                            statusClr = AmberAccent;
                            trayText = NetPulseBuild.DisplayName + " — Нужны права Админ";
                        }
                        else
                        {
                            statusText = "Ошибка запуска: " + (pacErr ?? "порты заняты");
                            statusClr = RoseAccent;
                            trayText = NetPulseBuild.DisplayName + " — Ошибка";
                        }
                    }

                    SyncVpnSnapshotLockFree();
                }
                catch (Exception ex)
                {
                    statusText = "Ошибка запуска: " + ex.Message;
                    statusClr = RoseAccent;
                    trayText = NetPulseBuild.DisplayName + " — Ошибка";
                    OnEngineLog("Ошибка старта: " + ex.Message);
                }
                finally
                {
                    if (_exitingCleanly)
                    {
                        try { if (_winDivert != null && _winDivert.IsRunning) _winDivert.Stop(); } catch { }
                        try { if (IsWintunRunning()) _wintun.Stop(); } catch { }
                        try { SystemProxyManager.DisableSystemProxy(); } catch { }
                        try { NetworkAccelerator.RestoreSystemTweaks(); } catch { }
                        activeResult = false;
                    }
                    Interlocked.Exchange(ref _transitionInFlight, 0);
                }

                SafeBeginInvoke(() =>
                {
                    if (_exitingCleanly || IsDisposed) return;

                    _bypassActive = activeResult;
                    _autoSwitchedDueToAntiCheat = usedAntiCheat;
                    _activeAntiCheatName = usedAntiCheat ? detectedAcName : "";

                    if (_bypassActive && _vpnSyncActive)
                    {
                        _statusMessage = GetVpnSyncDisplayText() + " · Конфликты исключены";
                        _statusColor = CyanAccent;
                        trayText = NetPulseBuild.DisplayName + " — " + GetVpnSyncDisplayText();
                    }
                    else
                    {
                        _statusMessage = statusText;
                        _statusColor = statusClr;
                    }

                    if (_bypassActive)
                    {
                        _ytHealth = UiServiceHealth.Checking;
                        _shortsHealth = UiServiceHealth.Checking;
                        _discordHealth = UiServiceHealth.Checking;
                        _tgHealth = (TelegramWssFront.LastTelegramProxyActivityTicks > 0 || TelegramWssFront.PoolReadyCount > 0)
                            ? UiServiceHealth.Healthy
                            : UiServiceHealth.Checking;
                        _ytHint = "Проверка";
                        _shortsHint = "Проверка";
                        _discordHint = "Проверка";
                        _tgHint = _tgHealth == UiServiceHealth.Healthy ? "WSS OK" : "Проверка";
                    }
                    else
                    {
                        ResetHealthDots();
                    }

                    if (startEacWatcher)
                    {
                        StartTransientAntiCheatWatcher();
                    }
                    else
                    {
                        StopTransientAntiCheatWatcher();
                    }

                    UpdateTrayVisuals();
                    SetTrayText(trayText);
                    UpdateUiRefreshTimerState();
                    RefreshTelemetrySummary();
                    SafeInvalidate();

                    if (_bypassActive)
                    {
                        ProbeServicesAsync(silent: true, initialDelayMs: 650);
                    }
                });
            });
        }

        private void StopBypassAsync()
        {
            if (Interlocked.CompareExchange(ref _transitionInFlight, 1, 0) != 0)
                return;

            _statusMessage = "Отключение защиты и восстановление сетевых настроек...";
            _statusColor = TextSecondary;
            SafeInvalidate();

            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    StopTransientAntiCheatWatcherSafe();
                    _autoSwitchedDueToAntiCheat = false;
                    _activeAntiCheatName = "";
                    _transientResumeAttempted = false;
                    _eacResumeRetryCount = 0;

                    try { if (_winDivert != null && _winDivert.IsRunning) _winDivert.Stop(); } catch { }
                    try { if (IsWintunRunning()) _wintun.Stop(); } catch { }
                    try { SystemProxyManager.DisableSystemProxy(); } catch { }
                    try { NetworkAccelerator.RestoreSystemTweaks(); } catch { }
                }
                finally
                {
                    Interlocked.Exchange(ref _transitionInFlight, 0);
                }

                SafeBeginInvoke(() =>
                {
                    if (_exitingCleanly || IsDisposed) return;

                    _bypassActive = false;
                    _statusMessage = "Выключен · Сетевые настройки полностью восстановлены";
                    _statusColor = TextSecondary;
                    ResetHealthDots();
                    UpdateTrayVisuals();
                    SetTrayText(NetPulseBuild.DisplayName + " — Выключен");
                    UpdateUiRefreshTimerState();
                    RefreshTelemetrySummary();
                    SafeInvalidate();
                });
            });
        }

        private void RefreshNetworkStateAsync()
        {
            if (_exitingCleanly || IsDisposed) return;
            if (Volatile.Read(ref _transitionInFlight) != 0) return;
            if (Interlocked.CompareExchange(ref _refreshInFlight, 1, 0) != 0) return;

            if (_refreshNetworkBtn != null && !_refreshNetworkBtn.IsDisposed)
            {
                _refreshNetworkBtn.Enabled = false;
                _refreshNetworkBtn.Text = "Обновление...";
            }
            _statusMessage = "Обновление сетевых маршрутов, DNS и Telegram...";
            _statusColor = CyanAccent;
            SetTrayText(NetPulseBuild.DisplayName + " — Обновление сети...");
            SafeInvalidate();

            ThreadPool.QueueUserWorkItem(_ =>
            {
                bool shouldAutoRestoreFullDriver = false;
                string errMsg = null;
                try
                {
                    // ForceRefreshNetworkState() resets proxy/strategy caches, flushes DNS, and refreshes Telegram WSS pool
                    _engine.ForceRefreshNetworkState();
                    try { NetworkAccelerator.RefreshVpnSymbiosisSnapshotNow(); } catch { }
                    SyncVpnSnapshotLockFree();

                    if (_winDivert != null && _winDivert.IsRunning)
                    {
                        try { _winDivert.ForceRefreshNetworkState(); } catch { }
                    }
                    if (IsWintunRunning())
                    {
                        try { _wintun.ForceRefreshNetworkState(); } catch { }
                    }

                    // If we previously fell back due to an anti-cheat that has now closed, or are on fallback proxy while Admin, upgrade seamlessly
                    if (_bypassActive && WinDivertNative.IsAdministrator())
                    {
                        if (!IsFullParityEngineActive())
                        {
                            shouldAutoRestoreFullDriver = true;
                        }
                        else if (_autoSwitchedDueToAntiCheat && !_winDivert.IsRunning && !WinDivertNative.IsWindowsArm64())
                        {
                            string acStill;
                            if (!WinDivertEngine.IsActiveGameAntiCheatBlockingWinDivert(out acStill))
                            {
                                shouldAutoRestoreFullDriver = true;
                            }
                        }
                    }

                    OnEngineLog("Сеть обновлена: маршруты, DNS-кэш и пул Telegram перезапущены.");
                }
                catch (Exception ex)
                {
                    errMsg = ex.Message;
                    OnEngineLog("Ошибка обновления сети: " + ex.Message);
                }
                finally
                {
                    Interlocked.Exchange(ref _refreshInFlight, 0);
                }

                SafeBeginInvoke(() =>
                {
                    if (_exitingCleanly || IsDisposed) return;

                    if (_refreshNetworkBtn != null && !_refreshNetworkBtn.IsDisposed)
                    {
                        _refreshNetworkBtn.Enabled = true;
                        _refreshNetworkBtn.Text = "Обновить сеть";
                    }

                    if (!string.IsNullOrEmpty(errMsg))
                    {
                        _statusMessage = "Ошибка обновления сети: " + errMsg;
                        _statusColor = AmberAccent;
                    }
                    else if (shouldAutoRestoreFullDriver)
                    {
                        _autoSwitchedDueToAntiCheat = false;
                        _activeAntiCheatName = "";
                        _transientResumeAttempted = false;
                        _eacResumeRetryCount = 0;
                        StartBypassAsync(isAutoResume: true);
                        return;
                    }
                    else if (_bypassActive && _vpnSyncActive)
                    {
                        _statusMessage = GetVpnSyncDisplayText() + " · Сеть обновлена";
                        _statusColor = CyanAccent;
                    }
                    else
                    {
                        _statusMessage = _bypassActive
                            ? "Сеть и Telegram обновлены · Проверка связи..."
                            : "Сетевые кэши и DNS очищены";
                        _statusColor = EmeraldAccent;
                    }

                    UpdateTrayVisuals();
                    SetTrayText(BuildActiveTrayTooltip());
                    RefreshTelemetrySummary();
                    SafeInvalidate();

                    if (_bypassActive && string.IsNullOrEmpty(errMsg))
                    {
                        ProbeServicesAsync(silent: false, initialDelayMs: 180);
                    }
                });
            });
        }

        private void ResetHealthDots()
        {
            _ytHealth = UiServiceHealth.Unknown;
            _shortsHealth = UiServiceHealth.Unknown;
            _discordHealth = UiServiceHealth.Unknown;
            _tgHealth = UiServiceHealth.Unknown;
            _ytHint = "Ожидание";
            _shortsHint = "Ожидание";
            _discordHint = "Ожидание";
            _tgHint = "Ожидание";
        }

        private bool TryStartSystemPacProxy(out string proxyErr)
        {
            _engine.SmartPacMode = true;
            bool proxyOk = true;
            proxyErr = null;
            if (!_engine.IsRunning)
            {
                try { _engine.Start(BypassProxyEngine.DefaultSocksPort, BypassProxyEngine.DefaultHttpPort); }
                catch (Exception ex)
                {
                    proxyOk = false;
                    proxyErr = ex.Message;
                }
            }

            _engine.Profile = BypassProfile.AggressiveDpiWss;
            return proxyOk && SystemProxyManager.EnableSystemProxy(_engine.HttpPort, true);
        }

        private void ProbeServicesAsync(bool silent, int initialDelayMs = 0)
        {
            if (Interlocked.CompareExchange(ref _probeInFlight, 1, 0) != 0)
                return;

            if (!silent)
            {
                if (_probeServicesBtn != null && !_probeServicesBtn.IsDisposed)
                {
                    _probeServicesBtn.Enabled = false;
                    _probeServicesBtn.Text = "Проверка...";
                }
                _ytHealth = UiServiceHealth.Checking;
                _shortsHealth = UiServiceHealth.Checking;
                _discordHealth = UiServiceHealth.Checking;
                _tgHealth = UiServiceHealth.Checking;
                _ytHint = "Проверка";
                _shortsHint = "Проверка";
                _discordHint = "Проверка";
                _tgHint = "Проверка";
                _statusMessage = "Проверяю YouTube, Shorts, Discord и Telegram...";
                _statusColor = CyanAccent;
                SafeInvalidate();
            }

            ThreadPool.QueueUserWorkItem(_ =>
            {
                List<ServiceProbeResult> results = null;
                List<ServiceProbeResult> shortsResults = null;
                try
                {
                    if (initialDelayMs > 0)
                    {
                        Thread.Sleep(initialDelayMs);
                    }
                    if (_exitingCleanly || (silent && !_bypassActive)) return;

                    if (!_engine.IsRunning)
                    {
                        try { _engine.Start(BypassProxyEngine.DefaultSocksPort, BypassProxyEngine.DefaultHttpPort); } catch { }
                    }
                    bool directOs = _winDivert != null && _winDivert.IsRunning;

                    var latch = new ManualResetEventSlim(false);
                    int remaining = 2;
                    int latchRefs = 3;
                    ThreadPool.QueueUserWorkItem(__ =>
                    {
                        try { results = _engine.ProbeAllServices(4200, directOs); }
                        catch { }
                        finally
                        {
                            if (Interlocked.Decrement(ref remaining) == 0) { try { latch.Set(); } catch { } }
                            if (Interlocked.Decrement(ref latchRefs) == 0) { try { latch.Dispose(); } catch { } }
                        }
                    });
                    ThreadPool.QueueUserWorkItem(__ =>
                    {
                        try { shortsResults = _engine.ProbeYouTubeShorts(3600, directOs); }
                        catch { }
                        finally
                        {
                            if (Interlocked.Decrement(ref remaining) == 0) { try { latch.Set(); } catch { } }
                            if (Interlocked.Decrement(ref latchRefs) == 0) { try { latch.Dispose(); } catch { } }
                        }
                    });
                    latch.Wait(directOs ? 9000 : 6500);
                    if (Interlocked.Decrement(ref latchRefs) == 0) { try { latch.Dispose(); } catch { } }

                    try { IspStrategyCore.SaveCacheQuietly(); } catch { }
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _probeInFlight, 0);
                }

                ApplyProbeResultsToHealthDots(results, shortsResults, silent);
            });
        }

        private void ApplyProbeResultsToHealthDots(
            List<ServiceProbeResult> results,
            List<ServiceProbeResult> shortsResults,
            bool silent)
        {
            SafeBeginInvoke(() =>
            {
                if (_exitingCleanly || IsDisposed) return;

                if (_probeServicesBtn != null && !_probeServicesBtn.IsDisposed)
                {
                    _probeServicesBtn.Enabled = true;
                    _probeServicesBtn.Text = "Проверить всё";
                }

                if (!_bypassActive && silent)
                {
                    ResetHealthDots();
                    SafeInvalidate();
                    return;
                }

                if ((results == null || results.Count == 0) && (shortsResults == null || shortsResults.Count == 0))
                {
                    if (!silent)
                    {
                        _statusMessage = "Не удалось выполнить проверку связи";
                        _statusColor = AmberAccent;
                    }
                    SafeInvalidate();
                    return;
                }

                bool ytOk = false;
                int ytMs = 0;
                bool discOk = false;
                bool discGwOk = false;
                int discMs = 0;
                bool tgOk = false;
                int tgMs = 0;
                int totalOk = 0;
                int totalCount = results != null ? results.Count : 0;

                if (results != null)
                {
                    foreach (var r in results)
                    {
                        if (r == null) continue;
                        if (r.Success) totalOk++;

                        if (string.Equals(r.ServiceName, "YouTube", StringComparison.OrdinalIgnoreCase))
                        {
                            ytOk = r.Success;
                            ytMs = r.LatencyMs;
                        }
                        else if (string.Equals(r.ServiceName, "Discord", StringComparison.OrdinalIgnoreCase))
                        {
                            discOk = r.Success;
                            discMs = r.LatencyMs;
                        }
                        else if (string.Equals(r.ServiceName, "Discord GW", StringComparison.OrdinalIgnoreCase))
                        {
                            discGwOk = r.Success;
                        }
                        else if (string.Equals(r.ServiceName, "Telegram", StringComparison.OrdinalIgnoreCase))
                        {
                            tgOk = r.Success;
                            tgMs = r.LatencyMs;
                        }
                    }
                }

                int shortsOkCount = 0;
                int shortsTotalCount = 0;
                int shortsMsSum = 0;
                int shortsMsCount = 0;
                if (shortsResults != null)
                {
                    foreach (var sr in shortsResults)
                    {
                        if (sr == null) continue;
                        shortsTotalCount++;
                        if (sr.Success)
                        {
                            shortsOkCount++;
                            if (sr.LatencyMs > 0)
                            {
                                shortsMsSum += sr.LatencyMs;
                                shortsMsCount++;
                            }
                        }
                    }
                }

                _ytHealth = ytOk ? UiServiceHealth.Healthy : UiServiceHealth.Down;
                _ytHint = ytOk ? (ytMs > 0 ? (ytMs + " мс") : "OK") : "Сбой";

                if (shortsTotalCount > 0)
                {
                    if (shortsOkCount == shortsTotalCount)
                    {
                        _shortsHealth = UiServiceHealth.Healthy;
                        int avgShortsMs = shortsMsCount > 0 ? (shortsMsSum / shortsMsCount) : 0;
                        _shortsHint = avgShortsMs > 0 ? (avgShortsMs + " мс") : "OK";
                    }
                    else if (shortsOkCount > 0)
                    {
                        _shortsHealth = UiServiceHealth.Degraded;
                        _shortsHint = shortsOkCount + "/" + shortsTotalCount;
                    }
                    else
                    {
                        _shortsHealth = UiServiceHealth.Down;
                        _shortsHint = "Сбой";
                    }
                }
                else
                {
                    _shortsHealth = ytOk ? UiServiceHealth.Healthy : UiServiceHealth.Unknown;
                    _shortsHint = ytOk ? "Готов" : "Ожидание";
                }

                if (discOk && discGwOk)
                {
                    _discordHealth = UiServiceHealth.Healthy;
                    _discordHint = discMs > 0 ? (discMs + " мс") : "OK";
                }
                else if (discOk || discGwOk)
                {
                    _discordHealth = UiServiceHealth.Degraded;
                    _discordHint = "Частично";
                }
                else
                {
                    _discordHealth = UiServiceHealth.Down;
                    _discordHint = "Сбой";
                }

                bool tgLive = tgOk || TelegramWssFront.LastTelegramProxyActivityTicks > 0 || TelegramWssFront.PoolReadyCount > 0;
                _tgHealth = tgLive ? UiServiceHealth.Healthy : UiServiceHealth.Down;
                _tgHint = tgOk ? (tgMs > 0 ? (tgMs + " мс") : "OK") : (tgLive ? "WSS OK" : "Сбой");

                if (!silent)
                {
                    int servicesOk = (ytOk ? 1 : 0) +
                        (_shortsHealth == UiServiceHealth.Healthy ? 1 : 0) +
                        (_discordHealth == UiServiceHealth.Healthy ? 1 : 0) +
                        (_tgHealth == UiServiceHealth.Healthy ? 1 : 0);
                    _statusMessage = string.Format(
                        "Проверка связи: {0}/4 ключевых ({1}/{2} узлов) · {3}",
                        servicesOk,
                        totalOk,
                        totalCount,
                        _vpnSyncActive ? GetVpnSyncDisplayText() : "Полная защита");
                    _statusColor = _vpnSyncActive
                        ? CyanAccent
                        : ((servicesOk == 4) ? EmeraldAccent : AmberAccent);
                }

                RefreshTelemetrySummary();
                SafeInvalidate();
            });
        }

        private void OnAcceleratorToggled(object sender, EventArgs e)
        {
            if (_suppressCheckboxEvents) return;
            bool enable = _acceleratorCheck.Checked;
            _acceleratorEnabled = enable;

            ThreadPool.QueueUserWorkItem(_ =>
            {
                if (enable)
                {
                    string summary = NetworkAccelerator.Apply(true);
                    OnEngineLog("Ускоритель сети включён: " + summary);
                }
                else
                {
                    NetworkAccelerator.RestoreSystemTweaks();
                    OnEngineLog("Ускоритель сети отключён, настройки Windows восстановлены.");
                }
                SafeBeginInvoke(() =>
                {
                    if (_exitingCleanly || IsDisposed || Disposing) return;
                    if (_bypassActive && !_vpnSyncActive &&
                        Volatile.Read(ref _transitionInFlight) == 0 &&
                        Volatile.Read(ref _refreshInFlight) == 0)
                    {
                        _statusMessage = BuildActiveStatusMessage();
                        _statusColor = IsFullParityEngineActive() ? EmeraldAccent : AmberAccent;
                    }
                    RefreshTelemetrySummary();
                    SafeInvalidate();
                });
            });
        }

        private void OnAutostartToggled(object sender, EventArgs e)
        {
            if (_suppressCheckboxEvents) return;
            SetAutostartAsync(_autostartCheck.Checked);
        }

        private void SetAutostartAsync(bool enable)
        {
            if (Interlocked.CompareExchange(ref _autostartUpdateInFlight, 1, 0) != 0)
                return;

            if (_autostartCheck != null && !_autostartCheck.IsDisposed)
                _autostartCheck.Enabled = false;

            ThreadPool.QueueUserWorkItem(_ =>
            {
                string detail = "";
                bool ok = false;
                try
                {
                    ok = NetworkAccelerator.SetWindowsAutostart(enable, out detail);
                }
                catch (Exception ex)
                {
                    detail = "Ошибка автозапуска: " + ex.Message;
                }
                finally
                {
                    Interlocked.Exchange(ref _autostartUpdateInFlight, 0);
                }

                if (!string.IsNullOrEmpty(detail))
                {
                    OnEngineLog(detail);
                }

                SafeBeginInvoke(() =>
                {
                    if (_exitingCleanly || IsDisposed) return;

                    if (_autostartCheck != null && !_autostartCheck.IsDisposed)
                        _autostartCheck.Enabled = true;

                    bool finalState = ok ? enable : !enable;
                    if (_trayAutostartItem != null) _trayAutostartItem.Checked = finalState;
                    if (_autostartCheck != null && !_autostartCheck.IsDisposed)
                    {
                        _suppressCheckboxEvents = true;
                        try { _autostartCheck.Checked = finalState; }
                        finally { _suppressCheckboxEvents = false; }
                    }

                    if (!string.IsNullOrEmpty(detail))
                    {
                        _statusMessage = detail;
                        _statusColor = ok ? EmeraldAccent : AmberAccent;
                    }
                    SafeInvalidate();
                });
            });
        }

        private void OnProbeServicesClicked(object sender, EventArgs e)
        {
            ProbeServicesAsync(silent: false);
        }

        private void OnRefreshNetworkClicked(object sender, EventArgs e)
        {
            RefreshNetworkStateAsync();
        }

        private void OnConnectTelegramClicked(object sender, EventArgs e)
        {
            try
            {
                if (!_engine.IsRunning)
                {
                    _engine.Start(BypassProxyEngine.DefaultSocksPort, BypassProxyEngine.DefaultHttpPort);
                }
                string tgUrl = "tg://socks?server=127.0.0.1&port=" + _engine.SocksPort;
                Process.Start(new ProcessStartInfo { FileName = tgUrl, UseShellExecute = true });
                _statusMessage = "Telegram Desktop: открыта ссылка подключения (порт " + _engine.SocksPort + ")";
                _statusColor = CyanAccent;
                SafeInvalidate();
            }
            catch
            {
                try { Clipboard.SetText("tg://socks?server=127.0.0.1&port=" + _engine.SocksPort); } catch { }
                _statusMessage = "Ссылка подключения Telegram скопирована в буфер обмена";
                _statusColor = CyanAccent;
                SafeInvalidate();
            }
        }

        private void ToggleAdvancedDrawer()
        {
            _advancedExpanded = !_advancedExpanded;
            ApplyWindowHeight(_advancedExpanded);
            ComputeLayoutRectangles();
            if (_advancedExpanded)
            {
                FlushUiLogBatch();
                RefreshTelemetrySummary();
            }
            SafeInvalidate();
        }

        private void TriggerManualElevation()
        {
            if (Volatile.Read(ref _uacElevationInProgress) != 0) return;
            if (Interlocked.CompareExchange(ref _uacElevationInProgress, 1, 0) != 0) return;

            int myPid = Process.GetCurrentProcess().Id;
            string handoffArgs = "--autostart --elevated-handoff:" + myPid;

            _statusMessage = "Ожидание подтверждения прав администратора (UAC)...";
            _statusColor = CyanAccent;
            SafeInvalidate();

            ThreadPool.QueueUserWorkItem(_ =>
            {
                bool cancelled = false;
                string err = null;
                bool started = false;
                try
                {
                    started = WinDivertNative.TryRestartElevated(handoffArgs, out cancelled, out err);
                }
                catch (Exception ex)
                {
                    err = ex.Message;
                }

                if (started)
                {
                    SafeBeginInvoke(CompleteElevationHandoff);
                    return;
                }

                Interlocked.Exchange(ref _uacElevationInProgress, 0);
                SafeBeginInvoke(() =>
                {
                    if (_exitingCleanly || IsDisposed) return;
                    _statusMessage = cancelled
                        ? "Права администратора не выданы — работаем через прокси"
                        : ("Ошибка UAC: " + err);
                    _statusColor = AmberAccent;
                    SafeInvalidate();
                });
            });
        }

        private void CompleteElevationHandoff()
        {
            _exitingCleanly = true;
            StopAllBypassEngines();
            if (_trayIcon != null)
            {
                try { _trayIcon.Visible = false; } catch { }
            }
            Program.ReleaseMutexForElevation();
            try { Application.Exit(); } catch { }
        }

        private void OnRuntimeAntiCheatHandoffRequested(string acName)
        {
            if (_exitingCleanly || IsDisposed || !_bypassActive) return;
            if (Volatile.Read(ref _uacElevationInProgress) != 0) return;

            Action triggerHandoffOnUi = () => SafeBeginInvoke(() =>
            {
                if (_exitingCleanly || IsDisposed || !_bypassActive || !_winDivert.IsRunning) return;
                if (Volatile.Read(ref _transitionInFlight) != 0) return;
                OnEngineLog("Обнаружен запуск античита (" + (acName ?? "AntiCheat") + ") — бесшовный переход на WHQL Wintun + DoH DNS без обрыва сети...");
                _eacResumeRetryCount = 0;
                _transientResumeAttempted = false;
                StartBypassAsync(isAutoResume: true);
            });

            if (Volatile.Read(ref _transitionInFlight) != 0)
            {
                // Never drop an anti-cheat handoff if startup/refresh transition is completing right now:
                // wait briefly off-UI until transition clears, then hand off cleanly.
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    for (int i = 0; i < 40 && Volatile.Read(ref _transitionInFlight) != 0 && !_exitingCleanly; i++)
                    {
                        Thread.Sleep(100);
                    }
                    if (!_exitingCleanly && !IsDisposed && _bypassActive && Volatile.Read(ref _transitionInFlight) == 0)
                    {
                        triggerHandoffOnUi();
                    }
                });
                return;
            }

            triggerHandoffOnUi();
        }

        private void StartTransientAntiCheatWatcher()
        {
            if (_exitingCleanly || IsDisposed) return;
            if (_eacWatcherTimer == null)
            {
                _eacWatcherTimer = new System.Windows.Forms.Timer { Interval = 7000 };
                _eacWatcherTimer.Tick += OnEacWatcherTick;
            }
            if (_eacResumeRetryCount == 0)
            {
                _nextEacResumeTick = Environment.TickCount;
            }
            _eacWatcherTimer.Start();
        }

        private void StopTransientAntiCheatWatcher()
        {
            try { _eacWatcherTimer?.Stop(); } catch { }
        }

        private void StopTransientAntiCheatWatcherSafe()
        {
            SafeBeginInvoke(StopTransientAntiCheatWatcher);
        }

        private void OnEacWatcherTick(object sender, EventArgs e)
        {
            if (Volatile.Read(ref _uacElevationInProgress) != 0 || Volatile.Read(ref _transitionInFlight) != 0)
                return;

            if (_exitingCleanly || !_bypassActive || _winDivert.IsRunning || !_autoSwitchedDueToAntiCheat ||
                _transientResumeAttempted || _eacResumeRetryCount >= 4)
            {
                StopTransientAntiCheatWatcher();
                return;
            }

            if (unchecked(Environment.TickCount - _nextEacResumeTick) < 0)
                return;

            if (Interlocked.CompareExchange(ref _eacCheckInFlight, 1, 0) != 0)
                return;

            ThreadPool.QueueUserWorkItem(_ =>
            {
                bool stillBlocking = true;
                try
                {
                    string ac;
                    stillBlocking = WinDivertEngine.IsActiveGameAntiCheatBlockingWinDivert(out ac) ||
                                    WinDivertEngine.IsTransientGameAntiCheatActive();
                }
                catch { }
                finally { Interlocked.Exchange(ref _eacCheckInFlight, 0); }

                if (stillBlocking || _exitingCleanly || IsDisposed || !IsHandleCreated)
                    return;

                SafeBeginInvoke(() =>
                {
                    if (_exitingCleanly || IsDisposed || !_bypassActive || _winDivert.IsRunning ||
                        !_autoSwitchedDueToAntiCheat || _transientResumeAttempted || _eacResumeRetryCount >= 4)
                    {
                        StopTransientAntiCheatWatcher();
                        return;
                    }

                    if (unchecked(Environment.TickCount - _nextEacResumeTick) < 0)
                        return;

                    _eacResumeRetryCount++;
                    _nextEacResumeTick = unchecked(Environment.TickCount + _eacResumeRetryCount * 5000);
                    if (_eacResumeRetryCount >= 4)
                    {
                        _transientResumeAttempted = true;
                    }
                    StopTransientAntiCheatWatcher();
                    OnEngineLog("Античит завершён — бесшовный возврат на основной драйвер (попытка " + _eacResumeRetryCount + "/4)...");
                    StartBypassAsync(isAutoResume: true);
                });
            });
        }

        private void OnEngineLog(string entry)
        {
            if (string.IsNullOrEmpty(entry) || _exitingCleanly || IsDisposed) return;

            while (Volatile.Read(ref _pendingUiLogCount) >= MaxQueuedLogs)
            {
                string dropped;
                if (_pendingUiLogs.TryDequeue(out dropped))
                    Interlocked.Decrement(ref _pendingUiLogCount);
                else
                    break;
            }
            _pendingUiLogs.Enqueue(entry);
            Interlocked.Increment(ref _pendingUiLogCount);

            // Pause UI log marshaling while minimized to tray or drawer is collapsed
            if (IsUiPaused || !_advancedExpanded)
                return;

            ScheduleLogFlush();
        }

        private void ScheduleLogFlush()
        {
            if (Interlocked.CompareExchange(ref _logFlushScheduled, 1, 0) != 0)
                return;

            try
            {
                var timer = Volatile.Read(ref _logFlushTimer);
                if (timer == null)
                {
                    var created = new System.Threading.Timer(_ => FlushUiLogBatch(), null, 180, Timeout.Infinite);
                    var existing = Interlocked.CompareExchange(ref _logFlushTimer, created, null);
                    if (existing != null)
                    {
                        created.Dispose();
                        existing.Change(180, Timeout.Infinite);
                    }
                }
                else
                {
                    timer.Change(180, Timeout.Infinite);
                }
            }
            catch
            {
                Interlocked.Exchange(ref _logFlushScheduled, 0);
            }
        }

        private void FlushUiLogBatch()
        {
            Interlocked.Exchange(ref _logFlushScheduled, 0);
            if (_exitingCleanly || IsDisposed || !IsHandleCreated) return;
            if (Volatile.Read(ref _pendingUiLogCount) <= 0 && _pendingUiLogs.IsEmpty) return;

            var batch = new List<string>(64);
            string line;
            while (batch.Count < MaxDisplayedLogs && _pendingUiLogs.TryDequeue(out line))
            {
                Interlocked.Decrement(ref _pendingUiLogCount);
                batch.Add(line);
            }
            if (batch.Count == 0) return;

            SafeBeginInvoke(() =>
            {
                if (_exitingCleanly || IsDisposed || _logListBox == null || _logListBox.IsDisposed) return;
                _logListBox.BeginUpdate();
                try
                {
                    for (int i = 0; i < batch.Count; i++)
                    {
                        while (_logListBox.Items.Count >= MaxDisplayedLogs)
                            _logListBox.Items.RemoveAt(0);
                        _logListBox.Items.Add(batch[i]);
                    }
                    if (_logListBox.Items.Count > 0)
                        _logListBox.TopIndex = _logListBox.Items.Count - 1;
                }
                finally
                {
                    _logListBox.EndUpdate();
                }
            });
        }

        private int HitTestInteractive(Point pt)
        {
            if (_powerBounds.Contains(pt)) return 1;
            if (_healthCardBounds.Contains(pt)) return 2;
            if (_drawerToggleBounds.Contains(pt)) return 3;
            if (!WinDivertNative.IsAdministrator() && _elevateBounds.Contains(pt)) return 4;
            if (_telegramBtnBounds.Contains(pt)) return 5;
            return 0;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            int hit = HitTestInteractive(e.Location);
            if (hit != _hoverTarget)
            {
                _hoverTarget = hit;
                Cursor = (hit != 0) ? Cursors.Hand : Cursors.Default;
                SafeInvalidate();
            }
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            if (_hoverTarget != 0)
            {
                _hoverTarget = 0;
                Cursor = Cursors.Default;
                SafeInvalidate();
            }
        }

        protected override void OnMouseClick(MouseEventArgs e)
        {
            base.OnMouseClick(e);
            if (e.Button != MouseButtons.Left) return;

            int hit = HitTestInteractive(e.Location);
            if (hit == 1)
            {
                ToggleBypassState();
            }
            else if (hit == 2)
            {
                ProbeServicesAsync(silent: false);
            }
            else if (hit == 3)
            {
                ToggleAdvancedDrawer();
            }
            else if (hit == 4)
            {
                TriggerManualElevation();
            }
            else if (hit == 5)
            {
                OnConnectTelegramClicked(this, EventArgs.Empty);
            }
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WM_SYSCOMMAND && ((m.WParam.ToInt64() & 0xFFF0L) == SC_MINIMIZE))
            {
                if (!_exitingCleanly && !IsDisposed && !Disposing)
                {
                    HideToTray();
                    m.Result = IntPtr.Zero;
                    return;
                }
            }
            base.WndProc(ref m);
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            base.OnKeyDown(e);
            if ((e.KeyCode == Keys.Space || e.KeyCode == Keys.Enter) && !(ActiveControl is Button) && !(ActiveControl is CheckBox))
            {
                e.Handled = true;
                ToggleBypassState();
            }
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            if (_exitingCleanly || IsDisposed || Disposing) return;

            if (WindowState == FormWindowState.Minimized && !_restoringFromTray)
            {
                _minimizedToTray = true;
                UpdateUiRefreshTimerState();
                // Never toggle ShowInTaskbar (RecreateHandle) or call Hide() synchronously inside WM_SIZE
                SafeBeginInvoke(() =>
                {
                    if (!_exitingCleanly && !IsDisposed && !Disposing && _minimizedToTray && !_restoringFromTray)
                    {
                        HideToTray();
                    }
                });
                return;
            }

            if (ClientSize.Width > 1 && ClientSize.Height > 1)
            {
                ComputeLayoutRectangles();
            }
        }

        protected override void OnVisibleChanged(EventArgs e)
        {
            base.OnVisibleChanged(e);
            UpdateUiRefreshTimerState();
            if (!Visible && !_exitingCleanly && !IsDisposed && _bypassActive)
            {
                NetworkAccelerator.ReassertProcessAntiThrottle(ensureHighPriority: IsFullParityEngineActive());
            }
            if (!IsUiPaused)
            {
                if (_advancedExpanded) FlushUiLogBatch();
                RefreshTelemetrySummary();
                SafeInvalidate();
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            if (e == null || e.Graphics == null || _exitingCleanly || IsDisposed || Disposing ||
                WindowState == FormWindowState.Minimized)
                return;

            Rectangle clientRect = ClientRectangle;
            if (clientRect.Width <= 1 || clientRect.Height <= 1) return;

            EnsurePaintResources();
            if (!_paintResourcesReady) return;
            if (_powerBounds.Width <= 1 || _powerBounds.Height <= 1)
            {
                ComputeLayoutRectangles();
            }

            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

            using (var bgBrush = new LinearGradientBrush(clientRect, BgTop, BgBottom, LinearGradientMode.Vertical))
            {
                g.FillRectangle(bgBrush, clientRect);
            }

            // Soft ambient top glow wash
            Rectangle glowRect = new Rectangle(-S(40), -S(90), clientRect.Width + S(80), S(210));
            if (glowRect.Width > 2 && glowRect.Height > 2)
            {
                using (var gp = new GraphicsPath())
                {
                    gp.AddEllipse(glowRect);
                    using (var pgb = new PathGradientBrush(gp))
                    {
                        pgb.CenterColor = (_bypassActive && !_vpnSyncActive)
                            ? Color.FromArgb(26, 0, 230, 168)
                            : (_bypassActive && _vpnSyncActive
                                ? Color.FromArgb(28, 56, 189, 248)
                                : Color.FromArgb(20, 56, 189, 248));
                        pgb.SurroundColors = new[] { Color.FromArgb(0, 8, 13, 24) };
                        g.FillPath(pgb, gp);
                    }
                }
            }

            DrawHeader(g);
            DrawHeroPowerCard(g);
            DrawServiceHealthBar(g);
            DrawTelegramActionButton(g);
            DrawStatusAndDrawerToggle(g);
        }

        private void DrawHeader(Graphics g)
        {
            int margin = S(22);
            bool vpnSync = _bypassActive && _vpnSyncActive;
            bool emeraldActive = _bypassActive && !vpnSync;

            // Glowing vector pulse emblem
            Rectangle logoRect = new Rectangle(margin, S(18), S(32), S(32));
            if (_bypassActive)
            {
                Rectangle logoHalo = Rectangle.Inflate(logoRect, S(3), S(3));
                using (var haloPath = CreateRoundedPath(logoHalo, S(11)))
                using (var haloPen = new Pen(
                    vpnSync ? Color.FromArgb(44, 56, 189, 248) : Color.FromArgb(40, 0, 230, 168),
                    SF(2.5f)))
                {
                    g.DrawPath(haloPen, haloPath);
                }
            }

            FillRoundedRect(g, logoRect, S(9),
                emeraldActive ? Color.FromArgb(32, 0, 230, 168) : Color.FromArgb(26, 56, 189, 248),
                emeraldActive ? EmeraldAccent : CyanAccent, SF(1.25f));
            using (var wavePen = new Pen(emeraldActive ? EmeraldAccent : CyanAccent, SF(1.9f)))
            {
                wavePen.StartCap = LineCap.Round;
                wavePen.EndCap = LineCap.Round;
                wavePen.LineJoin = LineJoin.Round;
                g.DrawLines(wavePen, new PointF[]
                {
                    new PointF(logoRect.X + SF(5.5f), logoRect.Y + SF(17)),
                    new PointF(logoRect.X + SF(10), logoRect.Y + SF(17)),
                    new PointF(logoRect.X + SF(13.5f), logoRect.Y + SF(9)),
                    new PointF(logoRect.X + SF(18), logoRect.Y + SF(23)),
                    new PointF(logoRect.X + SF(21.5f), logoRect.Y + SF(14.5f)),
                    new PointF(logoRect.X + SF(26.5f), logoRect.Y + SF(14.5f))
                });
            }

            g.DrawString(NetPulseBuild.ProductName, _fTitle, _bTextPrimary, S(62), S(14));

            int verX = S(62) + (int)Math.Ceiling(g.MeasureString(NetPulseBuild.ProductName, _fTitle).Width) + S(5);
            Rectangle verPill = new Rectangle(verX, S(19), S(34), S(19));
            FillRoundedRect(g, verPill, S(9),
                emeraldActive ? Color.FromArgb(26, 0, 230, 168) : Color.FromArgb(26, 56, 189, 248),
                emeraldActive ? Color.FromArgb(95, 0, 230, 168) : Color.FromArgb(95, 56, 189, 248),
                SF(1.0f));
            g.DrawString(NetPulseBuild.ShortVersion, _fBadge, emeraldActive ? _bEmerald : _bCyan, verPill, _sfCenter);

            g.DrawString(
                "Полный обход и ускорение · Без режимов и конфликтов",
                _fSubtitle,
                _bTextMuted,
                new RectangleF(S(62), S(41), ClientSize.Width - margin - S(62), S(18)),
                _sfLeftTrim);

            // Admin elevation pill ONLY when running non-admin
            if (!WinDivertNative.IsAdministrator())
            {
                Color elevFill = (_hoverTarget == 4) ? Color.FromArgb(72, 52, 18) : Color.FromArgb(50, 36, 15);
                FillRoundedRect(g, _elevateBounds, S(12), elevFill, AmberAccent, SF(1.0f));
                g.DrawString("Админ", _fBadge, _bAmber, _elevateBounds, _sfCenter);
            }

            bool transitioning = Volatile.Read(ref _transitionInFlight) != 0;
            bool refreshing = Volatile.Read(ref _refreshInFlight) != 0;
            Rectangle statusPill = new Rectangle(ClientSize.Width - margin - S(98), S(19), S(98), S(24));
            Color pillFill = (transitioning || refreshing || vpnSync)
                ? Color.FromArgb(34, 56, 189, 248)
                : (emeraldActive ? Color.FromArgb(34, 0, 230, 168) : Color.FromArgb(26, 100, 116, 139));
            Color pillBorder = (transitioning || refreshing || vpnSync) ? CyanAccent : (emeraldActive ? EmeraldAccent : CardBorder);
            Brush pillTextBrush = (transitioning || refreshing || vpnSync) ? _bCyan : (emeraldActive ? _bEmerald : _bTextSecondary);
            string pillText = refreshing
                ? "◌ ОБНОВЛ."
                : (transitioning
                    ? (_bypassActive ? "◌ СТОП" : "◌ ЗАПУСК")
                    : (vpnSync
                        ? "● VPN SYNC"
                        : (emeraldActive ? "● АКТИВЕН" : "○ ВЫКЛЮЧЕН")));

            FillRoundedRect(g, statusPill, S(12), pillFill, pillBorder, SF(1.1f));
            g.DrawString(pillText, _fBadge, pillTextBrush, statusPill, _sfCenter);
        }

        private void DrawHeroPowerCard(Graphics g)
        {
            if (_powerBounds.Width <= 2 || _powerBounds.Height <= 2) return;
            bool transitioning = Volatile.Read(ref _transitionInFlight) != 0;
            bool refreshing = Volatile.Read(ref _refreshInFlight) != 0;
            bool busy = transitioning || refreshing;
            bool hover = (_hoverTarget == 1);
            bool vpnSync = _bypassActive && _vpnSyncActive && !busy;
            bool emeraldActive = _bypassActive && !vpnSync && !busy;

            Color gradTop = vpnSync
                ? (hover ? Color.FromArgb(16, 52, 76) : Color.FromArgb(12, 40, 62))
                : (_bypassActive
                    ? (hover ? Color.FromArgb(16, 66, 58) : Color.FromArgb(12, 52, 47))
                    : (hover ? Color.FromArgb(24, 37, 62) : Color.FromArgb(18, 28, 48)));
            Color gradBottom = vpnSync
                ? Color.FromArgb(9, 24, 42)
                : (_bypassActive
                    ? Color.FromArgb(9, 31, 35)
                    : Color.FromArgb(12, 19, 34));
            Color borderColor = (busy || vpnSync)
                ? CyanAccent
                : (_bypassActive ? EmeraldAccent : (hover ? CyanAccent : CardBorder));

            if (_bypassActive && !busy)
            {
                Rectangle outerHalo = Rectangle.Inflate(_powerBounds, S(5), S(5));
                using (var haloPath = CreateRoundedPath(outerHalo, S(22)))
                using (var haloPen = new Pen(
                    vpnSync ? Color.FromArgb(28, 56, 189, 248) : Color.FromArgb(28, 0, 230, 168),
                    SF(5.0f)))
                {
                    g.DrawPath(haloPen, haloPath);
                }
                Rectangle innerHalo = Rectangle.Inflate(_powerBounds, S(2), S(2));
                using (var haloPath2 = CreateRoundedPath(innerHalo, S(19)))
                using (var haloPen2 = new Pen(
                    vpnSync ? Color.FromArgb(52, 56, 189, 248) : Color.FromArgb(52, 0, 230, 168),
                    SF(2.0f)))
                {
                    g.DrawPath(haloPen2, haloPath2);
                }
            }

            using (var path = CreateRoundedPath(_powerBounds, S(18)))
            using (var grad = new LinearGradientBrush(_powerBounds, gradTop, gradBottom, LinearGradientMode.Vertical))
            using (var borderPen = new Pen(borderColor, SF(_bypassActive ? 1.6f : 1.15f)))
            {
                g.FillPath(grad, path);
                g.DrawPath(borderPen, path);
            }

            // Subtle glass highlight sheen along top edge
            g.DrawLine(_pTopSheen, _powerBounds.X + S(20), _powerBounds.Y + 1, _powerBounds.Right - S(20), _powerBounds.Y + 1);

            // Luminous Power Orb
            Rectangle orb = new Rectangle(_powerBounds.X + S(20), _powerBounds.Y + S(29), S(66), S(66));
            if (_bypassActive || hover || busy)
            {
                Rectangle orbAura = Rectangle.Inflate(orb, S(6), S(6));
                g.FillEllipse((busy || vpnSync) ? _bCyanGlow : (_bypassActive ? _bEmeraldGlow : _bCyanGlow), orbAura);
            }

            Color orbFill = (busy || vpnSync)
                ? Color.FromArgb(38, 56, 189, 248)
                : (_bypassActive ? Color.FromArgb(42, 0, 230, 168) : Color.FromArgb(24, 56, 189, 248));
            Color orbRing = (busy || vpnSync) ? CyanAccent : (_bypassActive ? EmeraldAccent : (hover ? CyanAccent : TextSecondary));

            using (var orbBrush = new SolidBrush(orbFill))
            using (var orbPen = new Pen(orbRing, SF(2.3f)))
            {
                g.FillEllipse(orbBrush, orb);
                g.DrawEllipse(orbPen, orb);

                orbPen.StartCap = LineCap.Round;
                orbPen.EndCap = LineCap.Round;
                Rectangle arc = new Rectangle(orb.X + S(18), orb.Y + S(19), S(30), S(30));
                g.DrawArc(orbPen, arc, -56, 292);
                g.DrawLine(orbPen, orb.X + S(33), orb.Y + S(14), orb.X + S(33), orb.Y + S(30));
            }

            string mainTitle = refreshing
                ? "ОБНОВЛЕНИЕ СЕТИ..."
                : (transitioning
                    ? (_bypassActive ? "ОТКЛЮЧЕНИЕ..." : "ЗАПУСК ЗАЩИТЫ...")
                    : (vpnSync
                        ? GetVpnSyncDisplayText()
                        : (_bypassActive ? "ЗАЩИТА АКТИВНА" : "ВКЛЮЧИТЬ NETPULSE")));

            string subLine;
            string metaLine;
            if (busy)
            {
                subLine = "Запуск полной защиты и ускорителя сети...";
                metaLine = "YouTube · Shorts · Discord · Telegram · Игры · Все сайты";
            }
            else if (vpnSync)
            {
                subLine = "Трафик идёт через ваш VPN без конфликтов";
                metaLine = _acceleratorEnabled
                    ? "Ускоритель сети активен · Авто-возврат после отключения VPN"
                    : "Авто-возврат полной защиты после отключения VPN";
            }
            else if (_bypassActive)
            {
                if (IsFullParityEngineActive())
                {
                    subLine = "YouTube · Shorts · Discord · Telegram · Игры · Все сайты";
                    metaLine = _acceleratorEnabled
                        ? "Ускоритель сети активен · Античиты и VPN совместимы"
                        : "Полная защита активна · Античиты и VPN совместимы";
                }
                else
                {
                    subLine = "YouTube · Shorts · Discord · Telegram · Браузеры и сайты";
                    metaLine = WinDivertNative.IsAdministrator()
                        ? "Резервный прокси · Нажмите «Обновить сеть» для полного драйвера"
                        : "Нажмите «Админ» для полной защиты игр и всех программ";
                }
            }
            else
            {
                subLine = "YouTube · Shorts · Discord · Telegram · Игры · Все сайты";
                metaLine = "Полный обход и ускорение одним нажатием · Без режимов";
            }

            int textX = _powerBounds.X + S(102);
            int textW = _powerBounds.Width - S(116);
            Brush titleBrush = (busy || vpnSync) ? _bCyan : (emeraldActive ? _bEmerald : _bTextPrimary);
            Font titleFont = (g.MeasureString(mainTitle, _fPowerMain).Width <= textW)
                ? _fPowerMain
                : _fPowerMainCompact;
            Font subFont = (g.MeasureString(subLine, _fPowerSub).Width <= textW)
                ? _fPowerSub
                : _fPowerMeta;

            g.DrawString(mainTitle, titleFont, titleBrush,
                new RectangleF(textX, _powerBounds.Y + S(27), textW, S(26)), _sfLeftMidTrim);
            g.DrawString(subLine, subFont, _bTextSecondary,
                new RectangleF(textX, _powerBounds.Y + S(57), textW, S(20)), _sfLeftMidTrim);
            g.DrawString(metaLine, _fPowerMeta, _bypassActive ? _bCyan : _bTextMuted,
                new RectangleF(textX, _powerBounds.Y + S(80), textW, S(18)), _sfLeftMidTrim);
        }

        private void DrawServiceHealthBar(Graphics g)
        {
            if (_healthCardBounds.Width <= 4 || _healthCardBounds.Height <= 2) return;
            bool hovered = (_hoverTarget == 2);
            using (var path = CreateRoundedPath(_healthCardBounds, S(14)))
            {
                g.FillPath(hovered ? _bCardHover : _bCardBg, path);
                g.DrawPath(hovered ? _pCardBorderHover : _pCardBorder, path);
            }

            g.DrawLine(_pTopSheen, _healthCardBounds.X + S(16), _healthCardBounds.Y + 1, _healthCardBounds.Right - S(16), _healthCardBounds.Y + 1);

            int colW = _healthCardBounds.Width / 4;
            int remW = _healthCardBounds.Width - colW * 3;

            DrawSingleHealthCell(g, new Rectangle(_healthCardBounds.X, _healthCardBounds.Y, colW, _healthCardBounds.Height),
                "YouTube", _ytHealth, _ytHint);
            DrawSingleHealthCell(g, new Rectangle(_healthCardBounds.X + colW, _healthCardBounds.Y, colW, _healthCardBounds.Height),
                "Shorts", _shortsHealth, _shortsHint);
            DrawSingleHealthCell(g, new Rectangle(_healthCardBounds.X + colW * 2, _healthCardBounds.Y, colW, _healthCardBounds.Height),
                "Discord", _discordHealth, _discordHint);
            DrawSingleHealthCell(g, new Rectangle(_healthCardBounds.X + colW * 3, _healthCardBounds.Y, remW, _healthCardBounds.Height),
                "Telegram", _tgHealth, _tgHint);

            int divPad = S(14);
            for (int i = 1; i <= 3; i++)
            {
                int dx = _healthCardBounds.X + colW * i;
                g.DrawLine(_pDivider, dx, _healthCardBounds.Y + divPad, dx, _healthCardBounds.Bottom - divPad);
            }
        }

        private void DrawSingleHealthCell(Graphics g, Rectangle cell, string name, UiServiceHealth state, string hint)
        {
            Brush dotBrush;
            Brush glowBrush = null;
            Brush hintBrush;
            switch (state)
            {
                case UiServiceHealth.Healthy:
                    dotBrush = _bEmerald;
                    glowBrush = _bEmeraldGlow;
                    hintBrush = _bEmerald;
                    break;
                case UiServiceHealth.Checking:
                    dotBrush = _bCyan;
                    glowBrush = _bCyanGlow;
                    hintBrush = _bCyan;
                    break;
                case UiServiceHealth.Degraded:
                    dotBrush = _bAmber;
                    glowBrush = _bAmberGlow;
                    hintBrush = _bAmber;
                    break;
                case UiServiceHealth.Down:
                    dotBrush = _bRose;
                    glowBrush = _bRoseGlow;
                    hintBrush = _bRose;
                    break;
                default:
                    dotBrush = _bTextMuted;
                    hintBrush = _bTextMuted;
                    break;
            }

            int dotSz = S(7);
            int gap = S(5);
            SizeF nameSize = g.MeasureString(name, _fHealthName);
            float contentW = dotSz + gap + nameSize.Width;
            float startX = cell.X + Math.Max(S(6), (cell.Width - contentW) * 0.5f);
            float dotY = cell.Y + S(16);

            if (glowBrush != null)
            {
                float haloPad = SF(3.0f);
                g.FillEllipse(glowBrush, startX - haloPad, dotY - haloPad, dotSz + haloPad * 2f, dotSz + haloPad * 2f);
            }
            g.FillEllipse(dotBrush, startX, dotY, dotSz, dotSz);

            float textX = startX + dotSz + gap;
            float availW = Math.Max(S(24), cell.Right - textX - S(4));
            g.DrawString(name, _fHealthName, _bTextPrimary,
                new RectangleF(textX, cell.Y + S(11), availW, S(18)), _sfLeftTrim);

            g.DrawString(hint, _fHealthSub, hintBrush,
                new RectangleF(cell.X + S(4), cell.Y + S(35), cell.Width - S(8), S(18)), _sfCenter);
        }

        private Brush ResolveCachedBrush(Color c)
        {
            if (c == EmeraldAccent) return _bEmerald;
            if (c == CyanAccent) return _bCyan;
            if (c == AmberAccent) return _bAmber;
            if (c == RoseAccent) return _bRose;
            return _bTextSecondary;
        }

        private void DrawTelegramActionButton(Graphics g)
        {
            if (_telegramBtnBounds.Width <= 2 || _telegramBtnBounds.Height <= 2) return;
            bool hover = (_hoverTarget == 5);

            Color fillTop = hover ? Color.FromArgb(22, 54, 96) : Color.FromArgb(15, 36, 66);
            Color fillBottom = hover ? Color.FromArgb(15, 38, 70) : Color.FromArgb(11, 26, 48);
            Color borderColor = hover ? CyanAccent : Color.FromArgb(44, 94, 152);

            using (var path = CreateRoundedPath(_telegramBtnBounds, S(12)))
            using (var grad = new LinearGradientBrush(_telegramBtnBounds, fillTop, fillBottom, LinearGradientMode.Vertical))
            using (var borderPen = new Pen(borderColor, SF(hover ? 1.25f : 1.0f)))
            {
                g.FillPath(grad, path);
                g.DrawPath(borderPen, path);
            }

            g.DrawLine(_pTopSheen, _telegramBtnBounds.X + S(14), _telegramBtnBounds.Y + 1, _telegramBtnBounds.Right - S(14), _telegramBtnBounds.Y + 1);

            string label = "Подключить Telegram";
            SizeF labelSz = g.MeasureString(label, _fDrawerBtn);
            int iconW = S(15);
            int gap = S(8);
            float totalW = iconW + gap + labelSz.Width;
            float startX = _telegramBtnBounds.X + Math.Max(S(14), (_telegramBtnBounds.Width - totalW) * 0.5f);
            float cy = _telegramBtnBounds.Y + _telegramBtnBounds.Height * 0.5f;

            // Crisp vector Telegram paper-plane emblem in luminous cyan
            PointF[] plane = new PointF[]
            {
                new PointF(startX, cy),
                new PointF(startX + SF(13.5f), cy - SF(5.6f)),
                new PointF(startX + SF(11.0f), cy + SF(5.6f)),
                new PointF(startX + SF(5.8f), cy + SF(2.0f))
            };
            using (var planeFill = new SolidBrush(hover ? CyanAccent : Color.FromArgb(215, 56, 189, 248)))
            using (var creasePen = new Pen(fillBottom, SF(1.1f)))
            {
                g.FillPolygon(planeFill, plane);
                g.DrawLine(creasePen, startX + SF(5.8f), cy + SF(2.0f), startX + SF(11.2f), cy - SF(3.2f));
            }

            float textX = startX + iconW + gap;
            float availW = Math.Max(S(40), _telegramBtnBounds.Right - textX - S(10));
            g.DrawString(label, _fDrawerBtn, _bTextPrimary,
                new RectangleF(textX, _telegramBtnBounds.Y, availW, _telegramBtnBounds.Height), _sfLeftMidTrim);
        }

        private void DrawStatusAndDrawerToggle(Graphics g)
        {
            int margin = S(22);
            int contentW = Math.Max(S(200), ClientSize.Width - margin * 2);

            Brush stBrush = ResolveCachedBrush(_statusColor);
            int stDot = S(6);
            g.FillEllipse(stBrush, margin + S(4), S(345), stDot, stDot);
            g.DrawString(_statusMessage, _fStatus, stBrush,
                new RectangleF(margin + S(16), S(336), contentW - S(18), S(24)), _sfLeftMidTrim);

            if (_drawerToggleBounds.Width <= 2 || _drawerToggleBounds.Height <= 2) return;
            bool hover = (_hoverTarget == 3);
            FillRoundedRect(g, _drawerToggleBounds, S(11), hover ? CardHover : CardBg, hover ? CardBorderHover : CardBorder, SF(1.0f));
            string drawerLabel = _advancedExpanded
                ? "Скрыть диагностику и настройки  ▴"
                : "Диагностика и настройки  ▾";
            g.DrawString(drawerLabel, _fDrawerBtn, hover ? _bTextPrimary : _bTextSecondary, _drawerToggleBounds, _sfCenter);
        }

        private static void FillRoundedRect(Graphics g, Rectangle r, int radius, Color fill, Color border, float borderWidth)
        {
            if (g == null || r.Width <= 1 || r.Height <= 1) return;
            using (GraphicsPath path = CreateRoundedPath(r, radius))
            using (var brush = new SolidBrush(fill))
            using (var pen = new Pen(border, borderWidth))
            {
                g.FillPath(brush, path);
                g.DrawPath(pen, path);
            }
        }

        private static GraphicsPath CreateRoundedPath(Rectangle r, int radius)
        {
            int w = Math.Max(2, r.Width);
            int h = Math.Max(2, r.Height);
            int d = Math.Max(2, Math.Min(Math.Max(1, radius) * 2, Math.Min(w, h)));
            var path = new GraphicsPath();
            path.AddArc(r.X, r.Y, d, d, 180, 90);
            path.AddArc(r.X + w - d, r.Y, d, d, 270, 90);
            path.AddArc(r.X + w - d, r.Y + h - d, d, d, 0, 90);
            path.AddArc(r.X, r.Y + h - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }

        public void RequestCleanUpgradeShutdown()
        {
            if (_exitingCleanly || IsDisposed) return;
            try
            {
                if (IsHandleCreated)
                {
                    BeginInvoke((Action)ExitApplicationCleanly);
                    return;
                }
            }
            catch { }
            ExitApplicationCleanly();
        }

        public void ShowFromExternalSignal()
        {
            SafeBeginInvoke(() =>
            {
                if (!_exitingCleanly && !IsDisposed)
                {
                    RestoreFromTray();
                }
            });
        }

        public void HideToTray()
        {
            if (_exitingCleanly || IsDisposed || Disposing) return;
            _minimizedToTray = true;
            _hoverTarget = 0;
            try { Cursor = Cursors.Default; } catch { }
            try
            {
                if (Visible) Hide();
            }
            catch (Exception ex)
            {
                Program.AppendStartupLog("HideToTray recovered: " + ex.Message);
            }
            UpdateUiRefreshTimerState();
            // CRITICAL (Win11 22H2-25H2): Never trim/evict working set on hide (causes WinDivert buffer page-fault stalls
            // & packet drops). Immediately re-assert EcoQoS/Timer-Resolution/MemoryPriority/High-Priority lock + delayed
            // +250ms & +1500ms re-assertions right after Hide() to defeat DWM's async post-hide throttling!
            NetworkAccelerator.OnWindowHiddenToTray(ensureHighPriority: IsFullParityEngineActive());
        }

        public void RestoreFromTray()
        {
            if (_exitingCleanly || IsDisposed || Disposing) return;
            if (_restoringFromTray) return;

            _restoringFromTray = true;
            try
            {
                _allowShowFromMinimizedStart = true;
                _minimizedToTray = false;

                if (WindowState == FormWindowState.Minimized)
                {
                    WindowState = FormWindowState.Normal;
                }
                if (!Visible)
                {
                    Show();
                }
                if (WindowState == FormWindowState.Minimized)
                {
                    WindowState = FormWindowState.Normal;
                }
                if (ClientSize.Width <= 1 || ClientSize.Height <= 1)
                {
                    ApplyWindowHeight(_advancedExpanded);
                }
                if (Left < -10000 || Top < -10000)
                {
                    try
                    {
                        Rectangle wa = Screen.PrimaryScreen.WorkingArea;
                        Location = new Point(
                            wa.Left + Math.Max(0, (wa.Width - Width) / 2),
                            wa.Top + Math.Max(0, (wa.Height - Height) / 2));
                    }
                    catch { }
                }
                ComputeLayoutRectangles();
                BringToFront();
                Activate();
            }
            catch (Exception ex)
            {
                Program.AppendStartupLog("RestoreFromTray recovered: " + ex.Message);
            }
            finally
            {
                _restoringFromTray = false;
            }

            UpdateUiRefreshTimerState();
            if (_bypassActive)
            {
                NetworkAccelerator.ReassertProcessAntiThrottle(ensureHighPriority: IsFullParityEngineActive());
            }
            if (_advancedExpanded) FlushUiLogBatch();
            RefreshTelemetrySummary();
            SafeInvalidate();
        }

        private void ShowMainWindow()
        {
            RestoreFromTray();
        }

        internal ContextMenuStrip TrayMenuForTest => _trayMenu;
        internal Rectangle TelegramButtonBoundsForTest => _telegramBtnBounds;
        internal void InvokePaintForTest(Graphics g, Rectangle clip) => OnPaint(new PaintEventArgs(g, clip));

        public static bool IsAntiCheatOrDriverConflict(string err)
        {
            if (string.IsNullOrEmpty(err)) return false;
            return err.IndexOf("античит", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   err.IndexOf("EasyAntiCheat", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   err.IndexOf("FACEIT", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   err.IndexOf("vgk", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   err.IndexOf("vgtray", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   err.IndexOf("FWP_E_IN_USE", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   err.IndexOf("0x8032000A", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   err.IndexOf("-2144206838", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   err.IndexOf("1275", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   err.IndexOf("1058", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   err.IndexOf("1072", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   err.IndexOf("ARM64", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   err.IndexOf("193", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   err.IndexOf("216", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   err.IndexOf("заблокирован", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private void OnIspGameThrottlingDetectedHandler()
        {
            SafeBeginInvoke(() =>
            {
                if (!IsUiPaused)
                {
                    RefreshTelemetrySummary();
                    SafeInvalidate();
                }
            });
        }

        private void OnPowerResumeUi()
        {
            try
            {
                string fp = IspFingerprinter.GetCurrentNetworkFingerprint();
                IspFingerprinter.OnNetworkChanged(fp, null);
            }
            catch { }
        }

        private void StopAllBypassEngines()
        {
            for (int w = 0; w < 30 && Volatile.Read(ref _transitionInFlight) != 0; w++)
            {
                Thread.Sleep(50);
            }
            try { IspStrategyCore.SaveCacheQuietly(); } catch { }
            StopTransientAntiCheatWatcher();
            try { _winDivert?.Stop(); } catch { }
            try { _wintun?.Stop(); } catch { }
            try { SystemProxyManager.DisableSystemProxy(); } catch { }
            try { _engine?.Stop(); } catch { }
            try { NetworkAccelerator.RestoreSystemTweaks(); } catch { }
        }

        private void CleanupUiResources()
        {
            try { NetworkAccelerator.CancelPendingTrayReasserts(); } catch { }
            try { SystemPowerCoordinator.UnregisterResumeHandler(OnPowerResumeUi); } catch { }
            NetworkAccelerator.OnVpnSymbiosisChanged -= OnVpnSymbiosisChangedHandler;
            WinDivertEngine.OnIspGameThrottlingDetected -= OnIspGameThrottlingDetectedHandler;
            if (_engine != null) _engine.OnLogEvent -= OnEngineLog;
            if (_winDivert != null)
            {
                _winDivert.OnLogEvent -= OnEngineLog;
                _winDivert.OnAntiCheatHandoffRequired -= OnRuntimeAntiCheatHandoffRequested;
            }
            if (_wintun != null) _wintun.OnLogEvent -= OnEngineLog;

            try { _uiRefreshTimer?.Stop(); _uiRefreshTimer?.Dispose(); } catch { }
            _uiRefreshTimer = null;

            try { _eacWatcherTimer?.Stop(); _eacWatcherTimer?.Dispose(); } catch { }
            _eacWatcherTimer = null;

            var logTimer = Interlocked.Exchange(ref _logFlushTimer, null);
            try { logTimer?.Dispose(); } catch { }

            try { _toolTip?.Dispose(); } catch { }
            _toolTip = null;

            if (_trayIcon != null)
            {
                try { _trayIcon.Visible = false; } catch { }
                try { _trayIcon.Dispose(); } catch { }
                _trayIcon = null;
            }
            if (_trayMenu != null)
            {
                try { _trayMenu.Opening -= OnTrayMenuOpening; } catch { }
                try { _trayMenu.Dispose(); } catch { }
                _trayMenu = null;
            }
            try { _trayRenderer?.Dispose(); } catch { }
            _trayRenderer = null;

            try { Icon = null; } catch { }
            try { _iconActive?.Dispose(); } catch { }
            _iconActive = null;
            try { _iconVpnSync?.Dispose(); } catch { }
            _iconVpnSync = null;
            try { _iconIdle?.Dispose(); } catch { }
            _iconIdle = null;

            DisposePaintResources();
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            _exitingCleanly = true;
            StopAllBypassEngines();
            CleanupUiResources();
            base.OnFormClosing(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _exitingCleanly = true;
                CleanupUiResources();
            }
            base.Dispose(disposing);
        }

        private void ExitApplicationCleanly()
        {
            _exitingCleanly = true;
            StopAllBypassEngines();
            CleanupUiResources();
            Application.Exit();
        }

        // =====================================================================
        // Bespoke Dark Cyber-Glass Right-Click Tray Menu Renderer (v6.5)
        // =====================================================================

        private sealed class CyberGlassTrayColorTable : ProfessionalColorTable
        {
            private static readonly Color Surface = Color.FromArgb(13, 21, 38);
            private static readonly Color Border = Color.FromArgb(35, 50, 80);
            private static readonly Color Hover = Color.FromArgb(25, 39, 66);

            public CyberGlassTrayColorTable()
            {
                UseSystemColors = false;
            }

            public override Color ToolStripDropDownBackground => Surface;
            public override Color MenuBorder => Border;
            public override Color MenuItemBorder => Color.Transparent;
            public override Color MenuItemSelected => Hover;
            public override Color MenuItemSelectedGradientBegin => Hover;
            public override Color MenuItemSelectedGradientEnd => Hover;
            public override Color MenuItemPressedGradientBegin => Hover;
            public override Color MenuItemPressedGradientEnd => Hover;
            public override Color ImageMarginGradientBegin => Surface;
            public override Color ImageMarginGradientMiddle => Surface;
            public override Color ImageMarginGradientEnd => Surface;
            public override Color SeparatorDark => Color.FromArgb(30, 45, 74);
            public override Color SeparatorLight => Color.Transparent;
            public override Color CheckBackground => Color.Transparent;
            public override Color CheckSelectedBackground => Color.Transparent;
            public override Color CheckPressedBackground => Color.Transparent;
        }

        private sealed class CyberGlassTrayRenderer : ToolStripProfessionalRenderer, IDisposable
        {
            private static readonly Color SurfaceTop = Color.FromArgb(15, 24, 44);
            private static readonly Color SurfaceBottom = Color.FromArgb(11, 18, 33);
            private static readonly Color HeaderFill = Color.FromArgb(18, 29, 52);
            private static readonly Color HoverBg = Color.FromArgb(25, 39, 66);
            private static readonly Color DangerHoverBg = Color.FromArgb(48, 23, 39);
            private static readonly Color OuterBorder = Color.FromArgb(35, 50, 80);
            private static readonly Color SepColor = Color.FromArgb(30, 45, 74);
            private static readonly Color PrimaryText = Color.FromArgb(241, 245, 249);
            private static readonly Color SecondaryText = Color.FromArgb(203, 213, 225);
            private static readonly Color MutedText = Color.FromArgb(148, 163, 184);
            private static readonly Color Emerald = Color.FromArgb(0, 230, 168);
            private static readonly Color Cyan = Color.FromArgb(56, 189, 248);
            private static readonly Color Rose = Color.FromArgb(251, 113, 133);
            private static readonly Color SoftRoseText = Color.FromArgb(253, 164, 175);

            private readonly Func<bool> _isActiveProvider;
            private readonly Func<bool> _isVpnSyncProvider;
            private readonly float _scale;
            private readonly Font _fSemibold;
            private readonly Font _fRegular;
            private readonly SolidBrush _bHeaderFill;
            private readonly SolidBrush _bHover;
            private readonly SolidBrush _bDangerHover;
            private readonly SolidBrush _bEmerald;
            private readonly SolidBrush _bCyan;
            private readonly SolidBrush _bRose;
            private readonly SolidBrush _bMuted;
            private readonly Pen _pBorder;
            private readonly Pen _pSheen;
            private readonly Pen _pSep;
            private readonly Pen _pCyanHeaderBorder;
            private bool _disposed;

            public CyberGlassTrayRenderer(Func<bool> isActiveProvider, Func<bool> isVpnSyncProvider, float dpiScale)
                : base(new CyberGlassTrayColorTable())
            {
                _isActiveProvider = isActiveProvider;
                _isVpnSyncProvider = isVpnSyncProvider;
                _scale = Math.Max(1.0f, dpiScale);
                RoundedEdges = false;

                _fSemibold = CreateUiFont(9.0f, FontStyle.Regular, true);
                _fRegular = CreateUiFont(8.9f, FontStyle.Regular, false);
                _bHeaderFill = new SolidBrush(HeaderFill);
                _bHover = new SolidBrush(HoverBg);
                _bDangerHover = new SolidBrush(DangerHoverBg);
                _bEmerald = new SolidBrush(Emerald);
                _bCyan = new SolidBrush(Cyan);
                _bRose = new SolidBrush(Rose);
                _bMuted = new SolidBrush(MutedText);
                _pBorder = new Pen(OuterBorder, 1.0f);
                _pSheen = new Pen(Color.FromArgb(24, 255, 255, 255), 1.0f);
                _pSep = new Pen(SepColor, 1.0f);
                _pCyanHeaderBorder = new Pen(Color.FromArgb(72, 56, 189, 248), 1.0f);
            }

            public Font RegularFont => _fRegular;
            public Font SemiboldFont => _fSemibold;

            private int P(int px) => (int)Math.Round(px * _scale);
            private float PF(float px) => px * _scale;

            protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e)
            {
                if (_disposed || e == null || e.Graphics == null || e.ToolStrip == null) return;
                Rectangle bounds = new Rectangle(Point.Empty, e.ToolStrip.Size);
                if (bounds.Width <= 1 || bounds.Height <= 1) return;

                using (var bg = new LinearGradientBrush(bounds, SurfaceTop, SurfaceBottom, LinearGradientMode.Vertical))
                {
                    e.Graphics.FillRectangle(bg, bounds);
                }
            }

            protected override void OnRenderImageMargin(ToolStripRenderEventArgs e)
            {
                // Intentionally suppressed: zero white/gray left strip on dark cyber-glass popup
            }

            protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
            {
                if (_disposed || e == null || e.Graphics == null || e.ToolStrip == null) return;
                if (e.ToolStrip.Width <= 1 || e.ToolStrip.Height <= 1) return;
                Rectangle r = new Rectangle(0, 0, e.ToolStrip.Width - 1, e.ToolStrip.Height - 1);
                e.Graphics.DrawRectangle(_pBorder, r);
                e.Graphics.DrawLine(_pSheen, 1, 1, Math.Max(1, e.ToolStrip.Width - 2), 1);
            }

            protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
            {
                if (_disposed || e == null || e.Graphics == null || e.Item == null || e.ToolStrip == null) return;
                if (e.ToolStrip.Width <= 2 || e.Item.Height <= 0) return;
                int y = e.Item.ContentRectangle.Height / 2;
                int inset = P(10);
                int x1 = Math.Max(0, inset - e.Item.Bounds.Left);
                int x2 = Math.Max(x1 + 1, x1 + e.ToolStrip.Width - inset * 2);
                e.Graphics.DrawLine(_pSep, x1, y, x2, y);
            }

            protected override void OnRenderItemCheck(ToolStripItemImageRenderEventArgs e)
            {
                // Intentionally suppressed: bespoke vector check/toggle drawn in OnRenderMenuItemBackground
            }

            protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
            {
                if (_disposed || e == null || e.Graphics == null || e.Item == null || e.ToolStrip == null) return;
                if (e.ToolStrip.Width <= 2 || e.Item.Height <= 2) return;
                Graphics g = e.Graphics;
                g.SmoothingMode = SmoothingMode.AntiAlias;

                ToolStripMenuItem mi = e.Item as ToolStripMenuItem;
                string tag = (e.Item.Tag as string) ?? "";
                bool active = _isActiveProvider != null && _isActiveProvider();
                bool vpnSync = _isVpnSyncProvider != null && _isVpnSyncProvider();

                int sideInset = P(5);
                int localX = Math.Max(0, sideInset - e.Item.Bounds.Left);
                int localW = Math.Max(8, e.ToolStrip.Width - sideInset * 2);
                Rectangle itemRect = new Rectangle(localX, P(2), localW, Math.Max(8, e.Item.Height - P(4)));

                if (tag == "header")
                {
                    using (GraphicsPath hp = CreateRoundedPath(itemRect, P(6)))
                    {
                        g.FillPath(_bHeaderFill, hp);
                        g.DrawPath(vpnSync ? _pCyanHeaderBorder : _pSep, hp);
                    }
                    DrawTrayVectorGlyph(g, tag, e.Item.Height, active, vpnSync, false, false);
                    return;
                }

                bool selected = e.Item.Selected && e.Item.Enabled;
                bool isDanger = (tag == "danger");

                if (selected)
                {
                    using (GraphicsPath hp = CreateRoundedPath(itemRect, P(6)))
                    {
                        g.FillPath(isDanger ? _bDangerHover : _bHover, hp);
                    }

                    // Crisp luminous left accent bar
                    Brush barBrush;
                    if (isDanger || (tag == "toggle" && active)) barBrush = _bRose;
                    else if (tag == "toggle" || tag == "autostart") barBrush = _bEmerald;
                    else barBrush = _bCyan;

                    Rectangle bar = new Rectangle(itemRect.X + 1, itemRect.Y + P(4), Math.Max(2, P(3)), Math.Max(6, itemRect.Height - P(8)));
                    using (GraphicsPath bp = CreateRoundedPath(bar, Math.Max(1, P(2))))
                    {
                        g.FillPath(barBrush, bp);
                    }
                }

                bool isChecked = mi != null && mi.Checked;
                DrawTrayVectorGlyph(g, tag, e.Item.Height, active, vpnSync, selected, isChecked);
            }

            private void DrawTrayVectorGlyph(Graphics g, string tag, int itemHeight, bool active, bool vpnSync, bool selected, bool isChecked)
            {
                int cx = P(17);
                int cy = itemHeight / 2;

                if (tag == "header")
                {
                    // Mini cyber pulse badge (calm cyan during VPN sync, emerald when active)
                    using (var pen = new Pen((active && !vpnSync) ? Emerald : Cyan, PF(1.6f)))
                    {
                        pen.StartCap = LineCap.Round;
                        pen.EndCap = LineCap.Round;
                        pen.LineJoin = LineJoin.Round;
                        g.DrawLines(pen, new PointF[]
                        {
                            new PointF(cx - PF(6.5f), cy + PF(0.5f)),
                            new PointF(cx - PF(3.2f), cy + PF(0.5f)),
                            new PointF(cx - PF(1.2f), cy - PF(4.5f)),
                            new PointF(cx + PF(1.6f), cy + PF(4.5f)),
                            new PointF(cx + PF(3.6f), cy - PF(1.2f)),
                            new PointF(cx + PF(6.5f), cy - PF(1.2f))
                        });
                    }
                    return;
                }

                if (tag == "toggle")
                {
                    Color c = active ? Rose : Emerald;
                    using (var pen = new Pen(c, PF(1.7f)))
                    {
                        pen.StartCap = LineCap.Round;
                        pen.EndCap = LineCap.Round;
                        int r = P(5);
                        g.DrawArc(pen, cx - r, cy - r, r * 2, r * 2, -55, 290);
                        g.DrawLine(pen, cx, cy - r - 1, cx, cy);
                    }
                    return;
                }

                if (tag == "telegram")
                {
                    PointF[] plane = new PointF[]
                    {
                        new PointF(cx - PF(6.2f), cy + PF(0.2f)),
                        new PointF(cx + PF(5.8f), cy - PF(5.0f)),
                        new PointF(cx + PF(3.6f), cy + PF(5.0f)),
                        new PointF(cx - PF(1.0f), cy + PF(1.8f))
                    };
                    using (var brush = new SolidBrush(selected ? Cyan : Color.FromArgb(205, 56, 189, 248)))
                    {
                        g.FillPolygon(brush, plane);
                    }
                    return;
                }

                if (tag == "probe")
                {
                    using (var pen = new Pen(selected ? Cyan : SecondaryText, PF(1.5f)))
                    {
                        pen.StartCap = LineCap.Round;
                        pen.EndCap = LineCap.Round;
                        pen.LineJoin = LineJoin.Round;
                        g.DrawLines(pen, new PointF[]
                        {
                            new PointF(cx - PF(6f), cy + PF(1f)),
                            new PointF(cx - PF(2.5f), cy + PF(1f)),
                            new PointF(cx - PF(0.5f), cy - PF(4.5f)),
                            new PointF(cx + PF(2f), cy + PF(4f)),
                            new PointF(cx + PF(4f), cy - PF(1f)),
                            new PointF(cx + PF(6f), cy - PF(1f))
                        });
                    }
                    return;
                }

                if (tag == "refresh")
                {
                    using (var pen = new Pen(selected ? Emerald : Cyan, PF(1.6f)))
                    {
                        pen.StartCap = LineCap.Round;
                        pen.EndCap = LineCap.Round;
                        int r = P(5);
                        g.DrawArc(pen, cx - r, cy - r, r * 2, r * 2, -45, 285);
                        g.DrawLines(pen, new PointF[]
                        {
                            new PointF(cx + PF(2.0f), cy - PF(5.5f)),
                            new PointF(cx + PF(5.2f), cy - PF(4.2f)),
                            new PointF(cx + PF(3.6f), cy - PF(1.0f))
                        });
                    }
                    return;
                }

                if (tag == "open")
                {
                    using (var pen = new Pen(selected ? PrimaryText : MutedText, PF(1.4f)))
                    {
                        int sz = P(10);
                        Rectangle box = new Rectangle(cx - sz / 2, cy - sz / 2, sz, sz);
                        using (GraphicsPath bp = CreateRoundedPath(box, P(2)))
                        {
                            g.DrawPath(pen, bp);
                        }
                        g.DrawLine(pen, box.X + 1, box.Y + P(3), box.Right - 1, box.Y + P(3));
                    }
                    return;
                }

                if (tag == "autostart")
                {
                    int sz = P(12);
                    Rectangle box = new Rectangle(cx - sz / 2, cy - sz / 2, sz, sz);
                    using (GraphicsPath bp = CreateRoundedPath(box, P(3)))
                    {
                        if (isChecked)
                        {
                            using (var fill = new SolidBrush(Color.FromArgb(36, 0, 230, 168)))
                            using (var border = new Pen(Emerald, PF(1.3f)))
                            using (var chk = new Pen(Emerald, PF(1.8f)))
                            {
                                g.FillPath(fill, bp);
                                g.DrawPath(border, bp);
                                chk.StartCap = LineCap.Round;
                                chk.EndCap = LineCap.Round;
                                chk.LineJoin = LineJoin.Round;
                                g.DrawLines(chk, new PointF[]
                                {
                                    new PointF(box.X + PF(3.0f), box.Y + PF(6.2f)),
                                    new PointF(box.X + PF(5.2f), box.Y + PF(8.5f)),
                                    new PointF(box.X + PF(9.2f), box.Y + PF(3.8f))
                                });
                            }
                        }
                        else
                        {
                            using (var border = new Pen(selected ? SecondaryText : MutedText, PF(1.25f)))
                            {
                                g.DrawPath(border, bp);
                            }
                        }
                    }
                    return;
                }

                if (tag == "danger")
                {
                    using (var pen = new Pen(selected ? Rose : Color.FromArgb(190, 251, 113, 133), PF(1.65f)))
                    {
                        pen.StartCap = LineCap.Round;
                        pen.EndCap = LineCap.Round;
                        float d = PF(4.2f);
                        g.DrawLine(pen, cx - d, cy - d, cx + d, cy + d);
                        g.DrawLine(pen, cx + d, cy - d, cx - d, cy + d);
                    }
                }
            }

            protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
            {
                if (_disposed || e == null || e.Graphics == null || e.Item == null) return;
                if (e.Item.Width <= 1 || e.Item.Height <= 1) return;
                string tag = (e.Item.Tag as string) ?? "";
                bool active = _isActiveProvider != null && _isActiveProvider();
                bool vpnSync = _isVpnSyncProvider != null && _isVpnSyncProvider();
                bool selected = e.Item.Selected && e.Item.Enabled;

                Font font = (tag == "header" || tag == "toggle") ? _fSemibold : _fRegular;
                Color color;

                if (tag == "header")
                {
                    color = active ? PrimaryText : MutedText;
                }
                else if (tag == "danger")
                {
                    color = selected ? SoftRoseText : SecondaryText;
                }
                else if (tag == "toggle")
                {
                    color = selected ? (active ? SoftRoseText : Emerald) : PrimaryText;
                }
                else if (!e.Item.Enabled)
                {
                    color = MutedText;
                }
                else
                {
                    color = selected ? PrimaryText : SecondaryText;
                }

                Rectangle textRect = new Rectangle(e.TextRectangle.X, 0, Math.Max(1, e.Item.Width - e.TextRectangle.X - P(8)), e.Item.Height);
                TextFormatFlags flags = TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix;

                if (tag == "header" && !string.IsNullOrEmpty(e.Text) && e.Text.Length > 2 &&
                    (e.Text[0] == '●' || e.Text[0] == '○' || e.Text[0] == '◌'))
                {
                    string prefix = e.Text.Substring(0, 2);
                    string rest = e.Text.Substring(2);
                    Color dotColor = (e.Text[0] == '●') ? (vpnSync ? Cyan : Emerald) : (e.Text[0] == '◌' ? Cyan : MutedText);
                    Size prefixSz = TextRenderer.MeasureText(e.Graphics, prefix, font, Size.Empty, flags | TextFormatFlags.NoPadding);
                    TextRenderer.DrawText(e.Graphics, prefix, font, textRect, dotColor, flags);
                    Rectangle restRect = new Rectangle(textRect.X + prefixSz.Width, textRect.Y, Math.Max(1, textRect.Width - prefixSz.Width), textRect.Height);
                    TextRenderer.DrawText(e.Graphics, rest, font, restRect, color, flags);
                    return;
                }

                TextRenderer.DrawText(
                    e.Graphics,
                    e.Text,
                    font,
                    textRect,
                    color,
                    flags);
            }

            public void Dispose()
            {
                if (_disposed) return;
                _disposed = true;
                try { _fSemibold?.Dispose(); } catch { }
                try { _fRegular?.Dispose(); } catch { }
                try { _bHeaderFill?.Dispose(); } catch { }
                try { _bHover?.Dispose(); } catch { }
                try { _bDangerHover?.Dispose(); } catch { }
                try { _bEmerald?.Dispose(); } catch { }
                try { _bCyan?.Dispose(); } catch { }
                try { _bRose?.Dispose(); } catch { }
                try { _bMuted?.Dispose(); } catch { }
                try { _pBorder?.Dispose(); } catch { }
                try { _pSheen?.Dispose(); } catch { }
                try { _pSep?.Dispose(); } catch { }
                try { _pCyanHeaderBorder?.Dispose(); } catch { }
            }
        }
    }
}
