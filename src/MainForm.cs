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
        private volatile bool _transientResumeAttempted;
        private volatile bool _acceleratorEnabled = true;
        private volatile bool _advancedExpanded;
        private int _selectedStrategyIndex; // 0=SmartAuto/WinDivert, 1=Aggressive, 2=SmartPAC, 3=ProxyOnly, 4=WintunHybrid
        private int _autoSwitchReturnStrategy;
        private int _transitionInFlight;
        private int _uacElevationInProgress;
        private int _autostartUpdateInFlight;
        private int _probeInFlight;
        private int _ispCalibrationInFlight;
        private int _eacCheckInFlight;
        private int _eacResumeRetryCount;
        private int _nextEacResumeTick;
        private bool _suppressCheckboxEvents;
        private string _ispProfileLabel = "Авто-подбор";
        private string _lastTelemetryTip = "";
        private string _statusMessage = "Готов к запуску · Игры 0ms DIRECT";
        private Color _statusColor = TextSecondary;

        private UiServiceHealth _ytHealth = UiServiceHealth.Unknown;
        private UiServiceHealth _discordHealth = UiServiceHealth.Unknown;
        private UiServiceHealth _tgHealth = UiServiceHealth.Unknown;
        private string _ytHint = "YouTube";
        private string _discordHint = "Discord";
        private string _tgHint = "Telegram";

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
        private Font _fPowerSub;
        private Font _fMode;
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
        private SolidBrush _bTrackBg;
        private SolidBrush _bEmerald;
        private SolidBrush _bCyan;
        private SolidBrush _bAmber;
        private SolidBrush _bRose;
        private Pen _pCardBorder;
        private Pen _pTrackBorder;
        private Pen _pTopSheen;
        private StringFormat _sfCenter;
        private StringFormat _sfLeftTrim;
        private StringFormat _sfLeftMidTrim;

        // Interactive canvas hit regions
        private Rectangle _powerBounds;
        private Rectangle _elevateBounds;
        private Rectangle _modeTrackBounds;
        private readonly Rectangle[] _modeSegmentBounds = new Rectangle[3];
        private Rectangle _healthCardBounds;
        private Rectangle _drawerToggleBounds;
        private int _hoverTarget; // 0=none, 1=power, 2=mode0, 3=mode1, 4=mode2, 5=health, 6=drawer, 7=elevate

        // Controls (Advanced Drawer + Tray)
        private Panel _advancedPanel;
        private CheckBox _acceleratorCheck;
        private CheckBox _autostartCheck;
        private Button _probeServicesBtn;
        private Button _telegramConnectBtn;
        private Button _copyEndpointsBtn;
        private Label _telemetryLabel;
        private ListBox _logListBox;
        private ToolTip _toolTip;

        private NotifyIcon _trayIcon;
        private ContextMenuStrip _trayMenu;
        private ToolStripMenuItem _trayToggleItem;
        private ToolStripMenuItem _trayAutostartItem;
        private Icon _iconActive;
        private Icon _iconIdle;

        // Dark Cyber-Glass Palette
        private static readonly Color BgTop = Color.FromArgb(9, 13, 22);
        private static readonly Color BgBottom = Color.FromArgb(14, 21, 36);
        private static readonly Color CardBg = Color.FromArgb(18, 26, 43);
        private static readonly Color CardHover = Color.FromArgb(24, 35, 58);
        private static readonly Color CardBorder = Color.FromArgb(35, 50, 80);
        private static readonly Color TrackBg = Color.FromArgb(14, 21, 35);
        private static readonly Color EmeraldAccent = Color.FromArgb(0, 230, 168);
        private static readonly Color CyanAccent = Color.FromArgb(56, 189, 248);
        private static readonly Color AmberAccent = Color.FromArgb(251, 191, 36);
        private static readonly Color RoseAccent = Color.FromArgb(251, 113, 133);
        private static readonly Color TextPrimary = Color.FromArgb(241, 245, 249);
        private static readonly Color TextSecondary = Color.FromArgb(148, 163, 184);
        private static readonly Color TextMuted = Color.FromArgb(100, 116, 139);

        private const int CompactWidth = 460;
        private const int CompactHeight = 424;
        private const int ExpandedHeight = 656;

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        public MainForm(
            BypassProxyEngine engine,
            WinDivertEngine winDivert,
            WintunHybridEngine wintun,
            int initialStrategyIndex = 0,
            bool autoStartOnLoad = true,
            bool startMinimized = false)
        {
            _engine = engine;
            _winDivert = winDivert;
            _wintun = wintun;
            _selectedStrategyIndex = Math.Max(0, Math.Min(4, initialStrategyIndex));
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
            Text = "NetPulse 6.3";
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

            if (_startMinimized)
            {
                WindowState = FormWindowState.Minimized;
                ShowInTaskbar = false;
            }

            BuildAdvancedDrawerControls();
            BuildTrayIcon();

            _uiRefreshTimer = new System.Windows.Forms.Timer { Interval = 1500 };
            _uiRefreshTimer.Tick += OnUiRefreshTick;

            _engine.OnLogEvent += OnEngineLog;
            _winDivert.OnLogEvent += OnEngineLog;
            if (_wintun != null) _wintun.OnLogEvent += OnEngineLog;
            WinDivertEngine.OnIspGameThrottlingDetected += OnIspGameThrottlingDetectedHandler;

            Shown += OnFormShown;
        }

        private int S(int px) => (int)Math.Round(px * _dpiScale);
        private float SF(float px) => px * _dpiScale;

        private bool IsUiPaused =>
            _exitingCleanly || IsDisposed || !Visible || WindowState == FormWindowState.Minimized;

        private bool IsKernelModeSelected() =>
            _selectedStrategyIndex == 0 || _selectedStrategyIndex == 1 || _selectedStrategyIndex == 4;

        private bool IsWintunRunning() => _wintun != null && _wintun.IsRunning;

        private int ActiveUiModeBucket()
        {
            if (_selectedStrategyIndex == 1) return 1;
            if (_selectedStrategyIndex == 2 || _selectedStrategyIndex == 3) return 2;
            return 0;
        }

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
            int margin = S(24);
            int contentW = ClientSize.Width - margin * 2;
            if (contentW < S(300)) contentW = S(412);

            _elevateBounds = new Rectangle(margin + contentW - S(168), S(20), S(60), S(24));
            _powerBounds = new Rectangle(margin, S(74), contentW, S(124));
            _modeTrackBounds = new Rectangle(margin, S(214), contentW, S(42));

            int pad = S(4);
            int segGap = S(4);
            int segW = (_modeTrackBounds.Width - pad * 2 - segGap * 2) / 3;
            int segH = _modeTrackBounds.Height - pad * 2;
            for (int i = 0; i < 3; i++)
            {
                int w = (i == 2) ? (_modeTrackBounds.Right - pad - (_modeTrackBounds.X + pad + (segW + segGap) * 2)) : segW;
                _modeSegmentBounds[i] = new Rectangle(_modeTrackBounds.X + pad + i * (segW + segGap), _modeTrackBounds.Y + pad, w, segH);
            }

            _healthCardBounds = new Rectangle(margin, S(270), contentW, S(52));
            _drawerToggleBounds = new Rectangle(margin, S(374), contentW, S(34));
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
            _fBadge = CreateUiFont(7.75f, FontStyle.Regular, true);
            _fSubtitle = CreateUiFont(8.25f);
            _fPowerMain = CreateUiFont(13.0f, FontStyle.Bold);
            _fPowerSub = CreateUiFont(8.3f);
            _fMode = CreateUiFont(8.8f, FontStyle.Regular, true);
            _fHealthName = CreateUiFont(8.8f, FontStyle.Regular, true);
            _fHealthSub = CreateUiFont(7.5f);
            _fStatus = CreateUiFont(8.3f);
            _fDrawerBtn = CreateUiFont(8.5f, FontStyle.Regular, true);
            _fMono = CreateMonoFont(8.0f);

            _bTextPrimary = new SolidBrush(TextPrimary);
            _bTextSecondary = new SolidBrush(TextSecondary);
            _bTextMuted = new SolidBrush(TextMuted);
            _bCardBg = new SolidBrush(CardBg);
            _bCardHover = new SolidBrush(CardHover);
            _bTrackBg = new SolidBrush(TrackBg);
            _bEmerald = new SolidBrush(EmeraldAccent);
            _bCyan = new SolidBrush(CyanAccent);
            _bAmber = new SolidBrush(AmberAccent);
            _bRose = new SolidBrush(RoseAccent);

            _pCardBorder = new Pen(CardBorder, SF(1.0f));
            _pTrackBorder = new Pen(Color.FromArgb(30, 44, 70), SF(1.0f));
            _pTopSheen = new Pen(Color.FromArgb(24, 255, 255, 255), SF(1.0f));

            _sfCenter = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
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
            try { _fPowerSub?.Dispose(); } catch { }
            try { _fMode?.Dispose(); } catch { }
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
            try { _bTrackBg?.Dispose(); } catch { }
            try { _bEmerald?.Dispose(); } catch { }
            try { _bCyan?.Dispose(); } catch { }
            try { _bAmber?.Dispose(); } catch { }
            try { _bRose?.Dispose(); } catch { }

            try { _pCardBorder?.Dispose(); } catch { }
            try { _pTrackBorder?.Dispose(); } catch { }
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
                _iconActive = CreatePulseIcon(true);
            }
            _iconIdle = CreatePulseIcon(false);
        }

        private static Icon CreatePulseIcon(bool active)
        {
            IntPtr hIcon = IntPtr.Zero;
            using (var bmp = new Bitmap(32, 32))
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);

                using (GraphicsPath path = CreateRoundedPath(new Rectangle(2, 2, 28, 28), 7))
                using (var bg = new LinearGradientBrush(new Rectangle(2, 2, 28, 28),
                    Color.FromArgb(14, 24, 42), Color.FromArgb(7, 13, 24), LinearGradientMode.ForwardDiagonal))
                using (var border = new Pen(active ? EmeraldAccent : TextMuted, 2.0f))
                using (var wavePen = new Pen(active ? EmeraldAccent : CyanAccent, 2.5f))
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
            int margin = S(24);
            int contentW = ClientSize.Width - margin * 2;

            _advancedPanel = new Panel
            {
                Location = new Point(margin, S(416)),
                Size = new Size(contentW, S(226)),
                BackColor = Color.Transparent,
                Visible = false
            };

            _acceleratorCheck = new CheckBox
            {
                Text = "Ускоритель игр (1ms таймер · MMCSS · без троттлинга)",
                Location = new Point(S(4), S(4)),
                Size = new Size(contentW - S(8), S(22)),
                BackColor = Color.Transparent,
                ForeColor = TextPrimary,
                Font = _fStatus,
                Checked = true,
                Cursor = Cursors.Hand
            };
            _acceleratorCheck.CheckedChanged += OnAcceleratorToggled;
            _advancedPanel.Controls.Add(_acceleratorCheck);

            _autostartCheck = new CheckBox
            {
                Text = "Автозапуск с Windows (тихий старт в трей)",
                Location = new Point(S(4), S(30)),
                Size = new Size(contentW - S(8), S(22)),
                BackColor = Color.Transparent,
                ForeColor = TextSecondary,
                Font = _fStatus,
                Checked = false,
                Cursor = Cursors.Hand
            };
            _autostartCheck.CheckedChanged += OnAutostartToggled;
            _advancedPanel.Controls.Add(_autostartCheck);

            int btnGap = S(8);
            int btnW = (contentW - btnGap * 2) / 3;
            int btnH = S(30);

            _probeServicesBtn = CreateStyledButton("Проверить связь", new Point(0, S(60)), new Size(btnW, btnH), Color.FromArgb(16, 62, 58));
            _probeServicesBtn.Click += OnProbeServicesClicked;
            _advancedPanel.Controls.Add(_probeServicesBtn);

            _telegramConnectBtn = CreateStyledButton("Подключить TG", new Point(btnW + btnGap, S(60)), new Size(btnW, btnH), Color.FromArgb(15, 76, 129));
            _telegramConnectBtn.Click += OnConnectTelegramClicked;
            _advancedPanel.Controls.Add(_telegramConnectBtn);

            _copyEndpointsBtn = CreateStyledButton("Копировать прокси", new Point((btnW + btnGap) * 2, S(60)), new Size(contentW - (btnW + btnGap) * 2, btnH), CardBg);
            _copyEndpointsBtn.Click += OnCopyProxyClicked;
            _advancedPanel.Controls.Add(_copyEndpointsBtn);

            _telemetryLabel = new Label
            {
                Location = new Point(S(2), S(98)),
                Size = new Size(contentW - S(4), S(18)),
                BackColor = Color.Transparent,
                ForeColor = TextMuted,
                Font = _fHealthSub,
                Text = "Режим: ожидание · DoH: " + (DohResolver.LastActiveProvider ?? "Авто")
            };
            _advancedPanel.Controls.Add(_telemetryLabel);

            _logListBox = new ListBox
            {
                Location = new Point(0, S(120)),
                Size = new Size(contentW, S(98)),
                BackColor = Color.FromArgb(11, 17, 30),
                ForeColor = Color.FromArgb(165, 195, 235),
                BorderStyle = BorderStyle.FixedSingle,
                Font = _fMono,
                IntegralHeight = false
            };
            _advancedPanel.Controls.Add(_logListBox);

            Controls.Add(_advancedPanel);

            _toolTip = new ToolTip { AutoPopDelay = 10000, InitialDelay = 450, ReshowDelay = 200 };
            _toolTip.SetToolTip(_acceleratorCheck,
                "Снижает джиттер таймера Windows до 1ms и отключает сетевой троттлинг MMCSS во время звонков.");
            _toolTip.SetToolTip(_autostartCheck,
                "Запускает NetPulse автоматически в системном трее при входе в Windows.");
            _toolTip.SetToolTip(_telegramConnectBtn,
                "Открывает ссылку подключения Telegram Desktop к локальному мосту.");
        }

        private Button CreateStyledButton(string text, Point location, Size size, Color backColor)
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
            btn.FlatAppearance.BorderColor = CardBorder;
            btn.FlatAppearance.BorderSize = 1;
            btn.FlatAppearance.MouseOverBackColor = CardHover;
            return btn;
        }

        private void BuildTrayIcon()
        {
            _trayMenu = new ContextMenuStrip();
            _trayToggleItem = new ToolStripMenuItem("Включить защиту", null, (s, e) => ToggleBypassState());
            _trayAutostartItem = new ToolStripMenuItem("Автозапуск с Windows", null, (s, e) =>
            {
                if (_autostartCheck != null)
                {
                    _autostartCheck.Checked = !_autostartCheck.Checked;
                }
                else
                {
                    SetAutostartAsync(!NetworkAccelerator.IsWindowsAutostartEnabled());
                }
            })
            { CheckOnClick = false };

            var trayProbe = new ToolStripMenuItem("Проверить связь", null, OnProbeServicesClicked);
            var trayTelegram = new ToolStripMenuItem("Подключить Telegram Desktop", null, OnConnectTelegramClicked);
            var trayShow = new ToolStripMenuItem("Открыть NetPulse 6.3", null, (s, e) => ShowMainWindow());
            var trayExit = new ToolStripMenuItem("Выход (восстановить сеть)", null, (s, e) => ExitApplicationCleanly());

            _trayMenu.Items.Add(_trayToggleItem);
            _trayMenu.Items.Add(new ToolStripSeparator());
            _trayMenu.Items.Add(_trayAutostartItem);
            _trayMenu.Items.Add(trayProbe);
            _trayMenu.Items.Add(trayTelegram);
            _trayMenu.Items.Add(new ToolStripSeparator());
            _trayMenu.Items.Add(trayShow);
            _trayMenu.Items.Add(trayExit);

            _trayIcon = new NotifyIcon
            {
                Icon = _iconIdle ?? _iconActive,
                Text = "NetPulse 6.3 — Выключен",
                ContextMenuStrip = _trayMenu,
                Visible = true
            };
            _trayIcon.DoubleClick += (s, e) => ShowMainWindow();
        }

        private void SetTrayText(string text)
        {
            if (_trayIcon == null) return;
            if (string.IsNullOrEmpty(text)) text = "NetPulse 6.3";
            if (text.Length > 63) text = text.Substring(0, 63);
            try { _trayIcon.Text = text; } catch { }
        }

        private void UpdateTrayVisuals()
        {
            if (_trayIcon == null) return;
            try
            {
                Icon target = _bypassActive ? _iconActive : (_iconIdle ?? _iconActive);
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

        private void OnFormShown(object sender, EventArgs e)
        {
            if (_startMinimized)
            {
                Hide();
                ShowInTaskbar = false;
            }

            // Load Windows autostart status asynchronously (never block UI on schtasks/registry)
            ThreadPool.QueueUserWorkItem(_ =>
            {
                bool enabled = false;
                try { enabled = NetworkAccelerator.IsWindowsAutostartEnabled(); } catch { }
                SafeBeginInvoke(() =>
                {
                    _suppressCheckboxEvents = true;
                    try
                    {
                        if (_autostartCheck != null) _autostartCheck.Checked = enabled;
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

        private void SafeBeginInvoke(Action action)
        {
            if (action == null || _exitingCleanly || IsDisposed || !IsHandleCreated) return;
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

            EngineHealthSnapshot snap = null;
            try { snap = _engine.GetHealthSnapshot(); } catch { }

            if (_bypassActive && snap != null)
            {
                if ((snap.TgPoolReadyCount > 0 || TelegramWssFront.LastTelegramProxyActivityTicks > 0) &&
                    _tgHealth == UiServiceHealth.Unknown)
                {
                    _tgHealth = UiServiceHealth.Healthy;
                    _tgHint = "WSS Готов";
                }
                if (snap.YoutubeShortsReady && _ytHealth == UiServiceHealth.Unknown)
                {
                    _ytHealth = UiServiceHealth.Healthy;
                    _ytHint = "Shorts OK";
                }
            }

            if (_advancedExpanded && _telemetryLabel != null && !_telemetryLabel.IsDisposed)
            {
                long wsMb = snap != null ? snap.WorkingSetMb : 0;
                long upSec = snap != null ? snap.UptimeSeconds : 0;
                string upStr = upSec >= 3600
                    ? string.Format("{0}ч {1}м", upSec / 3600, (upSec % 3600) / 60)
                    : (upSec >= 60 ? string.Format("{0}м", upSec / 60) : (upSec + "с"));
                string modeStr = _winDivert.IsRunning
                    ? (_winDivert.Mode == KernelBypassMode.Aggressive ? "Усиленный" : "WinDivert")
                    : (IsWintunRunning() ? "Wintun" : (_bypassActive ? "Smart PAC" : "Выключен"));
                string doh = (snap != null && !string.IsNullOrEmpty(snap.DohProvider))
                    ? snap.DohProvider
                    : (DohResolver.LastActiveProvider ?? "Авто");
                long heals = snap != null ? snap.SelfHealCount : _winDivert.SelfHealCount;
                string healSuffix = heals > 0 ? (" · Heal:" + heals) : "";

                _telemetryLabel.Text = string.Format(
                    "{0} · DoH: {1} · {2} МБ · {3}{4}",
                    modeStr,
                    doh,
                    wsMb,
                    upStr,
                    healSuffix);

                if (_toolTip != null && snap != null && !string.IsNullOrEmpty(snap.ActiveStrategySummary) &&
                    !string.Equals(_lastTelemetryTip, snap.ActiveStrategySummary, StringComparison.Ordinal))
                {
                    _lastTelemetryTip = snap.ActiveStrategySummary;
                    _toolTip.SetToolTip(_telemetryLabel, _lastTelemetryTip);
                }
            }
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

        private void SelectModeFromUi(int bucket)
        {
            if (Volatile.Read(ref _transitionInFlight) != 0 || Volatile.Read(ref _uacElevationInProgress) != 0)
                return;

            int newStrategy = (bucket == 1) ? 1 : (bucket == 2 ? 2 : 0);
            if (ActiveUiModeBucket() == bucket && _bypassActive) return;

            _selectedStrategyIndex = newStrategy;
            _autoSwitchedDueToAntiCheat = false;
            _transientResumeAttempted = false;
            _eacResumeRetryCount = 0;
            StopTransientAntiCheatWatcher();

            if (_bypassActive)
            {
                StartBypassAsync(isAutoResume: false);
            }
            else
            {
                _statusMessage = bucket == 1
                    ? "Выбран усиленный режим · нажмите для запуска"
                    : (bucket == 2
                        ? "Выбран режим Прокси (Smart PAC) · без драйвера"
                        : "Выбран умный авто-режим · Игры 0ms DIRECT");
                _statusColor = TextSecondary;
                SafeInvalidate();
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
                _eacResumeRetryCount = 0;
            }

            int requestedStrategy = _selectedStrategyIndex;
            bool accelEnabled = _acceleratorEnabled;

            _statusMessage = "Запуск адаптивного подключения...";
            _statusColor = CyanAccent;
            SetTrayText("NetPulse 6.3 — Запуск...");
            SafeInvalidate();

            ThreadPool.QueueUserWorkItem(_ =>
            {
                bool activeResult = false;
                bool usedAntiCheat = false;
                bool startEacWatcher = false;
                bool runCalibration = false;
                int finalStrategy = requestedStrategy;
                string profileLabel = "Авто-подбор";
                string statusText = "";
                Color statusClr = EmeraldAccent;
                string trayText = "NetPulse 6.3 — Активен";

                try
                {
                    string accelSummary = NetworkAccelerator.Apply(accelEnabled);
                    OnEngineLog("Ускоритель: " + accelSummary);

                    _engine.SmartPacMode = true;
                    if (!_engine.IsRunning)
                    {
                        try { _engine.Start(BypassProxyEngine.DefaultSocksPort, BypassProxyEngine.DefaultHttpPort); } catch { }
                    }

                    bool kernelRequested = (requestedStrategy == 0 || requestedStrategy == 1 || requestedStrategy == 4);

                    if (kernelRequested && WinDivertNative.IsAdministrator())
                    {
                        if (requestedStrategy == 4 || WinDivertNative.IsWindowsArm64())
                        {
                            string activeAc;
                            bool acRunning = WinDivertEngine.IsActiveGameAntiCheatBlockingWinDivert(out activeAc);
                            if (_winDivert != null && _winDivert.IsRunning)
                            {
                                try { _winDivert.Stop(); } catch { }
                            }
                            string wtErr = null;
                            if (_wintun != null && (_wintun.IsRunning || _wintun.Start(out wtErr)))
                            {
                                string pacErr;
                                if (TryStartSystemPacProxy(out pacErr))
                                {
                                    activeResult = true;
                                    usedAntiCheat = acRunning;
                                    profileLabel = "Wintun + Прокси";
                                    statusText = acRunning
                                        ? ("Античит (" + activeAc + "): Wintun активен · Игры DIRECT")
                                        : "Wintun + Прокси активен · Игры 0ms DIRECT";
                                    trayText = "NetPulse 6.3 — Wintun Активен";
                                }
                            }
                            if (!activeResult)
                            {
                                string pacErr;
                                if (TryStartSystemPacProxy(out pacErr))
                                {
                                    activeResult = true;
                                    usedAntiCheat = acRunning;
                                    finalStrategy = 2;
                                    profileLabel = "Smart PAC Прокси";
                                    statusText = "Smart PAC Прокси активен · Игры 0ms DIRECT";
                                    trayText = "NetPulse 6.3 — Прокси Активен";
                                    OnEngineLog("Wintun fallback -> Smart PAC: " + (wtErr ?? pacErr ?? ""));
                                }
                                else
                                {
                                    statusText = "Ошибка запуска: " + (pacErr ?? wtErr ?? "проверьте права");
                                    statusClr = RoseAccent;
                                    trayText = "NetPulse 6.3 — Ошибка";
                                }
                            }
                        }
                        else
                        {
                            string blockingAc;
                            bool acBlocking = WinDivertEngine.IsActiveGameAntiCheatBlockingWinDivert(out blockingAc);
                            if (acBlocking)
                            {
                                _autoSwitchReturnStrategy = requestedStrategy;
                                if (_winDivert != null && _winDivert.IsRunning)
                                {
                                    try { _winDivert.Stop(); } catch { }
                                }
                                string wtErr;
                                if (_wintun != null && (_wintun.IsRunning || _wintun.Start(out wtErr)))
                                {
                                    string pacErr;
                                    if (TryStartSystemPacProxy(out pacErr))
                                    {
                                        activeResult = true;
                                        usedAntiCheat = true;
                                        profileLabel = "Wintun (Античит)";
                                        statusText = "Античит (" + blockingAc + "): Wintun активен · Игры DIRECT";
                                        trayText = "NetPulse 6.3 — Античит Wintun";
                                        OnEngineLog("Обнаружен " + blockingAc + " — включён безопасный режим Wintun + Прокси.");
                                    }
                                }
                                if (!activeResult)
                                {
                                    string pacErr;
                                    if (TryStartSystemPacProxy(out pacErr))
                                    {
                                        activeResult = true;
                                        usedAntiCheat = true;
                                        finalStrategy = 2;
                                        profileLabel = "Античит · Прокси";
                                        statusText = "Античит (" + blockingAc + "): Smart PAC активен · Игры DIRECT";
                                        trayText = "NetPulse 6.3 — Античит Прокси";
                                        startEacWatcher = WinDivertEngine.IsTransientGameAntiCheatActive() && !_transientResumeAttempted;
                                    }
                                    else
                                    {
                                        statusText = "Ошибка прокси: " + pacErr;
                                        statusClr = AmberAccent;
                                    }
                                }
                            }
                            else
                            {
                                if (IsWintunRunning())
                                {
                                    try { _wintun.Stop(); } catch { }
                                }
                                SystemProxyManager.DisableSystemProxy();
                                KernelBypassMode kMode = (requestedStrategy == 1) ? KernelBypassMode.Aggressive : KernelBypassMode.Standard;

                                string wdErr = null;
                                bool wdOk = _winDivert.IsRunning;
                                if (wdOk)
                                {
                                    _winDivert.Mode = kMode;
                                }
                                else
                                {
                                    wdOk = _winDivert.Start(kMode, out wdErr);
                                }

                                if (wdOk)
                                {
                                    _engine.Profile = BypassProfile.SmartMultiSplit;
                                    activeResult = true;
                                    profileLabel = (kMode == KernelBypassMode.Aggressive) ? "Усиленный DPI" : "Умный Авто-DPI";
                                    statusText = (kMode == KernelBypassMode.Aggressive)
                                        ? "Усиленный DPI активен · YouTube / Discord / TG · Игры 0ms"
                                        : "Авто-режим активен · YouTube / Discord / TG · Игры 0ms";
                                    trayText = "NetPulse 6.3 — Активен (0ms)";
                                    runCalibration = (kMode == KernelBypassMode.Standard);
                                }
                                else
                                {
                                    bool isAcErr = IsAntiCheatOrDriverConflict(wdErr) || WinDivertEngine.IsTransientGameAntiCheatActive();
                                    _autoSwitchReturnStrategy = requestedStrategy;

                                    string wtErr = null;
                                    bool wtOk = _wintun != null && (_wintun.IsRunning || _wintun.Start(out wtErr));
                                    string pacErr;
                                    if (wtOk && TryStartSystemPacProxy(out pacErr))
                                    {
                                        activeResult = true;
                                        usedAntiCheat = isAcErr;
                                        profileLabel = "Wintun + Прокси";
                                        statusText = isAcErr
                                            ? "Античит/конфликт: переключено на Wintun · Игры DIRECT"
                                            : "Wintun + Прокси активен · Игры 0ms DIRECT";
                                        trayText = "NetPulse 6.3 — Wintun Активен";
                                        OnEngineLog("WinDivert fallback -> Wintun: " + (wdErr ?? ""));
                                    }
                                    else if (TryStartSystemPacProxy(out pacErr))
                                    {
                                        activeResult = true;
                                        usedAntiCheat = isAcErr;
                                        finalStrategy = 2;
                                        profileLabel = "Smart PAC Прокси";
                                        statusText = "Smart PAC Прокси активен · Игры 0ms DIRECT";
                                        trayText = "NetPulse 6.3 — Прокси Активен";
                                        startEacWatcher = isAcErr && WinDivertEngine.IsTransientGameAntiCheatActive() && !_transientResumeAttempted;
                                        OnEngineLog("Fallback -> Smart PAC: " + (wdErr ?? wtErr ?? ""));
                                    }
                                    else
                                    {
                                        statusText = "Ошибка запуска: " + (pacErr ?? wdErr ?? "проверьте права");
                                        statusClr = RoseAccent;
                                        trayText = "NetPulse 6.3 — Ошибка";
                                    }
                                }
                            }
                        }
                    }
                        else if (requestedStrategy == 3)
                    {
                        if (_winDivert != null && _winDivert.IsRunning) _winDivert.Stop();
                        if (IsWintunRunning()) _wintun.Stop();
                        SystemProxyManager.DisableSystemProxy();
                        _engine.Profile = BypassProfile.AggressiveDpiWss;
                        activeResult = _engine.IsRunning;
                        profileLabel = "Локальный прокси";
                        statusText = "Прокси порт SOCKS5 :" + _engine.SocksPort + " · HTTP :" + _engine.HttpPort;
                        statusClr = CyanAccent;
                        trayText = "NetPulse 6.3 — Прокси :" + _engine.SocksPort;
                    }
                    else
                    {
                        if (_winDivert != null && _winDivert.IsRunning) _winDivert.Stop();
                        if (IsWintunRunning()) _wintun.Stop();
                        string pacErr;
                        if (TryStartSystemPacProxy(out pacErr))
                        {
                            activeResult = true;
                            finalStrategy = 2;
                            profileLabel = kernelRequested ? "Прокси (без прав)" : "Smart PAC Прокси";
                            statusText = kernelRequested
                                ? "Smart PAC активен (запустите от Админа для полного ядра)"
                                : "Smart PAC Прокси активен · Игры 0ms DIRECT";
                            statusClr = kernelRequested ? AmberAccent : EmeraldAccent;
                            trayText = "NetPulse 6.3 — Прокси Активен";
                        }
                        else
                        {
                            statusText = "Ошибка прокси: " + (pacErr ?? "порты заняты");
                            statusClr = RoseAccent;
                            trayText = "NetPulse 6.3 — Ошибка";
                        }
                    }
                }
                catch (Exception ex)
                {
                    statusText = "Ошибка запуска: " + ex.Message;
                    statusClr = RoseAccent;
                    trayText = "NetPulse 6.3 — Ошибка";
                    OnEngineLog("Ошибка старта: " + ex.Message);
                }
                finally
                {
                    if (_exitingCleanly)
                    {
                        try { if (_winDivert != null && _winDivert.IsRunning) _winDivert.Stop(); } catch { }
                        try { if (IsWintunRunning()) _wintun.Stop(); } catch { }
                        try { SystemProxyManager.DisableSystemProxy(); } catch { }
                        try { NetworkAccelerator.StopRuntimeBoostOnly(); } catch { }
                        activeResult = false;
                    }
                    Interlocked.Exchange(ref _transitionInFlight, 0);
                }

                SafeBeginInvoke(() =>
                {
                    if (_exitingCleanly || IsDisposed) return;

                    _selectedStrategyIndex = finalStrategy;
                    _bypassActive = activeResult;
                    _autoSwitchedDueToAntiCheat = usedAntiCheat;
                    _ispProfileLabel = profileLabel;
                    _statusMessage = statusText;
                    _statusColor = statusClr;

                    if (_bypassActive)
                    {
                        _ytHealth = UiServiceHealth.Checking;
                        _discordHealth = UiServiceHealth.Checking;
                        _tgHealth = (TelegramWssFront.LastTelegramProxyActivityTicks > 0 || TelegramWssFront.PoolReadyCount > 0)
                            ? UiServiceHealth.Healthy
                            : UiServiceHealth.Checking;
                        _ytHint = "Проверка...";
                        _discordHint = "Проверка...";
                        _tgHint = _tgHealth == UiServiceHealth.Healthy ? "WSS Готов" : "Проверка...";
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
                        if (runCalibration)
                        {
                            StartBackgroundIspCalibrationAndHealth();
                        }
                        else
                        {
                            ProbeServicesAsync(silent: true);
                        }
                    }
                });
            });
        }

        private void StopBypassAsync()
        {
            if (Interlocked.CompareExchange(ref _transitionInFlight, 1, 0) != 0)
                return;

            _statusMessage = "Отключение фильтров и восстановление сети...";
            _statusColor = TextSecondary;
            SafeInvalidate();

            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    StopTransientAntiCheatWatcherSafe();
                    _autoSwitchedDueToAntiCheat = false;
                    _transientResumeAttempted = false;
                    _eacResumeRetryCount = 0;

                    try { if (_winDivert != null && _winDivert.IsRunning) _winDivert.Stop(); } catch { }
                    try { if (IsWintunRunning()) _wintun.Stop(); } catch { }
                    try { SystemProxyManager.DisableSystemProxy(); } catch { }
                    try { NetworkAccelerator.StopRuntimeBoostOnly(); } catch { }
                }
                finally
                {
                    Interlocked.Exchange(ref _transitionInFlight, 0);
                }

                SafeBeginInvoke(() =>
                {
                    if (_exitingCleanly || IsDisposed) return;

                    _bypassActive = false;
                    _ispProfileLabel = "Выключен";
                    _statusMessage = "Выключен · Системная сеть полностью восстановлена";
                    _statusColor = TextSecondary;
                    ResetHealthDots();
                    UpdateTrayVisuals();
                    SetTrayText("NetPulse 6.3 — Выключен");
                    UpdateUiRefreshTimerState();
                    RefreshTelemetrySummary();
                    SafeInvalidate();
                });
            });
        }

        private void ResetHealthDots()
        {
            _ytHealth = UiServiceHealth.Unknown;
            _discordHealth = UiServiceHealth.Unknown;
            _tgHealth = UiServiceHealth.Unknown;
            _ytHint = "Ожидание";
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

        private void StartBackgroundIspCalibrationAndHealth()
        {
            if (Interlocked.CompareExchange(ref _ispCalibrationInFlight, 1, 0) != 0)
                return;

            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    Thread.Sleep(700);
                    if (_exitingCleanly || !_bypassActive) return;

                    bool directOs = _winDivert != null && _winDivert.IsRunning;
                    List<ServiceProbeResult> results = _engine.ProbeAllServices(3200, directOs);

                    int criticalOk = 0;
                    int criticalTotal = 0;
                    if (results != null && directOs && _winDivert.Mode == KernelBypassMode.Standard)
                    {
                        foreach (var r in results)
                        {
                            if (r == null) continue;
                            if (r.ServiceName == "YouTube" || r.ServiceName == "Discord" || r.ServiceName == "Instagram")
                            {
                                criticalTotal++;
                                if (r.Success)
                                {
                                    criticalOk++;
                                }
                                else if (!_exitingCleanly && _bypassActive && _winDivert.IsRunning && !string.IsNullOrEmpty(r.Host))
                                {
                                    Thread.Sleep(120);
                                    ServiceProbeResult retry = BypassProxyEngine.ProbeSingleServiceDirectOs(r.ServiceName, r.Host, 443, "/", 2600);
                                    if (retry != null && retry.Success) criticalOk++;
                                }
                            }
                        }

                        if (!_exitingCleanly && _bypassActive && _winDivert.IsRunning)
                        {
                            ServiceProbeResult cdnRes = BypassProxyEngine.ProbeSingleServiceDirectOs("StrictCDN", "redirector.googlevideo.com", 443, "/", 2600);
                            criticalTotal++;
                            if (cdnRes != null && cdnRes.Success)
                            {
                                criticalOk++;
                            }
                            else if (!_exitingCleanly && _bypassActive && _winDivert.IsRunning)
                            {
                                Thread.Sleep(120);
                                ServiceProbeResult retryCdn = BypassProxyEngine.ProbeSingleServiceDirectOs("StrictCDN", "redirector.googlevideo.com", 443, "/", 2600);
                                if (retryCdn != null && retryCdn.Success) criticalOk++;
                            }
                        }

                        try { IspStrategyCore.SaveCacheQuietly(); } catch { }

                        if (criticalTotal > 0 && criticalOk < criticalTotal && _bypassActive && _winDivert.IsRunning)
                        {
                            _winDivert.Mode = KernelBypassMode.Aggressive;
                            _selectedStrategyIndex = 1;
                            _ispProfileLabel = "Усиленный DPI (Авто)";
                            OnEngineLog("Авто-калибровка провайдера: включён усиленный DPI (" + criticalOk + "/" + criticalTotal + " на базовом).");
                            results = _engine.ProbeAllServices(3200, true);
                        }
                        else if (criticalTotal > 0 && criticalOk == criticalTotal)
                        {
                            _ispProfileLabel = "Оптимальный DPI";
                        }
                    }

                    ApplyProbeResultsToHealthDots(results, silent: true);
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _ispCalibrationInFlight, 0);
                }
            });
        }

        private void ProbeServicesAsync(bool silent)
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
                _discordHealth = UiServiceHealth.Checking;
                _tgHealth = UiServiceHealth.Checking;
                _ytHint = "Проверка...";
                _discordHint = "Проверка...";
                _tgHint = "Проверка...";
                _statusMessage = "Проверяю доступность YouTube, Discord и Telegram...";
                _statusColor = CyanAccent;
                SafeInvalidate();
            }

            ThreadPool.QueueUserWorkItem(_ =>
            {
                List<ServiceProbeResult> results = null;
                bool shortsOk = false;
                try
                {
                    if (!_engine.IsRunning)
                    {
                        try { _engine.Start(BypassProxyEngine.DefaultSocksPort, BypassProxyEngine.DefaultHttpPort); } catch { }
                    }
                    bool directOs = _winDivert != null && _winDivert.IsRunning;
                    results = _engine.ProbeAllServices(4200, directOs);
                    if (!silent)
                    {
                        try
                        {
                            List<ServiceProbeResult> shorts = _engine.ProbeYouTubeShorts(3600, directOs);
                            if (shorts != null && shorts.Count > 0)
                            {
                                int sOk = 0;
                                foreach (var sr in shorts)
                                {
                                    if (sr != null && sr.Success) sOk++;
                                }
                                shortsOk = (sOk == shorts.Count);
                            }
                        }
                        catch { }
                    }
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _probeInFlight, 0);
                }

                ApplyProbeResultsToHealthDots(results, silent, shortsOk);
            });
        }

        private void ApplyProbeResultsToHealthDots(List<ServiceProbeResult> results, bool silent, bool shortsVerified = false)
        {
            SafeBeginInvoke(() =>
            {
                if (_exitingCleanly || IsDisposed) return;

                if (_probeServicesBtn != null && !_probeServicesBtn.IsDisposed)
                {
                    _probeServicesBtn.Enabled = true;
                    _probeServicesBtn.Text = "Проверить связь";
                }

                if (!_bypassActive && silent)
                {
                    ResetHealthDots();
                    SafeInvalidate();
                    return;
                }

                if (results == null || results.Count == 0)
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

                _ytHealth = ytOk ? UiServiceHealth.Healthy : UiServiceHealth.Down;
                _ytHint = ytOk
                    ? (shortsVerified ? "Shorts OK" : (ytMs > 0 ? (ytMs + " мс") : "OK"))
                    : "Сбой";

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
                _tgHint = tgOk ? (tgMs > 0 ? (tgMs + " мс") : "OK") : (tgLive ? "WSS Готов" : "Сбой");

                if (!silent)
                {
                    _statusMessage = string.Format("Связь: {0}/{1} сервисов доступны · Игры 0ms DIRECT", totalOk, results.Count);
                    _statusColor = (totalOk == results.Count) ? EmeraldAccent : AmberAccent;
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
                    OnEngineLog("Ускоритель игр включён: " + summary);
                }
                else
                {
                    NetworkAccelerator.RestoreSystemTweaks();
                    OnEngineLog("Ускоритель игр отключён, настройки Windows восстановлены.");
                }
                SafeBeginInvoke(() =>
                {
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
                _statusMessage = "Telegram Desktop: открыта ссылка tg://socks?server=127.0.0.1&port=" + _engine.SocksPort;
                _statusColor = CyanAccent;
                SafeInvalidate();
            }
            catch
            {
                try { Clipboard.SetText("tg://socks?server=127.0.0.1&port=" + _engine.SocksPort); } catch { }
                _statusMessage = "Ссылка Telegram скопирована в буфер обмена";
                _statusColor = CyanAccent;
                SafeInvalidate();
            }
        }

        private void OnCopyProxyClicked(object sender, EventArgs e)
        {
            try
            {
                Clipboard.SetText(
                    "SOCKS5: 127.0.0.1:" + _engine.SocksPort +
                    " | HTTP: 127.0.0.1:" + _engine.HttpPort +
                    " | PAC: http://127.0.0.1:" + _engine.HttpPort + "/proxy.pac");
                _statusMessage = "Скопировано: SOCKS5 :" + _engine.SocksPort + " · HTTP/PAC :" + _engine.HttpPort;
                _statusColor = CyanAccent;
                SafeInvalidate();
            }
            catch { }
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
            string arg = (_selectedStrategyIndex == 4 || WinDivertNative.IsWindowsArm64())
                ? "--autostart-wintun"
                : (_selectedStrategyIndex == 1 ? "--autostart-aggressive" : "--autostart-windivert");
            string handoffArgs = arg + " --elevated-handoff:" + myPid;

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
                        ? "Права администратора не выданы — работаем в Smart PAC"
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

        private void StartTransientAntiCheatWatcher()
        {
            if (_exitingCleanly || IsDisposed) return;
            if (_eacWatcherTimer == null)
            {
                _eacWatcherTimer = new System.Windows.Forms.Timer { Interval = 6000 };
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

            if (_exitingCleanly || !_bypassActive || _winDivert.IsRunning || _selectedStrategyIndex != 2 ||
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
                bool stillTransient = true;
                try { stillTransient = WinDivertEngine.IsTransientGameAntiCheatActive(); }
                catch { }
                finally { Interlocked.Exchange(ref _eacCheckInFlight, 0); }

                if (stillTransient || _exitingCleanly || IsDisposed || !IsHandleCreated)
                    return;

                SafeBeginInvoke(() =>
                {
                    if (_exitingCleanly || IsDisposed || !_bypassActive || _winDivert.IsRunning ||
                        _selectedStrategyIndex != 2 || _transientResumeAttempted || _eacResumeRetryCount >= 4)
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
                    _selectedStrategyIndex = (_autoSwitchReturnStrategy == 1) ? 1 : 0;
                    OnEngineLog("Античит завершён — возвращаю WinDivert64 (попытка " + _eacResumeRetryCount + "/4)...");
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
            for (int i = 0; i < 3; i++)
            {
                if (_modeSegmentBounds[i].Contains(pt)) return 2 + i;
            }
            if (_healthCardBounds.Contains(pt)) return 5;
            if (_drawerToggleBounds.Contains(pt)) return 6;
            if (!WinDivertNative.IsAdministrator() && _elevateBounds.Contains(pt)) return 7;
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
            else if (hit >= 2 && hit <= 4)
            {
                SelectModeFromUi(hit - 2);
            }
            else if (hit == 5)
            {
                if (_bypassActive) ProbeServicesAsync(silent: false);
            }
            else if (hit == 6)
            {
                ToggleAdvancedDrawer();
            }
            else if (hit == 7)
            {
                TriggerManualElevation();
            }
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
            if (WindowState == FormWindowState.Minimized)
            {
                Hide();
                ShowInTaskbar = false;
                UpdateUiRefreshTimerState();
            }
        }

        protected override void OnVisibleChanged(EventArgs e)
        {
            base.OnVisibleChanged(e);
            UpdateUiRefreshTimerState();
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
            if (IsUiPaused) return;

            EnsurePaintResources();
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

            using (var bgBrush = new LinearGradientBrush(ClientRectangle, BgTop, BgBottom, LinearGradientMode.Vertical))
            {
                g.FillRectangle(bgBrush, ClientRectangle);
            }

            DrawHeader(g);
            DrawGiantPowerCard(g);
            DrawModeSelector(g);
            DrawHealthDotsCard(g);
            DrawStatusAndDrawerToggle(g);
        }

        private void DrawHeader(Graphics g)
        {
            int margin = S(24);

            // Mini vector badge icon
            Rectangle logoRect = new Rectangle(margin, S(20), S(28), S(28));
            FillRoundedRect(g, logoRect, S(8),
                _bypassActive ? Color.FromArgb(30, 0, 230, 168) : Color.FromArgb(24, 56, 189, 248),
                _bypassActive ? EmeraldAccent : CyanAccent, SF(1.2f));
            using (var wavePen = new Pen(_bypassActive ? EmeraldAccent : CyanAccent, SF(1.8f)))
            {
                wavePen.StartCap = LineCap.Round;
                wavePen.EndCap = LineCap.Round;
                wavePen.LineJoin = LineJoin.Round;
                g.DrawLines(wavePen, new PointF[]
                {
                    new PointF(logoRect.X + SF(5), logoRect.Y + SF(15)),
                    new PointF(logoRect.X + SF(9), logoRect.Y + SF(15)),
                    new PointF(logoRect.X + SF(12), logoRect.Y + SF(8)),
                    new PointF(logoRect.X + SF(16), logoRect.Y + SF(20)),
                    new PointF(logoRect.X + SF(19), logoRect.Y + SF(13)),
                    new PointF(logoRect.X + SF(23), logoRect.Y + SF(13))
                });
            }

            g.DrawString("NetPulse", _fTitle, _bTextPrimary, S(60), S(16));

            int verX = S(60) + (int)Math.Ceiling(g.MeasureString("NetPulse", _fTitle).Width) + S(6);
            Rectangle verPill = new Rectangle(verX, S(21), S(36), S(20));
            FillRoundedRect(g, verPill, S(10), Color.FromArgb(26, 56, 189, 248), Color.FromArgb(90, 56, 189, 248), SF(1.0f));
            g.DrawString("6.3", _fBadge, _bCyan, verPill, _sfCenter);

            g.DrawString("Умный обход · Игры 0ms DIRECT", _fSubtitle, _bTextMuted, S(60), S(43));

            bool isAdmin = WinDivertNative.IsAdministrator();
            if (!isAdmin)
            {
                Color elevFill = (_hoverTarget == 7) ? Color.FromArgb(72, 52, 18) : Color.FromArgb(52, 38, 16);
                FillRoundedRect(g, _elevateBounds, S(12), elevFill, AmberAccent, SF(1.0f));
                g.DrawString("Админ", _fBadge, _bAmber, _elevateBounds, _sfCenter);
            }
            else
            {
                string tag = _winDivert.IsRunning
                    ? "ЯДРО"
                    : (IsWintunRunning()
                        ? (_autoSwitchedDueToAntiCheat ? "АНТИЧИТ" : "WINTUN")
                        : (_autoSwitchedDueToAntiCheat && _bypassActive ? "АНТИЧИТ" : "ГОТОВ"));
                Rectangle tagPill = new Rectangle(ClientSize.Width - margin - S(166), S(20), S(60), S(24));
                FillRoundedRect(g, tagPill, S(12), Color.FromArgb(20, 56, 189, 248), Color.FromArgb(65, 56, 189, 248), SF(1.0f));
                g.DrawString(tag, _fBadge, _bCyan, tagPill, _sfCenter);
            }

            bool transitioning = Volatile.Read(ref _transitionInFlight) != 0;
            Rectangle statusPill = new Rectangle(ClientSize.Width - margin - S(100), S(20), S(100), S(24));
            Color pillFill = transitioning
                ? Color.FromArgb(36, 56, 189, 248)
                : (_bypassActive ? Color.FromArgb(36, 0, 230, 168) : Color.FromArgb(30, 100, 116, 139));
            Color pillBorder = transitioning ? CyanAccent : (_bypassActive ? EmeraldAccent : CardBorder);
            Brush pillTextBrush = transitioning ? _bCyan : (_bypassActive ? _bEmerald : _bTextSecondary);
            string pillText = transitioning ? "◌ СТАРТ..." : (_bypassActive ? "● АКТИВЕН" : "○ ВЫКЛЮЧЕН");

            FillRoundedRect(g, statusPill, S(12), pillFill, pillBorder, SF(1.1f));
            g.DrawString(pillText, _fBadge, pillTextBrush, statusPill, _sfCenter);
        }

        private void DrawGiantPowerCard(Graphics g)
        {
            bool transitioning = Volatile.Read(ref _transitionInFlight) != 0;
            bool hover = (_hoverTarget == 1);

            Color gradTop = _bypassActive
                ? (hover ? Color.FromArgb(16, 62, 54) : Color.FromArgb(13, 48, 44))
                : (hover ? Color.FromArgb(24, 36, 60) : Color.FromArgb(18, 27, 46));
            Color gradBottom = _bypassActive
                ? Color.FromArgb(10, 32, 34)
                : Color.FromArgb(13, 19, 34);
            Color borderColor = transitioning
                ? CyanAccent
                : (_bypassActive ? EmeraldAccent : (hover ? CyanAccent : CardBorder));

            if (_bypassActive)
            {
                Rectangle halo = Rectangle.Inflate(_powerBounds, S(4), S(4));
                using (var haloPath = CreateRoundedPath(halo, S(21)))
                using (var haloPen = new Pen(Color.FromArgb(45, 0, 230, 168), SF(4.0f)))
                {
                    g.DrawPath(haloPen, haloPath);
                }
            }

            using (var path = CreateRoundedPath(_powerBounds, S(18)))
            using (var grad = new LinearGradientBrush(_powerBounds, gradTop, gradBottom, LinearGradientMode.Vertical))
            using (var borderPen = new Pen(borderColor, SF(_bypassActive ? 1.8f : 1.2f)))
            {
                g.FillPath(grad, path);
                g.DrawPath(borderPen, path);
            }

            // Subtle glass highlight line at top
            g.DrawLine(_pTopSheen, _powerBounds.X + S(20), _powerBounds.Y + 1, _powerBounds.Right - S(20), _powerBounds.Y + 1);

            // Glowing Power Orb
            Rectangle orb = new Rectangle(_powerBounds.X + S(24), _powerBounds.Y + S(31), S(62), S(62));
            Color orbFill = transitioning
                ? Color.FromArgb(35, 56, 189, 248)
                : (_bypassActive ? Color.FromArgb(38, 0, 230, 168) : Color.FromArgb(24, 56, 189, 248));
            Color orbRing = transitioning ? CyanAccent : (_bypassActive ? EmeraldAccent : (hover ? CyanAccent : TextSecondary));

            using (var orbBrush = new SolidBrush(orbFill))
            using (var orbPen = new Pen(orbRing, SF(2.3f)))
            {
                g.FillEllipse(orbBrush, orb);
                g.DrawEllipse(orbPen, orb);

                orbPen.StartCap = LineCap.Round;
                orbPen.EndCap = LineCap.Round;
                Rectangle arc = new Rectangle(orb.X + S(17), orb.Y + S(18), S(28), S(28));
                g.DrawArc(orbPen, arc, -56, 292);
                g.DrawLine(orbPen, orb.X + S(31), orb.Y + S(13), orb.X + S(31), orb.Y + S(28));
            }

            string mainTitle = transitioning
                ? (_bypassActive ? "ОТКЛЮЧЕНИЕ..." : "ЗАПУСК ЗАЩИТЫ...")
                : (_bypassActive ? "ЗАЩИТА АКТИВНА" : "ВКЛЮЧИТЬ NETPULSE");

            string subTitle;
            if (transitioning)
            {
                subTitle = "Подготовка драйверов и адаптивных маршрутов...";
            }
            else if (_bypassActive)
            {
                subTitle = _winDivert.IsRunning
                    ? (_winDivert.Mode == KernelBypassMode.Aggressive
                        ? "Усиленный DPI · Полный обход · Игры 0ms DIRECT"
                        : "WinDivert64 · Авто-обход · Игры 0ms DIRECT")
                    : (IsWintunRunning()
                        ? "Wintun Split-Tunnel · Совместим с античитами"
                        : "Smart PAC Прокси · Браузеры и TG · Игры DIRECT");
            }
            else
            {
                subTitle = "Нажмите для мгновенного подключения без настроек";
            }

            Brush titleBrush = transitioning ? _bCyan : (_bypassActive ? _bEmerald : _bTextPrimary);
            g.DrawString(mainTitle, _fPowerMain, titleBrush,
                new RectangleF(_powerBounds.X + S(104), _powerBounds.Y + S(34), _powerBounds.Width - S(120), S(28)), _sfLeftTrim);
            g.DrawString(subTitle, _fPowerSub, _bTextSecondary,
                new RectangleF(_powerBounds.X + S(104), _powerBounds.Y + S(66), _powerBounds.Width - S(120), S(22)), _sfLeftTrim);
        }

        private void DrawModeSelector(Graphics g)
        {
            using (var trackPath = CreateRoundedPath(_modeTrackBounds, S(12)))
            {
                g.FillPath(_bTrackBg, trackPath);
                g.DrawPath(_pTrackBorder, trackPath);
            }

            int activeBucket = ActiveUiModeBucket();
            string[] labels = { "Авто", "Усиленный", "Прокси" };

            for (int i = 0; i < 3; i++)
            {
                Rectangle seg = _modeSegmentBounds[i];
                bool selected = (activeBucket == i);
                bool hovered = (_hoverTarget == 2 + i);

                if (selected || hovered)
                {
                    Color fill = selected
                        ? (_bypassActive ? Color.FromArgb(20, 56, 56) : Color.FromArgb(26, 40, 68))
                        : Color.FromArgb(20, 30, 50);
                    Color border = selected
                        ? (_bypassActive ? Color.FromArgb(140, 0, 230, 168) : Color.FromArgb(140, 56, 189, 248))
                        : Color.FromArgb(40, 58, 92);
                    FillRoundedRect(g, seg, S(9), fill, border, SF(1.0f));
                }

                Brush txtBrush = selected
                    ? (_bypassActive ? _bEmerald : _bTextPrimary)
                    : (hovered ? _bTextPrimary : _bTextSecondary);
                g.DrawString(labels[i], _fMode, txtBrush, seg, _sfCenter);
            }
        }

        private void DrawHealthDotsCard(Graphics g)
        {
            bool hovered = (_hoverTarget == 5) && _bypassActive;
            using (var path = CreateRoundedPath(_healthCardBounds, S(12)))
            {
                g.FillPath(hovered ? _bCardHover : _bCardBg, path);
                g.DrawPath(_pCardBorder, path);
            }

            int colW = _healthCardBounds.Width / 3;
            DrawSingleHealthCell(g, new Rectangle(_healthCardBounds.X, _healthCardBounds.Y, colW, _healthCardBounds.Height),
                "YouTube", _ytHealth, _ytHint);
            DrawSingleHealthCell(g, new Rectangle(_healthCardBounds.X + colW, _healthCardBounds.Y, colW, _healthCardBounds.Height),
                "Discord", _discordHealth, _discordHint);
            DrawSingleHealthCell(g, new Rectangle(_healthCardBounds.X + colW * 2, _healthCardBounds.Y, _healthCardBounds.Width - colW * 2, _healthCardBounds.Height),
                "Telegram", _tgHealth, _tgHint);

            // Subtle vertical dividers
            int divPad = S(12);
            g.DrawLine(_pTrackBorder, _healthCardBounds.X + colW, _healthCardBounds.Y + divPad, _healthCardBounds.X + colW, _healthCardBounds.Bottom - divPad);
            g.DrawLine(_pTrackBorder, _healthCardBounds.X + colW * 2, _healthCardBounds.Y + divPad, _healthCardBounds.X + colW * 2, _healthCardBounds.Bottom - divPad);
        }

        private void DrawSingleHealthCell(Graphics g, Rectangle cell, string name, UiServiceHealth state, string hint)
        {
            Brush dotBrush;
            switch (state)
            {
                case UiServiceHealth.Healthy: dotBrush = _bEmerald; break;
                case UiServiceHealth.Checking: dotBrush = _bCyan; break;
                case UiServiceHealth.Degraded: dotBrush = _bAmber; break;
                case UiServiceHealth.Down: dotBrush = _bRose; break;
                default: dotBrush = _bTextMuted; break;
            }

            int dotSz = S(8);
            int padLeft = S(16);
            g.FillEllipse(dotBrush, cell.X + padLeft, cell.Y + S(13), dotSz, dotSz);
            g.DrawString(name, _fHealthName, _bTextPrimary,
                new RectangleF(cell.X + padLeft + dotSz + S(7), cell.Y + S(8), cell.Width - padLeft - dotSz - S(10), S(18)), _sfLeftTrim);
            g.DrawString(hint, _fHealthSub, state == UiServiceHealth.Healthy ? _bEmerald : _bTextMuted,
                new RectangleF(cell.X + padLeft + dotSz + S(7), cell.Y + S(27), cell.Width - padLeft - dotSz - S(10), S(16)), _sfLeftTrim);
        }

        private Brush ResolveCachedBrush(Color c)
        {
            if (c == EmeraldAccent) return _bEmerald;
            if (c == CyanAccent) return _bCyan;
            if (c == AmberAccent) return _bAmber;
            if (c == RoseAccent) return _bRose;
            return _bTextSecondary;
        }

        private void DrawStatusAndDrawerToggle(Graphics g)
        {
            int margin = S(24);
            int contentW = ClientSize.Width - margin * 2;
            g.DrawString(_statusMessage, _fStatus, ResolveCachedBrush(_statusColor),
                new RectangleF(margin + S(2), S(336), contentW - S(4), S(24)), _sfLeftMidTrim);

            bool hover = (_hoverTarget == 6);
            FillRoundedRect(g, _drawerToggleBounds, S(10), hover ? CardHover : CardBg, CardBorder, SF(1.0f));
            string drawerLabel = _advancedExpanded ? "Скрыть расширенные  ▴" : "Расширенные настройки  ▾";
            g.DrawString(drawerLabel, _fDrawerBtn, hover ? _bTextPrimary : _bTextSecondary, _drawerToggleBounds, _sfCenter);
        }

        private static void FillRoundedRect(Graphics g, Rectangle r, int radius, Color fill, Color border, float borderWidth)
        {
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
            int d = Math.Max(2, Math.Min(radius * 2, Math.Min(r.Width, r.Height)));
            var path = new GraphicsPath();
            path.AddArc(r.X, r.Y, d, d, 180, 90);
            path.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            path.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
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
                    ShowMainWindow();
                }
            });
        }

        private void ShowMainWindow()
        {
            ShowInTaskbar = true;
            Show();
            WindowState = FormWindowState.Normal;
            Activate();
            UpdateUiRefreshTimerState();
            if (_advancedExpanded) FlushUiLogBatch();
            RefreshTelemetrySummary();
            SafeInvalidate();
        }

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
            try { NetworkAccelerator.StopRuntimeBoostOnly(); } catch { }
        }

        private void CleanupUiResources()
        {
            try { SystemPowerCoordinator.UnregisterResumeHandler(OnPowerResumeUi); } catch { }
            WinDivertEngine.OnIspGameThrottlingDetected -= OnIspGameThrottlingDetectedHandler;
            if (_engine != null) _engine.OnLogEvent -= OnEngineLog;
            if (_winDivert != null) _winDivert.OnLogEvent -= OnEngineLog;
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
            try { _trayMenu?.Dispose(); } catch { }
            _trayMenu = null;

            try { Icon = null; } catch { }
            try { _iconActive?.Dispose(); } catch { }
            _iconActive = null;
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
    }
}
