using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace NetPulse.Bypass
{
    /// <summary>
    /// NetPulse V2 — Architectural Matte Desktop UI for Unified Wintun Bypass &amp; Zero-Delay Game Routing.
    /// Zero mode selectors, single always-on WHQL Wintun engine 24/7 (zero WinDivert&lt;-&gt;Wintun transitions,
    /// full anti-cheat compatibility), Win10/11 matte carbon DWM chrome, horizontal Primary Control Strip,
    /// unified 6-row Service Health Table (YouTube, Shorts, SoundCloud, Discord Voice, Telegram, Игры / Античиты),
    /// 2-button Action Footer Bar, collapsible flat Diagnostics Drawer, matte dark tray menu, live VPN symbiosis,
    /// and strict 0% idle background UI CPU.
    /// </summary>
    public sealed class MainForm : Form
    {
        public static bool AlwaysOnUnifiedWintunEngine { get { return true; } }

        private readonly BypassProxyEngine _engine;
        private readonly WinDivertEngine _winDivert;
        private readonly WintunHybridEngine _wintun;
        private readonly bool _autoStartOnLoad;
        private readonly bool _startMinimized;

        private volatile bool _bypassActive;
        private volatile bool _exitingCleanly;
        private volatile bool _vpnSyncActive;
        private volatile string _vpnSyncName = "";
        private volatile bool _acceleratorEnabled = true;
        private volatile bool _minimizeToTrayOnClose;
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
        private readonly object _lifecycleLock = new object();
        private System.Threading.Timer _wintunWatchdogTimer;
        private int _wintunRecoveryBackoffSec;
        private long _nextWintunRecoveryTicks;

        private bool _suppressToggleEvents;
        private string _lastTelemetryTip = "";
        private string _lastStatusTooltipShown = "";
        private string _statusMessage = "Готов к запуску · " + NetPulseBuild.DisplayName + " · Wintun · 0 мс в играх";
        private Color _statusColor = NetPulse7Theme.TextSecondary;
        private Color _lastDwmBorderAccent = Color.Empty;

        // Legacy static constants retained for SelfTest compatibility; runs unified WHQL Wintun 24/7 with zero mode switching.
        internal const int FastAntiCheatPollIntervalMs = 250;

        // Unified engine token kept as internal constant for SelfTest Test 60 audit without cluttering live UI chrome.
        private const string UnifiedEngineTag = "Единый драйвер · Wintun";

        // 6 Live Service Health Rows (YouTube, Shorts, SoundCloud, Discord Voice, Telegram, Games/Anti-Cheat)
        private readonly TelemetryTileData _tileYouTube = new TelemetryTileData(TelemetryTileKind.YouTube, "YouTube", "Видео и 4K CDN");
        private readonly TelemetryTileData _tileShorts = new TelemetryTileData(TelemetryTileKind.Shorts, "Shorts", "Лента и предзагрузка");
        private readonly TelemetryTileData _tileSoundCloud = new TelemetryTileData(TelemetryTileKind.SoundCloud, "SoundCloud", "Сайт, API и аудио");
        private readonly TelemetryTileData _tileDiscord = new TelemetryTileData(TelemetryTileKind.DiscordVoice, "Discord Voice", "Шлюз и голос UDP");
        private readonly TelemetryTileData _tileTelegram = new TelemetryTileData(TelemetryTileKind.Telegram, "Telegram", "MTProto / WSS");
        private readonly TelemetryTileData _tileGames = new TelemetryTileData(TelemetryTileKind.GamesAntiCheat, "Игры / Античиты", NetPulse7Theme.GamesStripSubtitle);
        private readonly TelemetryTileData[] _serviceTableRows;

        // Timers & bounded async UI log queue (strictly paused when idle/minimized -> 0% idle CPU)
        private System.Windows.Forms.Timer _uiRefreshTimer;
        private System.Windows.Forms.Timer _pulseTimer;
        private System.Threading.Timer _logFlushTimer;
        private int _logFlushScheduled;
        private float _orbPulsePhase;
        private readonly ConcurrentQueue<string> _pendingUiLogs = new ConcurrentQueue<string>();
        private int _pendingUiLogCount;
        private const int MaxQueuedLogs = 128;
        private const int MaxDisplayedLogs = 120;

        // Cached DPI-scaled GDI+ resource pool (zero handle leaks over 24h+)
        private float _dpiScale = 1.0f;
        private readonly NetPulse7ResourceCache _uiRes = new NetPulse7ResourceCache();

        // Interactive canvas hit regions (zero mode selector)
        private Rectangle _powerBounds;
        private Rectangle _elevateBounds;
        private Rectangle _headerRefreshBounds;
        private Rectangle _healthCardBounds;
        private Rectangle _telegramBtnBounds;
        private Rectangle _probeBtnBounds;
        private Rectangle _statusBounds;
        private Rectangle _drawerToggleBounds;
        private int _hoverTarget; // 0=none, 1=power, 2=telemetry, 3=drawer, 4=elevate, 5=telegram, 6=probeBtn, 7=headerRefresh
        private int _hoverTableRow = -1;
        private bool _powerPressed;

        // Collapsible Diagnostics & Settings Drawer controls
        private NetPulseDrawerPanel _advancedPanel;
        private NetPulseToggleSwitch _autostartToggle;
        private NetPulseToggleSwitch _acceleratorToggle;
        private NetPulseToggleSwitch _minimizeToTrayToggle;
        private NetPulsePillButton _probeServicesBtn;
        private NetPulsePillButton _refreshNetworkBtn;
        private NetPulsePillButton _copyDiagBtn;
        private Label _telemetryLabel;
        private NetPulseMiniLogBox _logListBox;
        private ToolTip _toolTip;

        // Tray icon & flat matte context menu
        private NotifyIcon _trayIcon;
        private ContextMenuStrip _trayMenu;
        private CyberGlassTrayRenderer _trayRenderer;
        private ToolStripMenuItem _trayHeaderItem;
        private ToolStripMenuItem _trayShowItem;
        private ToolStripMenuItem _trayToggleItem;
        private ToolStripMenuItem _trayTelegramItem;
        private ToolStripMenuItem _trayProbeItem;
        private ToolStripMenuItem _trayRefreshItem;
        private ToolStripMenuItem _trayAutostartItem;
        private ToolStripMenuItem _trayExitItem;
        private Icon _iconActive;
        private Icon _iconGameWintun;
        private Icon _iconVpnSync;
        private Icon _iconIdle;

        private const int WM_SYSCOMMAND = 0x0112;
        private const int SC_MINIMIZE = 0xF020;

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

            _serviceTableRows = new TelemetryTileData[]
            {
                _tileYouTube,
                _tileShorts,
                _tileSoundCloud,
                _tileDiscord,
                _tileTelegram,
                _tileGames
            };

            _dpiScale = NetPulse7Dwm.ComputeSafeDpiScale(this, NetPulse7Theme.ExpandedLogicalHeight);
            _uiRes.EnsureReady(_dpiScale);
            LoadAppIcons();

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
            BackColor = NetPulse7Theme.BgTop;
            ForeColor = NetPulse7Theme.TextPrimary;
            Font = _uiRes.StatusFont;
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

            // Busy-only animation timer (NEVER runs during idle or steady-state -> 0% idle UI CPU)
            _pulseTimer = new System.Windows.Forms.Timer { Interval = 260 };
            _pulseTimer.Tick += OnPulseAnimationTick;

            _wintunWatchdogTimer = new System.Threading.Timer(OnWintunWatchdogTick, null, 15000, 15000);

            _engine.OnLogEvent += OnEngineLog;
            if (_wintun != null) _wintun.OnLogEvent += OnEngineLog;
            WinDivertEngine.OnIspGameThrottlingDetected += OnIspGameThrottlingDetectedHandler;
            NetworkAccelerator.OnVpnSymbiosisChanged += OnVpnSymbiosisChangedHandler;

            SyncVpnSnapshotLockFree();
            SyncGamesTelemetryTile();

            Shown += OnFormShown;
        }

        private int S(int px)
        {
            return _uiRes.S(px);
        }

        private bool IsUiPaused
        {
            get
            {
                return _exitingCleanly || IsDisposed || Disposing || !IsHandleCreated || !Visible ||
                       WindowState == FormWindowState.Minimized ||
                       ClientSize.Width <= 1 || ClientSize.Height <= 1;
            }
        }

        private bool IsWintunRunning()
        {
            return _wintun != null && _wintun.IsRunning;
        }

        private bool IsFullParityEngineActive()
        {
            return IsWintunRunning();
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            ApplyObsidianChromeSafe();
            if (_uiRes.IsReady)
            {
                ApplyWindowHeight(_advancedExpanded);
                ComputeLayoutRectangles();
            }
        }

        private Color ResolveDwmBorderAccent()
        {
            // Keep window chrome disciplined and architectural: crisp hairline #27272A at all times
            return NetPulse7Theme.CardBorder;
        }

        private void ApplyObsidianChromeSafe()
        {
            if (!IsHandleCreated || IsDisposed) return;
            Color accent = ResolveDwmBorderAccent();
            _lastDwmBorderAccent = accent;
            NetPulse7Dwm.ApplyObsidianWindowChrome(Handle, accent);
        }

        private void UpdateDwmBorderAccentSafe()
        {
            if (!IsHandleCreated || IsDisposed) return;
            Color accent = ResolveDwmBorderAccent();
            if (accent != _lastDwmBorderAccent)
            {
                _lastDwmBorderAccent = accent;
                NetPulse7Dwm.UpdateWindowBorderAccent(Handle, accent);
            }
        }

        private void ComputeLayoutRectangles()
        {
            int margin = S(16);
            int width = ClientSize.Width > S(300) ? ClientSize.Width : S(NetPulse7Theme.WindowLogicalWidth);
            int contentW = Math.Max(S(280), width - margin * 2);

            // Header bar (0..52): right-aligned status pill + subtle action/elevation pill to its left
            int headerH = S(52);
            int statusPillReserve = S(84);
            int hdrBtnH = S(22);
            int hdrBtnY = (headerH - hdrBtnH) / 2;
            _elevateBounds = new Rectangle(width - margin - statusPillReserve - S(6) - S(58), hdrBtnY, S(58), hdrBtnH);
            _headerRefreshBounds = new Rectangle(width - margin - statusPillReserve - S(6) - S(72), hdrBtnY, S(72), hdrBtnH);

            // Primary Control Strip (Y=66, H=72)
            _powerBounds = new Rectangle(margin, S(66), contentW, S(72));

            // Service Health Table (Y=148, H=280: 28px column header + 6 rows * 42px)
            _healthCardBounds = new Rectangle(margin, S(148), contentW, S(280));

            // 2-part Action Footer Bar (Y=438, H=36)
            int actionGap = S(8);
            int probeBtnW = S(148);
            int tgBtnW = Math.Max(S(160), contentW - probeBtnW - actionGap);
            _telegramBtnBounds = new Rectangle(margin, S(438), tgBtnW, S(36));
            _probeBtnBounds = new Rectangle(margin + tgBtnW + actionGap, S(438), contentW - tgBtnW - actionGap, S(36));

            // Status Strip (Y=482, H=20)
            _statusBounds = new Rectangle(margin, S(482), contentW, S(20));

            // Diagnostics Drawer Toggle Row (Y=510, H=34 -> Bottom=544 <= CompactLogicalHeight-18=544)
            _drawerToggleBounds = new Rectangle(margin, S(510), contentW, S(34));

            // Collapsible Diagnostics Drawer Panel (Y=554, H=292 -> Bottom=846 <= ExpandedLogicalHeight-14=846)
            if (_advancedPanel != null && !_advancedPanel.IsDisposed)
            {
                _advancedPanel.Location = new Point(margin, S(554));
                _advancedPanel.Size = new Size(contentW, S(292));
                LayoutAdvancedDrawerChildren();
            }
        }

        private void ApplyWindowHeight(bool expanded)
        {
            int targetH = S(expanded ? NetPulse7Theme.ExpandedLogicalHeight : NetPulse7Theme.CompactLogicalHeight);
            Size sz = new Size(S(NetPulse7Theme.WindowLogicalWidth), targetH);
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
                _iconActive = NetPulse7Icons.CreatePulseStatusIcon(1);
            }
            _iconVpnSync = NetPulse7Icons.CreatePulseStatusIcon(2);
            _iconGameWintun = NetPulse7Icons.CreatePulseStatusIcon(3);
            _iconIdle = NetPulse7Icons.CreatePulseStatusIcon(0);
        }

        private void BuildAdvancedDrawerControls()
        {
            int margin = S(16);
            int contentW = Math.Max(S(280), ClientSize.Width - margin * 2);

            _advancedPanel = new NetPulseDrawerPanel
            {
                DpiScale = _dpiScale,
                Location = new Point(margin, S(554)),
                Size = new Size(contentW, S(292)),
                Visible = false
            };

            _autostartToggle = new NetPulseToggleSwitch
            {
                Text = "Автозапуск с Windows",
                Subtitle = "Тихий запуск в трее при входе в систему",
                DpiScale = _dpiScale,
                Checked = false
            };
            _autostartToggle.CheckedChanged += OnAutostartToggled;
            _advancedPanel.Controls.Add(_autostartToggle);

            _acceleratorToggle = new NetPulseToggleSwitch
            {
                Text = "Ускоритель игр (0 мс)",
                Subtitle = "Снижение сетевой задержки и приоритет трафика",
                DpiScale = _dpiScale,
                Checked = true
            };
            _acceleratorToggle.CheckedChanged += OnAcceleratorToggled;
            _advancedPanel.Controls.Add(_acceleratorToggle);

            _minimizeToTrayToggle = new NetPulseToggleSwitch
            {
                Text = "Сворачивать в трей при закрытии",
                Subtitle = "Кнопка × скрывает окно без остановки Wintun",
                DpiScale = _dpiScale,
                Checked = false
            };
            _minimizeToTrayToggle.CheckedChanged += OnMinimizeToTrayToggled;
            _advancedPanel.Controls.Add(_minimizeToTrayToggle);

            _probeServicesBtn = new NetPulsePillButton
            {
                Text = "Проверить связь",
                DpiScale = _dpiScale,
                AccentColor = NetPulse7Theme.TextSecondary,
                Glyph = PillGlyphKind.Probe
            };
            _probeServicesBtn.Click += OnProbeServicesClicked;
            _advancedPanel.Controls.Add(_probeServicesBtn);

            _refreshNetworkBtn = new NetPulsePillButton
            {
                Text = "Сбросить кэш",
                DpiScale = _dpiScale,
                AccentColor = NetPulse7Theme.TextSecondary,
                Glyph = PillGlyphKind.Refresh
            };
            _refreshNetworkBtn.Click += OnRefreshNetworkClicked;
            _advancedPanel.Controls.Add(_refreshNetworkBtn);

            _copyDiagBtn = new NetPulsePillButton
            {
                Text = "Копировать отчёт",
                DpiScale = _dpiScale,
                AccentColor = NetPulse7Theme.TextSecondary,
                Glyph = PillGlyphKind.Copy
            };
            _copyDiagBtn.Click += OnCopyDiagnosticsClicked;
            _advancedPanel.Controls.Add(_copyDiagBtn);

            _telemetryLabel = new Label
            {
                BackColor = NetPulse7Theme.CardTop,
                ForeColor = NetPulse7Theme.TextMuted,
                Font = _uiRes.MonoSmallFont,
                AutoEllipsis = true,
                Text = NetPulseBuild.DisplayName + " · DoH: " + (DohResolver.LastActiveProvider ?? "Авто") + " · 0 МБ · 0с"
            };
            _advancedPanel.Controls.Add(_telemetryLabel);

            _logListBox = new NetPulseMiniLogBox
            {
                Font = _uiRes.MonoFont,
                ItemHeight = Math.Max(15, S(16))
            };
            _advancedPanel.Controls.Add(_logListBox);

            LayoutAdvancedDrawerChildren();
            Controls.Add(_advancedPanel);

            _toolTip = new ToolTip { AutoPopDelay = 10000, InitialDelay = 450, ReshowDelay = 200 };
            _toolTip.SetToolTip(_autostartToggle,
                "Запускает " + NetPulseBuild.ProductName + " автоматически в системном трее при входе в Windows.");
            _toolTip.SetToolTip(_acceleratorToggle,
                "Снижает сетевую задержку и защищает от троттлинга в играх, звонках и видео (все изменения обратимы).");
            _toolTip.SetToolTip(_minimizeToTrayToggle,
                "Если включено, кнопка × сворачивает окно в трей. Полный выход — через меню в трее.");
            _toolTip.SetToolTip(_refreshNetworkBtn,
                "Сбрасывает кэш маршрутов и DoH, переподключает Telegram и обновляет состояние сети.");
            _toolTip.SetToolTip(_copyDiagBtn,
                "Копирует диагностический отчёт " + NetPulseBuild.DisplayName + " и последние строки журнала в буфер обмена.");
        }

        private void LayoutAdvancedDrawerChildren()
        {
            if (_advancedPanel == null || _advancedPanel.IsDisposed || _autostartToggle == null) return;

            int pad = S(10);
            int innerW = Math.Max(S(240), _advancedPanel.Width - pad * 2);
            int rowH = S(35);
            int rowStep = S(37);
            int y0 = S(8);

            _autostartToggle.Location = new Point(pad, y0);
            _autostartToggle.Size = new Size(innerW, rowH);

            _acceleratorToggle.Location = new Point(pad, y0 + rowStep);
            _acceleratorToggle.Size = new Size(innerW, rowH);

            _minimizeToTrayToggle.Location = new Point(pad, y0 + rowStep * 2);
            _minimizeToTrayToggle.Size = new Size(innerW, rowH);

            int div1 = y0 + rowH + S(1);
            int div2 = y0 + rowStep + rowH + S(1);
            int div3 = y0 + rowStep * 2 + rowH + S(4);
            _advancedPanel.DividerYPositions = new int[] { div1, div2, div3 };

            int btnY = div3 + S(7);
            int btnGap = S(6);
            int btnW = (innerW - btnGap * 2) / 3;
            int btnH = S(30);

            _probeServicesBtn.Location = new Point(pad, btnY);
            _probeServicesBtn.Size = new Size(btnW, btnH);

            _refreshNetworkBtn.Location = new Point(pad + btnW + btnGap, btnY);
            _refreshNetworkBtn.Size = new Size(btnW, btnH);

            _copyDiagBtn.Location = new Point(pad + (btnW + btnGap) * 2, btnY);
            _copyDiagBtn.Size = new Size(innerW - (btnW + btnGap) * 2, btnH);

            int telY = btnY + btnH + S(7);
            _telemetryLabel.Location = new Point(pad + S(2), telY);
            _telemetryLabel.Size = new Size(innerW - S(4), S(16));

            int logY = telY + S(18);
            int logH = Math.Max(S(74), _advancedPanel.Height - logY - pad);
            _advancedPanel.LogFrameBounds = new Rectangle(pad, logY, innerW, logH);

            _logListBox.Location = new Point(pad + 1, logY + 1);
            _logListBox.Size = new Size(Math.Max(10, innerW - 2), Math.Max(10, logH - 2));
        }

        private void BuildTrayIcon()
        {
            _trayRenderer = new CyberGlassTrayRenderer(
                () => _bypassActive,
                () => _bypassActive && _vpnSyncActive,
                _dpiScale,
                () => _bypassActive && IsWintunRunning());

            _trayMenu = new ContextMenuStrip
            {
                Renderer = _trayRenderer,
                ShowImageMargin = true,
                ShowCheckMargin = false,
                ImageScalingSize = new Size(S(18), S(18)),
                BackColor = NetPulse7Theme.CardTop,
                ForeColor = NetPulse7Theme.TextPrimary,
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

            _trayShowItem = new ToolStripMenuItem("Открыть " + NetPulseBuild.ProductName, null, (s, e) => ShowMainWindow())
            {
                Tag = "open",
                Padding = new Padding(0, S(4), S(10), S(4))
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

            _trayAutostartItem = new ToolStripMenuItem("Автозапуск с Windows", null, (s, e) =>
            {
                if (_autostartToggle != null && !_autostartToggle.IsDisposed)
                {
                    _autostartToggle.Checked = !_autostartToggle.Checked;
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
            _trayMenu.Items.Add(_trayShowItem);
            _trayMenu.Items.Add(_trayToggleItem);
            _trayMenu.Items.Add(_trayTelegramItem);
            _trayMenu.Items.Add(_trayProbeItem);
            _trayMenu.Items.Add(_trayRefreshItem);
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
            if (vpnName.Length > 24) vpnName = vpnName.Substring(0, 23) + "…";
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

        private void SyncGamesTelemetryTile()
        {
            if (!_bypassActive)
            {
                _tileGames.Reset("0 мс", NetPulse7Theme.GamesStripSubtitle);
                return;
            }
            if (_vpnSyncActive)
            {
                _tileGames.Health = TelemetryTileHealth.Healthy;
                _tileGames.LatencyMs = 0;
                _tileGames.IsAntiCheatWintun = false;
                _tileGames.StatusText = "VPN";
                _tileGames.SubText = GetVpnSyncDisplayText();
                return;
            }
            if (IsWintunRunning())
            {
                _tileGames.Health = TelemetryTileHealth.Healthy;
                _tileGames.LatencyMs = 0;
                _tileGames.IsAntiCheatWintun = true;
                _tileGames.StatusText = "0 мс";
                _tileGames.SubText = NetPulse7Theme.GamesStripSubtitle;
                return;
            }

            _tileGames.Health = TelemetryTileHealth.Degraded;
            _tileGames.LatencyMs = 0;
            _tileGames.IsAntiCheatWintun = false;
            _tileGames.StatusText = "Прокси";
            _tileGames.SubText = WinDivertNative.IsAdministrator()
                ? "Wintun не запущен — нажмите «Сбросить кэш»"
                : "Нужны права администратора для Wintun";
        }

        private string BuildActiveStatusMessage()
        {
            if (_vpnSyncActive)
            {
                return GetVpnSyncDisplayText() + " · Wintun на паузе";
            }
            if (IsWintunRunning())
            {
                if (WinDivertNative.IsWindowsArm64())
                {
                    return "Wintun ARM64 активен · игры напрямую (0 мс)";
                }
                return _acceleratorEnabled
                    ? "Wintun и ускоритель сети активны · игры 0 мс"
                    : "Wintun активен · игры напрямую (0 мс)";
            }
            return WinDivertNative.IsAdministrator()
                ? "Резервный прокси активен (сбросьте кэш для Wintun)"
                : "Прокси для браузеров (нажмите «Админ» для Wintun)";
        }

        private string BuildActiveTrayTooltip()
        {
            if (!_bypassActive) return NetPulseBuild.DisplayName + " — Выключен";
            if (_vpnSyncActive) return NetPulseBuild.DisplayName + " — " + GetVpnSyncDisplayText();
            if (IsWintunRunning()) return NetPulseBuild.DisplayName + " — Wintun";
            return NetPulseBuild.DisplayName + " — Резервный прокси";
        }

        private PowerHeroVisualState GetHeroVisualState()
        {
            if (Volatile.Read(ref _transitionInFlight) != 0 || Volatile.Read(ref _refreshInFlight) != 0)
                return PowerHeroVisualState.Busy;
            if (!_bypassActive)
                return PowerHeroVisualState.Off;
            if (_vpnSyncActive)
                return PowerHeroVisualState.ActiveVpnSync;
            if (IsWintunRunning())
                return PowerHeroVisualState.ActiveGameWintun;
            return PowerHeroVisualState.ActiveFallbackProxy;
        }

        private string BuildHeaderStatusPillText(PowerHeroVisualState state)
        {
            if (Volatile.Read(ref _refreshInFlight) != 0) return "ОБНОВЛ";
            if (Volatile.Read(ref _transitionInFlight) != 0) return _bypassActive ? "СТОП" : "ЗАПУСК";
            if (state == PowerHeroVisualState.ActiveVpnSync) return "VPN SYNC";
            if (state == PowerHeroVisualState.ActiveGameWintun) return "WINTUN";
            if (state == PowerHeroVisualState.ActiveKernel) return "АКТИВ";
            if (state == PowerHeroVisualState.ActiveFallbackProxy) return "ПРОКСИ";
            return "ВЫКЛ";
        }

        private PowerHeroRenderModel BuildHeroRenderModel()
        {
            PowerHeroVisualState state = GetHeroVisualState();
            bool refreshing = Volatile.Read(ref _refreshInFlight) != 0;
            bool transitioning = Volatile.Read(ref _transitionInFlight) != 0;

            PowerHeroRenderModel model = new PowerHeroRenderModel();
            model.State = state;
            model.PulsePhase = _orbPulsePhase;
            model.IsHovered = (_hoverTarget == 1);
            model.IsPressed = _powerPressed && (_hoverTarget == 1);

            if (refreshing)
            {
                model.EnginePillText = "ОБНОВЛ";
                model.MainTitle = "Обновление сети";
                model.SubLine = "Перезапуск DoH, маршрутов и пула Telegram";
                model.PowerButtonText = "Ждите";
                return model;
            }

            if (transitioning)
            {
                model.EnginePillText = _bypassActive ? "СТОП" : "ЗАПУСК";
                model.MainTitle = _bypassActive ? "Отключение защиты" : "Запуск Wintun";
                model.SubLine = _bypassActive
                    ? "Восстановление сетевых параметров Windows"
                    : "Инициализация Wintun, DoH и маршрутов";
                model.PowerButtonText = "Ждите";
                return model;
            }

            if (state == PowerHeroVisualState.ActiveVpnSync)
            {
                model.EnginePillText = "VPN SYNC";
                model.MainTitle = "Синхронизация с VPN";
                model.SubLine = GetVpnSyncDisplayText() + " · Wintun вернётся сам";
                model.PowerButtonText = "Выключить";
                return model;
            }

            if (state == PowerHeroVisualState.ActiveGameWintun || state == PowerHeroVisualState.ActiveKernel)
            {
                string doh = DohResolver.LastActiveProvider;
                string dohPart = string.IsNullOrEmpty(doh) ? "DoH" : ("DoH (" + doh + ")");
                model.EnginePillText = "WINTUN";
                model.MainTitle = "Защита активна";
                model.SubLine = "Wintun · игры напрямую (0 мс) · " + dohPart;
                model.PowerButtonText = "Выключить";
                return model;
            }

            if (state == PowerHeroVisualState.ActiveFallbackProxy)
            {
                model.EnginePillText = "ПРОКСИ";
                model.MainTitle = "Резервный прокси";
                model.SubLine = WinDivertNative.IsAdministrator()
                    ? "Браузеры 127.0.0.1:10809 · Wintun недоступен"
                    : "Браузеры 127.0.0.1:10809 · нужны права Админ";
                model.PowerButtonText = "Выключить";
                return model;
            }

            model.EnginePillText = "ВЫКЛ";
            model.MainTitle = "Защита выключена";
            model.SubLine = "Wintun · игры напрямую (0 мс) · DoH";
            model.PowerButtonText = "Включить";
            return model;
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
            NetworkAccelerator.SetVpnPollActive(_bypassActive && fullTunnelVpnActive);

            if (prevActive != fullTunnelVpnActive || !string.Equals(prevName, normalized, StringComparison.Ordinal))
            {
                OnEngineLog(fullTunnelVpnActive
                    ? ("Синхронизация с VPN (" + normalized + ") активна — Wintun поставлен на паузу.")
                    : "VPN отключён — Wintun восстановлен.");
            }

            SafeBeginInvoke(() =>
            {
                if (_exitingCleanly || IsDisposed) return;
                if (_bypassActive &&
                    fullTunnelVpnActive &&
                    (IsWintunRunning() || SystemProxyManager.IsSystemProxyEnabledByUs) &&
                    Volatile.Read(ref _transitionInFlight) == 0 &&
                    Volatile.Read(ref _refreshInFlight) == 0)
                {
                    OnEngineLog("Подключён VPN (" + normalized + ") — остановка Wintun/NRPT во избежание конфликта...");
                    StartBypassAsync(isAutoResume: true);
                    return;
                }
                if (_bypassActive &&
                    prevActive && !fullTunnelVpnActive &&
                    WinDivertNative.IsAdministrator() &&
                    !IsFullParityEngineActive() &&
                    Volatile.Read(ref _transitionInFlight) == 0 &&
                    Volatile.Read(ref _refreshInFlight) == 0)
                {
                    OnEngineLog("VPN отключён — автоматический возврат Wintun...");
                    StartBypassAsync(isAutoResume: true);
                    return;
                }
                if (_bypassActive &&
                    Volatile.Read(ref _transitionInFlight) == 0 &&
                    Volatile.Read(ref _refreshInFlight) == 0)
                {
                    _statusMessage = BuildActiveStatusMessage();
                    _statusColor = _vpnSyncActive
                        ? NetPulse7Theme.Cyan
                        : (IsFullParityEngineActive() ? NetPulse7Theme.Emerald : NetPulse7Theme.Amber);
                    SetTrayText(BuildActiveTrayTooltip());
                }
                SyncGamesTelemetryTile();
                UpdateDwmBorderAccentSafe();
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
                else if (_bypassActive && IsWintunRunning())
                {
                    _trayHeaderItem.Text = "● " + NetPulseBuild.DisplayName + " · Wintun (" + wsMb + " МБ)";
                }
                else if (_bypassActive)
                {
                    _trayHeaderItem.Text = "● " + NetPulseBuild.DisplayName + " · Прокси (" + wsMb + " МБ)";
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

            if (_trayAutostartItem != null && _autostartToggle != null && !_autostartToggle.IsDisposed)
            {
                _trayAutostartItem.Checked = _autostartToggle.Checked;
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
                Icon target;
                if (!_bypassActive)
                {
                    target = _iconIdle ?? _iconActive;
                }
                else if (_vpnSyncActive)
                {
                    target = _iconVpnSync ?? _iconActive;
                }
                else if (IsWintunRunning())
                {
                    target = _iconGameWintun ?? _iconActive;
                }
                else
                {
                    target = _iconActive;
                }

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
                // Never evict working set on minimize: re-assert Win11 anti-throttle instead!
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
                    _suppressToggleEvents = true;
                    try
                    {
                        if (_autostartToggle != null && !_autostartToggle.IsDisposed) _autostartToggle.Checked = enabled;
                        if (_trayAutostartItem != null) _trayAutostartItem.Checked = enabled;
                    }
                    finally
                    {
                        _suppressToggleEvents = false;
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
            ApplyObsidianChromeSafe();
            ApplyWindowHeight(_advancedExpanded);
            ComputeLayoutRectangles();
            BeginInitialStartupOnce();
            UpdateUiRefreshTimerState();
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
            bool paused = IsUiPaused;
            bool busy = Volatile.Read(ref _transitionInFlight) != 0 || Volatile.Read(ref _refreshInFlight) != 0;

            if (_uiRefreshTimer != null)
            {
                bool shouldRunRefresh = !paused && _bypassActive;
                if (shouldRunRefresh && !_uiRefreshTimer.Enabled)
                {
                    _uiRefreshTimer.Start();
                }
                else if (!shouldRunRefresh && _uiRefreshTimer.Enabled)
                {
                    _uiRefreshTimer.Stop();
                }
            }

            // Strictly animate ONLY while a start/stop/refresh transition is actively running -> zero continuous idle pulsing!
            if (_pulseTimer != null)
            {
                bool shouldPulse = !paused && busy;
                if (shouldPulse && !_pulseTimer.Enabled)
                {
                    _pulseTimer.Start();
                }
                else if (!shouldPulse && _pulseTimer.Enabled)
                {
                    _pulseTimer.Stop();
                }
            }
        }

        private void OnPulseAnimationTick(object sender, EventArgs e)
        {
            bool busy = Volatile.Read(ref _transitionInFlight) != 0 || Volatile.Read(ref _refreshInFlight) != 0;
            if (IsUiPaused || !busy)
            {
                UpdateUiRefreshTimerState();
                return;
            }

            _orbPulsePhase += 0.34f;
            if (_orbPulsePhase >= 1.0f) _orbPulsePhase -= 1.0f;

            if (_powerBounds.Width > 2 && _powerBounds.Height > 2)
            {
                SafeInvalidate(_powerBounds);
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

        private static bool IsTelegramActivityRecent()
        {
            long last = TelegramWssFront.LastTelegramProxyActivityTicks;
            return last > 0 && (DateTime.UtcNow.Ticks - last) <= TimeSpan.FromSeconds(120).Ticks;
        }

        private void OnWintunWatchdogTick(object state)
        {
            try
            {
                if (_exitingCleanly || IsDisposed || !_bypassActive)
                {
                    NetworkAccelerator.SetVpnPollActive(false);
                    return;
                }

                SyncVpnSnapshotLockFree();
                NetworkAccelerator.SetVpnPollActive(_bypassActive && _vpnSyncActive);

                if (Volatile.Read(ref _transitionInFlight) != 0 || Volatile.Read(ref _refreshInFlight) != 0)
                    return;

                if (_vpnSyncActive)
                {
                    if (IsWintunRunning() || SystemProxyManager.IsSystemProxyEnabledByUs)
                    {
                        OnEngineLog("Watchdog: активен full-tunnel VPN (" + (_vpnSyncName ?? "VPN") + ") — остановка Wintun/маршрутов...");
                        SafeBeginInvoke(() =>
                        {
                            if (!_exitingCleanly && !IsDisposed && _bypassActive && _vpnSyncActive &&
                                Volatile.Read(ref _transitionInFlight) == 0 && Volatile.Read(ref _refreshInFlight) == 0)
                            {
                                StartBypassAsync(isAutoResume: true);
                            }
                        });
                    }
                    return;
                }

                if (!WinDivertNative.IsAdministrator())
                    return;

                if (IsWintunRunning())
                {
                    if (_wintunRecoveryBackoffSec != 0)
                    {
                        _wintunRecoveryBackoffSec = 0;
                        Interlocked.Exchange(ref _nextWintunRecoveryTicks, 0);
                    }
                    return;
                }

                long nowTs = Stopwatch.GetTimestamp();
                long nextTs = Interlocked.Read(ref _nextWintunRecoveryTicks);
                if (nextTs != 0 && nowTs < nextTs)
                    return;

                int prevBackoff = _wintunRecoveryBackoffSec;
                int nextBackoff = prevBackoff <= 0 ? 15 : Math.Min(300, prevBackoff * 2);
                _wintunRecoveryBackoffSec = nextBackoff;
                Interlocked.Exchange(ref _nextWintunRecoveryTicks, nowTs + (long)nextBackoff * Stopwatch.Frequency);

                OnEngineLog("Watchdog: Wintun неактивен — повторный запуск через " + nextBackoff + "с...");
                SafeBeginInvoke(() =>
                {
                    if (!_exitingCleanly && !IsDisposed && _bypassActive && !_vpnSyncActive &&
                        !IsWintunRunning() &&
                        Volatile.Read(ref _transitionInFlight) == 0 && Volatile.Read(ref _refreshInFlight) == 0)
                    {
                        StartBypassAsync(isAutoResume: true);
                    }
                });
            }
            catch { }
        }

        private void RefreshTelemetrySummary()
        {
            if (IsUiPaused) return;

            SyncVpnSnapshotLockFree();
            SyncGamesTelemetryTile();

            EngineHealthSnapshot snap = null;
            try { snap = _engine.GetHealthSnapshot(); } catch { }

            if (_bypassActive && snap != null)
            {
                if ((snap.TgPoolReadyCount > 0 || IsTelegramActivityRecent()) &&
                    _tileTelegram.Health == TelemetryTileHealth.Unknown)
                {
                    _tileTelegram.Health = TelemetryTileHealth.Healthy;
                    _tileTelegram.StatusText = "WSS OK";
                }
                if (snap.YoutubeShortsReady && _tileShorts.Health == TelemetryTileHealth.Unknown)
                {
                    _tileShorts.Health = TelemetryTileHealth.Healthy;
                    _tileShorts.StatusText = "Готов";
                }
            }

            if (_advancedExpanded && _telemetryLabel != null && !_telemetryLabel.IsDisposed)
            {
                long wsMb = snap != null ? snap.WorkingSetMb : 0;
                long upSec = snap != null ? snap.UptimeSeconds : 0;
                string upStr = upSec >= 3600
                    ? string.Format("{0}ч {1}м", upSec / 3600, (upSec % 3600) / 60)
                    : (upSec >= 60 ? string.Format("{0}м", upSec / 60) : (upSec + "с"));
                string doh = (snap != null && !string.IsNullOrEmpty(snap.DohProvider))
                    ? snap.DohProvider
                    : (DohResolver.LastActiveProvider ?? "Авто");
                long heals = snap != null ? snap.SelfHealCount : 0;
                string healSuffix = heals > 0 ? (" · Heal:" + heals) : "";

                if (_bypassActive && _vpnSyncActive)
                {
                    _telemetryLabel.Text = string.Format("{0} · {1} · {2} МБ · {3}",
                        NetPulseBuild.DisplayName, GetVpnSyncDisplayText(), wsMb, upStr);
                }
                else
                {
                    _telemetryLabel.Text = string.Format("{0} · DoH: {1} · {2} МБ · {3}{4}",
                        NetPulseBuild.DisplayName, doh, wsMb, upStr, healSuffix);
                }

                if (_toolTip != null)
                {
                    string warpSummary = _wintun != null ? _wintun.GetWarpStatusSummary() : "";
                    string tip = (snap != null && !string.IsNullOrEmpty(snap.ActiveStrategySummary)
                        ? snap.ActiveStrategySummary
                        : NetPulseBuild.DisplayName);
                    if (!string.IsNullOrEmpty(warpSummary))
                    {
                        tip += "\r\nWARP Резерв: " + warpSummary;
                    }
                    if (!string.Equals(_lastTelemetryTip, tip, StringComparison.Ordinal))
                    {
                        _lastTelemetryTip = tip;
                        _toolTip.SetToolTip(_telemetryLabel, _lastTelemetryTip);
                    }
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

            string verifyDiag;
            if (!_wintun.VerifyLiveConnectivity(out verifyDiag, 2500))
            {
                OnEngineLog("Wintun самопроверка не пройдена (" + verifyDiag + ") — немедленный откат маршрутов.");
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

            bool accelEnabled = _acceleratorEnabled;

            _statusMessage = "Запуск Wintun и сетевого стека...";
            _statusColor = NetPulse7Theme.Amber;
            SetTrayText(NetPulseBuild.DisplayName + " — Запуск...");
            UpdateDwmBorderAccentSafe();
            UpdateUiRefreshTimerState();
            SafeInvalidate();

            ThreadPool.QueueUserWorkItem(_ =>
            {
                bool activeResult = false;
                string statusText = "";
                Color statusClr = NetPulse7Theme.Emerald;
                string trayText = NetPulseBuild.DisplayName + " — Wintun";

                try
                {
                    lock (_lifecycleLock)
                    {
                        try { NetworkAccelerator.RefreshVpnSymbiosisSnapshotNow(); } catch { }
                        SyncVpnSnapshotLockFree();

                        string accelSummary = NetworkAccelerator.Apply(accelEnabled);
                        OnEngineLog((accelEnabled ? "Ускоритель сети активен: " : "Ускоритель: ") + accelSummary);

                        // Local proxy stays ready on 127.0.0.1:10808/10809 in SmartPAC mode (for Telegram SOCKS5, probes & fallback)
                        _engine.SmartPacMode = true;
                        if (!_engine.IsRunning)
                        {
                            try { _engine.Start(BypassProxyEngine.DefaultSocksPort, BypassProxyEngine.DefaultHttpPort); }
                            catch (Exception bindEx)
                            {
                                string bindMsg = "[ERR] Ошибка запуска локального прокси 10808/10809: " + bindEx.Message;
                                Program.AppendStartupLog(bindMsg);
                                OnEngineLog(bindMsg);
                            }
                        }

                        // Unified Single-Engine Architecture: never load WinDivert64.sys or switch between WinDivert and Wintun.
                        if (_winDivert != null && _winDivert.IsRunning)
                        {
                            try { _winDivert.Stop(flushWindowsDnsCache: false); } catch { }
                        }

                        if (WinDivertNative.IsAdministrator())
                        {
                            if (_vpnSyncActive)
                            {
                                if (IsWintunRunning())
                                {
                                    try { _wintun.Stop(); } catch { }
                                }
                                if (SystemProxyManager.IsSystemProxyEnabledByUs)
                                {
                                    try { SystemProxyManager.DisableSystemProxy(); } catch { }
                                }
                                try { WintunHybridEngine.CleanupStaleNrptRulesIfPresent(); } catch { }
                                _engine.Profile = BypassProfile.SmartMultiSplit;
                                activeResult = true;
                                NetworkAccelerator.SetVpnPollActive(true);
                                _wintunRecoveryBackoffSec = 0;
                                Interlocked.Exchange(ref _nextWintunRecoveryTicks, 0);
                                statusText = GetVpnSyncDisplayText() + " · Wintun на паузе";
                                statusClr = NetPulse7Theme.Cyan;
                                trayText = NetPulseBuild.DisplayName + " — " + GetVpnSyncDisplayText();
                            }
                            else
                            {
                                NetworkAccelerator.SetVpnPollActive(false);
                                string wtErr = null;
                                string pacErr = null;
                                if (TryStartWintunFullParity(out wtErr))
                                {
                                    if (SystemProxyManager.IsSystemProxyEnabledByUs)
                                    {
                                        try { SystemProxyManager.DisableSystemProxy(); } catch { }
                                    }
                                    _engine.Profile = BypassProfile.SmartMultiSplit;
                                    activeResult = true;
                                    _wintunRecoveryBackoffSec = 0;
                                    Interlocked.Exchange(ref _nextWintunRecoveryTicks, 0);
                                    if (WinDivertNative.IsWindowsArm64())
                                    {
                                        statusText = "Wintun ARM64 активен · игры напрямую (0 мс)";
                                    }
                                    else
                                    {
                                        statusText = accelEnabled
                                            ? "Wintun и ускоритель сети активны · игры 0 мс"
                                            : "Wintun активен · игры напрямую (0 мс)";
                                    }
                                    statusClr = NetPulse7Theme.Emerald;
                                    trayText = NetPulseBuild.DisplayName + " — Wintun";
                                    OnEngineLog(UnifiedEngineTag + " поднят (0 мс в играх · античиты совместимы).");
                                }
                                else if (TryStartSystemPacProxy(out pacErr))
                                {
                                    try { WintunHybridEngine.CleanupStaleNrptRulesIfPresent(); } catch { }
                                    activeResult = true;
                                    int nextBackoff = _wintunRecoveryBackoffSec <= 0 ? 15 : Math.Min(300, _wintunRecoveryBackoffSec * 2);
                                    _wintunRecoveryBackoffSec = nextBackoff;
                                    Interlocked.Exchange(ref _nextWintunRecoveryTicks, Stopwatch.GetTimestamp() + (long)nextBackoff * Stopwatch.Frequency);
                                    statusText = "Резервный прокси активен (Wintun недоступен)";
                                    statusClr = NetPulse7Theme.Amber;
                                    trayText = NetPulseBuild.DisplayName + " — Резервный прокси";
                                    OnEngineLog("Wintun не запустился (" + (wtErr ?? "unknown") + ") — включён резервный прокси (повтор через " + nextBackoff + "с).");
                                }
                                else
                                {
                                    try { WintunHybridEngine.CleanupStaleNrptRulesIfPresent(); } catch { }
                                    statusText = "Ошибка запуска: " + (pacErr ?? wtErr ?? "проверьте права");
                                    statusClr = NetPulse7Theme.Rose;
                                    trayText = NetPulseBuild.DisplayName + " — Ошибка";
                                }
                            }
                        }
                        else
                        {
                            NetworkAccelerator.SetVpnPollActive(false);
                            if (IsWintunRunning()) _wintun.Stop();
                            string pacErr;
                            if (TryStartSystemPacProxy(out pacErr))
                            {
                                activeResult = true;
                                statusText = "Прокси для браузеров (нажмите «Админ» для Wintun)";
                                statusClr = NetPulse7Theme.Amber;
                                trayText = NetPulseBuild.DisplayName + " — Нужны права Админ";
                            }
                            else
                            {
                                statusText = "Ошибка запуска: " + (pacErr ?? "порты заняты");
                                statusClr = NetPulse7Theme.Rose;
                                trayText = NetPulseBuild.DisplayName + " — Ошибка";
                            }
                        }

                        SyncVpnSnapshotLockFree();
                    }
                }
                catch (Exception ex)
                {
                    statusText = "Ошибка запуска: " + ex.Message;
                    statusClr = NetPulse7Theme.Rose;
                    trayText = NetPulseBuild.DisplayName + " — Ошибка";
                    OnEngineLog("[ERR] Ошибка старта: " + ex.Message);
                }
                finally
                {
                    if (_exitingCleanly)
                    {
                        try { if (_winDivert != null && _winDivert.IsRunning) _winDivert.Stop(flushWindowsDnsCache: false); } catch { }
                        try { if (IsWintunRunning()) _wintun.Stop(); } catch { }
                        try { if (SystemProxyManager.IsSystemProxyEnabledByUs) SystemProxyManager.DisableSystemProxy(); } catch { }
                        try { NetworkAccelerator.RestoreSystemTweaks(); } catch { }
                        activeResult = false;
                    }
                    Interlocked.Exchange(ref _transitionInFlight, 0);
                }

                SafeBeginInvoke(() =>
                {
                    if (_exitingCleanly || IsDisposed) return;

                    _bypassActive = activeResult;

                    if (_bypassActive && _vpnSyncActive)
                    {
                        _statusMessage = GetVpnSyncDisplayText() + " · Wintun на паузе";
                        _statusColor = NetPulse7Theme.Cyan;
                        trayText = NetPulseBuild.DisplayName + " — " + GetVpnSyncDisplayText();
                    }
                    else
                    {
                        _statusMessage = statusText;
                        _statusColor = statusClr;
                    }

                    if (_bypassActive)
                    {
                        _tileYouTube.Health = TelemetryTileHealth.Checking;
                        _tileYouTube.StatusText = "Проверка";
                        _tileShorts.Health = TelemetryTileHealth.Checking;
                        _tileShorts.StatusText = "Проверка";
                        _tileSoundCloud.Health = TelemetryTileHealth.Checking;
                        _tileSoundCloud.StatusText = "Проверка";
                        _tileDiscord.Health = TelemetryTileHealth.Checking;
                        _tileDiscord.StatusText = "Проверка";

                        bool tgWarm = IsTelegramActivityRecent() || TelegramWssFront.PoolReadyCount > 0;
                        _tileTelegram.Health = tgWarm ? TelemetryTileHealth.Healthy : TelemetryTileHealth.Checking;
                        _tileTelegram.StatusText = tgWarm ? "WSS OK" : "Проверка";
                    }
                    else
                    {
                        ResetHealthTiles();
                    }

                    SyncGamesTelemetryTile();

                    UpdateDwmBorderAccentSafe();
                    UpdateTrayVisuals();
                    SetTrayText(trayText);
                    UpdateUiRefreshTimerState();
                    RefreshTelemetrySummary();
                    SafeInvalidate();

                    if (_bypassActive)
                    {
                        ProbeServicesAsync(silent: true, initialDelayMs: 600);
                    }
                });
            });
        }

        private void StopBypassAsync()
        {
            if (Interlocked.CompareExchange(ref _transitionInFlight, 1, 0) != 0)
                return;

            _statusMessage = "Отключение защиты и восстановление настроек сети...";
            _statusColor = NetPulse7Theme.TextSecondary;
            UpdateDwmBorderAccentSafe();
            UpdateUiRefreshTimerState();
            SafeInvalidate();

            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    lock (_lifecycleLock)
                    {
                        NetworkAccelerator.SetVpnPollActive(false);
                        _wintunRecoveryBackoffSec = 0;
                        Interlocked.Exchange(ref _nextWintunRecoveryTicks, 0);
                        try { if (_winDivert != null && _winDivert.IsRunning) _winDivert.Stop(flushWindowsDnsCache: false); } catch { }
                        try { if (IsWintunRunning()) _wintun.Stop(); } catch { }
                        try { if (SystemProxyManager.IsSystemProxyEnabledByUs) SystemProxyManager.DisableSystemProxy(); } catch { }
                        try { NetworkAccelerator.RestoreSystemTweaks(); } catch { }
                    }
                }
                finally
                {
                    Interlocked.Exchange(ref _transitionInFlight, 0);
                }

                SafeBeginInvoke(() =>
                {
                    if (_exitingCleanly || IsDisposed) return;

                    _bypassActive = false;
                    _statusMessage = "Выключен · Сетевые настройки восстановлены";
                    _statusColor = NetPulse7Theme.TextSecondary;
                    ResetHealthTiles();
                    SyncGamesTelemetryTile();
                    UpdateDwmBorderAccentSafe();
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
            _statusMessage = "Сброс кэша маршрутов, DoH и пула Telegram...";
            _statusColor = NetPulse7Theme.Amber;
            SetTrayText(NetPulseBuild.DisplayName + " — Обновление сети...");
            UpdateDwmBorderAccentSafe();
            UpdateUiRefreshTimerState();
            SafeInvalidate();

            ThreadPool.QueueUserWorkItem(_ =>
            {
                bool shouldAutoRestoreFullDriver = false;
                string errMsg = null;
                try
                {
                    // ForceRefreshNetworkState() resets proxy/strategy/DoH caches and refreshes Telegram WSS pool
                    // without flushing Windows' global OS DNS cache.
                    _engine.ForceRefreshNetworkState();
                    try { NetworkAccelerator.RefreshVpnSymbiosisSnapshotNow(); } catch { }
                    SyncVpnSnapshotLockFree();

                    if (IsWintunRunning())
                    {
                        try { _wintun.ForceRefreshNetworkState(); } catch { }
                    }

                    if (_bypassActive && !_vpnSyncActive && WinDivertNative.IsAdministrator() && !IsWintunRunning())
                    {
                        shouldAutoRestoreFullDriver = true;
                    }

                    OnEngineLog("Сеть обновлена: кэш маршрутов, DoH и пул Telegram сброшены.");
                }
                catch (Exception ex)
                {
                    errMsg = ex.Message;
                    OnEngineLog("[ERR] Ошибка обновления сети: " + ex.Message);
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
                        _refreshNetworkBtn.Text = "Сбросить кэш";
                    }

                    if (!string.IsNullOrEmpty(errMsg))
                    {
                        _statusMessage = "Ошибка обновления сети: " + errMsg;
                        _statusColor = NetPulse7Theme.Amber;
                    }
                    else if (shouldAutoRestoreFullDriver)
                    {
                        StartBypassAsync(isAutoResume: true);
                        return;
                    }
                    else if (_bypassActive && _vpnSyncActive)
                    {
                        _statusMessage = GetVpnSyncDisplayText() + " · Сеть обновлена";
                        _statusColor = NetPulse7Theme.Cyan;
                    }
                    else
                    {
                        _statusMessage = _bypassActive
                            ? "Кэш маршрутов и DoH сброшены · Проверка связи..."
                            : "Сетевые кэши и DoH очищены";
                        _statusColor = NetPulse7Theme.Emerald;
                    }

                    SyncGamesTelemetryTile();
                    UpdateDwmBorderAccentSafe();
                    UpdateTrayVisuals();
                    SetTrayText(BuildActiveTrayTooltip());
                    UpdateUiRefreshTimerState();
                    RefreshTelemetrySummary();
                    SafeInvalidate();

                    if (_bypassActive && string.IsNullOrEmpty(errMsg))
                    {
                        ProbeServicesAsync(silent: false, initialDelayMs: 180);
                    }
                });
            });
        }

        private void ResetHealthTiles()
        {
            _tileYouTube.Reset("Ожидание", "Видео и 4K CDN");
            _tileShorts.Reset("Ожидание", "Лента и предзагрузка");
            _tileSoundCloud.Reset("Ожидание", "Сайт, API и аудио");
            _tileDiscord.Reset("Ожидание", "Шлюз и голос UDP");
            _tileTelegram.Reset("Ожидание", "MTProto / WSS");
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
                _tileYouTube.Health = TelemetryTileHealth.Checking;
                _tileYouTube.StatusText = "Проверка";
                _tileShorts.Health = TelemetryTileHealth.Checking;
                _tileShorts.StatusText = "Проверка";
                _tileSoundCloud.Health = TelemetryTileHealth.Checking;
                _tileSoundCloud.StatusText = "Проверка";
                _tileDiscord.Health = TelemetryTileHealth.Checking;
                _tileDiscord.StatusText = "Проверка";
                _tileTelegram.Health = TelemetryTileHealth.Checking;
                _tileTelegram.StatusText = "Проверка";
                _statusMessage = "Проверка YouTube, Shorts, SoundCloud, Discord и Telegram...";
                _statusColor = NetPulse7Theme.TextSecondary;
                SafeInvalidate();
            }

            ThreadPool.QueueUserWorkItem(_ =>
            {
                const int probeTimeoutMs = 4200;
                List<ServiceProbeResult> results = null;
                List<ServiceProbeResult> shortsResults = null;
                int discordVoiceUdpMs = -1;
                bool childOwnsProbeFlag = false;
                try
                {
                    if (initialDelayMs > 0)
                    {
                        Thread.Sleep(initialDelayMs);
                    }
                    if (_exitingCleanly || (silent && !_bypassActive)) return;

                    if (!_engine.IsRunning)
                    {
                        try { _engine.Start(BypassProxyEngine.DefaultSocksPort, BypassProxyEngine.DefaultHttpPort); }
                        catch (Exception bindEx) { OnEngineLog("[ERR] Ошибка запуска локального прокси 10808/10809: " + bindEx.Message); }
                    }
                    bool directOs = false;

                    ManualResetEventSlim latch = new ManualResetEventSlim(false);
                    int remaining = 3;
                    int latchRefs = 4;
                    childOwnsProbeFlag = true;
                    ThreadPool.QueueUserWorkItem(__ =>
                    {
                        try { results = _engine.ProbeAllServices(probeTimeoutMs, directOs); }
                        catch { }
                        finally
                        {
                            if (Interlocked.Decrement(ref remaining) == 0)
                            {
                                Interlocked.Exchange(ref _probeInFlight, 0);
                                try { latch.Set(); } catch { }
                            }
                            if (Interlocked.Decrement(ref latchRefs) == 0) { try { latch.Dispose(); } catch { } }
                        }
                    });
                    ThreadPool.QueueUserWorkItem(__ =>
                    {
                        try { shortsResults = _engine.ProbeYouTubeShorts(3600, directOs); }
                        catch { }
                        finally
                        {
                            if (Interlocked.Decrement(ref remaining) == 0)
                            {
                                Interlocked.Exchange(ref _probeInFlight, 0);
                                try { latch.Set(); } catch { }
                            }
                            if (Interlocked.Decrement(ref latchRefs) == 0) { try { latch.Dispose(); } catch { } }
                        }
                    });
                    ThreadPool.QueueUserWorkItem(__ =>
                    {
                        try { discordVoiceUdpMs = BypassProxyEngine.ProbeDiscordVoiceUdpRttMs(1500); }
                        catch { }
                        finally
                        {
                            if (Interlocked.Decrement(ref remaining) == 0)
                            {
                                Interlocked.Exchange(ref _probeInFlight, 0);
                                try { latch.Set(); } catch { }
                            }
                            if (Interlocked.Decrement(ref latchRefs) == 0) { try { latch.Dispose(); } catch { } }
                        }
                    });

                    int waitBudgetMs = directOs ? 9500 : Math.Max(probeTimeoutMs + 1500, 7500);
                    bool allCompleted = latch.Wait(waitBudgetMs);
                    if (Interlocked.Decrement(ref latchRefs) == 0) { try { latch.Dispose(); } catch { } }

                    bool anyResults = (results != null && results.Count > 0) ||
                                      (shortsResults != null && shortsResults.Count > 0) ||
                                      discordVoiceUdpMs > 0;
                    if (!allCompleted && !anyResults)
                    {
                        OnEngineLog("Таймаут проверки связи: ни один узел не успел ответить.");
                    }

                    try { IspStrategyCore.SaveCacheQuietly(); } catch { }
                }
                catch { }
                finally
                {
                    if (!childOwnsProbeFlag)
                    {
                        Interlocked.Exchange(ref _probeInFlight, 0);
                    }
                }

                ApplyProbeResultsToHealthDots(results, shortsResults, silent, discordVoiceUdpMs);
            });
        }

        private void ApplyProbeResultsToHealthDots(
            List<ServiceProbeResult> results,
            List<ServiceProbeResult> shortsResults,
            bool silent,
            int discordVoiceUdpMs)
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
                    ResetHealthTiles();
                    SyncGamesTelemetryTile();
                    SafeInvalidate();
                    return;
                }

                if ((results == null || results.Count == 0) && (shortsResults == null || shortsResults.Count == 0))
                {
                    if (!silent)
                    {
                        _statusMessage = "Не удалось выполнить проверку связи";
                        _statusColor = NetPulse7Theme.Amber;
                    }
                    SafeInvalidate();
                    return;
                }

                bool ytOk = false;
                int ytMs = 0;
                bool hasSoundCloud = false;
                bool scOk = false;
                int scMs = 0;
                bool discOk = false;
                bool discGwOk = false;
                int discMs = 0;
                int discGwMs = 0;
                int discVoiceProbeMs = 0;
                bool tgOk = false;
                int tgMs = 0;
                int totalOk = 0;
                int totalCount = results != null ? results.Count : 0;

                if (results != null)
                {
                    for (int i = 0; i < results.Count; i++)
                    {
                        ServiceProbeResult r = results[i];
                        if (r == null) continue;
                        if (r.Success) totalOk++;

                        if (string.Equals(r.ServiceName, "YouTube", StringComparison.OrdinalIgnoreCase))
                        {
                            ytOk = r.Success;
                            ytMs = r.LatencyMs;
                        }
                        else if (string.Equals(r.ServiceName, "SoundCloud", StringComparison.OrdinalIgnoreCase))
                        {
                            hasSoundCloud = true;
                            scOk = r.Success;
                            scMs = r.LatencyMs;
                        }
                        else if (string.Equals(r.ServiceName, "Discord", StringComparison.OrdinalIgnoreCase))
                        {
                            discOk = r.Success;
                            discMs = r.LatencyMs;
                        }
                        else if (string.Equals(r.ServiceName, "Discord GW", StringComparison.OrdinalIgnoreCase))
                        {
                            discGwOk = r.Success;
                            discGwMs = r.LatencyMs;
                        }
                        else if (string.Equals(r.ServiceName, "Discord Voice", StringComparison.OrdinalIgnoreCase))
                        {
                            if (r.Success && r.LatencyMs > 0) discVoiceProbeMs = r.LatencyMs;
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
                    for (int i = 0; i < shortsResults.Count; i++)
                    {
                        ServiceProbeResult sr = shortsResults[i];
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

                // 1. YouTube
                _tileYouTube.Health = ytOk ? TelemetryTileHealth.Healthy : TelemetryTileHealth.Down;
                _tileYouTube.LatencyMs = ytOk ? ytMs : 0;
                _tileYouTube.StatusText = ytOk ? (ytMs > 0 ? (ytMs + " мс") : "OK") : "Сбой";
                if (ytOk && ytMs > 0) _tileYouTube.PushLatencySample(ytMs);

                // 2. Shorts
                if (shortsTotalCount > 0)
                {
                    if (shortsOkCount == shortsTotalCount)
                    {
                        int avgShortsMs = shortsMsCount > 0 ? (shortsMsSum / shortsMsCount) : 0;
                        _tileShorts.Health = TelemetryTileHealth.Healthy;
                        _tileShorts.LatencyMs = avgShortsMs;
                        _tileShorts.StatusText = avgShortsMs > 0 ? (avgShortsMs + " мс") : "OK";
                        if (avgShortsMs > 0) _tileShorts.PushLatencySample(avgShortsMs);
                    }
                    else if (shortsOkCount > 0)
                    {
                        _tileShorts.Health = TelemetryTileHealth.Degraded;
                        _tileShorts.LatencyMs = 0;
                        _tileShorts.StatusText = shortsOkCount + "/" + shortsTotalCount;
                    }
                    else
                    {
                        _tileShorts.Health = TelemetryTileHealth.Down;
                        _tileShorts.LatencyMs = 0;
                        _tileShorts.StatusText = "Сбой";
                    }
                }
                else
                {
                    _tileShorts.Health = ytOk ? TelemetryTileHealth.Healthy : TelemetryTileHealth.Unknown;
                    _tileShorts.LatencyMs = ytOk ? ytMs : 0;
                    _tileShorts.StatusText = ytOk ? "Готов" : "Ожидание";
                }

                // 3. SoundCloud (first-class row; gracefully stays "Ожидание" if probe list lacks it)
                if (hasSoundCloud)
                {
                    _tileSoundCloud.Health = scOk ? TelemetryTileHealth.Healthy : TelemetryTileHealth.Down;
                    _tileSoundCloud.LatencyMs = scOk ? scMs : 0;
                    _tileSoundCloud.StatusText = scOk ? (scMs > 0 ? (scMs + " мс") : "OK") : "Сбой";
                    if (scOk && scMs > 0) _tileSoundCloud.PushLatencySample(scMs);
                }
                else
                {
                    _tileSoundCloud.Health = TelemetryTileHealth.Unknown;
                    _tileSoundCloud.LatencyMs = 0;
                    _tileSoundCloud.StatusText = "Ожидание";
                }

                // 4. Discord Voice — prefer real EU Discord Voice UDP 74B RTT (~70ms Emerald) while keeping Gateway health check
                int realVoiceUdpMs = discordVoiceUdpMs > 0 ? discordVoiceUdpMs : discVoiceProbeMs;
                int bestDiscMs = realVoiceUdpMs > 0 ? realVoiceUdpMs : (discGwMs > 0 ? discGwMs : discMs);
                if (discOk && discGwOk)
                {
                    _tileDiscord.Health = TelemetryTileHealth.Healthy;
                    _tileDiscord.LatencyMs = bestDiscMs;
                    _tileDiscord.StatusText = bestDiscMs > 0 ? (bestDiscMs + " мс") : "OK";
                    _tileDiscord.SubText = realVoiceUdpMs > 0 ? "EU UDP · Шлюз OK" : "Шлюз и голос UDP";
                    if (bestDiscMs > 0) _tileDiscord.PushLatencySample(bestDiscMs);
                }
                else if (discOk || discGwOk)
                {
                    _tileDiscord.Health = TelemetryTileHealth.Degraded;
                    _tileDiscord.LatencyMs = bestDiscMs;
                    _tileDiscord.StatusText = bestDiscMs > 0 ? (bestDiscMs + " мс") : "Частично";
                    _tileDiscord.SubText = !discGwOk ? "Шлюз недоступен" : "Шлюз и голос UDP";
                    if (bestDiscMs > 0) _tileDiscord.PushLatencySample(bestDiscMs);
                }
                else if (realVoiceUdpMs > 0)
                {
                    _tileDiscord.Health = TelemetryTileHealth.Degraded;
                    _tileDiscord.LatencyMs = realVoiceUdpMs;
                    _tileDiscord.StatusText = "Шлюз сбой";
                    _tileDiscord.SubText = "UDP " + realVoiceUdpMs + " мс · Шлюз сбой";
                }
                else
                {
                    _tileDiscord.Health = TelemetryTileHealth.Down;
                    _tileDiscord.LatencyMs = 0;
                    _tileDiscord.StatusText = "Сбой";
                    _tileDiscord.SubText = "Шлюз и голос UDP";
                }

                // 5. Telegram MTProto / WSS
                bool tgLive = tgOk || IsTelegramActivityRecent() || TelegramWssFront.PoolReadyCount > 0;
                _tileTelegram.Health = tgLive ? TelemetryTileHealth.Healthy : TelemetryTileHealth.Down;
                _tileTelegram.LatencyMs = tgOk ? tgMs : 0;
                _tileTelegram.StatusText = tgOk ? (tgMs > 0 ? (tgMs + " мс") : "OK") : (tgLive ? "WSS OK" : "Сбой");
                if (tgOk && tgMs > 0) _tileTelegram.PushLatencySample(tgMs);

                // 6. Games / Anti-Cheat row
                SyncGamesTelemetryTile();

                if (!silent)
                {
                    int trackedCount = hasSoundCloud ? 5 : 4;
                    int servicesOk = (ytOk ? 1 : 0) +
                        (_tileShorts.Health == TelemetryTileHealth.Healthy ? 1 : 0) +
                        (hasSoundCloud && scOk ? 1 : 0) +
                        (_tileDiscord.Health == TelemetryTileHealth.Healthy ? 1 : 0) +
                        (_tileTelegram.Health == TelemetryTileHealth.Healthy ? 1 : 0);
                    _statusMessage = string.Format(
                        "Связь: {0}/{1} сервисов ({2}/{3} узлов) · {4}",
                        servicesOk,
                        trackedCount,
                        totalOk,
                        totalCount,
                        _vpnSyncActive ? GetVpnSyncDisplayText() : (IsWintunRunning() ? "Wintun" : "Прокси"));
                    _statusColor = _vpnSyncActive
                        ? NetPulse7Theme.Cyan
                        : ((servicesOk == trackedCount) ? NetPulse7Theme.Emerald : NetPulse7Theme.Amber);
                }

                RefreshTelemetrySummary();
                SafeInvalidate();
            });
        }

        private void OnAcceleratorToggled(object sender, EventArgs e)
        {
            if (_suppressToggleEvents) return;
            bool enable = _acceleratorToggle != null && _acceleratorToggle.Checked;
            _acceleratorEnabled = enable;

            ThreadPool.QueueUserWorkItem(_ =>
            {
                lock (_lifecycleLock)
                {
                    if (_exitingCleanly) return;
                    bool desired = _acceleratorEnabled;
                    if (desired)
                    {
                        string summary = NetworkAccelerator.Apply(true);
                        OnEngineLog("Ускоритель сети активен: " + summary);
                    }
                    else
                    {
                        NetworkAccelerator.RestoreSystemTweaks();
                        OnEngineLog("Ускоритель игр отключён, системные настройки восстановлены.");
                    }
                }
                SafeBeginInvoke(() =>
                {
                    if (_exitingCleanly || IsDisposed || Disposing) return;
                    if (_bypassActive && !_vpnSyncActive &&
                        Volatile.Read(ref _transitionInFlight) == 0 &&
                        Volatile.Read(ref _refreshInFlight) == 0)
                    {
                        _statusMessage = BuildActiveStatusMessage();
                        _statusColor = IsFullParityEngineActive() ? NetPulse7Theme.Emerald : NetPulse7Theme.Amber;
                    }
                    RefreshTelemetrySummary();
                    SafeInvalidate();
                });
            });
        }

        private void OnAutostartToggled(object sender, EventArgs e)
        {
            if (_suppressToggleEvents) return;
            SetAutostartAsync(_autostartToggle != null && _autostartToggle.Checked);
        }

        private void OnMinimizeToTrayToggled(object sender, EventArgs e)
        {
            if (_suppressToggleEvents) return;
            _minimizeToTrayOnClose = _minimizeToTrayToggle != null && _minimizeToTrayToggle.Checked;
            _statusMessage = _minimizeToTrayOnClose
                ? "Кнопка × сворачивает в трей (выход — через меню трея)"
                : "Кнопка × закрывает " + NetPulseBuild.ProductName + " и восстанавливает сеть";
            _statusColor = NetPulse7Theme.TextSecondary;
            SafeInvalidate();
        }

        private void SetAutostartAsync(bool enable)
        {
            if (Interlocked.CompareExchange(ref _autostartUpdateInFlight, 1, 0) != 0)
                return;

            if (_autostartToggle != null && !_autostartToggle.IsDisposed)
                _autostartToggle.Enabled = false;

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

                    if (_autostartToggle != null && !_autostartToggle.IsDisposed)
                        _autostartToggle.Enabled = true;

                    bool finalState = ok ? enable : !enable;
                    if (_trayAutostartItem != null) _trayAutostartItem.Checked = finalState;
                    if (_autostartToggle != null && !_autostartToggle.IsDisposed)
                    {
                        _suppressToggleEvents = true;
                        try { _autostartToggle.Checked = finalState; }
                        finally { _suppressToggleEvents = false; }
                    }

                    if (!string.IsNullOrEmpty(detail))
                    {
                        _statusMessage = detail;
                        _statusColor = ok ? NetPulse7Theme.Emerald : NetPulse7Theme.Amber;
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

        private void OnCopyDiagnosticsClicked(object sender, EventArgs e)
        {
            try
            {
                EngineHealthSnapshot snap = null;
                try { snap = _engine.GetHealthSnapshot(); } catch { }

                StringBuilder sb = new StringBuilder(1024);
                sb.AppendLine("=== " + NetPulseBuild.DisplayName + " (v" + NetPulseBuild.Version + ") ===");
                sb.AppendLine("Admin: " + WinDivertNative.IsAdministrator() + " | Active: " + _bypassActive +
                    " | Engine: Unified Wintun (24/7) | Wintun: " + IsWintunRunning() +
                    " | VPN Sync: " + (_vpnSyncActive ? _vpnSyncName : "no"));
                sb.AppendLine("Services: YouTube=" + _tileYouTube.StatusText +
                    ", Shorts=" + _tileShorts.StatusText +
                    ", SoundCloud=" + _tileSoundCloud.StatusText +
                    ", DiscordVoice=" + _tileDiscord.StatusText +
                    ", Telegram=" + _tileTelegram.StatusText +
                    ", Games=" + _tileGames.StatusText);
                if (snap != null)
                {
                    sb.AppendLine("DoH: " + (snap.DohProvider ?? "Auto") +
                        " | RAM: " + snap.WorkingSetMb + " MB | Uptime: " + snap.UptimeSeconds + "s | TG Pool: " + snap.TgPoolReadyCount);
                    if (!string.IsNullOrEmpty(snap.ActiveStrategySummary))
                    {
                        sb.AppendLine("Strategy: " + snap.ActiveStrategySummary);
                    }
                }
                if (_wintun != null)
                {
                    WarpHealthSnapshot warpSnap = _wintun.GetWarpHealthSnapshot();
                    sb.AppendLine("WARP Reserve: " + (warpSnap.StatusSummary ?? "Ожидание") +
                        " | Carriers=" + warpSnap.ActiveCarrierCount +
                        " | Flows=" + warpSnap.ActiveFlows +
                        " | Failures=" + warpSnap.ConsecutiveFailures +
                        " | CooldownMs=" + warpSnap.LastFailCooldownRemainingMs);
                }
                if (_logListBox != null && !_logListBox.IsDisposed && _logListBox.Items.Count > 0)
                {
                    sb.AppendLine("--- Recent Logs ---");
                    int start = Math.Max(0, _logListBox.Items.Count - 25);
                    for (int i = start; i < _logListBox.Items.Count; i++)
                    {
                        object item = _logListBox.Items[i];
                        if (item != null) sb.AppendLine(item.ToString());
                    }
                }

                Clipboard.SetText(sb.ToString());
                _statusMessage = "Отчёт " + NetPulseBuild.DisplayName + " скопирован в буфер обмена";
                _statusColor = NetPulse7Theme.Emerald;
                SafeInvalidate();
            }
            catch
            {
                _statusMessage = "Не удалось скопировать отчёт в буфер обмена";
                _statusColor = NetPulse7Theme.Amber;
                SafeInvalidate();
            }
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
                _statusMessage = "Telegram Desktop: открыта ссылка SOCKS5 (порт " + _engine.SocksPort + ")";
                _statusColor = NetPulse7Theme.Emerald;
                SafeInvalidate();
            }
            catch
            {
                try { Clipboard.SetText("tg://socks?server=127.0.0.1&port=" + _engine.SocksPort); } catch { }
                _statusMessage = "Ссылка SOCKS5 для Telegram скопирована в буфер обмена";
                _statusColor = NetPulse7Theme.TextSecondary;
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
            _statusColor = NetPulse7Theme.Amber;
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
                        ? "Права администратора не выданы — работа через прокси"
                        : ("Ошибка UAC: " + err);
                    _statusColor = NetPulse7Theme.Amber;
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

        // Legacy static helper retained for SelfTest compatibility; runs unified WHQL Wintun 24/7 without WinDivert<->Wintun mode switches.
        internal static int ComputeEacResumeBackoffMs(int retryCount)
        {
            if (retryCount <= 1) return 10000;
            if (retryCount == 2) return 20000;
            if (retryCount == 3) return 30000;
            return 60000;
        }

        private void OnEngineLog(string entry)
        {
            if (string.IsNullOrEmpty(entry) || _exitingCleanly || IsDisposed) return;

            string formatted = (entry.Length > 2 && entry[0] == '[')
                ? entry
                : ("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + entry);

            while (Volatile.Read(ref _pendingUiLogCount) >= MaxQueuedLogs)
            {
                string dropped;
                if (_pendingUiLogs.TryDequeue(out dropped))
                    Interlocked.Decrement(ref _pendingUiLogCount);
                else
                    break;
            }
            _pendingUiLogs.Enqueue(formatted);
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
                System.Threading.Timer timer = Volatile.Read(ref _logFlushTimer);
                if (timer == null)
                {
                    System.Threading.Timer created = new System.Threading.Timer(_ => FlushUiLogBatch(), null, 180, Timeout.Infinite);
                    System.Threading.Timer existing = Interlocked.CompareExchange(ref _logFlushTimer, created, null);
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

            List<string> batch = new List<string>(64);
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
            if (WinDivertNative.IsAdministrator() && _headerRefreshBounds.Contains(pt)) return 7;
            if (_telegramBtnBounds.Contains(pt)) return 5;
            if (_probeBtnBounds.Contains(pt)) return 6;
            return 0;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            int hit = HitTestInteractive(e.Location);
            int row = (hit == 2)
                ? NetPulse7Renderer.HitTestServiceTableRow(_healthCardBounds, e.Location, _serviceTableRows.Length, _uiRes)
                : -1;

            if (_toolTip != null)
            {
                if (_statusBounds.Contains(e.Location))
                {
                    string tip = _statusMessage ?? "";
                    if (!string.Equals(_lastStatusTooltipShown, tip, StringComparison.Ordinal))
                    {
                        _lastStatusTooltipShown = tip;
                        _toolTip.SetToolTip(this, tip);
                    }
                }
                else if (!string.IsNullOrEmpty(_lastStatusTooltipShown))
                {
                    _lastStatusTooltipShown = "";
                    _toolTip.SetToolTip(this, "");
                }
            }

            if (hit != _hoverTarget || row != _hoverTableRow)
            {
                _hoverTarget = hit;
                _hoverTableRow = row;
                if (hit != 1) _powerPressed = false;
                Cursor = (hit != 0) ? Cursors.Hand : Cursors.Default;
                SafeInvalidate();
            }
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            if (_hoverTarget != 0 || _hoverTableRow != -1 || _powerPressed)
            {
                _hoverTarget = 0;
                _hoverTableRow = -1;
                _powerPressed = false;
                Cursor = Cursors.Default;
                SafeInvalidate();
            }
            if (_toolTip != null && !string.IsNullOrEmpty(_lastStatusTooltipShown))
            {
                _lastStatusTooltipShown = "";
                _toolTip.SetToolTip(this, "");
            }
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Button == MouseButtons.Left && HitTestInteractive(e.Location) == 1)
            {
                _powerPressed = true;
                SafeInvalidate(_powerBounds);
            }
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            if (_powerPressed)
            {
                _powerPressed = false;
                SafeInvalidate(_powerBounds);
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
            else if (hit == 2 || hit == 6)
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
            else if (hit == 7)
            {
                RefreshNetworkStateAsync();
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
            if ((e.KeyCode == Keys.Space || e.KeyCode == Keys.Enter) &&
                !(ActiveControl is Button) &&
                !(ActiveControl is CheckBox) &&
                !(ActiveControl is NetPulseToggleSwitch) &&
                !(ActiveControl is NetPulsePillButton))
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
                UpdateDwmBorderAccentSafe();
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

            _uiRes.EnsureReady(_dpiScale);
            if (!_uiRes.IsReady) return;
            if (_powerBounds.Width <= 1 || _powerBounds.Height <= 1)
            {
                ComputeLayoutRectangles();
            }

            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

            PowerHeroRenderModel heroModel = BuildHeroRenderModel();
            NetPulse7Renderer.DrawObsidianCanvas(g, clientRect, heroModel.State, _uiRes);

            bool isAdmin = WinDivertNative.IsAdministrator();
            bool headerRefreshVisible = isAdmin &&
                Volatile.Read(ref _transitionInFlight) == 0 &&
                Volatile.Read(ref _refreshInFlight) == 0;

            NetPulse7Renderer.DrawHeader(
                g,
                clientRect.Width,
                NetPulseBuild.ProductName,
                NetPulseBuild.ShortVersion,
                heroModel.State,
                isAdmin,
                _hoverTarget == 4,
                _elevateBounds,
                headerRefreshVisible,
                _hoverTarget == 7,
                _headerRefreshBounds,
                BuildHeaderStatusPillText(heroModel.State),
                _uiRes);

            NetPulse7Renderer.DrawHeroPowerCard(g, _powerBounds, heroModel, _uiRes);

            NetPulse7Renderer.DrawServiceHealthTable(
                g,
                _healthCardBounds,
                _serviceTableRows,
                _hoverTableRow,
                _hoverTarget == 2,
                _uiRes);

            NetPulse7Renderer.DrawTelegramCtaButton(
                g,
                _telegramBtnBounds,
                _hoverTarget == 5,
                "SOCKS5",
                _uiRes);

            NetPulse7Renderer.DrawProbeActionButton(
                g,
                _probeBtnBounds,
                _hoverTarget == 6,
                Volatile.Read(ref _probeInFlight) != 0,
                _uiRes);

            NetPulse7Renderer.DrawStatusLineAndDrawerToggle(
                g,
                _statusBounds,
                _statusMessage,
                _statusColor,
                _drawerToggleBounds,
                _advancedExpanded,
                _hoverTarget == 3,
                _uiRes);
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
            _hoverTableRow = -1;
            _powerPressed = false;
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
            // CRITICAL (Win11 22H2-25H2): Never trim/evict working set on hide; re-assert EcoQoS/Timer-Resolution/MemoryPriority lock.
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
                UpdateDwmBorderAccentSafe();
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

        internal ContextMenuStrip TrayMenuForTest { get { return _trayMenu; } }
        internal Rectangle TelegramButtonBoundsForTest { get { return _telegramBtnBounds; } }
        public Rectangle DrawerToggleBoundsForTest { get { return _drawerToggleBounds; } }
        public Rectangle StatusBoundsForTest { get { return _statusBounds; } }
        public Rectangle HealthCardBoundsForTest { get { return _healthCardBounds; } }
        public string GamesSubtitleForTest { get { return _tileGames != null ? (_tileGames.SubText ?? "") : ""; } }
        public string GamesStatusTextForTest { get { return _tileGames != null ? (_tileGames.StatusText ?? "") : ""; } }
        public string StatusMessageForTest { get { return _statusMessage ?? ""; } }
        public float DpiScaleForTest { get { return _dpiScale; } }
        internal void InvokePaintForTest(Graphics g, Rectangle clip) { OnPaint(new PaintEventArgs(g, clip)); }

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
            bool lockTaken = false;
            try
            {
                Monitor.TryEnter(_lifecycleLock, 10000, ref lockTaken);
                for (int w = 0; w < 100 && Volatile.Read(ref _transitionInFlight) != 0; w++)
                {
                    Thread.Sleep(50);
                }
                NetworkAccelerator.SetVpnPollActive(false);
                try { IspStrategyCore.SaveCacheQuietly(); } catch { }
                if (_winDivert != null && _winDivert.IsRunning) { try { _winDivert.Stop(flushWindowsDnsCache: false); } catch { } }
                if (_wintun != null) { try { _wintun.Stop(); } catch { } }
                try { if (SystemProxyManager.IsSystemProxyEnabledByUs) SystemProxyManager.DisableSystemProxy(); } catch { }
                if (_engine != null) { try { _engine.Stop(); } catch { } }
                try { NetworkAccelerator.RestoreSystemTweaks(); } catch { }
            }
            finally
            {
                if (lockTaken)
                {
                    try { Monitor.Exit(_lifecycleLock); } catch { }
                }
            }
        }

        private void CleanupUiResources()
        {
            try { NetworkAccelerator.CancelPendingTrayReasserts(); } catch { }
            try { SystemPowerCoordinator.UnregisterResumeHandler(OnPowerResumeUi); } catch { }
            NetworkAccelerator.OnVpnSymbiosisChanged -= OnVpnSymbiosisChangedHandler;
            WinDivertEngine.OnIspGameThrottlingDetected -= OnIspGameThrottlingDetectedHandler;
            if (_engine != null) _engine.OnLogEvent -= OnEngineLog;
            if (_wintun != null) _wintun.OnLogEvent -= OnEngineLog;

            if (_uiRefreshTimer != null)
            {
                try { _uiRefreshTimer.Stop(); } catch { }
                try { _uiRefreshTimer.Dispose(); } catch { }
                _uiRefreshTimer = null;
            }

            if (_pulseTimer != null)
            {
                try { _pulseTimer.Stop(); } catch { }
                try { _pulseTimer.Dispose(); } catch { }
                _pulseTimer = null;
            }

            System.Threading.Timer watchdogTimer = Interlocked.Exchange(ref _wintunWatchdogTimer, null);
            if (watchdogTimer != null) { try { watchdogTimer.Dispose(); } catch { } }

            System.Threading.Timer logTimer = Interlocked.Exchange(ref _logFlushTimer, null);
            if (logTimer != null) { try { logTimer.Dispose(); } catch { } }

            if (_toolTip != null)
            {
                try { _toolTip.Dispose(); } catch { }
                _toolTip = null;
            }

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
            if (_trayRenderer != null)
            {
                try { _trayRenderer.Dispose(); } catch { }
                _trayRenderer = null;
            }

            try { Icon = null; } catch { }
            if (_iconActive != null) { try { _iconActive.Dispose(); } catch { } _iconActive = null; }
            if (_iconGameWintun != null) { try { _iconGameWintun.Dispose(); } catch { } _iconGameWintun = null; }
            if (_iconVpnSync != null) { try { _iconVpnSync.Dispose(); } catch { } _iconVpnSync = null; }
            if (_iconIdle != null) { try { _iconIdle.Dispose(); } catch { } _iconIdle = null; }

            _uiRes.Dispose();
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!_exitingCleanly && _minimizeToTrayOnClose && e != null && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                HideToTray();
                return;
            }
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

        /// <summary>
        /// NetPulse V2 flat matte tray renderer wrapper (inherits NetPulse7TrayRenderer).
        /// </summary>
        private sealed class CyberGlassTrayRenderer : NetPulse7TrayRenderer
        {
            public CyberGlassTrayRenderer(
                Func<bool> isActiveProvider,
                Func<bool> isVpnSyncProvider,
                float dpiScale,
                Func<bool> isGameWintunProvider)
                : base(isActiveProvider, isVpnSyncProvider, dpiScale, isGameWintunProvider)
            {
            }
        }
    }
}
