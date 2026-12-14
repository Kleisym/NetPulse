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
    /// NetPulse 7.0 — Flagship Obsidian-Glass Adaptive Bypass &amp; Zero-Delay Game Accelerator UI.
    /// Zero mode selectors, Win10/11 dark obsidian DWM chrome, animated tactile Power Orb hero card,
    /// 5 live telemetry tiles with sparklines/quality bars, 1-click Telegram CTA, custom collapsible
    /// diagnostics drawer, bespoke dark tray menu, &lt;=250ms anti-cheat launch handoff, atomic
    /// Wintun-&gt;WinDivert recovery, live VPN symbiosis, and strict 0% idle background UI CPU.
    /// </summary>
    public sealed class MainForm : Form
    {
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
        private volatile bool _wintunReturnPending;
        private volatile bool _lastAcWatcherSawBlocking;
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
        private int _eacCheckInFlight;
        private int _fastAcLaunchCheckInFlight;
        private int _eacResumeRetryCount;
        private int _nextEacResumeTick;
        private bool _suppressToggleEvents;
        private string _lastTelemetryTip = "";
        private string _statusMessage = "Готов к запуску · NetPulse 7.0 · 0 мс в играх и мгновенный отклик";
        private Color _statusColor = NetPulse7Theme.TextSecondary;
        private Color _lastDwmBorderAccent = Color.Empty;

        internal const int FastAntiCheatPollIntervalMs = 250;

        // 5 Live Flagship Telemetry Models (YouTube, Shorts, Discord Voice, Telegram, Games/Anti-Cheat)
        private readonly TelemetryTileData _tileYouTube = new TelemetryTileData(TelemetryTileKind.YouTube, "YouTube", "Видео и 4K CDN");
        private readonly TelemetryTileData _tileShorts = new TelemetryTileData(TelemetryTileKind.Shorts, "Shorts", "Мгновенный старт");
        private readonly TelemetryTileData _tileDiscord = new TelemetryTileData(TelemetryTileKind.DiscordVoice, "Discord Voice", "Голос и шлюз");
        private readonly TelemetryTileData _tileTelegram = new TelemetryTileData(TelemetryTileKind.Telegram, "Telegram", "Горячий WSS-пул");
        private readonly TelemetryTileData _tileGames = new TelemetryTileData(TelemetryTileKind.GamesAntiCheat, "Игры / Античиты", "EAC · BattlEye · Vanguard · Steam");

        // Timers & bounded async UI log queue (UI timers strictly paused while minimized to tray -> 0% idle CPU)
        private System.Windows.Forms.Timer _uiRefreshTimer;
        private System.Windows.Forms.Timer _pulseTimer;
        private System.Windows.Forms.Timer _eacWatcherTimer;
        private System.Threading.Timer _fastAcLaunchTimer;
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
        private Rectangle _healthCardBounds;
        private Rectangle _telegramBtnBounds;
        private Rectangle _statusBounds;
        private Rectangle _drawerToggleBounds;
        private int _hoverTarget; // 0=none, 1=power, 2=telemetry, 3=drawer, 4=elevate, 5=telegram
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

        // Tray icon & dark flagship context menu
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

            _pulseTimer = new System.Windows.Forms.Timer { Interval = 140 };
            _pulseTimer.Tick += OnPulseAnimationTick;

            _engine.OnLogEvent += OnEngineLog;
            _winDivert.OnLogEvent += OnEngineLog;
            _winDivert.OnAntiCheatHandoffRequired += OnRuntimeAntiCheatHandoffRequested;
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
            return (_winDivert != null && _winDivert.IsRunning) || IsWintunRunning();
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            ApplyObsidianChromeSafe();
        }

        private Color ResolveDwmBorderAccent()
        {
            if (Volatile.Read(ref _transitionInFlight) != 0 || Volatile.Read(ref _refreshInFlight) != 0)
                return NetPulse7Theme.Cyan;
            if (!_bypassActive)
                return NetPulse7Theme.CardBorder;
            if (_vpnSyncActive)
                return NetPulse7Theme.Cyan;
            if (IsWintunRunning())
                return NetPulse7Theme.Indigo;
            if (_winDivert != null && _winDivert.IsRunning)
                return NetPulse7Theme.Emerald;
            return NetPulse7Theme.Amber;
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
            int margin = S(22);
            int width = ClientSize.Width > S(300) ? ClientSize.Width : S(NetPulse7Theme.WindowLogicalWidth);
            int contentW = Math.Max(S(280), width - margin * 2);

            _elevateBounds = new Rectangle(width - margin - S(104) - S(6) - S(58), S(17), S(58), S(24));
            _powerBounds = new Rectangle(margin, S(68), contentW, S(124));
            _healthCardBounds = new Rectangle(margin, S(204), contentW, S(188));
            _telegramBtnBounds = new Rectangle(margin, S(404), contentW, S(40));
            _statusBounds = new Rectangle(margin, S(450), contentW, S(20));
            _drawerToggleBounds = new Rectangle(margin, S(474), contentW, S(36));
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
            int margin = S(22);
            int contentW = Math.Max(S(280), ClientSize.Width - margin * 2);

            _advancedPanel = new NetPulseDrawerPanel
            {
                Location = new Point(margin, S(522)),
                Size = new Size(contentW, S(278)),
                Visible = false
            };

            int rowH = S(38);
            int rowGap = S(6);

            _autostartToggle = new NetPulseToggleSwitch
            {
                Text = "Автозапуск с Windows",
                Subtitle = "Тихий запуск в системном трее при входе",
                DpiScale = _dpiScale,
                Location = new Point(0, S(2)),
                Size = new Size(contentW, rowH),
                Checked = false
            };
            _autostartToggle.CheckedChanged += OnAutostartToggled;
            _advancedPanel.Controls.Add(_autostartToggle);

            _acceleratorToggle = new NetPulseToggleSwitch
            {
                Text = "Ускоритель сети и игр (0 мс)",
                Subtitle = "Низкий пинг, приоритет сети и защита от троттлинга",
                DpiScale = _dpiScale,
                Location = new Point(0, S(2) + rowH + rowGap),
                Size = new Size(contentW, rowH),
                Checked = true
            };
            _acceleratorToggle.CheckedChanged += OnAcceleratorToggled;
            _advancedPanel.Controls.Add(_acceleratorToggle);

            _minimizeToTrayToggle = new NetPulseToggleSwitch
            {
                Text = "Сворачивать в трей при закрытии окна",
                Subtitle = "Кнопка × скрывает окно в трей без отключения защиты",
                DpiScale = _dpiScale,
                Location = new Point(0, S(2) + (rowH + rowGap) * 2),
                Size = new Size(contentW, rowH),
                Checked = false
            };
            _minimizeToTrayToggle.CheckedChanged += OnMinimizeToTrayToggled;
            _advancedPanel.Controls.Add(_minimizeToTrayToggle);

            int btnY = S(2) + (rowH + rowGap) * 3 + S(4);
            int btnGap = S(8);
            int btnW = (contentW - btnGap * 2) / 3;
            int btnH = S(32);

            _probeServicesBtn = new NetPulsePillButton
            {
                Text = "Проверить связь",
                DpiScale = _dpiScale,
                AccentColor = NetPulse7Theme.Emerald,
                Glyph = PillGlyphKind.Probe,
                Location = new Point(0, btnY),
                Size = new Size(btnW, btnH)
            };
            _probeServicesBtn.Click += OnProbeServicesClicked;
            _advancedPanel.Controls.Add(_probeServicesBtn);

            _refreshNetworkBtn = new NetPulsePillButton
            {
                Text = "Сбросить кэш",
                DpiScale = _dpiScale,
                AccentColor = NetPulse7Theme.Cyan,
                Glyph = PillGlyphKind.Refresh,
                Location = new Point(btnW + btnGap, btnY),
                Size = new Size(btnW, btnH)
            };
            _refreshNetworkBtn.Click += OnRefreshNetworkClicked;
            _advancedPanel.Controls.Add(_refreshNetworkBtn);

            _copyDiagBtn = new NetPulsePillButton
            {
                Text = "Диагностика",
                DpiScale = _dpiScale,
                AccentColor = NetPulse7Theme.Indigo,
                Glyph = PillGlyphKind.Copy,
                Location = new Point((btnW + btnGap) * 2, btnY),
                Size = new Size(contentW - (btnW + btnGap) * 2, btnH)
            };
            _copyDiagBtn.Click += OnCopyDiagnosticsClicked;
            _advancedPanel.Controls.Add(_copyDiagBtn);

            int telY = btnY + btnH + S(7);
            _telemetryLabel = new Label
            {
                Location = new Point(S(2), telY),
                Size = new Size(contentW - S(4), S(16)),
                BackColor = Color.Transparent,
                ForeColor = NetPulse7Theme.TextMuted,
                Font = _uiRes.TileSubFont,
                Text = "NetPulse 7.0 · DoH: " + (DohResolver.LastActiveProvider ?? "Авто") + " · 0 МБ · 0с"
            };
            _advancedPanel.Controls.Add(_telemetryLabel);

            int logY = telY + S(19);
            int logH = Math.Max(S(64), _advancedPanel.Height - logY - S(4));
            _logListBox = new NetPulseMiniLogBox
            {
                Location = new Point(0, logY),
                Size = new Size(contentW, logH),
                Font = _uiRes.MonoFont,
                ItemHeight = Math.Max(15, S(16))
            };
            _advancedPanel.Controls.Add(_logListBox);

            Controls.Add(_advancedPanel);

            _toolTip = new ToolTip { AutoPopDelay = 10000, InitialDelay = 450, ReshowDelay = 200 };
            _toolTip.SetToolTip(_autostartToggle,
                "Запускает NetPulse автоматически в системном трее при входе в Windows.");
            _toolTip.SetToolTip(_acceleratorToggle,
                "Ускоряет отклик сети и снижает задержки в играх, звонках и видео (все изменения обратимы).");
            _toolTip.SetToolTip(_minimizeToTrayToggle,
                "Если включено, нажатие крестика окна сворачивает NetPulse в трей. Для полного выхода используйте меню в трее.");
            _toolTip.SetToolTip(_refreshNetworkBtn,
                "Очищает кэш маршрутов и DNS, переподключает Telegram и обновляет сеть без перезапуска NetPulse.");
            _toolTip.SetToolTip(_copyDiagBtn,
                "Копирует краткую сводку состояния NetPulse 7.0 и последние строки журнала в буфер обмена.");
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
                BackColor = Color.FromArgb(12, 19, 34),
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

            _trayShowItem = new ToolStripMenuItem("Открыть NetPulse", null, (s, e) => ShowMainWindow())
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

        private void SyncGamesTelemetryTile()
        {
            if (!_bypassActive)
            {
                _tileGames.Reset("Прямой канал готов", "EAC · BattlEye · Vanguard · Steam");
                return;
            }
            if (_vpnSyncActive)
            {
                _tileGames.Health = TelemetryTileHealth.Healthy;
                _tileGames.LatencyMs = 0;
                _tileGames.IsAntiCheatWintun = false;
                _tileGames.StatusText = "VPN-канал · Без конфликтов";
                _tileGames.SubText = GetVpnSyncDisplayText();
                return;
            }
            if (IsWintunRunning())
            {
                _tileGames.Health = TelemetryTileHealth.Healthy;
                _tileGames.LatencyMs = 0;
                _tileGames.IsAntiCheatWintun = true;
                string acName = _activeAntiCheatName;
                if (!string.IsNullOrEmpty(acName))
                {
                    string shortAc = acName.Length > 18 ? acName.Substring(0, 17) + "…" : acName;
                    _tileGames.StatusText = shortAc + " · Wintun";
                    _tileGames.SubText = "Игры напрямую (0 мс) · Античит-режим Wintun";
                }
                else
                {
                    _tileGames.StatusText = "Античит активен · Wintun";
                    _tileGames.SubText = "Игры напрямую (0 мс) · WHQL-драйвер Wintun";
                }
                return;
            }
            if (_winDivert != null && _winDivert.IsRunning)
            {
                _tileGames.Health = TelemetryTileHealth.Healthy;
                _tileGames.LatencyMs = 0;
                _tileGames.IsAntiCheatWintun = false;
                _tileGames.StatusText = "0 мс · Прямой канал";
                _tileGames.SubText = "EAC · BattlEye · Vanguard · Steam · Автопереключение";
                return;
            }

            _tileGames.Health = TelemetryTileHealth.Degraded;
            _tileGames.LatencyMs = 0;
            _tileGames.IsAntiCheatWintun = false;
            _tileGames.StatusText = "Прокси · Браузеры";
            _tileGames.SubText = WinDivertNative.IsAdministrator()
                ? "Нажмите «Сбросить кэш» для восстановления драйвера"
                : "Нажмите «Админ» для полной защиты игр";
        }

        private string BuildActiveStatusMessage()
        {
            if (_vpnSyncActive)
            {
                return GetVpnSyncDisplayText() + " · Конфликты исключены";
            }
            if (_winDivert != null && _winDivert.IsRunning)
            {
                return _acceleratorEnabled
                    ? "Полная защита и ускоритель активны · 0 мс в играх · Античиты и VPN совместимы"
                    : "Полная защита активна · 0 мс в играх · Античиты и VPN совместимы";
            }
            if (IsWintunRunning())
            {
                if (_autoSwitchedDueToAntiCheat && !string.IsNullOrEmpty(_activeAntiCheatName))
                {
                    return "Игровой режим Wintun (" + _activeAntiCheatName + ") · 0 мс в играх · Все сервисы";
                }
                if (WinDivertNative.IsWindowsArm64())
                {
                    return "Полная защита ARM64 активна · Все сайты, игры и мессенджеры";
                }
                return _acceleratorEnabled
                    ? "Игровой режим Wintun и ускоритель активны · Античиты и VPN совместимы"
                    : "Игровой режим Wintun активен · Античиты и VPN совместимы";
            }
            return WinDivertNative.IsAdministrator()
                ? "Резервный прокси активен (нажмите «Сбросить кэш» для драйвера)"
                : "Прокси для браузеров (нажмите «Админ» для полной защиты)";
        }

        private string BuildActiveTrayTooltip()
        {
            if (!_bypassActive) return NetPulseBuild.DisplayName + " — Выключен";
            if (_vpnSyncActive) return NetPulseBuild.DisplayName + " — " + GetVpnSyncDisplayText();
            if (IsWintunRunning()) return NetPulseBuild.DisplayName + " — Игровой режим · Wintun";
            return NetPulseBuild.DisplayName + " — Защита активна";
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
            if (_winDivert != null && _winDivert.IsRunning)
                return PowerHeroVisualState.ActiveKernel;
            return PowerHeroVisualState.ActiveFallbackProxy;
        }

        private string BuildHeaderStatusPillText(PowerHeroVisualState state)
        {
            if (Volatile.Read(ref _refreshInFlight) != 0) return "◌ ОБНОВЛ.";
            if (Volatile.Read(ref _transitionInFlight) != 0) return _bypassActive ? "◌ СТОП" : "◌ ЗАПУСК";
            if (state == PowerHeroVisualState.ActiveVpnSync) return "● VPN SYNC";
            if (state == PowerHeroVisualState.ActiveGameWintun) return "● WINTUN";
            if (state == PowerHeroVisualState.ActiveKernel) return "● АКТИВЕН";
            if (state == PowerHeroVisualState.ActiveFallbackProxy) return "● ПРОКСИ";
            return "○ ВЫКЛЮЧЕН";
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
                model.EnginePillText = "Автопереключение";
                model.MainTitle = "ОБНОВЛЕНИЕ СЕТИ...";
                model.SubLine = "Очистка кэша маршрутов, DNS и пула Telegram...";
                model.MetaLine = "YouTube · Shorts · Discord Voice · Telegram · Игры";
                return model;
            }

            if (transitioning)
            {
                model.EnginePillText = "Автопереключение";
                model.MainTitle = _bypassActive ? "ОТКЛЮЧЕНИЕ..." : "ЗАПУСК ЗАЩИТЫ...";
                model.SubLine = _bypassActive
                    ? "Безопасное восстановление сетевых настроек..."
                    : "Включение полной защиты и ускорителя 0 мс...";
                model.MetaLine = "YouTube · Shorts · Discord Voice · Telegram · Игры";
                return model;
            }

            if (state == PowerHeroVisualState.ActiveVpnSync)
            {
                model.EnginePillText = "VPN-синхронизация";
                model.MainTitle = GetVpnSyncDisplayText();
                model.SubLine = "Трафик идёт через ваш VPN без конфликтов";
                model.MetaLine = _acceleratorEnabled
                    ? "Ускоритель сети активен · Авто-возврат после отключения VPN"
                    : "Авто-возврат полной защиты после отключения VPN";
                return model;
            }

            if (state == PowerHeroVisualState.ActiveGameWintun)
            {
                model.EnginePillText = _autoSwitchedDueToAntiCheat
                    ? "Античит-режим · Wintun"
                    : "Игровой режим · Wintun";
                model.MainTitle = "ИГРОВОЙ РЕЖИМ · WINTUN";
                model.SubLine = !string.IsNullOrEmpty(_activeAntiCheatName)
                    ? ("Совместимость с " + _activeAntiCheatName + " · Игры 0 мс напрямую")
                    : "WHQL-драйвер активен · YouTube, Discord, Telegram и игры";
                model.MetaLine = _acceleratorEnabled
                    ? "Ускоритель сети активен · Авто-возврат после закрытия игры"
                    : "Полная защита активна · Авто-возврат после закрытия игры";
                return model;
            }

            if (state == PowerHeroVisualState.ActiveKernel)
            {
                model.EnginePillText = "Ядро · WinDivert";
                model.MainTitle = "ЗАЩИТА АКТИВНА";
                model.SubLine = "YouTube · Shorts · Discord Voice · Telegram · Игры";
                model.MetaLine = _acceleratorEnabled
                    ? "Ускоритель сети активен · Античиты и VPN совместимы"
                    : "Полная защита активна · Античиты и VPN совместимы";
                return model;
            }

            if (state == PowerHeroVisualState.ActiveFallbackProxy)
            {
                model.EnginePillText = "Резервный прокси";
                model.MainTitle = "РЕЗЕРВНЫЙ ПРОКСИ";
                model.SubLine = "YouTube · Shorts · Discord · Telegram · Браузеры";
                model.MetaLine = WinDivertNative.IsAdministrator()
                    ? "Нажмите «Сбросить кэш» для восстановления полного драйвера"
                    : "Нажмите «Админ» для полной защиты игр и всех программ";
                return model;
            }

            model.EnginePillText = "Автопереключение";
            model.MainTitle = "ЗАЩИТА ВЫКЛЮЧЕНА";
            model.SubLine = "YouTube · Shorts · Discord Voice · Telegram · Игры";
            model.MetaLine = "Нажмите кнопку питания — защита и ускорение включатся сами";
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
                    prevActive && !fullTunnelVpnActive &&
                    WinDivertNative.IsAdministrator() &&
                    !IsFullParityEngineActive() &&
                    Volatile.Read(ref _transitionInFlight) == 0 &&
                    Volatile.Read(ref _refreshInFlight) == 0)
                {
                    OnEngineLog("VPN отключён в резервном прокси-режиме — автоматический возврат полной защиты (WinDivert/Wintun)...");
                    _eacResumeRetryCount = 0;
                    _wintunReturnPending = false;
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
                    _trayHeaderItem.Text = "● " + NetPulseBuild.DisplayName + " · Активен (" + wsMb + " МБ)";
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

            if (_pulseTimer != null)
            {
                bool shouldPulse = !paused && (_bypassActive || busy);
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
            if (IsUiPaused || (!_bypassActive && !busy))
            {
                UpdateUiRefreshTimerState();
                return;
            }

            _orbPulsePhase += busy ? 0.085f : 0.032f;
            if (_orbPulsePhase >= 1.0f) _orbPulsePhase -= 1.0f;

            // Repaint ONLY the Hero Power Card region (zero full-canvas redraw waste)
            if (_powerBounds.Width > 2 && _powerBounds.Height > 2)
            {
                SafeInvalidate(Rectangle.Inflate(_powerBounds, S(8), S(8)));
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
            SyncGamesTelemetryTile();

            EngineHealthSnapshot snap = null;
            try { snap = _engine.GetHealthSnapshot(); } catch { }

            if (_bypassActive && snap != null)
            {
                if ((snap.TgPoolReadyCount > 0 || TelegramWssFront.LastTelegramProxyActivityTicks > 0) &&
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
                string coreStr = (_bypassActive && _vpnSyncActive)
                    ? GetVpnSyncDisplayText()
                    : (_winDivert.IsRunning
                        ? "Ядро · WinDivert"
                        : (IsWintunRunning() ? "Игровой режим · Wintun" : (_bypassActive ? "Резервный прокси" : "Выключен")));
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
                _autoSwitchedDueToAntiCheat = false;
                _wintunReturnPending = false;
                _lastAcWatcherSawBlocking = false;
                _activeAntiCheatName = "";
                _eacResumeRetryCount = 0;
            }

            bool accelEnabled = _acceleratorEnabled;

            _statusMessage = "Запуск полной защиты и ускорителя сети...";
            _statusColor = NetPulse7Theme.Cyan;
            SetTrayText(NetPulseBuild.DisplayName + " — Запуск...");
            UpdateDwmBorderAccentSafe();
            UpdateUiRefreshTimerState();
            SafeInvalidate();

            ThreadPool.QueueUserWorkItem(_ =>
            {
                bool activeResult = false;
                bool usedAntiCheat = false;
                bool wintunReturnPending = false;
                string detectedAcName = "";
                bool startEacWatcher = false;
                bool startFastAcWatch = false;
                string statusText = "";
                Color statusClr = NetPulse7Theme.Emerald;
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
                                statusClr = NetPulse7Theme.Emerald;
                                trayText = NetPulseBuild.DisplayName + " — Защита активна";
                            }
                            else if (TryStartSystemPacProxy(out pacErr))
                            {
                                activeResult = true;
                                statusText = "Резервный прокси активен (драйвер недоступен)";
                                statusClr = NetPulse7Theme.Amber;
                                trayText = NetPulseBuild.DisplayName + " — Резервный прокси";
                                OnEngineLog("ARM64 Wintun failed -> fallback proxy: " + (wtErr ?? pacErr ?? ""));
                            }
                            else
                            {
                                statusText = "Ошибка запуска: " + (pacErr ?? wtErr ?? "проверьте права");
                                statusClr = NetPulse7Theme.Rose;
                                trayText = NetPulseBuild.DisplayName + " — Ошибка";
                            }
                        }
                        else
                        {
                            string blockingAc;
                            bool acBlocking = WinDivertEngine.IsActiveGameAntiCheatBlockingWinDivert(out blockingAc);
                            if (acBlocking)
                            {
                                StopFastAntiCheatLaunchMonitor();
                                if (_winDivert != null && _winDivert.IsRunning)
                                {
                                    // Preserve Windows DNS cache across the sub-second handoff until Wintun's 10.254.254.1 DoH DNS is live!
                                    try { _winDivert.Stop(flushWindowsDnsCache: false); } catch { }
                                }
                                detectedAcName = blockingAc ?? "";
                                _lastAcWatcherSawBlocking = true;
                                string wtErr = null;
                                string pacErr = null;
                                if (TryStartWintunFullParity(out wtErr))
                                {
                                    TryStartSystemPacProxy(out pacErr);
                                    activeResult = true;
                                    usedAntiCheat = true;
                                    wintunReturnPending = true;
                                    startEacWatcher = true;
                                    statusText = "Игровой режим Wintun (" + blockingAc + ") · 0 мс в играх · Все сервисы";
                                    statusClr = NetPulse7Theme.Emerald;
                                    trayText = NetPulseBuild.DisplayName + " — Игровой режим · Wintun";
                                    OnEngineLog("Обнаружен " + blockingAc + " — включён полный WHQL-драйвер Wintun с DoH DNS (сеть проверена).");
                                }
                                else if (TryStartSystemPacProxy(out pacErr))
                                {
                                    try { WintunHybridEngine.CleanupStaleNrptRulesIfPresent(); } catch { }
                                    activeResult = true;
                                    usedAntiCheat = true;
                                    wintunReturnPending = true;
                                    startEacWatcher = true;
                                    statusText = "Резервный прокси активен (Wintun недоступен при " + blockingAc + ")";
                                    statusClr = NetPulse7Theme.Amber;
                                    trayText = NetPulseBuild.DisplayName + " — Резервный прокси";
                                    OnEngineLog("Wintun не запустился при " + blockingAc + " (" + (wtErr ?? "unknown") + ") — все маршруты откачены, работает резервный прокси.");
                                }
                                else
                                {
                                    try { WintunHybridEngine.CleanupStaleNrptRulesIfPresent(); } catch { }
                                    statusText = "Ошибка запуска: " + (pacErr ?? wtErr ?? "порты заняты");
                                    statusClr = NetPulse7Theme.Rose;
                                    trayText = NetPulseBuild.DisplayName + " — Ошибка";
                                }
                            }
                            else
                            {
                                // Zero-gap atomic Wintun -> WinDivert handoff:
                                // Start WinDivert FIRST while Wintun (virtual NIC, zero WFP conflict) keeps DNS & routes live.
                                // ONLY stop Wintun + flush OS DNS AFTER WinDivert.Start() succeeds!
                                bool wasWintunRunning = IsWintunRunning();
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
                                    if (wasWintunRunning && IsWintunRunning())
                                    {
                                        try { _wintun.Stop(); } catch { }
                                        try { DohResolver.FlushWindowsDnsCache(); } catch { }
                                    }
                                    SystemProxyManager.DisableSystemProxy();
                                    _engine.Profile = BypassProfile.SmartMultiSplit;
                                    activeResult = true;
                                    usedAntiCheat = false;
                                    wintunReturnPending = false;
                                    startEacWatcher = false;
                                    startFastAcWatch = true;
                                    _eacResumeRetryCount = 0;
                                    _lastAcWatcherSawBlocking = false;
                                    statusText = accelEnabled
                                        ? "Полная защита и ускоритель активны · 0 мс в играх · Античиты и VPN совместимы"
                                        : "Полная защита активна · 0 мс в играх · Античиты и VPN совместимы";
                                    statusClr = NetPulse7Theme.Emerald;
                                    trayText = NetPulseBuild.DisplayName + " — Защита активна";
                                }
                                else
                                {
                                    bool isTransientAc = WinDivertEngine.IsTransientGameAntiCheatActive();
                                    bool isAcErr = IsAntiCheatOrDriverConflict(wdErr) || isTransientAc;
                                    string wtErr = null;
                                    string pacErr = null;
                                    bool wtAlreadyLive = wasWintunRunning && IsWintunRunning();
                                    if (wtAlreadyLive || TryStartWintunFullParity(out wtErr))
                                    {
                                        TryStartSystemPacProxy(out pacErr);
                                        activeResult = true;
                                        usedAntiCheat = isAcErr || _autoSwitchedDueToAntiCheat;
                                        detectedAcName = !string.IsNullOrEmpty(detectedAcName) ? detectedAcName : (_activeAntiCheatName ?? "");
                                        wintunReturnPending = true;
                                        startEacWatcher = true;
                                        statusText = accelEnabled
                                            ? "Игровой режим Wintun и ускоритель активны · Античиты и VPN совместимы"
                                            : "Игровой режим Wintun активен · Античиты и VPN совместимы";
                                        statusClr = NetPulse7Theme.Emerald;
                                        trayText = NetPulseBuild.DisplayName + " — Игровой режим · Wintun";
                                        if (!wtAlreadyLive)
                                        {
                                            OnEngineLog("Переход на полный WHQL-драйвер Wintun: " + (wdErr ?? ""));
                                        }
                                    }
                                    else if (TryStartSystemPacProxy(out pacErr))
                                    {
                                        activeResult = true;
                                        usedAntiCheat = isAcErr || _autoSwitchedDueToAntiCheat;
                                        wintunReturnPending = true;
                                        startEacWatcher = true;
                                        statusText = "Резервный прокси активен (драйвер недоступен)";
                                        statusClr = NetPulse7Theme.Amber;
                                        trayText = NetPulseBuild.DisplayName + " — Резервный прокси";
                                        OnEngineLog("Wintun не запустился (" + (wtErr ?? wdErr ?? "") + ") — резервный прокси.");
                                    }
                                    else
                                    {
                                        statusText = "Ошибка запуска: " + (pacErr ?? wtErr ?? wdErr ?? "проверьте права");
                                        statusClr = NetPulse7Theme.Rose;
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
                catch (Exception ex)
                {
                    statusText = "Ошибка запуска: " + ex.Message;
                    statusClr = NetPulse7Theme.Rose;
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
                    _wintunReturnPending = wintunReturnPending;
                    _activeAntiCheatName = usedAntiCheat ? detectedAcName : "";

                    if (_bypassActive && _vpnSyncActive)
                    {
                        _statusMessage = GetVpnSyncDisplayText() + " · Конфликты исключены";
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
                        _tileDiscord.Health = TelemetryTileHealth.Checking;
                        _tileDiscord.StatusText = "Проверка";

                        bool tgWarm = TelegramWssFront.LastTelegramProxyActivityTicks > 0 || TelegramWssFront.PoolReadyCount > 0;
                        _tileTelegram.Health = tgWarm ? TelemetryTileHealth.Healthy : TelemetryTileHealth.Checking;
                        _tileTelegram.StatusText = tgWarm ? "WSS OK" : "Проверка";
                    }
                    else
                    {
                        ResetHealthTiles();
                    }

                    SyncGamesTelemetryTile();

                    if (startEacWatcher)
                    {
                        StartTransientAntiCheatWatcher();
                    }
                    else
                    {
                        StopTransientAntiCheatWatcher();
                    }

                    if (activeResult && startFastAcWatch)
                    {
                        StartFastAntiCheatLaunchMonitor();
                    }
                    else
                    {
                        StopFastAntiCheatLaunchMonitor();
                    }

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

            _statusMessage = "Отключение защиты и восстановление сетевых настроек...";
            _statusColor = NetPulse7Theme.TextSecondary;
            UpdateDwmBorderAccentSafe();
            UpdateUiRefreshTimerState();
            SafeInvalidate();

            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    StopTransientAntiCheatWatcherSafe();
                    StopFastAntiCheatLaunchMonitor();
                    _autoSwitchedDueToAntiCheat = false;
                    _wintunReturnPending = false;
                    _lastAcWatcherSawBlocking = false;
                    _activeAntiCheatName = "";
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
            _statusMessage = "Обновление сетевых маршрутов, DNS и Telegram...";
            _statusColor = NetPulse7Theme.Cyan;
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

                    OnEngineLog("Сеть обновлена: кэш маршрутов, DNS и пул Telegram перезапущены.");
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
                        _refreshNetworkBtn.Text = "Сбросить кэш";
                    }

                    if (!string.IsNullOrEmpty(errMsg))
                    {
                        _statusMessage = "Ошибка обновления сети: " + errMsg;
                        _statusColor = NetPulse7Theme.Amber;
                    }
                    else if (shouldAutoRestoreFullDriver)
                    {
                        _autoSwitchedDueToAntiCheat = false;
                        _wintunReturnPending = false;
                        _activeAntiCheatName = "";
                        _eacResumeRetryCount = 0;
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
                            ? "Кэш маршрутов и Telegram обновлены · Проверка связи..."
                            : "Сетевые кэши и DNS очищены";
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
            _tileShorts.Reset("Ожидание", "Мгновенный старт");
            _tileDiscord.Reset("Ожидание", "Голос и шлюз");
            _tileTelegram.Reset("Ожидание", "Горячий WSS-пул");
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
                _tileDiscord.Health = TelemetryTileHealth.Checking;
                _tileDiscord.StatusText = "Проверка";
                _tileTelegram.Health = TelemetryTileHealth.Checking;
                _tileTelegram.StatusText = "Проверка";
                _statusMessage = "Проверяю YouTube, Shorts, Discord Voice и Telegram...";
                _statusColor = NetPulse7Theme.Cyan;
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

                    ManualResetEventSlim latch = new ManualResetEventSlim(false);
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
                bool discOk = false;
                bool discGwOk = false;
                int discMs = 0;
                int discGwMs = 0;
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

                // 3. Discord Voice
                int bestDiscMs = discGwMs > 0 ? discGwMs : discMs;
                if (discOk && discGwOk)
                {
                    _tileDiscord.Health = TelemetryTileHealth.Healthy;
                    _tileDiscord.LatencyMs = bestDiscMs;
                    _tileDiscord.StatusText = bestDiscMs > 0 ? (bestDiscMs + " мс") : "OK";
                    if (bestDiscMs > 0) _tileDiscord.PushLatencySample(bestDiscMs);
                }
                else if (discOk || discGwOk)
                {
                    _tileDiscord.Health = TelemetryTileHealth.Degraded;
                    _tileDiscord.LatencyMs = bestDiscMs;
                    _tileDiscord.StatusText = bestDiscMs > 0 ? (bestDiscMs + " мс") : "Частично";
                    if (bestDiscMs > 0) _tileDiscord.PushLatencySample(bestDiscMs);
                }
                else
                {
                    _tileDiscord.Health = TelemetryTileHealth.Down;
                    _tileDiscord.LatencyMs = 0;
                    _tileDiscord.StatusText = "Сбой";
                }

                // 4. Telegram WSS
                bool tgLive = tgOk || TelegramWssFront.LastTelegramProxyActivityTicks > 0 || TelegramWssFront.PoolReadyCount > 0;
                _tileTelegram.Health = tgLive ? TelemetryTileHealth.Healthy : TelemetryTileHealth.Down;
                _tileTelegram.LatencyMs = tgOk ? tgMs : 0;
                _tileTelegram.StatusText = tgOk ? (tgMs > 0 ? (tgMs + " мс") : "OK") : (tgLive ? "WSS OK" : "Сбой");
                if (tgOk && tgMs > 0) _tileTelegram.PushLatencySample(tgMs);

                // 5. Games / Anti-Cheat strip
                SyncGamesTelemetryTile();

                if (!silent)
                {
                    int servicesOk = (ytOk ? 1 : 0) +
                        (_tileShorts.Health == TelemetryTileHealth.Healthy ? 1 : 0) +
                        (_tileDiscord.Health == TelemetryTileHealth.Healthy ? 1 : 0) +
                        (_tileTelegram.Health == TelemetryTileHealth.Healthy ? 1 : 0);
                    _statusMessage = string.Format(
                        "Проверка связи: {0}/4 ключевых ({1}/{2} узлов) · {3}",
                        servicesOk,
                        totalOk,
                        totalCount,
                        _vpnSyncActive ? GetVpnSyncDisplayText() : (IsWintunRunning() ? "Игровой режим Wintun" : "Полная защита"));
                    _statusColor = _vpnSyncActive
                        ? NetPulse7Theme.Cyan
                        : ((servicesOk == 4) ? NetPulse7Theme.Emerald : NetPulse7Theme.Amber);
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
                ? "Кнопка × теперь сворачивает NetPulse в трей (полный выход — через меню трея)"
                : "Кнопка × закрывает NetPulse и полностью восстанавливает настройки сети";
            _statusColor = NetPulse7Theme.Cyan;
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
                    " | WinDivert: " + (_winDivert != null && _winDivert.IsRunning) +
                    " | Wintun: " + IsWintunRunning() +
                    " | VPN Sync: " + (_vpnSyncActive ? _vpnSyncName : "no"));
                sb.AppendLine("Services: YouTube=" + _tileYouTube.StatusText +
                    ", Shorts=" + _tileShorts.StatusText +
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
                _statusMessage = "Диагностика NetPulse 7.0 скопирована в буфер обмена";
                _statusColor = NetPulse7Theme.Emerald;
                SafeInvalidate();
            }
            catch
            {
                _statusMessage = "Не удалось скопировать диагностику в буфер обмена";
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
                _statusMessage = "Telegram Desktop: открыта ссылка подключения (порт " + _engine.SocksPort + ")";
                _statusColor = NetPulse7Theme.Cyan;
                SafeInvalidate();
            }
            catch
            {
                try { Clipboard.SetText("tg://socks?server=127.0.0.1&port=" + _engine.SocksPort); } catch { }
                _statusMessage = "Ссылка подключения Telegram скопирована в буфер обмена";
                _statusColor = NetPulse7Theme.Cyan;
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
            _statusColor = NetPulse7Theme.Cyan;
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

        internal static int ComputeEacResumeBackoffMs(int retryCount)
        {
            if (retryCount <= 1) return 10000;
            if (retryCount == 2) return 20000;
            if (retryCount == 3) return 30000;
            return 60000;
        }

        private void StartFastAntiCheatLaunchMonitor()
        {
            if (_exitingCleanly || IsDisposed || WinDivertNative.IsWindowsArm64()) return;
            System.Threading.Timer existing = Volatile.Read(ref _fastAcLaunchTimer);
            if (existing == null)
            {
                System.Threading.Timer created = new System.Threading.Timer(OnFastAntiCheatLaunchPoll, null, FastAntiCheatPollIntervalMs, FastAntiCheatPollIntervalMs);
                if (Interlocked.CompareExchange(ref _fastAcLaunchTimer, created, null) != null)
                {
                    try { created.Dispose(); } catch { }
                }
            }
            else
            {
                try { existing.Change(FastAntiCheatPollIntervalMs, FastAntiCheatPollIntervalMs); } catch { }
            }
        }

        private void StopFastAntiCheatLaunchMonitor()
        {
            System.Threading.Timer timer = Volatile.Read(ref _fastAcLaunchTimer);
            if (timer != null)
            {
                try { timer.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
            }
        }

        private void OnFastAntiCheatLaunchPoll(object state)
        {
            if (_exitingCleanly || !_bypassActive || _winDivert == null || !_winDivert.IsRunning)
            {
                StopFastAntiCheatLaunchMonitor();
                return;
            }
            if (Volatile.Read(ref _transitionInFlight) != 0 || Volatile.Read(ref _uacElevationInProgress) != 0)
                return;
            if (Interlocked.CompareExchange(ref _fastAcLaunchCheckInFlight, 1, 0) != 0)
                return;
            try
            {
                string fastAc = WinDivertEngine.DetectBlockingAntiCheatServicesFast();
                if (!string.IsNullOrEmpty(fastAc) && _bypassActive && _winDivert.IsRunning && !_exitingCleanly)
                {
                    StopFastAntiCheatLaunchMonitor();
                    OnRuntimeAntiCheatHandoffRequested(fastAc);
                }
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _fastAcLaunchCheckInFlight, 0);
            }
        }

        private void StartTransientAntiCheatWatcher()
        {
            if (_exitingCleanly || IsDisposed) return;
            if (_eacWatcherTimer == null)
            {
                _eacWatcherTimer = new System.Windows.Forms.Timer { Interval = 5000 };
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
            if (_eacWatcherTimer != null)
            {
                try { _eacWatcherTimer.Stop(); } catch { }
            }
        }

        private void StopTransientAntiCheatWatcherSafe()
        {
            SafeBeginInvoke(StopTransientAntiCheatWatcher);
        }

        private void OnEacWatcherTick(object sender, EventArgs e)
        {
            if (Volatile.Read(ref _uacElevationInProgress) != 0 || Volatile.Read(ref _transitionInFlight) != 0)
                return;

            if (_exitingCleanly || !_bypassActive || _winDivert.IsRunning ||
                (!_autoSwitchedDueToAntiCheat && !_wintunReturnPending))
            {
                StopTransientAntiCheatWatcher();
                return;
            }

            if (Interlocked.CompareExchange(ref _eacCheckInFlight, 1, 0) != 0)
                return;

            ThreadPool.QueueUserWorkItem(_ =>
            {
                bool stillBlocking = true;
                try
                {
                    string fastAc = WinDivertEngine.DetectBlockingAntiCheatServicesFast();
                    string ac;
                    stillBlocking = !string.IsNullOrEmpty(fastAc) ||
                                    WinDivertEngine.IsActiveGameAntiCheatBlockingWinDivert(out ac) ||
                                    WinDivertEngine.IsTransientGameAntiCheatActive();
                }
                catch { }
                finally { Interlocked.Exchange(ref _eacCheckInFlight, 0); }

                if (stillBlocking)
                {
                    _lastAcWatcherSawBlocking = true;
                    return;
                }

                if (_exitingCleanly || IsDisposed || !IsHandleCreated)
                    return;

                SafeBeginInvoke(() =>
                {
                    if (_exitingCleanly || IsDisposed || !_bypassActive || _winDivert.IsRunning ||
                        (!_autoSwitchedDueToAntiCheat && !_wintunReturnPending))
                    {
                        StopTransientAntiCheatWatcher();
                        return;
                    }

                    // Reset backoff immediately the moment blocking anti-cheat services clear!
                    if (_lastAcWatcherSawBlocking)
                    {
                        _lastAcWatcherSawBlocking = false;
                        _eacResumeRetryCount = 0;
                        _nextEacResumeTick = Environment.TickCount;
                    }

                    if (unchecked(Environment.TickCount - _nextEacResumeTick) < 0)
                        return;

                    _eacResumeRetryCount++;
                    int backoffMs = ComputeEacResumeBackoffMs(_eacResumeRetryCount);
                    _nextEacResumeTick = unchecked(Environment.TickCount + backoffMs);
                    StopTransientAntiCheatWatcher();
                    OnEngineLog("Античит завершён — бесшовный возврат на основной драйвер (попытка " + _eacResumeRetryCount + ")...");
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
                if (hit != 1) _powerPressed = false;
                Cursor = (hit != 0) ? Cursors.Hand : Cursors.Default;
                SafeInvalidate();
            }
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            if (_hoverTarget != 0 || _powerPressed)
            {
                _hoverTarget = 0;
                _powerPressed = false;
                Cursor = Cursors.Default;
                SafeInvalidate();
            }
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Button == MouseButtons.Left && HitTestInteractive(e.Location) == 1)
            {
                _powerPressed = true;
                SafeInvalidate(Rectangle.Inflate(_powerBounds, S(8), S(8)));
            }
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            if (_powerPressed)
            {
                _powerPressed = false;
                SafeInvalidate(Rectangle.Inflate(_powerBounds, S(8), S(8)));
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

            NetPulse7Renderer.DrawHeader(
                g,
                clientRect.Width,
                NetPulseBuild.ProductName,
                NetPulseBuild.ShortVersion,
                heroModel.State,
                WinDivertNative.IsAdministrator(),
                _hoverTarget == 4,
                _elevateBounds,
                BuildHeaderStatusPillText(heroModel.State),
                _uiRes);

            NetPulse7Renderer.DrawHeroPowerCard(g, _powerBounds, heroModel, _uiRes);

            NetPulse7Renderer.DrawTelemetryGrid(
                g,
                _healthCardBounds,
                _tileYouTube,
                _tileShorts,
                _tileDiscord,
                _tileTelegram,
                _tileGames,
                _hoverTarget == 2,
                _uiRes);

            NetPulse7Renderer.DrawTelegramCtaButton(
                g,
                _telegramBtnBounds,
                _hoverTarget == 5,
                "SOCKS5 · 1 клик",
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
            for (int w = 0; w < 30 && Volatile.Read(ref _transitionInFlight) != 0; w++)
            {
                Thread.Sleep(50);
            }
            try { IspStrategyCore.SaveCacheQuietly(); } catch { }
            StopTransientAntiCheatWatcher();
            StopFastAntiCheatLaunchMonitor();
            if (_winDivert != null) { try { _winDivert.Stop(); } catch { } }
            if (_wintun != null) { try { _wintun.Stop(); } catch { } }
            try { SystemProxyManager.DisableSystemProxy(); } catch { }
            if (_engine != null) { try { _engine.Stop(); } catch { } }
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

            if (_eacWatcherTimer != null)
            {
                try { _eacWatcherTimer.Stop(); } catch { }
                try { _eacWatcherTimer.Dispose(); } catch { }
                _eacWatcherTimer = null;
            }

            System.Threading.Timer fastAcTimer = Interlocked.Exchange(ref _fastAcLaunchTimer, null);
            if (fastAcTimer != null) { try { fastAcTimer.Dispose(); } catch { } }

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
        /// NetPulse 7.0 Obsidian-Glass tray renderer wrapper (inherits full NetPulse7TrayRenderer).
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
