using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace NetPulse.Bypass
{
    /// <summary>
    /// NetPulse v2.5.0 — Matte Architectural 3D Block/DPI Cube Desktop UI for HyperDesync Dual-Layer WinDivert (0ms) &amp;
    /// Automatic Zero-Flap Anti-Cheat Wintun Fallback.
    /// Interactive pure GDI+ 3D matte carbon cube representing the DPI block (sealed when OFF; outer plates open outward
    /// revealing the bypassed wireframe core when ON), 6-pill face selector rail, tactile 2D Face Dock (Shield, Services,
    /// Games live ping/jitter/loss, Network, Settings, Logs), collapsible full Diagnostics Drawer, matte dark tray menu, live VPN symbiosis,
    /// and strict 0.0% idle UI CPU.
    /// </summary>
    public sealed class MainForm : Form
    {
        public static bool AlwaysOnUnifiedWintunEngine { get { return false; } }
        public const int AntiCheatReturnCooldownSeconds = 30;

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
        private int _vpnReconcilePending;
        private string _lastDockStateKey = "";
        private readonly object _lifecycleLock = new object();
        private System.Threading.Timer _wintunWatchdogTimer;
        private System.Threading.Timer _acMonitorTimer;
        private int _acMonitorTickInFlight;
        private volatile bool _inAntiCheatWintunFallback;
        private volatile string _activeAntiCheatName = "";
        private volatile bool _winDivertDriverConflictLatched;
        private int _winDivertDriverConflictRetries;
        private const int MaxNonAcDriverConflictRetries = 2;
        private long _acClearSinceTicks;
        private int _acReturnRetryCount;
        private long _nextAcReturnRetryTicks;
        private int _acHandoffQueued;
        private int _wintunRecoveryBackoffSec;
        private long _nextWintunRecoveryTicks;

        private bool _suppressToggleEvents;
        private string _lastTelemetryTip = "";
        private string _lastStatusTooltipShown = "";
        private string _statusMessage = "Готов к запуску · " + NetPulseBuild.DisplayName + " · Kernel WinDivert (0ms)";
        private Color _statusColor = NetPulse7Theme.TextSecondary;
        private Color _lastDwmBorderAccent = Color.Empty;

        // Pre-emptive fast anti-cheat watcher interval kept for legacy reference;
        // WinDivertEngine already polls anti-cheat internally and fires OnAntiCheatHandoffRequired,
        // so MainForm uses a deduplicated 5000ms safety-net interval to eliminate duplicate 250/500ms SCM/Toolhelp32 churn.
        internal const int FastAntiCheatPollIntervalMs = 250;
        internal const int DeduplicatedAntiCheatPollIntervalMs = 5000;
        private volatile string _detectedBrowserSecureDnsHint;
        private string _lastLoggedBrowserSecureDnsHint;

        private const string KernelEngineTag = "Kernel WinDivert (0ms)";
        private const string HyperKernelEngineTag = "Unified L4 v3.0 (0ms)";
        private const string WintunAcEngineTag = "Wintun (Античит)";
        private const string UnifiedEngineTag = KernelEngineTag;

        // 5 Live Service Telemetry Rows + Games/Anti-Cheat model
        private readonly TelemetryTileData _tileYouTube = new TelemetryTileData(TelemetryTileKind.YouTube, "YouTube", "Видео и 4K CDN");
        private readonly TelemetryTileData _tileShorts = new TelemetryTileData(TelemetryTileKind.Shorts, "Shorts", "Лента и предзагрузка");
        private readonly TelemetryTileData _tileSoundCloud = new TelemetryTileData(TelemetryTileKind.SoundCloud, "SoundCloud", "Сайт, API и аудио");
        private readonly TelemetryTileData _tileDiscord = new TelemetryTileData(TelemetryTileKind.DiscordVoice, "Discord Voice", "Шлюз и голос UDP");
        private readonly TelemetryTileData _tileTelegram = new TelemetryTileData(TelemetryTileKind.Telegram, "Telegram", "MTProto / WSS");
        private readonly TelemetryTileData _tileGames = new TelemetryTileData(TelemetryTileKind.GamesAntiCheat, "Игры / Античиты", NetPulse7Theme.GamesStripSubtitle);
        private readonly TelemetryTileData[] _serviceTableRows;

        // Interactive 3D DPI Block Cube & 6-Face Selector Rail
        private NetPulseCube3DControl _cubeControl;
        private NetPulseCubeFace _activeFace = NetPulseCubeFace.Shield;
        private static readonly string[] FaceRailLabels = new string[]
        {
            "Защита", "Сервисы", "Игры", "Сеть", "Настр", "Лог"
        };
        private readonly Rectangle[] _faceRailRects = new Rectangle[6];
        private int _hoverFaceRailIndex = -1;

        // Cached runtime telemetry snapshot (updated every 2000ms ONLY while visible & active)
        private long _cachedWorkingSetMb;
        private long _lastWorkingSetReadTicks;
        private long _cachedUptimeSeconds;
        private string _cachedDohProvider = "Авто";
        private int _cachedStrategyWins;
        private long _cachedSelfHealCount;
        private int _cachedRouteCount;
        private int _cachedTcpFlows;
        private int _cachedUdpSessions;
        private bool _cachedHyperDesyncActive;
        private int _cachedHyperArmedIpv4Count;
        private long _cachedHyperDesyncWinsCount;
        private long _cachedHyperDesyncHedgeWinsCount;

        // Lightweight real game ping/jitter/loss telemetry (every 5s ONLY when visible & not minimized)
        private System.Windows.Forms.Timer _gamePingTimer;
        private int _gamePingInFlight;
        private volatile bool _uiVisibleForGameProbe;
        private volatile bool _hasGameProbeResult;
        private volatile int _lastGamePingRttMs;
        private volatile int _lastGameJitterMs;
        private volatile int _lastGameLossPct;
        private volatile string _lastGameProbeTarget = "";
        private volatile string _lastGameProbeMethod = "";
        private volatile string _activeGameProcessName = "";
        private readonly object _gamePingLock = new object();
        private readonly int[] _gamePingSamples = new int[10];
        private readonly bool[] _gamePingOkSamples = new bool[10];
        private int _gamePingSampleIdx;
        private int _gamePingSampleCount;
        private string _stickyGameGatewayIp;
        private bool _stickyGameGatewayIsTcp;
        private long _stickyGameGatewayTcpSinceTicks;
        private int _stickyGameGatewayFails;
        private long _lastGamePingAttemptTicks;
        private static readonly byte[] GameIcmpPayload = new byte[32];
        private static readonly string[] GameProbeGateways = new string[] { "77.88.8.8", "1.1.1.1" };
        private const string GameProbeFallbackIp = "1.1.1.1";

        // Bounded recent logs ring for Logs dock face (thread-safe lock, zero GC churn when idle)
        private readonly object _recentLogsLock = new object();
        private readonly List<string> _recentLogs = new List<string>(24);
        private int _totalLogEventsCount;
        private const int MaxDockLogs = 16;

        // Timers & bounded async UI log queue (strictly paused when idle/minimized -> 0.0% idle CPU)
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
        private Rectangle _elevateBounds;
        private Rectangle _headerRefreshBounds;
        private Rectangle _cubeBounds;
        private Rectangle _railBounds;
        private Rectangle _healthCardBounds;
        private Rectangle _statusBounds;
        private Rectangle _drawerToggleBounds;

        // Dock sub-regions per face
        private Rectangle _powerBounds;
        private Rectangle _shieldEngineChipBounds;
        private Rectangle _shieldServicesChipBounds;
        private Rectangle _shieldNetChipBounds;
        private Rectangle _telegramBtnBounds;
        private Rectangle _probeBtnBounds;

        private Rectangle _servicesHeaderProbeBounds;
        private Rectangle _servicesRowsBounds;

        private Rectangle _gamesAccelToggleBounds;

        private Rectangle _netRefreshBtnBounds;
        private Rectangle _netProbeBtnBounds;

        private Rectangle _settingsAutostartBounds;
        private Rectangle _settingsTrayBounds;
        private Rectangle _settingsCopyDiagBounds;
        private Rectangle _settingsOpenDrawerBounds;

        private Rectangle _logsCopyBtnBounds;
        private Rectangle _logsExpandBtnBounds;
        private Rectangle _logsViewportBounds;

        // Hover targets:
        // 0=none, 1=power, 2=servicesRow, 3=drawer, 4=elevate, 5=telegram, 6=probeBtn, 7=headerRefresh,
        // 8=faceRail, 9=shieldServicesChip, 10=shieldNetChip, 11=servicesHeaderProbe,
        // 12=gamesAccelToggle, 13=netRefresh, 14=netProbe, 15=settingsAutostart,
        // 16=settingsTray, 17=settingsCopyDiag, 18=settingsOpenDrawer, 19=logsCopy, 20=logsExpand
        private int _hoverTarget;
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
                _tileTelegram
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

            BuildCube3DControl();
            BuildAdvancedDrawerControls();
            BuildTrayIcon();

            _uiRefreshTimer = new System.Windows.Forms.Timer { Interval = 2000 };
            _uiRefreshTimer.Tick += OnUiRefreshTick;

            // Busy-only animation timer (NEVER runs during idle or steady-state -> 0.0% idle UI CPU)
            _pulseTimer = new System.Windows.Forms.Timer { Interval = 260 };
            _pulseTimer.Tick += OnPulseAnimationTick;

            // Lightweight EU game ping/jitter/loss probe timer (ONLY runs when visible & not minimized)
            _gamePingTimer = new System.Windows.Forms.Timer { Interval = 5000 };
            _gamePingTimer.Tick += OnGamePingTimerTick;

            _wintunWatchdogTimer = new System.Threading.Timer(OnWintunWatchdogTick, null, 15000, 15000);
            _acMonitorTimer = new System.Threading.Timer(OnAntiCheatMonitorTick, null, Timeout.Infinite, Timeout.Infinite);

            _engine.OnLogEvent += OnEngineLog;
            if (_winDivert != null)
            {
                _winDivert.OnLogEvent += OnEngineLog;
                _winDivert.OnAntiCheatHandoffRequired += OnRuntimeAntiCheatHandoffRequested;
            }
            if (_wintun != null) _wintun.OnLogEvent += OnEngineLog;
            WinDivertEngine.OnIspGameThrottlingDetected += OnIspGameThrottlingDetectedHandler;
            NetworkAccelerator.OnVpnSymbiosisChanged += OnVpnSymbiosisChangedHandler;

            RefreshWorkingSetCache(force: true);
            SyncVpnSnapshotLockFree();
            SyncGamesTelemetryTile();
            SyncCubeVisualState(instant: true);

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

        private bool IsWinDivertRunning()
        {
            return _winDivert != null && _winDivert.IsRunning;
        }

        private bool IsWintunRunning()
        {
            return _wintun != null && _wintun.IsRunning;
        }

        private bool IsFullParityEngineActive()
        {
            return IsWinDivertRunning() || IsWintunRunning();
        }

        private string GetKernelEngineTag()
        {
            return (_winDivert != null && _winDivert.IsRunning &&
                    (_winDivert.IsHyperDesyncActive || WinDivertEngine.UseUniversalUrgOobProtocol))
                ? HyperKernelEngineTag
                : KernelEngineTag;
        }

        private string GetActiveEngineBadgeTag()
        {
            if (IsWinDivertRunning()) return GetKernelEngineTag();
            if (IsWintunRunning())
            {
                if (_inAntiCheatWintunFallback) return WintunAcEngineTag;
                if (WinDivertNative.IsWindowsArm64()) return "Wintun ARM64";
                return "Wintun · прямой";
            }
            return _bypassActive ? "Резервный прокси" : KernelEngineTag;
        }

        private void BuildCube3DControl()
        {
            _cubeControl = new NetPulseCube3DControl();
            _cubeControl.DpiScale = _dpiScale;
            _cubeControl.Bounds = _cubeBounds;
            _cubeControl.SnapToFace(NetPulseCubeFace.Shield, true);
            _cubeControl.SetOpenState(false, false, false, true);
            _cubeControl.ActiveFaceChanged += OnCubeActiveFaceChanged;
            _cubeControl.FacePrimaryActionRequested += OnCubeFacePrimaryActionRequested;
            Controls.Add(_cubeControl);
        }

        private void OnCubeActiveFaceChanged(NetPulseCubeFace face)
        {
            if (_activeFace == face) return;
            _activeFace = face;
            _hoverTableRow = -1;
            _powerPressed = false;
            if (face == NetPulseCubeFace.SystemNet || face == NetPulseCubeFace.Settings)
            {
                RefreshRuntimeSnapshotsLight();
            }
            UpdateUiRefreshTimerState();
            InvalidateRailAndDock();
        }

        private void OnCubeFacePrimaryActionRequested(NetPulseCubeFace face)
        {
            if (_exitingCleanly || IsDisposed) return;
            if (face == NetPulseCubeFace.Shield)
            {
                ToggleBypassState();
            }
        }

        private void SelectCubeFace(NetPulseCubeFace face, bool instant)
        {
            bool changed = (_activeFace != face);
            _activeFace = face;
            if (_cubeControl != null && !_cubeControl.IsDisposed)
            {
                _cubeControl.SnapToFace(face, instant);
            }
            if (face == NetPulseCubeFace.SystemNet || face == NetPulseCubeFace.Settings)
            {
                RefreshRuntimeSnapshotsLight();
            }
            if (changed || instant)
            {
                UpdateUiRefreshTimerState();
                InvalidateRailAndDock();
            }
        }

        private void InvalidateRailAndDock()
        {
            if (IsUiPaused) return;
            if (_railBounds.Width > 2 && _railBounds.Height > 2)
            {
                SafeInvalidate(_railBounds);
            }
            if (_healthCardBounds.Width > 2 && _healthCardBounds.Height > 2)
            {
                SafeInvalidate(_healthCardBounds);
            }
        }

        private void RefreshWorkingSetCache(bool force)
        {
            long now = Stopwatch.GetTimestamp();
            long prev = Interlocked.Read(ref _lastWorkingSetReadTicks);
            if (!force && prev != 0 && (now - prev) < Stopwatch.Frequency * 2L)
            {
                return;
            }
            Interlocked.Exchange(ref _lastWorkingSetReadTicks, now);
            try
            {
                using (Process proc = Process.GetCurrentProcess())
                {
                    long mb = proc.WorkingSet64 / (1024L * 1024L);
                    _cachedWorkingSetMb = Math.Max(1, mb);
                }
            }
            catch { }
        }

        private void RefreshRuntimeSnapshotsLight()
        {
            RefreshWorkingSetCache(force: false);
            long baseSelfHeal = 0;
            try
            {
                EngineHealthSnapshot snap = _engine != null ? _engine.GetHealthSnapshot() : null;
                if (snap != null)
                {
                    if (snap.WorkingSetMb > 0) _cachedWorkingSetMb = snap.WorkingSetMb;
                    _cachedUptimeSeconds = snap.UptimeSeconds;
                    _cachedDohProvider = !string.IsNullOrEmpty(snap.DohProvider)
                        ? snap.DohProvider
                        : (DohResolver.LastActiveProvider ?? "Авто");
                    _cachedStrategyWins = snap.HostStrategyCacheCount + snap.UserspaceStrategyCacheCount;
                    baseSelfHeal = snap.SelfHealCount;
                    _cachedSelfHealCount = baseSelfHeal;
                    _cachedTcpFlows = snap.ActivePipes;
                }
                else
                {
                    _cachedDohProvider = DohResolver.LastActiveProvider ?? "Авто";
                }
            }
            catch { }

            try
            {
                if (_wintun != null && _wintun.IsRunning)
                {
                    _cachedRouteCount = _wintun.DynamicForeignRouteCount;
                    _cachedTcpFlows = _wintun.ActiveTcpFlows;
                    _cachedUdpSessions = _wintun.ActiveUdpSessions;
                    _cachedHyperDesyncActive = false;
                    _cachedHyperArmedIpv4Count = 0;
                    _cachedHyperDesyncWinsCount = 0;
                    _cachedHyperDesyncHedgeWinsCount = 0;
                }
                else if (_winDivert != null && _winDivert.IsRunning)
                {
                    _cachedRouteCount = 0;
                    _cachedUdpSessions = 0;
                    long shLocked = _winDivert.ServerHelloLockedCount;
                    if (shLocked > _cachedStrategyWins && shLocked <= int.MaxValue)
                        _cachedStrategyWins = (int)shLocked;
                    _cachedSelfHealCount = baseSelfHeal + _winDivert.SelfHealCount;
                    _cachedHyperDesyncActive = _winDivert.IsHyperDesyncActive;
                    _cachedHyperArmedIpv4Count = _winDivert.HyperArmedIpv4Count;
                    _cachedHyperDesyncWinsCount = _winDivert.HyperDesyncWinsCount;
                    _cachedHyperDesyncHedgeWinsCount = _winDivert.HyperDesyncHedgeWinsCount;
                }
                else
                {
                    _cachedRouteCount = 0;
                    _cachedUdpSessions = 0;
                    _cachedHyperDesyncActive = false;
                    _cachedHyperArmedIpv4Count = 0;
                    _cachedHyperDesyncWinsCount = 0;
                    _cachedHyperDesyncHedgeWinsCount = 0;
                }
            }
            catch { }
        }

        private void SyncCubeVisualState(bool instant)
        {
            if (_cubeControl == null || _cubeControl.IsDisposed) return;

            bool busy = Volatile.Read(ref _transitionInFlight) != 0 || Volatile.Read(ref _refreshInFlight) != 0;
            bool active = _bypassActive;
            bool vpn = _vpnSyncActive;

            _cubeControl.SetOpenState(active, vpn, busy, instant);

            string caption;
            if (busy)
            {
                caption = "БЛОКИРОВКА · ПЕРЕКЛЮЧЕНИЕ";
            }
            else if (!active)
            {
                caption = "БЛОКИРОВКА · ЗАКРЫТ";
            }
            else if (vpn)
            {
                caption = "ОБХОД · VPN SYNC";
            }
            else if (IsWinDivertRunning())
            {
                caption = "ОБХОД · ЯДРО 0МС";
            }
            else if (IsWintunRunning())
            {
                caption = _inAntiCheatWintunFallback ? "ОБХОД · WINTUN AC" : "ОБХОД · WINTUN ОТКРЫТ";
            }
            else
            {
                caption = "ОБХОД · ПРОКСИ";
            }
            _cubeControl.SetStateCaption(caption);

            // Face 0: Shield
            string shieldMetric;
            if (busy) shieldMetric = "...";
            else if (!active) shieldMetric = "ВЫКЛ";
            else if (vpn) shieldMetric = "VPN";
            else if (IsWinDivertRunning()) shieldMetric = "ЯДРО";
            else if (IsWintunRunning()) shieldMetric = "WINTUN";
            else shieldMetric = "ПРОКСИ";
            _cubeControl.SetFaceMetricText(NetPulseCubeFace.Shield, shieldMetric);

            // Face 1: Services
            int okCnt = 0;
            int checkedCnt = 0;
            for (int i = 0; i < _serviceTableRows.Length; i++)
            {
                TelemetryTileData row = _serviceTableRows[i];
                if (row.Health != TelemetryTileHealth.Unknown) checkedCnt++;
                if (row.Health == TelemetryTileHealth.Healthy) okCnt++;
            }
            string srvMetric;
            if (Volatile.Read(ref _probeInFlight) != 0) srvMetric = "ТЕСТ";
            else if (checkedCnt == 0) srvMetric = active ? "ГОТОВ" : "ОЖИД.";
            else if (_tileYouTube.Health == TelemetryTileHealth.Healthy && _tileYouTube.LatencyMs > 0)
                srvMetric = okCnt + "/5 · " + _tileYouTube.LatencyMs + "мс";
            else
                srvMetric = okCnt + "/5 OK";
            _cubeControl.SetFaceMetricText(NetPulseCubeFace.Services, srvMetric);

            // Face 2: Games (real ping/jitter + active game process boost label)
            string gamesMetric = string.IsNullOrEmpty(_tileGames.StatusText) ? "—" : _tileGames.StatusText;
            _cubeControl.SetFaceMetricText(NetPulseCubeFace.Games, gamesMetric);

            // Face 3: SystemNet (live RAM MB or DoH OK)
            string netMetric = _cachedWorkingSetMb > 0
                ? (_cachedWorkingSetMb + " МБ")
                : (_bypassActive ? "DoH OK" : "—");
            _cubeControl.SetFaceMetricText(NetPulseCubeFace.SystemNet, netMetric);

            // Face 4: Settings
            bool autoOn = _autostartToggle != null && !_autostartToggle.IsDisposed && _autostartToggle.Checked;
            string setMetric = autoOn
                ? "АВТО"
                : (_cachedWorkingSetMb > 0 ? (_cachedWorkingSetMb + " МБ") : "РУЧН.");
            _cubeControl.SetFaceMetricText(NetPulseCubeFace.Settings, setMetric);

            // Face 5: Logs
            int logCnt = Volatile.Read(ref _totalLogEventsCount);
            _cubeControl.SetFaceMetricText(NetPulseCubeFace.Logs, logCnt.ToString());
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

            // 3D DPI Block Cube Stage (Y=56, H=218 -> Bottom=274)
            _cubeBounds = new Rectangle(margin, S(56), contentW, S(218));
            if (_cubeControl != null && !_cubeControl.IsDisposed)
            {
                _cubeControl.Bounds = _cubeBounds;
            }

            // 6-Pill Face Selector Rail (Y=278, H=30 -> Bottom=308)
            _railBounds = new Rectangle(margin, S(278), contentW, S(30));
            int pillGap = S(4);
            int totalGap = pillGap * 5;
            int basePillW = Math.Max(S(36), (contentW - totalGap) / 6);
            int curX = margin;
            for (int i = 0; i < 6; i++)
            {
                int pw = (i == 5) ? Math.Max(S(36), margin + contentW - curX) : basePillW;
                _faceRailRects[i] = new Rectangle(curX, _railBounds.Y, pw, _railBounds.Height);
                curX += pw + pillGap;
            }

            // Interactive Face Dock Card (Y=316, H=192 -> Bottom=508)
            _healthCardBounds = new Rectangle(margin, S(316), contentW, S(192));
            ComputeDockSubRectangles();

            // Status Strip (Y=514, H=20 -> Bottom=534)
            _statusBounds = new Rectangle(margin, S(514), contentW, S(20));

            // Diagnostics Drawer Toggle Row (Y=540, H=30 -> Bottom=570 <= CompactLogicalHeight-18=570)
            _drawerToggleBounds = new Rectangle(margin, S(540), contentW, S(30));

            // Collapsible Diagnostics Drawer Panel (Y=578, H=278 -> Bottom=856 <= ExpandedLogicalHeight-12=856)
            if (_advancedPanel != null && !_advancedPanel.IsDisposed)
            {
                _advancedPanel.Location = new Point(margin, S(578));
                _advancedPanel.Size = new Size(contentW, S(278));
                LayoutAdvancedDrawerChildren();
            }
        }

        private void ComputeDockSubRectangles()
        {
            Rectangle d = _healthCardBounds;
            int pad = S(12);
            int innerX = d.X + pad;
            int innerW = Math.Max(S(180), d.Width - pad * 2);

            // --- Face 0: Shield ---
            _powerBounds = new Rectangle(d.X + S(1), d.Y + S(1), Math.Max(S(40), d.Width - S(2)), S(72));

            int chipY = d.Y + S(84);
            int chipH = S(42);
            int chipGap = S(6);
            int chipW = (innerW - chipGap * 2) / 3;
            _shieldEngineChipBounds = new Rectangle(innerX, chipY, chipW, chipH);
            _shieldServicesChipBounds = new Rectangle(innerX + chipW + chipGap, chipY, chipW, chipH);
            _shieldNetChipBounds = new Rectangle(innerX + (chipW + chipGap) * 2, chipY, innerW - (chipW + chipGap) * 2, chipH);

            int actY = d.Y + S(140);
            int actH = S(38);
            int actGap = S(8);
            int probeW = S(142);
            int tgW = Math.Max(S(140), innerW - probeW - actGap);
            _telegramBtnBounds = new Rectangle(innerX, actY, tgW, actH);
            _probeBtnBounds = new Rectangle(innerX + tgW + actGap, actY, innerW - tgW - actGap, actH);

            // --- Face 1: Services ---
            int srvHdrH = S(28);
            int srvProbeW = S(112);
            int srvProbeH = S(20);
            _servicesHeaderProbeBounds = new Rectangle(d.Right - pad - srvProbeW, d.Y + (srvHdrH - srvProbeH) / 2, srvProbeW, srvProbeH);
            _servicesRowsBounds = new Rectangle(d.X + 1, d.Y + srvHdrH, Math.Max(S(40), d.Width - 2), Math.Max(S(60), d.Height - srvHdrH - 2));

            // --- Face 2: Games ---
            _gamesAccelToggleBounds = new Rectangle(innerX - S(2), d.Y + S(104), innerW + S(4), S(38));

            // --- Face 3: SystemNet ---
            int netBtnY = d.Y + S(148);
            int netBtnH = S(34);
            int halfW = (innerW - actGap) / 2;
            _netRefreshBtnBounds = new Rectangle(innerX, netBtnY, halfW, netBtnH);
            _netProbeBtnBounds = new Rectangle(innerX + halfW + actGap, netBtnY, innerW - halfW - actGap, netBtnH);

            // --- Face 4: Settings ---
            _settingsAutostartBounds = new Rectangle(innerX - S(2), d.Y + S(8), innerW + S(4), S(36));
            _settingsTrayBounds = new Rectangle(innerX - S(2), d.Y + S(48), innerW + S(4), S(36));
            int setBtnY = d.Y + S(94);
            int setBtnH = S(34);
            int openDrwW = S(118);
            int copyW = Math.Max(S(140), innerW - openDrwW - actGap);
            _settingsCopyDiagBounds = new Rectangle(innerX, setBtnY, copyW, setBtnH);
            _settingsOpenDrawerBounds = new Rectangle(innerX + copyW + actGap, setBtnY, innerW - copyW - actGap, setBtnH);

            // --- Face 5: Logs ---
            int logHdrH = S(30);
            int logChipH = S(20);
            int logChipY = d.Y + (logHdrH - logChipH) / 2;
            int logExpW = S(96);
            int logCopyW = S(84);
            _logsExpandBtnBounds = new Rectangle(d.Right - pad - logExpW, logChipY, logExpW, logChipH);
            _logsCopyBtnBounds = new Rectangle(_logsExpandBtnBounds.Left - S(6) - logCopyW, logChipY, logCopyW, logChipH);
            _logsViewportBounds = new Rectangle(innerX, d.Y + logHdrH + S(4), innerW, Math.Max(S(60), d.Height - logHdrH - S(14)));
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
                Location = new Point(margin, S(578)),
                Size = new Size(contentW, S(278)),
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
                Text = "Ускоритель игр (прямой UDP)",
                Subtitle = "Снижение сетевой задержки и приоритет трафика",
                DpiScale = _dpiScale,
                Checked = true
            };
            _acceleratorToggle.CheckedChanged += OnAcceleratorToggled;
            _advancedPanel.Controls.Add(_acceleratorToggle);

            _minimizeToTrayToggle = new NetPulseToggleSwitch
            {
                Text = "Сворачивать в трей при закрытии",
                Subtitle = "Кнопка × скрывает окно без остановки защиты",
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
                Text = NetPulseBuild.DisplayName + " · " +
                    (WinDivertEngine.UseProactiveDoh
                        ? ("DoH: " + (DohResolver.LastActiveProvider ?? "Авто"))
                        : "DNS: Системный (авто-резерв)") + " · 0 МБ · 0с"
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
            int rowH = S(33);
            int rowStep = S(35);
            int y0 = S(7);

            _autostartToggle.Location = new Point(pad, y0);
            _autostartToggle.Size = new Size(innerW, rowH);

            _acceleratorToggle.Location = new Point(pad, y0 + rowStep);
            _acceleratorToggle.Size = new Size(innerW, rowH);

            _minimizeToTrayToggle.Location = new Point(pad, y0 + rowStep * 2);
            _minimizeToTrayToggle.Size = new Size(innerW, rowH);

            int div1 = y0 + rowH + S(1);
            int div2 = y0 + rowStep + rowH + S(1);
            int div3 = y0 + rowStep * 2 + rowH + S(3);
            _advancedPanel.DividerYPositions = new int[] { div1, div2, div3 };

            int btnY = div3 + S(6);
            int btnGap = S(6);
            int btnW = (innerW - btnGap * 2) / 3;
            int btnH = S(28);

            _probeServicesBtn.Location = new Point(pad, btnY);
            _probeServicesBtn.Size = new Size(btnW, btnH);

            _refreshNetworkBtn.Location = new Point(pad + btnW + btnGap, btnY);
            _refreshNetworkBtn.Size = new Size(btnW, btnH);

            _copyDiagBtn.Location = new Point(pad + (btnW + btnGap) * 2, btnY);
            _copyDiagBtn.Size = new Size(innerW - (btnW + btnGap) * 2, btnH);

            int telY = btnY + btnH + S(6);
            _telemetryLabel.Location = new Point(pad + S(2), telY);
            _telemetryLabel.Size = new Size(innerW - S(4), S(16));

            int logY = telY + S(18);
            int logH = Math.Max(S(64), _advancedPanel.Height - logY - pad);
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
                SelectCubeFace(NetPulseCubeFace.Services, false);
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

        private static string ShortenGameLabel(string game)
        {
            if (string.IsNullOrEmpty(game)) return "";
            return game.Length > 10 ? (game.Substring(0, 9) + "…") : game;
        }

        private string FormatGamePingCompact()
        {
            string game = ShortenGameLabel(_activeGameProcessName);
            bool hasGame = !string.IsNullOrEmpty(game);
            if (!_hasGameProbeResult)
            {
                return hasGame ? game : "—";
            }
            int rtt = _lastGamePingRttMs;
            int jitter = _lastGameJitterMs;
            if (rtt <= 0)
            {
                return hasGame ? (game + " · нет отв.") : "Таймаут";
            }
            if (hasGame)
            {
                return game + " · " + rtt + " мс";
            }
            return jitter >= 1 ? (rtt + " мс ±" + jitter) : (rtt + " мс");
        }

        private string BuildGamePingDetailSubtitle()
        {
            string game = _activeGameProcessName;
            bool hasGame = !string.IsNullOrEmpty(game);
            if (!_hasGameProbeResult)
            {
                return hasGame ? (game + " (активен) · " + NetPulse7Theme.GamesStripSubtitle) : NetPulse7Theme.GamesStripSubtitle;
            }
            string target = string.IsNullOrEmpty(_lastGameProbeTarget) ? "EU" : _lastGameProbeTarget;
            int rtt = _lastGamePingRttMs;
            int jitter = _lastGameJitterMs;
            int loss = _lastGameLossPct;
            string prefix = hasGame ? (game + " · ") : "";
            if (rtt <= 0)
            {
                return prefix + target + " · таймаут" + (loss > 0 ? (" · потери " + loss + "%") : "");
            }
            string method = string.IsNullOrEmpty(_lastGameProbeMethod) ? "ICMP" : _lastGameProbeMethod;
            string s = prefix + target + " (" + method + ") · " + rtt + " мс ±" + jitter;
            if (loss > 0) s += " · потери " + loss + "%";
            return s;
        }

        private void SyncGamesTelemetryTile()
        {
            string compact = FormatGamePingCompact();
            int rtt = _lastGamePingRttMs;
            int loss = _lastGameLossPct;
            bool hasProbe = _hasGameProbeResult;
            bool healthyPing = !hasProbe || (rtt > 0 && rtt < 120 && loss == 0);

            if (!_bypassActive)
            {
                _tileGames.Reset(hasProbe ? compact : "—", BuildGamePingDetailSubtitle());
                if (hasProbe && rtt > 0)
                {
                    _tileGames.LatencyMs = rtt;
                    _tileGames.Health = healthyPing ? TelemetryTileHealth.Healthy : TelemetryTileHealth.Degraded;
                }
                return;
            }
            if (_vpnSyncActive)
            {
                _tileGames.Health = TelemetryTileHealth.Healthy;
                _tileGames.LatencyMs = Math.Max(0, rtt);
                _tileGames.IsAntiCheatWintun = false;
                _tileGames.StatusText = rtt > 0 ? ("VPN · " + rtt + " мс") : "VPN";
                _tileGames.SubText = hasProbe
                    ? (GetVpnSyncDisplayText() + " · " + BuildGamePingDetailSubtitle())
                    : GetVpnSyncDisplayText();
                return;
            }
            if (IsWinDivertRunning())
            {
                _tileGames.Health = healthyPing ? TelemetryTileHealth.Healthy : TelemetryTileHealth.Degraded;
                _tileGames.LatencyMs = Math.Max(0, rtt);
                _tileGames.IsAntiCheatWintun = false;
                _tileGames.StatusText = compact;
                _tileGames.SubText = BuildGamePingDetailSubtitle();
                return;
            }
            if (IsWintunRunning())
            {
                _tileGames.Health = healthyPing ? TelemetryTileHealth.Healthy : TelemetryTileHealth.Degraded;
                _tileGames.LatencyMs = Math.Max(0, rtt);
                _tileGames.IsAntiCheatWintun = true;
                _tileGames.StatusText = compact;
                string acName = _activeAntiCheatName;
                _tileGames.SubText = (_inAntiCheatWintunFallback && !string.IsNullOrEmpty(acName))
                    ? ("Античит (" + acName + ") · " + BuildGamePingDetailSubtitle())
                    : BuildGamePingDetailSubtitle();
                return;
            }

            _tileGames.Health = TelemetryTileHealth.Degraded;
            _tileGames.LatencyMs = Math.Max(0, rtt);
            _tileGames.IsAntiCheatWintun = false;
            _tileGames.StatusText = rtt > 0 ? ("Прокси · " + rtt + " мс") : "Прокси";
            _tileGames.SubText = WinDivertNative.IsAdministrator()
                ? "Ядро не запущено — нажмите «Обновить сеть»"
                : "Нужны права администратора для WinDivert";
        }

        private string BuildActiveStatusMessage()
        {
            if (_vpnSyncActive)
            {
                return GetVpnSyncDisplayText() + " · Обход на паузе";
            }
            if (IsWinDivertRunning())
            {
                string pingTail = (_hasGameProbeResult && _lastGamePingRttMs > 0)
                    ? (" · сеть " + FormatGamePingCompact())
                    : " · 0мс в играх";
                string kTag = GetKernelEngineTag();
                return _acceleratorEnabled
                    ? (kTag + " и ускоритель активны" + pingTail)
                    : (kTag + " активен" + pingTail);
            }
            if (IsWintunRunning())
            {
                string pingTail = (_hasGameProbeResult && _lastGamePingRttMs > 0)
                    ? (" · сеть " + FormatGamePingCompact())
                    : " · прямой UDP";
                if (WinDivertNative.IsWindowsArm64())
                {
                    return "Wintun ARM64 активен" + pingTail;
                }
                if (_inAntiCheatWintunFallback)
                {
                    string acLabel = string.IsNullOrEmpty(_activeAntiCheatName)
                        ? "Wintun (Античит)"
                        : ("Wintun (Античит: " + _activeAntiCheatName + ")");
                    return acLabel + " активен" + pingTail;
                }
                return _acceleratorEnabled
                    ? ("Wintun и ускоритель сети активны" + pingTail)
                    : ("Wintun активен" + pingTail);
            }
            return WinDivertNative.IsAdministrator()
                ? "Резервный прокси активен (обновите сеть для ядра)"
                : "Прокси для браузеров (нажмите «Админ» для ядра)";
        }

        private string BuildActiveTrayTooltip()
        {
            if (!_bypassActive) return NetPulseBuild.DisplayName + " — Выключен";
            if (_vpnSyncActive) return NetPulseBuild.DisplayName + " — " + GetVpnSyncDisplayText();
            if (IsWinDivertRunning()) return NetPulseBuild.DisplayName + " — " + GetKernelEngineTag();
            if (IsWintunRunning()) return NetPulseBuild.DisplayName + " — " + (_inAntiCheatWintunFallback ? WintunAcEngineTag : "Wintun");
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
            if (IsWinDivertRunning())
                return PowerHeroVisualState.ActiveKernel;
            if (IsWintunRunning())
                return PowerHeroVisualState.ActiveGameWintun;
            return PowerHeroVisualState.ActiveFallbackProxy;
        }

        private Color ResolveActiveAccentColor(PowerHeroVisualState state)
        {
            if (state == PowerHeroVisualState.ActiveGameWintun || state == PowerHeroVisualState.ActiveKernel)
                return NetPulse7Theme.Emerald;
            if (state == PowerHeroVisualState.ActiveVpnSync)
                return NetPulse7Theme.Cyan;
            if (state == PowerHeroVisualState.Busy || state == PowerHeroVisualState.ActiveFallbackProxy)
                return NetPulse7Theme.Amber;
            return NetPulse7Theme.TextSecondary;
        }

        private string BuildHeaderStatusPillText(PowerHeroVisualState state)
        {
            if (Volatile.Read(ref _refreshInFlight) != 0) return "ОБНОВЛ";
            if (Volatile.Read(ref _transitionInFlight) != 0) return _bypassActive ? "СТОП" : "ЗАПУСК";
            if (state == PowerHeroVisualState.ActiveVpnSync) return "VPN SYNC";
            if (state == PowerHeroVisualState.ActiveKernel) return "ЯДРО 0МС";
            if (state == PowerHeroVisualState.ActiveGameWintun) return "WINTUN";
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
                model.SubLine = "Сброс DoH, кэша стратегий и пула Telegram";
                model.PowerButtonText = "Ждите";
                return model;
            }

            if (transitioning)
            {
                model.EnginePillText = _bypassActive ? "СТОП" : "ЗАПУСК";
                model.MainTitle = _bypassActive ? "Отключение защиты" : "Запуск ядра WinDivert";
                model.SubLine = _bypassActive
                    ? "Восстановление сетевых параметров Windows"
                    : "Инициализация Kernel WinDivert (0ms) и DoH";
                model.PowerButtonText = "Ждите";
                return model;
            }

            if (state == PowerHeroVisualState.ActiveVpnSync)
            {
                model.EnginePillText = "VPN SYNC";
                model.MainTitle = "Синхронизация с VPN";
                model.SubLine = GetVpnSyncDisplayText() + " · Обход на паузе";
                model.PowerButtonText = "Выключить";
                return model;
            }

            if (state == PowerHeroVisualState.ActiveKernel)
            {
                string doh = DohResolver.LastActiveProvider;
                string dohPart = string.IsNullOrEmpty(doh) ? "DoH" : ("DoH (" + doh + ")");
                model.EnginePillText = "ЯДРО";
                model.MainTitle = "Обход активен";
                model.SubLine = GetKernelEngineTag() + " · " + dohPart;
                model.PowerButtonText = "Выключить";
                return model;
            }

            if (state == PowerHeroVisualState.ActiveGameWintun)
            {
                string doh = DohResolver.LastActiveProvider;
                string dohPart = string.IsNullOrEmpty(doh) ? "DoH" : ("DoH (" + doh + ")");
                model.EnginePillText = "WINTUN";
                model.MainTitle = "Обход активен";
                model.SubLine = GetActiveEngineBadgeTag() + " · " + dohPart;
                model.PowerButtonText = "Выключить";
                return model;
            }

            if (state == PowerHeroVisualState.ActiveFallbackProxy)
            {
                model.EnginePillText = "ПРОКСИ";
                model.MainTitle = "Резервный прокси";
                model.SubLine = WinDivertNative.IsAdministrator()
                    ? "127.0.0.1:10809 · драйвер недоступен"
                    : "127.0.0.1:10809 · нужны права Админ";
                model.PowerButtonText = "Выключить";
                return model;
            }

            model.EnginePillText = "ВЫКЛ";
            model.MainTitle = "Защита выключена";
            model.SubLine = KernelEngineTag + " · авто-Wintun · DoH";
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
                    ? ("Синхронизация с VPN (" + normalized + ") активна — обход поставлен на паузу.")
                    : "VPN отключён — обход восстановлен.");
            }

            SafeBeginInvoke(() =>
            {
                if (_exitingCleanly || IsDisposed) return;
                if (_bypassActive &&
                    (Volatile.Read(ref _transitionInFlight) != 0 || Volatile.Read(ref _refreshInFlight) != 0))
                {
                    Interlocked.Exchange(ref _vpnReconcilePending, 1);
                    return;
                }
                if (_bypassActive &&
                    _vpnSyncActive &&
                    (IsFullParityEngineActive() || SystemProxyManager.IsSystemProxyEnabledByUs))
                {
                    OnEngineLog("Подключён VPN (" + normalized + ") — остановка драйвера обхода во избежание конфликта...");
                    StartBypassAsync(isAutoResume: true);
                    return;
                }
                if (_bypassActive &&
                    !_vpnSyncActive &&
                    WinDivertNative.IsAdministrator() &&
                    !IsFullParityEngineActive())
                {
                    _wintunRecoveryBackoffSec = 0;
                    Interlocked.Exchange(ref _nextWintunRecoveryTicks, 0);
                    OnEngineLog("VPN отключён — автоматический возврат обхода...");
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
                SyncCubeVisualState(instant: false);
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
                RefreshWorkingSetCache(force: false);
                wsMb = _cachedWorkingSetMb;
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
                else if (_bypassActive && IsWinDivertRunning())
                {
                    string wdLabel = (_winDivert != null && _winDivert.IsHyperDesyncActive)
                        ? "HyperDesync 0ms"
                        : ((_winDivert != null && WinDivertEngine.UseUniversalUrgOobProtocol) ? "Unified L4 0ms" : "WinDivert 0ms");
                    _trayHeaderItem.Text = "● " + NetPulseBuild.DisplayName + " · " + wdLabel + " (" + wsMb + " МБ)";
                }
                else if (_bypassActive && IsWintunRunning())
                {
                    _trayHeaderItem.Text = "● " + NetPulseBuild.DisplayName + (_inAntiCheatWintunFallback ? " · Wintun AC (" : " · Wintun (") + wsMb + " МБ)";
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
                    SyncCubeVisualState(instant: true);
                    if (_activeFace == NetPulseCubeFace.Settings) SafeInvalidate(_healthCardBounds);
                });
            });

            if (_autoStartOnLoad && !_bypassActive)
            {
                StartBypassAsync(isAutoResume: false);
            }

            IspFingerprinter.StartBackgroundDiscovery(OnEngineLog);
            CheckBrowserSecureDnsAsync();
        }

        private void CheckBrowserSecureDnsAsync()
        {
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    string detected = DetectBrowserBuiltInDoh();
                    _detectedBrowserSecureDnsHint = detected;
                    if (!string.IsNullOrEmpty(detected))
                    {
                        string prev = Interlocked.Exchange(ref _lastLoggedBrowserSecureDnsHint, detected);
                        if (!string.Equals(prev, detected, StringComparison.Ordinal))
                        {
                            OnEngineLog("Подсказка: в " + detected + " включён Secure DNS (DoH) — при сбоях YouTube/Wintun отключите встроенный DoH в настройках браузера.");
                            SafeInvalidate(_healthCardBounds);
                        }
                    }
                }
                catch { }
            });
        }

        private static string DetectBrowserBuiltInDoh()
        {
            var found = new List<string>(3);
            try
            {
                // Policy-based Secure DNS (HKCU/HKLM)
                string[] policyKeys = new string[]
                {
                    @"SOFTWARE\Policies\Google\Chrome",
                    @"SOFTWARE\Policies\Microsoft\Edge",
                    @"SOFTWARE\Policies\Yandex\YandexBrowser",
                    @"SOFTWARE\Policies\BraveSoftware\Brave"
                };
                string[] policyNames = new string[] { "Chrome", "Edge", "Яндекс Браузер", "Brave" };
                for (int i = 0; i < policyKeys.Length; i++)
                {
                    bool hit = false;
                    foreach (var hive in new[] { Microsoft.Win32.Registry.CurrentUser, Microsoft.Win32.Registry.LocalMachine })
                    {
                        try
                        {
                            using (var k = hive.OpenSubKey(policyKeys[i], false))
                            {
                                if (k == null) continue;
                                string mode = k.GetValue("DnsOverHttpsMode") as string;
                                if (string.Equals(mode, "secure", StringComparison.OrdinalIgnoreCase))
                                {
                                    hit = true;
                                    break;
                                }
                            }
                        }
                        catch { }
                    }
                    if (hit && !found.Contains(policyNames[i])) found.Add(policyNames[i]);
                }

                // Chromium Local State JSON check (lightweight targeted string scan, zero full JSON DOM allocation)
                string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (!string.IsNullOrEmpty(localAppData))
                {
                    var browsers = new KeyValuePair<string, string>[]
                    {
                        new KeyValuePair<string, string>("Chrome", Path.Combine(localAppData, @"Google\Chrome\User Data\Local State")),
                        new KeyValuePair<string, string>("Яндекс Браузер", Path.Combine(localAppData, @"Yandex\YandexBrowser\User Data\Local State")),
                        new KeyValuePair<string, string>("Edge", Path.Combine(localAppData, @"Microsoft\Edge\User Data\Local State")),
                        new KeyValuePair<string, string>("Brave", Path.Combine(localAppData, @"BraveSoftware\Brave-Browser\User Data\Local State"))
                    };
                    for (int i = 0; i < browsers.Length; i++)
                    {
                        string name = browsers[i].Key;
                        if (found.Contains(name)) continue;
                        string path = browsers[i].Value;
                        if (!File.Exists(path)) continue;
                        try
                        {
                            var fi = new FileInfo(path);
                            if (fi.Length <= 0 || fi.Length > 8 * 1024 * 1024) continue;
                            string text = File.ReadAllText(path, Encoding.UTF8);
                            int dohIdx = text.IndexOf("\"dns_over_https\"", StringComparison.Ordinal);
                            if (dohIdx < 0) continue;
                            int endIdx = text.IndexOf('}', dohIdx);
                            if (endIdx <= dohIdx) endIdx = Math.Min(text.Length, dohIdx + 256);
                            string slice = text.Substring(dohIdx, endIdx - dohIdx);
                            if (slice.IndexOf("\"mode\":\"secure\"", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                slice.IndexOf("\"mode\": \"secure\"", StringComparison.OrdinalIgnoreCase) >= 0)
                            {
                                found.Add(name);
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
            return found.Count > 0 ? string.Join(", ", found.ToArray()) : null;
        }

        private void OnFormShown(object sender, EventArgs e)
        {
            ApplyObsidianChromeSafe();
            ApplyWindowHeight(_advancedExpanded);
            ComputeLayoutRectangles();
            BeginInitialStartupOnce();
            UpdateUiRefreshTimerState();
            if (!IsUiPaused && !_hasGameProbeResult)
            {
                ProbeGameTelemetryAsync(force: false);
            }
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
            _uiVisibleForGameProbe = !paused;

            if (paused && _cubeControl != null && !_cubeControl.IsDisposed)
            {
                _cubeControl.PauseAnimations();
            }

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

            // Lightweight 5s game ping/jitter/loss probe ONLY when window is visible & not minimized
            if (_gamePingTimer != null)
            {
                bool shouldRunGamePing = !paused;
                if (shouldRunGamePing && !_gamePingTimer.Enabled)
                {
                    _gamePingTimer.Start();
                }
                else if (!shouldRunGamePing && _gamePingTimer.Enabled)
                {
                    _gamePingTimer.Stop();
                }
            }

            // Strictly animate ONLY while a start/stop/refresh transition is active on the Shield dock -> 0.0% idle CPU!
            if (_pulseTimer != null)
            {
                bool shouldPulse = !paused && busy && (_activeFace == NetPulseCubeFace.Shield);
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

        private void OnGamePingTimerTick(object sender, EventArgs e)
        {
            if (IsUiPaused)
            {
                UpdateUiRefreshTimerState();
                return;
            }
            if (_cubeControl != null && !_cubeControl.IsDisposed && _cubeControl.IsParentOrWindowHiddenOrOccluded())
            {
                return;
            }
            ProbeGameTelemetryAsync(force: false);
        }

        private void ProbeGameTelemetryAsync(bool force)
        {
            if (_exitingCleanly || IsDisposed || !_uiVisibleForGameProbe) return;
            long nowTs = Stopwatch.GetTimestamp();
            long lastTs = Interlocked.Read(ref _lastGamePingAttemptTicks);
            if (!force && lastTs != 0 && (nowTs - lastTs) < Stopwatch.Frequency * 2L)
            {
                return;
            }
            if (Interlocked.CompareExchange(ref _gamePingInFlight, 1, 0) != 0)
            {
                return;
            }
            Interlocked.Exchange(ref _lastGamePingAttemptTicks, nowTs);

            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    if (_exitingCleanly || IsDisposed || !_uiVisibleForGameProbe) return;

                    string detectedGame = null;
                    try { detectedGame = NetworkAccelerator.DetectRunningGameProcess(); } catch { }
                    if (detectedGame != null) detectedGame = detectedGame.Trim();

                    string chosenTarget = null;
                    string probeMethod = "ICMP";
                    int measuredRtt = -1;

                    // Sticky gateway keeps network footprint to 1 tiny ICMP/TCP probe per 5s while visible
                    string stickyIp = _stickyGameGatewayIp;
                    bool stickyTcp = _stickyGameGatewayIsTcp;
                    if (!string.IsNullOrEmpty(stickyIp) &&
                        (!stickyTcp || ((Stopwatch.GetTimestamp() - Interlocked.Read(ref _stickyGameGatewayTcpSinceTicks)) < (60L * Stopwatch.Frequency))))
                    {
                        if (stickyTcp)
                        {
                            probeMethod = "TCP";
                            measuredRtt = TryTcpConnectRttMs(stickyIp, 443, 900);
                        }
                        else
                        {
                            measuredRtt = TryIcmpPingRttMs(stickyIp, 900);
                        }
                        if (measuredRtt > 0)
                        {
                            chosenTarget = stickyIp;
                            _stickyGameGatewayFails = 0;
                        }
                        else
                        {
                            _stickyGameGatewayFails++;
                            if (_stickyGameGatewayFails >= 2)
                            {
                                _stickyGameGatewayIp = null;
                                _stickyGameGatewayIsTcp = false;
                                _stickyGameGatewayFails = 0;
                            }
                        }
                    }
                    else if (stickyTcp)
                    {
                        // Periodically re-probe ICMP gateways after 60s on sticky TCP fallback
                        _stickyGameGatewayIp = null;
                        _stickyGameGatewayIsTcp = false;
                        _stickyGameGatewayFails = 0;
                    }

                    if (measuredRtt <= 0 && string.IsNullOrEmpty(_stickyGameGatewayIp))
                    {
                        int bestRtt = int.MaxValue;
                        string bestIp = null;
                        for (int i = 0; i < GameProbeGateways.Length; i++)
                        {
                            if (_exitingCleanly || !_uiVisibleForGameProbe) return;
                            int r = TryIcmpPingRttMs(GameProbeGateways[i], 900);
                            if (r > 0 && r < bestRtt)
                            {
                                bestRtt = r;
                                bestIp = GameProbeGateways[i];
                            }
                        }
                        if (bestIp != null)
                        {
                            measuredRtt = bestRtt;
                            chosenTarget = bestIp;
                            _stickyGameGatewayIp = bestIp;
                            _stickyGameGatewayIsTcp = false;
                            _stickyGameGatewayFails = 0;
                        }
                        else
                        {
                            // Fallback gateway: 1.1.1.1 ICMP, then non-blocking TCP 443 connect if ICMP blocked
                            int cfIcmp = TryIcmpPingRttMs(GameProbeFallbackIp, 900);
                            if (cfIcmp > 0)
                            {
                                measuredRtt = cfIcmp;
                                chosenTarget = GameProbeFallbackIp;
                                _stickyGameGatewayIp = GameProbeFallbackIp;
                                _stickyGameGatewayIsTcp = false;
                                _stickyGameGatewayFails = 0;
                            }
                            else
                            {
                                int tcpRtt = TryTcpConnectRttMs(GameProbeFallbackIp, 443, 900);
                                if (tcpRtt > 0)
                                {
                                    measuredRtt = tcpRtt;
                                    chosenTarget = GameProbeFallbackIp;
                                    probeMethod = "TCP";
                                    _stickyGameGatewayIp = GameProbeFallbackIp;
                                    _stickyGameGatewayIsTcp = true;
                                    Interlocked.Exchange(ref _stickyGameGatewayTcpSinceTicks, Stopwatch.GetTimestamp());
                                    _stickyGameGatewayFails = 0;
                                }
                                else
                                {
                                    chosenTarget = GameProbeGateways[0];
                                    probeMethod = "ICMP";
                                }
                            }
                        }
                    }

                    bool ok = measuredRtt > 0;
                    int avgRtt = 0;
                    int jitterMs = 0;
                    int lossPct = 0;
                    lock (_gamePingLock)
                    {
                        _gamePingSamples[_gamePingSampleIdx] = ok ? measuredRtt : 0;
                        _gamePingOkSamples[_gamePingSampleIdx] = ok;
                        _gamePingSampleIdx = (_gamePingSampleIdx + 1) % _gamePingSamples.Length;
                        if (_gamePingSampleCount < _gamePingSamples.Length) _gamePingSampleCount++;

                        int okCount = 0;
                        int failCount = 0;
                        int prevOkRtt = -1;
                        int jitterSum = 0;
                        int jitterPairs = 0;
                        int oldestIdx = (_gamePingSampleCount < _gamePingSamples.Length)
                            ? 0
                            : _gamePingSampleIdx;
                        for (int i = 0; i < _gamePingSampleCount; i++)
                        {
                            int idx = (oldestIdx + i) % _gamePingSamples.Length;
                            if (_gamePingOkSamples[idx])
                            {
                                int sample = _gamePingSamples[idx];
                                okCount++;
                                if (prevOkRtt > 0)
                                {
                                    jitterSum += Math.Abs(sample - prevOkRtt);
                                    jitterPairs++;
                                }
                                prevOkRtt = sample;
                            }
                            else
                            {
                                failCount++;
                            }
                        }

                        avgRtt = ok ? measuredRtt : 0;
                        jitterMs = jitterPairs > 0 ? (int)Math.Round((double)jitterSum / jitterPairs) : 0;
                        lossPct = _gamePingSampleCount > 0 ? ((failCount * 100) / _gamePingSampleCount) : 0;
                    }

                    string targetLabel = !string.IsNullOrEmpty(chosenTarget)
                        ? chosenTarget
                        : GameProbeFallbackIp;

                    _activeGameProcessName = detectedGame ?? "";
                    _lastGameProbeTarget = targetLabel;
                    _lastGameProbeMethod = probeMethod;
                    _lastGamePingRttMs = avgRtt;
                    _lastGameJitterMs = jitterMs;
                    _lastGameLossPct = lossPct;
                    _hasGameProbeResult = true;

                    SafeBeginInvoke(() =>
                    {
                        if (_exitingCleanly || IsDisposed) return;
                        SyncGamesTelemetryTile();
                        SyncCubeVisualState(instant: false);
                        if (!IsUiPaused && (_activeFace == NetPulseCubeFace.Games || _activeFace == NetPulseCubeFace.Shield))
                        {
                            SafeInvalidate(_healthCardBounds);
                        }
                    });
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _gamePingInFlight, 0);
                }
            });
        }

        private static int TryIcmpPingRttMs(string hostIp, int timeoutMs)
        {
            try
            {
                using (Ping ping = new Ping())
                {
                    PingReply reply = ping.Send(hostIp, timeoutMs, GameIcmpPayload);
                    if (reply != null && reply.Status == IPStatus.Success)
                    {
                        return Math.Max(1, (int)reply.RoundtripTime);
                    }
                }
            }
            catch { }
            return -1;
        }

        private static int TryTcpConnectRttMs(string hostIp, int port, int timeoutMs)
        {
            Socket sock = null;
            try
            {
                IPAddress ip;
                if (!IPAddress.TryParse(hostIp, out ip)) return -1;
                sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                sock.Blocking = false;
                long startTs = Stopwatch.GetTimestamp();
                try
                {
                    sock.Connect(new IPEndPoint(ip, port));
                }
                catch (SocketException se)
                {
                    if (se.SocketErrorCode != SocketError.WouldBlock &&
                        se.SocketErrorCode != SocketError.InProgress &&
                        se.SocketErrorCode != SocketError.AlreadyInProgress)
                    {
                        return -1;
                    }
                }

                // Zero kernel WaitHandle allocation via Socket.Poll
                bool writable = sock.Poll(timeoutMs * 1000, SelectMode.SelectWrite);
                if (!writable) return -1;
                int err = (int)sock.GetSocketOption(SocketOptionLevel.Socket, SocketOptionName.Error);
                if (err != 0) return -1;
                double ms = (Stopwatch.GetTimestamp() - startTs) * 1000.0 / Stopwatch.Frequency;
                return Math.Max(1, (int)Math.Round(ms));
            }
            catch
            {
                return -1;
            }
            finally
            {
                if (sock != null)
                {
                    try { sock.Close(); } catch { }
                }
            }
        }

        private void OnPulseAnimationTick(object sender, EventArgs e)
        {
            bool busy = Volatile.Read(ref _transitionInFlight) != 0 || Volatile.Read(ref _refreshInFlight) != 0;
            if (IsUiPaused || !busy || _activeFace != NetPulseCubeFace.Shield)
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

            if (RefreshTelemetrySummary() && _healthCardBounds.Width > 2 && _healthCardBounds.Height > 2)
            {
                // Repaint active dock ONLY when displayed telemetry/state actually changed (zero idle GDI+ churn)
                SafeInvalidate(_healthCardBounds);
            }
        }

        private static bool IsTelegramActivityRecent()
        {
            long last = TelegramWssFront.LastTelegramProxyActivityTicks;
            return last > 0 && (DateTime.UtcNow.Ticks - last) <= TimeSpan.FromSeconds(120).Ticks;
        }

        private void UpdateAntiCheatMonitorTimerState()
        {
            System.Threading.Timer t = _acMonitorTimer;
            if (t == null) return;
            try
            {
                if (_exitingCleanly || IsDisposed || !_bypassActive || _vpnSyncActive ||
                    !WinDivertNative.IsAdministrator() || WinDivertNative.IsWindowsArm64())
                {
                    t.Change(Timeout.Infinite, Timeout.Infinite);
                    return;
                }
                if (IsWinDivertRunning())
                {
                    // Primary detection runs inside WinDivertEngine (OnAntiCheatHandoffRequired);
                    // keep only a lightweight 5s safety-net tick here (zero duplicate 250ms SCM / 500ms Toolhelp32 polling).
                    t.Change(DeduplicatedAntiCheatPollIntervalMs, DeduplicatedAntiCheatPollIntervalMs);
                }
                else if (IsWintunRunning())
                {
                    if (_winDivertDriverConflictLatched)
                    {
                        t.Change(Timeout.Infinite, Timeout.Infinite);
                        return;
                    }
                    int interval = WinDivertEngine.IsBootTimeKernelAntiCheatActive() ? 30000 : DeduplicatedAntiCheatPollIntervalMs;
                    t.Change(interval, interval);
                }
                else
                {
                    t.Change(Timeout.Infinite, Timeout.Infinite);
                }
            }
            catch { }
        }

        private void OnRuntimeAntiCheatHandoffRequested(string detectedAc)
        {
            if (_exitingCleanly || IsDisposed || !_bypassActive || _vpnSyncActive) return;
            TriggerAntiCheatHandoffToWintun(string.IsNullOrEmpty(detectedAc) ? "AntiCheat" : detectedAc);
        }

        private void OnAntiCheatMonitorTick(object state)
        {
            if (Interlocked.CompareExchange(ref _acMonitorTickInFlight, 1, 0) != 0)
                return;
            try
            {
                if (_exitingCleanly || IsDisposed || !_bypassActive || _vpnSyncActive)
                    return;
                if (Volatile.Read(ref _transitionInFlight) != 0 || Volatile.Read(ref _refreshInFlight) != 0)
                    return;
                if (!WinDivertNative.IsAdministrator() || WinDivertNative.IsWindowsArm64())
                    return;

                if (IsWinDivertRunning())
                {
                    // Reuse WinDivertEngine's single lightweight probe when active; fall back to a 5s safety check only.
                    string detectedAc = WinDivertEngine.DetectBlockingAntiCheatServicesFast();
                    if (!string.IsNullOrEmpty(detectedAc))
                    {
                        TriggerAntiCheatHandoffToWintun(detectedAc);
                    }
                    return;
                }

                if (IsWintunRunning())
                {
                    if (_winDivertDriverConflictLatched)
                    {
                        Interlocked.Exchange(ref _acClearSinceTicks, 0);
                        return;
                    }
                    // Boot-time Riot Vanguard (vgk) stays loaded until reboot -> stay cleanly on Lean Wintun with zero flapping.
                    if (WinDivertEngine.IsBootTimeKernelAntiCheatActive())
                    {
                        Interlocked.Exchange(ref _acClearSinceTicks, 0);
                        return;
                    }

                    string stillAc = WinDivertEngine.DetectBlockingAntiCheatServicesFast();
                    if (string.IsNullOrEmpty(stillAc))
                    {
                        stillAc = WinDivertEngine.DetectBlockingAntiCheatProcessesFast();
                    }
                    if (!string.IsNullOrEmpty(stillAc))
                    {
                        _activeAntiCheatName = stillAc;
                        Interlocked.Exchange(ref _acClearSinceTicks, 0);
                        return;
                    }

                    long nowTs = Stopwatch.GetTimestamp();
                    long nextRetryTs = Interlocked.Read(ref _nextAcReturnRetryTicks);
                    if (nextRetryTs != 0 && nowTs < nextRetryTs)
                        return;

                    long clearSince = Interlocked.Read(ref _acClearSinceTicks);
                    if (clearSince == 0)
                    {
                        Interlocked.Exchange(ref _acClearSinceTicks, nowTs);
                        if (_inAntiCheatWintunFallback && !string.IsNullOrEmpty(_activeAntiCheatName))
                        {
                            OnEngineLog("Античит завершён — ожидание " + AntiCheatReturnCooldownSeconds + "с перед возвратом на Kernel WinDivert (0ms)...");
                        }
                        return;
                    }

                    long elapsedTicks = nowTs - clearSince;
                    if (elapsedTicks >= (long)AntiCheatReturnCooldownSeconds * Stopwatch.Frequency)
                    {
                        string verifyAc;
                        if (WinDivertEngine.IsActiveGameAntiCheatBlockingWinDivert(out verifyAc))
                        {
                            _activeAntiCheatName = verifyAc;
                            Interlocked.Exchange(ref _acClearSinceTicks, 0);
                            return;
                        }
                        Interlocked.Exchange(ref _acClearSinceTicks, 0);
                        if (!string.IsNullOrEmpty(_activeAntiCheatName))
                        {
                            OnEngineLog("Античит неактивен >= " + AntiCheatReturnCooldownSeconds + "с — возврат на Kernel WinDivert (0ms) без сброса DNS...");
                        }
                        else
                        {
                            OnEngineLog("Повторная проверка запуска Kernel WinDivert (0ms) без сброса DNS...");
                        }
                        SafeBeginInvoke(() =>
                        {
                            if (!_exitingCleanly && !IsDisposed && _bypassActive && !_vpnSyncActive &&
                                IsWintunRunning() &&
                                !_winDivertDriverConflictLatched &&
                                Volatile.Read(ref _transitionInFlight) == 0 && Volatile.Read(ref _refreshInFlight) == 0)
                            {
                                StartBypassAsync(isAutoResume: true);
                            }
                        });
                    }
                }
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _acMonitorTickInFlight, 0);
            }
        }

        private void TriggerAntiCheatHandoffToWintun(string detectedAc)
        {
            if (_exitingCleanly || IsDisposed || !_bypassActive || _vpnSyncActive) return;
            if (Interlocked.CompareExchange(ref _acHandoffQueued, 1, 0) != 0) return;
            if (Interlocked.CompareExchange(ref _transitionInFlight, 1, 0) != 0)
            {
                Interlocked.Exchange(ref _acHandoffQueued, 0);
                return;
            }

            string acName = string.IsNullOrEmpty(detectedAc) ? "AntiCheat" : detectedAc;
            OnEngineLog("Обнаружен античит (" + acName + ") — мгновенная выгрузка WinDivert64.sys и переход на Wintun (без сброса DNS)...");

            ThreadPool.QueueUserWorkItem(_ =>
            {
                bool activeResult = true;
                string statusText = "";
                Color statusClr = NetPulse7Theme.Emerald;
                string trayText = NetPulseBuild.DisplayName + " — " + WintunAcEngineTag;
                try
                {
                    lock (_lifecycleLock)
                    {
                        if (_exitingCleanly || !_bypassActive || _vpnSyncActive) return;

                        if (_winDivert != null && _winDivert.IsRunning)
                        {
                            try { _winDivert.Stop(flushWindowsDnsCache: false); } catch { }
                        }
                        WinDivertEngine.WaitForDriverUnloaded(2000);

                        _inAntiCheatWintunFallback = true;
                        _activeAntiCheatName = acName;
                        Interlocked.Exchange(ref _acClearSinceTicks, 0);

                        string wtErr;
                        string pacErr;
                        if (TryStartWintunFullParity(out wtErr))
                        {
                            if (SystemProxyManager.IsSystemProxyEnabledByUs)
                            {
                                try { SystemProxyManager.DisableSystemProxy(); } catch { }
                            }
                            _engine.Profile = BypassProfile.SmartMultiSplit;
                            activeResult = true;
                            statusText = "Wintun (Античит: " + acName + ") активен · прямой UDP";
                            statusClr = NetPulse7Theme.Emerald;
                            trayText = NetPulseBuild.DisplayName + " — " + WintunAcEngineTag;
                            OnEngineLog("Переход на " + WintunAcEngineTag + " завершён (WinDivert64.sys выгружен, кэш DNS сохранён).");
                        }
                        else if (TryStartSystemPacProxy(out pacErr))
                        {
                            activeResult = true;
                            statusText = "Резервный прокси активен (Античит: " + acName + ")";
                            statusClr = NetPulse7Theme.Amber;
                            trayText = NetPulseBuild.DisplayName + " — Резервный прокси";
                            OnEngineLog("Wintun не поднялся при переходе (" + (wtErr ?? "unknown") + ") — включён резервный прокси.");
                        }
                        else
                        {
                            activeResult = false;
                            statusText = "Ошибка перехода на Wintun: " + (pacErr ?? wtErr ?? "unknown");
                            statusClr = NetPulse7Theme.Rose;
                            trayText = NetPulseBuild.DisplayName + " — Ошибка";
                        }
                    }
                }
                catch (Exception ex)
                {
                    OnEngineLog("[ERR] Ошибка перехода на Wintun для античита: " + ex.Message);
                }
                finally
                {
                    Interlocked.Exchange(ref _transitionInFlight, 0);
                    Interlocked.Exchange(ref _acHandoffQueued, 0);
                }

                SafeBeginInvoke(() =>
                {
                    if (_exitingCleanly || IsDisposed) return;
                    _bypassActive = activeResult;
                    _statusMessage = string.IsNullOrEmpty(statusText) ? BuildActiveStatusMessage() : statusText;
                    _statusColor = statusClr;
                    SyncGamesTelemetryTile();
                    SyncCubeVisualState(instant: false);
                    UpdateDwmBorderAccentSafe();
                    UpdateTrayVisuals();
                    SetTrayText(trayText);
                    UpdateAntiCheatMonitorTimerState();
                    UpdateUiRefreshTimerState();
                    RefreshTelemetrySummary();
                    SafeInvalidate();
                });
            });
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
                    if (IsFullParityEngineActive() || SystemProxyManager.IsSystemProxyEnabledByUs)
                    {
                        OnEngineLog("Watchdog: активен full-tunnel VPN (" + (_vpnSyncName ?? "VPN") + ") — остановка драйвера обхода...");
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

                if (IsFullParityEngineActive())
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

                OnEngineLog("Watchdog: драйвер обхода неактивен — повторный запуск через " + nextBackoff + "с...");
                SafeBeginInvoke(() =>
                {
                    if (!_exitingCleanly && !IsDisposed && _bypassActive && !_vpnSyncActive &&
                        !IsFullParityEngineActive() &&
                        Volatile.Read(ref _transitionInFlight) == 0 && Volatile.Read(ref _refreshInFlight) == 0)
                    {
                        StartBypassAsync(isAutoResume: true);
                    }
                });
            }
            catch { }
        }

        private bool RefreshTelemetrySummary()
        {
            if (IsUiPaused) return false;

            SyncVpnSnapshotLockFree();
            SyncGamesTelemetryTile();
            RefreshWorkingSetCache(force: false);

            EngineHealthSnapshot snap = null;
            try { snap = _engine.GetHealthSnapshot(); } catch { }

            long baseSelfHeal = 0;
            if (snap != null)
            {
                if (snap.WorkingSetMb > 0) _cachedWorkingSetMb = snap.WorkingSetMb;
                _cachedUptimeSeconds = snap.UptimeSeconds;
                _cachedDohProvider = !string.IsNullOrEmpty(snap.DohProvider)
                    ? snap.DohProvider
                    : (DohResolver.LastActiveProvider ?? "Авто");
                _cachedStrategyWins = snap.HostStrategyCacheCount + snap.UserspaceStrategyCacheCount;
                baseSelfHeal = snap.SelfHealCount;
                _cachedSelfHealCount = baseSelfHeal;
                _cachedTcpFlows = snap.ActivePipes;
            }
            else
            {
                _cachedDohProvider = DohResolver.LastActiveProvider ?? "Авто";
            }

            try
            {
                if (_wintun != null && _wintun.IsRunning)
                {
                    _cachedRouteCount = _wintun.DynamicForeignRouteCount;
                    _cachedTcpFlows = _wintun.ActiveTcpFlows;
                    _cachedUdpSessions = _wintun.ActiveUdpSessions;
                    _cachedHyperDesyncActive = false;
                    _cachedHyperArmedIpv4Count = 0;
                    _cachedHyperDesyncWinsCount = 0;
                    _cachedHyperDesyncHedgeWinsCount = 0;
                }
                else if (_winDivert != null && _winDivert.IsRunning)
                {
                    _cachedRouteCount = 0;
                    _cachedUdpSessions = 0;
                    long shLocked = _winDivert.ServerHelloLockedCount;
                    if (shLocked > _cachedStrategyWins && shLocked <= int.MaxValue)
                        _cachedStrategyWins = (int)shLocked;
                    _cachedSelfHealCount = baseSelfHeal + _winDivert.SelfHealCount;
                    _cachedHyperDesyncActive = _winDivert.IsHyperDesyncActive;
                    _cachedHyperArmedIpv4Count = _winDivert.HyperArmedIpv4Count;
                    _cachedHyperDesyncWinsCount = _winDivert.HyperDesyncWinsCount;
                    _cachedHyperDesyncHedgeWinsCount = _winDivert.HyperDesyncHedgeWinsCount;
                }
                else
                {
                    _cachedRouteCount = 0;
                    _cachedUdpSessions = 0;
                    _cachedHyperDesyncActive = false;
                    _cachedHyperArmedIpv4Count = 0;
                    _cachedHyperDesyncWinsCount = 0;
                    _cachedHyperDesyncHedgeWinsCount = 0;
                }
            }
            catch { }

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

            SyncCubeVisualState(instant: false);

            if (_advancedExpanded && _telemetryLabel != null && !_telemetryLabel.IsDisposed)
            {
                long wsMb = _cachedWorkingSetMb;
                string upStr = FormatUptimeShort(_cachedUptimeSeconds);
                string doh = _cachedDohProvider;
                long heals = snap != null ? snap.SelfHealCount : 0;
                string healSuffix = heals > 0 ? (" · Heal:" + heals) : "";

                if (_bypassActive && _vpnSyncActive)
                {
                    _telemetryLabel.Text = string.Format("{0} · {1} · {2} МБ · {3}",
                        NetPulseBuild.DisplayName, GetVpnSyncDisplayText(), wsMb, upStr);
                }
                else
                {
                    _telemetryLabel.Text = string.Format("{0} · {1} · {2} МБ · {3}{4}",
                        NetPulseBuild.DisplayName,
                        WinDivertEngine.UseProactiveDoh ? ("DoH: " + doh) : "DNS: Системный",
                        wsMb, upStr, healSuffix);
                }

                if (_toolTip != null)
                {
                    string tip = (snap != null && !string.IsNullOrEmpty(snap.ActiveStrategySummary)
                        ? snap.ActiveStrategySummary
                        : NetPulseBuild.DisplayName);
                    string secDnsHint = _detectedBrowserSecureDnsHint;
                    if (!string.IsNullOrEmpty(secDnsHint))
                    {
                        tip += "\r\nSecure DNS (DoH) обнаружен в: " + secDnsHint + " — отключите при сбоях YouTube/Wintun.";
                    }
                    if (_hasGameProbeResult && _lastGamePingRttMs > 0)
                    {
                        tip += "\r\nИгровой пинг: " + BuildGamePingDetailSubtitle();
                    }
                    if (!string.Equals(_lastTelemetryTip, tip, StringComparison.Ordinal))
                    {
                        _lastTelemetryTip = tip;
                        _toolTip.SetToolTip(_telemetryLabel, _lastTelemetryTip);
                    }
                }
            }

            string dockKey = BuildActiveDockStateKey();
            if (!string.Equals(_lastDockStateKey, dockKey, StringComparison.Ordinal))
            {
                _lastDockStateKey = dockKey;
                return true;
            }
            return false;
        }

        private string BuildActiveDockStateKey()
        {
            if (_activeFace == NetPulseCubeFace.Settings)
            {
                return "S|" + _cachedWorkingSetMb + "|" + FormatUptimeShort(_cachedUptimeSeconds) + "|" + (_cachedDohProvider ?? "");
            }
            if (_activeFace == NetPulseCubeFace.SystemNet)
            {
                return "N|" + (_bypassActive ? 1 : 0) + "|" + (IsWinDivertRunning() ? 2 : (IsWintunRunning() ? 1 : 0)) + "|" +
                    _cachedWorkingSetMb + "|" + FormatUptimeShort(_cachedUptimeSeconds) + "|" +
                    (_cachedDohProvider ?? "") + "|" + _cachedStrategyWins + "|" + _cachedSelfHealCount + "|" +
                    _cachedRouteCount + "|" + _cachedTcpFlows + "|" + _cachedUdpSessions + "|" +
                    (_cachedHyperDesyncActive ? 1 : 0) + "|" + _cachedHyperArmedIpv4Count + "|" +
                    _cachedHyperDesyncWinsCount + "|" + _cachedHyperDesyncHedgeWinsCount;
            }
            if (_activeFace == NetPulseCubeFace.Shield)
            {
                return "H|" + (_bypassActive ? 1 : 0) + "|" + (_vpnSyncActive ? 1 : 0) + "|" +
                    (IsWinDivertRunning() ? 2 : (IsWintunRunning() ? 1 : 0)) + "|" + (_inAntiCheatWintunFallback ? 1 : 0) + "|" +
                    (_cachedHyperDesyncActive ? 1 : 0) + "|" + _cachedWorkingSetMb + "|" +
                    (_cachedDohProvider ?? "") + "|" +
                    _tileYouTube.Health + "|" + _tileShorts.Health + "|" + _tileSoundCloud.Health + "|" +
                    _tileDiscord.Health + "|" + _tileTelegram.Health + "|" + _tileYouTube.LatencyMs;
            }
            if (_activeFace == NetPulseCubeFace.Services)
            {
                return "V|" + _tileYouTube.StatusText + "|" + _tileShorts.StatusText + "|" +
                    _tileSoundCloud.StatusText + "|" + _tileDiscord.StatusText + "|" + _tileTelegram.StatusText;
            }
            if (_activeFace == NetPulseCubeFace.Games)
            {
                return "G|" + (_bypassActive ? 1 : 0) + "|" + (_vpnSyncActive ? 1 : 0) + "|" +
                    (IsWinDivertRunning() ? 2 : (IsWintunRunning() ? 1 : 0)) + "|" + (_inAntiCheatWintunFallback ? 1 : 0) + "|" + (_acceleratorEnabled ? 1 : 0) + "|" +
                    (_hasGameProbeResult ? 1 : 0) + "|" + _lastGamePingRttMs + "|" + _lastGameJitterMs + "|" +
                    _lastGameLossPct + "|" + (_activeGameProcessName ?? "") + "|" + (_tileGames.StatusText ?? "");
            }
            return "L|" + Volatile.Read(ref _totalLogEventsCount);
        }

        private static string FormatUptimeShort(long upSec)
        {
            if (upSec >= 3600)
                return string.Format("{0}ч {1}м", upSec / 3600, (upSec % 3600) / 60);
            if (upSec >= 60)
                return string.Format("{0}м", upSec / 60);
            return upSec + "с";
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

            _statusMessage = "Запуск Kernel WinDivert (0ms) и сетевого стека...";
            _statusColor = NetPulse7Theme.Amber;
            SetTrayText(NetPulseBuild.DisplayName + " — Запуск...");
            SyncCubeVisualState(instant: false);
            UpdateDwmBorderAccentSafe();
            UpdateUiRefreshTimerState();
            SafeInvalidate();

            ThreadPool.QueueUserWorkItem(_ =>
            {
                bool activeResult = false;
                string statusText = "";
                Color statusClr = NetPulse7Theme.Emerald;
                string trayText = NetPulseBuild.DisplayName + " — " + KernelEngineTag;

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

                        if (WinDivertNative.IsAdministrator())
                        {
                            if (_vpnSyncActive)
                            {
                                if (_winDivert != null && _winDivert.IsRunning)
                                {
                                    try { _winDivert.Stop(flushWindowsDnsCache: false); } catch { }
                                }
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
                                statusText = GetVpnSyncDisplayText() + " · Обход на паузе";
                                statusClr = NetPulse7Theme.Cyan;
                                trayText = NetPulseBuild.DisplayName + " — " + GetVpnSyncDisplayText();
                            }
                            else
                            {
                                NetworkAccelerator.SetVpnPollActive(false);
                                bool isArm64 = WinDivertNative.IsWindowsArm64();
                                string blockingAc = "";
                                bool acBlocking = !isArm64 && WinDivertEngine.IsActiveGameAntiCheatBlockingWinDivert(out blockingAc);
                                string wdErr = null;
                                string wtErr = null;
                                string pacErr = null;

                                // Option C Kernel-First Primary: WinDivert64.sys (native tcpip.sys wire speed, 0ms game overhead)
                                if (!isAutoResume)
                                {
                                    _winDivertDriverConflictLatched = false;
                                    _winDivertDriverConflictRetries = 0;
                                }
                                bool skipWdForLatch = isAutoResume && _winDivertDriverConflictLatched;
                                bool wintunWasAlreadyUp = IsWintunRunning();
                                if (!isArm64 && !acBlocking && !skipWdForLatch && _winDivert != null)
                                {
                                    if (!wintunWasAlreadyUp)
                                    {
                                        try { WintunHybridEngine.CleanupStaleNrptRulesIfPresent(); } catch { }
                                        try { WintunHybridEngine.CleanupStaleAdapterIfPresent(); } catch { }
                                    }

                                    bool wdStarted = _winDivert.IsRunning || _winDivert.Start(KernelBypassMode.Standard, out wdErr);
                                    if (wdStarted)
                                    {
                                        if (IsWintunRunning())
                                        {
                                            try { _wintun.Stop(); } catch { }
                                        }
                                        if (wintunWasAlreadyUp)
                                        {
                                            try { WintunHybridEngine.CleanupStaleNrptRulesIfPresent(); } catch { }
                                            try { WintunHybridEngine.CleanupStaleAdapterIfPresent(); } catch { }
                                        }
                                        if (SystemProxyManager.IsSystemProxyEnabledByUs)
                                        {
                                            try { SystemProxyManager.DisableSystemProxy(); } catch { }
                                        }
                                        _engine.Profile = BypassProfile.SmartMultiSplit;
                                        _inAntiCheatWintunFallback = false;
                                        _activeAntiCheatName = "";
                                        _winDivertDriverConflictLatched = false;
                                        _winDivertDriverConflictRetries = 0;
                                        _acReturnRetryCount = 0;
                                        Interlocked.Exchange(ref _acClearSinceTicks, 0);
                                        Interlocked.Exchange(ref _nextAcReturnRetryTicks, 0);
                                        _wintunRecoveryBackoffSec = 0;
                                        Interlocked.Exchange(ref _nextWintunRecoveryTicks, 0);
                                        activeResult = true;
                                        string kTag = GetKernelEngineTag();
                                        statusText = accelEnabled
                                            ? (kTag + " и ускоритель активны · 0мс в играх")
                                            : (kTag + " активен · 0мс в играх");
                                        statusClr = NetPulse7Theme.Emerald;
                                        trayText = NetPulseBuild.DisplayName + " — " + kTag;
                                        OnEngineLog(kTag + " поднят (нативный tcpip.sys · 0мс в играх · авто-переход при античитах).");
                                    }
                                    else
                                    {
                                        if (_winDivert.IsRunning)
                                        {
                                            try { _winDivert.Stop(flushWindowsDnsCache: false); } catch { }
                                        }
                                        WinDivertEngine.WaitForDriverUnloaded(1500);
                                        int retryNum = Interlocked.Increment(ref _acReturnRetryCount);
                                        int backoffMs = ComputeEacResumeBackoffMs(retryNum);
                                        Interlocked.Exchange(ref _nextAcReturnRetryTicks,
                                            Stopwatch.GetTimestamp() + (long)backoffMs * Stopwatch.Frequency / 1000L);
                                        string liveAcNow;
                                        bool hasLiveAc = WinDivertEngine.IsActiveGameAntiCheatBlockingWinDivert(out liveAcNow);
                                        if (hasLiveAc)
                                        {
                                            acBlocking = true;
                                            blockingAc = liveAcNow;
                                        }
                                        else
                                        {
                                            int conflictTry = Interlocked.Increment(ref _winDivertDriverConflictRetries);
                                            if (conflictTry >= MaxNonAcDriverConflictRetries)
                                            {
                                                _winDivertDriverConflictLatched = true;
                                                OnEngineLog("Kernel WinDivert недоступен (" + (wdErr ?? "unknown") +
                                                    ") — закреплён Lean Wintun без авто-перезапусков (нажмите «Сбросить кэш» для повтора).");
                                            }
                                            else if (IsAntiCheatOrDriverConflict(wdErr))
                                            {
                                                acBlocking = false;
                                            }
                                        }
                                        OnEngineLog("WinDivert не запустился (" + (wdErr ?? "unknown") + ") — переход на Lean Wintun...");
                                    }
                                }

                                // Automatic Lean Wintun Fallback: active kernel anti-cheat (EAC/BE/Vanguard/EA AC), ARM64, or WinDivert error
                                if (!activeResult)
                                {
                                    if (_winDivert != null && _winDivert.IsRunning)
                                    {
                                        try { _winDivert.Stop(flushWindowsDnsCache: false); } catch { }
                                    }
                                    WinDivertEngine.WaitForDriverUnloaded(2000);

                                    _inAntiCheatWintunFallback = acBlocking;
                                    _activeAntiCheatName = acBlocking ? (blockingAc ?? "") : "";
                                    Interlocked.Exchange(ref _acClearSinceTicks, 0);

                                    if (IsWintunRunning() || TryStartWintunFullParity(out wtErr))
                                    {
                                        if (SystemProxyManager.IsSystemProxyEnabledByUs)
                                        {
                                            try { SystemProxyManager.DisableSystemProxy(); } catch { }
                                        }
                                        _engine.Profile = BypassProfile.SmartMultiSplit;
                                        activeResult = true;
                                        _wintunRecoveryBackoffSec = 0;
                                        Interlocked.Exchange(ref _nextWintunRecoveryTicks, 0);
                                        if (isArm64)
                                        {
                                            statusText = "Wintun ARM64 активен · прямой UDP";
                                            trayText = NetPulseBuild.DisplayName + " — Wintun ARM64";
                                            OnEngineLog("Wintun ARM64 поднят (прямой UDP · античиты совместимы).");
                                        }
                                        else if (acBlocking)
                                        {
                                            string acSuffix = string.IsNullOrEmpty(blockingAc) ? "" : (": " + blockingAc);
                                            statusText = "Wintun (Античит" + acSuffix + ") активен · прямой UDP";
                                            trayText = NetPulseBuild.DisplayName + " — " + WintunAcEngineTag;
                                            OnEngineLog(WintunAcEngineTag + " поднят (" + (string.IsNullOrEmpty(blockingAc) ? "драйвер античита" : blockingAc) +
                                                " · авто-возврат на WinDivert через " + AntiCheatReturnCooldownSeconds + "с после выхода).");
                                        }
                                        else
                                        {
                                            statusText = accelEnabled
                                                ? "Wintun и ускоритель сети активны · прямой UDP"
                                                : "Wintun активен · прямой UDP";
                                            trayText = NetPulseBuild.DisplayName + " — Wintun";
                                            OnEngineLog("Lean Wintun поднят (резерв WinDivert · прямой UDP).");
                                        }
                                        statusClr = NetPulse7Theme.Emerald;
                                    }
                                    else if (TryStartSystemPacProxy(out pacErr))
                                    {
                                        try { WintunHybridEngine.CleanupStaleNrptRulesIfPresent(); } catch { }
                                        activeResult = true;
                                        int nextBackoff = _wintunRecoveryBackoffSec <= 0 ? 15 : Math.Min(300, _wintunRecoveryBackoffSec * 2);
                                        _wintunRecoveryBackoffSec = nextBackoff;
                                        Interlocked.Exchange(ref _nextWintunRecoveryTicks, Stopwatch.GetTimestamp() + (long)nextBackoff * Stopwatch.Frequency);
                                        statusText = "Резервный прокси активен (драйвер недоступен)";
                                        statusClr = NetPulse7Theme.Amber;
                                        trayText = NetPulseBuild.DisplayName + " — Резервный прокси";
                                        OnEngineLog("Драйвер обхода не запустился (" + (wtErr ?? wdErr ?? "unknown") + ") — включён резервный прокси (повтор через " + nextBackoff + "с).");
                                    }
                                    else
                                    {
                                        try { WintunHybridEngine.CleanupStaleNrptRulesIfPresent(); } catch { }
                                        statusText = "Ошибка запуска: " + (pacErr ?? wtErr ?? wdErr ?? "проверьте права");
                                        statusClr = NetPulse7Theme.Rose;
                                        trayText = NetPulseBuild.DisplayName + " — Ошибка";
                                    }
                                }
                            }
                        }
                        else
                        {
                            NetworkAccelerator.SetVpnPollActive(false);
                            if (_winDivert != null && _winDivert.IsRunning) _winDivert.Stop(flushWindowsDnsCache: false);
                            if (IsWintunRunning()) _wintun.Stop();
                            string pacErr;
                            if (TryStartSystemPacProxy(out pacErr))
                            {
                                activeResult = true;
                                statusText = "Прокси для браузеров (нажмите «Админ» для ядра WinDivert)";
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
                        _statusMessage = GetVpnSyncDisplayText() + " · Обход на паузе";
                        _statusColor = NetPulse7Theme.Cyan;
                        trayText = NetPulseBuild.DisplayName + " — " + GetVpnSyncDisplayText();
                    }
                    else
                    {
                        _statusMessage = statusText;
                        _statusColor = statusClr;
                    }

                    if (_bypassActive && _vpnSyncActive)
                    {
                        _tileYouTube.Health = TelemetryTileHealth.Healthy;
                        _tileYouTube.LatencyMs = 0;
                        _tileYouTube.StatusText = "VPN";
                        _tileShorts.Health = TelemetryTileHealth.Healthy;
                        _tileShorts.LatencyMs = 0;
                        _tileShorts.StatusText = "VPN";
                        _tileSoundCloud.Health = TelemetryTileHealth.Healthy;
                        _tileSoundCloud.LatencyMs = 0;
                        _tileSoundCloud.StatusText = "VPN";
                        _tileDiscord.Health = TelemetryTileHealth.Healthy;
                        _tileDiscord.LatencyMs = 0;
                        _tileDiscord.StatusText = "VPN";
                        _tileTelegram.Health = TelemetryTileHealth.Healthy;
                        _tileTelegram.LatencyMs = 0;
                        _tileTelegram.StatusText = "VPN";
                    }
                    else if (_bypassActive)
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
                    SyncCubeVisualState(instant: false);

                    UpdateDwmBorderAccentSafe();
                    UpdateTrayVisuals();
                    SetTrayText(trayText);
                    UpdateAntiCheatMonitorTimerState();
                    UpdateUiRefreshTimerState();
                    RefreshTelemetrySummary();
                    SafeInvalidate();

                    if (Interlocked.Exchange(ref _vpnReconcilePending, 0) != 0 && _bypassActive)
                    {
                        SyncVpnSnapshotLockFree();
                        if ((_vpnSyncActive && (IsFullParityEngineActive() || SystemProxyManager.IsSystemProxyEnabledByUs)) ||
                            (!_vpnSyncActive && WinDivertNative.IsAdministrator() && !IsFullParityEngineActive()))
                        {
                            StartBypassAsync(isAutoResume: true);
                            return;
                        }
                    }

                    if (_bypassActive && !_vpnSyncActive)
                    {
                        ProbeServicesAsync(silent: true, initialDelayMs: 600);
                        ProbeGameTelemetryAsync(force: false);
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
            SyncCubeVisualState(instant: false);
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
                        _inAntiCheatWintunFallback = false;
                        _activeAntiCheatName = "";
                        _winDivertDriverConflictLatched = false;
                        _winDivertDriverConflictRetries = 0;
                        _acReturnRetryCount = 0;
                        Interlocked.Exchange(ref _acClearSinceTicks, 0);
                        Interlocked.Exchange(ref _nextAcReturnRetryTicks, 0);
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
                    SyncCubeVisualState(instant: false);
                    UpdateDwmBorderAccentSafe();
                    UpdateTrayVisuals();
                    SetTrayText(NetPulseBuild.DisplayName + " — Выключен");
                    UpdateAntiCheatMonitorTimerState();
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
            SyncCubeVisualState(instant: false);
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
                    // without touching Windows' global OS DNS cache.
                    _engine.ForceRefreshNetworkState();
                    try { NetworkAccelerator.RefreshVpnSymbiosisSnapshotNow(); } catch { }
                    SyncVpnSnapshotLockFree();

                    if (IsWinDivertRunning())
                    {
                        try { _winDivert.ForceRefreshNetworkState(); } catch { }
                    }
                    if (IsWintunRunning())
                    {
                        try { _wintun.ForceRefreshNetworkState(); } catch { }
                    }
                    _winDivertDriverConflictLatched = false;
                    _winDivertDriverConflictRetries = 0;
                    _acReturnRetryCount = 0;
                    Interlocked.Exchange(ref _acClearSinceTicks, 0);
                    Interlocked.Exchange(ref _nextAcReturnRetryTicks, 0);

                    if (_bypassActive && !_vpnSyncActive && WinDivertNative.IsAdministrator() && !IsFullParityEngineActive())
                    {
                        shouldAutoRestoreFullDriver = true;
                    }

                    OnEngineLog("Сеть обновлена: кэш маршрутов, DoH и пул Telegram сброшены.");
                    CheckBrowserSecureDnsAsync();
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
                    SyncCubeVisualState(instant: false);
                    UpdateDwmBorderAccentSafe();
                    UpdateTrayVisuals();
                    SetTrayText(BuildActiveTrayTooltip());
                    UpdateAntiCheatMonitorTimerState();
                    UpdateUiRefreshTimerState();
                    RefreshTelemetrySummary();
                    SafeInvalidate();

                    if (Interlocked.Exchange(ref _vpnReconcilePending, 0) != 0 && _bypassActive)
                    {
                        SyncVpnSnapshotLockFree();
                        if ((_vpnSyncActive && (IsFullParityEngineActive() || SystemProxyManager.IsSystemProxyEnabledByUs)) ||
                            (!_vpnSyncActive && WinDivertNative.IsAdministrator() && !IsFullParityEngineActive()))
                        {
                            StartBypassAsync(isAutoResume: true);
                            return;
                        }
                    }

                    if (_bypassActive && !_vpnSyncActive && string.IsNullOrEmpty(errMsg))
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
                SyncCubeVisualState(instant: false);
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
                    SyncCubeVisualState(instant: false);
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
                    SyncCubeVisualState(instant: false);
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

                // 3. SoundCloud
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

                // 6. Games / Anti-Cheat model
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
            if (_activeFace == NetPulseCubeFace.Games) SafeInvalidate(_healthCardBounds);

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
                    SyncCubeVisualState(instant: false);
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
                string activeEngineName = IsWinDivertRunning()
                    ? GetKernelEngineTag()
                    : (IsWintunRunning() ? GetActiveEngineBadgeTag() : (_bypassActive ? "Fallback Proxy" : "Stopped"));
                sb.AppendLine("Admin: " + WinDivertNative.IsAdministrator() + " | Active: " + _bypassActive +
                    " | Engine: " + activeEngineName + " | WinDivert: " + IsWinDivertRunning() + " | Wintun: " + IsWintunRunning() +
                    " | VPN Sync: " + (_vpnSyncActive ? _vpnSyncName : "no"));
                sb.AppendLine("Services: YouTube=" + _tileYouTube.StatusText +
                    ", Shorts=" + _tileShorts.StatusText +
                    ", SoundCloud=" + _tileSoundCloud.StatusText +
                    ", DiscordVoice=" + _tileDiscord.StatusText +
                    ", Telegram=" + _tileTelegram.StatusText +
                    ", Games=" + _tileGames.StatusText);
                if (snap != null)
                {
                    sb.AppendLine("DNS: " + (WinDivertEngine.UseProactiveDoh ? ("DoH (" + (snap.DohProvider ?? "Auto") + ")") : "Системный (резерв только при NXDOMAIN/подмене)") +
                        " | RAM: " + snap.WorkingSetMb + " MB | Uptime: " + snap.UptimeSeconds + "s | TG Pool: " + snap.TgPoolReadyCount);
                    if (!string.IsNullOrEmpty(snap.ActiveStrategySummary))
                    {
                        sb.AppendLine("Strategy: " + snap.ActiveStrategySummary);
                    }
                }
                if (_wintun != null)
                {
                    sb.AppendLine("Network: Mode=Native | Routes=" + _wintun.DynamicForeignRouteCount +
                        " | TcpFlows=" + _wintun.ActiveTcpFlows +
                        " | UdpSessions=" + _wintun.ActiveUdpSessions +
                        " | StrategyWins=" + _cachedStrategyWins +
                        " | Heals=" + _cachedSelfHealCount);
                }
                if (_winDivert != null)
                {
                    sb.AppendLine("HyperDesync: active=" + _winDivert.IsHyperDesyncActive +
                        " armed=" + _winDivert.HyperArmedIpv4Count +
                        " wins=" + _winDivert.HyperDesyncWinsCount +
                        " hedgeWins=" + _winDivert.HyperDesyncHedgeWinsCount);
                }
                if (_hasGameProbeResult)
                {
                    sb.AppendLine("GamePing: " + BuildGamePingDetailSubtitle() +
                        " | ActiveGame=" + (string.IsNullOrEmpty(_activeGameProcessName) ? "none" : _activeGameProcessName));
                }
                string browserDohHint = _detectedBrowserSecureDnsHint;
                if (!string.IsNullOrEmpty(browserDohHint))
                {
                    sb.AppendLine("BrowserSecureDnsWarning: " + browserDohHint);
                }
                NetworkAccelerator.CoexistenceSnapshot coex = NetworkAccelerator.GetCoexistenceSnapshot();
                if (coex.HasAnything)
                {
                    sb.AppendLine("Coexistence: " + coex.ToSummary());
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
                else
                {
                    lock (_recentLogsLock)
                    {
                        if (_recentLogs.Count > 0)
                        {
                            sb.AppendLine("--- Recent Logs ---");
                            for (int i = 0; i < _recentLogs.Count; i++)
                            {
                                sb.AppendLine(_recentLogs[i]);
                            }
                        }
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

            lock (_recentLogsLock)
            {
                while (_recentLogs.Count >= MaxDockLogs)
                {
                    _recentLogs.RemoveAt(0);
                }
                _recentLogs.Add(formatted);
            }
            Interlocked.Increment(ref _totalLogEventsCount);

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

            // Strictly pause UI log marshaling while minimized to tray or neither Logs dock nor drawer is open
            if (IsUiPaused || (!_advancedExpanded && _activeFace != NetPulseCubeFace.Logs))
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
                if (_exitingCleanly || IsDisposed) return;
                if (_logListBox != null && !_logListBox.IsDisposed)
                {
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
                }
                if (_cubeControl != null && !_cubeControl.IsDisposed)
                {
                    _cubeControl.SetFaceMetricText(NetPulseCubeFace.Logs, Volatile.Read(ref _totalLogEventsCount).ToString());
                }
                if (_activeFace == NetPulseCubeFace.Logs && !IsUiPaused)
                {
                    SafeInvalidate(_healthCardBounds);
                }
            });
        }

        private int HitTestFaceRail(Point pt)
        {
            if (!_railBounds.Contains(pt)) return -1;
            for (int i = 0; i < 6; i++)
            {
                if (_faceRailRects[i].Contains(pt)) return i;
            }
            return -1;
        }

        private int HitTestInteractive(Point pt)
        {
            if (!WinDivertNative.IsAdministrator() && _elevateBounds.Contains(pt)) return 4;
            if (WinDivertNative.IsAdministrator() && _headerRefreshBounds.Contains(pt)) return 7;
            if (HitTestFaceRail(pt) >= 0) return 8;
            if (_drawerToggleBounds.Contains(pt)) return 3;

            if (_activeFace == NetPulseCubeFace.Shield)
            {
                if (_powerBounds.Contains(pt)) return 1;
                if (_shieldServicesChipBounds.Contains(pt)) return 9;
                if (_shieldNetChipBounds.Contains(pt)) return 10;
                if (_telegramBtnBounds.Contains(pt)) return 5;
                if (_probeBtnBounds.Contains(pt)) return 6;
            }
            else if (_activeFace == NetPulseCubeFace.Services)
            {
                if (_servicesHeaderProbeBounds.Contains(pt)) return 11;
                if (_servicesRowsBounds.Contains(pt)) return 2;
            }
            else if (_activeFace == NetPulseCubeFace.Games)
            {
                if (_gamesAccelToggleBounds.Contains(pt)) return 12;
            }
            else if (_activeFace == NetPulseCubeFace.SystemNet)
            {
                if (_netRefreshBtnBounds.Contains(pt)) return 13;
                if (_netProbeBtnBounds.Contains(pt)) return 14;
            }
            else if (_activeFace == NetPulseCubeFace.Settings)
            {
                if (_settingsAutostartBounds.Contains(pt)) return 15;
                if (_settingsTrayBounds.Contains(pt)) return 16;
                if (_settingsCopyDiagBounds.Contains(pt)) return 17;
                if (_settingsOpenDrawerBounds.Contains(pt)) return 18;
            }
            else if (_activeFace == NetPulseCubeFace.Logs)
            {
                if (_logsCopyBtnBounds.Contains(pt)) return 19;
                if (_logsExpandBtnBounds.Contains(pt)) return 20;
            }

            return 0;
        }

        private int HitTestCompactServicesRow(Point pt)
        {
            if (!_servicesRowsBounds.Contains(pt) || _serviceTableRows.Length == 0) return -1;
            int rowH = Math.Max(1, _servicesRowsBounds.Height / _serviceTableRows.Length);
            int idx = (pt.Y - _servicesRowsBounds.Y) / rowH;
            if (idx < 0) return -1;
            if (idx >= _serviceTableRows.Length) return _serviceTableRows.Length - 1;
            return idx;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            int hit = HitTestInteractive(e.Location);
            int railIdx = (hit == 8) ? HitTestFaceRail(e.Location) : -1;
            int row = (hit == 2) ? HitTestCompactServicesRow(e.Location) : -1;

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

            if (hit != _hoverTarget || row != _hoverTableRow || railIdx != _hoverFaceRailIndex)
            {
                _hoverTarget = hit;
                _hoverTableRow = row;
                _hoverFaceRailIndex = railIdx;
                if (hit != 1) _powerPressed = false;
                Cursor = (hit != 0) ? Cursors.Hand : Cursors.Default;
                SafeInvalidate();
            }
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            if (_hoverTarget != 0 || _hoverTableRow != -1 || _hoverFaceRailIndex != -1 || _powerPressed)
            {
                _hoverTarget = 0;
                _hoverTableRow = -1;
                _hoverFaceRailIndex = -1;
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
            else if (hit == 2 || hit == 6 || hit == 11 || hit == 14)
            {
                ProbeServicesAsync(silent: false);
            }
            else if (hit == 3 || hit == 18 || hit == 20)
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
            else if (hit == 7 || hit == 13)
            {
                RefreshNetworkStateAsync();
            }
            else if (hit == 8)
            {
                int railIdx = HitTestFaceRail(e.Location);
                if (railIdx >= 0 && railIdx < 6)
                {
                    SelectCubeFace((NetPulseCubeFace)railIdx, false);
                }
            }
            else if (hit == 9)
            {
                SelectCubeFace(NetPulseCubeFace.Services, false);
            }
            else if (hit == 10)
            {
                SelectCubeFace(NetPulseCubeFace.SystemNet, false);
            }
            else if (hit == 12)
            {
                if (_acceleratorToggle != null && !_acceleratorToggle.IsDisposed)
                {
                    _acceleratorToggle.Checked = !_acceleratorToggle.Checked;
                }
            }
            else if (hit == 15)
            {
                if (_autostartToggle != null && !_autostartToggle.IsDisposed && _autostartToggle.Enabled)
                {
                    _autostartToggle.Checked = !_autostartToggle.Checked;
                }
            }
            else if (hit == 16)
            {
                if (_minimizeToTrayToggle != null && !_minimizeToTrayToggle.IsDisposed)
                {
                    _minimizeToTrayToggle.Checked = !_minimizeToTrayToggle.Checked;
                }
            }
            else if (hit == 17 || hit == 19)
            {
                OnCopyDiagnosticsClicked(this, EventArgs.Empty);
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
            bool focusOnInteractiveChild =
                (ActiveControl is Button) ||
                (ActiveControl is CheckBox) ||
                (ActiveControl is NetPulseToggleSwitch) ||
                (ActiveControl is NetPulsePillButton) ||
                (ActiveControl is ListBox);

            if (!focusOnInteractiveChild && (e.KeyCode == Keys.Space || e.KeyCode == Keys.Enter))
            {
                e.Handled = true;
                ToggleBypassState();
            }
            else if (!focusOnInteractiveChild && e.KeyCode == Keys.Left)
            {
                e.Handled = true;
                SelectCubeFace((NetPulseCubeFace)(((int)_activeFace + 5) % 6), false);
            }
            else if (!focusOnInteractiveChild && e.KeyCode == Keys.Right)
            {
                e.Handled = true;
                SelectCubeFace((NetPulseCubeFace)(((int)_activeFace + 1) % 6), false);
            }
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            if (_exitingCleanly || IsDisposed || Disposing) return;

            if (WindowState == FormWindowState.Minimized && !_restoringFromTray)
            {
                _minimizedToTray = true;
                if (_cubeControl != null && !_cubeControl.IsDisposed)
                {
                    _cubeControl.PauseAnimations();
                }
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
                if (_advancedExpanded || _activeFace == NetPulseCubeFace.Logs) FlushUiLogBatch();
                RefreshTelemetrySummary();
                if (!_hasGameProbeResult) ProbeGameTelemetryAsync(force: false);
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
            if (_healthCardBounds.Width <= 1 || _healthCardBounds.Height <= 1)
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

            // 6-Pill Face Selector Rail synced with 3D Cube
            Color railAccent = ResolveActiveAccentColor(heroModel.State);
            NetPulse7Renderer.DrawCubeFaceRail(
                g,
                _faceRailRects,
                FaceRailLabels,
                (int)_activeFace,
                _hoverFaceRailIndex,
                railAccent,
                _uiRes);

            // Interactive 2D Face Dock Card
            DrawActiveFaceDock(g, heroModel);

            // Bottom Status Line & Collapsible Diagnostics Drawer Toggle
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

        private void DrawActiveFaceDock(Graphics g, PowerHeroRenderModel heroModel)
        {
            Rectangle d = _healthCardBounds;
            if (d.Width <= 12 || d.Height <= 12) return;

            // Flat matte carbon dock container (#141416 + 1px #27272A border)
            NetPulse7Renderer.FillRoundedSolid(g, d, S(8), NetPulse7Theme.CardTop, NetPulse7Theme.CardBorder, _uiRes.SF(1.0f));

            if (_activeFace == NetPulseCubeFace.Shield)
            {
                DrawShieldDock(g, d, heroModel);
            }
            else if (_activeFace == NetPulseCubeFace.Services)
            {
                DrawServicesDock(g, d);
            }
            else if (_activeFace == NetPulseCubeFace.Games)
            {
                DrawGamesDock(g, d, heroModel.State);
            }
            else if (_activeFace == NetPulseCubeFace.SystemNet)
            {
                DrawNetworkDock(g, d);
            }
            else if (_activeFace == NetPulseCubeFace.Settings)
            {
                DrawSettingsDock(g, d);
            }
            else
            {
                DrawLogsDock(g, d);
            }
        }

        private void DrawShieldDock(Graphics g, Rectangle d, PowerHeroRenderModel heroModel)
        {
            // Top Master Toggle Strip (integrated flush into top of Shield dock)
            bool hover = heroModel.IsHovered;
            bool busy = (heroModel.State == PowerHeroVisualState.Busy);
            bool vpnSync = (heroModel.State == PowerHeroVisualState.ActiveVpnSync);
            bool activeWintun = (heroModel.State == PowerHeroVisualState.ActiveGameWintun || heroModel.State == PowerHeroVisualState.ActiveKernel);
            bool fallbackProxy = (heroModel.State == PowerHeroVisualState.ActiveFallbackProxy);
            bool isOn = (heroModel.State != PowerHeroVisualState.Off && !busy);

            int padX = S(14);
            int btnW = S(108);
            int btnH = S(34);
            int btnY = _powerBounds.Y + (_powerBounds.Height - btnH) / 2 + (heroModel.IsPressed ? 1 : 0);
            Rectangle btnRect = new Rectangle(_powerBounds.Right - padX - btnW, btnY, btnW, btnH);

            string btnLabel = !string.IsNullOrEmpty(heroModel.PowerButtonText)
                ? heroModel.PowerButtonText
                : (busy ? "Ждите" : (isOn ? "Выключить" : "Включить"));

            if (busy)
            {
                int dots = ((int)Math.Floor(heroModel.PulsePhase * 3.0f)) % 3 + 1;
                string suffix = dots == 1 ? "." : (dots == 2 ? ".." : "...");
                NetPulse7Renderer.FillRoundedSolid(g, btnRect, S(6), NetPulse7Theme.CardHoverTop, NetPulse7Theme.CardBorder, _uiRes.SF(1.0f));
                g.DrawString(btnLabel + suffix, _uiRes.CtaFont, _uiRes.TextSecondaryBrush, btnRect, _uiRes.CenterFormat);
            }
            else if (isOn)
            {
                Color bFill = heroModel.IsPressed
                    ? NetPulse7Theme.CardTop
                    : (hover ? Color.FromArgb(36, 36, 42) : NetPulse7Theme.CardHoverTop);
                Color bBorder = hover ? Color.FromArgb(82, 82, 91) : NetPulse7Theme.CardBorderHover;
                NetPulse7Renderer.FillRoundedSolid(g, btnRect, S(6), bFill, bBorder, _uiRes.SF(1.0f));
                g.DrawString(btnLabel, _uiRes.CtaFont, _uiRes.TextPrimaryBrush, btnRect, _uiRes.CenterFormat);
            }
            else
            {
                Color bFill = heroModel.IsPressed
                    ? Color.FromArgb(212, 212, 216)
                    : (hover ? Color.FromArgb(255, 255, 255) : NetPulse7Theme.TextPrimary);
                NetPulse7Renderer.FillRoundedSolid(g, btnRect, S(6), bFill, bFill, _uiRes.SF(1.0f));
                g.DrawString(btnLabel, _uiRes.CtaFont, _uiRes.DarkInkBrush, btnRect, _uiRes.CenterFormat);
            }

            int leftX = _powerBounds.X + padX;
            int textAvailW = Math.Max(S(110), btnRect.Left - leftX - S(12));
            Color dotColor = activeWintun
                ? NetPulse7Theme.Emerald
                : (vpnSync
                    ? NetPulse7Theme.Cyan
                    : ((busy || fallbackProxy) ? NetPulse7Theme.Amber : NetPulse7Theme.TextMuted));

            int headlineY = _powerBounds.Y + S(14);
            int headlineH = S(22);
            int dotSz = S(8);
            float dotX = leftX + S(1);
            float dotY = headlineY + (headlineH - dotSz) * 0.5f;
            if (activeWintun || vpnSync || fallbackProxy || busy)
            {
                SolidBrush tint = _uiRes.ResolveGlowBrushForColor(dotColor);
                if (tint != null)
                {
                    float ringPad = _uiRes.SF(3.0f);
                    g.FillEllipse(tint, dotX - ringPad, dotY - ringPad, dotSz + ringPad * 2f, dotSz + ringPad * 2f);
                }
            }
            g.FillEllipse(_uiRes.ResolveBrushForColor(dotColor), dotX, dotY, dotSz, dotSz);

            int titleX = leftX + S(17);
            int titleW = Math.Max(S(90), btnRect.Left - titleX - S(10));
            string mainTitle = string.IsNullOrEmpty(heroModel.MainTitle) ? "Защита выключена" : heroModel.MainTitle;
            Font titleFont = (g.MeasureString(mainTitle, _uiRes.HeroTitleFont).Width <= titleW)
                ? _uiRes.HeroTitleFont
                : _uiRes.HeroTitleCompactFont;
            g.DrawString(mainTitle, titleFont, _uiRes.TextPrimaryBrush,
                new RectangleF(titleX, headlineY, titleW, headlineH), _uiRes.LeftMidTrimFormat);

            string subLine = heroModel.SubLine ?? "";
            Font subFont = (g.MeasureString(subLine, _uiRes.HeroSubFont).Width <= textAvailW)
                ? _uiRes.HeroSubFont
                : _uiRes.HeroMetaFont;
            g.DrawString(subLine, subFont, _uiRes.TextSecondaryBrush,
                new RectangleF(leftX, _powerBounds.Y + S(41), textAvailW, S(18)), _uiRes.LeftMidTrimFormat);

            // Structural hairline below master strip
            g.DrawLine(_uiRes.DividerPen, d.X + S(12), d.Y + S(74), d.Right - S(12), d.Y + S(74));

            // Middle 3-chip live summary row
            string engineVal = !_bypassActive
                ? "Выключен"
                : (_vpnSyncActive
                    ? "VPN Sync"
                    : (IsWinDivertRunning()
                        ? (_cachedHyperDesyncActive ? "HyperDesync · 0мс" : "WinDivert · 0мс")
                        : (IsWintunRunning()
                            ? (_inAntiCheatWintunFallback ? "Wintun · Античит" : "Wintun · прямой")
                            : "Прокси")));
            Color engineClr = !_bypassActive
                ? NetPulse7Theme.TextMuted
                : (_vpnSyncActive ? NetPulse7Theme.Cyan : (IsFullParityEngineActive() ? NetPulse7Theme.Emerald : NetPulse7Theme.Amber));
            DrawSummaryChip(g, _shieldEngineChipBounds, "ДВИЖОК", engineVal, engineClr, false);

            int okCount = 0;
            int totalChecked = 0;
            for (int i = 0; i < _serviceTableRows.Length; i++)
            {
                if (_serviceTableRows[i].Health != TelemetryTileHealth.Unknown) totalChecked++;
                if (_serviceTableRows[i].Health == TelemetryTileHealth.Healthy) okCount++;
            }
            string srvVal = (Volatile.Read(ref _probeInFlight) != 0)
                ? "Проверка..."
                : (totalChecked == 0
                    ? (_bypassActive ? "Готов" : "Ожидание")
                    : (_tileYouTube.LatencyMs > 0 ? (okCount + "/5 · " + _tileYouTube.LatencyMs + " мс") : (okCount + "/5 OK")));
            Color srvClr = totalChecked == 0
                ? NetPulse7Theme.TextSecondary
                : (okCount >= 4 ? NetPulse7Theme.Emerald : NetPulse7Theme.Amber);
            DrawSummaryChip(g, _shieldServicesChipBounds, "СЕРВИСЫ", srvVal, srvClr, _hoverTarget == 9);

            long netRamMb = _cachedWorkingSetMb;
            string netVal = netRamMb > 0 ? (netRamMb + " МБ") : (_bypassActive ? "DoH OK" : "—");
            Color netClr = !_bypassActive
                ? NetPulse7Theme.TextMuted
                : ((netRamMb > 0 && netRamMb <= 50) ? NetPulse7Theme.Emerald : ((netRamMb > 0 && netRamMb <= 85) ? NetPulse7Theme.Cyan : NetPulse7Theme.Amber));
            DrawSummaryChip(g, _shieldNetChipBounds, "СЕТЬ", netVal, netClr, _hoverTarget == 10);

            // Bottom 2-button bar: 1-click Telegram + Probe
            NetPulse7Renderer.DrawTelegramCtaButton(g, _telegramBtnBounds, _hoverTarget == 5, "SOCKS5", _uiRes);
            NetPulse7Renderer.DrawProbeActionButton(g, _probeBtnBounds, _hoverTarget == 6, Volatile.Read(ref _probeInFlight) != 0, _uiRes);
        }

        private void DrawSummaryChip(Graphics g, Rectangle r, string label, string value, Color valueColor, bool hovered)
        {
            if (r.Width <= 8 || r.Height <= 8) return;
            Color fill = hovered ? NetPulse7Theme.CardHoverTop : NetPulse7Theme.BgTop;
            Color border = hovered ? NetPulse7Theme.CardBorderHover : NetPulse7Theme.CardBorder;
            NetPulse7Renderer.FillRoundedSolid(g, r, S(6), fill, border, _uiRes.SF(1.0f));

            int pad = S(8);
            g.DrawString(label, _uiRes.TableHeaderFont, _uiRes.TextMutedBrush,
                new RectangleF(r.X + pad, r.Y + S(5), r.Width - pad * 2, S(13)), _uiRes.LeftMidTrimFormat);

            int dotSz = S(5);
            float dotY = r.Y + S(23) + (S(14) - dotSz) * 0.5f;
            g.FillEllipse(_uiRes.ResolveBrushForColor(valueColor), r.X + pad, dotY, dotSz, dotSz);

            Brush valBr = (valueColor == NetPulse7Theme.TextMuted) ? _uiRes.TextMutedBrush : _uiRes.TextPrimaryBrush;
            g.DrawString(value ?? "", _uiRes.MonoSmallFont, valBr,
                new RectangleF(r.X + pad + dotSz + S(5), r.Y + S(21), Math.Max(S(20), r.Width - pad * 2 - dotSz - S(5)), S(16)),
                _uiRes.LeftMidTrimFormat);
        }

        private void DrawServicesDock(Graphics g, Rectangle d)
        {
            int pad = S(12);
            int hdrH = S(28);
            bool probing = Volatile.Read(ref _probeInFlight) != 0;

            g.DrawString("СЕРВИСЫ · ТЕЛЕМЕТРИЯ", _uiRes.TableHeaderFont, _uiRes.TextMutedBrush,
                new RectangleF(d.X + pad, d.Y, S(180), hdrH), _uiRes.LeftMidTrimFormat);

            // Compact clickable Probe pill in Services dock header
            bool probeHover = (_hoverTarget == 11) && !probing;
            Color pFill = probeHover ? NetPulse7Theme.CardHoverTop : NetPulse7Theme.BgTop;
            Color pBorder = probeHover ? NetPulse7Theme.CardBorderHover : NetPulse7Theme.CardBorder;
            NetPulse7Renderer.FillRoundedSolid(g, _servicesHeaderProbeBounds, S(4), pFill, pBorder, _uiRes.SF(1.0f));
            string pLabel = probing ? "Проверка..." : "Проверить связь";
            g.DrawString(pLabel, _uiRes.MonoSmallFont,
                probing ? _uiRes.TextMutedBrush : (probeHover ? _uiRes.TextPrimaryBrush : _uiRes.TextSecondaryBrush),
                _servicesHeaderProbeBounds, _uiRes.CenterFormat);

            g.DrawLine(_uiRes.DividerPen, d.X + 1, d.Y + hdrH - 1, d.Right - 1, d.Y + hdrH - 1);

            NetPulse7Renderer.DrawCompactServiceDockRows(
                g,
                _servicesRowsBounds,
                _serviceTableRows,
                _hoverTableRow,
                _uiRes);
        }

        private void DrawGamesDock(Graphics g, Rectangle d, PowerHeroVisualState state)
        {
            int pad = S(12);
            int innerW = Math.Max(S(160), d.Width - pad * 2);

            // Header strip: Shield glyph + title + 0ms badge
            RectangleF glyphRect = new RectangleF(d.X + pad, d.Y + S(14), _uiRes.SF(16f), _uiRes.SF(16f));
            Color badgeColor = !_bypassActive
                ? NetPulse7Theme.TextMuted
                : (_vpnSyncActive ? NetPulse7Theme.Cyan : (IsFullParityEngineActive() ? NetPulse7Theme.Emerald : NetPulse7Theme.Amber));
            NetPulse7Icons.DrawServiceGlyph(g, TelemetryTileKind.GamesAntiCheat, glyphRect, badgeColor, _uiRes.Scale);

            int gRtt = _lastGamePingRttMs;
            int gJit = _lastGameJitterMs;
            int gLoss = _lastGameLossPct;
            string gGame = _activeGameProcessName;
            string pillText;
            if (!_bypassActive)
            {
                pillText = gRtt > 0 ? (gRtt + " МС") : "ВЫКЛ";
            }
            else if (_vpnSyncActive)
            {
                pillText = gRtt > 0 ? ("VPN · " + gRtt + " МС") : "VPN SYNC";
            }
            else if (IsWinDivertRunning())
            {
                if (!string.IsNullOrEmpty(gGame) && gRtt > 0)
                    pillText = ShortenGameLabel(gGame).ToUpperInvariant() + " · " + gRtt + " МС";
                else if (gRtt > 0)
                    pillText = gRtt + " МС · ЯДРО";
                else if (_hasGameProbeResult)
                    pillText = "ТАЙМАУТ";
                else
                    pillText = "ЯДРО · 0МС";
            }
            else if (IsWintunRunning())
            {
                if (!string.IsNullOrEmpty(gGame) && gRtt > 0)
                    pillText = ShortenGameLabel(gGame).ToUpperInvariant() + " · " + gRtt + " МС";
                else if (gRtt > 0)
                    pillText = gRtt + " МС · WINTUN";
                else if (_hasGameProbeResult)
                    pillText = "ТАЙМАУТ";
                else
                    pillText = "WINTUN · —";
            }
            else
            {
                pillText = "ПРОКСИ";
            }
            int pillW = S(112);
            int pillH = S(22);
            Rectangle pillRect = new Rectangle(d.Right - pad - pillW, d.Y + S(11), pillW, pillH);
            Color pillFill = !_bypassActive
                ? NetPulse7Theme.BgTop
                : (_vpnSyncActive ? NetPulse7Theme.CyanDeep : (IsFullParityEngineActive() ? NetPulse7Theme.EmeraldDeep : NetPulse7Theme.AmberDeep));
            Color pillBorder = !_bypassActive
                ? NetPulse7Theme.CardBorder
                : (_vpnSyncActive ? NetPulse7Theme.CyanBorder : (IsFullParityEngineActive() ? NetPulse7Theme.EmeraldBorder : NetPulse7Theme.AmberBorder));
            NetPulse7Renderer.FillRoundedSolid(g, pillRect, S(4), pillFill, pillBorder, _uiRes.SF(1.0f));
            g.DrawString(pillText, _uiRes.MonoBadgeFont, _uiRes.ResolveBrushForColor(badgeColor), pillRect, _uiRes.CenterFormat);

            int titleX = d.X + pad + S(22);
            int titleW = Math.Max(S(80), pillRect.Left - titleX - S(8));
            g.DrawString("Игровой маршрут и античиты", _uiRes.HeroTitleCompactFont, _uiRes.TextPrimaryBrush,
                new RectangleF(titleX, d.Y + S(10), titleW, S(24)), _uiRes.LeftMidTrimFormat);

            g.DrawLine(_uiRes.DividerPen, d.X + pad, d.Y + S(42), d.Right - pad, d.Y + S(42));

            // Honest RFC-safe game bypass & anti-cheat compatibility summary
            g.DrawString(_tileGames.SubText ?? NetPulse7Theme.GamesStripSubtitle, _uiRes.TileNameFont, _uiRes.TextPrimaryBrush,
                new RectangleF(d.X + pad, d.Y + S(49), innerW, S(16)), _uiRes.LeftMidTrimFormat);
            g.DrawString("RFC-safe TCP split (0 фейков) для авторизации и игровых API", _uiRes.TileSubFont, _uiRes.TextSecondaryBrush,
                new RectangleF(d.X + pad, d.Y + S(67), innerW, S(15)), _uiRes.LeftMidTrimFormat);
            g.DrawString("Античит-трафик не модифицируется · игровой UDP напрямую (0 джиттера)", _uiRes.TileSubFont, _uiRes.TextMutedBrush,
                new RectangleF(d.X + pad, d.Y + S(82), innerW, S(15)), _uiRes.LeftMidTrimFormat);

            g.DrawLine(_uiRes.RowDividerPen, d.X + pad, d.Y + S(101), d.Right - pad, d.Y + S(101));

            // Interactive Accelerator Toggle directly inside Games dock
            string accTitle = _acceleratorEnabled ? "Ускоритель сети активен" : "Ускоритель игр (выкл)";
            NetPulse7Renderer.DrawDockToggleRow(
                g,
                _gamesAccelToggleBounds,
                accTitle,
                "Приоритет игрового трафика, MMCSS и снижение сетевой задержки",
                _acceleratorEnabled,
                true,
                _hoverTarget == 12,
                _uiRes);

            // Bottom architecture footer pills
            int footY = d.Y + S(150);
            int footH = S(30);
            int gap = S(8);
            int leftW = (innerW - gap) * 60 / 100;
            Rectangle leftBox = new Rectangle(d.X + pad, footY, leftW, footH);
            Rectangle rightBox = new Rectangle(d.X + pad + leftW + gap, footY, innerW - leftW - gap, footH);

            NetPulse7Renderer.FillRoundedSolid(g, leftBox, S(5), NetPulse7Theme.BgTop, NetPulse7Theme.CardBorder, _uiRes.SF(1.0f));
            g.DrawString(GetActiveEngineBadgeTag(), _uiRes.MonoSmallFont, _uiRes.TextSecondaryBrush, leftBox, _uiRes.CenterFormat);

            NetPulse7Renderer.FillRoundedSolid(g, rightBox, S(5), NetPulse7Theme.BgTop, NetPulse7Theme.CardBorder, _uiRes.SF(1.0f));
            string udpText;
            if (gRtt > 0)
            {
                udpText = "UDP: " + gRtt + " мс ±" + gJit + (gLoss > 0 ? (" · -" + gLoss + "%") : "");
            }
            else if (_hasGameProbeResult)
            {
                udpText = "UDP: таймаут";
            }
            else
            {
                udpText = "UDP: " + (_bypassActive ? "прямой" : "штатный");
            }
            Brush udpBr = (gRtt > 0 && gLoss == 0 && gRtt < 120)
                ? _uiRes.EmeraldBrush
                : ((gRtt > 0 || _bypassActive) ? _uiRes.AmberBrush : _uiRes.TextMutedBrush);
            g.DrawString(udpText, _uiRes.MonoSmallFont, udpBr, rightBox, _uiRes.CenterFormat);
        }

        private void DrawNetworkDock(Graphics g, Rectangle d)
        {
            int pad = S(12);
            int innerW = Math.Max(S(160), d.Width - pad * 2);
            bool winDivertUp = IsWinDivertRunning();
            bool wintunUp = IsWintunRunning();
            bool fullEngineUp = winDivertUp || wintunUp;

            // Header strip: pure native network status
            g.DrawString("СЕТЬ · НАТИВНЫЙ ОБХОД", _uiRes.TableHeaderFont, _uiRes.TextMutedBrush,
                new RectangleF(d.X + pad, d.Y + S(6), Math.Max(S(100), innerW - S(94)), S(22)), _uiRes.LeftMidTrimFormat);

            string pillText = !_bypassActive
                ? "ВЫКЛ"
                : (_vpnSyncActive ? "VPN SYNC" : (winDivertUp ? "ЯДРО 0МС" : (wintunUp ? "WINTUN" : "ПРОКСИ")));
            Color pillClr = !_bypassActive
                ? NetPulse7Theme.TextMuted
                : (_vpnSyncActive ? NetPulse7Theme.Cyan : (fullEngineUp ? NetPulse7Theme.Emerald : NetPulse7Theme.Amber));
            Color pillFill = !_bypassActive
                ? NetPulse7Theme.BgTop
                : (_vpnSyncActive ? NetPulse7Theme.CyanDeep : (fullEngineUp ? NetPulse7Theme.EmeraldDeep : NetPulse7Theme.AmberDeep));
            Color pillBorder = !_bypassActive
                ? NetPulse7Theme.CardBorder
                : (_vpnSyncActive ? NetPulse7Theme.CyanBorder : (fullEngineUp ? NetPulse7Theme.EmeraldBorder : NetPulse7Theme.AmberBorder));
            Rectangle pillRect = new Rectangle(d.Right - pad - S(84), d.Y + S(7), S(84), S(20));
            NetPulse7Renderer.FillRoundedSolid(g, pillRect, S(4), pillFill, pillBorder, _uiRes.SF(1.0f));
            g.DrawString(pillText, _uiRes.MonoBadgeFont, _uiRes.ResolveBrushForColor(pillClr), pillRect, _uiRes.CenterFormat);

            g.DrawLine(_uiRes.DividerPen, d.X + pad, d.Y + S(32), d.Right - pad, d.Y + S(32));

            // 2x2 architectural native telemetry cards
            int cellGap = S(6);
            int cellW = (innerW - cellGap) / 2;
            int cellH = S(46);
            int row1Y = d.Y + S(40);
            int row2Y = row1Y + cellH + S(8);

            // Card 1: DoH Provider (surface subtle amber Secure DNS hint if browser built-in DoH is enabled)
            string secDns = _detectedBrowserSecureDnsHint;
            string dohVal = string.IsNullOrEmpty(_cachedDohProvider) ? (DohResolver.LastActiveProvider ?? "Авто") : _cachedDohProvider;
            string dohChipLabel = string.IsNullOrEmpty(secDns) ? "DoH ПРОВАЙДЕР" : "DoH · ВЫКЛ. В БРАУЗЕРЕ";
            Color dohChipColor = !string.IsNullOrEmpty(secDns)
                ? NetPulse7Theme.Amber
                : (_bypassActive ? NetPulse7Theme.Cyan : NetPulse7Theme.TextMuted);
            DrawSummaryChip(g, new Rectangle(d.X + pad, row1Y, cellW, cellH),
                dohChipLabel, dohVal, dohChipColor, false);

            // Card 2: Active Strategy / Wins
            string stratVal = (winDivertUp && _cachedHyperDesyncActive)
                ? ("Hyper W:" + _cachedHyperDesyncWinsCount + (_cachedHyperDesyncHedgeWinsCount > 0 ? (" H:" + _cachedHyperDesyncHedgeWinsCount) : ""))
                : (_cachedStrategyWins > 0
                    ? ("Кэш " + _cachedStrategyWins + (_cachedSelfHealCount > 0 ? (" · H:" + _cachedSelfHealCount) : ""))
                    : (_bypassActive ? "Нативный" : "Ожидание"));
            DrawSummaryChip(g, new Rectangle(d.X + pad + cellW + cellGap, row1Y, innerW - cellW - cellGap, cellH),
                "СТРАТЕГИЯ / WINS", stratVal, _bypassActive ? NetPulse7Theme.Emerald : NetPulse7Theme.TextSecondary, false);

            // Card 3: Routes / Flows
            string flowVal = winDivertUp
                ? (_cachedHyperDesyncActive ? (_cachedHyperArmedIpv4Count + " arm · 0мс") : "0 маршр · Ядро 0мс")
                : (wintunUp
                    ? (_cachedRouteCount + " маршр · " + _cachedTcpFlows + "T/" + _cachedUdpSessions + "U")
                    : (_cachedTcpFlows > 0 ? ("0 маршр · " + _cachedTcpFlows + "T") : "0 маршр · 0 потоков"));
            DrawSummaryChip(g, new Rectangle(d.X + pad, row2Y, cellW, cellH),
                "МАРШРУТЫ / ПОТОКИ", flowVal, fullEngineUp ? NetPulse7Theme.Emerald : NetPulse7Theme.TextSecondary, false);

            // Card 4: RAM / Uptime
            long ramMb = _cachedWorkingSetMb;
            string upStr = FormatUptimeShort(_cachedUptimeSeconds);
            string ramVal = (ramMb > 0 ? (ramMb + " МБ") : "—") + " · " + upStr;
            Color ramClr = (ramMb > 0 && ramMb <= 50)
                ? NetPulse7Theme.Emerald
                : ((ramMb > 0 && ramMb <= 85) ? NetPulse7Theme.Cyan : NetPulse7Theme.Amber);
            DrawSummaryChip(g, new Rectangle(d.X + pad + cellW + cellGap, row2Y, innerW - cellW - cellGap, cellH),
                "ОЗУ / UPTIME", ramVal, ramClr, false);

            // Bottom buttons: Обновить сеть + Проверить
            bool busyRefresh = Volatile.Read(ref _refreshInFlight) != 0 || Volatile.Read(ref _transitionInFlight) != 0;
            bool busyProbe = Volatile.Read(ref _probeInFlight) != 0;
            NetPulse7Renderer.DrawDockActionButton(
                g,
                _netRefreshBtnBounds,
                busyRefresh ? "Обновление..." : "Обновить сеть",
                PillGlyphKind.Refresh,
                _hoverTarget == 13,
                !busyRefresh,
                false,
                _uiRes);
            NetPulse7Renderer.DrawDockActionButton(
                g,
                _netProbeBtnBounds,
                busyProbe ? "Проверка..." : "Проверить",
                PillGlyphKind.Probe,
                _hoverTarget == 14,
                !busyProbe,
                false,
                _uiRes);
        }

        private void DrawSettingsDock(Graphics g, Rectangle d)
        {
            int pad = S(12);
            int innerW = Math.Max(S(160), d.Width - pad * 2);

            bool autoChecked = _autostartToggle != null && !_autostartToggle.IsDisposed && _autostartToggle.Checked;
            bool autoEnabled = _autostartToggle == null || _autostartToggle.IsDisposed || _autostartToggle.Enabled;
            NetPulse7Renderer.DrawDockToggleRow(
                g,
                _settingsAutostartBounds,
                "Автозапуск с Windows",
                "Тихий запуск в системном трее при входе",
                autoChecked,
                autoEnabled,
                _hoverTarget == 15,
                _uiRes);

            g.DrawLine(_uiRes.RowDividerPen, d.X + pad, d.Y + S(46), d.Right - pad, d.Y + S(46));

            NetPulse7Renderer.DrawDockToggleRow(
                g,
                _settingsTrayBounds,
                "Сворачивать в трей",
                "Кнопка × скрывает окно без остановки защиты",
                _minimizeToTrayOnClose,
                true,
                _hoverTarget == 16,
                _uiRes);

            g.DrawLine(_uiRes.RowDividerPen, d.X + pad, d.Y + S(87), d.Right - pad, d.Y + S(87));

            NetPulse7Renderer.DrawDockActionButton(
                g,
                _settingsCopyDiagBounds,
                "Копировать диагностику",
                PillGlyphKind.Copy,
                _hoverTarget == 17,
                true,
                false,
                _uiRes);

            NetPulse7Renderer.DrawDockActionButton(
                g,
                _settingsOpenDrawerBounds,
                _advancedExpanded ? "Скрыть панель" : "Вся панель",
                PillGlyphKind.None,
                _hoverTarget == 18,
                true,
                false,
                _uiRes);

            // Compact RAM / uptime / engine footer bar
            Rectangle footRect = new Rectangle(d.X + pad, d.Y + S(138), innerW, S(42));
            NetPulse7Renderer.FillRoundedSolid(g, footRect, S(6), NetPulse7Theme.BgTop, NetPulse7Theme.CardBorder, _uiRes.SF(1.0f));

            long wsMb = _cachedWorkingSetMb;
            if (wsMb <= 0)
            {
                RefreshWorkingSetCache(force: false);
                wsMb = _cachedWorkingSetMb;
            }
            string upStr = FormatUptimeShort(_cachedUptimeSeconds);
            string line1 = string.Format("{0} · RAM: {1} МБ · Аптайм: {2}", NetPulseBuild.DisplayName, wsMb, upStr);
            string line2 = !string.IsNullOrEmpty(_detectedBrowserSecureDnsHint)
                ? ("Вкл. Secure DNS: " + _detectedBrowserSecureDnsHint + " (лучше выкл.)")
                : (GetActiveEngineBadgeTag() + " · " +
                    (WinDivertEngine.UseProactiveDoh ? ("DoH: " + (_cachedDohProvider ?? "Авто")) : "DNS: Системный") + " · 0% idle UI");

            g.DrawString(line1, _uiRes.MonoSmallFont, _uiRes.TextPrimaryBrush,
                new RectangleF(footRect.X + S(10), footRect.Y + S(5), footRect.Width - S(20), S(16)), _uiRes.LeftMidTrimFormat);
            g.DrawString(line2, _uiRes.MonoSmallFont, _uiRes.TextMutedBrush,
                new RectangleF(footRect.X + S(10), footRect.Y + S(21), footRect.Width - S(20), S(16)), _uiRes.LeftMidTrimFormat);
        }

        private void DrawLogsDock(Graphics g, Rectangle d)
        {
            int pad = S(12);
            int hdrH = S(30);
            int totalLogs = Volatile.Read(ref _totalLogEventsCount);

            g.DrawString("ЖУРНАЛ · " + totalLogs, _uiRes.TableHeaderFont, _uiRes.TextMutedBrush,
                new RectangleF(d.X + pad, d.Y, S(160), hdrH), _uiRes.LeftMidTrimFormat);

            // Copy chip
            bool copyHover = (_hoverTarget == 19);
            NetPulse7Renderer.FillRoundedSolid(g, _logsCopyBtnBounds, S(4),
                copyHover ? NetPulse7Theme.CardHoverTop : NetPulse7Theme.BgTop,
                copyHover ? NetPulse7Theme.CardBorderHover : NetPulse7Theme.CardBorder,
                _uiRes.SF(1.0f));
            g.DrawString("Копировать", _uiRes.MonoSmallFont,
                copyHover ? _uiRes.TextPrimaryBrush : _uiRes.TextSecondaryBrush,
                _logsCopyBtnBounds, _uiRes.CenterFormat);

            // Expand drawer chip
            bool expHover = (_hoverTarget == 20);
            NetPulse7Renderer.FillRoundedSolid(g, _logsExpandBtnBounds, S(4),
                expHover ? NetPulse7Theme.CardHoverTop : NetPulse7Theme.BgTop,
                expHover ? NetPulse7Theme.CardBorderHover : NetPulse7Theme.CardBorder,
                _uiRes.SF(1.0f));
            g.DrawString(_advancedExpanded ? "Свернуть" : "Развернуть", _uiRes.MonoSmallFont,
                expHover ? _uiRes.TextPrimaryBrush : _uiRes.TextSecondaryBrush,
                _logsExpandBtnBounds, _uiRes.CenterFormat);

            // Recessed monospace log console inside Logs dock
            Rectangle vp = _logsViewportBounds;
            g.FillRectangle(_uiRes.LogSurfaceBrush, vp);
            g.DrawRectangle(_uiRes.CardBorderPen, vp.X, vp.Y, vp.Width - 1, vp.Height - 1);

            string[] snapshot;
            lock (_recentLogsLock)
            {
                snapshot = _recentLogs.ToArray();
            }

            if (snapshot.Length == 0)
            {
                g.DrawString("Ожидание событий сети...", _uiRes.MonoSmallFont, _uiRes.TextMutedBrush, vp, _uiRes.CenterFormat);
                return;
            }

            int lineH = Math.Max(S(15), S(16));
            int maxLines = Math.Max(1, (vp.Height - S(8)) / lineH);
            int startIdx = Math.Max(0, snapshot.Length - maxLines);
            int curY = vp.Y + S(4);
            int textX = vp.X + S(7);
            int textW = Math.Max(S(40), vp.Width - S(14));

            for (int i = startIdx; i < snapshot.Length; i++)
            {
                string line = snapshot[i];
                if (string.IsNullOrEmpty(line)) continue;
                Brush fgBrush = ResolveLogLineBrush(line);

                if (line.Length > 4 && line[0] == '[')
                {
                    int closeIdx = line.IndexOf(']');
                    if (closeIdx > 1 && closeIdx <= 14 && closeIdx + 1 < line.Length)
                    {
                        string prefix = line.Substring(0, closeIdx + 1) + " ";
                        string rest = line.Substring(closeIdx + 1).TrimStart();
                        int prefixW = (int)Math.Ceiling(g.MeasureString(prefix, _uiRes.MonoSmallFont).Width);
                        if (prefixW < textW - S(24))
                        {
                            g.DrawString(prefix, _uiRes.MonoSmallFont, _uiRes.TextMutedBrush,
                                new RectangleF(textX, curY, prefixW + S(2), lineH), _uiRes.LeftMidTrimFormat);
                            g.DrawString(rest, _uiRes.MonoSmallFont, fgBrush,
                                new RectangleF(textX + prefixW, curY, Math.Max(S(20), textW - prefixW), lineH), _uiRes.LeftMidTrimFormat);
                            curY += lineH;
                            continue;
                        }
                    }
                }

                g.DrawString(line, _uiRes.MonoSmallFont, fgBrush,
                    new RectangleF(textX, curY, textW, lineH), _uiRes.LeftMidTrimFormat);
                curY += lineH;
            }
        }

        private Brush ResolveLogLineBrush(string line)
        {
            if (line.IndexOf("[ERR]", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("ошибка", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("сбой", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("FAIL", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return _uiRes.RoseBrush;
            }
            if (line.IndexOf("[WARN]", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("таймаут", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("повтор", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("резерв", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("откат", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return _uiRes.AmberBrush;
            }
            if (line.IndexOf("поднят", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("актив", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("восстановлен", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("обновлен", StringComparison.OrdinalIgnoreCase) >= 0 ||
                line.IndexOf("OK", StringComparison.Ordinal) >= 0)
            {
                return _uiRes.EmeraldBrush;
            }
            return _uiRes.TextSecondaryBrush;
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
            _hoverFaceRailIndex = -1;
            _powerPressed = false;
            if (_cubeControl != null && !_cubeControl.IsDisposed)
            {
                _cubeControl.PauseAnimations();
            }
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
            if (_advancedExpanded || _activeFace == NetPulseCubeFace.Logs) FlushUiLogBatch();
            RefreshTelemetrySummary();
            SafeInvalidate();
        }

        private void ShowMainWindow()
        {
            RestoreFromTray();
        }

        // Preview & SelfTest inspection hooks
        public void SelectCubeFaceForPreview(NetPulseCubeFace face, bool instant)
        {
            SyncCubeVisualState(instant: true);
            SelectCubeFace(face, instant);
        }

        public void SetCubeAnglesForPreview(float yawDeg, float pitchDeg)
        {
            if (_cubeControl == null || _cubeControl.IsDisposed) return;
            SyncCubeVisualState(instant: true);
            float yawRad = (float)(yawDeg * Math.PI / 180.0);
            float pitchRad = (float)(pitchDeg * Math.PI / 180.0);
            _cubeControl.SetRotationForTest(yawRad, pitchRad);
            _activeFace = _cubeControl.ActiveFace;
            InvalidateRailAndDock();
        }

        public void SetCubeOpenStateForPreview(bool active, bool vpnSync, bool busy, bool instant)
        {
            if (_cubeControl == null || _cubeControl.IsDisposed) return;
            SyncCubeVisualState(instant: true);
            _cubeControl.SetOpenState(active, vpnSync, busy, instant);
            _cubeControl.SetStateCaption(
                busy ? "БЛОКИРОВКА · ПЕРЕКЛЮЧЕНИЕ" : (!active ? "БЛОКИРОВКА · ЗАКРЫТ" : (vpnSync ? "ОБХОД · VPN SYNC" : "ОБХОД · ЯДРО 0МС")));
            _cubeControl.SetFaceMetricText(NetPulseCubeFace.Shield, busy ? "..." : (!active ? "ВЫКЛ" : (vpnSync ? "VPN" : "ЯДРО")));
        }

        public NetPulseCube3DControl CubeControlForTest { get { return _cubeControl; } }
        public NetPulseCubeFace ActiveCubeFace { get { return _activeFace; } }
        internal ContextMenuStrip TrayMenuForTest { get { return _trayMenu; } }
        internal Rectangle TelegramButtonBoundsForTest { get { return _telegramBtnBounds; } }
        internal Rectangle ShieldNetChipBoundsForTest { get { return _shieldNetChipBounds; } }
        internal Rectangle NetRefreshButtonBoundsForTest { get { return _netRefreshBtnBounds; } }
        internal Rectangle NetProbeButtonBoundsForTest { get { return _netProbeBtnBounds; } }
        public int GamePingMsForTest { get { return _lastGamePingRttMs; } }
        public int GameJitterMsForTest { get { return _lastGameJitterMs; } }
        public int GameLossPctForTest { get { return _lastGameLossPct; } }
        public string ActiveGameProcessForTest { get { return _activeGameProcessName ?? ""; } }
        public long CachedWorkingSetMbForTest { get { return _cachedWorkingSetMb; } }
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
            try
            {
                NetworkAccelerator.TriggerVpnRefreshAsync(false);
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
            if (_winDivert != null)
            {
                _winDivert.OnLogEvent -= OnEngineLog;
                _winDivert.OnAntiCheatHandoffRequired -= OnRuntimeAntiCheatHandoffRequested;
            }
            if (_wintun != null) _wintun.OnLogEvent -= OnEngineLog;

            if (_cubeControl != null)
            {
                try { _cubeControl.PauseAnimations(); } catch { }
                try { _cubeControl.ActiveFaceChanged -= OnCubeActiveFaceChanged; } catch { }
                try { _cubeControl.FacePrimaryActionRequested -= OnCubeFacePrimaryActionRequested; } catch { }
            }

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

            if (_gamePingTimer != null)
            {
                try { _gamePingTimer.Stop(); } catch { }
                try { _gamePingTimer.Tick -= OnGamePingTimerTick; } catch { }
                try { _gamePingTimer.Dispose(); } catch { }
                _gamePingTimer = null;
            }

            System.Threading.Timer watchdogTimer = Interlocked.Exchange(ref _wintunWatchdogTimer, null);
            if (watchdogTimer != null) { try { watchdogTimer.Dispose(); } catch { } }

            System.Threading.Timer acMonitorTimer = Interlocked.Exchange(ref _acMonitorTimer, null);
            if (acMonitorTimer != null) { try { acMonitorTimer.Dispose(); } catch { } }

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
