using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using NetPulse.Bypass;

namespace NetPulse.V6
{
    internal sealed class NetPulseAppContext : ApplicationContext
    {
        private readonly MainForm _form;

        public NetPulseAppContext(MainForm form, bool startMinimized)
        {
            _form = form;
            _form.FormClosed += (s, e) => ExitThread();
            // Ensure handle is created so BeginInvoke from focus/shutdown events works while hidden.
            IntPtr _ = _form.Handle;
            if (startMinimized) _form.HideToTray();
            else _form.ShowAndFocus();
        }
    }

    public static class Program
    {
        private const string SingleInstanceMutexName = @"Global\NetPulseV7SingleInstance";
        private const string FocusEventName = @"Global\NetPulseV7FocusEvent";
        private const string AppVersion = "19.4.4.0";
        private const string EngineTag = "Colexit v19.4 · HyperGate";
        private const int AttachParentProcess = -1;

        private static readonly string AppDataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetPulse");
        private static readonly string ConfigPath = Path.Combine(AppDataDir, "v7-config.json");
        private static readonly string LegacyV6ConfigPath = Path.Combine(AppDataDir, "v6-config.json");

        private static readonly object _configLock = new object();
        private static readonly object _probeLock = new object();
        private static readonly object _coexLock = new object();
        private static readonly object _serviceLock = new object();

        private static NetPulseConfig _config;
        private static StrategyBandit _bandit;
        private static LocalAuthDns _dns;
        private static KernelEngine _kernel;
        private static NetTuner _tuner;
        private static TelegramBridge _tgBridge;
        private static GgcPhantomRacer _ggcRacer;
        private static ProbeService _probes;
        private static MainForm _mainForm;

        private static Dictionary<string, ProbeResult> _lastProbes = new Dictionary<string, ProbeResult>(StringComparer.OrdinalIgnoreCase);
        private static string _lastGameName = "";
        private static string _lastGameIp = "";
        private static int _lastGamePingMs;
        private static int _lastGameJitterMs;
        private static CoexistenceReport _lastCoex = new CoexistenceReport();
        private static int _probeInFlight;
        private static int _shutdownDone;
        private static int _cleanPortSaveScheduled;
        private static DateTime _startUtc;

        private static void ScheduleCoalescedBanditSave()
        {
            if (Interlocked.CompareExchange(ref _cleanPortSaveScheduled, 1, 0) != 0)
                return;
            Task.Run(async () =>
            {
                try { await Task.Delay(1200).ConfigureAwait(false); } catch { }
                Interlocked.Exchange(ref _cleanPortSaveScheduled, 0);
                try
                {
                    if (_bandit != null) _bandit.Save();
                }
                catch { }
            });
        }
        private static volatile bool _running;
        private static volatile bool _userStopped;
        private static volatile bool _acDeferredStart;
        private static volatile string _acDeferredLoggedAc = "";
        private static System.Threading.Timer _acResumeTimer;
        private static int _acResumeTickRunning;
        private static readonly object _acTimerLock = new object();
        private static System.Threading.Timer _coexistGuardTimer;
        private static System.Threading.Timer _coexScanTimer;
        private static int _initialTab;
        private static int _conflictPaused;
        private static int _conflictTicks;
        private static int _coexistGuardRunning;
        private static int _coexScanRunning;
        private static volatile bool _browserRestartHint = true;
        private static volatile bool _browserRestartLatchedOff;
        private static volatile bool _initialCoexScanDone;
        private static EventWaitHandle _focusEvent;
        private static ManualResetEvent _stopWaitEvent;
        private static Thread _focusThread;
        private static Task _startupApexTask;
        private static long _lastPostProbeApexCheckTicks;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AttachConsole(int dwProcessId);

        [STAThread]
        public static int Main(string[] args)
        {
            try
            {
                try { Process.GetCurrentProcess().PriorityClass = ProcessPriorityClass.High; }
                catch { try { Process.GetCurrentProcess().PriorityClass = ProcessPriorityClass.AboveNormal; } catch { } }
                try { System.Runtime.GCSettings.LatencyMode = System.Runtime.GCLatencyMode.SustainedLowLatency; } catch { }
                int minT = Math.Max(32, Math.Min(64, Environment.ProcessorCount * 4));
                ThreadPool.SetMinThreads(minT, minT);
                ServicePointManager.DefaultConnectionLimit = 1024;
                ServicePointManager.Expect100Continue = false;
                ServicePointManager.UseNagleAlgorithm = false;
                ServicePointManager.SecurityProtocol =
                    SecurityProtocolType.Tls12 | (SecurityProtocolType)12288;
                AppContext.SetSwitch("Switch.System.Net.DontEnableSystemDefaultTlsVersions", false);
            }
            catch { }
            args = args ?? new string[0];

#if NETPULSE_SELFTEST
            if (HasFlag(args, "--selftest"))
                return SelfTestSuite.RunAll();
#endif

            if (HasFlag(args, "--status"))
                return PrintLiveStatus();

            bool replaceRequested = HasFlag(args, "--replace");
            if (replaceRequested)
                TryGracefulReplaceExisting();

            Mutex mutex = null;
            bool createdNew = false;
            int maxAttempts = replaceRequested ? 25 : 2;
            for (int attempt = 0; attempt < maxAttempts; attempt++)
            {
                bool isNew;
                Mutex m = new Mutex(true, SingleInstanceMutexName, out isNew);
                if (isNew)
                {
                    mutex = m;
                    createdNew = true;
                    break;
                }
                try { m.Dispose(); } catch { }
                if (!replaceRequested) break;
                Thread.Sleep(150);
            }

            if (!createdNew)
            {
                // Single-instance focus: wake the running NetPulse v7.0 instead of hard-killing or showing an error.
                SignalRunningInstanceFocus();
                return 0;
            }

            using (mutex)
            {
                _startUtc = DateTime.UtcNow;
                _config = LoadConfig();
                ApplyCliOverrides(_config, args);
                // Unified single adaptive mode (Colexit HyperFlow handles RKN, whitelist SNI, games, and VPN symbiosis automatically).
                _config.Mode = BypassMode.Auto;
                IpUtil.SetCustomDomainRules(_config.CustomBypassDomains, _config.CustomExcludeDomains);

                try { _config.AutoStart = NetTuner.IsWindowsAutoStartEnabled(); } catch { }
                NetTuner.EnableHighResTimers();

                RingLog.AppendStartupLog("Starting NetPulse v19.4 Colexit HyperGate (" + AppVersion + ", pid=" + Process.GetCurrentProcess().Id +
                    ", mode=" + _config.Mode + ", min=" + _config.StartMinimized + ")");

                _bandit = new StrategyBandit();
                _bandit.Load();
                _dns = new LocalAuthDns();
                _tuner = new NetTuner();
                _tgBridge = new TelegramBridge(
                    _config,
                    _dns,
                    BuildSnapshot,
                    onFocusRequested: () => { if (_mainForm != null) _mainForm.ShowAndFocus(); },
                    onShutdownRequested: () => { if (_mainForm != null) _mainForm.RequestCleanExit(); },
                    onTabRequested: idx => { if (_mainForm != null) _mainForm.SelectTab(idx); });
                // Optional Relay URI works cleanly on local SOCKS5/HTTP listeners when configured.
                _tgBridge.UpdateRelayUri(_config.RelayUri ?? "");

                _ggcRacer = new GgcPhantomRacer(_config);
                _ggcRacer.OnCleanPortLearned = (ip, port, ttl) =>
                {
                    if (_bandit != null && _bandit.RecordCleanGgcPort(ip, port, ttl))
                        ScheduleCoalescedBanditSave();
                };
                _ggcRacer.OnCleanPortEvicted = (ip, port) =>
                {
                    if (_bandit != null && _bandit.RemoveCleanGgcPort(ip, port))
                        ScheduleCoalescedBanditSave();
                };

                _kernel = new KernelEngine(_config, _bandit, _dns, _tgBridge, _ggcRacer);
                _probes = new ProbeService(_config, _dns);

                AppDomain.CurrentDomain.ProcessExit += (s, e) => ShutdownAll();
                Application.ApplicationExit += (s, e) => ShutdownAll();
                try { Console.CancelKeyPress += (s, e) => { e.Cancel = true; ShutdownAll(); }; } catch { }

                StartFocusListener();
                TryReplaceOrphanOrLegacyNetpulses();
                StartServices();

                // Background coexistence scan (45s) and conflict auto-mutex guard (15s) off the UI thread.
                _coexistGuardTimer = new System.Threading.Timer(_ => CoexistenceGuardTick(), null, 1200, 15000);
                _coexScanTimer = new System.Threading.Timer(_ => CoexistenceScanTick(), null, 2000, 45000);

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);

                var callbacks = new MainFormCallbacks
                {
                    GetSnapshot = BuildSnapshot,
                    SetActive = SetActive,
                    SetMode = SetMode,
                    SetRelay = SetRelay,
                    SaveDomainRules = SaveDomainRules,
                    SaveConfig = () => SaveConfig(_config),
                    SetNetBoost = SetNetBoost,
                    SetAutoStart = SetAutoStart,
                    RunProbes = () => TriggerProbesAsync(false),
                    ResetCaches = ResetCaches,
                    CloseOtherInstances = CloseOtherNetpulses,
                    SaveAndExit = () => { SaveConfig(_config); ShutdownAll(); Application.Exit(); }
                };

                _mainForm = new MainForm(_config, callbacks);
                if (_initialTab > 0) _mainForm.SelectTab(_initialTab);
                var appContext = new NetPulseAppContext(_mainForm, _config.StartMinimized);

                TriggerProbesAsync(true);
                Application.Run(appContext);

                SaveConfig(_config);
                ShutdownAll();
                return 0;
            }
        }

        private static void StartFocusListener()
        {
            try
            {
                bool created;
                _focusEvent = new EventWaitHandle(false, EventResetMode.AutoReset, FocusEventName, out created);
                _stopWaitEvent = new ManualResetEvent(false);
                _focusThread = new Thread(() =>
                {
                    var handles = new WaitHandle[] { _focusEvent, _stopWaitEvent };
                    while (true)
                    {
                        int idx;
                        try { idx = WaitHandle.WaitAny(handles); }
                        catch { break; }
                        if (idx == 0)
                        {
                            var f = _mainForm;
                            if (f != null && !f.IsDisposed) f.ShowAndFocus();
                        }
                        else break;
                    }
                })
                {
                    IsBackground = true,
                    Name = "NetPulse.FocusListener"
                };
                _focusThread.Start();
            }
            catch { }
        }

        private static void SignalRunningInstanceFocus()
        {
            try
            {
                EventWaitHandle ev;
                if (EventWaitHandle.TryOpenExisting(FocusEventName, out ev))
                {
                    using (ev) { ev.Set(); }
                }
            }
            catch { }

            for (int port = 10809; port <= 10825; port++)
            {
                if (TryPostControlEndpoint(port, "/focus", 1500)) return;
            }
        }

        private static void TryGracefulReplaceExisting()
        {
            bool sentShutdown = false;
            for (int port = 10809; port <= 10825; port++)
            {
                if (TryPostControlEndpoint(port, "/shutdown", 1500))
                    sentShutdown = true;
            }

            if (sentShutdown)
            {
                int start = Environment.TickCount;
                while ((Environment.TickCount - start) < 3000)
                {
                    if (CountOtherNetpulses() == 0) return;
                    Thread.Sleep(150);
                }
            }

            // Gracefully close any other NetPulse* (including older/renamed copies like "NetPulse (3)") under explicit --replace.
            int selfPid = Process.GetCurrentProcess().Id;
            Process[] all;
            try { all = Process.GetProcesses(); } catch { return; }
            var targets = new List<Process>();
            foreach (var p in all)
            {
                try
                {
                    if (p.Id == selfPid) { p.Dispose(); continue; }
                    string name = p.ProcessName ?? "";
                    if (!WinDivertNative.IsNetPulseProcessName(name))
                    {
                        p.Dispose();
                        continue;
                    }
                    targets.Add(p);
                }
                catch { try { p.Dispose(); } catch { } }
            }

            foreach (var p in targets)
            {
                try
                {
                    try { p.CloseMainWindow(); } catch { }
                    int sw = Environment.TickCount;
                    while (!p.HasExited && (Environment.TickCount - sw) < 2500)
                        Thread.Sleep(100);
                    if (!p.HasExited) { try { p.Kill(); } catch { } p.WaitForExit(1500); }
                }
                catch { }
                finally { try { p.Dispose(); } catch { } }
            }
            if (targets.Count > 0) Thread.Sleep(350);
        }

        private static void TryReplaceOrphanOrLegacyNetpulses()
        {
            // Called only while holding Global\NetPulseV7SingleInstance, so any other live NetPulse* process
            // is either a legacy v5/v6 instance (e.g. "NetPulse (3)") or an orphaned process without the v7 mutex.
            int selfPid;
            using (var cur = Process.GetCurrentProcess()) selfPid = cur.Id;
            DateTime nowUtc = DateTime.UtcNow;
            Process[] all;
            try { all = Process.GetProcesses(); } catch { return; }

            var targets = new List<Process>();
            var closedNames = new List<string>();
            foreach (var p in all)
            {
                try
                {
                    if (p.Id == selfPid) { p.Dispose(); continue; }
                    string name = p.ProcessName ?? "";
                    if (!WinDivertNative.IsNetPulseProcessName(name))
                    {
                        p.Dispose();
                        continue;
                    }
                    bool isShortLived = false;
                    try
                    {
                        if ((nowUtc - p.StartTime.ToUniversalTime()).TotalMilliseconds < 1500.0)
                            isShortLived = true;
                    }
                    catch { }
                    if (isShortLived)
                    {
                        p.Dispose();
                        continue;
                    }
                    targets.Add(p);
                    closedNames.Add(name + " (pid " + p.Id + ")");
                }
                catch { try { p.Dispose(); } catch { } }
            }

            if (targets.Count == 0) return;

            bool sentShutdown = false;
            for (int port = 10809; port <= 10825; port++)
            {
                if (TryPostControlEndpoint(port, "/shutdown", 800))
                    sentShutdown = true;
            }
            if (sentShutdown)
            {
                int start = Environment.TickCount;
                while ((Environment.TickCount - start) < 1500)
                {
                    bool anyAlive = false;
                    for (int i = 0; i < targets.Count; i++)
                    {
                        try { if (!targets[i].HasExited) anyAlive = true; } catch { }
                    }
                    if (!anyAlive) break;
                    Thread.Sleep(100);
                }
            }

            foreach (var p in targets)
            {
                try
                {
                    bool exited = false;
                    try { exited = p.HasExited; } catch { }
                    if (!exited)
                    {
                        try { p.CloseMainWindow(); } catch { }
                        int sw = Environment.TickCount;
                        while ((Environment.TickCount - sw) < 2000)
                        {
                            try { if (p.HasExited) { exited = true; break; } } catch { exited = true; break; }
                            Thread.Sleep(100);
                        }
                    }
                    if (!exited)
                    {
                        try { p.Kill(); } catch { }
                        try { p.WaitForExit(1500); } catch { }
                    }
                }
                catch { }
                finally { try { p.Dispose(); } catch { } }
            }

            Thread.Sleep(350);
            RingLog.Info("Авто-замена устаревшего/фонового NetPulse (" + string.Join(", ", closedNames.ToArray()) + ") — запуск Colexit v19.4");
        }

        private static bool TryPostControlEndpoint(int port, string path, int timeoutMs)
        {
            try
            {
                var req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + port + path);
                req.Method = "POST";
                req.ContentLength = 0;
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                req.Proxy = null;
                using (var resp = (HttpWebResponse)req.GetResponse())
                {
                    return (int)resp.StatusCode >= 200 && (int)resp.StatusCode < 300;
                }
            }
            catch { return false; }
        }

        private static void StartServices()
        {
            NetTuner.EnableHighResTimers();
            if (_config.EnableNetBoost)
            {
                try { _tuner.Apply(); } catch (Exception ex) { RingLog.Info("NetBoost: " + ex.Message); }
            }
            try { DecoyRings.WarmSync(8, 4); } catch { }
            IspTopology topo = null;
            try
            {
                topo = _bandit.DetectTopology(false);
                if (topo != null && !string.IsNullOrEmpty(topo.LocalIp))
                {
                    uint ip = IpUtil.ParseIpv4Be(topo.LocalIp);
                    if (ip != 0 && !IpUtil.IsPrivateOrLoopback(ip))
                    {
                        uint pfx = IpUtil.Slash24(ip);
                        _dns.SetLocalIspPrefix(new[] { (byte)(pfx >> 24), (byte)(pfx >> 16), (byte)(pfx >> 8), (byte)0 });
                    }
                }
            }
            catch (Exception ex) { RingLog.Info("Topology: " + ex.Message); }

            // Start TelegramBridge BEFORE KernelEngine so _config.TgWssPort is finalized before Plane 2 opens TelegramFilter.
            try { _tgBridge.SetProxyEnabled(true); _tgBridge.Start(); } catch (Exception ex) { RingLog.Info("TelegramBridge: " + ex.Message); }
            if (_config.EnableGgcPhantomRace && _ggcRacer != null)
            {
                try { _ggcRacer.Start(); } catch (Exception ex) { RingLog.Info("GgcPhantomRacer: " + ex.Message); }
            }
            try { if (_kernel != null) _kernel.SeedLocalGgcIps(topo != null ? topo.LocalGgcIps : null); } catch { }
            try { if (_ggcRacer != null && topo != null && topo.CleanGgcPorts != null) _ggcRacer.SeedCleanSrcPorts(topo.CleanGgcPorts); } catch { }
            try { _running = _kernel.Start(); } catch (Exception ex) { _running = false; RingLog.Info("KernelEngine: " + ex.Message); }
            if (_running)
            {
                ClearAntiCheatDeferredState();
                if (_config.EnableGgcPhantomRace && _ggcRacer != null)
                {
                    try { _ggcRacer.StartCleanPortRadar(); } catch (Exception ex) { RingLog.Info("GgcCleanPortRadar: " + ex.Message); }
                }
            }
            else if (_kernel != null && _kernel.LastStartBlockedByAntiCheat)
            {
                EnsureAntiCheatResumeTimer(WinDivertNative.DetectBlockingAntiCheats());
            }

            try { _dns.PreWarmTldsAsync(); } catch { }
            try { _dns.PreWarmServiceZonesAsync(); } catch { }
            try { _dns.DetectPublicIspPrefixAsync(); } catch { }
            _startupApexTask = Task.Run(() =>
            {
                try
                {
                    uint deadIp, healthyIp;
                    if (_running && _dns != null && _kernel != null &&
                        _dns.EnsureFastHealthyEdge(ProbeService.InstagramProbeHost, 1000, out deadIp, out healthyIp) &&
                        deadIp != 0 && healthyIp != 0)
                    {
                        _kernel.RegisterSynBlackholeEdgeRedirect(ProbeService.InstagramProbeHost, deadIp, healthyIp, true, true);
                    }
                }
                catch { }
            });

            CoexistenceScanTick();

            var coex = GetLastCoexSnapshot();
            if (coex.OtherNetPulseApps != null && coex.OtherNetPulseApps.Count > 0)
            {
                RingLog.Info("ВНИМАНИЕ: запущены другие NetPulse (" + string.Join(", ", coex.OtherNetPulseApps.ToArray()) +
                    "). Colexit ставит ядро на паузу для исключения конфликтов.");
                if (_running)
                {
                    _conflictPaused = 1;
                    _kernel.SetL4Paused(true);
                }
            }

            RingLog.Info(string.Format("Colexit v19.4 · HyperGate {0} · Единый прозрачный режим (без прокси)",
                _running ? "активен" : "ожидание"));
        }

        private static void SetActive(bool active)
        {
            lock (_serviceLock)
            {
                if (Volatile.Read(ref _shutdownDone) != 0) return;
                if (active == _running && (!active || _kernel.IsL4Running)) return;
                if (active)
                {
                    _userStopped = false;
                    try { _tgBridge.SetProxyEnabled(true); _tgBridge.Start(); } catch { }
                    if (_config.EnableGgcPhantomRace && _ggcRacer != null)
                    {
                        try { _ggcRacer.Start(); } catch (Exception ex) { RingLog.Info("GgcPhantomRacer: " + ex.Message); }
                    }
                    try { _running = _kernel.Start(); } catch { _running = false; }
                    if (_running)
                    {
                        ClearAntiCheatDeferredState();
                        if (_config.EnableGgcPhantomRace && _ggcRacer != null)
                        {
                            try { _ggcRacer.StartCleanPortRadar(); } catch (Exception ex) { RingLog.Info("GgcCleanPortRadar: " + ex.Message); }
                        }
                    }
                    else if (_kernel != null && _kernel.LastStartBlockedByAntiCheat)
                    {
                        EnsureAntiCheatResumeTimer(WinDivertNative.DetectBlockingAntiCheats());
                    }
                    if (_running && CountOtherNetpulses() > 0)
                    {
                        _conflictPaused = 1;
                        _kernel.SetL4Paused(true);
                    }
                    RingLog.Info(_running ? "Защита включена (Colexit v19.4 · HyperGate)" : "Запуск ядра не удался");
                    if (!_running && CountOtherNetpulses() > 0)
                        RingLog.Info("Обнаружен другой запущенный NetPulse — закройте его через меню трея («Закрыть другие NetPulse»).");
                }
                else
                {
                    _userStopped = true;
                    ClearAntiCheatDeferredState();
                    // Keep TelegramBridge control HTTP endpoints (/status, /focus, /shutdown, /tab) alive!
                    try { _kernel.Stop(); } catch { }
                    try { if (_ggcRacer != null) _ggcRacer.Stop(); } catch { }
                    try { _tgBridge.SetProxyEnabled(false); } catch { }
                    _running = false;
                    RingLog.Info("Защита остановлена (control API активен)");
                }
            }
        }

        private static void SetMode(BypassMode mode)
        {
            _config.Mode = BypassMode.Auto;
            try { _kernel.UpdateMode(BypassMode.Auto); } catch { }
            SaveConfig(_config);
            RingLog.Info("Единый авто-режим Colexit v19.4 · HyperGate активен");
        }

        private static void SetNetBoost(bool enabled)
        {
            _config.EnableNetBoost = enabled;
            try
            {
                if (enabled) _tuner.Apply();
                else _tuner.Restore();
            }
            catch (Exception ex) { RingLog.Info("NetBoost: " + ex.Message); }
            SaveConfig(_config);
            RingLog.Info(enabled ? "Ускоритель сети NetBoost включён" : "Ускоритель сети NetBoost выключен");
        }

        private static void SetRelay(string uri)
        {
            _config.RelayUri = (uri ?? "").Trim();
            try { _tgBridge.UpdateRelayUri(_config.RelayUri); } catch { }
            SaveConfig(_config);
            RingLog.Info(string.IsNullOrEmpty(_config.RelayUri) ? "Relay URI очищен" : "Relay URI обновлён");
        }

        private static void SaveDomainRules(List<string> bypass, List<string> exclude)
        {
            _config.CustomBypassDomains = bypass ?? new List<string>();
            _config.CustomExcludeDomains = exclude ?? new List<string>();
            IpUtil.SetCustomDomainRules(_config.CustomBypassDomains, _config.CustomExcludeDomains);
            SaveConfig(_config);
            RingLog.Info(string.Format("Обновлены списки доменов: обход={0}, исключения={1}",
                _config.CustomBypassDomains.Count, _config.CustomExcludeDomains.Count));
        }

        private static string SetAutoStart(bool enabled)
        {
            string err;
            bool ok = NetTuner.SetWindowsAutoStart(enabled, Application.ExecutablePath, out err);
            if (!ok) return string.IsNullOrEmpty(err) ? "Не удалось изменить задачу автозапуска" : err;
            _config.AutoStart = enabled;
            SaveConfig(_config);
            RingLog.Info(enabled ? "Автозапуск с Windows включён" : "Автозапуск с Windows выключен");
            return null;
        }

        private static void ResetCaches()
        {
            try { _dns.ClearCache(); } catch { }
            try { _dns.PreWarmTldsAsync(); } catch { }
            try { _dns.PreWarmServiceZonesAsync(); } catch { }
            try { _dns.DetectPublicIspPrefixAsync(); } catch { }
            try { _bandit.ResetCache(); } catch { }
            try { _bandit.DetectTopology(true); } catch { }
            int swRemoved, swLocked;
            string swMsg = "";
            try { swMsg = NetTuner.CleanStaleBrowserYouTubeCache(out swRemoved, out swLocked); } catch { }
            CoexistenceScanTick();
            RingLog.Info("Кэши DNS и стратегий сброшены, топология пересканирована" + (swMsg.Length > 0 ? (" · " + swMsg) : ""));
        }

        private static int CountOtherNetpulses()
        {
            return WinDivertNative.CountOtherNetpulsesFast();
        }

        private static void ClearAntiCheatDeferredState()
        {
            _acDeferredStart = false;
            _acDeferredLoggedAc = "";
            System.Threading.Timer t;
            lock (_acTimerLock)
            {
                t = _acResumeTimer;
                _acResumeTimer = null;
            }
            if (t != null)
            {
                try { t.Dispose(); } catch { }
            }
        }

        private static void EnsureAntiCheatResumeTimer(string ac)
        {
            string label = string.IsNullOrEmpty(ac) ? "Anti-Cheat" : ac;
            string prevAc = _acDeferredLoggedAc;
            bool wasDeferred = _acDeferredStart;
            _acDeferredStart = true;
            if (!wasDeferred || !string.Equals(prevAc, label, StringComparison.Ordinal))
            {
                _acDeferredLoggedAc = label;
                RingLog.Info("Ядро Colexit в авто-ожидании выгрузки античита (" + label +
                    ") — включится автоматически сразу после закрытия игры (для совместной работы запускайте NetPulse ДО игры).");
            }
            lock (_acTimerLock)
            {
                if (_acResumeTimer == null && Volatile.Read(ref _shutdownDone) == 0)
                    _acResumeTimer = new System.Threading.Timer(_ => AntiCheatResumeTick(), null, 4000, 4000);
            }
        }

        private static void AntiCheatResumeTick()
        {
            if (Volatile.Read(ref _shutdownDone) != 0 || !_acDeferredStart || _running || _userStopped)
            {
                if (Volatile.Read(ref _shutdownDone) != 0 || _running || _userStopped)
                    ClearAntiCheatDeferredState();
                return;
            }
            if (Interlocked.CompareExchange(ref _acResumeTickRunning, 1, 0) != 0)
                return;
            try
            {
                string ac = WinDivertNative.DetectBlockingAntiCheats();
                if (!string.IsNullOrEmpty(ac)) return;
                if (Volatile.Read(ref _shutdownDone) != 0 || _running || _userStopped) return;

                ClearAntiCheatDeferredState();
                RingLog.Info("Античит выгружен — автоматический запуск ядра Colexit v19.4...");
                SetActive(true);
                if (_running) TriggerProbesAsync(false);
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _acResumeTickRunning, 0);
            }
        }

        private static void CoexistenceGuardTick()
        {
            if (Volatile.Read(ref _shutdownDone) != 0) return;
            if (Interlocked.CompareExchange(ref _coexistGuardRunning, 1, 0) != 0) return;
            try
            {
                int others = CountOtherNetpulses();
                if (others > 0)
                {
                    if (Interlocked.Increment(ref _conflictTicks) >= 2 &&
                        _running && Interlocked.CompareExchange(ref _conflictPaused, 1, 0) == 0 && _kernel != null)
                        _kernel.SetL4Paused(true);
                }
                else
                {
                    Interlocked.Exchange(ref _conflictTicks, 0);
                    if (Interlocked.CompareExchange(ref _conflictPaused, 0, 1) == 1)
                    {
                        if (_running && _kernel != null) _kernel.SetL4Paused(false);
                    }
                }
            }
            catch { }
            finally { Interlocked.Exchange(ref _coexistGuardRunning, 0); }
        }

        private static void CoexistenceScanTick()
        {
            if (Volatile.Read(ref _shutdownDone) != 0 || _tuner == null) return;
            if (_initialCoexScanDone && GameActivityMonitor.IsGameActive) return;
            if (Interlocked.CompareExchange(ref _coexScanRunning, 1, 0) != 0) return;
            try
            {
                var rep = _tuner.ScanCoexistence();
                if (rep != null)
                {
                    lock (_coexLock) _lastCoex = rep;
                }
                _initialCoexScanDone = true;
                if (!_browserRestartLatchedOff)
                {
                    string restartBrowsers;
                    bool hint = NetTuner.DetectRunningBrowserStartedBefore(_startUtc, out restartBrowsers);
                    _browserRestartHint = hint;
                    if (!hint) _browserRestartLatchedOff = true;
                }
            }
            catch { }
            finally { Interlocked.Exchange(ref _coexScanRunning, 0); }
        }

        private static CoexistenceReport GetLastCoexSnapshot()
        {
            lock (_coexLock) return _lastCoex ?? new CoexistenceReport();
        }

        private static int CloseOtherNetpulses()
        {
            int selfPid;
            using (var cur = Process.GetCurrentProcess()) selfPid = cur.Id;
            var list = new List<Process>();
            Process[] all;
            try { all = Process.GetProcesses(); } catch { return 0; }
            foreach (var p in all)
            {
                try
                {
                    string n = p.ProcessName ?? "";
                    if (p.Id != selfPid && WinDivertNative.IsNetPulseProcessName(n))
                        list.Add(p);
                    else
                        p.Dispose();
                }
                catch { try { p.Dispose(); } catch { } }
            }

            int count = 0;
            foreach (var p in list)
            {
                try
                {
                    try { p.CloseMainWindow(); } catch { }
                    int sw = Environment.TickCount;
                    while (!p.HasExited && (Environment.TickCount - sw) < 2000)
                        Thread.Sleep(100);
                    if (!p.HasExited) { try { p.Kill(); } catch { } p.WaitForExit(1500); }
                    count++;
                }
                catch { }
                finally { try { p.Dispose(); } catch { } }
            }

            Interlocked.Exchange(ref _conflictPaused, 0);
            if (count > 0 && !_running)
            {
                Thread.Sleep(350);
                SetActive(true);
            }
            else if (_running && _kernel != null)
            {
                _kernel.SetL4Paused(false);
            }
            CoexistenceScanTick();
            if (count > 0)
            {
                RingLog.Info("Закрыто других экземпляров NetPulse: " + count + " — трафик на v19.4");
                TriggerProbesAsync(false);
            }
            return count;
        }

        private static void TriggerProbesAsync(bool allowRetry)
        {
            if (Interlocked.CompareExchange(ref _probeInFlight, 1, 0) != 0) return;
            Task.Run(() =>
            {
                try
                {
                    if (allowRetry && Volatile.Read(ref _shutdownDone) == 0)
                        Thread.Sleep(350);
                    bool anyFail = RunProbePassOnce(allowRetry);
                    if (allowRetry && anyFail && Volatile.Read(ref _shutdownDone) == 0)
                    {
                        Thread.Sleep(2000);
                        if (Volatile.Read(ref _shutdownDone) == 0) RunProbePassOnce(false);
                    }
                }
                finally
                {
                    Interlocked.Exchange(ref _probeInFlight, 0);
                }
            });
        }

        private static bool RunProbePassOnce(bool waitStartupApex = false)
        {
            try
            {
                string gName, gIp;
                int gPing, gJit;
                var res = _probes.RunAllProbes(out gName, out gIp, out gPing, out gJit, waitStartupApex ? _startupApexTask : null);
                ProbeResult igRes;
                if (res != null && res.TryGetValue("Instagram", out igRes) && _running && _dns != null && _kernel != null)
                {
                    try
                    {
                        uint deadIp, healthyIp;
                        if (igRes == null || !igRes.Ok)
                        {
                            if (_dns.EnsureFastHealthyEdge(ProbeService.InstagramProbeHost, 1000, out deadIp, out healthyIp) &&
                                deadIp != 0 && healthyIp != 0)
                            {
                                _kernel.RegisterSynBlackholeEdgeRedirect(ProbeService.InstagramProbeHost, deadIp, healthyIp, true, true);
                            }
                            ProbeResult igRetry = _probes.ProbeInstagramOnce();
                            if (igRetry != null) res["Instagram"] = igRetry;
                        }
                        else
                        {
                            // Keep seeded healthy Instagram edge fresh asynchronously (60s atomic cooldown).
                            long nowApexTicks = DateTime.UtcNow.Ticks;
                            long prevApexTicks = Interlocked.Read(ref _lastPostProbeApexCheckTicks);
                            if (nowApexTicks - prevApexTicks >= TimeSpan.FromSeconds(60).Ticks &&
                                Interlocked.CompareExchange(ref _lastPostProbeApexCheckTicks, nowApexTicks, prevApexTicks) == prevApexTicks)
                            {
                                Task.Run(() =>
                                {
                                    try
                                    {
                                        uint dIp, hIp;
                                        if (_running && _dns != null && _kernel != null &&
                                            _dns.EnsureFastHealthyEdge(ProbeService.InstagramProbeHost, 1000, out dIp, out hIp) &&
                                            dIp != 0 && hIp != 0)
                                        {
                                            _kernel.RegisterSynBlackholeEdgeRedirect(ProbeService.InstagramProbeHost, dIp, hIp, true, true);
                                        }
                                    }
                                    catch { }
                                });
                            }
                        }
                    }
                    catch { }
                }
                bool anyFail = false;
                if (res != null)
                {
                    foreach (var kv in res)
                        if (kv.Value != null && !kv.Value.Ok) anyFail = true;
                }
                lock (_probeLock)
                {
                    if (res != null) _lastProbes = res;
                    _lastGameName = gName ?? "";
                    _lastGameIp = gIp ?? "";
                    _lastGamePingMs = gPing;
                    _lastGameJitterMs = gJit;
                }
                return anyFail;
            }
            catch (Exception ex)
            {
                RingLog.Info("Probe error: " + ex.Message);
                return true;
            }
        }

        private static EngineSnapshot BuildSnapshot()
        {
            var topo = _bandit != null ? _bandit.Topology : new IspTopology();
            var snap = new EngineSnapshot
            {
                Running = _running,
                Version = AppVersion,
                EngineModeTag = EngineTag,
                NetBoostActive = _tuner != null && _tuner.IsApplied,
                BrowserGuardActive = _tuner != null && _tuner.IsBrowserGuardApplied,
                BrowserRestartHint = _browserRestartHint,
                Mode = _config.Mode,
                SocksPort = _config.SocksPort,
                HttpPort = _config.HttpPort,
                TgWssPort = _config.TgWssPort,
                Topology = topo,
                ActiveDefaultInterface = topo != null ? (topo.AdapterName ?? "") : "",
                UptimeSeconds = (long)Math.Max(0, (DateTime.UtcNow - _startUtc).TotalSeconds),
                ProbesInFlight = Volatile.Read(ref _probeInFlight) != 0,
                RecentLogs = RingLog.Snapshot(),
                Coexistence = GetLastCoexSnapshot()
            };

            if (_kernel != null)
            {
                try { _kernel.FillSnapshot(snap); } catch { }
                snap.Running = _running;
                snap.L4SuspendedByConflict = _kernel.IsL4Paused || Volatile.Read(ref _conflictPaused) != 0;
                snap.VpnSymbiosisActive = _kernel.IsVpnSymbiosisPaused;
                snap.VpnSymbiosisName = _kernel.VpnSymbiosisName ?? "";
            }
            if (_bandit != null)
            {
                snap.Rotations = _bandit.RotationsCount;
                snap.QuicAliveCount = _bandit.QuicAliveCount;
                snap.ActiveQuicCutoffTtl = _bandit.ActiveQuicCutoffTtl;
                snap.StrategySummary = _bandit.GetSummary();
            }
            if (_dns != null)
            {
                snap.DnsRescued = _dns.RescuedCount;
                snap.DnsCacheCount = _dns.CacheCount;
            }
            if (_tgBridge != null)
            {
                snap.TgPoolReady = _tgBridge.PoolReady;
                snap.TgFailovers = _tgBridge.Failovers;
                snap.ActivePipes = _tgBridge.ActivePipes;
                if (snap.TgNatFlows == 0) snap.TgNatFlows = _tgBridge.ActiveNatPortCount;
            }
            if (_ggcRacer != null)
            {
                if (snap.GgcRaceFlows == 0) snap.GgcRaceFlows = _ggcRacer.RaceFlows;
                if (snap.GgcRaceWins == 0) snap.GgcRaceWins = _ggcRacer.RaceWins;
            }

            try
            {
                using (var proc = Process.GetCurrentProcess())
                {
                    snap.WorkingSetMb = (int)(proc.WorkingSet64 / (1024L * 1024L));
                    snap.PrivateMb = (int)(proc.PrivateMemorySize64 / (1024L * 1024L));
                }
            }
            catch { }

            lock (_probeLock)
            {
                snap.ServiceProbes = new Dictionary<string, ProbeResult>(_lastProbes, StringComparer.OrdinalIgnoreCase);
                snap.GameName = _lastGameName;
                snap.GameServerIp = _lastGameIp;
                snap.GamePingMs = _lastGamePingMs;
                snap.GameJitterMs = _lastGameJitterMs;
            }
            return snap;
        }

        private static void ShutdownAll()
        {
            if (Interlocked.Exchange(ref _shutdownDone, 1) != 0) return;
            lock (_serviceLock)
            {
                try { if (_stopWaitEvent != null) _stopWaitEvent.Set(); } catch { }
                ClearAntiCheatDeferredState();
                try { if (_coexistGuardTimer != null) _coexistGuardTimer.Dispose(); } catch { }
                _coexistGuardTimer = null;
                try { if (_coexScanTimer != null) _coexScanTimer.Dispose(); } catch { }
                _coexScanTimer = null;
                _running = false;
                // Stop KernelEngine FIRST so Plane 2/GGC never redirect packets to a closed TgWssPort or GgcRacePort.
                try { if (_kernel != null) _kernel.Stop(); } catch { }
                try { if (_ggcRacer != null) _ggcRacer.Stop(); } catch { }
                try { if (_tgBridge != null) _tgBridge.Stop(); } catch { }
                try { if (_tuner != null) _tuner.Restore(); } catch { }
                NetTuner.DisableHighResTimers();
                try { if (_bandit != null) _bandit.Save(); } catch { }
                try { if (_config != null) SaveConfig(_config); } catch { }
                try { if (_kernel != null) _kernel.Dispose(); } catch { }
                try { if (_ggcRacer != null) _ggcRacer.Dispose(); } catch { }
                try { if (_tgBridge != null) _tgBridge.Dispose(); } catch { }
                try { if (_dns != null) _dns.Dispose(); } catch { }
                try { if (_focusEvent != null) _focusEvent.Dispose(); } catch { }
                try { if (_stopWaitEvent != null) _stopWaitEvent.Dispose(); } catch { }
            }
        }

        private static int PrintLiveStatus()
        {
            try { AttachConsole(AttachParentProcess); } catch { }
            for (int port = 10809; port <= 10825; port++)
            {
                try
                {
                    var req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + port + "/status");
                    req.Method = "GET";
                    req.Timeout = 1500;
                    req.ReadWriteTimeout = 1500;
                    req.Proxy = null;
                    using (var resp = (HttpWebResponse)req.GetResponse())
                    using (var rs = resp.GetResponseStream())
                    using (var sr = new StreamReader(rs, Encoding.UTF8))
                    {
                        string json = sr.ReadToEnd();
                        if (!string.IsNullOrEmpty(json) && json.Contains("\"version\""))
                        {
                            Console.WriteLine(json);
                            return 0;
                        }
                    }
                }
                catch { }
            }
            Console.Error.WriteLine("Status unavailable (NetPulse v19.4 not running)");
            return 1;
        }

        private static void ApplyCliOverrides(NetPulseConfig cfg, string[] args)
        {
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                if (string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase))
                    cfg.StartMinimized = true;
                else if (string.Equals(a, "--mode", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    cfg.Mode = ParseMode(args[++i]);
                else if (string.Equals(a, "--relay", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    cfg.RelayUri = args[++i];
                else if (string.Equals(a, "--tab", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                {
                    int tab;
                    if (int.TryParse(args[++i], out tab) && tab >= 0 && tab <= 5) _initialTab = tab;
                }
            }
        }

        private static BypassMode ParseMode(string val)
        {
            if (string.IsNullOrEmpty(val)) return BypassMode.Auto;
            switch (val.Trim().ToLowerInvariant())
            {
                case "gaming": return BypassMode.Gaming;
                case "whitelist":
                case "whitelistsni": return BypassMode.WhitelistSni;
                case "relay": return BypassMode.Relay;
                default: return BypassMode.Auto;
            }
        }

        private static bool HasFlag(string[] args, string flag)
        {
            for (int i = 0; i < args.Length; i++)
                if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        // ----------------------- Config Persistence (v7 + one-time v6 migration) -----------------------

        private static NetPulseConfig LoadConfig()
        {
            var cfg = new NetPulseConfig();
            try
            {
                string srcPath = File.Exists(ConfigPath) ? ConfigPath : (File.Exists(LegacyV6ConfigPath) ? LegacyV6ConfigPath : null);
                if (srcPath == null) return cfg;
                string text = File.ReadAllText(srcPath, Encoding.UTF8);

                string mode = ReadJsonString(text, "mode");
                if (!string.IsNullOrEmpty(mode)) cfg.Mode = ParseMode(mode);
                string relay = ReadJsonString(text, "relayUri");
                if (relay != null) cfg.RelayUri = relay;

                int iv;
                if (ReadJsonInt(text, "socksPort", out iv) && iv > 0 && iv <= 65535) cfg.SocksPort = iv;
                if (ReadJsonInt(text, "httpPort", out iv) && iv > 0 && iv <= 65535) cfg.HttpPort = iv;
                if (ReadJsonInt(text, "tgWssPort", out iv) && iv > 0 && iv <= 65535) cfg.TgWssPort = iv;
                if (ReadJsonInt(text, "ggcRacePort", out iv) && iv > 0 && iv <= 65535) cfg.GgcRacePort = iv;

                bool b;
                if (ReadJsonBool(text, "enableGameAccel", out b)) cfg.EnableGameAccel = b;
                if (ReadJsonBool(text, "enableNetBoost", out b)) cfg.EnableNetBoost = b;
                if (ReadJsonBool(text, "startMinimized", out b)) cfg.StartMinimized = b;
                if (ReadJsonBool(text, "minimizeToTray", out b)) cfg.MinimizeToTray = b;
                if (ReadJsonBool(text, "autoStart", out b)) cfg.AutoStart = b;
                if (ReadJsonBool(text, "enableNsdiGuard", out b)) cfg.EnableNsdiGuard = b;
                else if (ReadJsonBool(text, "enableLocalDnsRescue", out b)) cfg.EnableNsdiGuard = b;
                if (ReadJsonBool(text, "enableRstShield", out b)) cfg.EnableRstShield = b;
                if (ReadJsonBool(text, "enableEcmpRehash", out b)) cfg.EnableEcmpRehash = b;
                if (ReadJsonBool(text, "enableQuicDesync", out b)) cfg.EnableQuicDesync = b;
                if (ReadJsonBool(text, "enableTelegramAutoNat", out b)) cfg.EnableTelegramAutoNat = b;
                if (ReadJsonBool(text, "enableGgcPhantomRace", out b)) cfg.EnableGgcPhantomRace = b;

                List<string> arr;
                if (ReadJsonStringArray(text, "customBypassDomains", out arr)) cfg.CustomBypassDomains = arr;
                if (ReadJsonStringArray(text, "customExcludeDomains", out arr)) cfg.CustomExcludeDomains = arr;

                if (srcPath == LegacyV6ConfigPath)
                {
                    SaveConfig(cfg);
                    RingLog.AppendStartupLog("Migrated config from v6-config.json -> v7-config.json");
                }
            }
            catch { }
            return cfg;
        }

        private static void SaveConfig(NetPulseConfig cfg)
        {
            if (cfg == null) return;
            lock (_configLock)
            {
                try
                {
                    Directory.CreateDirectory(AppDataDir);
                    var sb = new StringBuilder(512);
                    sb.Append("{");
                    sb.Append("\"mode\":\"").Append(JsonLite.Escape(cfg.Mode.ToString())).Append("\",");
                    sb.Append("\"socksPort\":").Append(cfg.SocksPort).Append(",");
                    sb.Append("\"httpPort\":").Append(cfg.HttpPort).Append(",");
                    sb.Append("\"tgWssPort\":").Append(cfg.TgWssPort).Append(",");
                    sb.Append("\"ggcRacePort\":").Append(cfg.GgcRacePort).Append(",");
                    sb.Append("\"enableGameAccel\":").Append(cfg.EnableGameAccel ? "true" : "false").Append(",");
                    sb.Append("\"enableNetBoost\":").Append(cfg.EnableNetBoost ? "true" : "false").Append(",");
                    sb.Append("\"startMinimized\":").Append(cfg.StartMinimized ? "true" : "false").Append(",");
                    sb.Append("\"minimizeToTray\":").Append(cfg.MinimizeToTray ? "true" : "false").Append(",");
                    sb.Append("\"autoStart\":").Append(cfg.AutoStart ? "true" : "false").Append(",");
                    sb.Append("\"relayUri\":\"").Append(JsonLite.Escape(cfg.RelayUri ?? "")).Append("\",");
                    sb.Append("\"enableNsdiGuard\":").Append(cfg.EnableNsdiGuard ? "true" : "false").Append(",");
                    sb.Append("\"enableRstShield\":").Append(cfg.EnableRstShield ? "true" : "false").Append(",");
                    sb.Append("\"enableEcmpRehash\":").Append(cfg.EnableEcmpRehash ? "true" : "false").Append(",");
                    sb.Append("\"enableQuicDesync\":").Append(cfg.EnableQuicDesync ? "true" : "false").Append(",");
                    sb.Append("\"enableTelegramAutoNat\":").Append(cfg.EnableTelegramAutoNat ? "true" : "false").Append(",");
                    sb.Append("\"enableGgcPhantomRace\":").Append(cfg.EnableGgcPhantomRace ? "true" : "false").Append(",");
                    sb.Append("\"customBypassDomains\":");
                    AppendJsonStringArray(sb, cfg.CustomBypassDomains);
                    sb.Append(",\"customExcludeDomains\":");
                    AppendJsonStringArray(sb, cfg.CustomExcludeDomains);
                    sb.Append("}");

                    string tmp = ConfigPath + ".tmp";
                    File.WriteAllText(tmp, sb.ToString(), new UTF8Encoding(false));
                    if (File.Exists(ConfigPath))
                    {
                        try { File.Replace(tmp, ConfigPath, null, true); return; }
                        catch { File.Delete(ConfigPath); }
                    }
                    File.Move(tmp, ConfigPath);
                }
                catch { }
            }
        }

        private static void AppendJsonStringArray(StringBuilder sb, List<string> items)
        {
            sb.Append("[");
            if (items != null)
            {
                for (int i = 0; i < items.Count; i++)
                {
                    if (i > 0) sb.Append(",");
                    sb.Append("\"").Append(JsonLite.Escape(items[i] ?? "")).Append("\"");
                }
            }
            sb.Append("]");
        }

        private static int FindJsonValueStart(string json, string key)
        {
            string token = "\"" + key + "\"";
            int idx = json.IndexOf(token, StringComparison.OrdinalIgnoreCase);
            if (idx < 0) return -1;
            int col = json.IndexOf(':', idx + token.Length);
            if (col < 0) return -1;
            int p = col + 1;
            while (p < json.Length && char.IsWhiteSpace(json[p])) p++;
            return p < json.Length ? p : -1;
        }

        private static string ReadJsonString(string json, string key)
        {
            int p = FindJsonValueStart(json, key);
            if (p < 0 || json[p] != '"') return null;
            return ParseJsonQuotedString(json, ref p);
        }

        private static string ParseJsonQuotedString(string json, ref int pos)
        {
            if (pos >= json.Length || json[pos] != '"') return null;
            var sb = new StringBuilder();
            for (int i = pos + 1; i < json.Length; i++)
            {
                char c = json[i];
                if (c == '\\' && i + 1 < json.Length)
                {
                    char n = json[++i];
                    if (n == '"') sb.Append('"');
                    else if (n == '\\') sb.Append('\\');
                    else if (n == 'n') sb.Append('\n');
                    else if (n == 'r') sb.Append('\r');
                    else if (n == 't') sb.Append('\t');
                    else sb.Append(n);
                }
                else if (c == '"')
                {
                    pos = i + 1;
                    return sb.ToString();
                }
                else sb.Append(c);
            }
            return null;
        }

        private static bool ReadJsonBool(string json, string key, out bool val)
        {
            val = false;
            int p = FindJsonValueStart(json, key);
            if (p < 0) return false;
            if (string.Compare(json, p, "true", 0, 4, StringComparison.OrdinalIgnoreCase) == 0) { val = true; return true; }
            if (string.Compare(json, p, "false", 0, 5, StringComparison.OrdinalIgnoreCase) == 0) { val = false; return true; }
            return false;
        }

        private static bool ReadJsonInt(string json, string key, out int val)
        {
            val = 0;
            int p = FindJsonValueStart(json, key);
            if (p < 0) return false;
            int end = p;
            if (end < json.Length && json[end] == '-') end++;
            while (end < json.Length && char.IsDigit(json[end])) end++;
            if (end == p) return false;
            return int.TryParse(json.Substring(p, end - p), out val);
        }

        private static bool ReadJsonStringArray(string json, string key, out List<string> list)
        {
            list = new List<string>();
            int p = FindJsonValueStart(json, key);
            if (p < 0 || json[p] != '[') return false;
            p++;
            while (p < json.Length)
            {
                while (p < json.Length && (char.IsWhiteSpace(json[p]) || json[p] == ',')) p++;
                if (p >= json.Length || json[p] == ']') return true;
                if (json[p] != '"') return false;
                string item = ParseJsonQuotedString(json, ref p);
                if (item != null && item.Length > 0) list.Add(item);
            }
            return false;
        }
    }
}
