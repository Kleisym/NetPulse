using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace NetPulse.Bypass
{
    public sealed class ServiceProbeResult
    {
        public string ServiceName { get; set; }
        public string Host { get; set; }
        public bool Success { get; set; }
        public int LatencyMs { get; set; }
        public int TcpRttMs { get; set; }
        public int ColdTotalMs { get; set; }
        public string Detail { get; set; }
    }

    public sealed class EngineHealthSnapshot
    {
        public string Version { get; set; }
        public string ActiveStrategySummary { get; set; }
        public string DohProvider { get; set; }
        public long WorkingSetMb { get; set; }
        public long UptimeSeconds { get; set; }
        public long SelfHealCount { get; set; }
        public long AutoLearnedDpiCount { get; set; }
        public long MidStreamThrottles { get; set; }
        public int HostStrategyCacheCount { get; set; }
        public int UserspaceStrategyCacheCount { get; set; }
        public int ActivePipes { get; set; }
        public int TgPoolReadyCount { get; set; }
        public long TgFailoverCount { get; set; }
        public bool IspGameThrottlingDetected { get; set; }
        public bool DirectQuicBlocked { get; set; }
        public bool YoutubeShortsReady { get; set; }
        public string StealthStats { get; set; }
    }

    /// <summary>
    /// Core Multi-Layer Bypass Proxy Engine (Turbo Zero-Sleep Edition):
    /// - SOCKS5 Server on 127.0.0.1:10808 (IPv4, IPv6, Domain CONNECT)
    /// - HTTP / HTTPS CONNECT Proxy + Dynamic PAC Server on 127.0.0.1:10809 (/proxy.pac)
    /// - Layer 1: Zero-Sleep 2-Record TLS ClientHello SNI Midpoint Splitter + HTTP hOsT: Desync + Happy Eyeballs Parallel Connect
    /// - Fast-Path: Zero-overhead direct socket pumping (64 KB buffers, 256 KB kernel buffers) for domestic (.ru/.рф/.su) & subsequent traffic
    /// - Layer 2: On-demand Segmented L3 Relay Fallback only when L3-Мост profile is selected and direct connect times out (> 1200 ms)
    /// </summary>
    public sealed class BypassProxyEngine : IDisposable
    {
        public const int DefaultSocksPort = 10808;
        public const int DefaultHttpPort = 10809;
        public const int SocketKernelBufferSize = 262144;     // 256 KB kernel R/S buffers (lean steady-state kernel memory)
        public const int BulkSocketKernelBufferSize = 1048576; // 1 MB bulk kernel recv/send buffers
        public const int PumpBufferSize = 81920;           // 80 KB zero-LOH buffer (< 85 KB LOH threshold)
        private const int SaeaPumpBufferSize = 65536;      // 64 KB zero-LOH pooled IOCP transfer buffer

        private TcpListener _socksListener;
        private TcpListener _httpListener;
        private volatile bool _isRunning;
        private volatile BypassProfile _profile = BypassProfile.SmartMultiSplit;
        private volatile bool _smartPacMode = true;

        private long _lastUiLogTicks;
        private long _startedAtUtcTicks;
        private long _selfLoopBlockedCount;
        private long _midStreamThrottlesDetected;
        private static long _cachedWorkingSetMb;
        private static int _cachedWorkingSetTick;
        private int _nextPipeId;
        private readonly ConcurrentDictionary<int, Action> _activeCloseCallbacks = new ConcurrentDictionary<int, Action>();
        private readonly ConcurrentDictionary<int, BidirectionalSaeaPipe> _activePipes = new ConcurrentDictionary<int, BidirectionalSaeaPipe>();
        private readonly object _networkChangeLock = new object();
        private Timer _networkChangeTimer;
        private int _networkEventsSubscribed;
        private string _lastNetworkFingerprint;
        private string _lastStableIpv4GatewayKey = "";
        internal static int IdlePipeTimeoutMsForTest;
        internal int ActivePipeCountForTest => _activePipes.Count;
        internal int OriginPoolBucketCountForTest => _keepAliveOriginPool.Count;
        internal void PruneKeepAliveOriginPoolForTest() => PruneKeepAliveOriginPool();
        internal void SeedEmptyOriginPoolQueueForTest(string originKey)
        {
            if (!string.IsNullOrEmpty(originKey))
                _keepAliveOriginPool.GetOrAdd(originKey, _ => new ConcurrentQueue<PooledOriginSocket>());
        }

        public long SelfLoopBlockedCount => Interlocked.Read(ref _selfLoopBlockedCount);
        public long MidStreamThrottlesDetected => Interlocked.Read(ref _midStreamThrottlesDetected);

        private readonly ConcurrentQueue<string> _recentEvents = new ConcurrentQueue<string>();

        // Bounded zero-LOH buffer pool (80 KB) and bounded pre-pinned SocketAsyncEventArgs pool (64 KB) for IOCP pumping
        private const int MaxPooledBuffers = 32;
        private const int MaxPooledSaea = 16;
        private const int MaxHostStrategyEntries = 8192;
        private const int MaxOriginPoolPerHost = 16;
        private const int MaxOriginPoolTotal = 256;
        private static readonly ConcurrentStack<byte[]> PumpBufferPool = new ConcurrentStack<byte[]>();
        private static readonly ConcurrentStack<SocketAsyncEventArgs> SaeaPool = new ConcurrentStack<SocketAsyncEventArgs>();
        private static readonly ConcurrentStack<SocketAsyncEventArgs> SendSaeaPool = new ConcurrentStack<SocketAsyncEventArgs>();
        private Timer _originReaperTimer;
        private int _reaperTimerArmed;
        private int _reaperInFlight;
        internal bool IsReaperTimerArmedForTest => Volatile.Read(ref _reaperTimerArmed) != 0;

        private sealed class HostStrategyEntry
        {
            public HostDesyncStrategy Strategy;
            public int FailureStreak;
            public long UpdatedAtTicks;
        }

        private sealed class UserspaceStrategyEntry
        {
            public UserspaceDesyncStrategy Strategy;
            public int FailureStreak;
            public long UpdatedAtTicks;
        }

        private sealed class PooledOriginSocket
        {
            public Socket Socket;
            public long LastUsedTicks;
        }

        private static readonly HostDesyncStrategy[] StrategyRotation = new HostDesyncStrategy[]
        {
            HostDesyncStrategy.SldHeaderMicroSplit,
            HostDesyncStrategy.MultiRecordSni3,
            HostDesyncStrategy.Hybrid1BRecordSplit,
            HostDesyncStrategy.ReverseSldSplit
        };

        private static readonly UserspaceDesyncStrategy[] UserspaceStrategyRotation = new UserspaceDesyncStrategy[]
        {
            UserspaceDesyncStrategy.Compact4Tcp16,
            UserspaceDesyncStrategy.OobSniSplit,
            UserspaceDesyncStrategy.Compact4Record,
            UserspaceDesyncStrategy.Hdr2Sni2Bulk,
            UserspaceDesyncStrategy.Micro4FullFlush,
            UserspaceDesyncStrategy.SldRecord3Tcp1BFlush,
            UserspaceDesyncStrategy.Micro6SldFlush
        };

        private static readonly UserspaceDesyncStrategy[] GgcUserspaceStrategyRotation = new UserspaceDesyncStrategy[]
        {
            UserspaceDesyncStrategy.OobSniSplit,
            UserspaceDesyncStrategy.SldRecord3Tcp1BFlush,
            UserspaceDesyncStrategy.Compact4Tcp16,
            UserspaceDesyncStrategy.Compact4Record,
            UserspaceDesyncStrategy.Micro4FullFlush,
            UserspaceDesyncStrategy.Hdr2Sni2Bulk,
            UserspaceDesyncStrategy.Micro6SldFlush
        };

        private readonly ConcurrentDictionary<string, HostStrategyEntry> _hostStrategyCache =
            new ConcurrentDictionary<string, HostStrategyEntry>(StringComparer.OrdinalIgnoreCase);

        private readonly ConcurrentDictionary<string, UserspaceStrategyEntry> _hostUserspaceStrategyCache =
            new ConcurrentDictionary<string, UserspaceStrategyEntry>(StringComparer.OrdinalIgnoreCase);

        private sealed class ProxyThrottleStrikeState
        {
            public int Strikes;
            public long WindowStartTicks;
        }
        private readonly ConcurrentDictionary<string, ProxyThrottleStrikeState> _midStreamThrottleStrikes =
            new ConcurrentDictionary<string, ProxyThrottleStrikeState>(StringComparer.OrdinalIgnoreCase);
        private static readonly long MidStreamThrottleConfirmWindowTicks = TimeSpan.FromSeconds(60).Ticks;

        private readonly ConcurrentDictionary<string, ConcurrentQueue<PooledOriginSocket>> _keepAliveOriginPool =
            new ConcurrentDictionary<string, ConcurrentQueue<PooledOriginSocket>>(StringComparer.OrdinalIgnoreCase);

        private readonly object _originPoolLock = new object();
        private int _originPoolTotal;

        private static byte[] RentPumpBuffer()
        {
            byte[] buf;
            if (PumpBufferPool.TryPop(out buf)) return buf;
            return new byte[PumpBufferSize];
        }

        private static void ReturnPumpBuffer(byte[] buf)
        {
            if (buf != null && buf.Length == PumpBufferSize && PumpBufferPool.Count < MaxPooledBuffers)
            {
                PumpBufferPool.Push(buf);
            }
        }

        public int SocksPort { get; private set; } = DefaultSocksPort;
        public int HttpPort { get; private set; } = DefaultHttpPort;
        public bool IsRunning => _isRunning;
        public string BuildTelegramSocksUrl() => "tg://socks?server=127.0.0.1&port=" + SocksPort;

        public BypassProfile Profile
        {
            get => _profile;
            set => _profile = value;
        }

        public bool SmartPacMode
        {
            get => _smartPacMode;
            set => _smartPacMode = value;
        }

        public event Action<string> OnLogEvent;

        private static readonly int[] SocksPortFallbacks = new int[] { 10818, 10828, 10838, 18088, 20808, 0 };
        private static readonly int[] HttpPortFallbacks = new int[] { 10819, 10829, 10839, 18089, 20809, 0 };

        public static TcpListener BindListenerWithFallback(int preferredPort, int[] fallbackPorts, out int actualPort)
        {
            var candidates = new List<int>(1 + (fallbackPorts != null ? fallbackPorts.Length : 0));
            candidates.Add(preferredPort);
            if (fallbackPorts != null)
            {
                for (int i = 0; i < fallbackPorts.Length; i++)
                {
                    if (fallbackPorts[i] != preferredPort) candidates.Add(fallbackPorts[i]);
                }
            }

            HashSet<int> activeListeners = null;
            try
            {
                IPEndPoint[] eps = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
                if (eps != null && eps.Length > 0)
                {
                    activeListeners = new HashSet<int>();
                    for (int i = 0; i < eps.Length; i++)
                    {
                        IPEndPoint ep = eps[i];
                        if (ep == null) continue;
                        if (IPAddress.IsLoopback(ep.Address) ||
                            IPAddress.Any.Equals(ep.Address) ||
                            IPAddress.IPv6Any.Equals(ep.Address))
                        {
                            activeListeners.Add(ep.Port);
                        }
                    }
                }
            }
            catch { }

            Exception lastEx = null;
            foreach (int cand in candidates)
            {
                if (cand > 0 && activeListeners != null && activeListeners.Contains(cand))
                {
                    continue;
                }
                TcpListener listener = null;
                try
                {
                    listener = new TcpListener(IPAddress.Loopback, cand);
                    listener.ExclusiveAddressUse = true;
                    listener.Start(512);
                    actualPort = ((IPEndPoint)listener.LocalEndpoint).Port;
                    return listener;
                }
                catch (SocketException ex)
                {
                    lastEx = ex;
                    try { listener?.Stop(); } catch { }
                }
            }
            throw lastEx ?? new SocketException((int)SocketError.AddressAlreadyInUse);
        }

        public void Start(int socksPort = DefaultSocksPort, int httpPort = DefaultHttpPort)
        {
            if (_isRunning) return;

            DohResolver.ConfigureSafeGlobalTls();
            try
            {
                int curW, curIo;
                ThreadPool.GetMinThreads(out curW, out curIo);
                int minWorkers = Math.Max(64, Environment.ProcessorCount * 8);
                ThreadPool.SetMinThreads(Math.Max(curW, minWorkers), Math.Max(curIo, minWorkers));
            }
            catch { }
            try
            {
                ServicePointManager.DefaultConnectionLimit = 512;
                ServicePointManager.Expect100Continue = false;
                ServicePointManager.UseNagleAlgorithm = false;
            }
            catch { }

            // Pre-warm 64 KB zero-LOH SAEA IOCP buffers, polymorphic rings, and Telegram Zero-RTT WSS pool
            PrewarmSaeaPool(2);
            PolymorphicStealthCodec.WarmPrebuiltRingsAsync();
            TelegramWssFront.PrewarmedWsPool.AcquireOwner();
            bool listenersBound = false;
            try
            {
                int boundSocks;
                _socksListener = BindListenerWithFallback(
                    socksPort,
                    socksPort == DefaultSocksPort ? SocksPortFallbacks : null,
                    out boundSocks);
                SocksPort = boundSocks;

                int boundHttp;
                _httpListener = BindListenerWithFallback(
                    httpPort,
                    httpPort == DefaultHttpPort ? HttpPortFallbacks : null,
                    out boundHttp);
                HttpPort = boundHttp;
                listenersBound = true;
            }
            catch
            {
                try { _socksListener?.Stop(); } catch { }
                _socksListener = null;
                try { _httpListener?.Stop(); } catch { }
                _httpListener = null;
                if (!listenersBound)
                {
                    TelegramWssFront.PrewarmedWsPool.ReleaseOwner();
                }
                throw;
            }

            _isRunning = true;
            _startedAtUtcTicks = DateTime.UtcNow.Ticks;
            _lastNetworkFingerprint = DohResolver.GetActiveNetworkFingerprint();
            _lastStableIpv4GatewayKey = BuildStableIpv4GatewayKey();
            SubscribeNetworkEvents();
            try { _originReaperTimer?.Dispose(); } catch { }
            Interlocked.Exchange(ref _reaperTimerArmed, 0);
            _originReaperTimer = new Timer(_ => RunOriginAndPipeReaper(), null, Timeout.Infinite, Timeout.Infinite);
            if (IdlePipeTimeoutMsForTest > 0)
            {
                EnsureReaperTimerArmed();
            }
            LogEvent("Движок запущен: SOCKS5 127.0.0.1:" + SocksPort + " · HTTP/PAC 127.0.0.1:" + HttpPort, true);

            Task.Run(() => AcceptSocksLoopAsync());
            Task.Run(() => AcceptHttpLoopAsync());
        }

        public void Stop()
        {
            UnsubscribeNetworkEvents();
            if (!_isRunning) return;
            _isRunning = false;
            Interlocked.Exchange(ref _reaperTimerArmed, 0);
            try { _originReaperTimer?.Dispose(); } catch { }
            _originReaperTimer = null;
            TelegramWssFront.PrewarmedWsPool.ReleaseOwner();
            ClearHostStrategyCache();
            ClearKeepAliveOriginPool();
            try { _socksListener?.Stop(); } catch { }
            try { _httpListener?.Stop(); } catch { }
            foreach (var kv in _activeCloseCallbacks)
            {
                try { kv.Value?.Invoke(); } catch { }
            }
            _activeCloseCallbacks.Clear();
            _activePipes.Clear();
            LogEvent("Движок остановлен.", true);
        }

        private void SubscribeNetworkEvents()
        {
            if (Interlocked.CompareExchange(ref _networkEventsSubscribed, 1, 0) == 0)
            {
                try
                {
                    NetworkChange.NetworkAddressChanged += OnNetworkChangeEvent;
                    NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityEvent;
                    SystemPowerCoordinator.RegisterResumeHandler(HandlePowerResume);
                }
                catch { }
            }
        }

        private void UnsubscribeNetworkEvents()
        {
            if (Interlocked.Exchange(ref _networkEventsSubscribed, 0) == 1)
            {
                try { NetworkChange.NetworkAddressChanged -= OnNetworkChangeEvent; } catch { }
                try { NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityEvent; } catch { }
                SystemPowerCoordinator.UnregisterResumeHandler(HandlePowerResume);
            }
            lock (_networkChangeLock)
            {
                if (_networkChangeTimer != null)
                {
                    try { _networkChangeTimer.Dispose(); } catch { }
                    _networkChangeTimer = null;
                }
            }
        }

        internal void HandlePowerResume()
        {
            if (!_isRunning) return;
            try
            {
                ClearHostStrategyCache();
                ClearKeepAliveOriginPool();
                string netFp = IspFingerprinter.GetCurrentNetworkFingerprint();
                IspFingerprinter.OnNetworkChanged(netFp, msg => LogEvent(msg, false));
                LogEvent("Выход из сна: кэш стратегий и пул Telegram WSS обновлены.", true);
            }
            catch { }
        }

        private void OnNetworkChangeEvent(object sender, EventArgs e)
        {
            ScheduleNetworkReset();
        }

        private void OnNetworkAvailabilityEvent(object sender, NetworkAvailabilityEventArgs e)
        {
            ScheduleNetworkReset();
        }

        private void ScheduleNetworkReset()
        {
            if (!_isRunning) return;
            lock (_networkChangeLock)
            {
                if (!_isRunning) return;
                if (_networkChangeTimer == null)
                {
                    _networkChangeTimer = new Timer(_ => HandleDebouncedNetworkChange(), null, 500, Timeout.Infinite);
                }
                else
                {
                    try { _networkChangeTimer.Change(500, Timeout.Infinite); } catch { }
                }
            }
        }

        private static readonly object GlobalNetResetLock = new object();
        private static string _lastGlobalResetFingerprint = "";
        private static long _lastGlobalResetUtcTicks;

        internal static bool TryClaimGlobalNetworkResetForFingerprint(string currentFingerprint)
        {
            long nowTicks = DateTime.UtcNow.Ticks;
            lock (GlobalNetResetLock)
            {
                if (!string.IsNullOrEmpty(currentFingerprint) &&
                    string.Equals(_lastGlobalResetFingerprint, currentFingerprint, StringComparison.Ordinal) &&
                    (nowTicks - _lastGlobalResetUtcTicks) < TimeSpan.FromSeconds(2).Ticks)
                {
                    return false;
                }
                _lastGlobalResetFingerprint = currentFingerprint ?? "";
                _lastGlobalResetUtcTicks = nowTicks;
                return true;
            }
        }

        internal static bool ShouldResetForNetworkFingerprint(ref string previousFingerprint, string currentFingerprint)
        {
            // Ignore transient "unknown" or "none" blips (e.g. 250ms DHCP renew or virtual NIC churn) when we already
            // have a valid active network fingerprint so we NEVER spuriously wipe DNS/WSS/ISP caches!
            bool isTransientEmpty = string.IsNullOrEmpty(currentFingerprint) ||
                string.Equals(currentFingerprint, "unknown", StringComparison.Ordinal) ||
                string.Equals(currentFingerprint, "none", StringComparison.Ordinal);
            if (isTransientEmpty)
            {
                return false;
            }
            if (string.Equals(previousFingerprint, currentFingerprint, StringComparison.Ordinal))
            {
                return false;
            }
            previousFingerprint = currentFingerprint;
            return true;
        }

        private void EnsureReaperTimerArmed()
        {
            if (!_isRunning) return;
            Timer t = _originReaperTimer;
            if (t == null) return;
            if (Interlocked.CompareExchange(ref _reaperTimerArmed, 1, 0) == 0)
            {
                int sweepPeriodMs = (IdlePipeTimeoutMsForTest > 0)
                    ? Math.Max(150, Math.Min(5000, IdlePipeTimeoutMsForTest / 2))
                    : 30000;
                try { t.Change(sweepPeriodMs, sweepPeriodMs); }
                catch { Interlocked.Exchange(ref _reaperTimerArmed, 0); }
            }
        }

        private void RunOriginAndPipeReaper()
        {
            if (!_isRunning) return;
            if (Interlocked.CompareExchange(ref _reaperInFlight, 1, 0) != 0) return;
            try
            {
                if (_keepAliveOriginPool.IsEmpty && _activePipes.IsEmpty &&
                    _hostStrategyCache.Count <= 256 && _hostUserspaceStrategyCache.Count <= 256)
                {
                    TrimIdlePools(4, 2);
                    if (IdlePipeTimeoutMsForTest <= 0 && Interlocked.CompareExchange(ref _reaperTimerArmed, 0, 1) == 1)
                    {
                        try { _originReaperTimer?.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
                        if (!_keepAliveOriginPool.IsEmpty || !_activePipes.IsEmpty ||
                            _hostStrategyCache.Count > 256 || _hostUserspaceStrategyCache.Count > 256)
                        {
                            EnsureReaperTimerArmed();
                        }
                    }
                    return;
                }
                if (!_keepAliveOriginPool.IsEmpty) PruneKeepAliveOriginPool();
                if (_hostStrategyCache.Count > 256) PruneHostStrategyCache();
                if (_hostUserspaceStrategyCache.Count > 256) PruneUserspaceStrategyCache();
                if (!_activePipes.IsEmpty) SweepIdlePipes(false);
                if (_activePipes.IsEmpty) TrimIdlePools(4, 2);
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _reaperInFlight, 0);
            }
        }

        private static void TrimIdlePools(int maxBuffers, int maxSaea)
        {
            byte[] droppedBuf;
            while (PumpBufferPool.Count > maxBuffers && PumpBufferPool.TryPop(out droppedBuf)) { }
            SocketAsyncEventArgs droppedSaea;
            while (SaeaPool.Count > maxSaea && SaeaPool.TryPop(out droppedSaea))
            {
                try { droppedSaea.SetBuffer(null, 0, 0); } catch { }
                try { droppedSaea.Dispose(); } catch { }
            }
            while (SendSaeaPool.Count > maxSaea && SendSaeaPool.TryPop(out droppedSaea))
            {
                try { droppedSaea.SetBuffer(null, 0, 0); } catch { }
                try { droppedSaea.Dispose(); } catch { }
            }
        }

        internal static string BuildStableIpv4GatewayKey()
        {
            try
            {
                var parts = new List<string>(2);
                foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                        nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    if (NetworkAccelerator.IsIgnoredVirtualAdapter(nic.Name, nic.Description)) continue;
                    IPInterfaceProperties props = nic.GetIPProperties();
                    if (props == null || props.GatewayAddresses == null) continue;
                    string gw = null;
                    foreach (GatewayIPAddressInformation g in props.GatewayAddresses)
                    {
                        if (g != null && g.Address != null && g.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            string s = g.Address.ToString();
                            if (!string.Equals(s, "0.0.0.0", StringComparison.Ordinal)) { gw = s; break; }
                        }
                    }
                    if (string.IsNullOrEmpty(gw)) continue;
                    string v4 = "";
                    foreach (UnicastIPAddressInformation u in props.UnicastAddresses)
                    {
                        if (u != null && u.Address != null && u.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            v4 = u.Address.ToString();
                            break;
                        }
                    }
                    int ifIdx = 0;
                    try { IPv4InterfaceProperties v4p = props.GetIPv4Properties(); if (v4p != null) ifIdx = v4p.Index; } catch { }
                    parts.Add(ifIdx + ":" + gw + ":" + v4);
                }
                if (parts.Count == 0) return "";
                parts.Sort(StringComparer.Ordinal);
                return string.Join("|", parts.ToArray());
            }
            catch { return ""; }
        }

        private void HandleDebouncedNetworkChange()
        {
            if (!_isRunning) return;
            try
            {
                string currentFp = DohResolver.GetActiveNetworkFingerprint();
                string currentStableIpv4 = BuildStableIpv4GatewayKey();
                lock (_networkChangeLock)
                {
                    if (!ShouldResetForNetworkFingerprint(ref _lastNetworkFingerprint, currentFp))
                        return;

                    // Zero-flap guard: if physical IPv4 NIC + gateway did NOT change (e.g. IPv6 RA or overlay churn),
                    // preserve active caches and pools cleanly.
                    if (!string.IsNullOrEmpty(_lastStableIpv4GatewayKey) &&
                        !string.IsNullOrEmpty(currentStableIpv4) &&
                        string.Equals(_lastStableIpv4GatewayKey, currentStableIpv4, StringComparison.Ordinal))
                    {
                        return;
                    }
                    _lastStableIpv4GatewayKey = currentStableIpv4;
                }
                ClearHostStrategyCache();
                ClearKeepAliveOriginPool();
                if (TryClaimGlobalNetworkResetForFingerprint(currentFp))
                {
                    TelegramWssFront.OnNetworkChanged();
                }
                string netFp = IspFingerprinter.GetCurrentNetworkFingerprint();
                IspFingerprinter.OnNetworkChanged(netFp, msg => LogEvent(msg, false));
                LogEvent("Смена сети: адаптивная топология и пул соединений обновлены.", true);
            }
            catch { }
        }

        /// <summary>
        /// One-click recovery: resets stale proxy/userspace caches, origin keep-alive sockets,
        /// half-dead pipes, Telegram WSS pools/bridges, MTU, VPN symbiosis,
        /// and ISP topology state cleanly without restarting NetPulse.exe.
        /// </summary>
        public void ForceRefreshNetworkState()
        {
            try
            {
                ClearHostStrategyCache();
                ClearKeepAliveOriginPool();
                SweepIdlePipes(true);
                try { NetworkAccelerator.RefreshVpnSymbiosisSnapshotNow(); } catch { }
                try { NetworkAccelerator.RefreshActiveMtu(); } catch { }
                try { TelegramWssFront.ForceRefreshNow(true); } catch { }
                string currentFp = DohResolver.GetActiveNetworkFingerprint();
                string currentStableIpv4 = BuildStableIpv4GatewayKey();
                lock (_networkChangeLock)
                {
                    _lastNetworkFingerprint = currentFp;
                    _lastStableIpv4GatewayKey = currentStableIpv4;
                }
                try { IspStrategyCore.HandleNetworkChanged(currentFp); } catch { }
                try
                {
                    string netFp = IspFingerprinter.GetCurrentNetworkFingerprint();
                    IspFingerprinter.OnNetworkChanged(netFp, msg => LogEvent(msg, false));
                }
                catch { }
                LogEvent("Принудительное обновление сети: кэш стратегий и Telegram WSS переподключены.", true);
            }
            catch { }
        }

        public int HostStrategyCacheCount => _hostStrategyCache.Count;

        public void ClearHostStrategyCache()
        {
            _hostStrategyCache.Clear();
            _hostUserspaceStrategyCache.Clear();
        }

        public bool TryGetCachedUserspaceStrategy(string host, out UserspaceDesyncStrategy strategy)
        {
            strategy = UserspaceDesyncStrategy.Compact4Record;
            string exactKey, parentKey;
            GetStrategyCacheKeys(host, out exactKey, out parentKey);
            if (exactKey == null) return false;

            long minFreshTicks = DateTime.UtcNow.AddMinutes(-30).Ticks;
            UserspaceStrategyEntry entry;
            if (_hostUserspaceStrategyCache.TryGetValue(exactKey, out entry) && entry.UpdatedAtTicks >= minFreshTicks)
            {
                strategy = entry.Strategy;
                return true;
            }
            if (parentKey != null && _hostUserspaceStrategyCache.TryGetValue(parentKey, out entry) && entry.UpdatedAtTicks >= minFreshTicks)
            {
                strategy = entry.Strategy;
                return true;
            }
            return false;
        }

        private bool HasProvenUserspaceStrategy(string host)
        {
            string exactKey, parentKey;
            GetStrategyCacheKeys(host, out exactKey, out parentKey);
            if (exactKey == null) return false;
            long minFreshTicks = DateTime.UtcNow.AddMinutes(-30).Ticks;
            UserspaceStrategyEntry entry;
            if (_hostUserspaceStrategyCache.TryGetValue(exactKey, out entry) && entry.UpdatedAtTicks >= minFreshTicks)
            {
                return entry.FailureStreak == 0;
            }
            if (parentKey != null && _hostUserspaceStrategyCache.TryGetValue(parentKey, out entry) && entry.UpdatedAtTicks >= minFreshTicks)
            {
                return entry.FailureStreak == 0;
            }
            return false;
        }

        private static bool IsGoogleVideoHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            return host.EndsWith(".googlevideo.com", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(host, "googlevideo.com", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsGoogleOrYouTubeProxyRaceHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            return IsGoogleVideoHost(host) || TlsDpiSplitter.IsGoogleOrYouTubeDomain(host);
        }

        private static bool IsLoopbackTargetHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            IPAddress ip;
            return IPAddress.TryParse(host, out ip) && IPAddress.IsLoopback(ip);
        }

        internal static bool IsProxySelfTarget(string host, int port, int httpPort, int socksPort, int tgNatPort = 10810)
        {
            if (port != httpPort && port != socksPort && (tgNatPort <= 0 || port != tgNatPort))
                return false;
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.StartsWith("[") && h.EndsWith("]") && h.Length > 2)
                h = h.Substring(1, h.Length - 2);
            if (h == "localhost" || h == "localhost.localdomain")
                return true;
            IPAddress ip;
            return IPAddress.TryParse(h, out ip) && IPAddress.IsLoopback(ip);
        }

        private bool IsSelfTarget(string host, int port)
        {
            return IsProxySelfTarget(host, port, HttpPort, SocksPort, TelegramTransparentBridge.DefaultTransparentPort);
        }

        internal static bool EnablePhysicalBypassIfExternalTunnelActive()
        {
            if (PhysicalInterfaceRouter.ActivePhysicalIpv4IfIndex > 0)
                return false;
            try
            {
                bool hasExternalNetPulseTunnel = false;
                NetworkInterface[] nics = NetworkInterface.GetAllNetworkInterfaces();
                for (int i = 0; i < nics.Length; i++)
                {
                    NetworkInterface ni = nics[i];
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if ((ni.Name ?? "").IndexOf("NetPulse Tunnel", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        (ni.Description ?? "").IndexOf("NetPulse", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        hasExternalNetPulseTunnel = true;
                        break;
                    }
                }
                if (!hasExternalNetPulseTunnel) return false;

                int v4, v6;
                string ifName;
                if (PhysicalInterfaceRouter.FindPhysicalInternetInterface(out v4, out v6, out ifName) && v4 > 0)
                {
                    PhysicalInterfaceRouter.SetActivePhysicalInterface(v4, v6, ifName);
                    return true;
                }
            }
            catch { }
            return false;
        }

        internal static UserspaceDesyncStrategy MapKernelToUserspaceStrategy(KernelTlsStrategy ks)
        {
            switch (ks)
            {
                case KernelTlsStrategy.ExactSeqTspuTtlSplit: return UserspaceDesyncStrategy.Hdr2Sni2Bulk;
                case KernelTlsStrategy.ExactSeqBadSumDisorder: return UserspaceDesyncStrategy.OobSniSplit;
                case KernelTlsStrategy.FakeLessMicroInOrder: return UserspaceDesyncStrategy.Micro4FullFlush;
                case KernelTlsStrategy.ExactSeqBadAckSplit: return UserspaceDesyncStrategy.SldRecord3Tcp1BFlush;
                case KernelTlsStrategy.SeqOverlapAndMultiFooling: return UserspaceDesyncStrategy.Micro6SldFlush;
                case KernelTlsStrategy.FakeLessCompactDisorder:
                default:
                    return UserspaceDesyncStrategy.Compact4Tcp16;
            }
        }

        public UserspaceDesyncStrategy SelectUserspaceStrategy(string host)
        {
            UserspaceDesyncStrategy cached;
            if (TryGetCachedUserspaceStrategy(host, out cached))
                return cached;
            if (IsGoogleVideoHost(host) || PacketDesyncCodec.IsYoutubeOrGoogleVideoHost(host))
                return UserspaceDesyncStrategy.OobSniSplit;
            IspTopologyProfile topo = IspStrategyCore.ActiveProfile;
            if (topo != null && !topo.IsCleanIsp && (topo.Has16KbThrottle || topo.DirectQuicBlocked))
            {
                KernelTlsStrategy globalKernel = IspStrategyCore.GetGlobalPreferredInitialStrategy(false, false);
                return MapKernelToUserspaceStrategy(globalKernel);
            }
            return UserspaceDesyncStrategy.Compact4Tcp16;
        }

        public void RecordUserspaceStrategySuccess(string host, UserspaceDesyncStrategy strategy)
        {
            string exactKey, parentKey;
            GetStrategyCacheKeys(host, out exactKey, out parentKey);
            if (exactKey == null) return;

            if (_hostUserspaceStrategyCache.Count >= MaxHostStrategyEntries)
            {
                PruneUserspaceStrategyCache();
            }

            long nowTicks = DateTime.UtcNow.Ticks;
            _hostUserspaceStrategyCache[exactKey] = new UserspaceStrategyEntry
            {
                Strategy = strategy,
                FailureStreak = 0,
                UpdatedAtTicks = nowTicks
            };
            if (parentKey != null)
            {
                _hostUserspaceStrategyCache[parentKey] = new UserspaceStrategyEntry
                {
                    Strategy = strategy,
                    FailureStreak = 0,
                    UpdatedAtTicks = nowTicks
                };
            }
        }

        public UserspaceDesyncStrategy RecordUserspaceStrategyFailure(string host, UserspaceDesyncStrategy failedStrategy)
        {
            UserspaceDesyncStrategy[] ladder = (IsGoogleVideoHost(host) || PacketDesyncCodec.IsYoutubeOrGoogleVideoHost(host))
                ? GgcUserspaceStrategyRotation
                : UserspaceStrategyRotation;

            int nextIdx = 0;
            for (int i = 0; i < ladder.Length; i++)
            {
                if (ladder[i] == failedStrategy)
                {
                    nextIdx = (i + 1) % ladder.Length;
                    break;
                }
            }
            UserspaceDesyncStrategy nextStrategy = ladder[nextIdx];

            string exactKey, parentKey;
            GetStrategyCacheKeys(host, out exactKey, out parentKey);
            if (exactKey == null) return nextStrategy;

            if (_hostUserspaceStrategyCache.Count >= MaxHostStrategyEntries)
            {
                PruneUserspaceStrategyCache();
            }

            long nowTicks = DateTime.UtcNow.Ticks;
            long minFreshTicks = nowTicks - TimeSpan.FromMinutes(30).Ticks;
            _hostUserspaceStrategyCache[exactKey] = new UserspaceStrategyEntry
            {
                Strategy = nextStrategy,
                FailureStreak = 1,
                UpdatedAtTicks = nowTicks
            };
            if (parentKey != null)
            {
                // v6.7: A single 443-blackholed Stockholm GGC cluster (e.g. rr3---sn-5go7yner.googlevideo.com)
                // must NEVER poison the proven working parent SLD strategy for healthy local/EU GGC nodes!
                UserspaceStrategyEntry existingParent;
                bool keepProvenGgcParent = DohResolver.IsClusterPinnedGgcHost(host) &&
                    _hostUserspaceStrategyCache.TryGetValue(parentKey, out existingParent) &&
                    existingParent.FailureStreak == 0 &&
                    existingParent.UpdatedAtTicks >= minFreshTicks;
                if (!keepProvenGgcParent)
                {
                    _hostUserspaceStrategyCache[parentKey] = new UserspaceStrategyEntry
                    {
                        Strategy = nextStrategy,
                        FailureStreak = 1,
                        UpdatedAtTicks = nowTicks
                    };
                }
            }
            return nextStrategy;
        }

        internal UserspaceDesyncStrategy DemoteUserspaceStrategyOnMidStreamThrottle(string host, UserspaceDesyncStrategy throttledStrategy)
        {
            Interlocked.Increment(ref _midStreamThrottlesDetected);
            return RecordUserspaceStrategyFailure(host, throttledStrategy);
        }

        private bool RecordMidStreamThrottleStrikeAndCheckConfirmed(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            long now = DateTime.UtcNow.Ticks;
            if (_midStreamThrottleStrikes.Count >= 256)
            {
                long cutoff = now - MidStreamThrottleConfirmWindowTicks;
                foreach (var kv in _midStreamThrottleStrikes)
                {
                    if (kv.Value == null || kv.Value.WindowStartTicks < cutoff)
                    {
                        ProxyThrottleStrikeState ignored;
                        _midStreamThrottleStrikes.TryRemove(kv.Key, out ignored);
                    }
                }
            }
            ProxyThrottleStrikeState st = _midStreamThrottleStrikes.GetOrAdd(host, _ => new ProxyThrottleStrikeState());
            lock (st)
            {
                if (st.WindowStartTicks <= 0 || (now - st.WindowStartTicks) > MidStreamThrottleConfirmWindowTicks)
                {
                    st.WindowStartTicks = now;
                    st.Strikes = 1;
                    return false;
                }
                st.Strikes++;
                if (st.Strikes >= 2)
                {
                    st.Strikes = 0;
                    st.WindowStartTicks = now;
                    return true;
                }
                return false;
            }
        }

        private void PruneUserspaceStrategyCache()
        {
            long cutoff = DateTime.UtcNow.AddMinutes(-30).Ticks;
            foreach (var kv in _hostUserspaceStrategyCache)
            {
                if (kv.Value.UpdatedAtTicks < cutoff)
                {
                    UserspaceStrategyEntry ignored;
                    _hostUserspaceStrategyCache.TryRemove(kv.Key, out ignored);
                }
            }
            if (_hostUserspaceStrategyCache.Count >= MaxHostStrategyEntries)
            {
                int removeTarget = _hostUserspaceStrategyCache.Count / 2;
                foreach (var k in _hostUserspaceStrategyCache.Keys)
                {
                    if (removeTarget-- <= 0) break;
                    UserspaceStrategyEntry ignored;
                    _hostUserspaceStrategyCache.TryRemove(k, out ignored);
                }
            }
        }

        private static bool IsMultiTenantSharedDomain(string sld)
        {
            if (string.IsNullOrEmpty(sld)) return false;
            return sld == "cloudfront.net" ||
                   sld == "akamaiedge.net" ||
                   sld == "akamaihd.net" ||
                   sld == "akamaized.net" ||
                   sld == "fastly.net" ||
                   sld == "cloudflare.net" ||
                   sld == "workers.dev" ||
                   sld == "pages.dev" ||
                   sld == "amazonaws.com" ||
                   sld == "googleusercontent.com" ||
                   sld == "azureedge.net";
        }

        internal static void GetStrategyCacheKeysForTest(string host, out string exactKey, out string parentKey)
            => GetStrategyCacheKeys(host, out exactKey, out parentKey);

        private static void GetStrategyCacheKeys(string host, out string exactKey, out string parentKey)
        {
            exactKey = null;
            parentKey = null;
            if (string.IsNullOrWhiteSpace(host)) return;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.StartsWith("[") && h.EndsWith("]") && h.Length > 2)
            {
                h = h.Substring(1, h.Length - 2);
            }
            if (h.Length == 0) return;
            exactKey = h;

            IPAddress parsed;
            if (IPAddress.TryParse(h, out parsed)) return;

            // Isolate cluster-pinned YouTube GGC nodes (rr*---sn-*) by cluster suffix so a local RU ISP GGC win
            // (e.g. sn-xapbiu-ov1e using OobSniSplit) NEVER poisons EU Google GGCs (e.g. sn-u15hn5-50 / sn-5hnekn7l)!
            int ggcNodeIdx;
            string ggcPrefix;
            string ggcSuffix;
            if (DohResolver.TryParseGgcSiblingCluster(h, out ggcNodeIdx, out ggcPrefix, out ggcSuffix) &&
                !string.IsNullOrEmpty(ggcSuffix))
            {
                parentKey = "ggc-cluster:" + ggcSuffix;
                return;
            }

            int lastDot = h.LastIndexOf('.');
            if (lastDot <= 0) return;
            int prevDot = h.LastIndexOf('.', lastDot - 1);
            if (prevDot > 0)
            {
                string candidate = h.Substring(prevDot + 1);
                int sldLen = lastDot - prevDot - 1;
                int tldLen = h.Length - lastDot - 1;
                if (!(sldLen <= 3 && tldLen == 2) && !IsMultiTenantSharedDomain(candidate))
                {
                    parentKey = candidate;
                }
            }
        }

        public bool TryGetCachedHostStrategy(string host, out HostDesyncStrategy strategy)
        {
            strategy = HostDesyncStrategy.SldHeaderMicroSplit;
            string exactKey, parentKey;
            GetStrategyCacheKeys(host, out exactKey, out parentKey);
            if (exactKey == null) return false;

            long minFreshTicks = DateTime.UtcNow.AddMinutes(-30).Ticks;
            HostStrategyEntry entry;
            if (_hostStrategyCache.TryGetValue(exactKey, out entry) && entry.UpdatedAtTicks >= minFreshTicks)
            {
                strategy = entry.Strategy;
                return true;
            }
            if (parentKey != null && _hostStrategyCache.TryGetValue(parentKey, out entry) && entry.UpdatedAtTicks >= minFreshTicks)
            {
                strategy = entry.Strategy;
                return true;
            }
            return false;
        }

        public HostDesyncStrategy SelectHostStrategy(string host)
        {
            HostDesyncStrategy cached;
            if (TryGetCachedHostStrategy(host, out cached))
                return cached;
            return HostDesyncStrategy.SldHeaderMicroSplit;
        }

        public void RecordHostStrategySuccess(string host, HostDesyncStrategy strategy)
        {
            string exactKey, parentKey;
            GetStrategyCacheKeys(host, out exactKey, out parentKey);
            if (exactKey == null) return;

            if (_hostStrategyCache.Count >= MaxHostStrategyEntries)
            {
                PruneHostStrategyCache();
            }

            long nowTicks = DateTime.UtcNow.Ticks;
            _hostStrategyCache[exactKey] = new HostStrategyEntry
            {
                Strategy = strategy,
                FailureStreak = 0,
                UpdatedAtTicks = nowTicks
            };
            if (parentKey != null)
            {
                _hostStrategyCache[parentKey] = new HostStrategyEntry
                {
                    Strategy = strategy,
                    FailureStreak = 0,
                    UpdatedAtTicks = nowTicks
                };
            }
        }

        public HostDesyncStrategy RecordHostStrategyFailure(string host, HostDesyncStrategy failedStrategy)
        {
            int nextIdx = 0;
            for (int i = 0; i < StrategyRotation.Length; i++)
            {
                if (StrategyRotation[i] == failedStrategy)
                {
                    nextIdx = (i + 1) % StrategyRotation.Length;
                    break;
                }
            }
            HostDesyncStrategy nextStrategy = StrategyRotation[nextIdx];

            string exactKey, parentKey;
            GetStrategyCacheKeys(host, out exactKey, out parentKey);
            if (exactKey == null) return nextStrategy;

            if (_hostStrategyCache.Count >= MaxHostStrategyEntries)
            {
                PruneHostStrategyCache();
            }

            long nowTicks = DateTime.UtcNow.Ticks;
            var updated = new HostStrategyEntry
            {
                Strategy = nextStrategy,
                FailureStreak = 1,
                UpdatedAtTicks = nowTicks
            };
            _hostStrategyCache[exactKey] = updated;
            if (parentKey != null)
            {
                _hostStrategyCache[parentKey] = new HostStrategyEntry
                {
                    Strategy = nextStrategy,
                    FailureStreak = 1,
                    UpdatedAtTicks = nowTicks
                };
            }
            return nextStrategy;
        }

        private void PruneHostStrategyCache()
        {
            long cutoff = DateTime.UtcNow.AddMinutes(-30).Ticks;
            foreach (var kv in _hostStrategyCache)
            {
                if (kv.Value.UpdatedAtTicks < cutoff)
                {
                    HostStrategyEntry ignored;
                    _hostStrategyCache.TryRemove(kv.Key, out ignored);
                }
            }
            if (_hostStrategyCache.Count >= MaxHostStrategyEntries)
            {
                int removeTarget = _hostStrategyCache.Count / 2;
                foreach (var k in _hostStrategyCache.Keys)
                {
                    if (removeTarget-- <= 0) break;
                    HostStrategyEntry ignored;
                    _hostStrategyCache.TryRemove(k, out ignored);
                }
            }
        }

        private Socket TryTakePooledOriginSocket(string originKey)
        {
            long minTicks = DateTime.UtcNow.AddSeconds(-20).Ticks;
            var toClose = new List<Socket>();
            Socket picked = null;
            lock (_originPoolLock)
            {
                ConcurrentQueue<PooledOriginSocket> queue;
                if (!_keepAliveOriginPool.TryGetValue(originKey, out queue)) return null;
                PooledOriginSocket item;
                while (queue.TryDequeue(out item))
                {
                    if (_originPoolTotal > 0) _originPoolTotal--;
                    Socket s = item != null ? item.Socket : null;
                    if (s != null && item.LastUsedTicks >= minTicks && IsSocketAlive(s))
                    {
                        try
                        {
                            if (s.Available == 0 && !s.Poll(0, SelectMode.SelectError))
                            {
                                picked = s;
                                break;
                            }
                        }
                        catch { }
                    }
                    if (s != null) toClose.Add(s);
                }
                if (queue.IsEmpty)
                {
                    ConcurrentQueue<PooledOriginSocket> ignored;
                    _keepAliveOriginPool.TryRemove(originKey, out ignored);
                }
            }
            for (int i = 0; i < toClose.Count; i++) SafeCloseOutboundSocket(toClose[i]);
            return picked;
        }

        private void ReturnPooledOriginSocket(string originKey, Socket sock)
        {
            if (sock == null) return;
            if (!_isRunning || string.IsNullOrEmpty(originKey) || !IsSocketAlive(sock))
            {
                SafeCloseOutboundSocket(sock);
                return;
            }
            try
            {
                if (sock.Available != 0 || sock.Poll(0, SelectMode.SelectError))
                {
                    SafeCloseOutboundSocket(sock);
                    return;
                }
            }
            catch
            {
                SafeCloseOutboundSocket(sock);
                return;
            }

            bool added = false;
            lock (_originPoolLock)
            {
                if (_isRunning && _originPoolTotal < MaxOriginPoolTotal)
                {
                    ConcurrentQueue<PooledOriginSocket> queue = _keepAliveOriginPool.GetOrAdd(
                        originKey, _ => new ConcurrentQueue<PooledOriginSocket>());
                    if (queue.Count < MaxOriginPoolPerHost)
                    {
                        queue.Enqueue(new PooledOriginSocket
                        {
                            Socket = sock,
                            LastUsedTicks = DateTime.UtcNow.Ticks
                        });
                        _originPoolTotal++;
                        added = true;
                    }
                }
            }
            if (!added)
            {
                SafeCloseOutboundSocket(sock);
                return;
            }
            EnsureReaperTimerArmed();
        }

        private void PruneKeepAliveOriginPool()
        {
            if (_keepAliveOriginPool.IsEmpty) return;
            long cutoff = DateTime.UtcNow.AddSeconds(-30).Ticks;
            var toClose = new List<Socket>();
            lock (_originPoolLock)
            {
                var keysToRemove = new List<string>();
                foreach (var kv in _keepAliveOriginPool)
                {
                    var q = kv.Value;
                    int count = q.Count;
                    for (int i = 0; i < count; i++)
                    {
                        PooledOriginSocket item;
                        if (!q.TryDequeue(out item)) break;
                        if (item != null && item.LastUsedTicks >= cutoff && IsSocketAlive(item.Socket))
                        {
                            q.Enqueue(item);
                        }
                        else
                        {
                            if (_originPoolTotal > 0) _originPoolTotal--;
                            if (item != null && item.Socket != null) toClose.Add(item.Socket);
                        }
                    }
                    if (q.IsEmpty)
                    {
                        keysToRemove.Add(kv.Key);
                    }
                }
                for (int i = 0; i < keysToRemove.Count; i++)
                {
                    ConcurrentQueue<PooledOriginSocket> removed;
                    if (_keepAliveOriginPool.TryRemove(keysToRemove[i], out removed) && removed != null)
                    {
                        PooledOriginSocket orphan;
                        while (removed.TryDequeue(out orphan))
                        {
                            if (_originPoolTotal > 0) _originPoolTotal--;
                            if (orphan != null && orphan.Socket != null) toClose.Add(orphan.Socket);
                        }
                    }
                }
            }
            for (int i = 0; i < toClose.Count; i++) SafeCloseOutboundSocket(toClose[i]);
        }

        internal void SweepIdlePipesForTest() => SweepIdlePipes(false);

        private void SweepIdlePipes(bool forceCheckDead = false)
        {
            if (_activePipes.IsEmpty) return;
            long nowTicks = DateTime.UtcNow.Ticks;
            bool hasTestTimeout = IdlePipeTimeoutMsForTest > 0;
            int hardTimeoutMs = hasTestTimeout ? IdlePipeTimeoutMsForTest : 3600000; // >= 1h for healthy idle WS/push/keep-alive
            long hardCutoffTicks = nowTicks - TimeSpan.FromMilliseconds(hardTimeoutMs).Ticks;
            long deadPeerCutoffTicks = forceCheckDead
                ? nowTicks
                : (nowTicks - TimeSpan.FromSeconds(300).Ticks);
            foreach (var kv in _activePipes)
            {
                BidirectionalSaeaPipe pipe = kv.Value;
                if (pipe != null && (pipe.IsIdleExpired(hardCutoffTicks) || pipe.IsHalfDeadIdle(deadPeerCutoffTicks)))
                {
                    try { pipe.AbortBoth(); } catch { }
                }
            }
        }

        private void ClearKeepAliveOriginPool()
        {
            var toClose = new List<Socket>();
            lock (_originPoolLock)
            {
                foreach (var kv in _keepAliveOriginPool)
                {
                    PooledOriginSocket item;
                    while (kv.Value.TryDequeue(out item))
                    {
                        if (item != null && item.Socket != null) toClose.Add(item.Socket);
                    }
                }
                _keepAliveOriginPool.Clear();
                _originPoolTotal = 0;
            }
            for (int i = 0; i < toClose.Count; i++) SafeCloseOutboundSocket(toClose[i]);
        }

        internal static void SafeCloseOutboundSocketForTest(Socket sock, ushort fallbackPort = 0)
        {
            SafeCloseOutboundSocket(sock, fallbackPort);
        }

        private static void SafeCloseOutboundSocket(Socket sock, ushort fallbackPort = 0)
        {
            if (sock == null)
            {
                if (fallbackPort != 0) PolymorphicStealthCodec.ReleaseBypassOwnedPortMs(fallbackPort, 1200);
                return;
            }
            ushort localPort = fallbackPort;
            uint remoteIp = 0;
            ushort remotePort = 0;
            if (localPort == 0)
            {
                try
                {
                    var ep = sock.LocalEndPoint as IPEndPoint;
                    if (ep != null && ep.Port > 0) localPort = (ushort)ep.Port;
                }
                catch { }
            }
            try
            {
                var rep = sock.RemoteEndPoint as IPEndPoint;
                if (rep != null && rep.AddressFamily == AddressFamily.InterNetwork && rep.Port > 0)
                {
                    remoteIp = PolymorphicStealthCodec.Ipv4AddressToUint(rep.Address);
                    remotePort = (ushort)rep.Port;
                }
            }
            catch { }
            try { sock.Close(); } catch { }
            PolymorphicStealthCodec.ReleaseBypassOwnedSocket(sock, localPort, 1200, remoteIp, remotePort);
        }

        public string[] GetRecentEvents()
        {
            return _recentEvents.ToArray();
        }

        private void LogEvent(string msg, bool forceUi = false)
        {
            string entry = "[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg;
            _recentEvents.Enqueue(entry);
            while (_recentEvents.Count > 80)
            {
                string dropped;
                _recentEvents.TryDequeue(out dropped);
            }

            long now = DateTime.UtcNow.Ticks;
            long prev = Interlocked.Read(ref _lastUiLogTicks);
            if (forceUi || (now - prev >= TimeSpan.FromMilliseconds(75).Ticks &&
                            Interlocked.CompareExchange(ref _lastUiLogTicks, now, prev) == prev))
            {
                try { OnLogEvent?.Invoke(entry); } catch { }
            }
        }

        private const int HalfCloseDrainTimeoutMs = 30000;
        private static readonly byte[] TcpKeepAliveValues = BuildTcpKeepAliveValues(1u, 30000u, 10000u);

        private static byte[] BuildTcpKeepAliveValues(uint onOff, uint keepAliveTimeMs, uint keepAliveIntervalMs)
        {
            byte[] buf = new byte[12];
            BitConverter.GetBytes(onOff).CopyTo(buf, 0);
            BitConverter.GetBytes(keepAliveTimeMs).CopyTo(buf, 4);
            BitConverter.GetBytes(keepAliveIntervalMs).CopyTo(buf, 8);
            return buf;
        }

        public static void ConfigureHighSpeedSocket(Socket socket)
        {
            if (socket == null) return;
            try { socket.NoDelay = true; } catch { }
            try { socket.ReceiveBufferSize = SocketKernelBufferSize; } catch { }
            try { socket.SendBufferSize = SocketKernelBufferSize; } catch { }
            try { socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true); } catch { }
            try { socket.IOControl(IOControlCode.KeepAliveValues, TcpKeepAliveValues, null); } catch { }
        }

        internal static void UpsizeSocketBuffersForBulk(Socket sock)
        {
            if (sock == null) return;
            try { sock.ReceiveBufferSize = BulkSocketKernelBufferSize; } catch { }
            try { sock.SendBufferSize = BulkSocketKernelBufferSize; } catch { }
        }

        private static readonly string[] DirectGameAndPrivateDomains = new string[]
        {
            "steampowered.com",
            "steamcommunity.com",
            "steamcontent.com",
            "steamstatic.com",
            "steamserver.net",
            "steamgames.com",
            "valvesoftware.com",
            "epicgames.com",
            "epicgames.dev",
            "epic.gm",
            "fortnite.com",
            "unrealengine.com",
            "easyanticheat.net",
            "easy.ac",
            "eac-cdn.com",
            "bhvrdbd.com",
            "bhvrinteractive.com",
            "deadbydaylight.com",
            "amazonaws.com",
            "cloudfront.net",
            "akamaized.net",
            "akamaihd.net",
            "fastly.net",
            "azureedge.net",
            "vivox.com",
            "playfabapi.com",
            "playfab.com",
            "multiplay.com",
            "hathora.dev",
            "edgegap.com",
            "photonengine.com",
            "photoncloud.com",
            "roblox.com",
            "rbxcdn.com",
            "parsec.app",
            "battleye.com",
            "riotgames.com",
            "riotcdn.net",
            "valorant.com",
            "leagueoflegends.com",
            "apexlegends.com",
            "xboxlive.com",
            "playstation.net",
            "nintendo.net",
            "rockstargames.com",
            "ubisoft.com",
            "ea.com",
            "blizzard.com",
            "battle.net",
            "facepunch.com",
            "escapefromtarkov.com",
            "wargaming.net",
            "gaijin.net",
            "hoyoverse.com",
            "mihoyo.com",
            "activision.com",
            "callofduty.com",
            "bungie.net",
            "krafton.com",
            "pubg.com",
            "minecraft.net",
            "mojang.com",
            "unity3d.com",
            "i3d.net",
            "zenlayer.com",
            "leaseweb.net",
            "hetzner.com",
            "ovh.net",
            "oraclecloud.com",
            "sentry.io",
            "launchdarkly.com",
            "datadoghq.com",
            "supercell.com",
            "2k.com",
            "take2games.com",
            "warnerbros.com"
        };

        private static bool IsPrivateOrLocalIp(IPAddress ip)
        {
            if (ip == null) return false;
            if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.None) || ip.Equals(IPAddress.IPv6Any))
                return true;

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = ip.GetAddressBytes();
                int b0 = b[0] & 0xFF;
                int b1 = b[1] & 0xFF;
                if (b0 == 0 || b0 == 10 || b0 == 127) return true;
                if (b0 == 100 && b1 >= 64 && b1 <= 127) return true; // CGNAT 100.64.0.0/10
                if (b0 == 169 && b1 == 254) return true;             // Link-local
                if (b0 == 172 && b1 >= 16 && b1 <= 31) return true;  // RFC1918
                if (b0 == 192 && b1 == 168) return true;             // RFC1918
                if (b0 >= 224) return true;                          // Multicast / reserved
                return false;
            }

            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast)
                    return true;
                byte[] b = ip.GetAddressBytes();
                if ((b[0] & 0xFE) == 0xFC) return true; // Unique local fc00::/7
                return false;
            }
            return false;
        }

        private static bool IsPrivateNonLoopbackIp(IPAddress ip)
        {
            return ip != null && !IPAddress.IsLoopback(ip) && IsPrivateOrLocalIp(ip);
        }

        private static readonly string[] GameOnlyDirectDomains = new string[]
        {
            "steampowered.com",
            "steamcommunity.com",
            "steamcontent.com",
            "steamstatic.com",
            "steamserver.net",
            "steamgames.com",
            "valvesoftware.com",
            "epicgames.com",
            "epicgames.dev",
            "epic.gm",
            "fortnite.com",
            "unrealengine.com",
            "easyanticheat.net",
            "easy.ac",
            "eac-cdn.com",
            "bhvrdbd.com",
            "bhvrinteractive.com",
            "deadbydaylight.com",
            "vivox.com",
            "playfabapi.com",
            "playfab.com",
            "multiplay.com",
            "hathora.dev",
            "edgegap.com",
            "photonengine.com",
            "photoncloud.com",
            "roblox.com",
            "rbxcdn.com",
            "parsec.app",
            "battleye.com",
            "riotgames.com",
            "riotcdn.net",
            "valorant.com",
            "leagueoflegends.com",
            "apexlegends.com",
            "xboxlive.com",
            "playstation.net",
            "nintendo.net",
            "rockstargames.com",
            "ubisoft.com",
            "ea.com",
            "blizzard.com",
            "battle.net",
            "facepunch.com",
            "escapefromtarkov.com",
            "wargaming.net",
            "gaijin.net",
            "hoyoverse.com",
            "mihoyo.com",
            "activision.com",
            "callofduty.com",
            "bungie.net",
            "krafton.com",
            "pubg.com",
            "minecraft.net",
            "mojang.com",
            "unity3d.com",
            "i3d.net",
            "supercell.com",
            "2k.com",
            "take2games.com",
            "warnerbros.com"
        };

        private static bool TryNormalizeAndCheckBaseDirectHost(string host, out string normalized)
        {
            normalized = null;
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.StartsWith("[") && h.EndsWith("]") && h.Length > 2)
                h = h.Substring(1, h.Length - 2);
            normalized = h;

            if (h == "localhost" || h == "localhost.localdomain" || !h.Contains("."))
                return true;

            IPAddress parsedIp;
            if (IPAddress.TryParse(h, out parsedIp))
            {
                return IsPrivateOrLocalIp(parsedIp);
            }

            if (h.EndsWith(".ru", StringComparison.Ordinal) ||
                h.EndsWith(".xn--p1ai", StringComparison.Ordinal) ||
                h.EndsWith(".su", StringComparison.Ordinal) ||
                h.EndsWith(".by", StringComparison.Ordinal) ||
                h.EndsWith(".kz", StringComparison.Ordinal) ||
                h.EndsWith(".local", StringComparison.Ordinal) ||
                h.EndsWith(".lan", StringComparison.Ordinal) ||
                h.EndsWith(".home", StringComparison.Ordinal) ||
                h.EndsWith(".home.arpa", StringComparison.Ordinal) ||
                h.EndsWith(".internal", StringComparison.Ordinal) ||
                h.EndsWith(".arpa", StringComparison.Ordinal) ||
                h == "msftconnecttest.com" || h.EndsWith(".msftconnecttest.com", StringComparison.Ordinal) ||
                h == "msftncsi.com" || h.EndsWith(".msftncsi.com", StringComparison.Ordinal) ||
                h == "vk.com" || h.EndsWith(".vk.com", StringComparison.Ordinal) ||
                h == "userapi.com" || h.EndsWith(".userapi.com", StringComparison.Ordinal) ||
                h.EndsWith(".vkuseraudio.net", StringComparison.Ordinal) ||
                h.EndsWith(".vkuservideo.net", StringComparison.Ordinal) ||
                h == "yandex.net" || h.EndsWith(".yandex.net", StringComparison.Ordinal) ||
                h == "yandex.com" || h.EndsWith(".yandex.com", StringComparison.Ordinal) ||
                h == "ya.ru" || h.EndsWith(".ya.ru", StringComparison.Ordinal) ||
                h == "max.ru" || h.EndsWith(".max.ru", StringComparison.Ordinal) ||
                h == "gosuslugi.ru" || h.EndsWith(".gosuslugi.ru", StringComparison.Ordinal) ||
                h == "sberbank.ru" || h.EndsWith(".sberbank.ru", StringComparison.Ordinal) ||
                h == "mail.ru" || h.EndsWith(".mail.ru", StringComparison.Ordinal) ||
                h == "ozon.ru" || h.EndsWith(".ozon.ru", StringComparison.Ordinal) ||
                h == "wildberries.ru" || h.EndsWith(".wildberries.ru", StringComparison.Ordinal) ||
                h == "wb.ru" || h.EndsWith(".wb.ru", StringComparison.Ordinal) ||
                h == "avito.ru" || h.EndsWith(".avito.ru", StringComparison.Ordinal) ||
                h == "dzen.ru" || h.EndsWith(".dzen.ru", StringComparison.Ordinal) ||
                h == "ok.ru" || h.EndsWith(".ok.ru", StringComparison.Ordinal) ||
                h == "rutube.ru" || h.EndsWith(".rutube.ru", StringComparison.Ordinal) ||
                h == "kinopoisk.ru" || h.EndsWith(".kinopoisk.ru", StringComparison.Ordinal))
            {
                return true;
            }
            return false;
        }

        private static bool MatchesDomainList(string h, string[] list)
        {
            if (string.IsNullOrEmpty(h)) return false;
            IPAddress parsedIp;
            if (IPAddress.TryParse(h, out parsedIp)) return false;
            for (int i = 0; i < list.Length; i++)
            {
                string g = list[i];
                if (h == g || h.EndsWith("." + g, StringComparison.Ordinal))
                    return true;
            }
            return false;
        }

        /// <summary>
        /// Checks ONLY pure domestic (.ru/.рф/.su/.by/.kz/VK/Yandex/Gosuslugi/Sber/Ozon/WB) and localhost/LAN/RFC1918 hosts.
        /// Foreign game &amp; anti-cheat CDNs return false so they receive RFC-safe 0-fake TLS splitting on Packet #1.
        /// </summary>
        public static bool IsPureDomesticOrLocalHost(string host)
        {
            string h;
            return TryNormalizeAndCheckBaseDirectHost(host, out h);
        }

        /// <summary>
        /// Checks whether a host is domestic (.ru/.рф/.su/.by/.kz/VK/Yandex/etc.), LAN/RFC1918/loopback,
        /// or a game/anti-cheat/launcher/CDN domain that goes DIRECT in WinDivert Smart PAC mode.
        /// </summary>
        public static bool IsDomesticOrDirectHost(string host)
        {
            string h;
            if (TryNormalizeAndCheckBaseDirectHost(host, out h)) return true;
            return MatchesDomainList(h, DirectGameAndPrivateDomains);
        }

        /// <summary>
        /// Variant for Universal Foreign PAC fallback mode: keeps games and anti-cheats DIRECT while
        /// routing shared web CDNs (CloudFront, Fastly, Akamai, AWS, Sentry) through DoH + TLS desync.
        /// </summary>
        public static bool IsGameOnlyDirectHost(string host)
        {
            string h;
            if (TryNormalizeAndCheckBaseDirectHost(host, out h)) return true;
            return MatchesDomainList(h, GameOnlyDirectDomains);
        }

        private bool IsBypassDirectHost(string host)
        {
            return _smartPacMode ? IsDomesticOrDirectHost(host) : IsGameOnlyDirectHost(host);
        }

        private async Task AcceptSocksLoopAsync()
        {
            int consecutiveErrors = 0;

            while (_isRunning)
            {
                try
                {
                    TcpListener listener = _socksListener;
                    if (listener == null) break;
                    Socket client = await listener.AcceptSocketAsync().ConfigureAwait(false);
                    consecutiveErrors = 0;
                    ThreadPool.QueueUserWorkItem(_ => HandleSocks5Client(client));
                }
                catch (Exception ex)
                {
                    if (!_isRunning) break;
                    consecutiveErrors++;
                    if (consecutiveErrors == 1 || consecutiveErrors % 5 == 0)
                    {
                        LogEvent("SOCKS5 accept ошибка (#" + consecutiveErrors + "): " + ex.Message, true);
                    }
                    if (consecutiveErrors >= 5)
                    {
                        try
                        {
                            int bound;
                            TcpListener oldL = _socksListener;
                            TcpListener newL = BindListenerWithFallback(SocksPort, null, out bound);
                            _socksListener = newL;
                            SocksPort = bound;
                            try { oldL?.Stop(); } catch { }
                            consecutiveErrors = 0;
                            LogEvent("SOCKS5 listener перепривязан на 127.0.0.1:" + bound, true);
                        }
                        catch (Exception rebindEx)
                        {
                            LogEvent("SOCKS5 rebind ошибка: " + rebindEx.Message, true);
                        }
                    }
                    try { await Task.Delay(Math.Min(1000, 100 * consecutiveErrors)).ConfigureAwait(false); } catch { }
                }
            }
        }

        private async Task AcceptHttpLoopAsync()
        {
            int consecutiveErrors = 0;

            while (_isRunning)
            {
                try
                {
                    TcpListener listener = _httpListener;
                    if (listener == null) break;
                    Socket client = await listener.AcceptSocketAsync().ConfigureAwait(false);
                    consecutiveErrors = 0;
                    ThreadPool.QueueUserWorkItem(_ => HandleHttpClient(client));
                }
                catch (Exception ex)
                {
                    if (!_isRunning) break;
                    consecutiveErrors++;
                    if (consecutiveErrors == 1 || consecutiveErrors % 5 == 0)
                    {
                        LogEvent("HTTP accept ошибка (#" + consecutiveErrors + "): " + ex.Message, true);
                    }
                    if (consecutiveErrors >= 5)
                    {
                        try
                        {
                            int bound;
                            TcpListener oldL = _httpListener;
                            TcpListener newL = BindListenerWithFallback(HttpPort, null, out bound);
                            _httpListener = newL;
                            HttpPort = bound;
                            try { oldL?.Stop(); } catch { }
                            consecutiveErrors = 0;
                            LogEvent("HTTP listener перепривязан на 127.0.0.1:" + bound, true);
                        }
                        catch (Exception rebindEx)
                        {
                            LogEvent("HTTP rebind ошибка: " + rebindEx.Message, true);
                        }
                    }
                    try { await Task.Delay(Math.Min(1000, 100 * consecutiveErrors)).ConfigureAwait(false); } catch { }
                }
            }
        }

        /// <summary>
        /// Full RFC 1928 SOCKS5 listener supporting IPv4 (0x01), Domain (0x03), IPv6 (0x04)
        /// for both TCP CONNECT (0x01) and UDP ASSOCIATE (0x03).
        /// </summary>
        private void HandleSocks5Client(Socket clientSocket)
        {
            bool handedOff = false;
            try
            {
                ConfigureHighSpeedSocket(clientSocket);
                clientSocket.ReceiveTimeout = 10000;
                clientSocket.SendTimeout = 10000;

                using (var clientStream = new NetworkStream(clientSocket, false))
                {
                    int ver = clientStream.ReadByte();
                    if (ver != 0x05) return;

                    int nMethods = clientStream.ReadByte();
                    if (nMethods <= 0) return;
                    ReadExact(clientStream, nMethods);

                    // Reply: No authentication required (0x05 0x00)
                    clientStream.Write(new byte[] { 0x05, 0x00 }, 0, 2);

                    int reqVer = clientStream.ReadByte();
                    int cmd = clientStream.ReadByte();
                    int rsv = clientStream.ReadByte();
                    int atyp = clientStream.ReadByte();

                    if (reqVer != 0x05 || (cmd != 0x01 && cmd != 0x03))
                    {
                        clientStream.Write(new byte[] { 0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, 0, 10);
                        return;
                    }

                    string targetHost;
                    if (atyp == 0x01) // IPv4
                    {
                        byte[] ipBytes = ReadExact(clientStream, 4);
                        targetHost = new IPAddress(ipBytes).ToString();
                    }
                    else if (atyp == 0x03) // Domain name
                    {
                        int domainLen = clientStream.ReadByte();
                        if (domainLen <= 0) return;
                        byte[] domainBytes = ReadExact(clientStream, domainLen);
                        targetHost = Encoding.ASCII.GetString(domainBytes);
                    }
                    else if (atyp == 0x04) // IPv6
                    {
                        byte[] ip6Bytes = ReadExact(clientStream, 16);
                        targetHost = new IPAddress(ip6Bytes).ToString();
                    }
                    else
                    {
                        clientStream.Write(new byte[] { 0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, 0, 10);
                        return;
                    }

                    byte[] portBytes = ReadExact(clientStream, 2);
                    int targetPort = ((portBytes[0] & 0xFF) << 8) | (portBytes[1] & 0xFF);

                    if (cmd == 0x03) // UDP ASSOCIATE (RFC 1928)
                    {
                        handedOff = HandleSocks5UdpAssociate(clientSocket, clientStream, targetHost, targetPort);
                        return;
                    }

                    if (IsSelfTarget(targetHost, targetPort))
                    {
                        Interlocked.Increment(ref _selfLoopBlockedCount);
                        clientStream.Write(new byte[] { 0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, 0, 10);
                        return;
                    }

                    // Establish outbound TCP/Relay BEFORE sending SOCKS5 0x00 ACK (except Telegram DC hosts
                    // whose blackholed direct IP may be bridged over WSS once the client sends its 64B Obf2 header)
                    bool isDomestic = IsBypassDirectHost(targetHost);
                    int tgDc = isDomestic ? 0 : TelegramWssFront.DetectTelegramDc(targetHost);
                    bool deferTelegramConnect = tgDc > 0 && (targetPort == 443 || targetPort == 80 || targetPort == 5222);
                    Socket preConnectedRemote = deferTelegramConnect ? null : EstablishOutboundSocket(targetHost, targetPort, isDomestic);

                    if (preConnectedRemote == null && tgDc == 0)
                    {
                        // Honest SOCKS5 error reply (0x05 Connection refused) instead of premature 0x00
                        clientStream.Write(new byte[] { 0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, 0, 10);
                        return;
                    }

                    byte[] socksOkReply = BuildSocks5BoundReply(preConnectedRemote, SocksPort);
                    clientStream.Write(socksOkReply, 0, socksOkReply.Length);

                    clientSocket.ReceiveTimeout = 0;
                    clientSocket.SendTimeout = 0;

                    TunnelOutboundSession(clientSocket, clientStream, targetHost, targetPort, null, 0, preConnectedRemote, out handedOff);
                }
            }
            catch { }
            finally
            {
                if (!handedOff)
                {
                    try { clientSocket.Close(); } catch { }
                }
            }
        }

        private static byte[] BuildSocks5BoundReply(Socket remoteSocket, int fallbackPort)
        {
            try
            {
                var ep = remoteSocket != null ? remoteSocket.LocalEndPoint as IPEndPoint : null;
                if (ep != null)
                {
                    byte[] addrBytes = ep.Address.GetAddressBytes();
                    byte atyp = (byte)(ep.AddressFamily == AddressFamily.InterNetworkV6 ? 0x04 : 0x01);
                    byte[] rep = new byte[4 + addrBytes.Length + 2];
                    rep[0] = 0x05; rep[1] = 0x00; rep[2] = 0x00; rep[3] = atyp;
                    Buffer.BlockCopy(addrBytes, 0, rep, 4, addrBytes.Length);
                    rep[4 + addrBytes.Length] = (byte)((ep.Port >> 8) & 0xFF);
                    rep[5 + addrBytes.Length] = (byte)(ep.Port & 0xFF);
                    return rep;
                }
            }
            catch { }

            return new byte[]
            {
                0x05, 0x00, 0x00, 0x01,
                127, 0, 0, 1,
                (byte)((fallbackPort >> 8) & 0xFF),
                (byte)(fallbackPort & 0xFF)
            };
        }

        private Socket EstablishOutboundSocket(string targetHost, int targetPort, bool isDomestic, int ipOffset = 0)
        {
            return EstablishOutboundSocket(targetHost, targetPort, isDomestic, ipOffset, 0, CancellationToken.None);
        }

        private Socket EstablishOutboundSocket(string targetHost, int targetPort, bool isDomestic, int ipOffset, int timeoutOverrideMs, CancellationToken outerCt)
        {
            if (IsSelfTarget(targetHost, targetPort))
            {
                Interlocked.Increment(ref _selfLoopBlockedCount);
                return null;
            }
            if (outerCt.IsCancellationRequested) return null;
            int directTimeoutMs = timeoutOverrideMs > 0
                ? timeoutOverrideMs
                : ((_profile == BypassProfile.L3RelayBridge) ? 1200 : (DohResolver.IsClusterPinnedGgcHost(targetHost) ? 1800 : 3500));
            if (!isDomestic && ipOffset == 0 && _profile == BypassProfile.L3RelayBridge && L3RelayManager.GetCandidateRelays().Count > 0)
            {
                Socket relaySock = L3RelayManager.ConnectViaRelayCascade(targetHost, targetPort, 2400);
                if (relaySock != null)
                {
                    ConfigureHighSpeedSocket(relaySock);
                    return relaySock;
                }
            }

            Socket direct = DialDirectWithHappyEyeballs(targetHost, targetPort, directTimeoutMs, isDomestic, ipOffset, outerCt);
            if (direct != null)
            {
                ConfigureHighSpeedSocket(direct);
            }
            return direct;
        }

        private static Socket TryDialHealthyGgcSiblingSocket(string hostHint, int targetPort, uint deadIp4, int timeoutMs, CancellationToken ct)
        {
            if (string.IsNullOrEmpty(hostHint) || !DohResolver.IsClusterPinnedGgcHost(hostHint))
                return null;
            uint siblingIp4;
            if (!DohResolver.TryPickHealthyGgcSiblingIp(hostHint, deadIp4, out siblingIp4) || siblingIp4 == 0u || siblingIp4 == deadIp4)
                return null;
            IPAddress sip = new IPAddress(new byte[]
            {
                (byte)((siblingIp4 >> 24) & 0xFFu),
                (byte)((siblingIp4 >> 16) & 0xFFu),
                (byte)((siblingIp4 >> 8) & 0xFFu),
                (byte)(siblingIp4 & 0xFFu)
            });
            Socket s = TryConnectSingleIp(sip, targetPort, Math.Max(400, timeoutMs), ct, hostHint);
            if (s != null) ConfigureHighSpeedSocket(s);
            return s;
        }

        private static uint TryGetRemoteIpv4HostOrder(Socket sock)
        {
            if (sock == null) return 0u;
            try
            {
                var rep = sock.RemoteEndPoint as IPEndPoint;
                if (rep != null && rep.AddressFamily == AddressFamily.InterNetwork && !IsPrivateOrLocalIp(rep.Address))
                    return PolymorphicStealthCodec.Ipv4AddressToUint(rep.Address);
            }
            catch { }
            return 0u;
        }

        private static string TryGetRemoteIpString(Socket sock)
        {
            if (sock == null) return null;
            try
            {
                var rep = sock.RemoteEndPoint as IPEndPoint;
                if (rep != null && rep.Address != null && !IsPrivateOrLocalIp(rep.Address))
                    return rep.Address.ToString();
            }
            catch { }
            return null;
        }

        private bool HandleSocks5UdpAssociate(Socket clientTcp, NetworkStream clientStream, string clientDstHint, int clientPortHint)
        {
            Socks5UdpRelay relay = null;
            try
            {
                bool ipv6Client = clientTcp.AddressFamily == AddressFamily.InterNetworkV6;
                var bindEp = new IPEndPoint(ipv6Client ? IPAddress.IPv6Loopback : IPAddress.Loopback, 0);
                relay = new Socks5UdpRelay(this, clientTcp, bindEp, clientPortHint);
                IPEndPoint boundEp = relay.LocalBindEndPoint;

                byte[] addrBytes = boundEp.Address.GetAddressBytes();
                byte atyp = (byte)(boundEp.AddressFamily == AddressFamily.InterNetworkV6 ? 0x04 : 0x01);
                byte[] reply = new byte[4 + addrBytes.Length + 2];
                reply[0] = 0x05;
                reply[1] = 0x00;
                reply[2] = 0x00;
                reply[3] = atyp;
                Buffer.BlockCopy(addrBytes, 0, reply, 4, addrBytes.Length);
                reply[4 + addrBytes.Length] = (byte)((boundEp.Port >> 8) & 0xFF);
                reply[5 + addrBytes.Length] = (byte)(boundEp.Port & 0xFF);
                clientStream.Write(reply, 0, reply.Length);
                clientStream.Flush();

                clientTcp.ReceiveTimeout = 0;
                clientTcp.SendTimeout = 0;
                relay.Start();
                return true;
            }
            catch
            {
                try { relay?.Dispose(); } catch { }
                return false;
            }
        }

        internal static bool AllowLoopbackUdpVoiceDecoyForTest { get; set; }

        internal static bool ShouldEmitUdpVoiceDecoy(IPAddress dstIp, int dstPort, byte[] pkt, int offset, int dataLen, bool allowLoopback = false)
        {
            if (dstIp == null || pkt == null || dataLen <= 0 || offset < 0 || offset + dataLen > pkt.Length)
                return false;
            if (IsPrivateOrLocalIp(dstIp) && (!allowLoopback || !IPAddress.IsLoopback(dstIp)))
                return false;
            if (dstPort < 1024 || dstPort > 65535)
                return false;
            if (PacketDesyncCodec.IsKnownGameUdpPort((ushort)dstPort))
                return false;

            return PacketDesyncCodec.IsDiscordIpDiscovery(pkt, offset, dataLen, (ushort)dstPort) ||
                   PacketDesyncCodec.IsStunPacket(pkt, offset, dataLen) ||
                   PacketDesyncCodec.IsDtlsHandshake(pkt, offset, dataLen);
        }

        internal static UdpDesyncEscalationLevel ComputeNextSocks5UdpEscalationLevel(UdpDesyncEscalationLevel current, bool isIdleReset)
        {
            if (isIdleReset) return UdpDesyncEscalationLevel.TtlLowRtp;
            int next = (int)current + 1;
            if (next > (int)UdpDesyncEscalationLevel.PostRealAndPad)
                next = (int)UdpDesyncEscalationLevel.PostRealAndPad;
            return (UdpDesyncEscalationLevel)next;
        }

        internal static bool ShouldFastFallbackQuicInUdpRelay(string dstHost, IPAddress dstIp)
        {
            IspTopologyProfile topo = IspStrategyCore.ActiveProfile;
            if (topo != null && topo.IsCleanIsp && !topo.DirectQuicBlocked) return false;
            if (!string.IsNullOrEmpty(dstHost))
            {
                if (PacketDesyncCodec.IsPureDomesticDomain(dstHost) ||
                    PacketDesyncCodec.IsAntiCheatDomain(dstHost) ||
                    PacketDesyncCodec.IsPassthroughGameDomain(dstHost))
                    return false;
                // Unified QUIC fast-fallback: when ISP blocks QUIC, force instant <1ms HTTP/2 fallback
                // for ALL non-domestic, non-anti-cheat, non-game foreign websites!
                return true;
            }
            if (dstIp == null) return false;
            if (IsPrivateOrLocalIp(dstIp) || !DohResolver.IsValidPublicUnicastIp(dstIp))
                return false;
            byte[] b = dstIp.GetAddressBytes();
            if (b.Length == 4)
            {
                uint ip4 = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                if (WinDivertEngine.IsKnownGoogleOrDiscordQuicIpv4(ip4)) return true;
                if (DohResolver.IsCachedDomesticOrGameIpv4Fast(ip4, false) ||
                    DohResolver.IsCachedAntiCheatIpv4Fast(ip4) ||
                    PacketDesyncCodec.IsSinkholeOrBogonIpv4(ip4))
                    return false;
                return topo != null && topo.DirectQuicBlocked;
            }
            if (b.Length == 16)
            {
                ulong hi = ParsedPacket.ReadUInt64Be(b, 0);
                ulong lo = ParsedPacket.ReadUInt64Be(b, 8);
                if (WinDivertEngine.IsKnownGoogleOrDiscordQuicIpv6(hi, lo)) return true;
                if (DohResolver.IsCachedDomesticOrGameIpv6Fast(hi, lo, false) ||
                    DohResolver.IsCachedAntiCheatIpv6Fast(hi, lo) ||
                    PacketDesyncCodec.IsSinkholeOrBogonIpv6(hi, lo))
                    return false;
                return topo != null && topo.DirectQuicBlocked;
            }
            return false;
        }

        internal static bool ShouldEmitVoiceDecoyOnWindowCheck(
            long nowTicks,
            long lastPunchTicks,
            bool hasInbound,
            long lastInboundTicks,
            long firstUnansweredTicks,
            long watchdogTicks,
            long idleResetTicks)
        {
            if (hasInbound && (nowTicks - lastInboundTicks) < watchdogTicks)
                return false;

            long elapsedSincePunch = nowTicks - lastPunchTicks;
            if (elapsedSincePunch < watchdogTicks)
                return false;

            if (hasInbound && lastInboundTicks >= lastPunchTicks)
            {
                if ((nowTicks - lastInboundTicks) >= idleResetTicks)
                    return true;
                if (firstUnansweredTicks > 0 &&
                    (nowTicks - firstUnansweredTicks) >= watchdogTicks &&
                    (nowTicks - lastInboundTicks) >= watchdogTicks)
                    return true;
                return false;
            }

            // No inbound reply received since last punch and >= 2.0s silence elapsed
            return true;
        }

        internal static byte[] BuildUdpVoiceDecoyPayload()
        {
            return PolymorphicStealthCodec.BuildPolymorphicVoiceUdpDecoy();
        }

        /// <summary>
        /// Zero-idle-thread SOCKS5 UDP ASSOCIATE (0x03) relay with bounded peer NAT table (max 256 peers, 120s idle cleanup),
        /// Windows SIO_UDP_CONNRESET protection, and user-mode low-TTL Discord Voice STUN/DTLS preflight decoys.
        /// </summary>
        private sealed class Socks5UdpRelay : IDisposable
        {
            private const int SioUdpConnReset = -1744830452;
            private const int MaxNatPeers = 256;
            private const int MaxVoiceDecoyPeers = 256;
            private const int IdleTimeoutMs = 300000;
            private const int HardIdleTimeoutMs = 3600000;
            private const int VoiceSessionIdleResetSeconds = 60;
            private const long VoiceInboundSilenceWatchdogMs = 1500;

            private readonly BypassProxyEngine _owner;
            private readonly int _id;
            private readonly Socket _tcpControl;
            private readonly Socket _udpLocal;
            private readonly Socket _udpOut4;
            private Socket _udpOut6;
            private readonly object _out6Lock = new object();
            private readonly object _udpOut4SendLock = new object();
            private readonly object _udpOut6SendLock = new object();
            private int _appliedOut4IfIndex;
            private int _appliedOut6IfIndex;
            private readonly int _expectedClientPort;
            private volatile IPEndPoint _clientUdpEp;
            private readonly ConcurrentDictionary<string, long> _natPeers = new ConcurrentDictionary<string, long>(StringComparer.Ordinal);
            private readonly ConcurrentDictionary<string, long> _voiceDecoyLastTicks = new ConcurrentDictionary<string, long>(StringComparer.Ordinal);
            private readonly ConcurrentDictionary<string, long> _voiceLastInboundTicks = new ConcurrentDictionary<string, long>(StringComparer.Ordinal);
            private readonly ConcurrentDictionary<string, long> _voiceFirstUnansweredTicks = new ConcurrentDictionary<string, long>(StringComparer.Ordinal);
            private readonly ConcurrentDictionary<string, int> _voiceEscalationLevels = new ConcurrentDictionary<string, int>(StringComparer.Ordinal);
            private readonly ConcurrentDictionary<string, KeyValuePair<IPAddress, long>> _dnsMicroCache =
                new ConcurrentDictionary<string, KeyValuePair<IPAddress, long>>(StringComparer.OrdinalIgnoreCase);

            private int _lastActivityTick = Environment.TickCount;
            private int _disposed;
            private int _tcpMonitorInFlight;
            private Timer _idleTimer;
            private SocketAsyncEventArgs _tcpMonitorSaea;

            public IPEndPoint LocalBindEndPoint => (IPEndPoint)_udpLocal.LocalEndPoint;

            public Socks5UdpRelay(BypassProxyEngine owner, Socket tcpControl, IPEndPoint localBind, int expectedClientPort)
            {
                _owner = owner;
                _tcpControl = tcpControl;
                _expectedClientPort = expectedClientPort;

                _udpLocal = new Socket(localBind.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                DisableUdpConnReset(_udpLocal);
                _udpLocal.Bind(localBind);

                _udpOut4 = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                DisableUdpConnReset(_udpOut4);
                _appliedOut4IfIndex = 0;
                _udpOut4.Bind(new IPEndPoint(IPAddress.Any, 0));

                _id = Interlocked.Increment(ref owner._nextPipeId);
                owner._activeCloseCallbacks[_id] = Dispose;
            }

            private static void DisableUdpConnReset(Socket s)
            {
                try { s.IOControl((IOControlCode)SioUdpConnReset, new byte[] { 0, 0, 0, 0 }, null); } catch { }
            }

            private bool IsTcpControlAlive()
            {
                try
                {
                    if (_tcpControl == null || !_tcpControl.Connected) return false;
                    if (_tcpControl.Poll(0, SelectMode.SelectError)) return false;
                    if (_tcpControl.Poll(0, SelectMode.SelectRead) && _tcpControl.Available == 0) return false;
                    return true;
                }
                catch { return false; }
            }

            public void Start()
            {
                _idleTimer = new Timer(_ =>
                {
                    try
                    {
                        if (Volatile.Read(ref _disposed) != 0) return;
                        int idle = unchecked(Environment.TickCount - Volatile.Read(ref _lastActivityTick));
                        if (idle >= HardIdleTimeoutMs || (idle >= IdleTimeoutMs && !IsTcpControlAlive()))
                        {
                            Dispose();
                            return;
                        }
                        PruneNatTable();
                    }
                    catch { }
                }, null, 30000, 30000);

                BeginRecvLocal();
                BeginRecvRemote(_udpOut4, false);

                // Async monitor on TCP control socket -> Dispose UDP relay as soon as TCP closes (no idle thread!)
                var monSaea = new SocketAsyncEventArgs();
                byte[] monBuf = new byte[16];
                monSaea.SetBuffer(monBuf, 0, monBuf.Length);
                monSaea.Completed += OnTcpMonitorCompleted;
                _tcpMonitorSaea = monSaea;

                try
                {
                    while (Volatile.Read(ref _disposed) == 0)
                    {
                        Volatile.Write(ref _tcpMonitorInFlight, 1);
                        if (_tcpControl.ReceiveAsync(monSaea))
                            return; // Pending on IOCP; OnTcpMonitorCompleted owns clearing _tcpMonitorInFlight

                        Volatile.Write(ref _tcpMonitorInFlight, 0);
                        if (monSaea.SocketError != SocketError.Success || monSaea.BytesTransferred == 0)
                        {
                            Dispose();
                            TryDisposeTcpMonitorSaea();
                            return;
                        }
                    }
                    TryDisposeTcpMonitorSaea();
                }
                catch
                {
                    Volatile.Write(ref _tcpMonitorInFlight, 0);
                    Dispose();
                    TryDisposeTcpMonitorSaea();
                }
            }

            private void OnTcpMonitorCompleted(object sender, SocketAsyncEventArgs args)
            {
                try
                {
                    while (true)
                    {
                        if (Volatile.Read(ref _disposed) != 0 || args.SocketError != SocketError.Success || args.BytesTransferred == 0)
                        {
                            Volatile.Write(ref _tcpMonitorInFlight, 0);
                            Dispose();
                            TryDisposeTcpMonitorSaea();
                            return;
                        }

                        try
                        {
                            if (_tcpControl.ReceiveAsync(args))
                                return; // Still in flight
                        }
                        catch
                        {
                            Volatile.Write(ref _tcpMonitorInFlight, 0);
                            Dispose();
                            TryDisposeTcpMonitorSaea();
                            return;
                        }
                    }
                }
                catch
                {
                    Volatile.Write(ref _tcpMonitorInFlight, 0);
                    Dispose();
                    TryDisposeTcpMonitorSaea();
                }
            }

            private void TryDisposeTcpMonitorSaea()
            {
                if (Volatile.Read(ref _disposed) != 0 && Volatile.Read(ref _tcpMonitorInFlight) == 0)
                {
                    SocketAsyncEventArgs saea = Interlocked.Exchange(ref _tcpMonitorSaea, null);
                    if (saea != null)
                    {
                        try { saea.Completed -= OnTcpMonitorCompleted; } catch { }
                        try { saea.Dispose(); } catch { }
                    }
                }
            }

            private Socket GetOrCreateUdpOut6()
            {
                Socket existing = Volatile.Read(ref _udpOut6);
                if (existing != null) return existing;
                lock (_out6Lock)
                {
                    if (_udpOut6 == null && Volatile.Read(ref _disposed) == 0)
                    {
                        var s6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp);
                        DisableUdpConnReset(s6);
                        PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(s6);
                        _appliedOut6IfIndex = PhysicalInterfaceRouter.ActivePhysicalIpv6IfIndex;
                        s6.Bind(new IPEndPoint(IPAddress.IPv6Any, 0));
                        _udpOut6 = s6;
                        BeginRecvRemote(s6, true);
                    }
                    return _udpOut6;
                }
            }

            private int _localRecvErrors;
            private int _remoteRecvErrors;
            private readonly ConcurrentDictionary<string, byte> _dnsMissInFlight =
                new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);

            private void BeginRecvLocal()
            {
                if (Volatile.Read(ref _disposed) != 0) return;
                byte[] buf = RentPumpBuffer();
                EndPoint remoteEp = new IPEndPoint(_udpLocal.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
                try
                {
                    _udpLocal.BeginReceiveFrom(buf, 0, Math.Min(buf.Length, 65507), SocketFlags.None, ref remoteEp, ar =>
                    {
                        try
                        {
                            if (Volatile.Read(ref _disposed) != 0) return;
                            EndPoint srcEp = new IPEndPoint(_udpLocal.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
                            int len = _udpLocal.EndReceiveFrom(ar, ref srcEp);
                            Volatile.Write(ref _localRecvErrors, 0);
                            if (len > 4)
                            {
                                var clientIpEp = srcEp as IPEndPoint;
                                if (clientIpEp != null && IPAddress.IsLoopback(clientIpEp.Address) &&
                                    (_expectedClientPort == 0 || clientIpEp.Port == _expectedClientPort || _clientUdpEp == null || clientIpEp.Equals(_clientUdpEp)))
                                {
                                    _clientUdpEp = clientIpEp;
                                    Volatile.Write(ref _lastActivityTick, Environment.TickCount);
                                    ForwardClientUdpPacket(buf, len);
                                }
                            }
                        }
                        catch { }
                        finally
                        {
                            ReturnPumpBuffer(buf);
                            if (Volatile.Read(ref _disposed) == 0) BeginRecvLocal();
                        }
                    }, null);
                }
                catch
                {
                    ReturnPumpBuffer(buf);
                    if (Volatile.Read(ref _disposed) != 0) return;
                    int errs = Interlocked.Increment(ref _localRecvErrors);
                    if (errs <= 3)
                    {
                        Task.Delay(50 * errs).ContinueWith(_ =>
                        {
                            if (Volatile.Read(ref _disposed) == 0) BeginRecvLocal();
                        });
                    }
                    else
                    {
                        Dispose();
                    }
                }
            }

            private void ForwardClientUdpPacket(byte[] pkt, int len)
            {
                if (len < 10) return;
                // RSV (2) + FRAG (1) + ATYP (1)
                if (pkt[2] != 0x00) return; // Fragmented SOCKS5 UDP not supported per RFC 1928
                byte atyp = pkt[3];
                int off = 4;
                IPAddress dstIp = null;
                string dstHost = null;

                if (atyp == 0x01)
                {
                    if (off + 4 + 2 > len) return;
                    byte[] ip4 = new byte[4];
                    Buffer.BlockCopy(pkt, off, ip4, 0, 4);
                    dstIp = new IPAddress(ip4);
                    off += 4;
                }
                else if (atyp == 0x03)
                {
                    if (off >= len) return;
                    int dLen = pkt[off++] & 0xFF;
                    if (dLen <= 0 || off + dLen + 2 > len) return;
                    dstHost = Encoding.ASCII.GetString(pkt, off, dLen);
                    off += dLen;
                    dstIp = ResolveUdpHostCached(dstHost);
                    if (dstIp == null) return;
                }
                else if (atyp == 0x04)
                {
                    if (off + 16 + 2 > len) return;
                    byte[] ip6 = new byte[16];
                    Buffer.BlockCopy(pkt, off, ip6, 0, 16);
                    dstIp = new IPAddress(ip6);
                    off += 16;
                }
                else
                {
                    return;
                }

                int dstPort = ((pkt[off] & 0xFF) << 8) | (pkt[off + 1] & 0xFF);
                off += 2;
                int dataLen = len - off;
                if (dataLen <= 0 || dstPort < 1 || dstPort > 65535) return;

                // v6.3 YouTube Shorts & HTTP/3 fast-fallback over SOCKS5 UDP ASSOCIATE:
                // When direct QUIC is blocked by ISP/TSPU, reply immediately with RFC 9000 QUIC Version Negotiation
                // so Chrome/Edge/browsers switch to desynced TCP HTTP/2 in <1ms instead of 3-10s QUIC timeout!
                if (dstPort == 443 && dataLen >= 1200 && !IsPrivateOrLocalIp(dstIp) &&
                    PacketDesyncCodec.IsQuicInitial(pkt, off, dataLen) &&
                    ShouldFastFallbackQuicInUdpRelay(dstHost, dstIp))
                {
                    IPEndPoint cliEp = _clientUdpEp;
                    byte[] vnPayload = PacketDesyncCodec.BuildQuicVersionNegotiationPayload(pkt, off, dataLen);
                    if (cliEp != null && vnPayload != null)
                    {
                        byte[] addrBytes = dstIp.GetAddressBytes();
                        byte[] reply = new byte[4 + addrBytes.Length + 2 + vnPayload.Length];
                        reply[3] = (byte)(addrBytes.Length == 16 ? 0x04 : 0x01);
                        Buffer.BlockCopy(addrBytes, 0, reply, 4, addrBytes.Length);
                        reply[4 + addrBytes.Length] = (byte)((dstPort >> 8) & 0xFF);
                        reply[5 + addrBytes.Length] = (byte)(dstPort & 0xFF);
                        Buffer.BlockCopy(vnPayload, 0, reply, 6 + addrBytes.Length, vnPayload.Length);
                        try { _udpLocal.SendTo(reply, 0, reply.Length, SocketFlags.None, cliEp); } catch { }
                    }
                    return;
                }

                var dstEp = new IPEndPoint(dstIp, dstPort);
                RecordNatPeer(dstEp);

                bool isV6 = dstIp.AddressFamily == AddressFamily.InterNetworkV6;
                Socket outSock = isV6 ? GetOrCreateUdpOut6() : _udpOut4;
                if (outSock == null) return;

                bool emitDecoy = false;
                UdpDesyncEscalationLevel escalationLevel = UdpDesyncEscalationLevel.TtlLowRtp;
                if (ShouldEmitUdpVoiceDecoy(dstIp, dstPort, pkt, off, dataLen, AllowLoopbackUdpVoiceDecoyForTest))
                {
                    bool fullVpn = !AllowLoopbackUdpVoiceDecoyForTest &&
                                   NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive;
                    if (!fullVpn)
                        emitDecoy = TryAcquireVoiceDecoyWindow(dstEp, out escalationLevel);
                }
                object sendLock = isV6 ? _udpOut6SendLock : _udpOut4SendLock;
                lock (sendLock)
                {
                    if (Volatile.Read(ref _disposed) != 0) return;
                    if (!IsPrivateOrLocalIp(dstIp))
                    {
                        int curIf = isV6 ? PhysicalInterfaceRouter.ActivePhysicalIpv6IfIndex : PhysicalInterfaceRouter.ActivePhysicalIpv4IfIndex;
                        int prevIf = isV6 ? _appliedOut6IfIndex : _appliedOut4IfIndex;
                        if (curIf != prevIf)
                        {
                            PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(outSock, dstIp);
                            if (isV6) _appliedOut6IfIndex = curIf; else _appliedOut4IfIndex = curIf;
                        }
                    }
                    else
                    {
                        int prevIf = isV6 ? _appliedOut6IfIndex : _appliedOut4IfIndex;
                        if (prevIf != 0)
                        {
                            try
                            {
                                if (isV6)
                                    outSock.SetSocketOption(SocketOptionLevel.IPv6, (SocketOptionName)WintunNative.IpUnicastIfSocketOption, 0);
                                else
                                    outSock.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)WintunNative.IpUnicastIfSocketOption, 0);
                            }
                            catch { }
                            if (isV6) _appliedOut6IfIndex = 0; else _appliedOut4IfIndex = 0;
                        }
                    }
                    if (emitDecoy)
                    {
                        byte[] decoyTtls = IspStrategyCore.GetEscalatedUdpDecoyTtls(escalationLevel);
                        short lastAppliedTtl = -1;
                        try
                        {
                            int count = decoyTtls != null ? decoyTtls.Length : 0;
                            for (int t = 0; t < count; t++)
                            {
                                byte ttl = decoyTtls[t] > 0 ? decoyTtls[t] : (byte)128;
                                if (lastAppliedTtl != ttl)
                                {
                                    SetSocketTtl(outSock, isV6, ttl);
                                    lastAppliedTtl = ttl;
                                }
                                byte[] decoyPayload = PolymorphicStealthCodec.BuildEscalatedUdpDecoyPayload(escalationLevel);
                                if (decoyPayload != null && decoyPayload.Length > 0)
                                {
                                    outSock.SendTo(decoyPayload, 0, decoyPayload.Length, SocketFlags.None, dstEp);
                                }
                            }
                        }
                        catch { }
                        finally
                        {
                            if (lastAppliedTtl != 128)
                            {
                                try { SetSocketTtl(outSock, isV6, 128); } catch { }
                            }
                        }
                    }
                    outSock.SendTo(pkt, off, dataLen, SocketFlags.None, dstEp);
                    if (emitDecoy && escalationLevel == UdpDesyncEscalationLevel.PostRealAndPad)
                    {
                        try
                        {
                            for (int p = 0; p < 2; p++)
                            {
                                byte[] postDecoy = PolymorphicStealthCodec.BuildEscalatedUdpDecoyPayload(escalationLevel);
                                if (postDecoy != null && postDecoy.Length > 0)
                                {
                                    outSock.SendTo(postDecoy, 0, postDecoy.Length, SocketFlags.None, dstEp);
                                }
                            }
                        }
                        catch { }
                    }
                }
            }

            private static void SetSocketTtl(Socket sock, bool isV6, short ttl)
            {
                if (sock == null) return;
                if (isV6)
                {
                    sock.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IpTimeToLive, (int)ttl);
                }
                else
                {
                    sock.Ttl = ttl;
                }
            }

            private bool TryAcquireVoiceDecoyWindow(IPEndPoint dstEp, out UdpDesyncEscalationLevel escalationLevel)
            {
                escalationLevel = UdpDesyncEscalationLevel.TtlLowRtp;
                long nowTicks = DateTime.UtcNow.Ticks;
                long idleResetTicks = TimeSpan.FromSeconds(VoiceSessionIdleResetSeconds).Ticks;
                long watchdogTicks = TimeSpan.FromMilliseconds(VoiceInboundSilenceWatchdogMs).Ticks;
                if (_voiceDecoyLastTicks.Count >= MaxVoiceDecoyPeers / 2)
                {
                    long cutoff = nowTicks - idleResetTicks;
                    foreach (var kv in _voiceDecoyLastTicks)
                    {
                        if (kv.Value <= cutoff)
                        {
                            long removed;
                            int removedLevel;
                            _voiceDecoyLastTicks.TryRemove(kv.Key, out removed);
                            _voiceFirstUnansweredTicks.TryRemove(kv.Key, out removed);
                            _voiceEscalationLevels.TryRemove(kv.Key, out removedLevel);
                        }
                    }
                    if (_voiceDecoyLastTicks.Count >= MaxVoiceDecoyPeers)
                    {
                        _voiceDecoyLastTicks.Clear();
                        _voiceFirstUnansweredTicks.Clear();
                        _voiceEscalationLevels.Clear();
                    }
                }

                string key = dstEp.ToString();
                while (true)
                {
                    long prev;
                    if (!_voiceDecoyLastTicks.TryGetValue(key, out prev))
                    {
                        if (_voiceDecoyLastTicks.TryAdd(key, nowTicks))
                        {
                            _voiceEscalationLevels[key] = (int)UdpDesyncEscalationLevel.TtlLowRtp;
                            escalationLevel = UdpDesyncEscalationLevel.TtlLowRtp;
                            return true;
                        }
                    }
                    else
                    {
                        long lastInbound;
                        bool hasInbound = _voiceLastInboundTicks.TryGetValue(key, out lastInbound);
                        long firstUnanswered;
                        _voiceFirstUnansweredTicks.TryGetValue(key, out firstUnanswered);

                        bool shouldRepunch = ShouldEmitVoiceDecoyOnWindowCheck(
                            nowTicks, prev, hasInbound, lastInbound, firstUnanswered, watchdogTicks, idleResetTicks);

                        if (!shouldRepunch)
                        {
                            // Track start of any unanswered control gap once previous reply was healthy
                            if (hasInbound && lastInbound >= prev && (nowTicks - lastInbound) >= watchdogTicks && firstUnanswered == 0)
                            {
                                _voiceFirstUnansweredTicks.TryAdd(key, nowTicks);
                            }
                            return false;
                        }

                        if (_voiceDecoyLastTicks.TryUpdate(key, nowTicks, prev))
                        {
                            long cleared;
                            _voiceFirstUnansweredTicks.TryRemove(key, out cleared);
                            bool isIdleReset = hasInbound && lastInbound >= prev && (nowTicks - lastInbound) >= idleResetTicks;
                            int curLvlInt;
                            UdpDesyncEscalationLevel curLvl = _voiceEscalationLevels.TryGetValue(key, out curLvlInt)
                                ? (UdpDesyncEscalationLevel)curLvlInt
                                : UdpDesyncEscalationLevel.TtlLowRtp;
                            UdpDesyncEscalationLevel nextLvl = ComputeNextSocks5UdpEscalationLevel(curLvl, isIdleReset);
                            _voiceEscalationLevels[key] = (int)nextLvl;
                            escalationLevel = nextLvl;
                            return true;
                        }
                    }
                }
            }

            private void BeginRecvRemote(Socket udpOut, bool isV6)
            {
                if (Volatile.Read(ref _disposed) != 0 || udpOut == null) return;
                byte[] buf = RentPumpBuffer();
                EndPoint remoteEp = new IPEndPoint(isV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
                try
                {
                    const int maxHeader = 22; // 4 + 16 (IPv6) + 2
                    udpOut.BeginReceiveFrom(buf, maxHeader, 65507 - maxHeader, SocketFlags.None, ref remoteEp, ar =>
                    {
                        try
                        {
                            if (Volatile.Read(ref _disposed) != 0) return;
                            EndPoint srcEp = new IPEndPoint(isV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
                            int len = udpOut.EndReceiveFrom(ar, ref srcEp);
                            var peerEp = srcEp as IPEndPoint;
                            IPEndPoint clientEp = _clientUdpEp;
                            if (len > 0 && peerEp != null && clientEp != null)
                            {
                                Volatile.Write(ref _lastActivityTick, Environment.TickCount);
                                RecordNatPeer(peerEp);
                                string peerKey = peerEp.ToString();
                                if (_voiceLastInboundTicks.Count >= MaxVoiceDecoyPeers)
                                    _voiceLastInboundTicks.Clear();
                                _voiceLastInboundTicks[peerKey] = DateTime.UtcNow.Ticks;
                                long clearedUnanswered;
                                _voiceFirstUnansweredTicks.TryRemove(peerKey, out clearedUnanswered);
                                _voiceEscalationLevels[peerKey] = (int)UdpDesyncEscalationLevel.TtlLowRtp;
                                byte[] addrBytes = peerEp.Address.GetAddressBytes();
                                int hdrLen = 4 + addrBytes.Length + 2;
                                int hdrStart = maxHeader - hdrLen;
                                buf[hdrStart] = 0x00;
                                buf[hdrStart + 1] = 0x00;
                                buf[hdrStart + 2] = 0x00;
                                buf[hdrStart + 3] = (byte)(addrBytes.Length == 16 ? 0x04 : 0x01);
                                Buffer.BlockCopy(addrBytes, 0, buf, hdrStart + 4, addrBytes.Length);
                                buf[hdrStart + 4 + addrBytes.Length] = (byte)((peerEp.Port >> 8) & 0xFF);
                                buf[hdrStart + 5 + addrBytes.Length] = (byte)(peerEp.Port & 0xFF);
                                _udpLocal.SendTo(buf, hdrStart, hdrLen + len, SocketFlags.None, clientEp);
                            }
                        }
                        catch { }
                        finally
                        {
                            ReturnPumpBuffer(buf);
                            if (Volatile.Read(ref _disposed) == 0) BeginRecvRemote(udpOut, isV6);
                        }
                    }, null);
                }
                catch
                {
                    ReturnPumpBuffer(buf);
                    if (Volatile.Read(ref _disposed) != 0) return;
                    int errs = Interlocked.Increment(ref _remoteRecvErrors);
                    if (errs <= 3)
                    {
                        Task.Delay(50 * errs).ContinueWith(_ =>
                        {
                            if (Volatile.Read(ref _disposed) == 0) BeginRecvRemote(udpOut, isV6);
                        });
                    }
                    else
                    {
                        Dispose();
                    }
                }
            }

            private void RecordNatPeer(IPEndPoint ep)
            {
                if (_natPeers.Count >= MaxNatPeers) PruneNatTable();
                _natPeers[ep.ToString()] = DateTime.UtcNow.Ticks;
            }

            private void PruneNatTable()
            {
                if (_natPeers.IsEmpty && _voiceDecoyLastTicks.IsEmpty && _voiceLastInboundTicks.IsEmpty &&
                    _voiceFirstUnansweredTicks.IsEmpty && _dnsMicroCache.IsEmpty)
                    return;
                long nowTicks = DateTime.UtcNow.Ticks;
                if (!_natPeers.IsEmpty)
                {
                    long cutoff = nowTicks - TimeSpan.FromSeconds(120).Ticks;
                    foreach (var kv in _natPeers)
                    {
                        if (kv.Value < cutoff)
                        {
                            long ignored;
                            _natPeers.TryRemove(kv.Key, out ignored);
                        }
                    }
                    if (_natPeers.Count > MaxNatPeers)
                    {
                        int removeTarget = Math.Max(1, _natPeers.Count / 2);
                        foreach (var nk in _natPeers.Keys)
                        {
                            if (removeTarget-- <= 0) break;
                            long rem;
                            _natPeers.TryRemove(nk, out rem);
                        }
                    }
                }

                long voiceCutoff = nowTicks - TimeSpan.FromMinutes(10).Ticks;
                PruneRelayTimeMap(_voiceDecoyLastTicks, voiceCutoff, MaxVoiceDecoyPeers);
                PruneRelayTimeMap(_voiceLastInboundTicks, voiceCutoff, MaxVoiceDecoyPeers);
                PruneRelayTimeMap(_voiceFirstUnansweredTicks, voiceCutoff, MaxVoiceDecoyPeers);
                if (_voiceEscalationLevels.Count > MaxVoiceDecoyPeers)
                {
                    int removeTarget = Math.Max(1, _voiceEscalationLevels.Count / 2);
                    foreach (var ek in _voiceEscalationLevels.Keys)
                    {
                        if (removeTarget-- <= 0) break;
                        int remLvl;
                        _voiceEscalationLevels.TryRemove(ek, out remLvl);
                    }
                }

                if (!_dnsMicroCache.IsEmpty)
                {
                    foreach (var kv in _dnsMicroCache)
                    {
                        if (kv.Value.Value <= nowTicks)
                        {
                            KeyValuePair<IPAddress, long> rem;
                            _dnsMicroCache.TryRemove(kv.Key, out rem);
                        }
                    }
                    if (_dnsMicroCache.Count > 128)
                    {
                        int removeTarget = Math.Max(1, _dnsMicroCache.Count / 2);
                        foreach (var dk in _dnsMicroCache.Keys)
                        {
                            if (removeTarget-- <= 0) break;
                            KeyValuePair<IPAddress, long> rem;
                            _dnsMicroCache.TryRemove(dk, out rem);
                        }
                    }
                }
            }

            private static void PruneRelayTimeMap(ConcurrentDictionary<string, long> map, long cutoffTicks, int maxEntries)
            {
                if (map == null || map.IsEmpty) return;
                foreach (var kv in map)
                {
                    if (kv.Value < cutoffTicks)
                    {
                        long rem;
                        map.TryRemove(kv.Key, out rem);
                    }
                }
                if (map.Count > maxEntries)
                {
                    int removeTarget = Math.Max(1, map.Count / 2);
                    foreach (var k in map.Keys)
                    {
                        if (removeTarget-- <= 0) break;
                        long rem;
                        map.TryRemove(k, out rem);
                    }
                }
            }

            private IPAddress ResolveUdpHostCached(string host)
            {
                long now = DateTime.UtcNow.Ticks;
                KeyValuePair<IPAddress, long> cached;
                if (_dnsMicroCache.TryGetValue(host, out cached) && cached.Value > now)
                    return cached.Key;

                IPAddress[] fastCached;
                if (DohResolver.TryGetCachedAddresses(host, out fastCached) && fastCached != null && fastCached.Length > 0)
                {
                    IPAddress pickedFast = PickPreferredIpv4(fastCached);
                    if (pickedFast != null)
                    {
                        StoreUdpDnsMicroCache(host, pickedFast, now);
                        return pickedFast;
                    }
                }

                // Never block the IOCP UDP receive callback for 1.5s — dispatch async miss resolution.
                if (_dnsMissInFlight.TryAdd(host, 1))
                {
                    bool isDirect = _owner.IsBypassDirectHost(host);
                    ThreadPool.QueueUserWorkItem(_ =>
                    {
                        try
                        {
                            if (Volatile.Read(ref _disposed) != 0) return;
                            IPAddress[] addrs = ResolveAddressesForTarget(host, 1500, isDirect);
                            IPAddress picked = PickPreferredIpv4(addrs);
                            if (picked != null)
                            {
                                StoreUdpDnsMicroCache(host, picked, DateTime.UtcNow.Ticks);
                            }
                        }
                        catch { }
                        finally
                        {
                            byte ignored;
                            _dnsMissInFlight.TryRemove(host, out ignored);
                        }
                    });
                }
                return null;
            }

            private static IPAddress PickPreferredIpv4(IPAddress[] addrs)
            {
                if (addrs == null || addrs.Length == 0) return null;
                for (int i = 0; i < addrs.Length; i++)
                {
                    if (addrs[i] != null && addrs[i].AddressFamily == AddressFamily.InterNetwork)
                        return addrs[i];
                }
                return addrs[0];
            }

            private void StoreUdpDnsMicroCache(string host, IPAddress picked, long nowTicks)
            {
                if (_dnsMicroCache.Count > 128)
                {
                    int removeTarget = Math.Max(1, _dnsMicroCache.Count / 2);
                    foreach (var dk in _dnsMicroCache.Keys)
                    {
                        if (removeTarget-- <= 0) break;
                        KeyValuePair<IPAddress, long> rem;
                        _dnsMicroCache.TryRemove(dk, out rem);
                    }
                }
                _dnsMicroCache[host] = new KeyValuePair<IPAddress, long>(picked, nowTicks + TimeSpan.FromSeconds(60).Ticks);
            }

            public void Dispose()
            {
                if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
                Action ignored;
                _owner._activeCloseCallbacks.TryRemove(_id, out ignored);
                try { _idleTimer?.Dispose(); } catch { }
                try { _udpLocal?.Close(); } catch { }
                try { _udpOut4?.Close(); } catch { }
                lock (_out6Lock)
                {
                    try { _udpOut6?.Close(); } catch { }
                    _udpOut6 = null;
                }
                try { _tcpControl?.Close(); } catch { }
                TryDisposeTcpMonitorSaea();
            }
        }

        /// <summary>
        /// HTTP/1.1 Keep-Alive &amp; HTTPS CONNECT Proxy + Dynamic Smart PAC Server (/proxy.pac, /wpad.dat, /status).
        /// Uses pooled chunked header reads (zero byte-by-byte ReadByte syscalls).
        /// </summary>
        private void HandleHttpClient(Socket clientSocket)
        {
            bool handedOff = false;
            byte[] buf = RentPumpBuffer();
            int bufferedLen = 0;
            Socket persistentOrigin = null;
            string persistentOriginKey = null;
            bool persistentOriginFirstSend = false;
            bool persistentOriginCanPool = false;

            try
            {
                ConfigureHighSpeedSocket(clientSocket);
                clientSocket.SendTimeout = 10000;

                using (var clientStream = new NetworkStream(clientSocket, false))
                {
                    while (_isRunning)
                    {
                        clientSocket.ReceiveTimeout = bufferedLen > 0 ? 15000 : 12000;
                        int headerEnd;
                        if (!TryReadHttpHeaderBlock(clientSocket, buf, ref bufferedLen, out headerEnd))
                            break;

                        string rawHeaders = Encoding.ASCII.GetString(buf, 0, headerEnd);
                        int bodyStart = headerEnd;
                        int leftoverLen = bufferedLen - bodyStart;

                        string requestLine;
                        List<string> headerLines;
                        string hostHeader;
                        long contentLength;
                        string connectionHeader;
                        bool isChunkedRequest;
                        ParseHttpRequestHeaderBlock(rawHeaders, out requestLine, out headerLines, out hostHeader, out contentLength, out connectionHeader, out isChunkedRequest);

                        if (string.IsNullOrEmpty(requestLine)) break;
                        string[] parts = requestLine.Split(' ');
                        if (parts.Length < 2) break;
                        string method = parts[0].ToUpperInvariant();
                        string rawTarget = parts[1];
                        string httpVersion = parts.Length >= 3 ? parts[2] : "HTTP/1.1";

                        bool clientKeepAlive = httpVersion.EndsWith("1.1", StringComparison.Ordinal)
                            ? !string.Equals(connectionHeader, "close", StringComparison.OrdinalIgnoreCase)
                            : string.Equals(connectionHeader, "keep-alive", StringComparison.OrdinalIgnoreCase);

                        // 1. Dynamic PAC & Status endpoints (keep-alive friendly)
                        if (method == "GET" && (rawTarget.StartsWith("/proxy.pac", StringComparison.OrdinalIgnoreCase) ||
                                                rawTarget.StartsWith("/wpad.dat", StringComparison.OrdinalIgnoreCase)))
                        {
                            ServePacFile(clientStream, clientKeepAlive);
                            ConsumeHandledPrefix(buf, ref bufferedLen, bodyStart);
                            if (!clientKeepAlive) break;
                            continue;
                        }

                        if (method == "GET" && rawTarget.StartsWith("/status", StringComparison.OrdinalIgnoreCase))
                        {
                            ServeStatusJson(clientStream, clientKeepAlive);
                            ConsumeHandledPrefix(buf, ref bufferedLen, bodyStart);
                            if (!clientKeepAlive) break;
                            continue;
                        }

                        // P0 Anti-Loopback Fork-Bomb Guard: NEVER forward origin-form requests (e.g. /favicon.ico)
                        // back onto Host: 127.0.0.1:10809! Respond locally with instant 204 / 404.
                        if (rawTarget.StartsWith("/", StringComparison.Ordinal))
                        {
                            Interlocked.Increment(ref _selfLoopBlockedCount);
                            bool isFavicon = string.Equals(rawTarget, "/favicon.ico", StringComparison.OrdinalIgnoreCase) ||
                                             rawTarget.StartsWith("/favicon.ico?", StringComparison.OrdinalIgnoreCase);
                            string localResp = (isFavicon ? "HTTP/1.1 204 No Content\r\n" : "HTTP/1.1 404 Not Found\r\n") +
                                               "Content-Length: 0\r\nConnection: " +
                                               (clientKeepAlive ? "keep-alive" : "close") + "\r\n\r\n";
                            byte[] localBytes = Encoding.ASCII.GetBytes(localResp);
                            clientStream.Write(localBytes, 0, localBytes.Length);
                            clientStream.Flush();
                            ConsumeHandledPrefix(buf, ref bufferedLen, bodyStart);
                            if (!clientKeepAlive) break;
                            continue;
                        }

                        // 2. HTTPS CONNECT Tunnel
                        if (method == "CONNECT")
                        {
                            if (persistentOrigin != null)
                            {
                                if (persistentOriginCanPool) ReturnPooledOriginSocket(persistentOriginKey, persistentOrigin);
                                else { SafeCloseOutboundSocket(persistentOrigin); }
                                persistentOrigin = null;
                                persistentOriginCanPool = false;
                            }

                            string targetHost;
                            int targetPort = 443;
                            ParseHostPort(rawTarget, 443, out targetHost, out targetPort);

                            if (IsSelfTarget(targetHost, targetPort))
                            {
                                Interlocked.Increment(ref _selfLoopBlockedCount);
                                byte[] forb = Encoding.ASCII.GetBytes("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                                clientStream.Write(forb, 0, forb.Length);
                                return;
                            }

                            bool isDomestic = IsBypassDirectHost(targetHost);
                            int tgDc = isDomestic ? 0 : TelegramWssFront.DetectTelegramDc(targetHost);
                            bool deferTelegramConnect = tgDc > 0 && (targetPort == 443 || targetPort == 80 || targetPort == 5222);
                            Socket preConnectedRemote = deferTelegramConnect ? null : EstablishOutboundSocket(targetHost, targetPort, isDomestic);
                            if (preConnectedRemote == null && !deferTelegramConnect && !isDomestic && DohResolver.IsClusterPinnedGgcHost(targetHost))
                            {
                                preConnectedRemote = TryDialHealthyGgcSiblingSocket(targetHost, targetPort, 0u, 1500, CancellationToken.None);
                            }

                            if (preConnectedRemote == null && tgDc == 0)
                            {
                                byte[] errResp = Encoding.ASCII.GetBytes("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                                clientStream.Write(errResp, 0, errResp.Length);
                                return;
                            }

                            byte[] okResp = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                            clientStream.Write(okResp, 0, okResp.Length);

                            byte[] preRead = null;
                            if (leftoverLen > 0)
                            {
                                preRead = RentPumpBuffer();
                                Buffer.BlockCopy(buf, bodyStart, preRead, 0, leftoverLen);
                            }

                            ReturnPumpBuffer(buf);
                            buf = null;

                            clientSocket.ReceiveTimeout = 0;
                            clientSocket.SendTimeout = 0;

                            TunnelOutboundSession(clientSocket, clientStream, targetHost, targetPort, preRead, leftoverLen, preConnectedRemote, out handedOff);
                            return;
                        }

                        // 3. Plain HTTP Proxy Request (with HTTP/1.1 Keep-Alive connection reuse)
                        string plainHost = hostHeader;
                        int plainPort = 80;
                        string originPath = rawTarget;

                        if (rawTarget.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
                        {
                            Uri uri;
                            if (Uri.TryCreate(rawTarget, UriKind.Absolute, out uri))
                            {
                                plainHost = uri.Host;
                                plainPort = uri.Port > 0 ? uri.Port : 80;
                                originPath = string.IsNullOrEmpty(uri.PathAndQuery) ? "/" : uri.PathAndQuery;
                            }
                        }
                        else
                        {
                            ParseHostPort(hostHeader, 80, out plainHost, out plainPort);
                        }

                        if (string.IsNullOrEmpty(plainHost)) break;
                        if (IsSelfTarget(plainHost, plainPort))
                        {
                            Interlocked.Increment(ref _selfLoopBlockedCount);
                            byte[] forb = Encoding.ASCII.GetBytes("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            clientStream.Write(forb, 0, forb.Length);
                            return;
                        }

                        // Assemble any request body if Content-Length <= 64 KB
                        byte[] requestBody = null;
                        if (contentLength > 0 && contentLength <= 65536)
                        {
                            int reqBodyLen = (int)contentLength;
                            requestBody = new byte[reqBodyLen];
                            int copied = Math.Min(leftoverLen, reqBodyLen);
                            if (copied > 0)
                            {
                                Buffer.BlockCopy(buf, bodyStart, requestBody, 0, copied);
                            }
                            ConsumeHandledPrefix(buf, ref bufferedLen, bodyStart + copied);
                            int remBody = reqBodyLen - copied;
                            int off = copied;
                            while (remBody > 0)
                            {
                                int r = clientSocket.Receive(requestBody, off, remBody, SocketFlags.None);
                                if (r <= 0) throw new EndOfStreamException();
                                off += r;
                                remBody -= r;
                            }
                        }
                        else
                        {
                            ConsumeHandledPrefix(buf, ref bufferedLen, bodyStart);
                        }

                        // If request uses Transfer-Encoding: chunked or large body, fall back to opaque tunnel
                        if (isChunkedRequest || contentLength > 65536)
                        {
                            if (persistentOrigin != null) { SafeCloseOutboundSocket(persistentOrigin); persistentOrigin = null; persistentOriginCanPool = false; }
                            byte[] rawReqPayload = BuildForwardedHttpRequest(method, originPath, httpVersion, headerLines, requestBody, false);
                            Socket tunnelRemote = EstablishOutboundSocket(plainHost, plainPort, IsBypassDirectHost(plainHost));
                            if (tunnelRemote == null)
                            {
                                byte[] errResp = Encoding.ASCII.GetBytes("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                                clientStream.Write(errResp, 0, errResp.Length);
                                return;
                            }
                            byte[] initial = new byte[rawReqPayload.Length + bufferedLen];
                            Buffer.BlockCopy(rawReqPayload, 0, initial, 0, rawReqPayload.Length);
                            if (bufferedLen > 0) Buffer.BlockCopy(buf, 0, initial, rawReqPayload.Length, bufferedLen);
                            ReturnPumpBuffer(buf); buf = null;
                            clientSocket.ReceiveTimeout = 0; clientSocket.SendTimeout = 0;
                            TunnelOutboundSession(clientSocket, clientStream, plainHost, plainPort, initial, initial.Length, tunnelRemote, out handedOff);
                            return;
                        }

                        bool isDomesticHost = IsBypassDirectHost(plainHost);
                        string originKey = plainHost.ToLowerInvariant() + ":" + plainPort;
                        if (persistentOrigin != null && (!string.Equals(persistentOriginKey, originKey, StringComparison.Ordinal) || !IsSocketAlive(persistentOrigin)))
                        {
                            if (persistentOriginCanPool) ReturnPooledOriginSocket(persistentOriginKey, persistentOrigin);
                            else { SafeCloseOutboundSocket(persistentOrigin); }
                            persistentOrigin = null;
                            persistentOriginCanPool = false;
                        }

                        bool usedPooledOrigin = false;
                        if (persistentOrigin == null)
                        {
                            persistentOrigin = TryTakePooledOriginSocket(originKey);
                            if (persistentOrigin != null)
                            {
                                persistentOriginKey = originKey;
                                persistentOriginFirstSend = false;
                                usedPooledOrigin = true;
                            }
                            else
                            {
                                persistentOrigin = EstablishOutboundSocket(plainHost, plainPort, isDomesticHost);
                                persistentOriginKey = originKey;
                                persistentOriginFirstSend = true;
                            }
                        }
                        else
                        {
                            usedPooledOrigin = true;
                        }

                        if (persistentOrigin == null)
                        {
                            byte[] errResp = Encoding.ASCII.GetBytes("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            clientStream.Write(errResp, 0, errResp.Length);
                            break;
                        }

                        byte[] fwdReq = BuildForwardedHttpRequest(method, originPath, httpVersion, headerLines, requestBody, true);
                        bool serverKeepAlive = false;
                        bool upgradeTunnel = false;
                        bool relayOk = false;
                        bool sentAnyToClient = false;

                        for (int attempt = 0; attempt < 2; attempt++)
                        {
                            try
                            {
                                if (persistentOriginFirstSend && !isDomesticHost && TlsDpiSplitter.FindHttpHostSplit(fwdReq, fwdReq.Length) > 0)
                                {
                                    TlsDpiSplitter.SendFirstPacketDesynced(persistentOrigin, null, fwdReq, fwdReq.Length, _profile, 0);
                                }
                                else
                                {
                                    TlsDpiSplitter.SendAllSocket(persistentOrigin, fwdReq, 0, fwdReq.Length);
                                }
                                persistentOriginFirstSend = false;

                                relayOk = RelaySingleHttpResponse(clientSocket, persistentOrigin, method == "HEAD", out serverKeepAlive, out upgradeTunnel, out sentAnyToClient);
                            }
                            catch
                            {
                                relayOk = false;
                            }

                            // 1-shot fresh-socket retry if a stale pooled socket failed before any response bytes were sent (idempotent methods only)
                            if (!relayOk && !sentAnyToClient && usedPooledOrigin && attempt == 0 && IsIdempotentHttpMethod(method))
                            {
                                SafeCloseOutboundSocket(persistentOrigin);
                                persistentOrigin = EstablishOutboundSocket(plainHost, plainPort, isDomesticHost);
                                persistentOriginKey = originKey;
                                persistentOriginFirstSend = true;
                                usedPooledOrigin = false;
                                if (persistentOrigin == null)
                                {
                                    byte[] errResp = Encoding.ASCII.GetBytes("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                                    clientStream.Write(errResp, 0, errResp.Length);
                                    break;
                                }
                                continue;
                            }
                            break;
                        }
                        if (persistentOrigin == null) break;

                        if (upgradeTunnel)
                        {
                            Socket upgSock = persistentOrigin;
                            persistentOrigin = null;
                            persistentOriginCanPool = false;
                            ReturnPumpBuffer(buf); buf = null;
                            clientSocket.ReceiveTimeout = 0; clientSocket.SendTimeout = 0;
                            StartBidirectionalPipeAsync(clientSocket, upgSock);
                            handedOff = true;
                            return;
                        }

                        persistentOriginCanPool = serverKeepAlive && relayOk;
                        if (!serverKeepAlive || !relayOk)
                        {
                            SafeCloseOutboundSocket(persistentOrigin);
                            persistentOrigin = null;
                            persistentOriginCanPool = false;
                        }

                        if (!relayOk || !clientKeepAlive)
                            break;
                    }
                }
            }
            catch { }
            finally
            {
                ReturnPumpBuffer(buf);
                if (persistentOrigin != null)
                {
                    if (persistentOriginCanPool) ReturnPooledOriginSocket(persistentOriginKey, persistentOrigin);
                    else { SafeCloseOutboundSocket(persistentOrigin); }
                }
                if (!handedOff)
                {
                    try { clientSocket.Close(); } catch { }
                }
            }
        }

        private static bool IsSocketAlive(Socket s)
        {
            if (s == null) return false;
            try
            {
                return !(s.Poll(0, SelectMode.SelectRead) && s.Available == 0);
            }
            catch { return false; }
        }

        private static bool TryReadHttpHeaderBlock(Socket sock, byte[] buf, ref int bufferedLen, out int headerEndOffset)
        {
            headerEndOffset = -1;
            while (true)
            {
                for (int i = 0; i < bufferedLen; i++)
                {
                    if (i + 3 < bufferedLen && buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n')
                    {
                        headerEndOffset = i + 4;
                        return true;
                    }
                    if (i + 1 < bufferedLen && buf[i] == '\n' && buf[i + 1] == '\n')
                    {
                        headerEndOffset = i + 2;
                        return true;
                    }
                }

                if (bufferedLen >= Math.Min(buf.Length, 32768))
                    return false; // Overly large HTTP header block

                int r = sock.Receive(buf, bufferedLen, buf.Length - bufferedLen, SocketFlags.None);
                if (r <= 0) return false;
                bufferedLen += r;
            }
        }

        private static void ConsumeHandledPrefix(byte[] buf, ref int bufferedLen, int consumedBytes)
        {
            int rem = bufferedLen - consumedBytes;
            if (rem > 0)
            {
                Buffer.BlockCopy(buf, consumedBytes, buf, 0, rem);
                bufferedLen = rem;
            }
            else
            {
                bufferedLen = 0;
            }
        }

        private static bool IsIdempotentHttpMethod(string method)
        {
            return string.Equals(method, "GET", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(method, "HEAD", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(method, "OPTIONS", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(method, "PUT", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(method, "DELETE", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(method, "TRACE", StringComparison.OrdinalIgnoreCase);
        }

        private static void ParseHttpRequestHeaderBlock(string rawHeaders, out string requestLine, out List<string> headerLines,
            out string hostHeader, out long contentLength, out string connectionHeader, out bool isChunked)
        {
            requestLine = null;
            headerLines = new List<string>(16);
            hostHeader = "";
            contentLength = 0;
            connectionHeader = "";
            isChunked = false;

            string[] lines = rawHeaders.Split(new string[] { "\r\n", "\n" }, StringSplitOptions.None);
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i];
                if (i == 0)
                {
                    requestLine = line;
                    continue;
                }
                if (line.Length == 0) break;
                headerLines.Add(line);
                if (line.StartsWith("Host:", StringComparison.OrdinalIgnoreCase))
                    hostHeader = line.Substring(5).Trim();
                else if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                {
                    long parsedCl;
                    if (long.TryParse(line.Substring(15).Trim(), out parsedCl) && parsedCl >= 0)
                        contentLength = parsedCl;
                }
                else if (line.StartsWith("Proxy-Connection:", StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(connectionHeader))
                    connectionHeader = line.Substring(17).Trim();
                else if (line.StartsWith("Connection:", StringComparison.OrdinalIgnoreCase))
                    connectionHeader = line.Substring(11).Trim();
                else if (line.StartsWith("Transfer-Encoding:", StringComparison.OrdinalIgnoreCase) &&
                         line.IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0)
                    isChunked = true;
            }
        }

        private static byte[] BuildForwardedHttpRequest(string method, string originPath, string httpVersion,
            List<string> headerLines, byte[] requestBody, bool keepAlive)
        {
            var rebuilt = new StringBuilder(256);
            rebuilt.Append(method).Append(' ').Append(originPath).Append(' ').Append(httpVersion).Append("\r\n");
            bool sawConn = false;
            foreach (string h in headerLines)
            {
                if (h.StartsWith("Proxy-Connection:", StringComparison.OrdinalIgnoreCase) ||
                    h.StartsWith("Proxy-Authorization:", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (h.StartsWith("Connection:", StringComparison.OrdinalIgnoreCase))
                {
                    sawConn = true;
                    string connVal = h.Substring(11).Trim();
                    // Preserve Connection: Upgrade (and compound values like "keep-alive, Upgrade") for plain ws://!
                    if (connVal.IndexOf("upgrade", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        rebuilt.Append(h).Append("\r\n");
                    }
                    else
                    {
                        rebuilt.Append("Connection: ").Append(keepAlive ? "keep-alive" : "close").Append("\r\n");
                    }
                    continue;
                }
                rebuilt.Append(h).Append("\r\n");
            }
            if (!sawConn)
            {
                rebuilt.Append("Connection: ").Append(keepAlive ? "keep-alive" : "close").Append("\r\n");
            }
            rebuilt.Append("\r\n");

            byte[] hdrBytes = Encoding.ASCII.GetBytes(rebuilt.ToString());
            if (requestBody == null || requestBody.Length == 0)
                return hdrBytes;

            byte[] full = new byte[hdrBytes.Length + requestBody.Length];
            Buffer.BlockCopy(hdrBytes, 0, full, 0, hdrBytes.Length);
            Buffer.BlockCopy(requestBody, 0, full, hdrBytes.Length, requestBody.Length);
            return full;
        }

        private static bool RelaySingleHttpResponse(Socket clientSocket, Socket remoteSocket, bool isHeadRequest,
            out bool serverKeepAlive, out bool upgradeTunnel, out bool sentAnyToClient)
        {
            serverKeepAlive = false;
            upgradeTunnel = false;
            sentAnyToClient = false;
            byte[] rbuf = RentPumpBuffer();
            int len = 0;
            try
            {
                remoteSocket.ReceiveTimeout = 15000;
                int statusCode = 200;
                long contentLen = -1;
                bool chunked = false;
                string connHdr = "";
                string[] lines = null;
                int headerEnd = -1;

                // Loop over interim 1xx responses (100 Continue, 102 Processing, 103 Early Hints) until final status or 101 Switching Protocols
                for (int interim = 0; interim < 8; interim++)
                {
                    if (!TryReadHttpHeaderBlock(remoteSocket, rbuf, ref len, out headerEnd))
                        return false;

                    TlsDpiSplitter.SendAllSocket(clientSocket, rbuf, 0, headerEnd);
                    sentAnyToClient = true;

                    string respHeaders = Encoding.ASCII.GetString(rbuf, 0, headerEnd);
                    lines = respHeaders.Split(new string[] { "\r\n", "\n" }, StringSplitOptions.None);
                    statusCode = 200;
                    contentLen = -1;
                    chunked = false;
                    connHdr = "";

                    if (lines.Length > 0)
                    {
                        string[] sp = lines[0].Split(' ');
                        if (sp.Length >= 2) int.TryParse(sp[1], out statusCode);
                    }

                    if (statusCode >= 100 && statusCode < 200 && statusCode != 101)
                    {
                        ConsumeHandledPrefix(rbuf, ref len, headerEnd);
                        continue;
                    }
                    break;
                }

                if (lines == null || (statusCode >= 100 && statusCode < 200 && statusCode != 101))
                    return false;

                for (int i = 1; i < lines.Length; i++)
                {
                    string l = lines[i];
                    if (l.Length == 0) break;
                    if (l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                    {
                        long parsedCl;
                        if (long.TryParse(l.Substring(15).Trim(), out parsedCl) && parsedCl >= 0)
                            contentLen = parsedCl;
                    }
                    else if (l.StartsWith("Transfer-Encoding:", StringComparison.OrdinalIgnoreCase) &&
                             l.IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0)
                        chunked = true;
                    else if (l.StartsWith("Connection:", StringComparison.OrdinalIgnoreCase))
                        connHdr = l.Substring(11).Trim();
                }

                serverKeepAlive = (lines.Length > 0 && lines[0].Contains("HTTP/1.1"))
                    ? !string.Equals(connHdr, "close", StringComparison.OrdinalIgnoreCase)
                    : string.Equals(connHdr, "keep-alive", StringComparison.OrdinalIgnoreCase);

                int extraLen = len - headerEnd;
                if (extraLen > 0)
                {
                    TlsDpiSplitter.SendAllSocket(clientSocket, rbuf, headerEnd, extraLen);
                }

                if (statusCode == 101)
                {
                    upgradeTunnel = true;
                    serverKeepAlive = false;
                    return true;
                }

                if (isHeadRequest || statusCode == 204 || statusCode == 304)
                {
                    return true;
                }

                if (contentLen >= 0)
                {
                    long remaining = contentLen - extraLen;
                    while (remaining > 0)
                    {
                        int toRead = (int)Math.Min(rbuf.Length, remaining);
                        int r = remoteSocket.Receive(rbuf, 0, toRead, SocketFlags.None);
                        if (r <= 0) return false;
                        TlsDpiSplitter.SendAllSocket(clientSocket, rbuf, 0, r);
                        remaining -= r;
                    }
                    return true;
                }

                if (chunked)
                {
                    return RelayChunkedBody(clientSocket, remoteSocket, rbuf, headerEnd, extraLen);
                }

                // EOF-delimited body
                serverKeepAlive = false;
                while (true)
                {
                    int r = remoteSocket.Receive(rbuf, 0, rbuf.Length, SocketFlags.None);
                    if (r <= 0) break;
                    TlsDpiSplitter.SendAllSocket(clientSocket, rbuf, 0, r);
                }
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                ReturnPumpBuffer(rbuf);
            }
        }

        private static bool RelayChunkedBody(Socket clientSocket, Socket remoteSocket, byte[] rbuf, int initialOffset, int initialLen)
        {
            // Properly parses chunk sizes, optional chunk extensions (;ext=val), chunk data + CRLF,
            // and final 0-length chunk + optional trailer headers + terminating blank line.
            int state = 0; // 0=sizeLine, 1=chunkData, 2=chunkDataTailCR, 3=chunkDataTailLF, 4=trailerLineStart, 5=trailerLineBody
            long chunkRem = 0;
            var lineBuf = new StringBuilder(32);
            bool trailerLineEmpty = true;

            int pos = initialOffset;
            int end = initialOffset + initialLen;
            while (true)
            {
                while (pos < end)
                {
                    byte b = rbuf[pos++];
                    if (state == 0)
                    {
                        if (b == '\n')
                        {
                            string s = lineBuf.ToString().TrimEnd('\r');
                            lineBuf.Length = 0;
                            int semi = s.IndexOf(';');
                            if (semi >= 0) s = s.Substring(0, semi);
                            s = s.Trim();
                            if (s.Length == 0) continue;
                            if (!long.TryParse(s, System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out chunkRem) || chunkRem < 0)
                                return false;
                            if (chunkRem == 0)
                            {
                                state = 4;
                                trailerLineEmpty = true;
                            }
                            else
                            {
                                state = 1;
                            }
                        }
                        else if (lineBuf.Length < 4096)
                        {
                            lineBuf.Append((char)b);
                        }
                        else
                        {
                            return false;
                        }
                    }
                    else if (state == 1)
                    {
                        long avail = end - (pos - 1);
                        long take = Math.Min(chunkRem, avail);
                        pos = (pos - 1) + (int)take;
                        chunkRem -= take;
                        if (chunkRem == 0) state = 2;
                    }
                    else if (state == 2)
                    {
                        if (b == '\r') state = 3;
                        else if (b == '\n') state = 0;
                        else return false;
                    }
                    else if (state == 3)
                    {
                        if (b != '\n') return false;
                        state = 0;
                    }
                    else if (state == 4)
                    {
                        if (b == '\r') continue;
                        if (b == '\n')
                        {
                            if (trailerLineEmpty) return true;
                            trailerLineEmpty = true;
                        }
                        else
                        {
                            trailerLineEmpty = false;
                            state = 5;
                        }
                    }
                    else if (state == 5)
                    {
                        if (b == '\n')
                        {
                            trailerLineEmpty = true;
                            state = 4;
                        }
                    }
                }

                int r = remoteSocket.Receive(rbuf, 0, rbuf.Length, SocketFlags.None);
                if (r <= 0) return false;
                TlsDpiSplitter.SendAllSocket(clientSocket, rbuf, 0, r);
                pos = 0;
                end = r;
            }
        }

        private void ServePacFile(Stream clientStream, bool keepAlive = false)
        {
            string pacBody = BuildPacScript(HttpPort, SocksPort, _smartPacMode);
            byte[] bodyBytes = Encoding.ASCII.GetBytes(pacBody);
            string header =
                "HTTP/1.1 200 OK\r\n" +
                "Content-Type: application/x-ns-proxy-autoconfig\r\n" +
                "Content-Length: " + bodyBytes.Length + "\r\n" +
                "Cache-Control: no-cache\r\n" +
                "Connection: " + (keepAlive ? "keep-alive" : "close") + "\r\n\r\n";
            byte[] hdrBytes = Encoding.ASCII.GetBytes(header);
            clientStream.Write(hdrBytes, 0, hdrBytes.Length);
            clientStream.Write(bodyBytes, 0, bodyBytes.Length);
            clientStream.Flush();
        }

        public static string BuildPacScript(int httpPort, int socksPort, bool smartSelective)
        {
            string[] directDomains = smartSelective ? DirectGameAndPrivateDomains : GameOnlyDirectDomains;
            string domesticDirectBlock =
                "    var h = host.toLowerCase();\r\n" +
                "    if (h.charAt(0) === '[' && h.charAt(h.length - 1) === ']') h = h.substring(1, h.length - 1);\r\n" +
                "    if (isPlainHostName(h) || h === 'localhost' || h === 'localhost.localdomain' || h === '::1' ||\r\n" +
                "        (h.indexOf(':') >= 0 && (h.indexOf('fe80:') === 0 || h.indexOf('fc') === 0 || h.indexOf('fd') === 0))) {\r\n" +
                "        return 'DIRECT';\r\n" +
                "    }\r\n" +
                "    var m = /^(\\d+)\\.(\\d+)\\.(\\d+)\\.(\\d+)$/.exec(h);\r\n" +
                "    if (m) {\r\n" +
                "        var a = +m[1], b = +m[2];\r\n" +
                "        if (a === 127 || a === 10 || a === 0 || (a === 192 && b === 168) ||\r\n" +
                "            (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254) ||\r\n" +
                "            (a === 100 && b >= 64 && b <= 127) || (a === 198 && (b === 18 || b === 19)) ||\r\n" +
                "            a === 25 || a === 26 || a >= 224) {\r\n" +
                "            return 'DIRECT';\r\n" +
                "        }\r\n" +
                "    }\r\n" +
                "    if (shExpMatch(h, '*.local') || shExpMatch(h, '*.lan') || shExpMatch(h, '*.arpa') ||\r\n" +
                "        shExpMatch(h, '*.home') || shExpMatch(h, '*.home.arpa') || shExpMatch(h, '*.internal') ||\r\n" +
                "        h === 'msftconnecttest.com' || shExpMatch(h, '*.msftconnecttest.com') ||\r\n" +
                "        h === 'msftncsi.com' || shExpMatch(h, '*.msftncsi.com') ||\r\n" +
                "        shExpMatch(h, '*.ru') || shExpMatch(h, '*.xn--p1ai') || shExpMatch(h, '*.su') ||\r\n" +
                "        shExpMatch(h, '*.by') || shExpMatch(h, '*.kz') ||\r\n" +
                "        shExpMatch(h, '*.yandex.*') || h === 'yandex.net' || shExpMatch(h, '*.yandex.net') ||\r\n" +
                "        h === 'yandex.com' || shExpMatch(h, '*.yandex.com') || shExpMatch(h, '*.userapi.com') ||\r\n" +
                "        h === 'vk.com' || shExpMatch(h, '*.vk.com') ||\r\n" +
                "        shExpMatch(h, '*.vkuseraudio.net') || shExpMatch(h, '*.vkuservideo.net')) {\r\n" +
                "        return 'DIRECT';\r\n" +
                "    }\r\n" +
                "    var directExclusions = ['" + string.Join("','", directDomains) + "'];\r\n" +
                "    for (var j = 0; j < directExclusions.length; j++) {\r\n" +
                "        if (h === directExclusions[j] || shExpMatch(h, '*.' + directExclusions[j])) {\r\n" +
                "            return 'DIRECT';\r\n" +
                "        }\r\n" +
                "    }\r\n";

            string proxyChain = "PROXY 127.0.0.1:" + httpPort + "; SOCKS5 127.0.0.1:" + socksPort + "; DIRECT";

            if (!smartSelective)
            {
                return
                    "function FindProxyForURL(url, host) {\r\n" +
                    domesticDirectBlock +
                    "    return '" + proxyChain + "';\r\n" +
                    "}\r\n";
            }

            return
                "function FindProxyForURL(url, host) {\r\n" +
                domesticDirectBlock +
                "    var proxy = '" + proxyChain + "';\r\n" +
                "    if (h === 'discord.media' || shExpMatch(h, '*.discord.media')) {\r\n" +
                "        return 'SOCKS5 127.0.0.1:" + socksPort + "; PROXY 127.0.0.1:" + httpPort + "; DIRECT';\r\n" +
                "    }\r\n" +
                "    var targets = ['youtube.com','youtube-nocookie.com','googlevideo.com','ytimg.com','ggpht.com','youtu.be','googleapis.com','googleusercontent.com','gstatic.com',\r\n" +
                "                   'discord.com','discord.gg','discord.co','dis.gd','discordapp.com','discordapp.net','discord.media','discordcdn.com','discordstatus.com',\r\n" +
                "                   'telegram.org','t.me','web.telegram.org','telesco.pe',\r\n" +
                "                   'instagram.com','cdninstagram.com','fbcdn.net','facebook.com','meta.com','threads.net','whatsapp.com','whatsapp.net',\r\n" +
                "                   'twitter.com','x.com','twimg.com','openai.com','chatgpt.com','claude.ai','anthropic.com','gemini.google.com','perplexity.ai','grok.com',\r\n" +
                "                   'spotify.com','scdn.co','soundcloud.com','sndcdn.com','soundcloud.cloud','sc-static.net','soundcloud.app.goo.gl',\r\n" +
                "                   'patreon.com','notion.so','figma.com','canva.com','linkedin.com','medium.com',\r\n" +
                "                   'rutracker.org','ntc.party','proton.me','bbc.com','archive.org','rezka.ag','hdrezka.ag','flibusta.is',\r\n" +
                "                   'nexusmods.com','modrinth.com','curseforge.com','chess.com','crunchyroll.com','pornhub.com'];\r\n" +
                "    for (var i = 0; i < targets.length; i++) {\r\n" +
                "        if (h === targets[i] || shExpMatch(h, '*.' + targets[i])) {\r\n" +
                "            return proxy;\r\n" +
                "        }\r\n" +
                "    }\r\n" +
                "    return 'DIRECT';\r\n" +
                "}\r\n";
        }

        private static long GetCachedWorkingSetMb()
        {
            int nowTick = Environment.TickCount;
            long cached = Interlocked.Read(ref _cachedWorkingSetMb);
            int prevTick = Volatile.Read(ref _cachedWorkingSetTick);
            if (cached > 0 && unchecked((uint)(nowTick - prevTick)) < 500u)
                return cached;
            try
            {
                using (Process p = Process.GetCurrentProcess())
                {
                    long mb = Math.Max(1L, p.WorkingSet64 / (1024L * 1024L));
                    Interlocked.Exchange(ref _cachedWorkingSetMb, mb);
                    Volatile.Write(ref _cachedWorkingSetTick, nowTick);
                    return mb;
                }
            }
            catch
            {
                return cached;
            }
        }

        public EngineHealthSnapshot GetHealthSnapshot()
        {
            IspTopologyProfile topo = IspStrategyCore.ActiveProfile;
            long totalMidThrottles = Interlocked.Read(ref _midStreamThrottlesDetected) + IspStrategyCore.MidStreamThrottlesDetected;
            long started = Volatile.Read(ref _startedAtUtcTicks);
            long uptimeSec = (_isRunning && started > 0)
                ? Math.Max(0L, (DateTime.UtcNow.Ticks - started) / TimeSpan.TicksPerSecond)
                : 0L;
            bool ytShortsReady = (_isRunning || WinDivertEngine.IsAnyInstanceRunning) &&
                DohResolver.IsGoogleOrYouTubeDomain("youtubei.googleapis.com") &&
                PacketDesyncCodec.IsStrictTspuTargetHost("rr1---sn-test.googlevideo.com");

            return new EngineHealthSnapshot
            {
                Version = NetPulseBuild.Version,
                ActiveStrategySummary = IspStrategyCore.GetActiveStrategySummary() ?? "",
                DohProvider = DohResolver.LocalSystemDnsLabel,
                WorkingSetMb = GetCachedWorkingSetMb(),
                UptimeSeconds = uptimeSec,
                SelfHealCount = WinDivertEngine.GlobalSelfHealCount,
                AutoLearnedDpiCount = WinDivertEngine.GlobalAutoLearnedDpiCount,
                MidStreamThrottles = totalMidThrottles,
                HostStrategyCacheCount = _hostStrategyCache.Count,
                UserspaceStrategyCacheCount = _hostUserspaceStrategyCache.Count,
                ActivePipes = _activePipes.Count,
                TgPoolReadyCount = TelegramWssFront.PoolReadyCount,
                TgFailoverCount = TelegramWssFront.TransparentRetryCount,
                IspGameThrottlingDetected = WinDivertEngine.IspGameThrottlingDetected,
                DirectQuicBlocked = topo != null && topo.DirectQuicBlocked,
                YoutubeShortsReady = ytShortsReady,
                StealthStats = PolymorphicStealthCodec.GetStealthStatsSnapshot() ?? ""
            };
        }

        private void ServeStatusJson(Stream clientStream, bool keepAlive = false)
        {
            IspTopologyProfile topo = IspStrategyCore.ActiveProfile;
            EngineHealthSnapshot snap = GetHealthSnapshot();
            byte[] voiceTtls = IspStrategyCore.GetEscalatedUdpDecoyTtls(UdpDesyncEscalationLevel.TtlLowRtp);
            string voiceTtlJson = "[" + string.Join(",", voiceTtls) + "]";
            string provider = snap.DohProvider ?? "";
            string summary = snap.ActiveStrategySummary ?? "";
            string stealth = snap.StealthStats ?? "";
            long totalMidThrottles = snap.MidStreamThrottles;
            NetworkAccelerator.CoexistenceSnapshot coex = NetworkAccelerator.GetCoexistenceSnapshot();
            string hintsJson = BuildJsonStringArray(coex.Hints);
            string extJson = BuildJsonStringArray(coex.BrowserVpnExtensions);
            string json =
                "{\"running\":true,\"version\":\"" + NetPulseBuild.Version + "\",\"socksPort\":" + SocksPort +
                ",\"httpPort\":" + HttpPort +
                ",\"ispCoreMaxHop\":" + topo.IspCoreMaxHop +
                ",\"estimatedTspuHop\":" + topo.EstimatedTspuHop +
                ",\"activeMtu\":" + topo.ActiveMtu +
                ",\"directQuicBlocked\":" + (topo.DirectQuicBlocked ? "true" : "false") +
                ",\"has16KbThrottle\":" + (topo.Has16KbThrottle ? "true" : "false") +
                ",\"hasDnsPoisoning\":false" +
                ",\"isCleanIsp\":" + (topo.IsCleanIsp ? "true" : "false") +
                ",\"voiceDecoyTtls\":" + voiceTtlJson +
                ",\"strategySummary\":\"" + EscapeJsonString(summary) + "\"" +
                ",\"dohProvider\":\"" + EscapeJsonString(provider) + "\"" +
                ",\"splitVpn\":\"" + EscapeJsonString(coex.SplitVpn) + "\"" +
                ",\"coexistenceHints\":" + hintsJson +
                ",\"browserVpnExtensions\":" + extJson +
                ",\"externalDpiTool\":\"" + EscapeJsonString(coex.ExternalDpiTool) + "\"" +
                ",\"hostStrategyCacheCount\":" + _hostStrategyCache.Count +
                ",\"userspaceStrategyCacheCount\":" + _hostUserspaceStrategyCache.Count +
                ",\"midStreamThrottles\":" + totalMidThrottles +
                ",\"sldSharedHits\":" + IspStrategyCore.SldSharedHits +
                ",\"selfLoopBlocked\":" + Interlocked.Read(ref _selfLoopBlockedCount) +
                ",\"tgPoolReady\":" + snap.TgPoolReadyCount +
                ",\"tgFailovers\":" + snap.TgFailoverCount +
                ",\"selfHealCount\":" + snap.SelfHealCount +
                ",\"workingSetMb\":" + snap.WorkingSetMb +
                ",\"uptimeSeconds\":" + snap.UptimeSeconds +
                ",\"activePipes\":" + snap.ActivePipes +
                ",\"youtubeShortsReady\":" + (snap.YoutubeShortsReady ? "true" : "false") +
                ",\"stealthStats\":\"" + EscapeJsonString(stealth) + "\"}";
            byte[] body = Encoding.UTF8.GetBytes(json);
            string hdr =
                "HTTP/1.1 200 OK\r\n" +
                "Content-Type: application/json\r\n" +
                "Content-Length: " + body.Length + "\r\n" +
                "Connection: " + (keepAlive ? "keep-alive" : "close") + "\r\n\r\n";
            byte[] hdrBytes = Encoding.ASCII.GetBytes(hdr);
            clientStream.Write(hdrBytes, 0, hdrBytes.Length);
            clientStream.Write(body, 0, body.Length);
            clientStream.Flush();
        }

        private static string BuildJsonStringArray(string[] items)
        {
            if (items == null || items.Length == 0) return "[]";
            var sb = new StringBuilder(64);
            sb.Append('[');
            for (int i = 0; i < items.Length; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append('"').Append(EscapeJsonString(items[i] ?? "")).Append('"');
            }
            sb.Append(']');
            return sb.ToString();
        }

        private static string EscapeJsonString(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            var sb = new StringBuilder(s.Length + 8);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '\\') sb.Append("\\\\");
                else if (c == '"') sb.Append("\\\"");
                else if (c == '\r') sb.Append("\\r");
                else if (c == '\n') sb.Append("\\n");
                else if (c == '\t') sb.Append("\\t");
                else if (c >= ' ') sb.Append(c);
            }
            return sb.ToString();
        }

        private static bool IsTelegramHttpsHost(string targetHost, string sni)
        {
            return IsTelegramDomainOrIp(targetHost) || IsTelegramDomainOrIp(sni);
        }

        private static bool IsTelegramDomainOrIp(string hostOrIp)
        {
            if (string.IsNullOrWhiteSpace(hostOrIp)) return false;
            string h = hostOrIp.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.StartsWith("[") && h.EndsWith("]") && h.Length > 2)
                h = h.Substring(1, h.Length - 2);
            IPAddress ip;
            if (IPAddress.TryParse(h, out ip) && ip.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = ip.GetAddressBytes();
                uint ipv4 = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                return PacketDesyncCodec.IsTelegramDcIPv4(ipv4);
            }
            return h == "telegram.org" || h.EndsWith(".telegram.org", StringComparison.Ordinal) ||
                   h == "t.me" || h.EndsWith(".t.me", StringComparison.Ordinal) ||
                   h == "telegra.ph" || h.EndsWith(".telegra.ph", StringComparison.Ordinal) ||
                   h == "tdesktop.com" || h.EndsWith(".tdesktop.com", StringComparison.Ordinal);
        }

        private static void SendSingleRecordTcpSplit(Socket socket, byte[] buf, int len, int pauseMs)
        {
            if (buf == null || len <= 0) return;
            try { socket.NoDelay = true; } catch { }
            int[] sniSpan = TlsDpiSplitter.FindTlsSniSpan(buf, len);
            int splitPos = sniSpan != null
                ? (sniSpan[0] + Math.Max(1, (sniSpan[1] - sniSpan[0]) / 2))
                : Math.Max(2, len / 2);
            if (splitPos <= 1 || splitPos >= len)
            {
                TlsDpiSplitter.SendAllSocket(socket, buf, 0, len);
                return;
            }
            TlsDpiSplitter.SendAllSocket(socket, buf, 0, splitPos);
            if (pauseMs > 0) TlsDpiSplitter.WaitMicroFlush(Math.Min(pauseMs * 1000, 500)); else Thread.Yield();
            TlsDpiSplitter.SendAllSocket(socket, buf, splitPos, len - splitPos);
        }

        private static bool LooksLikePlainHttpPrefix(byte[] buf, int len)
        {
            if (buf == null || len < 4) return false;
            return (buf[0] == 'G' && buf[1] == 'E' && buf[2] == 'T' && buf[3] == ' ') ||
                   (buf[0] == 'P' && buf[1] == 'O' && buf[2] == 'S' && buf[3] == 'T') ||
                   (buf[0] == 'H' && buf[1] == 'E' && buf[2] == 'A' && buf[3] == 'D') ||
                   (buf[0] == 'O' && buf[1] == 'P' && buf[2] == 'T' && buf[3] == 'I') ||
                   (buf[0] == 'P' && buf[1] == 'U' && buf[2] == 'T' && buf[3] == ' ') ||
                   (buf[0] == 'D' && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'E');
        }

        private void TunnelOutboundSession(Socket clientSocket, Stream clientStream, string targetHost, int targetPort,
            byte[] preReadPayload, int preReadLen, Socket preConnectedRemote, out bool handedOffToPipe)
        {
            handedOffToPipe = false;
            bool isDomestic = IsBypassDirectHost(targetHost);
            int tgDc = isDomestic ? 0 : TelegramWssFront.DetectTelegramDc(targetHost);

            byte[] pooledFirstPacket = null;
            byte[] firstPacket = preReadPayload;
            int firstLen = preReadLen;

            // Keep preReadPayload returnable if it came from RentPumpBuffer (length == PumpBufferSize)
            if (preReadPayload != null && preReadPayload.Length == PumpBufferSize)
            {
                pooledFirstPacket = preReadPayload;
            }

            if (firstPacket == null || firstLen <= 0)
            {
                pooledFirstPacket = RentPumpBuffer();
                firstPacket = pooledFirstPacket;
                clientSocket.ReceiveTimeout = 6000;
                try
                {
                    firstLen = clientSocket.Receive(firstPacket, 0, Math.Min(firstPacket.Length, 16384), SocketFlags.None);
                }
                catch
                {
                    firstLen = 0;
                }
                clientSocket.ReceiveTimeout = 0;
            }

            // Assemble complete TLS ClientHello + SNI (including post-quantum X25519MLKEM768) if chunked locally
            if (firstLen > 0 && TlsDpiSplitter.LooksLikeClientHello(firstPacket, firstLen))
            {
                int expectedHelloLen = TlsDpiSplitter.ExpectedClientHelloLength(firstPacket, firstLen);
                if (expectedHelloLen > firstLen && expectedHelloLen <= Math.Min(firstPacket.Length, 16389))
                {
                    clientSocket.ReceiveTimeout = 250;
                    try
                    {
                        while (firstLen < expectedHelloLen)
                        {
                            int more = clientSocket.Receive(firstPacket, firstLen, expectedHelloLen - firstLen, SocketFlags.None);
                            if (more <= 0) break;
                            firstLen += more;
                        }
                    }
                    catch { }
                    clientSocket.ReceiveTimeout = 0;
                }
            }

            // Check if this is raw Telegram MTProto Obfuscated2 (64+ bytes, non-TLS, non-HTTP — no 2000ms stall on <64B HTTP!)
            if (tgDc > 0 && firstLen > 0 && firstLen < 64 &&
                !TlsDpiSplitter.LooksLikeClientHello(firstPacket, firstLen) &&
                !LooksLikePlainHttpPrefix(firstPacket, firstLen))
            {
                clientSocket.ReceiveTimeout = 2000;
                try
                {
                    while (firstLen < 64)
                    {
                        int more = clientSocket.Receive(firstPacket, firstLen, Math.Min(firstPacket.Length, 16384) - firstLen, SocketFlags.None);
                        if (more <= 0) break;
                        firstLen += more;
                    }
                }
                catch { }
                clientSocket.ReceiveTimeout = 0;
            }

            if (tgDc > 0 && firstLen >= 64 && !TlsDpiSplitter.LooksLikeClientHello(firstPacket, firstLen))
            {
                byte[] copyInit = new byte[firstLen];
                Buffer.BlockCopy(firstPacket, 0, copyInit, 0, firstLen);
                int effectiveDc;
                bool isMedia;
                short rawDc;
                if (TelegramWssFront.TryExtractAndPatchObfuscated2DcId(copyInit, firstLen, tgDc, out effectiveDc, out isMedia, out rawDc))
                {
                    Socket wssSock;
                    string usedSni;
                    ushort trackedPort;
                    bool fromPool;
                    SslStream wssStream = TelegramWssFront.OpenSpoofedWssSession(effectiveDc, isMedia, _profile, out wssSock, out usedSni, out trackedPort, out fromPool);
                    if (wssStream != null)
                    {
                        bool handedToBridge = false;
                        try
                        {
                            TelegramWssFront.MarkTelegramProxyActivity();
                            if (preConnectedRemote != null)
                            {
                                SafeCloseOutboundSocket(preConnectedRemote);
                            }
                            if (pooledFirstPacket != null)
                            {
                                ReturnPumpBuffer(pooledFirstPacket);
                                pooledFirstPacket = null;
                            }
                            handedToBridge = true;
                            TelegramWssFront.BridgeClientToWssWithFailover(clientSocket, clientStream, wssStream, wssSock, trackedPort,
                                effectiveDc, isMedia, _profile, fromPool, copyInit, firstLen, null);
                            return;
                        }
                        finally
                        {
                            if (!handedToBridge)
                            {
                                try { wssStream.Dispose(); } catch { }
                                try { wssSock?.Close(); } catch { }
                                if (wssSock != null || trackedPort != 0)
                                    TelegramWssFront.ReleaseTrackedLocalPort(wssSock, trackedPort);
                            }
                        }
                    }
                    if (rawDc != 0 && !IsLoopbackTargetHost(targetHost) && !TelegramWssFront.ShouldSkipDirectMtprotoFallback(effectiveDc))
                    {
                        // Never fall through to EstablishOutboundSocket(targetHost, 80) — Telegram port 80 is TSPU-blackholed
                        // and spawns dead SYN_SENT storms (DC1/DC5). Strictly verify first server reply byte <= 700ms before pumping!
                        Socket directMtSock;
                        ushort directMtPort;
                        int directPort = (targetPort == 80) ? 443 : targetPort;
                        if (TelegramWssFront.TryDialDirectMtprotoFallback(targetHost, directPort, effectiveDc, 320, out directMtSock, out directMtPort))
                        {
                            try
                            {
                                using (directMtSock)
                                {
                                    bool writeAttempted;
                                    if (TelegramWssFront.TrySendAndVerifyFirstDirectReply(directMtSock, clientStream, copyInit, firstLen,
                                        effectiveDc, TelegramWssFront.DirectFallbackFirstByteTimeoutMs, out writeAttempted))
                                    {
                                        TelegramWssFront.MarkTelegramProxyActivity();
                                        if (preConnectedRemote != null) SafeCloseOutboundSocket(preConnectedRemote);
                                        if (pooledFirstPacket != null)
                                        {
                                            ReturnPumpBuffer(pooledFirstPacket);
                                            pooledFirstPacket = null;
                                        }
                                        TelegramWssFront.PumpStreamToSocketBidirectional(clientStream, directMtSock, null, clientSocket);
                                        return;
                                    }
                                }
                            }
                            catch { }
                            finally
                            {
                                if (directMtSock != null || directMtPort != 0)
                                    TelegramWssFront.ReleaseTrackedLocalPort(directMtSock, directMtPort);
                            }
                        }
                    }
                    if (!IsLoopbackTargetHost(targetHost) &&
                        (targetPort == 80 ||
                         TelegramWssFront.IsDcWssDead(effectiveDc) ||
                         TelegramWssFront.ShouldSkipDirectMtprotoFallback(effectiveDc) ||
                         TelegramWssFront.IsDcDirectDead(effectiveDc)))
                    {
                        if (preConnectedRemote != null)
                        {
                            SafeCloseOutboundSocket(preConnectedRemote);
                        }
                        if (pooledFirstPacket != null)
                        {
                            ReturnPumpBuffer(pooledFirstPacket);
                            pooledFirstPacket = null;
                        }
                        try { clientSocket.LingerState = new LingerOption(true, 0); } catch { }
                        return;
                    }
                }
            }

            Socket remoteSocket = preConnectedRemote;
            if (remoteSocket == null)
            {
                // Reached for deferred Telegram HTTPS/HTTP/legacy connects or when WSS was not applicable
                remoteSocket = EstablishOutboundSocket(targetHost, targetPort, isDomestic);
            }

            if (remoteSocket == null)
            {
                if (tgDc > 0 && firstLen >= 64 && !TlsDpiSplitter.LooksLikeClientHello(firstPacket, firstLen))
                {
                    int effectiveDc;
                    bool isMedia;
                    short rawDc;
                    if (TelegramWssFront.TryExtractAndPatchObfuscated2DcId(firstPacket, firstLen, tgDc, out effectiveDc, out isMedia, out rawDc))
                    {
                        Socket wssSock;
                        string usedSni;
                        ushort trackedPort;
                        bool fromPool;
                        SslStream wssStream = TelegramWssFront.OpenSpoofedWssSession(effectiveDc, isMedia, _profile, out wssSock, out usedSni, out trackedPort, out fromPool);
                        if (wssStream != null)
                        {
                            bool handedToBridge = false;
                            try
                            {
                                TelegramWssFront.MarkTelegramProxyActivity();
                                byte[] copyInit = new byte[firstLen];
                                Buffer.BlockCopy(firstPacket, 0, copyInit, 0, firstLen);
                                if (pooledFirstPacket != null)
                                {
                                    ReturnPumpBuffer(pooledFirstPacket);
                                    pooledFirstPacket = null;
                                }
                                handedToBridge = true;
                                TelegramWssFront.BridgeClientToWssWithFailover(clientSocket, clientStream, wssStream, wssSock, trackedPort,
                                    effectiveDc, isMedia, _profile, fromPool, copyInit, firstLen, null);
                                return;
                            }
                            finally
                            {
                                if (!handedToBridge)
                                {
                                    try { wssStream.Dispose(); } catch { }
                                    try { wssSock?.Close(); } catch { }
                                    if (wssSock != null || trackedPort != 0)
                                        TelegramWssFront.ReleaseTrackedLocalPort(wssSock, trackedPort);
                                }
                            }
                        }
                    }
                }
                if (pooledFirstPacket != null) ReturnPumpBuffer(pooledFirstPacket);
                return;
            }

            string pipeHostHint = null;
            HostDesyncStrategy pipeStrategy = HostDesyncStrategy.SldHeaderMicroSplit;
            bool pipeUseUserspaceV4 = false;
            UserspaceDesyncStrategy pipeUsStrategy = UserspaceDesyncStrategy.Compact4Record;
            byte[] retryFirstHello = null;
            bool initialReplyValidated = false;
            byte[] ggcInitialReply = null;
            int ggcInitialReplyLen = 0;
            bool isDomesticPipe = isDomestic;

            try
            {
                ConfigureHighSpeedSocket(remoteSocket);

                if (firstLen > 0)
                {
                    bool isTlsHello = TlsDpiSplitter.LooksLikeClientHello(firstPacket, firstLen);
                    string sni = isTlsHello ? TlsDpiSplitter.ExtractSniHostname(firstPacket, firstLen) : null;

                    IPAddress targetIp;
                    bool targetIsIp = IPAddress.TryParse(targetHost, out targetIp);
                    bool bypassDesync;
                    if (targetIsIp)
                    {
                        if (IPAddress.IsLoopback(targetIp))
                        {
                            // For loopback (including SelfTest local TLS endpoint), desync ONLY when client SNI is non-domestic/non-game
                            bypassDesync = string.IsNullOrEmpty(sni) || IsBypassDirectHost(sni);
                        }
                        else if (IsPrivateNonLoopbackIp(targetIp))
                        {
                            bypassDesync = true;
                        }
                        else
                        {
                            bypassDesync = !string.IsNullOrEmpty(sni) && IsBypassDirectHost(sni);
                        }
                    }
                    else
                    {
                        bypassDesync = isDomestic || (!string.IsNullOrEmpty(sni) && IsBypassDirectHost(sni));
                    }

                    bool targetIsLoopback = targetIsIp && IPAddress.IsLoopback(targetIp);
                    bool fullTunnelVpnActive = false;
                    if (!targetIsLoopback)
                    {
                        uint[] ignoredEx;
                        string ignoredVpnName, ignoredVpnFp;
                        NetworkAccelerator.GetVpnSymbiosisState(out fullTunnelVpnActive, out ignoredEx, out ignoredVpnName, out ignoredVpnFp);
                        if (fullTunnelVpnActive)
                            bypassDesync = true;
                    }
                    string rfcGameHint = !string.IsNullOrEmpty(sni) ? sni : targetHost;
                    bool isPureDomestic = IsPureDomesticOrLocalHost(targetHost) ||
                        (!string.IsNullOrEmpty(sni) && IsPureDomesticOrLocalHost(sni));
                    isDomesticPipe = isDomestic || isPureDomestic;
                    IspTopologyProfile curIspProfile = IspStrategyCore.ActiveProfile;
                    bool cleanIsp = curIspProfile != null && curIspProfile.IsCleanIsp;
                    bool isAntiCheatTls = isTlsHello && !fullTunnelVpnActive && !cleanIsp &&
                        (!targetIsIp || targetIsLoopback || !IsPrivateNonLoopbackIp(targetIp)) &&
                        !string.IsNullOrEmpty(rfcGameHint) &&
                        PacketDesyncCodec.IsAntiCheatDomain(rfcGameHint);
                    bool isGameTls = isTlsHello && !fullTunnelVpnActive && !cleanIsp && !isAntiCheatTls &&
                        (!targetIsIp || targetIsLoopback || !IsPrivateNonLoopbackIp(targetIp)) &&
                        !string.IsNullOrEmpty(rfcGameHint) &&
                        PacketDesyncCodec.IsPassthroughGameDomain(rfcGameHint);

                    if (isAntiCheatTls)
                    {
                        // v6.7: 100% RFC-safe 0-fake, 0-OOB intact single-record TCP split for Anti-Cheat CDNs!
                        SendRfcSafeGameClientHelloSplit(remoteSocket, firstPacket, firstLen, true);
                    }
                    else if (isGameTls)
                    {
                        // v6.7 DBD/EOS/Game fix:
                        // Check cached winning strategy first (e.g. Cloudflare api.epicgames.dev blocked on plain split);
                        // otherwise start with 100% intact single-record TCP split (avoids 2-record TLS blackhole on Cloudflare/EOS/AWS!)
                        // AND retain retryFirstHello so BidirectionalSaeaPipe auto-escalates & caches if TSPU drops the reply!
                        pipeHostHint = rfcGameHint;
                        pipeUseUserspaceV4 = true;
                        if (firstLen <= 16389)
                        {
                            retryFirstHello = new byte[firstLen];
                            Buffer.BlockCopy(firstPacket, 0, retryFirstHello, 0, firstLen);
                        }
                        UserspaceDesyncStrategy cachedGameUs;
                        if (TryGetCachedUserspaceStrategy(rfcGameHint, out cachedGameUs))
                        {
                            pipeUsStrategy = cachedGameUs;
                            SendUserspaceStrategyPacket(remoteSocket, firstPacket, firstLen, cachedGameUs, rfcGameHint, 0);
                        }
                        else
                        {
                            pipeUsStrategy = UserspaceDesyncStrategy.SldRecord3Tcp1BFlush;
                            SendRfcSafeGameClientHelloSplit(remoteSocket, firstPacket, firstLen, true);
                        }
                    }
                    else if (bypassDesync || (!targetIsLoopback && isPureDomestic))
                    {
                        TlsDpiSplitter.SendAllSocket(remoteSocket, firstPacket, 0, firstLen);
                    }
                    else if (targetIsLoopback)
                    {
                        if (isTlsHello || TlsDpiSplitter.FindHttpHostSplit(firstPacket, firstLen) > 0)
                        {
                            string desyncHostHint = !string.IsNullOrEmpty(sni) ? sni : targetHost;
                            pipeHostHint = desyncHostHint;
                            pipeStrategy = SelectHostStrategy(desyncHostHint);
                            if (isTlsHello && firstLen <= 4096)
                            {
                                retryFirstHello = new byte[firstLen];
                                Buffer.BlockCopy(firstPacket, 0, retryFirstHello, 0, firstLen);
                            }
                            TlsDpiSplitter.SendFirstPacketDesynced(
                                remoteSocket, null, firstPacket, firstLen, _profile, 0, desyncHostHint, pipeStrategy);
                        }
                        else
                        {
                            TlsDpiSplitter.SendAllSocket(remoteSocket, firstPacket, 0, firstLen);
                        }
                    }
                    else if (isTlsHello)
                    {
                        string desyncHostHint = !string.IsNullOrEmpty(sni) ? sni : targetHost;
                        pipeHostHint = desyncHostHint;
                        pipeUseUserspaceV4 = true;
                        UserspaceDesyncStrategy cachedUs;
                        bool hasCachedUs = TryGetCachedUserspaceStrategy(desyncHostHint, out cachedUs);
                        pipeUsStrategy = hasCachedUs ? cachedUs : SelectUserspaceStrategy(desyncHostHint);

                        if (firstLen <= 16389)
                        {
                            retryFirstHello = new byte[firstLen];
                            Buffer.BlockCopy(firstPacket, 0, retryFirstHello, 0, firstLen);
                        }

                        bool isOobHostileOrCf =
                            PacketDesyncCodec.IsOobHostileOrCloudFrontHost(desyncHostHint) ||
                            PacketDesyncCodec.IsOobHostileOrCloudFrontHost(targetHost);

                        if (isOobHostileOrCf)
                        {
                            // Live-proven v2.1.2 SoundCloud/CloudFront zero-OOB path:
                            // Lead with Compact4Tcp16 (0 OOB, 0 fake, 4 compact <=512B records in 16B TCP chunks) unless
                            // a non-OOB strategy is already cached; retry ladder stays strictly 0-OOB.
                            if (!hasCachedUs || pipeUsStrategy == UserspaceDesyncStrategy.OobSniSplit)
                            {
                                pipeUsStrategy = UserspaceDesyncStrategy.Compact4Tcp16;
                                SendUserspaceStrategyPacket(
                                    remoteSocket, firstPacket, firstLen, pipeUsStrategy, desyncHostHint, 0, false);
                            }
                            else if (pipeUsStrategy == UserspaceDesyncStrategy.SldRecord3Tcp1BFlush)
                            {
                                SendRfcSafeGameClientHelloSplit(remoteSocket, firstPacket, firstLen, true);
                            }
                            else
                            {
                                SendUserspaceStrategyPacket(
                                    remoteSocket, firstPacket, firstLen, pipeUsStrategy, desyncHostHint, 0, false);
                            }
                        }
                        else if (IsTelegramHttpsHost(targetHost, sni) &&
                            (!hasCachedUs || pipeUsStrategy == UserspaceDesyncStrategy.SldRecord3Tcp1BFlush))
                        {
                            // Intact 2-segment ClientHello preserves Telegram edge compatibility across SLD cache hits; rotates on failure
                            pipeUsStrategy = UserspaceDesyncStrategy.SldRecord3Tcp1BFlush;
                            SendSingleRecordTcpSplit(remoteSocket, firstPacket, firstLen, 1);
                        }
                        else if ((!hasCachedUs || !HasProvenUserspaceStrategy(desyncHostHint)) &&
                                 IsGoogleOrYouTubeProxyRaceHost(desyncHostHint) && !IsLoopbackTargetHost(targetHost))
                        {
                            Socket primarySock = remoteSocket;
                            uint primaryIp4 = TryGetRemoteIpv4HostOrder(primarySock);
                            remoteSocket = null;

                            // EU/global Google GGCs need slightly more headroom than local 5-15ms ISP GGCs so all 5 parallel legs finish.
                            int ggcRaceBudgetMs = (DohResolver.IsClusterPinnedGgcHost(desyncHostHint) &&
                                primaryIp4 != 0u && ((primaryIp4 >> 24) & 0xFFu) != 95u)
                                ? 1600
                                : WintunHybridEngine.GgcParallelRaceBudgetMs;

                            UserspaceDesyncStrategy winningStrat;
                            Socket raceWinner = TryRaceGgcTlsHandshake(
                                primarySock, targetHost, targetPort, desyncHostHint,
                                firstPacket, firstLen, ggcRaceBudgetMs,
                                out winningStrat, out ggcInitialReply, out ggcInitialReplyLen);

                            if (raceWinner != null)
                            {
                                remoteSocket = raceWinner;
                                pipeUsStrategy = winningStrat;
                                retryFirstHello = null;
                                initialReplyValidated = true;
                                string winIpStr = TryGetRemoteIpString(raceWinner);
                                RecordUserspaceStrategySuccess(desyncHostHint, winningStrat);
                                IspStrategyCore.RecordProvisionalSuccess(
                                    desyncHostHint, winIpStr, BidirectionalSaeaPipe.MapUserspaceToKernelStrategy(winningStrat));
                            }
                            else
                            {
                                pipeUsStrategy = RecordUserspaceStrategyFailure(
                                    desyncHostHint, pipeUsStrategy);
                                if (primaryIp4 != 0u && DohResolver.IsClusterPinnedGgcHost(desyncHostHint))
                                {
                                    DohResolver.MarkGgcSiblingDead(primaryIp4, 90);
                                    DohResolver.RecordPopHealthFeedback(primaryIp4, -1, true);
                                    IspStrategyCore.RecordBlackholedTcp443Ip(primaryIp4, desyncHostHint);
                                }
                                remoteSocket = TryDialHealthyGgcSiblingSocket(desyncHostHint, targetPort, primaryIp4, 1500, CancellationToken.None);
                                if (remoteSocket == null)
                                {
                                    remoteSocket = EstablishOutboundSocket(targetHost, targetPort, isDomestic, 3, 1500, CancellationToken.None);
                                }
                                if (remoteSocket == null)
                                {
                                    if (pooledFirstPacket != null)
                                    {
                                        ReturnPumpBuffer(pooledFirstPacket);
                                        pooledFirstPacket = null;
                                    }
                                    return;
                                }
                                ConfigureHighSpeedSocket(remoteSocket);
                                SendUserspaceStrategyPacket(
                                    remoteSocket, firstPacket, firstLen, pipeUsStrategy, desyncHostHint, 0);
                            }
                        }
                        else
                        {
                            SendUserspaceStrategyPacket(
                                remoteSocket, firstPacket, firstLen, pipeUsStrategy, desyncHostHint, 0);
                        }
                    }
                    else if (TlsDpiSplitter.FindHttpHostSplit(firstPacket, firstLen) > 0)
                    {
                        string desyncHostHint = !string.IsNullOrEmpty(sni) ? sni : targetHost;
                        pipeHostHint = desyncHostHint;
                        TlsDpiSplitter.SendFirstPacketUserspaceV4(
                            remoteSocket, firstPacket, firstLen, UserspaceDesyncStrategy.Compact4Record, desyncHostHint);
                    }
                    else
                    {
                        TlsDpiSplitter.SendAllSocket(remoteSocket, firstPacket, 0, firstLen);
                    }
                }

                if (pooledFirstPacket != null)
                {
                    ReturnPumpBuffer(pooledFirstPacket);
                    pooledFirstPacket = null;
                }

                if (ggcInitialReply != null && ggcInitialReplyLen > 0)
                {
                    try
                    {
                        TlsDpiSplitter.SendAllSocket(clientSocket, ggcInitialReply, 0, ggcInitialReplyLen);
                    }
                    finally
                    {
                        ReturnPumpBuffer(ggcInitialReply);
                        ggcInitialReply = null;
                    }
                }

                // Hand off ownership of both raw sockets to zero-thread IOCP SocketAsyncEventArgs pump!
                StartBidirectionalPipeAsync(
                    clientSocket, remoteSocket, targetHost, targetPort,
                    pipeHostHint, pipeStrategy, retryFirstHello, pipeUseUserspaceV4, pipeUsStrategy, initialReplyValidated, isDomesticPipe);
                handedOffToPipe = true;
            }
            catch
            {
                if (ggcInitialReply != null) ReturnPumpBuffer(ggcInitialReply);
                if (pooledFirstPacket != null) ReturnPumpBuffer(pooledFirstPacket);
                SafeCloseOutboundSocket(remoteSocket);
            }
        }

        /// <summary>
        /// 100% RFC-standard, 0-fake, 0-OOB, bit-exact ClientHello split for games (DBD/BHVR/GameLift/Roblox/Steam)
        /// and anti-cheat CDNs (EAC/BattlEye/Vanguard):
        /// - preserveSingleTlsRecord=true (Anti-Cheat CDNs): keeps the TLS record header 100% unmodified and splits only TCP
        ///   segments in order (2B prefix + SNI midpoint + remainder, TCP_NODELAY).
        /// - preserveSingleTlsRecord=false (Games): splits into 2 legal RFC 5246 TLS records cleanly at the SLD midpoint
        ///   (exact byte-for-byte handshake reassembly, 0 fakes, 0 OOB).
        /// </summary>
        internal static bool SendRfcSafeGameClientHelloSplit(Socket socket, byte[] buf, int len, bool preserveSingleTlsRecord)
        {
            if (socket == null || buf == null || len <= 0) return false;
            try { socket.NoDelay = true; } catch { }

            if (!preserveSingleTlsRecord && TlsDpiSplitter.LooksLikeClientHello(buf, len))
            {
                byte[][] split2 = TlsDpiSplitter.SplitTlsRecordAtSni(buf, len, 2);
                if (split2 != null && split2.Length == 2)
                {
                    TlsDpiSplitter.SendAllSocket(socket, split2[0], 0, split2[0].Length);
                    TlsDpiSplitter.WaitMicroFlush(150);
                    TlsDpiSplitter.SendAllSocket(socket, split2[1], 0, split2[1].Length);
                    return true;
                }
            }

            if (len <= 6)
            {
                TlsDpiSplitter.SendAllSocket(socket, buf, 0, len);
                return true;
            }

            int[] sniSpan = TlsDpiSplitter.FindTlsSniSpan(buf, len);
            int midSplit = (sniSpan != null && sniSpan[1] - sniSpan[0] >= 2)
                ? TlsDpiSplitter.FindSldMidpoint(buf, sniSpan[0], sniSpan[1])
                : Math.Max(4, len / 2);

            TlsDpiSplitter.SendAllSocket(socket, buf, 0, 2);
            TlsDpiSplitter.WaitMicroFlush(100);
            if (midSplit > 2 && midSplit < len)
            {
                TlsDpiSplitter.SendAllSocket(socket, buf, 2, midSplit - 2);
                TlsDpiSplitter.WaitMicroFlush(100);
                TlsDpiSplitter.SendAllSocket(socket, buf, midSplit, len - midSplit);
            }
            else
            {
                TlsDpiSplitter.SendAllSocket(socket, buf, 2, len - 2);
            }
            return true;
        }

        private static bool IsEligibleForPreHeaderOobHost(string hostHint)
        {
            if (string.IsNullOrEmpty(hostHint)) return false;
            if (PacketDesyncCodec.IsPureDomesticDomain(hostHint) ||
                PacketDesyncCodec.IsAntiCheatDomain(hostHint) ||
                PacketDesyncCodec.IsPassthroughGameDomain(hostHint) ||
                PacketDesyncCodec.IsOobHostileOrCloudFrontHost(hostHint))
                return false;
            return true;
        }

        internal static bool ShouldUsePreHeaderOob(string hostHint, int retryAttempt)
        {
            return ShouldUsePreHeaderOob(hostHint, retryAttempt, false);
        }

        internal static bool ShouldUsePreHeaderOob(string hostHint, int retryAttempt, bool preferPreHeaderOob)
        {
            if (!IsEligibleForPreHeaderOobHost(hostHint)) return false;
            if (preferPreHeaderOob) return true;
            // Never permanently lock out Pre-Header OOB on retry: even attempts (0, 2, 4, ...) and negative
            // explicit sentinel use Pre-Header OOB, while odd attempts (1, 3, ...) try Post-Header OOB fallback.
            return retryAttempt < 0 || (retryAttempt % 2) == 0;
        }

        internal static string SendUserspaceStrategyPacket(
            Socket socket, byte[] buf, int len, UserspaceDesyncStrategy strategy, string targetHostHint, int retryAttempt = 0)
        {
            return SendUserspaceStrategyPacket(socket, buf, len, strategy, targetHostHint, retryAttempt, false);
        }

        internal static string SendUserspaceStrategyPacket(
            Socket socket, byte[] buf, int len, UserspaceDesyncStrategy strategy, string targetHostHint, int retryAttempt, bool forcePreHeaderOob)
        {
            if (strategy == UserspaceDesyncStrategy.OobSniSplit &&
                socket != null && buf != null && len > 0 &&
                TlsDpiSplitter.LooksLikeClientHello(buf, len))
            {
                string helloSni = TlsDpiSplitter.ExtractSniHostname(buf, len);
                string oobCheckHost = !string.IsNullOrEmpty(helloSni) ? helloSni : targetHostHint;
                if (!string.IsNullOrEmpty(oobCheckHost) &&
                    PacketDesyncCodec.IsOobHostileOrCloudFrontHost(oobCheckHost))
                {
                    return TlsDpiSplitter.SendCompact4Tcp16(socket, buf, len);
                }
                string sni;
                if (TrySendOobSniAndSldSplit(socket, buf, len, targetHostHint, retryAttempt, forcePreHeaderOob, out sni))
                    return sni;
            }
            int effectiveAttempt = (strategy == UserspaceDesyncStrategy.OobSniSplit &&
                ShouldUsePreHeaderOob(targetHostHint, retryAttempt, forcePreHeaderOob))
                ? 0
                : retryAttempt;
            return TlsDpiSplitter.SendFirstPacketUserspaceV4(socket, buf, len, strategy, targetHostHint, effectiveAttempt);
        }

        /// <summary>
        /// Splits a TLS ClientHello into MSS-safe (&lt;=512B) RFC 5246 records cutting BOTH the first SNI subdomain
        /// label (sniStart + 1..3, breaking e.g. "you|tubei.googleapis.com") AND the SLD midpoint ("googl|evideo.com").
        /// Supports explicit Pre-Header OOB (forcePreHeaderOob=true or even retryAttempt=0,2,...) injecting a SINGLE
        /// polymorphic non-zero TCP OOB (URG) byte BEFORE byte 0 (defeating local ISP GGC 2-stage TSPU blocks on 0x16 0x03
        /// at offset 0 AND unsplit SNI while keeping Linux kernel's single tp->urg_seq strictly pinned to byte 0),
        /// and Post-Header OOB fallback (odd retryAttempt=1,3,...) injecting the single OOB byte at cut1 inside the SNI.
        /// </summary>
        private static bool TrySendOobSniAndSldSplit(
            Socket socket, byte[] buf, int len, string targetHostHint, int retryAttempt, bool forcePreHeaderOob, out string detectedSni)
        {
            detectedSni = null;
            int recEnd = TlsDpiSplitter.ExpectedClientHelloLength(buf, len);
            if (recEnd < 45 || recEnd > len) return false;

            int[] sni = TlsDpiSplitter.FindTlsSniSpan(buf, recEnd);
            if (sni == null) return false;
            int sniStart = sni[0];
            int sniEnd = sni[1];
            int sniLen = sniEnd - sniStart;
            if (sniLen < 2) return false;

            detectedSni = TlsDpiSplitter.ExtractSniHostname(buf, recEnd);
            int sldMid = TlsDpiSplitter.FindSldMidpoint(buf, sniStart, sniEnd);
            int cut1 = (sldMid > sniStart + 2)
                ? (sniStart + 1)
                : (sniStart + Math.Min(3, Math.Max(1, sniLen / 2)));
            if (cut1 <= 7 || cut1 >= recEnd - 1)
            {
                cut1 = sniStart + Math.Min(3, Math.Max(1, sniLen / 2));
                if (cut1 <= 6 || cut1 >= recEnd - 1) return false;
            }

            byte recType = buf[0];
            byte verMaj = buf[1];
            byte verMin = buf[2];
            int trailingLen = len - recEnd;
            string effectiveHost = !string.IsNullOrEmpty(detectedSni) ? detectedSni : targetHostHint;
            if (!string.IsNullOrEmpty(effectiveHost) &&
                PacketDesyncCodec.IsOobHostileOrCloudFrontHost(effectiveHost))
                return false;
            bool usePreHeaderOob = ShouldUsePreHeaderOob(effectiveHost, retryAttempt, forcePreHeaderOob);

            try { socket.NoDelay = true; } catch { }

            if (usePreHeaderOob)
            {
                // 1. Pre-header OOB (byte 0): shifts TSPU stream parser off 0x16 0x03 while server kernel discards the single URG byte.
                //    NEVER emit a second OOB byte on the same ClientHello (a second URG overwrites Linux tp->urg_seq!).
                byte preOobByte = PolymorphicStealthCodec.NextNonZeroOobByte();
                socket.Send(new byte[] { preOobByte }, 0, 1, SocketFlags.OutOfBand);
                TlsDpiSplitter.WaitMicroFlush(120);

                // 2. Live-proven 4-record cut [5..7, 7..cut1, cut1..sldMid, sldMid..recEnd] (rec4_pre_oob: wins 95.181.16.12/.13/.14!)
                //    Chunked <=512B per record for PQ ClientHello MSS safety with minimal micro-flushes so tcpip.sys emits distinct TCP segments.
                const int hdrCut = 7;
                if (cut1 > hdrCut)
                {
                    EmitChunkedTlsRecords(socket, buf, recType, verMaj, verMin, 5, hdrCut, splitFirstHeader2B: false, trailingLen: 0, trailingOff: 0);
                    TlsDpiSplitter.WaitMicroFlush(80);
                    EmitChunkedTlsRecords(socket, buf, recType, verMaj, verMin, hdrCut, cut1, splitFirstHeader2B: false, trailingLen: 0, trailingOff: 0);
                }
                else
                {
                    EmitChunkedTlsRecords(socket, buf, recType, verMaj, verMin, 5, cut1, splitFirstHeader2B: false, trailingLen: 0, trailingOff: 0);
                }
                TlsDpiSplitter.WaitMicroFlush(80);
                if (sldMid > cut1 + 1 && sldMid < recEnd - 1)
                {
                    EmitChunkedTlsRecords(socket, buf, recType, verMaj, verMin, cut1, sldMid, splitFirstHeader2B: false, trailingLen: 0, trailingOff: 0);
                    TlsDpiSplitter.WaitMicroFlush(80);
                    EmitChunkedTlsRecords(socket, buf, recType, verMaj, verMin, sldMid, recEnd, splitFirstHeader2B: false, trailingLen: trailingLen, trailingOff: recEnd);
                }
                else
                {
                    EmitChunkedTlsRecords(socket, buf, recType, verMaj, verMin, cut1, recEnd, splitFirstHeader2B: false, trailingLen: trailingLen, trailingOff: recEnd);
                }
                return true;
            }

            // 1. Emit pre-cut1 payload [5 .. cut1) in <=512B TLS records (with 2B header prefix on first record)
            EmitChunkedTlsRecords(socket, buf, recType, verMaj, verMin, 5, cut1, splitFirstHeader2B: true, trailingLen: 0, trailingOff: 0);

            // 2. Inject polymorphic non-zero TCP OutOfBand (URG) byte at cut1 (desyncs TSPU before subdomain OR SLD completes)
            byte oobByte = PolymorphicStealthCodec.NextNonZeroOobByte();
            socket.Send(new byte[] { oobByte }, 0, 1, SocketFlags.OutOfBand);
            TlsDpiSplitter.WaitMicroFlush(80);

            // 3. Emit post-cut1 payload, also splitting at SLD midpoint when distinct from cut1
            if (sldMid > cut1 + 1 && sldMid < recEnd - 1)
            {
                EmitChunkedTlsRecords(socket, buf, recType, verMaj, verMin, cut1, sldMid, splitFirstHeader2B: false, trailingLen: 0, trailingOff: 0);
                TlsDpiSplitter.WaitMicroFlush(80);
                EmitChunkedTlsRecords(socket, buf, recType, verMaj, verMin, sldMid, recEnd, splitFirstHeader2B: false, trailingLen: trailingLen, trailingOff: recEnd);
            }
            else
            {
                EmitChunkedTlsRecords(socket, buf, recType, verMaj, verMin, cut1, recEnd, splitFirstHeader2B: false, trailingLen: trailingLen, trailingOff: recEnd);
            }
            return true;
        }

        private static void EmitChunkedTlsRecords(
            Socket socket, byte[] src, byte recType, byte verMaj, byte verMin,
            int startOff, int endOff, bool splitFirstHeader2B, int trailingLen, int trailingOff)
        {
            const int MaxRecordPayload = 512;
            int pos = startOff;
            bool isFirst = true;
            while (pos < endOff)
            {
                int chunkLen = Math.Min(MaxRecordPayload, endOff - pos);
                bool isLast = (pos + chunkLen >= endOff);
                int extraTail = (isLast && trailingLen > 0) ? trailingLen : 0;
                byte[] rec = new byte[5 + chunkLen + extraTail];
                rec[0] = recType;
                rec[1] = verMaj;
                rec[2] = verMin;
                rec[3] = (byte)((chunkLen >> 8) & 0xFF);
                rec[4] = (byte)(chunkLen & 0xFF);
                Buffer.BlockCopy(src, pos, rec, 5, chunkLen);
                if (extraTail > 0)
                {
                    Buffer.BlockCopy(src, trailingOff, rec, 5 + chunkLen, extraTail);
                }

                if (isFirst && splitFirstHeader2B && rec.Length > 2)
                {
                    TlsDpiSplitter.SendAllSocket(socket, rec, 0, 2);
                    TlsDpiSplitter.SendAllSocket(socket, rec, 2, rec.Length - 2);
                }
                else
                {
                    TlsDpiSplitter.SendAllSocket(socket, rec, 0, rec.Length);
                }
                isFirst = false;
                pos += chunkLen;
            }
        }

        private Socket TryRaceGgcTlsHandshake(
            Socket primaryRemote, string targetHost, int targetPort, string desyncHostHint,
            byte[] firstPacket, int firstLen, int timeoutMs,
            out UserspaceDesyncStrategy winningStrategy, out byte[] initialReplyBuf, out int initialReplyLen)
        {
            winningStrategy = UserspaceDesyncStrategy.SldRecord3Tcp1BFlush;
            initialReplyBuf = null;
            initialReplyLen = 0;

            if (firstPacket == null || firstLen <= 0)
            {
                SafeCloseOutboundSocket(primaryRemote);
                return null;
            }

            byte[] helloCopy = new byte[firstLen];
            Buffer.BlockCopy(firstPacket, 0, helloCopy, 0, firstLen);

            UserspaceDesyncStrategy[] legStrategies;
            int[] legAttempts;
            bool[] legForcePreOob;
            bool isGoogleApisHost = !string.IsNullOrEmpty(desyncHostHint) &&
                desyncHostHint.EndsWith(".googleapis.com", StringComparison.OrdinalIgnoreCase);
            if (isGoogleApisHost)
            {
                // Live-proven v2.3.2: OobSniSplit(pre) wins 6/6 (100%, 77ms) on youtubei.googleapis.com vs Compact4Tcp16 2/6 (33%)!
                legStrategies = new UserspaceDesyncStrategy[]
                {
                    UserspaceDesyncStrategy.OobSniSplit,
                    UserspaceDesyncStrategy.OobSniSplit,
                    UserspaceDesyncStrategy.Compact4Tcp16,
                    UserspaceDesyncStrategy.Compact4Record,
                    UserspaceDesyncStrategy.OobSniSplit,
                    UserspaceDesyncStrategy.Micro4FullFlush
                };
                legAttempts = new int[] { 0, 0, 0, 0, 1, 0 };
                legForcePreOob = new bool[] { true, true, false, false, false, false };
            }
            else if (firstLen >= 900 || IsGoogleVideoHost(desyncHostHint) || PacketDesyncCodec.IsYoutubeOrGoogleVideoHost(desyncHostHint))
            {
                // NetPulse V2.1.2 5-leg YouTube/Shorts/GGC race:
                // Leg 0: 4-record Pre-Header OOB (rec4_pre_oob — wins local GGC 12-30ms)
                // Leg 1: Compact4Record (0-OOB 4-record cut — wins local GGC 7-25ms & OOB-hostile ISPs)
                // Leg 2: Compact4Tcp16 (0-OOB 4-record + 16B TCP micro-chunks — wins youtubei.googleapis.com)
                // Leg 3: Post-Header Mid-SNI OOB
                // Leg 4: Micro4FullFlush (0-OOB micro-record fallback)
                legStrategies = new UserspaceDesyncStrategy[]
                {
                    UserspaceDesyncStrategy.OobSniSplit,
                    UserspaceDesyncStrategy.Compact4Record,
                    UserspaceDesyncStrategy.Compact4Tcp16,
                    UserspaceDesyncStrategy.OobSniSplit,
                    UserspaceDesyncStrategy.Micro4FullFlush
                };
                legAttempts = new int[] { 0, 0, 0, 1, 0 };
                legForcePreOob = new bool[] { true, false, false, false, false };
            }
            else
            {
                legStrategies = new UserspaceDesyncStrategy[]
                {
                    UserspaceDesyncStrategy.Compact4Record,
                    UserspaceDesyncStrategy.Compact4Tcp16,
                    UserspaceDesyncStrategy.OobSniSplit,
                    UserspaceDesyncStrategy.Micro4FullFlush
                };
                legAttempts = new int[] { 0, 0, 0, 0 };
                legForcePreOob = new bool[] { false, false, true, false };
            }

            int legCount = legStrategies.Length;
            object raceLock = new object();
            Socket[] legSockets = new Socket[legCount];
            bool raceEnded = false;
            int winnerIdx = -1;
            byte[] winnerBuf = null;
            int winnerLen = 0;
            int remainingLegs = legCount;
            int eventRefs = legCount + 1;
            var doneEvent = new ManualResetEventSlim(false);
            var raceCts = new CancellationTokenSource();
            int clampedBudgetMs = Math.Max(600, timeoutMs);
            long deadlineTicks = DateTime.UtcNow.AddMilliseconds(clampedBudgetMs).Ticks;

            for (int i = 0; i < legCount; i++)
            {
                int legIdx = i;
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    Socket sock = null;
                    byte[] recvBuf = null;
                    bool wonThisLeg = false;
                    try
                    {
                        if (legIdx == 0 && primaryRemote != null)
                        {
                            sock = primaryRemote;
                        }
                        else
                        {
                            int remConnMs = (int)Math.Max(200, (deadlineTicks - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond);
                            if (remConnMs > 250 && !raceCts.IsCancellationRequested)
                            {
                                sock = EstablishOutboundSocket(targetHost, targetPort, false, legIdx, Math.Min(remConnMs, 1000), raceCts.Token);
                            }
                        }

                        if (sock == null) return;

                        lock (raceLock)
                        {
                            if (raceEnded)
                            {
                                SafeCloseOutboundSocket(sock);
                                sock = null;
                                return;
                            }
                            legSockets[legIdx] = sock;
                        }

                        ConfigureHighSpeedSocket(sock);
                        SendUserspaceStrategyPacket(
                            sock, helloCopy, helloCopy.Length, legStrategies[legIdx], desyncHostHint, legAttempts[legIdx], legForcePreOob[legIdx]);

                        recvBuf = RentPumpBuffer();
                        int totalRead = 0;
                        while (totalRead < 6)
                        {
                            int remMs = (int)((deadlineTicks - DateTime.UtcNow.Ticks) / TimeSpan.TicksPerMillisecond);
                            if (remMs <= 30) break;
                            bool shouldAbort;
                            lock (raceLock) { shouldAbort = raceEnded; }
                            if (shouldAbort) break;

                            sock.ReceiveTimeout = remMs;
                            int n = sock.Receive(recvBuf, totalRead, recvBuf.Length - totalRead, SocketFlags.None);
                            if (n <= 0) break;
                            totalRead += n;
                        }

                        bool validServerHello = totalRead >= 6 &&
                            recvBuf[0] == 0x16 && recvBuf[1] == 0x03 && recvBuf[5] == 0x02 &&
                            !TlsDpiSplitter.LooksLikeFatalTlsAlert(recvBuf, totalRead) &&
                            !TlsDpiSplitter.LooksLikeIspBlockRedirect(recvBuf, totalRead);

                        if (validServerHello)
                        {
                            lock (raceLock)
                            {
                                if (!raceEnded && winnerIdx < 0)
                                {
                                    winnerIdx = legIdx;
                                    winnerBuf = recvBuf;
                                    winnerLen = totalRead;
                                    wonThisLeg = true;
                                    raceEnded = true;
                                }
                            }
                            if (wonThisLeg)
                            {
                                recvBuf = null;
                                try { raceCts.Cancel(); } catch { }
                                try { doneEvent.Set(); } catch { }
                            }
                        }
                    }
                    catch { }
                    finally
                    {
                        if (recvBuf != null)
                        {
                            ReturnPumpBuffer(recvBuf);
                        }
                        if (!wonThisLeg && sock != null)
                        {
                            lock (raceLock)
                            {
                                if (legSockets[legIdx] == sock && winnerIdx != legIdx)
                                {
                                    legSockets[legIdx] = null;
                                }
                            }
                            SafeCloseOutboundSocket(sock);
                        }
                        if (Interlocked.Decrement(ref remainingLegs) == 0)
                        {
                            try { doneEvent.Set(); } catch { }
                        }
                        if (Interlocked.Decrement(ref eventRefs) == 0)
                        {
                            try { raceCts.Dispose(); } catch { }
                            try { doneEvent.Dispose(); } catch { }
                        }
                    }
                });
            }

            try
            {
                doneEvent.Wait(clampedBudgetMs);
            }
            catch { }
            try { raceCts.Cancel(); } catch { }

            Socket winnerSocket = null;
            lock (raceLock)
            {
                raceEnded = true;
                if (winnerIdx >= 0)
                {
                    winnerSocket = legSockets[winnerIdx];
                    legSockets[winnerIdx] = null;
                    winningStrategy = legStrategies[winnerIdx];
                    initialReplyBuf = winnerBuf;
                    initialReplyLen = winnerLen;
                    winnerBuf = null;
                }
                for (int i = 0; i < legCount; i++)
                {
                    if (legSockets[i] != null)
                    {
                        SafeCloseOutboundSocket(legSockets[i]);
                        legSockets[i] = null;
                    }
                }
            }

            if (Interlocked.Decrement(ref eventRefs) == 0)
            {
                try { raceCts.Dispose(); } catch { }
                try { doneEvent.Dispose(); } catch { }
            }

            if (winnerSocket != null)
            {
                try { winnerSocket.ReceiveTimeout = 0; } catch { }
            }

            return winnerSocket;
        }

        private static IPAddress[] ResolveAddressesForTarget(string targetHost, int timeoutMs, bool isDomestic)
        {
            if (string.IsNullOrWhiteSpace(targetHost)) return null;

            IPAddress literal;
            string clean = targetHost.Trim();
            if (clean.StartsWith("[") && clean.EndsWith("]") && clean.Length > 2)
                clean = clean.Substring(1, clean.Length - 2);
            if (IPAddress.TryParse(clean, out literal))
                return new IPAddress[] { literal };

            // Always try OS/router DNS first (0 third-party traffic for healthy domains).
            try
            {
                var osTask = Dns.GetHostAddressesAsync(clean);
                if (osTask.Wait(Math.Min(timeoutMs, 1000)) && osTask.Result != null && osTask.Result.Length > 0)
                {
                    if (isDomestic) return osTask.Result;
                    var valid = new List<IPAddress>(osTask.Result.Length);
                    foreach (var ip in osTask.Result)
                    {
                        if (DohResolver.IsValidPublicUnicastIp(ip)) valid.Add(ip);
                    }
                    if (valid.Count > 0) return valid.ToArray();
                }
            }
            catch { }

            return null;
        }

        /// <summary>
        /// Happy Eyeballs Parallel TCP Connector (RFC 8305) using local OS DNS.
        /// - Races up to 4 candidate IPs with 120ms stagger, CancellationToken cancellation, immediate
        ///   closing of slow losing sockets, and leak-safe signal handling.
        /// </summary>
        public static Socket DialDirectWithHappyEyeballs(string targetHost, int targetPort, int timeoutMs, bool isDomestic = false)
        {
            return DialDirectWithHappyEyeballs(targetHost, targetPort, timeoutMs, isDomestic, 0);
        }

        public static Socket DialDirectWithHappyEyeballs(string targetHost, int targetPort, int timeoutMs, bool isDomestic, int ipOffset)
        {
            return DialDirectWithHappyEyeballs(targetHost, targetPort, timeoutMs, isDomestic, ipOffset, CancellationToken.None);
        }

        public static Socket DialDirectWithHappyEyeballs(string targetHost, int targetPort, int timeoutMs, bool isDomestic, int ipOffset, CancellationToken outerCt)
        {
            if (outerCt.IsCancellationRequested) return null;
            var budgetSw = Stopwatch.StartNew();
            IPAddress[] addresses = ResolveAddressesForTarget(targetHost, Math.Min(timeoutMs, 1500), isDomestic);
            if (addresses == null || addresses.Length == 0 || outerCt.IsCancellationRequested) return null;
            int remainingTimeoutMs = Math.Max(1200, timeoutMs - (int)budgetSw.ElapsedMilliseconds);

            // Prioritize healthy IPv4s first for reliable sub-25ms direct carrier routing;
            // deprioritize known blackholed TCP:443 IPv4s (with hostHint so shared Google/CDN entries match!)
            var ordered = new List<IPAddress>(addresses.Length);
            List<IPAddress> blackholedV4 = null;
            for (int i = 0; i < addresses.Length; i++)
            {
                if (addresses[i].AddressFamily == AddressFamily.InterNetwork)
                {
                    if (targetPort == 443 && !isDomestic && !IsPrivateOrLocalIp(addresses[i]))
                    {
                        uint v4 = PolymorphicStealthCodec.Ipv4AddressToUint(addresses[i]);
                        if (v4 != 0 && (IspStrategyCore.IsBlackholedTcp443Ip(v4, targetHost) || DohResolver.IsGgcSiblingKnownDead(v4)))
                        {
                            if (blackholedV4 == null) blackholedV4 = new List<IPAddress>(2);
                            blackholedV4.Add(addresses[i]);
                            continue;
                        }
                    }
                    ordered.Add(addresses[i]);
                }
            }
            if (blackholedV4 != null)
            {
                for (int i = 0; i < blackholedV4.Count; i++) ordered.Add(blackholedV4[i]);
            }
            int ipv4Count = ordered.Count;
            for (int i = 0; i < addresses.Length; i++)
            {
                if (addresses[i].AddressFamily == AddressFamily.InterNetworkV6)
                    ordered.Add(addresses[i]);
            }

            if (ordered.Count == 0) return null;

            bool isTelegramTarget = !isDomestic && IsTelegramDomainOrIp(targetHost);
            if (ipOffset > 0 && !isTelegramTarget)
            {
                int rotateSpan = ipv4Count > 1 ? ipv4Count : (ordered.Count > 1 ? ordered.Count : 0);
                if (rotateSpan > 1)
                {
                    int shift = ipOffset % rotateSpan;
                    if (shift > 0)
                    {
                        var rotated = new List<IPAddress>(ordered.Count);
                        for (int i = 0; i < rotateSpan; i++) rotated.Add(ordered[(i + shift) % rotateSpan]);
                        for (int i = rotateSpan; i < ordered.Count; i++) rotated.Add(ordered[i]);
                        ordered = rotated;
                    }
                }
            }
            if (ordered.Count == 1 && !isTelegramTarget)
            {
                return TryConnectSingleIp(ordered[0], targetPort, remainingTimeoutMs, outerCt, targetHost);
            }

            // Race up to 4 attempts with Happy Eyeballs 120ms stagger;
            // for Telegram endpoints (~33% ISP SYN drop & 1-1.5s drop bursts), span 6 staggered SYNs across 0..1540ms.
            var raceTargets = new List<IPAddress>(6);
            int[] tgDelaysMs = null;
            if (isTelegramTarget)
            {
                raceTargets.Add(ordered[0]);
                raceTargets.Add(ordered[0]);
                raceTargets.Add(ordered.Count > 1 ? ordered[1] : ordered[0]);
                raceTargets.Add(ordered[0]);
                raceTargets.Add(ordered[0]);
                raceTargets.Add(ordered.Count > 2 ? ordered[2] : ordered[0]);
                tgDelaysMs = new int[] { 0, 120, 120, 300, 450, 550 };
            }
            else
            {
                int limit = Math.Min(ordered.Count, 4);
                for (int i = 0; i < limit; i++) raceTargets.Add(ordered[i]);
            }

            int raceCount = raceTargets.Count;
            int attemptTimeoutMs = isTelegramTarget ? Math.Min(remainingTimeoutMs, 1500) : remainingTimeoutMs;
            int totalWaitMs = isTelegramTarget ? Math.Max(remainingTimeoutMs, 2400) : remainingTimeoutMs;
            Socket winner = null;
            object lockObj = new object();
            var winEvent = new ManualResetEventSlim(false);
            var cts = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
            int pending = raceCount;
            int raceRefs = 1;
            Action releaseDialHandles = () =>
            {
                if (Interlocked.Decrement(ref raceRefs) == 0)
                {
                    try { winEvent.Dispose(); } catch { }
                    try { cts.Dispose(); } catch { }
                }
            };

            for (int idx = 0; idx < raceCount; idx++)
            {
                int localIdx = idx;
                IPAddress candidateIp = raceTargets[localIdx];
                if (localIdx > 0)
                {
                    int staggerMs = (tgDelaysMs != null) ? tgDelaysMs[localIdx] : 120;
                    if (winEvent.Wait(staggerMs))
                    {
                        Interlocked.Add(ref pending, -(raceCount - localIdx));
                        break;
                    }
                }

                Interlocked.Increment(ref raceRefs);
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    Socket s = null;
                    bool keep = false;
                    try
                    {
                        if (cts.IsCancellationRequested || winEvent.IsSet) return;
                        s = TryConnectSingleIp(candidateIp, targetPort, attemptTimeoutMs, cts.Token, targetHost);
                        if (s != null)
                        {
                            lock (lockObj)
                            {
                                if (winner == null)
                                {
                                    winner = s;
                                    keep = true;
                                    try { cts.Cancel(); } catch { }
                                    try { winEvent.Set(); } catch { }
                                }
                            }
                        }
                    }
                    catch { }
                    finally
                    {
                        if (!keep && s != null)
                        {
                            SafeCloseOutboundSocket(s);
                        }
                        if (Interlocked.Decrement(ref pending) <= 0)
                        {
                            try { winEvent.Set(); } catch { }
                        }
                        releaseDialHandles();
                    }
                });
            }

            if (!winEvent.IsSet)
            {
                winEvent.Wait(totalWaitMs);
            }
            try { cts.Cancel(); } catch { }
            releaseDialHandles();
            return winner;
        }

        private static bool ConnectSocketPollWithTimeout(Socket sock, EndPoint remoteEp, int timeoutMs, CancellationToken ct)
        {
            if (sock == null || remoteEp == null || ct.IsCancellationRequested) return false;
            bool wasBlocking = sock.Blocking;
            try
            {
                sock.Blocking = false;
                try
                {
                    sock.Connect(remoteEp);
                    sock.Blocking = wasBlocking;
                    return true;
                }
                catch (SocketException se)
                {
                    if (se.SocketErrorCode != SocketError.WouldBlock &&
                        se.SocketErrorCode != SocketError.InProgress &&
                        se.SocketErrorCode != SocketError.AlreadyInProgress)
                    {
                        return false;
                    }
                }

                long deadline = Stopwatch.GetTimestamp() + (long)((Math.Max(50, timeoutMs) / 1000.0) * Stopwatch.Frequency);
                while (true)
                {
                    if (ct.IsCancellationRequested) return false;
                    long remTicks = deadline - Stopwatch.GetTimestamp();
                    if (remTicks <= 0) return false;
                    int sliceUs = (int)Math.Min(25000L, Math.Max(1000L, (remTicks * 1000000L) / Stopwatch.Frequency));
                    if (sock.Poll(sliceUs, SelectMode.SelectWrite))
                    {
                        int sockErr = (int)sock.GetSocketOption(SocketOptionLevel.Socket, SocketOptionName.Error);
                        if (sockErr != 0) return false;
                        sock.Blocking = wasBlocking;
                        return true;
                    }
                    if (sock.Poll(0, SelectMode.SelectError))
                    {
                        return false;
                    }
                }
            }
            catch
            {
                return false;
            }
        }

        private static Socket TryConnectSingleIp(IPAddress ip, int targetPort, int timeoutMs, CancellationToken ct, string hostHint = null)
        {
            Socket sock = null;
            ushort trackedPort = 0;
            try
            {
                if (ct.IsCancellationRequested) return null;
                sock = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                ConfigureHighSpeedSocket(sock);
                // Register exact 3-tuple (localPort, remoteIp, remotePort) in shared bypass registry (ZERO TTL=117 wire marker).
                if (!IPAddress.IsLoopback(ip) && WinDivertEngine.IsAnyInstanceRunning)
                {
                    ushort rPort = (targetPort > 0 && targetPort <= 65535) ? (ushort)targetPort : (ushort)0;
                    PolymorphicStealthCodec.BindAndTrackBypassPort(sock, ip, rPort, out trackedPort);
                }
                PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(sock, ip);
                var sw = Stopwatch.StartNew();
                bool connected = ConnectSocketPollWithTimeout(sock, new IPEndPoint(ip, targetPort), timeoutMs, ct);
                if (!connected || ct.IsCancellationRequested)
                {
                    if (!ct.IsCancellationRequested && ip.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ip))
                    {
                        byte[] b = ip.GetAddressBytes();
                        uint v4 = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                        DohResolver.RecordPopHealthFeedback(v4, -1, true);
                        if (targetPort == 443 && timeoutMs >= 1000 && !IsPrivateOrLocalIp(ip))
                        {
                            IspStrategyCore.RecordBlackholedTcp443Ip(v4, hostHint);
                        }
                    }
                    SafeCloseOutboundSocket(sock, trackedPort);
                    return null;
                }
                sw.Stop();
                if (ip.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ip))
                {
                    byte[] b = ip.GetAddressBytes();
                    uint v4 = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                    DohResolver.RecordPopHealthFeedback(v4, Math.Max(1, (int)sw.ElapsedMilliseconds), false);
                }
                return sock;
            }
            catch (SocketException se)
            {
                if (!ct.IsCancellationRequested && ip.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ip) &&
                    (se.SocketErrorCode == SocketError.ConnectionReset ||
                     se.SocketErrorCode == SocketError.ConnectionRefused ||
                     se.SocketErrorCode == SocketError.TimedOut))
                {
                    byte[] b = ip.GetAddressBytes();
                    uint v4 = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
                    DohResolver.RecordPopHealthFeedback(v4, -1, true);
                    if (targetPort == 443 && se.SocketErrorCode == SocketError.ConnectionReset && !IsPrivateOrLocalIp(ip))
                    {
                        IspStrategyCore.RecordBlackholedTcp443Ip(v4, hostHint);
                    }
                }
                SafeCloseOutboundSocket(sock, trackedPort);
                return null;
            }
            catch
            {
                SafeCloseOutboundSocket(sock, trackedPort);
                return null;
            }
        }

        private static void PrewarmSaeaPool(int count)
        {
            int target = Math.Min(count, MaxPooledSaea);
            while (SaeaPool.Count < target)
            {
                var saea = new SocketAsyncEventArgs();
                byte[] buf = new byte[SaeaPumpBufferSize];
                saea.SetBuffer(buf, 0, SaeaPumpBufferSize);
                saea.Completed += BidirectionalSaeaPipe.OnStaticIoCompleted;
                SaeaPool.Push(saea);
            }
        }

        private static SocketAsyncEventArgs RentPumpSaea()
        {
            SocketAsyncEventArgs saea;
            if (SaeaPool.TryPop(out saea)) return saea;
            saea = new SocketAsyncEventArgs();
            byte[] buf = new byte[SaeaPumpBufferSize];
            saea.SetBuffer(buf, 0, SaeaPumpBufferSize);
            saea.Completed += BidirectionalSaeaPipe.OnStaticIoCompleted;
            return saea;
        }

        private static void ReturnPumpSaea(SocketAsyncEventArgs saea)
        {
            if (saea == null) return;
            saea.UserToken = null;
            if (SaeaPool.Count < MaxPooledSaea)
            {
                try
                {
                    saea.SetBuffer(0, SaeaPumpBufferSize);
                    SaeaPool.Push(saea);
                    return;
                }
                catch { }
            }
            try { saea.SetBuffer(null, 0, 0); } catch { }
            try { saea.Dispose(); } catch { }
        }

        private static SocketAsyncEventArgs RentSendSaea()
        {
            SocketAsyncEventArgs saea;
            if (SendSaeaPool.TryPop(out saea)) return saea;
            saea = new SocketAsyncEventArgs();
            saea.Completed += BidirectionalSaeaPipe.OnStaticIoCompleted;
            return saea;
        }

        private static void ReturnSendSaea(SocketAsyncEventArgs saea)
        {
            if (saea == null) return;
            saea.UserToken = null;
            try { saea.SetBuffer(null, 0, 0); } catch { }
            if (SendSaeaPool.Count < MaxPooledSaea)
            {
                SendSaeaPool.Push(saea);
                return;
            }
            try { saea.Dispose(); } catch { }
        }

        private void StartBidirectionalPipeAsync(Socket clientSocket, Socket remoteSocket)
        {
            StartBidirectionalPipeAsync(
                clientSocket, remoteSocket, null, 0, null, HostDesyncStrategy.SldHeaderMicroSplit, null,
                false, UserspaceDesyncStrategy.Compact4Record);
        }

        private void StartBidirectionalPipeAsync(
            Socket clientSocket, Socket remoteSocket,
            string targetHost, int targetPort,
            string strategyHost, HostDesyncStrategy strategy, byte[] retryFirstHello)
        {
            StartBidirectionalPipeAsync(
                clientSocket, remoteSocket, targetHost, targetPort, strategyHost, strategy, retryFirstHello,
                false, UserspaceDesyncStrategy.Compact4Record);
        }

        private void StartBidirectionalPipeAsync(
            Socket clientSocket, Socket remoteSocket,
            string targetHost, int targetPort,
            string strategyHost, HostDesyncStrategy strategy, byte[] retryFirstHello,
            bool useUserspaceV4, UserspaceDesyncStrategy usStrategy, bool initialReplyValidated = false, bool isDomestic = false)
        {
            var pipe = new BidirectionalSaeaPipe(
                this, clientSocket, remoteSocket, targetHost, targetPort,
                strategyHost, strategy, retryFirstHello, useUserspaceV4, usStrategy, initialReplyValidated, isDomestic);
            pipe.Start();
        }

        /// <summary>
        /// Zero-thread IOCP SocketAsyncEventArgs bidirectional socket pump with pooled 64 KB zero-LOH
        /// buffers, Adaptive Host Strategy tracking + 1-shot transparent DPI failover, and iterative
        /// synchronous fast-path completion (>500 MB/s loopback line-rate, zero ThreadPool threads pinned).
        /// </summary>
        private sealed class BidirectionalSaeaPipe
        {
            public static readonly EventHandler<SocketAsyncEventArgs> OnStaticIoCompleted = (sender, e) =>
            {
                try
                {
                    var dir = e?.UserToken as DirectionState;
                    dir?.ProcessIoCompletion(e);
                }
                catch { }
            };

            private sealed class DirectionState
            {
                private const int StageReceiving = 0;
                private const int StageSending = 1;

                public readonly BidirectionalSaeaPipe Pipe;
                public Socket Src;
                public Socket Dst;
                public readonly SocketAsyncEventArgs Saea;
                public readonly SocketAsyncEventArgs SendSaea;
                public readonly bool IsRemoteToClient;
                public int Started;
                private int _stage;
                private int _sendOffset;
                private int _sendRemaining;
                private int _ioInFlight;
                private int _finished;
                private int _saeasReturned;
                private int _dirBytesForwarded;
                private int _bulkUpsized;

                public DirectionState(BidirectionalSaeaPipe pipe, Socket src, Socket dst, bool isRemoteToClient)
                {
                    Pipe = pipe;
                    Src = src;
                    Dst = dst;
                    IsRemoteToClient = isRemoteToClient;
                    Saea = RentPumpSaea();
                    Saea.UserToken = this;
                    SendSaea = RentSendSaea();
                    SendSaea.UserToken = this;
                }

                public void Start()
                {
                    if (Interlocked.CompareExchange(ref Started, 1, 0) != 0) return;
                    ArmOrPump();
                }

                public void ArmOrPump()
                {
                    if (Volatile.Read(ref _finished) != 0)
                    {
                        TryReturnSaeas();
                        return;
                    }
                    try
                    {
                        Saea.SetBuffer(0, SaeaPumpBufferSize);
                        _stage = StageReceiving;
                        Volatile.Write(ref _ioInFlight, 1);
                        bool pending;
                        using (ExecutionContext.SuppressFlow())
                        {
                            pending = Src.ReceiveAsync(Saea);
                        }
                        if (!pending)
                        {
                            ProcessIoCompletion(Saea);
                        }
                    }
                    catch
                    {
                        Volatile.Write(ref _ioInFlight, 0);
                        if (!IsRemoteToClient || !Pipe.TryRetryOnFirstReplyFailure())
                        {
                            CompleteDirection(true);
                        }
                    }
                }

                public void ProcessIoCompletion(SocketAsyncEventArgs completedSaea)
                {
                    Volatile.Write(ref _ioInFlight, 0);
                    if (Volatile.Read(ref _finished) != 0)
                    {
                        TryReturnSaeas();
                        return;
                    }

                    byte[] buf = Saea.Buffer;
                    int syncTurns = 0;

                    if (_stage == StageSending && ReferenceEquals(completedSaea, SendSaea))
                    {
                        if (SendSaea.SocketError != SocketError.Success || SendSaea.BytesTransferred <= 0)
                        {
                            CompleteDirection(true);
                            return;
                        }
                        _sendOffset += SendSaea.BytesTransferred;
                        _sendRemaining -= SendSaea.BytesTransferred;
                        Pipe.TouchActivity();
                    }

                    while (true)
                    {
                        if (_stage == StageReceiving)
                        {
                            if (Saea.SocketError != SocketError.Success || Saea.BytesTransferred <= 0)
                            {
                                if (IsRemoteToClient && Pipe.TryRetryOnFirstReplyFailure(Saea.SocketError == SocketError.ConnectionReset))
                                    return;
                                if (IsRemoteToClient) Pipe.NotifyFirstReplyFailureIfPending();
                                CompleteDirection(Saea.SocketError != SocketError.Success);
                                return;
                            }

                            int n = Saea.BytesTransferred;
                            _dirBytesForwarded += n;
                            if (_bulkUpsized == 0 && _dirBytesForwarded >= 262144)
                            {
                                _bulkUpsized = 1;
                                UpsizeSocketBuffersForBulk(Src);
                                UpsizeSocketBuffersForBulk(Dst);
                            }
                            if (IsRemoteToClient)
                            {
                                if (!Pipe.ValidateFirstRemoteReply(buf, n))
                                {
                                    if (Pipe.TryRetryOnFirstReplyFailure())
                                        return;
                                    Pipe.NotifyFirstReplyFailureIfPending();
                                    CompleteDirection(true);
                                    return;
                                }
                                Pipe.OnRemoteBytesForwarded(n);
                            }
                            else
                            {
                                Pipe.OnClientBytesForwarded(n);
                            }

                            Pipe.TouchActivity();
                            _sendOffset = 0;
                            _sendRemaining = n;
                            _stage = StageSending;
                        }

                        // StageSending: purely async Dst.SendAsync — NEVER block IOCP worker threads on synchronous Dst.Send!
                        while (_sendRemaining > 0)
                        {
                            if (Volatile.Read(ref _finished) != 0)
                            {
                                TryReturnSaeas();
                                return;
                            }
                            try
                            {
                                SendSaea.SetBuffer(buf, _sendOffset, _sendRemaining);
                                Volatile.Write(ref _ioInFlight, 1);
                                bool pendingSend;
                                using (ExecutionContext.SuppressFlow())
                                {
                                    pendingSend = Dst.SendAsync(SendSaea);
                                }
                                if (pendingSend)
                                {
                                    // Yield IOCP thread cleanly while peer TCP window is full / backpressured
                                    return;
                                }
                                Volatile.Write(ref _ioInFlight, 0);
                            }
                            catch
                            {
                                Volatile.Write(ref _ioInFlight, 0);
                                CompleteDirection(true);
                                return;
                            }

                            if (SendSaea.SocketError != SocketError.Success || SendSaea.BytesTransferred <= 0)
                            {
                                CompleteDirection(true);
                                return;
                            }
                            _sendOffset += SendSaea.BytesTransferred;
                            _sendRemaining -= SendSaea.BytesTransferred;
                            Pipe.TouchActivity();
                        }

                        // Send completed! Transition back to async ReceiveAsync (yield every 16 contiguous turns)
                        if (++syncTurns >= 16)
                        {
                            ThreadPool.UnsafeQueueUserWorkItem(_ => { try { ArmOrPump(); } catch { } }, null);
                            return;
                        }

                        try
                        {
                            Saea.SetBuffer(0, SaeaPumpBufferSize);
                            _stage = StageReceiving;
                            Volatile.Write(ref _ioInFlight, 1);
                            bool pendingRecv;
                            using (ExecutionContext.SuppressFlow())
                            {
                                pendingRecv = Src.ReceiveAsync(Saea);
                            }
                            if (pendingRecv)
                            {
                                return;
                            }
                            Volatile.Write(ref _ioInFlight, 0);
                        }
                        catch
                        {
                            Volatile.Write(ref _ioInFlight, 0);
                            if (!IsRemoteToClient || !Pipe.TryRetryOnFirstReplyFailure())
                            {
                                CompleteDirection(true);
                            }
                            return;
                        }
                    }
                }

                public void CompleteDirection(bool error)
                {
                    if (Interlocked.Exchange(ref _finished, 1) != 0) return;
                    TryReturnSaeas();
                    Pipe.OnDirectionDone(Dst, error);
                }

                private void TryReturnSaeas()
                {
                    if (Volatile.Read(ref _ioInFlight) == 0 &&
                        Interlocked.CompareExchange(ref _saeasReturned, 1, 0) == 0)
                    {
                        ReturnSendSaea(SendSaea);
                        ReturnPumpSaea(Saea);
                    }
                }
            }

            private readonly BypassProxyEngine _owner;
            private readonly int _id;
            private readonly Socket _clientSocket;
            private Socket _remoteSocket;
            private readonly DirectionState _c2r;
            private readonly DirectionState _r2c;
            private readonly string _targetHost;
            private readonly int _targetPort;
            private readonly string _strategyHost;
            private HostDesyncStrategy _strategy;
            private readonly bool _useUserspaceV4;
            private UserspaceDesyncStrategy _usStrategy;
            private byte[] _retryFirstHello;
            private readonly bool _isDomestic;
            private int _lastFirstReplyWasRst;
            private readonly int _maxRetries;
            private int _retryCount;
            private int _firstReplyValidated;
            private readonly object _retryLock = new object();
            private readonly object _timerLock = new object();

            private Timer _firstReplyWatchdog;
            private int _watchdogArmed;
            private long _watchdogDeadlineTicks;
            private Timer _drainTimer;
            private long _remoteBytesForwarded;
            private long _clientAppBytesForwarded;
            private long _lastRemoteDataTicks;
            private long _pipeEstablishedUtcTicks;
            private volatile string _remoteIpStr;
            private int _postTlsOutcomeReported;
            private int _midStreamThrottleReported;
            private int _aborted;
            private int _halfClosed;
            private int _directionsDone;
            private int _lastActivityTick = Environment.TickCount;
            private long _lastActivityUtcTicks = DateTime.UtcNow.Ticks;

            public BidirectionalSaeaPipe(
                BypassProxyEngine owner, Socket clientSocket, Socket remoteSocket,
                string targetHost, int targetPort, string strategyHost,
                HostDesyncStrategy strategy, byte[] retryFirstHello,
                bool useUserspaceV4, UserspaceDesyncStrategy usStrategy, bool initialReplyValidated = false, bool isDomestic = false)
            {
                _owner = owner;
                _clientSocket = clientSocket;
                _remoteSocket = remoteSocket;
                _remoteIpStr = TryGetRemoteIpString(remoteSocket);
                _targetHost = targetHost;
                _targetPort = targetPort;
                _strategyHost = strategyHost;
                _strategy = strategy;
                _useUserspaceV4 = useUserspaceV4;
                _usStrategy = usStrategy;
                _retryFirstHello = retryFirstHello;
                _isDomestic = isDomestic;
                _maxRetries = (_retryFirstHello != null) ? (_useUserspaceV4 ? 3 : 1) : 0;
                _firstReplyValidated = initialReplyValidated ? 1 : 0;
                if (initialReplyValidated) _pipeEstablishedUtcTicks = DateTime.UtcNow.Ticks;
                _id = Interlocked.Increment(ref owner._nextPipeId);
                owner._activeCloseCallbacks[_id] = AbortBoth;
                owner._activePipes[_id] = this;
                owner.EnsureReaperTimerArmed();
                _c2r = new DirectionState(this, clientSocket, remoteSocket, false);
                _r2c = new DirectionState(this, remoteSocket, clientSocket, true);
            }

            public bool IsIdleExpired(long cutoffUtcTicks)
            {
                return Volatile.Read(ref _aborted) == 0 &&
                       Volatile.Read(ref _directionsDone) < 2 &&
                       Interlocked.Read(ref _lastActivityUtcTicks) < cutoffUtcTicks;
            }

            public bool IsHalfDeadIdle(long deadCheckCutoffUtcTicks)
            {
                if (Volatile.Read(ref _aborted) != 0 || Volatile.Read(ref _directionsDone) >= 2)
                    return false;
                if (Interlocked.Read(ref _lastActivityUtcTicks) > deadCheckCutoffUtcTicks)
                    return false;
                try
                {
                    if (_clientSocket == null || !_clientSocket.Connected || _clientSocket.Poll(0, SelectMode.SelectError))
                        return true;
                    Socket rs;
                    lock (_retryLock) { rs = _remoteSocket; }
                    if (rs == null || !rs.Connected || rs.Poll(0, SelectMode.SelectError))
                        return true;
                }
                catch
                {
                    return true;
                }
                return false;
            }

            private int GetFirstReplyWatchdogMs()
            {
                int r = Volatile.Read(ref _retryCount);
                if (IsLoopbackTargetHost(_targetHost)) return 700;
                if (IsGoogleVideoHost(_strategyHost)) return r == 0 ? 950 : (r == 1 ? 1200 : 1400);
                return r == 0 ? 1200 : (r == 1 ? 1500 : 1800);
            }

            public void Start()
            {
                if (_retryFirstHello != null && Volatile.Read(ref _firstReplyValidated) == 0)
                {
                    ArmFirstReplyWatchdog(GetFirstReplyWatchdogMs());
                }
                _r2c.Start();
                if (_retryFirstHello == null || Volatile.Read(ref _firstReplyValidated) != 0)
                {
                    _c2r.Start();
                }
            }

            private void ArmFirstReplyWatchdog(int timeoutMs)
            {
                lock (_retryLock)
                {
                    if (Volatile.Read(ref _firstReplyValidated) != 0 || Volatile.Read(ref _aborted) != 0)
                        return;
                    _watchdogDeadlineTicks = DateTime.UtcNow.AddMilliseconds(timeoutMs).Ticks;
                    _watchdogArmed = 1;
                    if (_firstReplyWatchdog == null)
                    {
                        _firstReplyWatchdog = new Timer(OnFirstReplyWatchdog, null, timeoutMs, Timeout.Infinite);
                    }
                    else
                    {
                        try { _firstReplyWatchdog.Change(timeoutMs, Timeout.Infinite); } catch { }
                    }
                }
            }

            private void DisarmFirstReplyWatchdog(bool dispose)
            {
                lock (_retryLock)
                {
                    _watchdogArmed = 0;
                    if (_firstReplyWatchdog != null)
                    {
                        try { _firstReplyWatchdog.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
                        if (dispose)
                        {
                            try { _firstReplyWatchdog.Dispose(); } catch { }
                            _firstReplyWatchdog = null;
                        }
                    }
                }
            }

            private void OnFirstReplyWatchdog(object state)
            {
                try
                {
                    Socket sockToCancel = null;
                    lock (_retryLock)
                    {
                        if (_watchdogArmed == 0 || Volatile.Read(ref _firstReplyValidated) != 0 || Volatile.Read(ref _aborted) != 0)
                            return;
                        if (DateTime.UtcNow.Ticks + (TimeSpan.TicksPerMillisecond * 25) < _watchdogDeadlineTicks)
                            return;
                        _watchdogArmed = 0;
                        sockToCancel = _remoteSocket;
                    }
                    if (sockToCancel != null)
                    {
                        // Closing remote socket cancels pending _r2c.ReceiveAsync so IOCP enters TryRetryOnFirstReplyFailure safely
                        SafeCloseOutboundSocket(sockToCancel);
                    }
                }
                catch { }
            }

            internal static KernelTlsStrategy MapUserspaceToKernelStrategy(UserspaceDesyncStrategy us)
            {
                switch (us)
                {
                    case UserspaceDesyncStrategy.Hdr2Sni2Bulk: return KernelTlsStrategy.ExactSeqTspuTtlSplit;
                    case UserspaceDesyncStrategy.OobSniSplit: return KernelTlsStrategy.ExactSeqBadSumDisorder;
                    case UserspaceDesyncStrategy.Micro4FullFlush: return KernelTlsStrategy.FakeLessMicroInOrder;
                    case UserspaceDesyncStrategy.SldRecord3Tcp1BFlush: return KernelTlsStrategy.ExactSeqBadAckSplit;
                    case UserspaceDesyncStrategy.Micro6SldFlush: return KernelTlsStrategy.SeqOverlapAndMultiFooling;
                    case UserspaceDesyncStrategy.Compact4Tcp16:
                    case UserspaceDesyncStrategy.Compact4Record:
                    default:
                        return KernelTlsStrategy.FakeLessCompactDisorder;
                }
            }

            public void OnClientBytesForwarded(int bytes)
            {
                if (bytes > 0 && Volatile.Read(ref _firstReplyValidated) == 1)
                {
                    Interlocked.Add(ref _clientAppBytesForwarded, bytes);
                }
            }

            public void OnRemoteBytesForwarded(int bytes)
            {
                if (bytes <= 0 || Volatile.Read(ref _firstReplyValidated) != 1 || !_useUserspaceV4 || string.IsNullOrEmpty(_strategyHost))
                    return;

                long total = Interlocked.Add(ref _remoteBytesForwarded, bytes);
                Interlocked.Exchange(ref _lastRemoteDataTicks, DateTime.UtcNow.Ticks);
                if (total >= IspStrategyCore.SustainedTransferMinBytes)
                {
                    ReportPostTlsOutcomeOnce(true);
                }
            }

            private void ReportPostTlsOutcomeOnce(bool cleanTransfer)
            {
                if (!_useUserspaceV4 || string.IsNullOrEmpty(_strategyHost) || IsLoopbackTargetHost(_targetHost)) return;
                if (Volatile.Read(ref _firstReplyValidated) != 1) return;
                if (Interlocked.CompareExchange(ref _postTlsOutcomeReported, 1, 0) != 0) return;

                long totalRx = Interlocked.Read(ref _remoteBytesForwarded);
                long estTicks = Interlocked.Read(ref _pipeEstablishedUtcTicks);
                int elapsedMs = estTicks > 0
                    ? (int)Math.Max(0, Math.Min(int.MaxValue, (DateTime.UtcNow.Ticks - estTicks) / TimeSpan.TicksPerMillisecond))
                    : 0;
                IspStrategyCore.RecordPostTlsOutcome(
                    _strategyHost, _remoteIpStr, (int)MapUserspaceToKernelStrategy(_usStrategy), cleanTransfer, totalRx, elapsedMs);
            }

            private void ReportMidStreamThrottleOnce()
            {
                if (!_useUserspaceV4 || string.IsNullOrEmpty(_strategyHost)) return;
                if (Volatile.Read(ref _firstReplyValidated) != 1) return;
                long total = Interlocked.Read(ref _remoteBytesForwarded);
                if (total < 10240 || total > 73728) return;
                if (Interlocked.CompareExchange(ref _midStreamThrottleReported, 1, 0) != 0) return;
                if (!_owner.RecordMidStreamThrottleStrikeAndCheckConfirmed(_strategyHost)) return;

                _owner.DemoteUserspaceStrategyOnMidStreamThrottle(_strategyHost, _usStrategy);
                if (!IsLoopbackTargetHost(_targetHost))
                {
                    IspStrategyCore.RecordMidStreamThrottle(_strategyHost, _remoteIpStr, MapUserspaceToKernelStrategy(_usStrategy));
                }
            }

            private bool ValidateFirstRemoteReply(byte[] buf, int len)
            {
                if (Volatile.Read(ref _firstReplyValidated) != 0) return true;
                bool fatal = TlsDpiSplitter.LooksLikeFatalTlsAlert(buf, len) || TlsDpiSplitter.LooksLikeIspBlockRedirect(buf, len);
                if (fatal)
                {
                    return false;
                }
                if (Interlocked.CompareExchange(ref _firstReplyValidated, 1, 0) == 0)
                {
                    Interlocked.Exchange(ref _pipeEstablishedUtcTicks, DateTime.UtcNow.Ticks);
                    DisarmFirstReplyWatchdog(true);
                    _retryFirstHello = null;
                    if (!string.IsNullOrEmpty(_strategyHost))
                    {
                        if (_useUserspaceV4)
                        {
                            _owner.RecordUserspaceStrategySuccess(_strategyHost, _usStrategy);
                            if (!IsLoopbackTargetHost(_targetHost))
                            {
                                IspStrategyCore.RecordProvisionalSuccess(_strategyHost, _remoteIpStr, MapUserspaceToKernelStrategy(_usStrategy));
                            }
                        }
                        else
                        {
                            _owner.RecordHostStrategySuccess(_strategyHost, _strategy);
                        }
                    }
                    _c2r.Start();
                }
                return true;
            }

            private static UserspaceDesyncStrategy NextSafeRetryUserspaceStrategy(string host, UserspaceDesyncStrategy cur, int attempt)
            {
                if (PacketDesyncCodec.IsOobHostileOrCloudFrontHost(host))
                {
                    // Strictly 0-OOB, 0-fake ladder for SoundCloud / CloudFront (NEVER OobSniSplit!)
                    UserspaceDesyncStrategy[] cfLadder = new UserspaceDesyncStrategy[]
                    {
                        UserspaceDesyncStrategy.Compact4Tcp16,
                        UserspaceDesyncStrategy.SldRecord3Tcp1BFlush,
                        UserspaceDesyncStrategy.Micro4FullFlush,
                        UserspaceDesyncStrategy.Compact4Record,
                        UserspaceDesyncStrategy.Hdr2Sni2Bulk
                    };
                    int ci = Array.IndexOf(cfLadder, cur);
                    if (ci >= 0) return cfLadder[(ci + 1) % cfLadder.Length];
                    return cfLadder[Math.Max(0, attempt - 1) % cfLadder.Length];
                }
                // Attempt 0 uses pre-header OOB; attempt 1 retries OobSniSplit with post-header OOB before stepping strategies
                if (cur == UserspaceDesyncStrategy.OobSniSplit && attempt == 1)
                    return UserspaceDesyncStrategy.OobSniSplit;
                if (IsGoogleVideoHost(host) || PacketDesyncCodec.IsYoutubeOrGoogleVideoHost(host))
                {
                    UserspaceDesyncStrategy[] ggcLadder = GgcUserspaceStrategyRotation;
                    int gi = Array.IndexOf(ggcLadder, cur);
                    return ggcLadder[(gi >= 0 ? gi + 1 : attempt) % ggcLadder.Length];
                }
                UserspaceDesyncStrategy[] safeLadder = new UserspaceDesyncStrategy[]
                {
                    UserspaceDesyncStrategy.Compact4Tcp16,
                    UserspaceDesyncStrategy.OobSniSplit,
                    UserspaceDesyncStrategy.Compact4Record,
                    UserspaceDesyncStrategy.Hdr2Sni2Bulk,
                    UserspaceDesyncStrategy.Micro4FullFlush,
                    UserspaceDesyncStrategy.SldRecord3Tcp1BFlush,
                    UserspaceDesyncStrategy.Micro6SldFlush
                };
                int idx = Array.IndexOf(safeLadder, cur);
                return safeLadder[(idx >= 0 ? idx + 1 : attempt) % safeLadder.Length];
            }

            private void NotifyFirstReplyFailureIfPending()
            {
                DisarmFirstReplyWatchdog(true);
                if (Interlocked.CompareExchange(ref _firstReplyValidated, -1, 0) == 0 && !string.IsNullOrEmpty(_strategyHost))
                {
                    if (_useUserspaceV4)
                    {
                        _owner.RecordUserspaceStrategyFailure(_strategyHost, _usStrategy);
                    }
                    else
                    {
                        _owner.RecordHostStrategyFailure(_strategyHost, _strategy);
                    }
                }
            }

            private bool TryRetryOnFirstReplyFailure(bool wasRst = false)
            {
                if (Volatile.Read(ref _firstReplyValidated) != 0 || Volatile.Read(ref _aborted) != 0) return false;
                byte[] hello = _retryFirstHello;
                if (hello == null || string.IsNullOrEmpty(_targetHost)) return false;
                if (wasRst) Volatile.Write(ref _lastFirstReplyWasRst, 1);

                while (true)
                {
                    int attempt = Interlocked.Increment(ref _retryCount);
                    if (attempt > _maxRetries || Volatile.Read(ref _aborted) != 0 || Volatile.Read(ref _firstReplyValidated) != 0)
                        return false;

                    if (attempt >= _maxRetries)
                    {
                        _retryFirstHello = null;
                    }

                    DisarmFirstReplyWatchdog(false);

                    Socket oldRemote;
                    lock (_retryLock)
                    {
                        oldRemote = _remoteSocket;
                        _remoteSocket = null;
                    }
                    bool prevWasRst = Interlocked.Exchange(ref _lastFirstReplyWasRst, 0) != 0;
                    uint deadIp4 = 0u;
                    // Separate active TCP RST from slow handshake timeouts: penalize POP health on failure,
                    // quarantine degraded GGC siblings on >=2 fails, and blackhole TCP:443 on RST (>=2) or repeated timeout (>=2).
                    if (_targetPort == 443 && oldRemote != null && !IsLoopbackTargetHost(_targetHost))
                    {
                        deadIp4 = TryGetRemoteIpv4HostOrder(oldRemote);
                        if (deadIp4 != 0u)
                        {
                            DohResolver.RecordPopHealthFeedback(deadIp4, -1, true);
                            if (prevWasRst || attempt >= 2)
                            {
                                IspStrategyCore.RecordBlackholedTcp443Ip(deadIp4, _strategyHost);
                            }
                            if (attempt >= 2 && DohResolver.IsClusterPinnedGgcHost(_strategyHost))
                            {
                                DohResolver.MarkGgcSiblingDead(deadIp4, 90);
                            }
                        }
                    }
                    SafeCloseOutboundSocket(oldRemote);

                    HostDesyncStrategy nextLegacy = _strategy;
                    UserspaceDesyncStrategy prevUs = _usStrategy;
                    UserspaceDesyncStrategy nextUs = _usStrategy;
                    if (_useUserspaceV4)
                    {
                        nextUs = NextSafeRetryUserspaceStrategy(_strategyHost, _usStrategy, attempt);
                        _usStrategy = nextUs;
                    }
                    else
                    {
                        nextLegacy = !string.IsNullOrEmpty(_strategyHost)
                            ? _owner.RecordHostStrategyFailure(_strategyHost, _strategy)
                            : HostDesyncStrategy.MultiRecordSni3;
                        _strategy = nextLegacy;
                    }

                    Socket newRemote = null;
                    try
                    {
                        int ipShift = (attempt <= 1) ? 0 : (attempt - 1);
                        if (attempt >= 2 && DohResolver.IsClusterPinnedGgcHost(_strategyHost))
                        {
                            newRemote = TryDialHealthyGgcSiblingSocket(_strategyHost, _targetPort, deadIp4, 1200, CancellationToken.None);
                        }
                        if (newRemote == null)
                        {
                            newRemote = _owner.EstablishOutboundSocket(_targetHost, _targetPort, _isDomestic, ipShift, 1500, CancellationToken.None);
                        }
                        if (newRemote == null)
                        {
                            continue;
                        }
                        ConfigureHighSpeedSocket(newRemote);
                        if (_useUserspaceV4)
                        {
                            bool isOobHostileOrCf =
                                PacketDesyncCodec.IsOobHostileOrCloudFrontHost(_strategyHost) ||
                                PacketDesyncCodec.IsOobHostileOrCloudFrontHost(_targetHost);
                            if (isOobHostileOrCf && nextUs == UserspaceDesyncStrategy.SldRecord3Tcp1BFlush)
                            {
                                SendRfcSafeGameClientHelloSplit(newRemote, hello, hello.Length, true);
                            }
                            else if (nextUs == UserspaceDesyncStrategy.SldRecord3Tcp1BFlush &&
                                IsTelegramHttpsHost(_targetHost, _strategyHost))
                            {
                                SendSingleRecordTcpSplit(newRemote, hello, hello.Length, 1);
                            }
                            else
                            {
                                bool forcePreOob = !isOobHostileOrCf && (nextUs == UserspaceDesyncStrategy.OobSniSplit && prevUs != UserspaceDesyncStrategy.OobSniSplit);
                                int sendAttempt = (nextUs == UserspaceDesyncStrategy.OobSniSplit && prevUs == UserspaceDesyncStrategy.OobSniSplit) ? 1 : attempt;
                                SendUserspaceStrategyPacket(
                                    newRemote, hello, hello.Length, nextUs, _strategyHost, sendAttempt, forcePreOob);
                            }
                        }
                        else
                        {
                            TlsDpiSplitter.SendFirstPacketDesynced(
                                newRemote, null, hello, hello.Length, _owner._profile, 0, _strategyHost, nextLegacy);
                        }

                        lock (_retryLock)
                        {
                            if (Volatile.Read(ref _aborted) != 0 || Volatile.Read(ref _firstReplyValidated) != 0)
                            {
                                SafeCloseOutboundSocket(newRemote);
                                return false;
                            }
                            _remoteSocket = newRemote;
                            _remoteIpStr = TryGetRemoteIpString(newRemote);
                            _c2r.Dst = newRemote;
                            _r2c.Src = newRemote;
                        }

                        ArmFirstReplyWatchdog(GetFirstReplyWatchdogMs());
                        _r2c.ArmOrPump();
                        return true;
                    }
                    catch
                    {
                        SafeCloseOutboundSocket(newRemote);
                    }
                }
            }

            public void TouchActivity()
            {
                Interlocked.Exchange(ref _lastActivityUtcTicks, DateTime.UtcNow.Ticks);
                if (Volatile.Read(ref _halfClosed) != 0)
                {
                    Volatile.Write(ref _lastActivityTick, Environment.TickCount);
                }
            }

            public void AbortBoth()
            {
                if (Interlocked.Exchange(ref _aborted, 1) == 0)
                {
                    DisarmFirstReplyWatchdog(true);
                    lock (_timerLock)
                    {
                        if (_drainTimer != null)
                        {
                            try { _drainTimer.Dispose(); } catch { }
                            _drainTimer = null;
                        }
                    }
                    Action ignoredCb;
                    BidirectionalSaeaPipe ignoredPipe;
                    _owner._activeCloseCallbacks.TryRemove(_id, out ignoredCb);
                    _owner._activePipes.TryRemove(_id, out ignoredPipe);
                    Socket rs;
                    lock (_retryLock)
                    {
                        rs = _remoteSocket;
                        _remoteSocket = null;
                    }
                    try { _clientSocket.Shutdown(SocketShutdown.Both); } catch { }
                    try { rs?.Shutdown(SocketShutdown.Both); } catch { }
                    SafeCloseOutboundSocket(rs);
                    try { _clientSocket.Close(); } catch { }
                    if (Interlocked.CompareExchange(ref _c2r.Started, 1, 0) == 0)
                    {
                        _c2r.CompleteDirection(true);
                    }
                    if (Interlocked.CompareExchange(ref _r2c.Started, 1, 0) == 0)
                    {
                        _r2c.CompleteDirection(true);
                    }
                }
            }

            private void ArmHalfCloseDrainTimer()
            {
                lock (_timerLock)
                {
                    if (Volatile.Read(ref _directionsDone) >= 2 || _drainTimer != null) return;
                    _drainTimer = new Timer(_ =>
                    {
                        try
                        {
                            int idleMs = unchecked(Environment.TickCount - Volatile.Read(ref _lastActivityTick));
                            if (idleMs >= HalfCloseDrainTimeoutMs)
                            {
                                AbortBoth();
                            }
                            else
                            {
                                int rem = Math.Max(250, HalfCloseDrainTimeoutMs - idleMs);
                                lock (_timerLock)
                                {
                                    if (Volatile.Read(ref _directionsDone) < 2 && _drainTimer != null)
                                    {
                                        try { _drainTimer.Change(rem, Timeout.Infinite); } catch { }
                                    }
                                }
                            }
                        }
                        catch { }
                    }, null, HalfCloseDrainTimeoutMs, Timeout.Infinite);
                }
            }

            private void OnDirectionDone(Socket dstSocket, bool error)
            {
                if (error)
                {
                    if (Volatile.Read(ref _aborted) == 0 && Volatile.Read(ref _halfClosed) == 0)
                    {
                        if (ReferenceEquals(dstSocket, _clientSocket))
                        {
                            ReportMidStreamThrottleOnce();
                            ReportPostTlsOutcomeOnce(false);
                        }
                        else if (ReferenceEquals(dstSocket, _c2r.Dst) && IsGoogleVideoHost(_strategyHost))
                        {
                            long total = Interlocked.Read(ref _remoteBytesForwarded);
                            long lastTicks = Interlocked.Read(ref _lastRemoteDataTicks);
                            if (total >= 14336 && total <= 22528 &&
                                Interlocked.Read(ref _clientAppBytesForwarded) > 0 &&
                                lastTicks > 0 &&
                                (DateTime.UtcNow.Ticks - lastTicks) >= TimeSpan.FromMilliseconds(4500).Ticks)
                            {
                                ReportMidStreamThrottleOnce();
                                ReportPostTlsOutcomeOnce(false);
                            }
                        }
                    }
                    AbortBoth();
                }
                else
                {
                    Volatile.Write(ref _lastActivityTick, Environment.TickCount);
                    Volatile.Write(ref _halfClosed, 1);
                    try { dstSocket.Shutdown(SocketShutdown.Send); } catch { }
                    ArmHalfCloseDrainTimer();
                }

                if (Interlocked.Increment(ref _directionsDone) >= 2)
                {
                    if (!error && Volatile.Read(ref _aborted) == 0)
                    {
                        ReportPostTlsOutcomeOnce(true);
                    }
                    DisarmFirstReplyWatchdog(true);
                    Action ignored;
                    BidirectionalSaeaPipe ignoredPipe;
                    _owner._activeCloseCallbacks.TryRemove(_id, out ignored);
                    _owner._activePipes.TryRemove(_id, out ignoredPipe);
                    lock (_timerLock)
                    {
                        if (_drainTimer != null)
                        {
                            try { _drainTimer.Dispose(); } catch { }
                            _drainTimer = null;
                        }
                    }
                    Socket rs;
                    lock (_retryLock)
                    {
                        rs = _remoteSocket;
                        _remoteSocket = null;
                    }
                    SafeCloseOutboundSocket(rs);
                    try { _clientSocket.Close(); } catch { }
                }
            }
        }

        private static readonly IPEndPoint[] DiscordVoiceEuProbeEndpoints = new IPEndPoint[]
        {
            new IPEndPoint(IPAddress.Parse("104.29.149.20"), 19300),
            new IPEndPoint(IPAddress.Parse("35.217.56.238"), 50016),
            new IPEndPoint(IPAddress.Parse("104.29.146.15"), 19299),
            new IPEndPoint(IPAddress.Parse("104.29.136.194"), 19301)
        };
        private static int _discordVoiceProbeSsrcSeed = Environment.TickCount ^ 0x4E503701;

        /// <summary>
        /// Probes real EU Discord Voice UDP endpoints using the wire-proven L0 UDP decoy burst
        /// (GetEscalatedUdpDecoyTtls(TtlLowRtp) + BuildEscalatedUdpDecoyPayload(TtlLowRtp)) followed by a
        /// 74-byte Discord IP Discovery request (00 01 00 46). Returns measured round-trip ms (~70ms) or -1 on failure.
        /// </summary>
        public static int ProbeDiscordVoiceUdpRttMs(int timeoutMs = 1500)
        {
            string ignoredPop;
            return ProbeDiscordVoiceUdpResult(timeoutMs, out ignoredPop);
        }

        private static int ProbeDiscordVoiceUdpResult(int timeoutMs, out string matchedEndpoint)
        {
            matchedEndpoint = null;
            int totalBudgetMs = (timeoutMs > 0) ? Math.Max(250, timeoutMs) : 1500;
            var totalSw = Stopwatch.StartNew();

            for (int i = 0; i < DiscordVoiceEuProbeEndpoints.Length; i++)
            {
                int remTotal = totalBudgetMs - (int)totalSw.ElapsedMilliseconds;
                if (remTotal < 120) break;

                int remainingPops = DiscordVoiceEuProbeEndpoints.Length - i;
                int perPopTimeoutMs = (i == 0)
                    ? Math.Min(remTotal, Math.Max(450, totalBudgetMs / 2))
                    : Math.Min(remTotal, Math.Max(300, remTotal / remainingPops));

                IPEndPoint ep = DiscordVoiceEuProbeEndpoints[i];
                int rttMs = ProbeSingleDiscordVoicePopUdpRttMs(ep, perPopTimeoutMs);
                if (rttMs > 0)
                {
                    matchedEndpoint = ep.Address + ":" + ep.Port;
                    return rttMs;
                }
            }
            return -1;
        }

        private static int ProbeSingleDiscordVoicePopUdpRttMs(IPEndPoint dstEp, int timeoutMs)
        {
            if (dstEp == null || timeoutMs <= 0) return -1;
            Socket sock = null;
            try
            {
                sock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                try { sock.IOControl((IOControlCode)unchecked((int)0x9800000C), new byte[] { 0, 0, 0, 0 }, null); } catch { }
                PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(sock, dstEp.Address);
                sock.Bind(new IPEndPoint(IPAddress.Any, 0));

                // Emit wire-proven L0 UDP decoy burst prior to 74B IP Discovery so TSPU UDP filters never blackhole the probe
                byte[] decoyTtls = IspStrategyCore.GetEscalatedUdpDecoyTtls(UdpDesyncEscalationLevel.TtlLowRtp);
                short lastAppliedTtl = -1;
                try
                {
                    int decoyCount = decoyTtls != null ? decoyTtls.Length : 0;
                    for (int t = 0; t < decoyCount; t++)
                    {
                        byte ttl = decoyTtls[t] > 0 ? decoyTtls[t] : (byte)128;
                        if (lastAppliedTtl != ttl)
                        {
                            sock.Ttl = ttl;
                            lastAppliedTtl = ttl;
                        }
                        byte[] decoyPayload = PolymorphicStealthCodec.BuildEscalatedUdpDecoyPayload(UdpDesyncEscalationLevel.TtlLowRtp);
                        if (decoyPayload != null && decoyPayload.Length > 0)
                        {
                            sock.SendTo(decoyPayload, 0, decoyPayload.Length, SocketFlags.None, dstEp);
                        }
                    }
                }
                catch { }
                finally
                {
                    if (lastAppliedTtl != 128)
                    {
                        try { sock.Ttl = 128; } catch { }
                    }
                }

                uint ssrc = unchecked((uint)Interlocked.Add(ref _discordVoiceProbeSsrcSeed, 0x01010103));
                if (ssrc == 0u || ssrc == 0x2112A442u) ssrc = 0x4E503701u;
                byte[] req = new byte[74];
                req[0] = 0x00;
                req[1] = 0x01; // IP Discovery Request
                req[2] = 0x00;
                req[3] = 0x46; // Length = 70 bytes
                req[4] = (byte)((ssrc >> 24) & 0xFF);
                req[5] = (byte)((ssrc >> 16) & 0xFF);
                req[6] = (byte)((ssrc >> 8) & 0xFF);
                req[7] = (byte)(ssrc & 0xFF);

                var sw = Stopwatch.StartNew();
                sock.SendTo(req, 0, req.Length, SocketFlags.None, dstEp);

                byte[] rxBuf = new byte[256];
                while (true)
                {
                    int remMs = timeoutMs - (int)sw.ElapsedMilliseconds;
                    if (remMs <= 0) break;
                    int pollUs = Math.Min(remMs, 250) * 1000;
                    if (!sock.Poll(pollUs, SelectMode.SelectRead))
                        continue;

                    EndPoint fromEp = new IPEndPoint(IPAddress.Any, 0);
                    int n = sock.ReceiveFrom(rxBuf, 0, rxBuf.Length, SocketFlags.None, ref fromEp);
                    IPEndPoint fromIp = fromEp as IPEndPoint;
                    if (n >= 74 &&
                        fromIp != null &&
                        fromIp.Address.Equals(dstEp.Address) &&
                        rxBuf[0] == 0x00 && rxBuf[1] == 0x02 &&
                        rxBuf[2] == 0x00 && rxBuf[3] == 0x46 &&
                        rxBuf[4] == req[4] && rxBuf[5] == req[5] &&
                        rxBuf[6] == req[6] && rxBuf[7] == req[7])
                    {
                        sw.Stop();
                        return Math.Max(1, (int)sw.ElapsedMilliseconds);
                    }
                }
            }
            catch { }
            finally
            {
                if (sock != null)
                {
                    try { sock.Close(); } catch { }
                }
            }
            return -1;
        }

        private static int RemainingProbeBudgetMs(long deadlineTicks)
        {
            long rem = deadlineTicks - Stopwatch.GetTimestamp();
            if (rem <= 0L) return 0;
            return (int)((rem * 1000.0) / Stopwatch.Frequency);
        }

        /// <summary>
        /// Tests real HTTPS connectivity (with REAL SNIs — no spoofed test SNI shortcuts!) across
        /// Discord, Discord Gateway, real EU Discord Voice UDP (74B IP Discovery), YouTube, SoundCloud, Instagram, X, and Telegram.
        /// When directOsPath=true (WinDivert Kernel mode active), connects directly over Windows sockets
        /// to prove system-wide OS/app bypass; otherwise probes through local 127.0.0.1:10808/10809 proxy.
        /// </summary>
        public List<ServiceProbeResult> ProbeAllServices(int timeoutMs = 4500, bool directOsPath = false)
        {
            int effectiveTimeoutMs = Math.Max(1000, timeoutMs);
            long deadlineTicks = Stopwatch.GetTimestamp() + (long)((effectiveTimeoutMs / 1000.0) * Stopwatch.Frequency);

            var targets = new[]
            {
                new { Name = "Discord", Host = "discord.com", Path = "/api/v10/gateway", UseSocks = false },
                new { Name = "Discord GW", Host = "gateway.discord.gg", Path = "/", UseSocks = false },
                new { Name = "Discord Voice", Host = "104.29.149.20:19300", Path = "", UseSocks = false },
                new { Name = "YouTube", Host = "www.youtube.com", Path = "/generate_204", UseSocks = false },
                new { Name = "SoundCloud", Host = "soundcloud.com", Path = "/", UseSocks = false },
                new { Name = "Instagram", Host = "instagram.com", Path = "/", UseSocks = false },
                new { Name = "X", Host = "x.com", Path = "/", UseSocks = false },
                new { Name = "Telegram", Host = "api.telegram.org", Path = "/", UseSocks = true }
            };

            var results = new ServiceProbeResult[targets.Length];
            var latch = new ManualResetEventSlim(false);
            int remainingProbes = targets.Length;
            int latchRefs = targets.Length + 1;

            for (int i = 0; i < targets.Length; i++)
            {
                int idx = i;
                var t = targets[i];
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    try
                    {
                        ServiceProbeResult res;
                        int remMs = RemainingProbeBudgetMs(deadlineTicks);
                        if (remMs <= 150)
                        {
                            res = new ServiceProbeResult
                            {
                                ServiceName = t.Name,
                                Host = t.Host,
                                Success = false,
                                LatencyMs = -1,
                                Detail = "Таймаут (" + effectiveTimeoutMs + " мс)"
                            };
                        }
                        else if (string.Equals(t.Name, "Discord Voice", StringComparison.OrdinalIgnoreCase))
                        {
                            string matchedPop;
                            int voiceUdpRtt = ProbeDiscordVoiceUdpResult(Math.Min(remMs, 1500), out matchedPop);
                            bool voiceOk = voiceUdpRtt > 0;
                            res = new ServiceProbeResult
                            {
                                ServiceName = t.Name,
                                Host = !string.IsNullOrEmpty(matchedPop) ? matchedPop : t.Host,
                                Success = voiceOk,
                                LatencyMs = voiceOk ? voiceUdpRtt : -1,
                                TcpRttMs = voiceOk ? voiceUdpRtt : -1,
                                ColdTotalMs = voiceOk ? voiceUdpRtt : 0,
                                Detail = voiceOk
                                    ? (voiceUdpRtt + " мс · EU UDP 74B IP-Discovery OK")
                                    : "Нет UDP-ответа (74B IP-Discovery)"
                            };
                        }
                        else if (string.Equals(t.Name, "Telegram", StringComparison.OrdinalIgnoreCase))
                        {
                            // Measure real 1-RTT MTProto req_pq_multi -> resPQ over the live PrewarmedWsPool
                            // TLS 1.3 WSS path (exact transport Telegram Desktop uses; falls back to api.telegram.org warm HTTPS).
                            int wssBudget = Math.Min(remMs, Math.Max(1200, (effectiveTimeoutMs * 55) / 100));
                            res = TelegramWssFront.ProbeLiveMtprotoOverHotWss(2, wssBudget);
                            if (res == null || !res.Success)
                            {
                                int fbRem = RemainingProbeBudgetMs(deadlineTicks);
                                if (fbRem > 350)
                                {
                                    res = directOsPath
                                        ? ProbeSingleServiceDirectOsWithRetry(t.Name, t.Host, 443, t.Path, fbRem)
                                        : ProbeSingleServiceThroughLocalProxy(t.Name, t.Host, 443, t.UseSocks, t.Host, t.Host, fbRem, t.Path);
                                }
                                else if (res == null)
                                {
                                    res = new ServiceProbeResult
                                    {
                                        ServiceName = t.Name,
                                        Host = t.Host,
                                        Success = false,
                                        LatencyMs = -1,
                                        Detail = "Таймаут (" + effectiveTimeoutMs + " мс)"
                                    };
                                }
                            }
                        }
                        else
                        {
                            res = directOsPath
                                ? ProbeSingleServiceDirectOsWithRetry(t.Name, t.Host, 443, t.Path, remMs)
                                : ProbeSingleServiceThroughLocalProxy(t.Name, t.Host, 443, t.UseSocks, t.Host, t.Host, remMs, t.Path);
                        }
                        if (!res.Success && !directOsPath && t.UseSocks)
                        {
                            int retryRem = RemainingProbeBudgetMs(deadlineTicks);
                            if (retryRem > 650)
                            {
                                Thread.Sleep(150);
                                retryRem = RemainingProbeBudgetMs(deadlineTicks);
                                if (retryRem > 450)
                                {
                                    res = ProbeSingleServiceThroughLocalProxy(t.Name, t.Host, 443, t.UseSocks, t.Host, t.Host, retryRem, t.Path);
                                }
                            }
                        }
                        results[idx] = res;
                    }
                    catch (Exception ex)
                    {
                        results[idx] = new ServiceProbeResult
                        {
                            ServiceName = t.Name,
                            Host = t.Host,
                            Success = false,
                            LatencyMs = -1,
                            Detail = ex.Message
                        };
                    }
                    finally
                    {
                        if (Interlocked.Decrement(ref remainingProbes) == 0)
                        {
                            try { latch.Set(); } catch { }
                        }
                        if (Interlocked.Decrement(ref latchRefs) == 0)
                        {
                            try { latch.Dispose(); } catch { }
                        }
                    }
                });
            }

            int waitBudgetMs = Math.Max(300, RemainingProbeBudgetMs(deadlineTicks) + 400);
            latch.Wait(waitBudgetMs);
            if (Interlocked.Decrement(ref latchRefs) == 0)
            {
                try { latch.Dispose(); } catch { }
            }

            for (int i = 0; i < targets.Length; i++)
            {
                if (results[i] == null)
                {
                    results[i] = new ServiceProbeResult
                    {
                        ServiceName = targets[i].Name,
                        Host = targets[i].Host,
                        Success = false,
                        LatencyMs = -1,
                        Detail = "Таймаут (" + effectiveTimeoutMs + " мс)"
                    };
                }
            }

            return new List<ServiceProbeResult>(results);
        }

        /// <summary>
        /// Dedicated YouTube Shorts &amp; GGC end-to-end health probe (youtubei.googleapis.com, i.ytimg.com, redirector.googlevideo.com).
        /// </summary>
        public List<ServiceProbeResult> ProbeYouTubeShorts(int timeoutMs = 4500, bool directOsPath = false)
        {
            int effectiveTimeoutMs = Math.Max(1000, timeoutMs);
            long deadlineTicks = Stopwatch.GetTimestamp() + (long)((effectiveTimeoutMs / 1000.0) * Stopwatch.Frequency);

            var targets = new[]
            {
                new { Name = "Shorts API", Host = "youtubei.googleapis.com", Path = "/generate_204" },
                new { Name = "Shorts Thumbs", Host = "i.ytimg.com", Path = "/generate_204" },
                new { Name = "Shorts Video", Host = "redirector.googlevideo.com", Path = "/generate_204" }
            };
            var results = new ServiceProbeResult[targets.Length];
            var latch = new ManualResetEventSlim(false);
            int rem = targets.Length;
            int refs = targets.Length + 1;
            for (int i = 0; i < targets.Length; i++)
            {
                int idx = i;
                var t = targets[i];
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    try
                    {
                        int remMs = RemainingProbeBudgetMs(deadlineTicks);
                        if (remMs <= 150)
                        {
                            results[idx] = new ServiceProbeResult { ServiceName = t.Name, Host = t.Host, Success = false, LatencyMs = -1, Detail = "Таймаут (" + effectiveTimeoutMs + " мс)" };
                        }
                        else if (directOsPath)
                        {
                            results[idx] = ProbeSingleServiceDirectOsWithRetry(t.Name, t.Host, 443, t.Path, remMs);
                        }
                        else
                        {
                            int firstAttemptMs = Math.Min(remMs, Math.Max(1400, (effectiveTimeoutMs * 60) / 100));
                            ServiceProbeResult res = ProbeSingleServiceThroughLocalProxy(t.Name, t.Host, 443, false, t.Host, t.Host, firstAttemptMs, t.Path);
                            if (!res.Success)
                            {
                                int retryRem = RemainingProbeBudgetMs(deadlineTicks);
                                if (retryRem > 550)
                                {
                                    Thread.Sleep(120);
                                    retryRem = RemainingProbeBudgetMs(deadlineTicks);
                                    if (retryRem > 400)
                                    {
                                        res = ProbeSingleServiceThroughLocalProxy(t.Name, t.Host, 443, false, t.Host, t.Host, retryRem, t.Path);
                                    }
                                }
                            }
                            results[idx] = res;
                        }
                    }
                    catch (Exception ex)
                    {
                        results[idx] = new ServiceProbeResult { ServiceName = t.Name, Host = t.Host, Success = false, LatencyMs = -1, Detail = ex.Message };
                    }
                    finally
                    {
                        if (Interlocked.Decrement(ref rem) == 0) { try { latch.Set(); } catch { } }
                        if (Interlocked.Decrement(ref refs) == 0) { try { latch.Dispose(); } catch { } }
                    }
                });
            }
            int shortsWaitMs = Math.Max(300, RemainingProbeBudgetMs(deadlineTicks) + 400);
            latch.Wait(shortsWaitMs);
            if (Interlocked.Decrement(ref refs) == 0) { try { latch.Dispose(); } catch { } }
            for (int i = 0; i < targets.Length; i++)
            {
                if (results[i] == null)
                    results[i] = new ServiceProbeResult { ServiceName = targets[i].Name, Host = targets[i].Host, Success = false, LatencyMs = -1, Detail = "Таймаут (" + effectiveTimeoutMs + " мс)" };
            }
            return new List<ServiceProbeResult>(results);
        }

        internal static ServiceProbeResult RunDirectOsProbeWithRetries(
            Func<int, ServiceProbeResult> attemptProbe, int maxRetries = 2, int retryDelayMs = 120)
        {
            ServiceProbeResult last = null;
            int totalAttempts = 1 + Math.Max(0, maxRetries);
            for (int attempt = 0; attempt < totalAttempts; attempt++)
            {
                if (attempt > 0 && retryDelayMs > 0)
                {
                    Thread.Sleep(retryDelayMs);
                }
                last = attemptProbe(attempt);
                if (last != null && last.Success)
                    return last;
            }
            return last;
        }

        public static ServiceProbeResult ProbeSingleServiceDirectOsWithRetry(
            string serviceName, string host, int port, string path = "/", int timeoutMs = 4500, int maxRetries = 2)
        {
            // When Attempt #1 fails on a TSPU-blackholed 4-tuple (triggering a 1-shot strategy rotation),
            // perform fast retries on fresh sockets strictly within the caller's total timeoutMs budget.
            int effectiveTimeoutMs = Math.Max(800, timeoutMs);
            long deadlineTicks = Stopwatch.GetTimestamp() + (long)((effectiveTimeoutMs / 1000.0) * Stopwatch.Frequency);
            int perAttemptCapMs = Math.Max(1000, Math.Min(effectiveTimeoutMs, 2200));
            ServiceProbeResult last = null;
            int totalAttempts = 1 + Math.Max(0, maxRetries);
            for (int attempt = 0; attempt < totalAttempts; attempt++)
            {
                int remMs = RemainingProbeBudgetMs(deadlineTicks);
                if (attempt > 0)
                {
                    if (remMs < 450) break;
                    Thread.Sleep(100);
                    remMs = RemainingProbeBudgetMs(deadlineTicks);
                    if (remMs < 350) break;
                }
                int attemptBudget = Math.Min(remMs, perAttemptCapMs);
                last = ProbeSingleServiceDirectOs(serviceName, host, port, path, attemptBudget, attempt);
                if (last != null && last.Success)
                    return last;
            }
            return last ?? new ServiceProbeResult
            {
                ServiceName = serviceName,
                Host = host,
                Success = false,
                LatencyMs = -1,
                Detail = "Таймаут (" + effectiveTimeoutMs + " мс)"
            };
        }

        public static ServiceProbeResult ProbeSingleServiceDirectOs(string serviceName, string host, int port, string path = "/", int timeoutMs = 4500)
        {
            return ProbeSingleServiceDirectOs(serviceName, host, port, path, timeoutMs, 0);
        }

        internal static string GetProbePathForServiceTest(string serviceName)
        {
            if (string.Equals(serviceName, "YouTube", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(serviceName, "Shorts API", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(serviceName, "Shorts Thumbs", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(serviceName, "Shorts Video", StringComparison.OrdinalIgnoreCase))
                return "/generate_204";
            if (string.Equals(serviceName, "Discord", StringComparison.OrdinalIgnoreCase))
                return "/api/v10/gateway";
            return "/";
        }

        private static ServiceProbeResult ProbeSingleServiceDirectOs(string serviceName, string host, int port, string path, int timeoutMs, int attemptIndex)
        {
            int effectiveTimeoutMs = Math.Max(400, timeoutMs);
            long deadlineTicks = Stopwatch.GetTimestamp() + (long)((effectiveTimeoutMs / 1000.0) * Stopwatch.Frequency);
            var sw = new Stopwatch();
            IPAddress targetIp = null;
            int tcpRttMs = -1;
            try
            {
                IPAddress[] ips = null;
                if (RemainingProbeBudgetMs(deadlineTicks) > 200)
                {
                    try { ips = Dns.GetHostAddresses(host); } catch { }
                }
                if (ips == null || ips.Length == 0)
                    throw new IOException("DNS не вернул IP-адрес");

                int remConnect = RemainingProbeBudgetMs(deadlineTicks);
                if (remConnect <= 80)
                    throw new TimeoutException("Таймаут (" + effectiveTimeoutMs + " мс)");

                var validV4s = new List<IPAddress>(ips.Length);
                foreach (var ip in ips)
                {
                    if (ip.AddressFamily == AddressFamily.InterNetwork && DohResolver.IsValidPublicUnicastIp(ip))
                    {
                        validV4s.Add(ip);
                    }
                }
                targetIp = validV4s.Count > 0
                    ? validV4s[attemptIndex % validV4s.Count]
                    : ips[attemptIndex % ips.Length];

                using (var sock = new Socket(targetIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp))
                {
                    sock.NoDelay = true;
                    sock.ReceiveTimeout = remConnect;
                    sock.SendTimeout = remConnect;
                    PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(sock, targetIp);

                    // Start honest end-to-end TCP+TLS+HTTP timer right at SYN (excludes cold DNS, never fakes/subtracts wire RTT)
                    sw.Start();
                    if (!ConnectSocketPollWithTimeout(sock, new IPEndPoint(targetIp, port), remConnect, CancellationToken.None))
                    {
                        try { sock.Close(); } catch { }
                        if (targetIp.AddressFamily == AddressFamily.InterNetwork)
                        {
                            byte[] fb = targetIp.GetAddressBytes();
                            uint fv4 = ((uint)fb[0] << 24) | ((uint)fb[1] << 16) | ((uint)fb[2] << 8) | fb[3];
                            DohResolver.RecordPopHealthFeedback(fv4, -1, true);
                        }
                        throw new TimeoutException("TCP таймаут (" + targetIp + ")");
                    }
                    tcpRttMs = Math.Max(1, (int)sw.ElapsedMilliseconds);
                    if (targetIp.AddressFamily == AddressFamily.InterNetwork)
                    {
                        byte[] hb = targetIp.GetAddressBytes();
                        uint hv4 = ((uint)hb[0] << 24) | ((uint)hb[1] << 16) | ((uint)hb[2] << 8) | hb[3];
                        DohResolver.RecordPopHealthFeedback(hv4, tcpRttMs, false);
                    }

                    int remTls = RemainingProbeBudgetMs(deadlineTicks);
                    if (remTls <= 80)
                        throw new TimeoutException("TLS таймаут (" + targetIp + ")");
                    sock.ReceiveTimeout = remTls;
                    sock.SendTimeout = remTls;

                    using (var ns = new NetworkStream(sock, false))
                    using (var ssl = new SslStream(ns, false))
                    {
                        ssl.AuthenticateAsClient(host, null, DohResolver.SafeClientSslProtocols, false);
                        int remHttp = RemainingProbeBudgetMs(deadlineTicks);
                        if (remHttp <= 60)
                            throw new TimeoutException("HTTP таймаут (" + targetIp + ")");
                        sock.ReceiveTimeout = remHttp;
                        sock.SendTimeout = remHttp;

                        string ua = PolymorphicStealthCodec.PickBrowserUserAgent();
                        string req1 = "HEAD " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + ua + "\r\nConnection: keep-alive\r\n\r\n";
                        byte[] req1Bytes = Encoding.ASCII.GetBytes(req1);
                        ssl.Write(req1Bytes, 0, req1Bytes.Length);
                        ssl.Flush();

                        bool serverClosed;
                        string statusLine = ReadHttpResponseHeaders(ssl, out serverClosed);
                        sw.Stop();

                        bool ok = !string.IsNullOrEmpty(statusLine) && statusLine.StartsWith("HTTP/1.", StringComparison.OrdinalIgnoreCase);
                        int coldTotalMs = Math.Max(tcpRttMs, (int)sw.ElapsedMilliseconds);
                        int measured1RttMs = coldTotalMs;
                        bool warmMeasured = false;

                        // Measure genuine steady-state 1-RTT HTTPS round-trip on the SAME live TLS 1.3 keep-alive socket
                        // only when sufficient budget remains so probes never stall past timeoutMs.
                        int remWarm = RemainingProbeBudgetMs(deadlineTicks);
                        if (ok && !serverClosed && remWarm >= 350)
                        {
                            try
                            {
                                sock.ReceiveTimeout = Math.Min(remWarm, 900);
                                sock.SendTimeout = Math.Min(remWarm, 900);
                                string req2 = "HEAD " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + ua + "\r\nConnection: close\r\n\r\n";
                                byte[] req2Bytes = Encoding.ASCII.GetBytes(req2);
                                var warmSw = Stopwatch.StartNew();
                                ssl.Write(req2Bytes, 0, req2Bytes.Length);
                                ssl.Flush();
                                bool ignoredClose;
                                string status2 = ReadHttpResponseHeaders(ssl, out ignoredClose);
                                warmSw.Stop();
                                if (!string.IsNullOrEmpty(status2) && status2.StartsWith("HTTP/1.", StringComparison.OrdinalIgnoreCase))
                                {
                                    measured1RttMs = Math.Max(1, (int)warmSw.ElapsedMilliseconds);
                                    warmMeasured = true;
                                }
                            }
                            catch { }
                        }

                        string tlsLabel = ((int)ssl.SslProtocol == 12288) ? "TLS 1.3" : "TLS 1.2";
                        return new ServiceProbeResult
                        {
                            ServiceName = serviceName,
                            Host = host,
                            Success = ok,
                            LatencyMs = measured1RttMs,
                            TcpRttMs = tcpRttMs,
                            ColdTotalMs = coldTotalMs,
                            Detail = ok
                                ? (warmMeasured
                                    ? (measured1RttMs + " мс (1-RTT · TCP " + tcpRttMs + " мс · холодный " + coldTotalMs + " мс) · " + tlsLabel + " OK")
                                    : (coldTotalMs + " мс (TCP " + tcpRttMs + " мс) · " + tlsLabel + " OK"))
                                : "Нет HTTP-ответа"
                        };
                    }
                }
            }
            catch (Exception ex)
            {
                sw.Stop();
                string msg = ex.InnerException != null ? (ex.Message + " / " + ex.InnerException.Message) : ex.Message;
                return new ServiceProbeResult
                {
                    ServiceName = serviceName,
                    Host = host,
                    Success = false,
                    LatencyMs = -1,
                    TcpRttMs = tcpRttMs,
                    Detail = "Ошибка (" + ex.GetType().Name + ": " + msg + ")"
                };
            }
        }

        private static bool VerifyProxyProbeCertificate(
            System.Security.Cryptography.X509Certificates.X509Certificate cert,
            SslPolicyErrors errors,
            string expectedHost)
        {
            if (cert == null) return false;
            if (errors == SslPolicyErrors.None) return true;
            if ((errors & ~SslPolicyErrors.RemoteCertificateNameMismatch) != SslPolicyErrors.None)
                return false;

            string exp = (expectedHost ?? "").Trim().TrimEnd('.').ToLowerInvariant();
            if (exp.Length == 0) return false;

            bool ownsCert2 = !(cert is System.Security.Cryptography.X509Certificates.X509Certificate2);
            System.Security.Cryptography.X509Certificates.X509Certificate2 cert2 = null;
            try
            {
                cert2 = cert as System.Security.Cryptography.X509Certificates.X509Certificate2
                    ?? new System.Security.Cryptography.X509Certificates.X509Certificate2(cert);
                bool hasSan = false;
                foreach (var ext in cert2.Extensions)
                {
                    if (ext.Oid != null && ext.Oid.Value == "2.5.29.17")
                    {
                        hasSan = true;
                        byte[] der = ext.RawData;
                        if (der != null && der.Length >= 2)
                        {
                            int pos = 0;
                            if (der[pos++] != 0x30) continue;
                            int seqLen;
                            if (!TryReadDerLen(der, ref pos, out seqLen)) continue;
                            int end = Math.Min(der.Length, pos + seqLen);
                            while (pos < end)
                            {
                                byte tag = der[pos++];
                                int itemLen;
                                if (!TryReadDerLen(der, ref pos, out itemLen)) break;
                                if (itemLen < 0 || pos + itemLen > end) break;
                                if (tag == 0x82 && itemLen > 0)
                                {
                                    string san = Encoding.ASCII.GetString(der, pos, itemLen);
                                    if (MatchesCertDnsHost(san, exp)) return true;
                                }
                                pos += itemLen;
                            }
                        }
                    }
                }
                if (!hasSan)
                {
                    string cn = cert2.GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.DnsName, false) ?? "";
                    if (MatchesCertDnsHost(cn, exp)) return true;
                }
            }
            catch { }
            finally
            {
                if (ownsCert2 && cert2 != null)
                {
                    try { cert2.Dispose(); } catch { }
                }
            }
            return false;
        }

        private static bool MatchesCertDnsHost(string pattern, string expectedHost)
        {
            if (string.IsNullOrWhiteSpace(pattern) || string.IsNullOrWhiteSpace(expectedHost))
                return false;
            string p = pattern.Trim().TrimEnd('.').ToLowerInvariant();
            if (p.StartsWith("*.", StringComparison.Ordinal))
            {
                string suffix = p.Substring(2);
                if (suffix.Length == 0 || suffix.IndexOf('.') < 0) return false;
                if (!expectedHost.EndsWith("." + suffix, StringComparison.Ordinal)) return false;
                int prefixLen = expectedHost.Length - suffix.Length - 1;
                return prefixLen > 0 && expectedHost.IndexOf('.') == prefixLen;
            }
            return string.Equals(p, expectedHost, StringComparison.Ordinal);
        }

        private static bool TryReadDerLen(byte[] buf, ref int pos, out int len)
        {
            len = 0;
            if (pos >= buf.Length) return false;
            byte b = buf[pos++];
            if ((b & 0x80) == 0) { len = b; return true; }
            int count = b & 0x7F;
            if (count <= 0 || count > 4 || pos + count > buf.Length) return false;
            int val = 0;
            for (int i = 0; i < count; i++) val = (val << 8) | buf[pos++];
            len = val;
            return true;
        }

        public ServiceProbeResult ProbeSingleServiceThroughLocalProxy(string serviceName, string host, int port, bool viaSocks5,
            string tlsSni = null, string verifySan = null, int timeoutMs = 4500, string path = "/")
        {
            int effectiveTimeoutMs = Math.Max(400, timeoutMs);
            long deadlineTicks = Stopwatch.GetTimestamp() + (long)((effectiveTimeoutMs / 1000.0) * Stopwatch.Frequency);
            var sw = Stopwatch.StartNew();
            string sniToUse = string.IsNullOrEmpty(tlsSni) ? host : tlsSni;
            string sanToVerify = string.IsNullOrEmpty(verifySan) ? host : verifySan;
            try
            {
                int localPort = viaSocks5 ? SocksPort : HttpPort;
                using (var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                using (var deadlineCts = new CancellationTokenSource(effectiveTimeoutMs))
                using (deadlineCts.Token.Register(() => { try { sock.Close(); } catch { } }))
                {
                    sock.NoDelay = true;
                    sock.ReceiveTimeout = effectiveTimeoutMs;
                    sock.SendTimeout = effectiveTimeoutMs;
                    sock.Connect(IPAddress.Loopback, localPort);

                    using (var ns = new NetworkStream(sock, false))
                    {
                        int remConnect = RemainingProbeBudgetMs(deadlineTicks);
                        if (remConnect <= 80) throw new TimeoutException("Таймаут (" + effectiveTimeoutMs + " мс)");
                        sock.ReceiveTimeout = remConnect;
                        sock.SendTimeout = remConnect;

                        if (viaSocks5)
                        {
                            if (!L3RelayManager.PerformSegmentedSocks5Connect(sock, ns, host, port, "", "", 0))
                                throw new IOException("Local SOCKS5 handshake failed");
                        }
                        else
                        {
                            if (!L3RelayManager.PerformSegmentedHttpConnect(sock, ns, host, port, "", "", 0))
                                throw new IOException("Local HTTP CONNECT handshake failed");
                        }

                        int remTls = RemainingProbeBudgetMs(deadlineTicks);
                        if (remTls <= 80) throw new TimeoutException("Таймаут (" + effectiveTimeoutMs + " мс)");
                        sock.ReceiveTimeout = remTls;
                        sock.SendTimeout = remTls;

                        using (var ssl = new SslStream(ns, false, (sender, cert, chain, errors) =>
                            VerifyProxyProbeCertificate(cert, errors, sanToVerify)))
                        {
                            ssl.AuthenticateAsClient(sniToUse, null, DohResolver.SafeClientSslProtocols, false);
                            int remHttp = RemainingProbeBudgetMs(deadlineTicks);
                            if (remHttp <= 60) throw new TimeoutException("Таймаут (" + effectiveTimeoutMs + " мс)");
                            sock.ReceiveTimeout = remHttp;
                            sock.SendTimeout = remHttp;

                            string ua = PolymorphicStealthCodec.PickBrowserUserAgent();
                            string req1 = "HEAD " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + ua + "\r\nConnection: keep-alive\r\n\r\n";
                            byte[] req1Bytes = Encoding.ASCII.GetBytes(req1);
                            ssl.Write(req1Bytes, 0, req1Bytes.Length);
                            ssl.Flush();

                            bool serverClosed;
                            string statusLine = ReadHttpResponseHeaders(ssl, out serverClosed);
                            sw.Stop();

                            bool ok = !string.IsNullOrEmpty(statusLine) && statusLine.StartsWith("HTTP/1.", StringComparison.OrdinalIgnoreCase);
                            int coldTotalMs = Math.Max(1, (int)sw.ElapsedMilliseconds);
                            int measured1RttMs = coldTotalMs;
                            bool warmMeasured = false;

                            int remWarm = RemainingProbeBudgetMs(deadlineTicks);
                            if (ok && !serverClosed && remWarm >= 350)
                            {
                                try
                                {
                                    sock.ReceiveTimeout = Math.Min(remWarm, 900);
                                    sock.SendTimeout = Math.Min(remWarm, 900);
                                    string req2 = "HEAD " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + ua + "\r\nConnection: close\r\n\r\n";
                                    byte[] req2Bytes = Encoding.ASCII.GetBytes(req2);
                                    var warmSw = Stopwatch.StartNew();
                                    ssl.Write(req2Bytes, 0, req2Bytes.Length);
                                    ssl.Flush();
                                    bool ignoredClose;
                                    string status2 = ReadHttpResponseHeaders(ssl, out ignoredClose);
                                    warmSw.Stop();
                                    if (!string.IsNullOrEmpty(status2) && status2.StartsWith("HTTP/1.", StringComparison.OrdinalIgnoreCase))
                                    {
                                        measured1RttMs = Math.Max(1, (int)warmSw.ElapsedMilliseconds);
                                        warmMeasured = true;
                                    }
                                }
                                catch { }
                            }

                            return new ServiceProbeResult
                            {
                                ServiceName = serviceName,
                                Host = host,
                                Success = ok,
                                LatencyMs = measured1RttMs,
                                ColdTotalMs = coldTotalMs,
                                Detail = ok
                                    ? (warmMeasured
                                        ? (measured1RttMs + " мс (1-RTT · холодный " + coldTotalMs + " мс) · OK")
                                        : (coldTotalMs + " мс · OK"))
                                    : "Нет ответа"
                            };
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                sw.Stop();
                string msg = ex.InnerException != null ? (ex.Message + " / " + ex.InnerException.Message) : ex.Message;
                return new ServiceProbeResult
                {
                    ServiceName = serviceName,
                    Host = host,
                    Success = false,
                    LatencyMs = -1,
                    Detail = "Ошибка (" + ex.GetType().Name + ": " + msg + ")"
                };
            }
        }

        private static void ParseHostPort(string input, int defaultPort, out string host, out int port)
        {
            host = "";
            port = defaultPort;
            if (string.IsNullOrWhiteSpace(input)) return;
            string s = input.Trim();

            if (s.StartsWith("["))
            {
                int closeBracket = s.IndexOf(']');
                if (closeBracket > 1)
                {
                    host = s.Substring(1, closeBracket - 1);
                    if (closeBracket + 2 < s.Length && s[closeBracket + 1] == ':')
                    {
                        int.TryParse(s.Substring(closeBracket + 2), out port);
                    }
                    return;
                }
            }

            int colon = s.LastIndexOf(':');
            if (colon > 0 && colon == s.IndexOf(':'))
            {
                host = s.Substring(0, colon);
                if (!int.TryParse(s.Substring(colon + 1), out port))
                    port = defaultPort;
            }
            else
            {
                host = s;
            }
        }

        internal static string ReadHttpResponseHeaders(Stream s, out bool connectionClose)
        {
            connectionClose = false;
            byte[] buf = new byte[4096];
            int total = 0;
            int headerEnd = -1;
            while (total < buf.Length)
            {
                int r = s.Read(buf, total, buf.Length - total);
                if (r <= 0) break;
                int scanStart = Math.Max(0, total - 3);
                total += r;
                for (int i = scanStart; i + 3 < total; i++)
                {
                    if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n')
                    {
                        headerEnd = i;
                        break;
                    }
                }
                if (headerEnd >= 0) break;
            }
            if (total <= 0) return null;

            int len = headerEnd >= 0 ? headerEnd : total;
            if (headerEnd < 0) connectionClose = true;
            string headers = Encoding.ASCII.GetString(buf, 0, len);
            int firstNl = headers.IndexOf('\n');
            string firstLine = firstNl >= 0 ? headers.Substring(0, firstNl).TrimEnd('\r') : headers.TrimEnd('\r');
            if (headers.IndexOf("Connection: close", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                connectionClose = true;
            }
            return firstLine;
        }

        private static byte[] ReadExact(Stream s, int len)
        {
            byte[] buf = new byte[len];
            int off = 0;
            while (off < len)
            {
                int r = s.Read(buf, off, len - off);
                if (r <= 0) throw new EndOfStreamException();
                off += r;
            }
            return buf;
        }

        public void Dispose()
        {
            Stop();
            UnsubscribeNetworkEvents();
        }
    }
}
