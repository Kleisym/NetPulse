using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

namespace NetPulse.Bypass
{
    /// <summary>
    /// Pure C# 5 (.NET Framework 4.x) zero-driver Cloudflare WARP MASQUE HTTP/2 (cf-connect-ip) client.
    /// Surgically routes ONLY TSPU-blackholed foreign TCP:443 flows (e.g., Stockholm/Nordic GGCs after direct
    /// bypass race fails), NEVER local GGCs (95.181.16.x), domestic sites, games, anti-cheat, or Telegram DCs.
    /// Uses Windows Schannel (secur32.dll) with explicit ALPN "h2" (SECBUFFER_APPLICATION_PROTOCOLS=18),
    /// TLS 1.2/1.3 mTLS via CNG ECDSA-P256 + RFC 5280 self-signed CN=warp cert + peer SPKI pin,
    /// physical-NIC IP_UNICAST_IF socket binding + ClientHello DPI splitting, RFC 9000 varint capsules,
    /// and a 1 MB ring-buffered RFC 7323 (WS=7) userspace TCP mux.
    /// </summary>
    public struct WarpHealthSnapshot
    {
        public int ActiveCarrierCount;
        public long ActiveFlows;
        public long BytesTransferred;
        public bool IsConnected;
        public bool IsLastInitFailed;
        public int ConsecutiveFailures;
        public long LastFailCooldownRemainingMs;
        public string LastFailureReason;
        public string ActiveEdgeIp;
        public string StatusSummary;
    }

    public sealed class WarpMasqueH2Client : IDisposable
    {
        private const string EdgeSni = "consumer-masque.cloudflareclient.com";
        private const string CfApiHost = "api.cloudflareclient.com";
        private const string PersistedKspKeyName = "NetPulseWarpMasqueP256_v1";

        internal enum ClientHelloDesyncMode
        {
            PreHeaderOob = 0,
            MidSniOob = 1,
            HelloRecordSplit = 2,
            NoSni = 3,
            Compact4Tcp16 = 4
        }

        // Live-verified V2.2 fallback order: PreHeaderOob -> Compact4Tcp16 (0-OOB targeted 16B SNI split) -> NoSni (~124-270ms) -> MidSniOob
        internal static readonly ClientHelloDesyncMode[] EdgeHandshakeFallbackOrder = new ClientHelloDesyncMode[]
        {
            ClientHelloDesyncMode.PreHeaderOob,
            ClientHelloDesyncMode.Compact4Tcp16,
            ClientHelloDesyncMode.NoSni,
            ClientHelloDesyncMode.MidSniOob
        };

        // Primary consumer-masque H2 (cf-connect-ip) edges first (all 4 verified SPKI-pinned + HTTP/2 200 OK),
        // followed by legacy fallback edges.
        private static readonly string[] MasqueH2EdgeIps = new string[]
        {
            "162.159.198.2",
            "162.159.198.3",
            "162.159.198.4",
            "162.159.198.5",
            "162.159.198.1",
            "162.159.193.10",
            "162.159.197.4"
        };
        private const int PrimaryMasqueEdgeCount = 4;

        // Verified working anycast IPs for api.cloudflareclient.com (0.33s TLS 1.3 + HTTP/1.1 with pre_oob and mid_sni_oob).
        // Always prioritized ahead of 162.159.x.x DoH results, which TSPU RSTs (10054).
        private static readonly string[] CfApiFallbackIps = new string[]
        {
            "104.16.24.84",
            "104.16.192.82",
            "172.66.3.170"
        };

        public static readonly int[] EnrollmentBackoffScheduleMs = new int[]
        {
            CarrierFailCooldownMs,
            15000,
            30000,
            60000,
            120000
        };
        public const int MaxEnrollmentBackoffMs = 120000;
        private const int CfApiPerDialTimeoutMs = 1800;
        private const int CfApiPerAttemptBudgetMs = 2200;
        internal const int EdgePerAttemptTimeoutMs = 4800;
        internal const int EdgePerModeAttemptCapMs = 1200;
        private const int EdgeDialTimeoutMs = 1800;
        private const int FailureLogRepeatIntervalMs = 120000;
        private const long LastGoodCfApiTtlMs = 120000L;

        private static string _lastGoodCfApiIp;
        private static int _lastGoodCfApiMode;
        private static long _lastGoodCfApiMs;

        // P-256 SubjectPublicKeyInfo fixed 27-byte DER header followed by raw 64-byte (X || Y)
        private static readonly byte[] P256SpkiPrefix = new byte[]
        {
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
            0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04
        };

        private static readonly byte[] H2Preface = Encoding.ASCII.GetBytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

        // RFC 9000 Section 16 max 62-bit varint
        private const ulong QuicVarIntMax = 4611686018427387903UL; // (1UL << 62) - 1

        // Striped multi-carrier pool & LOH ring pool parameters (v2.2.2: responsive 4-carrier striping + 4 MB EU BDP buffers, drained to 0 when idle)
        public const int MaxParallelCarriers = 4;
        internal const int CarrierScaleFlowThreshold = 2;
        internal const int CarrierScaleHighLoadMinFlows = 1;
        internal const int CarrierScaleTxQueueBytesThreshold = 32768; // 32 KB TX queue backlog before scaling
        internal const long CarrierScaleRxRateBytesThreshold = 524288L; // 512 KB/s (~4 Mbps) before scaling
        internal const int MaxPooledRxRings = 16;          // Up to 16 MB active ring pool; drained to 0 whenever WARP is idle!
        private const int FlowIdleTimeoutMs = 600000;      // 10 min idle flow reaper (preserves quiet DC1/3/5 MTProto/WS/SSE)
        private const int FlowHalfClosedTimeoutMs = 20000; // 20s half-closed flow reaper
        private const int CarrierWriteStallTimeoutMs = 8000; // 8s TX write-stall watchdog

        // Flow / carrier tuning for 150-250+ Mbps striped multi-carrier throughput
        private const int FlowRxRingCapacity = 1048576; // 1 MB circular RX ring (pooled)
        private const int FlowWindowScaleShift = 7;     // 128x -> advertises up to 1 MB window
        private const int FlowAdvertiseMss = 1240;      // Exact WARP 1280B IPv4 MTU: 1280 - 40B IP/TCP = 1240 (1228 w/ TS)
        private const int FlowMaxTxSegPayload = 1228;   // 20B IP + 32B TCP(TS) + 1228B = 1280B safe outbound MTU
        private const int FlowMaxTxInFlight = 262144;   // 256 KB per-flow TX in-flight window
        private const int FlowMaxOooSegments = 512;
        private const int FlowMaxOooBytes = 1048576;
        internal const int H2InitialStreamWindow = 16777216; // 16 MB H2 RX window
        internal const int H2WindowReplenishBatch = 65536;   // 64 KB smooth WINDOW_UPDATE cadence (prevents 256KB sawtooth stalls!)
        internal const int H2ClientMaxFrameSize = 32768;     // 32 KB H2 DATA frames (halves framing overhead on 720p/1080p SABR media)
        internal const int FlowAckEverySegments = 2;         // RFC 5681 2:1 ACK clocking (eliminates 8:1 stretched-ACK slow-start throttle!)
        internal const int CarrierIdleCloseSeconds = 180;
        private const int CarrierFailCooldownMs = 6000;
        private const int MaintenanceActiveIntervalMs = 100;
        private const int MaintenanceIdleCarrierIntervalMs = 2000;
        internal const int KernelSocketBufSize = 4194304;    // 4 MB kernel send/recv buffer on active carriers for full EU BDP

        private static readonly long ProcessOriginTicks = Stopwatch.GetTimestamp();

        private readonly Action<string> _log;
        private readonly string _credentialsPath;
        private readonly object _carrierLock = new object();
        private readonly object _identityLock = new object();
        private readonly object _failLogLock = new object();
        private readonly object _maintenanceTimerLock = new object();
        private readonly ConcurrentDictionary<ulong, MasqueTcpTunnelStream> _flows =
            new ConcurrentDictionary<ulong, MasqueTcpTunnelStream>();
        private readonly H2Carrier[] _carriers = new H2Carrier[MaxParallelCarriers];
        private readonly bool[] _slotOpening = new bool[MaxParallelCarriers];
        private readonly int[] _slotPendingFlows = new int[MaxParallelCarriers];
        private readonly ConcurrentStack<byte[]> _rxRingPool = new ConcurrentStack<byte[]>();

        private MasqueIdentity _identity;
        private Timer _maintenanceTimer;
        private int _maintenanceTimerPeriodMs = Timeout.Infinite;
        private int _nextEphemeralPort;
        private int _nextIpId;
        private int _nextEdgeCursor;
        private int _isnSeed;
        private int _pooledRxRingsCount;
        private int _maintenanceRunning;
        private long _carrierEpoch;
        private long _activeFlows;
        private long _bytesTransferred;
        private long _reapedIdleFlows;
        private long _lastCarrierFailMs;
        private long _nextRetryAllowedMs;
        private int _consecutiveFailCount;
        private int _lastInitFailed;
        private string _lastFailureReason = "";
        private string _lastLoggedFailureKey = "";
        private long _lastFailureLogMs;
        private int _suppressedFailureLogs;
        private string _lastConnectedEdgeIp = "";
        private int _keepSlot0WarmWhenEnabled = 0; // Default false unless EnableWarpReserveFallback == true (dead-GGC rescue stays warm 180s during Shorts, then auto-closes!)
        private int _disposed;
        private readonly Action<bool, string> _vpnSymbiosisChangedHandler;

        internal Func<long> MonotonicMsOverrideForTest { get; set; }
        internal int MaintenanceTimerPeriodMsForTest { get { return Volatile.Read(ref _maintenanceTimerPeriodMs); } }

        /// <summary>
        /// When explicit WARP Reserve is enabled and slot #0 is open, keep slot #0 warm with existing 18s H2 PINGs
        /// instead of closing and flapping every 180s; extra carriers (slots 1+) still close after CarrierIdleCloseSeconds (180s).
        /// When WARP Reserve is disabled (0 auto-dials), zero carriers open (0 MB).
        /// </summary>
        public bool KeepSlot0WarmWhenEnabled
        {
            get { return Volatile.Read(ref _keepSlot0WarmWhenEnabled) != 0; }
            set { Volatile.Write(ref _keepSlot0WarmWhenEnabled, value ? 1 : 0); }
        }

        internal static bool ShouldIdleCloseCarrierSlot(int slotIndex, long idleMs, bool keepSlot0WarmWhenEnabled)
        {
            if (slotIndex == 0 && keepSlot0WarmWhenEnabled)
                return false;
            return idleMs >= CarrierIdleCloseSeconds * 1000L;
        }

        public WarpMasqueH2Client()
            : this(null, null)
        {
        }

        public WarpMasqueH2Client(Action<string> logger)
            : this(logger, null)
        {
        }

        public WarpMasqueH2Client(Action<string> logger, string credentialsPathOverride)
        {
            _log = logger;
            _credentialsPath = !string.IsNullOrEmpty(credentialsPathOverride)
                ? credentialsPathOverride
                : GetDefaultCredentialsPath();

            byte[] rnd = new byte[8];
            using (var rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(rnd);
            }
            int seed = BitConverter.ToInt32(rnd, 0) & 0x7FFFFFFF;
            _nextEphemeralPort = 49152 + (seed % 15000);
            _nextIpId = 1 + ((seed >> 8) % 30000);
            _isnSeed = BitConverter.ToInt32(rnd, 4) & 0x7FFFFFFF;

            _vpnSymbiosisChangedHandler = OnVpnSymbiosisChanged;
            try { NetworkAccelerator.OnVpnSymbiosisChanged += _vpnSymbiosisChangedHandler; } catch { }
        }

        private void OnVpnSymbiosisChanged(bool fullTunnelVpnActive, string activeVpnName)
        {
            if (Volatile.Read(ref _disposed) != 0) return;
            if (fullTunnelVpnActive)
            {
                // Full-tunnel VPN active: suspend active MASQUE carriers cleanly without failure backoff or reconnect storm
                SuspendForVpn();
            }
            else
            {
                // Returning from VPN to ISP: clear any prior backoff & stale carrier epoch so recovery is immediate
                Interlocked.Increment(ref _carrierEpoch);
                ResetEnrollmentBackoff();
            }
        }

        private void SuspendForVpn()
        {
            Interlocked.Increment(ref _carrierEpoch);
            H2Carrier[] old = new H2Carrier[MaxParallelCarriers];
            lock (_carrierLock)
            {
                for (int i = 0; i < MaxParallelCarriers; i++)
                {
                    old[i] = _carriers[i];
                    _carriers[i] = null;
                }
                Monitor.PulseAll(_carrierLock);
            }
            for (int i = 0; i < MaxParallelCarriers; i++)
            {
                if (old[i] != null)
                {
                    try { old[i].Close(); } catch { }
                    CloseFlowsForCarrier(old[i]);
                }
            }
            TrimIdleRxRingPool(0);
            UpdateMaintenanceTimerCadence(false);
        }

        public bool IsConnected
        {
            get
            {
                return Volatile.Read(ref _disposed) == 0 && ActiveCarrierCount > 0;
            }
        }

        public int ActiveCarrierCount
        {
            get
            {
                if (Volatile.Read(ref _disposed) != 0) return 0;
                int count = 0;
                for (int i = 0; i < MaxParallelCarriers; i++)
                {
                    H2Carrier c = Volatile.Read(ref _carriers[i]);
                    if (c != null && c.IsOpen) count++;
                }
                return count;
            }
        }

        public long ActiveFlows
        {
            get { return Math.Max(0L, Interlocked.Read(ref _activeFlows)); }
        }

        public long BytesTransferred
        {
            get { return Math.Max(0L, Interlocked.Read(ref _bytesTransferred)); }
        }

        public long ReapedIdleFlows
        {
            get { return Math.Max(0L, Interlocked.Read(ref _reapedIdleFlows)); }
        }

        public long PooledRxRingsCount
        {
            get { return Math.Max(0L, (long)Volatile.Read(ref _pooledRxRingsCount)); }
        }

        public bool IsLastInitFailed
        {
            get { return Volatile.Read(ref _lastInitFailed) != 0; }
        }

        public int ConsecutiveFailureCount
        {
            get { return Math.Max(0, Volatile.Read(ref _consecutiveFailCount)); }
        }

        public long LastFailCooldownRemainingMs
        {
            get
            {
                if (Volatile.Read(ref _disposed) != 0) return 0L;
                long nextAllowed = Interlocked.Read(ref _nextRetryAllowedMs);
                if (nextAllowed <= 0L) return 0L;
                long rem = nextAllowed - GetNowMs();
                return rem > 0L ? rem : 0L;
            }
        }

        public string LastFailureReason
        {
            get { return Volatile.Read(ref _lastFailureReason) ?? ""; }
        }

        public string GetWarpStatusSummary()
        {
            if (Volatile.Read(ref _disposed) != 0)
                return "Отключён";
            int carriers = ActiveCarrierCount;
            if (carriers > 0)
                return carriers == 1 ? "Активен (1 тунн.)" : ("Активен (" + carriers + " тунн.)");
            if (IsLastInitFailed)
            {
                long remMs = LastFailCooldownRemainingMs;
                if (remMs > 0L)
                {
                    long sec = (remMs + 999L) / 1000L;
                    return "Пауза " + sec + "с (повтор)";
                }
                return "Недоступен (повтор)";
            }
            return "Готов (резерв)";
        }

        public WarpHealthSnapshot GetHealthSnapshot()
        {
            int carriers = ActiveCarrierCount;
            bool failed = IsLastInitFailed;
            long remMs = LastFailCooldownRemainingMs;
            string reason = LastFailureReason;
            string edge = carriers > 0 ? GetFirstOpenCarrierEdgeIp() : (Volatile.Read(ref _lastConnectedEdgeIp) ?? "");
            return new WarpHealthSnapshot
            {
                ActiveCarrierCount = carriers,
                ActiveFlows = ActiveFlows,
                BytesTransferred = BytesTransferred,
                IsConnected = Volatile.Read(ref _disposed) == 0 && carriers > 0,
                IsLastInitFailed = failed,
                ConsecutiveFailures = ConsecutiveFailureCount,
                LastFailCooldownRemainingMs = remMs,
                LastFailureReason = reason,
                ActiveEdgeIp = edge,
                StatusSummary = GetWarpStatusSummary()
            };
        }

        private string GetFirstOpenCarrierEdgeIp()
        {
            for (int i = 0; i < MaxParallelCarriers; i++)
            {
                H2Carrier c = Volatile.Read(ref _carriers[i]);
                if (c != null && c.IsOpen) return c.EdgeIp ?? "";
            }
            return Volatile.Read(ref _lastConnectedEdgeIp) ?? "";
        }

        public void ResetEnrollmentBackoff()
        {
            Interlocked.Exchange(ref _lastCarrierFailMs, 0L);
            Interlocked.Exchange(ref _nextRetryAllowedMs, 0L);
            Volatile.Write(ref _consecutiveFailCount, 0);
            Volatile.Write(ref _lastInitFailed, 0);
            Volatile.Write(ref _lastFailureReason, "");
            lock (_failLogLock)
            {
                _lastLoggedFailureKey = "";
                _lastFailureLogMs = 0L;
                _suppressedFailureLogs = 0;
            }
            Volatile.Write(ref _lastGoodCfApiIp, null);
            Interlocked.Exchange(ref _lastGoodCfApiMs, 0L);
        }

        public static int ComputeFailureBackoffMs(int consecutiveFailures)
        {
            if (consecutiveFailures <= 0) return 0;
            int idx = Math.Min(consecutiveFailures - 1, EnrollmentBackoffScheduleMs.Length - 1);
            return EnrollmentBackoffScheduleMs[idx];
        }

        public static bool IsDeprioritizedCfApiIp(string ipStr)
        {
            if (string.IsNullOrWhiteSpace(ipStr)) return false;
            IPAddress parsed;
            if (IPAddress.TryParse(ipStr.Trim(), out parsed) && parsed.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = parsed.GetAddressBytes();
                return b.Length == 4 && b[0] == 162 && b[1] == 159;
            }
            return ipStr.Trim().StartsWith("162.159.", StringComparison.Ordinal);
        }

        public static string[] BuildCfApiCandidateIps(string lastGoodIp, IPAddress[] dohResolved)
        {
            List<string> head = new List<string>(8);
            List<string> tail = new List<string>(4);

            string cleanLastGood = !string.IsNullOrWhiteSpace(lastGoodIp) ? lastGoodIp.Trim() : null;
            if (!string.IsNullOrEmpty(cleanLastGood))
            {
                IPAddress parsedGood;
                if (IPAddress.TryParse(cleanLastGood, out parsedGood) &&
                    parsedGood.AddressFamily == AddressFamily.InterNetwork &&
                    DohResolver.IsValidPublicUnicastIp(parsedGood))
                {
                    string canonical = parsedGood.ToString();
                    if (IsDeprioritizedCfApiIp(canonical))
                    {
                        if (!tail.Contains(canonical)) tail.Add(canonical);
                    }
                    else
                    {
                        if (!head.Contains(canonical)) head.Add(canonical);
                    }
                }
            }

            // Always put verified working anycast IPs (104.16.24.84, 104.16.192.82, 172.66.3.170) ahead of DoH 162.159.x.x
            for (int i = 0; i < CfApiFallbackIps.Length; i++)
            {
                string ip = CfApiFallbackIps[i];
                if (!head.Contains(ip) && !tail.Contains(ip))
                    head.Add(ip);
            }

            if (dohResolved != null)
            {
                for (int i = 0; i < dohResolved.Length; i++)
                {
                    IPAddress ip = dohResolved[i];
                    if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork || !DohResolver.IsValidPublicUnicastIp(ip))
                        continue;
                    string s = ip.ToString();
                    if (head.Contains(s) || tail.Contains(s)) continue;
                    if (IsDeprioritizedCfApiIp(s))
                        tail.Add(s);
                    else
                        head.Add(s);
                }
            }

            for (int i = 0; i < tail.Count; i++)
            {
                head.Add(tail[i]);
            }
            return head.ToArray();
        }

        internal static void ClearLastGoodCfApiCacheForTest()
        {
            Volatile.Write(ref _lastGoodCfApiIp, null);
            Volatile.Write(ref _lastGoodCfApiMode, 0);
            Interlocked.Exchange(ref _lastGoodCfApiMs, 0L);
        }

        internal void RecordFailureForTest(string stageKey, Exception ex)
        {
            RecordCarrierFailure(GetNowMs(), stageKey, ex, 0);
        }

        internal void RecordSuccessForTest(string edgeIp)
        {
            RecordCarrierSuccess(GetNowMs(), edgeIp);
        }

        private void RecordCarrierSuccess(long nowMs, string edgeIp)
        {
            Interlocked.Exchange(ref _lastCarrierFailMs, 0L);
            Interlocked.Exchange(ref _nextRetryAllowedMs, 0L);
            Volatile.Write(ref _consecutiveFailCount, 0);
            Volatile.Write(ref _lastInitFailed, 0);
            Volatile.Write(ref _lastFailureReason, "");
            if (!string.IsNullOrEmpty(edgeIp))
            {
                Volatile.Write(ref _lastConnectedEdgeIp, edgeIp);
            }
            lock (_failLogLock)
            {
                _lastLoggedFailureKey = "";
                _lastFailureLogMs = 0L;
                _suppressedFailureLogs = 0;
            }
        }

        private void RecordCarrierFailure(long nowMs, string stageKey, Exception ex, int slotIndex)
        {
            long stampedNow = Math.Max(1L, nowMs);
            int fails = Interlocked.Increment(ref _consecutiveFailCount);
            int backoffMs = ComputeFailureBackoffMs(fails);
            string reason = SummarizeWarpErrorRu(ex);

            Interlocked.Exchange(ref _lastCarrierFailMs, stampedNow);
            Interlocked.Exchange(ref _nextRetryAllowedMs, stampedNow + backoffMs);
            Volatile.Write(ref _lastInitFailed, 1);
            Volatile.Write(ref _lastFailureReason, reason);

            string dedupKey = (stageKey ?? "") + "|" + reason;
            bool shouldLog = false;
            int suppressed = 0;
            lock (_failLogLock)
            {
                if (fails == 1 ||
                    !string.Equals(_lastLoggedFailureKey, dedupKey, StringComparison.Ordinal) ||
                    _lastFailureLogMs <= 0L ||
                    (stampedNow - _lastFailureLogMs) >= FailureLogRepeatIntervalMs)
                {
                    shouldLog = true;
                    suppressed = _suppressedFailureLogs;
                    _suppressedFailureLogs = 0;
                    _lastLoggedFailureKey = dedupKey;
                    _lastFailureLogMs = stampedNow;
                }
                else
                {
                    _suppressedFailureLogs++;
                }
            }

            if (shouldLog)
            {
                int backoffSec = Math.Max(1, backoffMs / 1000);
                if (suppressed > 0)
                {
                    Log("WARP Резерв: недоступен (" + reason + "; пропущено повторов: " + suppressed + ") · повтор через " + backoffSec + "с");
                }
                else
                {
                    Log("WARP Резерв: недоступен (" + reason + ") · повтор через " + backoffSec + "с");
                }
            }
        }

        internal static string SummarizeWarpErrorRu(Exception ex)
        {
            if (ex == null) return "таймаут подключения";
            Exception cur = ex;
            int depth = 0;
            while (cur != null && depth < 4)
            {
                SocketException se = cur as SocketException;
                if (se != null)
                {
                    if (se.ErrorCode == 10054 || se.ErrorCode == 10053)
                        return "сброс соединения провайдером";
                    if (se.ErrorCode == 10060)
                        return "таймаут подключения";
                    if (se.ErrorCode == 10061)
                        return "отказ шлюза";
                    if (se.ErrorCode == 10051 || se.ErrorCode == 10065)
                        return "нет маршрута к шлюзу";
                }
                if (cur is TimeoutException)
                    return "таймаут подключения";

                string msg = cur.Message ?? "";
                if (msg.IndexOf("10054", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    msg.IndexOf("reset", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    msg.IndexOf("разорвано", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    msg.IndexOf("прервано", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    msg.IndexOf("EOF", StringComparison.OrdinalIgnoreCase) >= 0)
                    return "сброс соединения провайдером";
                if (msg.IndexOf("timeout", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    msg.IndexOf("таймаут", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    msg.IndexOf("10060", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    msg.IndexOf("не ответил", StringComparison.OrdinalIgnoreCase) >= 0)
                    return "таймаут подключения";
                if (msg.IndexOf("SPKI", StringComparison.OrdinalIgnoreCase) >= 0)
                    return "ошибка проверки сертификата шлюза";
                if (msg.IndexOf("ALPN", StringComparison.OrdinalIgnoreCase) >= 0)
                    return "шлюз не поддержал HTTP/2";
                if (msg.IndexOf("CONNECT status=", StringComparison.OrdinalIgnoreCase) >= 0)
                    return "шлюз отклонил CONNECT-IP";
                if (msg.IndexOf("Cloudflare WARP API HTTP 429", StringComparison.OrdinalIgnoreCase) >= 0)
                    return "лимит запросов API Cloudflare (429)";
                if (msg.IndexOf("Cloudflare WARP API HTTP ", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    int idx = msg.IndexOf("HTTP ", StringComparison.OrdinalIgnoreCase);
                    return "API Cloudflare " + msg.Substring(idx).Trim();
                }
                if (msg.IndexOf("API unreachable", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    msg.IndexOf("enrollment", StringComparison.OrdinalIgnoreCase) >= 0)
                    return "API Cloudflare недоступен";

                cur = cur.InnerException;
                depth++;
            }
            return "временная недоступность шлюза";
        }

        internal byte[] RentRxRing()
        {
            byte[] buf;
            if (_rxRingPool.TryPop(out buf))
            {
                Interlocked.Decrement(ref _pooledRxRingsCount);
                return buf;
            }
            return new byte[FlowRxRingCapacity];
        }

        internal void ReturnRxRing(byte[] ring)
        {
            if (ring == null || ring.Length != FlowRxRingCapacity) return;
            if (Volatile.Read(ref _disposed) != 0) return;
            // Never hoard 1 MB LOH buffers in pool when WARP has no open carriers and no active flows
            if (_flows.IsEmpty && ActiveCarrierCount == 0) return;

            while (true)
            {
                int cur = Volatile.Read(ref _pooledRxRingsCount);
                if (cur >= MaxPooledRxRings) return;
                if (Interlocked.CompareExchange(ref _pooledRxRingsCount, cur + 1, cur) == cur)
                {
                    _rxRingPool.Push(ring);
                    return;
                }
            }
        }

        internal void TrimIdleRxRingPool(int maxRetain)
        {
            int cap = maxRetain < 0 ? 0 : maxRetain;
            byte[] dropped;
            while (Volatile.Read(ref _pooledRxRingsCount) > cap && _rxRingPool.TryPop(out dropped))
            {
                int after = Interlocked.Decrement(ref _pooledRxRingsCount);
                if (after < 0) Interlocked.CompareExchange(ref _pooledRxRingsCount, 0, after);
            }
            if (cap == 0 && _rxRingPool.IsEmpty)
            {
                Volatile.Write(ref _pooledRxRingsCount, 0);
            }
        }

        internal uint NextInitialSeqNum()
        {
            int seqMix = Interlocked.Add(ref _isnSeed, 65537);
            long t = Stopwatch.GetTimestamp();
            uint mixed = (uint)(seqMix ^ (int)(t & 0xFFFFFFFFL) ^ (int)((t >> 16) & 0xFFFFFFFFL));
            return mixed & 0x7FFFFFFFu;
        }

        internal long GetNowMs()
        {
            Func<long> fn = MonotonicMsOverrideForTest;
            return fn != null ? fn() : MonotonicMs();
        }

        public static string GetDefaultCredentialsPath()
        {
            string baseDir = "";
            try { baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData); }
            catch { }
            if (string.IsNullOrEmpty(baseDir))
            {
                try { baseDir = Path.GetTempPath(); }
                catch { baseDir = "."; }
            }
            return Path.Combine(Path.Combine(baseDir, "NetPulse"), "warp-masque.json");
        }

        // =========================================================================
        // Public Static RFC 9000 VarInt, Connect-IP Capsule & Surgical Policy APIs
        // =========================================================================

        public static int EncodeQuicVarInt(ulong value, byte[] dst, int offset)
        {
            if (value > QuicVarIntMax)
                throw new ArgumentOutOfRangeException("value", "QUIC varint exceeds 62-bit maximum.");
            if (dst == null)
                throw new ArgumentNullException("dst");
            if (offset < 0)
                throw new ArgumentOutOfRangeException("offset");

            if (value < 64UL)
            {
                if (offset + 1 > dst.Length) throw new ArgumentException("Destination buffer too small.", "dst");
                dst[offset] = (byte)value;
                return 1;
            }
            if (value < 16384UL)
            {
                if (offset + 2 > dst.Length) throw new ArgumentException("Destination buffer too small.", "dst");
                dst[offset] = (byte)((value >> 8) | 0x40UL);
                dst[offset + 1] = (byte)(value & 0xFFUL);
                return 2;
            }
            if (value < 1073741824UL)
            {
                if (offset + 4 > dst.Length) throw new ArgumentException("Destination buffer too small.", "dst");
                dst[offset] = (byte)((value >> 24) | 0x80UL);
                dst[offset + 1] = (byte)((value >> 16) & 0xFFUL);
                dst[offset + 2] = (byte)((value >> 8) & 0xFFUL);
                dst[offset + 3] = (byte)(value & 0xFFUL);
                return 4;
            }
            if (offset + 8 > dst.Length) throw new ArgumentException("Destination buffer too small.", "dst");
            dst[offset] = (byte)((value >> 56) | 0xC0UL);
            dst[offset + 1] = (byte)((value >> 48) & 0xFFUL);
            dst[offset + 2] = (byte)((value >> 40) & 0xFFUL);
            dst[offset + 3] = (byte)((value >> 32) & 0xFFUL);
            dst[offset + 4] = (byte)((value >> 24) & 0xFFUL);
            dst[offset + 5] = (byte)((value >> 16) & 0xFFUL);
            dst[offset + 6] = (byte)((value >> 8) & 0xFFUL);
            dst[offset + 7] = (byte)(value & 0xFFUL);
            return 8;
        }

        public static bool TryDecodeQuicVarInt(byte[] src, int offset, int count, out ulong value, out int bytesRead)
        {
            value = 0UL;
            bytesRead = 0;
            if (src == null || offset < 0 || count <= 0 || offset + count > src.Length)
                return false;

            int prefix = (src[offset] >> 6) & 0x03;
            int size = 1 << prefix;
            if (count < size)
                return false;

            ulong v = (ulong)(src[offset] & 0x3F);
            for (int i = 1; i < size; i++)
            {
                v = (v << 8) | (ulong)src[offset + i];
            }
            value = v;
            bytesRead = size;
            return true;
        }

        public static byte[] BuildConnectIpCapsulePayload(byte[] ipv4Packet, int offset, int length)
        {
            if (ipv4Packet == null)
                throw new ArgumentNullException("ipv4Packet");
            if (offset < 0 || length <= 0 || offset + length > ipv4Packet.Length)
                throw new ArgumentOutOfRangeException("length");

            byte[] hdr = new byte[10];
            int p = 0;
            p += EncodeQuicVarInt(0UL, hdr, p);               // Capsule Type = 0 (DATAGRAM / cf-connect-ip)
            p += EncodeQuicVarInt((ulong)length, hdr, p);    // Capsule Length = IPv4 packet length

            byte[] capsule = new byte[p + length];
            Buffer.BlockCopy(hdr, 0, capsule, 0, p);
            Buffer.BlockCopy(ipv4Packet, offset, capsule, p, length);
            return capsule;
        }

        public static bool TryParseConnectIpCapsulePayload(
            byte[] capsule, int offset, int length, out int ipOffset, out int ipLength)
        {
            ipOffset = 0;
            ipLength = 0;
            if (capsule == null || offset < 0 || length < 2 || offset + length > capsule.Length)
                return false;

            ulong capType;
            int typeLen;
            if (!TryDecodeQuicVarInt(capsule, offset, length, out capType, out typeLen))
                return false;
            if (capType != 0UL)
                return false;

            ulong capLen;
            int lenBytes;
            if (!TryDecodeQuicVarInt(capsule, offset + typeLen, length - typeLen, out capLen, out lenBytes))
                return false;

            int hdrLen = typeLen + lenBytes;
            if (capLen == 0UL || capLen > 65535UL)
                return false;
            if ((ulong)(length - hdrLen) < capLen)
                return false;

            ipOffset = offset + hdrLen;
            ipLength = (int)capLen;
            return true;
        }

        /// <summary>
        /// Strict surgical routing policy for WARP MASQUE H2 failover:
        /// - Returns FALSE whenever directRaceFailedOrDead443 == false (direct bypass always goes first!).
        /// - Returns FALSE for ALL local ISP GGCs (95.181.16.x or non-Google-owned googlevideo IPs),
        ///   ALL domestic/Russian hosts &amp; IPs, ALL games &amp; anti-cheat domains/subnets,
        ///   ALL Telegram DCs (unless allowDeadTelegramDc135 == true for DC1/DC3/DC5 ONLY),
        ///   ALL private/DoH/MASQUE edge IPs.
        /// - Returns TRUE ONLY when directRaceFailedOrDead443 == true AND the destination is a
        ///   foreign non-domestic, non-game, non-AC target (especially Stockholm/Nordic GGC or
        ///   explicitly opted-in TSPU-dead Telegram DC1/DC3/DC5).
        /// </summary>
        public static bool ShouldRouteViaSurgicalMasque(
            string hostHint, uint dstIpHostOrder, bool directRaceFailedOrDead443)
        {
            return ShouldRouteViaSurgicalMasque(hostHint, dstIpHostOrder, directRaceFailedOrDead443, false);
        }

        public static bool ShouldRouteViaSurgicalMasque(
            string hostHint, uint dstIpHostOrder, bool directRaceFailedOrDead443, bool allowDeadTelegramDc135)
        {
            return ShouldRouteViaSurgicalMasque(hostHint, dstIpHostOrder, directRaceFailedOrDead443, allowDeadTelegramDc135, false);
        }

        public static bool ShouldRouteViaSurgicalMasque(
            string hostHint,
            uint dstIpHostOrder,
            bool directRaceFailedOrDead443,
            bool allowDeadTelegramDc135,
            bool allowGenericAfterDirectFailure)
        {
            if (!directRaceFailedOrDead443) return false;
            if (dstIpHostOrder == 0u) return false;

            // Reject private/bogon/DoH/domestic/Discord-Voice/WARP-edge/local-GGC IPs unconditionally
            if (PacketDesyncCodec.IsSinkholeOrBogonIpv4(dstIpHostOrder)) return false;
            if (WinDivertEngine.IsExcludedDoHIpv4(dstIpHostOrder)) return false;
            if (PacketDesyncCodec.IsDiscordVoiceCidrIPv4(dstIpHostOrder)) return false;
            if (WintunHybridEngine.IsDomesticRussianKnownIpv4(dstIpHostOrder)) return false;
            if (IsCloudflareMasqueEdgeIpv4(dstIpHostOrder)) return false;
            if (IsLocalIspGgcIpv4(dstIpHostOrder)) return false;

            // Telegram DC gate: ALWAYS false for DC2/DC4 (149.154.167.* / 149.154.164.* / etc.).
            // ONLY allow DC1 (149.154.175.0/24), DC3 (149.154.174.0/24, 149.154.175.100), DC5 (91.108.56.0/22, 149.154.170.0/23, 91.108.16.0/22)
            // when allowDeadTelegramDc135 == true AND directRaceFailedOrDead443 == true!
            bool isTelegramIp = PacketDesyncCodec.IsTelegramDcIPv4(dstIpHostOrder);
            bool isAllowedDeadTgDc135 = allowDeadTelegramDc135 && IsTelegramDeadDc135Ipv4(dstIpHostOrder);
            if (isTelegramIp && !isAllowedDeadTgDc135)
                return false;

            uint b0 = (dstIpHostOrder >> 24) & 0xFFu;
            uint b1 = (dstIpHostOrder >> 16) & 0xFFu;
            if (b0 == 25u || b0 == 26u) return false; // Hamachi / Radmin VPN
            if (b0 == 198u && (b1 == 18u || b1 == 19u)) return false; // Fake-IP

            string normalizedHost = null;
            if (!string.IsNullOrWhiteSpace(hostHint))
            {
                string h = hostHint.Trim().TrimEnd('.').ToLowerInvariant();
                if (h.Length > 0)
                {
                    normalizedHost = h;
                    if (PacketDesyncCodec.IsLocalOnlyHostname(h) ||
                        PacketDesyncCodec.IsNcsiOrConnectivityDomain(h) ||
                        WintunHybridEngine.IsNcsiOrConnectivityCheckDomain(h) ||
                        PacketDesyncCodec.IsPureDomesticDomain(h) ||
                        PacketDesyncCodec.IsDomesticDomain(h) ||
                        PacketDesyncCodec.IsAntiCheatDomain(h) ||
                        PacketDesyncCodec.IsPassthroughGameDomain(h))
                    {
                        return false;
                    }

                    if (h == "cloudflareclient.com" || h.EndsWith(".cloudflareclient.com", StringComparison.Ordinal))
                    {
                        return false;
                    }

                    if (h == "t.me" || h.EndsWith(".t.me", StringComparison.Ordinal) ||
                        h == "telesco.pe" || h.EndsWith(".telesco.pe", StringComparison.Ordinal) ||
                        h == "tdesktop.com" || h.EndsWith(".tdesktop.com", StringComparison.Ordinal))
                    {
                        return false;
                    }

                    if ((h == "telegram.org" || h.EndsWith(".telegram.org", StringComparison.Ordinal)) &&
                        !isAllowedDeadTgDc135)
                    {
                        return false;
                    }

                    // For googlevideo.com / *.c.youtube.com GGC caches: ONLY allow global Google-owned GGC ranges (Stockholm/EU/US),
                    // NEVER ISP-embedded local Russian GGC nodes (e.g., 95.181.16.x, 79.133.*, 85.249.*, 188.234.*).
                    if (h == "googlevideo.com" || h.EndsWith(".googlevideo.com", StringComparison.Ordinal) ||
                        h.EndsWith(".c.youtube.com", StringComparison.Ordinal))
                    {
                        return IsGoogleGlobalGgcIpv4(dstIpHostOrder);
                    }
                }
            }

            if (DohResolver.IsCachedDomesticOrGameIpv4Fast(dstIpHostOrder, false))
                return false;

            // Never send AWS GameLift match-server subnets through WARP
            if (IsAwsGameLiftIpv4(dstIpHostOrder))
                return false;

            // Explicit known TSPU-blackholed targets: dead Telegram DC1/3/5 or known blocked/throttled domains
            if (isAllowedDeadTgDc135)
                return true;

            if (!string.IsNullOrEmpty(normalizedHost) && PacketDesyncCodec.IsStrictTspuTargetHost(normalizedHost))
                return true;

            // Never push arbitrary/unblocked/WAF/bank foreign sites or SNI-less IPs onto WARP exit IP
            // unless direct TCP/TLS actually failed/timed out/RST'd and caller explicitly opted into fallback.
            if (allowGenericAfterDirectFailure && !string.IsNullOrEmpty(normalizedHost))
                return true;

            return false;
        }

        internal static bool IsTelegramDeadDc135Ipv4(uint ipHostOrder)
        {
            uint b0 = (ipHostOrder >> 24) & 0xFFu;
            uint b1 = (ipHostOrder >> 16) & 0xFFu;
            uint b2 = (ipHostOrder >> 8) & 0xFFu;
            // DC1: 149.154.175.0/24 (also contains DC3 149.154.175.100)
            // DC3: 149.154.174.0/24
            // DC5: 149.154.170.0/23 (149.154.170.0 .. 149.154.171.255)
            if (b0 == 149u && b1 == 154u && (b2 == 175u || b2 == 174u || b2 == 170u || b2 == 171u)) return true;
            // DC5: 91.108.56.0/22 (91.108.56.0 .. 91.108.59.255) & 91.108.16.0/22 (91.108.16.0 .. 91.108.19.255)
            if (b0 == 91u && b1 == 108u && ((b2 >= 56u && b2 <= 59u) || (b2 >= 16u && b2 <= 19u))) return true;
            return false;
        }

        internal static bool IsLocalIspGgcIpv4(uint ipHostOrder)
        {
            uint b0 = (ipHostOrder >> 24) & 0xFFu;
            uint b1 = (ipHostOrder >> 16) & 0xFFu;
            uint b2 = (ipHostOrder >> 8) & 0xFFu;
            // Observed local ISP GGC subnet (95.181.16.12/.13/.14 -> 95.181.16.0/24)
            if (b0 == 95u && b1 == 181u && b2 == 16u) return true;
            return false;
        }

        internal static bool IsGoogleGlobalGgcIpv4(uint ipHostOrder)
        {
            uint b0 = (ipHostOrder >> 24) & 0xFFu;
            uint b1 = (ipHostOrder >> 16) & 0xFFu;
            uint b2 = (ipHostOrder >> 8) & 0xFFu;
            if (b0 == 74u && b1 == 125u) return true;
            if (b0 == 173u && b1 == 194u) return true;
            if (b0 == 208u && b1 == 117u && b2 >= 224u) return true;
            if (b0 == 142u && (b1 == 250u || b1 == 251u)) return true;
            if (b0 == 172u && b1 == 217u) return true;
            if (b0 == 216u && b1 == 58u && b2 >= 192u) return true;
            if (b0 == 216u && b1 == 239u && b2 >= 32u && b2 <= 63u) return true;
            if (b0 == 209u && b1 == 85u && b2 >= 128u) return true;
            if (b0 == 64u && b1 == 233u && b2 >= 160u && b2 <= 191u) return true;
            if (b0 == 108u && b1 == 177u && b2 <= 127u) return true;
            if (b0 == 192u && (b1 == 178u || b1 == 179u)) return true; // Google 192.178.0.0/15 (ytimg / YouTube edge)
            return false;
        }

        private static bool IsCloudflareMasqueEdgeIpv4(uint ipHostOrder)
        {
            uint b0 = (ipHostOrder >> 24) & 0xFFu;
            uint b1 = (ipHostOrder >> 16) & 0xFFu;
            uint b2 = (ipHostOrder >> 8) & 0xFFu;
            // 162.159.192.0/21 (162.159.192.x .. 162.159.199.x)
            return b0 == 162u && b1 == 159u && b2 >= 192u && b2 <= 199u;
        }

        private static bool IsAwsGameLiftIpv4(uint ip)
        {
            uint b0 = (ip >> 24) & 0xFFu;
            uint b1 = (ip >> 16) & 0xFFu;
            if (b0 == 3u && ((b1 >= 64u && b1 <= 79u) || (b1 >= 120u && b1 <= 127u) || (b1 >= 208u && b1 <= 223u))) return true;
            if (b0 == 18u && ((b1 >= 184u && b1 <= 185u) || (b1 >= 192u && b1 <= 199u))) return true;
            if (b0 == 35u && (b1 >= 156u && b1 <= 159u)) return true;
            if (b0 == 52u && ((b1 <= 7u) || (b1 >= 16u && b1 <= 19u) || (b1 >= 28u && b1 <= 29u) || b1 == 57u || (b1 >= 58u && b1 <= 59u))) return true;
            if (b0 == 54u && (b1 == 93u || (b1 >= 72u && b1 <= 79u))) return true;
            return false;
        }

        // =========================================================================
        // Public OpenTcpFlow API (Striped Multi-Carrier Pool + Lazy Auto-Scaling)
        // =========================================================================

        public Stream OpenTcpFlow(uint dstIpHostOrder, ushort dstPort, int timeoutMs, CancellationToken ct)
        {
            if (Volatile.Read(ref _disposed) != 0) return null;
            if (dstIpHostOrder == 0u || dstPort == 0) return null;
            if (ct.IsCancellationRequested) return null;
            // VPN symbiosis: never dial MASQUE carriers or trigger failure backoff while a 3rd-party full-tunnel VPN owns default route
            if (NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive) return null;

            int effectiveTimeout = Math.Max(1500, Math.Min(timeoutMs > 0 ? timeoutMs : 6000, 15000));
            long deadlineTicks = Stopwatch.GetTimestamp() + (long)((effectiveTimeout / 1000.0) * Stopwatch.Frequency);

            for (int attempt = 0; attempt < 2; attempt++)
            {
                if (Volatile.Read(ref _disposed) != 0 || ct.IsCancellationRequested) return null;

                int remMs = RemainingMs(deadlineTicks);
                if (remMs <= 200) return null;

                H2Carrier carrier = AcquireCarrierForFlow(Math.Min(remMs, 8000), ct);
                if (carrier == null || !carrier.IsOpen)
                {
                    if (carrier != null) carrier.DecrementFlowCount(GetNowMs());
                    return null;
                }

                remMs = RemainingMs(deadlineTicks);
                if (remMs <= 150 || ct.IsCancellationRequested)
                {
                    carrier.DecrementFlowCount(GetNowMs());
                    return null;
                }

                ushort srcPort = AllocEphemeralPort();
                byte[] dstIpBytes = HostOrderToIpv4Bytes(dstIpHostOrder);
                MasqueTcpTunnelStream flow = new MasqueTcpTunnelStream(
                    this, carrier, carrier.TunnelIpv4, dstIpBytes, dstIpHostOrder, srcPort, dstPort);

                if (!_flows.TryAdd(flow.FlowKey, flow))
                {
                    flow.DisposeUnregistered();
                    continue;
                }
                Interlocked.Increment(ref _activeFlows);
                UpdateMaintenanceTimerCadence(true);

                bool handshaked = false;
                try
                {
                    handshaked = flow.PerformHandshake(Math.Min(remMs, 3500), ct);
                }
                catch
                {
                    handshaked = false;
                }

                if (handshaked)
                {
                    return flow;
                }

                RemoveFlow(flow);
                flow.ForceClose();

                // Retry once if the carrier died mid-handshake
                if (!carrier.IsOpen && attempt == 0)
                {
                    OnCarrierClosed(carrier);
                    continue;
                }
                return null;
            }
            return null;
        }

        public void ResetCarrier()
        {
            Interlocked.Increment(ref _carrierEpoch);
            H2Carrier[] old = new H2Carrier[MaxParallelCarriers];
            lock (_carrierLock)
            {
                for (int i = 0; i < MaxParallelCarriers; i++)
                {
                    old[i] = _carriers[i];
                    _carriers[i] = null;
                }
                Monitor.PulseAll(_carrierLock);
            }
            for (int i = 0; i < MaxParallelCarriers; i++)
            {
                if (old[i] != null)
                {
                    old[i].Close();
                    CloseFlowsForCarrier(old[i]);
                }
            }
            TrimIdleRxRingPool(0);
            UpdateMaintenanceTimerCadence(false);
            ResetEnrollmentBackoff();
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            Interlocked.Increment(ref _carrierEpoch);
            try
            {
                if (_vpnSymbiosisChangedHandler != null)
                {
                    NetworkAccelerator.OnVpnSymbiosisChanged -= _vpnSymbiosisChangedHandler;
                }
            }
            catch { }

            Timer t;
            lock (_maintenanceTimerLock)
            {
                t = _maintenanceTimer;
                _maintenanceTimer = null;
                Volatile.Write(ref _maintenanceTimerPeriodMs, Timeout.Infinite);
            }
            if (t != null)
            {
                try { t.Dispose(); } catch { }
            }

            H2Carrier[] old = new H2Carrier[MaxParallelCarriers];
            lock (_carrierLock)
            {
                for (int i = 0; i < MaxParallelCarriers; i++)
                {
                    old[i] = _carriers[i];
                    _carriers[i] = null;
                    _slotOpening[i] = false;
                    _slotPendingFlows[i] = 0;
                }
                Monitor.PulseAll(_carrierLock);
            }
            for (int i = 0; i < MaxParallelCarriers; i++)
            {
                if (old[i] != null)
                {
                    try { old[i].Close(); } catch { }
                }
            }

            foreach (KeyValuePair<ulong, MasqueTcpTunnelStream> kv in _flows)
            {
                try { kv.Value.ForceClose(); } catch { }
            }
            _flows.Clear();
            Interlocked.Exchange(ref _activeFlows, 0L);

            byte[] droppedRing;
            while (_rxRingPool.TryPop(out droppedRing))
            {
                Interlocked.Decrement(ref _pooledRxRingsCount);
            }
            Volatile.Write(ref _pooledRxRingsCount, 0);

            lock (_identityLock)
            {
                if (_identity != null)
                {
                    _identity.Dispose();
                    _identity = null;
                }
            }
        }

        // =========================================================================
        // Striped Multi-Carrier Pool Lifecycle, Flow Dispatch & Maintenance
        // =========================================================================

        private void ReleasePendingSlotIfHeld(ref int reservedPendingSlot)
        {
            if (reservedPendingSlot < 0) return;
            lock (_carrierLock)
            {
                if (reservedPendingSlot >= 0)
                {
                    _slotPendingFlows[reservedPendingSlot] = Math.Max(0, _slotPendingFlows[reservedPendingSlot] - 1);
                    reservedPendingSlot = -1;
                }
            }
        }

        private H2Carrier FindLeastLoadedOpenCarrierLocked()
        {
            H2Carrier best = null;
            int bestLoad = int.MaxValue;
            int bestTxQ = int.MaxValue;
            for (int i = 0; i < MaxParallelCarriers; i++)
            {
                H2Carrier c = _carriers[i];
                if (c != null && !c.IsOpen)
                {
                    _carriers[i] = null;
                    c = null;
                }
                if (c != null)
                {
                    int load = c.FlowCount;
                    int txQ = c.QueuedTxBytes;
                    if (load < bestLoad || (load == bestLoad && txQ < bestTxQ))
                    {
                        best = c;
                        bestLoad = load;
                        bestTxQ = txQ;
                    }
                }
            }
            return best;
        }

        internal static bool ShouldScaleCarrierOnLoad(int flowCount, int txQueuedBytes, long rxWindowBytes, long lastCompletedRxBps)
        {
            if (flowCount < CarrierScaleHighLoadMinFlows) return false;
            if (txQueuedBytes >= CarrierScaleTxQueueBytesThreshold) return true;
            return rxWindowBytes >= CarrierScaleRxRateBytesThreshold ||
                   lastCompletedRxBps >= CarrierScaleRxRateBytesThreshold;
        }

        private static bool IsBetterOverallCarrier(
            bool candHighLoad, int candLoad, int candTxQ,
            bool bestHighLoad, int bestLoad, int bestTxQ)
        {
            if (!candHighLoad && bestHighLoad) return true;
            if (candHighLoad && !bestHighLoad) return false;
            return candLoad < bestLoad || (candLoad == bestLoad && candTxQ < bestTxQ);
        }

        internal static int SelectCarrierSlotForTest(
            int[] flowCounts, bool[] highLoads, int[] txQueuedBytes, out bool shouldScaleNewCarrier)
        {
            shouldScaleNewCarrier = false;
            if (flowCounts == null || flowCounts.Length == 0)
            {
                shouldScaleNewCarrier = true;
                return -1;
            }
            int count = Math.Min(flowCounts.Length, MaxParallelCarriers);
            int bestIdx = -1;
            bool bestHighLoad = true;
            int bestLoad = int.MaxValue;
            int bestTxQ = int.MaxValue;
            int bestUnloadedIdx = -1;
            int bestUnloadedLoad = int.MaxValue;
            int bestUnloadedTxQ = int.MaxValue;
            int openCount = 0;

            for (int i = 0; i < count; i++)
            {
                int load = flowCounts[i];
                if (load < 0) continue; // slot closed
                openCount++;
                bool highLoad = highLoads != null && i < highLoads.Length && highLoads[i];
                int txQ = (txQueuedBytes != null && i < txQueuedBytes.Length) ? txQueuedBytes[i] : 0;

                if (load < CarrierScaleFlowThreshold && !highLoad)
                {
                    if (bestUnloadedIdx < 0 || load < bestUnloadedLoad || (load == bestUnloadedLoad && txQ < bestUnloadedTxQ))
                    {
                        bestUnloadedIdx = i;
                        bestUnloadedLoad = load;
                        bestUnloadedTxQ = txQ;
                    }
                }
                if (bestIdx < 0 || IsBetterOverallCarrier(highLoad, load, txQ, bestHighLoad, bestLoad, bestTxQ))
                {
                    bestIdx = i;
                    bestHighLoad = highLoad;
                    bestLoad = load;
                    bestTxQ = txQ;
                }
            }

            if (bestUnloadedIdx >= 0)
            {
                return bestUnloadedIdx;
            }
            if (openCount < MaxParallelCarriers)
            {
                shouldScaleNewCarrier = true;
                return -1;
            }
            return bestIdx;
        }

        private H2Carrier AcquireCarrierForFlow(int timeoutMs, CancellationToken ct)
        {
            long deadlineTicks = Stopwatch.GetTimestamp() + (long)((Math.Max(500, timeoutMs) / 1000.0) * Stopwatch.Frequency);
            int reservedPendingSlot = -1;

            while (true)
            {
                if (Volatile.Read(ref _disposed) != 0 || ct.IsCancellationRequested)
                {
                    ReleasePendingSlotIfHeld(ref reservedPendingSlot);
                    return null;
                }

                int slotToOpen = -1;
                int startEdgeIndex = 0;
                long nowMs = GetNowMs();

                lock (_carrierLock)
                {
                    if (Volatile.Read(ref _disposed) != 0 || ct.IsCancellationRequested)
                    {
                        if (reservedPendingSlot >= 0)
                        {
                            _slotPendingFlows[reservedPendingSlot] = Math.Max(0, _slotPendingFlows[reservedPendingSlot] - 1);
                            reservedPendingSlot = -1;
                        }
                        return null;
                    }

                    if (reservedPendingSlot >= 0)
                    {
                        H2Carrier waited = _carriers[reservedPendingSlot];
                        int prevSlot = reservedPendingSlot;
                        _slotPendingFlows[prevSlot] = Math.Max(0, _slotPendingFlows[prevSlot] - 1);
                        reservedPendingSlot = -1;
                        if (waited != null && waited.IsOpen &&
                            waited.FlowCount < CarrierScaleFlowThreshold &&
                            !waited.IsHighLoadForScaleUp(nowMs))
                        {
                            waited.IncrementFlowCount(nowMs);
                            return waited;
                        }
                    }

                    H2Carrier best = null;
                    bool bestHighLoad = true;
                    int bestLoad = int.MaxValue;
                    int bestTxQ = int.MaxValue;
                    H2Carrier bestUnloaded = null;
                    int bestUnloadedLoad = int.MaxValue;
                    int bestUnloadedTxQ = int.MaxValue;
                    int openCount = 0;
                    int openingCount = 0;
                    int freeSlot = -1;
                    int joinableOpeningSlot = -1;
                    int joinableOpeningLoad = int.MaxValue;

                    for (int i = 0; i < MaxParallelCarriers; i++)
                    {
                        H2Carrier c = _carriers[i];
                        if (c != null && !c.IsOpen)
                        {
                            _carriers[i] = null;
                            c = null;
                        }

                        if (c != null)
                        {
                            openCount++;
                            int load = c.FlowCount;
                            int txQ = c.QueuedTxBytes;
                            bool highLoad = c.IsHighLoadForScaleUp(nowMs);
                            if (load < CarrierScaleFlowThreshold && !highLoad)
                            {
                                if (bestUnloaded == null || load < bestUnloadedLoad || (load == bestUnloadedLoad && txQ < bestUnloadedTxQ))
                                {
                                    bestUnloaded = c;
                                    bestUnloadedLoad = load;
                                    bestUnloadedTxQ = txQ;
                                }
                            }
                            if (best == null || IsBetterOverallCarrier(highLoad, load, txQ, bestHighLoad, bestLoad, bestTxQ))
                            {
                                best = c;
                                bestHighLoad = highLoad;
                                bestLoad = load;
                                bestTxQ = txQ;
                            }
                        }
                        else if (_slotOpening[i])
                        {
                            openingCount++;
                            int pend = _slotPendingFlows[i];
                            if (pend < CarrierScaleFlowThreshold && pend < joinableOpeningLoad)
                            {
                                joinableOpeningSlot = i;
                                joinableOpeningLoad = pend;
                            }
                        }
                        else if (freeSlot < 0)
                        {
                            freeSlot = i;
                        }
                    }

                    // 1. Existing open carrier has spare headroom (< CarrierScaleFlowThreshold flows and not saturated)
                    if (bestUnloaded != null)
                    {
                        bestUnloaded.IncrementFlowCount(nowMs);
                        return bestUnloaded;
                    }

                    // 2. All MaxParallelCarriers slots open -> pin flow to least-loaded carrier
                    if (openCount >= MaxParallelCarriers && best != null)
                    {
                        best.IncrementFlowCount(nowMs);
                        return best;
                    }

                    // 3. Cold start: wait for carrier #1 to establish before fanning out additional carriers
                    if (openCount == 0 && openingCount > 0)
                    {
                        int remWait = RemainingMs(deadlineTicks);
                        if (remWait <= 100) return null;
                        if (joinableOpeningSlot >= 0)
                        {
                            _slotPendingFlows[joinableOpeningSlot]++;
                            reservedPendingSlot = joinableOpeningSlot;
                        }
                        Monitor.Wait(_carrierLock, Math.Min(remWait, 100));
                        continue;
                    }

                    // 4. An additional carrier is already opening with pending capacity (< CarrierScaleFlowThreshold flows) -> share it
                    if (openCount > 0 && joinableOpeningSlot >= 0)
                    {
                        int remWait = RemainingMs(deadlineTicks);
                        if (remWait > 350)
                        {
                            _slotPendingFlows[joinableOpeningSlot]++;
                            reservedPendingSlot = joinableOpeningSlot;
                            Monitor.Wait(_carrierLock, Math.Min(remWait, 100));
                            continue;
                        }
                        if (best != null)
                        {
                            best.IncrementFlowCount(nowMs);
                            return best;
                        }
                    }

                    // 5. Auto-scale a new parallel carrier on next round-robin Cloudflare edge IP
                    if (freeSlot >= 0)
                    {
                        long nextAllowed = Interlocked.Read(ref _nextRetryAllowedMs);
                        bool inCooldown = nextAllowed > 0L && nowMs < nextAllowed;
                        if (inCooldown)
                        {
                            if (best != null)
                            {
                                best.IncrementFlowCount(nowMs);
                                return best;
                            }
                            return null;
                        }

                        _slotOpening[freeSlot] = true;
                        _slotPendingFlows[freeSlot] = 1;
                        slotToOpen = freeSlot;
                        startEdgeIndex = (Interlocked.Increment(ref _nextEdgeCursor) - 1) & 0x7FFFFFFF;
                        startEdgeIndex = startEdgeIndex % PrimaryMasqueEdgeCount;
                    }
                    else if (best != null)
                    {
                        best.IncrementFlowCount(nowMs);
                        return best;
                    }
                    else
                    {
                        int remWait = RemainingMs(deadlineTicks);
                        if (remWait <= 100) return null;
                        Monitor.Wait(_carrierLock, Math.Min(remWait, 100));
                        continue;
                    }
                }

                // Perform TLS/H2 handshake OUTSIDE _carrierLock so active carriers & parallel scale-ups never stall
                long openEpoch = Interlocked.Read(ref _carrierEpoch);
                int openBudgetMs = RemainingMs(deadlineTicks);
                H2Carrier opened = null;
                if (openBudgetMs > 200 &&
                    Volatile.Read(ref _disposed) == 0 &&
                    !ct.IsCancellationRequested &&
                    !NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive)
                {
                    opened = OpenCarrierForSlot(slotToOpen, startEdgeIndex, Math.Min(openBudgetMs, 7500), ct);
                }

                H2Carrier discard = null;
                H2Carrier chosen = null;
                bool vpnNowActive = NetworkAccelerator.GetVpnSymbiosisSnapshot().FullTunnelVpnActive;
                bool epochCurrent = Interlocked.Read(ref _carrierEpoch) == openEpoch;
                lock (_carrierLock)
                {
                    _slotOpening[slotToOpen] = false;
                    _slotPendingFlows[slotToOpen] = Math.Max(0, _slotPendingFlows[slotToOpen] - 1);

                    if (opened != null && opened.IsOpen && epochCurrent && !vpnNowActive &&
                        Volatile.Read(ref _disposed) == 0 && !ct.IsCancellationRequested)
                    {
                        if (_carriers[slotToOpen] == null)
                        {
                            _carriers[slotToOpen] = opened;
                            opened.IncrementFlowCount(GetNowMs());
                            chosen = opened;
                        }
                        else
                        {
                            discard = opened;
                        }
                    }
                    else if (opened != null)
                    {
                        discard = opened;
                    }

                    if (chosen == null && !vpnNowActive && Volatile.Read(ref _disposed) == 0 && !ct.IsCancellationRequested)
                    {
                        H2Carrier fallback = FindLeastLoadedOpenCarrierLocked();
                        if (fallback != null)
                        {
                            fallback.IncrementFlowCount(GetNowMs());
                            chosen = fallback;
                        }
                    }

                    Monitor.PulseAll(_carrierLock);
                }

                if (discard != null)
                {
                    try { discard.Close(); } catch { }
                }
                if (chosen != null)
                {
                    UpdateMaintenanceTimerCadence(false);
                }
                return chosen;
            }
        }

        internal static string[] BuildCandidateEdgeOrderForSlot(
            int slotIndex, int startEdgeIndex, string cachedEdge, ICollection<string> activeEdgeIps)
        {
            List<string> preferred = new List<string>(MasqueH2EdgeIps.Length);
            List<string> fallbackInUse = new List<string>(MasqueH2EdgeIps.Length);
            int primaryCount = Math.Min(PrimaryMasqueEdgeCount, MasqueH2EdgeIps.Length);

            // Pin last connected edge ONLY for slot 0; slots > 0 stripe across distinct Cloudflare edge IPs!
            if (slotIndex == 0 && !string.IsNullOrEmpty(cachedEdge))
            {
                for (int k = 0; k < MasqueH2EdgeIps.Length; k++)
                {
                    if (string.Equals(MasqueH2EdgeIps[k], cachedEdge, StringComparison.Ordinal))
                    {
                        preferred.Add(cachedEdge);
                        break;
                    }
                }
            }

            int safeStart = (startEdgeIndex & 0x7FFFFFFF) % Math.Max(1, primaryCount);
            for (int i = 0; i < MasqueH2EdgeIps.Length; i++)
            {
                int edgeIdx = (i < primaryCount)
                    ? ((safeStart + i) % primaryCount)
                    : i;
                string ip = MasqueH2EdgeIps[edgeIdx];
                if (preferred.Contains(ip) || fallbackInUse.Contains(ip)) continue;

                bool inUseByOtherSlot = slotIndex > 0 && activeEdgeIps != null && activeEdgeIps.Contains(ip);
                if (inUseByOtherSlot)
                {
                    fallbackInUse.Add(ip);
                }
                else
                {
                    preferred.Add(ip);
                }
            }

            for (int i = 0; i < fallbackInUse.Count; i++)
            {
                preferred.Add(fallbackInUse[i]);
            }
            return preferred.ToArray();
        }

        private H2Carrier OpenCarrierForSlot(int slotIndex, int startEdgeIndex, int timeoutMs, CancellationToken ct)
        {
            long deadlineTicks = Stopwatch.GetTimestamp() + (long)((Math.Max(1500, timeoutMs) / 1000.0) * Stopwatch.Frequency);
            try
            {
                int idBudget = Math.Min(RemainingMs(deadlineTicks), 5200);
                if (idBudget <= 200)
                {
                    RecordCarrierFailure(GetNowMs(), "budget", new TimeoutException("WARP carrier init budget exhausted"), slotIndex);
                    return null;
                }
                MasqueIdentity id = LoadOrEnrollIdentity(idBudget, ct);
                if (id == null)
                {
                    RecordCarrierFailure(GetNowMs(), "enroll", new IOException("WARP enrollment failed (API unreachable)"), slotIndex);
                    return null;
                }

                // Order candidate MASQUE edges: slot 0 prefers cached healthy edge; slots > 0 stripe across distinct unused edges first (max 3 attempts, <=4.8s each)
                HashSet<string> activeOtherEdges = null;
                if (slotIndex > 0)
                {
                    lock (_carrierLock)
                    {
                        for (int j = 0; j < MaxParallelCarriers; j++)
                        {
                            if (j == slotIndex) continue;
                            H2Carrier other = _carriers[j];
                            if (other != null && other.IsOpen && !string.IsNullOrEmpty(other.EdgeIp))
                            {
                                if (activeOtherEdges == null) activeOtherEdges = new HashSet<string>(StringComparer.Ordinal);
                                activeOtherEdges.Add(other.EdgeIp);
                            }
                        }
                    }
                }
                string cachedEdge = Volatile.Read(ref _lastConnectedEdgeIp);
                string[] edgeOrder = BuildCandidateEdgeOrderForSlot(slotIndex, startEdgeIndex, cachedEdge, activeOtherEdges);

                Exception lastErr = null;
                int maxEdgeAttempts = Math.Min(edgeOrder.Length, 3);
                for (int i = 0; i < maxEdgeAttempts; i++)
                {
                    if (Volatile.Read(ref _disposed) != 0 || ct.IsCancellationRequested) return null;
                    int remMs = RemainingMs(deadlineTicks);
                    if (remMs <= 250) break;
                    int perEdgeTimeout = Math.Min(remMs, EdgePerAttemptTimeoutMs);
                    string edgeIp = edgeOrder[i];
                    try
                    {
                        H2Carrier next = H2Carrier.Open(this, slotIndex, id, edgeIp, 443, perEdgeTimeout, ct);
                        RecordCarrierSuccess(GetNowMs(), edgeIp);
                        Log("WARP Резерв: туннель #" + (slotIndex + 1) + " поднят (" + edgeIp + ":443 · " + FormatIpv4Bytes(id.TunnelIpv4) + ")");
                        return next;
                    }
                    catch (Exception ex)
                    {
                        lastErr = ex;
                        if (string.Equals(edgeIp, cachedEdge, StringComparison.Ordinal))
                        {
                            Interlocked.CompareExchange(ref _lastConnectedEdgeIp, "", cachedEdge);
                        }
                    }
                }

                RecordCarrierFailure(GetNowMs(), "edge", lastErr != null ? lastErr : new TimeoutException("MASQUE edge connect timeout"), slotIndex);
                return null;
            }
            catch (Exception ex)
            {
                RecordCarrierFailure(GetNowMs(), "init", ex, slotIndex);
                return null;
            }
        }

        private void CloseFlowsForCarrier(H2Carrier dead)
        {
            if (dead == null) return;
            foreach (KeyValuePair<ulong, MasqueTcpTunnelStream> kv in _flows)
            {
                if (ReferenceEquals(kv.Value.Carrier, dead))
                {
                    try { kv.Value.ForceClose(); } catch { }
                }
            }
        }

        private void OnCarrierClosed(H2Carrier dead)
        {
            if (dead == null) return;
            lock (_carrierLock)
            {
                for (int i = 0; i < MaxParallelCarriers; i++)
                {
                    if (ReferenceEquals(_carriers[i], dead))
                    {
                        _carriers[i] = null;
                    }
                }
                Monitor.PulseAll(_carrierLock);
            }
            CloseFlowsForCarrier(dead);
            // 3. Reclaim 1 MB LOH RX rings promptly when WARP goes idle (0 pooled rings at 0 carriers!)
            if (_flows.IsEmpty)
            {
                TrimIdleRxRingPool(ActiveCarrierCount > 0 ? 1 : 0);
            }

            UpdateMaintenanceTimerCadence(false);
        }

        private void RemoveFlow(MasqueTcpTunnelStream flow)
        {
            if (flow == null) return;
            var coll = (ICollection<KeyValuePair<ulong, MasqueTcpTunnelStream>>)_flows;
            if (coll.Remove(new KeyValuePair<ulong, MasqueTcpTunnelStream>(flow.FlowKey, flow)))
            {
                Interlocked.Decrement(ref _activeFlows);
            }
            flow.ReleaseCarrierSlotOnce();
            if (_flows.IsEmpty)
            {
                if (ActiveCarrierCount == 0)
                {
                    TrimIdleRxRingPool(0);
                }
                UpdateMaintenanceTimerCadence(false);
            }
        }

        private void AddTransferredBytes(int count)
        {
            if (count > 0)
            {
                Interlocked.Add(ref _bytesTransferred, count);
            }
        }

        private void UpdateMaintenanceTimerCadence(bool forceActiveImmediate)
        {
            lock (_maintenanceTimerLock)
            {
                if (Volatile.Read(ref _disposed) != 0)
                {
                    Volatile.Write(ref _maintenanceTimerPeriodMs, Timeout.Infinite);
                    return;
                }

                int desiredPeriod;
                if (forceActiveImmediate || !_flows.IsEmpty)
                {
                    desiredPeriod = MaintenanceActiveIntervalMs;
                }
                else if (ActiveCarrierCount > 0)
                {
                    desiredPeriod = MaintenanceIdleCarrierIntervalMs;
                }
                else
                {
                    desiredPeriod = Timeout.Infinite;
                }

                Timer t = _maintenanceTimer;
                if (t == null)
                {
                    if (desiredPeriod == Timeout.Infinite)
                    {
                        Volatile.Write(ref _maintenanceTimerPeriodMs, Timeout.Infinite);
                        return;
                    }
                    try
                    {
                        _maintenanceTimer = new Timer(OnMaintenanceTick, null, desiredPeriod, desiredPeriod);
                        Volatile.Write(ref _maintenanceTimerPeriodMs, desiredPeriod);
                    }
                    catch
                    {
                        Volatile.Write(ref _maintenanceTimerPeriodMs, Timeout.Infinite);
                    }
                    return;
                }

                if (_maintenanceTimerPeriodMs == desiredPeriod)
                    return;

                try
                {
                    if (desiredPeriod == Timeout.Infinite)
                    {
                        t.Change(Timeout.Infinite, Timeout.Infinite);
                    }
                    else
                    {
                        t.Change(desiredPeriod, desiredPeriod);
                    }
                    Volatile.Write(ref _maintenanceTimerPeriodMs, desiredPeriod);
                }
                catch
                {
                    Volatile.Write(ref _maintenanceTimerPeriodMs, Timeout.Infinite);
                }
            }
        }

        private void OnMaintenanceTick(object state)
        {
            if (Volatile.Read(ref _disposed) != 0) return;
            if (Interlocked.CompareExchange(ref _maintenanceRunning, 1, 0) != 0) return;
            try
            {
                RunMaintenanceCycle();
            }
            finally
            {
                Volatile.Write(ref _maintenanceRunning, 0);
            }
        }

        internal void RunMaintenanceNowForTest()
        {
            if (Volatile.Read(ref _disposed) != 0) return;
            RunMaintenanceCycle();
        }

        private void RunMaintenanceCycle()
        {
            long nowMs = GetNowMs();

            // 1. Flow retransmits + idle (>90s) and half-closed (>20s) flow reaper
            if (!_flows.IsEmpty)
            {
                foreach (KeyValuePair<ulong, MasqueTcpTunnelStream> kv in _flows)
                {
                    MasqueTcpTunnelStream flow = kv.Value;
                    try
                    {
                        if (flow.ShouldReapIdle(nowMs))
                        {
                            if (flow.TryMarkReaped())
                            {
                                Interlocked.Increment(ref _reapedIdleFlows);
                                flow.ForceClose();
                            }
                            continue;
                        }
                        flow.CheckRetransmit(nowMs);
                    }
                    catch { }
                }
            }

            // 2. Per-carrier 8s write-stall watchdog & 180s idle close (keeps slot #0 warm when KeepSlot0WarmWhenEnabled=true)
            bool keepSlot0Warm = KeepSlot0WarmWhenEnabled;
            bool anyRecentlyActiveCarrier = false;
            for (int i = 0; i < MaxParallelCarriers; i++)
            {
                H2Carrier c = Volatile.Read(ref _carriers[i]);
                if (c == null) continue;

                if (!c.IsOpen)
                {
                    lock (_carrierLock)
                    {
                        if (ReferenceEquals(_carriers[i], c))
                        {
                            _carriers[i] = null;
                        }
                    }
                    continue;
                }

                if (c.IsWriteStalled(nowMs))
                {
                    Log("WARP MASQUE H2: write-stall >8s на туннеле #" + (c.SlotIndex + 1) + " (" + c.EdgeIp + ") — переподключение");
                    bool detached = false;
                    lock (_carrierLock)
                    {
                        if (ReferenceEquals(_carriers[i], c))
                        {
                            _carriers[i] = null;
                            detached = true;
                        }
                    }
                    c.Close();
                    if (detached)
                    {
                        CloseFlowsForCarrier(c);
                    }
                    continue;
                }

                if (c.FlowCount <= 0)
                {
                    long idleMs = nowMs - c.LastActivityMs;
                    if (ShouldIdleCloseCarrierSlot(i, idleMs, keepSlot0Warm))
                    {
                        bool closeIt = false;
                        lock (_carrierLock)
                        {
                            if (ReferenceEquals(_carriers[i], c) && c.FlowCount <= 0 &&
                                ShouldIdleCloseCarrierSlot(i, nowMs - c.LastActivityMs, KeepSlot0WarmWhenEnabled))
                            {
                                _carriers[i] = null;
                                closeIt = true;
                            }
                        }
                        if (closeIt)
                        {
                            c.Close();
                            Log("WARP MASQUE H2: туннель #" + (c.SlotIndex + 1) + " закрыт после простоя " + CarrierIdleCloseSeconds + "с (" + c.EdgeIp + ")");
                            continue;
                        }
                    }
                    if (idleMs < 30000L)
                    {
                        anyRecentlyActiveCarrier = true;
                    }
                }
                else
                {
                    anyRecentlyActiveCarrier = true;
                }
            }

            // 3. Reclaim 1 MB LOH RX rings promptly when WARP goes idle (0 pooled rings after 30s idle or at 0 carriers!)
            if (_flows.IsEmpty)
            {
                TrimIdleRxRingPool(anyRecentlyActiveCarrier ? 1 : 0);
            }

            UpdateMaintenanceTimerCadence(false);
        }

        private void DispatchInboundIpv4(H2Carrier sourceCarrier, byte[] buf, int off, int len, List<MasqueTcpTunnelStream> touchedFlows, ref bool anyEnqueuedTx)
        {
            if (len < 20 || ((buf[off] >> 4) & 0x0F) != 4) return;
            int ihl = (buf[off] & 0x0F) * 4;
            if (ihl < 20 || len < ihl) return;
            if (buf[off + 9] != 6) return; // TCP only
            if (len < ihl + 20) return;

            int tcpOff = off + ihl;
            ushort remotePort = (ushort)(((buf[tcpOff] & 0xFF) << 8) | (buf[tcpOff + 1] & 0xFF));
            ushort localPort = (ushort)(((buf[tcpOff + 2] & 0xFF) << 8) | (buf[tcpOff + 3] & 0xFF));
            uint remoteIp = ReadUInt32Be(buf, off + 12);
            ulong key = MakeFlowKey(remoteIp, remotePort, localPort);

            MasqueTcpTunnelStream flow;
            if (_flows.TryGetValue(key, out flow) && ReferenceEquals(flow.Carrier, sourceCarrier))
            {
                bool enqueuedNow;
                bool needsDelayedAck = flow.OnInboundSegment(buf, off, ihl, len, true, out enqueuedNow);
                if (enqueuedNow) anyEnqueuedTx = true;
                if (needsDelayedAck && touchedFlows != null)
                {
                    if (!touchedFlows.Contains(flow))
                        touchedFlows.Add(flow);
                }
            }
        }

        private ushort AllocEphemeralPort()
        {
            int p = Interlocked.Increment(ref _nextEphemeralPort);
            if (p > 64500 || p < 49152)
            {
                int wrapped = 49152 + (((p - 49152) & 0x7FFFFFFF) % 15349);
                Interlocked.CompareExchange(ref _nextEphemeralPort, wrapped, p);
                p = wrapped;
            }
            return (ushort)p;
        }

        private ushort NextIpId()
        {
            return (ushort)(Interlocked.Increment(ref _nextIpId) & 0xFFFF);
        }

        private static ulong MakeFlowKey(uint remoteIpHostOrder, ushort remotePort, ushort localPort)
        {
            return ((ulong)remoteIpHostOrder << 32) | ((ulong)remotePort << 16) | (ulong)localPort;
        }

        private void Log(string message)
        {
            Action<string> cb = _log;
            if (cb != null)
            {
                try { cb(message); } catch { }
            }
        }

        private static long MonotonicMs()
        {
            return (long)(((Stopwatch.GetTimestamp() - ProcessOriginTicks) * 1000.0) / Stopwatch.Frequency);
        }

        private static int RemainingMs(long deadlineTicks)
        {
            long rem = deadlineTicks - Stopwatch.GetTimestamp();
            if (rem <= 0) return 0;
            return (int)((rem * 1000.0) / Stopwatch.Frequency);
        }

        // =========================================================================
        // Cloudflare WARP Enrollment + CNG ECDSA-P256 Identity Persistence
        // =========================================================================

        internal sealed class MasqueIdentity : IDisposable
        {
            public readonly CngKey Key;
            public readonly string KeyUniqueName;
            public readonly byte[] PublicSpki;
            public readonly byte[] PeerSpki;
            public readonly byte[] TunnelIpv4;
            public readonly string AccountId;

            private readonly object _certLock = new object();
            private IntPtr _certContext = IntPtr.Zero;
            private long _certExpiresUtcTicks;

            public MasqueIdentity(
                CngKey key, byte[] pubSpki, byte[] peerSpki, byte[] tunnelIpv4, string accountId)
            {
                Key = key;
                KeyUniqueName = key.UniqueName;
                PublicSpki = pubSpki;
                PeerSpki = peerSpki;
                TunnelIpv4 = tunnelIpv4;
                AccountId = accountId ?? "";
            }

            public IntPtr EnsureClientCertContext()
            {
                lock (_certLock)
                {
                    long now = DateTime.UtcNow.Ticks;
                    if (_certContext != IntPtr.Zero && now < _certExpiresUtcTicks - TimeSpan.FromMinutes(5).Ticks)
                    {
                        return NativeSchannel.CertDuplicateCertificateContext(_certContext);
                    }

                    byte[] der = MintSelfSignedCertDer(Key, PublicSpki);
                    IntPtr pCert = NativeSchannel.CertCreateCertificateContext(
                        NativeSchannel.X509_ASN_ENCODING, der, der.Length);
                    if (pCert == IntPtr.Zero)
                        throw new IOException("CertCreateCertificateContext failed: " + Marshal.GetLastWin32Error());

                    NativeSchannel.CRYPT_KEY_PROV_INFO kpi = new NativeSchannel.CRYPT_KEY_PROV_INFO();
                    kpi.pwszContainerName = KeyUniqueName;
                    kpi.pwszProvName = "Microsoft Software Key Storage Provider";
                    kpi.dwProvType = 0;
                    kpi.dwFlags = 0;
                    kpi.dwKeySpec = 0;

                    IntPtr pKpi = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(NativeSchannel.CRYPT_KEY_PROV_INFO)));
                    try
                    {
                        Marshal.StructureToPtr(kpi, pKpi, false);
                        if (!NativeSchannel.CertSetCertificateContextProperty(
                            pCert, NativeSchannel.CERT_KEY_PROV_INFO_PROP_ID, 0, pKpi))
                        {
                            int err = Marshal.GetLastWin32Error();
                            NativeSchannel.CertFreeCertificateContext(pCert);
                            throw new IOException("CertSetCertificateContextProperty failed: " + err);
                        }
                    }
                    finally
                    {
                        Marshal.DestroyStructure(pKpi, typeof(NativeSchannel.CRYPT_KEY_PROV_INFO));
                        Marshal.FreeHGlobal(pKpi);
                    }

                    if (_certContext != IntPtr.Zero)
                    {
                        NativeSchannel.CertFreeCertificateContext(_certContext);
                    }
                    _certContext = pCert;
                    _certExpiresUtcTicks = now + TimeSpan.FromHours(23).Ticks;
                    return NativeSchannel.CertDuplicateCertificateContext(_certContext);
                }
            }

            public void Dispose()
            {
                lock (_certLock)
                {
                    if (_certContext != IntPtr.Zero)
                    {
                        try { NativeSchannel.CertFreeCertificateContext(_certContext); } catch { }
                        _certContext = IntPtr.Zero;
                    }
                }
                if (Key != null)
                {
                    try { Key.Dispose(); } catch { }
                }
            }
        }

        private MasqueIdentity LoadOrEnrollIdentity(int timeoutMs, CancellationToken ct)
        {
            lock (_identityLock)
            {
                if (_identity != null)
                    return _identity;

                MasqueIdentity loaded = TryLoadPersistedIdentity();
                if (loaded != null)
                {
                    _identity = loaded;
                    return loaded;
                }

                if (ct.IsCancellationRequested) return null;
                MasqueIdentity fresh = EnrollFreshIdentity(timeoutMs, ct);
                if (fresh != null)
                {
                    _identity = fresh;
                    TrySavePersistedIdentity(fresh);
                }
                return fresh;
            }
        }

        private MasqueIdentity TryLoadPersistedIdentity()
        {
            try
            {
                if (string.IsNullOrEmpty(_credentialsPath) || !File.Exists(_credentialsPath))
                    return null;
                string json = File.ReadAllText(_credentialsPath, Encoding.UTF8);
                if (string.IsNullOrEmpty(json)) return null;
                if (json[0] == '\uFEFF') json = json.TrimStart('\uFEFF');
                if (string.IsNullOrEmpty(json)) return null;

                string keyName = ExtractJsonString(json, "keyName");
                string pubB64 = ExtractJsonString(json, "pubSpkiB64");
                string peerB64 = ExtractJsonString(json, "peerSpkiB64");
                string tunnelV4 = ExtractJsonString(json, "tunnelIpv4");
                string accountId = ExtractJsonString(json, "accountId");

                if (string.IsNullOrEmpty(keyName) || string.IsNullOrEmpty(pubB64) ||
                    string.IsNullOrEmpty(peerB64) || string.IsNullOrEmpty(tunnelV4))
                    return null;

                byte[] pubSpki = Convert.FromBase64String(pubB64);
                byte[] peerSpki = Convert.FromBase64String(peerB64);
                byte[] ipBytes = ParseIpv4Bytes(tunnelV4);
                if (pubSpki.Length != P256SpkiPrefix.Length + 64 || peerSpki.Length < 32 || ipBytes == null)
                    return null;

                if (!CngKey.Exists(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider))
                    return null;

                CngKey key = CngKey.Open(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider);
                try
                {
                    byte[] actualPubSpki = ExportP256PublicSpki(key);
                    if (!ConstantTimeEquals(actualPubSpki, pubSpki))
                    {
                        key.Dispose();
                        return null;
                    }
                    MasqueIdentity id = new MasqueIdentity(key, pubSpki, peerSpki, ipBytes, accountId);
                    IntPtr warmCert = id.EnsureClientCertContext();
                    if (warmCert != IntPtr.Zero) NativeSchannel.CertFreeCertificateContext(warmCert);
                    return id;
                }
                catch
                {
                    try { key.Dispose(); } catch { }
                    return null;
                }
            }
            catch
            {
                return null;
            }
        }

        private void TrySavePersistedIdentity(MasqueIdentity id)
        {
            try
            {
                if (id == null || string.IsNullOrEmpty(_credentialsPath)) return;
                string dir = Path.GetDirectoryName(_credentialsPath);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                StringBuilder sb = new StringBuilder(512);
                sb.Append("{\n");
                sb.Append("  \"version\": 1,\n");
                sb.Append("  \"accountId\": \"").Append(EscapeJson(id.AccountId)).Append("\",\n");
                sb.Append("  \"keyName\": \"").Append(EscapeJson(PersistedKspKeyName)).Append("\",\n");
                sb.Append("  \"pubSpkiB64\": \"").Append(Convert.ToBase64String(id.PublicSpki)).Append("\",\n");
                sb.Append("  \"peerSpkiB64\": \"").Append(Convert.ToBase64String(id.PeerSpki)).Append("\",\n");
                sb.Append("  \"tunnelIpv4\": \"").Append(FormatIpv4Bytes(id.TunnelIpv4)).Append("\",\n");
                sb.Append("  \"enrolledAtUtc\": \"").Append(DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture)).Append("\"\n");
                sb.Append("}\n");

                string tmp = _credentialsPath + ".tmp";
                File.WriteAllText(tmp, sb.ToString(), new UTF8Encoding(false));
                if (File.Exists(_credentialsPath))
                {
                    try { File.Replace(tmp, _credentialsPath, null); return; }
                    catch { }
                }
                File.Copy(tmp, _credentialsPath, true);
                try { File.Delete(tmp); } catch { }
            }
            catch { }
        }

        private MasqueIdentity EnrollFreshIdentity(int timeoutMs, CancellationToken ct)
        {
            long enrollDeadlineTicks = Stopwatch.GetTimestamp() + (long)((Math.Max(2000, timeoutMs) / 1000.0) * Stopwatch.Frequency);
            CngKeyCreationParameters cp = new CngKeyCreationParameters();
            cp.ExportPolicy = CngExportPolicies.AllowPlaintextExport;
            cp.KeyUsage = CngKeyUsages.Signing;
            cp.KeyCreationOptions = CngKeyCreationOptions.OverwriteExistingKey;
            cp.Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;

            CngKey key = CngKey.Create(CngAlgorithm.ECDsaP256, PersistedKspKeyName, cp);
            try
            {
                byte[] pubSpki = ExportP256PublicSpki(key);
                byte[] wgDummy = new byte[32];
                using (var rng = new RNGCryptoServiceProvider())
                {
                    rng.GetBytes(wgDummy);
                }

                string regBody = "{"
                    + "\"fcm_token\":\"\","
                    + "\"install_id\":\"\","
                    + "\"tos\":\"2024-06-01T00:00:00.000Z\","
                    + "\"model\":\"PC\","
                    + "\"serial_number\":\"" + Guid.NewGuid().ToString() + "\","
                    + "\"locale\":\"en_US\","
                    + "\"os_version\":\"\","
                    + "\"key\":\"" + Convert.ToBase64String(wgDummy) + "\","
                    + "\"key_type\":\"curve25519\","
                    + "\"tunnel_type\":\"wireguard\""
                    + "}";

                int postBudget = Math.Max(1800, Math.Min(RemainingMs(enrollDeadlineTicks), 3200));
                string regResp = CallCloudflareApi("POST", "/v0a4471/reg", null, regBody, postBudget, ct);
                string accountId = ExtractJsonString(regResp, "id");
                string token = ExtractJsonString(regResp, "token");
                if (string.IsNullOrEmpty(accountId) || string.IsNullOrEmpty(token))
                    throw new IOException("WARP enrollment missing id/token");

                string patchBody = "{"
                    + "\"key\":\"" + Convert.ToBase64String(pubSpki) + "\","
                    + "\"key_type\":\"secp256r1\","
                    + "\"tunnel_type\":\"masque\""
                    + "}";
                int patchBudget = Math.Max(1500, Math.Min(RemainingMs(enrollDeadlineTicks), 3000));
                string patchResp = CallCloudflareApi("PATCH", "/v0a4471/reg/" + accountId, token, patchBody, patchBudget, ct);

                string tunnelV4Str = null;
                int addrIdx = patchResp.IndexOf("\"addresses\"", StringComparison.Ordinal);
                if (addrIdx >= 0)
                {
                    tunnelV4Str = ExtractJsonString(patchResp.Substring(addrIdx), "v4");
                }
                byte[] tunnelIp = ParseIpv4Bytes(tunnelV4Str);
                if (tunnelIp == null)
                {
                    tunnelIp = new byte[] { 172, 16, 0, 2 };
                }

                string peerPubPem = ExtractJsonString(patchResp, "public_key");
                if (string.IsNullOrEmpty(peerPubPem))
                    throw new IOException("WARP masque patch missing peer public_key");

                string cleanPeer = peerPubPem
                    .Replace("\\n", "")
                    .Replace("\r", "")
                    .Replace("\n", "")
                    .Replace("-----BEGIN PUBLIC KEY-----", "")
                    .Replace("-----END PUBLIC KEY-----", "")
                    .Replace(" ", "")
                    .Trim();
                byte[] peerSpki = Convert.FromBase64String(cleanPeer);
                if (peerSpki.Length < 32)
                    throw new IOException("WARP masque peer SPKI invalid");

                MasqueIdentity id = new MasqueIdentity(key, pubSpki, peerSpki, tunnelIp, accountId);
                IntPtr warmCert = id.EnsureClientCertContext();
                if (warmCert != IntPtr.Zero) NativeSchannel.CertFreeCertificateContext(warmCert);
                return id;
            }
            catch
            {
                try { key.Dispose(); } catch { }
                throw;
            }
        }

        private static byte[] ExportP256PublicSpki(CngKey key)
        {
            byte[] pubBlob = key.Export(CngKeyBlobFormat.EccPublicBlob);
            if (pubBlob == null || pubBlob.Length < 72)
                throw new CryptographicException("Unexpected CNG P-256 public blob length.");
            byte[] spki = new byte[P256SpkiPrefix.Length + 64];
            Buffer.BlockCopy(P256SpkiPrefix, 0, spki, 0, P256SpkiPrefix.Length);
            Buffer.BlockCopy(pubBlob, 8, spki, P256SpkiPrefix.Length, 64);
            return spki;
        }

        private static string CallCloudflareApi(string method, string path, string bearer, string jsonBody, int timeoutMs, CancellationToken ct)
        {
            long totalDeadlineTicks = Stopwatch.GetTimestamp() + (long)((Math.Max(1200, timeoutMs) / 1000.0) * Stopwatch.Frequency);
            byte[] bodyBytes = Encoding.UTF8.GetBytes(jsonBody);
            StringBuilder reqSb = new StringBuilder(320);
            reqSb.Append(method).Append(' ').Append(path).Append(" HTTP/1.1\r\n");
            reqSb.Append("Host: ").Append(CfApiHost).Append("\r\n");
            reqSb.Append("User-Agent: WARP for Android\r\n");
            reqSb.Append("CF-Client-Version: a-6.35-4471\r\n");
            reqSb.Append("Content-Type: application/json; charset=UTF-8\r\n");
            if (!string.IsNullOrEmpty(bearer))
            {
                reqSb.Append("Authorization: Bearer ").Append(bearer).Append("\r\n");
            }
            reqSb.Append("Content-Length: ").Append(bodyBytes.Length).Append("\r\n");
            reqSb.Append("Connection: close\r\n\r\n");
            byte[] reqHdr = Encoding.ASCII.GetBytes(reqSb.ToString());

            Exception lastErr = null;

            // Fast-path: reuse fresh verified _lastGoodCfApiIp (< 120s old, non-162.159.x.x) in 1 single 0.33s RTT (e.g. PATCH right after POST)
            string cachedGoodIp = Volatile.Read(ref _lastGoodCfApiIp);
            long cachedGoodMs = Interlocked.Read(ref _lastGoodCfApiMs);
            long nowMono = MonotonicMs();
            if (!string.IsNullOrEmpty(cachedGoodIp) &&
                !IsDeprioritizedCfApiIp(cachedGoodIp) &&
                cachedGoodMs > 0L &&
                (nowMono - cachedGoodMs) >= 0L &&
                (nowMono - cachedGoodMs) <= LastGoodCfApiTtlMs &&
                !ct.IsCancellationRequested)
            {
                ClientHelloDesyncMode cachedMode = (ClientHelloDesyncMode)Volatile.Read(ref _lastGoodCfApiMode);
                int fastBudget = Math.Min(RemainingMs(totalDeadlineTicks), CfApiPerAttemptBudgetMs);
                if (fastBudget > 300)
                {
                    try
                    {
                        string fastResp = ExecuteCfApiSingle(cachedGoodIp, cachedMode, reqHdr, bodyBytes, fastBudget, ct);
                        Interlocked.Exchange(ref _lastGoodCfApiMs, MonotonicMs());
                        return fastResp;
                    }
                    catch (Exception ex)
                    {
                        lastErr = ex;
                        Interlocked.CompareExchange(ref _lastGoodCfApiIp, null, cachedGoodIp);
                        Interlocked.Exchange(ref _lastGoodCfApiMs, 0L);
                    }
                }
            }

            // Pull cached DoH results with 0ms wait; verified working anycast IPs (104.16.24.84, 104.16.192.82, 172.66.3.170)
            // ALWAYS lead Wave 1 ahead of any 162.159.x.x DoH results.
            IPAddress[] cachedDoh = null;
            try { DohResolver.TryGetCachedAddresses(CfApiHost, out cachedDoh); } catch { }
            string[] candidates = BuildCfApiCandidateIps(null, cachedDoh);

            // Wave 1: Race top 3 candidates in parallel covering BOTH pre_oob=true and mid_sni_oob cleanly,
            // staggering legs 2 & 3 by 220ms so when candidate #1 completes TCP+TLS in ~150-330ms we don't triple POST /reg into HTTP 429,
            // while if candidate #1 is RST'd or blackholed, legs 2 & 3 fire immediately in parallel and win in <0.5s!
            int wave1Count = Math.Min(candidates.Length, 3);
            if (wave1Count > 0 && !ct.IsCancellationRequested)
            {
                int wave1Budget = Math.Min(RemainingMs(totalDeadlineTicks), CfApiPerAttemptBudgetMs);
                if (wave1Budget > 250)
                {
                    string[] wave1Ips = new string[wave1Count];
                    ClientHelloDesyncMode[] wave1Primary = new ClientHelloDesyncMode[wave1Count];
                    ClientHelloDesyncMode[] wave1Secondary = new ClientHelloDesyncMode[wave1Count];
                    int[] wave1StaggerMs = new int[wave1Count];
                    for (int i = 0; i < wave1Count; i++)
                    {
                        wave1Ips[i] = candidates[i];
                        if (i == 0)
                        {
                            wave1Primary[i] = ClientHelloDesyncMode.PreHeaderOob;
                            wave1Secondary[i] = ClientHelloDesyncMode.MidSniOob;
                            wave1StaggerMs[i] = 0;
                        }
                        else if (i == 1)
                        {
                            wave1Primary[i] = ClientHelloDesyncMode.MidSniOob;
                            wave1Secondary[i] = ClientHelloDesyncMode.PreHeaderOob;
                            wave1StaggerMs[i] = 180;
                        }
                        else
                        {
                            wave1Primary[i] = ClientHelloDesyncMode.PreHeaderOob;
                            wave1Secondary[i] = ClientHelloDesyncMode.HelloRecordSplit;
                            wave1StaggerMs[i] = 280;
                        }
                    }

                    Exception wave1Err;
                    string wave1Resp = RaceCloudflareApiWave(
                        wave1Ips, wave1Primary, wave1Secondary, wave1StaggerMs, reqHdr, bodyBytes, wave1Budget, ct, out wave1Err);
                    if (wave1Resp != null)
                        return wave1Resp;
                    if (wave1Err != null)
                    {
                        lastErr = wave1Err;
                        // Never hammer Cloudflare with Wave 2 if Cloudflare explicitly answered HTTP 429
                        if ((wave1Err.Message ?? "").IndexOf("HTTP 429", StringComparison.OrdinalIgnoreCase) >= 0)
                            throw wave1Err;
                    }
                }
            }

            // Wave 2: Only if Wave 1 failed AND budget remains, query DoH + try Compact4Tcp16 / untried candidates (162.159.x.x at tail)
            int remWave2 = RemainingMs(totalDeadlineTicks);
            if (remWave2 > 550 && !ct.IsCancellationRequested)
            {
                IPAddress[] freshDoh = null;
                try { freshDoh = DohResolver.Resolve(CfApiHost, Math.Min(remWave2 / 2, 700)); } catch { }
                string[] fullCandidates = BuildCfApiCandidateIps(null, freshDoh);

                List<string> wave2Ips = new List<string>(3);
                List<ClientHelloDesyncMode> wave2Primary = new List<ClientHelloDesyncMode>(3);
                List<ClientHelloDesyncMode> wave2Secondary = new List<ClientHelloDesyncMode>(3);

                // Always include 0-OOB Compact4Tcp16 on top verified anycast IP in case an ISP blocks all TCP URG/OOB
                if (fullCandidates.Length > 0)
                {
                    wave2Ips.Add(fullCandidates[0]);
                    wave2Primary.Add(ClientHelloDesyncMode.Compact4Tcp16);
                    wave2Secondary.Add(ClientHelloDesyncMode.MidSniOob);
                }

                for (int i = 0; i < fullCandidates.Length && wave2Ips.Count < 3; i++)
                {
                    string ip = fullCandidates[i];
                    bool alreadyInWave1 = false;
                    for (int j = 0; j < wave1Count; j++)
                    {
                        if (string.Equals(candidates[j], ip, StringComparison.Ordinal))
                        {
                            alreadyInWave1 = true;
                            break;
                        }
                    }
                    if (!alreadyInWave1 && !wave2Ips.Contains(ip))
                    {
                        wave2Ips.Add(ip);
                        wave2Primary.Add(ClientHelloDesyncMode.PreHeaderOob);
                        wave2Secondary.Add(ClientHelloDesyncMode.Compact4Tcp16);
                    }
                }

                int remRun2 = RemainingMs(totalDeadlineTicks);
                if (wave2Ips.Count > 0 && remRun2 > 250)
                {
                    int[] wave2Stagger = new int[wave2Ips.Count];
                    for (int i = 1; i < wave2Stagger.Length; i++) wave2Stagger[i] = i * 150;
                    Exception wave2Err;
                    string wave2Resp = RaceCloudflareApiWave(
                        wave2Ips.ToArray(), wave2Primary.ToArray(), wave2Secondary.ToArray(), wave2Stagger,
                        reqHdr, bodyBytes, Math.Min(remRun2, CfApiPerAttemptBudgetMs), ct, out wave2Err);
                    if (wave2Resp != null)
                        return wave2Resp;
                    if (wave2Err != null)
                        lastErr = wave2Err;
                }
            }

            throw lastErr != null ? lastErr : new IOException("Cloudflare WARP API unreachable");
        }

        private static string RaceCloudflareApiWave(
            string[] ips,
            ClientHelloDesyncMode[] primaryModes,
            ClientHelloDesyncMode[] secondaryModes,
            int[] staggerMs,
            byte[] reqHdr,
            byte[] bodyBytes,
            int waveBudgetMs,
            CancellationToken outerCt,
            out Exception lastErr)
        {
            lastErr = null;
            int count = ips != null ? ips.Length : 0;
            if (count <= 0) return null;

            long waveDeadlineTicks = Stopwatch.GetTimestamp() + (long)((Math.Max(300, waveBudgetMs) / 1000.0) * Stopwatch.Frequency);
            object raceLock = new object();
            string winnerBody = null;
            Exception capturedErr = null;
            bool raceDone = false;
            int remaining = count;
            int eventRefs = count + 1;
            ManualResetEventSlim doneEvt = new ManualResetEventSlim(false);
            ManualResetEventSlim fastFailEvt = new ManualResetEventSlim(false);
            CancellationTokenSource waveCts = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
            CancellationToken waveToken = waveCts.Token;

            for (int i = 0; i < count; i++)
            {
                string ipStr = ips[i];
                ClientHelloDesyncMode pMode = primaryModes[i];
                ClientHelloDesyncMode sMode = secondaryModes[i];
                int delayMs = (staggerMs != null && i < staggerMs.Length) ? staggerMs[i] : 0;
                ThreadPool.QueueUserWorkItem(delegate(object state)
                {
                    try
                    {
                        if (delayMs > 0)
                        {
                            try { fastFailEvt.Wait(delayMs, waveToken); } catch (OperationCanceledException) { return; }
                            if (waveToken.IsCancellationRequested) return;
                            lock (raceLock) { if (raceDone) return; }
                        }

                        for (int step = 0; step < 2; step++)
                        {
                            if (waveToken.IsCancellationRequested) return;
                            lock (raceLock) { if (raceDone) return; }
                            int rem = RemainingMs(waveDeadlineTicks);
                            if (rem < (step == 0 ? 250 : 650)) return;

                            ClientHelloDesyncMode mode = (step == 0) ? pMode : sMode;
                            try
                            {
                                string body = ExecuteCfApiSingle(ipStr, mode, reqHdr, bodyBytes, Math.Min(rem, CfApiPerAttemptBudgetMs), waveToken);
                                bool iWon = false;
                                lock (raceLock)
                                {
                                    if (!raceDone)
                                    {
                                        raceDone = true;
                                        winnerBody = body;
                                        iWon = true;
                                    }
                                }
                                if (iWon)
                                {
                                    if (!IsDeprioritizedCfApiIp(ipStr))
                                    {
                                        Volatile.Write(ref _lastGoodCfApiIp, ipStr);
                                        Volatile.Write(ref _lastGoodCfApiMode, (int)mode);
                                        Interlocked.Exchange(ref _lastGoodCfApiMs, MonotonicMs());
                                    }
                                    try { waveCts.Cancel(); } catch { }
                                    try { doneEvt.Set(); } catch { }
                                }
                                return;
                            }
                            catch (Exception ex)
                            {
                                // Wake staggered sibling legs immediately when leg #0 hits an instant RST/error
                                try { fastFailEvt.Set(); } catch { }
                                lock (raceLock)
                                {
                                    if (!raceDone && capturedErr == null) capturedErr = ex;
                                }
                                // If TCP dial timed out or HTTP error returned, retrying a second TLS mode on the same IP is futile
                                string msg = ex.Message ?? "";
                                if (msg.IndexOf("TCP connect timeout", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    msg.IndexOf("Cloudflare WARP API HTTP ", StringComparison.OrdinalIgnoreCase) >= 0)
                                {
                                    return;
                                }
                            }
                        }
                    }
                    finally
                    {
                        if (Interlocked.Decrement(ref remaining) == 0)
                        {
                            try { doneEvt.Set(); } catch { }
                        }
                        if (Interlocked.Decrement(ref eventRefs) == 0)
                        {
                            try { doneEvt.Dispose(); } catch { }
                            try { fastFailEvt.Dispose(); } catch { }
                            try { waveCts.Dispose(); } catch { }
                        }
                    }
                });
            }

            try
            {
                doneEvt.Wait(Math.Max(200, RemainingMs(waveDeadlineTicks)), outerCt);
            }
            catch (OperationCanceledException) { }

            lock (raceLock)
            {
                if (!raceDone) raceDone = true;
            }
            try { waveCts.Cancel(); } catch { }

            string result;
            lock (raceLock)
            {
                result = winnerBody;
                lastErr = capturedErr;
            }

            if (Interlocked.Decrement(ref eventRefs) == 0)
            {
                try { doneEvt.Dispose(); } catch { }
                try { fastFailEvt.Dispose(); } catch { }
                try { waveCts.Dispose(); } catch { }
            }
            return result;
        }

        private static string ExecuteCfApiSingle(
            string ipStr,
            ClientHelloDesyncMode mode,
            byte[] reqHdr,
            byte[] bodyBytes,
            int attemptBudgetMs,
            CancellationToken ct)
        {
            long deadlineTicks = Stopwatch.GetTimestamp() + (long)((Math.Max(300, attemptBudgetMs) / 1000.0) * Stopwatch.Frequency);
            int dialMs = Math.Min(RemainingMs(deadlineTicks), CfApiPerDialTimeoutMs);
            if (dialMs <= 100 || ct.IsCancellationRequested)
                throw new TimeoutException("TCP connect timeout to " + ipStr);

            Socket raw = DialPhysicalTcp(IPAddress.Parse(ipStr), 443, dialMs, ct, false);
            if (raw == null)
                throw new IOException("TCP connect timeout to " + ipStr);

            try
            {
                int remIo = Math.Max(200, RemainingMs(deadlineTicks));
                using (var ioCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                using (ioCts.Token.Register(delegate() { try { raw.Close(); } catch { } }))
                {
                    ioCts.CancelAfter(remIo);
                    raw.ReceiveTimeout = remIo;
                    raw.SendTimeout = remIo;

                    using (var splitStream = new SplitClientHelloStream(raw, CfApiHost, mode))
                    using (var ssl = new SslStream(splitStream, false))
                    {
                        SslProtocols protos = SslProtocols.Tls12 | (SslProtocols)12288; // TLS 1.2 + TLS 1.3
                        try
                        {
                            ssl.AuthenticateAsClient(CfApiHost, null, protos, false);
                        }
                        catch (ArgumentException)
                        {
                            ssl.AuthenticateAsClient(CfApiHost, null, SslProtocols.Tls12, false);
                        }
                        ssl.Write(reqHdr, 0, reqHdr.Length);
                        ssl.Write(bodyBytes, 0, bodyBytes.Length);
                        ssl.Flush();
                        return ReadHttp1ResponseBody(ssl);
                    }
                }
            }
            finally
            {
                try { raw.Close(); } catch { }
            }
        }

        private static string ReadHttp1ResponseBody(Stream stream)
        {
            MemoryStream raw = new MemoryStream(2048);
            byte[] buf = new byte[4096];
            int n;
            while ((n = stream.Read(buf, 0, buf.Length)) > 0)
            {
                raw.Write(buf, 0, n);
                if (raw.Length > 262144) break;
            }
            byte[] all = raw.ToArray();
            int sep = FindCrlfCrlf(all);
            if (sep < 0)
                throw new IOException("Malformed HTTP/1.1 response from Cloudflare API");

            string headerText = Encoding.ASCII.GetString(all, 0, sep);
            int firstNl = headerText.IndexOf('\n');
            string statusLine = firstNl > 0 ? headerText.Substring(0, firstNl).Trim() : headerText.Trim();
            string[] parts = statusLine.Split(' ');
            int statusCode = 0;
            if (parts.Length >= 2) int.TryParse(parts[1], out statusCode);
            if (statusCode < 200 || statusCode >= 300)
                throw new IOException("Cloudflare WARP API HTTP " + statusCode);

            bool chunked = headerText.IndexOf("transfer-encoding:", StringComparison.OrdinalIgnoreCase) >= 0 &&
                           headerText.IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0;

            int bodyStart = sep + 4;
            if (!chunked)
            {
                return Encoding.UTF8.GetString(all, bodyStart, all.Length - bodyStart);
            }

            MemoryStream decoded = new MemoryStream(all.Length - bodyStart);
            int pos = bodyStart;
            while (pos < all.Length)
            {
                int lineEnd = FindCrlf(all, pos);
                if (lineEnd < 0) break;
                string lenStr = Encoding.ASCII.GetString(all, pos, lineEnd - pos).Trim();
                int semi = lenStr.IndexOf(';');
                if (semi >= 0) lenStr = lenStr.Substring(0, semi).Trim();
                int chunkLen;
                if (!int.TryParse(lenStr, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out chunkLen) || chunkLen <= 0)
                    break;
                pos = lineEnd + 2;
                int take = Math.Min(chunkLen, all.Length - pos);
                decoded.Write(all, pos, take);
                pos += take + 2;
            }
            return Encoding.UTF8.GetString(decoded.ToArray());
        }

        // =========================================================================
        // Physical-NIC Outbound Dial + ClientHello DPI Splitter
        // =========================================================================

        private static Socket DialPhysicalTcp(IPAddress dstIp, int dstPort, int timeoutMs)
        {
            return DialPhysicalTcp(dstIp, dstPort, timeoutMs, CancellationToken.None);
        }

        private static Socket DialPhysicalTcp(IPAddress dstIp, int dstPort, int timeoutMs, CancellationToken ct, bool bulkCarrier = true)
        {
            if (ct.IsCancellationRequested) return null;
            Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                try { s.NoDelay = true; } catch { }
                if (bulkCarrier)
                {
                    try { s.ReceiveBufferSize = KernelSocketBufSize; s.SendBufferSize = KernelSocketBufSize; } catch { }
                }
                try { s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true); } catch { }

                if (PhysicalInterfaceRouter.ActivePhysicalIpv4IfIndex > 0)
                {
                    PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(s, dstIp);
                }
                else
                {
                    int physV4, physV6;
                    string physName;
                    if (PhysicalInterfaceRouter.FindPhysicalInternetInterface(out physV4, out physV6, out physName) && physV4 > 0)
                    {
                        try
                        {
                            int netOrderIf = IPAddress.HostToNetworkOrder(physV4);
                            s.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)WintunNative.IpUnicastIfSocketOption, netOrderIf);
                        }
                        catch { }
                    }
                }

                using (ct.Register(delegate() { try { s.Close(); } catch { } }))
                {
                    IAsyncResult ar = s.BeginConnect(dstIp, dstPort, null, null);
                    using (WaitHandle wh = ar.AsyncWaitHandle)
                    {
                        if (!wh.WaitOne(Math.Max(150, timeoutMs)))
                        {
                            try { s.Close(); } catch { }
                            return null;
                        }
                    }
                    if (ct.IsCancellationRequested)
                    {
                        try { s.Close(); } catch { }
                        return null;
                    }
                    s.EndConnect(ar);
                    return s;
                }
            }
            catch
            {
                try { s.Close(); } catch { }
                return null;
            }
        }

        private static void SendDesyncedClientHello(Socket s, byte[] data, int off, int len, string sni, bool usePreHeaderOob)
        {
            SendDesyncedClientHello(
                s, data, off, len, sni,
                usePreHeaderOob ? ClientHelloDesyncMode.PreHeaderOob : ClientHelloDesyncMode.HelloRecordSplit);
        }

        internal static void SendDesyncedClientHello(Socket s, byte[] data, int off, int len, string sni, ClientHelloDesyncMode mode)
        {
            if (mode == ClientHelloDesyncMode.NoSni)
            {
                SendAllRaw(s, data, off, len);
                return;
            }
            if (mode == ClientHelloDesyncMode.Compact4Tcp16)
            {
                if (off == 0)
                {
                    TlsDpiSplitter.SendCompact4Tcp16(s, data, len);
                }
                else
                {
                    byte[] copy = new byte[len];
                    Buffer.BlockCopy(data, off, copy, 0, len);
                    TlsDpiSplitter.SendCompact4Tcp16(s, copy, len);
                }
                return;
            }
            if (len >= 9 && data[off] == 0x16 && data[off + 1] == 0x03 && data[off + 5] == 0x01)
            {
                int recLen = ((data[off + 3] & 0xFF) << 8) | (data[off + 4] & 0xFF);
                int endRec = 5 + recLen;
                if (endRec <= len && endRec > 9)
                {
                    int cut = 5 + Math.Min(40, recLen / 2);
                    if (!string.IsNullOrEmpty(sni))
                    {
                        byte[] hostBytes = Encoding.ASCII.GetBytes(sni);
                        int idx = IndexOfBytes(data, off + 5, off + endRec, hostBytes);
                        if (idx >= off + 5)
                        {
                            int sldMid = TlsDpiSplitter.FindSldMidpoint(data, idx, idx + hostBytes.Length);
                            int relCut = sldMid - off;
                            if (relCut > 5 && relCut < endRec)
                            {
                                cut = relCut;
                            }
                            else
                            {
                                cut = (idx - off) + Math.Max(1, hostBytes.Length / 2);
                            }
                        }
                    }

                    byte vMaj = data[off + 1];
                    byte vMin = data[off + 2];

                    if (mode == ClientHelloDesyncMode.PreHeaderOob || mode == ClientHelloDesyncMode.MidSniOob)
                    {
                        int len1 = cut - 5;
                        int len2 = endRec - cut;
                        byte[] r1 = new byte[5 + len1];
                        r1[0] = 0x16; r1[1] = vMaj; r1[2] = vMin;
                        r1[3] = (byte)((len1 >> 8) & 0xFF); r1[4] = (byte)(len1 & 0xFF);
                        Buffer.BlockCopy(data, off + 5, r1, 5, len1);

                        int trailing = len - endRec;
                        byte[] r2 = new byte[5 + len2 + trailing];
                        r2[0] = 0x16; r2[1] = vMaj; r2[2] = vMin;
                        r2[3] = (byte)((len2 >> 8) & 0xFF); r2[4] = (byte)(len2 & 0xFF);
                        Buffer.BlockCopy(data, off + cut, r2, 5, len2);
                        if (trailing > 0)
                        {
                            Buffer.BlockCopy(data, off + endRec, r2, 5 + len2, trailing);
                        }

                        byte oobByte = PolymorphicStealthCodec.NextNonZeroOobByte();
                        if (mode == ClientHelloDesyncMode.PreHeaderOob)
                        {
                            s.Send(new byte[] { oobByte }, 0, 1, SocketFlags.OutOfBand);
                            TlsDpiSplitter.WaitMicroFlush(250);
                            SendAllRaw(s, r1, 0, r1.Length);
                            SendAllRaw(s, r2, 0, r2.Length);
                        }
                        else
                        {
                            // MidSniOob (pre_oob=false): 2B TLS prefix + rest of rec1, then 1B OOB at SLD midpoint, then rec2
                            if (r1.Length > 2)
                            {
                                SendAllRaw(s, r1, 0, 2);
                                SendAllRaw(s, r1, 2, r1.Length - 2);
                            }
                            else
                            {
                                SendAllRaw(s, r1, 0, r1.Length);
                            }
                            s.Send(new byte[] { oobByte }, 0, 1, SocketFlags.OutOfBand);
                            TlsDpiSplitter.WaitMicroFlush(200);
                            SendAllRaw(s, r2, 0, r2.Length);
                        }
                        return;
                    }
                    else
                    {
                        // HelloRecordSplit fallback (<=128B TLS records + exact SNI/SLD midpoint cut, 0 OOB)
                        for (int start = 5; start < endRec; )
                        {
                            int end = Math.Min(start + 128, endRec);
                            if (start < cut && cut < end) end = cut;
                            int chunk = end - start;
                            byte[] seg = new byte[5 + chunk];
                            seg[0] = 0x16; seg[1] = vMaj; seg[2] = vMin;
                            seg[3] = (byte)((chunk >> 8) & 0xFF); seg[4] = (byte)(chunk & 0xFF);
                            Buffer.BlockCopy(data, off + start, seg, 5, chunk);
                            SendAllRaw(s, seg, 0, seg.Length);
                            start = end;
                            if (start < endRec) TlsDpiSplitter.WaitMicroFlush(200);
                        }
                        if (endRec < len)
                        {
                            SendAllRaw(s, data, off + endRec, len - endRec);
                        }
                        return;
                    }
                }
            }
            SendAllRaw(s, data, off, len);
        }

        private static void SendAllRaw(Socket s, byte[] buf, int off, int len)
        {
            int sent = 0;
            while (sent < len)
            {
                int n = s.Send(buf, off + sent, len - sent, SocketFlags.None);
                if (n <= 0) throw new IOException("Socket closed during send");
                sent += n;
            }
        }

        private sealed class SplitClientHelloStream : Stream
        {
            private readonly Socket _sock;
            private readonly string _sni;
            private readonly ClientHelloDesyncMode _mode;
            private bool _firstDone;

            public SplitClientHelloStream(Socket sock, string sni, ClientHelloDesyncMode mode)
            {
                _sock = sock;
                _sni = sni;
                _mode = mode;
            }

            public override bool CanRead { get { return true; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return true; } }
            public override long Length { get { throw new NotSupportedException(); } }
            public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
            public override void Flush() { }
            public override int Read(byte[] buffer, int offset, int count) { return _sock.Receive(buffer, offset, count, SocketFlags.None); }
            public override void Write(byte[] buffer, int offset, int count)
            {
                if (!_firstDone)
                {
                    _firstDone = true;
                    SendDesyncedClientHello(_sock, buffer, offset, count, _sni, _mode);
                    return;
                }
                SendAllRaw(_sock, buffer, offset, count);
            }
            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void SetLength(long value) { throw new NotSupportedException(); }
        }

        // =========================================================================
        // Schannel ALPN "h2" mTLS + HTTP/2 cf-connect-ip Carrier
        // =========================================================================

        internal sealed class H2Carrier : IDisposable
        {
            private const int TxDataQueueCapacity = 1024; // Power of 2 ring buffer
            private const int TxCtrlQueueCapacity = 128;

            private struct TxIpItem
            {
                public byte[] Data;
                public int Offset;
                public int Length;
            }

            private readonly WarpMasqueH2Client _owner;
            private readonly Socket _sock;
            private readonly byte[] _tunnelIpv4;
            private readonly object _writeLock = new object();
            private readonly object _txQueueLock = new object();

            public readonly int SlotIndex;
            public readonly string EdgeIp;
            private readonly bool _noSni;

            private NativeSchannel.SecHandle _hCred;
            private NativeSchannel.SecHandle _hCtx;
            private bool _hasCred;
            private bool _hasCtx;
            private NativeSchannel.SecPkgContext_StreamSizes _streamSizes;

            // Pre-pinned RX/TX Schannel buffers & reusable SecBuffer[4] arrays (zero per-packet GCHandle/PtrToStructure!)
            private byte[] _tlsRxBuf = new byte[65536];
            private int _tlsRxLen;
            private GCHandle _tlsRxBufPin;
            private IntPtr _tlsRxBufPtr;

            private readonly NativeSchannel.SecBuffer[] _rxSecBufs = new NativeSchannel.SecBuffer[4];
            private GCHandle _rxSecBufsPin;
            private IntPtr _rxSecBufsPtr;

            private byte[] _txEncScratch;
            private GCHandle _txEncScratchPin;
            private IntPtr _txEncScratchPtr;

            private readonly NativeSchannel.SecBuffer[] _txSecBufs = new NativeSchannel.SecBuffer[4];
            private GCHandle _txSecBufsPin;
            private IntPtr _txSecBufsPtr;

            private byte[] _plainBuf = new byte[65536];
            private int _plainOff;
            private int _plainLen;
            private byte[] _capsuleBuf = new byte[65536];
            private int _capsuleOff;
            private int _capsuleLen;
            private bool _seenFramedCapsule;
            private byte[] _h2HdrScratch = new byte[9];
            private byte[] _h2PayloadScratch = new byte[16384];
            private int _h2HdrGot;
            private int _h2PayGot;
            private int _h2FrameLen;
            private byte _h2FrameType;
            private byte _h2FrameFlags;
            private int _h2FrameSid;
            private bool _h2ReadingPayload;
            private const int MaxH2FramePayloadBytes = 65536;
            private const int MaxTlsRxBufBytes = 262144;
            private const int MaxCapsuleBufBytes = 524288;

            // Decoupled bounded TX queue + coalescing H2 DATA frame buffer
            private readonly TxIpItem[] _txDataRing = new TxIpItem[TxDataQueueCapacity];
            private int _txDataHead;
            private int _txDataTail;
            private int _txDataCount;
            private int _txQueuedBytes;
            private readonly Queue<byte[]> _txCtrlQueue = new Queue<byte[]>(16);
            private int _pendingTxWindowUpdateDelta;
            private readonly byte[] _txWuScratch = new byte[26];
            private readonly byte[] _txCoalesceBuf = new byte[9 + 16384];

            private long _h2ConnSendWnd = 65535L;
            private long _h2StreamSendWnd = 65535L;
            private long _peerInitialStreamWindow = 65535L;
            private int _h2MaxFrameSize = 16384;
            private int _h2PendingRxCredit;

            private int _flowCount;
            private long _lastActivityMs;
            private long _rxRateWindowStartMs;
            private long _rxRateWindowBytes;
            private long _lastCompletedRxBytesPerSec;
            private long _writeInFlightSinceMs;

            private int _open = 1;
            private int _ownerReleased;
            private int _resourceRefCount = 1;

            public bool IsOpen { get { return Volatile.Read(ref _open) != 0; } }
            public byte[] TunnelIpv4 { get { return _tunnelIpv4; } }
            public int FlowCount { get { return Math.Max(0, Volatile.Read(ref _flowCount)); } }
            public int QueuedTxBytes { get { return Math.Max(0, Volatile.Read(ref _txQueuedBytes)); } }
            public long LastActivityMs { get { return Interlocked.Read(ref _lastActivityMs); } }

            internal void IncrementFlowCount(long nowMs)
            {
                Interlocked.Increment(ref _flowCount);
                Interlocked.Exchange(ref _lastActivityMs, nowMs);
            }

            internal void DecrementFlowCount(long nowMs)
            {
                int val = Interlocked.Decrement(ref _flowCount);
                if (val < 0) Interlocked.CompareExchange(ref _flowCount, 0, val);
                Interlocked.Exchange(ref _lastActivityMs, nowMs);
            }

            internal void RecordRxBytes(int count, long nowMs)
            {
                if (count <= 0) return;
                Interlocked.Exchange(ref _lastActivityMs, nowMs);
                long winStart = Interlocked.Read(ref _rxRateWindowStartMs);
                if (winStart == 0L)
                {
                    Interlocked.CompareExchange(ref _rxRateWindowStartMs, nowMs, 0L);
                    winStart = nowMs;
                }
                long elapsed = nowMs - winStart;
                if (elapsed >= 1000L)
                {
                    if (Interlocked.CompareExchange(ref _rxRateWindowStartMs, nowMs, winStart) == winStart)
                    {
                        long bytes = Interlocked.Exchange(ref _rxRateWindowBytes, (long)count);
                        long bps = (bytes * 1000L) / Math.Max(1L, elapsed);
                        Interlocked.Exchange(ref _lastCompletedRxBytesPerSec, bps);
                        return;
                    }
                }
                Interlocked.Add(ref _rxRateWindowBytes, (long)count);
            }

            internal bool IsHighLoadForScaleUp(long nowMs)
            {
                int flows = FlowCount;
                int txQ = Volatile.Read(ref _txQueuedBytes);
                long winStart = Interlocked.Read(ref _rxRateWindowStartMs);
                long rxWin = 0L;
                long rxPrev = 0L;
                if (winStart > 0L && (nowMs - winStart) < 3000L)
                {
                    rxWin = Interlocked.Read(ref _rxRateWindowBytes);
                    rxPrev = Interlocked.Read(ref _lastCompletedRxBytesPerSec);
                }
                return ShouldScaleCarrierOnLoad(flows, txQ, rxWin, rxPrev);
            }

            internal bool IsWriteStalled(long nowMs)
            {
                long since = Interlocked.Read(ref _writeInFlightSinceMs);
                return since > 0L && (nowMs - since) >= CarrierWriteStallTimeoutMs;
            }

            private H2Carrier(
                WarpMasqueH2Client owner,
                int slotIndex,
                string edgeIp,
                bool noSni,
                Socket sock,
                byte[] tunnelIpv4,
                NativeSchannel.SecHandle hCred,
                NativeSchannel.SecHandle hCtx,
                NativeSchannel.SecPkgContext_StreamSizes sizes,
                byte[] leftoverTlsBuf,
                int leftoverTlsLen)
            {
                _owner = owner;
                SlotIndex = slotIndex;
                EdgeIp = edgeIp ?? "";
                _noSni = noSni;
                _sock = sock;
                _tunnelIpv4 = tunnelIpv4;
                _hCred = hCred;
                _hCtx = hCtx;
                _hasCred = true;
                _hasCtx = true;
                _streamSizes = sizes;
                _lastActivityMs = owner.GetNowMs();

                if (leftoverTlsLen > 0)
                {
                    Buffer.BlockCopy(leftoverTlsBuf, 0, _tlsRxBuf, 0, leftoverTlsLen);
                    _tlsRxLen = leftoverTlsLen;
                }

                int maxPlain = Math.Min(16384, (int)Math.Max(4096u, sizes.cbMaximumMessage));
                _txEncScratch = new byte[(int)sizes.cbHeader + maxPlain + (int)sizes.cbTrailer];

                try
                {
                    _txEncScratchPin = GCHandle.Alloc(_txEncScratch, GCHandleType.Pinned);
                    _txEncScratchPtr = _txEncScratchPin.AddrOfPinnedObject();

                    _txSecBufsPin = GCHandle.Alloc(_txSecBufs, GCHandleType.Pinned);
                    _txSecBufsPtr = _txSecBufsPin.AddrOfPinnedObject();

                    _tlsRxBufPin = GCHandle.Alloc(_tlsRxBuf, GCHandleType.Pinned);
                    _tlsRxBufPtr = _tlsRxBufPin.AddrOfPinnedObject();

                    _rxSecBufsPin = GCHandle.Alloc(_rxSecBufs, GCHandleType.Pinned);
                    _rxSecBufsPtr = _rxSecBufsPin.AddrOfPinnedObject();
                }
                catch
                {
                    FreePinnedHandlesOnly();
                    throw;
                }
            }

            private void FreePinnedHandlesOnly()
            {
                if (_txEncScratchPin.IsAllocated) { try { _txEncScratchPin.Free(); } catch { } }
                if (_txSecBufsPin.IsAllocated) { try { _txSecBufsPin.Free(); } catch { } }
                if (_tlsRxBufPin.IsAllocated) { try { _tlsRxBufPin.Free(); } catch { } }
                if (_rxSecBufsPin.IsAllocated) { try { _rxSecBufsPin.Free(); } catch { } }
                _txEncScratchPtr = IntPtr.Zero;
                _txSecBufsPtr = IntPtr.Zero;
                _tlsRxBufPtr = IntPtr.Zero;
                _rxSecBufsPtr = IntPtr.Zero;
            }

            public static H2Carrier Open(
                WarpMasqueH2Client owner, int slotIndex, MasqueIdentity id, string edgeIp, int port, int timeoutMs, CancellationToken ct)
            {
                long edgeDeadlineTicks = Stopwatch.GetTimestamp() + (long)((Math.Max(500, timeoutMs) / 1000.0) * Stopwatch.Frequency);
                ClientHelloDesyncMode[] modes = EdgeHandshakeFallbackOrder;
                Exception lastErr = null;
                for (int i = 0; i < modes.Length; i++)
                {
                    if (ct.IsCancellationRequested) break;
                    int remMs = RemainingMs(edgeDeadlineTicks);
                    if (i > 0 && remMs < 450) break;
                    if (remMs <= 200) break;
                    // Cap each mode attempt to EdgePerModeAttemptCapMs (1200ms) so all 4 fallback modes run inside the 4800ms edge budget!
                    int modeTimeoutMs = Math.Min(remMs, EdgePerModeAttemptCapMs);
                    try
                    {
                        return OpenWithMode(owner, slotIndex, id, edgeIp, port, modeTimeoutMs, modes[i], ct);
                    }
                    catch (Exception ex)
                    {
                        lastErr = ex;
                        string msg = ex.Message ?? "";
                        // If TCP connect itself failed on this edge IP, or TLS already completed and failed SPKI/ALPN/CONNECT status,
                        // retrying another ClientHello split mode on the same dead/incompatible edge IP is futile -> fail fast so
                        // OpenCarrierForSlot immediately advances to the next candidate edge IP!
                        if (msg.IndexOf("TCP connect timeout", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            msg.IndexOf("SPKI", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            msg.IndexOf("ALPN", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            msg.IndexOf("CONNECT status=", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            break;
                        }
                    }
                }
                throw lastErr != null ? lastErr : new IOException("MASQUE H2 carrier failed for " + edgeIp);
            }

            private static H2Carrier OpenWithMode(
                WarpMasqueH2Client owner, int slotIndex, MasqueIdentity id, string edgeIp, int port, int timeoutMs, ClientHelloDesyncMode mode, CancellationToken ct)
            {
                IntPtr pCert = id.EnsureClientCertContext();
                NativeSchannel.SecHandle hCred = default(NativeSchannel.SecHandle);
                NativeSchannel.SecHandle hCtx = default(NativeSchannel.SecHandle);
                bool hasCred = false;
                bool hasCtx = false;
                Socket sock = null;
                H2Carrier carrier = null;
                bool ok = false;

                try
                {
                    IntPtr paCred = Marshal.AllocHGlobal(IntPtr.Size);
                    try
                    {
                        Marshal.WriteIntPtr(paCred, pCert);
                        NativeSchannel.SCHANNEL_CRED cred = new NativeSchannel.SCHANNEL_CRED();
                        cred.dwVersion = 4;
                        cred.cCreds = 1;
                        cred.paCred = paCred;
                        cred.grbitEnabledProtocols = 0; // OS default (TLS 1.3 + TLS 1.2)
                        cred.dwFlags = NativeSchannel.SCH_CRED_NO_DEFAULT_CREDS |
                                       NativeSchannel.SCH_CRED_MANUAL_CRED_VALIDATION |
                                       NativeSchannel.SCH_CRED_NO_SERVERNAME_CHECK |
                                       NativeSchannel.SCH_USE_STRONG_CRYPTO;

                        long exp;
                        int st = NativeSchannel.AcquireCredentialsHandleW(
                            null,
                            "Microsoft Unified Security Protocol Provider",
                            NativeSchannel.SECPKG_CRED_OUTBOUND,
                            IntPtr.Zero,
                            ref cred,
                            IntPtr.Zero,
                            IntPtr.Zero,
                            out hCred,
                            out exp);
                        if (st != 0)
                            throw new IOException("AcquireCredentialsHandleW failed: 0x" + st.ToString("X8"));
                        hasCred = true;
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(paCred);
                    }

                    long attemptDeadlineTicks = Stopwatch.GetTimestamp() + (long)((Math.Max(400, timeoutMs) / 1000.0) * Stopwatch.Frequency);
                    sock = DialPhysicalTcp(IPAddress.Parse(edgeIp), port, Math.Min(timeoutMs, EdgeDialTimeoutMs), ct);
                    if (sock == null)
                        throw new IOException("TCP connect timeout to " + edgeIp + ":" + port);

                    int remHandshake = Math.Max(400, RemainingMs(attemptDeadlineTicks));
                    sock.ReceiveTimeout = remHandshake;
                    sock.SendTimeout = remHandshake;

                    Socket handshakeSock = sock;
                    using (var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                    using (handshakeCts.Token.Register(delegate()
                    {
                        try { handshakeSock.Close(); } catch { }
                    }))
                    {
                        handshakeCts.CancelAfter(Math.Max(450, RemainingMs(attemptDeadlineTicks)));

                        byte[] rxBuf = new byte[65536];
                        int rxLen = 0;
                        RunSchannelClientHandshake(sock, ref hCred, ref hCtx, ref hasCtx, rxBuf, ref rxLen, EdgeSni, "h2", mode);

                        // Verify ALPN "h2" and pinned peer SPKI
                        VerifyNegotiatedAlpn(ref hCtx, "h2");
                        VerifyRemoteCertSpkiPin(ref hCtx, id.PeerSpki);

                        NativeSchannel.SecPkgContext_StreamSizes sizes = QueryStreamSizes(ref hCtx);

                        carrier = new H2Carrier(owner, slotIndex, edgeIp, mode == ClientHelloDesyncMode.NoSni, sock, id.TunnelIpv4, hCred, hCtx, sizes, rxBuf, rxLen);
                        hasCred = false; // ownership transferred
                        hasCtx = false;
                        sock = null;

                        int remConnectIp = Math.Max(350, RemainingMs(attemptDeadlineTicks));
                        carrier.PerformH2ConnectIp(remConnectIp);
                    }

                    try
                    {
                        carrier._sock.ReceiveTimeout = 18000;
                        carrier._sock.SendTimeout = CarrierWriteStallTimeoutMs;
                    }
                    catch { }

                    carrier.StartIoThreads();

                    ok = true;
                    return carrier;
                }
                finally
                {
                    if (!ok)
                    {
                        if (carrier != null)
                        {
                            try { carrier.Dispose(); } catch { }
                        }
                        else
                        {
                            if (hasCtx) { try { NativeSchannel.DeleteSecurityContext(ref hCtx); } catch { } }
                            if (hasCred) { try { NativeSchannel.FreeCredentialsHandle(ref hCred); } catch { } }
                            if (sock != null) { try { sock.Close(); } catch { } }
                        }
                    }
                    if (pCert != IntPtr.Zero)
                    {
                        try { NativeSchannel.CertFreeCertificateContext(pCert); } catch { }
                    }
                }
            }

            private void StartIoThreads()
            {
                Interlocked.Increment(ref _resourceRefCount);
                try
                {
                    Thread txThread = new Thread(TxLoop, 262144);
                    txThread.IsBackground = true;
                    txThread.Name = "NetPulse-WarpMasqueH2-Tx-" + SlotIndex;
                    txThread.Start();
                }
                catch
                {
                    ReleaseResourceRef();
                    throw;
                }

                Interlocked.Increment(ref _resourceRefCount);
                try
                {
                    Thread rxThread = new Thread(ReadLoop, 262144);
                    rxThread.IsBackground = true;
                    rxThread.Name = "NetPulse-WarpMasqueH2-Rx-" + SlotIndex;
                    rxThread.Start();
                }
                catch
                {
                    ReleaseResourceRef();
                    throw;
                }
            }

            private static void RunSchannelClientHandshake(
                Socket sock,
                ref NativeSchannel.SecHandle hCred,
                ref NativeSchannel.SecHandle hCtx,
                ref bool hasCtx,
                byte[] rxBuf,
                ref int rxLen,
                string targetSni,
                string alpnProto,
                ClientHelloDesyncMode desyncMode,
                bool allowSplit = true)
            {
                byte[] alpnBuf = BuildAlpnSecBuffer(alpnProto);
                GCHandle alpnPin = GCHandle.Alloc(alpnBuf, GCHandleType.Pinned);
                uint flags = NativeSchannel.ISC_REQ_SEQUENCE_DETECT |
                             NativeSchannel.ISC_REQ_REPLAY_DETECT |
                             NativeSchannel.ISC_REQ_CONFIDENTIALITY |
                             NativeSchannel.ISC_REQ_ALLOCATE_MEMORY |
                             NativeSchannel.ISC_REQ_STREAM |
                             NativeSchannel.ISC_REQ_MANUAL_CRED_VALIDATION |
                             NativeSchannel.ISC_REQ_USE_SUPPLIED_CREDS;
                bool firstSend = true;
                int szBuf = Marshal.SizeOf(typeof(NativeSchannel.SecBuffer));

                try
                {
                    for (int iter = 0; iter < 32; iter++)
                    {
                        NativeSchannel.SecBuffer[] inBufs;
                        GCHandle rxPin = default(GCHandle);
                        if (!hasCtx)
                        {
                            inBufs = new NativeSchannel.SecBuffer[]
                            {
                                new NativeSchannel.SecBuffer
                                {
                                    cbBuffer = alpnBuf.Length,
                                    BufferType = NativeSchannel.SECBUFFER_APPLICATION_PROTOCOLS,
                                    pvBuffer = alpnPin.AddrOfPinnedObject()
                                }
                            };
                        }
                        else
                        {
                            rxPin = GCHandle.Alloc(rxBuf, GCHandleType.Pinned);
                            inBufs = new NativeSchannel.SecBuffer[]
                            {
                                new NativeSchannel.SecBuffer
                                {
                                    cbBuffer = rxLen,
                                    BufferType = NativeSchannel.SECBUFFER_TOKEN,
                                    pvBuffer = rxPin.AddrOfPinnedObject()
                                },
                                new NativeSchannel.SecBuffer
                                {
                                    cbBuffer = 0,
                                    BufferType = NativeSchannel.SECBUFFER_EMPTY,
                                    pvBuffer = IntPtr.Zero
                                }
                            };
                        }

                        NativeSchannel.SecBuffer[] outBufs = new NativeSchannel.SecBuffer[]
                        {
                            new NativeSchannel.SecBuffer { cbBuffer = 0, BufferType = NativeSchannel.SECBUFFER_TOKEN, pvBuffer = IntPtr.Zero },
                            new NativeSchannel.SecBuffer { cbBuffer = 0, BufferType = NativeSchannel.SECBUFFER_ALERT, pvBuffer = IntPtr.Zero }
                        };

                        GCHandle inArrPin = GCHandle.Alloc(inBufs, GCHandleType.Pinned);
                        GCHandle outArrPin = GCHandle.Alloc(outBufs, GCHandleType.Pinned);
                        try
                        {
                            NativeSchannel.SecBufferDesc inDesc = new NativeSchannel.SecBufferDesc
                            {
                                ulVersion = NativeSchannel.SECBUFFER_VERSION,
                                cBuffers = inBufs.Length,
                                pBuffers = inArrPin.AddrOfPinnedObject()
                            };
                            NativeSchannel.SecBufferDesc outDesc = new NativeSchannel.SecBufferDesc
                            {
                                ulVersion = NativeSchannel.SECBUFFER_VERSION,
                                cBuffers = outBufs.Length,
                                pBuffers = outArrPin.AddrOfPinnedObject()
                            };

                            IntPtr pIn = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(NativeSchannel.SecBufferDesc)));
                            IntPtr pCtx = IntPtr.Zero;
                            int rc;
                            uint attrs;
                            long exp;
                            try
                            {
                                Marshal.StructureToPtr(inDesc, pIn, false);
                                if (hasCtx)
                                {
                                    pCtx = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(NativeSchannel.SecHandle)));
                                    Marshal.StructureToPtr(hCtx, pCtx, false);
                                }
                                string effectiveTargetSni = (desyncMode == ClientHelloDesyncMode.NoSni) ? null : targetSni;
                                rc = NativeSchannel.InitializeSecurityContextW(
                                    ref hCred, pCtx, effectiveTargetSni, flags, 0,
                                    NativeSchannel.SECURITY_NATIVE_DREP, pIn, 0,
                                    ref hCtx, ref outDesc, out attrs, out exp);
                            }
                            finally
                            {
                                Marshal.FreeHGlobal(pIn);
                                if (pCtx != IntPtr.Zero) Marshal.FreeHGlobal(pCtx);
                            }

                            if (!hasCtx && (rc == NativeSchannel.SEC_I_CONTINUE_NEEDED || rc == NativeSchannel.SEC_E_OK))
                            {
                                hasCtx = true;
                            }

                            for (int i = 0; i < outBufs.Length; i++)
                            {
                                outBufs[i] = (NativeSchannel.SecBuffer)Marshal.PtrToStructure(
                                    new IntPtr(outArrPin.AddrOfPinnedObject().ToInt64() + i * szBuf),
                                    typeof(NativeSchannel.SecBuffer));
                            }
                            for (int i = 0; i < inBufs.Length; i++)
                            {
                                inBufs[i] = (NativeSchannel.SecBuffer)Marshal.PtrToStructure(
                                    new IntPtr(inArrPin.AddrOfPinnedObject().ToInt64() + i * szBuf),
                                    typeof(NativeSchannel.SecBuffer));
                            }

                            if (outBufs[0].cbBuffer > 0 && outBufs[0].pvBuffer != IntPtr.Zero)
                            {
                                byte[] token = new byte[outBufs[0].cbBuffer];
                                Marshal.Copy(outBufs[0].pvBuffer, token, 0, token.Length);
                                NativeSchannel.FreeContextBuffer(outBufs[0].pvBuffer);
                                if (firstSend && allowSplit && desyncMode != ClientHelloDesyncMode.NoSni)
                                {
                                    firstSend = false;
                                    SendDesyncedClientHello(sock, token, 0, token.Length, targetSni, desyncMode);
                                }
                                else
                                {
                                    firstSend = false;
                                    SendAllRaw(sock, token, 0, token.Length);
                                }
                            }
                            if (outBufs[1].pvBuffer != IntPtr.Zero)
                            {
                                NativeSchannel.FreeContextBuffer(outBufs[1].pvBuffer);
                            }

                            int extra = (hasCtx && inBufs.Length > 1 && inBufs[1].BufferType == NativeSchannel.SECBUFFER_EXTRA)
                                ? inBufs[1].cbBuffer
                                : 0;

                            if (rc == NativeSchannel.SEC_E_OK)
                            {
                                if (extra > 0 && extra <= rxLen)
                                {
                                    Buffer.BlockCopy(rxBuf, rxLen - extra, rxBuf, 0, extra);
                                    rxLen = extra;
                                }
                                else
                                {
                                    rxLen = 0;
                                }
                                return;
                            }

                            if (rc == NativeSchannel.SEC_E_INCOMPLETE_MESSAGE)
                            {
                                if (rxLen >= rxBuf.Length)
                                    throw new IOException("TLS handshake buffer overflow");
                                int n = sock.Receive(rxBuf, rxLen, rxBuf.Length - rxLen, SocketFlags.None);
                                if (n <= 0) throw new IOException("EOF during TLS handshake");
                                rxLen += n;
                                continue;
                            }

                            if (rc == NativeSchannel.SEC_I_CONTINUE_NEEDED)
                            {
                                if (extra > 0 && extra <= rxLen)
                                {
                                    Buffer.BlockCopy(rxBuf, rxLen - extra, rxBuf, 0, extra);
                                    rxLen = extra;
                                }
                                else
                                {
                                    rxLen = 0;
                                }
                                if (rxLen == 0)
                                {
                                    int n = sock.Receive(rxBuf, 0, rxBuf.Length, SocketFlags.None);
                                    if (n <= 0) throw new IOException("EOF waiting TLS server flight");
                                    rxLen = n;
                                }
                                continue;
                            }

                            throw new IOException("Schannel handshake failed: 0x" + rc.ToString("X8"));
                        }
                        finally
                        {
                            inArrPin.Free();
                            outArrPin.Free();
                            if (rxPin.IsAllocated) rxPin.Free();
                        }
                    }
                    throw new IOException("Schannel handshake exceeded max rounds");
                }
                finally
                {
                    alpnPin.Free();
                }
            }

            private static void VerifyNegotiatedAlpn(ref NativeSchannel.SecHandle hCtx, string expected)
            {
                IntPtr pAlpn = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(NativeSchannel.SecPkgContext_ApplicationProtocol)));
                try
                {
                    int rc = NativeSchannel.QueryContextAttributes(ref hCtx, NativeSchannel.SECPKG_ATTR_APPLICATION_PROTOCOL, pAlpn);
                    if (rc != 0)
                        throw new IOException("QueryContextAttributes(ALPN) failed: 0x" + rc.ToString("X8"));
                    NativeSchannel.SecPkgContext_ApplicationProtocol ap =
                        (NativeSchannel.SecPkgContext_ApplicationProtocol)Marshal.PtrToStructure(
                            pAlpn, typeof(NativeSchannel.SecPkgContext_ApplicationProtocol));
                    string negotiated = ap.ProtocolIdSize > 0
                        ? Encoding.ASCII.GetString(ap.ProtocolId, 0, ap.ProtocolIdSize)
                        : "";
                    if (!string.Equals(negotiated, expected, StringComparison.Ordinal))
                        throw new IOException("ALPN mismatch: expected '" + expected + "', got '" + negotiated + "'");
                }
                finally
                {
                    Marshal.FreeHGlobal(pAlpn);
                }
            }

            private static void VerifyRemoteCertSpkiPin(ref NativeSchannel.SecHandle hCtx, byte[] expectedPeerSpki)
            {
                IntPtr pCertPtr = Marshal.AllocHGlobal(IntPtr.Size);
                try
                {
                    int rc = NativeSchannel.QueryContextAttributes(ref hCtx, NativeSchannel.SECPKG_ATTR_REMOTE_CERT_CONTEXT, pCertPtr);
                    if (rc != 0)
                        throw new IOException("QueryContextAttributes(REMOTE_CERT) failed: 0x" + rc.ToString("X8"));
                    IntPtr pRemoteCert = Marshal.ReadIntPtr(pCertPtr);
                    if (pRemoteCert == IntPtr.Zero)
                        throw new IOException("Empty remote MASQUE certificate");
                    try
                    {
                        using (X509Certificate2 cert = new X509Certificate2(pRemoteCert))
                        {
                            byte[] gotSpki = ExtractSpkiFromX509Der(cert.RawData);
                            if (gotSpki == null || expectedPeerSpki == null || expectedPeerSpki.Length < 32 || !ConstantTimeEquals(gotSpki, expectedPeerSpki))
                                throw new IOException("MASQUE edge SPKI pin mismatch");
                        }
                    }
                    finally
                    {
                        NativeSchannel.CertFreeCertificateContext(pRemoteCert);
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(pCertPtr);
                }
            }

            private static NativeSchannel.SecPkgContext_StreamSizes QueryStreamSizes(ref NativeSchannel.SecHandle hCtx)
            {
                IntPtr pSizes = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(NativeSchannel.SecPkgContext_StreamSizes)));
                try
                {
                    int rc = NativeSchannel.QueryContextAttributes(ref hCtx, NativeSchannel.SECPKG_ATTR_STREAM_SIZES, pSizes);
                    if (rc != 0)
                        throw new IOException("QueryContextAttributes(STREAM_SIZES) failed: 0x" + rc.ToString("X8"));
                    return (NativeSchannel.SecPkgContext_StreamSizes)Marshal.PtrToStructure(
                        pSizes, typeof(NativeSchannel.SecPkgContext_StreamSizes));
                }
                finally
                {
                    Marshal.FreeHGlobal(pSizes);
                }
            }

            private void PerformH2ConnectIp(int timeoutMs)
            {
                // Send H2 preface + SETTINGS + Stream 0 WINDOW_UPDATE (+16 MB) + Stream 1 CONNECT cf-connect-ip
                using (MemoryStream ms = new MemoryStream(256))
                {
                    ms.Write(H2Preface, 0, H2Preface.Length);

                    byte[] settings = new byte[30];
                    PutH2Setting(settings, 0, 0x2, 0);                        // ENABLE_PUSH = 0
                    PutH2Setting(settings, 6, 0x4, H2InitialStreamWindow);    // INITIAL_WINDOW_SIZE = 16 MB
                    PutH2Setting(settings, 12, 0x5, H2ClientMaxFrameSize);    // MAX_FRAME_SIZE = 32 KB
                    PutH2Setting(settings, 18, 0x6, 10485760);                // MAX_HEADER_LIST_SIZE
                    PutH2Setting(settings, 24, 0x8, 1);                       // ENABLE_CONNECT_PROTOCOL = 1
                    WriteH2Frame(ms, 0x4, 0x0, 0, settings, 0, settings.Length);

                    byte[] connInc = new byte[4];
                    WriteUInt32Be(connInc, 0, (uint)(H2InitialStreamWindow - 65535));
                    WriteH2Frame(ms, 0x8, 0x0, 0, connInc, 0, 4);

                    using (MemoryStream hdrs = new MemoryStream(160))
                    {
                        WriteHpackLiteral(hdrs, ":authority", "cloudflareaccess.com:443");
                        WriteHpackLiteral(hdrs, ":method", "CONNECT");
                        WriteHpackLiteral(hdrs, "cf-connect-proto", "cf-connect-ip");
                        WriteHpackLiteral(hdrs, "pq-enabled", "false");
                        WriteHpackLiteral(hdrs, "accept-encoding", "gzip");
                        byte[] hb = hdrs.ToArray();
                        WriteH2Frame(ms, 0x1, 0x4, 1, hb, 0, hb.Length);
                    }

                    byte[] initBytes = ms.ToArray();
                    lock (_writeLock)
                    {
                        SendPlainEncryptedLocked(initBytes, 0, initBytes.Length);
                    }
                }

                long deadline = Stopwatch.GetTimestamp() + (long)((timeoutMs / 1000.0) * Stopwatch.Frequency);
                while (true)
                {
                    if (Stopwatch.GetTimestamp() > deadline)
                        throw new IOException("H2 cf-connect-ip CONNECT response timeout");

                    byte fType, fFlags;
                    int fSid, fLen;
                    byte[] fPayload = ReadH2Frame(out fType, out fFlags, out fSid, out fLen);

                    if (fType == 0x4) // SETTINGS
                    {
                        if ((fFlags & 0x1) == 0)
                        {
                            ApplyPeerH2Settings(fPayload, fLen);
                            SendH2FrameDirect(0x4, 0x1, 0, null, 0, 0);
                        }
                    }
                    else if (fType == 0x8) // WINDOW_UPDATE
                    {
                        if (fLen >= 4)
                        {
                            int inc = (int)(ReadUInt32Be(fPayload, 0) & 0x7FFFFFFFu);
                            ApplyPeerH2WindowUpdate(fSid, inc);
                        }
                    }
                    else if (fType == 0x6 && (fFlags & 0x1) == 0 && fLen == 8) // PING
                    {
                        SendH2FrameDirect(0x6, 0x1, 0, fPayload, 0, 8);
                    }
                    else if (fType == 0x1 && fSid == 1) // HEADERS on stream 1
                    {
                        int status = ParseHpackStatusCode(fPayload, fLen);
                        if (status != 200)
                            throw new IOException("MASQUE H2 CONNECT status=" + status);
                        return;
                    }
                    else if (fType == 0x3 && fSid == 1)
                    {
                        throw new IOException("MASQUE H2 RST_STREAM on CONNECT");
                    }
                    else if (fType == 0x7)
                    {
                        throw new IOException("MASQUE H2 GOAWAY on CONNECT");
                    }
                }
            }

            private void ApplyPeerH2Settings(byte[] payload, int len)
            {
                if (payload == null || len < 6) return;
                for (int i = 0; i + 6 <= len; i += 6)
                {
                    int id = ((payload[i] & 0xFF) << 8) | (payload[i + 1] & 0xFF);
                    uint val = ReadUInt32Be(payload, i + 2);
                    if (id == 0x4) // INITIAL_WINDOW_SIZE
                    {
                        lock (_txQueueLock)
                        {
                            long delta = (long)val - _peerInitialStreamWindow;
                            _peerInitialStreamWindow = (long)val;
                            _h2StreamSendWnd += delta;
                            Monitor.PulseAll(_txQueueLock);
                        }
                    }
                    else if (id == 0x5 && val >= 16384u && val <= 16777215u) // MAX_FRAME_SIZE
                    {
                        Volatile.Write(ref _h2MaxFrameSize, (int)Math.Min(val, 65536u));
                    }
                }
            }

            private void ApplyPeerH2WindowUpdate(int sid, int inc)
            {
                if (inc <= 0) return;
                lock (_txQueueLock)
                {
                    if (sid == 0) _h2ConnSendWnd += inc;
                    else if (sid == 1) _h2StreamSendWnd += inc;
                    Monitor.PulseAll(_txQueueLock);
                }
            }

            private static int QuicVarIntSize(ulong value)
            {
                if (value < 64UL) return 1;
                if (value < 16384UL) return 2;
                if (value < 1073741824UL) return 4;
                return 8;
            }

            public void SendIpPacket(byte[] ipv4, int offset, int length)
            {
                if (Volatile.Read(ref _open) == 0)
                    throw new IOException("MASQUE H2 carrier closed");
                if (ipv4 == null || length <= 0) return;

                lock (_txQueueLock)
                {
                    long waitStart = 0L;
                    while (Volatile.Read(ref _open) != 0 && _txDataCount >= TxDataQueueCapacity)
                    {
                        long now = _owner.GetNowMs();
                        if (waitStart == 0L) waitStart = now;
                        else if (now - waitStart > 4000L)
                            throw new IOException("MASQUE H2 outbound TX queue timeout");
                        Monitor.Wait(_txQueueLock, 25);
                    }
                    if (Volatile.Read(ref _open) == 0)
                        throw new IOException("MASQUE H2 carrier closed");

                    _txDataRing[_txDataTail].Data = ipv4;
                    _txDataRing[_txDataTail].Offset = offset;
                    _txDataRing[_txDataTail].Length = length;
                    _txDataTail = (_txDataTail + 1) & (TxDataQueueCapacity - 1);
                    _txDataCount++;
                    _txQueuedBytes += length;
                    Monitor.Pulse(_txQueueLock);
                }
                Interlocked.Exchange(ref _lastActivityMs, _owner.GetNowMs());
            }

            public void SendIpPackets(byte[][] packets, int count)
            {
                if (packets == null || count <= 0) return;
                if (Volatile.Read(ref _open) == 0)
                    throw new IOException("MASQUE H2 carrier closed");

                int idx = 0;
                while (idx < count)
                {
                    lock (_txQueueLock)
                    {
                        long waitStart = 0L;
                        while (Volatile.Read(ref _open) != 0 && _txDataCount >= TxDataQueueCapacity)
                        {
                            long now = _owner.GetNowMs();
                            if (waitStart == 0L) waitStart = now;
                            else if (now - waitStart > 4000L)
                                throw new IOException("MASQUE H2 outbound TX queue timeout");
                            Monitor.Wait(_txQueueLock, 25);
                        }
                        if (Volatile.Read(ref _open) == 0)
                            throw new IOException("MASQUE H2 carrier closed");

                        while (idx < count && _txDataCount < TxDataQueueCapacity)
                        {
                            byte[] pkt = packets[idx++];
                            if (pkt == null || pkt.Length == 0) continue;
                            _txDataRing[_txDataTail].Data = pkt;
                            _txDataRing[_txDataTail].Offset = 0;
                            _txDataRing[_txDataTail].Length = pkt.Length;
                            _txDataTail = (_txDataTail + 1) & (TxDataQueueCapacity - 1);
                            _txDataCount++;
                            _txQueuedBytes += pkt.Length;
                        }
                        Monitor.Pulse(_txQueueLock);
                    }
                }
                Interlocked.Exchange(ref _lastActivityMs, _owner.GetNowMs());
            }

            public bool TryEnqueueIpPacketNonBlocking(byte[] ipv4, int offset, int length, bool deferSignal)
            {
                if (Volatile.Read(ref _open) == 0 || ipv4 == null || length <= 0)
                    return false;

                lock (_txQueueLock)
                {
                    if (Volatile.Read(ref _open) == 0 || _txDataCount >= TxDataQueueCapacity)
                        return false;
                    _txDataRing[_txDataTail].Data = ipv4;
                    _txDataRing[_txDataTail].Offset = offset;
                    _txDataRing[_txDataTail].Length = length;
                    _txDataTail = (_txDataTail + 1) & (TxDataQueueCapacity - 1);
                    _txDataCount++;
                    _txQueuedBytes += length;
                    if (!deferSignal)
                    {
                        Monitor.Pulse(_txQueueLock);
                    }
                    return true;
                }
            }

            public void SignalTx()
            {
                if (Volatile.Read(ref _open) == 0) return;
                lock (_txQueueLock)
                {
                    Monitor.Pulse(_txQueueLock);
                }
            }

            private void EnqueueWindowUpdate(int delta)
            {
                if (delta <= 0 || Volatile.Read(ref _open) == 0) return;
                Interlocked.Add(ref _pendingTxWindowUpdateDelta, delta);
                SignalTx();
            }

            private void EnqueueControlFrame(byte type, byte flags, int sid, byte[] payload, int off, int len)
            {
                if (Volatile.Read(ref _open) == 0) return;
                byte[] frame = new byte[9 + len];
                frame[0] = (byte)((len >> 16) & 0xFF);
                frame[1] = (byte)((len >> 8) & 0xFF);
                frame[2] = (byte)(len & 0xFF);
                frame[3] = type;
                frame[4] = flags;
                frame[5] = (byte)((sid >> 24) & 0x7F);
                frame[6] = (byte)((sid >> 16) & 0xFF);
                frame[7] = (byte)((sid >> 8) & 0xFF);
                frame[8] = (byte)(sid & 0xFF);
                if (len > 0 && payload != null)
                {
                    Buffer.BlockCopy(payload, off, frame, 9, len);
                }

                lock (_txQueueLock)
                {
                    if (Volatile.Read(ref _open) == 0) return;
                    if (_txCtrlQueue.Count < TxCtrlQueueCapacity)
                    {
                        _txCtrlQueue.Enqueue(frame);
                        Monitor.Pulse(_txQueueLock);
                    }
                }
            }

            private void SendH2FrameDirect(byte type, byte flags, int sid, byte[] payload, int off, int len)
            {
                byte[] frame = new byte[9 + len];
                frame[0] = (byte)((len >> 16) & 0xFF);
                frame[1] = (byte)((len >> 8) & 0xFF);
                frame[2] = (byte)(len & 0xFF);
                frame[3] = type;
                frame[4] = flags;
                frame[5] = (byte)((sid >> 24) & 0x7F);
                frame[6] = (byte)((sid >> 16) & 0xFF);
                frame[7] = (byte)((sid >> 8) & 0xFF);
                frame[8] = (byte)(sid & 0xFF);
                if (len > 0 && payload != null)
                {
                    Buffer.BlockCopy(payload, off, frame, 9, len);
                }
                lock (_writeLock)
                {
                    if (Volatile.Read(ref _open) == 0) return;
                    SendPlainEncryptedLocked(frame, 0, frame.Length);
                }
            }

            private void TxLoop()
            {
                long fcBlockedSinceMs = 0L;
                int maxTlsRecordPlain = (int)Math.Max(1400u, Math.Min(16384u, _streamSizes.cbMaximumMessage));

                try
                {
                    while (Volatile.Read(ref _open) != 0)
                    {
                        // 1. Highest priority: coalesced inbound H2 WINDOW_UPDATE credit (Stream 0 + Stream 1)
                        int wuDelta = Interlocked.Exchange(ref _pendingTxWindowUpdateDelta, 0);
                        if (wuDelta > 0)
                        {
                            Array.Clear(_txWuScratch, 0, 26);
                            _txWuScratch[2] = 4;
                            _txWuScratch[3] = 0x08;
                            WriteUInt32Be(_txWuScratch, 9, (uint)wuDelta);
                            _txWuScratch[15] = 4;
                            _txWuScratch[16] = 0x08;
                            _txWuScratch[21] = 1;
                            WriteUInt32Be(_txWuScratch, 22, (uint)wuDelta);
                            SendPlainEncryptedTx(_txWuScratch, 0, 26);
                            continue;
                        }

                        // 2. High priority: queued H2 control frames (SETTINGS ACK, PING, PING ACK)
                        byte[] ctrlFrame = null;
                        int packedPayload = 0;

                        lock (_txQueueLock)
                        {
                            if (Volatile.Read(ref _open) == 0) return;

                            if (_txCtrlQueue.Count > 0)
                            {
                                ctrlFrame = _txCtrlQueue.Dequeue();
                            }
                            else if (_txDataCount == 0)
                            {
                                if (Volatile.Read(ref _pendingTxWindowUpdateDelta) > 0)
                                    continue;
                                fcBlockedSinceMs = 0L;
                                Monitor.Wait(_txQueueLock, 5000);
                                continue;
                            }
                            else
                            {
                                TxIpItem first = _txDataRing[_txDataHead];
                                int firstCapLen = 1 + QuicVarIntSize((ulong)first.Length) + first.Length;
                                long availWnd = Math.Min(_h2ConnSendWnd, _h2StreamSendWnd);

                                if (availWnd < firstCapLen)
                                {
                                    if (Volatile.Read(ref _pendingTxWindowUpdateDelta) > 0 || _txCtrlQueue.Count > 0)
                                        continue;
                                    long nowMs = _owner.GetNowMs();
                                    if (fcBlockedSinceMs == 0L) fcBlockedSinceMs = nowMs;
                                    else if ((nowMs - fcBlockedSinceMs) >= CarrierWriteStallTimeoutMs)
                                        return; // H2 outbound flow-control wedged > 8s -> recycle carrier
                                    Monitor.Wait(_txQueueLock, 25);
                                    continue;
                                }

                                fcBlockedSinceMs = 0L;
                                int peerFrameCap = Math.Min(16384, Volatile.Read(ref _h2MaxFrameSize));
                                // Fit 9-byte H2 frame header + coalesced capsules cleanly inside 1 Schannel TLS record!
                                int singleRecordCap = Math.Max(1400, Math.Min(peerFrameCap, maxTlsRecordPlain - 9));
                                int budget = (int)Math.Min((long)singleRecordCap, availWnd);
                                int hardMax = (int)Math.Min((long)peerFrameCap, availWnd);

                                int outPos = 9;
                                while (_txDataCount > 0)
                                {
                                    TxIpItem item = _txDataRing[_txDataHead];
                                    int capLen = 1 + QuicVarIntSize((ulong)item.Length) + item.Length;
                                    if (packedPayload > 0 && packedPayload + capLen > budget)
                                        break;
                                    if (packedPayload == 0 && capLen > peerFrameCap)
                                    {
                                        // Drop invalid oversized IPv4 packet (> peerFrameCap) cleanly without stalling queue
                                        _txDataRing[_txDataHead] = default(TxIpItem);
                                        _txDataHead = (_txDataHead + 1) & (TxDataQueueCapacity - 1);
                                        _txDataCount--;
                                        _txQueuedBytes = Math.Max(0, _txQueuedBytes - item.Length);
                                        continue;
                                    }
                                    if (packedPayload == 0 && capLen > hardMax)
                                    {
                                        // H2 send window is temporarily smaller than next capsule; wait for WINDOW_UPDATE
                                        break;
                                    }

                                    _txDataRing[_txDataHead] = default(TxIpItem);
                                    _txDataHead = (_txDataHead + 1) & (TxDataQueueCapacity - 1);
                                    _txDataCount--;
                                    _txQueuedBytes = Math.Max(0, _txQueuedBytes - item.Length);

                                    outPos += EncodeQuicVarInt(0UL, _txCoalesceBuf, outPos);
                                    outPos += EncodeQuicVarInt((ulong)item.Length, _txCoalesceBuf, outPos);
                                    Buffer.BlockCopy(item.Data, item.Offset, _txCoalesceBuf, outPos, item.Length);
                                    outPos += item.Length;
                                    packedPayload += capLen;
                                }

                                if (packedPayload > 0)
                                {
                                    _h2ConnSendWnd -= packedPayload;
                                    _h2StreamSendWnd -= packedPayload;
                                    Monitor.PulseAll(_txQueueLock);
                                }
                            }
                        }

                        if (ctrlFrame != null)
                        {
                            SendPlainEncryptedTx(ctrlFrame, 0, ctrlFrame.Length);
                            continue;
                        }

                        if (packedPayload > 0)
                        {
                            _txCoalesceBuf[0] = (byte)((packedPayload >> 16) & 0xFF);
                            _txCoalesceBuf[1] = (byte)((packedPayload >> 8) & 0xFF);
                            _txCoalesceBuf[2] = (byte)(packedPayload & 0xFF);
                            _txCoalesceBuf[3] = 0x00; // DATA
                            _txCoalesceBuf[4] = 0x00; // flags
                            _txCoalesceBuf[5] = 0x00;
                            _txCoalesceBuf[6] = 0x00;
                            _txCoalesceBuf[7] = 0x00;
                            _txCoalesceBuf[8] = 0x01; // stream 1
                            SendPlainEncryptedTx(_txCoalesceBuf, 0, 9 + packedPayload);
                        }
                    }
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _writeInFlightSinceMs, 0L);
                    Close();
                    _owner.OnCarrierClosed(this);
                    ReleaseResourceRef();
                }
            }

            private void SendPlainEncryptedTx(byte[] plain, int off, int len)
            {
                Interlocked.Exchange(ref _writeInFlightSinceMs, Math.Max(1L, _owner.GetNowMs()));
                try
                {
                    lock (_writeLock)
                    {
                        if (Volatile.Read(ref _open) == 0)
                            throw new IOException("MASQUE H2 carrier closed");
                        SendPlainEncryptedLocked(plain, off, len);
                    }
                }
                finally
                {
                    Interlocked.Exchange(ref _writeInFlightSinceMs, 0L);
                }
            }

            private void SendPlainEncryptedLocked(byte[] plain, int off, int len)
            {
                int maxChunk = Math.Min(16384, (int)_streamSizes.cbMaximumMessage);
                int hdrSize = (int)_streamSizes.cbHeader;
                int trlSize = (int)_streamSizes.cbTrailer;

                int pos = off;
                int end = off + len;
                while (pos < end)
                {
                    int take = Math.Min(maxChunk, end - pos);
                    int needed = hdrSize + take + trlSize;
                    if (_txEncScratch.Length < needed)
                    {
                        if (_txEncScratchPin.IsAllocated) _txEncScratchPin.Free();
                        _txEncScratch = new byte[needed];
                        _txEncScratchPin = GCHandle.Alloc(_txEncScratch, GCHandleType.Pinned);
                        _txEncScratchPtr = _txEncScratchPin.AddrOfPinnedObject();
                    }
                    Buffer.BlockCopy(plain, pos, _txEncScratch, hdrSize, take);

                    long baseAddr = _txEncScratchPtr.ToInt64();
                    _txSecBufs[0].cbBuffer = hdrSize;
                    _txSecBufs[0].BufferType = NativeSchannel.SECBUFFER_STREAM_HEADER;
                    _txSecBufs[0].pvBuffer = _txEncScratchPtr;

                    _txSecBufs[1].cbBuffer = take;
                    _txSecBufs[1].BufferType = NativeSchannel.SECBUFFER_DATA;
                    _txSecBufs[1].pvBuffer = new IntPtr(baseAddr + hdrSize);

                    _txSecBufs[2].cbBuffer = trlSize;
                    _txSecBufs[2].BufferType = NativeSchannel.SECBUFFER_STREAM_TRAILER;
                    _txSecBufs[2].pvBuffer = new IntPtr(baseAddr + hdrSize + take);

                    _txSecBufs[3].cbBuffer = 0;
                    _txSecBufs[3].BufferType = NativeSchannel.SECBUFFER_EMPTY;
                    _txSecBufs[3].pvBuffer = IntPtr.Zero;

                    NativeSchannel.SecBufferDesc desc = new NativeSchannel.SecBufferDesc
                    {
                        ulVersion = NativeSchannel.SECBUFFER_VERSION,
                        cBuffers = 4,
                        pBuffers = _txSecBufsPtr
                    };

                    int rc = NativeSchannel.EncryptMessage(ref _hCtx, 0, ref desc, 0);
                    if (rc != 0)
                        throw new IOException("EncryptMessage failed: 0x" + rc.ToString("X8"));

                    int encLen = _txSecBufs[0].cbBuffer + _txSecBufs[1].cbBuffer + _txSecBufs[2].cbBuffer;
                    SendAllRaw(_sock, _txEncScratch, 0, encLen);
                    pos += take;
                }
            }

            private void FillPlainBuffer()
            {
                while (_plainLen == 0)
                {
                    if (_tlsRxLen > 0)
                    {
                        _rxSecBufs[0].cbBuffer = _tlsRxLen;
                        _rxSecBufs[0].BufferType = NativeSchannel.SECBUFFER_DATA;
                        _rxSecBufs[0].pvBuffer = _tlsRxBufPtr;

                        _rxSecBufs[1].cbBuffer = 0;
                        _rxSecBufs[1].BufferType = NativeSchannel.SECBUFFER_EMPTY;
                        _rxSecBufs[1].pvBuffer = IntPtr.Zero;

                        _rxSecBufs[2].cbBuffer = 0;
                        _rxSecBufs[2].BufferType = NativeSchannel.SECBUFFER_EMPTY;
                        _rxSecBufs[2].pvBuffer = IntPtr.Zero;

                        _rxSecBufs[3].cbBuffer = 0;
                        _rxSecBufs[3].BufferType = NativeSchannel.SECBUFFER_EMPTY;
                        _rxSecBufs[3].pvBuffer = IntPtr.Zero;

                        NativeSchannel.SecBufferDesc desc = new NativeSchannel.SecBufferDesc
                        {
                            ulVersion = NativeSchannel.SECBUFFER_VERSION,
                            cBuffers = 4,
                            pBuffers = _rxSecBufsPtr
                        };
                        uint qop;
                        int rc = NativeSchannel.DecryptMessage(ref _hCtx, ref desc, 0, out qop);

                        if (rc == NativeSchannel.SEC_E_OK || rc == NativeSchannel.SEC_I_RENEGOTIATE)
                        {
                            IntPtr dataPtr = IntPtr.Zero;
                            int dataLen = 0;
                            IntPtr extraPtr = IntPtr.Zero;
                            int extraLen = 0;

                            for (int i = 0; i < 4; i++)
                            {
                                int bt = _rxSecBufs[i].BufferType;
                                int cb = _rxSecBufs[i].cbBuffer;
                                if (bt == NativeSchannel.SECBUFFER_DATA && cb > 0)
                                {
                                    dataPtr = _rxSecBufs[i].pvBuffer;
                                    dataLen = cb;
                                }
                                else if (bt == NativeSchannel.SECBUFFER_EXTRA && cb > 0)
                                {
                                    extraPtr = _rxSecBufs[i].pvBuffer;
                                    extraLen = cb;
                                }
                            }

                            long rxBase = _tlsRxBufPtr.ToInt64();
                            if (dataLen > 0 && dataPtr != IntPtr.Zero)
                            {
                                if (_plainBuf.Length < dataLen)
                                    _plainBuf = new byte[dataLen];
                                long dataOff = dataPtr.ToInt64() - rxBase;
                                if (dataOff >= 0 && dataOff + dataLen <= _tlsRxBuf.Length)
                                {
                                    Buffer.BlockCopy(_tlsRxBuf, (int)dataOff, _plainBuf, 0, dataLen);
                                }
                                else
                                {
                                    Marshal.Copy(dataPtr, _plainBuf, 0, dataLen);
                                }
                                _plainOff = 0;
                                _plainLen = dataLen;
                            }

                            if (extraLen > 0 && extraPtr != IntPtr.Zero)
                            {
                                long offsetInRx = extraPtr.ToInt64() - rxBase;
                                if (offsetInRx >= 0 && offsetInRx + extraLen <= _tlsRxBuf.Length)
                                {
                                    Buffer.BlockCopy(_tlsRxBuf, (int)offsetInRx, _tlsRxBuf, 0, extraLen);
                                }
                                else
                                {
                                    byte[] tmp = new byte[extraLen];
                                    Marshal.Copy(extraPtr, tmp, 0, extraLen);
                                    Buffer.BlockCopy(tmp, 0, _tlsRxBuf, 0, extraLen);
                                }
                                _tlsRxLen = extraLen;
                            }
                            else
                            {
                                _tlsRxLen = 0;
                            }

                            if (rc == NativeSchannel.SEC_I_RENEGOTIATE)
                            {
                                HandleRenegotiate();
                            }
                            if (_plainLen > 0) return;
                            continue;
                        }

                        if (rc == NativeSchannel.SEC_I_CONTEXT_EXPIRED)
                            throw new EndOfStreamException("TLS close_notify");

                        if (rc != NativeSchannel.SEC_E_INCOMPLETE_MESSAGE)
                            throw new IOException("DecryptMessage failed: 0x" + rc.ToString("X8"));
                    }

                    if (_tlsRxLen >= _tlsRxBuf.Length)
                    {
                        if (_tlsRxBuf.Length >= MaxTlsRxBufBytes)
                            throw new IOException("TLS RX buffer exceeded cap (" + MaxTlsRxBufBytes + ")");
                        int nextLen = Math.Min(MaxTlsRxBufBytes, _tlsRxBuf.Length * 2);
                        byte[] bigger = new byte[nextLen];
                        Buffer.BlockCopy(_tlsRxBuf, 0, bigger, 0, _tlsRxLen);
                        if (_tlsRxBufPin.IsAllocated) _tlsRxBufPin.Free();
                        _tlsRxBuf = bigger;
                        _tlsRxBufPin = GCHandle.Alloc(_tlsRxBuf, GCHandleType.Pinned);
                        _tlsRxBufPtr = _tlsRxBufPin.AddrOfPinnedObject();
                    }

                    int n = _sock.Receive(_tlsRxBuf, _tlsRxLen, _tlsRxBuf.Length - _tlsRxLen, SocketFlags.None);
                    if (n <= 0) throw new EndOfStreamException("MASQUE carrier socket EOF");
                    _tlsRxLen += n;
                }
            }

            private void HandleRenegotiate()
            {
                bool hasCtx = true;
                lock (_writeLock)
                {
                    RunSchannelClientHandshake(
                        _sock, ref _hCred, ref _hCtx, ref hasCtx, _tlsRxBuf, ref _tlsRxLen,
                        _noSni ? null : EdgeSni, "h2",
                        _noSni ? ClientHelloDesyncMode.NoSni : ClientHelloDesyncMode.HelloRecordSplit,
                        false);
                }
            }

            private void ReadPlainProgress(byte[] dst, ref int got, int total)
            {
                while (got < total)
                {
                    if (_plainLen == 0)
                    {
                        FillPlainBuffer();
                    }
                    int take = Math.Min(total - got, _plainLen);
                    Buffer.BlockCopy(_plainBuf, _plainOff, dst, got, take);
                    _plainOff += take;
                    _plainLen -= take;
                    got += take;
                }
            }

            private byte[] ReadH2Frame(out byte type, out byte flags, out int sid, out int len)
            {
                if (!_h2ReadingPayload)
                {
                    ReadPlainProgress(_h2HdrScratch, ref _h2HdrGot, 9);
                    _h2FrameLen = ((_h2HdrScratch[0] & 0xFF) << 16) | ((_h2HdrScratch[1] & 0xFF) << 8) | (_h2HdrScratch[2] & 0xFF);
                    _h2FrameType = _h2HdrScratch[3];
                    _h2FrameFlags = _h2HdrScratch[4];
                    _h2FrameSid = ((_h2HdrScratch[5] & 0x7F) << 24) | ((_h2HdrScratch[6] & 0xFF) << 16) | ((_h2HdrScratch[7] & 0xFF) << 8) | (_h2HdrScratch[8] & 0xFF);
                    if (_h2FrameLen < 0 || _h2FrameLen > MaxH2FramePayloadBytes)
                    {
                        _h2HdrGot = 0;
                        _h2PayGot = 0;
                        _h2ReadingPayload = false;
                        throw new IOException("H2 frame length exceeds cap: " + _h2FrameLen);
                    }
                    if (_h2FrameLen == 0)
                    {
                        type = _h2FrameType;
                        flags = _h2FrameFlags;
                        sid = _h2FrameSid;
                        len = 0;
                        _h2HdrGot = 0;
                        _h2PayGot = 0;
                        return EmptyBytes;
                    }
                    if (_h2PayloadScratch.Length < _h2FrameLen)
                    {
                        int nextCap = Math.Min(MaxH2FramePayloadBytes, Math.Max(_h2FrameLen, _h2PayloadScratch.Length * 2));
                        _h2PayloadScratch = new byte[nextCap];
                    }
                    _h2PayGot = 0;
                    _h2ReadingPayload = true;
                }

                ReadPlainProgress(_h2PayloadScratch, ref _h2PayGot, _h2FrameLen);
                type = _h2FrameType;
                flags = _h2FrameFlags;
                sid = _h2FrameSid;
                len = _h2FrameLen;
                _h2HdrGot = 0;
                _h2PayGot = 0;
                _h2ReadingPayload = false;
                return _h2PayloadScratch;
            }

            private void ReadLoop()
            {
                bool awaitingPing = false;
                List<MasqueTcpTunnelStream> touchedFlows = new List<MasqueTcpTunnelStream>(8);
                byte[] pingPayload = Encoding.ASCII.GetBytes("np70ping");

                try
                {
                    while (Volatile.Read(ref _open) != 0)
                    {
                        byte fType, fFlags;
                        int fSid, fLen;
                        byte[] fPayload;
                        try
                        {
                            fPayload = ReadH2Frame(out fType, out fFlags, out fSid, out fLen);
                        }
                        catch (SocketException se)
                        {
                            if (se.SocketErrorCode == SocketError.TimedOut)
                            {
                                if (!awaitingPing)
                                {
                                    awaitingPing = true;
                                    try { _sock.ReceiveTimeout = 8000; } catch { }
                                    EnqueueControlFrame(0x6, 0x0, 0, pingPayload, 0, 8);
                                    continue;
                                }
                            }
                            throw;
                        }

                        if (awaitingPing)
                        {
                            awaitingPing = false;
                            try { _sock.ReceiveTimeout = 18000; } catch { }
                        }

                        switch (fType)
                        {
                            case 0x0: // DATA
                                if (fSid != 1) break;
                                if (fLen > 0)
                                {
                                    RecordRxBytes(fLen, _owner.GetNowMs());
                                    _h2PendingRxCredit += fLen;
                                    if (_h2PendingRxCredit >= H2WindowReplenishBatch ||
                                        (_h2PendingRxCredit >= 32768 && _plainLen == 0 && _tlsRxLen == 0))
                                    {
                                        int credit = _h2PendingRxCredit;
                                        _h2PendingRxCredit = 0;
                                        EnqueueWindowUpdate(credit);
                                    }
                                    AppendCapsuleChunk(fPayload, fLen);
                                    touchedFlows.Clear();
                                    bool anyEnqueuedTx = false;
                                    DrainCapsules(touchedFlows, ref anyEnqueuedTx);
                                    if (touchedFlows.Count > 0)
                                    {
                                        for (int i = 0; i < touchedFlows.Count; i++)
                                        {
                                            touchedFlows[i].FlushPendingAck(true);
                                        }
                                        anyEnqueuedTx = true;
                                    }
                                    if (anyEnqueuedTx)
                                    {
                                        SignalTx();
                                    }
                                }
                                if ((fFlags & 0x1) != 0)
                                {
                                    return; // END_STREAM
                                }
                                break;
                            case 0x4: // SETTINGS
                                if ((fFlags & 0x1) == 0)
                                {
                                    ApplyPeerH2Settings(fPayload, fLen);
                                    EnqueueControlFrame(0x4, 0x1, 0, null, 0, 0);
                                }
                                break;
                            case 0x6: // PING
                                if ((fFlags & 0x1) == 0 && fLen == 8)
                                {
                                    EnqueueControlFrame(0x6, 0x1, 0, fPayload, 0, 8);
                                }
                                break;
                            case 0x8: // WINDOW_UPDATE
                                if (fLen >= 4)
                                {
                                    int inc = (int)(ReadUInt32Be(fPayload, 0) & 0x7FFFFFFFu);
                                    ApplyPeerH2WindowUpdate(fSid, inc);
                                }
                                break;
                            case 0x3: // RST_STREAM
                                if (fSid == 1) return;
                                break;
                            case 0x7: // GOAWAY
                                return;
                            default:
                                break;
                        }
                    }
                }
                catch { }
                finally
                {
                    Close();
                    _owner.OnCarrierClosed(this);
                    ReleaseResourceRef();
                }
            }

            private void AppendCapsuleChunk(byte[] chunk, int len)
            {
                if (_capsuleLen == 0)
                {
                    _capsuleOff = 0;
                }
                if (_capsuleOff + _capsuleLen + len > _capsuleBuf.Length)
                {
                    if (_capsuleLen + len <= _capsuleBuf.Length)
                    {
                        Buffer.BlockCopy(_capsuleBuf, _capsuleOff, _capsuleBuf, 0, _capsuleLen);
                        _capsuleOff = 0;
                    }
                    else
                    {
                        if (_capsuleLen + len > MaxCapsuleBufBytes)
                            throw new IOException("MASQUE capsule buffer exceeded cap (" + MaxCapsuleBufBytes + ")");
                        int newCap = Math.Min(MaxCapsuleBufBytes, Math.Max(_capsuleBuf.Length * 2, _capsuleLen + len + 4096));
                        byte[] next = new byte[newCap];
                        if (_capsuleLen > 0)
                        {
                            Buffer.BlockCopy(_capsuleBuf, _capsuleOff, next, 0, _capsuleLen);
                        }
                        _capsuleBuf = next;
                        _capsuleOff = 0;
                    }
                }
                Buffer.BlockCopy(chunk, 0, _capsuleBuf, _capsuleOff + _capsuleLen, len);
                _capsuleLen += len;
            }

            internal static bool TryConsumeNextCapsule(
                byte[] buf,
                int off,
                int len,
                byte[] expectedTunnelIpv4,
                ref bool seenFramedCapsule,
                out int consumedBytes,
                out int ipv4Offset,
                out int ipv4Length,
                out bool fatalDesync)
            {
                consumedBytes = 0;
                ipv4Offset = 0;
                ipv4Length = 0;
                fatalDesync = false;
                if (buf == null || len < 2) return false;

                byte first = buf[off];

                // 1. Parse standard RFC 9297/9484 DATAGRAM capsule (type 0x00) strictly FIRST!
                if (first == 0x00)
                {
                    ulong capLenL;
                    int lenBytes;
                    if (!TryDecodeQuicVarInt(buf, off + 1, len - 1, out capLenL, out lenBytes))
                        return false;

                    int hdrLen = 1 + lenBytes;
                    if (capLenL > 65535UL)
                    {
                        fatalDesync = true;
                        return false;
                    }

                    int totalCap = hdrLen + (int)capLenL;
                    if (len < totalCap) return false;

                    seenFramedCapsule = true;
                    consumedBytes = totalCap;
                    if (capLenL >= 20UL)
                    {
                        ipv4Offset = off + hdrLen;
                        ipv4Length = (int)capLenL;
                    }
                    return true;
                }

                // 2. Legacy bare-IPv4 fallback ONLY if no RFC 9297 framed capsule has been observed yet
                //    AND header strictly matches IPv4 version/IHL/length/protocol/checksum/tunnel-IP.
                //    Guarantees 2-byte QUIC varints (0x40..0x4F) are NEVER misclassified as IPv4!
                if (!seenFramedCapsule && ((first >> 4) & 0x0F) == 4)
                {
                    int ihl = (first & 0x0F) * 4;
                    if (ihl >= 20 && ihl <= 60 && len >= ihl)
                    {
                        int total = ((buf[off + 2] & 0xFF) << 8) | (buf[off + 3] & 0xFF);
                        byte proto = buf[off + 9];
                        bool dstMatches = expectedTunnelIpv4 != null && expectedTunnelIpv4.Length == 4 &&
                            buf[off + 16] == expectedTunnelIpv4[0] &&
                            buf[off + 17] == expectedTunnelIpv4[1] &&
                            buf[off + 18] == expectedTunnelIpv4[2] &&
                            buf[off + 19] == expectedTunnelIpv4[3];
                        if (total >= ihl && total <= 1500 &&
                            (proto == 6 || proto == 17 || proto == 1) &&
                            dstMatches &&
                            IpChecksum(buf, off, ihl) == 0)
                        {
                            if (len < total) return false;
                            consumedBytes = total;
                            ipv4Offset = off;
                            ipv4Length = total;
                            return true;
                        }
                    }
                }

                // 3. Parse general RFC 9297 QUIC varint capsule (including 2-byte varints 0x40..0x7F)
                ulong capType;
                int typeLen;
                if (!TryDecodeQuicVarInt(buf, off, len, out capType, out typeLen))
                    return false;

                ulong genLenL;
                int genLenBytes;
                if (!TryDecodeQuicVarInt(buf, off + typeLen, len - typeLen, out genLenL, out genLenBytes))
                    return false;

                int genHdrLen = typeLen + genLenBytes;
                if (genLenL > 65535UL)
                {
                    fatalDesync = true;
                    return false;
                }

                int genTotalCap = genHdrLen + (int)genLenL;
                if (len < genTotalCap) return false;

                seenFramedCapsule = true;
                consumedBytes = genTotalCap;
                if (capType == 0UL && genLenL >= 20UL)
                {
                    ipv4Offset = off + genHdrLen;
                    ipv4Length = (int)genLenL;
                }
                return true;
            }

            private void DrainCapsules(List<MasqueTcpTunnelStream> touchedFlows, ref bool anyEnqueuedTx)
            {
                while (_capsuleLen >= 2)
                {
                    int consumed, ipOff, ipLen;
                    bool fatalDesync;
                    if (!TryConsumeNextCapsule(
                        _capsuleBuf, _capsuleOff, _capsuleLen, _tunnelIpv4,
                        ref _seenFramedCapsule, out consumed, out ipOff, out ipLen, out fatalDesync))
                    {
                        if (fatalDesync)
                        {
                            _capsuleOff = 0;
                            _capsuleLen = 0;
                        }
                        return;
                    }

                    if (ipLen >= 20)
                    {
                        _owner.DispatchInboundIpv4(this, _capsuleBuf, ipOff, ipLen, touchedFlows, ref anyEnqueuedTx);
                    }
                    _capsuleOff += consumed;
                    _capsuleLen -= consumed;
                }
                if (_capsuleLen == 0)
                {
                    _capsuleOff = 0;
                    if (_capsuleBuf != null && _capsuleBuf.Length > 65536)
                    {
                        _capsuleBuf = new byte[65536];
                    }
                }
            }

            public void Dispose()
            {
                Close();
            }

            public void Close()
            {
                Interlocked.Exchange(ref _open, 0);
                lock (_txQueueLock)
                {
                    Array.Clear(_txDataRing, 0, _txDataRing.Length);
                    _txDataHead = 0;
                    _txDataTail = 0;
                    _txDataCount = 0;
                    _txQueuedBytes = 0;
                    _txCtrlQueue.Clear();
                    Monitor.PulseAll(_txQueueLock);
                }
                try { _sock.Close(); } catch { }

                if (Interlocked.Exchange(ref _ownerReleased, 1) == 0)
                {
                    ReleaseResourceRef();
                }
            }

            private void ReleaseResourceRef()
            {
                if (Interlocked.Decrement(ref _resourceRefCount) == 0)
                {
                    lock (_writeLock)
                    {
                        FreePinnedHandlesOnly();
                        if (_hasCtx)
                        {
                            _hasCtx = false;
                            try { NativeSchannel.DeleteSecurityContext(ref _hCtx); } catch { }
                        }
                        if (_hasCred)
                        {
                            _hasCred = false;
                            try { NativeSchannel.FreeCredentialsHandle(ref _hCred); } catch { }
                        }
                        _tlsRxBuf = null;
                        _plainBuf = null;
                        _capsuleBuf = null;
                        _txEncScratch = null;
                        _h2PayloadScratch = null;
                    }
                }
            }
        }

        // =========================================================================
        // High-Throughput Userspace TCP Stream over MASQUE H2 (1 MB Ring, WS=7)
        // =========================================================================

        private sealed class TxSeg
        {
            public readonly uint Seq;
            public readonly byte[] Payload;
            public readonly byte Flags;
            public long LastSentMs;
            public int Retries;

            public TxSeg(uint seq, byte[] payload, byte flags, long sentMs)
            {
                Seq = seq;
                Payload = payload;
                Flags = flags;
                LastSentMs = sentMs;
            }

            public uint EndSeq
            {
                get
                {
                    uint len = Payload != null ? (uint)Payload.Length : 0u;
                    if ((Flags & 0x02) != 0) len++;
                    if ((Flags & 0x01) != 0) len++;
                    return unchecked(Seq + len);
                }
            }
        }

        private sealed class OooSeg
        {
            public readonly uint Seq;
            public readonly byte[] Data;
            public OooSeg(uint seq, byte[] data) { Seq = seq; Data = data; }
        }

        internal sealed class MasqueTcpTunnelStream : Stream, IAbortableStream
        {
            private readonly WarpMasqueH2Client _owner;
            internal readonly H2Carrier Carrier;
            private readonly byte[] _srcIp;
            private readonly byte[] _dstIp;
            private readonly ushort _srcPort;
            private readonly ushort _dstPort;
            internal readonly ulong FlowKey;

            private readonly object _lock = new object();
            private byte[] _rxRing;
            private int _rxHead;
            private int _rxTail;
            private int _rxCount;
            private int _lastAdvertisedFree = FlowRxRingCapacity;

            private readonly List<OooSeg> _rxOoo = new List<OooSeg>(16);
            private int _rxOooBytes;
            private readonly LinkedList<TxSeg> _txUnacked = new LinkedList<TxSeg>();

            private uint _synSeq;
            private uint _sndUna;
            private uint _sndNxt;
            private uint _rcvNxt;
            private uint _peerTsVal;
            private bool _hasPeerTs;
            private bool _peerHasWndScale;
            private int _peerWndScale = 1;
            private long _peerAdvWnd = 65535L;
            private int _effectiveMaxSeg = FlowMaxTxSegPayload;
            private int _dupAckCount;
            private int _unackedRxSegs;
            private bool _synAcked;
            private bool _rxEof;
            private bool _finSent;
            private bool _hasFinSeq;
            private uint _finSeq;
            private bool _closed;
            private int _readTimeoutMs = Timeout.Infinite;
            private int _writeTimeoutMs = Timeout.Infinite;

            private long _lastActivityMs;
            private int _carrierCountReleased;
            private int _reapedFlag;

            public MasqueTcpTunnelStream(
                WarpMasqueH2Client owner,
                H2Carrier carrier,
                byte[] srcIp,
                byte[] dstIp,
                uint dstIpHostOrder,
                ushort srcPort,
                ushort dstPort)
            {
                _owner = owner;
                Carrier = carrier;
                _srcIp = srcIp;
                _dstIp = dstIp;
                _srcPort = srcPort;
                _dstPort = dstPort;
                FlowKey = MakeFlowKey(dstIpHostOrder, dstPort, srcPort);

                _rxRing = owner.RentRxRing();
                uint isn = owner.NextInitialSeqNum();
                _synSeq = isn;
                _sndUna = isn;
                _sndNxt = isn;
                _lastActivityMs = owner.GetNowMs();
            }

            public override bool CanRead { get { return true; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return true; } }
            public override bool CanTimeout { get { return true; } }
            public override long Length { get { throw new NotSupportedException(); } }
            public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
            public override int ReadTimeout { get { return _readTimeoutMs; } set { _readTimeoutMs = value; } }
            public override int WriteTimeout { get { return _writeTimeoutMs; } set { _writeTimeoutMs = value; } }
            public override void Flush() { }
            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void SetLength(long value) { throw new NotSupportedException(); }

            internal void ReleaseCarrierSlotOnce()
            {
                if (Interlocked.Exchange(ref _carrierCountReleased, 1) == 0)
                {
                    if (Carrier != null)
                    {
                        Carrier.DecrementFlowCount(_owner.GetNowMs());
                    }
                }
            }

            internal bool TryMarkReaped()
            {
                return Interlocked.Exchange(ref _reapedFlag, 1) == 0;
            }

            internal bool ShouldReapIdle(long nowMs)
            {
                long last = Interlocked.Read(ref _lastActivityMs);
                long idleMs = nowMs - last;
                if (idleMs < FlowHalfClosedTimeoutMs) return false;

                lock (_lock)
                {
                    long lockedIdle = nowMs - Interlocked.Read(ref _lastActivityMs);
                    if (lockedIdle < FlowHalfClosedTimeoutMs) return false;
                    if (_closed) return true;
                    if ((_rxEof || _finSent || !_synAcked) && lockedIdle >= FlowHalfClosedTimeoutMs) return true;
                    return lockedIdle >= FlowIdleTimeoutMs;
                }
            }

            private byte[] DetachRxRingLocked()
            {
                byte[] ring = _rxRing;
                _rxRing = null;
                _rxHead = 0;
                _rxTail = 0;
                _rxCount = 0;
                return ring;
            }

            public bool PerformHandshake(int timeoutMs, CancellationToken ct)
            {
                byte[] synPkt;
                lock (_lock)
                {
                    if (_closed) return false;
                    synPkt = BuildSegmentLocked(_synSeq, null, 0, 0, 0x02, true);
                    _sndNxt = unchecked(_synSeq + 1u);
                    Interlocked.Exchange(ref _lastActivityMs, _owner.GetNowMs());
                }

                if (Carrier != null)
                {
                    Carrier.SendIpPacket(synPkt, 0, synPkt.Length);
                }

                long deadline = Stopwatch.GetTimestamp() + (long)((timeoutMs / 1000.0) * Stopwatch.Frequency);
                int retries = 0;
                while (true)
                {
                    byte[] retrySyn = null;
                    lock (_lock)
                    {
                        if (_synAcked && !_closed) return true;
                        if (_rxEof || _closed || ct.IsCancellationRequested || Carrier == null || !Carrier.IsOpen)
                            return false;

                        int rem = RemainingMs(deadline);
                        if (rem <= 0) return false;

                        Monitor.Wait(_lock, Math.Min(rem, 300));
                        if (_synAcked && !_closed) return true;
                        if (_rxEof || _closed || ct.IsCancellationRequested || !Carrier.IsOpen)
                            return false;

                        if (retries < 3)
                        {
                            retries++;
                            retrySyn = BuildSegmentLocked(_synSeq, null, 0, 0, 0x02, true);
                        }
                    }

                    if (retrySyn != null)
                    {
                        try { Carrier.SendIpPacket(retrySyn, 0, retrySyn.Length); }
                        catch { return false; }
                    }
                }
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                if (buffer == null) throw new ArgumentNullException("buffer");
                if (offset < 0 || count < 0 || offset + count > buffer.Length) throw new ArgumentOutOfRangeException("count");
                if (count == 0) return 0;

                long deadline = _readTimeoutMs > 0
                    ? Stopwatch.GetTimestamp() + (long)((_readTimeoutMs / 1000.0) * Stopwatch.Frequency)
                    : 0L;

                int copied = 0;
                byte[] windowAckPkt = null;
                byte[] ringToReturn = null;
                int prevAdvFree = 0;
                int prevUnackedSegs = 0;

                lock (_lock)
                {
                    while (_rxCount == 0 && !_rxEof && !_closed)
                    {
                        if (deadline > 0)
                        {
                            int rem = RemainingMs(deadline);
                            if (rem <= 0)
                                throw new IOException("MASQUE TCP read timeout");
                            Monitor.Wait(_lock, Math.Min(rem, 250));
                        }
                        else
                        {
                            Monitor.Wait(_lock, 1000);
                        }
                    }

                    if (_rxCount == 0 || _rxRing == null)
                    {
                        if (_rxEof || _closed)
                        {
                            ringToReturn = DetachRxRingLocked();
                        }
                    }
                    else
                    {
                        copied = Math.Min(count, _rxCount);
                        int firstPart = Math.Min(copied, FlowRxRingCapacity - _rxHead);
                        Buffer.BlockCopy(_rxRing, _rxHead, buffer, offset, firstPart);
                        if (copied > firstPart)
                        {
                            Buffer.BlockCopy(_rxRing, 0, buffer, offset + firstPart, copied - firstPart);
                        }
                        _rxHead = (_rxHead + copied) % FlowRxRingCapacity;
                        _rxCount -= copied;
                        Interlocked.Exchange(ref _lastActivityMs, _owner.GetNowMs());

                        if (_rxOoo.Count > 0 && !_rxEof && !_closed && _rxRing != null)
                        {
                            DrainRxOooLocked();
                        }

                        if (_rxCount == 0 && (_rxEof || _closed))
                        {
                            ringToReturn = DetachRxRingLocked();
                        }
                        else
                        {
                            int freeNow = FlowRxRingCapacity - _rxCount;
                            if (_synAcked && !_closed &&
                                ((_lastAdvertisedFree < 262144 && freeNow >= 393216) ||
                                 (freeNow - _lastAdvertisedFree >= 131072)))
                            {
                                prevAdvFree = _lastAdvertisedFree;
                                prevUnackedSegs = _unackedRxSegs;
                                _unackedRxSegs = 0;
                                windowAckPkt = BuildSegmentLocked(_sndNxt, null, 0, 0, 0x10, false);
                            }
                        }
                    }
                }

                if (ringToReturn != null)
                {
                    _owner.ReturnRxRing(ringToReturn);
                }

                if (windowAckPkt != null && Carrier != null)
                {
                    if (!Carrier.TryEnqueueIpPacketNonBlocking(windowAckPkt, 0, windowAckPkt.Length, false))
                    {
                        lock (_lock)
                        {
                            if (!_closed)
                            {
                                if (_lastAdvertisedFree > prevAdvFree) _lastAdvertisedFree = prevAdvFree;
                                _unackedRxSegs = Math.Max(_unackedRxSegs, prevUnackedSegs + 1);
                            }
                        }
                    }
                }

                if (copied > 0)
                {
                    _owner.AddTransferredBytes(copied);
                }
                return copied;
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                if (buffer == null) throw new ArgumentNullException("buffer");
                if (offset < 0 || count < 0 || offset + count > buffer.Length) throw new ArgumentOutOfRangeException("count");
                if (count == 0) return;

                long deadline = _writeTimeoutMs > 0
                    ? Stopwatch.GetTimestamp() + (long)((_writeTimeoutMs / 1000.0) * Stopwatch.Frequency)
                    : 0L;

                int pos = offset;
                int end = offset + count;
                byte[][] batch = null;

                while (pos < end)
                {
                    int batchCount = 0;
                    byte[] singlePkt = null;

                    lock (_lock)
                    {
                        while (!_closed && !_finSent)
                        {
                            uint inFlight = unchecked(_sndNxt - _sndUna);
                            long limit = Math.Max((long)_effectiveMaxSeg * 4L, Math.Min(_peerAdvWnd, (long)FlowMaxTxInFlight));
                            if (inFlight < limit) break;

                            if (deadline > 0 && RemainingMs(deadline) <= 0)
                                throw new IOException("MASQUE TCP write timeout");
                            Monitor.Wait(_lock, 50);
                        }
                        if (_closed || _finSent)
                            throw new IOException("MASQUE TCP flow closed");

                        long nowMs = _owner.GetNowMs();
                        Interlocked.Exchange(ref _lastActivityMs, nowMs);
                        long maxLimit = Math.Max((long)_effectiveMaxSeg * 4L, Math.Min(_peerAdvWnd, (long)FlowMaxTxInFlight));

                        // Build up to 12 segments (~15 KB) per lock pass so H2Carrier coalesces them into 1 H2 DATA frame!
                        while (pos < end && batchCount < 12)
                        {
                            uint inFlight = unchecked(_sndNxt - _sndUna);
                            if (batchCount > 0 && inFlight >= maxLimit) break;

                            int chunk = Math.Min(_effectiveMaxSeg, end - pos);
                            byte[] segCopy = new byte[chunk];
                            Buffer.BlockCopy(buffer, pos, segCopy, 0, chunk);
                            uint segSeq = _sndNxt;
                            _sndNxt = unchecked(_sndNxt + (uint)chunk);
                            byte flags = (pos + chunk >= end) ? (byte)0x18 : (byte)0x10;
                            _txUnacked.AddLast(new TxSeg(segSeq, segCopy, flags, nowMs));
                            _unackedRxSegs = 0;
                            byte[] pkt = BuildSegmentLocked(segSeq, segCopy, 0, chunk, flags, false);
                            pos += chunk;

                            if (batchCount == 0 && pos >= end)
                            {
                                singlePkt = pkt;
                                batchCount = 1;
                                break;
                            }
                            if (batch == null) batch = new byte[12][];
                            batch[batchCount++] = pkt;
                        }
                    }

                    if (Carrier == null)
                        throw new IOException("MASQUE H2 carrier closed");

                    if (singlePkt != null)
                    {
                        Carrier.SendIpPacket(singlePkt, 0, singlePkt.Length);
                    }
                    else if (batchCount > 0)
                    {
                        Carrier.SendIpPackets(batch, batchCount);
                    }
                }

                _owner.AddTransferredBytes(count);
            }

            public void CloseWriteHalf()
            {
                byte[] finPkt = null;
                lock (_lock)
                {
                    if (_closed || _finSent || !_synAcked) return;
                    _finSent = true;
                    long nowMs = _owner.GetNowMs();
                    Interlocked.Exchange(ref _lastActivityMs, nowMs);
                    uint seq = _sndNxt;
                    _sndNxt = unchecked(_sndNxt + 1u);
                    _txUnacked.AddLast(new TxSeg(seq, null, 0x11, nowMs));
                    finPkt = BuildSegmentLocked(seq, null, 0, 0, 0x11, false);
                }
                if (finPkt != null && Carrier != null)
                {
                    Carrier.TryEnqueueIpPacketNonBlocking(finPkt, 0, finPkt.Length, false);
                }
            }

            public void AbortWithRst()
            {
                Abort();
            }

            public void SendResetAndClose()
            {
                Abort();
            }

            public void Abort()
            {
                byte[] rstPkt = null;
                byte[] ringToReturn = null;
                lock (_lock)
                {
                    if (!_closed)
                    {
                        if (_synAcked)
                        {
                            rstPkt = BuildSegmentLocked(_sndNxt, null, 0, 0, 0x14, false);
                        }
                        _closed = true;
                        _rxEof = true;
                        _txUnacked.Clear();
                        _rxOoo.Clear();
                        _rxOooBytes = 0;
                        ringToReturn = DetachRxRingLocked();
                        Monitor.PulseAll(_lock);
                    }
                }
                if (rstPkt != null && Carrier != null)
                {
                    Carrier.TryEnqueueIpPacketNonBlocking(rstPkt, 0, rstPkt.Length, false);
                }
                if (ringToReturn != null)
                {
                    _owner.ReturnRxRing(ringToReturn);
                }
                _owner.RemoveFlow(this);
            }

            public void DisposeUnregistered()
            {
                byte[] ringToReturn;
                lock (_lock)
                {
                    _closed = true;
                    _rxEof = true;
                    _txUnacked.Clear();
                    _rxOoo.Clear();
                    _rxOooBytes = 0;
                    ringToReturn = DetachRxRingLocked();
                    Monitor.PulseAll(_lock);
                }
                if (ringToReturn != null)
                {
                    _owner.ReturnRxRing(ringToReturn);
                }
                ReleaseCarrierSlotOnce();
            }

            public void ForceClose()
            {
                byte[] ringToReturn;
                lock (_lock)
                {
                    _closed = true;
                    _rxEof = true;
                    _txUnacked.Clear();
                    _rxOoo.Clear();
                    _rxOooBytes = 0;
                    ringToReturn = DetachRxRingLocked();
                    Monitor.PulseAll(_lock);
                }
                if (ringToReturn != null)
                {
                    _owner.ReturnRxRing(ringToReturn);
                }
                _owner.RemoveFlow(this);
            }

            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    byte[] finPkt = null;
                    byte[] ringToReturn = null;
                    lock (_lock)
                    {
                        if (!_closed)
                        {
                            if (!_finSent && _synAcked)
                            {
                                _finSent = true;
                                uint seq = _sndNxt;
                                _sndNxt = unchecked(_sndNxt + 1u);
                                finPkt = BuildSegmentLocked(seq, null, 0, 0, 0x11, false);
                            }
                            _closed = true;
                            _rxEof = true;
                            _txUnacked.Clear();
                            _rxOoo.Clear();
                            _rxOooBytes = 0;
                            ringToReturn = DetachRxRingLocked();
                            Monitor.PulseAll(_lock);
                        }
                        else if (_rxRing != null)
                        {
                            ringToReturn = DetachRxRingLocked();
                        }
                    }
                    if (finPkt != null && Carrier != null)
                    {
                        Carrier.TryEnqueueIpPacketNonBlocking(finPkt, 0, finPkt.Length, false);
                    }
                    if (ringToReturn != null)
                    {
                        _owner.ReturnRxRing(ringToReturn);
                    }
                    _owner.RemoveFlow(this);
                }
                base.Dispose(disposing);
            }

            public void FlushPendingAck()
            {
                FlushPendingAck(false);
            }

            public void FlushPendingAck(bool deferSignal)
            {
                byte[] ackPkt = null;
                int prevAdvFree = 0;
                int prevUnackedSegs = 0;
                lock (_lock)
                {
                    if (_closed || !_synAcked || _unackedRxSegs <= 0) return;
                    prevAdvFree = _lastAdvertisedFree;
                    prevUnackedSegs = _unackedRxSegs;
                    _unackedRxSegs = 0;
                    ackPkt = BuildSegmentLocked(_sndNxt, null, 0, 0, 0x10, false);
                }
                if (ackPkt != null && Carrier != null)
                {
                    if (!Carrier.TryEnqueueIpPacketNonBlocking(ackPkt, 0, ackPkt.Length, deferSignal))
                    {
                        lock (_lock)
                        {
                            if (!_closed)
                            {
                                if (_lastAdvertisedFree > prevAdvFree) _lastAdvertisedFree = prevAdvFree;
                                _unackedRxSegs += prevUnackedSegs;
                            }
                        }
                    }
                }
            }

            public void CheckRetransmit(long nowMs)
            {
                byte[] rtxPkt = null;
                byte[] ringToReturn = null;
                bool removeFlow = false;
                TxSeg retriedSeg = null;

                lock (_lock)
                {
                    if (_closed || !_synAcked || _txUnacked.Count == 0) return;
                    TxSeg head = _txUnacked.First.Value;
                    long rto = Math.Min(4000L, 450L << Math.Min(3, head.Retries));
                    if (nowMs - head.LastSentMs < rto) return;

                    if (head.Retries >= 6)
                    {
                        _closed = true;
                        _rxEof = true;
                        _txUnacked.Clear();
                        _rxOoo.Clear();
                        _rxOooBytes = 0;
                        ringToReturn = DetachRxRingLocked();
                        Monitor.PulseAll(_lock);
                        removeFlow = true;
                    }
                    else
                    {
                        head.Retries++;
                        head.LastSentMs = nowMs;
                        retriedSeg = head;
                        int pLen = head.Payload != null ? head.Payload.Length : 0;
                        rtxPkt = BuildSegmentLocked(head.Seq, head.Payload, 0, pLen, head.Flags, false);
                    }
                }

                if (ringToReturn != null)
                {
                    _owner.ReturnRxRing(ringToReturn);
                }
                if (removeFlow)
                {
                    _owner.RemoveFlow(this);
                    return;
                }
                if (rtxPkt != null && Carrier != null)
                {
                    if (!Carrier.IsOpen)
                    {
                        ForceClose();
                        return;
                    }
                    if (!Carrier.TryEnqueueIpPacketNonBlocking(rtxPkt, 0, rtxPkt.Length, false) && retriedSeg != null)
                    {
                        lock (_lock)
                        {
                            if (retriedSeg.Retries > 0) retriedSeg.Retries--;
                        }
                    }
                }
            }

            public bool OnInboundSegment(byte[] buf, int ipOff, int ihl, int ipBufLen)
            {
                bool ignoredEnqueued;
                return OnInboundSegment(buf, ipOff, ihl, ipBufLen, false, out ignoredEnqueued);
            }

            public bool OnInboundSegment(byte[] buf, int ipOff, int ihl, int ipBufLen, bool deferTxSignal, out bool enqueuedTx)
            {
                enqueuedTx = false;
                int tcpOff = ipOff + ihl;
                if (ipBufLen < ihl + 20) return false;

                uint seq = ReadUInt32Be(buf, tcpOff + 4);
                uint ack = ReadUInt32Be(buf, tcpOff + 8);
                int offFlags = ((buf[tcpOff + 12] & 0xFF) << 8) | (buf[tcpOff + 13] & 0xFF);
                int flags = offFlags & 0x1FF;
                int doff = ((offFlags >> 12) & 0x0F) * 4;
                if (doff < 20 || ihl + doff > ipBufLen) return false;

                int rawWnd = ((buf[tcpOff + 14] & 0xFF) << 8) | (buf[tcpOff + 15] & 0xFF);
                int totalIpLen = ((buf[ipOff + 2] & 0xFF) << 8) | (buf[ipOff + 3] & 0xFF);
                int effectiveIpLen = Math.Min(ipBufLen, Math.Max(ihl + doff, totalIpLen));
                int payloadOff = tcpOff + doff;
                int payloadLen = Math.Max(0, effectiveIpLen - (ihl + doff));

                bool needsDelayedAck = false;
                byte[] pktOut1 = null;
                byte[] pktOut2 = null;
                byte[] ringToReturn = null;
                bool removeFlowOnRst = false;

                lock (_lock)
                {
                    if (_closed) return false;

                    long nowMs = _owner.GetNowMs();
                    ParseInboundTcpOptionsLocked(buf, tcpOff + 20, tcpOff + doff, (flags & 0x02) != 0);

                    if ((flags & 0x04) != 0) // RST
                    {
                        _rxEof = true;
                        _closed = true;
                        _txUnacked.Clear();
                        _rxOoo.Clear();
                        _rxOooBytes = 0;
                        if (_rxCount == 0)
                        {
                            ringToReturn = DetachRxRingLocked();
                        }
                        removeFlowOnRst = true;
                        Monitor.PulseAll(_lock);
                    }
                    else if ((flags & 0x02) != 0 && (flags & 0x10) != 0) // SYN+ACK
                    {
                        Interlocked.Exchange(ref _lastActivityMs, nowMs);
                        if (!_synAcked)
                        {
                            _rcvNxt = unchecked(seq + 1u);
                            _sndUna = ack;
                            _synAcked = true;
                            // RFC 7323 Section 2.2: SYN/SYN+ACK window field is NEVER scaled
                            _peerAdvWnd = (long)rawWnd;
                            pktOut1 = BuildSegmentLocked(_sndNxt, null, 0, 0, 0x10, false);
                            Monitor.PulseAll(_lock);
                        }
                        else
                        {
                            pktOut1 = BuildSegmentLocked(_sndNxt, null, 0, 0, 0x10, false);
                        }
                    }
                    else if (_synAcked)
                    {
                        if ((flags & 0x10) != 0) // ACK
                        {
                            _peerAdvWnd = (long)rawWnd * _peerWndScale;
                            int adv = unchecked((int)(ack - _sndUna));
                            if (adv > 0)
                            {
                                Interlocked.Exchange(ref _lastActivityMs, nowMs);
                                _sndUna = ack;
                                _dupAckCount = 0;
                                while (_txUnacked.Count > 0)
                                {
                                    TxSeg first = _txUnacked.First.Value;
                                    if (unchecked((int)(ack - first.EndSeq)) >= 0)
                                    {
                                        _txUnacked.RemoveFirst();
                                    }
                                    else
                                    {
                                        break;
                                    }
                                }
                                Monitor.PulseAll(_lock);
                            }
                            else if (adv == 0 && payloadLen == 0 && _txUnacked.Count > 0)
                            {
                                if (++_dupAckCount == 3)
                                {
                                    TxSeg first = _txUnacked.First.Value;
                                    first.LastSentMs = nowMs;
                                    int pLen = first.Payload != null ? first.Payload.Length : 0;
                                    pktOut1 = BuildSegmentLocked(first.Seq, first.Payload, 0, pLen, first.Flags, false);
                                }
                            }
                        }

                        bool fin = (flags & 0x01) != 0;
                        if (payloadLen > 0 || fin)
                        {
                            Interlocked.Exchange(ref _lastActivityMs, nowMs);
                            bool outOfOrder;
                            bool delivered = PushRxDataLocked(seq, buf, payloadOff, payloadLen, fin, out outOfOrder);
                            _unackedRxSegs++;

                            // RFC 5681 2:1 ACK clocking (every FlowAckEverySegments=2 segments, or immediately on FIN/OOO/low-window)
                            // coalesced into a single H2 DATA frame per ReadLoop burst so remote GGC slow-start ramps at full fiber speed!
                            if (fin || outOfOrder || _unackedRxSegs >= FlowAckEverySegments || (FlowRxRingCapacity - _rxCount) < 32768)
                            {
                                _unackedRxSegs = 0;
                                pktOut2 = BuildSegmentLocked(_sndNxt, null, 0, 0, 0x10, false);
                            }
                            else
                            {
                                needsDelayedAck = true;
                            }

                            if (delivered || _rxEof)
                            {
                                Monitor.PulseAll(_lock);
                            }
                        }
                    }
                }

                if (ringToReturn != null)
                {
                    _owner.ReturnRxRing(ringToReturn);
                }
                if (removeFlowOnRst)
                {
                    _owner.RemoveFlow(this);
                }
                if (Carrier != null)
                {
                    if (pktOut1 != null)
                    {
                        if (Carrier.TryEnqueueIpPacketNonBlocking(pktOut1, 0, pktOut1.Length, deferTxSignal || pktOut2 != null))
                            enqueuedTx = true;
                    }
                    if (pktOut2 != null)
                    {
                        if (Carrier.TryEnqueueIpPacketNonBlocking(pktOut2, 0, pktOut2.Length, deferTxSignal))
                            enqueuedTx = true;
                    }
                }

                return needsDelayedAck;
            }

            private bool PushRxDataLocked(uint seq, byte[] buf, int off, int len, bool fin, out bool outOfOrder)
            {
                outOfOrder = false;
                if (_rxEof || _rxRing == null) return false;

                if (fin)
                {
                    uint at = unchecked(seq + (uint)len);
                    int dist = unchecked((int)(at - _rcvNxt));
                    if (dist >= 0 && dist <= FlowMaxOooBytes && !_hasFinSeq)
                    {
                        _finSeq = at;
                        _hasFinSeq = true;
                    }
                }

                int beforeCount = _rxCount;

                if (len > 0)
                {
                    int dist = unchecked((int)(seq - _rcvNxt));
                    if (dist < 0)
                    {
                        int trim = -dist;
                        if (trim >= len)
                        {
                            len = 0;
                        }
                        else
                        {
                            off += trim;
                            len -= trim;
                            seq = _rcvNxt;
                            dist = 0;
                        }
                    }

                    if (len > 0 && dist == 0)
                    {
                        int free = FlowRxRingCapacity - _rxCount;
                        int accept = Math.Min(len, free);
                        if (accept > 0)
                        {
                            AppendToRxRingLocked(buf, off, accept);
                            _rcvNxt = unchecked(_rcvNxt + (uint)accept);
                        }
                    }
                    else if (len > 0 && dist > 0 && dist <= FlowMaxOooBytes)
                    {
                        outOfOrder = true;
                        bool dup = false;
                        for (int i = 0; i < _rxOoo.Count; i++)
                        {
                            if (_rxOoo[i].Seq == seq && _rxOoo[i].Data.Length >= len)
                            {
                                dup = true;
                                break;
                            }
                        }
                        if (!dup && _rxOoo.Count < FlowMaxOooSegments && _rxOooBytes + len <= FlowMaxOooBytes)
                        {
                            byte[] copy = new byte[len];
                            Buffer.BlockCopy(buf, off, copy, 0, len);
                            _rxOoo.Add(new OooSeg(seq, copy));
                            _rxOooBytes += len;
                        }
                    }
                }

                DrainRxOooLocked();

                return _rxCount > beforeCount;
            }

            private void DrainRxOooLocked()
            {
                bool progressed = true;
                while (progressed && _rxOoo.Count > 0 && _rxRing != null)
                {
                    progressed = false;
                    for (int i = 0; i < _rxOoo.Count; i++)
                    {
                        OooSeg seg = _rxOoo[i];
                        int dist = unchecked((int)(seg.Seq - _rcvNxt));
                        if (dist > 0) continue;

                        int trim = -dist;
                        int remLen = seg.Data.Length - trim;
                        if (remLen <= 0)
                        {
                            _rxOoo.RemoveAt(i);
                            _rxOooBytes -= seg.Data.Length;
                            progressed = true;
                            break;
                        }

                        int free = FlowRxRingCapacity - _rxCount;
                        if (free < remLen)
                        {
                            // Wait for caller Read() to drain ring before reassembling more OOO
                            break;
                        }

                        _rxOoo.RemoveAt(i);
                        _rxOooBytes -= seg.Data.Length;
                        AppendToRxRingLocked(seg.Data, trim, remLen);
                        _rcvNxt = unchecked(_rcvNxt + (uint)remLen);
                        progressed = true;
                        break;
                    }
                }

                if (_hasFinSeq && _finSeq == _rcvNxt)
                {
                    _rcvNxt = unchecked(_rcvNxt + 1u);
                    _rxEof = true;
                }
            }

            private void AppendToRxRingLocked(byte[] src, int off, int count)
            {
                if (_rxRing == null || count <= 0) return;
                int first = Math.Min(count, FlowRxRingCapacity - _rxTail);
                Buffer.BlockCopy(src, off, _rxRing, _rxTail, first);
                if (count > first)
                {
                    Buffer.BlockCopy(src, off + first, _rxRing, 0, count - first);
                }
                _rxTail = (_rxTail + count) % FlowRxRingCapacity;
                _rxCount += count;
            }

            private void ParseInboundTcpOptionsLocked(byte[] buf, int start, int end, bool isSyn)
            {
                for (int i = start; i < end; )
                {
                    int kind = buf[i] & 0xFF;
                    if (kind == 0) break;
                    if (kind == 1) { i++; continue; }
                    if (i + 1 >= end) break;
                    int optLen = buf[i + 1] & 0xFF;
                    if (optLen < 2 || i + optLen > end) break;

                    if (kind == 8 && optLen >= 10)
                    {
                        _peerTsVal = ReadUInt32Be(buf, i + 2);
                        _hasPeerTs = true;
                    }
                    else if (isSyn && kind == 3 && optLen >= 3)
                    {
                        int shift = Math.Min(14, buf[i + 2] & 0xFF);
                        _peerHasWndScale = true;
                        _peerWndScale = 1 << shift;
                    }
                    else if (isSyn && kind == 2 && optLen >= 4)
                    {
                        int peerMss = ((buf[i + 2] & 0xFF) << 8) | (buf[i + 3] & 0xFF);
                        if (peerMss >= 536)
                        {
                            _effectiveMaxSeg = Math.Min(FlowMaxTxSegPayload, Math.Max(500, peerMss - 12));
                        }
                    }
                    i += optLen;
                }
            }

            private byte[] BuildSegmentLocked(uint seq, byte[] payload, int payOff, int payLen, byte flags, bool synPkt)
            {
                uint tsNow = (uint)Math.Max(1L, _owner.GetNowMs());
                int optLen;
                if (synPkt) optLen = 20;
                else if (_hasPeerTs) optLen = 12;
                else optLen = 0;

                int tcpLen = 20 + optLen + payLen;
                int ipTotal = 20 + tcpLen;
                byte[] pkt = new byte[ipTotal];

                // IPv4 header
                ushort ipId = _owner.NextIpId();
                pkt[0] = 0x45;
                pkt[2] = (byte)((ipTotal >> 8) & 0xFF);
                pkt[3] = (byte)(ipTotal & 0xFF);
                pkt[4] = (byte)((ipId >> 8) & 0xFF);
                pkt[5] = (byte)(ipId & 0xFF);
                pkt[6] = 0x40; // DF
                pkt[8] = 63;   // TTL
                pkt[9] = 6;    // TCP
                Buffer.BlockCopy(_srcIp, 0, pkt, 12, 4);
                Buffer.BlockCopy(_dstIp, 0, pkt, 16, 4);
                ushort ipSum = IpChecksum(pkt, 0, 20);
                pkt[10] = (byte)((ipSum >> 8) & 0xFF);
                pkt[11] = (byte)(ipSum & 0xFF);

                // TCP header
                int t = 20;
                pkt[t] = (byte)((_srcPort >> 8) & 0xFF);
                pkt[t + 1] = (byte)(_srcPort & 0xFF);
                pkt[t + 2] = (byte)((_dstPort >> 8) & 0xFF);
                pkt[t + 3] = (byte)(_dstPort & 0xFF);
                WriteUInt32Be(pkt, t + 4, seq);
                WriteUInt32Be(pkt, t + 8, synPkt ? 0u : _rcvNxt);
                pkt[t + 12] = (byte)(((20 + optLen) / 4) << 4);
                pkt[t + 13] = flags;

                int free = Math.Max(0, FlowRxRingCapacity - _rxCount);
                _lastAdvertisedFree = free;
                int wnd;
                if (synPkt)
                {
                    wnd = 64240; // SYN window is unscaled per RFC 7323
                }
                else
                {
                    wnd = _peerHasWndScale
                        ? Math.Min(65535, free >> FlowWindowScaleShift)
                        : Math.Min(65535, free);
                }
                pkt[t + 14] = (byte)((wnd >> 8) & 0xFF);
                pkt[t + 15] = (byte)(wnd & 0xFF);

                if (synPkt)
                {
                    int o = t + 20;
                    pkt[o] = 0x02; pkt[o + 1] = 0x04;
                    pkt[o + 2] = (byte)((FlowAdvertiseMss >> 8) & 0xFF);
                    pkt[o + 3] = (byte)(FlowAdvertiseMss & 0xFF);
                    pkt[o + 4] = 0x04; pkt[o + 5] = 0x02; // SACK permitted
                    pkt[o + 6] = 0x08; pkt[o + 7] = 0x0A; // Timestamps
                    WriteUInt32Be(pkt, o + 8, tsNow);
                    WriteUInt32Be(pkt, o + 12, 0u);
                    pkt[o + 16] = 0x01;                   // NOP
                    pkt[o + 17] = 0x03; pkt[o + 18] = 0x03; pkt[o + 19] = (byte)FlowWindowScaleShift;
                }
                else if (_hasPeerTs)
                {
                    int o = t + 20;
                    pkt[o] = 0x01; pkt[o + 1] = 0x01;
                    pkt[o + 2] = 0x08; pkt[o + 3] = 0x0A;
                    WriteUInt32Be(pkt, o + 4, tsNow);
                    WriteUInt32Be(pkt, o + 8, _peerTsVal);
                }

                if (payLen > 0 && payload != null)
                {
                    Buffer.BlockCopy(payload, payOff, pkt, t + 20 + optLen, payLen);
                }

                ushort tcpSum = TransportChecksum(_srcIp, _dstIp, 6, pkt, t, tcpLen);
                pkt[t + 16] = (byte)((tcpSum >> 8) & 0xFF);
                pkt[t + 17] = (byte)(tcpSum & 0xFF);

                return pkt;
            }
        }

        // =========================================================================
        // X.509 / DER / HPACK / Checksum / JSON Utilities
        // =========================================================================

        private static readonly byte[] EmptyBytes = new byte[0];

        private static byte[] BuildAlpnSecBuffer(string proto)
        {
            byte[] p = Encoding.ASCII.GetBytes(proto);
            int listSize = 1 + p.Length;
            int entrySize = 4 + 2 + listSize;
            byte[] buf = new byte[4 + entrySize];
            BitConverter.GetBytes(entrySize).CopyTo(buf, 0);
            BitConverter.GetBytes(2).CopyTo(buf, 4); // SecApplicationProtocolNegotiationExt_ALPN
            BitConverter.GetBytes((ushort)listSize).CopyTo(buf, 8);
            buf[10] = (byte)p.Length;
            Buffer.BlockCopy(p, 0, buf, 11, p.Length);
            return buf;
        }

        private static byte[] MintSelfSignedCertDer(CngKey key, byte[] pubSpki)
        {
            byte[] sigAlg = new byte[] { 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
            byte[] version = new byte[] { 0xA0, 0x03, 0x02, 0x01, 0x02 };
            byte[] serial = new byte[] { 0x02, 0x01, 0x01 };
            byte[] dn = new byte[]
            {
                0x30, 0x0F, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x04, 0x03,
                0x0C, 0x04, (byte)'w', (byte)'a', (byte)'r', (byte)'p'
            };

            DateTime now = DateTime.UtcNow;
            byte[] nb = DerWrap(0x17, Encoding.ASCII.GetBytes(now.AddMinutes(-5).ToString("yyMMddHHmmss", CultureInfo.InvariantCulture) + "Z"));
            byte[] na = DerWrap(0x17, Encoding.ASCII.GetBytes(now.AddHours(24).ToString("yyMMddHHmmss", CultureInfo.InvariantCulture) + "Z"));
            byte[] val = new byte[nb.Length + na.Length];
            Buffer.BlockCopy(nb, 0, val, 0, nb.Length);
            Buffer.BlockCopy(na, 0, val, nb.Length, na.Length);
            byte[] validity = DerWrap(0x30, val);

            byte[] tbs;
            using (MemoryStream ms = new MemoryStream(256))
            {
                ms.Write(version, 0, version.Length);
                ms.Write(serial, 0, serial.Length);
                ms.Write(sigAlg, 0, sigAlg.Length);
                ms.Write(dn, 0, dn.Length);
                ms.Write(validity, 0, validity.Length);
                ms.Write(dn, 0, dn.Length);
                ms.Write(pubSpki, 0, pubSpki.Length);
                tbs = DerWrap(0x30, ms.ToArray());
            }

            byte[] sigDer;
            using (ECDsaCng ecdsa = new ECDsaCng(key))
            {
                ecdsa.HashAlgorithm = CngAlgorithm.Sha256;
                sigDer = IeeeP1363ToDerSignature(ecdsa.SignData(tbs));
            }

            byte[] bitStr = new byte[1 + sigDer.Length];
            bitStr[0] = 0x00;
            Buffer.BlockCopy(sigDer, 0, bitStr, 1, sigDer.Length);
            byte[] sigBit = DerWrap(0x03, bitStr);

            using (MemoryStream ms = new MemoryStream(tbs.Length + sigAlg.Length + sigBit.Length + 8))
            {
                ms.Write(tbs, 0, tbs.Length);
                ms.Write(sigAlg, 0, sigAlg.Length);
                ms.Write(sigBit, 0, sigBit.Length);
                return DerWrap(0x30, ms.ToArray());
            }
        }

        private static byte[] ExtractSpkiFromX509Der(byte[] certDer)
        {
            if (certDer == null || certDer.Length < 64) return null;
            int p = 0;
            int certValOff, certValLen;
            if (!ReadDerTlv(certDer, ref p, certDer.Length, 0x30, out certValOff, out certValLen)) return null;

            int tbsPos = certValOff;
            int tbsEnd = certValOff + certValLen;
            int tbsValOff, tbsValLen;
            if (!ReadDerTlv(certDer, ref tbsPos, tbsEnd, 0x30, out tbsValOff, out tbsValLen)) return null;

            int cur = tbsValOff;
            int curEnd = tbsValOff + tbsValLen;
            // Optional [0] version
            if (cur < curEnd && certDer[cur] == 0xA0)
            {
                int vOff, vLen;
                if (!ReadDerTlv(certDer, ref cur, curEnd, 0xA0, out vOff, out vLen)) return null;
            }
            // Skip serialNumber, signature, issuer, validity, subject (5 fields)
            for (int f = 0; f < 5; f++)
            {
                int fOff, fLen;
                if (!ReadDerAnyTlv(certDer, ref cur, curEnd, out fOff, out fLen)) return null;
            }
            // Next TLV is SubjectPublicKeyInfo (SEQUENCE)
            int spkiStart = cur;
            int spkiValOff, spkiValLen;
            if (!ReadDerTlv(certDer, ref cur, curEnd, 0x30, out spkiValOff, out spkiValLen)) return null;
            int spkiTotal = cur - spkiStart;
            byte[] outSpki = new byte[spkiTotal];
            Buffer.BlockCopy(certDer, spkiStart, outSpki, 0, spkiTotal);
            return outSpki;
        }

        private static bool ReadDerTlv(byte[] buf, ref int pos, int end, byte expectedTag, out int valOff, out int valLen)
        {
            valOff = 0;
            valLen = 0;
            if (pos >= end || buf[pos] != expectedTag) return false;
            return ReadDerAnyTlv(buf, ref pos, end, out valOff, out valLen);
        }

        private static bool ReadDerAnyTlv(byte[] buf, ref int pos, int end, out int valOff, out int valLen)
        {
            valOff = 0;
            valLen = 0;
            if (pos + 2 > end) return false;
            pos++; // skip tag
            int b = buf[pos++] & 0xFF;
            if ((b & 0x80) == 0)
            {
                valLen = b;
            }
            else
            {
                int numBytes = b & 0x7F;
                if (numBytes == 0 || numBytes > 3 || pos + numBytes > end) return false;
                int len = 0;
                for (int i = 0; i < numBytes; i++)
                {
                    len = (len << 8) | (buf[pos++] & 0xFF);
                }
                valLen = len;
            }
            if (valLen < 0 || pos + valLen > end) return false;
            valOff = pos;
            pos += valLen;
            return true;
        }

        private static byte[] DerWrap(byte tag, byte[] content)
        {
            int len = content.Length;
            using (MemoryStream ms = new MemoryStream(len + 6))
            {
                ms.WriteByte(tag);
                if (len < 128) ms.WriteByte((byte)len);
                else if (len < 256) { ms.WriteByte(0x81); ms.WriteByte((byte)len); }
                else if (len < 65536) { ms.WriteByte(0x82); ms.WriteByte((byte)(len >> 8)); ms.WriteByte((byte)len); }
                else { ms.WriteByte(0x83); ms.WriteByte((byte)(len >> 16)); ms.WriteByte((byte)(len >> 8)); ms.WriteByte((byte)len); }
                ms.Write(content, 0, len);
                return ms.ToArray();
            }
        }

        private static byte[] DerPositiveInteger(byte[] bigEndianUnsigned)
        {
            int start = 0;
            while (start < bigEndianUnsigned.Length - 1 && bigEndianUnsigned[start] == 0) start++;
            int len = bigEndianUnsigned.Length - start;
            bool padZero = (bigEndianUnsigned[start] & 0x80) != 0;
            byte[] body = new byte[len + (padZero ? 1 : 0)];
            Buffer.BlockCopy(bigEndianUnsigned, start, body, padZero ? 1 : 0, len);
            return DerWrap(0x02, body);
        }

        private static byte[] IeeeP1363ToDerSignature(byte[] sig)
        {
            int half = sig.Length / 2;
            byte[] r = new byte[half];
            byte[] s = new byte[half];
            Buffer.BlockCopy(sig, 0, r, 0, half);
            Buffer.BlockCopy(sig, half, s, 0, half);
            byte[] dr = DerPositiveInteger(r);
            byte[] ds = DerPositiveInteger(s);
            byte[] seq = new byte[dr.Length + ds.Length];
            Buffer.BlockCopy(dr, 0, seq, 0, dr.Length);
            Buffer.BlockCopy(ds, 0, seq, dr.Length, ds.Length);
            return DerWrap(0x30, seq);
        }

        private static bool ConstantTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }

        private static void PutH2Setting(byte[] dst, int off, ushort id, int val)
        {
            dst[off] = (byte)((id >> 8) & 0xFF);
            dst[off + 1] = (byte)(id & 0xFF);
            WriteUInt32Be(dst, off + 2, (uint)val);
        }

        private static void WriteH2Frame(MemoryStream ms, byte type, byte flags, int sid, byte[] payload, int off, int len)
        {
            ms.WriteByte((byte)((len >> 16) & 0xFF));
            ms.WriteByte((byte)((len >> 8) & 0xFF));
            ms.WriteByte((byte)(len & 0xFF));
            ms.WriteByte(type);
            ms.WriteByte(flags);
            ms.WriteByte((byte)((sid >> 24) & 0x7F));
            ms.WriteByte((byte)((sid >> 16) & 0xFF));
            ms.WriteByte((byte)((sid >> 8) & 0xFF));
            ms.WriteByte((byte)(sid & 0xFF));
            if (len > 0 && payload != null) ms.Write(payload, off, len);
        }

        private static void WriteHpackLiteral(MemoryStream ms, string name, string value)
        {
            byte[] nb = Encoding.ASCII.GetBytes(name);
            byte[] vb = Encoding.ASCII.GetBytes(value);
            ms.WriteByte(0x00);
            WriteHpackInt(ms, nb.Length, 7, 0);
            ms.Write(nb, 0, nb.Length);
            WriteHpackInt(ms, vb.Length, 7, 0);
            ms.Write(vb, 0, vb.Length);
        }

        private static void WriteHpackInt(MemoryStream ms, int val, int prefixBits, int prefixFlags)
        {
            int max = (1 << prefixBits) - 1;
            if (val < max)
            {
                ms.WriteByte((byte)(prefixFlags | val));
                return;
            }
            ms.WriteByte((byte)(prefixFlags | max));
            val -= max;
            while (val >= 128)
            {
                ms.WriteByte((byte)((val & 0x7F) | 0x80));
                val >>= 7;
            }
            ms.WriteByte((byte)val);
        }

        private static int ParseHpackStatusCode(byte[] block, int len)
        {
            int i = 0;
            while (i < len)
            {
                int b = block[i] & 0xFF;
                if ((b & 0x80) != 0)
                {
                    int idx = b & 0x7F;
                    i++;
                    if (idx == 8) return 200;
                    if (idx == 9) return 204;
                    if (idx == 10) return 206;
                    if (idx == 11) return 304;
                    if (idx == 12) return 400;
                    if (idx == 13) return 404;
                    if (idx == 14) return 500;
                }
                else if ((b & 0xE0) == 0x20)
                {
                    i++;
                }
                else
                {
                    int namePrefix = (b & 0x40) != 0 ? 6 : 4;
                    int maxN = (1 << namePrefix) - 1;
                    int nameIdx = b & maxN;
                    i++;
                    if (nameIdx == maxN)
                    {
                        int shift = 0;
                        while (i < len)
                        {
                            int nb = block[i++] & 0xFF;
                            nameIdx += (nb & 0x7F) << shift;
                            if ((nb & 0x80) == 0) break;
                            shift += 7;
                        }
                    }
                    string name = null;
                    if (nameIdx == 0)
                    {
                        if (i >= len) break;
                        bool huff = (block[i] & 0x80) != 0;
                        int nLen = block[i++] & 0x7F;
                        if (i + nLen > len) break;
                        if (!huff) name = Encoding.ASCII.GetString(block, i, nLen);
                        i += nLen;
                    }
                    if (i >= len) break;
                    bool vHuff = (block[i] & 0x80) != 0;
                    int vLen = block[i++] & 0x7F;
                    if (i + vLen > len) break;
                    if (!vHuff && (nameIdx == 8 || string.Equals(name, ":status", StringComparison.Ordinal)))
                    {
                        int parsed;
                        if (int.TryParse(Encoding.ASCII.GetString(block, i, vLen).Trim(), out parsed))
                            return parsed;
                    }
                    i += vLen;
                }
            }
            return 0;
        }

        private static ushort IpChecksum(byte[] buf, int off, int len)
        {
            uint sum = 0u;
            for (int i = 0; i + 1 < len; i += 2)
            {
                sum += (uint)(((buf[off + i] & 0xFF) << 8) | (buf[off + i + 1] & 0xFF));
            }
            if ((len & 1) != 0)
            {
                sum += (uint)((buf[off + len - 1] & 0xFF) << 8);
            }
            while ((sum >> 16) != 0u)
            {
                sum = (sum & 0xFFFFu) + (sum >> 16);
            }
            return (ushort)(~sum & 0xFFFFu);
        }

        private static ushort TransportChecksum(byte[] srcIp, byte[] dstIp, byte proto, byte[] buf, int off, int len)
        {
            uint sum = 0u;
            sum += (uint)(((srcIp[0] & 0xFF) << 8) | (srcIp[1] & 0xFF));
            sum += (uint)(((srcIp[2] & 0xFF) << 8) | (srcIp[3] & 0xFF));
            sum += (uint)(((dstIp[0] & 0xFF) << 8) | (dstIp[1] & 0xFF));
            sum += (uint)(((dstIp[2] & 0xFF) << 8) | (dstIp[3] & 0xFF));
            sum += proto;
            sum += (uint)(len & 0xFFFF);

            for (int i = 0; i + 1 < len; i += 2)
            {
                sum += (uint)(((buf[off + i] & 0xFF) << 8) | (buf[off + i + 1] & 0xFF));
            }
            if ((len & 1) != 0)
            {
                sum += (uint)((buf[off + len - 1] & 0xFF) << 8);
            }
            while ((sum >> 16) != 0u)
            {
                sum = (sum & 0xFFFFu) + (sum >> 16);
            }
            return (ushort)(~sum & 0xFFFFu);
        }

        private static uint ReadUInt32Be(byte[] buf, int off)
        {
            return ((uint)(buf[off] & 0xFF) << 24) |
                   ((uint)(buf[off + 1] & 0xFF) << 16) |
                   ((uint)(buf[off + 2] & 0xFF) << 8) |
                   (uint)(buf[off + 3] & 0xFF);
        }

        private static void WriteUInt32Be(byte[] buf, int off, uint val)
        {
            buf[off] = (byte)((val >> 24) & 0xFF);
            buf[off + 1] = (byte)((val >> 16) & 0xFF);
            buf[off + 2] = (byte)((val >> 8) & 0xFF);
            buf[off + 3] = (byte)(val & 0xFF);
        }

        private static byte[] HostOrderToIpv4Bytes(uint ipHostOrder)
        {
            return new byte[]
            {
                (byte)((ipHostOrder >> 24) & 0xFF),
                (byte)((ipHostOrder >> 16) & 0xFF),
                (byte)((ipHostOrder >> 8) & 0xFF),
                (byte)(ipHostOrder & 0xFF)
            };
        }

        private static byte[] ParseIpv4Bytes(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return null;
            string[] p = s.Trim().Split('.');
            if (p.Length != 4) return null;
            byte[] res = new byte[4];
            for (int i = 0; i < 4; i++)
            {
                int v;
                if (!int.TryParse(p[i], out v) || v < 0 || v > 255) return null;
                res[i] = (byte)v;
            }
            return res;
        }

        private static string FormatIpv4Bytes(byte[] ip)
        {
            if (ip == null || ip.Length != 4) return "0.0.0.0";
            return ip[0] + "." + ip[1] + "." + ip[2] + "." + ip[3];
        }

        private static int IndexOfBytes(byte[] hay, int start, int end, byte[] needle)
        {
            int limit = end - needle.Length;
            for (int i = start; i <= limit; i++)
            {
                bool match = true;
                for (int j = 0; j < needle.Length; j++)
                {
                    if (hay[i + j] != needle[j]) { match = false; break; }
                }
                if (match) return i;
            }
            return -1;
        }

        private static int FindCrlfCrlf(byte[] data)
        {
            for (int i = 0; i <= data.Length - 4; i++)
            {
                if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n')
                    return i;
            }
            return -1;
        }

        private static int FindCrlf(byte[] data, int start)
        {
            for (int i = start; i <= data.Length - 2; i++)
            {
                if (data[i] == '\r' && data[i + 1] == '\n')
                    return i;
            }
            return -1;
        }

        internal static string ExtractJsonString(string json, string key)
        {
            if (string.IsNullOrEmpty(json) || string.IsNullOrEmpty(key)) return null;
            string needle = "\"" + key + "\"";
            int from = 0;
            while (from < json.Length && json[from] == '\uFEFF') from++;
            while (from < json.Length)
            {
                int idx = json.IndexOf(needle, from, StringComparison.Ordinal);
                if (idx < 0) return null;
                int p = idx + needle.Length;
                while (p < json.Length && char.IsWhiteSpace(json[p])) p++;
                if (p < json.Length && json[p] == ':')
                {
                    p++;
                    while (p < json.Length && char.IsWhiteSpace(json[p])) p++;
                    if (p < json.Length && json[p] == '"')
                    {
                        p++;
                        StringBuilder sb = new StringBuilder(64);
                        while (p < json.Length)
                        {
                            char ch = json[p++];
                            if (ch == '\\' && p < json.Length)
                            {
                                char esc = json[p++];
                                if (esc == 'n') sb.Append('\n');
                                else if (esc == 'r') sb.Append('\r');
                                else if (esc == 't') sb.Append('\t');
                                else sb.Append(esc);
                            }
                            else if (ch == '"')
                            {
                                return sb.ToString();
                            }
                            else
                            {
                                sb.Append(ch);
                            }
                        }
                        return null;
                    }
                }
                from = idx + needle.Length;
            }
            return null;
        }

        private static string EscapeJson(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Replace("\\", "\\\\").Replace("\"", "\\\"");
        }

        // =========================================================================
        // Native Windows Schannel & CryptoAPI P/Invoke Declarations
        // =========================================================================

        private static class NativeSchannel
        {
            public const uint X509_ASN_ENCODING = 0x00000001;
            public const uint CERT_KEY_PROV_INFO_PROP_ID = 2;

            public const int SECPKG_CRED_OUTBOUND = 2;
            public const int SECURITY_NATIVE_DREP = 0x10;
            public const int SECBUFFER_VERSION = 0;
            public const int SECBUFFER_EMPTY = 0;
            public const int SECBUFFER_DATA = 1;
            public const int SECBUFFER_TOKEN = 2;
            public const int SECBUFFER_EXTRA = 5;
            public const int SECBUFFER_STREAM_TRAILER = 6;
            public const int SECBUFFER_STREAM_HEADER = 7;
            public const int SECBUFFER_ALERT = 17;
            public const int SECBUFFER_APPLICATION_PROTOCOLS = 18;

            public const uint ISC_REQ_REPLAY_DETECT = 0x00000004;
            public const uint ISC_REQ_SEQUENCE_DETECT = 0x00000008;
            public const uint ISC_REQ_CONFIDENTIALITY = 0x00000010;
            public const uint ISC_REQ_USE_SUPPLIED_CREDS = 0x00000080;
            public const uint ISC_REQ_ALLOCATE_MEMORY = 0x00000100;
            public const uint ISC_REQ_STREAM = 0x00008000;
            public const uint ISC_REQ_MANUAL_CRED_VALIDATION = 0x00080000;

            public const int SEC_E_OK = 0;
            public const int SEC_I_CONTINUE_NEEDED = 0x00090312;
            public const int SEC_I_CONTEXT_EXPIRED = 0x00090317;
            public const int SEC_I_RENEGOTIATE = 0x00090321;
            public const int SEC_E_INCOMPLETE_MESSAGE = unchecked((int)0x80090318);

            public const uint SECPKG_ATTR_STREAM_SIZES = 4;
            public const uint SECPKG_ATTR_APPLICATION_PROTOCOL = 35;
            public const uint SECPKG_ATTR_REMOTE_CERT_CONTEXT = 83;

            public const uint SCH_CRED_NO_SERVERNAME_CHECK = 0x00000004;
            public const uint SCH_CRED_MANUAL_CRED_VALIDATION = 0x00000008;
            public const uint SCH_CRED_NO_DEFAULT_CREDS = 0x00000010;
            public const uint SCH_USE_STRONG_CRYPTO = 0x00400000;

            [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
            public struct CRYPT_KEY_PROV_INFO
            {
                [MarshalAs(UnmanagedType.LPWStr)] public string pwszContainerName;
                [MarshalAs(UnmanagedType.LPWStr)] public string pwszProvName;
                public uint dwProvType;
                public uint dwFlags;
                public uint cProvParam;
                public IntPtr rgProvParam;
                public uint dwKeySpec;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct SecHandle
            {
                public IntPtr dwLower;
                public IntPtr dwUpper;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct SecBuffer
            {
                public int cbBuffer;
                public int BufferType;
                public IntPtr pvBuffer;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct SecBufferDesc
            {
                public int ulVersion;
                public int cBuffers;
                public IntPtr pBuffers;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct SCHANNEL_CRED
            {
                public uint dwVersion;
                public uint cCreds;
                public IntPtr paCred;
                public IntPtr hRootStore;
                public uint cMappers;
                public IntPtr aphMappers;
                public uint cSupportedAlgs;
                public IntPtr palgSupportedAlgs;
                public uint grbitEnabledProtocols;
                public uint dwMinimumCipherStrength;
                public uint dwMaximumCipherStrength;
                public uint dwSessionLifespan;
                public uint dwFlags;
                public uint dwCredFormat;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct SecPkgContext_StreamSizes
            {
                public uint cbHeader;
                public uint cbTrailer;
                public uint cbMaximumMessage;
                public uint cBuffers;
                public uint cbBlockSize;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct SecPkgContext_ApplicationProtocol
            {
                public uint ProtoNegoStatus;
                public uint ProtoNegoExt;
                public byte ProtocolIdSize;
                [MarshalAs(UnmanagedType.ByValArray, SizeConst = 255)]
                public byte[] ProtocolId;
            }

            [DllImport("crypt32.dll", SetLastError = true)]
            public static extern IntPtr CertCreateCertificateContext(
                uint dwCertEncodingType, byte[] pbCertEncoded, int cbCertEncoded);

            [DllImport("crypt32.dll", SetLastError = true)]
            public static extern IntPtr CertDuplicateCertificateContext(IntPtr pCertContext);

            [DllImport("crypt32.dll", SetLastError = true)]
            public static extern bool CertFreeCertificateContext(IntPtr pCertContext);

            [DllImport("crypt32.dll", SetLastError = true)]
            public static extern bool CertSetCertificateContextProperty(
                IntPtr pCertContext, uint dwPropId, uint dwFlags, IntPtr pvData);

            [DllImport("secur32.dll", CharSet = CharSet.Unicode)]
            public static extern int AcquireCredentialsHandleW(
                string pszPrincipal, string pszPackage, int fCredentialUse,
                IntPtr pvLogonId, ref SCHANNEL_CRED pAuthData, IntPtr pGetKeyFn, IntPtr pvGetKeyArgument,
                out SecHandle phCredential, out long ptsExpiry);

            [DllImport("secur32.dll")]
            public static extern int FreeCredentialsHandle(ref SecHandle phCredential);

            [DllImport("secur32.dll", CharSet = CharSet.Unicode)]
            public static extern int InitializeSecurityContextW(
                ref SecHandle phCredential, IntPtr phContext, string pszTargetName,
                uint fContextReq, uint Reserved1, uint TargetDataRep,
                IntPtr pInput, uint Reserved2,
                ref SecHandle phNewContext, ref SecBufferDesc pOutput,
                out uint pfContextAttr, out long ptsExpiry);

            [DllImport("secur32.dll")]
            public static extern int DeleteSecurityContext(ref SecHandle phContext);

            [DllImport("secur32.dll")]
            public static extern int FreeContextBuffer(IntPtr pvContextBuffer);

            [DllImport("secur32.dll")]
            public static extern int QueryContextAttributes(
                ref SecHandle phContext, uint ulAttribute, IntPtr pBuffer);

            [DllImport("secur32.dll")]
            public static extern int EncryptMessage(
                ref SecHandle phContext, uint fQOP, ref SecBufferDesc pMessage, uint MessageSeqNo);

            [DllImport("secur32.dll")]
            public static extern int DecryptMessage(
                ref SecHandle phContext, ref SecBufferDesc pMessage, uint MessageSeqNo, out uint pfQOP);
        }
    }
}
