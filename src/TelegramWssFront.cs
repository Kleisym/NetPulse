using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetPulse.Bypass
{
    internal interface IAbortableStream
    {
        void Abort();
    }

    /// <summary>
    /// Per-connection WebSocket reader state tracking RFC 6455 fragmentation,
    /// keepalive Ping/Pong timestamps, and reusable 64 KB zero-LOH streaming buffers.
    /// </summary>
    public sealed class WsReadState
    {
        public readonly byte[] IoBuffer = new byte[TelegramWssFront.WsStreamBufferSize];
        public readonly byte[] HeaderScratch = new byte[16];
        internal byte[] PendingInput;
        internal int PendingOffset;
        internal int PendingCount;
        public bool InFragmentedMessage;
        public int FragmentedOpcode;
        public long LastServerActivityTicks = DateTime.UtcNow.Ticks;
        public long PendingPingSentTicks;
        public long PingsReplied;
        public long PongsReceived;
        public long ContinuationFramesRead;
        public long Large64BitFramesRead;
    }

    /// <summary>
    /// Telegram DC1-DC5 Spoofed-SNI WSS Front, MTProto Obfuscated2-to-WebSocket (/apiws) Bridge,
    /// and local Transparent NAT Bridge (port 10810) for zero-config Telegram Desktop / AyuGram / 64Gram support.
    /// Tunnels Telegram chat AND parallel media connections over TLS 1.2/1.3 WebSocket
    /// (kws1..5.web.telegram.org & kws1-1..5-1.web.telegram.org) using Russian whitelist SNIs
    /// (max.ru, vk.com, gosuslugi.ru, ya.ru, ozon.ru, sberbank.ru) while strictly verifying official
    /// Telegram certificate SANs (*.web.telegram.org, *.telegram.org, *.telesco.pe).
    /// </summary>
    public static class TelegramWssFront
    {
        public const int WsStreamBufferSize = 65536;    // 64 KB stream buffer
        public const int WsSocketBufferSize = 524288;   // 512 KB kernel TCP buffers
        public const int KeepalivePingIntervalMs = 30000; // Legacy active-bridge contract constant
        public const int KeepalivePongTimeoutMs = 20000;  // Legacy active-bridge contract constant
        public const int PortReleaseGraceSeconds = 15;    // Let trailing FIN/ACK exit cleanly without NAT loop
        public static Func<uint, ushort, int, CancellationToken, Stream> SurgicalMasqueDeadDcOpener;
        internal static Func<int, bool, BypassProfile, Tuple<SslStream, Socket, ushort>> FailoverDialOverrideForTest;
        internal static Action<Socket> OnDialSocketCreatedForTest;

        public const int PooledFirstServerByteWatchdogMs = 450;

        public static readonly string[] WhitelistSpoofSnis = PolymorphicStealthCodec.WhitelistBenignSnis;

        /// <summary>
        /// Active ephemeral local TCP ports bound by NetBypass.exe itself BEFORE dialing Telegram edge IPs
        /// (e.g. 149.154.167.220:443). Paired with _portReleaseDeadlines (15s FIN/ACK grace) so our own
        /// outbound WSS/HTTPS sockets and their closing FIN/ACK packets NEVER loop into WinDivert NAT.
        /// </summary>
        public static readonly ConcurrentDictionary<ushort, byte> BypassOwnedLocalPorts =
            new ConcurrentDictionary<ushort, byte>();

        private static readonly ConcurrentDictionary<ushort, long> _portReleaseDeadlines =
            new ConcurrentDictionary<ushort, long>();

        private static readonly ConcurrentDictionary<string, long> _edgeFailureCooldownUntil =
            new ConcurrentDictionary<string, long>();

        private static readonly ConcurrentDictionary<string, long> _edgeLastFailureTicks =
            new ConcurrentDictionary<string, long>();

        private static readonly ConcurrentDictionary<int, string> _preferredEdgeByDc =
            new ConcurrentDictionary<int, string>();

        private static readonly ConcurrentDictionary<int, long> _dcWssDeadUntil =
            new ConcurrentDictionary<int, long>();

        private static readonly ConcurrentDictionary<int, long> _dcDirectDeadUntil =
            new ConcurrentDictionary<int, long>();

        private static long _nextBridgeId;
        private static readonly ConcurrentDictionary<long, Action> _activeBridgeTeardowns =
            new ConcurrentDictionary<long, Action>();

        private static readonly RNGCryptoServiceProvider SharedRng = new RNGCryptoServiceProvider();
        private static readonly byte[] WssTcpKeepAliveVals = BuildWssTcpKeepAliveValues(1u, 10000u, 1500u);
        private const SocketOptionName TcpKeepCntOption = (SocketOptionName)16; // Windows 10 1703+ / Win11 TCP_KEEPCNT

        internal const int NonEuDcSynAttempts = 2;
        internal const int NonEuDcSynStaggerMs = 35;
        internal const int NonEuDcSynTimeoutMs = 650;
        internal const int NonEuDcTlsTimeoutMs = 900;
        internal const int NonEuDcRaceWaitMs = 1100;
        internal const int NonEuDcEdgeCooldownFirstSec = 20;
        internal const int NonEuDcEdgeCooldownRepeatSec = 60;
        internal const int NonEuDcDeadCooldownSec = 30;
        internal const int DeepIdleHotFloorPerPrimaryDc = 1;
        public const int ActiveBridgeSilentWriteDeadPeerMs = 8000;
        public const int ActiveMediaBridgeSilentWriteDeadPeerMs = 15000;

        public static bool IsDeadDc135Candidate(int dcId)
        {
            if (dcId == int.MinValue) return false;
            int absDc = Math.Abs(dcId);
            if (absDc > 10000) absDc %= 10000;
            return absDc == 1 || absDc == 3 || absDc == 5;
        }

        private static long _lastTelegramProxyActivityTicks;
        private static long _transparentRetryCount;
        private static long _activeBridgeDeadPeerCloses;
        private static long _surgicalMasqueDeadDcConnections;
        private static int _lastMeasuredWssRttMs;
        internal static int ActiveBridgePingIntervalMsForTest;
        internal static int ActiveBridgePongTimeoutMsForTest;
        internal static int ActiveBridgeUnansweredWritePingMsForTest;
        internal static int ActiveBridgeWatchdogPeriodMsForTest;
        internal static int ActiveBridgeSilentWriteDeadPeerMsForTest;

        public static long LastTelegramProxyActivityTicks => Interlocked.Read(ref _lastTelegramProxyActivityTicks);
        public static long TransparentRetryCount => Interlocked.Read(ref _transparentRetryCount);
        public static long ActiveBridgeDeadPeerCloses => Interlocked.Read(ref _activeBridgeDeadPeerCloses);
        public static long SurgicalMasqueDeadDcConnections { get { return Interlocked.Read(ref _surgicalMasqueDeadDcConnections); } }
        public static int LastMeasuredWssRttMs => Volatile.Read(ref _lastMeasuredWssRttMs);
        public static int ActiveBridgeCount => _activeBridgeTeardowns.Count;
        public static int PoolReadyCount => PrewarmedWsPool.Count;

        /// <summary>
        /// Telegram's /apiws nginx gateway immediately closes WebSocket connections with FIN/EOF upon receiving
        /// client-initiated RFC 6455 Ping (0x09) frames. Live sessions rely on OS TCP KeepAlive (15s/3s),
        /// socket error polling, proactive pool rotation (24s/35s), and Telegram's native MTProto keepalive;
        /// client-initiated WS Ping is only armed when loopback SelfTests explicitly override ActiveBridgePingIntervalMsForTest.
        /// </summary>
        internal static bool ShouldSendClientInitiatedWsPing(int testOverrideIntervalMs)
        {
            return testOverrideIntervalMs > 0;
        }

        private static byte[] BuildWssTcpKeepAliveValues(uint onOff, uint keepAliveTimeMs, uint keepAliveIntervalMs)
        {
            byte[] buf = new byte[12];
            BitConverter.GetBytes(onOff).CopyTo(buf, 0);
            BitConverter.GetBytes(keepAliveTimeMs).CopyTo(buf, 4);
            BitConverter.GetBytes(keepAliveIntervalMs).CopyTo(buf, 8);
            return buf;
        }

        public static void MarkTelegramProxyActivity()
        {
            long now = DateTime.UtcNow.Ticks;
            long prev = Interlocked.Exchange(ref _lastTelegramProxyActivityTicks, now);
            if (prev == 0 ||
                (now - prev) >= TimeSpan.FromMilliseconds(PrewarmedWsPool.IdleBackoffThresholdMs).Ticks ||
                PrewarmedWsPool.CurrentMaintenanceIntervalMs > PrewarmedWsPool.ActiveMaintenanceIntervalMs)
            {
                PrewarmedWsPool.WakeFromIdleAndEnsureActiveFloors();
            }
        }

        public static void OnNetworkChanged()
        {
            _edgeFailureCooldownUntil.Clear();
            _edgeConsecutiveFailures.Clear();
            _edgeLastFailureTicks.Clear();
            _preferredEdgeByDc.Clear();
            _dcWssDeadUntil.Clear();
            _dcDirectDeadUntil.Clear();
            _dohWssEdgesByDc.Clear();
            _dohWssEdgeRefreshTicks.Clear();
            PrewarmedWsPool.HandleNetworkChanged();
        }

        public static void ForceRefreshNow()
        {
            ForceRefreshNow(true);
        }

        /// <summary>
        /// Immediately resets all Telegram WSS edge/DC caches, wakes the pre-warmed pool from idle backoff,
        /// rebuilds fresh pooled WSS sessions, and optionally tears down stuck active bridges so Telegram Desktop
        /// reconnects in &lt;50ms without restarting NetPulse.
        /// </summary>
        public static void ForceRefreshNow(bool disconnectActiveBridges)
        {
            _edgeFailureCooldownUntil.Clear();
            _edgeConsecutiveFailures.Clear();
            _edgeLastFailureTicks.Clear();
            _preferredEdgeByDc.Clear();
            _dcWssDeadUntil.Clear();
            _dcDirectDeadUntil.Clear();
            _dohWssEdgesByDc.Clear();
            _dohWssEdgeRefreshTicks.Clear();

            if (disconnectActiveBridges && !_activeBridgeTeardowns.IsEmpty)
            {
                foreach (var kv in _activeBridgeTeardowns)
                {
                    try { kv.Value?.Invoke(); } catch { }
                }
            }

            PrewarmedWsPool.HandleNetworkChanged();
        }

        public static void OnPowerResume()
        {
            OnNetworkChanged();
        }

        public static bool IsDcWssDead(int dcId)
        {
            long until;
            if (_dcWssDeadUntil.TryGetValue(dcId, out until))
            {
                if (until > DateTime.UtcNow.Ticks) return true;
                long ignored;
                _dcWssDeadUntil.TryRemove(dcId, out ignored);
            }
            return false;
        }

        private static void MarkDcWssDead(int dcId, int seconds)
        {
            // DC2 and DC4 carry primary reachable WSS edge (149.154.167.220); never blacklist whole DC2/4 permanently.
            // DC1/3/5 cool down for 30s (never 120s on a single drop) so transient ISP drops recover quickly.
            int effectiveSec = (dcId == 2 || dcId == 4)
                ? Math.Min(seconds, 10)
                : Math.Max(15, Math.Min(seconds, NonEuDcEdgeCooldownRepeatSec));
            _dcWssDeadUntil[dcId] = DateTime.UtcNow.AddSeconds(effectiveSec).Ticks;
            PrewarmedWsPool.PurgeOnDemandDc(dcId);
        }

        private static void ClearDcWssDead(int dcId)
        {
            long ignored;
            _dcWssDeadUntil.TryRemove(dcId, out ignored);
        }

        public static string NextWhitelistSni()
        {
            return PolymorphicStealthCodec.PickBenignSni();
        }

        public static void ConfigureWssSocket(Socket sock)
        {
            if (sock == null) return;
            try { sock.NoDelay = true; } catch { }
            try { sock.ReceiveBufferSize = WsSocketBufferSize; } catch { }
            try { sock.SendBufferSize = WsSocketBufferSize; } catch { }
            try { sock.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true); } catch { }
            try { sock.IOControl(IOControlCode.KeepAliveValues, WssTcpKeepAliveVals, null); } catch { }
            try { sock.SetSocketOption(SocketOptionLevel.Tcp, TcpKeepCntOption, 3); } catch { }
        }

        /// <summary>
        /// Binds 0.0.0.0:0 or [::]:0 with genuine OS TTL (zero TTL=117 wire marker) and registers the ephemeral
        /// local port in BOTH BypassOwnedLocalPorts and PolymorphicStealthCodec BEFORE Connect() is called,
        /// preventing WinDivert NAT loops cleanly.
        /// </summary>
        public const int PortReleaseGraceMs = PolymorphicStealthCodec.DefaultPortReleaseGraceMs;

        public static bool BindTrackedLocalPort(Socket sock, out ushort boundPort)
        {
            boundPort = 0;
            if (sock == null) return false;
            try
            {
                IPAddress bindAddr = (sock.AddressFamily == AddressFamily.InterNetworkV6)
                    ? IPAddress.IPv6Any
                    : IPAddress.Any;
                sock.Bind(new IPEndPoint(bindAddr, 0));
                var ep = sock.LocalEndPoint as IPEndPoint;
                if (ep != null && ep.Port > 0 && ep.Port <= 65535)
                {
                    boundPort = (ushort)ep.Port;
                    long ignored;
                    _portReleaseDeadlines.TryRemove(boundPort, out ignored);
                    BypassOwnedLocalPorts[boundPort] = 1;
                    PolymorphicStealthCodec.RegisterBypassOwnedPort(boundPort);
                    return true;
                }
            }
            catch { }
            return false;
        }

        /// <summary>
        /// Releases a tracked local port AFTER its socket has closed, keeping a short (<= 1.2s) FIN/ACK
        /// grace window via unified PolymorphicStealthCodec tracking so rapid OS port reuse stays safe.
        /// </summary>
        public static void ReleaseTrackedLocalPort(ushort port)
        {
            if (port == 0) return;
            _portReleaseDeadlines[port] = DateTime.UtcNow.AddMilliseconds(PortReleaseGraceMs).Ticks;
            byte ignored;
            BypassOwnedLocalPorts.TryRemove(port, out ignored);
            PolymorphicStealthCodec.ReleaseBypassOwnedPortMs(port, PortReleaseGraceMs);

            if (_portReleaseDeadlines.Count > 256)
            {
                long now = DateTime.UtcNow.Ticks;
                foreach (var kv in _portReleaseDeadlines)
                {
                    if (kv.Value <= now)
                    {
                        long removed;
                        _portReleaseDeadlines.TryRemove(kv.Key, out removed);
                    }
                }
            }
        }

        public static bool IsBypassOwnedLocalPort(ushort port, uint remoteIp = 0u, ushort remotePort = 0)
        {
            if (port == 0) return false;
            if (remoteIp == 0u && BypassOwnedLocalPorts.ContainsKey(port)) return true;

            long deadline;
            if (remoteIp == 0u && _portReleaseDeadlines.TryGetValue(port, out deadline))
            {
                if (deadline > DateTime.UtcNow.Ticks)
                    return true;
                long ignored;
                _portReleaseDeadlines.TryRemove(port, out ignored);
            }
            return PolymorphicStealthCodec.IsBypassOwnedLocalPort(port, remoteIp, remotePort);
        }

        /// <summary>
        /// Maps a destination IP or hostname accurately to Telegram production DC 1..5, or 0 if not a Telegram DC.
        /// Exact IPv4 octet routing:
        /// - 149.154.175.50..99  -> DC1
        /// - 149.154.167.40..89, 95.161.64.0/20, 185.76.151.0/24 -> DC2
        /// - 149.154.175.100..150, 149.154.174.0/24 -> DC3
        /// - 149.154.167.90..150, 149.154.162..166.*, 91.108.4.0/22, 91.108.8.0/22 -> DC4
        /// - 91.108.56.0/22, 91.108.16.0/22, 149.154.170.0/23 -> DC5
        /// </summary>
        public static int DetectTelegramDc(string hostOrIp)
        {
            if (string.IsNullOrWhiteSpace(hostOrIp)) return 0;
            string s = hostOrIp.Trim().ToLowerInvariant();
            if (s.StartsWith("[") && s.EndsWith("]"))
                s = s.Substring(1, s.Length - 2);

            // WebSocket / Web Telegram hostnames (including media -1 variants: kws2-1, kws4-1, etc.)
            if (s.EndsWith(".web.telegram.org") || s == "web.telegram.org")
            {
                if (s.StartsWith("kws1.") || s.StartsWith("kws1-") || s.StartsWith("zws1.") || s.StartsWith("zws1-") || s.StartsWith("pluto")) return 1;
                if (s.StartsWith("kws2.") || s.StartsWith("kws2-") || s.StartsWith("zws2.") || s.StartsWith("zws2-") || s.StartsWith("venus")) return 2;
                if (s.StartsWith("kws3.") || s.StartsWith("kws3-") || s.StartsWith("zws3.") || s.StartsWith("zws3-") || s.StartsWith("aurora")) return 3;
                if (s.StartsWith("kws4.") || s.StartsWith("kws4-") || s.StartsWith("zws4.") || s.StartsWith("zws4-") || s.StartsWith("vesta")) return 4;
                if (s.StartsWith("kws5.") || s.StartsWith("kws5-") || s.StartsWith("zws5.") || s.StartsWith("zws5-") || s.StartsWith("flora")) return 5;
                return 2;
            }

            IPAddress ip;
            if (IPAddress.TryParse(s, out ip))
            {
                if (ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    byte[] b = ip.GetAddressBytes();
                    byte b0 = b[0], b1 = b[1], b2 = b[2], b3 = b[3];

                    if (b0 == 149 && b1 == 154)
                    {
                        if (b2 == 175)
                        {
                            if (b3 >= 100 && b3 <= 255) return 3;
                            return 1; // Explicit coverage for 149.154.175.0..99
                        }
                        if (b2 == 174) return 3;
                        if (b2 == 167)
                        {
                            if (b3 >= 90 && b3 <= 150) return 4;
                            // Explicit coverage for ALL 149.154.167.* chat/WSS octets (.1..89 incl. .35/.41/.50 & .151..255 incl. .220) -> DC2
                            return 2;
                        }
                        if (b2 >= 162 && b2 <= 166) return 4;
                        if (b2 == 170 || b2 == 171) return 5;
                        if (b2 >= 160 && b2 <= 175) return 2;
                    }

                    if (b0 == 91 && b1 == 108)
                    {
                        if (b2 >= 4 && b2 <= 11) return 4;   // 91.108.4.0/22 & 91.108.8.0/22 (Amsterdam DC4)
                        if (b2 >= 12 && b2 <= 15) return 2;  // 91.108.12.0/22 (Amsterdam DC2)
                        if (b2 >= 16 && b2 <= 19) return 5;  // 91.108.16.0/22 (Singapore DC5)
                        if (b2 >= 20 && b2 <= 23) return 2;  // 91.108.20.0/22 (EU DC2/DC4)
                        if (b2 >= 56 && b2 <= 59) return 5;  // 91.108.56.0/22 (Singapore DC5)
                    }

                    if (b0 == 91 && b1 == 105 && (b2 == 192 || b2 == 193)) return 2;
                    if (b0 == 95 && b1 == 161 && b2 >= 64 && b2 <= 79) return 2; // 95.161.64.0/20 (incl. 95.161.76.0/24)
                    if (b0 == 185 && b1 == 76 && b2 == 151) return 2;
                    if (b0 == 194 && b1 == 221 && b2 == 250) return 4;

                    uint hostIp = ((uint)b0 << 24) | ((uint)b1 << 16) | ((uint)b2 << 8) | b3;
                    if (PacketDesyncCodec.IsTelegramDcIPv4(hostIp))
                        return 2;
                }
                else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    if (s.StartsWith("2001:b28:f23d:f001:")) return 1;
                    if (s.StartsWith("2001:67c:4e8:f002:")) return 2;
                    if (s.StartsWith("2001:b28:f23d:f003:")) return 3;
                    if (s.StartsWith("2001:67c:4e8:f004:")) return 4;
                    if (s.StartsWith("2001:b28:f23f:f005:")) return 5;
                    if (s.StartsWith("2001:b28:f23c:") || s.StartsWith("2a0a:f280:")) return 2;
                }
            }

            return 0;
        }

        public static string PrimaryWssHostForDc(int dcId, bool isMedia = false)
        {
            int dc = (dcId >= 1 && dcId <= 5) ? dcId : 2;
            return isMedia
                ? ("kws" + dc + "-1.web.telegram.org")
                : ("kws" + dc + ".web.telegram.org");
        }

        public static string[] CandidateWssHostsForDc(int dcId, bool isMedia)
        {
            int dc = (dcId >= 1 && dcId <= 5) ? dcId : 2;
            string mainHost = "kws" + dc + ".web.telegram.org";
            string mediaHost = "kws" + dc + "-1.web.telegram.org";
            return isMedia
                ? new string[] { mediaHost, mainHost }
                : new string[] { mainHost, mediaHost };
        }

        private static readonly ConcurrentDictionary<int, string[]> _dohWssEdgesByDc =
            new ConcurrentDictionary<int, string[]>();
        private static readonly ConcurrentDictionary<int, long> _dohWssEdgeRefreshTicks =
            new ConcurrentDictionary<int, long>();

        internal static bool IsValidPublicTelegramEdgeIpv4(string ip)
        {
            if (string.IsNullOrWhiteSpace(ip)) return false;
            ip = ip.Trim();
            if (ip == "149.154.167.99") return false; // TSPU-blackholed DC4 edge in RU
            IPAddress parsed;
            if (!IPAddress.TryParse(ip, out parsed) || parsed.AddressFamily != AddressFamily.InterNetwork)
                return false;
            byte[] b = parsed.GetAddressBytes();
            if (b[0] == 127 || b[0] == 10 || b[0] == 0) return false;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return false;
            if (b[0] == 192 && b[1] == 168) return false;
            if (b[0] == 169 && b[1] == 254) return false;
            if (b[0] == 198 && (b[1] == 18 || b[1] == 19)) return false; // Clash/Sing-box Fake-IP
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return false; // CGNAT
            return true;
        }

        private static string[] GetStaticVerifiedWssEdgeIpsForDc(int dcId)
        {
            switch (dcId)
            {
                case 1:
                case 3:
                    return new string[] { "149.154.174.100", "149.154.175.209" };
                case 2:
                case 4:
                    return new string[] { "149.154.167.220" };
                case 5:
                    return new string[] { "149.154.170.100", "149.154.170.96", "149.154.170.200" };
                default:
                    return new string[] { "149.154.167.220" };
            }
        }

        private static void TriggerBackgroundDohWssEdgeRefresh(int dcId)
        {
            int dc = (dcId >= 1 && dcId <= 5) ? dcId : 2;
            long nowTicks = DateTime.UtcNow.Ticks;
            long lastTicks;
            if (_dohWssEdgeRefreshTicks.TryGetValue(dc, out lastTicks) &&
                nowTicks - lastTicks < TimeSpan.FromSeconds(60).Ticks)
            {
                return;
            }
            _dohWssEdgeRefreshTicks[dc] = nowTicks;

            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    RefreshDohWssEdgesForDcNow(dc, 1200);
                }
                catch { }
            });
        }

        internal static void RefreshDohWssEdgesForDcNow(int dcId, int timeoutMs = 1200)
        {
            int dc = (dcId >= 1 && dcId <= 5) ? dcId : 2;
            var merged = new List<string>(8);
            string[] baseHosts = CandidateWssHostsForDc(dc, false);
            var discoveryHosts = new List<string>(baseHosts.Length + 1);
            discoveryHosts.AddRange(baseHosts);
            discoveryHosts.Add("zws" + dc + ".web.telegram.org");

            for (int h = 0; h < discoveryHosts.Count; h++)
            {
                try
                {
                    IPAddress[] resolved = DohResolver.Resolve(discoveryHosts[h], timeoutMs);
                    if (resolved == null) continue;
                    for (int i = 0; i < resolved.Length; i++)
                    {
                        string ip = resolved[i].ToString();
                        if (IsValidPublicTelegramEdgeIpv4(ip) && !merged.Contains(ip))
                        {
                            merged.Add(ip);
                        }
                    }
                }
                catch { }
            }
            if (merged.Count > 0)
            {
                _dohWssEdgesByDc[dc] = merged.ToArray();
            }
        }

        public static string[] VerifiedWssEdgeIpsForDc(int dcId)
        {
            int dc = (dcId >= 1 && dcId <= 5) ? dcId : 2;
            bool rejectDc24OnlyEdge = (dc == 1 || dc == 3 || dc == 5);
            string[] baseIps = GetStaticVerifiedWssEdgeIpsForDc(dc);
            var combined = new List<string>(8);
            for (int i = 0; i < baseIps.Length; i++)
            {
                if (IsValidPublicTelegramEdgeIpv4(baseIps[i]) &&
                    (!rejectDc24OnlyEdge || !IsPrimaryHealthyWssEdge(baseIps[i])) &&
                    !combined.Contains(baseIps[i]))
                    combined.Add(baseIps[i]);
            }

            // Merge cached DoH results synchronously with ZERO blocking stall
            string[] cachedDoh;
            if (_dohWssEdgesByDc.TryGetValue(dc, out cachedDoh) && cachedDoh != null)
            {
                for (int i = 0; i < cachedDoh.Length; i++)
                {
                    if (IsValidPublicTelegramEdgeIpv4(cachedDoh[i]) &&
                        (!rejectDc24OnlyEdge || !IsPrimaryHealthyWssEdge(cachedDoh[i])) &&
                        !combined.Contains(cachedDoh[i]))
                        combined.Add(cachedDoh[i]);
                }
            }

            string[] hosts = CandidateWssHostsForDc(dc, false);
            bool missedCache = false;
            for (int h = 0; h < hosts.Length; h++)
            {
                IPAddress[] hostIps;
                if (DohResolver.TryGetCachedAddresses(hosts[h], out hostIps) && hostIps != null)
                {
                    for (int i = 0; i < hostIps.Length; i++)
                    {
                        string ip = hostIps[i].ToString();
                        if (IsValidPublicTelegramEdgeIpv4(ip) &&
                            (!rejectDc24OnlyEdge || !IsPrimaryHealthyWssEdge(ip)) &&
                            !combined.Contains(ip))
                            combined.Add(ip);
                    }
                }
                else
                {
                    missedCache = true;
                }
            }

            long lastDohRefresh;
            bool staleDohRefresh = !_dohWssEdgeRefreshTicks.TryGetValue(dc, out lastDohRefresh) ||
                                   (DateTime.UtcNow.Ticks - lastDohRefresh) > TimeSpan.FromMinutes(10).Ticks;
            if ((missedCache || staleDohRefresh) && PrewarmedWsPool.IsActive && !PrewarmedWsPool.IsDeepIdle(DateTime.UtcNow.Ticks))
            {
                TriggerBackgroundDohWssEdgeRefresh(dc);
            }

            return combined.ToArray();
        }

        /// <summary>
        /// Verifies that the server's X.509 certificate chain is valid and its leaf certificate SAN
        /// belongs to official Telegram domains (*.web.telegram.org, *.telegram.org, *.telesco.pe).
        /// </summary>
        public static bool VerifyOfficialTelegramCertificate(X509Certificate cert, X509Chain chain, SslPolicyErrors errors)
        {
            if (cert == null) return false;
            if ((errors & ~SslPolicyErrors.RemoteCertificateNameMismatch) != SslPolicyErrors.None)
                return false;

            X509Certificate2 ownedCert2 = null;
            try
            {
                X509Certificate2 cert2 = cert as X509Certificate2;
                if (cert2 == null)
                {
                    ownedCert2 = new X509Certificate2(cert);
                    cert2 = ownedCert2;
                }
                string subject = (cert2.Subject ?? "").ToLowerInvariant();
                if (IsOfficialTelegramName(subject))
                    return true;

                string dnsName = (cert2.GetNameInfo(X509NameType.DnsName, false) ?? "").ToLowerInvariant();
                if (IsOfficialTelegramName(dnsName))
                    return true;

                foreach (X509Extension ext in cert2.Extensions)
                {
                    if (ext.Oid != null && ext.Oid.Value == "2.5.29.17") // SAN
                    {
                        string formatted = (ext.Format(false) ?? "").ToLowerInvariant();
                        if (IsOfficialTelegramName(formatted))
                            return true;
                        string rawAscii = Encoding.ASCII.GetString(ext.RawData).ToLowerInvariant();
                        if (IsOfficialTelegramName(rawAscii))
                            return true;
                    }
                }
            }
            catch { }
            finally
            {
                if (ownedCert2 != null)
                {
                    try { ownedCert2.Dispose(); } catch { }
                }
            }
            return false;
        }

        private static bool MatchesOfficialTelegramHostExactOrSuffix(string candidate)
        {
            if (string.IsNullOrEmpty(candidate)) return false;
            string h = candidate.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.StartsWith("*.", StringComparison.Ordinal))
            {
                h = h.Substring(2);
            }
            if (h.Length == 0 || h.IndexOf('*') >= 0) return false;
            return h == "web.telegram.org" || h.EndsWith(".web.telegram.org", StringComparison.Ordinal) ||
                   h == "telegram.org" || h.EndsWith(".telegram.org", StringComparison.Ordinal) ||
                   h == "telesco.pe" || h.EndsWith(".telesco.pe", StringComparison.Ordinal);
        }

        public static bool IsOfficialTelegramName(string text)
        {
            if (string.IsNullOrEmpty(text)) return false;
            int len = text.Length;
            int i = 0;
            while (i < len)
            {
                while (i < len && !IsHostnameTokenChar(text[i])) i++;
                int start = i;
                while (i < len && IsHostnameTokenChar(text[i])) i++;
                if (i > start)
                {
                    string token = text.Substring(start, i - start);
                    if (MatchesOfficialTelegramHostExactOrSuffix(token))
                        return true;
                }
            }
            return false;
        }

        private static bool IsHostnameTokenChar(char c)
        {
            return (c >= 'a' && c <= 'z') ||
                   (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') ||
                   c == '-' || c == '.' || c == '*';
        }

        /// <summary>
        /// Normalizes a raw signed 16-bit MTProto Obfuscated2 DC ID (handling positive chat DCs 1..5,
        /// negative media DCs -1..-5, and >10000 test/media offsets like 10002 / -10004).
        /// Returns 0 if the raw DC is unspecified or invalid (caller should fall back to IP-based DC).
        /// </summary>
        public static int NormalizeObfuscated2DcId(short rawDc, out bool isMedia)
        {
            isMedia = (rawDc < 0);
            int absDc = Math.Abs((int)rawDc);
            if (absDc > 10000)
            {
                absDc %= 10000;
            }
            if (absDc >= 1 && absDc <= 5)
            {
                return absDc;
            }
            return 0;
        }

        /// <summary>
        /// Validates a 64-byte MTProto Obfuscated2 handshake header, extracts the client's signed DC ID
        /// and media flag (rawDc &lt; 0) from decrypted bytes [60..61] without clobbering valid signed/media
        /// DC IDs, and patches fallbackDcId into [60..61] ONLY when bytes [60..61] were unspecified/invalid.
        /// </summary>
        public static bool TryExtractAndPatchObfuscated2DcId(byte[] initBuf, int len, int fallbackDcId,
            out int effectiveDcId, out bool isMedia, out short rawDc)
        {
            effectiveDcId = (fallbackDcId >= 1 && fallbackDcId <= 5) ? fallbackDcId : 2;
            isMedia = false;
            rawDc = 0;
            if (initBuf == null || len < 64) return false;
            if (TlsDpiSplitter.LooksLikeClientHello(initBuf, len)) return false;

            try
            {
                byte[] key = new byte[32];
                byte[] iv = new byte[16];
                Buffer.BlockCopy(initBuf, 8, key, 0, 32);
                Buffer.BlockCopy(initBuf, 40, iv, 0, 16);

                byte[] keystream64 = GenerateAesCtrKeystreamBlock64(key, iv);
                int p0 = (initBuf[56] ^ keystream64[56]) & 0xFF;
                int p1 = (initBuf[57] ^ keystream64[57]) & 0xFF;
                int p2 = (initBuf[58] ^ keystream64[58]) & 0xFF;
                int p3 = (initBuf[59] ^ keystream64[59]) & 0xFF;

                if (p0 != p1 || p1 != p2 || p2 != p3) return false;
                if (p0 != 0xEF && p0 != 0xDD && p0 != 0xEE) return false;

                int rawDcLo = (initBuf[60] ^ keystream64[60]) & 0xFF;
                int rawDcHi = (initBuf[61] ^ keystream64[61]) & 0xFF;
                rawDc = unchecked((short)(rawDcLo | (rawDcHi << 8)));

                bool mediaFlag;
                int normalized = NormalizeObfuscated2DcId(rawDc, out mediaFlag);
                isMedia = mediaFlag;

                if (normalized >= 1 && normalized <= 5)
                {
                    effectiveDcId = normalized;
                    // IMPORTANT: Preserve client's original signed bytes [60..61] (e.g., -2, -4, 10002)
                    // so Telegram media-only DCs and auth keys remain 100% intact!
                    return true;
                }

                // Only patch bytes [60..61] when client sent 0 / out-of-range DC ID
                short patchedDc = (short)(isMedia ? -effectiveDcId : effectiveDcId);
                initBuf[60] = (byte)((patchedDc & 0xFF) ^ (keystream64[60] & 0xFF));
                initBuf[61] = (byte)(((patchedDc >> 8) & 0xFF) ^ (keystream64[61] & 0xFF));
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static bool TryExtractAndPatchObfuscated2DcId(byte[] initBuf, int len, int fallbackDcId, out int effectiveDcId)
        {
            bool ignoredMedia;
            short ignoredRaw;
            return TryExtractAndPatchObfuscated2DcId(initBuf, len, fallbackDcId, out effectiveDcId, out ignoredMedia, out ignoredRaw);
        }

        public static bool TryPatchObfuscated2DcId(byte[] initBuf, int len, int dcId)
        {
            if (initBuf == null || len < 64 || dcId < 1 || dcId > 5) return false;
            int ignored;
            return TryExtractAndPatchObfuscated2DcId(initBuf, len, dcId, out ignored);
        }

        private static byte[] GenerateAesCtrKeystreamBlock64(byte[] key, byte[] iv)
        {
            byte[] ks = new byte[64];
            byte[] counter = new byte[16];
            Buffer.BlockCopy(iv, 0, counter, 0, 16);

            using (var aes = Aes.Create())
            {
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = key;
                using (ICryptoTransform enc = aes.CreateEncryptor())
                {
                    for (int block = 0; block < 4; block++)
                    {
                        byte[] outBlock = new byte[16];
                        enc.TransformBlock(counter, 0, 16, outBlock, 0);
                        Buffer.BlockCopy(outBlock, 0, ks, block * 16, 16);
                        IncrementCounterBe(counter);
                    }
                }
            }
            return ks;
        }

        private static void IncrementCounterBe(byte[] counter)
        {
            for (int i = 15; i >= 0; i--)
            {
                if (++counter[i] != 0) break;
            }
        }

        internal static readonly int[] SynStaggerDeltasMs = new int[] { 0, 180, 420 }; // Raised above 99-132ms wire RTT -> zero premature SYN aborts!

        /// <summary>
        /// Races up to 3 staggered parallel TCP SYNs (deltas 0, 180, 420ms — above physical wire RTT) to ip:port
        /// using WinDivert-excluded owned local ports so healthy connections complete on 1 clean SYN with zero RST aborts.
        /// </summary>
        public static Socket DialTrackedEdgeWithRetry(string ip, int port, int timeoutMs, int attempts, out ushort winningLocalPort)
        {
            return DialTrackedEdgeWithRetry(ip, port, timeoutMs, attempts, CancellationToken.None, out winningLocalPort);
        }

        internal static Socket DialTrackedEdgeWithRetry(string ip, int port, int timeoutMs, int attempts,
            CancellationToken ct, out ushort winningLocalPort, Action<ushort, Socket> onTrackSocket = null, Action<ushort> onUntrackSocket = null,
            int secondSynStaggerMsOverride = 0)
        {
            winningLocalPort = 0;
            if (ct.IsCancellationRequested) return null;
            IPAddress parsed;
            if (!IPAddress.TryParse(ip, out parsed)) return null;

            int count = Math.Max(1, Math.Min(attempts, SynStaggerDeltasMs.Length));
            Socket winner = null;
            ushort winPort = 0;
            int done = 0;
            int allScheduled = 0;
            int activePending = 0;
            int evtRefs = 1;
            object lockObj = new object();
            var winEvt = new ManualResetEventSlim(false);
            var activeSockets = new List<KeyValuePair<Socket, ushort>>(count);
            var dialSw = System.Diagnostics.Stopwatch.StartNew();

            Action releaseWinEvtRef = () =>
            {
                if (Interlocked.Decrement(ref evtRefs) == 0)
                {
                    try { winEvt.Dispose(); } catch { }
                }
            };

            Action<Socket, ushort> cleanupAttempt = (s, localPort) =>
            {
                try { s?.Close(); } catch { }
                if (localPort != 0)
                {
                    try { onUntrackSocket?.Invoke(localPort); } catch { }
                    ReleaseTrackedLocalPort(localPort);
                }
            };

            Action finishAllLosers = () =>
            {
                List<KeyValuePair<Socket, ushort>> toClose = null;
                lock (lockObj)
                {
                    Interlocked.Exchange(ref done, 1);
                    if (activeSockets.Count > 0)
                    {
                        toClose = new List<KeyValuePair<Socket, ushort>>(activeSockets.Count);
                        for (int k = 0; k < activeSockets.Count; k++)
                        {
                            if (!ReferenceEquals(activeSockets[k].Key, winner))
                            {
                                toClose.Add(activeSockets[k]);
                            }
                        }
                        activeSockets.Clear();
                    }
                }
                if (toClose != null)
                {
                    for (int k = 0; k < toClose.Count; k++)
                    {
                        cleanupAttempt(toClose[k].Key, toClose[k].Value);
                    }
                }
            };

            Action startOneAttempt = () =>
            {
                if (Volatile.Read(ref done) != 0 || ct.IsCancellationRequested) return;
                Socket s = null;
                ushort localPort = 0;
                bool addedToActive = false;
                try
                {
                    s = new Socket(parsed.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                    ConfigureWssSocket(s);
                    s.ReceiveTimeout = timeoutMs;
                    s.SendTimeout = timeoutMs;
                    BindTrackedLocalPort(s, out localPort);
                    try { OnDialSocketCreatedForTest?.Invoke(s); } catch { }
                    PhysicalInterfaceRouter.ApplyOutboundBypassIfActive(s, parsed);
                    if (localPort != 0) onTrackSocket?.Invoke(localPort, s);

                    lock (lockObj)
                    {
                        if (Volatile.Read(ref done) == 0 && !ct.IsCancellationRequested)
                        {
                            activeSockets.Add(new KeyValuePair<Socket, ushort>(s, localPort));
                            Interlocked.Increment(ref activePending);
                            addedToActive = true;
                        }
                    }

                    if (!addedToActive)
                    {
                        cleanupAttempt(s, localPort);
                        return;
                    }

                    Socket attemptSock = s;
                    ushort attemptPort = localPort;
                    Interlocked.Increment(ref evtRefs);
                    s.BeginConnect(parsed, port, ar =>
                    {
                        bool won = false;
                        try
                        {
                            attemptSock.EndConnect(ar);
                            lock (lockObj)
                            {
                                if (Volatile.Read(ref done) == 0 && winner == null && !ct.IsCancellationRequested)
                                {
                                    winner = attemptSock;
                                    winPort = attemptPort;
                                    won = true;
                                    Interlocked.Exchange(ref done, 1);
                                }
                            }
                        }
                        catch { }
                        finally
                        {
                            if (won)
                            {
                                finishAllLosers();
                                try { winEvt.Set(); } catch { }
                            }
                            else
                            {
                                bool shouldCleanup = false;
                                lock (lockObj)
                                {
                                    for (int k = activeSockets.Count - 1; k >= 0; k--)
                                    {
                                        if (ReferenceEquals(activeSockets[k].Key, attemptSock))
                                        {
                                            activeSockets.RemoveAt(k);
                                            shouldCleanup = true;
                                            break;
                                        }
                                    }
                                }
                                if (shouldCleanup)
                                {
                                    cleanupAttempt(attemptSock, attemptPort);
                                }
                                if (Interlocked.Decrement(ref activePending) <= 0 &&
                                    Volatile.Read(ref allScheduled) != 0)
                                {
                                    try { winEvt.Set(); } catch { }
                                }
                            }
                            releaseWinEvtRef();
                        }
                    }, null);
                }
                catch
                {
                    if (addedToActive)
                    {
                        lock (lockObj)
                        {
                            for (int k = activeSockets.Count - 1; k >= 0; k--)
                            {
                                if (ReferenceEquals(activeSockets[k].Key, s))
                                {
                                    activeSockets.RemoveAt(k);
                                    break;
                                }
                            }
                        }
                        if (Interlocked.Decrement(ref activePending) <= 0 &&
                            Volatile.Read(ref allScheduled) != 0)
                        {
                            try { winEvt.Set(); } catch { }
                        }
                        releaseWinEvtRef();
                    }
                    cleanupAttempt(s, localPort);
                }
            };

            using (ct.Register(() => { finishAllLosers(); try { if (Volatile.Read(ref evtRefs) > 0) winEvt.Set(); } catch { } }))
            {
                for (int idx = 0; idx < count; idx++)
                {
                    if (idx > 0)
                    {
                        int waitDelta = (idx == 1 && secondSynStaggerMsOverride > 0)
                            ? secondSynStaggerMsOverride
                            : (idx < SynStaggerDeltasMs.Length ? SynStaggerDeltasMs[idx] : 240);
                        bool signalled = false;
                        try { signalled = winEvt.Wait(waitDelta, ct); }
                        catch (OperationCanceledException) { signalled = true; }
                        if (signalled) break;
                    }
                    if (Volatile.Read(ref done) != 0 || ct.IsCancellationRequested) break;
                    startOneAttempt();
                }

                Volatile.Write(ref allScheduled, 1);
                if (Volatile.Read(ref done) == 0 && !ct.IsCancellationRequested &&
                    Volatile.Read(ref activePending) > 0)
                {
                    int remainingWait = Math.Max(20, (timeoutMs + 280) - (int)dialSw.ElapsedMilliseconds);
                    try { winEvt.Wait(remainingWait, ct); } catch { }
                }
            }

            finishAllLosers();
            releaseWinEvtRef();

            winningLocalPort = winPort;
            return winner;
        }

        private static readonly ConcurrentDictionary<string, int> _edgeConsecutiveFailures =
            new ConcurrentDictionary<string, int>();

        private static bool IsEdgeOnCooldown(string ip)
        {
            long until;
            if (_edgeFailureCooldownUntil.TryGetValue(ip, out until))
            {
                if (until > DateTime.UtcNow.Ticks) return true;
                long ignored;
                _edgeFailureCooldownUntil.TryRemove(ip, out ignored);
            }
            return false;
        }

        public static string[] VerifiedDirectMtprotoIpsForDc(int dcId)
        {
            switch (dcId)
            {
                case 1: return new string[] { "149.154.175.53", "149.154.175.50" };
                case 2: return new string[] { "149.154.167.50", "149.154.167.51" };
                case 3: return new string[] { "149.154.175.100", "149.154.175.117" };
                case 4: return new string[] { "149.154.167.91", "149.154.167.92" };
                case 5: return new string[] { "91.108.56.130", "149.154.171.5" };
                default: return new string[] { "149.154.167.50", "149.154.167.51" };
            }
        }

        private static bool IsPrimaryHealthyWssEdge(string ip)
        {
            return ip == "149.154.167.220";
        }

        internal static int ComputeEdgeCooldownSeconds(string ip, int consecutiveFails, int requestedSeconds)
        {
            if (IsPrimaryHealthyWssEdge(ip))
            {
                return (consecutiveFails < 2) ? 0 : Math.Min(requestedSeconds, 10);
            }
            if (consecutiveFails >= 2)
            {
                return Math.Max(requestedSeconds, NonEuDcEdgeCooldownRepeatSec);
            }
            return Math.Min(Math.Max(requestedSeconds, NonEuDcEdgeCooldownFirstSec), 30);
        }

        private static void MarkEdgeCooldown(string ip, int seconds)
        {
            long nowTicks = DateTime.UtcNow.Ticks;
            long prevFailTicks;
            bool staleStreak = _edgeLastFailureTicks.TryGetValue(ip, out prevFailTicks) &&
                               (nowTicks - prevFailTicks) > TimeSpan.FromMinutes(5).Ticks;
            _edgeLastFailureTicks[ip] = nowTicks;

            int fails = staleStreak
                ? (_edgeConsecutiveFailures[ip] = 1)
                : _edgeConsecutiveFailures.AddOrUpdate(ip, 1, (_, cur) => cur + 1);

            // Protect primary .220 edge against 1st transient jitter; cool down secondary / DC1/3/5 edges
            // gradually 20s -> 60s instead of 60s -> 180s so single SYN drops never trigger multi-minute blackouts.
            int effectiveSec = ComputeEdgeCooldownSeconds(ip, fails, seconds);
            if (effectiveSec > 0)
            {
                _edgeFailureCooldownUntil[ip] = nowTicks + TimeSpan.FromSeconds(effectiveSec).Ticks;
                ClearPreferredEdgeIfMatches(ip);
            }
        }

        private static void ClearPreferredEdgeIfMatches(string ip)
        {
            if (string.IsNullOrEmpty(ip) || _preferredEdgeByDc.IsEmpty) return;
            foreach (var kv in _preferredEdgeByDc)
            {
                if (string.Equals(kv.Value, ip, StringComparison.Ordinal))
                {
                    string removed;
                    _preferredEdgeByDc.TryRemove(kv.Key, out removed);
                }
            }
        }

        private static void DemoteBrokenPreferredEdge(int dcId, string ip)
        {
            if (string.IsNullOrEmpty(ip)) return;
            string cur;
            if (_preferredEdgeByDc.TryGetValue(dcId, out cur) && string.Equals(cur, ip, StringComparison.Ordinal))
            {
                string removed;
                _preferredEdgeByDc.TryRemove(dcId, out removed);
            }
            if (!IsPrimaryHealthyWssEdge(ip))
            {
                _edgeFailureCooldownUntil[ip] = DateTime.UtcNow.AddSeconds(15).Ticks;
            }
            TriggerBackgroundDohWssEdgeRefresh(dcId);
        }

        private static void ClearEdgeCooldown(string ip)
        {
            long ignored;
            int ignoredFails;
            _edgeFailureCooldownUntil.TryRemove(ip, out ignored);
            _edgeConsecutiveFailures.TryRemove(ip, out ignoredFails);
            _edgeLastFailureTicks.TryRemove(ip, out ignored);
        }

        /// <summary>
        /// Single-attempt spoofed-SNI TLS 1.2/1.3 + WebSocket (/apiws) upgrade to edgeIp:443.
        /// </summary>
        private static SslStream TrySingleWssHandshake(string ip, string wssHost, string spoofSni,
            int connectTimeoutMs, int synAttempts, int tlsTimeoutMs,
            CancellationToken ct, Action<ushort, Socket> onTrackSocket, Action<ushort> onUntrackSocket,
            out Socket edgeSocket, out ushort trackedLocalPort, out int httpStatusCode, out bool tcpConnected,
            int secondSynStaggerMsOverride = 0)
        {
            edgeSocket = null;
            trackedLocalPort = 0;
            httpStatusCode = 0;
            tcpConnected = false;
            if (ct.IsCancellationRequested) return null;

            Socket sock = null;
            ushort localPort = 0;
            try
            {
                sock = DialTrackedEdgeWithRetry(ip, 443, connectTimeoutMs, synAttempts, ct, out localPort,
                    onTrackSocket, onUntrackSocket, secondSynStaggerMsOverride);
                if (sock == null) return null;

                tcpConnected = true;
                ConfigureWssSocket(sock);
                sock.ReceiveTimeout = tlsTimeoutMs;
                sock.SendTimeout = tlsTimeoutMs;

                using (ct.Register(() => { try { sock?.Close(); } catch { } }))
                {
                    var netStream = new NetworkStream(sock, true);
                    var ssl = new SslStream(netStream, false,
                        (sender, cert, chain, errors) => VerifyOfficialTelegramCertificate(cert, chain, errors));

                    ssl.AuthenticateAsClient(spoofSni, null, DohResolver.SafeClientSslProtocols, false);

                    if (ct.IsCancellationRequested || !PerformWebSocketUpgrade(ssl, wssHost, out httpStatusCode))
                    {
                        try { ssl.Dispose(); } catch { }
                        if (localPort != 0)
                        {
                            onUntrackSocket?.Invoke(localPort);
                            ReleaseTrackedLocalPort(localPort);
                        }
                        return null;
                    }

                    sock.ReceiveTimeout = 0;
                    sock.SendTimeout = 0;
                    edgeSocket = sock;
                    trackedLocalPort = localPort;
                    return ssl;
                }
            }
            catch
            {
                if (sock != null)
                {
                    try { sock.Close(); } catch { }
                }
                if (localPort != 0)
                {
                    onUntrackSocket?.Invoke(localPort);
                    ReleaseTrackedLocalPort(localPort);
                }
                return null;
            }
        }

        private const int MaxPooledWsBuffers = 64;
        private const int WsFrameBufferSize = WsStreamBufferSize + 16;
        private static readonly ConcurrentStack<byte[]> WsBufferPool = new ConcurrentStack<byte[]>();
        private static readonly ConcurrentStack<byte[]> WsFrameBufferPool = new ConcurrentStack<byte[]>();

        internal static byte[] RentWsBuffer()
        {
            byte[] buf;
            if (WsBufferPool.TryPop(out buf)) return buf;
            return new byte[WsStreamBufferSize];
        }

        internal static void ReturnWsBuffer(byte[] buf)
        {
            if (buf != null && buf.Length == WsStreamBufferSize && WsBufferPool.Count < MaxPooledWsBuffers)
            {
                WsBufferPool.Push(buf);
            }
        }

        internal static byte[] RentWsFrameBuffer()
        {
            byte[] buf;
            if (WsFrameBufferPool.TryPop(out buf)) return buf;
            return new byte[WsFrameBufferSize];
        }

        internal static void ReturnWsFrameBuffer(byte[] buf)
        {
            if (buf != null && buf.Length == WsFrameBufferSize && WsFrameBufferPool.Count < MaxPooledWsBuffers)
            {
                WsFrameBufferPool.Push(buf);
            }
        }

        internal static void TrimIdleWsBufferPools(int maxRetain)
        {
            byte[] dropped;
            while (WsBufferPool.Count > maxRetain && WsBufferPool.TryPop(out dropped)) { }
            while (WsFrameBufferPool.Count > maxRetain && WsFrameBufferPool.TryPop(out dropped)) { }
            while (_httpHeaderBufPool.Count > maxRetain && _httpHeaderBufPool.TryPop(out dropped)) { }
        }

        /// <summary>
        /// Races hedged spoofed-SNI TLS+WSS handshakes:
        /// - DC2/DC4: 4x staggered parallel SYNs (0, 40, 140, 260ms, 900ms timeout) to healthy .220 edge + distinct RU SNIs.
        /// - DC1/3/5: fast-fail in 350ms with single SYN (never hits .220 which returns 302).
        /// </summary>
        private static SslStream OpenHedgedPrimaryWss(int dcId, string primaryIp, string secondaryIp, string[] candidateHosts, int timeoutMs,
            CancellationToken ct, Action<ushort, Socket> onTrackSocket, Action<ushort> onUntrackSocket,
            out Socket edgeSocket, out string usedSni, out ushort trackedLocalPort, out bool anyTcpConnected)
        {
            edgeSocket = null;
            usedSni = null;
            trackedLocalPort = 0;
            anyTcpConnected = false;
            if (ct.IsCancellationRequested) return null;

            SslStream winnerSsl = null;
            Socket winnerSock = null;
            string winnerSni = null;
            ushort winnerPort = 0;
            string winnerIp = null;
            int tcpOkFlag = 0;
            object lockObj = new object();

            bool fastFailDc = (dcId == 1 || dcId == 3 || dcId == 5);
            int synTimeoutMs = fastFailDc ? Math.Min(timeoutMs, NonEuDcSynTimeoutMs) : Math.Min(timeoutMs, 950);
            int synAttempts = fastFailDc ? NonEuDcSynAttempts : SynStaggerDeltasMs.Length;
            int tlsTimeoutMs = fastFailDc ? Math.Min(timeoutMs, NonEuDcTlsTimeoutMs) : Math.Min(timeoutMs, 1100);
            int secondSynStaggerMs = fastFailDc ? NonEuDcSynStaggerMs : 0;
            bool hasDistinctSecondary = !string.IsNullOrEmpty(secondaryIp) &&
                                        !string.Equals(primaryIp, secondaryIp, StringComparison.Ordinal) &&
                                        (!fastFailDc ? !IsEdgeOnCooldown(secondaryIp) : true);
            int attemptCount = (fastFailDc && hasDistinctSecondary) ? 2 : (hasDistinctSecondary ? 3 : 2);
            var winEvt = new ManualResetEventSlim(false);
            var raceCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            int sharedRefs = 1;
            Action releaseRaceHandles = () =>
            {
                if (Interlocked.Decrement(ref sharedRefs) == 0)
                {
                    try { winEvt.Dispose(); } catch { }
                    try { raceCts.Dispose(); } catch { }
                }
            };

            {
                CancellationToken raceToken = raceCts.Token;
                int remaining = attemptCount;

                for (int attempt = 0; attempt < attemptCount; attempt++)
                {
                    int localAttempt = attempt;
                    if (localAttempt > 0)
                    {
                        int hedgeDelayMs = fastFailDc
                            ? NonEuDcSynStaggerMs
                            : (hasDistinctSecondary ? (localAttempt == 1 ? 180 : 380) : 380);
                        try
                        {
                            if (winEvt.Wait(hedgeDelayMs, raceToken))
                            {
                                Interlocked.Add(ref remaining, -(attemptCount - localAttempt));
                                break;
                            }
                        }
                        catch
                        {
                            Interlocked.Add(ref remaining, -(attemptCount - localAttempt));
                            break;
                        }
                    }

                    Interlocked.Increment(ref sharedRefs);
                    ThreadPool.QueueUserWorkItem(_ =>
                    {
                        string ipToDial = (hasDistinctSecondary && ((fastFailDc && localAttempt == 1) || (!fastFailDc && localAttempt == 2)))
                            ? secondaryIp
                            : primaryIp;
                        int attSynCount = IsPrimaryHealthyWssEdge(ipToDial)
                            ? (localAttempt == 0 ? synAttempts : 2)
                            : (fastFailDc ? NonEuDcSynAttempts : 2);
                        string spoofSni = NextWhitelistSni();
                        string wssHost = candidateHosts[0];

                        Socket sock = null;
                        ushort port = 0;
                        SslStream ssl = null;
                        bool kept = false;
                        try
                        {
                            if (winEvt.IsSet || raceToken.IsCancellationRequested) return;
                            int httpStatus;
                            bool tcpOk;
                            ssl = TrySingleWssHandshake(ipToDial, wssHost, spoofSni,
                                synTimeoutMs, attSynCount, tlsTimeoutMs,
                                raceToken, onTrackSocket, onUntrackSocket,
                                out sock, out port, out httpStatus, out tcpOk,
                                secondSynStaggerMs);
                            if (tcpOk) Interlocked.Exchange(ref tcpOkFlag, 1);

                            if (ssl != null)
                            {
                                ClearEdgeCooldown(ipToDial);
                                ClearDcWssDead(dcId);
                                lock (lockObj)
                                {
                                    bool sockAlive = false;
                                    try { sockAlive = sock != null && sock.Connected; } catch { sockAlive = false; }
                                    if (winnerSsl == null && !raceToken.IsCancellationRequested && sockAlive)
                                    {
                                        winnerSsl = ssl;
                                        winnerSock = sock;
                                        winnerPort = port;
                                        winnerSni = spoofSni + " -> " + wssHost;
                                        winnerIp = ipToDial;
                                        kept = true;
                                        try { winEvt.Set(); } catch { }
                                        try { raceCts.Cancel(); } catch { }
                                    }
                                }
                            }
                            else if (!tcpOk && !raceToken.IsCancellationRequested)
                            {
                                MarkEdgeCooldown(ipToDial, NonEuDcEdgeCooldownFirstSec);
                            }
                            else if (tcpOk && !raceToken.IsCancellationRequested)
                            {
                                DemoteBrokenPreferredEdge(dcId, ipToDial);
                            }
                        }
                        catch { }
                        finally
                        {
                            if (!kept)
                            {
                                try { ssl?.Dispose(); } catch { }
                                try { sock?.Close(); } catch { }
                                if (port != 0)
                                {
                                    onUntrackSocket?.Invoke(port);
                                    ReleaseTrackedLocalPort(port);
                                }
                            }
                            if (Interlocked.Decrement(ref remaining) <= 0)
                            {
                                try { winEvt.Set(); } catch { }
                            }
                            releaseRaceHandles();
                        }
                    });
                }

                try { winEvt.Wait(Math.Min(timeoutMs, fastFailDc ? NonEuDcRaceWaitMs : 1250), ct); } catch { }
                try { winEvt.Set(); } catch { }
                try { raceCts.Cancel(); } catch { }
            }
            releaseRaceHandles();

            anyTcpConnected = (Volatile.Read(ref tcpOkFlag) != 0);

            if (winnerSsl != null)
            {
                edgeSocket = winnerSock;
                usedSni = winnerSni;
                trackedLocalPort = winnerPort;
                if (!string.IsNullOrEmpty(winnerIp))
                {
                    _preferredEdgeByDc[dcId] = winnerIp;
                }
            }
            return winnerSsl;
        }

        /// <summary>
        /// Zero-RTT Pre-Warmed Telegram WSS Pool: keeps live TLS 1.3 + 101 Switching Protocols +
        /// official-SAN-verified sockets for DC2 (kws2), DC4 (kws4), Media (kws2-1, kws4-1), and
        /// on-demand DC1/3/5 fresh (&lt;= 35s age) with 18s RFC 6455 Ping/Pong keepalive and full BypassOwnedLocalPorts hygiene.
        /// </summary>
        public static class PrewarmedWsPool
        {
            public const int MaxAgeMs = 45000;
            public const int RefreshBeforeExpiryMs = 34000;
            public const int PoolKeepalivePingIntervalMs = 18000;
            public const int IdleBackoffThresholdMs = 300000;
            public const int ActiveMaintenanceIntervalMs = 5000;
            public const int IdleMaintenanceIntervalMs = 20000;
            public const int MaxPerBucket = 6;
            public const int MaxTotalEntries = 32;
            internal static readonly bool UseNonDestructivePoolMaintenance = true;

            private sealed class PooledWsEntry
            {
                public SslStream Ssl;
                public Socket Socket;
                public string UsedSni;
                public ushort TrackedLocalPort;
                public long CreatedAtTicks;
                public long LastPingUtcTicks;
                public int Epoch;
                public int DcId;
                public bool IsMedia;
            }

            private static long _poolKeepalivePingsSent;
            private static long _poolKeepalivePongsConfirmed;
            internal static long PoolKeepalivePingsSent => Interlocked.Read(ref _poolKeepalivePingsSent);
            internal static long PoolKeepalivePongsConfirmed => Interlocked.Read(ref _poolKeepalivePongsConfirmed);

            internal static bool SendPoolKeepalivePing(Stream ssl, Socket sock, int timeoutMs = 900)
            {
                if (ssl == null) return false;
                int prevRecvTimeout = 0;
                int prevSendTimeout = 0;
                if (sock != null)
                {
                    try { prevRecvTimeout = sock.ReceiveTimeout; prevSendTimeout = sock.SendTimeout; } catch { }
                    try { sock.ReceiveTimeout = timeoutMs; sock.SendTimeout = timeoutMs; } catch { }
                }
                else if (ssl.CanTimeout)
                {
                    try { prevRecvTimeout = ssl.ReadTimeout; prevSendTimeout = ssl.WriteTimeout; } catch { }
                    try { ssl.ReadTimeout = timeoutMs; ssl.WriteTimeout = timeoutMs; } catch { }
                }
                try
                {
                    byte[] pingPayload = new byte[4];
                    SharedRng.GetBytes(pingPayload);
                    WriteMaskedWsFrame(ssl, null, 0x09, pingPayload, 0, pingPayload.Length, true);
                    Interlocked.Increment(ref _poolKeepalivePingsSent);

                    byte[] hdr = new byte[16];
                    byte[] scratch = new byte[256];
                    for (int guard = 0; guard < 4; guard++)
                    {
                        if (!ReadExactInto(ssl, hdr, 0, 2)) return false;
                        int opcode = hdr[0] & 0x0F;
                        bool masked = (hdr[1] & 0x80) != 0;
                        ulong plen = (ulong)(hdr[1] & 0x7F);
                        if (plen == 126)
                        {
                            if (!ReadExactInto(ssl, hdr, 2, 2)) return false;
                            plen = (ulong)(((hdr[2] & 0xFF) << 8) | (hdr[3] & 0xFF));
                        }
                        else if (plen == 127)
                        {
                            if (!ReadExactInto(ssl, hdr, 2, 8)) return false;
                            if ((hdr[2] & 0x80) != 0) return false;
                            plen = 0;
                            for (int i = 0; i < 8; i++) plen = (plen << 8) | hdr[2 + i];
                        }
                        byte m0 = 0, m1 = 0, m2 = 0, m3 = 0;
                        if (masked)
                        {
                            if (!ReadExactInto(ssl, hdr, 10, 4)) return false;
                            m0 = hdr[10]; m1 = hdr[11]; m2 = hdr[12]; m3 = hdr[13];
                        }
                        if (opcode == 0x0A)
                        {
                            if (plen > 0 && !SkipBytes(ssl, plen, scratch)) return false;
                            Interlocked.Increment(ref _poolKeepalivePongsConfirmed);
                            if (sock != null)
                            {
                                if (!sock.Connected || sock.Available > 0 || sock.Poll(0, SelectMode.SelectRead))
                                    return false;
                            }
                            return true;
                        }
                        if (opcode == 0x09)
                        {
                            int take = (int)Math.Min(plen, 125UL);
                            byte[] srvPing = take > 0 ? new byte[take] : Array.Empty<byte>();
                            if (take > 0 && !ReadExactInto(ssl, srvPing, 0, take)) return false;
                            if (plen > (ulong)take && !SkipBytes(ssl, plen - (ulong)take, scratch)) return false;
                            if (masked && take > 0) XorMaskCopy(srvPing, 0, srvPing, 0, take, m0, m1, m2, m3);
                            WriteMaskedWsFrame(ssl, null, 0x0A, srvPing, 0, srvPing.Length, true);
                            continue;
                        }
                        return false;
                    }
                    return false;
                }
                catch
                {
                    return false;
                }
                finally
                {
                    if (sock != null)
                    {
                        try { sock.ReceiveTimeout = prevRecvTimeout; sock.SendTimeout = prevSendTimeout; } catch { }
                    }
                    else if (ssl.CanTimeout)
                    {
                        try { ssl.ReadTimeout = prevRecvTimeout; ssl.WriteTimeout = prevSendTimeout; } catch { }
                    }
                }
            }

            private static readonly int[] DefaultBucketKeys = new int[]
            {
                MakeBucketKey(2, false),
                MakeBucketKey(4, false),
                MakeBucketKey(2, true),
                MakeBucketKey(4, true)
            };

            private static readonly object PoolLock = new object();
            private static readonly Dictionary<int, LinkedList<PooledWsEntry>> Buckets = new Dictionary<int, LinkedList<PooledWsEntry>>();
            private static readonly ConcurrentDictionary<int, long> OnDemandTargets = new ConcurrentDictionary<int, long>();
            private static readonly HashSet<int> InFlightReplenishKeys = new HashSet<int>();
            private static readonly HashSet<int> DirtyReplenishKeys = new HashSet<int>();
            private static readonly Dictionary<int, int> ReplenishFailStreaks = new Dictionary<int, int>();
            private static readonly Dictionary<int, long> ReplenishBackoffUntilTicks = new Dictionary<int, long>();
            private static readonly ConcurrentDictionary<ushort, Socket> InFlightSockets = new ConcurrentDictionary<ushort, Socket>();

            private sealed class RefCountedCts
            {
                public readonly CancellationTokenSource Cts = new CancellationTokenSource();
                private int _refs = 1;

                public bool TryAcquire(out CancellationToken token)
                {
                    while (true)
                    {
                        int cur = Volatile.Read(ref _refs);
                        if (cur <= 0 || Cts.IsCancellationRequested)
                        {
                            token = CancellationToken.None;
                            return false;
                        }
                        if (Interlocked.CompareExchange(ref _refs, cur + 1, cur) == cur)
                        {
                            token = Cts.Token;
                            return true;
                        }
                    }
                }

                public void Release()
                {
                    if (Interlocked.Decrement(ref _refs) == 0)
                    {
                        try { Cts.Dispose(); } catch { }
                    }
                }
            }

            private static int _totalCount;
            private static int _epoch = 1;
            private static int _ownerCount;
            private static volatile bool _active;
            private static RefCountedCts _poolCtsRef;
            private static Timer _maintenanceTimer;
            private static int _maintainInFlight;
            private static long _lastStartOrRefreshTicks;
            private static int _currentMaintenanceIntervalMs = ActiveMaintenanceIntervalMs;
            internal static Func<long> UtcNowTicksOverrideForTest;

            private static long NowUtcTicks()
            {
                var ov = UtcNowTicksOverrideForTest;
                return ov != null ? ov() : DateTime.UtcNow.Ticks;
            }

            public static int CurrentMaintenanceIntervalMs => Volatile.Read(ref _currentMaintenanceIntervalMs);

            internal static bool IsDeepIdle(long nowTicks)
            {
                if (!_activeBridgeTeardowns.IsEmpty) return false;
                long lastAct = Math.Max(LastTelegramProxyActivityTicks, Interlocked.Read(ref _lastStartOrRefreshTicks));
                return lastAct > 0 && (nowTicks - lastAct) >= TimeSpan.FromMilliseconds(IdleBackoffThresholdMs).Ticks;
            }

            internal static int ComputeNextMaintenanceIntervalMs(long nowTicks)
            {
                return IsDeepIdle(nowTicks) ? IdleMaintenanceIntervalMs : ActiveMaintenanceIntervalMs;
            }

            internal static void SetIdleStateForTest(long lastActivityTicks, long lastStartTicks)
            {
                Interlocked.Exchange(ref _lastTelegramProxyActivityTicks, lastActivityTicks);
                Interlocked.Exchange(ref _lastStartOrRefreshTicks, lastStartTicks);
            }

            internal static void TriggerMaintainPoolForTest() => MaintainPool();

            private static void ScheduleMaintenanceLocked(int delayMs)
            {
                Volatile.Write(ref _currentMaintenanceIntervalMs, delayMs);
                if (!_active) return;
                if (_maintenanceTimer == null)
                {
                    _maintenanceTimer = new Timer(_ => { try { MaintainPool(); } catch { } }, null, delayMs, Timeout.Infinite);
                }
                else
                {
                    try { _maintenanceTimer.Change(delayMs, Timeout.Infinite); } catch { }
                }
            }

            private static int MakeBucketKey(int dcId, bool isMedia)
            {
                int dc = (dcId >= 1 && dcId <= 5) ? dcId : 2;
                return dc | (isMedia ? 0x100 : 0);
            }

            private static void DecodeBucketKey(int key, out int dcId, out bool isMedia)
            {
                dcId = key & 0x0F;
                if (dcId < 1 || dcId > 5) dcId = 2;
                isMedia = (key & 0x100) != 0;
            }

            public static int Count
            {
                get { lock (PoolLock) { return _totalCount; } }
            }

            public static int BucketCount(int dcId, bool isMedia)
            {
                int key = MakeBucketKey(dcId, isMedia);
                lock (PoolLock)
                {
                    LinkedList<PooledWsEntry> list;
                    return Buckets.TryGetValue(key, out list) ? list.Count : 0;
                }
            }

            public static bool IsActive => _active;

            public static void AcquireOwner()
            {
                bool shouldStart = false;
                lock (PoolLock)
                {
                    _ownerCount++;
                    if (!_active)
                    {
                        shouldStart = true;
                    }
                }
                if (shouldStart)
                {
                    Start();
                }
            }

            public static void ReleaseOwner()
            {
                bool shouldStop = false;
                lock (PoolLock)
                {
                    if (_ownerCount > 0) _ownerCount--;
                    if (_ownerCount == 0 && _active)
                    {
                        shouldStop = true;
                    }
                }
                if (shouldStop)
                {
                    StopInternal(false);
                }
            }

            public static void Start()
            {
                CancellationToken tokenToWarm = CancellationToken.None;
                int epoch;
                lock (PoolLock)
                {
                    Interlocked.Exchange(ref _lastStartOrRefreshTicks, NowUtcTicks());
                    if (_active && _poolCtsRef != null && !_poolCtsRef.Cts.IsCancellationRequested)
                    {
                        tokenToWarm = _poolCtsRef.Cts.Token;
                        epoch = _epoch;
                        ScheduleMaintenanceLocked(ActiveMaintenanceIntervalMs);
                    }
                    else
                    {
                        _active = true;
                        _epoch++;
                        epoch = _epoch;
                        RefCountedCts oldRef = _poolCtsRef;
                        _poolCtsRef = new RefCountedCts();
                        tokenToWarm = _poolCtsRef.Cts.Token;
                        if (oldRef != null)
                        {
                            try { oldRef.Cts.Cancel(); } catch { }
                            oldRef.Release();
                        }
                        ScheduleMaintenanceLocked(ActiveMaintenanceIntervalMs);
                    }
                }
                WarmDefaultTargetsAsync(epoch, tokenToWarm);
            }

            public static void Stop()
            {
                StopInternal(true);
            }

            private static void StopInternal(bool resetOwnerCount)
            {
                List<PooledWsEntry> toClose;
                RefCountedCts oldCtsRef;
                Timer oldTimer;
                lock (PoolLock)
                {
                    if (resetOwnerCount) _ownerCount = 0;
                    _active = false;
                    _epoch++;
                    oldCtsRef = _poolCtsRef;
                    _poolCtsRef = null;
                    oldTimer = _maintenanceTimer;
                    _maintenanceTimer = null;
                    toClose = DrainAllLocked();
                    OnDemandTargets.Clear();
                    InFlightReplenishKeys.Clear();
                    DirtyReplenishKeys.Clear();
                }
                CleanupDrained(oldCtsRef, oldTimer, toClose);
            }

            public static void Clear()
            {
                List<PooledWsEntry> toClose;
                lock (PoolLock)
                {
                    _epoch++;
                    toClose = DrainAllLocked();
                }
                DisposeEntries(toClose);
            }

            public static void HandleNetworkChanged()
            {
                List<PooledWsEntry> toClose;
                RefCountedCts oldCtsRef;
                RefCountedCts newCtsRef = null;
                CancellationToken newToken = CancellationToken.None;
                int newEpoch;
                bool activeNow;

                lock (PoolLock)
                {
                    _epoch++;
                    newEpoch = _epoch;
                    oldCtsRef = _poolCtsRef;
                    activeNow = _active;
                    Interlocked.Exchange(ref _lastStartOrRefreshTicks, NowUtcTicks());
                    if (activeNow)
                    {
                        newCtsRef = new RefCountedCts();
                        _poolCtsRef = newCtsRef;
                        newToken = newCtsRef.Cts.Token;
                        ScheduleMaintenanceLocked(ActiveMaintenanceIntervalMs);
                    }
                    else
                    {
                        _poolCtsRef = null;
                    }
                    toClose = DrainAllLocked();
                    OnDemandTargets.Clear();
                    InFlightReplenishKeys.Clear();
                    DirtyReplenishKeys.Clear();
                }

                CleanupDrained(oldCtsRef, null, toClose);
                if (activeNow && newCtsRef != null)
                {
                    WarmDefaultTargetsAsync(newEpoch, newToken);
                }
            }

            private static List<PooledWsEntry> DrainAllLocked()
            {
                var list = new List<PooledWsEntry>(_totalCount);
                foreach (var kv in Buckets)
                {
                    foreach (var item in kv.Value)
                    {
                        list.Add(item);
                    }
                    kv.Value.Clear();
                }
                Buckets.Clear();
                _totalCount = 0;
                return list;
            }

            private static void CleanupDrained(RefCountedCts oldCtsRef, Timer oldTimer, List<PooledWsEntry> toClose)
            {
                if (oldTimer != null)
                {
                    try { oldTimer.Dispose(); } catch { }
                }
                if (oldCtsRef != null)
                {
                    try { oldCtsRef.Cts.Cancel(); } catch { }
                    oldCtsRef.Release();
                }
                foreach (var kv in InFlightSockets)
                {
                    Socket s;
                    if (InFlightSockets.TryRemove(kv.Key, out s))
                    {
                        try { s?.Close(); } catch { }
                        ReleaseTrackedLocalPort(kv.Key);
                    }
                }
                DisposeEntries(toClose);
            }

            private static void DisposeEntries(List<PooledWsEntry> list)
            {
                if (list == null) return;
                for (int i = 0; i < list.Count; i++)
                {
                    DisposeEntry(list[i]);
                }
            }

            private static void DisposeEntry(PooledWsEntry entry)
            {
                if (entry == null) return;
                try { entry.Ssl?.Dispose(); } catch { }
                try { entry.Socket?.Close(); } catch { }
                if (entry.TrackedLocalPort != 0)
                {
                    ReleaseTrackedLocalPort(entry.TrackedLocalPort);
                }
            }

            private static bool IsEntryEpochAndAgeValid(PooledWsEntry entry, long nowTicks, int currentEpoch)
            {
                if (entry == null || entry.Epoch != currentEpoch) return false;
                if (nowTicks - entry.CreatedAtTicks > TimeSpan.FromMilliseconds(MaxAgeMs).Ticks) return false;
                return entry.Socket != null;
            }

            private static bool IsSocketAliveNoLock(Socket s)
            {
                if (s == null) return false;
                try
                {
                    if (!s.Connected) return false;
                    if (s.Poll(0, SelectMode.SelectError)) return false;
                    // Reject sockets with any unread bytes (e.g. TLS close_notify alert) or EOF readability!
                    if (s.Available > 0) return false;
                    if (s.Poll(0, SelectMode.SelectRead)) return false;
                    return true;
                }
                catch
                {
                    return false;
                }
            }

            private static bool IsEntryFreshAndAlive(PooledWsEntry entry, long nowTicks, int currentEpoch)
            {
                return IsEntryEpochAndAgeValid(entry, nowTicks, currentEpoch) && IsSocketAliveNoLock(entry.Socket);
            }

            internal static int DesiredBucketFloor(int dcId, bool isMedia, bool tgRecentlyActive)
            {
                if (dcId != 2 && dcId != 4) return 0;
                if (!tgRecentlyActive) return 1;
                if (isMedia) return (dcId == 2) ? 4 : 3;
                return 2;
            }

            internal static int DesiredDeepIdleFloor(int dcId, bool isMedia)
            {
                if (isMedia) return 0;
                return (dcId == 2 || dcId == 4) ? DeepIdleHotFloorPerPrimaryDc : 0;
            }

            public static void WakeFromIdleAndEnsureActiveFloors()
            {
                if (!_active) return;
                lock (PoolLock)
                {
                    if (!_active) return;
                    Interlocked.Exchange(ref _lastStartOrRefreshTicks, NowUtcTicks());
                    if (Volatile.Read(ref _currentMaintenanceIntervalMs) != ActiveMaintenanceIntervalMs)
                    {
                        ScheduleMaintenanceLocked(ActiveMaintenanceIntervalMs);
                    }
                }
                EnsureActiveFloors();
            }

            public static void EnsureActiveFloors()
            {
                if (!_active) return;
                for (int i = 0; i < DefaultBucketKeys.Length; i++)
                {
                    int dc;
                    bool media;
                    DecodeBucketKey(DefaultBucketKeys[i], out dc, out media);
                    int targetFloor = DesiredBucketFloor(dc, media, true);
                    if (targetFloor <= 0) continue;
                    bool needsWarm = false;
                    lock (PoolLock)
                    {
                        if (!_active) return;
                        LinkedList<PooledWsEntry> list;
                        if (!Buckets.TryGetValue(DefaultBucketKeys[i], out list) || list.Count < targetFloor)
                        {
                            needsWarm = true;
                        }
                    }
                    if (needsWarm) ReplenishAsync(dc, media);
                }
            }

            public static bool TryCheckout(int dcId, bool isMedia,
                out SslStream ssl, out Socket socket, out string usedSni, out ushort trackedPort)
            {
                ssl = null;
                socket = null;
                usedSni = null;
                trackedPort = 0;

                int dc = (dcId >= 1 && dcId <= 5) ? dcId : 2;
                int key = MakeBucketKey(dc, isMedia);
                if (dc != 2 && dc != 4 && !IsDcWssDead(dc))
                {
                    OnDemandTargets[key] = DateTime.UtcNow.Ticks;
                }

                PooledWsEntry winner = null;
                List<PooledWsEntry> discarded = null;
                bool shouldReplenish = false;

                // Pop ONE newest candidate at a time under PoolLock and poll its liveness OUTSIDE PoolLock
                // so concurrent checkouts never see an artificially drained bucket and LIFO order is preserved.
                while (winner == null)
                {
                    PooledWsEntry cand = null;
                    lock (PoolLock)
                    {
                        shouldReplenish = _active;
                        long nowTicks = NowUtcTicks();
                        if (_active)
                        {
                            Interlocked.Exchange(ref _lastStartOrRefreshTicks, nowTicks);
                            ReplenishBackoffUntilTicks.Remove(key);
                            if (Volatile.Read(ref _currentMaintenanceIntervalMs) != ActiveMaintenanceIntervalMs)
                            {
                                ScheduleMaintenanceLocked(ActiveMaintenanceIntervalMs);
                            }
                        }
                        LinkedList<PooledWsEntry> bucket;
                        if (Buckets.TryGetValue(key, out bucket))
                        {
                            while (bucket.Count > 0)
                            {
                                PooledWsEntry top = bucket.Last.Value;
                                bucket.RemoveLast();
                                _totalCount = Math.Max(0, _totalCount - 1);
                                if (IsEntryEpochAndAgeValid(top, nowTicks, _epoch))
                                {
                                    cand = top;
                                    break;
                                }
                                if (discarded == null) discarded = new List<PooledWsEntry>(2);
                                discarded.Add(top);
                            }
                            if (bucket.Count == 0) Buckets.Remove(key);
                        }
                    }

                    if (cand == null) break;

                    if (IsSocketAliveNoLock(cand.Socket))
                    {
                        winner = cand;
                    }
                    else
                    {
                        if (discarded == null) discarded = new List<PooledWsEntry>(2);
                        discarded.Add(cand);
                    }
                }

                DisposeEntries(discarded);

                if (shouldReplenish)
                {
                    ReplenishAsync(dc, isMedia);
                }

                if (winner != null)
                {
                    ssl = winner.Ssl;
                    socket = winner.Socket;
                    usedSni = winner.UsedSni;
                    trackedPort = winner.TrackedLocalPort;
                    return true;
                }
                return false;
            }

            public static int EvictExpired()
            {
                List<PooledWsEntry> stale = null;
                List<PooledWsEntry> probeList = null;
                lock (PoolLock)
                {
                    if (Buckets.Count == 0) return 0;
                    long nowTicks = NowUtcTicks();
                    var emptyKeys = new List<int>();
                    foreach (var kv in Buckets)
                    {
                        var node = kv.Value.First;
                        while (node != null)
                        {
                            var next = node.Next;
                            if (!IsEntryEpochAndAgeValid(node.Value, nowTicks, _epoch))
                            {
                                if (stale == null) stale = new List<PooledWsEntry>(4);
                                stale.Add(node.Value);
                                kv.Value.Remove(node);
                                _totalCount = Math.Max(0, _totalCount - 1);
                            }
                            else
                            {
                                if (probeList == null) probeList = new List<PooledWsEntry>(4);
                                probeList.Add(node.Value);
                            }
                            node = next;
                        }
                        if (kv.Value.Count == 0) emptyKeys.Add(kv.Key);
                    }
                    for (int i = 0; i < emptyKeys.Count; i++)
                    {
                        Buckets.Remove(emptyKeys[i]);
                    }
                }

                // Poll surviving sockets OUTSIDE PoolLock; if dead, remove & dispose
                int evictedCount = stale != null ? stale.Count : 0;
                DisposeEntries(stale);

                if (probeList != null && probeList.Count > 0)
                {
                    List<PooledWsEntry> deadList = null;
                    for (int i = 0; i < probeList.Count; i++)
                    {
                        if (!IsSocketAliveNoLock(probeList[i].Socket))
                        {
                            if (deadList == null) deadList = new List<PooledWsEntry>(2);
                            deadList.Add(probeList[i]);
                        }
                    }
                    if (deadList != null)
                    {
                        lock (PoolLock)
                        {
                            for (int i = 0; i < deadList.Count; i++)
                            {
                                PooledWsEntry d = deadList[i];
                                int bk = MakeBucketKey(d.DcId, d.IsMedia);
                                LinkedList<PooledWsEntry> bList;
                                if (Buckets.TryGetValue(bk, out bList) && bList.Remove(d))
                                {
                                    _totalCount = Math.Max(0, _totalCount - 1);
                                    if (bList.Count == 0) Buckets.Remove(bk);
                                }
                            }
                        }
                        DisposeEntries(deadList);
                        evictedCount += deadList.Count;
                    }
                }
                return evictedCount;
            }

            public static void ReplenishAsync(int dcId, bool isMedia)
            {
                int dc = (dcId >= 1 && dcId <= 5) ? dcId : 2;
                int key = MakeBucketKey(dc, isMedia);
                int epoch;
                RefCountedCts ctsRef;
                CancellationToken token;
                lock (PoolLock)
                {
                    if (!_active || _poolCtsRef == null || !_poolCtsRef.TryAcquire(out token)) return;
                    ctsRef = _poolCtsRef;
                    LinkedList<PooledWsEntry> list;
                    if ((Buckets.TryGetValue(key, out list) && list.Count >= MaxPerBucket) || _totalCount >= MaxTotalEntries)
                    {
                        ctsRef.Release();
                        return;
                    }
                    epoch = _epoch;
                    long backoffUntil;
                    if (ReplenishBackoffUntilTicks.TryGetValue(key, out backoffUntil) && NowUtcTicks() < backoffUntil)
                    {
                        ctsRef.Release();
                        return;
                    }
                    if (!InFlightReplenishKeys.Add(key))
                    {
                        DirtyReplenishKeys.Add(key);
                        ctsRef.Release();
                        return;
                    }
                }

                ThreadPool.QueueUserWorkItem(_ =>
                {
                    bool storedSuccess = false;
                    try
                    {
                        if (token.IsCancellationRequested) return;
                        Socket sock;
                        string sni;
                        ushort port;
                        SslStream ssl = OpenFreshWssSession(dc, isMedia, BypassProfile.SmartMultiSplit, token,
                            (p, s) => InFlightSockets[p] = s,
                            p => { Socket ignored; InFlightSockets.TryRemove(p, out ignored); },
                            out sock, out sni, out port, 2000, true);

                        if (port != 0)
                        {
                            Socket ignored;
                            InFlightSockets.TryRemove(port, out ignored);
                        }

                        if (ssl != null)
                        {
                            ClearDcWssDead(dc);
                            long createdTicks = NowUtcTicks();
                            var entry = new PooledWsEntry
                            {
                                Ssl = ssl,
                                Socket = sock,
                                UsedSni = sni,
                                TrackedLocalPort = port,
                                CreatedAtTicks = createdTicks,
                                LastPingUtcTicks = createdTicks,
                                Epoch = epoch,
                                DcId = dc,
                                IsMedia = isMedia
                            };
                            if (TryStoreEntry(key, entry, false, false))
                            {
                                storedSuccess = true;
                            }
                            else
                            {
                                DisposeEntry(entry);
                            }
                        }
                        else if (dc != 2 && dc != 4)
                        {
                            long igOnDemand;
                            OnDemandTargets.TryRemove(key, out igOnDemand);
                        }
                    }
                    catch { }
                    finally
                    {
                        ctsRef.Release();
                        bool kickAgain = false;
                        lock (PoolLock)
                        {
                            if (_epoch == epoch)
                            {
                                InFlightReplenishKeys.Remove(key);
                                bool dirty = DirtyReplenishKeys.Remove(key);
                                long nowTicks = NowUtcTicks();
                                if (storedSuccess)
                                {
                                    ReplenishFailStreaks.Remove(key);
                                    ReplenishBackoffUntilTicks.Remove(key);
                                }
                                else
                                {
                                    int failStreak;
                                    ReplenishFailStreaks.TryGetValue(key, out failStreak);
                                    failStreak = Math.Min(6, failStreak + 1);
                                    ReplenishFailStreaks[key] = failStreak;
                                    int backoffSec = Math.Min(30, 2 << Math.Min(4, failStreak - 1));
                                    ReplenishBackoffUntilTicks[key] = nowTicks + TimeSpan.FromSeconds(backoffSec).Ticks;
                                }
                                if (_active && storedSuccess)
                                {
                                    if (!IsDeepIdle(nowTicks))
                                    {
                                        LinkedList<PooledWsEntry> list;
                                        int curCount = Buckets.TryGetValue(key, out list) ? list.Count : 0;
                                        long lastTgTicks = LastTelegramProxyActivityTicks;
                                        bool tgRecentlyActive = lastTgTicks != 0 &&
                                            (nowTicks - lastTgTicks) < TimeSpan.FromMilliseconds(IdleBackoffThresholdMs).Ticks;
                                        int floor = DesiredBucketFloor(dc, isMedia, tgRecentlyActive);
                                        if ((dirty || curCount < floor) &&
                                            curCount < MaxPerBucket && _totalCount < MaxTotalEntries)
                                        {
                                            kickAgain = true;
                                        }
                                    }
                                }
                            }
                        }
                        if (kickAgain)
                        {
                            ReplenishAsync(dc, isMedia);
                        }
                    }
                });
            }

            private static bool TryStoreEntry(int bucketKey, PooledWsEntry entry, bool allowWhenInactive, bool allowExpiredForTest)
            {
                if (entry == null || entry.Socket == null) return false;
                if (!allowWhenInactive && !allowExpiredForTest && !IsSocketAliveNoLock(entry.Socket))
                    return false;

                List<PooledWsEntry> evicted = null;
                lock (PoolLock)
                {
                    if ((!_active && !allowWhenInactive) || entry.Epoch != _epoch)
                        return false;

                    long nowTicks = NowUtcTicks();
                    LinkedList<PooledWsEntry> bucket;
                    if (!Buckets.TryGetValue(bucketKey, out bucket))
                    {
                        bucket = new LinkedList<PooledWsEntry>();
                        Buckets[bucketKey] = bucket;
                    }

                    while (bucket.Count >= MaxPerBucket)
                    {
                        PooledWsEntry old = bucket.First.Value;
                        bucket.RemoveFirst();
                        _totalCount = Math.Max(0, _totalCount - 1);
                        if (evicted == null) evicted = new List<PooledWsEntry>(2);
                        evicted.Add(old);
                    }

                    while (_totalCount >= MaxTotalEntries)
                    {
                        PooledWsEntry oldest = null;
                        int oldestKey = 0;
                        foreach (var kv in Buckets)
                        {
                            if (kv.Value.Count > 0)
                            {
                                PooledWsEntry cand = kv.Value.First.Value;
                                if (oldest == null || cand.CreatedAtTicks < oldest.CreatedAtTicks)
                                {
                                    oldest = cand;
                                    oldestKey = kv.Key;
                                }
                            }
                        }
                        if (oldest == null) break;
                        Buckets[oldestKey].RemoveFirst();
                        if (Buckets[oldestKey].Count == 0) Buckets.Remove(oldestKey);
                        _totalCount = Math.Max(0, _totalCount - 1);
                        if (evicted == null) evicted = new List<PooledWsEntry>(2);
                        evicted.Add(oldest);
                    }

                    if (!allowWhenInactive && !allowExpiredForTest && !IsEntryEpochAndAgeValid(entry, nowTicks, _epoch))
                        return false;

                    bucket.AddLast(entry);
                    _totalCount++;
                }
                DisposeEntries(evicted);
                return true;
            }

            internal static void PurgeOnDemandDc(int dcId)
            {
                long ignored;
                OnDemandTargets.TryRemove(MakeBucketKey(dcId, false), out ignored);
                OnDemandTargets.TryRemove(MakeBucketKey(dcId, true), out ignored);
            }

            internal static int OnDemandCountForTest => OnDemandTargets.Count;
            internal static void MarkDcWssDeadForTest(int dcId, int seconds) => MarkDcWssDead(dcId, seconds);
            internal static void ClearDcWssDeadForTest(int dcId) => ClearDcWssDead(dcId);

            private static void WarmDefaultTargetsAsync(int epoch, CancellationToken token)
            {
                if (token.IsCancellationRequested) return;
                for (int i = 0; i < DefaultBucketKeys.Length; i++)
                {
                    int dc;
                    bool media;
                    DecodeBucketKey(DefaultBucketKeys[i], out dc, out media);
                    ReplenishAsync(dc, media);
                }
            }

            private static void MaintainPool()
            {
                if (!_active) return;
                if (Interlocked.CompareExchange(ref _maintainInFlight, 1, 0) != 0) return;
                int nextIntervalMs = ActiveMaintenanceIntervalMs;
                try
                {
                    EvictExpired();
                    PruneCooldownMaps();

                    long nowTicks = NowUtcTicks();
                    bool deepIdle = IsDeepIdle(nowTicks);
                    nextIntervalMs = ComputeNextMaintenanceIntervalMs(nowTicks);

                    if (deepIdle)
                    {
                        // Adaptive deep-idle backoff (> 5 min inactive): prune stale on-demand buckets & trim buffers,
                        // while maintaining a minimal 1-socket hot floor for DC2 chat + DC4 chat (refreshing before 35s expiry)
                        // so returning to Telegram after hours idle still achieves <100ms first-message RTT!
                        if (!OnDemandTargets.IsEmpty)
                        {
                            long demandCutoffIdle = nowTicks - TimeSpan.FromSeconds(120).Ticks;
                            foreach (var kv in OnDemandTargets)
                            {
                                if (kv.Value < demandCutoffIdle)
                                {
                                    long ignored;
                                    OnDemandTargets.TryRemove(kv.Key, out ignored);
                                }
                            }
                        }
                        if (_activeBridgeTeardowns.IsEmpty)
                        {
                            TrimIdleWsBufferPools(8);
                        }
                        long deepIdleRefreshTicks = TimeSpan.FromMilliseconds(Math.Min(RefreshBeforeExpiryMs, 18000)).Ticks;
                        int[] primaryDcs = new int[] { 2, 4 };
                        for (int i = 0; i < primaryDcs.Length; i++)
                        {
                            int dc = primaryDcs[i];
                            int floor = DesiredDeepIdleFloor(dc, false);
                            if (floor <= 0) continue;
                            int key = MakeBucketKey(dc, false);
                            bool needsWarm = false;
                            lock (PoolLock)
                            {
                                if (!_active) return;
                                LinkedList<PooledWsEntry> list;
                                if (!Buckets.TryGetValue(key, out list) || list.Count < floor)
                                {
                                    needsWarm = true;
                                }
                                else if (nowTicks - list.Last.Value.CreatedAtTicks >= deepIdleRefreshTicks)
                                {
                                    needsWarm = true;
                                }
                            }
                            if (needsWarm) ReplenishAsync(dc, false);
                        }
                        return;
                    }

                    // v6.7: Live Telegram /apiws nginx terminates idle WebSockets with EOF on client-initiated RFC 6455
                    // Ping (0x09). Keep hot pooled sockets alive cleanly via OS TCP KeepAlive (15s/3s), non-blocking
                    // EvictExpired() socket polling, and proactive background refresh at RefreshBeforeExpiryMs (24s).
                    if (!UseNonDestructivePoolMaintenance)
                    {
                        SendIdleKeepalivePings();
                    }

                    long refreshAgeTicks = TimeSpan.FromMilliseconds(RefreshBeforeExpiryMs).Ticks;
                    long lastTgTicks = LastTelegramProxyActivityTicks;
                    bool tgRecentlyActive = lastTgTicks != 0 &&
                        (nowTicks - lastTgTicks) < TimeSpan.FromMilliseconds(IdleBackoffThresholdMs).Ticks;

                    for (int i = 0; i < DefaultBucketKeys.Length; i++)
                    {
                        int key = DefaultBucketKeys[i];
                        int dc;
                        bool media;
                        DecodeBucketKey(key, out dc, out media);

                        bool needsWarm = false;
                        int targetFloor = DesiredBucketFloor(dc, media, tgRecentlyActive);
                        if (targetFloor == 0) continue;
                        lock (PoolLock)
                        {
                            if (!_active) return;
                            LinkedList<PooledWsEntry> list;
                            if (!Buckets.TryGetValue(key, out list) || list.Count < targetFloor)
                            {
                                needsWarm = true;
                            }
                            else if (nowTicks - list.Last.Value.CreatedAtTicks >= refreshAgeTicks)
                            {
                                needsWarm = true;
                            }
                        }
                        if (needsWarm) ReplenishAsync(dc, media);
                    }

                    long demandCutoff = nowTicks - TimeSpan.FromSeconds(120).Ticks;
                    foreach (var kv in OnDemandTargets)
                    {
                        int dc;
                        bool media;
                        DecodeBucketKey(kv.Key, out dc, out media);
                        if (kv.Value < demandCutoff || IsDcWssDead(dc))
                        {
                            long ignored;
                            OnDemandTargets.TryRemove(kv.Key, out ignored);
                            continue;
                        }
                        bool needsWarm = false;
                        lock (PoolLock)
                        {
                            if (!_active) return;
                            LinkedList<PooledWsEntry> list;
                            if (!Buckets.TryGetValue(kv.Key, out list) || list.Count == 0 ||
                                nowTicks - list.Last.Value.CreatedAtTicks >= refreshAgeTicks)
                            {
                                needsWarm = true;
                            }
                        }
                        if (needsWarm) ReplenishAsync(dc, media);
                    }
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _maintainInFlight, 0);
                    lock (PoolLock)
                    {
                        if (_active)
                        {
                            ScheduleMaintenanceLocked(nextIntervalMs);
                        }
                    }
                }
            }

            private static void PruneCooldownMaps()
            {
                long nowTicks = NowUtcTicks();
                if (!_edgeFailureCooldownUntil.IsEmpty)
                {
                    foreach (var kv in _edgeFailureCooldownUntil)
                    {
                        if (kv.Value <= nowTicks)
                        {
                            long igU;
                            int igF;
                            _edgeFailureCooldownUntil.TryRemove(kv.Key, out igU);
                            _edgeConsecutiveFailures.TryRemove(kv.Key, out igF);
                            _edgeLastFailureTicks.TryRemove(kv.Key, out igU);
                        }
                    }
                    if (_edgeFailureCooldownUntil.Count > 256)
                    {
                        _edgeFailureCooldownUntil.Clear();
                    }
                }
                if (!_edgeLastFailureTicks.IsEmpty)
                {
                    long failCutoff = nowTicks - TimeSpan.FromMinutes(10).Ticks;
                    foreach (var kv in _edgeLastFailureTicks)
                    {
                        if (kv.Value <= failCutoff)
                        {
                            long igT;
                            int igF;
                            _edgeLastFailureTicks.TryRemove(kv.Key, out igT);
                            _edgeConsecutiveFailures.TryRemove(kv.Key, out igF);
                        }
                    }
                    if (_edgeLastFailureTicks.Count > 256)
                    {
                        _edgeLastFailureTicks.Clear();
                    }
                }
                if (_edgeConsecutiveFailures.Count > 256)
                {
                    _edgeConsecutiveFailures.Clear();
                }
                if (!_dcWssDeadUntil.IsEmpty)
                {
                    foreach (var kv in _dcWssDeadUntil)
                    {
                        if (kv.Value <= nowTicks)
                        {
                            long igD;
                            _dcWssDeadUntil.TryRemove(kv.Key, out igD);
                        }
                    }
                }
            }

            internal static void SendIdleKeepalivePings()
            {
                if (!_active) return;
                long nowTicks = NowUtcTicks();
                long pingIntervalTicks = TimeSpan.FromMilliseconds(PoolKeepalivePingIntervalMs).Ticks;
                long maxEligibleAgeTicks = TimeSpan.FromMilliseconds(Math.Max(1000, MaxAgeMs - 2500)).Ticks;
                List<PooledWsEntry> due = null;

                lock (PoolLock)
                {
                    if (!_active) return;
                    var emptyKeys = new List<int>();
                    foreach (var kv in Buckets)
                    {
                        var node = kv.Value.First;
                        while (node != null)
                        {
                            var next = node.Next;
                            PooledWsEntry e = node.Value;
                            long ageTicks = nowTicks - e.CreatedAtTicks;
                            long sincePingTicks = nowTicks - e.LastPingUtcTicks;
                            if (sincePingTicks >= pingIntervalTicks &&
                                ageTicks < maxEligibleAgeTicks &&
                                IsEntryEpochAndAgeValid(e, nowTicks, _epoch))
                            {
                                if (due == null) due = new List<PooledWsEntry>(4);
                                due.Add(e);
                                kv.Value.Remove(node);
                                _totalCount = Math.Max(0, _totalCount - 1);
                                if (due.Count >= 4) break;
                            }
                            node = next;
                        }
                        if (kv.Value.Count == 0) emptyKeys.Add(kv.Key);
                        if (due != null && due.Count >= 4) break;
                    }
                    for (int i = 0; i < emptyKeys.Count; i++)
                    {
                        Buckets.Remove(emptyKeys[i]);
                    }
                }

                if (due == null || due.Count == 0) return;

                for (int i = 0; i < due.Count; i++)
                {
                    PooledWsEntry e = due[i];
                    if (!_active || e.Epoch != Volatile.Read(ref _epoch) || !IsSocketAliveNoLock(e.Socket))
                    {
                        DisposeEntry(e);
                        continue;
                    }

                    bool ok = SendPoolKeepalivePing(e.Ssl, e.Socket, 900);
                    if (ok && _active && e.Epoch == Volatile.Read(ref _epoch))
                    {
                        e.LastPingUtcTicks = DateTime.UtcNow.Ticks;
                        int key = MakeBucketKey(e.DcId, e.IsMedia);
                        if (!TryStoreEntry(key, e, false, false))
                        {
                            DisposeEntry(e);
                        }
                    }
                    else
                    {
                        DisposeEntry(e);
                    }
                }
            }

            internal static bool SeedEntryForTest(int dcId, bool isMedia, SslStream ssl, Socket sock, string usedSni, ushort trackedPort, int ageOffsetMs)
            {
                int key = MakeBucketKey(dcId, isMedia);
                int epoch;
                lock (PoolLock) { epoch = _epoch; }
                long createdTicks = NowUtcTicks() - TimeSpan.FromMilliseconds(ageOffsetMs).Ticks;
                var entry = new PooledWsEntry
                {
                    Ssl = ssl,
                    Socket = sock,
                    UsedSni = usedSni,
                    TrackedLocalPort = trackedPort,
                    CreatedAtTicks = createdTicks,
                    LastPingUtcTicks = createdTicks,
                    Epoch = epoch,
                    DcId = (dcId >= 1 && dcId <= 5) ? dcId : 2,
                    IsMedia = isMedia
                };
                return TryStoreEntry(key, entry, true, ageOffsetMs >= MaxAgeMs);
            }
        }

        /// <summary>
        /// Acquires a ready Telegram WSS session:
        /// 1. Checks PrewarmedWsPool first (&lt; 0.1 ms, zero TCP/TLS/WS RTT) and triggers async replenish.
        /// 2. On pool miss or stale entry, races verified edge IPs + RU-whitelist SNIs in parallel cleanly.
        /// </summary>
        public static SslStream OpenSpoofedWssSession(int dcId, bool isMedia, BypassProfile profile,
            out Socket edgeSocket, out string usedSni, out ushort trackedLocalPort, int timeoutMs = 2600)
        {
            bool ignoredFromPool;
            return OpenSpoofedWssSession(dcId, isMedia, profile, out edgeSocket, out usedSni, out trackedLocalPort, out ignoredFromPool, timeoutMs);
        }

        internal static SslStream OpenSpoofedWssSession(int dcId, bool isMedia, BypassProfile profile,
            out Socket edgeSocket, out string usedSni, out ushort trackedLocalPort, out bool fromPool, int timeoutMs = 2600)
        {
            return OpenSpoofedWssSessionInternal(dcId, isMedia, profile, out edgeSocket, out usedSni, out trackedLocalPort, out fromPool, timeoutMs, true);
        }

        private static SslStream OpenSpoofedWssSessionInternal(int dcId, bool isMedia, BypassProfile profile,
            out Socket edgeSocket, out string usedSni, out ushort trackedLocalPort, out bool fromPool, int timeoutMs,
            bool allowMasqueWssFailover)
        {
            SslStream pooledSsl;
            if (PrewarmedWsPool.TryCheckout(dcId, isMedia, out pooledSsl, out edgeSocket, out usedSni, out trackedLocalPort))
            {
                fromPool = true;
                return pooledSsl;
            }

            fromPool = false;
            return OpenFreshWssSession(dcId, isMedia, profile, CancellationToken.None, null, null,
                out edgeSocket, out usedSni, out trackedLocalPort, timeoutMs, false, allowMasqueWssFailover);
        }

        private static int RemainingDeadlineMs(long deadlineTicks)
        {
            long rem = deadlineTicks - Stopwatch.GetTimestamp();
            if (rem <= 0) return 0;
            return (int)((rem * 1000.0) / Stopwatch.Frequency);
        }

        internal static SslStream OpenFreshWssSession(int dcId, bool isMedia, BypassProfile profile,
            CancellationToken ct, Action<ushort, Socket> onTrackSocket, Action<ushort> onUntrackSocket,
            out Socket edgeSocket, out string usedSni, out ushort trackedLocalPort, int timeoutMs = 2600,
            bool singleAttemptForBackground = false, bool allowMasqueWssFailover = true)
        {
            edgeSocket = null;
            usedSni = null;
            trackedLocalPort = 0;
            if (ct.IsCancellationRequested) return null;
            int totalBudgetMs = Math.Max(800, timeoutMs);
            long deadlineTicks = Stopwatch.GetTimestamp() + (long)((totalBudgetMs / 1000.0) * Stopwatch.Frequency);

            if (IsDcWssDead(dcId))
            {
                if (!singleAttemptForBackground && allowMasqueWssFailover &&
                    IsDeadDc135Candidate(dcId) && SurgicalMasqueDeadDcOpener != null)
                {
                    return TryOpenDeadDcWssOverSurgicalMasque(dcId, isMedia, Math.Min(totalBudgetMs, 2600), ct, out usedSni);
                }
                return null;
            }

            string[] candidateHosts = CandidateWssHostsForDc(dcId, isMedia);
            string[] edgeIps = VerifiedWssEdgeIpsForDc(dcId);

            // Order: preferred fastest edge for this DC -> healthy edges -> cooled-down edges
            var orderedIps = new List<string>(edgeIps.Length);
            var cooledIps = new List<string>(edgeIps.Length);
            string preferred;
            if (_preferredEdgeByDc.TryGetValue(dcId, out preferred) && !string.IsNullOrEmpty(preferred) && !IsEdgeOnCooldown(preferred))
            {
                orderedIps.Add(preferred);
            }
            foreach (string ip in edgeIps)
            {
                if (orderedIps.Contains(ip)) continue;
                if (IsEdgeOnCooldown(ip)) cooledIps.Add(ip);
                else orderedIps.Add(ip);
            }
            bool fastFailDc = (dcId == 1 || dcId == 3 || dcId == 5);
            bool refreshedDohThisCall = false;
            if (orderedIps.Count == 0 && fastFailDc && !singleAttemptForBackground && !ct.IsCancellationRequested)
            {
                int remDoh = RemainingDeadlineMs(deadlineTicks);
                if (remDoh >= 300)
                {
                    RefreshDohWssEdgesForDcNow(dcId, Math.Min(remDoh, 500));
                    refreshedDohThisCall = true;
                    string[] refreshedEdges = VerifiedWssEdgeIpsForDc(dcId);
                    for (int ri = 0; ri < refreshedEdges.Length; ri++)
                    {
                        string rip = refreshedEdges[ri];
                        if (!orderedIps.Contains(rip) && !IsEdgeOnCooldown(rip))
                        {
                            orderedIps.Add(rip);
                        }
                    }
                }
            }
            if (orderedIps.Count == 0)
            {
                if (fastFailDc)
                {
                    MarkDcWssDead(dcId, NonEuDcDeadCooldownSec);
                    int remMasque = RemainingDeadlineMs(deadlineTicks);
                    if (!singleAttemptForBackground && allowMasqueWssFailover &&
                        IsDeadDc135Candidate(dcId) && SurgicalMasqueDeadDcOpener != null && remMasque >= 400)
                    {
                        return TryOpenDeadDcWssOverSurgicalMasque(dcId, isMedia, Math.Min(remMasque, 2600), ct, out usedSni);
                    }
                    return null;
                }
                if (cooledIps.Count > 0) orderedIps.AddRange(cooledIps);
            }

            bool anyTcpConnected = false;
            if (!singleAttemptForBackground && orderedIps.Count >= 1)
            {
                int remHedge = RemainingDeadlineMs(deadlineTicks);
                if (remHedge >= 300)
                {
                    string primary = orderedIps[0];
                    string secondary = orderedIps.Count >= 2 ? orderedIps[1] : primary;
                    SslStream hedged = OpenHedgedPrimaryWss(dcId, primary, secondary, candidateHosts, remHedge,
                        ct, onTrackSocket, onUntrackSocket, out edgeSocket, out usedSni, out trackedLocalPort, out anyTcpConnected);
                    if (hedged != null)
                    {
                        ClearDcWssDead(dcId);
                        return hedged;
                    }
                }
            }

            // Include freshly discovered DoH edges for DC1/3/5 before failing or cooling down the whole DC
            if (fastFailDc && !singleAttemptForBackground && !refreshedDohThisCall && !ct.IsCancellationRequested)
            {
                int remDoh2 = RemainingDeadlineMs(deadlineTicks);
                if (remDoh2 >= 350)
                {
                    RefreshDohWssEdgesForDcNow(dcId, Math.Min(remDoh2, 500));
                    string[] refreshedEdges = VerifiedWssEdgeIpsForDc(dcId);
                    for (int ri = 0; ri < refreshedEdges.Length; ri++)
                    {
                        string rip = refreshedEdges[ri];
                        if (!orderedIps.Contains(rip) && !IsEdgeOnCooldown(rip))
                        {
                            orderedIps.Add(rip);
                        }
                    }
                }
            }

            // Append cooled-down edges ONLY as fallback if primary healthy edge race failed
            if (!fastFailDc && cooledIps.Count > 0)
            {
                foreach (string cip in cooledIps)
                {
                    if (!orderedIps.Contains(cip)) orderedIps.Add(cip);
                }
            }

            int secondSynStaggerMs = fastFailDc ? NonEuDcSynStaggerMs : 0;
            // For 2-IP DCs (DC2/4), fall back through orderedIps[0..] if the hedged wave hit a transient TLS/HTTP reset;
            // for fastFailDc (DC1/3/5), try remaining edges >= 2 (including newly discovered DoH edges).
            int startIdx = singleAttemptForBackground ? 0 : (fastFailDc ? 2 : (orderedIps.Count <= 2 ? 0 : 2));
            int maxIdx = singleAttemptForBackground ? Math.Min(2, orderedIps.Count) : orderedIps.Count;
            int bgMaxPasses = (singleAttemptForBackground && !fastFailDc) ? 2 : 1;
            for (int pass = 0; pass < bgMaxPasses && !ct.IsCancellationRequested; pass++)
            {
                for (int i = startIdx; i < maxIdx && !ct.IsCancellationRequested; i++)
                {
                    int remLoop = RemainingDeadlineMs(deadlineTicks);
                    if (remLoop < 250) break;
                    int synBudgetMs = fastFailDc
                        ? Math.Min(remLoop, NonEuDcSynTimeoutMs)
                        : (singleAttemptForBackground ? Math.Min(remLoop, 1200) : Math.Min(remLoop, 950));
                    int tlsBudgetMs = fastFailDc ? Math.Min(remLoop, NonEuDcTlsTimeoutMs) : Math.Min(remLoop, 1100);

                    string ip = orderedIps[i];
                    // Background PrewarmedWsPool replenishes MUST use synAttempts = 1 (single clean SYN, ZERO parallel SYNs/aborts!).
                    int synRetryCount = singleAttemptForBackground
                        ? 1
                        : (IsPrimaryHealthyWssEdge(ip) ? SynStaggerDeltasMs.Length : (fastFailDc ? NonEuDcSynAttempts : 2));
                    string spoofSni = NextWhitelistSni();
                    string wssHost = candidateHosts[0];
                    Socket sock;
                    ushort localPort;
                    int httpStatus;
                    bool tcpOk;
                    SslStream ssl = TrySingleWssHandshake(ip, wssHost, spoofSni,
                        synBudgetMs, synRetryCount, tlsBudgetMs, ct, onTrackSocket, onUntrackSocket,
                        out sock, out localPort, out httpStatus, out tcpOk, secondSynStaggerMs);
                    if (!tcpOk)
                    {
                        MarkEdgeCooldown(ip, NonEuDcEdgeCooldownFirstSec);
                        continue;
                    }
                    anyTcpConnected = true;
                    ClearEdgeCooldown(ip);

                    if (ssl == null && httpStatus != 0 && httpStatus != 101 && candidateHosts.Length > 1 && !ct.IsCancellationRequested)
                    {
                        int remRetry = RemainingDeadlineMs(deadlineTicks);
                        if (remRetry >= 300)
                        {
                            wssHost = candidateHosts[1];
                            spoofSni = NextWhitelistSni();
                            ssl = TrySingleWssHandshake(ip, wssHost, spoofSni,
                                Math.Min(remRetry, synBudgetMs), synRetryCount, Math.Min(remRetry, tlsBudgetMs),
                                ct, onTrackSocket, onUntrackSocket,
                                out sock, out localPort, out httpStatus, out tcpOk, secondSynStaggerMs);
                        }
                    }

                    if (ssl != null)
                    {
                        edgeSocket = sock;
                        trackedLocalPort = localPort;
                        usedSni = spoofSni + " -> " + wssHost;
                        _preferredEdgeByDc[dcId] = ip;
                        ClearDcWssDead(dcId);
                        return ssl;
                    }
                    DemoteBrokenPreferredEdge(dcId, ip);
                }
                if (RemainingDeadlineMs(deadlineTicks) < 250) break;
            }

            if (!singleAttemptForBackground && !anyTcpConnected && fastFailDc)
            {
                MarkDcWssDead(dcId, NonEuDcDeadCooldownSec);
            }
            if (!singleAttemptForBackground && allowMasqueWssFailover &&
                IsDeadDc135Candidate(dcId) && SurgicalMasqueDeadDcOpener != null)
            {
                int remMasqueEnd = RemainingDeadlineMs(deadlineTicks);
                if (remMasqueEnd >= 400)
                {
                    return TryOpenDeadDcWssOverSurgicalMasque(dcId, isMedia, Math.Min(remMasqueEnd, 2600), ct, out usedSni);
                }
            }
            return null;
        }

        private static bool TryParseIpv4HostOrder(string ipStr, out uint ipHostOrder)
        {
            ipHostOrder = 0u;
            if (string.IsNullOrWhiteSpace(ipStr)) return false;
            IPAddress parsed;
            if (!IPAddress.TryParse(ipStr.Trim(), out parsed) || parsed.AddressFamily != AddressFamily.InterNetwork)
                return false;
            byte[] b = parsed.GetAddressBytes();
            ipHostOrder = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
            return true;
        }

        /// <summary>
        /// Opens a direct raw TCP stream to a TSPU-blocked Telegram DC1/DC3/DC5 server via the injected
        /// SurgicalMasqueDeadDcOpener delegate. Strictly gated to dead DC1/DC3/DC5 ONLY — NEVER DC2/DC4!
        /// </summary>
        internal static Stream TryOpenDeadDcViaSurgicalMasque(string origDstIp, int origDstPort, int dcId, int timeoutMs, CancellationToken ct)
        {
            if (!IsDeadDc135Candidate(dcId)) return null;
            Func<uint, ushort, int, CancellationToken, Stream> opener = SurgicalMasqueDeadDcOpener;
            if (opener == null || ct.IsCancellationRequested) return null;

            int normalizedDc = Math.Abs(dcId);
            if (normalizedDc > 10000) normalizedDc %= 10000;
            ushort port = (origDstPort == 80 || origDstPort == 443 || origDstPort == 5222)
                ? (ushort)origDstPort
                : (ushort)443;

            var candidates = new List<string>(3);
            if (!string.IsNullOrWhiteSpace(origDstIp))
            {
                string trimmed = origDstIp.Trim();
                int ipDc = DetectTelegramDc(trimmed);
                if (IsValidPublicTelegramEdgeIpv4(trimmed) && !IsPrimaryHealthyWssEdge(trimmed) && IsDeadDc135Candidate(ipDc))
                {
                    candidates.Add(trimmed);
                }
            }
            string[] staticIps = VerifiedDirectMtprotoIpsForDc(normalizedDc);
            for (int i = 0; i < staticIps.Length && candidates.Count < 3; i++)
            {
                string ip = staticIps[i];
                if (!candidates.Contains(ip) && !IsPrimaryHealthyWssEdge(ip) && IsDeadDc135Candidate(DetectTelegramDc(ip)))
                {
                    candidates.Add(ip);
                }
            }

            int maxAttempts = Math.Min(2, candidates.Count);
            int totalMasqueBudget = Math.Max(800, Math.Min(timeoutMs, 2600));
            long masqueDeadline = Stopwatch.GetTimestamp() + (long)((totalMasqueBudget / 1000.0) * Stopwatch.Frequency);
            for (int i = 0; i < maxAttempts && !ct.IsCancellationRequested; i++)
            {
                int remTry = RemainingDeadlineMs(masqueDeadline);
                if (remTry < 300) break;
                uint dstIpHostOrder;
                if (!TryParseIpv4HostOrder(candidates[i], out dstIpHostOrder)) continue;
                try
                {
                    Stream s = opener(dstIpHostOrder, port, remTry, ct);
                    if (s != null)
                    {
                        Interlocked.Increment(ref _surgicalMasqueDeadDcConnections);
                        return s;
                    }
                }
                catch { }
            }
            return null;
        }

        /// <summary>
        /// Opens a TLS + WebSocket (/apiws) session to a TSPU-blocked Telegram DC1/DC3/DC5 WSS edge
        /// over the injected SurgicalMasqueDeadDcOpener delegate. Strictly gated to DC1/DC3/DC5 ONLY — NEVER DC2/DC4!
        /// </summary>
        internal static SslStream TryOpenDeadDcWssOverSurgicalMasque(int dcId, bool isMedia, int timeoutMs,
            CancellationToken ct, out string usedSni)
        {
            usedSni = null;
            if (!IsDeadDc135Candidate(dcId)) return null;
            Func<uint, ushort, int, CancellationToken, Stream> opener = SurgicalMasqueDeadDcOpener;
            if (opener == null || ct.IsCancellationRequested) return null;

            int normalizedDc = Math.Abs(dcId);
            if (normalizedDc > 10000) normalizedDc %= 10000;
            string[] candidateHosts = CandidateWssHostsForDc(normalizedDc, isMedia);
            string[] edgeIps = VerifiedWssEdgeIpsForDc(normalizedDc);
            int budgetMs = Math.Max(800, Math.Min(timeoutMs, 2600));
            long masqueWssDeadline = Stopwatch.GetTimestamp() + (long)((budgetMs / 1000.0) * Stopwatch.Frequency);

            int maxEdges = Math.Min(2, edgeIps.Length);
            for (int i = 0; i < maxEdges && !ct.IsCancellationRequested; i++)
            {
                int remEdge = RemainingDeadlineMs(masqueWssDeadline);
                if (remEdge < 350) break;
                string ip = edgeIps[i];
                if (IsPrimaryHealthyWssEdge(ip)) continue;
                uint edgeIpHostOrder;
                if (!TryParseIpv4HostOrder(ip, out edgeIpHostOrder)) continue;

                Stream inner = null;
                SslStream ssl = null;
                try
                {
                    inner = opener(edgeIpHostOrder, 443, remEdge, ct);
                    if (inner == null) continue;
                    int remTls = Math.Max(300, RemainingDeadlineMs(masqueWssDeadline));
                    if (inner.CanTimeout)
                    {
                        try { inner.ReadTimeout = remTls; inner.WriteTimeout = remTls; } catch { }
                    }

                    string wssHost = candidateHosts[0];
                    ssl = new SslStream(inner, false,
                        (sender, cert, chain, errors) => VerifyOfficialTelegramCertificate(cert, chain, errors));
                    inner = null; // owned by ssl now
                    ssl.AuthenticateAsClient(wssHost, null, DohResolver.SafeClientSslProtocols, false);

                    int httpStatus;
                    if (!ct.IsCancellationRequested && PerformWebSocketUpgrade(ssl, wssHost, out httpStatus))
                    {
                        if (ssl.CanTimeout)
                        {
                            try { ssl.ReadTimeout = Timeout.Infinite; ssl.WriteTimeout = Timeout.Infinite; } catch { }
                        }
                        usedSni = "WARP-MASQUE -> " + wssHost;
                        Interlocked.Increment(ref _surgicalMasqueDeadDcConnections);
                        return ssl;
                    }
                    try { ssl.Dispose(); } catch { }
                    ssl = null;
                }
                catch
                {
                    if (ssl != null) { try { ssl.Dispose(); } catch { } }
                    if (inner != null) { try { inner.Dispose(); } catch { } }
                }
            }
            return null;
        }

        public static SslStream OpenSpoofedWssSession(int dcId, BypassProfile profile,
            out Socket edgeSocket, out string usedSni, out ushort trackedLocalPort, int timeoutMs = 2600)
        {
            return OpenSpoofedWssSession(dcId, false, profile, out edgeSocket, out usedSni, out trackedLocalPort, timeoutMs);
        }

        public static SslStream OpenSpoofedWssSession(int dcId, BypassProfile profile,
            out Socket edgeSocket, out string usedSni, int timeoutMs = 2600)
        {
            ushort ignoredPort;
            return OpenSpoofedWssSession(dcId, false, profile, out edgeSocket, out usedSni, out ignoredPort, timeoutMs);
        }

        private static readonly ConcurrentStack<byte[]> _httpHeaderBufPool = new ConcurrentStack<byte[]>();
        private static readonly ConditionalWeakTable<Stream, byte[]> _postUpgradeLeftovers =
            new ConditionalWeakTable<Stream, byte[]>();

        private static byte[] RentHttpHeaderBuffer()
        {
            byte[] buf;
            if (_httpHeaderBufPool.TryPop(out buf)) return buf;
            return new byte[4096];
        }

        private static void ReturnHttpHeaderBuffer(byte[] buf)
        {
            if (buf != null && buf.Length == 4096 && _httpHeaderBufPool.Count < 32)
            {
                _httpHeaderBufPool.Push(buf);
            }
        }

        private static void AttachPendingLeftover(Stream wsStream, WsReadState state)
        {
            if (wsStream == null || state == null) return;
            state.PendingInput = null;
            state.PendingOffset = 0;
            state.PendingCount = 0;
            state.InFragmentedMessage = false;
            state.FragmentedOpcode = 0;

            byte[] extra;
            if (_postUpgradeLeftovers.TryGetValue(wsStream, out extra))
            {
                _postUpgradeLeftovers.Remove(wsStream);
                if (extra != null && extra.Length > 0)
                {
                    state.PendingInput = extra;
                    state.PendingOffset = 0;
                    state.PendingCount = extra.Length;
                }
            }
        }

        private static int ReadStreamWithState(Stream s, WsReadState state, byte[] dst, int offset, int count)
        {
            if (state != null && state.PendingInput != null && state.PendingCount > 0)
            {
                int take = Math.Min(count, state.PendingCount);
                Buffer.BlockCopy(state.PendingInput, state.PendingOffset, dst, offset, take);
                state.PendingOffset += take;
                state.PendingCount -= take;
                if (state.PendingCount == 0) state.PendingInput = null;
                return take;
            }
            return s.Read(dst, offset, count);
        }

        private static string ReadHttpLineBuffered(Stream s, byte[] rxBuf, ref int pos, ref int len)
        {
            var sb = new StringBuilder(96);
            while (true)
            {
                if (pos >= len)
                {
                    pos = 0;
                    len = s.Read(rxBuf, 0, rxBuf.Length);
                    if (len <= 0) return null;
                }

                int nlIdx = Array.IndexOf(rxBuf, (byte)'\n', pos, len - pos);
                if (nlIdx >= 0)
                {
                    int segLen = nlIdx - pos;
                    for (int i = 0; i < segLen && sb.Length < 4096; i++)
                    {
                        sb.Append((char)rxBuf[pos + i]);
                    }
                    pos = nlIdx + 1;
                    if (sb.Length > 0 && sb[sb.Length - 1] == '\r')
                        sb.Length--;
                    return sb.ToString();
                }

                int avail = len - pos;
                for (int i = 0; i < avail && sb.Length < 4096; i++)
                {
                    sb.Append((char)rxBuf[pos + i]);
                }
                pos = len;
            }
        }

        public static bool PerformWebSocketUpgrade(Stream ssl, string wssHost)
        {
            int ignoredStatus;
            return PerformWebSocketUpgrade(ssl, wssHost, out ignoredStatus);
        }

        public static bool PerformWebSocketUpgrade(Stream ssl, string wssHost, out int httpStatusCode)
        {
            httpStatusCode = 0;
            byte[] keyBytes = new byte[16];
            SharedRng.GetBytes(keyBytes);
            string secKey = Convert.ToBase64String(keyBytes);

            string req = PolymorphicStealthCodec.BuildPolymorphicWsUpgradeRequest(wssHost, secKey);
            byte[] reqBytes = Encoding.ASCII.GetBytes(req);
            ssl.Write(reqBytes, 0, reqBytes.Length);
            ssl.Flush();

            byte[] rxBuf = RentHttpHeaderBuffer();
            int pos = 0;
            int len = 0;
            try
            {
                string status = ReadHttpLineBuffered(ssl, rxBuf, ref pos, ref len);
                if (string.IsNullOrEmpty(status)) return false;

                string[] parts = status.Split(' ');
                if (parts.Length >= 2) int.TryParse(parts[1], out httpStatusCode);
                if (httpStatusCode != 101)
                    return false;

                bool sawUpgradeWs = false;
                for (int i = 0; i < 40; i++)
                {
                    string line = ReadHttpLineBuffered(ssl, rxBuf, ref pos, ref len);
                    if (line == null) return false;
                    if (line.Length == 0)
                    {
                        if (sawUpgradeWs && pos < len)
                        {
                            int leftoverLen = len - pos;
                            byte[] leftover = new byte[leftoverLen];
                            Buffer.BlockCopy(rxBuf, pos, leftover, 0, leftoverLen);
                            _postUpgradeLeftovers.Remove(ssl);
                            _postUpgradeLeftovers.Add(ssl, leftover);
                        }
                        return sawUpgradeWs;
                    }
                    if (line.StartsWith("Upgrade:", StringComparison.OrdinalIgnoreCase) &&
                        line.IndexOf("websocket", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        sawUpgradeWs = true;
                    }
                }
                return false;
            }
            finally
            {
                ReturnHttpHeaderBuffer(rxBuf);
            }
        }

        /// <summary>
        /// Bridges a client TCP stream carrying MTProto Obfuscated2 and an upgraded Telegram WSS SslStream.
        /// Features:
        /// - Pool-side 18s Ping/Pong keepalive + active-bridge RFC 6455 control frame handling (Ping->Pong, Close, 64-bit length, fragmentation).
        /// - Dedicated SemaphoreSlim write lock + pooled 64 KB frame buffer &amp; unrolled XOR masking.
        /// - Smart flush (flushes TLS stream only when clientSocket.Available == 0).
        /// - 1.8s first-server-byte watchdog + 1-shot transparent fresh-WSS failover when a pooled socket stalls before replying.
        /// </summary>
        public static void BridgeClientToWss(Socket clientSocket, Stream clientStream, SslStream wssStream,
            byte[] initialPayload, int initialLen, Action<long> onBytesTransferred)
        {
            BridgeClientToWssCore(clientSocket, clientStream, wssStream, null, 0, 2, false,
                BypassProfile.SmartMultiSplit, false, false, initialPayload, initialLen,
                PooledFirstServerByteWatchdogMs, onBytesTransferred);
        }

        internal static void BridgeClientToWssWithFailover(Socket clientSocket, Stream clientStream,
            SslStream initialWss, Socket initialWssSock, ushort initialTrackedPort,
            int dcId, bool isMedia, BypassProfile profile, bool allowOneShotFailover,
            byte[] initialPayload, int initialLen, Action<long> onBytesTransferred)
        {
            BridgeClientToWssCore(clientSocket, clientStream, initialWss, initialWssSock, initialTrackedPort,
                dcId, isMedia, profile, allowOneShotFailover, true, initialPayload, initialLen,
                PooledFirstServerByteWatchdogMs, onBytesTransferred);
        }

        internal static void BridgeClientToWssWithFailover(Socket clientSocket, Stream clientStream,
            SslStream initialWss, Socket initialWssSock, ushort initialTrackedPort,
            int dcId, bool isMedia, BypassProfile profile, bool allowOneShotFailover,
            byte[] initialPayload, int initialLen, int firstReplyWatchdogMs, Action<long> onBytesTransferred)
        {
            BridgeClientToWssCore(clientSocket, clientStream, initialWss, initialWssSock, initialTrackedPort,
                dcId, isMedia, profile, allowOneShotFailover, true, initialPayload, initialLen,
                firstReplyWatchdogMs > 0 ? firstReplyWatchdogMs : PooledFirstServerByteWatchdogMs, onBytesTransferred);
        }

        private static void BridgeClientToWssCore(Socket clientSocket, Stream clientStream,
            SslStream initialWss, Socket initialWssSock, ushort initialTrackedPort,
            int dcId, bool isMedia, BypassProfile profile, bool allowOneShotFailover, bool ownsUpstreamLifetime,
            byte[] initialPayload, int initialLen, int firstReplyWatchdogMs, Action<long> onBytesTransferred)
        {
            var writeLock = new SemaphoreSlim(1, 1);
            var readState = new WsReadState();
            AttachPendingLeftover(initialWss, readState);
            int teardownStarted = 0;
            byte[] txFrameBuf = RentWsFrameBuffer();
            byte[] entropyPool = new byte[4096];
            SharedRng.GetBytes(entropyPool);
            int entropyPos = 0;

            SslStream activeWss = initialWss;
            Socket activeWssSock = initialWssSock;
            ushort activeTrackedPort = initialTrackedPort;
            long serverPayloadBytes = 0;
            bool canFailover = allowOneShotFailover;
            bool clientReadEndedOrErrored = false;
            MemoryStream preServerReplay = allowOneShotFailover ? new MemoryStream(1024) : null;
            object failoverLock = new object();
            object replayLock = new object();
            Timer pooledReplyWatchdog = null;
            int firstByteWatchdogArmed = 0;

            Action disposeReplay = () =>
            {
                MemoryStream msToDispose;
                lock (replayLock)
                {
                    msToDispose = preServerReplay;
                    preServerReplay = null;
                }
                try { msToDispose?.Dispose(); } catch { }
            };

            Action disarmWatchdog = () =>
            {
                Timer wd = Volatile.Read(ref pooledReplyWatchdog);
                if (wd != null)
                {
                    try { wd.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
                }
            };

            Action armFirstServerByteWatchdog = () =>
            {
                if (!allowOneShotFailover || Interlocked.Read(ref serverPayloadBytes) != 0) return;
                if (Interlocked.CompareExchange(ref firstByteWatchdogArmed, 1, 0) != 0) return;

                SslStream armedWss = Volatile.Read(ref activeWss);
                Socket armedSock = Volatile.Read(ref activeWssSock);
                int wdMs = Math.Max(50, firstReplyWatchdogMs);
                pooledReplyWatchdog = new Timer(_ =>
                {
                    try
                    {
                        if (Interlocked.Read(ref serverPayloadBytes) != 0) return;
                        if (Volatile.Read(ref teardownStarted) != 0 || clientReadEndedOrErrored) return;
                        if (!ReferenceEquals(Volatile.Read(ref activeWss), armedWss)) return;
                        try { armedSock?.Close(); } catch { }
                        try { armedWss?.Close(); } catch { }
                    }
                    catch { }
                }, null, wdMs, Timeout.Infinite);
            };

            Action<bool> triggerTeardown = (forceRst) =>
            {
                if (Interlocked.Exchange(ref teardownStarted, 1) != 0) return;
                disarmWatchdog();
                SslStream wsToClose = Volatile.Read(ref activeWss);
                Socket sockToClose = Volatile.Read(ref activeWssSock);
                try { wsToClose?.Close(); } catch { }
                try { sockToClose?.Close(); } catch { }
                AbortSocketQuietly(clientSocket, forceRst);
                if (clientSocket == null)
                {
                    if (forceRst && clientStream is IAbortableStream ab)
                    {
                        try { ab.Abort(); } catch { }
                    }
                    else
                    {
                        try { clientStream.Close(); } catch { }
                    }
                }
            };

            long lastBridgeActivityUtcTicks = DateTime.UtcNow.Ticks;
            long lastClientWriteUtcTicks = initialLen > 0 ? lastBridgeActivityUtcTicks : 0L;
            long firstUnansweredClientWriteUtcTicks = initialLen > 0 ? lastBridgeActivityUtcTicks : 0L;

            Func<SslStream, bool> tryFailoverWss = (failedWss) =>
            {
                lock (failoverLock)
                {
                    if (!canFailover || Interlocked.Read(ref serverPayloadBytes) > 0 ||
                        clientReadEndedOrErrored || Volatile.Read(ref teardownStarted) != 0)
                    {
                        return false;
                    }
                    if (!ReferenceEquals(Volatile.Read(ref activeWss), failedWss))
                    {
                        return true;
                    }
                    canFailover = false;
                    disarmWatchdog();

                    Socket newSock = null;
                    string newSni;
                    ushort newPort = 0;
                    SslStream newWss = null;
                    var hook = FailoverDialOverrideForTest;
                    if (hook != null)
                    {
                        var mocked = hook(dcId, isMedia, profile);
                        if (mocked != null)
                        {
                            newWss = mocked.Item1;
                            newSock = mocked.Item2;
                            newPort = mocked.Item3;
                        }
                    }
                    else
                    {
                        newWss = OpenFreshWssSession(dcId, isMedia, profile, CancellationToken.None, null, null,
                            out newSock, out newSni, out newPort, 2200, false);
                    }
                    if (newWss == null)
                    {
                        disposeReplay();
                        return false;
                    }

                    // Re-check teardown after potentially slow OpenFreshWssSession so we never leak newWss/newSock/newPort
                    if (Volatile.Read(ref teardownStarted) != 0 || clientReadEndedOrErrored)
                    {
                        try { newWss.Dispose(); } catch { }
                        try { if (newSock != null) newSock.Close(); } catch { }
                        if (newPort != 0) ReleaseTrackedLocalPort(newPort);
                        disposeReplay();
                        return false;
                    }

                    AttachPendingLeftover(newWss, readState);
                    bool swapped = false;
                    bool hasExtra = false;
                    writeLock.Wait();
                    try
                    {
                        if (Volatile.Read(ref teardownStarted) != 0 || clientReadEndedOrErrored)
                        {
                            try { newWss.Dispose(); } catch { }
                            try { if (newSock != null) newSock.Close(); } catch { }
                            if (newPort != 0) ReleaseTrackedLocalPort(newPort);
                            disposeReplay();
                            return false;
                        }

                        byte[] extraReplay = null;
                        lock (replayLock)
                        {
                            if (preServerReplay != null && preServerReplay.Length > 0)
                            {
                                extraReplay = preServerReplay.ToArray();
                            }
                            var msOld = preServerReplay;
                            preServerReplay = null;
                            try { if (msOld != null) msOld.Dispose(); } catch { }
                        }

                        SslStream oldWss = activeWss;
                        Socket oldSock = activeWssSock;
                        ushort oldPort = activeTrackedPort;
                        Volatile.Write(ref activeWss, newWss);
                        Volatile.Write(ref activeWssSock, newSock);
                        activeTrackedPort = newPort;

                        try { if (oldWss != null) oldWss.Dispose(); } catch { }
                        try { if (oldSock != null) oldSock.Close(); } catch { }
                        if (oldPort != 0) ReleaseTrackedLocalPort(oldPort);

                        hasExtra = extraReplay != null && extraReplay.Length > 0;
                        if (initialLen >= 64)
                        {
                            WriteMaskedWsFrameZeroAllocUnlocked(newWss, 0x02, initialPayload, 0, 64, true,
                                txFrameBuf, entropyPool, ref entropyPos, initialLen == 64 && !hasExtra);
                            if (initialLen > 64)
                            {
                                WriteMaskedWsFrameZeroAllocUnlocked(newWss, 0x02, initialPayload, 64, initialLen - 64, true,
                                    txFrameBuf, entropyPool, ref entropyPos, !hasExtra);
                            }
                        }
                        else if (initialLen > 0)
                        {
                            WriteMaskedWsFrameZeroAllocUnlocked(newWss, 0x02, initialPayload, 0, initialLen, true,
                                txFrameBuf, entropyPool, ref entropyPos, !hasExtra);
                        }
                        if (hasExtra)
                        {
                            WriteMaskedWsFrameZeroAllocUnlocked(newWss, 0x02, extraReplay, 0, extraReplay.Length, true,
                                txFrameBuf, entropyPool, ref entropyPos, true);
                        }
                        swapped = true;
                    }
                    catch
                    {
                        swapped = false;
                    }
                    finally
                    {
                        writeLock.Release();
                    }

                    if (swapped)
                    {
                        long swapNow = DateTime.UtcNow.Ticks;
                        Interlocked.Exchange(ref lastBridgeActivityUtcTicks, swapNow);
                        Interlocked.Exchange(ref readState.LastServerActivityTicks, swapNow);
                        Interlocked.Exchange(ref readState.PendingPingSentTicks, 0L);
                        Interlocked.Exchange(ref lastClientWriteUtcTicks, (initialLen > 0 || hasExtra) ? swapNow : 0L);
                        Interlocked.Exchange(ref firstUnansweredClientWriteUtcTicks, (initialLen > 0 || hasExtra) ? swapNow : 0L);
                        Interlocked.Increment(ref _transparentRetryCount);
                        return true;
                    }
                    return false;
                }
            };

            try
            {
                SslStream firstWss = Volatile.Read(ref activeWss);
                try
                {
                    if (initialLen >= 64)
                    {
                        WriteMaskedWsFrameZeroAlloc(firstWss, writeLock, 0x02, initialPayload, 0, 64, true,
                            txFrameBuf, entropyPool, ref entropyPos, initialLen == 64);
                        if (initialLen > 64)
                        {
                            WriteMaskedWsFrameZeroAlloc(firstWss, writeLock, 0x02, initialPayload, 64, initialLen - 64, true,
                                txFrameBuf, entropyPool, ref entropyPos, true);
                        }
                        armFirstServerByteWatchdog();
                        onBytesTransferred?.Invoke(initialLen);
                    }
                    else if (initialLen > 0)
                    {
                        WriteMaskedWsFrameZeroAlloc(firstWss, writeLock, 0x02, initialPayload, 0, initialLen, true,
                            txFrameBuf, entropyPool, ref entropyPos, true);
                        armFirstServerByteWatchdog();
                        onBytesTransferred?.Invoke(initialLen);
                    }
                }
                catch
                {
                    if (!tryFailoverWss(firstWss))
                    {
                        throw;
                    }
                    if (initialLen > 0) onBytesTransferred?.Invoke(initialLen);
                }
            }
            catch
            {
                disarmWatchdog();
                Timer wdEarly = Interlocked.Exchange(ref pooledReplyWatchdog, null);
                try { wdEarly?.Dispose(); } catch { }
                disposeReplay();
                byte[] retEarly = Interlocked.Exchange(ref txFrameBuf, null);
                ReturnWsFrameBuffer(retEarly);

                if (clientSocket != null)
                {
                    AbortSocketQuietly(clientSocket, true);
                }
                else
                {
                    IAbortableStream abEarly = clientStream as IAbortableStream;
                    if (abEarly != null) { try { abEarly.Abort(); } catch { } }
                    else { try { clientStream.Close(); } catch { } }
                }
                if (ownsUpstreamLifetime)
                {
                    try { Volatile.Read(ref activeWss)?.Dispose(); } catch { }
                    try { Volatile.Read(ref activeWssSock)?.Close(); } catch { }
                    if (activeTrackedPort != 0) ReleaseTrackedLocalPort(activeTrackedPort);
                }
                else
                {
                    try { initialWss.Close(); } catch { }
                }
                try { writeLock.Dispose(); } catch { }
                return;
            }

            var clientUploadDone = new ManualResetEventSlim(false);
            int sharedResourceRefs = 2; // 1 for upload worker + 1 for main read loop
            long bridgeId = Interlocked.Increment(ref _nextBridgeId);
            _activeBridgeTeardowns[bridgeId] = () => triggerTeardown(true);

            bool useExtendedDeadPeerMs = isMedia || IsDeadDc135Candidate(dcId) || Volatile.Read(ref activeWssSock) == null;
            int defaultSilentWriteDeadPeerMs = useExtendedDeadPeerMs
                ? ActiveMediaBridgeSilentWriteDeadPeerMs
                : ActiveBridgeSilentWriteDeadPeerMs;
            int silentWriteDeadPeerMs = ActiveBridgeSilentWriteDeadPeerMsForTest > 0
                ? ActiveBridgeSilentWriteDeadPeerMsForTest
                : defaultSilentWriteDeadPeerMs;
            int watchdogPeriodMs = ActiveBridgeWatchdogPeriodMsForTest > 0
                ? Math.Max(40, ActiveBridgeWatchdogPeriodMsForTest)
                : (ActiveBridgeSilentWriteDeadPeerMsForTest > 0
                    ? Math.Min(1000, Math.Max(40, ActiveBridgeSilentWriteDeadPeerMsForTest / 3))
                    : 1000);
            int pingIntervalMs = ActiveBridgePingIntervalMsForTest > 0
                ? ActiveBridgePingIntervalMsForTest
                : KeepalivePingIntervalMs;
            int pongTimeoutMs = ActiveBridgePongTimeoutMsForTest > 0
                ? ActiveBridgePongTimeoutMsForTest
                : KeepalivePongTimeoutMs;
            int unansweredWritePingMs = ActiveBridgeUnansweredWritePingMsForTest > 0
                ? ActiveBridgeUnansweredWritePingMsForTest
                : 12000;
            long pingIntervalTicks = TimeSpan.FromMilliseconds(pingIntervalMs).Ticks;
            long pongTimeoutTicks = TimeSpan.FromMilliseconds(pongTimeoutMs).Ticks;
            long unansweredWritePingTicks = TimeSpan.FromMilliseconds(unansweredWritePingMs).Ticks;
            long silentWriteDeadPeerTicks = TimeSpan.FromMilliseconds(silentWriteDeadPeerMs).Ticks;
            long activeReplyPongTimeoutTicks = ActiveBridgePongTimeoutMsForTest > 0
                ? pongTimeoutTicks
                : Math.Min(pongTimeoutTicks, TimeSpan.FromSeconds(10).Ticks);
            int idleWatchdogInFlight = 0;

            Timer bridgeIdleWatchdog = null;
            bridgeIdleWatchdog = new Timer(_ =>
            {
                if (Volatile.Read(ref teardownStarted) != 0) return;
                if (Interlocked.CompareExchange(ref idleWatchdogInFlight, 1, 0) != 0) return;
                try
                {
                    if (Volatile.Read(ref teardownStarted) != 0) return;
                    long nowTicks = DateTime.UtcNow.Ticks;
                    long lastSrvTicks = Interlocked.Read(ref readState.LastServerActivityTicks);
                    long lastCliTicks = Interlocked.Read(ref lastClientWriteUtcTicks);
                    long pendingPingTicks = Interlocked.Read(ref readState.PendingPingSentTicks);
                    long srvSilentTicks = nowTicks - lastSrvTicks;
                    long idleTicks = nowTicks - Interlocked.Read(ref lastBridgeActivityUtcTicks);

                    bool deadPeer = false;
                    try
                    {
                        Socket rs = Volatile.Read(ref activeWssSock);
                        if (rs != null && (!rs.Connected || rs.Poll(0, SelectMode.SelectError))) deadPeer = true;
                        if (clientSocket != null && (!clientSocket.Connected || clientSocket.Poll(0, SelectMode.SelectError))) deadPeer = true;
                    }
                    catch { deadPeer = true; }

                    if (deadPeer)
                    {
                        Interlocked.Increment(ref _activeBridgeDeadPeerCloses);
                        triggerTeardown(true);
                        return;
                    }

                    bool clientWaitingForReply = lastCliTicks > lastSrvTicks &&
                        (nowTicks - lastCliTicks) >= unansweredWritePingTicks;
                    long unansweredSinceTicks = Interlocked.Read(ref firstUnansweredClientWriteUtcTicks);
                    if (unansweredSinceTicks != 0 && lastSrvTicks > unansweredSinceTicks)
                    {
                        Interlocked.CompareExchange(ref firstUnansweredClientWriteUtcTicks, 0L, unansweredSinceTicks);
                        unansweredSinceTicks = 0L;
                    }
                    bool allowClientWsPing = ShouldSendClientInitiatedWsPing(ActiveBridgePingIntervalMsForTest);

                    // 1. If a liveness Ping is already pending and NO server frame/Pong arrived in time -> dead upstream!
                    if (pendingPingTicks != 0)
                    {
                        long limitTicks = clientWaitingForReply ? activeReplyPongTimeoutTicks : pongTimeoutTicks;
                        if ((nowTicks - pendingPingTicks) >= limitTicks)
                        {
                            Interlocked.Increment(ref _activeBridgeDeadPeerCloses);
                            triggerTeardown(true);
                            return;
                        }
                    }
                    // 2. Client-initiated RFC 6455 Ping (0x09) is ONLY used when explicitly requested by loopback tests;
                    //    live Telegram /apiws nginx drops connections with FIN/EOF upon receiving 0x09 Ping frames.
                    else if (allowClientWsPing &&
                             !clientReadEndedOrErrored &&
                             (Interlocked.Read(ref serverPayloadBytes) > 0 || !canFailover) &&
                             (clientWaitingForReply || srvSilentTicks >= pingIntervalTicks))
                    {
                        SslStream probeWss = Volatile.Read(ref activeWss);
                        if (probeWss != null && Volatile.Read(ref teardownStarted) == 0)
                        {
                            byte[] pingNonce = new byte[4];
                            SharedRng.GetBytes(pingNonce);
                            bool sentPing = false;
                            try
                            {
                                sentPing = TryWriteMaskedWsFrameWithTimeout(probeWss, writeLock, 0x09, pingNonce, 0, 4, true, 1200);
                            }
                            catch { sentPing = false; }

                            if (!sentPing && Volatile.Read(ref teardownStarted) == 0)
                            {
                                Interlocked.Increment(ref _activeBridgeDeadPeerCloses);
                                triggerTeardown(true);
                                return;
                            }
                            if (sentPing)
                            {
                                Interlocked.CompareExchange(ref readState.PendingPingSentTicks, nowTicks, 0);
                            }
                        }
                    }
                    // 2b. Production half-open bridge recovery (allowClientWsPing == false) for BOTH chat (3.5s) & media (6.0s):
                    //     When Telegram client wrote payload and zero server frames arrived for >= silentWriteDeadPeerMs
                    //     (anchored to first unanswered write so client retries never delay recovery), fast-RST the wedged
                    //     upstream so Telegram Desktop reconnects instantaneously onto a hot pooled WSS socket.
                    else if (!allowClientWsPing &&
                             !clientReadEndedOrErrored &&
                             (Interlocked.Read(ref serverPayloadBytes) > 0 || !canFailover) &&
                             unansweredSinceTicks != 0 &&
                             (nowTicks - unansweredSinceTicks) >= silentWriteDeadPeerTicks)
                    {
                        Interlocked.Increment(ref _activeBridgeDeadPeerCloses);
                        triggerTeardown(true);
                        return;
                    }

                    // 3. Hard total-idle cap (30 min completely silent on both ends) prevents zombie sockets over days of uptime
                    //    while never prematurely dropping healthy idle Telegram Desktop chat sessions every 10 minutes!
                    if (idleTicks >= TimeSpan.FromMinutes(30).Ticks)
                    {
                        triggerTeardown(false);
                    }
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref idleWatchdogInFlight, 0);
                }
            }, null, watchdogPeriodMs, watchdogPeriodMs);

            ThreadPool.QueueUserWorkItem(_ =>
            {
                byte[] buf = RentWsBuffer();
                bool uploadError = false;
                try
                {
                    int n;
                    while ((n = clientStream.Read(buf, 0, buf.Length)) > 0)
                    {
                        long writeNowTicks = DateTime.UtcNow.Ticks;
                        Interlocked.Exchange(ref lastBridgeActivityUtcTicks, writeNowTicks);
                        Interlocked.Exchange(ref lastClientWriteUtcTicks, writeNowTicks);
                        Interlocked.CompareExchange(ref firstUnansweredClientWriteUtcTicks, writeNowTicks, 0L);
                        long lastGlobalAct = Interlocked.Read(ref _lastTelegramProxyActivityTicks);
                        if (writeNowTicks - lastGlobalAct >= TimeSpan.FromSeconds(30).Ticks)
                        {
                            Interlocked.Exchange(ref _lastTelegramProxyActivityTicks, writeNowTicks);
                        }
                        // Coalesce small sequential socket chunks already buffered by kernel into one masked WS frame
                        while (clientSocket != null && clientSocket.Available > 0 && n < 32768)
                        {
                            int avail = Math.Min(buf.Length - n, clientSocket.Available);
                            if (avail <= 0) break;
                            int more = clientStream.Read(buf, n, avail);
                            if (more <= 0) break;
                            n += more;
                        }
                        bool shouldFlush = (clientSocket == null || clientSocket.Available == 0);

                        while (true)
                        {
                            SslStream targetWss = null;
                            bool recordedReplay = false;
                            bool lockHeld = false;
                            writeLock.Wait();
                            lockHeld = true;
                            try
                            {
                                targetWss = Volatile.Read(ref activeWss);
                                byte[] frameSnapshot = Volatile.Read(ref txFrameBuf);
                                if (frameSnapshot == null) throw new ObjectDisposedException("txFrameBuf");
                                if (canFailover && Interlocked.Read(ref serverPayloadBytes) == 0)
                                {
                                    lock (replayLock)
                                    {
                                        if (preServerReplay != null)
                                        {
                                            if (preServerReplay.Length + n <= 65536)
                                            {
                                                preServerReplay.Write(buf, 0, n);
                                                recordedReplay = true;
                                            }
                                            else
                                            {
                                                // Dropping replay buffer makes one-shot failover unsafe (would corrupt MTProto AES-CTR stream)
                                                canFailover = false;
                                                var dropReplay = preServerReplay;
                                                preServerReplay = null;
                                                try { dropReplay.Dispose(); } catch { }
                                            }
                                        }
                                    }
                                }
                                WriteMaskedWsFrameZeroAllocUnlocked(targetWss, 0x02, buf, 0, n, true,
                                    frameSnapshot, entropyPool, ref entropyPos, shouldFlush);
                                armFirstServerByteWatchdog();
                                break;
                            }
                            catch
                            {
                                if (lockHeld)
                                {
                                    writeLock.Release();
                                    lockHeld = false;
                                }
                                if (!tryFailoverWss(targetWss))
                                {
                                    throw;
                                }
                                if (recordedReplay)
                                {
                                    // tryFailoverWss already replayed extraReplay including this chunk!
                                    break;
                                }
                                continue;
                            }
                            finally
                            {
                                if (lockHeld)
                                {
                                    try { writeLock.Release(); } catch { }
                                }
                            }
                        }
                        onBytesTransferred?.Invoke(n);
                    }
                    clientReadEndedOrErrored = true;
                    canFailover = false;
                    // Clean client EOF -> send best-effort masked Close (0x08) to upstream WSS
                    try
                    {
                        SslStream eofWss = Volatile.Read(ref activeWss);
                        if (eofWss != null)
                        {
                            TryWriteMaskedWsFrameWithTimeout(eofWss, writeLock, 0x08, Array.Empty<byte>(), 0, 0, true, 500);
                        }
                    }
                    catch { }
                }
                catch
                {
                    clientReadEndedOrErrored = true;
                    uploadError = true;
                }
                finally
                {
                    ReturnWsBuffer(buf);
                    // On clean client FIN half-close, keep wssStream open so remaining server frames drain cleanly!
                    if (uploadError) triggerTeardown(false);
                    try { clientUploadDone.Set(); } catch { }
                    if (Interlocked.Decrement(ref sharedResourceRefs) == 0)
                    {
                        byte[] retBuf = Interlocked.Exchange(ref txFrameBuf, null);
                        ReturnWsFrameBuffer(retBuf);
                        try { clientUploadDone.Dispose(); } catch { }
                        try { writeLock.Dispose(); } catch { }
                    }
                }
            });

            try
            {
                while (true)
                {
                    SslStream curWss = Volatile.Read(ref activeWss);
                    bool ok;
                    try
                    {
                        ok = ReadWsFrameToClient(curWss, curWss, writeLock, clientStream, readState, b =>
                        {
                            long rxNowTicks = DateTime.UtcNow.Ticks;
                            Interlocked.Exchange(ref lastBridgeActivityUtcTicks, rxNowTicks);
                            Interlocked.Exchange(ref firstUnansweredClientWriteUtcTicks, 0L);
                            long lastGlobalActRx = Interlocked.Read(ref _lastTelegramProxyActivityTicks);
                            if (rxNowTicks - lastGlobalActRx >= TimeSpan.FromSeconds(30).Ticks)
                            {
                                Interlocked.Exchange(ref _lastTelegramProxyActivityTicks, rxNowTicks);
                            }
                            if (b > 0)
                            {
                                Interlocked.Add(ref serverPayloadBytes, b);
                                disarmWatchdog();
                                disposeReplay();
                            }
                            onBytesTransferred?.Invoke(b);
                        });
                    }
                    catch
                    {
                        ok = false;
                    }

                    if (ok) continue;
                    if (Interlocked.Read(ref serverPayloadBytes) == 0 && tryFailoverWss(curWss))
                    {
                        continue;
                    }
                    break;
                }
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref teardownStarted, 1);
                Action ignoredBridgeCb;
                _activeBridgeTeardowns.TryRemove(bridgeId, out ignoredBridgeCb);
                disarmWatchdog();
                try { bridgeIdleWatchdog?.Dispose(); } catch { }
                Timer wdDone = Interlocked.Exchange(ref pooledReplyWatchdog, null);
                try { wdDone?.Dispose(); } catch { }
                disposeReplay();

                // Cleanly propagate upstream drop/close to Telegram.exe
                if (clientSocket != null)
                {
                    AbortSocketQuietly(clientSocket, false);
                }
                else
                {
                    try { clientStream.Close(); } catch { }
                }

                try { Volatile.Read(ref activeWss)?.Dispose(); } catch { }
                if (ownsUpstreamLifetime)
                {
                    try { Volatile.Read(ref activeWssSock)?.Close(); } catch { }
                    if (activeTrackedPort != 0) ReleaseTrackedLocalPort(activeTrackedPort);
                }
                try { clientUploadDone.Wait(1500); } catch { }
                if (Interlocked.Decrement(ref sharedResourceRefs) == 0)
                {
                    byte[] retBuf = Interlocked.Exchange(ref txFrameBuf, null);
                    ReturnWsFrameBuffer(retBuf);
                    try { clientUploadDone.Dispose(); } catch { }
                    try { writeLock.Dispose(); } catch { }
                }
            }
        }

        public static void BridgeClientToWss(Stream clientStream, SslStream wssStream,
            byte[] initialPayload, int initialLen, Action<long> onBytesTransferred)
        {
            BridgeClientToWss(null, clientStream, wssStream, initialPayload, initialLen, onBytesTransferred);
        }

        private static void AbortSocketQuietly(Socket sock, bool forceRst)
        {
            if (sock == null) return;
            try
            {
                if (forceRst)
                {
                    try { sock.LingerState = new LingerOption(true, 0); } catch { }
                }
                else
                {
                    try { sock.Shutdown(SocketShutdown.Both); } catch { }
                }
                sock.Close();
            }
            catch { }
        }

        public static void WriteMaskedWsBinaryFrame(Stream wsOut, byte[] payload, int offset, int length)
        {
            WriteMaskedWsFrame(wsOut, null, 0x02, payload, offset, length, true);
        }

        /// <summary>
        /// Writes a complete RFC 6455 masked client-to-server WebSocket frame (supports 7-bit, 16-bit [126],
        /// and 64-bit [127] payload lengths and any opcode: 0x0 continuation, 0x2 binary, 0x8 close, 0x9 ping, 0xA pong).
        /// Protected by writeLock so concurrent binary data, Pong replies, and keepalive Pings never interleave.
        /// </summary>
        public static void WriteMaskedWsFrame(Stream wsOut, SemaphoreSlim writeLock, byte opcode,
            byte[] payload, int offset, int length, bool fin = true)
        {
            byte[] frame = BuildMaskedWsFrameBytes(opcode, payload, offset, length, fin);
            if (writeLock != null)
            {
                writeLock.Wait();
                try
                {
                    wsOut.Write(frame, 0, frame.Length);
                    wsOut.Flush();
                }
                finally
                {
                    writeLock.Release();
                }
            }
            else
            {
                lock (wsOut)
                {
                    wsOut.Write(frame, 0, frame.Length);
                    wsOut.Flush();
                }
            }
        }

        private static bool TryWriteMaskedWsFrameWithTimeout(Stream wsOut, SemaphoreSlim writeLock, byte opcode,
            byte[] payload, int offset, int length, bool fin, int lockTimeoutMs)
        {
            if (wsOut == null || writeLock == null) return false;
            byte[] frame = BuildMaskedWsFrameBytes(opcode, payload, offset, length, fin);
            bool acquired = false;
            try
            {
                acquired = writeLock.Wait(lockTimeoutMs);
                if (!acquired) return false;
                wsOut.Write(frame, 0, frame.Length);
                wsOut.Flush();
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (acquired)
                {
                    try { writeLock.Release(); } catch { }
                }
            }
        }

        private static void WriteMaskedWsFrameZeroAlloc(Stream wsOut, SemaphoreSlim writeLock, byte opcode,
            byte[] payload, int offset, int length, bool fin,
            byte[] frameBuf, byte[] entropyPool, ref int entropyPos, bool flush)
        {
            if (entropyPos + 4 > entropyPool.Length)
            {
                SharedRng.GetBytes(entropyPool);
                entropyPos = 0;
            }
            byte m0 = entropyPool[entropyPos++];
            byte m1 = entropyPool[entropyPos++];
            byte m2 = entropyPool[entropyPos++];
            byte m3 = entropyPool[entropyPos++];

            int totalLen = EncodeMaskedWsFrame(frameBuf, opcode, payload, offset, length, fin, m0, m1, m2, m3);
            writeLock.Wait();
            try
            {
                wsOut.Write(frameBuf, 0, totalLen);
                if (flush) wsOut.Flush();
            }
            finally
            {
                writeLock.Release();
            }
        }

        private static void WriteMaskedWsFrameZeroAllocUnlocked(Stream wsOut, byte opcode,
            byte[] payload, int offset, int length, bool fin,
            byte[] frameBuf, byte[] entropyPool, ref int entropyPos, bool flush)
        {
            if (entropyPos + 4 > entropyPool.Length)
            {
                SharedRng.GetBytes(entropyPool);
                entropyPos = 0;
            }
            byte m0 = entropyPool[entropyPos++];
            byte m1 = entropyPool[entropyPos++];
            byte m2 = entropyPool[entropyPos++];
            byte m3 = entropyPool[entropyPos++];

            int totalLen = EncodeMaskedWsFrame(frameBuf, opcode, payload, offset, length, fin, m0, m1, m2, m3);
            wsOut.Write(frameBuf, 0, totalLen);
            if (flush) wsOut.Flush();
        }

        private static int EncodeMaskedWsFrame(byte[] frame, byte opcode, byte[] payload, int offset, int length, bool fin,
            byte m0, byte m1, byte m2, byte m3)
        {
            frame[0] = (byte)((fin ? 0x80 : 0x00) | (opcode & 0x0F));
            int maskOffset;
            if (length <= 125)
            {
                frame[1] = (byte)(0x80 | length);
                maskOffset = 2;
            }
            else if (length <= 65535)
            {
                frame[1] = (byte)(0x80 | 126);
                frame[2] = (byte)((length >> 8) & 0xFF);
                frame[3] = (byte)(length & 0xFF);
                maskOffset = 4;
            }
            else
            {
                frame[1] = (byte)(0x80 | 127);
                ulong l = (ulong)length;
                for (int i = 7; i >= 0; i--)
                {
                    frame[2 + i] = (byte)(l & 0xFF);
                    l >>= 8;
                }
                maskOffset = 10;
            }

            frame[maskOffset] = m0;
            frame[maskOffset + 1] = m1;
            frame[maskOffset + 2] = m2;
            frame[maskOffset + 3] = m3;

            int dataStart = maskOffset + 4;
            if (payload != null && length > 0)
            {
                XorMaskCopy(frame, dataStart, payload, offset, length, m0, m1, m2, m3);
            }
            return dataStart + length;
        }

        private static void XorMaskCopy(byte[] dst, int dstOff, byte[] src, int srcOff, int length,
            byte m0, byte m1, byte m2, byte m3)
        {
            int i = 0;
            while (i + 8 <= length)
            {
                dst[dstOff + i]     = (byte)(src[srcOff + i]     ^ m0);
                dst[dstOff + i + 1] = (byte)(src[srcOff + i + 1] ^ m1);
                dst[dstOff + i + 2] = (byte)(src[srcOff + i + 2] ^ m2);
                dst[dstOff + i + 3] = (byte)(src[srcOff + i + 3] ^ m3);
                dst[dstOff + i + 4] = (byte)(src[srcOff + i + 4] ^ m0);
                dst[dstOff + i + 5] = (byte)(src[srcOff + i + 5] ^ m1);
                dst[dstOff + i + 6] = (byte)(src[srcOff + i + 6] ^ m2);
                dst[dstOff + i + 7] = (byte)(src[srcOff + i + 7] ^ m3);
                i += 8;
            }
            while (i + 4 <= length)
            {
                dst[dstOff + i]     = (byte)(src[srcOff + i]     ^ m0);
                dst[dstOff + i + 1] = (byte)(src[srcOff + i + 1] ^ m1);
                dst[dstOff + i + 2] = (byte)(src[srcOff + i + 2] ^ m2);
                dst[dstOff + i + 3] = (byte)(src[srcOff + i + 3] ^ m3);
                i += 4;
            }
            while (i < length)
            {
                int rem = i & 3;
                byte m = rem == 0 ? m0 : (rem == 1 ? m1 : (rem == 2 ? m2 : m3));
                dst[dstOff + i] = (byte)(src[srcOff + i] ^ m);
                i++;
            }
        }

        public static byte[] BuildMaskedWsFrameBytes(byte opcode, byte[] payload, int offset, int length, bool fin = true)
        {
            byte[] mask = new byte[4];
            SharedRng.GetBytes(mask);

            int hdrLen = length <= 125 ? 6 : (length <= 65535 ? 8 : 14);
            byte[] frame = new byte[hdrLen + length];
            EncodeMaskedWsFrame(frame, opcode, payload, offset, length, fin, mask[0], mask[1], mask[2], mask[3]);
            return frame;
        }

        /// <summary>
        /// Reads one RFC 6455 WebSocket frame from wsIn and processes it with zero per-frame header allocations:
        /// - Supports 7-bit (&lt;126), 16-bit (126), and 64-bit (127) payload lengths via 64 KB chunked streaming.
        /// - Supports FIN==0 fragmented messages + opcode==0x0 continuation frames + interleaved control frames.
        /// - Replies to Ping (0x9) immediately with a properly masked Pong (0xA) under wsWriteLock.
        /// - Updates LastServerActivityTicks and clears PendingPingSentTicks on every received frame/chunk.
        /// </summary>
        public static bool ReadWsFrameToClient(Stream wsIn, Stream wsOut, SemaphoreSlim wsWriteLock,
            Stream clientOut, WsReadState state, Action<long> onBytes)
        {
            byte[] hdr = state.HeaderScratch;
            if (!ReadExactInto(wsIn, hdr, 0, 2, state))
                return false;

            bool fin = (hdr[0] & 0x80) != 0;
            int opcode = hdr[0] & 0x0F;
            bool masked = (hdr[1] & 0x80) != 0;
            ulong len = (ulong)(hdr[1] & 0x7F);

            if (len == 126)
            {
                if (!ReadExactInto(wsIn, hdr, 2, 2, state)) return false;
                len = (ulong)(((hdr[2] & 0xFF) << 8) | (hdr[3] & 0xFF));
            }
            else if (len == 127)
            {
                if (!ReadExactInto(wsIn, hdr, 2, 8, state)) return false;
                if ((hdr[2] & 0x80) != 0) return false; // RFC 6455: MSB must be 0
                len = 0;
                for (int i = 0; i < 8; i++)
                {
                    len = (len << 8) | hdr[2 + i];
                }
                Interlocked.Increment(ref state.Large64BitFramesRead);
            }

            byte m0 = 0, m1 = 0, m2 = 0, m3 = 0;
            if (masked)
            {
                if (!ReadExactInto(wsIn, hdr, 10, 4, state)) return false;
                m0 = hdr[10]; m1 = hdr[11]; m2 = hdr[12]; m3 = hdr[13];
            }

            Interlocked.Exchange(ref state.LastServerActivityTicks, DateTime.UtcNow.Ticks);
            Interlocked.Exchange(ref state.PendingPingSentTicks, 0);

            // Control frames (opcode 0x8..0xF) may be interleaved inside fragmented data messages
            if (opcode == 0x08) // Close
            {
                if (len > 0 && len <= 125)
                {
                    byte[] closePayload = new byte[(int)len];
                    ReadExactInto(wsIn, closePayload, 0, closePayload.Length, state);
                }
                if (wsOut != null)
                {
                    try
                    {
                        if (wsWriteLock != null)
                            TryWriteMaskedWsFrameWithTimeout(wsOut, wsWriteLock, 0x08, Array.Empty<byte>(), 0, 0, true, 500);
                        else
                            WriteMaskedWsFrame(wsOut, null, 0x08, Array.Empty<byte>(), 0, 0, true);
                    }
                    catch { }
                }
                return false;
            }

            if (opcode == 0x09) // Ping -> Immediate Masked Pong (0x0A) with exact payload
            {
                int pingLen = (int)Math.Min(len, 125UL);
                byte[] pingPayload = pingLen > 0 ? new byte[pingLen] : Array.Empty<byte>();
                if (pingLen > 0 && !ReadExactInto(wsIn, pingPayload, 0, pingLen, state))
                    return false;
                if (len > (ulong)pingLen && !SkipBytes(wsIn, len - (ulong)pingLen, state.IoBuffer, state))
                    return false;

                if (masked)
                {
                    XorMaskCopy(pingPayload, 0, pingPayload, 0, pingPayload.Length, m0, m1, m2, m3);
                }

                if (wsOut != null)
                {
                    WriteMaskedWsFrame(wsOut, wsWriteLock, 0x0A, pingPayload, 0, pingPayload.Length, true);
                }
                Interlocked.Increment(ref state.PingsReplied);
                return true;
            }

            if (opcode == 0x0A) // Pong -> Keepalive confirmed!
            {
                if (len > 0 && !SkipBytes(wsIn, len, state.IoBuffer, state))
                    return false;
                Interlocked.Increment(ref state.PongsReceived);
                return true;
            }

            // Data frames (0x02 binary, 0x01 text) and Continuation frames (0x00)
            bool isDataOrCont = (opcode == 0x02 || opcode == 0x01 || opcode == 0x00);
            if (!isDataOrCont)
            {
                // Skip unknown/reserved opcodes cleanly without desynchronizing stream
                return len == 0 || SkipBytes(wsIn, len, state.IoBuffer, state);
            }

            if (opcode == 0x02 || opcode == 0x01)
            {
                state.FragmentedOpcode = opcode;
                state.InFragmentedMessage = !fin;
            }
            else if (opcode == 0x00)
            {
                Interlocked.Increment(ref state.ContinuationFramesRead);
                if (fin)
                {
                    state.InFragmentedMessage = false;
                }
            }

            ulong remaining = len;
            ulong maskPos = 0;
            byte[] ioBuf = state.IoBuffer;

            while (remaining > 0)
            {
                int chunk = (int)Math.Min((ulong)ioBuf.Length, remaining);
                int r = ReadStreamWithState(wsIn, state, ioBuf, 0, chunk);
                if (r <= 0) return false;

                if (masked)
                {
                    int rot = (int)(maskPos & 3UL);
                    byte rm0 = rot == 0 ? m0 : (rot == 1 ? m1 : (rot == 2 ? m2 : m3));
                    byte rm1 = rot == 0 ? m1 : (rot == 1 ? m2 : (rot == 2 ? m3 : m0));
                    byte rm2 = rot == 0 ? m2 : (rot == 1 ? m3 : (rot == 2 ? m0 : m1));
                    byte rm3 = rot == 0 ? m3 : (rot == 1 ? m0 : (rot == 2 ? m1 : m2));
                    XorMaskCopy(ioBuf, 0, ioBuf, 0, r, rm0, rm1, rm2, rm3);
                    maskPos += (ulong)r;
                }

                clientOut.Write(ioBuf, 0, r);
                remaining -= (ulong)r;
                Interlocked.Exchange(ref state.LastServerActivityTicks, DateTime.UtcNow.Ticks);
                Interlocked.Exchange(ref state.PendingPingSentTicks, 0);
                onBytes?.Invoke(r);
            }

            if (len > 0)
            {
                Interlocked.Exchange(ref state.LastServerActivityTicks, DateTime.UtcNow.Ticks);
                Interlocked.Exchange(ref state.PendingPingSentTicks, 0);
                if (!(clientOut is NetworkStream))
                {
                    clientOut.Flush();
                }
            }
            return true;
        }

        private static bool ReadExactInto(Stream s, byte[] buf, int offset, int count, WsReadState state = null)
        {
            int got = 0;
            while (got < count)
            {
                int r = ReadStreamWithState(s, state, buf, offset + got, count - got);
                if (r <= 0) return false;
                got += r;
            }
            return true;
        }

        private static bool SkipBytes(Stream s, ulong count, byte[] scratch, WsReadState state = null)
        {
            ulong rem = count;
            while (rem > 0)
            {
                int chunk = (int)Math.Min((ulong)scratch.Length, rem);
                int r = ReadStreamWithState(s, state, scratch, 0, chunk);
                if (r <= 0) return false;
                rem -= (ulong)r;
            }
            return true;
        }

        internal static List<string> ResolveHttpsEdgeCandidates(string detectedSni, string origDstIp)
        {
            var candidates = new List<string>(6);
            string sniLower = string.IsNullOrEmpty(detectedSni) ? "" : detectedSni.Trim().ToLowerInvariant();
            bool isTelegramCoreWeb =
                sniLower == "api.telegram.org" ||
                sniLower == "web.telegram.org" ||
                sniLower.EndsWith(".web.telegram.org", StringComparison.Ordinal) ||
                sniLower == "telegram.org" ||
                sniLower == "t.me" ||
                sniLower.EndsWith(".t.me", StringComparison.Ordinal);

            // For Telegram core web/API hosts (NOT cdn*.telesco.pe which must hit its resolved media POP),
            // prefer proven low-loss edge 149.154.167.220 first when healthy to avoid TSPU retry stalls on .110/.99.
            if (isTelegramCoreWeb && !IsEdgeOnCooldown("149.154.167.220"))
            {
                candidates.Add("149.154.167.220");
            }

            bool resolveBySni = string.IsNullOrEmpty(origDstIp) ||
                (!string.IsNullOrEmpty(detectedSni) &&
                 (IsOfficialTelegramName(detectedSni) ||
                  string.Equals(detectedSni, "t.me", StringComparison.OrdinalIgnoreCase) ||
                  detectedSni.EndsWith(".t.me", StringComparison.OrdinalIgnoreCase) ||
                  string.Equals(detectedSni, "tg.dev", StringComparison.OrdinalIgnoreCase)));
            if (resolveBySni && !string.IsNullOrEmpty(detectedSni))
            {
                try
                {
                    // Prefer 0ms zero-RTT RAM DNS cache first; only fall back to live DoH if we have no candidates yet
                    IPAddress[] resolved;
                    if (!DohResolver.TryGetCachedAddresses(detectedSni, out resolved) || resolved == null || resolved.Length == 0)
                    {
                        if (candidates.Count == 0)
                        {
                            resolved = DohResolver.Resolve(detectedSni, 800);
                        }
                    }
                    if (resolved != null)
                    {
                        for (int i = 0; i < resolved.Length; i++)
                        {
                            string ip = resolved[i].ToString();
                            if (IsValidPublicTelegramEdgeIpv4(ip) && !candidates.Contains(ip))
                                candidates.Add(ip);
                        }
                    }
                }
                catch { }
            }

            if (IsValidPublicTelegramEdgeIpv4(origDstIp) && !candidates.Contains(origDstIp))
            {
                candidates.Add(origDstIp);
            }

            if (candidates.Count == 0 || isTelegramCoreWeb)
            {
                if (!candidates.Contains("149.154.167.220"))
                    candidates.Add("149.154.167.220");
            }
            return candidates;
        }

        private static void ApplyAes256CtrStream(byte[] key, byte[] iv, int skipBytes, byte[] data, int offset, int count)
        {
            byte[] counter = new byte[16];
            Buffer.BlockCopy(iv, 0, counter, 0, 16);
            int fullBlocksToSkip = skipBytes / 16;
            int intraBlockSkip = skipBytes % 16;
            for (int b = 0; b < fullBlocksToSkip; b++) IncrementCounterBe(counter);

            using (var aes = Aes.Create())
            {
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = key;
                using (ICryptoTransform enc = aes.CreateEncryptor())
                {
                    byte[] ks = new byte[16];
                    int ksPos = 16;
                    if (intraBlockSkip > 0)
                    {
                        enc.TransformBlock(counter, 0, 16, ks, 0);
                        IncrementCounterBe(counter);
                        ksPos = intraBlockSkip;
                    }
                    for (int i = 0; i < count; i++)
                    {
                        if (ksPos >= 16)
                        {
                            enc.TransformBlock(counter, 0, 16, ks, 0);
                            IncrementCounterBe(counter);
                            ksPos = 0;
                        }
                        data[offset + i] ^= ks[ksPos++];
                    }
                }
            }
        }

        /// <summary>
        /// Builds a genuine 64-byte MTProto Obfuscated2 (abridged 0xEFEFEFEF) init header + encrypted
        /// unencrypted-MTProto req_pq_multi (0xbe7e8ef1) packet with random 16-byte nonce for real 1-RTT live probing.
        /// </summary>
        internal static byte[] BuildMtprotoObfuscated2ReqPqProbe(short dcId, out byte[] nonce16, out byte[] decKey, out byte[] decIv)
        {
            byte[] init = new byte[64];
            for (int guard = 0; guard < 16; guard++)
            {
                SharedRng.GetBytes(init);
                bool badPrefix = init[0] == 0xEF ||
                    (init[0] == 0x48 && init[1] == 0x45 && init[2] == 0x41 && init[3] == 0x44) ||
                    (init[0] == 0x50 && init[1] == 0x4F && init[2] == 0x53 && init[3] == 0x54) ||
                    (init[0] == 0x47 && init[1] == 0x45 && init[2] == 0x54 && init[3] == 0x20) ||
                    (init[0] == 0x4F && init[1] == 0x50 && init[2] == 0x54 && init[3] == 0x49) ||
                    (init[0] == 0xEE && init[1] == 0xEE && init[2] == 0xEE && init[3] == 0xEE) ||
                    (init[0] == 0xDD && init[1] == 0xDD && init[2] == 0xDD && init[3] == 0xDD) ||
                    (init[0] == 0x16 && init[1] == 0x03 && init[2] == 0x01 && init[3] == 0x02) ||
                    (init[4] == 0 && init[5] == 0 && init[6] == 0 && init[7] == 0);
                if (!badPrefix) break;
            }
            init[56] = 0xEF; init[57] = 0xEF; init[58] = 0xEF; init[59] = 0xEF;
            init[60] = (byte)(dcId & 0xFF);
            init[61] = (byte)((dcId >> 8) & 0xFF);
            init[62] = 0;
            init[63] = 0;

            byte[] encKey = new byte[32];
            byte[] encIv = new byte[16];
            Buffer.BlockCopy(init, 8, encKey, 0, 32);
            Buffer.BlockCopy(init, 40, encIv, 0, 16);

            byte[] rev = new byte[48];
            for (int i = 0; i < 48; i++) rev[i] = init[55 - i];
            decKey = new byte[32];
            decIv = new byte[16];
            Buffer.BlockCopy(rev, 0, decKey, 0, 32);
            Buffer.BlockCopy(rev, 32, decIv, 0, 16);

            ApplyAes256CtrStream(encKey, encIv, 56, init, 56, 8);

            // Unencrypted MTProto req_pq_multi: 1B abridged len (10 = 40/4) + auth_key_id(8=0) + msg_id(8) + msg_len(4=20) + ctor(0xbe7e8ef1) + nonce(16) = 41B
            nonce16 = new byte[16];
            SharedRng.GetBytes(nonce16);
            byte[] reqPq = new byte[41];
            reqPq[0] = 10;
            long unixSec = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
            long msgId = (unixSec << 32) & ~3L;
            BitConverter.GetBytes(msgId).CopyTo(reqPq, 9);
            BitConverter.GetBytes(20).CopyTo(reqPq, 17);
            BitConverter.GetBytes(unchecked((int)0xbe7e8ef1)).CopyTo(reqPq, 21);
            Buffer.BlockCopy(nonce16, 0, reqPq, 25, 16);

            ApplyAes256CtrStream(encKey, encIv, 64, reqPq, 0, reqPq.Length);

            byte[] combined = new byte[64 + reqPq.Length];
            Buffer.BlockCopy(init, 0, combined, 0, 64);
            Buffer.BlockCopy(reqPq, 0, combined, 64, reqPq.Length);
            return combined;
        }

        /// <summary>
        /// Decrypts a Telegram server MTProto Obfuscated2 abridged payload and cryptographically verifies
        /// the resPQ#05162463 constructor and exact 16-byte client nonce echo.
        /// </summary>
        internal static bool VerifyMtprotoResPqReply(byte[] encryptedPayload, int offset, int length,
            byte[] decKey, byte[] decIv, byte[] expectedNonce16)
        {
            if (encryptedPayload == null || decKey == null || decIv == null || expectedNonce16 == null || expectedNonce16.Length != 16)
                return false;
            if (offset < 0 || length < 41 || offset + length > encryptedPayload.Length)
                return false;

            byte[] plain = new byte[length];
            Buffer.BlockCopy(encryptedPayload, offset, plain, 0, length);
            ApplyAes256CtrStream(decKey, decIv, 0, plain, 0, length);

            int hdrOffset = plain[0] == 0x7F ? 4 : 1;
            if (hdrOffset + 40 > length) return false;
            uint ctor = BitConverter.ToUInt32(plain, hdrOffset + 20);
            if (ctor != 0x05162463u) return false;

            for (int i = 0; i < 16; i++)
            {
                if (plain[hdrOffset + 24 + i] != expectedNonce16[i])
                    return false;
            }
            return true;
        }

        /// <summary>
        /// Measures genuine 1-RTT Telegram messaging latency over the live PrewarmedWsPool TLS 1.3 WSS path
        /// using a real MTProto Obfuscated2 req_pq_multi -> resPQ#05162463 cryptographic exchange.
        /// Eliminates 5-RTT cold-connect and api.telegram.org double-NAT inflation without ever fabricating numbers.
        /// </summary>
        public static ServiceProbeResult ProbeLiveMtprotoOverHotWss(int dcId = 2, int timeoutMs = 2600)
        {
            int dc = (dcId >= 1 && dcId <= 5) ? dcId : 2;
            string wsHost = PrimaryWssHostForDc(dc, false);
            var totalSw = System.Diagnostics.Stopwatch.StartNew();
            string lastErr = "WSS недоступен";

            for (int attempt = 0; attempt < 2; attempt++)
            {
                SslStream wss = null;
                Socket sock = null;
                string usedSni = null;
                ushort trackedPort = 0;
                bool fromPool = false;

                try
                {
                    if (attempt == 0)
                    {
                        wss = OpenSpoofedWssSession(dc, false, BypassProfile.SmartMultiSplit,
                            out sock, out usedSni, out trackedPort, out fromPool, Math.Min(timeoutMs, 2200));
                    }
                    else
                    {
                        wss = OpenFreshWssSession(dc, false, BypassProfile.SmartMultiSplit,
                            CancellationToken.None, null, null, out sock, out usedSni, out trackedPort,
                            Math.Min(timeoutMs, 2200), false);
                    }
                    if (wss == null)
                    {
                        lastErr = "Нет WSS-соединения";
                        continue;
                    }

                    int ioBudget = Math.Max(900, Math.Min(timeoutMs, 2200));
                    SetStreamReadTimeout(wss, sock, ioBudget);
                    if (sock != null) { try { sock.SendTimeout = ioBudget; } catch { } }

                    byte[] nonce16, decKey, decIv;
                    byte[] probeWire = BuildMtprotoObfuscated2ReqPqProbe((short)dc, out nonce16, out decKey, out decIv);

                    var rttSw = System.Diagnostics.Stopwatch.StartNew();
                    WriteMaskedWsFrame(wss, null, 0x02, probeWire, 0, 64, true);
                    WriteMaskedWsFrame(wss, null, 0x02, probeWire, 64, probeWire.Length - 64, true);

                    byte[] hdr = new byte[16];
                    byte[] scratch = new byte[256];
                    var wsState = new WsReadState();
                    AttachPendingLeftover(wss, wsState);
                    bool verified = false;

                    for (int frameGuard = 0; frameGuard < 4; frameGuard++)
                    {
                        if (!ReadExactInto(wss, hdr, 0, 2, wsState)) break;
                        int opcode = hdr[0] & 0x0F;
                        bool masked = (hdr[1] & 0x80) != 0;
                        ulong plen = (ulong)(hdr[1] & 0x7F);
                        if (plen == 126)
                        {
                            if (!ReadExactInto(wss, hdr, 2, 2, wsState)) break;
                            plen = (ulong)(((hdr[2] & 0xFF) << 8) | (hdr[3] & 0xFF));
                        }
                        else if (plen == 127)
                        {
                            if (!ReadExactInto(wss, hdr, 2, 8, wsState)) break;
                            if ((hdr[2] & 0x80) != 0) break;
                            plen = 0;
                            for (int i = 0; i < 8; i++) plen = (plen << 8) | hdr[2 + i];
                        }
                        byte m0 = 0, m1 = 0, m2 = 0, m3 = 0;
                        if (masked)
                        {
                            if (!ReadExactInto(wss, hdr, 10, 4, wsState)) break;
                            m0 = hdr[10]; m1 = hdr[11]; m2 = hdr[12]; m3 = hdr[13];
                        }

                        if (opcode == 0x02 && plen >= 41 && plen <= 4096)
                        {
                            int lenInt = (int)plen;
                            byte[] payload = new byte[lenInt];
                            if (!ReadExactInto(wss, payload, 0, lenInt, wsState)) break;
                            if (masked) XorMaskCopy(payload, 0, payload, 0, lenInt, m0, m1, m2, m3);
                            rttSw.Stop();
                            verified = VerifyMtprotoResPqReply(payload, 0, lenInt, decKey, decIv, nonce16);
                            break;
                        }
                        if (opcode == 0x09 && plen <= 125)
                        {
                            int take = (int)plen;
                            byte[] pingData = take > 0 ? new byte[take] : Array.Empty<byte>();
                            if (take > 0 && !ReadExactInto(wss, pingData, 0, take, wsState)) break;
                            if (masked && take > 0) XorMaskCopy(pingData, 0, pingData, 0, take, m0, m1, m2, m3);
                            WriteMaskedWsFrame(wss, null, 0x0A, pingData, 0, pingData.Length, true);
                            continue;
                        }
                        if (plen > 0 && !SkipBytes(wss, plen, scratch, wsState)) break;
                        if (opcode == 0x08) break;
                    }

                    if (verified)
                    {
                        totalSw.Stop();
                        int rttMs = Math.Max(1, (int)rttSw.ElapsedMilliseconds);
                        int coldMs = Math.Max(rttMs, (int)totalSw.ElapsedMilliseconds);
                        Volatile.Write(ref _lastMeasuredWssRttMs, rttMs);
                        MarkTelegramProxyActivity();
                        return new ServiceProbeResult
                        {
                            ServiceName = "Telegram",
                            Host = wsHost,
                            Success = true,
                            LatencyMs = rttMs,
                            TcpRttMs = rttMs,
                            ColdTotalMs = coldMs,
                            Detail = string.Format("{0} мс (MTProto 1-RTT · {1}) · TLS 1.3 WSS OK",
                                rttMs, fromPool ? "горячий пул 0 мс" : ("холодный " + coldMs + " мс"))
                        };
                    }
                    lastErr = fromPool ? "Устаревший сокет пула (повтор)" : "Нет resPQ от DC" + dc;
                }
                catch (Exception ex)
                {
                    lastErr = ex.InnerException != null ? ex.InnerException.Message : ex.Message;
                }
                finally
                {
                    try { wss?.Dispose(); } catch { }
                    try { sock?.Close(); } catch { }
                    if (trackedPort != 0) ReleaseTrackedLocalPort(trackedPort);
                }

                // Only retry on attempt 0 if the pooled socket was stale
                if (!fromPool) break;
            }

            return new ServiceProbeResult
            {
                ServiceName = "Telegram",
                Host = wsHost,
                Success = false,
                LatencyMs = -1,
                TcpRttMs = -1,
                ColdTotalMs = -1,
                Detail = "Ошибка WSS (" + lastErr + ")"
            };
        }

        private static bool LooksLikePlainHttpPrefix(byte[] buf, int len)
        {
            if (buf == null || len < 4) return false;
            return (buf[0] == 'G' && buf[1] == 'E' && buf[2] == 'T' && buf[3] == ' ') ||
                   (buf[0] == 'P' && buf[1] == 'O' && buf[2] == 'S' && buf[3] == 'T') ||
                   (buf[0] == 'H' && buf[1] == 'E' && buf[2] == 'A' && buf[3] == 'D') ||
                   (buf[0] == 'O' && buf[1] == 'P' && buf[2] == 'T' && buf[3] == 'I');
        }

        private static void SetStreamReadTimeout(Stream s, Socket sock, int timeoutMs)
        {
            try
            {
                if (sock != null)
                {
                    sock.ReceiveTimeout = timeoutMs <= 0 ? 0 : timeoutMs;
                }
                else if (s != null && s.CanTimeout)
                {
                    s.ReadTimeout = timeoutMs <= 0 ? Timeout.Infinite : timeoutMs;
                }
            }
            catch { }
        }

        internal static bool IsOfficialTelegramHttpsSni(string sni)
        {
            if (string.IsNullOrWhiteSpace(sni)) return false;
            string s = sni.Trim().ToLowerInvariant();
            return s == "telegram.org" || s.EndsWith(".telegram.org", StringComparison.Ordinal) ||
                   s == "t.me" || s.EndsWith(".t.me", StringComparison.Ordinal) ||
                   s == "telesco.pe" || s.EndsWith(".telesco.pe", StringComparison.Ordinal) ||
                   s == "tg.dev" || s.EndsWith(".tg.dev", StringComparison.Ordinal) ||
                   s == "telegra.ph" || s.EndsWith(".telegra.ph", StringComparison.Ordinal) ||
                   s == "tdesktop.com" || s.EndsWith(".tdesktop.com", StringComparison.Ordinal) ||
                   s == "fragment.com" || s.EndsWith(".fragment.com", StringComparison.Ordinal) ||
                   s == "ton.org" || s.EndsWith(".ton.org", StringComparison.Ordinal);
        }

        internal static bool LooksLikeTelegramFakeTls(byte[] buf, int len, string detectedSni, string origDstIp)
        {
            if (buf == null || len < 43 || !TlsDpiSplitter.LooksLikeClientHello(buf, len)) return false;
            // Official Telegram web/API/CDN always sends a Telegram SNI; a ClientHello aimed at a Telegram DC IP
            // with an empty or non-Telegram decoy SNI is FakeTLS whose ClientRandom carries an HMAC over the raw record.
            if (IsOfficialTelegramHttpsSni(detectedSni)) return false;
            return DetectTelegramDc(origDstIp) > 0;
        }

        /// <summary>
        /// Shared transparent Telegram DC stream handler used by both WinDivert NAT (NetworkStream)
        /// and Wintun Split-Tunnel (TunTcpStream): routes MTProto Obfuscated2 over Spoofed-SNI WSS
        /// (with surgical WARP MASQUE failover strictly for dead DC1/DC3/DC5), preserves FakeTLS
        /// ClientHello records intact (never splitting HMAC), and routes Telegram HTTPS/TLS cleanly.
        /// </summary>
        internal static void HandleTransparentStream(Stream clientStream, string origDstIp, int origDstPort,
            int initialReadTimeoutMs = 6000, Socket clientSocket = null)
        {
            bool sendRstOnAbort = false;
            bool closedByBridge = false;
            byte[] firstBuf = RentWsBuffer();
            try
            {
                int fallbackDc = DetectTelegramDc(origDstIp);
                if (fallbackDc <= 0) fallbackDc = 2;

                SetStreamReadTimeout(clientStream, clientSocket, initialReadTimeoutMs);
                int firstLen = 0;
                try
                {
                    firstLen = clientStream.Read(firstBuf, 0, firstBuf.Length);
                    if (firstLen > 0 && firstLen < 64 &&
                        !(firstLen >= 2 && firstBuf[0] == 0x16 && firstBuf[1] == 0x03) &&
                        !LooksLikePlainHttpPrefix(firstBuf, firstLen))
                    {
                        SetStreamReadTimeout(clientStream, clientSocket, 2000);
                        while (firstLen < 64)
                        {
                            int more = clientStream.Read(firstBuf, firstLen, firstBuf.Length - firstLen);
                            if (more <= 0) break;
                            firstLen += more;
                        }
                    }
                }
                catch { }
                SetStreamReadTimeout(clientStream, clientSocket, 0);
                if (firstLen <= 0) return;

                // Case 1: Raw MTProto Obfuscated2 from Telegram Desktop / AyuGram / 64Gram
                if (firstLen >= 64 && !TlsDpiSplitter.LooksLikeClientHello(firstBuf, firstLen))
                {
                    byte origByte60 = firstBuf[60];
                    byte origByte61 = firstBuf[61];
                    int effectiveDc;
                    bool isMedia;
                    short rawDc;
                    if (TryExtractAndPatchObfuscated2DcId(firstBuf, firstLen, fallbackDc,
                        out effectiveDc, out isMedia, out rawDc))
                    {
                        Socket wssSock;
                        string usedSni;
                        ushort trackedPort;
                        bool fromPool;
                        SslStream wss = OpenSpoofedWssSessionInternal(
                            effectiveDc, isMedia, BypassProfile.SmartMultiSplit,
                            out wssSock, out usedSni, out trackedPort, out fromPool, 2200, false);
                        if (wss != null)
                        {
                            MarkTelegramProxyActivity();
                            closedByBridge = true;
                            BridgeClientToWssWithFailover(clientSocket, clientStream, wss, wssSock, trackedPort,
                                effectiveDc, isMedia, BypassProfile.SmartMultiSplit, fromPool, firstBuf, firstLen, null);
                            return;
                        }

                        // Surgical WARP MASQUE failover STRICTLY for TSPU-dead DC1/DC3/DC5 (NEVER DC2/DC4!)
                        if (IsDeadDc135Candidate(effectiveDc) && SurgicalMasqueDeadDcOpener != null)
                        {
                            byte patched60 = firstBuf[60];
                            byte patched61 = firstBuf[61];
                            if (rawDc == 0)
                            {
                                firstBuf[60] = origByte60;
                                firstBuf[61] = origByte61;
                            }
                            Stream masqueStream = TryOpenDeadDcViaSurgicalMasque(origDstIp, origDstPort, effectiveDc, 2600, CancellationToken.None);
                            if (masqueStream != null)
                            {
                                try
                                {
                                    masqueStream.Write(firstBuf, 0, firstLen);
                                    masqueStream.Flush();
                                    MarkTelegramProxyActivity();
                                    closedByBridge = true;
                                    PumpStreamToStreamBidirectional(clientStream, masqueStream, clientSocket, isMedia);
                                    return;
                                }
                                catch
                                {
                                    try { masqueStream.Dispose(); } catch { }
                                }
                            }

                            // Secondary MASQUE WSS fallback for DC1/3/5 if raw MTProto TCP via MASQUE did not connect
                            firstBuf[60] = patched60;
                            firstBuf[61] = patched61;
                            string masqueSni;
                            SslStream masqueWss = TryOpenDeadDcWssOverSurgicalMasque(effectiveDc, isMedia, 2600, CancellationToken.None, out masqueSni);
                            if (masqueWss != null)
                            {
                                MarkTelegramProxyActivity();
                                closedByBridge = true;
                                BridgeClientToWssWithFailover(clientSocket, clientStream, masqueWss, null, 0,
                                    effectiveDc, isMedia, BypassProfile.SmartMultiSplit, false, firstBuf, firstLen, null);
                                return;
                            }
                        }

                        // If WSS edges for this DC are TSPU SYN-blocked (e.g. DC1/3/5 without MASQUE), fall back immediately to
                        // tracked direct MTProto TCP (only if original Obfuscated2 [60..61] wasn't rewritten/zeroed).
                        if (rawDc != 0)
                        {
                            Socket directSock;
                            ushort directPort;
                            if (TryDialDirectMtprotoFallback(origDstIp, origDstPort, effectiveDc, 650, out directSock, out directPort))
                            {
                                try
                                {
                                    using (directSock)
                                    {
                                        ConfigureWssSocket(directSock);
                                        TlsDpiSplitter.SendAllSocket(directSock, firstBuf, 0, firstLen);
                                        closedByBridge = true;
                                        PumpStreamToSocketBidirectional(clientStream, directSock, null, clientSocket);
                                        return;
                                    }
                                }
                                catch { }
                                finally
                                {
                                    if (directPort != 0) ReleaseTrackedLocalPort(directPort);
                                }
                            }
                        }

                        sendRstOnAbort = true;
                        return;
                    }
                }

                // Case 2: HTTPS/TLS (web.telegram.org, t.me, api.telegram.org, cdn*.telesco.pe) AND Intact FakeTLS
                if (TlsDpiSplitter.LooksLikeClientHello(firstBuf, firstLen))
                {
                    int expectedHello = TlsDpiSplitter.ExpectedClientHelloLength(firstBuf, firstLen);
                    if (expectedHello > firstLen && expectedHello <= 16389)
                    {
                        SetStreamReadTimeout(clientStream, clientSocket, 250);
                        try
                        {
                            while (firstLen < expectedHello)
                            {
                                int more = clientStream.Read(firstBuf, firstLen, firstBuf.Length - firstLen);
                                if (more <= 0) break;
                                firstLen += more;
                            }
                        }
                        catch { }
                        SetStreamReadTimeout(clientStream, clientSocket, 0);
                    }

                    MarkTelegramProxyActivity();
                    string detectedSni = TlsDpiSplitter.ExtractSniHostname(firstBuf, firstLen);

                    // Case 2a: Telegram FakeTLS ClientHello — NEVER split TLS records (breaks ClientRandom HMAC!).
                    // Pass intact directly first, and for TSPU-dead DC1/3/5 seamlessly route intact via SurgicalMasqueDeadDcOpener.
                    if (LooksLikeTelegramFakeTls(firstBuf, firstLen, detectedSni, origDstIp))
                    {
                        int fakePort = (origDstPort == 80 || origDstPort == 443 || origDstPort == 5222) ? origDstPort : 443;
                        if (!IsDcDirectDead(fallbackDc) && IsValidPublicTelegramEdgeIpv4(origDstIp))
                        {
                            ushort directPort = 0;
                            Socket directSock = DialTrackedEdgeWithRetry(origDstIp, fakePort, 650, 1, out directPort);
                            if (directSock != null)
                            {
                                try
                                {
                                    ConfigureWssSocket(directSock);
                                    directSock.ReceiveTimeout = 1200;
                                    directSock.SendTimeout = 1500;
                                    TlsDpiSplitter.SendAllSocket(directSock, firstBuf, 0, firstLen);

                                    byte[] fakePeek = new byte[512];
                                    int fakeRespLen = directSock.Receive(fakePeek, 0, fakePeek.Length, SocketFlags.None);
                                    if (fakeRespLen > 0)
                                    {
                                        directSock.ReceiveTimeout = 0;
                                        directSock.SendTimeout = 0;
                                        clientStream.Write(fakePeek, 0, fakeRespLen);
                                        clientStream.Flush();
                                        closedByBridge = true;
                                        PumpStreamToSocketBidirectional(clientStream, directSock,
                                            () =>
                                            {
                                                if (clientSocket != null) AbortSocketQuietly(clientSocket, true);
                                                else
                                                {
                                                    IAbortableStream abStream = clientStream as IAbortableStream;
                                                    if (abStream != null) abStream.Abort();
                                                }
                                            },
                                            clientSocket);
                                        return;
                                    }
                                }
                                catch { }
                                finally
                                {
                                    try { directSock.Close(); } catch { }
                                    if (directPort != 0) ReleaseTrackedLocalPort(directPort);
                                }
                            }
                        }

                        if (IsDeadDc135Candidate(fallbackDc) && SurgicalMasqueDeadDcOpener != null)
                        {
                            Stream masqueStream = TryOpenDeadDcViaSurgicalMasque(origDstIp, fakePort, fallbackDc, 2600, CancellationToken.None);
                            if (masqueStream != null)
                            {
                                try
                                {
                                    masqueStream.Write(firstBuf, 0, firstLen);
                                    masqueStream.Flush();
                                    closedByBridge = true;
                                    PumpStreamToStreamBidirectional(clientStream, masqueStream, clientSocket, false);
                                    return;
                                }
                                catch
                                {
                                    try { masqueStream.Dispose(); } catch { }
                                }
                            }
                        }

                        sendRstOnAbort = true;
                        return;
                    }

                    UserspaceDesyncStrategy[] strats = new UserspaceDesyncStrategy[]
                    {
                        UserspaceDesyncStrategy.Compact4Record,
                        UserspaceDesyncStrategy.Hdr2Sni2Bulk,
                        UserspaceDesyncStrategy.SldRecord3Tcp1BFlush
                    };

                    List<string> edgeCandidates = ResolveHttpsEdgeCandidates(detectedSni, origDstIp);
                    var failedEdgesInLoop = new HashSet<string>(StringComparer.Ordinal);
                    byte[] peekResp = new byte[512];
                    for (int attempt = 0; attempt < strats.Length && edgeCandidates.Count > 0; attempt++)
                    {
                        string edgeIp = null;
                        for (int c = 0; c < edgeCandidates.Count; c++)
                        {
                            string candIp = edgeCandidates[(attempt + c) % edgeCandidates.Count];
                            if (!failedEdgesInLoop.Contains(candIp) && !IsEdgeOnCooldown(candIp))
                            {
                                edgeIp = candIp;
                                break;
                            }
                        }
                        if (edgeIp == null) edgeIp = edgeCandidates[attempt % edgeCandidates.Count];

                        ushort edgePort = 0;
                        Socket edgeSock = DialTrackedEdgeWithRetry(edgeIp, 443, 1200, SynStaggerDeltasMs.Length, out edgePort);
                        if (edgeSock == null)
                        {
                            failedEdgesInLoop.Add(edgeIp);
                            MarkEdgeCooldown(edgeIp, 60);
                            continue;
                        }

                        try
                        {
                            ConfigureWssSocket(edgeSock);
                            edgeSock.ReceiveTimeout = 1600;
                            edgeSock.SendTimeout = 2500;
                            TlsDpiSplitter.SendFirstPacketUserspaceV4(edgeSock, firstBuf, firstLen, strats[attempt], detectedSni);

                            int respLen = edgeSock.Receive(peekResp, 0, peekResp.Length, SocketFlags.None);
                            if (respLen > 0 && !TlsDpiSplitter.LooksLikeFatalTlsAlert(peekResp, respLen))
                            {
                                ClearEdgeCooldown(edgeIp);
                                edgeSock.ReceiveTimeout = 0;
                                edgeSock.SendTimeout = 0;
                                clientStream.Write(peekResp, 0, respLen);
                                clientStream.Flush();
                                closedByBridge = true;
                                PumpStreamToSocketBidirectional(clientStream, edgeSock,
                                    () => { if (clientSocket != null) AbortSocketQuietly(clientSocket, true); else (clientStream as IAbortableStream)?.Abort(); },
                                    clientSocket);
                                return;
                            }
                            if (edgeCandidates.Count > 1)
                            {
                                failedEdgesInLoop.Add(edgeIp);
                            }
                        }
                        catch
                        {
                            if (edgeCandidates.Count > 1)
                            {
                                failedEdgesInLoop.Add(edgeIp);
                            }
                        }
                        finally
                        {
                            try { edgeSock.Close(); } catch { }
                            if (edgePort != 0) ReleaseTrackedLocalPort(edgePort);
                        }
                    }

                    sendRstOnAbort = true;
                    return;
                }

                // Case 3: Plain HTTP MTProto transport (e.g. POST /api) — pass intact instead of hard-RSTing
                if (LooksLikePlainHttpPrefix(firstBuf, firstLen))
                {
                    int httpPort = (origDstPort == 80 || origDstPort == 443 || origDstPort == 5222) ? origDstPort : 80;
                    if (IsDeadDc135Candidate(fallbackDc) && SurgicalMasqueDeadDcOpener != null)
                    {
                        Stream masqueStream = TryOpenDeadDcViaSurgicalMasque(origDstIp, httpPort, fallbackDc, 2600, CancellationToken.None);
                        if (masqueStream != null)
                        {
                            try
                            {
                                masqueStream.Write(firstBuf, 0, firstLen);
                                masqueStream.Flush();
                                MarkTelegramProxyActivity();
                                closedByBridge = true;
                                PumpStreamToStreamBidirectional(clientStream, masqueStream, clientSocket, false);
                                return;
                            }
                            catch
                            {
                                try { masqueStream.Dispose(); } catch { }
                            }
                        }
                    }
                    if (!IsDcDirectDead(fallbackDc) && IsValidPublicTelegramEdgeIpv4(origDstIp))
                    {
                        ushort directPort = 0;
                        Socket directSock = DialTrackedEdgeWithRetry(origDstIp, httpPort, 650, 1, out directPort);
                        if (directSock != null)
                        {
                            try
                            {
                                using (directSock)
                                {
                                    ConfigureWssSocket(directSock);
                                    TlsDpiSplitter.SendAllSocket(directSock, firstBuf, 0, firstLen);
                                    MarkTelegramProxyActivity();
                                    closedByBridge = true;
                                    PumpStreamToSocketBidirectional(clientStream, directSock, null, clientSocket);
                                    return;
                                }
                            }
                            catch { }
                            finally
                            {
                                if (directPort != 0) ReleaseTrackedLocalPort(directPort);
                            }
                        }
                    }
                }

                sendRstOnAbort = true;
            }
            catch { }
            finally
            {
                ReturnWsBuffer(firstBuf);
                if (!closedByBridge)
                {
                    try
                    {
                        if (clientSocket != null)
                        {
                            if (sendRstOnAbort)
                            {
                                try { clientSocket.LingerState = new LingerOption(true, 0); } catch { }
                            }
                            clientSocket.Close();
                        }
                        else if (sendRstOnAbort && clientStream is IAbortableStream ab)
                        {
                            ab.Abort();
                        }
                        else
                        {
                            clientStream?.Dispose();
                        }
                    }
                    catch { }
                }
            }
        }

        private static bool IsDcDirectDead(int dcId)
        {
            long until;
            if (_dcDirectDeadUntil.TryGetValue(dcId, out until))
            {
                if (until > DateTime.UtcNow.Ticks) return true;
                long ignored;
                _dcDirectDeadUntil.TryRemove(dcId, out ignored);
            }
            return false;
        }

        internal static bool IsDcDirectDeadForTest(int dcId) => IsDcDirectDead(dcId);

        private static bool TryDialDirectMtprotoFallback(string origDstIp, int origDstPort, int dcId, int timeoutMs,
            out Socket sock, out ushort trackedPort)
        {
            sock = null;
            trackedPort = 0;
            if (IsDcDirectDead(dcId)) return false;

            int port = (origDstPort == 80 || origDstPort == 443 || origDstPort == 5222) ? origDstPort : 443;
            var candidates = new List<string>(3);
            if (!string.IsNullOrEmpty(origDstIp) && DetectTelegramDc(origDstIp) == dcId)
            {
                candidates.Add(origDstIp);
            }
            foreach (string ip in VerifiedDirectMtprotoIpsForDc(dcId))
            {
                if (!candidates.Contains(ip) && candidates.Count < 3) candidates.Add(ip);
            }
            if (candidates.Count == 0) return false;

            // Race direct fallback candidates in PARALLEL with a tight 320ms cap so TSPU-blackholed DC1/3/5
            // fail-fast in <= 350ms (0ms once cached for 120s) instead of stalling Telegram Desktop for 2.2s!
            int raceBudgetMs = Math.Min(Math.Max(180, timeoutMs), 320);
            Socket winner = null;
            ushort winPort = 0;
            object lockObj = new object();
            int remaining = candidates.Count;
            var winEvt = new ManualResetEventSlim(false);
            var raceCts = new CancellationTokenSource();
            int refs = 1;
            Action releaseHandles = () =>
            {
                if (Interlocked.Decrement(ref refs) == 0)
                {
                    try { winEvt.Dispose(); } catch { }
                    try { raceCts.Dispose(); } catch { }
                }
            };

            CancellationToken ct = raceCts.Token;
            for (int i = 0; i < candidates.Count; i++)
            {
                string ip = candidates[i];
                Interlocked.Increment(ref refs);
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    Socket s = null;
                    ushort p = 0;
                    bool kept = false;
                    try
                    {
                        if (!ct.IsCancellationRequested)
                        {
                            s = DialTrackedEdgeWithRetry(ip, port, raceBudgetMs, 1, ct, out p);
                            if (s != null)
                            {
                                lock (lockObj)
                                {
                                    if (winner == null)
                                    {
                                        winner = s;
                                        winPort = p;
                                        kept = true;
                                        try { winEvt.Set(); } catch { }
                                        try { raceCts.Cancel(); } catch { }
                                    }
                                }
                            }
                        }
                    }
                    catch { }
                    finally
                    {
                        if (!kept)
                        {
                            try { s?.Close(); } catch { }
                            if (p != 0) ReleaseTrackedLocalPort(p);
                        }
                        if (Interlocked.Decrement(ref remaining) <= 0)
                        {
                            try { winEvt.Set(); } catch { }
                        }
                        releaseHandles();
                    }
                });
            }

            try { winEvt.Wait(raceBudgetMs + 40); } catch { }
            try { raceCts.Cancel(); } catch { }
            releaseHandles();

            if (winner != null)
            {
                long ignored;
                _dcDirectDeadUntil.TryRemove(dcId, out ignored);
                sock = winner;
                trackedPort = winPort;
                return true;
            }

            if (dcId == 1 || dcId == 3 || dcId == 5)
            {
                _dcDirectDeadUntil[dcId] = DateTime.UtcNow.AddSeconds(120).Ticks;
            }
            return false;
        }

        internal static void PumpStreamToSocketBidirectional(Stream clientStream, Socket remoteSock, Action abortClient = null, Socket clientSocket = null)
        {
            var done = new ManualResetEventSlim(false);
            int refs = 2;

            ThreadPool.QueueUserWorkItem(_ =>
            {
                byte[] buf = RentWsBuffer();
                try
                {
                    int n;
                    while ((n = clientStream.Read(buf, 0, buf.Length)) > 0)
                    {
                        TlsDpiSplitter.SendAllSocket(remoteSock, buf, 0, n);
                    }
                }
                catch { }
                finally
                {
                    ReturnWsBuffer(buf);
                    try { remoteSock.Shutdown(SocketShutdown.Send); } catch { }
                    try { done.Set(); } catch { }
                    if (Interlocked.Decrement(ref refs) == 0)
                    {
                        try { done.Dispose(); } catch { }
                    }
                }
            });

            byte[] buf2 = RentWsBuffer();
            try
            {
                int n;
                while ((n = remoteSock.Receive(buf2, 0, buf2.Length, SocketFlags.None)) > 0)
                {
                    clientStream.Write(buf2, 0, n);
                }
            }
            catch { }
            finally
            {
                ReturnWsBuffer(buf2);
                if (clientSocket != null)
                {
                    try { clientSocket.Shutdown(SocketShutdown.Send); } catch { }
                }
                else
                {
                    try { clientStream.Dispose(); } catch { }
                }
                try { done.Wait(1500); } catch { }
                if (Interlocked.Decrement(ref refs) == 0)
                {
                    try { done.Dispose(); } catch { }
                }
            }
        }

        internal static void PumpStreamToStreamBidirectional(Stream clientStream, Stream remoteStream, Socket clientSocket = null, bool isMedia = false)
        {
            var done = new ManualResetEventSlim(false);
            int refs = 2;
            int teardownStarted = 0;
            long nowInit = DateTime.UtcNow.Ticks;
            long lastActivityTicks = nowInit;
            long lastSrvTicks = nowInit;
            long firstUnansweredCliTicks = nowInit;
            int silentLimitMs = ActiveMediaBridgeSilentWriteDeadPeerMs;
            long silentLimitTicks = TimeSpan.FromMilliseconds(silentLimitMs).Ticks;
            long idleCapTicks = TimeSpan.FromMinutes(30).Ticks;
            long bridgeId = Interlocked.Increment(ref _nextBridgeId);

            Action<bool> teardown = delegate(bool forceRst)
            {
                if (Interlocked.Exchange(ref teardownStarted, 1) != 0) return;
                try { remoteStream.Close(); } catch { }
                if (clientSocket != null)
                {
                    AbortSocketQuietly(clientSocket, forceRst);
                }
                else
                {
                    if (forceRst)
                    {
                        IAbortableStream ab = clientStream as IAbortableStream;
                        if (ab != null)
                        {
                            try { ab.Abort(); } catch { }
                        }
                        else
                        {
                            try { clientStream.Close(); } catch { }
                        }
                    }
                    else
                    {
                        try { clientStream.Close(); } catch { }
                    }
                }
            };
            _activeBridgeTeardowns[bridgeId] = delegate { teardown(true); };

            Timer watchdog = new Timer(delegate
            {
                try
                {
                    if (Volatile.Read(ref teardownStarted) != 0) return;
                    long now = DateTime.UtcNow.Ticks;
                    long unans = Interlocked.Read(ref firstUnansweredCliTicks);
                    long srv = Interlocked.Read(ref lastSrvTicks);
                    if (unans != 0 && srv > unans)
                    {
                        Interlocked.CompareExchange(ref firstUnansweredCliTicks, 0L, unans);
                        unans = 0L;
                    }
                    if (unans != 0 && (now - unans) >= silentLimitTicks)
                    {
                        Interlocked.Increment(ref _activeBridgeDeadPeerCloses);
                        teardown(true);
                        return;
                    }
                    if ((now - Interlocked.Read(ref lastActivityTicks)) >= idleCapTicks)
                    {
                        teardown(false);
                    }
                }
                catch { }
            }, null, 1000, 1000);

            ThreadPool.QueueUserWorkItem(delegate
            {
                byte[] buf = RentWsBuffer();
                try
                {
                    int n;
                    while ((n = clientStream.Read(buf, 0, buf.Length)) > 0)
                    {
                        long t = DateTime.UtcNow.Ticks;
                        Interlocked.Exchange(ref lastActivityTicks, t);
                        Interlocked.CompareExchange(ref firstUnansweredCliTicks, t, 0L);
                        long lastGlobal = Interlocked.Read(ref _lastTelegramProxyActivityTicks);
                        if (t - lastGlobal >= TimeSpan.FromSeconds(30).Ticks)
                        {
                            Interlocked.Exchange(ref _lastTelegramProxyActivityTicks, t);
                        }
                        remoteStream.Write(buf, 0, n);
                        remoteStream.Flush();
                    }
                }
                catch { }
                finally
                {
                    ReturnWsBuffer(buf);
                    try { remoteStream.Close(); } catch { }
                    try { done.Set(); } catch { }
                    if (Interlocked.Decrement(ref refs) == 0)
                    {
                        try { done.Dispose(); } catch { }
                    }
                }
            });

            byte[] buf2 = RentWsBuffer();
            try
            {
                int n;
                while ((n = remoteStream.Read(buf2, 0, buf2.Length)) > 0)
                {
                    long t = DateTime.UtcNow.Ticks;
                    Interlocked.Exchange(ref lastActivityTicks, t);
                    Interlocked.Exchange(ref lastSrvTicks, t);
                    Interlocked.Exchange(ref firstUnansweredCliTicks, 0L);
                    clientStream.Write(buf2, 0, n);
                    clientStream.Flush();
                }
            }
            catch { }
            finally
            {
                ReturnWsBuffer(buf2);
                Interlocked.Exchange(ref teardownStarted, 1);
                Action ignoredCb;
                _activeBridgeTeardowns.TryRemove(bridgeId, out ignoredCb);
                try { watchdog.Dispose(); } catch { }
                try { remoteStream.Dispose(); } catch { }
                if (clientSocket != null)
                {
                    AbortSocketQuietly(clientSocket, false);
                }
                else
                {
                    try { clientStream.Dispose(); } catch { }
                }
                try { done.Wait(1500); } catch { }
                if (Interlocked.Decrement(ref refs) == 0)
                {
                    try { done.Dispose(); } catch { }
                }
            }
        }
    }

    /// <summary>
    /// Transparent local TCP bridge (0.0.0.0:10810) paired with WinDivertEngine's IPv4 Telegram NAT:
    /// - Telegram Desktop / AyuGram / 64Gram raw MTProto Obfuscated2 chat AND parallel media connections
    ///   are transparently bridged to kws1..5 / kws1-1..5-1.web.telegram.org with ZERO proxy configuration!
    /// - Transparently recovers HTTPS/TLS browser & web-preview connections to blocked Telegram IPs
    ///   by relaying them over TCP-reachable 149.154.167.220:443 with WinDivert TLS MultiDisorder.
    /// </summary>
    public sealed class TelegramTransparentBridge : IDisposable
    {
        public const int DefaultTransparentPort = 10810;
        internal const ThreadPriority AcceptThreadPriority = ThreadPriority.Highest;

        private TcpListener _listener;
        private Thread _acceptThread;
        private volatile bool _running;

        public int Port { get; private set; } = DefaultTransparentPort;
        public bool IsRunning => _running;

        public event Action<string> OnLogEvent;

        private static readonly int[] TransparentPortFallbacks = new int[] { 10811, 10812, 10820, 18090, 20810, 0 };

        public bool Start(int port = DefaultTransparentPort)
        {
            if (_running) return true;

            int[] candidates = (port == DefaultTransparentPort)
                ? new int[] { port, 10811, 10812, 10820, 18090, 20810, 0 }
                : new int[] { port };

            foreach (int cand in candidates)
            {
                TcpListener listener = null;
                try
                {
                    listener = new TcpListener(IPAddress.Any, cand);
                    listener.ExclusiveAddressUse = true;
                    listener.Start(256);
                    _listener = listener;
                    Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
                    _running = true;
                    TelegramWssFront.PrewarmedWsPool.AcquireOwner();
                    _acceptThread = new Thread(AcceptLoop)
                    {
                        IsBackground = true,
                        Priority = AcceptThreadPriority,
                        Name = "NetPulse-TG-TransparentBridge"
                    };
                    _acceptThread.Start();
                    return true;
                }
                catch (SocketException)
                {
                    try { listener?.Stop(); } catch { }
                    continue;
                }
                catch
                {
                    try { listener?.Stop(); } catch { }
                    break;
                }
            }

            _running = false;
            return false;
        }

        public void Stop()
        {
            if (!_running) return;
            _running = false;
            TelegramWssFront.PrewarmedWsPool.ReleaseOwner();
            try { _listener?.Stop(); } catch { }
            try { _acceptThread?.Join(1000); } catch { }
        }

        private void AcceptLoop()
        {
            int antiThrottleEpoch = -1;
            NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);

            while (_running)
            {
                try
                {
                    Socket client = _listener.AcceptSocket();
                    NetworkAccelerator.EnsureCurrentThreadAntiThrottleSynced(ref antiThrottleEpoch);
                    ThreadPool.QueueUserWorkItem(_ => HandleRedirectedClient(client));
                }
                catch
                {
                    if (!_running) break;
                    try { Thread.Sleep(50); } catch { }
                }
            }
        }

        private void HandleRedirectedClient(Socket clientSocket)
        {
            try
            {
                TelegramWssFront.ConfigureWssSocket(clientSocket);
                var remoteEp = clientSocket.RemoteEndPoint as IPEndPoint;
                string origDstIp = remoteEp != null ? remoteEp.Address.ToString() : "149.154.167.50";
                int origDstPort = remoteEp != null ? remoteEp.Port : 443;

                using (var clientStream = new NetworkStream(clientSocket, false))
                {
                    TelegramWssFront.HandleTransparentStream(clientStream, origDstIp, origDstPort, 6000, clientSocket);
                }
            }
            catch
            {
                try { clientSocket.Close(); } catch { }
            }
        }

        private void Log(string msg)
        {
            try { OnLogEvent?.Invoke("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg); } catch { }
        }

        public void Dispose()
        {
            Stop();
        }
    }
}
