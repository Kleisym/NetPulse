using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using NetPulse.Bypass;

namespace NetPulse.V6
{
    /// <summary>
    /// 3-Plane Zero-Overhead WinDivert 2.2.2 Data Engine (Colexit v10.0 HyperCore):
    /// - Plane 1 (_hMain, prio 0, WinDivertRecvEx batch=32 + 4 symmetric 5-tuple shards, q=16384/250ms/32MB):
    ///   tight PSH/ClientHello filter, lock-free Rx fast-path for verified flows, zero plaintext CH retransmit leak,
    ///   strict PQ Seg 2/3 continuation desync, RST shield, fast GGC ECMP rehash, QUIC UDP:443 -> HTTP/2 fallback.
    /// - Plane 2 (_hTelegram, prio 5, dedicated thread): Transparent Telegram DC IPv4 Auto-WSS NAT (excluding
    ///   149.154.167.220), orphan non-SYN RST, MTU-exact segmentation, pause leak guard, IPv6 SYN fail-fast RST|ACK.
    /// - Plane 2b (_hGgc, prio 6&lt;-&gt;7 zero-drop hot-swap): Consolidated GGC Phantom-Race + Phantom-Edge redirect
    ///   + dynamic accel promotion (cap 12).
    /// - Plane 3 (_hDns, prio 10, 1 reader + 8 GeoDNS rescue workers): IPv4+IPv6 IANA GeoDNS-ECS guard
    ///   with DNS-learned GGC IP tracking and virtual-interface passthrough so VPN DNS is never touched.
    /// </summary>
    public sealed class KernelEngine : IDisposable
    {
        private const ulong QueueLenMain = 16384;
        private const ulong QueueTimeMainMs = 250;
        private const ulong QueueSizeMain = 33554432;
        private const ulong QueueLenTg = 16384;
        private const ulong QueueTimeTgMs = 250;
        private const ulong QueueSizeTg = 33554432;
        private const ulong QueueLenDns = 2048;
        private const ulong QueueTimeDnsMs = 80;
        private const ulong QueueSizeDns = 2097152;

        internal const long ShTimeoutMs = 650;
        internal const long PlainFirstTimeoutMs = 450;
        internal const long FastRaceGapMs = 190;
        internal const long FastRaceMinGapMs = 140;
        internal const long FastRaceMaxGapMs = 550;
        internal const long RetransMinGapMs = 180;
        internal const long RstShieldWindowMs = 4500;
        internal const long MaxFlowRetransAgeMs = 12000;
        internal const long EcmpGgcSilenceMs = 350;
        internal const long EcmpBlockedSilenceMs = 1050;
        internal const long EcmpGeneralSilenceMs = 1100;
        internal const int EcmpMaxPerIpPerSec = 64;
        internal const long QuicFallbackSilenceMs = 350;
        internal const long QuicBlockDurationSec = 180;
        internal const long SilentDnsTimeoutMs = 450;
        internal const int DeadIpBlackholeMinutes = 10;
        internal const int DeadIpFailThreshold = 2;
        internal const int MaxInboundNatTcpPayload = 1460;
        internal const int TelegramNatIdleEvictionMinutes = 45;
        internal const int TelegramNatFinGraceSeconds = 30;
        internal const int MaxTrackedFlows = 8192;
        internal const int ShardCount = 4;
        private const int MaxLocalGgcIps = 16;
        private const int MaxPromotedAccelIps = 12;
        private const int RecvBatchAddrs = 32;
        private const int MaxPacketBuf = 131072;

        private const string PublicIpv4Dst =
            "((ip.DstAddr >= 1.0.0.0 and ip.DstAddr <= 9.255.255.255) or " +
            "(ip.DstAddr >= 11.0.0.0 and ip.DstAddr <= 24.255.255.255) or " +
            "(ip.DstAddr >= 27.0.0.0 and ip.DstAddr <= 100.63.255.255) or " +
            "(ip.DstAddr >= 100.128.0.0 and ip.DstAddr <= 126.255.255.255) or " +
            "(ip.DstAddr >= 128.0.0.0 and ip.DstAddr <= 169.253.255.255) or " +
            "(ip.DstAddr >= 169.255.0.0 and ip.DstAddr <= 172.15.255.255) or " +
            "(ip.DstAddr >= 172.32.0.0 and ip.DstAddr <= 192.167.255.255) or " +
            "(ip.DstAddr >= 192.169.0.0 and ip.DstAddr <= 198.17.255.255) or " +
            "(ip.DstAddr >= 198.20.0.0 and ip.DstAddr <= 223.255.255.255))";

        private const string PublicIpv6Dst =
            "(ipv6.DstAddr >= 2000:: and ipv6.DstAddr <= 3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff)";

        private const string HttpsSrcPorts =
            "(tcp.SrcPort == 443 or tcp.SrcPort == 8443 or tcp.SrcPort == 2053 or tcp.SrcPort == 2083 or tcp.SrcPort == 2087 or tcp.SrcPort == 2096)";

        private const string HttpsDstPorts =
            "(tcp.DstPort == 443 or tcp.DstPort == 8443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096)";

        private const string GameUdpExcludeDst =
            "(udp.DstPort >= 1024 and udp.DstPort != 1900 and " +
            "(udp.DstPort < 5000 or udp.DstPort > 5500) and " +
            "(udp.DstPort < 7000 or udp.DstPort > 8500) and " +
            "(udp.DstPort < 9000 or udp.DstPort > 9100) and " +
            "(udp.DstPort < 27000 or udp.DstPort > 27200) and " +
            "(udp.DstPort < 37000 or udp.DstPort > 40000))";

        public const string MainFilter =
            "!loopback and !impostor and !fragment and (" +
            "(inbound and (ip or ipv6) and tcp and " + HttpsSrcPorts + " and (" +
                "(tcp.Syn and tcp.Ack) or tcp.Rst or " +
                "(tcp.PayloadLength >= 6 and (tcp.Payload[0] == 0x16 or tcp.Payload[0] == 0x14 or tcp.Payload[0] == 0x15) and tcp.Payload[1] == 0x03)))" +
            " or " +
            "(outbound and ((ip and ip.TTL != 117 and " + PublicIpv4Dst + ") or (ipv6 and ipv6.HopLimit != 117 and " + PublicIpv6Dst + ")) and (" +
                "(tcp and " + HttpsDstPorts + " and (" +
                    "(tcp.Syn and !tcp.Ack) or " +
                    "(tcp.PayloadLength >= 6 and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03) or " +
                    "(tcp.Psh and tcp.PayloadLength >= 1 and tcp.PayloadLength <= 1400 and tcp.Payload[0] != 0x17)))" +
                " or " +
                "(tcp and (tcp.DstPort == 80 or tcp.DstPort == 8080 or tcp.DstPort == 8880) and tcp.PayloadLength >= 16 and " +
                    "(tcp.Payload[0] == 0x47 or tcp.Payload[0] == 0x50 or tcp.Payload[0] == 0x48 or tcp.Payload[0] == 0x44 or tcp.Payload[0] == 0x4F or tcp.Payload[0] == 0x43))" +
                " or " +
                "(udp and udp.DstPort == 443)" +
                " or " +
                "(udp and udp.PayloadLength >= 17 and udp.PayloadLength <= 512 and udp.Payload[0] < 0x80 and " + GameUdpExcludeDst + " and (" +
                    "(udp.PayloadLength == 74 and udp.Payload32[0] == 0x00010046) or " +
                    "(udp.PayloadLength == 148 and udp.Payload32[0] == 0x01000000) or " +
                    "(udp.PayloadLength >= 20 and udp.PayloadLength <= 256 and udp.Payload[0] < 0x40 and udp.Payload32[1] == 0x2112A442) or " +
                    "(udp.Payload16[0] == 0x16FE and (udp.Payload[2] == 0xFD or udp.Payload[2] == 0xFF))))" +
            ")))";

        public const string DnsFilter =
            "!loopback and !impostor and !fragment and (ip or ipv6) and udp and udp.PayloadLength >= 17 and (" +
            "(inbound and udp.SrcPort == 53) or " +
            "(outbound and udp.DstPort == 53 and ((ip and ip.TTL != 117) or (ipv6 and ipv6.HopLimit != 117))))";

        public static string BuildTelegramFilter(int tgPort)
        {
            return "!loopback and !impostor and !fragment and (" +
                "(outbound and ip and ip.TTL != 117 and ip.DstAddr != 149.154.167.220 and tcp and " +
                "(tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.DstPort == 5222) and (" +
                    "(ip.DstAddr >= 149.154.160.0 and ip.DstAddr <= 149.154.175.255) or " +
                    "(ip.DstAddr >= 91.108.4.0 and ip.DstAddr <= 91.108.23.255) or " +
                    "(ip.DstAddr >= 91.108.56.0 and ip.DstAddr <= 91.108.59.255) or " +
                    "(ip.DstAddr >= 91.105.192.0 and ip.DstAddr <= 91.105.193.255) or " +
                    "(ip.DstAddr >= 185.76.151.0 and ip.DstAddr <= 185.76.151.255) or " +
                    "(ip.DstAddr >= 95.161.64.0 and ip.DstAddr <= 95.161.79.255) or " +
                    "(ip.DstAddr >= 194.221.250.0 and ip.DstAddr <= 194.221.250.255)))" +
                " or " +
                "(outbound and ip and tcp and tcp.SrcPort == " + tgPort + ")" +
                " or " +
                "(outbound and ipv6 and ipv6.HopLimit != 117 and tcp and tcp.Syn and !tcp.Ack and " +
                "(tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.DstPort == 5222) and (" +
                    "(ipv6.DstAddr >= 2001:b28:f23c:: and ipv6.DstAddr <= 2001:b28:f23f:ffff:ffff:ffff:ffff:ffff) or " +
                    "(ipv6.DstAddr >= 2001:67c:4e8:: and ipv6.DstAddr <= 2001:67c:4e8:ffff:ffff:ffff:ffff:ffff) or " +
                    "(ipv6.DstAddr >= 2a0a:f280:: and ipv6.DstAddr <= 2a0a:f280:ffff:ffff:ffff:ffff:ffff:ffff)))" +
                ")";
        }

        public static string BuildGgcFilter(int ggcPort)
        {
            return BuildCombinedGgcAndRedirectFilter(ggcPort, null);
        }

        internal static string BuildCombinedGgcAndRedirectFilter(int ggcPort, uint[] extraIpsBe)
        {
            var sb = new StringBuilder(512);
            sb.Append("!loopback and !impostor and !fragment and (");
            sb.Append("(outbound and ip and ip.TTL != 117 and ip.TTL != 118 and ip.TTL != 119 and ip.TTL != 120 and tcp and tcp.DstPort == 443 and (");
            sb.Append("(ip.DstAddr >= 74.125.0.0 and ip.DstAddr <= 74.125.255.255) or ");
            sb.Append("(ip.DstAddr >= 173.194.0.0 and ip.DstAddr <= 173.194.255.255) or ");
            sb.Append("(ip.DstAddr >= 209.85.128.0 and ip.DstAddr <= 209.85.255.255) or ");
            sb.Append("(ip.DstAddr >= 87.245.192.0 and ip.DstAddr <= 87.245.255.255)");
            if (extraIpsBe != null)
            {
                int added = 0;
                for (int i = 0; i < extraIpsBe.Length && added < 28; i++)
                {
                    if (extraIpsBe[i] == 0) continue;
                    sb.Append(" or ip.DstAddr == ").Append(IpUtil.FormatIpv4Be(extraIpsBe[i]));
                    added++;
                }
            }
            sb.Append(")) or (outbound and ip and tcp and tcp.SrcPort == ").Append(ggcPort).Append("))");
            return sb.ToString();
        }

        internal static string BuildEdgeRedirectFilter(uint[] deadIpsBe)
        {
            if (deadIpsBe == null || deadIpsBe.Length == 0) return "";
            var sb = new StringBuilder(256);
            sb.Append("!loopback and !impostor and !fragment and outbound and ip and ip.TTL != 117 and ip.TTL != 118 and ip.TTL != 119 and ip.TTL != 120 and tcp and tcp.DstPort == 443 and (");
            int n = Math.Min(16, deadIpsBe.Length);
            int added = 0;
            for (int i = 0; i < n; i++)
            {
                if (deadIpsBe[i] == 0) continue;
                if (added > 0) sb.Append(" or ");
                sb.Append("ip.DstAddr == ").Append(IpUtil.FormatIpv4Be(deadIpsBe[i]));
                added++;
            }
            if (added == 0) return "";
            sb.Append(')');
            return sb.ToString();
        }

        private struct IpKey : IEquatable<IpKey>
        {
            public readonly bool IsIPv6;
            public readonly ulong Hi;
            public readonly ulong Lo;

            public IpKey(uint v4) { IsIPv6 = false; Hi = 0; Lo = v4; }
            public IpKey(ulong hi, ulong lo) { IsIPv6 = true; Hi = hi; Lo = lo; }

            public static IpKey DstOf(ParsedPacket pkt)
            {
                return pkt.IsIPv6 ? new IpKey(pkt.DstHi, pkt.DstLo) : new IpKey(pkt.IPv4Dst);
            }

            public static IpKey SrcOf(ParsedPacket pkt)
            {
                return pkt.IsIPv6 ? new IpKey(pkt.SrcHi, pkt.SrcLo) : new IpKey(pkt.IPv4Src);
            }

            public bool Equals(IpKey other)
            {
                return IsIPv6 == other.IsIPv6 && Hi == other.Hi && Lo == other.Lo;
            }

            public override bool Equals(object obj)
            {
                return obj is IpKey && Equals((IpKey)obj);
            }

            public override int GetHashCode()
            {
                unchecked
                {
                    ulong h = Hi ^ (Lo * 0x9E3779B97F4A7C15UL) ^ (IsIPv6 ? 0x517CC1B727220A95UL : 0UL);
                    return (int)(h ^ (h >> 32));
                }
            }
        }

        private struct TelegramNatKey : IEquatable<TelegramNatKey>
        {
            public readonly ushort ClientPort;
            public readonly uint OrigDstIp;

            public TelegramNatKey(ushort clientPort, uint origDstIp)
            {
                ClientPort = clientPort;
                OrigDstIp = origDstIp;
            }

            public bool Equals(TelegramNatKey other)
            {
                return ClientPort == other.ClientPort && OrigDstIp == other.OrigDstIp;
            }

            public override bool Equals(object obj)
            {
                return obj is TelegramNatKey && Equals((TelegramNatKey)obj);
            }

            public override int GetHashCode()
            {
                unchecked { return ((int)OrigDstIp * 397) ^ ClientPort; }
            }
        }

        private sealed class TelegramNatEntry
        {
            public uint OrigSrcIp;
            public uint OrigDstIp;
            public ushort OrigDstPort;
            public long LastActivityTicks;
            public long FinSeenTicks;
        }

        public sealed class FlowTrack
        {
            public sealed class SavedContSeg
            {
                public uint TcpSeq;
                public byte[] Buf;
                public int Len;
                public WinDivertAddress Addr;
            }

            public bool IsIPv6;
            public uint DstIpV4;
            public uint DstIp { get { return DstIpV4; } set { DstIpV4 = value; } }
            public ulong DstHi;
            public ulong DstLo;
            public uint LocalV4;
            public ulong LocalHi;
            public ulong LocalLo;
            public ushort LocalPort;
            public ushort RemotePort;
            public uint NetworkIfIdx;
            public uint NetworkSubIfIdx;
            public string Sni = "";
            public uint BaseSeq;
            public uint ClientNextSeq;
            public uint ServerNextSeq;
            public uint PendingHelloEndSeq;
            public bool PendingHelloNeedsDesync;
            public byte SynAckTtl;
            public TcpStrategyId Strat = TcpStrategyId.PlainPassthrough;
            public bool DesyncActive;
            public bool PlainPending;
            public volatile bool VerifiedWin;
            public bool EcmpRehashSent;
            public bool EscalationRecorded;
            public bool SubnetDropRecorded;
            public bool IsRacerChild;
            public bool SynBlackholeChecked;
            public int AttemptIdx;
            public int LastDropCountedAttempt = -1;
            public byte[] SavedChBuf;
            public int SavedChLen;
            public WinDivertAddress SavedChAddr;
            public List<SavedContSeg> SavedContSegs;
            public int RaceReemits;
            public long CreatedSw;
            public long LastAttemptSw;
            public long LastSeenSw;
            public long TcpRttMs;
            public long ShieldedRstCount;
            public readonly object Sync = new object();

            public uint Slash24Key()
            {
                return IsIPv6 ? IpUtil.Slash24FromIPv6(DstHi, DstLo) : IpUtil.Slash24(DstIpV4);
            }
        }

        private sealed class QuicIpWatch
        {
            public int InitialCount;
            public long WindowStartSw;
            public long LastInitialSw;
            public long BlockedUntilSw;
        }

        private sealed class EcmpRateBucket
        {
            public long WindowStartSw;
            public int Count;
        }

        private struct DnsPendingKey : IEquatable<DnsPendingKey>
        {
            public readonly ushort ClientPort;
            public readonly ushort TxId;

            public DnsPendingKey(ushort clientPort, ushort txId)
            {
                ClientPort = clientPort;
                TxId = txId;
            }

            public bool Equals(DnsPendingKey other)
            {
                return ClientPort == other.ClientPort && TxId == other.TxId;
            }

            public override bool Equals(object obj)
            {
                return obj is DnsPendingKey && Equals((DnsPendingKey)obj);
            }

            public override int GetHashCode()
            {
                return (ClientPort << 16) | TxId;
            }
        }

        private sealed class PendingDnsQuery
        {
            public bool IsIPv6;
            public byte[] QueryWire;
            public byte[] OrigHdr;
            public ParsedPacket OrigPkt;
            public uint ServerIp;
            public uint ClientIp;
            public ushort ServerPort;
            public ushort ClientPort;
            public uint NetworkIfIdx;
            public uint NetworkSubIfIdx;
            public long SentSw;
        }

        private sealed class DnsRescueItem
        {
            public bool IsIPv6;
            public bool IsSilentTimeout;
            public byte[] DnsWire;
            public byte[] OrigHdr;
            public ParsedPacket OrigPkt;
            public uint ServerIp;
            public uint ClientIp;
            public ushort ServerPort;
            public ushort ClientPort;
            public uint NetworkIfIdx;
            public uint NetworkSubIfIdx;
            public long ArrivalSw;
        }

        private readonly NetPulseConfig _config;
        private readonly StrategyBandit _bandit;
        private readonly LocalAuthDns _dns;
        private readonly TelegramBridge _tgBridge;
        private readonly GgcPhantomRacer _ggcRacer;

        private readonly ConcurrentDictionary<FlowKeyUnified, FlowTrack> _flows = new ConcurrentDictionary<FlowKeyUnified, FlowTrack>();
        private readonly ConcurrentDictionary<string, long> _cleanHostsByName = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, long> _escalatedHosts = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, long> _cleanDisorderHosts = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<IpKey, long> _synAckTtlByIp = new ConcurrentDictionary<IpKey, long>();
        private readonly ConcurrentDictionary<IpKey, QuicIpWatch> _quicWatch = new ConcurrentDictionary<IpKey, QuicIpWatch>();
        private readonly ConcurrentDictionary<IpKey, EcmpRateBucket> _ecmpRateByIp = new ConcurrentDictionary<IpKey, EcmpRateBucket>();
        private readonly ConcurrentDictionary<TelegramNatKey, TelegramNatEntry> _tgNatTable = new ConcurrentDictionary<TelegramNatKey, TelegramNatEntry>();
        private readonly ConcurrentDictionary<TelegramNatKey, TelegramNatEntry> _ggcNatTable = new ConcurrentDictionary<TelegramNatKey, TelegramNatEntry>();
        private readonly ConcurrentDictionary<DnsPendingKey, PendingDnsQuery> _pendingDnsQueries = new ConcurrentDictionary<DnsPendingKey, PendingDnsQuery>();
        private readonly ConcurrentDictionary<uint, uint[]> _ipv4Siblings = new ConcurrentDictionary<uint, uint[]>();
        private readonly ConcurrentDictionary<uint, long> _blackholedIpv4 = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, int> _ipVerifiedWins = new ConcurrentDictionary<uint, int>();
        private readonly ConcurrentDictionary<uint, int> _ipSilentFails = new ConcurrentDictionary<uint, int>();
        private readonly ConcurrentDictionary<uint, uint> _synBlackholeEdgeMap = new ConcurrentDictionary<uint, uint>();
        private readonly ConcurrentDictionary<uint, string> _synBlackholeLabels = new ConcurrentDictionary<uint, string>();
        private sealed class PacketWorkItem
        {
            public IntPtr Handle;
            public byte[] Buf;
            public int Len;
            public bool Pooled;
            public WinDivertAddress Addr;
        }

        private readonly ConcurrentDictionary<uint, string> _hostByIpv4 = new ConcurrentDictionary<uint, string>();
        private readonly ConcurrentDictionary<uint, long> _dnsGgcIps = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, long> _localGgcIps = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, long> _promotedAccelIps = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, int> _synNoAckCount = new ConcurrentDictionary<uint, int>();
        private readonly ConcurrentDictionary<uint, long> _synProbeInFlight = new ConcurrentDictionary<uint, long>();
        private volatile Dictionary<uint, byte> _virtualIfIndices = new Dictionary<uint, byte>();
        private readonly object _lifecycleLock = new object();
        private readonly object _edgeRedirectLock = new object();
        private volatile BlockingCollection<DnsRescueItem> _dnsQueue;
        private BlockingCollection<PacketWorkItem>[] _shardQueues;
        private Thread[] _shardThreads;
        private int _activePqPending;
        private int _ggcPrio = 6;
        private int _deadlineRunning;
        private int _reaperRunning;

        private IntPtr _hMain = IntPtr.Zero;
        private IntPtr _hTelegram = IntPtr.Zero;
        private IntPtr _hGgc = IntPtr.Zero;
        private IntPtr _hDns = IntPtr.Zero;
        private Thread _tMain;
        private Thread _tTelegram;
        private Thread _tGgc;
        private Thread _tDns;
        private readonly List<Thread> _dnsWorkers = new List<Thread>();
        private Timer _deadlineTimer;
        private Timer _reaperTimer;
        private volatile bool _running;
        private volatile bool _l4Paused;
        private volatile bool _vpnSymbiosisPaused;
        private volatile string _vpnSymbiosisName = "";
        private volatile BypassMode _mode;
        private int _tgPort;
        private int _ggcPort;
        private bool _netEventsHooked;

        private long _serverHellosSeen;
        private long _verifiedWins;
        private long _quicDecoysSent;
        private long _quicInboundOk;
        private long _quicTcpFallbacks;
        private long _rstShielded;
        private long _retransRotations;
        private long _ecmpRehashes;
        private long _pqSeg2Desyncs;
        private long _tgNatFlows;
        private long _ggcRaceFlows;
        private long _nsdiRescuedV4;
        private long _nsdiRescuedV6;
        private long _escalatedDomains;
        private long _avgKernelUsX100;

        public KernelEngine(NetPulseConfig config, StrategyBandit bandit, LocalAuthDns dns, TelegramBridge tgBridge = null, GgcPhantomRacer ggcRacer = null)
        {
            _config = config ?? new NetPulseConfig();
            _bandit = bandit ?? throw new ArgumentNullException("bandit");
            _dns = dns;
            _tgBridge = tgBridge;
            _ggcRacer = ggcRacer;
            _mode = _config.Mode;
        }

        public bool IsL4Running => _running && IsValidHandle(_hMain);
        public bool IsL4Paused => _l4Paused;
        public bool IsVpnSymbiosisPaused => _vpnSymbiosisPaused;
        public string VpnSymbiosisName => _vpnSymbiosisName ?? "";

        public bool Start()
        {
            lock (_lifecycleLock)
            {
                if (_running) return true;
                string activeDir, loadErr;
                if (!WinDivertNative.EnsureNativeLoaded(out activeDir, out loadErr))
                {
                    RingLog.Info("WinDivert load failed: " + loadErr);
                    return false;
                }

                var oldQ = _dnsQueue;
                if (oldQ != null) { try { oldQ.Dispose(); } catch { } }
                _dnsQueue = new BlockingCollection<DnsRescueItem>(256);
                RefreshNetworkState(logTransition: false);

                IntPtr hMain = WinDivertNative.WinDivertOpen(MainFilter, (int)WinDivertLayer.Network, 0, 0);
                if (!IsValidHandle(hMain))
                {
                    RingLog.Info("WinDivertOpen(Main) failed: win32=" + Marshal.GetLastWin32Error());
                    return false;
                }
                ConfigureQueues(hMain, QueueLenMain, QueueTimeMainMs, QueueSizeMain);

                IntPtr hTg = IntPtr.Zero;
                int tgPort = _config.TgWssPort > 0 ? _config.TgWssPort : 10810;
                _tgPort = tgPort;
                if (_config.EnableTelegramAutoNat && _tgBridge != null)
                {
                    string tgFilter = BuildTelegramFilter(tgPort);
                    hTg = WinDivertNative.WinDivertOpen(tgFilter, (int)WinDivertLayer.Network, 5, 0);
                    if (IsValidHandle(hTg))
                        ConfigureQueues(hTg, QueueLenTg, QueueTimeTgMs, QueueSizeTg);
                    else
                    {
                        RingLog.Info("WinDivertOpen(Telegram) skipped: win32=" + Marshal.GetLastWin32Error());
                        hTg = IntPtr.Zero;
                    }
                }

                IntPtr hGgc = IntPtr.Zero;
                int ggcPort = _config.GgcRacePort > 0 ? _config.GgcRacePort : 10811;
                _ggcPort = ggcPort;
                _ggcPrio = 6;
                if (_config.EnableGgcPhantomRace && _ggcRacer != null && _ggcRacer.IsRunning)
                {
                    string ggcFilter = BuildCombinedGgcAndRedirectFilter(ggcPort, GetCombinedRedirectIps());
                    hGgc = WinDivertNative.WinDivertOpen(ggcFilter, (int)WinDivertLayer.Network, (short)_ggcPrio, 0);
                    if (IsValidHandle(hGgc))
                        ConfigureQueues(hGgc, QueueLenTg, QueueTimeTgMs, QueueSizeTg);
                    else
                    {
                        RingLog.Info("WinDivertOpen(GgcRace) skipped: win32=" + Marshal.GetLastWin32Error());
                        hGgc = IntPtr.Zero;
                    }
                }

                IntPtr hDns = IntPtr.Zero;
                if (_config.EnableNsdiGuard && _dns != null)
                {
                    hDns = WinDivertNative.WinDivertOpen(DnsFilter, (int)WinDivertLayer.Network, 10, 0);
                    if (IsValidHandle(hDns))
                        ConfigureQueues(hDns, QueueLenDns, QueueTimeDnsMs, QueueSizeDns);
                    else
                    {
                        RingLog.Info("WinDivertOpen(Dns) skipped: win32=" + Marshal.GetLastWin32Error());
                        hDns = IntPtr.Zero;
                    }
                }

                _hMain = hMain;
                _hTelegram = hTg;
                _hGgc = hGgc;
                _hDns = hDns;
                _running = true;

                HookNetworkEvents();

                _shardQueues = new BlockingCollection<PacketWorkItem>[ShardCount];
                _shardThreads = new Thread[ShardCount];
                for (int s = 0; s < ShardCount; s++)
                {
                    var sq = new BlockingCollection<PacketWorkItem>(4096);
                    _shardQueues[s] = sq;
                    int shardIdx = s;
                    _shardThreads[s] = new Thread(() => MainShardWorker(sq))
                    {
                        IsBackground = true,
                        Priority = ThreadPriority.Highest,
                        Name = "Colexit-Shard-" + shardIdx
                    };
                    _shardThreads[s].Start();
                }

                _tMain = new Thread(MainLoop)
                {
                    IsBackground = true,
                    Priority = ThreadPriority.Highest,
                    Name = "Colexit-Main-Rx"
                };
                _tMain.Start();

                if (IsValidHandle(_hTelegram))
                {
                    _tTelegram = new Thread(TelegramLoop)
                    {
                        IsBackground = true,
                        Priority = ThreadPriority.Highest,
                        Name = "Colexit-Telegram"
                    };
                    _tTelegram.Start();
                }

                if (IsValidHandle(_hGgc))
                {
                    IntPtr initialGgcHandle = _hGgc;
                    _tGgc = new Thread(() => GgcLoop(initialGgcHandle))
                    {
                        IsBackground = true,
                        Priority = ThreadPriority.Highest,
                        Name = "Colexit-GgcRace"
                    };
                    _tGgc.Start();
                }

                if (IsValidHandle(_hDns))
                {
                    _tDns = new Thread(DnsLoop)
                    {
                        IsBackground = true,
                        Priority = ThreadPriority.AboveNormal,
                        Name = "Colexit-Dns"
                    };
                    _tDns.Start();
                    for (int w = 0; w < 8; w++)
                    {
                        var t = new Thread(DnsRescueWorker)
                        {
                            IsBackground = true,
                            Name = "Colexit-GeoDns-" + w
                        };
                        _dnsWorkers.Add(t);
                        t.Start();
                    }
                }

                _deadlineTimer = new Timer(_ => OnDeadlineTick(), null, 35, 35);
                _reaperTimer = new Timer(_ => RunReaper(), null, 15000, 15000);

                RingLog.Info("Ядро Colexit v12.0 · QuantumCube запущено · Обманка Mirage" +
                    (IsValidHandle(_hDns) ? " · GeoDNS IANA" : "") +
                    (IsValidHandle(_hTelegram) ? " · Telegram Auto-WSS" : "") +
                    (IsValidHandle(_hGgc) ? " · Phantom-Race GGC" : "") +
                    (_vpnSymbiosisPaused ? (" · Симбиоз VPN (" + _vpnSymbiosisName + ")") : ""));
                return true;
            }
        }

        public void Stop()
        {
            lock (_lifecycleLock)
            {
                if (!_running) return;
                _running = false;

                UnhookNetworkEvents();

                var dt = _deadlineTimer;
                _deadlineTimer = null;
                if (dt != null)
                {
                    try
                    {
                        using (var wh = new ManualResetEvent(false))
                        {
                            if (dt.Dispose(wh)) wh.WaitOne(1000);
                        }
                    }
                    catch { }
                }

                var rt = _reaperTimer;
                _reaperTimer = null;
                if (rt != null)
                {
                    try
                    {
                        using (var wh = new ManualResetEvent(false))
                        {
                            if (rt.Dispose(wh)) wh.WaitOne(1000);
                        }
                    }
                    catch { }
                }

                ShutdownHandle(ref _hMain, ref _tMain);
                var sqs = _shardQueues;
                _shardQueues = null;
                var sts = _shardThreads;
                _shardThreads = null;
                if (sqs != null)
                {
                    for (int s = 0; s < sqs.Length; s++)
                        if (sqs[s] != null) { try { sqs[s].CompleteAdding(); } catch { } }
                }
                if (sts != null)
                {
                    for (int s = 0; s < sts.Length; s++)
                        if (sts[s] != null) { try { sts[s].Join(1000); } catch { } }
                }
                if (sqs != null)
                {
                    for (int s = 0; s < sqs.Length; s++)
                        if (sqs[s] != null) { try { sqs[s].Dispose(); } catch { } }
                }
                lock (_edgeRedirectLock)
                    ShutdownHandle(ref _hGgc, ref _tGgc);
                ShutdownHandle(ref _hTelegram, ref _tTelegram);
                ShutdownHandle(ref _hDns, ref _tDns);

                var q = _dnsQueue;
                if (q != null)
                {
                    try { q.CompleteAdding(); } catch { }
                }
                foreach (var w in _dnsWorkers)
                    try { w.Join(1000); } catch { }
                _dnsWorkers.Clear();
                if (q != null)
                {
                    try { q.Dispose(); } catch { }
                    _dnsQueue = null;
                }

                if (_tgBridge != null)
                {
                    foreach (var kv in _tgNatTable)
                        _tgBridge.RemoveNatClientPort(kv.Key.ClientPort, kv.Key.OrigDstIp);
                }
                _tgNatTable.Clear();
                if (_ggcRacer != null)
                {
                    foreach (var kv in _ggcNatTable)
                        _ggcRacer.RemoveNatClientPort(kv.Key.ClientPort, kv.Key.OrigDstIp);
                }
                _ggcNatTable.Clear();
                _flows.Clear();
                _quicWatch.Clear();
                _ecmpRateByIp.Clear();
                _pendingDnsQueries.Clear();
                _ipv4Siblings.Clear();
                _blackholedIpv4.Clear();
                _ipVerifiedWins.Clear();
                _ipSilentFails.Clear();
                _hostByIpv4.Clear();
                _dnsGgcIps.Clear();
                _localGgcIps.Clear();
                _promotedAccelIps.Clear();
                _synNoAckCount.Clear();
                _synProbeInFlight.Clear();
                Interlocked.Exchange(ref _activePqPending, 0);
                RingLog.Info("Ядро NetPulse остановлено");
            }
        }

        public void UpdateMode(BypassMode mode)
        {
            _mode = mode;
            _config.Mode = mode;
            RingLog.Info("KernelEngine mode -> " + mode);
        }

        public void SetL4Paused(bool paused)
        {
            if (_l4Paused == paused) return;
            _l4Paused = paused;
            _flows.Clear();
            _quicWatch.Clear();
            RingLog.Info(paused
                ? "Ядро Colexit на паузе: активен другой NetPulse (чистый passthrough)"
                : "Другие NetPulse закрыты — ядро Colexit снова активно");
        }

        public void FillSnapshot(EngineSnapshot snap)
        {
            if (snap == null) return;
            snap.Running = _running;
            snap.Mode = _mode;
            snap.EngineModeTag = "Colexit v12.0 · QuantumCube";
            var redirects = new List<string>();
            foreach (var kv in _synBlackholeLabels)
                if (!string.IsNullOrEmpty(kv.Value)) redirects.Add(kv.Value);
            snap.EdgeRedirects = redirects;
            snap.VerifiedBidirectionalWins = Interlocked.Read(ref _verifiedWins);
            snap.TotalWins = snap.VerifiedBidirectionalWins;
            snap.ServerHellosSeen = Interlocked.Read(ref _serverHellosSeen);
            snap.Rotations = _bandit.RotationsCount;
            snap.QuicDecoysSent = Interlocked.Read(ref _quicDecoysSent);
            snap.QuicInboundOk = Interlocked.Read(ref _quicInboundOk);
            snap.QuicAliveCount = _bandit.QuicAliveCount;
            snap.ActiveQuicCutoffTtl = _bandit.ActiveQuicCutoffTtl;
            snap.QuicTcpFallbacks = Interlocked.Read(ref _quicTcpFallbacks);
            snap.RstShielded = Interlocked.Read(ref _rstShielded);
            snap.RetransRotations = Interlocked.Read(ref _retransRotations);
            snap.EcmpRehashes = Interlocked.Read(ref _ecmpRehashes);
            snap.PqSeg2Desyncs = Interlocked.Read(ref _pqSeg2Desyncs);
            snap.TgNatFlows = Interlocked.Read(ref _tgNatFlows);
            snap.GgcRaceFlows = _ggcRacer != null ? _ggcRacer.RaceFlows : Interlocked.Read(ref _ggcRaceFlows);
            snap.GgcRaceWins = _ggcRacer != null ? _ggcRacer.RaceWins : 0;
            snap.StalledGgcResets = _ggcRacer != null ? _ggcRacer.StalledResets : 0;
            snap.NsdiRescuedV4 = Interlocked.Read(ref _nsdiRescuedV4);
            snap.NsdiRescuedV6 = Interlocked.Read(ref _nsdiRescuedV6);
            snap.EscalatedDomains = Interlocked.Read(ref _escalatedDomains);
            snap.TrackedFlows = _flows.Count;
            snap.AvgKernelProcessUs = Interlocked.Read(ref _avgKernelUsX100) / 100.0;
            snap.L4SuspendedByConflict = _l4Paused;
            snap.VpnSymbiosisActive = _vpnSymbiosisPaused;
            snap.VpnSymbiosisName = _vpnSymbiosisName ?? "";
            snap.StrategySummary = _bandit.GetSummary();
            snap.StealthStats = string.Format(
                "rstShield={0} retransRot={1} ecmp={2} pq2={3} tgNat={4} nsdi=v4:{5}/v6:{6} qDecoy={7} qOk={8} flows={9}",
                snap.RstShielded, snap.RetransRotations, snap.EcmpRehashes, snap.PqSeg2Desyncs,
                snap.TgNatFlows, snap.NsdiRescuedV4, snap.NsdiRescuedV6,
                snap.QuicDecoysSent, snap.QuicInboundOk, snap.TrackedFlows);

            var topDomains = new List<KeyValuePair<string, long>>();
            long nowTicks = DateTime.UtcNow.Ticks;
            foreach (var kv in _escalatedHosts)
            {
                if (kv.Value >= nowTicks && !string.IsNullOrEmpty(kv.Key))
                    topDomains.Add(kv);
            }
            topDomains.Sort((a, b) => b.Value.CompareTo(a.Value));
            var domainList = new List<string>(Math.Min(40, topDomains.Count));
            for (int i = 0; i < topDomains.Count && i < 40; i++)
                domainList.Add(topDomains[i].Key);
            snap.LearnedBlockedDomains = domainList;
        }

        public void Dispose() => Stop();

        // ---------------- Internal test seams ----------------

        internal bool HandleInboundForTest(byte[] buf, int len, ParsedPacket pkt)
        {
            return HandleInbound(buf, len, pkt);
        }

        internal bool HandleOutboundForTest(IntPtr h, byte[] buf, int len, ParsedPacket pkt, ref WinDivertAddress addr)
        {
            return HandleOutbound(h, buf, len, pkt, ref addr);
        }

        internal int ActivePqPendingCountForTest => Volatile.Read(ref _activePqPending);

        internal void SeedFlowForTest(FlowKeyUnified key, FlowTrack ft)
        {
            if (ft != null) _flows[key] = ft;
        }

        internal FlowTrack GetFlowForTest(FlowKeyUnified key)
        {
            FlowTrack ft;
            return _flows.TryGetValue(key, out ft) ? ft : null;
        }

        internal bool IsCleanDisorderHostForTest(string host)
        {
            return !string.IsNullOrEmpty(host) && _cleanDisorderHosts.ContainsKey(host);
        }

        internal void SeedIpv4SiblingsForTest(uint[] ipsBe)
        {
            RecordIpv4Siblings(ipsBe);
        }

        internal void MarkIpv4BlackholedForTest(uint ipBe)
        {
            if (ipBe != 0)
                _blackholedIpv4[ipBe] = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(DeadIpBlackholeMinutes).Ticks;
        }

        internal bool IsBlackholedWithHealthySiblingForTest(uint ipBe)
        {
            return IsBlackholedWithHealthySibling(ipBe, DateTime.UtcNow.Ticks);
        }

        internal void RecordSilentFailForTest(uint ipBe)
        {
            RecordSilentFail(ipBe, DateTime.UtcNow.Ticks);
        }

        private void RecordSilentFail(uint ipBe, long nowTicks)
        {
            if (ipBe == 0 || IpUtil.IsGoogleVideoIp(ipBe) || IpUtil.IsGoogleFrontendIp(ipBe) || IpUtil.IsTelegramDcIpv4(ipBe))
                return;
            int wins;
            if (_ipVerifiedWins.TryGetValue(ipBe, out wins) && wins > 0) return;
            int fails = _ipSilentFails.AddOrUpdate(ipBe, 1, (_, c) => c < 1000000 ? c + 1 : c);
            if (fails >= DeadIpFailThreshold && HasHealthySibling(ipBe, nowTicks))
                _blackholedIpv4[ipBe] = nowTicks + TimeSpan.FromMinutes(DeadIpBlackholeMinutes).Ticks;
        }

        private void RecordIpv4Siblings(uint[] ipsBe)
        {
            if (ipsBe == null || ipsBe.Length < 2) return;
            var filtered = new List<uint>(ipsBe.Length);
            for (int i = 0; i < ipsBe.Length; i++)
            {
                uint ip = ipsBe[i];
                if (ip == 0 || IpUtil.IsPrivateOrLoopback(ip) || IpUtil.IsGoogleVideoIp(ip) ||
                    IpUtil.IsGoogleFrontendIp(ip) || IpUtil.IsTelegramDcIpv4(ip))
                    continue;
                if (!filtered.Contains(ip)) filtered.Add(ip);
            }
            if (filtered.Count < 2) return;
            uint[] arr = filtered.ToArray();
            if (_ipv4Siblings.Count >= 2048)
            {
                foreach (var kv in _ipv4Siblings)
                {
                    uint[] ig;
                    _ipv4Siblings.TryRemove(kv.Key, out ig);
                    if (_ipv4Siblings.Count < 1536) break;
                }
            }
            for (int i = 0; i < arr.Length; i++)
                _ipv4Siblings[arr[i]] = arr;
        }

        private bool HasHealthySibling(uint ipBe, long nowTicks)
        {
            uint[] siblings;
            if (!_ipv4Siblings.TryGetValue(ipBe, out siblings) || siblings == null || siblings.Length < 2)
                return false;
            for (int i = 0; i < siblings.Length; i++)
            {
                uint s = siblings[i];
                if (s == ipBe) continue;
                long exp;
                if (!_blackholedIpv4.TryGetValue(s, out exp) || exp <= nowTicks)
                    return true;
            }
            return false;
        }

        private bool IsBlackholedWithHealthySibling(uint ipBe, long nowTicks)
        {
            if (ipBe == 0 || IpUtil.IsGoogleVideoIp(ipBe) || IpUtil.IsGoogleFrontendIp(ipBe) || IpUtil.IsTelegramDcIpv4(ipBe))
                return false;
            long exp;
            if (!_blackholedIpv4.TryGetValue(ipBe, out exp) || exp <= nowTicks) return false;
            return HasHealthySibling(ipBe, nowTicks);
        }

        // ---------------- Pure decision helpers (unit-tested) ----------------

        public static long ElapsedMs(long fromSw, long nowSw)
        {
            if (nowSw <= fromSw) return 0;
            return (nowSw - fromSw) * 1000L / Stopwatch.Frequency;
        }

        internal static bool SeqAfter(uint a, uint b)
        {
            return unchecked((int)(a - b)) > 0;
        }

        internal static bool SeqBefore(uint a, uint b)
        {
            return unchecked((int)(a - b)) < 0;
        }

        private static bool IsHttpsPort(ushort port)
        {
            return port == 443 || port == 8443 || port == 2053 || port == 2083 || port == 2087 || port == 2096;
        }

        internal static long ComputeFastRaceGapMs(long tcpRttMs)
        {
            if (tcpRttMs <= 0) return FastRaceGapMs;
            return Math.Max(FastRaceMinGapMs, Math.Min(FastRaceMaxGapMs, tcpRttMs * 2 + 50));
        }

        public static bool ShouldShieldRst(FlowTrack ft, long nowSw, bool shieldEnabled)
        {
            if (!shieldEnabled || ft == null || ft.VerifiedWin || !ft.DesyncActive) return false;
            return ElapsedMs(ft.LastAttemptSw, nowSw) <= RstShieldWindowMs;
        }

        public static bool IsRetransmissionDue(FlowTrack ft, uint tcpSeq, long nowSw)
        {
            if (ft == null || ft.VerifiedWin || !ft.DesyncActive) return false;
            if (tcpSeq != ft.BaseSeq) return false;
            if (ElapsedMs(ft.LastAttemptSw, nowSw) < RetransMinGapMs) return false;
            return ElapsedMs(ft.CreatedSw, nowSw) <= MaxFlowRetransAgeMs;
        }

        public const int FlowActPass = 0;
        public const int FlowActInitialEvaluate = 1;
        public const int FlowActRotateRetrans = 2;
        public const int FlowActEscalatePlain = 3;
        public const int FlowActWaitPlain = 4;

        public static int ClassifyFlowPacket(FlowTrack ft, uint tcpSeq, long nowSw)
        {
            if (ft == null || ft.VerifiedWin) return FlowActPass;
            if (ft.DesyncActive)
                return IsRetransmissionDue(ft, tcpSeq, nowSw) ? FlowActRotateRetrans : FlowActPass;
            if (ft.PlainPending)
            {
                if (tcpSeq == ft.BaseSeq && ElapsedMs(ft.LastAttemptSw, nowSw) >= PlainFirstTimeoutMs)
                    return FlowActEscalatePlain;
                return FlowActWaitPlain;
            }
            return FlowActInitialEvaluate;
        }

        // ---------------- Plane 1: Main Data Loop (WinDivertRecvEx batch=32 + 4 symmetric shards) ----------------

        private static int ComputeSymmetricShard(ParsedPacket pkt)
        {
            unchecked
            {
                uint h;
                if (pkt.IsIPv6)
                {
                    ulong s = (pkt.SrcHi ^ pkt.DstHi) ^ (pkt.SrcLo ^ pkt.DstLo);
                    h = (uint)(s ^ (s >> 32)) ^ ((uint)(pkt.SrcPort ^ pkt.DstPort) * 0x85EBCA77u) ^ pkt.Protocol;
                }
                else
                {
                    h = ((pkt.IPv4Src ^ pkt.IPv4Dst) * 0x9E3779B1u) ^ ((uint)(pkt.SrcPort ^ pkt.DstPort) * 0x85EBCA77u) ^ pkt.Protocol;
                }
                return (int)(h & (ShardCount - 1));
            }
        }

        private void MainLoop()
        {
            byte[] batchBuf = new byte[MaxPacketBuf];
            WinDivertAddress[] addrs = new WinDivertAddress[RecvBatchAddrs];
            bool useBatch = true;
            while (_running)
            {
                IntPtr h = _hMain;
                if (!IsValidHandle(h)) break;

                if (useBatch)
                {
                    uint recvLen;
                    uint addrLen = (uint)(addrs.Length * WinDivertNative.AddressSizeBytes);
                    if (!WinDivertNative.WinDivertRecvEx(h, batchBuf, (uint)batchBuf.Length, out recvLen, 0, addrs, ref addrLen, IntPtr.Zero))
                    {
                        if (!_running) break;
                        int err = Marshal.GetLastWin32Error();
                        if (err == 87 || err == 127)
                            useBatch = false;
                        else
                            Thread.Sleep(1);
                        continue;
                    }
                    int addrCount = (int)(addrLen / (uint)WinDivertNative.AddressSizeBytes);
                    if (addrCount <= 1)
                    {
                        WinDivertAddress a0 = addrs[0];
                        DispatchMainPacket(h, batchBuf, (int)recvLen, ref a0);
                    }
                    else
                    {
                        int off = 0;
                        int total = (int)recvLen;
                        for (int i = 0; i < addrCount && off + 20 <= total; i++)
                        {
                            int ver = (batchBuf[off] >> 4) & 0x0F;
                            int pktLen = 0;
                            if (ver == 4)
                            {
                                pktLen = (batchBuf[off + 2] << 8) | batchBuf[off + 3];
                                if (pktLen == 0 && i == addrCount - 1) pktLen = total - off;
                            }
                            else if (ver == 6 && off + 40 <= total)
                            {
                                pktLen = 40 + ((batchBuf[off + 4] << 8) | batchBuf[off + 5]);
                                if (pktLen == 40 && i == addrCount - 1 && total - off > 40) pktLen = total - off;
                            }
                            if (pktLen < 20 || off + pktLen > total)
                            {
                                useBatch = false;
                                break;
                            }

                            WinDivertAddress ai = addrs[i];
                            byte[] pktBuf = ByteBufferPool.Rent(pktLen);
                            Buffer.BlockCopy(batchBuf, off, pktBuf, 0, pktLen);
                            off += pktLen;
                            if (!DispatchMainPacketPooled(h, pktBuf, pktLen, ref ai))
                                ByteBufferPool.Return(pktBuf);
                        }
                    }
                }
                else
                {
                    WinDivertAddress addr = default(WinDivertAddress);
                    uint recvLen;
                    if (!WinDivertNative.WinDivertRecv(h, batchBuf, (uint)batchBuf.Length, out recvLen, ref addr))
                    {
                        if (!_running) break;
                        Thread.Sleep(1);
                        continue;
                    }
                    DispatchMainPacket(h, batchBuf, (int)recvLen, ref addr);
                }
            }
        }

        private void DispatchMainPacket(IntPtr h, byte[] srcBuf, int len, ref WinDivertAddress addr)
        {
            if (_l4Paused || _vpnSymbiosisPaused || (addr.NetworkIfIdx != 0 && _virtualIfIndices.ContainsKey(addr.NetworkIfIdx)))
            {
                SendRaw(h, srcBuf, (uint)len, ref addr);
                return;
            }
            ParsedPacket pkt;
            if (!ParsedPacket.TryParse(srcBuf, len, out pkt) || pkt.IsIcmp)
            {
                SendRaw(h, srcBuf, (uint)len, ref addr);
                return;
            }
            // Lock-free Rx fast-path: verified or untracked inbound TLS non-SYN/non-RST bypasses shard queues entirely.
            if (!addr.Outbound && pkt.IsTcp && !pkt.Syn && !pkt.Rst)
            {
                FlowTrack rxFt;
                if (!_flows.TryGetValue(MakeInReverseKey(pkt), out rxFt) || rxFt == null || rxFt.VerifiedWin)
                {
                    SendRaw(h, srcBuf, (uint)len, ref addr);
                    return;
                }
            }
            // Lock-free Tx fast-path: post-handshake TLS AppData PSH tails bypass shard queues to prevent reordering.
            if (addr.Outbound && pkt.IsTcp && IsHttpsPort(pkt.DstPort) && !pkt.Syn && !pkt.Rst &&
                pkt.PayloadLen > 0 && !(pkt.PayloadLen >= 6 && srcBuf[pkt.PayloadOffset] == 0x16 && srcBuf[pkt.PayloadOffset + 1] == 0x03))
            {
                if (Volatile.Read(ref _activePqPending) == 0)
                {
                    SendRaw(h, srcBuf, (uint)len, ref addr);
                    return;
                }
                FlowTrack txFt;
                if (!_flows.TryGetValue(MakeOutKey(pkt), out txFt) || txFt == null || txFt.VerifiedWin || txFt.PendingHelloEndSeq == 0)
                {
                    SendRaw(h, srcBuf, (uint)len, ref addr);
                    return;
                }
            }

            var sqs = _shardQueues;
            if (sqs == null)
            {
                long t0 = Stopwatch.GetTimestamp();
                bool consumed = false;
                try { consumed = addr.Outbound ? HandleOutbound(h, srcBuf, len, pkt, ref addr) : HandleInbound(srcBuf, len, pkt); }
                catch { }
                RecordKernelLatency(t0);
                if (!consumed) SendRaw(h, srcBuf, (uint)len, ref addr);
                return;
            }

            int shard = ComputeSymmetricShard(pkt);
            var sq = sqs[shard];
            if (sq == null || sq.IsAddingCompleted)
            {
                SendRaw(h, srcBuf, (uint)len, ref addr);
                return;
            }
            byte[] copy = ByteBufferPool.Rent(len);
            Buffer.BlockCopy(srcBuf, 0, copy, 0, len);
            var item = new PacketWorkItem { Handle = h, Buf = copy, Len = len, Pooled = true, Addr = addr };
            if (!sq.TryAdd(item))
            {
                ByteBufferPool.Return(copy);
                SendRaw(h, srcBuf, (uint)len, ref addr);
            }
        }

        private bool DispatchMainPacketPooled(IntPtr h, byte[] pktBuf, int len, ref WinDivertAddress addr)
        {
            if (_l4Paused || _vpnSymbiosisPaused || (addr.NetworkIfIdx != 0 && _virtualIfIndices.ContainsKey(addr.NetworkIfIdx)))
            {
                SendRaw(h, pktBuf, (uint)len, ref addr);
                return false;
            }
            ParsedPacket pkt;
            if (!ParsedPacket.TryParse(pktBuf, len, out pkt) || pkt.IsIcmp)
            {
                SendRaw(h, pktBuf, (uint)len, ref addr);
                return false;
            }
            if (!addr.Outbound && pkt.IsTcp && !pkt.Syn && !pkt.Rst)
            {
                FlowTrack rxFt;
                if (!_flows.TryGetValue(MakeInReverseKey(pkt), out rxFt) || rxFt == null || rxFt.VerifiedWin)
                {
                    SendRaw(h, pktBuf, (uint)len, ref addr);
                    return false;
                }
            }
            if (addr.Outbound && pkt.IsTcp && IsHttpsPort(pkt.DstPort) && !pkt.Syn && !pkt.Rst &&
                pkt.PayloadLen > 0 && !(pkt.PayloadLen >= 6 && pktBuf[pkt.PayloadOffset] == 0x16 && pktBuf[pkt.PayloadOffset + 1] == 0x03))
            {
                if (Volatile.Read(ref _activePqPending) == 0)
                {
                    SendRaw(h, pktBuf, (uint)len, ref addr);
                    return false;
                }
                FlowTrack txFt;
                if (!_flows.TryGetValue(MakeOutKey(pkt), out txFt) || txFt == null || txFt.VerifiedWin || txFt.PendingHelloEndSeq == 0)
                {
                    SendRaw(h, pktBuf, (uint)len, ref addr);
                    return false;
                }
            }
            var sqs = _shardQueues;
            if (sqs == null)
            {
                long t0 = Stopwatch.GetTimestamp();
                bool consumed = false;
                try { consumed = addr.Outbound ? HandleOutbound(h, pktBuf, len, pkt, ref addr) : HandleInbound(pktBuf, len, pkt); }
                catch { }
                RecordKernelLatency(t0);
                if (!consumed) SendRaw(h, pktBuf, (uint)len, ref addr);
                return false;
            }
            var sq = sqs[ComputeSymmetricShard(pkt)];
            if (sq == null || sq.IsAddingCompleted)
            {
                SendRaw(h, pktBuf, (uint)len, ref addr);
                return false;
            }
            var item = new PacketWorkItem { Handle = h, Buf = pktBuf, Len = len, Pooled = true, Addr = addr };
            if (sq.TryAdd(item)) return true;
            SendRaw(h, pktBuf, (uint)len, ref addr);
            return false;
        }

        private void MainShardWorker(BlockingCollection<PacketWorkItem> queue)
        {
            while (true)
            {
                PacketWorkItem item;
                try
                {
                    if (!queue.TryTake(out item, 250))
                    {
                        if (!_running && queue.IsCompleted) break;
                        continue;
                    }
                }
                catch { break; }
                if (item == null) continue;
                try
                {
                    ParsedPacket pkt;
                    if (!ParsedPacket.TryParse(item.Buf, item.Len, out pkt) || pkt.IsIcmp)
                    {
                        SendRaw(item.Handle, item.Buf, (uint)item.Len, ref item.Addr);
                        continue;
                    }
                    long t0 = Stopwatch.GetTimestamp();
                    bool consumed = false;
                    try
                    {
                        if (item.Addr.Outbound)
                            consumed = HandleOutbound(item.Handle, item.Buf, item.Len, pkt, ref item.Addr);
                        else
                            consumed = HandleInbound(item.Buf, item.Len, pkt);
                    }
                    catch { }
                    RecordKernelLatency(t0);
                    if (!consumed)
                        SendRaw(item.Handle, item.Buf, (uint)item.Len, ref item.Addr);
                }
                finally
                {
                    if (item.Pooled && item.Buf != null)
                        ByteBufferPool.Return(item.Buf);
                }
            }
        }

        private void RecordKernelLatency(long t0)
        {
            long dt = Stopwatch.GetTimestamp() - t0;
            if (dt < 0) return;
            long usX100 = (long)(dt * 100000000.0 / Stopwatch.Frequency);
            long cur = Volatile.Read(ref _avgKernelUsX100);
            long next = cur == 0 ? usX100 : (cur * 19 + usX100) / 20;
            Interlocked.Exchange(ref _avgKernelUsX100, next);
        }

        private bool HandleOutbound(IntPtr h, byte[] buf, int len, ParsedPacket pkt, ref WinDivertAddress addr)
        {
            if (_vpnSymbiosisPaused || _mode == BypassMode.Relay || _mode == BypassMode.Gaming) return false;

            if (pkt.IsTcp)
            {
                if (IsHttpsPort(pkt.DstPort))
                    return HandleOutboundTcpHttps(h, buf, len, pkt, ref addr);

                if ((pkt.DstPort == 80 || pkt.DstPort == 8080 || pkt.DstPort == 8880) && pkt.PayloadLen >= 16)
                {
                    int hOff, hLen;
                    if (TlsAndQuicParser.IsHttpRequest(buf, pkt.PayloadOffset, pkt.PayloadLen, out hOff, out hLen))
                    {
                        string host = EncodingAscii(buf, hOff, hLen);
                        if (!string.IsNullOrEmpty(host) && IpUtil.IsPureDomesticOrSkipForDesync(host)) return false;
                        var emissions = DesyncBuilder.BuildHttpDesync(buf, len, pkt, hOff, hLen);
                        if (emissions != null && emissions.Count > 0)
                        {
                            SendEmissions(h, emissions, ref addr);
                            return true;
                        }
                    }
                }
                return false;
            }

            if (pkt.IsUdp)
            {
                if (pkt.DstPort == 443)
                    return HandleOutboundQuic(h, buf, len, pkt, ref addr);

                if (_config.EnableGameAccel || _mode == BypassMode.Auto)
                {
                    if (TlsAndQuicParser.IsDiscordVoiceOrStunInit(buf, pkt.PayloadOffset, pkt.PayloadLen))
                    {
                        var voiceDecoys = DesyncBuilder.BuildVoiceDecoys(buf, len, pkt, _bandit.Topology.SafeAutoTtl(-2));
                        if (voiceDecoys != null && voiceDecoys.Count > 0)
                            SendEmissions(h, voiceDecoys, ref addr);
                        return false;
                    }
                }
            }
            return false;
        }

        private static FlowKeyUnified MakeOutKey(ParsedPacket pkt)
        {
            return pkt.IsIPv6
                ? new FlowKeyUnified(pkt.SrcHi, pkt.SrcLo, pkt.DstHi, pkt.DstLo, pkt.SrcPort, pkt.DstPort, 6)
                : new FlowKeyUnified(pkt.IPv4Src, pkt.IPv4Dst, pkt.SrcPort, pkt.DstPort, 6);
        }

        private static FlowKeyUnified MakeInReverseKey(ParsedPacket pkt)
        {
            return pkt.IsIPv6
                ? new FlowKeyUnified(pkt.DstHi, pkt.DstLo, pkt.SrcHi, pkt.SrcLo, pkt.DstPort, pkt.SrcPort, 6)
                : new FlowKeyUnified(pkt.IPv4Dst, pkt.IPv4Src, pkt.DstPort, pkt.SrcPort, 6);
        }

        private static uint DstSlash24Key(ParsedPacket pkt)
        {
            return pkt.IsIPv6 ? IpUtil.Slash24FromIPv6(pkt.DstHi, pkt.DstLo) : IpUtil.Slash24(pkt.IPv4Dst);
        }

        private static uint SrcSlash24Key(ParsedPacket pkt)
        {
            return pkt.IsIPv6 ? IpUtil.Slash24FromIPv6(pkt.SrcHi, pkt.SrcLo) : IpUtil.Slash24(pkt.IPv4Src);
        }

        private bool IsDnsGgcIp(uint ipBe)
        {
            if (ipBe == 0) return false;
            long exp;
            return _dnsGgcIps.TryGetValue(ipBe, out exp) && exp > DateTime.UtcNow.Ticks;
        }

        private bool IsGgcFlow(FlowTrack ft)
        {
            return ft != null && ((!ft.IsIPv6 && (IpUtil.IsGoogleVideoIp(ft.DstIpV4) || IsDnsGgcIp(ft.DstIpV4))) || IpUtil.IsGoogleVideoHost(ft.Sni));
        }

        private bool IsGgcPacket(ParsedPacket pkt, string sni)
        {
            return (!pkt.IsIPv6 && (IpUtil.IsGoogleVideoIp(pkt.IPv4Dst) || IsDnsGgcIp(pkt.IPv4Dst))) || IpUtil.IsGoogleVideoHost(sni);
        }

        private void SetPendingHelloEndSeq(FlowTrack ft, uint endSeq)
        {
            if (ft.PendingHelloEndSeq == 0 && endSeq != 0)
                Interlocked.Increment(ref _activePqPending);
            else if (ft.PendingHelloEndSeq != 0 && endSeq == 0)
                Interlocked.Decrement(ref _activePqPending);
            ft.PendingHelloEndSeq = endSeq;
        }

        private bool HandleOutboundTcpHttps(IntPtr h, byte[] buf, int len, ParsedPacket pkt, ref WinDivertAddress addr)
        {
            FlowKeyUnified fKey = MakeOutKey(pkt);
            long nowSw = Stopwatch.GetTimestamp();

            if (pkt.Rst)
            {
                FlowTrack rem;
                if (_flows.TryRemove(fKey, out rem) && rem != null)
                {
                    lock (rem.Sync) SetPendingHelloEndSeq(rem, 0);
                }
                return false;
            }

            if (pkt.Syn && !pkt.Ack)
            {
                if (!pkt.IsIPv6 && IsBlackholedWithHealthySibling(pkt.IPv4Dst, DateTime.UtcNow.Ticks))
                {
                    byte[] rstSyn = DesyncBuilder.BuildInboundTcpRstForSyn(buf, pkt);
                    byte[] icmpSyn = DesyncBuilder.BuildIcmpPortUnreachableReply(buf, len, pkt);
                    if (rstSyn != null)
                        InjectInbound(h, rstSyn, rstSyn.Length, ref addr, false);
                    if (icmpSyn != null)
                        InjectInbound(h, icmpSyn, icmpSyn.Length, ref addr, false);
                    if (rstSyn != null || icmpSyn != null)
                        return true;
                }
                if (_flows.Count < MaxTrackedFlows)
                {
                    var ft = new FlowTrack
                    {
                        IsIPv6 = pkt.IsIPv6,
                        DstIpV4 = pkt.IPv4Dst,
                        DstHi = pkt.DstHi,
                        DstLo = pkt.DstLo,
                        LocalV4 = pkt.IPv4Src,
                        LocalHi = pkt.SrcHi,
                        LocalLo = pkt.SrcLo,
                        LocalPort = pkt.SrcPort,
                        RemotePort = pkt.DstPort,
                        NetworkIfIdx = addr.NetworkIfIdx,
                        NetworkSubIfIdx = addr.NetworkSubIfIdx,
                        BaseSeq = unchecked(pkt.TcpSeq + 1u),
                        ClientNextSeq = unchecked(pkt.TcpSeq + 1u),
                        CreatedSw = nowSw,
                        LastAttemptSw = nowSw,
                        LastSeenSw = nowSw,
                        IsRacerChild = (pkt.Ttl == 118 || pkt.Ttl == 119 || pkt.Ttl == 120)
                    };
                    long cachedTtl;
                    if (_synAckTtlByIp.TryGetValue(IpKey.DstOf(pkt), out cachedTtl) && cachedTtl > 0)
                        ft.SynAckTtl = (byte)cachedTtl;
                    _flows[fKey] = ft;
                }
                return false;
            }

            if (pkt.PayloadLen <= 0) return false;

            FlowTrack track;
            _flows.TryGetValue(fKey, out track);

            if (track != null)
            {
                lock (track.Sync)
                {
                    track.LastSeenSw = nowSw;
                    uint segEnd = unchecked(pkt.TcpSeq + (uint)pkt.PayloadLen);
                    if (track.ClientNextSeq == 0 || SeqAfter(segEnd, track.ClientNextSeq))
                        track.ClientNextSeq = segEnd;
                    if (track.NetworkIfIdx == 0 && addr.NetworkIfIdx != 0)
                    {
                        track.NetworkIfIdx = addr.NetworkIfIdx;
                        track.NetworkSubIfIdx = addr.NetworkSubIfIdx;
                    }

                    // Strict PQ Seg 2 / Seg 3 continuation guard: NEVER shred non-ClientHello TLS records (CCS/Finished).
                    if (!track.VerifiedWin && track.PendingHelloEndSeq != 0 &&
                        SeqAfter(pkt.TcpSeq, track.BaseSeq) && SeqBefore(pkt.TcpSeq, track.PendingHelloEndSeq))
                    {
                        if (pkt.PayloadLen >= 2 && buf[pkt.PayloadOffset] == 0x14 && buf[pkt.PayloadOffset + 1] == 0x03)
                            return false;
                        return HandlePqContinuationSegment(h, buf, len, pkt, track, nowSw, ref addr);
                    }

                    int act = ClassifyFlowPacket(track, pkt.TcpSeq, nowSw);
                    if (act == FlowActRotateRetrans)
                    {
                        if (pkt.PayloadLen >= 6 && buf[pkt.PayloadOffset] == 0x16 && buf[pkt.PayloadOffset + 1] == 0x03)
                        {
                            uint s24 = DstSlash24Key(pkt);
                            bool isGgcR = IsGgcPacket(pkt, track.Sni);
                            if (!track.IsRacerChild && track.LastDropCountedAttempt < track.AttemptIdx)
                            {
                                track.LastDropCountedAttempt = track.AttemptIdx;
                                if (!track.SubnetDropRecorded)
                                {
                                    track.SubnetDropRecorded = true;
                                    _bandit.RecordTcpOutcomeByKey(s24, track.Strat, false, true, isGgcR);
                                }
                            }
                            track.AttemptIdx++;
                            track.LastAttemptSw = nowSw;
                            int fakeTtlR;
                            TcpStrategyId stratR;
                            if (track.IsRacerChild)
                            {
                                fakeTtlR = Math.Max(4, Math.Min(32, _bandit.EstimateServerHopsByKey(s24) - 3));
                                stratR = pkt.Ttl == 119
                                    ? TcpStrategyId.MultiDisorder6
                                    : (pkt.Ttl == 120 ? TcpStrategyId.SeqOvlSplit : TcpStrategyId.SeqOvlMicroDisorder);
                            }
                            else
                            {
                                stratR = _bandit.SelectTcpStrategyByKey(s24, _mode, track.AttemptIdx, out fakeTtlR, isGgcR);
                                if (stratR == TcpStrategyId.PlainPassthrough)
                                    stratR = _bandit.SelectTcpStrategyByKey(s24, BypassMode.Auto, track.AttemptIdx, out fakeTtlR, isGgcR);
                            }

                            byte[] dupSidR = ExtractDupSid(buf, pkt);
                            var emissionsR = DesyncBuilder.BuildTcpTlsDesync(buf, len, pkt, stratR, fakeTtlR, track.Sni,
                                OffsetInPacket(buf, pkt, track.Sni), SniByteLen(track.Sni), dupSidR);
                            if (emissionsR != null && emissionsR.Count > 0)
                            {
                                track.Strat = stratR;
                                Interlocked.Increment(ref _retransRotations);
                                SendEmissions(h, emissionsR, ref addr);
                                EmitSavedContinuations(h, track);
                                return true;
                            }
                        }
                        return false;
                    }

                    if (act == FlowActEscalatePlain)
                    {
                        track.PlainPending = false;
                        track.DesyncActive = true;
                        track.AttemptIdx = 0;
                        track.LastAttemptSw = nowSw;
                        if (!string.IsNullOrEmpty(track.Sni) && !IpUtil.IsPureDomesticOrSkipForDesync(track.Sni) &&
                            _escalatedHosts.TryAdd(track.Sni, DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(30).Ticks))
                        {
                            Interlocked.Increment(ref _escalatedDomains);
                        }
                        return EmitFreshDesync(h, buf, len, pkt, track, 0, ref addr);
                    }

                    if (act != FlowActInitialEvaluate)
                    {
                        // Never leak a plaintext ClientHello retransmission inside the 200ms retry guard window!
                        if (track.DesyncActive && !track.VerifiedWin && pkt.TcpSeq == track.BaseSeq && act == FlowActPass)
                            return true;
                        return false;
                    }
                }
            }

            if (pkt.PayloadLen < 11 || buf[pkt.PayloadOffset] != 0x16 || buf[pkt.PayloadOffset + 1] != 0x03)
                return false;

            string sni;
            int sniOff, sniLen, sidOff, sidLen, totalRecLen;
            bool isMultiPq;
            if (!TlsAndQuicParser.TryParseTlsClientHello(buf, pkt.PayloadOffset, pkt.PayloadLen,
                    out sni, out sniOff, out sniLen, out sidOff, out sidLen, out totalRecLen, out isMultiPq))
                return false;

            long nowTicks = DateTime.UtcNow.Ticks;
            if (!string.IsNullOrEmpty(sni) && IpUtil.IsPureDomesticOrSkipForDesync(sni))
            {
                _cleanHostsByName[sni] = nowTicks + TimeSpan.FromMinutes(30).Ticks;
                return false;
            }

            if (!pkt.IsIPv6 && IpUtil.IsGoogleVideoHost(sni) && !IpUtil.IsGoogleVideoIp(pkt.IPv4Dst))
                RegisterLocalGgcIp(pkt.IPv4Dst);

            // Universal zero-wait 1-RTT stream-exact desync on ALL public HTTPS domains (zero auto-plain fallback).
            bool forceDesync = true;

            if (_flows.Count >= MaxTrackedFlows && !forceDesync)
                return false;

            FlowTrack ftNew = track ?? new FlowTrack
            {
                IsIPv6 = pkt.IsIPv6,
                DstIpV4 = pkt.IPv4Dst,
                DstHi = pkt.DstHi,
                DstLo = pkt.DstLo,
                LocalV4 = pkt.IPv4Src,
                LocalHi = pkt.SrcHi,
                LocalLo = pkt.SrcLo,
                LocalPort = pkt.SrcPort,
                RemotePort = pkt.DstPort,
                NetworkIfIdx = addr.NetworkIfIdx,
                NetworkSubIfIdx = addr.NetworkSubIfIdx,
                CreatedSw = nowSw
            };

            lock (ftNew.Sync)
            {
                if (pkt.Ttl == 118 || pkt.Ttl == 119 || pkt.Ttl == 120)
                    ftNew.IsRacerChild = true;
                ftNew.BaseSeq = pkt.TcpSeq;
                ftNew.ClientNextSeq = unchecked(pkt.TcpSeq + (uint)pkt.PayloadLen);
                ftNew.Sni = sni ?? "";
                ftNew.LastSeenSw = nowSw;
                ftNew.LastAttemptSw = nowSw;
                ftNew.NetworkIfIdx = addr.NetworkIfIdx;
                ftNew.NetworkSubIfIdx = addr.NetworkSubIfIdx;
                if (totalRecLen > pkt.PayloadLen)
                {
                    SetPendingHelloEndSeq(ftNew, unchecked(pkt.TcpSeq + (uint)totalRecLen));
                    ftNew.PendingHelloNeedsDesync = forceDesync;
                }
                else
                {
                    SetPendingHelloEndSeq(ftNew, 0);
                    ftNew.PendingHelloNeedsDesync = false;
                }
                if (ftNew.SynAckTtl == 0)
                {
                    long t;
                    if (_synAckTtlByIp.TryGetValue(IpKey.DstOf(pkt), out t)) ftNew.SynAckTtl = (byte)t;
                }
                _flows[fKey] = ftNew;

                if (!forceDesync)
                {
                    ftNew.PlainPending = true;
                    ftNew.DesyncActive = false;
                    ftNew.Strat = TcpStrategyId.PlainPassthrough;
                    ftNew.AttemptIdx = 0;
                    ftNew.LastDropCountedAttempt = -1;
                    return false;
                }

                ftNew.PlainPending = false;
                ftNew.DesyncActive = true;
                ftNew.AttemptIdx = 0;
                if (!ftNew.IsRacerChild && len > 0 && len <= 4096)
                {
                    byte[] copy = new byte[len];
                    Buffer.BlockCopy(buf, 0, copy, 0, len);
                    ftNew.SavedChBuf = copy;
                    ftNew.SavedChLen = len;
                    ftNew.SavedChAddr = addr;
                    ftNew.RaceReemits = 0;
                }
                return EmitFreshDesync(h, buf, len, pkt, ftNew, 0, ref addr);
            }
        }

        private bool HandlePqContinuationSegment(IntPtr h, byte[] buf, int len, ParsedPacket pkt, FlowTrack ft, long nowSw, ref WinDivertAddress addr)
        {
            string contSni;
            int[] span = TlsAndQuicParser.FindSniSpanInContinuation(buf, pkt.PayloadOffset, pkt.PayloadLen, out contSni);
            if (!string.IsNullOrEmpty(contSni) && IpUtil.IsPureDomesticOrSkipForDesync(contSni))
            {
                ft.PendingHelloNeedsDesync = false;
                SetPendingHelloEndSeq(ft, 0);
                return false;
            }

            bool contBlocked = !string.IsNullOrEmpty(contSni) &&
                               (IpUtil.IsTargetBlockedDomain(contSni) || _escalatedHosts.ContainsKey(contSni));
            if (!ft.PendingHelloNeedsDesync && !contBlocked)
                return false;

            uint s24 = DstSlash24Key(pkt);
            int fakeTtl;
            bool isGgcCont = IsGgcPacket(pkt, contSni ?? ft.Sni);
            TcpStrategyId strat = ft.Strat != TcpStrategyId.PlainPassthrough
                ? ft.Strat
                : _bandit.SelectTcpStrategyByKey(s24, _mode, Math.Max(0, ft.AttemptIdx), out fakeTtl, isGgcCont);
            fakeTtl = Math.Max(4, Math.Min(32, _bandit.EstimateServerHopsByKey(s24) - 3));
            if (strat == TcpStrategyId.PlainPassthrough)
                strat = isGgcCont ? TcpStrategyId.SeqOvlMicroDisorder : TcpStrategyId.HostFakeSplitBadAck;

            if (!string.IsNullOrEmpty(contSni) && string.IsNullOrEmpty(ft.Sni))
                ft.Sni = contSni;
            if (!ft.DesyncActive)
            {
                ft.DesyncActive = true;
                ft.PlainPending = false;
                ft.Strat = strat;
                ft.LastAttemptSw = nowSw;
            }

            if (!ft.IsRacerChild && !ft.VerifiedWin && len > 0 && len <= 4096)
            {
                if (ft.SavedContSegs == null) ft.SavedContSegs = new List<FlowTrack.SavedContSeg>(3);
                bool exists = false;
                for (int i = 0; i < ft.SavedContSegs.Count; i++)
                {
                    if (ft.SavedContSegs[i].TcpSeq == pkt.TcpSeq) { exists = true; break; }
                }
                if (!exists && ft.SavedContSegs.Count < 3)
                {
                    byte[] copy = new byte[len];
                    Buffer.BlockCopy(buf, 0, copy, 0, len);
                    ft.SavedContSegs.Add(new FlowTrack.SavedContSeg
                    {
                        TcpSeq = pkt.TcpSeq,
                        Buf = copy,
                        Len = len,
                        Addr = addr
                    });
                }
            }

            int sniOff = span != null ? span[0] : -1;
            int sniLen = span != null ? (span[1] - span[0]) : 0;
            var emissions = DesyncBuilder.BuildTcpContinuationDesync(
                buf, len, pkt, strat, fakeTtl, contSni ?? ft.Sni, sniOff, sniLen);
            if (emissions == null || emissions.Count == 0) return false;

            Interlocked.Increment(ref _pqSeg2Desyncs);
            SendEmissions(h, emissions, ref addr);
            return true;
        }

        private void EmitSavedContinuations(IntPtr h, FlowTrack ft)
        {
            if (ft == null || ft.SavedContSegs == null || ft.SavedContSegs.Count == 0 ||
                ft.Strat == TcpStrategyId.PlainPassthrough || !IsValidHandle(h))
                return;

            var ordered = new List<FlowTrack.SavedContSeg>(ft.SavedContSegs);
            if (ordered.Count > 1)
                ordered.Sort((a, b) => a.TcpSeq == b.TcpSeq ? 0 : (SeqBefore(a.TcpSeq, b.TcpSeq) ? -1 : 1));

            uint s24 = ft.Slash24Key();
            int fakeTtl = Math.Max(4, Math.Min(32, _bandit.EstimateServerHopsByKey(s24) - 3));
            for (int i = 0; i < ordered.Count; i++)
            {
                FlowTrack.SavedContSeg seg = ordered[i];
                if (seg == null || seg.Buf == null || seg.Len <= 0) continue;
                ParsedPacket cp;
                if (!ParsedPacket.TryParse(seg.Buf, seg.Len, out cp)) continue;
                string contSni;
                int[] span = TlsAndQuicParser.FindSniSpanInContinuation(seg.Buf, cp.PayloadOffset, cp.PayloadLen, out contSni);
                int sniOff = span != null ? span[0] : -1;
                int sniLen = span != null ? (span[1] - span[0]) : 0;
                var em = DesyncBuilder.BuildTcpContinuationDesync(
                    seg.Buf, seg.Len, cp, ft.Strat, fakeTtl, contSni ?? ft.Sni, sniOff, sniLen);
                if (em != null && em.Count > 0)
                {
                    WinDivertAddress cAddr = seg.Addr;
                    SendEmissions(h, em, ref cAddr);
                }
            }
        }

        private bool EmitFreshDesync(IntPtr h, byte[] buf, int len, ParsedPacket pkt, FlowTrack ft, int attemptIdx, ref WinDivertAddress addr)
        {
            uint s24 = DstSlash24Key(pkt);
            int fakeTtl;
            TcpStrategyId strat;
            if (ft.IsRacerChild)
            {
                fakeTtl = Math.Max(4, Math.Min(32, _bandit.EstimateServerHopsByKey(s24) - 3));
                strat = pkt.Ttl == 119
                    ? TcpStrategyId.MultiDisorder6
                    : (pkt.Ttl == 120 ? TcpStrategyId.SeqOvlSplit : TcpStrategyId.SeqOvlMicroDisorder);
            }
            else
            {
                strat = _bandit.SelectTcpStrategyByKey(s24, _mode, attemptIdx, out fakeTtl, IsGgcPacket(pkt, ft.Sni));
                if (attemptIdx == 0 && !string.IsNullOrEmpty(ft.Sni) && _cleanDisorderHosts.ContainsKey(ft.Sni))
                    strat = TcpStrategyId.SeqOvlMicroDisorder;
                if (strat == TcpStrategyId.PlainPassthrough)
                    strat = _mode == BypassMode.WhitelistSni ? TcpStrategyId.WhitelistSniPhantom : (IsGgcPacket(pkt, ft.Sni) ? TcpStrategyId.SeqOvlMicroDisorder : TcpStrategyId.HostFakeSplitBadAck);
            }

            string sni = ft.Sni;
            int sniOff = -1, sniLen = sni != null ? sni.Length : 0, sidOff, sidLen, totalRecLen;
            bool multi;
            string parsedSni;
            if (TlsAndQuicParser.TryParseTlsClientHello(buf, pkt.PayloadOffset, pkt.PayloadLen,
                    out parsedSni, out sniOff, out sniLen, out sidOff, out sidLen, out totalRecLen, out multi))
            {
                if (string.IsNullOrEmpty(sni)) sni = parsedSni;
            }
            else
            {
                sniOff = FindAsciiInSegment(buf, pkt.PayloadOffset, pkt.PayloadLen, sni);
            }

            byte[] dupSid = ExtractDupSid(buf, pkt, sidOff, sidLen);
            var emissions = DesyncBuilder.BuildTcpTlsDesync(buf, len, pkt, strat, fakeTtl, sni, sniOff, sniLen, dupSid);
            if (emissions == null || emissions.Count == 0) return false;

            ft.Strat = strat;
            ft.LastAttemptSw = Stopwatch.GetTimestamp();
            SendEmissions(h, emissions, ref addr);
            return true;
        }

        private static byte[] ExtractDupSid(byte[] buf, ParsedPacket pkt)
        {
            int sidOff, sidLen, total, sniOff, sniLen;
            bool multi;
            string sni;
            if (TlsAndQuicParser.TryParseTlsClientHello(buf, pkt.PayloadOffset, pkt.PayloadLen, out sni, out sniOff, out sniLen, out sidOff, out sidLen, out total, out multi))
                return ExtractDupSid(buf, pkt, sidOff, sidLen);
            return null;
        }

        private static byte[] ExtractDupSid(byte[] buf, ParsedPacket pkt, int sidOff, int sidLen)
        {
            if (sidLen == 32 && sidOff >= pkt.PayloadOffset && sidOff + 32 <= pkt.PayloadOffset + pkt.PayloadLen && sidOff + 32 <= buf.Length)
            {
                byte[] sid = new byte[32];
                Buffer.BlockCopy(buf, sidOff, sid, 0, 32);
                return sid;
            }
            return null;
        }

        private static int OffsetInPacket(byte[] buf, ParsedPacket pkt, string sni)
        {
            if (string.IsNullOrEmpty(sni)) return -1;
            return FindAsciiInSegment(buf, pkt.PayloadOffset, pkt.PayloadLen, sni);
        }

        private static int FindAsciiInSegment(byte[] buf, int off, int len, string s)
        {
            if (string.IsNullOrEmpty(s)) return -1;
            for (int i = off; i + s.Length <= off + len; i++)
            {
                bool ok = true;
                for (int j = 0; j < s.Length; j++)
                    if (buf[i + j] != (byte)s[j]) { ok = false; break; }
                if (ok) return i;
            }
            return -1;
        }

        private static int SniByteLen(string sni) => string.IsNullOrEmpty(sni) ? 0 : sni.Length;

        private static string EncodingAscii(byte[] buf, int off, int len)
        {
            if (off < 0 || len <= 0 || off + len > buf.Length) return "";
            var chars = new char[len];
            for (int i = 0; i < len; i++) chars[i] = (char)buf[off + i];
            return new string(chars);
        }

        private bool HandleOutboundQuic(IntPtr h, byte[] buf, int len, ParsedPacket pkt, ref WinDivertAddress addr)
        {
            if (!_config.EnableQuicDesync) return false;
            long nowSw = Stopwatch.GetTimestamp();
            IpKey ipKey = IpKey.DstOf(pkt);
            QuicIpWatch w = _quicWatch.GetOrAdd(ipKey, _ => new QuicIpWatch());

            bool sendIcmp = false;
            bool countFallback = false;
            bool isInit = TlsAndQuicParser.IsQuicInitial(buf, pkt.PayloadOffset, pkt.PayloadLen);
            lock (w)
            {
                if (w.WindowStartSw == 0 || ElapsedMs(w.WindowStartSw, nowSw) >= 1000)
                {
                    w.WindowStartSw = nowSw;
                    w.InitialCount = 0;
                    countFallback = true;
                }
                w.LastInitialSw = nowSw;
                w.BlockedUntilSw = nowSw + QuicBlockDurationSec * Stopwatch.Frequency;
                if (w.InitialCount < 40)
                {
                    w.InitialCount++;
                    sendIcmp = true;
                }
            }

            if (isInit || countFallback)
                Interlocked.Increment(ref _quicTcpFallbacks);

            // Immediately reject public UDP:443 via RFC 9000 Version Negotiation on Long Header packets
            // (forces Chromium QUICHE to switch to HTTP/2 TCP:443 in <2ms even without browser restart)
            // and fall back to ICMP Unreachable for short-header packets of pre-existing sessions.
            if (sendIcmp)
            {
                bool vnSent = false;
                if (pkt.PayloadLen >= 7 && (buf[pkt.PayloadOffset] & 0x80) != 0)
                {
                    byte[] vn = DesyncBuilder.BuildQuicVersionNegotiationReply(buf, len, pkt);
                    if (vn != null)
                    {
                        InjectInbound(h, vn, vn.Length, ref addr, pkt.IsIPv6);
                        vnSent = true;
                    }
                }
                if (!vnSent)
                {
                    if (!pkt.IsIPv6)
                    {
                        byte[] unreach = DesyncBuilder.BuildIcmpPortUnreachableReply(buf, len, pkt);
                        if (unreach != null)
                        {
                            WinDivertAddress ia = new WinDivertAddress();
                            ia.Outbound = false;
                            ia.Impostor = true;
                            ia.IPv6 = false;
                            ia.IPChecksum = true;
                            ia.NetworkIfIdx = addr.NetworkIfIdx;
                            ia.NetworkSubIfIdx = addr.NetworkSubIfIdx;
                            uint sent;
                            WinDivertNative.WinDivertSend(h, unreach, (uint)unreach.Length, out sent, ref ia);
                        }
                    }
                    else
                    {
                        byte[] unreach6 = DesyncBuilder.BuildIcmpv6UnreachableReply(buf, len, pkt);
                        if (unreach6 != null)
                        {
                            WinDivertAddress ia = new WinDivertAddress();
                            ia.Outbound = false;
                            ia.Impostor = true;
                            ia.IPv6 = true;
                            ia.IPChecksum = true;
                            ia.NetworkIfIdx = addr.NetworkIfIdx;
                            ia.NetworkSubIfIdx = addr.NetworkSubIfIdx;
                            uint sent;
                            WinDivertNative.WinDivertSend(h, unreach6, (uint)unreach6.Length, out sent, ref ia);
                        }
                    }
                }
            }
            return true;
        }

        private bool HandleInbound(byte[] buf, int len, ParsedPacket pkt)
        {
            if (pkt.IsTcp)
            {
                if (!IsHttpsPort(pkt.SrcPort)) return false;
                FlowKeyUnified outKey = MakeInReverseKey(pkt);
                uint s24Key = SrcSlash24Key(pkt);

                if (pkt.Syn && pkt.Ack)
                {
                    _synAckTtlByIp[IpKey.SrcOf(pkt)] = pkt.Ttl;
                    _bandit.UpdateServerHopEstimateByKey(s24Key, pkt.Ttl);
                    FlowTrack ft;
                    if (_flows.TryGetValue(outKey, out ft) && ft != null)
                    {
                        lock (ft.Sync)
                        {
                            ft.SynAckTtl = pkt.Ttl;
                            ft.ServerNextSeq = unchecked(pkt.TcpSeq + 1u);
                            long rtt = ElapsedMs(ft.CreatedSw, Stopwatch.GetTimestamp());
                            if (rtt > 0 && rtt < 5000) ft.TcpRttMs = rtt;
                        }
                    }
                    return false;
                }

                if (pkt.Rst)
                {
                    FlowTrack ft;
                    if (_flows.TryGetValue(outKey, out ft) && ft != null)
                    {
                        lock (ft.Sync)
                        {
                            long rstNowSw = Stopwatch.GetTimestamp();
                            if (!ft.VerifiedWin && ft.PlainPending && ElapsedMs(ft.LastAttemptSw, rstNowSw) <= 2000)
                            {
                                ft.PlainPending = false;
                                if (!string.IsNullOrEmpty(ft.Sni) && !IpUtil.IsPureDomesticOrSkipForDesync(ft.Sni) &&
                                    _escalatedHosts.TryAdd(ft.Sni, DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(30).Ticks))
                                {
                                    Interlocked.Increment(ref _escalatedDomains);
                                }
                            }

                            if (ShouldShieldRst(ft, rstNowSw, _config.EnableRstShield))
                            {
                                ft.ShieldedRstCount++;
                                ft.LastSeenSw = rstNowSw;
                                if (!ft.IsRacerChild && ft.LastDropCountedAttempt < ft.AttemptIdx)
                                {
                                    ft.LastDropCountedAttempt = ft.AttemptIdx;
                                    if (!ft.SubnetDropRecorded)
                                    {
                                        ft.SubnetDropRecorded = true;
                                        _bandit.RecordTcpOutcomeByKey(s24Key, ft.Strat, false, true, IsGgcFlow(ft));
                                    }
                                }
                                Interlocked.Increment(ref _rstShielded);
                                return true;
                            }
                        }
                    }
                    FlowTrack ig;
                    if (_flows.TryRemove(outKey, out ig) && ig != null)
                    {
                        lock (ig.Sync) SetPendingHelloEndSeq(ig, 0);
                    }
                    return false;
                }

                if (pkt.PayloadLen >= 6)
                {
                    FlowTrack ft;
                    if (_flows.TryGetValue(outKey, out ft) && ft != null)
                    {
                        lock (ft.Sync)
                        {
                            ft.LastSeenSw = Stopwatch.GetTimestamp();
                            if (!ft.VerifiedWin)
                            {
                                if (TlsAndQuicParser.IsTlsServerHello(buf, pkt.PayloadOffset, pkt.PayloadLen))
                                {
                                    ft.VerifiedWin = true;
                                    ft.PlainPending = false;
                                    SetPendingHelloEndSeq(ft, 0);
                                    ft.PendingHelloNeedsDesync = false;
                                    ft.SavedChBuf = null;
                                    ft.SavedChLen = 0;
                                    ft.SavedContSegs = null;
                                    if (!pkt.IsIPv6 && pkt.IPv4Src != 0)
                                    {
                                        _ipVerifiedWins.AddOrUpdate(pkt.IPv4Src, 1, (_, c) => c < 1000000 ? c + 1 : c);
                                        long igExp; _blackholedIpv4.TryRemove(pkt.IPv4Src, out igExp);
                                        int igFail; _ipSilentFails.TryRemove(pkt.IPv4Src, out igFail);
                                    }
                                    Interlocked.Increment(ref _serverHellosSeen);
                                    Interlocked.Increment(ref _verifiedWins);
                                    if (ft.Strat != TcpStrategyId.PlainPassthrough)
                                        _bandit.RecordTcpOutcomeByKey(s24Key, ft.Strat, true, false, IsGgcFlow(ft));
                                    else if (!string.IsNullOrEmpty(ft.Sni))
                                        _cleanHostsByName[ft.Sni] = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(30).Ticks;
                                }
                                else if (ft.DesyncActive && TlsAndQuicParser.IsTlsAlert(buf, pkt.PayloadOffset, pkt.PayloadLen))
                                {
                                    if (!ft.IsRacerChild && !string.IsNullOrEmpty(ft.Sni) && ft.Strat != TcpStrategyId.SeqOvlMicroDisorder)
                                    {
                                        _cleanDisorderHosts[ft.Sni] = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(30).Ticks;
                                    }
                                    if (!ft.IsRacerChild &&
                                        ft.Strat != TcpStrategyId.SeqOvlMicroDisorder &&
                                        ft.Strat != TcpStrategyId.MultiDisorder6 &&
                                        ft.Strat != TcpStrategyId.SeqOvlSplit)
                                    {
                                        _bandit.ForceCleanStrategyByKey(s24Key, TcpStrategyId.SeqOvlMicroDisorder);
                                    }
                                    if (!ft.IsRacerChild && ft.LastDropCountedAttempt < ft.AttemptIdx)
                                    {
                                        ft.LastDropCountedAttempt = ft.AttemptIdx;
                                        if (!ft.SubnetDropRecorded)
                                        {
                                            ft.SubnetDropRecorded = true;
                                            _bandit.RecordTcpOutcomeByKey(s24Key, ft.Strat, false, true, IsGgcFlow(ft));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                return false;
            }

            return false;
        }

        // ---------------- Plane 2: Telegram Auto-WSS NAT Loop ----------------

        private void TelegramLoop()
        {
            byte[] batchBuf = new byte[MaxPacketBuf];
            byte[] singleBuf = new byte[MaxPacketBuf];
            WinDivertAddress[] addrs = new WinDivertAddress[RecvBatchAddrs];
            bool useBatch = true;
            while (_running)
            {
                IntPtr h = _hTelegram;
                if (!IsValidHandle(h)) break;

                if (useBatch)
                {
                    uint recvLen;
                    uint addrLen = (uint)(addrs.Length * WinDivertNative.AddressSizeBytes);
                    if (!WinDivertNative.WinDivertRecvEx(h, batchBuf, (uint)batchBuf.Length, out recvLen, 0, addrs, ref addrLen, IntPtr.Zero))
                    {
                        if (!_running) break;
                        int err = Marshal.GetLastWin32Error();
                        if (err == 87 || err == 127)
                            useBatch = false;
                        else
                            Thread.Sleep(1);
                        continue;
                    }

                    int addrCount = (int)(addrLen / (uint)WinDivertNative.AddressSizeBytes);
                    if (addrCount <= 1)
                    {
                        WinDivertAddress a0 = addrs[0];
                        ProcessTelegramPacket(h, batchBuf, (int)recvLen, ref a0);
                    }
                    else
                    {
                        int off = 0;
                        int total = (int)recvLen;
                        for (int i = 0; i < addrCount && off + 20 <= total; i++)
                        {
                            int ver = (batchBuf[off] >> 4) & 0x0F;
                            int pktLen = 0;
                            if (ver == 4)
                            {
                                pktLen = (batchBuf[off + 2] << 8) | batchBuf[off + 3];
                                if (pktLen == 0 && i == addrCount - 1) pktLen = total - off;
                            }
                            else if (ver == 6 && off + 40 <= total)
                            {
                                pktLen = 40 + ((batchBuf[off + 4] << 8) | batchBuf[off + 5]);
                                if (pktLen == 40 && i == addrCount - 1 && total - off > 40) pktLen = total - off;
                            }
                            if (pktLen < 20 || off + pktLen > total)
                            {
                                useBatch = false;
                                break;
                            }

                            Buffer.BlockCopy(batchBuf, off, singleBuf, 0, pktLen);
                            off += pktLen;
                            WinDivertAddress ai = addrs[i];
                            ProcessTelegramPacket(h, singleBuf, pktLen, ref ai);
                        }
                    }
                }
                else
                {
                    WinDivertAddress addr = default(WinDivertAddress);
                    uint recvLen;
                    if (!WinDivertNative.WinDivertRecv(h, singleBuf, (uint)singleBuf.Length, out recvLen, ref addr))
                    {
                        if (!_running) break;
                        Thread.Sleep(1);
                        continue;
                    }
                    ProcessTelegramPacket(h, singleBuf, (int)recvLen, ref addr);
                }
            }
        }

        private void ProcessTelegramPacket(IntPtr h, byte[] buf, int len, ref WinDivertAddress addr)
        {
            ParsedPacket pkt;
            if (!ParsedPacket.TryParse(buf, len, out pkt) || !pkt.IsTcp)
            {
                SendRaw(h, buf, (uint)len, ref addr);
                return;
            }

            if (_l4Paused || _vpnSymbiosisPaused || _mode == BypassMode.Relay ||
                (addr.NetworkIfIdx != 0 && _virtualIfIndices.ContainsKey(addr.NetworkIfIdx)))
            {
                // Never leak un-rewritten replies from local _tgPort onto the NIC during pause/VPN/Relay.
                if (pkt.SrcPort != _tgPort)
                    SendRaw(h, buf, (uint)len, ref addr);
                return;
            }

            bool consumed = false;
            try
            {
                if (pkt.IsIPv6 && pkt.Syn && !pkt.Ack)
                {
                    // Fail-fast IPv6 SYN (<1ms) with RST|ACK + ICMPv6 Unreachable so Windows stops 2s SYN retries.
                    byte[] rst6 = DesyncBuilder.BuildInboundTcpRstForSyn(buf, pkt);
                    if (rst6 != null)
                    {
                        InjectInbound(h, rst6, rst6.Length, ref addr, true);
                        consumed = true;
                    }
                    byte[] icmp6 = DesyncBuilder.BuildIcmpv6UnreachableReply(buf, len, pkt, 1);
                    if (icmp6 != null)
                    {
                        InjectInbound(h, icmp6, icmp6.Length, ref addr, true);
                        consumed = true;
                    }
                }
                else if (!pkt.IsIPv6 && pkt.SrcPort == _tgPort)
                {
                    consumed = HandleTelegramBridgeReply(h, buf, len, pkt, ref addr);
                }
                else if (!pkt.IsIPv6 && IpUtil.IsTelegramDcIpv4(pkt.IPv4Dst))
                {
                    int dcId = IpUtil.DetectTelegramDcFromIpv4(pkt.IPv4Dst);
                    if (_mode != BypassMode.Relay && (pkt.DstPort != 443 || !IpUtil.IsTelegramWssSupportedDc(dcId)))
                    {
                        // Reject non-443 (HTTP POST /api on :80, :5222) and unsupported DC1/DC3/DC5 immediately
                        // with RST|ACK + ICMP Host Unreachable so Telegram stays on warm DC2/DC4 :443 Auto-WSS.
                        if (pkt.Syn && !pkt.Ack)
                        {
                            byte[] rst4 = DesyncBuilder.BuildInboundTcpRstForSyn(buf, pkt);
                            if (rst4 != null)
                                InjectInbound(h, rst4, rst4.Length, ref addr, false);
                            byte[] icmp4 = DesyncBuilder.BuildIcmpPortUnreachableReply(buf, len, pkt, 1);
                            if (icmp4 != null)
                                InjectInbound(h, icmp4, icmp4.Length, ref addr, false);
                        }
                        else if (!pkt.Rst)
                        {
                            byte[] rst4 = DesyncBuilder.BuildInboundTcpRstForFlow(
                                false, pkt.IPv4Src, pkt.IPv4Dst, 0, 0, 0, 0,
                                pkt.SrcPort, pkt.DstPort, pkt.TcpAck, unchecked(pkt.TcpSeq + (uint)Math.Max(1, pkt.PayloadLen)));
                            if (rst4 != null)
                                InjectInbound(h, rst4, rst4.Length, ref addr, false);
                        }
                        consumed = true;
                    }
                    else
                    {
                        consumed = HandleTelegramOutboundNat(h, buf, len, pkt, ref addr);
                    }
                }
            }
            catch { }

            if (!consumed)
                SendRaw(h, buf, (uint)len, ref addr);
        }

        private int ActiveMtu
        {
            get
            {
                IspTopology t = _bandit.Topology;
                return (t != null && t.ActiveMtu >= 1200 && t.ActiveMtu <= 1500) ? t.ActiveMtu : 1500;
            }
        }

        private bool HandleTelegramOutboundNat(IntPtr h, byte[] buf, int recvLen, ParsedPacket pkt, ref WinDivertAddress addr)
        {
            ushort clientPort = pkt.SrcPort;
            var natKey = new TelegramNatKey(clientPort, pkt.IPv4Dst);
            long nowTicks = DateTime.UtcNow.Ticks;
            bool isSyn = pkt.Syn && !pkt.Ack;

            TelegramNatEntry entry;
            if (!_tgNatTable.TryGetValue(natKey, out entry) || entry == null)
            {
                if (!isSyn)
                {
                    // Orphan non-SYN after --replace/restart: reset immediately instead of misrouting into :10810.
                    if (!pkt.Rst)
                    {
                        byte[] rst = DesyncBuilder.BuildInboundTcpRstForFlow(
                            false, pkt.IPv4Src, pkt.IPv4Dst, 0, 0, 0, 0,
                            pkt.SrcPort, pkt.DstPort, pkt.TcpAck, unchecked(pkt.TcpSeq + (uint)Math.Max(1, pkt.PayloadLen)));
                        if (rst != null) InjectInbound(h, rst, rst.Length, ref addr, false);
                    }
                    return true;
                }
                if (_tgNatTable.Count > 4096) PruneTelegramNatTable();
                entry = new TelegramNatEntry
                {
                    OrigSrcIp = pkt.IPv4Src,
                    OrigDstIp = pkt.IPv4Dst,
                    OrigDstPort = pkt.DstPort,
                    LastActivityTicks = nowTicks,
                    FinSeenTicks = 0
                };
                _tgNatTable[natKey] = entry;
                if (_tgBridge != null) _tgBridge.RegisterNatClientPort(clientPort, pkt.IPv4Dst, pkt.DstPort);
                Interlocked.Increment(ref _tgNatFlows);
            }
            else if (isSyn)
            {
                entry.OrigSrcIp = pkt.IPv4Src;
                entry.OrigDstIp = pkt.IPv4Dst;
                entry.OrigDstPort = pkt.DstPort;
                Interlocked.Exchange(ref entry.LastActivityTicks, nowTicks);
                Interlocked.Exchange(ref entry.FinSeenTicks, 0);
                if (_tgBridge != null) _tgBridge.RegisterNatClientPort(clientPort, pkt.IPv4Dst, pkt.DstPort);
            }
            else
            {
                Interlocked.Exchange(ref entry.LastActivityTicks, nowTicks);
            }

            if (pkt.Fin && Interlocked.Read(ref entry.FinSeenTicks) == 0)
                Interlocked.CompareExchange(ref entry.FinSeenTicks, nowTicks, 0);

            int mtu = ActiveMtu;
            int mtuPayload = Math.Max(536, mtu - pkt.IpHeaderLen - pkt.L4HeaderLen);
            if (pkt.PayloadLen > mtuPayload)
            {
                List<byte[]> segs = DesyncBuilder.SegmentIpv4TcpNatPacket(
                    buf, recvLen, pkt,
                    entry.OrigDstIp, clientPort,
                    entry.OrigSrcIp, (ushort)_tgPort,
                    MaxInboundNatTcpPayload, mtu);
                if (segs.Count == 0) return false;
                for (int i = 0; i < segs.Count; i++)
                    InjectInbound(h, segs[i], segs[i].Length, ref addr, false);
            }
            else
            {
                int exactLen = pkt.TotalLen;
                if (!DesyncBuilder.RewriteIpv4TcpNat(buf, exactLen,
                        entry.OrigDstIp, clientPort, entry.OrigSrcIp, (ushort)_tgPort))
                    return false;
                InjectInbound(h, buf, exactLen, ref addr, false);
            }

            if (pkt.Rst)
                RemoveTelegramNatEntry(natKey, entry);
            return true;
        }

        private bool HandleTelegramBridgeReply(IntPtr h, byte[] buf, int recvLen, ParsedPacket pkt, ref WinDivertAddress addr)
        {
            ushort clientPort = pkt.DstPort;
            var natKey = new TelegramNatKey(clientPort, pkt.IPv4Dst);
            TelegramNatEntry entry;
            if (!_tgNatTable.TryGetValue(natKey, out entry) || entry == null)
                return true; // Drop stale local port-10810 replies so un-rewritten packets never leak onto the NIC.

            long nowTicks = DateTime.UtcNow.Ticks;
            Interlocked.Exchange(ref entry.LastActivityTicks, nowTicks);
            if (pkt.Fin && Interlocked.Read(ref entry.FinSeenTicks) == 0)
                Interlocked.CompareExchange(ref entry.FinSeenTicks, nowTicks, 0);

            int mtu = ActiveMtu;
            int mtuPayload = Math.Max(536, mtu - pkt.IpHeaderLen - pkt.L4HeaderLen);
            if (pkt.PayloadLen > mtuPayload)
            {
                List<byte[]> segs = DesyncBuilder.SegmentIpv4TcpNatPacket(
                    buf, recvLen, pkt,
                    entry.OrigDstIp, entry.OrigDstPort,
                    entry.OrigSrcIp, clientPort,
                    MaxInboundNatTcpPayload, mtu);
                if (segs.Count == 0) return false;
                for (int i = 0; i < segs.Count; i++)
                    InjectInbound(h, segs[i], segs[i].Length, ref addr, false);
            }
            else
            {
                int exactLen = pkt.TotalLen;
                if (!DesyncBuilder.RewriteIpv4TcpNat(buf, exactLen,
                        entry.OrigDstIp, entry.OrigDstPort, entry.OrigSrcIp, clientPort))
                    return false;
                InjectInbound(h, buf, exactLen, ref addr, false);
            }

            if (pkt.Rst)
                RemoveTelegramNatEntry(natKey, entry);
            return true;
        }

        private void RemoveTelegramNatEntry(TelegramNatKey key, TelegramNatEntry expected)
        {
            TelegramNatEntry current;
            if (_tgNatTable.TryGetValue(key, out current) && ReferenceEquals(current, expected))
            {
                TelegramNatEntry removed;
                _tgNatTable.TryRemove(key, out removed);
                if (_tgBridge != null)
                    _tgBridge.RemoveNatClientPort(key.ClientPort, key.OrigDstIp);
            }
        }

        private void PruneTelegramNatTable()
        {
            if (_tgNatTable.IsEmpty) return;
            long now = DateTime.UtcNow.Ticks;
            long idleCutoff = now - TimeSpan.FromMinutes(TelegramNatIdleEvictionMinutes).Ticks;
            long finGraceCutoff = now - TimeSpan.FromSeconds(TelegramNatFinGraceSeconds).Ticks;
            foreach (var kv in _tgNatTable)
            {
                long lastAct = Interlocked.Read(ref kv.Value.LastActivityTicks);
                long finSeen = Interlocked.Read(ref kv.Value.FinSeenTicks);
                bool finExpired = finSeen != 0 && finSeen < finGraceCutoff && lastAct < finGraceCutoff;
                if (finExpired || lastAct < idleCutoff)
                {
                    TelegramNatEntry ig;
                    if (_tgNatTable.TryRemove(kv.Key, out ig) && _tgBridge != null)
                        _tgBridge.RemoveNatClientPort(kv.Key.ClientPort, kv.Key.OrigDstIp);
                }
            }
        }

        // ---------------- Plane 2b: Consolidated External GGC Phantom-Race + Edge Redirect Loop (prio 6<->7) ----------------

        private uint[] GetCombinedRedirectIps()
        {
            var list = new List<uint>(28);
            foreach (var kv in _synBlackholeEdgeMap)
                if (kv.Key != 0 && !list.Contains(kv.Key)) list.Add(kv.Key);
            long nowTicks = DateTime.UtcNow.Ticks;
            foreach (var kv in _localGgcIps)
                if (kv.Key != 0 && kv.Value > nowTicks && !list.Contains(kv.Key)) list.Add(kv.Key);
            foreach (var kv in _promotedAccelIps)
                if (kv.Key != 0 && kv.Value > nowTicks && !list.Contains(kv.Key)) list.Add(kv.Key);
            return list.Count > 0 ? list.ToArray() : null;
        }

        internal bool IsLocalGgcIp(uint ipBe)
        {
            if (ipBe == 0) return false;
            long exp;
            return _localGgcIps.TryGetValue(ipBe, out exp) && exp > DateTime.UtcNow.Ticks;
        }

        internal bool RegisterLocalGgcIp(uint ipBe)
        {
            if (ipBe == 0 || IpUtil.IsPrivateOrLoopback(ipBe) || IpUtil.IsGoogleVideoIp(ipBe) ||
                IpUtil.IsGoogleFrontendIp(ipBe) || IpUtil.IsTelegramDcIpv4(ipBe))
                return false;
            long nowTicks = DateTime.UtcNow.Ticks;
            long exp = nowTicks + TimeSpan.FromMinutes(30).Ticks;
            long existing;
            if (_localGgcIps.TryGetValue(ipBe, out existing))
            {
                _localGgcIps[ipBe] = exp;
                return false;
            }
            if (_localGgcIps.Count >= MaxLocalGgcIps) return false;
            if (!_localGgcIps.TryAdd(ipBe, exp)) return false;
            if (_running && IsValidHandle(_hGgc))
                Task.Run(() => HotSwapGgcPlane());
            return true;
        }

        private void GgcLoop(IntPtr handle)
        {
            byte[] buf = new byte[MaxPacketBuf];
            while (_running && IsValidHandle(handle))
            {
                WinDivertAddress addr = default(WinDivertAddress);
                uint recvLen;
                if (!WinDivertNative.WinDivertRecv(handle, buf, (uint)buf.Length, out recvLen, ref addr))
                {
                    break;
                }

                int len = (int)recvLen;
                ParsedPacket pkt;
                if (!ParsedPacket.TryParse(buf, len, out pkt) || !pkt.IsTcp || pkt.IsIPv6)
                {
                    SendRaw(handle, buf, recvLen, ref addr);
                    continue;
                }

                if (_l4Paused || _vpnSymbiosisPaused || _mode == BypassMode.Relay ||
                    (addr.NetworkIfIdx != 0 && _virtualIfIndices.ContainsKey(addr.NetworkIfIdx)))
                {
                    // Never leak un-rewritten replies from local _ggcPort onto the NIC during pause/VPN/Relay.
                    if (pkt.SrcPort != _ggcPort)
                        SendRaw(handle, buf, recvLen, ref addr);
                    continue;
                }

                bool consumed = false;
                try
                {
                    if (pkt.SrcPort == _ggcPort)
                    {
                        consumed = HandleGgcBridgeReply(handle, buf, len, pkt, ref addr);
                    }
                    else if (pkt.DstPort == 443)
                    {
                        uint healthyIp;
                        if (_synBlackholeEdgeMap.TryGetValue(pkt.IPv4Dst, out healthyIp) && healthyIp != 0)
                            consumed = HandleGgcOutboundNat(handle, buf, len, pkt, ref addr, healthyIp, false);
                        else if (IpUtil.IsGoogleVideoIp(pkt.IPv4Dst) || IsLocalGgcIp(pkt.IPv4Dst))
                            consumed = HandleGgcOutboundNat(handle, buf, len, pkt, ref addr, 0, true);
                        else if (IsPromotedAccelIp(pkt.IPv4Dst))
                            consumed = HandleGgcOutboundNat(handle, buf, len, pkt, ref addr, 0, false);
                    }
                }
                catch { }

                if (!consumed)
                    SendRaw(handle, buf, recvLen, ref addr);
            }
        }

        private bool IsPromotedAccelIp(uint ipBe)
        {
            if (ipBe == 0) return false;
            long exp;
            return _promotedAccelIps.TryGetValue(ipBe, out exp) && exp > DateTime.UtcNow.Ticks;
        }

        private void PromoteAccelIp(uint ipBe)
        {
            if (ipBe == 0 || IpUtil.IsPrivateOrLoopback(ipBe) || IpUtil.IsGoogleVideoIp(ipBe) ||
                IpUtil.IsGoogleFrontendIp(ipBe) || IpUtil.IsTelegramDcIpv4(ipBe))
                return;
            if (_promotedAccelIps.ContainsKey(ipBe)) return;
            if (_promotedAccelIps.Count >= MaxPromotedAccelIps) return;
            _promotedAccelIps[ipBe] = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(15).Ticks;
            if (_running && IsValidHandle(_hGgc))
                HotSwapGgcPlane();
        }

        private bool HandleGgcOutboundNat(IntPtr h, byte[] buf, int recvLen, ParsedPacket pkt, ref WinDivertAddress addr, uint overrideDstIp = 0, bool isGgcFlow = true)
        {
            ushort clientPort = pkt.SrcPort;
            var natKey = new TelegramNatKey(clientPort, pkt.IPv4Dst);
            long nowTicks = DateTime.UtcNow.Ticks;
            bool isSyn = pkt.Syn && !pkt.Ack;

            TelegramNatEntry entry;
            if (!_ggcNatTable.TryGetValue(natKey, out entry) || entry == null)
            {
                if (!isSyn)
                {
                    if (!pkt.Rst)
                    {
                        byte[] rst = DesyncBuilder.BuildInboundTcpRstForFlow(
                            false, pkt.IPv4Src, pkt.IPv4Dst, 0, 0, 0, 0,
                            pkt.SrcPort, pkt.DstPort, pkt.TcpAck, unchecked(pkt.TcpSeq + (uint)Math.Max(1, pkt.PayloadLen)));
                        if (rst != null) InjectInbound(h, rst, rst.Length, ref addr, false);
                    }
                    return true;
                }
                if (_ggcNatTable.Count > 4096) PruneGgcNatTable();
                entry = new TelegramNatEntry
                {
                    OrigSrcIp = pkt.IPv4Src,
                    OrigDstIp = pkt.IPv4Dst,
                    OrigDstPort = pkt.DstPort,
                    LastActivityTicks = nowTicks,
                    FinSeenTicks = 0
                };
                _ggcNatTable[natKey] = entry;
                if (_ggcRacer != null) _ggcRacer.RegisterNatClientPort(clientPort, pkt.IPv4Dst, pkt.DstPort, overrideDstIp, isGgcFlow);
                Interlocked.Increment(ref _ggcRaceFlows);
            }
            else if (isSyn)
            {
                entry.OrigSrcIp = pkt.IPv4Src;
                entry.OrigDstIp = pkt.IPv4Dst;
                entry.OrigDstPort = pkt.DstPort;
                Interlocked.Exchange(ref entry.LastActivityTicks, nowTicks);
                Interlocked.Exchange(ref entry.FinSeenTicks, 0);
                if (_ggcRacer != null) _ggcRacer.RegisterNatClientPort(clientPort, pkt.IPv4Dst, pkt.DstPort, overrideDstIp, isGgcFlow);
            }
            else
            {
                Interlocked.Exchange(ref entry.LastActivityTicks, nowTicks);
            }

            if (pkt.Fin && Interlocked.Read(ref entry.FinSeenTicks) == 0)
                Interlocked.CompareExchange(ref entry.FinSeenTicks, nowTicks, 0);

            int mtu = ActiveMtu;
            int mtuPayload = Math.Max(536, mtu - pkt.IpHeaderLen - pkt.L4HeaderLen);
            if (pkt.PayloadLen > mtuPayload)
            {
                List<byte[]> segs = DesyncBuilder.SegmentIpv4TcpNatPacket(
                    buf, recvLen, pkt,
                    entry.OrigDstIp, clientPort,
                    entry.OrigSrcIp, (ushort)_ggcPort,
                    MaxInboundNatTcpPayload, mtu);
                if (segs.Count == 0) return false;
                for (int i = 0; i < segs.Count; i++)
                    InjectInbound(h, segs[i], segs[i].Length, ref addr, false);
            }
            else
            {
                int exactLen = pkt.TotalLen;
                if (!DesyncBuilder.RewriteIpv4TcpNat(buf, exactLen,
                        entry.OrigDstIp, clientPort, entry.OrigSrcIp, (ushort)_ggcPort))
                    return false;
                InjectInbound(h, buf, exactLen, ref addr, false);
            }

            if (pkt.Rst)
                RemoveGgcNatEntry(natKey, entry);
            return true;
        }

        private bool HandleGgcBridgeReply(IntPtr h, byte[] buf, int recvLen, ParsedPacket pkt, ref WinDivertAddress addr)
        {
            ushort clientPort = pkt.DstPort;
            var natKey = new TelegramNatKey(clientPort, pkt.IPv4Dst);
            TelegramNatEntry entry;
            if (!_ggcNatTable.TryGetValue(natKey, out entry) || entry == null)
                return true; // Drop stale local GGC racer replies so un-rewritten packets never leak onto the NIC.

            long nowTicks = DateTime.UtcNow.Ticks;
            Interlocked.Exchange(ref entry.LastActivityTicks, nowTicks);
            if (pkt.Fin && Interlocked.Read(ref entry.FinSeenTicks) == 0)
                Interlocked.CompareExchange(ref entry.FinSeenTicks, nowTicks, 0);

            int mtu = ActiveMtu;
            int mtuPayload = Math.Max(536, mtu - pkt.IpHeaderLen - pkt.L4HeaderLen);
            if (pkt.PayloadLen > mtuPayload)
            {
                List<byte[]> segs = DesyncBuilder.SegmentIpv4TcpNatPacket(
                    buf, recvLen, pkt,
                    entry.OrigDstIp, entry.OrigDstPort,
                    entry.OrigSrcIp, clientPort,
                    MaxInboundNatTcpPayload, mtu);
                if (segs.Count == 0) return false;
                for (int i = 0; i < segs.Count; i++)
                    InjectInbound(h, segs[i], segs[i].Length, ref addr, false);
            }
            else
            {
                int exactLen = pkt.TotalLen;
                if (!DesyncBuilder.RewriteIpv4TcpNat(buf, exactLen,
                        entry.OrigDstIp, entry.OrigDstPort, entry.OrigSrcIp, clientPort))
                    return false;
                InjectInbound(h, buf, exactLen, ref addr, false);
            }

            if (pkt.Rst)
                RemoveGgcNatEntry(natKey, entry);
            return true;
        }

        private void RemoveGgcNatEntry(TelegramNatKey key, TelegramNatEntry expected)
        {
            TelegramNatEntry current;
            if (_ggcNatTable.TryGetValue(key, out current) && ReferenceEquals(current, expected))
            {
                TelegramNatEntry removed;
                _ggcNatTable.TryRemove(key, out removed);
                if (_ggcRacer != null)
                    _ggcRacer.RemoveNatClientPort(key.ClientPort, key.OrigDstIp);
            }
        }

        private void PruneGgcNatTable()
        {
            if (_ggcNatTable.IsEmpty) return;
            long now = DateTime.UtcNow.Ticks;
            long idleCutoff = now - TimeSpan.FromMinutes(TelegramNatIdleEvictionMinutes).Ticks;
            long finGraceCutoff = now - TimeSpan.FromSeconds(TelegramNatFinGraceSeconds).Ticks;
            foreach (var kv in _ggcNatTable)
            {
                long lastAct = Interlocked.Read(ref kv.Value.LastActivityTicks);
                long finSeen = Interlocked.Read(ref kv.Value.FinSeenTicks);
                bool finExpired = finSeen != 0 && finSeen < finGraceCutoff && lastAct < finGraceCutoff;
                if (finExpired || lastAct < idleCutoff)
                {
                    TelegramNatEntry ig;
                    if (_ggcNatTable.TryRemove(kv.Key, out ig) && _ggcRacer != null)
                        _ggcRacer.RemoveNatClientPort(kv.Key.ClientPort, kv.Key.OrigDstIp);
                }
            }
        }

        // ---------------- Plane 2c: Hardened SYN-Blackhole Edge Redirect (Zero-Drop Hot-Swap) ----------------

        public bool RegisterSynBlackholeEdgeRedirect(string host, uint deadIpBe, uint healthyEdgeIpBe)
        {
            if (deadIpBe == 0 || healthyEdgeIpBe == 0 || deadIpBe == healthyEdgeIpBe) return false;
            if (!LocalAuthDns.IsEligibleForApexEdgeDiscovery(host)) return false;
            if (IpUtil.IsPrivateOrLoopback(deadIpBe) || IpUtil.IsPrivateOrLoopback(healthyEdgeIpBe)) return false;
            if (IpUtil.IsGoogleVideoIp(deadIpBe) || IpUtil.IsGoogleFrontendIp(deadIpBe) || IpUtil.IsTelegramDcIpv4(deadIpBe))
                return false;
            if (_synBlackholeEdgeMap.Count >= 16 && !_synBlackholeEdgeMap.ContainsKey(deadIpBe))
                return false;

            string safeHost = host.Trim();
            _synBlackholeEdgeMap[deadIpBe] = healthyEdgeIpBe;
            _synBlackholeLabels[deadIpBe] = safeHost + " -> " + IpUtil.FormatIpv4Be(healthyEdgeIpBe);

            if (_running && IsValidHandle(_hGgc))
                HotSwapGgcPlane();

            // Do NOT call DnsFlushResolverCache() — prevents system-wide DNS churn storm.
            RingLog.Info("Phantom-Edge: " + safeHost + " (" + IpUtil.FormatIpv4Be(deadIpBe) + " -> " + IpUtil.FormatIpv4Be(healthyEdgeIpBe) + ")");
            return true;
        }

        private void HotSwapGgcPlane()
        {
            lock (_edgeRedirectLock)
            {
                if (!_running || !IsValidHandle(_hGgc)) return;
                int nextPrio = _ggcPrio == 6 ? 7 : 6;
                string filter = BuildCombinedGgcAndRedirectFilter(_ggcPort, GetCombinedRedirectIps());
                IntPtr hNew = WinDivertNative.WinDivertOpen(filter, (int)WinDivertLayer.Network, (short)nextPrio, 0);
                if (!IsValidHandle(hNew))
                {
                    RingLog.Info("WinDivertOpen(GgcHotSwap) skipped: win32=" + Marshal.GetLastWin32Error());
                    return;
                }
                ConfigureQueues(hNew, QueueLenTg, QueueTimeTgMs, QueueSizeTg);
                IntPtr capturedNew = hNew;
                Thread tNew = new Thread(() => GgcLoop(capturedNew))
                {
                    IsBackground = true,
                    Priority = ThreadPriority.Highest,
                    Name = "Colexit-GgcRace-" + nextPrio
                };
                tNew.Start();

                // Open-before-close guarantees ZERO packet drop window during hot-swap.
                IntPtr hOld = Interlocked.Exchange(ref _hGgc, hNew);
                Thread tOld = Interlocked.Exchange(ref _tGgc, tNew);
                _ggcPrio = nextPrio;
                ShutdownHandle(ref hOld, ref tOld);
            }
        }

        // ---------------- Plane 3: IPv4/IPv6 NSDI DNS Guard ----------------

        private void DnsLoop()
        {
            byte[] buf = new byte[4096];
            while (_running)
            {
                IntPtr h = _hDns;
                if (!IsValidHandle(h)) break;
                WinDivertAddress addr = default(WinDivertAddress);
                uint recvLen;
                if (!WinDivertNative.WinDivertRecv(h, buf, (uint)buf.Length, out recvLen, ref addr))
                {
                    if (!_running) break;
                    Thread.Sleep(1);
                    continue;
                }

                int len = (int)recvLen;
                // Check virtual interface FIRST so VPN DNS is never touched or inspected.
                if ((addr.NetworkIfIdx != 0 && _virtualIfIndices.ContainsKey(addr.NetworkIfIdx)) ||
                    _l4Paused || _vpnSymbiosisPaused || _dns == null)
                {
                    SendRaw(h, buf, recvLen, ref addr);
                    continue;
                }

                ParsedPacket pkt;
                if (!ParsedPacket.TryParse(buf, len, out pkt) || !pkt.IsUdp || pkt.PayloadLen < 17)
                {
                    SendRaw(h, buf, recvLen, ref addr);
                    continue;
                }

                if (addr.Outbound && pkt.DstPort == 53)
                {
                    if (_dns.IsOwnUdpPort(pkt.SrcPort))
                    {
                        SendRaw(h, buf, recvLen, ref addr);
                        continue;
                    }

                    ushort txId, qtype;
                    string qhost;
                    if (!_dns.TryParseQueryFast(buf, pkt.PayloadOffset, pkt.PayloadLen, out txId, out qhost, out qtype))
                    {
                        SendRaw(h, buf, recvLen, ref addr);
                        continue;
                    }

                    long nowTicks = DateTime.UtcNow.Ticks;
                    byte[] cachedWire;
                    if (_dns.TryBuildCachedReplyWire(buf, pkt.PayloadOffset, pkt.PayloadLen,
                            ip => IsBlackholedWithHealthySibling(ip, nowTicks), out cachedWire))
                    {
                        byte[] replyPkt;
                        if (pkt.IsIPv6)
                        {
                            byte[] hdr40 = new byte[40];
                            Buffer.BlockCopy(buf, 0, hdr40, 0, 40);
                            replyPkt = DesyncBuilder.BuildIpv6UdpDnsReplyFromQuery(hdr40, pkt, cachedWire);
                        }
                        else
                        {
                            replyPkt = DesyncBuilder.BuildIpv4UdpDnsPacket(pkt.IPv4Dst, pkt.IPv4Src, pkt.DstPort, pkt.SrcPort, cachedWire);
                        }
                        if (replyPkt != null)
                        {
                            InjectInbound(h, replyPkt, replyPkt.Length, ref addr, pkt.IsIPv6);
                            if (pkt.IsIPv6) Interlocked.Increment(ref _nsdiRescuedV6);
                            else Interlocked.Increment(ref _nsdiRescuedV4);
                            continue;
                        }
                    }

                    // Pass outbound query through with 0ms added latency, tracking it for silent TSPU drop rescue.
                    SendRaw(h, buf, recvLen, ref addr);
                    if (_pendingDnsQueries.Count < 512)
                    {
                        byte[] qCopy = new byte[pkt.PayloadLen];
                        Buffer.BlockCopy(buf, pkt.PayloadOffset, qCopy, 0, pkt.PayloadLen);
                        byte[] origHdr = null;
                        if (pkt.IsIPv6)
                        {
                            origHdr = new byte[40];
                            Buffer.BlockCopy(buf, 0, origHdr, 0, 40);
                        }
                        _pendingDnsQueries[new DnsPendingKey(pkt.SrcPort, txId)] = new PendingDnsQuery
                        {
                            IsIPv6 = pkt.IsIPv6,
                            QueryWire = qCopy,
                            OrigHdr = origHdr,
                            OrigPkt = pkt,
                            ServerIp = pkt.IPv4Dst,
                            ClientIp = pkt.IPv4Src,
                            ServerPort = pkt.DstPort,
                            ClientPort = pkt.SrcPort,
                            NetworkIfIdx = addr.NetworkIfIdx,
                            NetworkSubIfIdx = addr.NetworkSubIfIdx,
                            SentSw = Stopwatch.GetTimestamp()
                        };
                    }
                    continue;
                }

                if (addr.Outbound || pkt.SrcPort != 53)
                {
                    SendRaw(h, buf, recvLen, ref addr);
                    continue;
                }

                if (_dns.IsOwnUdpPort(pkt.DstPort))
                {
                    SendRaw(h, buf, recvLen, ref addr);
                    continue;
                }

                ushort respTxId = IpUtil.ToUInt16Be(buf, pkt.PayloadOffset);
                PendingDnsQuery igPending;
                _pendingDnsQueries.TryRemove(new DnsPendingKey(pkt.DstPort, respTxId), out igPending);

                bool poisoned = _dns.IsPoisonedResponse(buf, pkt.PayloadOffset, pkt.PayloadLen);
                if (!poisoned)
                {
                    string allHost;
                    System.Net.IPAddress[] allIps;
                    if (_dns.TryExtractAllAnswersWithHost(buf, pkt.PayloadOffset, pkt.PayloadLen, out allHost, out allIps) &&
                        !string.IsNullOrEmpty(allHost) && allIps != null)
                    {
                        bool isGgcDns = IpUtil.IsGoogleVideoHost(allHost);
                        long ggcExp = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(30).Ticks;
                        for (int i = 0; i < allIps.Length; i++)
                        {
                            if (allIps[i].AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                            byte[] ab = allIps[i].GetAddressBytes();
                            if (ab.Length != 4) continue;
                            uint ipBe = IpUtil.ToUInt32Be(ab, 0);
                            if (ipBe == 0) continue;
                            if (_hostByIpv4.Count < 2048) _hostByIpv4[ipBe] = allHost;
                            if (isGgcDns && _dnsGgcIps.Count < 2048)
                            {
                                _dnsGgcIps[ipBe] = ggcExp;
                                RegisterLocalGgcIp(ipBe);
                            }
                        }
                    }
                    uint[] ansIps;
                    if (_dns.TryExtractIpv4Answers(buf, pkt.PayloadOffset, pkt.PayloadLen, out ansIps))
                    {
                        RecordIpv4Siblings(ansIps);
                        long nowTicks = DateTime.UtcNow.Ticks;
                        List<uint> healthy = null;
                        bool stripped = false;
                        for (int i = 0; i < ansIps.Length; i++)
                        {
                            if (IsBlackholedWithHealthySibling(ansIps[i], nowTicks))
                                stripped = true;
                            else
                            {
                                if (healthy == null) healthy = new List<uint>(ansIps.Length);
                                healthy.Add(ansIps[i]);
                            }
                        }
                        if (stripped && healthy != null && healthy.Count > 0)
                        {
                            byte[] filtWire = LocalAuthDns.BuildFilteredIpv4ReplyWire(buf, pkt.PayloadOffset, pkt.PayloadLen, healthy.ToArray());
                            byte[] filtPkt = null;
                            if (filtWire != null)
                            {
                                if (pkt.IsIPv6 && len >= 40)
                                {
                                    byte[] hdr40 = new byte[40];
                                    Buffer.BlockCopy(buf, 0, hdr40, 0, 40);
                                    filtPkt = DesyncBuilder.BuildIpv6UdpDnsPacket(hdr40, pkt, filtWire);
                                }
                                else if (!pkt.IsIPv6)
                                {
                                    filtPkt = DesyncBuilder.BuildIpv4UdpDnsPacket(pkt.IPv4Src, pkt.IPv4Dst, pkt.SrcPort, pkt.DstPort, filtWire);
                                }
                            }
                            if (filtPkt != null)
                            {
                                InjectInbound(h, filtPkt, filtPkt.Length, ref addr, pkt.IsIPv6);
                                if (pkt.IsIPv6) Interlocked.Increment(ref _nsdiRescuedV6);
                                else Interlocked.Increment(ref _nsdiRescuedV4);
                                continue;
                            }
                        }
                    }
                    SendRaw(h, buf, recvLen, ref addr);
                    continue;
                }

                var q = _dnsQueue;
                if (q != null && !q.IsAddingCompleted && q.Count < 250)
                {
                    byte[] copy = new byte[pkt.PayloadLen];
                    Buffer.BlockCopy(buf, pkt.PayloadOffset, copy, 0, pkt.PayloadLen);
                    byte[] origHdr = null;
                    if (pkt.IsIPv6)
                    {
                        origHdr = new byte[40];
                        Buffer.BlockCopy(buf, 0, origHdr, 0, 40);
                    }
                    var item = new DnsRescueItem
                    {
                        IsIPv6 = pkt.IsIPv6,
                        IsSilentTimeout = false,
                        DnsWire = copy,
                        OrigHdr = origHdr,
                        OrigPkt = pkt,
                        ServerIp = pkt.IPv4Src,
                        ClientIp = pkt.IPv4Dst,
                        ServerPort = pkt.SrcPort,
                        ClientPort = pkt.DstPort,
                        NetworkIfIdx = addr.NetworkIfIdx,
                        NetworkSubIfIdx = addr.NetworkSubIfIdx,
                        ArrivalSw = Stopwatch.GetTimestamp()
                    };
                    try { q.Add(item); } catch { }
                }
            }
        }

        private void DnsRescueWorker()
        {
            while (_running)
            {
                var q = _dnsQueue;
                if (q == null) break;
                DnsRescueItem item;
                try
                {
                    if (!q.TryTake(out item, 500)) continue;
                }
                catch { break; }
                if (item == null || ElapsedMs(item.ArrivalSw, Stopwatch.GetTimestamp()) > 4500) continue;

                try
                {
                    byte[] wire;
                    bool isPassBack = false;
                    if (item.IsSilentTimeout)
                    {
                        wire = _dns.ResolveQueryToWire(item.DnsWire, 4000);
                        if (wire == null || wire.Length < 12) continue;
                    }
                    else
                    {
                        bool confirmedRealNx;
                        wire = _dns.ResolvePoisonedToWire(item.DnsWire, 4000, out confirmedRealNx);
                        if (wire == null || wire.Length < 12)
                        {
                            // Pass back confirmed authoritative NXDOMAIN or any googlevideo.com NXDOMAIN so Chrome never hangs 20s.
                            if (confirmedRealNx || LocalAuthDns.IsGoogleVideoNxdomain(item.DnsWire))
                            {
                                wire = item.DnsWire;
                                isPassBack = true;
                            }
                            else
                            {
                                continue;
                            }
                        }
                    }
                    IntPtr h = _hDns;
                    if (!IsValidHandle(h)) continue;

                    byte[] pkt = item.IsIPv6
                        ? (item.IsSilentTimeout
                            ? DesyncBuilder.BuildIpv6UdpDnsReplyFromQuery(item.OrigHdr, item.OrigPkt, wire)
                            : DesyncBuilder.BuildIpv6UdpDnsPacket(item.OrigHdr, item.OrigPkt, wire))
                        : DesyncBuilder.BuildIpv4UdpDnsPacket(item.ServerIp, item.ClientIp, item.ServerPort, item.ClientPort, wire);
                    if (pkt == null) continue;

                    WinDivertAddress a = new WinDivertAddress();
                    a.Outbound = false;
                    a.Impostor = true;
                    a.IPv6 = item.IsIPv6;
                    a.IPChecksum = true;
                    a.UDPChecksum = true;
                    a.NetworkIfIdx = item.NetworkIfIdx;
                    a.NetworkSubIfIdx = item.NetworkSubIfIdx;
                    uint sent;
                    if (WinDivertNative.WinDivertSend(h, pkt, (uint)pkt.Length, out sent, ref a) && !isPassBack)
                    {
                        if (item.IsIPv6) Interlocked.Increment(ref _nsdiRescuedV6);
                        else Interlocked.Increment(ref _nsdiRescuedV4);
                    }
                }
                catch { }
            }
        }

        // ---------------- Timers, ECMP Rehash, Reaper, Symbiosis ----------------

        private void OnDeadlineTick()
        {
            if (!_running || _l4Paused || _vpnSymbiosisPaused) return;
            if (Interlocked.CompareExchange(ref _deadlineRunning, 1, 0) != 0) return;
            try
            {
                long nowSw = Stopwatch.GetTimestamp();
            foreach (var kv in _flows)
            {
                FlowTrack ft = kv.Value;
                if (ft == null) continue;
                if (!Monitor.TryEnter(ft.Sync, 1)) continue;
                try
                {
                    if (ft.VerifiedWin || ft.IsRacerChild) continue;

                    // Automatic runtime SYN-blackhole detection for ANY subdomain/www.<apex> host on any ISP.
                    if (!ft.IsIPv6 && ft.SynAckTtl == 0 && ft.ServerNextSeq == 0 && !ft.SynBlackholeChecked &&
                        ElapsedMs(ft.CreatedSw, nowSw) >= 900)
                    {
                        ft.SynBlackholeChecked = true;
                        uint deadCand = ft.DstIpV4;
                        if (deadCand != 0 && !IpUtil.IsPrivateOrLoopback(deadCand) &&
                            !IpUtil.IsGoogleVideoIp(deadCand) && !IpUtil.IsGoogleFrontendIp(deadCand) &&
                            !IpUtil.IsTelegramDcIpv4(deadCand) && !_synBlackholeEdgeMap.ContainsKey(deadCand))
                        {
                            int noAcks = _synNoAckCount.AddOrUpdate(deadCand, 1, (_, c) => c < 1000 ? c + 1 : c);
                            string ownerHost;
                            string apexCheck;
                            if (_dns != null && _hostByIpv4.TryGetValue(deadCand, out ownerHost) &&
                                LocalAuthDns.TryGetParentApexHost(ownerHost, out apexCheck))
                            {
                                int minNoAcks = IpUtil.IsTargetBlockedDomain(ownerHost) ? 1 : 2;
                                if (noAcks >= minNoAcks)
                                {
                                long nowTicks = DateTime.UtcNow.Ticks;
                                long lastTry;
                                if (!_synProbeInFlight.TryGetValue(deadCand, out lastTry) || lastTry < nowTicks)
                                {
                                    _synProbeInFlight[deadCand] = nowTicks + TimeSpan.FromSeconds(60).Ticks;
                                    string capturedHost = ownerHost;
                                    uint capturedDead = deadCand;
                                    Task.Run(() =>
                                    {
                                        try
                                        {
                                            System.Net.IPAddress healthyEdge;
                                            if (_dns.TryDiscoverHealthyApexEdge(capturedHost, capturedDead, out healthyEdge) && healthyEdge != null)
                                            {
                                                byte[] hb = healthyEdge.GetAddressBytes();
                                                if (hb.Length == 4)
                                                    RegisterSynBlackholeEdgeRedirect(capturedHost, capturedDead, IpUtil.ToUInt32Be(hb, 0));
                                            }
                                        }
                                        catch { }
                                    });
                                }
                                }
                            }
                        }
                    }

                    if (ft.DesyncActive)
                    {
                        bool isGgc = IsGgcFlow(ft);
                        long silentMs = ElapsedMs(ft.LastAttemptSw, nowSw);

                        // Adaptive RTT Fast-Race Re-Emit: avoids false-positive retries on distant 250ms servers
                        // while still rotating quickly on local caches (Seg 1 + PQ Seg 2!).
                        if (!ft.VerifiedWin && ft.SavedChBuf != null && ft.SavedChLen > 0 &&
                            ft.RaceReemits < 2 && silentMs >= ComputeFastRaceGapMs(ft.TcpRttMs))
                        {
                            if (!ft.SubnetDropRecorded)
                            {
                                ft.SubnetDropRecorded = true;
                                _bandit.RecordTcpOutcomeByKey(ft.Slash24Key(), ft.Strat, false, true, isGgc);
                            }
                            ft.AttemptIdx++;
                            ft.RaceReemits++;
                            ft.LastAttemptSw = nowSw;
                            IntPtr hMainRace = _hMain;
                            ParsedPacket savedPkt;
                            if (IsValidHandle(hMainRace) && ParsedPacket.TryParse(ft.SavedChBuf, ft.SavedChLen, out savedPkt))
                            {
                                WinDivertAddress savedAddr = ft.SavedChAddr;
                                if (EmitFreshDesync(hMainRace, ft.SavedChBuf, ft.SavedChLen, savedPkt, ft, ft.AttemptIdx, ref savedAddr))
                                    EmitSavedContinuations(hMainRace, ft);
                                Interlocked.Increment(ref _retransRotations);
                            }
                            if (ft.RaceReemits >= 2)
                            {
                                ft.SavedChBuf = null;
                                ft.SavedChLen = 0;
                                ft.SavedContSegs = null;
                            }
                            continue;
                        }

                        if (silentMs >= ShTimeoutMs && ft.LastDropCountedAttempt < ft.AttemptIdx)
                        {
                            ft.LastDropCountedAttempt = ft.AttemptIdx;
                            if (!ft.SubnetDropRecorded)
                            {
                                ft.SubnetDropRecorded = true;
                                _bandit.RecordTcpOutcomeByKey(ft.Slash24Key(), ft.Strat, false, true, isGgc);
                            }
                        }

                        bool ecmpEligible = ft.AttemptIdx >= 2;
                        if (_config.EnableEcmpRehash && !ft.EcmpRehashSent && ecmpEligible &&
                            ft.ServerNextSeq != 0 && ft.ClientNextSeq != 0)
                        {
                            bool isBlocked = !string.IsNullOrEmpty(ft.Sni) &&
                                             (IpUtil.IsTargetBlockedDomain(ft.Sni) || _escalatedHosts.ContainsKey(ft.Sni));
                            long threshold = isGgc ? EcmpGgcSilenceMs : (isBlocked ? EcmpBlockedSilenceMs : EcmpGeneralSilenceMs);
                            if (silentMs >= threshold)
                            {
                                if (!ft.SubnetDropRecorded)
                                {
                                    ft.SubnetDropRecorded = true;
                                    _bandit.RecordTcpOutcomeByKey(ft.Slash24Key(), ft.Strat, false, true, isGgc);
                                }
                                IpKey rateKey = ft.IsIPv6 ? new IpKey(ft.DstHi, ft.DstLo) : new IpKey(ft.DstIpV4);
                                if (TryConsumeEcmpRateToken(rateKey, nowSw))
                                {
                                    byte[] rst = DesyncBuilder.BuildInboundTcpRstForFlow(
                                        ft.IsIPv6, ft.LocalV4, ft.DstIpV4,
                                        ft.LocalHi, ft.LocalLo, ft.DstHi, ft.DstLo,
                                        ft.LocalPort, ft.RemotePort,
                                        ft.ServerNextSeq, ft.ClientNextSeq);
                                    IntPtr hMain = _hMain;
                                    if (rst != null && IsValidHandle(hMain))
                                    {
                                        WinDivertAddress a = new WinDivertAddress();
                                        a.Outbound = false;
                                        a.Impostor = true;
                                        a.IPv6 = ft.IsIPv6;
                                        a.IPChecksum = true;
                                        a.TCPChecksum = true;
                                        a.NetworkIfIdx = ft.NetworkIfIdx;
                                        a.NetworkSubIfIdx = ft.NetworkSubIfIdx;
                                        uint sent;
                                        WinDivertNative.WinDivertSend(hMain, rst, (uint)rst.Length, out sent, ref a);
                                        ft.EcmpRehashSent = true;
                                        Interlocked.Increment(ref _ecmpRehashes);
                                        if (!ft.IsIPv6 && isGgc && !IpUtil.IsGoogleVideoIp(ft.DstIpV4))
                                            PromoteAccelIp(ft.DstIpV4);
                                        if (!ft.IsIPv6 && !isGgc)
                                            RecordSilentFail(ft.DstIpV4, DateTime.UtcNow.Ticks);
                                    }
                                }
                            }
                        }
                    }
                    else if (ft.PlainPending && ElapsedMs(ft.LastAttemptSw, nowSw) >= PlainFirstTimeoutMs)
                    {
                        ft.PlainPending = false;
                        ft.DesyncActive = true;
                        ft.AttemptIdx = -1;
                        ft.LastDropCountedAttempt = 0;
                        if (!string.IsNullOrEmpty(ft.Sni) && !IpUtil.IsPureDomesticOrSkipForDesync(ft.Sni) &&
                            _escalatedHosts.TryAdd(ft.Sni, DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(30).Ticks))
                        {
                            Interlocked.Increment(ref _escalatedDomains);
                        }
                    }
                }
                finally { Monitor.Exit(ft.Sync); }
            }

            // Sweep silently dropped outbound DNS queries (zero inbound reply after SilentDnsTimeoutMs).
            var dq = _dnsQueue;
            if (dq != null && !dq.IsAddingCompleted && !_pendingDnsQueries.IsEmpty)
            {
                foreach (var kv in _pendingDnsQueries)
                {
                    PendingDnsQuery pq = kv.Value;
                    if (pq == null)
                    {
                        PendingDnsQuery ig;
                        _pendingDnsQueries.TryRemove(kv.Key, out ig);
                        continue;
                    }
                    if (ElapsedMs(pq.SentSw, nowSw) < SilentDnsTimeoutMs) continue;
                    PendingDnsQuery removed;
                    if (_pendingDnsQueries.TryRemove(kv.Key, out removed) && removed != null && dq.Count < 250)
                    {
                        try
                        {
                            dq.Add(new DnsRescueItem
                            {
                                IsIPv6 = removed.IsIPv6,
                                IsSilentTimeout = true,
                                DnsWire = removed.QueryWire,
                                OrigHdr = removed.OrigHdr,
                                OrigPkt = removed.OrigPkt,
                                ServerIp = removed.ServerIp,
                                ClientIp = removed.ClientIp,
                                ServerPort = removed.ServerPort,
                                ClientPort = removed.ClientPort,
                                NetworkIfIdx = removed.NetworkIfIdx,
                                NetworkSubIfIdx = removed.NetworkSubIfIdx,
                                ArrivalSw = nowSw
                            });
                        }
                        catch { }
                    }
                }
            }
            }
            finally { Interlocked.Exchange(ref _deadlineRunning, 0); }
        }

        private bool TryConsumeEcmpRateToken(IpKey ipKey, long nowSw)
        {
            EcmpRateBucket bucket = _ecmpRateByIp.GetOrAdd(ipKey, _ => new EcmpRateBucket { WindowStartSw = nowSw });
            lock (bucket)
            {
                if (ElapsedMs(bucket.WindowStartSw, nowSw) >= 1000)
                {
                    bucket.WindowStartSw = nowSw;
                    bucket.Count = 0;
                }
                if (bucket.Count >= EcmpMaxPerIpPerSec) return false;
                bucket.Count++;
                return true;
            }
        }

        private void RunReaper()
        {
            if (!_running) return;
            if (Interlocked.CompareExchange(ref _reaperRunning, 1, 0) != 0) return;
            try
            {
            long nowSw = Stopwatch.GetTimestamp();
            long nowTicks = DateTime.UtcNow.Ticks;

            foreach (var kv in _flows)
            {
                FlowTrack ft = kv.Value;
                if (ft == null) continue;
                long idleMs;
                lock (ft.Sync)
                {
                    idleMs = ElapsedMs(ft.LastSeenSw, nowSw);
                    if (ft.SavedChBuf != null && ElapsedMs(ft.CreatedSw, nowSw) > 5000)
                    {
                        ft.SavedChBuf = null;
                        ft.SavedChLen = 0;
                        ft.SavedContSegs = null;
                    }
                }
                if (idleMs > 60000 || (ft.VerifiedWin && idleMs > 2000))
                {
                    FlowTrack rem;
                    if (_flows.TryRemove(kv.Key, out rem) && rem != null)
                    {
                        lock (rem.Sync) SetPendingHelloEndSeq(rem, 0);
                    }
                }
            }

            if (_flows.Count > MaxTrackedFlows)
            {
                foreach (var kv in _flows)
                {
                    FlowTrack rem;
                    if (_flows.TryRemove(kv.Key, out rem) && rem != null)
                    {
                        lock (rem.Sync) SetPendingHelloEndSeq(rem, 0);
                    }
                    if (_flows.Count <= MaxTrackedFlows / 2) break;
                }
            }

            _bandit.PruneStaleEntries();
            foreach (var kv in _dnsGgcIps)
            {
                if (kv.Value < nowTicks) { long ig; _dnsGgcIps.TryRemove(kv.Key, out ig); }
            }
            bool accelExpired = false;
            foreach (var kv in _localGgcIps)
            {
                if (kv.Value < nowTicks) { long ig; if (_localGgcIps.TryRemove(kv.Key, out ig)) accelExpired = true; }
            }
            foreach (var kv in _promotedAccelIps)
            {
                if (kv.Value < nowTicks) { long ig; if (_promotedAccelIps.TryRemove(kv.Key, out ig)) accelExpired = true; }
            }
            if (accelExpired && _running && IsValidHandle(_hGgc))
                HotSwapGgcPlane();

            PruneLongDict(_cleanHostsByName, nowTicks);
            PruneLongDict(_escalatedHosts, nowTicks);
            PruneLongDict(_cleanDisorderHosts, nowTicks);
            PruneTelegramNatTable();
            PruneGgcNatTable();

            foreach (var kv in _pendingDnsQueries)
            {
                if (kv.Value == null || ElapsedMs(kv.Value.SentSw, nowSw) > 5000)
                {
                    PendingDnsQuery ig;
                    _pendingDnsQueries.TryRemove(kv.Key, out ig);
                }
            }
            foreach (var kv in _blackholedIpv4)
            {
                if (kv.Value < nowTicks)
                {
                    long ig;
                    _blackholedIpv4.TryRemove(kv.Key, out ig);
                }
            }
            if (_ipv4Siblings.Count > 2048)
            {
                foreach (var kv in _ipv4Siblings)
                {
                    uint[] ig;
                    _ipv4Siblings.TryRemove(kv.Key, out ig);
                    if (_ipv4Siblings.Count < 1536) break;
                }
            }
            if (_ipVerifiedWins.Count > 2048)
            {
                foreach (var kv in _ipVerifiedWins)
                {
                    int ig;
                    _ipVerifiedWins.TryRemove(kv.Key, out ig);
                    if (_ipVerifiedWins.Count < 1536) break;
                }
            }
            if (_ipSilentFails.Count > 2048)
            {
                foreach (var kv in _ipSilentFails)
                {
                    int ig;
                    _ipSilentFails.TryRemove(kv.Key, out ig);
                    if (_ipSilentFails.Count < 1536) break;
                }
            }
            if (_hostByIpv4.Count > 2048)
            {
                foreach (var kv in _hostByIpv4)
                {
                    string ig;
                    _hostByIpv4.TryRemove(kv.Key, out ig);
                    if (_hostByIpv4.Count < 1536) break;
                }
            }
            if (_synNoAckCount.Count > 1024)
            {
                foreach (var kv in _synNoAckCount)
                {
                    int ig;
                    _synNoAckCount.TryRemove(kv.Key, out ig);
                    if (_synNoAckCount.Count < 512) break;
                }
            }
            foreach (var kv in _synProbeInFlight)
            {
                if (kv.Value < nowTicks)
                {
                    long ig;
                    _synProbeInFlight.TryRemove(kv.Key, out ig);
                }
            }

            if (_synAckTtlByIp.Count > 2048)
            {
                foreach (var kv in _synAckTtlByIp)
                {
                    long ig;
                    _synAckTtlByIp.TryRemove(kv.Key, out ig);
                    if (_synAckTtlByIp.Count < 1500) break;
                }
            }
            if (_ecmpRateByIp.Count > 1024)
            {
                foreach (var kv in _ecmpRateByIp)
                {
                    EcmpRateBucket ig;
                    _ecmpRateByIp.TryRemove(kv.Key, out ig);
                    if (_ecmpRateByIp.Count < 512) break;
                }
            }

            foreach (var kv in _quicWatch)
            {
                QuicIpWatch qw = kv.Value;
                if (qw == null) { QuicIpWatch ig; _quicWatch.TryRemove(kv.Key, out ig); continue; }
                bool stale;
                lock (qw) stale = ElapsedMs(qw.LastInitialSw, nowSw) > 300000 && qw.BlockedUntilSw < nowSw;
                if (stale) { QuicIpWatch ig; _quicWatch.TryRemove(kv.Key, out ig); }
            }
            if (_quicWatch.Count > 1024)
            {
                foreach (var kv in _quicWatch)
                {
                    QuicIpWatch ig;
                    _quicWatch.TryRemove(kv.Key, out ig);
                    if (_quicWatch.Count <= 512) break;
                }
            }

            RefreshNetworkState(logTransition: true);
            }
            finally { Interlocked.Exchange(ref _reaperRunning, 0); }
        }

        private static void PruneLongDict(ConcurrentDictionary<string, long> dict, long nowTicks)
        {
            foreach (var kv in dict)
                if (kv.Value < nowTicks) { long ig; dict.TryRemove(kv.Key, out ig); }
        }

        private void HookNetworkEvents()
        {
            if (_netEventsHooked) return;
            try
            {
                NetworkChange.NetworkAddressChanged += OnNetworkChanged;
                NetworkChange.NetworkAvailabilityChanged += OnNetworkChanged;
                _netEventsHooked = true;
            }
            catch { }
        }

        private void UnhookNetworkEvents()
        {
            if (!_netEventsHooked) return;
            try
            {
                NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
                NetworkChange.NetworkAvailabilityChanged -= OnNetworkChanged;
            }
            catch { }
            _netEventsHooked = false;
        }

        private void OnNetworkChanged(object sender, EventArgs e)
        {
            if (!_running) return;
            ThreadPool.QueueUserWorkItem(_ => RefreshNetworkState(logTransition: true));
        }

        private void RefreshNetworkState(bool logTransition)
        {
            var nextVirt = new Dictionary<uint, byte>();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    string desc = ((ni.Name ?? "") + " " + (ni.Description ?? "")).ToLowerInvariant();
                    bool virt = ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                                ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
                                desc.Contains("wintun") || desc.Contains("tap") || desc.Contains("radmin") ||
                                desc.Contains("wireguard") || desc.Contains("netpulse") || desc.Contains("tunnel") ||
                                desc.Contains("hyper-v") || desc.Contains("vethernet") || desc.Contains("hamachi") ||
                                desc.Contains("tailscale") || desc.Contains("zerotier") || desc.Contains("openvpn") ||
                                desc.Contains("warp") || desc.Contains("awg") || desc.Contains("virtualbox") ||
                                desc.Contains("vbox") || desc.Contains("vmware") || desc.Contains("wsl") || desc.Contains("rvnet");
                    if (!virt) continue;
                    try
                    {
                        var props = ni.GetIPProperties();
                        if (props == null) continue;
                        var p4 = props.GetIPv4Properties();
                        if (p4 != null && p4.Index > 0) nextVirt[(uint)p4.Index] = 1;
                        var p6 = props.GetIPv6Properties();
                        if (p6 != null && p6.Index > 0) nextVirt[(uint)p6.Index] = 1;
                    }
                    catch { }
                }
            }
            catch { }
            _virtualIfIndices = nextVirt;

            string vpnName = "";
            bool fullVpn = false;
            try { fullVpn = NetTuner.DetectFullTunnelVpn(out vpnName); } catch { }
            bool prev = _vpnSymbiosisPaused;
            _vpnSymbiosisName = fullVpn ? (vpnName ?? "") : "";
            _vpnSymbiosisPaused = fullVpn;

            if (logTransition && prev != fullVpn)
            {
                _pendingDnsQueries.Clear();
                _ipv4Siblings.Clear();
                _blackholedIpv4.Clear();
                _ipVerifiedWins.Clear();
                _ipSilentFails.Clear();
                if (fullVpn)
                {
                    _flows.Clear();
                    _quicWatch.Clear();
                    RingLog.Info("VPN Symbiosis: активен full-tunnel VPN (" + _vpnSymbiosisName + ") — L4/NAT/DNS временно на паузе");
                }
                else
                {
                    RingLog.Info("VPN Symbiosis: VPN отключён — L4/NAT/DNS автоматически возобновлены");
                }
            }
        }

        // ---------------- Native send helpers ----------------

        private static void SendEmissions(IntPtr h, List<PacketEmission> emissions, ref WinDivertAddress baseAddr)
        {
            if (emissions == null || emissions.Count == 0 || !IsValidHandle(h)) return;
            for (int i = 0; i < emissions.Count; i++)
            {
                PacketEmission e = emissions[i];
                if (e == null || e.Data == null || e.Length <= 0) continue;
                WinDivertAddress a = baseAddr;
                a.Impostor = true;
                // WinDivert 2.2: 1 = checksum bytes already finalized (never recalculate or fix deliberate bad QUIC checksums).
                a.IPChecksum = true;
                a.TCPChecksum = true;
                a.UDPChecksum = true;
                uint sent;
                WinDivertNative.WinDivertSend(h, e.Data, (uint)e.Length, out sent, ref a);
            }
        }

        private static void InjectInbound(IntPtr h, byte[] data, int len, ref WinDivertAddress baseAddr, bool isIPv6)
        {
            if (!IsValidHandle(h) || data == null || len <= 0) return;
            WinDivertAddress a = baseAddr;
            a.Outbound = false;
            a.Impostor = true;
            a.IPv6 = isIPv6;
            a.IPChecksum = true;
            a.TCPChecksum = true;
            a.UDPChecksum = true;
            uint sent;
            WinDivertNative.WinDivertSend(h, data, (uint)len, out sent, ref a);
        }

        private static void SendRaw(IntPtr h, byte[] buf, uint len, ref WinDivertAddress addr)
        {
            if (!IsValidHandle(h) || len == 0) return;
            uint sent;
            WinDivertNative.WinDivertSend(h, buf, len, out sent, ref addr);
        }

        private static void ConfigureQueues(IntPtr h, ulong qLen, ulong qTimeMs, ulong qSize)
        {
            try { WinDivertNative.WinDivertSetParam(h, (int)WinDivertParam.QueueLength, qLen); } catch { }
            try { WinDivertNative.WinDivertSetParam(h, (int)WinDivertParam.QueueTime, qTimeMs); } catch { }
            try { WinDivertNative.WinDivertSetParam(h, (int)WinDivertParam.QueueSize, qSize); } catch { }
        }

        private static void ShutdownHandle(ref IntPtr hField, ref Thread tField)
        {
            IntPtr h = Interlocked.Exchange(ref hField, IntPtr.Zero);
            Thread t = Interlocked.Exchange(ref tField, null);
            if (IsValidHandle(h))
            {
                try { WinDivertNative.WinDivertShutdown(h, (int)WinDivertShutdownHow.Both); } catch { }
                bool exited = true;
                if (t != null)
                {
                    try { if (!t.Join(1500)) exited = false; } catch { exited = false; }
                }
                if (exited) { try { WinDivertNative.WinDivertClose(h); } catch { } }
            }
        }

        private static bool IsValidHandle(IntPtr h)
        {
            return h != IntPtr.Zero && h != WinDivertNative.InvalidHandleValue;
        }
    }
}
