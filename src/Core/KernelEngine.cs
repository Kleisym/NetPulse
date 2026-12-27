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
        private const ulong QueueTimeTgMs = 500;
        private const ulong QueueSizeTg = 33554432;
        private const ulong QueueLenDns = 2048;
        private const ulong QueueTimeDnsMs = 100;
        private const ulong QueueSizeDns = 2097152;

        internal const long ShTimeoutMs = 650;
        internal const long PlainFirstTimeoutMs = 450;
        internal const long FastRaceGapMs = 300;
        internal const long FastRaceMinGapMs = 260;
        internal const long FastRaceMaxGapMs = 700;
        internal const long RetransMinGapMs = 180;
        internal const long RstShieldWindowMs = 4500;
        internal const long MaxFlowRetransAgeMs = 12000;
        internal const long EcmpGgcSilenceMs = 350;
        internal const long EcmpBlockedSilenceMs = 1050;
        internal const long EcmpGeneralSilenceMs = 1100;
        internal const int EcmpMaxPerIpPerSec = 64;
        internal const long QuicFallbackSilenceMs = 350;
        internal const long QuicBlockDurationSec = 180;
        internal const long SilentDnsTimeoutMs = 850;
        internal const long SilentDnsTargetTimeoutMs = 180;
        internal const int DeadIpBlackholeMinutes = 10;
        internal const int DeadIpFailThreshold = 2;
        internal const int MaxInboundNatTcpPayload = 1460;
        internal const int TelegramNatIdleEvictionMinutes = 45;
        internal const int TelegramNatFinGraceSeconds = 30;
        internal const int MaxTrackedFlows = 8192;
        private const int MaxLocalGgcIps = 16;
        private const int MaxPromotedAccelIps = 12;
        private const int MaxFilterExtraIps = 32;
        private const int RecvBatchAddrs = 64;
        private const int NatBatchMaxSegs = 96;
        private const int MaxPacketBuf = 131072;
        private static readonly double TicksToUsX100 = 100000000.0 / Stopwatch.Frequency;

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
                "(tcp.PayloadLength >= 6 and tcp.Payload[1] == 0x03 and (" +
                    "(tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x02) or " +
                    "(tcp.Payload[0] == 0x14 and tcp.PayloadLength >= 12) or " +
                    "(tcp.Payload[0] == 0x15 and tcp.PayloadLength >= 7 and tcp.Payload[5] == 2)))))" +
            " or " +
            "(outbound and ((ip and ip.TTL != 117 and " + PublicIpv4Dst + ") or (ipv6 and ipv6.HopLimit != 117 and " + PublicIpv6Dst + ")) and (" +
                "(tcp and " + HttpsDstPorts + " and (" +
                    "(tcp.Syn and !tcp.Ack) or " +
                    "(tcp.PayloadLength >= 6 and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01) or " +
                    "(tcp.Psh and tcp.PayloadLength >= 1 and tcp.PayloadLength <= 1460 and tcp.Payload[0] != 0x17)))" +
                " or " +
                "(tcp and (tcp.DstPort == 80 or tcp.DstPort == 8080 or tcp.DstPort == 8880) and tcp.PayloadLength >= 16 and tcp.PayloadLength <= 1460 and " +
                    "(tcp.Payload[0] == 0x47 or tcp.Payload[0] == 0x50 or tcp.Payload[0] == 0x48 or tcp.Payload[0] == 0x44 or tcp.Payload[0] == 0x4F))" +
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
            return BuildCombinedGgcFilterCore(ggcPort, extraIpsBe, 0);
        }

        internal static string BuildGgcOutFilterForTest(int ggcPort, uint[] extraIpsBe)
        {
            return BuildCombinedGgcFilterCore(ggcPort, extraIpsBe, 1);
        }

        internal static string BuildGgcInFilterForTest(int ggcPort)
        {
            return BuildCombinedGgcFilterCore(ggcPort, null, 2);
        }

        private static string BuildCombinedGgcFilterCore(int ggcPort, uint[] extraIpsBe, int splitMode)
        {
            // splitMode: 0 = combined (tests), 1 = outbound client->GGC/redirect (all lengths incl. LSOv2), 2 = bridge reply (:ggcPort->client)
            if (splitMode == 2)
                return "!loopback and !impostor and !fragment and outbound and ip and tcp and tcp.SrcPort == " + ggcPort;

            var sb = new StringBuilder(576);
            sb.Append("!loopback and !impostor and !fragment and (");
            sb.Append("(outbound and ip and ip.TTL != 117 and ip.TTL != 118 and ip.TTL != 119 and ip.TTL != 120 and ip.TTL != 121 and ip.TTL != 122 and tcp and tcp.DstPort == 443 and (");
            sb.Append("(ip.DstAddr >= 74.125.0.0 and ip.DstAddr <= 74.125.255.255) or ");
            sb.Append("(ip.DstAddr >= 173.194.0.0 and ip.DstAddr <= 173.194.219.255) or ");
            sb.Append("(ip.DstAddr >= 173.194.224.0 and ip.DstAddr <= 173.194.255.255) or ");
            sb.Append("(ip.DstAddr >= 209.85.128.0 and ip.DstAddr <= 209.85.255.255) or ");
            sb.Append("(ip.DstAddr >= 87.245.192.0 and ip.DstAddr <= 87.245.255.255)");
            if (extraIpsBe != null)
            {
                int added = 0;
                for (int i = 0; i < extraIpsBe.Length && added < MaxFilterExtraIps; i++)
                {
                    if (extraIpsBe[i] == 0) continue;
                    sb.Append(" or ip.DstAddr == ").Append(IpUtil.FormatIpv4Be(extraIpsBe[i]));
                    added++;
                }
            }
            if (splitMode == 0)
                sb.Append(")) or (outbound and ip and tcp and tcp.SrcPort == ").Append(ggcPort).Append("))");
            else
                sb.Append(")))");
            return sb.ToString();
        }

        internal static string BuildEdgeRedirectFilter(uint[] deadIpsBe)
        {
            if (deadIpsBe == null || deadIpsBe.Length == 0) return "";
            var sb = new StringBuilder(256);
            sb.Append("!loopback and !impostor and !fragment and outbound and ip and ip.TTL != 117 and ip.TTL != 118 and ip.TTL != 119 and ip.TTL != 120 and ip.TTL != 121 and ip.TTL != 122 and tcp and tcp.DstPort == 443 and (");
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
            public bool SynAckReceived;
            public TcpStrategyId Strat = TcpStrategyId.PlainPassthrough;
            public TcpStrategyId FirstAttemptStrat = TcpStrategyId.PlainPassthrough;
            public bool DesyncActive;
            public bool PlainPending;
            public volatile bool VerifiedWin;
            public bool EcmpRehashSent;
            public bool EscalationRecorded;
            public bool SubnetDropRecorded;
            public bool IsRacerChild;
            public bool SniCompleteInSeg1;
            public bool SynBlackholeChecked;
            public int AttemptIdx;
            public int LastDropCountedAttempt = -1;
            public byte[] SavedChBuf;
            public int SavedChLen;
            public WinDivertAddress SavedChAddr;
            public List<SavedContSeg> SavedContSegs;
            public int RaceReemits;
            public long RaceReemitSw;
            public long CreatedSw;
            public long LastAttemptSw;
            public long LastSeenSw;
            public long TcpRttMs;
            public long ShieldedRstCount;
            public uint LastSeg2Seq;
            public long LastSeg2Sw;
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
            public bool IsTargetBlocked;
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

        private sealed class HostCacheEntry
        {
            public string Host;
            public long ExpiresTicks;
        }

        private sealed class SiblingsCacheEntry
        {
            public uint[] Ips;
            public long ExpiresTicks;
        }

        private sealed class TtlCacheEntry
        {
            public byte Ttl;
            public long ExpiresTicks;
        }

        private sealed class WinCacheEntry
        {
            public int Count;
            public long LastTicks;
        }

        private readonly ConcurrentDictionary<FlowKeyUnified, FlowTrack> _flows = new ConcurrentDictionary<FlowKeyUnified, FlowTrack>();
        private readonly ConcurrentDictionary<FlowKeyUnified, FlowTrack> _pendingFlows = new ConcurrentDictionary<FlowKeyUnified, FlowTrack>();
        private readonly ConcurrentDictionary<string, long> _escalatedHosts = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, long> _cleanDisorderHosts = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<IpKey, TtlCacheEntry> _synAckTtlByIp = new ConcurrentDictionary<IpKey, TtlCacheEntry>();
        private readonly ConcurrentDictionary<IpKey, QuicIpWatch> _quicWatch = new ConcurrentDictionary<IpKey, QuicIpWatch>();
        private readonly ConcurrentDictionary<IpKey, EcmpRateBucket> _ecmpRateByIp = new ConcurrentDictionary<IpKey, EcmpRateBucket>();
        private readonly ConcurrentDictionary<TelegramNatKey, TelegramNatEntry> _tgNatTable = new ConcurrentDictionary<TelegramNatKey, TelegramNatEntry>();
        private readonly ConcurrentDictionary<TelegramNatKey, TelegramNatEntry> _ggcNatTable = new ConcurrentDictionary<TelegramNatKey, TelegramNatEntry>();
        private readonly ConcurrentDictionary<DnsPendingKey, PendingDnsQuery> _pendingDnsQueries = new ConcurrentDictionary<DnsPendingKey, PendingDnsQuery>();
        private readonly ConcurrentDictionary<uint, SiblingsCacheEntry> _ipv4Siblings = new ConcurrentDictionary<uint, SiblingsCacheEntry>();
        private readonly ConcurrentDictionary<uint, long> _blackholedIpv4 = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, WinCacheEntry> _ipVerifiedWins = new ConcurrentDictionary<uint, WinCacheEntry>();
        private readonly ConcurrentDictionary<uint, int> _ipSilentFails = new ConcurrentDictionary<uint, int>();
        private const int MaxNonGgcSkippedFlows = 4096;
        private readonly ConcurrentDictionary<FlowKeyUnified, long> _nonGgcSkippedFlows = new ConcurrentDictionary<FlowKeyUnified, long>();
        private readonly ConcurrentDictionary<uint, uint> _synBlackholeEdgeMap = new ConcurrentDictionary<uint, uint>();
        private readonly ConcurrentDictionary<uint, string> _synBlackholeLabels = new ConcurrentDictionary<uint, string>();
        private readonly ConcurrentDictionary<uint, long> _synBlackholeExpires = new ConcurrentDictionary<uint, long>();

        [ThreadStatic]
        private static byte[] t_emitBatchBuf;

        [ThreadStatic]
        private static WinDivertAddress[] t_emitBatchAddrs;

        [ThreadStatic]
        private static bool t_isMainThread;

        [ThreadStatic]
        private static long t_mainIoctlTicks;

        private int _kernelWarmupSamples;
        private volatile bool _netDirty;
        private volatile bool _hasGlobalIpv6;
        private long _lastNetRefreshSw;

        private static long _emitBatchSent;
        private static long _emitBatchFallback;

        private readonly ConcurrentDictionary<uint, HostCacheEntry> _hostByIpv4 = new ConcurrentDictionary<uint, HostCacheEntry>();
        private readonly ConcurrentDictionary<uint, long> _dnsGgcIps = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, long> _localGgcIps = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, long> _promotedAccelIps = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, int> _synNoAckCount = new ConcurrentDictionary<uint, int>();
        private readonly ConcurrentDictionary<uint, long> _synProbeInFlight = new ConcurrentDictionary<uint, long>();
        private volatile Dictionary<uint, byte> _virtualIfIndices = new Dictionary<uint, byte>();
        private readonly object _lifecycleLock = new object();
        private readonly object _edgeRedirectLock = new object();
        private volatile BlockingCollection<DnsRescueItem> _dnsQueue;
        private int _flowsCount;
        private int _tgNatCount;
        private int _ggcNatCount;
        private int _pendingDnsCount;
        private int _dnsGgcCount;
        private int _hostByIpv4Count;
        private int _activePqPending;
        private int _ggcHotSwapQueued;
        private string _lastNetSignature = "";
        private int _ggcPrio = 6;
        private int _deadlineRunning;
        private int _reaperRunning;

        private IntPtr _hMain = IntPtr.Zero;
        private IntPtr _hTelegram = IntPtr.Zero;
        private IntPtr _hGgc = IntPtr.Zero;
        private IntPtr _hGgcOut = IntPtr.Zero;
        private IntPtr _hDns = IntPtr.Zero;
        private Thread _tMain;
        private Thread _tTelegram;
        private Thread _tGgc;
        private Thread _tGgcOut;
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
                DesyncBuilder.WarmStaticTemplates();
                Interlocked.Exchange(ref _kernelWarmupSamples, 0);
                Interlocked.Exchange(ref _avgKernelUsX100, 0);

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
                IntPtr hGgcOut = IntPtr.Zero;
                int ggcPort = _config.GgcRacePort > 0 ? _config.GgcRacePort : 10811;
                _ggcPort = ggcPort;
                _ggcPrio = 6;
                if (_config.EnableGgcPhantomRace && _ggcRacer != null && _ggcRacer.IsRunning)
                {
                    uint[] redirIps = GetCombinedRedirectIps();
                    string ggcInFilter = BuildCombinedGgcFilterCore(ggcPort, redirIps, 2);
                    hGgc = WinDivertNative.WinDivertOpen(ggcInFilter, (int)WinDivertLayer.Network, (short)_ggcPrio, 0);
                    if (IsValidHandle(hGgc))
                        ConfigureQueues(hGgc, QueueLenTg, QueueTimeTgMs, QueueSizeTg);
                    else
                    {
                        RingLog.Info("WinDivertOpen(GgcRaceIn) skipped: win32=" + Marshal.GetLastWin32Error());
                        hGgc = IntPtr.Zero;
                    }
                    string ggcOutFilter = BuildCombinedGgcFilterCore(ggcPort, redirIps, 1);
                    hGgcOut = WinDivertNative.WinDivertOpen(ggcOutFilter, (int)WinDivertLayer.Network, (short)(_ggcPrio + 2), 0);
                    if (IsValidHandle(hGgcOut))
                        ConfigureQueues(hGgcOut, QueueLenTg, QueueTimeTgMs, QueueSizeTg);
                    else
                    {
                        RingLog.Info("WinDivertOpen(GgcRaceOut) skipped: win32=" + Marshal.GetLastWin32Error());
                        hGgcOut = IntPtr.Zero;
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
                _hGgcOut = hGgcOut;
                _hDns = hDns;
                _running = true;

                HookNetworkEvents();

                _tMain = new Thread(MainLoop)
                {
                    IsBackground = true,
                    Priority = ThreadPriority.Highest,
                    Name = "Colexit-Main-Inline"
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
                        Name = "Colexit-GgcRaceIn"
                    };
                    _tGgc.Start();
                }

                if (IsValidHandle(_hGgcOut))
                {
                    IntPtr initialGgcOutHandle = _hGgcOut;
                    _tGgcOut = new Thread(() => GgcOutBatchedLoop(initialGgcOutHandle))
                    {
                        IsBackground = true,
                        Priority = ThreadPriority.Highest,
                        Name = "Colexit-GgcRaceOut"
                    };
                    _tGgcOut.Start();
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

                RingLog.Info("Ядро Colexit v14.5 · HyperFlow запущено · Обманка Mirage" +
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
                lock (_edgeRedirectLock)
                {
                    ShutdownHandle(ref _hGgc, ref _tGgc);
                    ShutdownHandle(ref _hGgcOut, ref _tGgcOut);
                }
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
                _pendingFlows.Clear();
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
                _nonGgcSkippedFlows.Clear();
                _synBlackholeEdgeMap.Clear();
                _synBlackholeLabels.Clear();
                _synBlackholeExpires.Clear();
                _synAckTtlByIp.Clear();
                _synNoAckCount.Clear();
                _synProbeInFlight.Clear();
                Interlocked.Exchange(ref _flowsCount, 0);
                Interlocked.Exchange(ref _tgNatCount, 0);
                Interlocked.Exchange(ref _ggcNatCount, 0);
                Interlocked.Exchange(ref _pendingDnsCount, 0);
                Interlocked.Exchange(ref _dnsGgcCount, 0);
                Interlocked.Exchange(ref _hostByIpv4Count, 0);
                Interlocked.Exchange(ref _activePqPending, 0);
                Interlocked.Exchange(ref _ggcHotSwapQueued, 0);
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
            if (_ggcRacer != null) _ggcRacer.SetPaused(paused);
            _flows.Clear();
            _pendingFlows.Clear();
            Interlocked.Exchange(ref _flowsCount, 0);
            _quicWatch.Clear();
            Interlocked.Exchange(ref _activePqPending, 0);
            RingLog.Info(paused
                ? "Ядро Colexit на паузе: активен другой NetPulse (чистый passthrough)"
                : "Другие NetPulse закрыты — ядро Colexit снова активно");
        }

        public void FillSnapshot(EngineSnapshot snap)
        {
            if (snap == null) return;
            snap.Running = _running;
            snap.Mode = _mode;
            snap.EngineModeTag = "Colexit v14.5 · HyperFlow";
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
            snap.TrackedFlows = Volatile.Read(ref _flowsCount);
            snap.AvgKernelProcessUs = Interlocked.Read(ref _avgKernelUsX100) / 100.0;
            snap.L4SuspendedByConflict = _l4Paused;
            snap.VpnSymbiosisActive = _vpnSymbiosisPaused;
            snap.VpnSymbiosisName = _vpnSymbiosisName ?? "";
            snap.StrategySummary = _bandit.GetSummary();
            string ggcStallPart = _ggcRacer != null
                ? string.Format(" ggcStall=p:{0}/t:{1}/w:{2} ggcPool={3}/{4}",
                    _ggcRacer.StalledPostResets, _ggcRacer.StalledPartialTlsResets, _ggcRacer.StalledWindowResets,
                    _ggcRacer.WarmPoolReady, _ggcRacer.WarmPoolHits)
                : "";
            snap.StealthStats = string.Format(
                "rstShield={0} retransRot={1} ecmp={2} pq2={3} tgNat={4} nsdi=v4:{5}/v6:{6} qDecoy={7} qOk={8} flows={9} batch={10}/{11}{12}",
                snap.RstShielded, snap.RetransRotations, snap.EcmpRehashes, snap.PqSeg2Desyncs,
                snap.TgNatFlows, snap.NsdiRescuedV4, snap.NsdiRescuedV6,
                snap.QuicDecoysSent, snap.QuicInboundOk, snap.TrackedFlows,
                Interlocked.Read(ref _emitBatchSent), Interlocked.Read(ref _emitBatchFallback), ggcStallPart);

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
            WinCacheEntry w;
            if (_ipVerifiedWins.TryGetValue(ipBe, out w) && w != null && w.Count > 0 &&
                (nowTicks - w.LastTicks) < TimeSpan.FromMinutes(60).Ticks)
                return;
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
            var entry = new SiblingsCacheEntry { Ips = arr, ExpiresTicks = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(60).Ticks };
            if (_ipv4Siblings.Count >= 2048)
            {
                foreach (var kv in _ipv4Siblings)
                {
                    SiblingsCacheEntry ig;
                    _ipv4Siblings.TryRemove(kv.Key, out ig);
                    if (_ipv4Siblings.Count < 1536) break;
                }
            }
            for (int i = 0; i < arr.Length; i++)
                _ipv4Siblings[arr[i]] = entry;
        }

        private bool HasHealthySibling(uint ipBe, long nowTicks)
        {
            SiblingsCacheEntry ent;
            if (!_ipv4Siblings.TryGetValue(ipBe, out ent) || ent == null || ent.ExpiresTicks <= nowTicks)
                return false;
            uint[] siblings = ent.Ips;
            if (siblings == null || siblings.Length < 2)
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
            return Math.Max(FastRaceMinGapMs, Math.Min(FastRaceMaxGapMs, tcpRttMs * 3 + 120));
        }

        public static bool ShouldShieldRst(FlowTrack ft, long nowSw, bool shieldEnabled)
        {
            if (!shieldEnabled || ft == null || ft.VerifiedWin || !ft.DesyncActive) return false;
            if (ft.IsRacerChild)
            {
                // Local GGC (RTT < 35ms) is closer than TSPU -> real RST, never shield.
                if (ft.TcpRttMs > 0 && ft.TcpRttMs < 35) return false;
                if (ft.ShieldedRstCount >= 2) return false;
                long racerWin = ft.TcpRttMs >= 35 ? Math.Min(65L, (ft.TcpRttMs * 3) / 4) : 45L;
                return ElapsedMs(ft.LastAttemptSw, nowSw) <= racerWin;
            }
            if (ft.ShieldedRstCount >= 4) return false;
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

        // ---------------- Plane 1: Inline Zero-Alloc Single-Packet Main Data Loop (LSOv2-safe) ----------------

        private void MainLoop()
        {
            t_isMainThread = true;
            byte[] singleBuf = new byte[MaxPacketBuf];
            while (_running)
            {
                IntPtr h = _hMain;
                if (!IsValidHandle(h)) break;

                WinDivertAddress addr = default(WinDivertAddress);
                uint recvLen;
                if (!WinDivertNative.WinDivertRecv(h, singleBuf, (uint)singleBuf.Length, out recvLen, ref addr))
                {
                    if (!_running) break;
                    Thread.Sleep(1);
                    continue;
                }
                DispatchMainPacket(h, singleBuf, (int)recvLen, ref addr);
            }
        }

        private void DispatchMainPacket(IntPtr h, byte[] srcBuf, int len, ref WinDivertAddress addr)
        {
            t_mainIoctlTicks = 0;
            long t0 = Stopwatch.GetTimestamp();
            if (_l4Paused || _vpnSymbiosisPaused || (addr.NetworkIfIdx != 0 && _virtualIfIndices.ContainsKey(addr.NetworkIfIdx)))
            {
                RecordKernelLatency(t0);
                SendRaw(h, srcBuf, (uint)len, ref addr);
                return;
            }
            ParsedPacket pkt;
            if (!ParsedPacket.TryParse(srcBuf, len, out pkt) || pkt.IsIcmp)
            {
                RecordKernelLatency(t0);
                SendRaw(h, srcBuf, (uint)len, ref addr);
                return;
            }
            if (!addr.Outbound && pkt.IsTcp && !pkt.Syn && !pkt.Rst)
            {
                FlowTrack rxFt;
                if (!_flows.TryGetValue(MakeInReverseKey(pkt), out rxFt) || rxFt == null || rxFt.VerifiedWin)
                {
                    RecordKernelLatency(t0);
                    SendRaw(h, srcBuf, (uint)len, ref addr);
                    return;
                }
            }
            // Lock-free inline Tx fast-path: post-handshake TLS AppData PSH tails bypass slow path immediately.
            if (addr.Outbound && pkt.IsTcp && IsHttpsPort(pkt.DstPort) && !pkt.Syn && !pkt.Rst &&
                pkt.PayloadLen > 0 && !(pkt.PayloadLen >= 6 && srcBuf[pkt.PayloadOffset] == 0x16 && srcBuf[pkt.PayloadOffset + 1] == 0x03))
            {
                if (Volatile.Read(ref _activePqPending) == 0)
                {
                    RecordKernelLatency(t0);
                    SendRaw(h, srcBuf, (uint)len, ref addr);
                    return;
                }
                FlowTrack txFt;
                if (!_flows.TryGetValue(MakeOutKey(pkt), out txFt) || txFt == null || txFt.VerifiedWin || txFt.SniCompleteInSeg1)
                {
                    RecordKernelLatency(t0);
                    SendRaw(h, srcBuf, (uint)len, ref addr);
                    return;
                }
            }

            bool consumed = false;
            try
            {
                consumed = addr.Outbound
                    ? HandleOutbound(h, srcBuf, len, pkt, ref addr)
                    : HandleInbound(srcBuf, len, pkt);
            }
            catch { }
            RecordKernelLatency(t0);
            if (!consumed)
                SendRaw(h, srcBuf, (uint)len, ref addr);
        }

        private void RecordKernelLatency(long t0)
        {
            if (Interlocked.Increment(ref _kernelWarmupSamples) <= 16) return;
            long dt = Stopwatch.GetTimestamp() - t0 - t_mainIoctlTicks;
            if (dt < 0) dt = 0;
            long usX100 = (long)(dt * TicksToUsX100);
            long cur = Volatile.Read(ref _avgKernelUsX100);
            long next = cur == 0 ? usX100 : (cur * 63 + usX100) / 64;
            Volatile.Write(ref _avgKernelUsX100, next);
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
                    Interlocked.Decrement(ref _flowsCount);
                    FlowTrack pIg; _pendingFlows.TryRemove(fKey, out pIg);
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
                uint synBaseSeq = unchecked(pkt.TcpSeq + 1u);
                FlowTrack existingSyn;
                if (_flows.TryGetValue(fKey, out existingSyn) && existingSyn != null)
                {
                    bool sameSyn = false;
                    lock (existingSyn.Sync)
                    {
                        if (existingSyn.BaseSeq == synBaseSeq)
                        {
                            existingSyn.LastSeenSw = nowSw;
                            sameSyn = true;
                        }
                        else
                        {
                            SetPendingHelloEndSeq(existingSyn, 0);
                        }
                    }
                    if (sameSyn) return false;
                }
                if (Volatile.Read(ref _flowsCount) < MaxTrackedFlows)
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
                        BaseSeq = synBaseSeq,
                        ClientNextSeq = synBaseSeq,
                        CreatedSw = nowSw,
                        LastAttemptSw = nowSw,
                        LastSeenSw = nowSw,
                        IsRacerChild = (pkt.Ttl >= 118 && pkt.Ttl <= 122)
                    };
                    TtlCacheEntry cachedTtl;
                    if (_synAckTtlByIp.TryGetValue(IpKey.DstOf(pkt), out cachedTtl) && cachedTtl != null &&
                        cachedTtl.ExpiresTicks > DateTime.UtcNow.Ticks && cachedTtl.Ttl > 0)
                        ft.SynAckTtl = cachedTtl.Ttl;
                    if (_flows.TryAdd(fKey, ft)) Interlocked.Increment(ref _flowsCount);
                    else _flows[fKey] = ft;
                    _pendingFlows[fKey] = ft;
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
                    if (!track.VerifiedWin && !track.SniCompleteInSeg1 && track.PendingHelloEndSeq != 0 &&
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
                                if (pkt.Ttl == 121) stratR = TcpStrategyId.HostFakeSplitBadAck;
                                else if (pkt.Ttl == 122) stratR = TcpStrategyId.MultiDisorder6;
                                else
                                {
                                    int rSlot = (pkt.Ttl + track.AttemptIdx) % 4;
                                    stratR = rSlot == 0
                                        ? TcpStrategyId.ColexitCleanDisorder
                                        : (rSlot == 1
                                            ? TcpStrategyId.MultiDisorder6
                                            : (rSlot == 2 ? TcpStrategyId.ColexitBadSumDisorder : TcpStrategyId.SeqOvlMicroDisorder));
                                }
                            }
                            else
                            {
                                stratR = _bandit.SelectTcpStrategyByKey(s24, _mode, track.AttemptIdx, out fakeTtlR, isGgcR);
                                if (stratR == TcpStrategyId.PlainPassthrough)
                                    stratR = _bandit.SelectTcpStrategyByKey(s24, BypassMode.Auto, track.AttemptIdx, out fakeTtlR, isGgcR);
                            }

                            bool skipDupSidR = stratR == TcpStrategyId.HostFakeSplitBadAck ||
                                               stratR == TcpStrategyId.ColexitBadSumDisorder ||
                                               stratR == TcpStrategyId.ColexitCleanDisorder ||
                                               stratR == TcpStrategyId.SeqOvlMicroDisorder ||
                                               stratR == TcpStrategyId.SeqOvlSplit ||
                                               stratR == TcpStrategyId.MultiDisorder6;
                            byte[] dupSidR = skipDupSidR ? null : ExtractDupSid(buf, pkt);
                            int sniOffR = OffsetInPacket(buf, pkt, track.Sni);
                            int sniLenR = SniByteLen(track.Sni);
                            if (IsValidHandle(h))
                            {
                                byte[] batchBufR = t_emitBatchBuf;
                                if (batchBufR == null) { batchBufR = new byte[16384]; t_emitBatchBuf = batchBufR; }
                                WinDivertAddress[] batchAddrsR = t_emitBatchAddrs;
                                if (batchAddrsR == null) { batchAddrsR = new WinDivertAddress[16]; t_emitBatchAddrs = batchAddrsR; }
                                int totalBytesR;
                                int segCountR = DesyncBuilder.BuildTcpTlsDesyncBatch(
                                    buf, len, pkt, stratR, fakeTtlR, track.Sni, sniOffR, sniLenR, dupSidR,
                                    batchBufR, batchAddrsR, ref addr, out totalBytesR);
                                if (segCountR > 0 && totalBytesR > 0)
                                {
                                    uint sentBatchR;
                                    long ti0 = Stopwatch.GetTimestamp();
                                    bool okR = WinDivertNative.WinDivertSendEx(
                                        h, batchBufR, (uint)totalBytesR, out sentBatchR, 0,
                                        batchAddrsR, (uint)(segCountR * WinDivertNative.AddressSizeBytes), IntPtr.Zero);
                                    t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti0;
                                    if (okR)
                                    {
                                        Interlocked.Increment(ref _emitBatchSent);
                                        track.Strat = stratR;
                                        if (!track.IsRacerChild)
                                            Interlocked.Increment(ref _retransRotations);
                                        EmitSavedContinuations(h, track);
                                        return true;
                                    }
                                    Interlocked.Increment(ref _emitBatchFallback);
                                }
                            }
                            var emissionsR = DesyncBuilder.BuildTcpTlsDesync(buf, len, pkt, stratR, fakeTtlR, track.Sni,
                                sniOffR, sniLenR, dupSidR);
                            if (emissionsR != null && emissionsR.Count > 0)
                            {
                                track.Strat = stratR;
                                if (!track.IsRacerChild)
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
                        if (!string.IsNullOrEmpty(track.Sni) && IpUtil.IsVpnOrProxyInfrastructureHost(track.Sni))
                        {
                            _cleanDisorderHosts[track.Sni] = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(30).Ticks;
                        }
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

            if (!string.IsNullOrEmpty(sni) && IpUtil.IsPureDomesticOrSkipForDesync(sni))
                return false;

            // Record and promote local/non-static ISP GGC IPs synchronously so dead 9.2s local 503 hangs fast-failover via GgcPhantomRacer.
            if (!pkt.IsIPv6 && IpUtil.IsGoogleVideoHost(sni) && !IpUtil.IsGoogleVideoIp(pkt.IPv4Dst))
            {
                if (Volatile.Read(ref _dnsGgcCount) < 2048)
                {
                    if (_dnsGgcIps.TryAdd(pkt.IPv4Dst, DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(30).Ticks))
                        Interlocked.Increment(ref _dnsGgcCount);
                    else
                        _dnsGgcIps[pkt.IPv4Dst] = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(30).Ticks;
                }
                bool isRacerChildPkt = (pkt.Ttl >= 118 && pkt.Ttl <= 122) || (track != null && track.IsRacerChild);
                if (!isRacerChildPkt && _running && _ggcRacer != null && _ggcRacer.IsRunning && IsValidHandle(_hGgc) && !IsLocalGgcIp(pkt.IPv4Dst))
                {
                    bool newlyPromoted = RegisterLocalGgcIp(pkt.IPv4Dst, awaitHotSwap: true);
                    if (newlyPromoted && IsValidHandle(h))
                    {
                        byte[] rstLocal = DesyncBuilder.BuildInboundTcpRstForFlow(
                            false, pkt.IPv4Src, pkt.IPv4Dst, 0, 0, 0, 0,
                            pkt.SrcPort, pkt.DstPort, pkt.TcpAck, unchecked(pkt.TcpSeq + (uint)pkt.PayloadLen));
                        if (rstLocal != null)
                        {
                            InjectInbound(h, rstLocal, rstLocal.Length, ref addr, false);
                            FlowTrack remLocal;
                            if (_flows.TryRemove(fKey, out remLocal) && remLocal != null)
                            {
                                Interlocked.Decrement(ref _flowsCount);
                                FlowTrack pIgLocal; _pendingFlows.TryRemove(fKey, out pIgLocal);
                                lock (remLocal.Sync) SetPendingHelloEndSeq(remLocal, 0);
                            }
                            return true;
                        }
                    }
                }
                else
                {
                    RegisterLocalGgcIp(pkt.IPv4Dst);
                }
            }

            // Universal zero-wait 1-RTT stream-exact desync on ALL public HTTPS domains; plain-first symbiosis for VPN/proxy infra.
            bool isVpnInfra = !string.IsNullOrEmpty(sni) && IpUtil.IsVpnOrProxyInfrastructureHost(sni);
            bool forceDesync = !isVpnInfra;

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
                if (pkt.Ttl >= 118 && pkt.Ttl <= 122)
                    ftNew.IsRacerChild = true;
                ftNew.BaseSeq = pkt.TcpSeq;
                ftNew.ClientNextSeq = unchecked(pkt.TcpSeq + (uint)pkt.PayloadLen);
                ftNew.Sni = sni ?? "";
                ftNew.SniCompleteInSeg1 = (sniOff >= 0 && sniLen > 0);
                ftNew.LastSeenSw = nowSw;
                ftNew.LastAttemptSw = nowSw;
                ftNew.NetworkIfIdx = addr.NetworkIfIdx;
                ftNew.NetworkSubIfIdx = addr.NetworkSubIfIdx;
                if (totalRecLen > pkt.PayloadLen && !ftNew.SniCompleteInSeg1)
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
                    TtlCacheEntry t;
                    if (_synAckTtlByIp.TryGetValue(IpKey.DstOf(pkt), out t) && t != null && t.ExpiresTicks > DateTime.UtcNow.Ticks)
                        ftNew.SynAckTtl = t.Ttl;
                }
                if (track == null)
                {
                    if (_flows.TryAdd(fKey, ftNew)) Interlocked.Increment(ref _flowsCount);
                    else _flows[fKey] = ftNew;
                }
                _pendingFlows[fKey] = ftNew;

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
                return EmitFreshDesync(h, buf, len, pkt, ftNew, 0, ref addr, true, sniOff, sniLen, sidOff, sidLen);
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

            if (ft.LastSeg2Seq == pkt.TcpSeq && ElapsedMs(ft.LastSeg2Sw, nowSw) < RetransMinGapMs)
                return true;

            uint s24 = DstSlash24Key(pkt);
            int fakeTtl;
            bool isGgcCont = IsGgcPacket(pkt, contSni ?? ft.Sni);
            if (!pkt.IsIPv6 && !string.IsNullOrEmpty(contSni) && IpUtil.IsGoogleVideoHost(contSni) && !IpUtil.IsGoogleVideoIp(pkt.IPv4Dst))
            {
                if (Volatile.Read(ref _dnsGgcCount) < 2048)
                {
                    if (_dnsGgcIps.TryAdd(pkt.IPv4Dst, DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(30).Ticks))
                        Interlocked.Increment(ref _dnsGgcCount);
                    else
                        _dnsGgcIps[pkt.IPv4Dst] = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(30).Ticks;
                }
                bool isRacerChildCont = (pkt.Ttl >= 118 && pkt.Ttl <= 122) || ft.IsRacerChild;
                if (!isRacerChildCont)
                    RegisterLocalGgcIp(pkt.IPv4Dst, awaitHotSwap: false);
            }
            TcpStrategyId strat = ft.Strat != TcpStrategyId.PlainPassthrough
                ? ft.Strat
                : _bandit.SelectTcpStrategyByKey(s24, _mode, Math.Max(0, ft.AttemptIdx), out fakeTtl, isGgcCont);
            fakeTtl = Math.Max(4, Math.Min(32, _bandit.EstimateServerHopsByKey(s24) - 3));
            bool isVpnInfraCont = !string.IsNullOrEmpty(contSni ?? ft.Sni) && IpUtil.IsVpnOrProxyInfrastructureHost(contSni ?? ft.Sni);
            if ((isGgcCont || isVpnInfraCont) && strat == TcpStrategyId.HostFakeSplitBadAck)
            {
                strat = TcpStrategyId.ColexitCleanDisorder;
                ft.Strat = strat;
            }
            if (strat == TcpStrategyId.PlainPassthrough)
                strat = (isGgcCont || isVpnInfraCont) ? TcpStrategyId.ColexitCleanDisorder : TcpStrategyId.HostFakeSplitBadAck;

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
            uint contEnd = unchecked(pkt.TcpSeq + (uint)pkt.PayloadLen);
            if (IsValidHandle(h))
            {
                byte[] batchBuf = t_emitBatchBuf;
                if (batchBuf == null) { batchBuf = new byte[16384]; t_emitBatchBuf = batchBuf; }
                WinDivertAddress[] batchAddrs = t_emitBatchAddrs;
                if (batchAddrs == null) { batchAddrs = new WinDivertAddress[16]; t_emitBatchAddrs = batchAddrs; }
                int totalBytes;
                int segCount = DesyncBuilder.BuildTcpContinuationDesyncBatch(
                    buf, len, pkt, strat, fakeTtl, contSni ?? ft.Sni, sniOff, sniLen,
                    batchBuf, batchAddrs, ref addr, out totalBytes);
                if (segCount > 0 && totalBytes > 0)
                {
                    uint sentBatch;
                    long ti0 = Stopwatch.GetTimestamp();
                    bool okB = WinDivertNative.WinDivertSendEx(
                        h, batchBuf, (uint)totalBytes, out sentBatch, 0,
                        batchAddrs, (uint)(segCount * WinDivertNative.AddressSizeBytes), IntPtr.Zero);
                    t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti0;
                    if (okB)
                    {
                        Interlocked.Increment(ref _emitBatchSent);
                        ft.LastSeg2Seq = pkt.TcpSeq;
                        ft.LastSeg2Sw = nowSw;
                        if (!ft.IsRacerChild) Interlocked.Increment(ref _pqSeg2Desyncs);
                        if (ft.PendingHelloEndSeq != 0 && !SeqBefore(contEnd, ft.PendingHelloEndSeq))
                            ft.LastAttemptSw = nowSw;
                        return true;
                    }
                    Interlocked.Increment(ref _emitBatchFallback);
                }
            }

            var emissions = DesyncBuilder.BuildTcpContinuationDesync(
                buf, len, pkt, strat, fakeTtl, contSni ?? ft.Sni, sniOff, sniLen);
            if (emissions == null || emissions.Count == 0) return false;

            ft.LastSeg2Seq = pkt.TcpSeq;
            ft.LastSeg2Sw = nowSw;
            if (!ft.IsRacerChild) Interlocked.Increment(ref _pqSeg2Desyncs);
            if (ft.PendingHelloEndSeq != 0 && !SeqBefore(contEnd, ft.PendingHelloEndSeq))
                ft.LastAttemptSw = nowSw;
            SendEmissions(h, emissions, ref addr);
            return true;
        }

        private void EmitSavedContinuations(IntPtr h, FlowTrack ft)
        {
            if (ft == null || ft.SavedContSegs == null || ft.SavedContSegs.Count == 0 ||
                ft.Strat == TcpStrategyId.PlainPassthrough || !IsValidHandle(h))
                return;

            var ordered = new List<FlowTrack.SavedContSeg>(ft.SavedContSegs);
            EmitSavedContinuationsSnapshot(h, ordered, ft.Strat, ft.Slash24Key(), ft.Sni);
        }

        private void EmitSavedContinuationsSnapshot(
            IntPtr h, List<FlowTrack.SavedContSeg> ordered, TcpStrategyId strat, uint s24, string ftSni)
        {
            if (ordered == null || ordered.Count == 0 ||
                strat == TcpStrategyId.PlainPassthrough || !IsValidHandle(h))
                return;

            if (ordered.Count > 1)
                ordered.Sort((a, b) => a.TcpSeq == b.TcpSeq ? 0 : (SeqBefore(a.TcpSeq, b.TcpSeq) ? -1 : 1));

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
                WinDivertAddress cAddr = seg.Addr;
                byte[] batchBuf = t_emitBatchBuf;
                if (batchBuf == null) { batchBuf = new byte[16384]; t_emitBatchBuf = batchBuf; }
                WinDivertAddress[] batchAddrs = t_emitBatchAddrs;
                if (batchAddrs == null) { batchAddrs = new WinDivertAddress[16]; t_emitBatchAddrs = batchAddrs; }
                int totalBytes;
                int segCount = DesyncBuilder.BuildTcpContinuationDesyncBatch(
                    seg.Buf, seg.Len, cp, strat, fakeTtl, contSni ?? ftSni, sniOff, sniLen,
                    batchBuf, batchAddrs, ref cAddr, out totalBytes);
                if (segCount > 0 && totalBytes > 0)
                {
                    uint sentBatch;
                    long ti0 = Stopwatch.GetTimestamp();
                    bool okB = WinDivertNative.WinDivertSendEx(
                        h, batchBuf, (uint)totalBytes, out sentBatch, 0,
                        batchAddrs, (uint)(segCount * WinDivertNative.AddressSizeBytes), IntPtr.Zero);
                    if (t_isMainThread) t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti0;
                    if (okB)
                    {
                        Interlocked.Increment(ref _emitBatchSent);
                        continue;
                    }
                    Interlocked.Increment(ref _emitBatchFallback);
                }
                var em = DesyncBuilder.BuildTcpContinuationDesync(
                    seg.Buf, seg.Len, cp, strat, fakeTtl, contSni ?? ftSni, sniOff, sniLen);
                if (em != null && em.Count > 0)
                    SendEmissions(h, em, ref cAddr);
            }
        }

        private bool EmitFreshDesync(IntPtr h, byte[] buf, int len, ParsedPacket pkt, FlowTrack ft, int attemptIdx, ref WinDivertAddress addr)
        {
            return EmitFreshDesync(h, buf, len, pkt, ft, attemptIdx, ref addr, false, -1, 0, -1, 0);
        }

        private bool EmitFreshDesync(
            IntPtr h, byte[] buf, int len, ParsedPacket pkt, FlowTrack ft, int attemptIdx, ref WinDivertAddress addr,
            bool hasParsedTls, int preSniOff, int preSniLen, int preSidOff, int preSidLen)
        {
            uint s24 = DstSlash24Key(pkt);
            int fakeTtl;
            TcpStrategyId strat;
            if (ft.IsRacerChild)
            {
                fakeTtl = Math.Max(4, Math.Min(32, _bandit.EstimateServerHopsByKey(s24) - 3));
                strat = pkt.Ttl == 118
                    ? TcpStrategyId.ColexitCleanDisorder
                    : (pkt.Ttl == 119
                        ? TcpStrategyId.MultiDisorder6
                        : (pkt.Ttl == 120
                            ? TcpStrategyId.ColexitBadSumDisorder
                            : (pkt.Ttl == 121
                                ? TcpStrategyId.HostFakeSplitBadAck
                                : (pkt.Ttl == 122 ? TcpStrategyId.SeqOvlMicroDisorder : TcpStrategyId.ColexitCleanDisorder))));
            }
            else
            {
                strat = _bandit.SelectTcpStrategyByKey(s24, _mode, attemptIdx, out fakeTtl, IsGgcPacket(pkt, ft.Sni));
                if (attemptIdx == 0 && !string.IsNullOrEmpty(ft.Sni) && _cleanDisorderHosts.ContainsKey(ft.Sni))
                    strat = TcpStrategyId.ColexitCleanDisorder;
                if (strat == TcpStrategyId.PlainPassthrough)
                    strat = _mode == BypassMode.WhitelistSni ? TcpStrategyId.WhitelistSniPhantom : (IsGgcPacket(pkt, ft.Sni) ? TcpStrategyId.ColexitCleanDisorder : TcpStrategyId.HostFakeSplitBadAck);
            }

            string sni = ft.Sni;
            int sniOff, sniLen, sidOff, sidLen;
            if (hasParsedTls)
            {
                sniOff = preSniOff;
                sniLen = preSniLen;
                sidOff = preSidOff;
                sidLen = preSidLen;
            }
            else
            {
                sniOff = -1;
                sniLen = sni != null ? sni.Length : 0;
                int totalRecLen;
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
            }

            bool skipDupSid = strat == TcpStrategyId.HostFakeSplitBadAck ||
                              strat == TcpStrategyId.ColexitBadSumDisorder ||
                              strat == TcpStrategyId.ColexitCleanDisorder ||
                              strat == TcpStrategyId.SeqOvlMicroDisorder ||
                              strat == TcpStrategyId.SeqOvlSplit ||
                              strat == TcpStrategyId.MultiDisorder6;
            byte[] dupSid = skipDupSid ? null : ExtractDupSid(buf, pkt, sidOff, sidLen);

            if (IsValidHandle(h))
            {
                byte[] batchBuf = t_emitBatchBuf;
                if (batchBuf == null) { batchBuf = new byte[16384]; t_emitBatchBuf = batchBuf; }
                WinDivertAddress[] batchAddrs = t_emitBatchAddrs;
                if (batchAddrs == null) { batchAddrs = new WinDivertAddress[16]; t_emitBatchAddrs = batchAddrs; }
                int totalBytes;
                int segCount = DesyncBuilder.BuildTcpTlsDesyncBatch(
                    buf, len, pkt, strat, fakeTtl, sni, sniOff, sniLen, dupSid,
                    batchBuf, batchAddrs, ref addr, out totalBytes);
                if (segCount > 0 && totalBytes > 0)
                {
                    uint sentBatch;
                    long ti0 = Stopwatch.GetTimestamp();
                    bool okBatch = WinDivertNative.WinDivertSendEx(
                            h, batchBuf, (uint)totalBytes, out sentBatch, 0,
                            batchAddrs, (uint)(segCount * WinDivertNative.AddressSizeBytes), IntPtr.Zero);
                    t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti0;
                    if (okBatch)
                    {
                        Interlocked.Increment(ref _emitBatchSent);
                        ft.Strat = strat;
                        if (attemptIdx == 0) ft.FirstAttemptStrat = strat;
                        ft.LastAttemptSw = Stopwatch.GetTimestamp();
                        return true;
                    }
                    Interlocked.Increment(ref _emitBatchFallback);
                }
            }

            var emissions = DesyncBuilder.BuildTcpTlsDesync(buf, len, pkt, strat, fakeTtl, sni, sniOff, sniLen, dupSid);
            if (emissions == null || emissions.Count == 0) return false;

            ft.Strat = strat;
            if (attemptIdx == 0) ft.FirstAttemptStrat = strat;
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
                            long ti0 = Stopwatch.GetTimestamp();
                            WinDivertNative.WinDivertSend(h, unreach, (uint)unreach.Length, out sent, ref ia);
                            if (t_isMainThread) t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti0;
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
                            long ti1 = Stopwatch.GetTimestamp();
                            WinDivertNative.WinDivertSend(h, unreach6, (uint)unreach6.Length, out sent, ref ia);
                            if (t_isMainThread) t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti1;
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
                    _synAckTtlByIp[IpKey.SrcOf(pkt)] = new TtlCacheEntry
                    {
                        Ttl = pkt.Ttl,
                        ExpiresTicks = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(60).Ticks
                    };
                    if (!pkt.IsIPv6 && pkt.IPv4Src != 0)
                    {
                        int igNoAck;
                        _synNoAckCount.TryRemove(pkt.IPv4Src, out igNoAck);
                    }
                    _bandit.UpdateServerHopEstimateByKey(s24Key, pkt.Ttl);
                    FlowTrack ft;
                    if (_flows.TryGetValue(outKey, out ft) && ft != null)
                    {
                        lock (ft.Sync)
                        {
                            ft.SynAckTtl = pkt.Ttl;
                            ft.SynAckReceived = true;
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
                    bool rstShieldedNow = false;
                    bool rstRotate = false;
                    byte[] rstSavedCh = null;
                    int rstSavedLen = 0;
                    WinDivertAddress rstSavedAddr = default(WinDivertAddress);
                    List<FlowTrack.SavedContSeg> rstContSnap = null;
                    int rstAttemptIdx = 0;
                    string rstSni = "";
                    FlowTrack rstFtRef = null;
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
                                rstShieldedNow = true;
                                if (!ft.IsRacerChild && ft.SavedChBuf != null && ft.SavedChLen > 0 &&
                                    ElapsedMs(ft.LastAttemptSw, rstNowSw) >= (ft.ShieldedRstCount == 1 ? 15L : RetransMinGapMs))
                                {
                                    ft.AttemptIdx++;
                                    ft.LastAttemptSw = rstNowSw;
                                    rstRotate = true;
                                    rstSavedCh = ft.SavedChBuf;
                                    rstSavedLen = ft.SavedChLen;
                                    rstSavedAddr = ft.SavedChAddr;
                                    rstAttemptIdx = ft.AttemptIdx;
                                    rstSni = ft.Sni;
                                    rstFtRef = ft;
                                    if (ft.SavedContSegs != null && ft.SavedContSegs.Count > 0)
                                        rstContSnap = new List<FlowTrack.SavedContSeg>(ft.SavedContSegs);
                                }
                            }
                        }
                    }
                    if (rstShieldedNow)
                    {
                        if (rstRotate && rstFtRef != null)
                        {
                            IntPtr hMainRst = _hMain;
                            ParsedPacket rstPkt;
                            if (IsValidHandle(hMainRst) && ParsedPacket.TryParse(rstSavedCh, rstSavedLen, out rstPkt))
                            {
                                if (EmitFreshDesync(hMainRst, rstSavedCh, rstSavedLen, rstPkt, rstFtRef, rstAttemptIdx, ref rstSavedAddr))
                                {
                                    EmitSavedContinuationsSnapshot(hMainRst, rstContSnap, rstFtRef.Strat, s24Key, rstSni);
                                    Interlocked.Increment(ref _retransRotations);
                                }
                            }
                        }
                        return true;
                    }
                    FlowTrack ig;
                    if (_flows.TryRemove(outKey, out ig) && ig != null)
                    {
                        Interlocked.Decrement(ref _flowsCount);
                        FlowTrack pIg; _pendingFlows.TryRemove(outKey, out pIg);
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
                                    long shNowSw = Stopwatch.GetTimestamp();
                                    long shNowTicks = DateTime.UtcNow.Ticks;
                                    ft.VerifiedWin = true;
                                    FlowTrack pRem; _pendingFlows.TryRemove(outKey, out pRem);
                                    ft.PlainPending = false;
                                    SetPendingHelloEndSeq(ft, 0);
                                    ft.PendingHelloNeedsDesync = false;
                                    ft.SavedChBuf = null;
                                    ft.SavedChLen = 0;
                                    ft.SavedContSegs = null;
                                    if (!pkt.IsIPv6 && pkt.IPv4Src != 0)
                                    {
                                        _ipVerifiedWins.AddOrUpdate(pkt.IPv4Src,
                                            _ => new WinCacheEntry { Count = 1, LastTicks = shNowTicks },
                                            (_, prev) => new WinCacheEntry
                                            {
                                                Count = (prev != null && prev.Count < 1000000) ? prev.Count + 1 : 1,
                                                LastTicks = shNowTicks
                                            });
                                        long igExp; _blackholedIpv4.TryRemove(pkt.IPv4Src, out igExp);
                                        int igFail; _ipSilentFails.TryRemove(pkt.IPv4Src, out igFail);
                                    }
                                    Interlocked.Increment(ref _serverHellosSeen);
                                    Interlocked.Increment(ref _verifiedWins);
                                    TcpStrategyId winStrat = ft.Strat;
                                    if (ft.RaceReemits > 0 && ft.FirstAttemptStrat != TcpStrategyId.PlainPassthrough &&
                                        ft.TcpRttMs > 0 && ft.RaceReemitSw > 0 &&
                                        ElapsedMs(ft.RaceReemitSw, shNowSw) < Math.Max(15L, (ft.TcpRttMs * 3) / 4))
                                    {
                                        winStrat = ft.FirstAttemptStrat;
                                    }
                                    if (winStrat != TcpStrategyId.PlainPassthrough)
                                        _bandit.RecordTcpOutcomeByKey(s24Key, winStrat, true, false, IsGgcFlow(ft));
                                }
                                else if (ft.DesyncActive && TlsAndQuicParser.IsFatalHandshakeTlsAlert(buf, pkt.PayloadOffset, pkt.PayloadLen))
                                {
                                    if (!ft.IsRacerChild && !string.IsNullOrEmpty(ft.Sni) && ft.Strat != TcpStrategyId.SeqOvlMicroDisorder)
                                    {
                                        _cleanDisorderHosts[ft.Sni] = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(30).Ticks;
                                    }
                                    if (!ft.IsRacerChild &&
                                        ft.Strat != TcpStrategyId.ColexitBadSumDisorder &&
                                        ft.Strat != TcpStrategyId.ColexitCleanDisorder &&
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
            byte[] singleBuf = new byte[MaxPacketBuf];
            byte[] natBatchBuf = new byte[MaxPacketBuf];
            WinDivertAddress[] natBatchAddrs = new WinDivertAddress[NatBatchMaxSegs];
            while (_running)
            {
                IntPtr h = _hTelegram;
                if (!IsValidHandle(h)) break;

                WinDivertAddress addr = default(WinDivertAddress);
                uint recvLen;
                if (!WinDivertNative.WinDivertRecv(h, singleBuf, (uint)singleBuf.Length, out recvLen, ref addr))
                {
                    if (!_running) break;
                    Thread.Sleep(1);
                    continue;
                }
                ProcessTelegramPacket(h, singleBuf, (int)recvLen, ref addr, natBatchBuf, natBatchAddrs);
            }
        }

        private void ProcessTelegramPacket(IntPtr h, byte[] buf, int len, ref WinDivertAddress addr, byte[] natBatchBuf, WinDivertAddress[] natBatchAddrs)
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
                    consumed = HandleTelegramBridgeReply(h, buf, len, pkt, ref addr, natBatchBuf, natBatchAddrs);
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
                        consumed = HandleTelegramOutboundNat(h, buf, len, pkt, ref addr, natBatchBuf, natBatchAddrs);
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

        private bool HandleTelegramOutboundNat(IntPtr h, byte[] buf, int recvLen, ParsedPacket pkt, ref WinDivertAddress addr, byte[] natBatchBuf, WinDivertAddress[] natBatchAddrs)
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
                if (Volatile.Read(ref _tgNatCount) > 4096) PruneTelegramNatTable();
                entry = new TelegramNatEntry
                {
                    OrigSrcIp = pkt.IPv4Src,
                    OrigDstIp = pkt.IPv4Dst,
                    OrigDstPort = pkt.DstPort,
                    LastActivityTicks = nowTicks,
                    FinSeenTicks = 0
                };
                if (_tgNatTable.TryAdd(natKey, entry)) Interlocked.Increment(ref _tgNatCount);
                else _tgNatTable[natKey] = entry;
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
                if (!InjectInboundNatSegmented(h, buf, recvLen, pkt,
                        entry.OrigDstIp, clientPort, entry.OrigSrcIp, (ushort)_tgPort,
                        mtu, ref addr, natBatchBuf, natBatchAddrs))
                    return false;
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

        private bool HandleTelegramBridgeReply(IntPtr h, byte[] buf, int recvLen, ParsedPacket pkt, ref WinDivertAddress addr, byte[] natBatchBuf, WinDivertAddress[] natBatchAddrs)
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
                if (!InjectInboundNatSegmented(h, buf, recvLen, pkt,
                        entry.OrigDstIp, entry.OrigDstPort, entry.OrigSrcIp, clientPort,
                        mtu, ref addr, natBatchBuf, natBatchAddrs))
                    return false;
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
                if (_tgNatTable.TryRemove(key, out removed))
                    Interlocked.Decrement(ref _tgNatCount);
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
                    RemoveTelegramNatEntry(kv.Key, kv.Value);
            }
        }

        // ---------------- Plane 2b: Consolidated External GGC Phantom-Race + Edge Redirect Loop (prio 6<->7) ----------------

        private uint[] GetCombinedRedirectIps()
        {
            var list = new List<uint>(MaxFilterExtraIps);
            long nowTicks = DateTime.UtcNow.Ticks;
            foreach (var kv in _synBlackholeEdgeMap)
            {
                if (list.Count >= MaxFilterExtraIps) break;
                long exp;
                if (kv.Key != 0 && _synBlackholeExpires.TryGetValue(kv.Key, out exp) && exp > nowTicks && !list.Contains(kv.Key))
                    list.Add(kv.Key);
            }
            foreach (var kv in _promotedAccelIps)
            {
                if (list.Count >= MaxFilterExtraIps) break;
                if (kv.Key != 0 && kv.Value > nowTicks && !list.Contains(kv.Key)) list.Add(kv.Key);
            }
            foreach (var kv in _localGgcIps)
            {
                if (list.Count >= MaxFilterExtraIps) break;
                if (kv.Key != 0 && kv.Value > nowTicks && !list.Contains(kv.Key)) list.Add(kv.Key);
            }
            return list.Count > 0 ? list.ToArray() : null;
        }

        internal bool IsLocalGgcIp(uint ipBe)
        {
            if (ipBe == 0) return false;
            long exp;
            return _localGgcIps.TryGetValue(ipBe, out exp) && exp > DateTime.UtcNow.Ticks;
        }

        internal bool RegisterLocalGgcIp(uint ipBe, bool awaitHotSwap = false)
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
            {
                if (awaitHotSwap) HotSwapGgcPlane();
                else ScheduleGgcHotSwap();
            }
            return true;
        }

        private void ScheduleGgcHotSwap()
        {
            if (!_running || !IsValidHandle(_hGgc)) return;
            if (Interlocked.Exchange(ref _ggcHotSwapQueued, 1) != 0) return;
            Task.Run(() =>
            {
                try
                {
                    do
                    {
                        Interlocked.Exchange(ref _ggcHotSwapQueued, 0);
                        HotSwapGgcPlane();
                    }
                    while (_running && Volatile.Read(ref _ggcHotSwapQueued) != 0);
                }
                catch { }
            });
        }

        private bool HasActiveGgcNatForIp(uint origDstIp)
        {
            if (origDstIp == 0 || _ggcNatTable.IsEmpty) return false;
            foreach (var kv in _ggcNatTable)
                if (kv.Key.OrigDstIp == origDstIp) return true;
            return false;
        }

        private void GgcLoop(IntPtr handle)
        {
            byte[] singleBuf = new byte[MaxPacketBuf];
            byte[] natBatchBuf = new byte[MaxPacketBuf];
            WinDivertAddress[] natBatchAddrs = new WinDivertAddress[NatBatchMaxSegs];
            while (_running && IsValidHandle(handle))
            {
                WinDivertAddress addr = default(WinDivertAddress);
                uint recvLen;
                if (!WinDivertNative.WinDivertRecv(handle, singleBuf, (uint)singleBuf.Length, out recvLen, ref addr))
                {
                    int err = Marshal.GetLastWin32Error();
                    if (!_running || err == 6 || err == 995 || err == 232 || handle != _hGgc)
                        break;
                    Thread.Sleep(1);
                    continue;
                }
                ProcessGgcPacket(handle, singleBuf, (int)recvLen, ref addr, natBatchBuf, natBatchAddrs, DateTime.UtcNow.Ticks);
            }
        }

        private void GgcOutBatchedLoop(IntPtr handle)
        {
            byte[] singleBuf = new byte[MaxPacketBuf];
            byte[] natBatchBuf = new byte[MaxPacketBuf];
            WinDivertAddress[] natBatchAddrs = new WinDivertAddress[NatBatchMaxSegs];
            while (_running && IsValidHandle(handle))
            {
                WinDivertAddress addr = default(WinDivertAddress);
                uint recvLen;
                if (!WinDivertNative.WinDivertRecv(handle, singleBuf, (uint)singleBuf.Length, out recvLen, ref addr))
                {
                    int err = Marshal.GetLastWin32Error();
                    if (!_running || err == 6 || err == 995 || err == 232 || handle != _hGgcOut)
                        break;
                    Thread.Sleep(1);
                    continue;
                }
                ProcessGgcPacket(handle, singleBuf, (int)recvLen, ref addr, natBatchBuf, natBatchAddrs, DateTime.UtcNow.Ticks);
            }
        }

        private void ProcessGgcPacket(IntPtr handle, byte[] buf, int len, ref WinDivertAddress addr, byte[] natBatchBuf, WinDivertAddress[] natBatchAddrs, long batchTicks)
        {
            ParsedPacket pkt;
            if (!ParsedPacket.TryParse(buf, len, out pkt) || !pkt.IsTcp || pkt.IsIPv6)
            {
                SendRaw(handle, buf, (uint)len, ref addr);
                return;
            }

            if (_l4Paused || _vpnSymbiosisPaused || _mode == BypassMode.Relay ||
                (addr.NetworkIfIdx != 0 && _virtualIfIndices.ContainsKey(addr.NetworkIfIdx)))
            {
                if (pkt.SrcPort != _ggcPort)
                    SendRaw(handle, buf, (uint)len, ref addr);
                return;
            }

            bool consumed = false;
            try
            {
                if (pkt.SrcPort == _ggcPort)
                {
                    consumed = HandleGgcBridgeReply(handle, buf, len, pkt, ref addr, natBatchBuf, natBatchAddrs, batchTicks);
                }
                else if (pkt.DstPort == 443)
                {
                    uint healthyIp;
                    if (_synBlackholeEdgeMap.TryGetValue(pkt.IPv4Dst, out healthyIp) && healthyIp != 0)
                    {
                        long curExp;
                        if (!_synBlackholeExpires.TryGetValue(pkt.IPv4Dst, out curExp) || curExp != long.MaxValue)
                            _synBlackholeExpires[pkt.IPv4Dst] = batchTicks + TimeSpan.FromMinutes(60).Ticks;
                        consumed = HandleGgcOutboundNat(handle, buf, len, pkt, ref addr, natBatchBuf, natBatchAddrs, batchTicks, healthyIp, false, false);
                    }
                    else if (IpUtil.IsGoogleVideoIp(pkt.IPv4Dst))
                    {
                        bool skipNonGgc = false;
                        if (pkt.Syn && !pkt.Ack && !IsDnsGgcIp(pkt.IPv4Dst))
                        {
                            HostCacheEntry hEntry;
                            if (_hostByIpv4.TryGetValue(pkt.IPv4Dst, out hEntry) && hEntry != null &&
                                hEntry.ExpiresTicks > batchTicks && !string.IsNullOrEmpty(hEntry.Host) &&
                                !IpUtil.IsGoogleVideoHost(hEntry.Host))
                            {
                                skipNonGgc = true;
                            }
                        }
                        if (!skipNonGgc)
                            consumed = HandleGgcOutboundNat(handle, buf, len, pkt, ref addr, natBatchBuf, natBatchAddrs, batchTicks, 0, true, true);
                        else
                            RegisterNonGgcSkippedFlow(MakeOutKey(pkt), batchTicks);
                    }
                    else if (IsLocalGgcIp(pkt.IPv4Dst))
                        consumed = HandleGgcOutboundNat(handle, buf, len, pkt, ref addr, natBatchBuf, natBatchAddrs, batchTicks, 0, true, false);
                    else if (IsPromotedAccelIp(pkt.IPv4Dst))
                        consumed = HandleGgcOutboundNat(handle, buf, len, pkt, ref addr, natBatchBuf, natBatchAddrs, batchTicks, 0, true, false);
                }
            }
            catch { }

            if (!consumed)
                SendRaw(handle, buf, (uint)len, ref addr);
        }

        private void RegisterNonGgcSkippedFlow(FlowKeyUnified outKey, long nowTicks)
        {
            if (_nonGgcSkippedFlows.Count >= MaxNonGgcSkippedFlows) return;
            _nonGgcSkippedFlows[outKey] = nowTicks + TimeSpan.FromMinutes(10).Ticks;
        }

        private bool CheckAndUpdateNonGgcSkippedFlow(FlowKeyUnified outKey, bool isFinOrRst, long nowTicks)
        {
            long exp;
            if (!_nonGgcSkippedFlows.TryGetValue(outKey, out exp) || exp <= nowTicks)
                return false;
            if (isFinOrRst)
            {
                long ig;
                _nonGgcSkippedFlows.TryRemove(outKey, out ig);
            }
            else
            {
                _nonGgcSkippedFlows[outKey] = nowTicks + TimeSpan.FromMinutes(10).Ticks;
            }
            return true;
        }

        internal void RegisterNonGgcSkippedFlowForTest(uint srcIpBe, uint dstIpBe, ushort srcPort, ushort dstPort, long nowTicks)
        {
            RegisterNonGgcSkippedFlow(new FlowKeyUnified(srcIpBe, dstIpBe, srcPort, dstPort, 6), nowTicks);
        }

        internal bool CheckAndUpdateNonGgcSkippedFlowForTest(uint srcIpBe, uint dstIpBe, ushort srcPort, ushort dstPort, bool isFinOrRst, long nowTicks)
        {
            return CheckAndUpdateNonGgcSkippedFlow(new FlowKeyUnified(srcIpBe, dstIpBe, srcPort, dstPort, 6), isFinOrRst, nowTicks);
        }

        internal int NonGgcSkippedFlowCountForTest => _nonGgcSkippedFlows.Count;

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
                ScheduleGgcHotSwap();
        }

        private bool HandleGgcOutboundNat(
            IntPtr h, byte[] buf, int recvLen, ParsedPacket pkt, ref WinDivertAddress addr,
            byte[] natBatchBuf, WinDivertAddress[] natBatchAddrs, long nowTicks,
            uint overrideDstIp = 0, bool isGgcFlow = true, bool isStaticGgcRange = true)
        {
            ushort clientPort = pkt.SrcPort;
            var natKey = new TelegramNatKey(clientPort, pkt.IPv4Dst);
            bool isSyn = pkt.Syn && !pkt.Ack;

            TelegramNatEntry entry;
            if (!_ggcNatTable.TryGetValue(natKey, out entry) || entry == null)
            {
                if (!isSyn)
                {
                    FlowKeyUnified outKey = MakeOutKey(pkt);
                    if (!isStaticGgcRange || CheckAndUpdateNonGgcSkippedFlow(outKey, pkt.Rst || pkt.Fin, nowTicks) || _flows.ContainsKey(outKey))
                        return false; // Let already-established Plane 1 / skipped non-GGC flows finish cleanly without orphan RST!
                    if (!pkt.Rst)
                    {
                        byte[] rst = DesyncBuilder.BuildInboundTcpRstForFlow(
                            false, pkt.IPv4Src, pkt.IPv4Dst, 0, 0, 0, 0,
                            pkt.SrcPort, pkt.DstPort, pkt.TcpAck, unchecked(pkt.TcpSeq + (uint)Math.Max(1, pkt.PayloadLen)));
                        if (rst != null) InjectInbound(h, rst, rst.Length, ref addr, false);
                    }
                    return true;
                }
                if (Volatile.Read(ref _ggcNatCount) > 4096) PruneGgcNatTable();
                entry = new TelegramNatEntry
                {
                    OrigSrcIp = pkt.IPv4Src,
                    OrigDstIp = pkt.IPv4Dst,
                    OrigDstPort = pkt.DstPort,
                    LastActivityTicks = nowTicks,
                    FinSeenTicks = 0
                };
                if (_ggcNatTable.TryAdd(natKey, entry)) Interlocked.Increment(ref _ggcNatCount);
                else _ggcNatTable[natKey] = entry;
                if (_ggcRacer != null) _ggcRacer.RegisterNatClientPort(clientPort, pkt.IPv4Dst, pkt.DstPort, overrideDstIp, isGgcFlow);
                Interlocked.Increment(ref _ggcRaceFlows);
            }
            else if (isSyn)
            {
                entry.OrigSrcIp = pkt.IPv4Src;
                entry.OrigDstIp = pkt.IPv4Dst;
                entry.OrigDstPort = pkt.DstPort;
                Volatile.Write(ref entry.LastActivityTicks, nowTicks);
                Interlocked.Exchange(ref entry.FinSeenTicks, 0);
                if (_ggcRacer != null) _ggcRacer.RegisterNatClientPort(clientPort, pkt.IPv4Dst, pkt.DstPort, overrideDstIp, isGgcFlow);
            }
            else
            {
                Volatile.Write(ref entry.LastActivityTicks, nowTicks);
            }

            if (pkt.Fin && Interlocked.Read(ref entry.FinSeenTicks) == 0)
                Interlocked.CompareExchange(ref entry.FinSeenTicks, nowTicks, 0);

            int mtu = ActiveMtu;
            int mtuPayload = Math.Max(536, mtu - pkt.IpHeaderLen - pkt.L4HeaderLen);
            if (pkt.PayloadLen > mtuPayload)
            {
                if (!InjectInboundNatSegmented(h, buf, recvLen, pkt,
                        entry.OrigDstIp, clientPort, entry.OrigSrcIp, (ushort)_ggcPort,
                        mtu, ref addr, natBatchBuf, natBatchAddrs))
                    return false;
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

        private bool HandleGgcBridgeReply(IntPtr h, byte[] buf, int recvLen, ParsedPacket pkt, ref WinDivertAddress addr, byte[] natBatchBuf, WinDivertAddress[] natBatchAddrs, long nowTicks)
        {
            ushort clientPort = pkt.DstPort;
            var natKey = new TelegramNatKey(clientPort, pkt.IPv4Dst);
            TelegramNatEntry entry;
            if (!_ggcNatTable.TryGetValue(natKey, out entry) || entry == null)
                return true; // Drop stale local GGC racer replies so un-rewritten packets never leak onto the NIC.

            Volatile.Write(ref entry.LastActivityTicks, nowTicks);
            if (pkt.Fin && Interlocked.Read(ref entry.FinSeenTicks) == 0)
                Interlocked.CompareExchange(ref entry.FinSeenTicks, nowTicks, 0);

            int mtu = ActiveMtu;
            int mtuPayload = Math.Max(536, mtu - pkt.IpHeaderLen - pkt.L4HeaderLen);
            if (pkt.PayloadLen > mtuPayload)
            {
                if (!InjectInboundNatSegmented(h, buf, recvLen, pkt,
                        entry.OrigDstIp, entry.OrigDstPort, entry.OrigSrcIp, clientPort,
                        mtu, ref addr, natBatchBuf, natBatchAddrs))
                    return false;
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
                if (_ggcNatTable.TryRemove(key, out removed))
                    Interlocked.Decrement(ref _ggcNatCount);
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
                    RemoveGgcNatEntry(kv.Key, kv.Value);
            }
        }

        // ---------------- Plane 2c: Hardened SYN-Blackhole Edge Redirect (Zero-Drop Hot-Swap) ----------------

        public bool RegisterSynBlackholeEdgeRedirect(string host, uint deadIpBe, uint healthyEdgeIpBe, bool pinned = false, bool awaitHotSwap = false)
        {
            if (deadIpBe == 0 || healthyEdgeIpBe == 0 || deadIpBe == healthyEdgeIpBe) return false;
            if (!LocalAuthDns.IsEligibleForApexEdgeDiscovery(host)) return false;
            if (IpUtil.IsPrivateOrLoopback(deadIpBe) || IpUtil.IsPrivateOrLoopback(healthyEdgeIpBe)) return false;
            if (IpUtil.IsGoogleVideoIp(deadIpBe) || IpUtil.IsGoogleFrontendIp(deadIpBe) || IpUtil.IsTelegramDcIpv4(deadIpBe))
                return false;
            if (_synBlackholeEdgeMap.Count >= 16 && !_synBlackholeEdgeMap.ContainsKey(deadIpBe))
                return false;

            string safeHost = host.Trim();
            uint prevHealthy;
            long prevExp;
            if (pinned && _synBlackholeEdgeMap.TryGetValue(deadIpBe, out prevHealthy) && prevHealthy == healthyEdgeIpBe &&
                _synBlackholeExpires.TryGetValue(deadIpBe, out prevExp) && prevExp == long.MaxValue)
            {
                return true;
            }
            _synBlackholeEdgeMap[deadIpBe] = healthyEdgeIpBe;
            _synBlackholeLabels[deadIpBe] = safeHost + " -> " + IpUtil.FormatIpv4Be(healthyEdgeIpBe);
            _synBlackholeExpires[deadIpBe] = pinned ? long.MaxValue : (DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(60).Ticks);
            if (pinned && _ggcRacer != null)
                _ggcRacer.PinWarmTarget(healthyEdgeIpBe, 443, false);

            if (_running && IsValidHandle(_hGgc))
            {
                if (awaitHotSwap) HotSwapGgcPlane();
                else ScheduleGgcHotSwap();
            }

            // Do NOT call DnsFlushResolverCache() — prevents system-wide DNS churn storm.
            RingLog.Info("Phantom-Edge: " + safeHost + " (" + IpUtil.FormatIpv4Be(deadIpBe) + " -> " + IpUtil.FormatIpv4Be(healthyEdgeIpBe) + (pinned ? ", pinned)" : ")"));
            return true;
        }

        internal long GetEdgeRedirectExpiryForTest(uint deadIpBe)
        {
            long exp;
            return _synBlackholeExpires.TryGetValue(deadIpBe, out exp) ? exp : 0L;
        }

        private void HotSwapGgcPlane()
        {
            lock (_edgeRedirectLock)
            {
                if (!_running || !IsValidHandle(_hGgc)) return;
                int nextPrio = _ggcPrio == 6 ? 7 : 6;
                uint[] redirIps = GetCombinedRedirectIps();
                string filterIn = BuildCombinedGgcFilterCore(_ggcPort, redirIps, 2);
                IntPtr hNewIn = WinDivertNative.WinDivertOpen(filterIn, (int)WinDivertLayer.Network, (short)nextPrio, 0);
                if (!IsValidHandle(hNewIn))
                {
                    RingLog.Info("WinDivertOpen(GgcHotSwapIn) skipped: win32=" + Marshal.GetLastWin32Error());
                    return;
                }
                ConfigureQueues(hNewIn, QueueLenTg, QueueTimeTgMs, QueueSizeTg);
                IntPtr capturedNewIn = hNewIn;
                Thread tNewIn = new Thread(() => GgcLoop(capturedNewIn))
                {
                    IsBackground = true,
                    Priority = ThreadPriority.Highest,
                    Name = "Colexit-GgcRaceIn-" + nextPrio
                };
                tNewIn.Start();

                string filterOut = BuildCombinedGgcFilterCore(_ggcPort, redirIps, 1);
                IntPtr hNewOut = WinDivertNative.WinDivertOpen(filterOut, (int)WinDivertLayer.Network, (short)(nextPrio + 2), 0);
                Thread tNewOut = null;
                if (IsValidHandle(hNewOut))
                {
                    ConfigureQueues(hNewOut, QueueLenTg, QueueTimeTgMs, QueueSizeTg);
                    IntPtr capturedNewOut = hNewOut;
                    tNewOut = new Thread(() => GgcOutBatchedLoop(capturedNewOut))
                    {
                        IsBackground = true,
                        Priority = ThreadPriority.Highest,
                        Name = "Colexit-GgcRaceOut-" + (nextPrio + 2)
                    };
                    tNewOut.Start();
                }
                else
                {
                    hNewOut = IntPtr.Zero;
                }

                // Open-before-close guarantees ZERO packet drop window during hot-swap.
                IntPtr hOldIn = Interlocked.Exchange(ref _hGgc, hNewIn);
                Thread tOldIn = Interlocked.Exchange(ref _tGgc, tNewIn);
                IntPtr hOldOut = Interlocked.Exchange(ref _hGgcOut, hNewOut);
                Thread tOldOut = Interlocked.Exchange(ref _tGgcOut, tNewOut);
                _ggcPrio = nextPrio;
                ShutdownHandle(ref hOldIn, ref tOldIn);
                ShutdownHandle(ref hOldOut, ref tOldOut);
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
                    if (!_dns.TryParseQueryAnyTypeFast(buf, pkt.PayloadOffset, pkt.PayloadLen, out txId, out qhost, out qtype))
                    {
                        SendRaw(h, buf, recvLen, ref addr);
                        continue;
                    }

                    // 0ms suppression of HTTPS (65) / SVCB (64) (strips alpn="h3" + avoids 2.5s timeouts)
                    // and AAAA (28) for GGC (or all YouTube/blocked hosts when no global IPv6 exists).
                    bool suppressEmpty =
                        ((qtype == 65 || qtype == 64) && IpUtil.IsYoutubeMediaOrBlockedDnsSuppressHost(qhost)) ||
                        (qtype == 28 && (IpUtil.IsGoogleVideoHost(qhost) || (!_hasGlobalIpv6 && IpUtil.IsYoutubeMediaOrBlockedDnsSuppressHost(qhost))));
                    if (suppressEmpty)
                    {
                        byte[] emptyWire = LocalAuthDns.BuildEmptyNoErrorReplyWire(buf, pkt.PayloadOffset, pkt.PayloadLen, 60);
                        if (emptyWire != null)
                        {
                            byte[] emptyPkt;
                            if (pkt.IsIPv6 && len >= 40)
                            {
                                byte[] hdr40 = new byte[40];
                                Buffer.BlockCopy(buf, 0, hdr40, 0, 40);
                                emptyPkt = DesyncBuilder.BuildIpv6UdpDnsReplyFromQuery(hdr40, pkt, emptyWire);
                            }
                            else
                            {
                                emptyPkt = DesyncBuilder.BuildIpv4UdpDnsPacket(pkt.IPv4Dst, pkt.IPv4Src, pkt.DstPort, pkt.SrcPort, emptyWire);
                            }
                            if (emptyPkt != null)
                            {
                                InjectInbound(h, emptyPkt, emptyPkt.Length, ref addr, pkt.IsIPv6);
                                continue;
                            }
                        }
                    }

                    if (qtype != 1 && qtype != 28)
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
                    if (Volatile.Read(ref _pendingDnsCount) < 512)
                    {
                        bool isTargetOut = !string.IsNullOrEmpty(qhost) && IpUtil.IsTargetBlockedDomain(qhost);
                        byte[] qCopy = new byte[pkt.PayloadLen];
                        Buffer.BlockCopy(buf, pkt.PayloadOffset, qCopy, 0, pkt.PayloadLen);
                        byte[] origHdr = null;
                        if (pkt.IsIPv6)
                        {
                            origHdr = new byte[40];
                            Buffer.BlockCopy(buf, 0, origHdr, 0, 40);
                        }
                        var pKey = new DnsPendingKey(pkt.SrcPort, txId);
                        var pqObj = new PendingDnsQuery
                        {
                            IsIPv6 = pkt.IsIPv6,
                            IsTargetBlocked = isTargetOut,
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
                        if (_pendingDnsQueries.TryAdd(pKey, pqObj)) Interlocked.Increment(ref _pendingDnsCount);
                        else _pendingDnsQueries[pKey] = pqObj;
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
                if (_pendingDnsQueries.TryRemove(new DnsPendingKey(pkt.DstPort, respTxId), out igPending))
                    Interlocked.Decrement(ref _pendingDnsCount);

                bool poisoned = _dns.IsPoisonedResponse(buf, pkt.PayloadOffset, pkt.PayloadLen);
                if (!poisoned)
                {
                    uint[] ansIps;
                    bool hadAns = _dns.TryExtractIpv4Answers(buf, pkt.PayloadOffset, pkt.PayloadLen, out ansIps);
                    if (hadAns)
                    {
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
                                RecordIpv4Siblings(ansIps);
                                continue;
                            }
                        }
                    }

                    // Promote newly discovered local ISP GGC IPs synchronously BEFORE SendRaw so the browser's very first SYN hits GgcPhantomRacer.
                    string allHost;
                    System.Net.IPAddress[] allIps;
                    bool hasAll = _dns.TryExtractAllAnswersWithHost(buf, pkt.PayloadOffset, pkt.PayloadLen, out allHost, out allIps) &&
                                  !string.IsNullOrEmpty(allHost) && allIps != null;
                    bool isGgcDns = hasAll && IpUtil.IsGoogleVideoHost(allHost);
                    if (isGgcDns)
                    {
                        for (int i = 0; i < allIps.Length; i++)
                        {
                            if (allIps[i].AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                            byte[] ab = allIps[i].GetAddressBytes();
                            if (ab.Length != 4) continue;
                            uint ipBe = IpUtil.ToUInt32Be(ab, 0);
                            if (ipBe != 0 && !IpUtil.IsGoogleVideoIp(ipBe) && !IsLocalGgcIp(ipBe))
                                RegisterLocalGgcIp(ipBe, awaitHotSwap: true);
                        }
                    }

                    // Send clean reply to Windows immediately BEFORE bookkeeping/warm-pool hints (0ms tax on known/non-GGC hosts!).
                    SendRaw(h, buf, recvLen, ref addr);
                    if (hadAns) RecordIpv4Siblings(ansIps);
                    if (hasAll)
                    {
                        long hostExp = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(30).Ticks;
                        for (int i = 0; i < allIps.Length; i++)
                        {
                            if (allIps[i].AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                            byte[] ab = allIps[i].GetAddressBytes();
                            if (ab.Length != 4) continue;
                            uint ipBe = IpUtil.ToUInt32Be(ab, 0);
                            if (ipBe == 0) continue;
                            if (_hostByIpv4.ContainsKey(ipBe) || Volatile.Read(ref _hostByIpv4Count) < 2048)
                            {
                                var he = new HostCacheEntry { Host = allHost, ExpiresTicks = hostExp };
                                if (_hostByIpv4.TryAdd(ipBe, he)) Interlocked.Increment(ref _hostByIpv4Count);
                                else _hostByIpv4[ipBe] = he;
                            }
                            if (isGgcDns)
                            {
                                if (Volatile.Read(ref _dnsGgcCount) < 2048)
                                {
                                    if (_dnsGgcIps.TryAdd(ipBe, hostExp)) Interlocked.Increment(ref _dnsGgcCount);
                                    else _dnsGgcIps[ipBe] = hostExp;
                                }
                                if (_ggcRacer != null && (IpUtil.IsGoogleVideoIp(ipBe) || IsLocalGgcIp(ipBe)))
                                    _ggcRacer.HintWarmTarget(ipBe, 443);
                            }
                        }
                    }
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
                    q.TryAdd(item);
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
                        string rHost;
                        System.Net.IPAddress[] rIps;
                        if (_dns.TryExtractAllAnswersWithHost(wire, 0, wire.Length, out rHost, out rIps) &&
                            !string.IsNullOrEmpty(rHost) && rIps != null && rIps.Length > 0)
                        {
                            bool rIsGgc = IpUtil.IsGoogleVideoHost(rHost);
                            long rExp = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(30).Ticks;
                            var sibs = new List<uint>(rIps.Length);
                            for (int i = 0; i < rIps.Length; i++)
                            {
                                if (rIps[i].AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                                byte[] ab = rIps[i].GetAddressBytes();
                                if (ab.Length != 4) continue;
                                uint ipBe = IpUtil.ToUInt32Be(ab, 0);
                                if (ipBe == 0) continue;
                                if (_hostByIpv4.ContainsKey(ipBe) || Volatile.Read(ref _hostByIpv4Count) < 2048)
                                {
                                    var he = new HostCacheEntry { Host = rHost, ExpiresTicks = rExp };
                                    if (_hostByIpv4.TryAdd(ipBe, he)) Interlocked.Increment(ref _hostByIpv4Count);
                                    else _hostByIpv4[ipBe] = he;
                                }
                                if (rIsGgc)
                                {
                                    if (Volatile.Read(ref _dnsGgcCount) < 2048)
                                    {
                                        if (_dnsGgcIps.TryAdd(ipBe, rExp)) Interlocked.Increment(ref _dnsGgcCount);
                                        else _dnsGgcIps[ipBe] = rExp;
                                    }
                                    if (_ggcRacer != null && IpUtil.IsGoogleVideoIp(ipBe))
                                        _ggcRacer.HintWarmTarget(ipBe, 443);
                                }
                                sibs.Add(ipBe);
                            }
                            if (sibs.Count >= 2) RecordIpv4Siblings(sibs.ToArray());
                        }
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
            foreach (var kv in _pendingFlows)
            {
                FlowTrack ft = kv.Value;
                if (ft == null || ft.VerifiedWin)
                {
                    FlowTrack pDone; _pendingFlows.TryRemove(kv.Key, out pDone);
                    continue;
                }
                if (ft.IsRacerChild) continue;
                if (!Monitor.TryEnter(ft.Sync, 1)) continue;
                bool doFastRace = false;
                byte[] raceSavedCh = null;
                int raceSavedLen = 0;
                WinDivertAddress raceSavedAddr = default(WinDivertAddress);
                List<FlowTrack.SavedContSeg> raceContSnap = null;
                int raceAttemptIdx = 0;
                uint raceS24 = 0;
                string raceSni = "";
                byte[] ecmpRst = null;
                WinDivertAddress ecmpAddr = default(WinDivertAddress);
                bool ecmpIsGgc = false;
                bool ecmpIsV6 = false;
                uint ecmpDstV4 = 0;
                try
                {
                    if (ft.VerifiedWin || ft.IsRacerChild) continue;

                    // Automatic runtime SYN-blackhole detection for ANY subdomain/www.<apex> host on any ISP.
                    if (!ft.IsIPv6 && !ft.SynAckReceived && ft.ServerNextSeq == 0 && !ft.SynBlackholeChecked &&
                        ElapsedMs(ft.CreatedSw, nowSw) >= 900)
                    {
                        ft.SynBlackholeChecked = true;
                        uint deadCand = ft.DstIpV4;
                        if (deadCand != 0 && !IpUtil.IsPrivateOrLoopback(deadCand) &&
                            !IpUtil.IsGoogleVideoIp(deadCand) && !IpUtil.IsGoogleFrontendIp(deadCand) &&
                            !IpUtil.IsTelegramDcIpv4(deadCand) && !_synBlackholeEdgeMap.ContainsKey(deadCand))
                        {
                            int noAcks = _synNoAckCount.AddOrUpdate(deadCand, 1, (_, c) => c < 1000 ? c + 1 : c);
                            HostCacheEntry ownerEntry;
                            string apexCheck;
                            long hostNow = DateTime.UtcNow.Ticks;
                            if (_dns != null && _hostByIpv4.TryGetValue(deadCand, out ownerEntry) &&
                                ownerEntry != null && ownerEntry.ExpiresTicks > hostNow &&
                                !string.IsNullOrEmpty(ownerEntry.Host) &&
                                LocalAuthDns.TryGetParentApexHost(ownerEntry.Host, out apexCheck))
                            {
                                string ownerHost = ownerEntry.Host;
                                int minNoAcks = IpUtil.IsTargetBlockedDomain(ownerHost) ? 1 : 2;
                                if (noAcks >= minNoAcks)
                                {
                                long lastTry;
                                if (!_synProbeInFlight.TryGetValue(deadCand, out lastTry) || lastTry < hostNow)
                                {
                                    _synProbeInFlight[deadCand] = hostNow + TimeSpan.FromSeconds(60).Ticks;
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

                        // Adaptive RTT Fast-Race Re-Emit: snapshot under lock, emit outside ft.Sync.
                        if (!ft.VerifiedWin && ft.SavedChBuf != null && ft.SavedChLen > 0 &&
                            ft.RaceReemits < 2 && silentMs >= ComputeFastRaceGapMs(ft.TcpRttMs))
                        {
                            if (ft.RaceReemits >= 1 && !ft.SubnetDropRecorded)
                            {
                                ft.SubnetDropRecorded = true;
                                TcpStrategyId dropStrat = ft.FirstAttemptStrat != TcpStrategyId.PlainPassthrough ? ft.FirstAttemptStrat : ft.Strat;
                                _bandit.RecordTcpOutcomeByKey(ft.Slash24Key(), dropStrat, false, true, isGgc);
                            }
                            ft.AttemptIdx++;
                            ft.RaceReemits++;
                            ft.RaceReemitSw = nowSw;
                            ft.LastAttemptSw = nowSw;
                            doFastRace = true;
                            raceSavedCh = ft.SavedChBuf;
                            raceSavedLen = ft.SavedChLen;
                            raceSavedAddr = ft.SavedChAddr;
                            raceAttemptIdx = ft.AttemptIdx;
                            raceS24 = ft.Slash24Key();
                            raceSni = ft.Sni;
                            if (ft.SavedContSegs != null && ft.SavedContSegs.Count > 0)
                                raceContSnap = new List<FlowTrack.SavedContSeg>(ft.SavedContSegs);
                            if (ft.RaceReemits >= 2)
                            {
                                ft.SavedChBuf = null;
                                ft.SavedChLen = 0;
                                ft.SavedContSegs = null;
                            }
                        }
                        else if (silentMs >= ShTimeoutMs && ft.LastDropCountedAttempt < ft.AttemptIdx)
                        {
                            ft.LastDropCountedAttempt = ft.AttemptIdx;
                            if (!ft.SubnetDropRecorded)
                            {
                                ft.SubnetDropRecorded = true;
                                _bandit.RecordTcpOutcomeByKey(ft.Slash24Key(), ft.Strat, false, true, isGgc);
                            }
                        }

                        if (!doFastRace)
                        {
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
                                        ecmpRst = DesyncBuilder.BuildInboundTcpRstForFlow(
                                            ft.IsIPv6, ft.LocalV4, ft.DstIpV4,
                                            ft.LocalHi, ft.LocalLo, ft.DstHi, ft.DstLo,
                                            ft.LocalPort, ft.RemotePort,
                                            ft.ServerNextSeq, ft.ClientNextSeq);
                                        if (ecmpRst != null)
                                        {
                                            ecmpAddr = new WinDivertAddress();
                                            ecmpAddr.Outbound = false;
                                            ecmpAddr.Impostor = true;
                                            ecmpAddr.IPv6 = ft.IsIPv6;
                                            ecmpAddr.IPChecksum = true;
                                            ecmpAddr.TCPChecksum = true;
                                            ecmpAddr.NetworkIfIdx = ft.NetworkIfIdx;
                                            ecmpAddr.NetworkSubIfIdx = ft.NetworkSubIfIdx;
                                            ecmpIsGgc = isGgc;
                                            ecmpIsV6 = ft.IsIPv6;
                                            ecmpDstV4 = ft.DstIpV4;
                                            ft.EcmpRehashSent = true;
                                        }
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

                if (ecmpRst != null)
                {
                    IntPtr hMainE = _hMain;
                    if (IsValidHandle(hMainE))
                    {
                        uint sent;
                        WinDivertNative.WinDivertSend(hMainE, ecmpRst, (uint)ecmpRst.Length, out sent, ref ecmpAddr);
                        Interlocked.Increment(ref _ecmpRehashes);
                        if (!ecmpIsV6 && ecmpIsGgc && !IpUtil.IsGoogleVideoIp(ecmpDstV4))
                            PromoteAccelIp(ecmpDstV4);
                        if (!ecmpIsV6 && !ecmpIsGgc)
                            RecordSilentFail(ecmpDstV4, DateTime.UtcNow.Ticks);
                    }
                }
                if (doFastRace)
                {
                    IntPtr hMainRace = _hMain;
                    ParsedPacket savedPkt;
                    if (IsValidHandle(hMainRace) && ParsedPacket.TryParse(raceSavedCh, raceSavedLen, out savedPkt))
                    {
                        if (EmitFreshDesync(hMainRace, raceSavedCh, raceSavedLen, savedPkt, ft, raceAttemptIdx, ref raceSavedAddr))
                            EmitSavedContinuationsSnapshot(hMainRace, raceContSnap, ft.Strat, raceS24, raceSni);
                        Interlocked.Increment(ref _retransRotations);
                    }
                }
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
                    long dropLimit = pq.IsTargetBlocked ? SilentDnsTargetTimeoutMs : SilentDnsTimeoutMs;
                    if (ElapsedMs(pq.SentSw, nowSw) < dropLimit) continue;
                    PendingDnsQuery removed;
                    if (_pendingDnsQueries.TryRemove(kv.Key, out removed) && removed != null)
                    {
                        Interlocked.Decrement(ref _pendingDnsCount);
                        if (dq.Count < 250)
                        dq.TryAdd(new DnsRescueItem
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
                if (idleMs > 60000 || (ft.VerifiedWin && idleMs > 2000) || (ft.IsRacerChild && idleMs > 15000))
                {
                    FlowTrack rem;
                    if (_flows.TryRemove(kv.Key, out rem) && rem != null)
                    {
                        Interlocked.Decrement(ref _flowsCount);
                        FlowTrack pIg; _pendingFlows.TryRemove(kv.Key, out pIg);
                        lock (rem.Sync) SetPendingHelloEndSeq(rem, 0);
                    }
                }
            }

            if (Volatile.Read(ref _flowsCount) > MaxTrackedFlows)
            {
                foreach (var kv in _flows)
                {
                    FlowTrack rem;
                    if (_flows.TryRemove(kv.Key, out rem) && rem != null)
                    {
                        Interlocked.Decrement(ref _flowsCount);
                        FlowTrack pIg; _pendingFlows.TryRemove(kv.Key, out pIg);
                        lock (rem.Sync) SetPendingHelloEndSeq(rem, 0);
                    }
                    if (Volatile.Read(ref _flowsCount) <= MaxTrackedFlows / 2) break;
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
                if (kv.Value < nowTicks)
                {
                    if (HasActiveGgcNatForIp(kv.Key)) { _localGgcIps[kv.Key] = nowTicks + TimeSpan.FromMinutes(5).Ticks; continue; }
                    long ig; if (_localGgcIps.TryRemove(kv.Key, out ig)) accelExpired = true;
                }
            }
            foreach (var kv in _promotedAccelIps)
            {
                if (kv.Value < nowTicks)
                {
                    if (HasActiveGgcNatForIp(kv.Key)) { _promotedAccelIps[kv.Key] = nowTicks + TimeSpan.FromMinutes(5).Ticks; continue; }
                    long ig; if (_promotedAccelIps.TryRemove(kv.Key, out ig)) accelExpired = true;
                }
            }
            foreach (var kv in _synBlackholeExpires)
            {
                if (kv.Value < nowTicks)
                {
                    if (HasActiveGgcNatForIp(kv.Key)) { _synBlackholeExpires[kv.Key] = nowTicks + TimeSpan.FromMinutes(5).Ticks; continue; }
                    long igE; _synBlackholeExpires.TryRemove(kv.Key, out igE);
                    uint igM; if (_synBlackholeEdgeMap.TryRemove(kv.Key, out igM)) accelExpired = true;
                    string igL; _synBlackholeLabels.TryRemove(kv.Key, out igL);
                }
            }
            if (accelExpired && _running && IsValidHandle(_hGgc))
                ScheduleGgcHotSwap();

            PruneLongDict(_escalatedHosts, nowTicks);
            PruneLongDict(_cleanDisorderHosts, nowTicks);
            foreach (var kv in _nonGgcSkippedFlows)
            {
                if (kv.Value < nowTicks) { long ig; _nonGgcSkippedFlows.TryRemove(kv.Key, out ig); }
            }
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
                    int igF;
                    _ipSilentFails.TryRemove(kv.Key, out igF);
                }
            }
            foreach (var kv in _ipv4Siblings)
            {
                if (kv.Value == null || kv.Value.ExpiresTicks < nowTicks)
                { SiblingsCacheEntry ig; _ipv4Siblings.TryRemove(kv.Key, out ig); }
            }
            if (_ipv4Siblings.Count > 2048)
            {
                foreach (var kv in _ipv4Siblings)
                {
                    SiblingsCacheEntry ig;
                    _ipv4Siblings.TryRemove(kv.Key, out ig);
                    if (_ipv4Siblings.Count < 1536) break;
                }
            }
            long winCutoff = nowTicks - TimeSpan.FromMinutes(60).Ticks;
            foreach (var kv in _ipVerifiedWins)
            {
                if (kv.Value == null || kv.Value.LastTicks < winCutoff)
                { WinCacheEntry ig; _ipVerifiedWins.TryRemove(kv.Key, out ig); }
            }
            if (_ipVerifiedWins.Count > 2048)
            {
                foreach (var kv in _ipVerifiedWins)
                {
                    WinCacheEntry ig;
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
            foreach (var kv in _hostByIpv4)
            {
                if (kv.Value == null || kv.Value.ExpiresTicks < nowTicks)
                { HostCacheEntry ig; _hostByIpv4.TryRemove(kv.Key, out ig); }
            }
            if (_hostByIpv4.Count >= 1800)
            {
                var hList = new List<KeyValuePair<uint, long>>(_hostByIpv4.Count);
                foreach (var kv in _hostByIpv4)
                    hList.Add(new KeyValuePair<uint, long>(kv.Key, kv.Value != null ? kv.Value.ExpiresTicks : 0L));
                hList.Sort((a, b) => a.Value.CompareTo(b.Value));
                int drop = Math.Max(1, _hostByIpv4.Count - 1400);
                for (int i = 0; i < drop && i < hList.Count; i++)
                { HostCacheEntry ig; _hostByIpv4.TryRemove(hList[i].Key, out ig); }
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

            foreach (var kv in _synAckTtlByIp)
            {
                if (kv.Value == null || kv.Value.ExpiresTicks < nowTicks)
                { TtlCacheEntry ig; _synAckTtlByIp.TryRemove(kv.Key, out ig); }
            }
            if (_synAckTtlByIp.Count > 2048)
            {
                foreach (var kv in _synAckTtlByIp)
                {
                    TtlCacheEntry ig;
                    _synAckTtlByIp.TryRemove(kv.Key, out ig);
                    if (_synAckTtlByIp.Count < 1500) break;
                }
            }
            if (_dns != null)
            {
                try { _dns.RefreshTldsIfStaleAsync(); } catch { }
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

            Interlocked.Exchange(ref _flowsCount, _flows.Count);
            Interlocked.Exchange(ref _tgNatCount, _tgNatTable.Count);
            Interlocked.Exchange(ref _ggcNatCount, _ggcNatTable.Count);
            Interlocked.Exchange(ref _pendingDnsCount, _pendingDnsQueries.Count);
            Interlocked.Exchange(ref _dnsGgcCount, _dnsGgcIps.Count);
            Interlocked.Exchange(ref _hostByIpv4Count, _hostByIpv4.Count);

            if (_netDirty || _lastNetRefreshSw == 0 || ElapsedMs(_lastNetRefreshSw, nowSw) >= 120000)
            {
                _netDirty = false;
                RefreshNetworkState(logTransition: true);
            }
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
            _netDirty = true;
            ThreadPool.QueueUserWorkItem(_ => RefreshNetworkState(logTransition: true));
        }

        private void RefreshNetworkState(bool logTransition)
        {
            _lastNetRefreshSw = Stopwatch.GetTimestamp();
            var nextVirt = new Dictionary<uint, byte>();
            bool hasGlobalV6 = false;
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
                    if (!virt)
                    {
                        if (ni.OperationalStatus == OperationalStatus.Up)
                        {
                            try
                            {
                                var pUp = ni.GetIPProperties();
                                if (pUp != null)
                                {
                                    foreach (var ua in pUp.UnicastAddresses)
                                    {
                                        if (ua.Address == null || ua.Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6) continue;
                                        if (ua.Address.IsIPv6LinkLocal || ua.Address.IsIPv6SiteLocal || ua.Address.IsIPv6Multicast ||
                                            System.Net.IPAddress.IsLoopback(ua.Address)) continue;
                                        byte[] b6 = ua.Address.GetAddressBytes();
                                        if (b6.Length == 16 && (b6[0] & 0xFE) != 0xFC) // not ULA fc00::/7
                                            hasGlobalV6 = true;
                                    }
                                }
                            }
                            catch { }
                        }
                        continue;
                    }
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
            _hasGlobalIpv6 = hasGlobalV6;

            string vpnName = "";
            bool fullVpn = false;
            int defIfIdx = 0;
            string defIfName = "";
            try { defIfName = NetTuner.GetActiveDefaultInterfaceName(out defIfIdx, out fullVpn); if (fullVpn) vpnName = defIfName; } catch { }
            bool prev = _vpnSymbiosisPaused;
            _vpnSymbiosisName = fullVpn ? (vpnName ?? "") : "";
            _vpnSymbiosisPaused = fullVpn;
            if (_tgBridge != null) _tgBridge.SetVpnSymbiosisPaused(fullVpn);
            if (_ggcRacer != null) _ggcRacer.SetVpnSymbiosisPaused(fullVpn);

            string sig = defIfIdx + "|" + (defIfName ?? "") + "|" + (fullVpn ? "1" : "0");
            string prevSig = _lastNetSignature;
            _lastNetSignature = sig;
            bool adapterChanged = !string.IsNullOrEmpty(prevSig) && prevSig != sig;

            if (logTransition && (prev != fullVpn || adapterChanged))
            {
                _pendingDnsQueries.Clear();
                Interlocked.Exchange(ref _pendingDnsCount, 0);
                _ipv4Siblings.Clear();
                _blackholedIpv4.Clear();
                _ipVerifiedWins.Clear();
                _ipSilentFails.Clear();
                _synAckTtlByIp.Clear();
                _synNoAckCount.Clear();
                Interlocked.Exchange(ref _activePqPending, 0);
                if (adapterChanged && prev == fullVpn)
                {
                    if (_ggcRacer != null) _ggcRacer.DrainWarmPool();
                    _synBlackholeEdgeMap.Clear();
                    _synBlackholeLabels.Clear();
                    _synBlackholeExpires.Clear();
                    if (_running && IsValidHandle(_hGgc)) ScheduleGgcHotSwap();
                    Task.Run(() => { try { _bandit.DetectTopology(true); } catch { } });
                }
                if (prev != fullVpn)
                {
                    if (fullVpn)
                    {
                        _flows.Clear();
                _pendingFlows.Clear();
                        _quicWatch.Clear();
                        RingLog.Info("VPN Symbiosis: активен full-tunnel VPN (" + _vpnSymbiosisName + ") — ядро Colexit/NAT/DNS временно на паузе");
                    }
                    else
                    {
                        RingLog.Info("VPN Symbiosis: VPN отключён — ядро Colexit/NAT/DNS автоматически возобновлены");
                    }
                }
            }
        }

        // ---------------- Native send helpers ----------------

        internal static int PackEmissionsBatchForTest(
            List<PacketEmission> emissions, ref WinDivertAddress baseAddr,
            byte[] batchBuf, WinDivertAddress[] batchAddrs, out int totalBytes)
        {
            totalBytes = 0;
            if (emissions == null || batchBuf == null || batchAddrs == null) return 0;
            int packed = 0;
            int off = 0;
            for (int i = 0; i < emissions.Count; i++)
            {
                PacketEmission e = emissions[i];
                if (e == null || e.Data == null || e.Length <= 0) continue;
                if (packed >= batchAddrs.Length || off + e.Length > batchBuf.Length)
                {
                    totalBytes = 0;
                    return 0;
                }
                Buffer.BlockCopy(e.Data, 0, batchBuf, off, e.Length);
                off += e.Length;
                WinDivertAddress a = baseAddr;
                a.Impostor = true;
                // WinDivert 2.2: 1 = checksum bytes already finalized (never recalculate or fix deliberate bad QUIC checksums).
                a.IPChecksum = true;
                a.TCPChecksum = true;
                a.UDPChecksum = true;
                batchAddrs[packed++] = a;
            }
            totalBytes = off;
            return packed;
        }

        private static void SendEmissions(IntPtr h, List<PacketEmission> emissions, ref WinDivertAddress baseAddr)
        {
            if (emissions == null || emissions.Count == 0 || !IsValidHandle(h)) return;
            if (emissions.Count >= 2 && emissions.Count <= 16)
            {
                byte[] batchBuf = t_emitBatchBuf;
                if (batchBuf == null) { batchBuf = new byte[16384]; t_emitBatchBuf = batchBuf; }
                WinDivertAddress[] batchAddrs = t_emitBatchAddrs;
                if (batchAddrs == null) { batchAddrs = new WinDivertAddress[16]; t_emitBatchAddrs = batchAddrs; }
                int totalBytes;
                int packed = PackEmissionsBatchForTest(emissions, ref baseAddr, batchBuf, batchAddrs, out totalBytes);
                if (packed >= 2 && totalBytes > 0)
                {
                    uint sentBatch;
                    long ti0 = Stopwatch.GetTimestamp();
                    bool okBatch = WinDivertNative.WinDivertSendEx(
                            h, batchBuf, (uint)totalBytes, out sentBatch, 0,
                            batchAddrs, (uint)(packed * WinDivertNative.AddressSizeBytes), IntPtr.Zero);
                    t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti0;
                    if (okBatch)
                    {
                        Interlocked.Increment(ref _emitBatchSent);
                        return;
                    }
                    Interlocked.Increment(ref _emitBatchFallback);
                }
            }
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
                long ti1 = Stopwatch.GetTimestamp();
                WinDivertNative.WinDivertSend(h, e.Data, (uint)e.Length, out sent, ref a);
                t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti1;
            }
        }

        private static bool InjectInboundNatSegmented(
            IntPtr h, byte[] orig, int recvLen, ParsedPacket pkt,
            uint newSrcIp, ushort newSrcPort, uint newDstIp, ushort newDstPort,
            int mtu, ref WinDivertAddress baseAddr, byte[] natBatchBuf, WinDivertAddress[] natBatchAddrs)
        {
            if (natBatchBuf != null && natBatchAddrs != null)
            {
                int totalBytes;
                int segCount = DesyncBuilder.SegmentIpv4TcpNatBatch(
                    orig, recvLen, pkt, newSrcIp, newSrcPort, newDstIp, newDstPort,
                    MaxInboundNatTcpPayload, mtu, natBatchBuf, natBatchBuf.Length, natBatchAddrs,
                    ref baseAddr, out totalBytes);
                if (segCount > 0 && totalBytes > 0)
                {
                    uint sentBytes;
                    if (WinDivertNative.WinDivertSendEx(
                            h, natBatchBuf, (uint)totalBytes, out sentBytes, 0,
                            natBatchAddrs, (uint)(segCount * WinDivertNative.AddressSizeBytes), IntPtr.Zero))
                    {
                        return true;
                    }
                    int off = 0;
                    for (int i = 0; i < segCount && off + 20 <= totalBytes; i++)
                    {
                        int pLen = (natBatchBuf[off + 2] << 8) | natBatchBuf[off + 3];
                        if (pLen < 20 || off + pLen > totalBytes) break;
                        WinDivertAddress ai = natBatchAddrs[i];
                        uint s1;
                        if (i == 0)
                            WinDivertNative.WinDivertSend(h, natBatchBuf, (uint)pLen, out s1, ref ai);
                        else
                        {
                            byte[] tmp = ByteBufferPool.Rent(pLen);
                            Buffer.BlockCopy(natBatchBuf, off, tmp, 0, pLen);
                            WinDivertNative.WinDivertSend(h, tmp, (uint)pLen, out s1, ref ai);
                            ByteBufferPool.Return(tmp);
                        }
                        off += pLen;
                    }
                    return true;
                }
            }
            List<byte[]> segs = DesyncBuilder.SegmentIpv4TcpNatPacket(
                orig, recvLen, pkt, newSrcIp, newSrcPort, newDstIp, newDstPort, MaxInboundNatTcpPayload, mtu);
            if (segs.Count == 0) return false;
            for (int i = 0; i < segs.Count; i++)
                InjectInbound(h, segs[i], segs[i].Length, ref baseAddr, false);
            return true;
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
            if (t_isMainThread)
            {
                long ti0 = Stopwatch.GetTimestamp();
                WinDivertNative.WinDivertSend(h, data, (uint)len, out sent, ref a);
                t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti0;
            }
            else
            {
                WinDivertNative.WinDivertSend(h, data, (uint)len, out sent, ref a);
            }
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
