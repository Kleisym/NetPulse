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
    /// 3-Plane Zero-Overhead WinDivert 2.2.2 Data Engine (Colexit v19.0 NullGate):
    /// - Plane 1 (_hMain, prio 0, WinDivertRecv + zero-alloc inline Tx/Rx fast-paths, q=16384/250ms/32MB):
    ///   3-chunk PQ-safe ClientHello reassembly (6144B, 0ms gap flush, 35ms timeout), NullGate zero-pacing
    ///   24-packet batched ClientHello desync (PAWS / in-order / bad-ACK), DualWave/ChronoWave compatibility,
    ///   lock-free Rx fast-path, fast RST shield (3ms), fast GGC ECMP rehash, and MirageWave v3.1 HTTP/3 QUIC
    ///   (Magic-SCID echo drop, low-TTL decoy ladder, per-flow cooldown/cap, 0ms real Initial, GGC 0ms ICMP TCP fallback).
    /// - Plane 2 (_hTelegram, prio 5, dedicated thread): Transparent Telegram DC IPv4 Auto-WSS NAT (excluding
    ///   149.154.167.220), orphan non-SYN RST, MTU-exact segmentation, pause leak guard, IPv6 SYN fail-fast RST|ACK.
    /// - Plane 2b (_hGgc, prio 6&lt;-&gt;7 zero-drop hot-swap): Consolidated GGC Phantom-Race + Phantom-Edge redirect
    ///   + dynamic accel promotion (cap 12).
    /// - Plane 3 (_hDns, prio 10, 1 reader + 8 GeoDNS rescue workers): IPv4+IPv6 IANA GeoDNS-ECS guard,
    ///   async GGC hot-swap, 0ms forged HTTPS(65)/SVCB(64) NXDOMAIN sanitizer + 350ms silent-drop SOA rescue,
    ///   and virtual-interface passthrough.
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
        internal const long FastRaceMinGapMs = 160;
        internal const long FastRaceMaxGapMs = 450;
        internal const long RetransMinGapMs = 180;
        internal const long RstShieldWindowMs = 4500;
        internal const long MaxFlowRetransAgeMs = 12000;
        internal const long EcmpGgcSilenceMs = 350;
        internal const long EcmpBlockedSilenceMs = 1050;
        internal const long EcmpGeneralSilenceMs = 1100;
        internal const int EcmpMaxPerIpPerSec = 64;
        internal const long QuicFallbackSilenceMs = 350;
        internal const long QuicBlockDurationSec = 45;
        internal const long QuicDecoyFlowCooldownMs = 150;
        internal const int QuicMaxDecoyWavesPerFlow = 4;
        internal const int QuicMaxDecoyWavesPerIpPerSec = 24;
        internal const long SilentDnsTimeoutMs = 850;
        internal const long SilentDnsTargetTimeoutMs = 350;
        internal const int DeadIpBlackholeMinutes = 4;
        internal const int DeadIpFailThreshold = 2;
        internal const int MaxInboundNatTcpPayload = 1460;
        internal const int TelegramNatIdleEvictionMinutes = 60;
        internal const int TelegramNatFinGraceSeconds = 30;
        internal const int GgcNatIdleEvictionMinutes = 60;
        internal const int GgcNatFinGraceSeconds = 30;
        internal const int MaxTrackedFlows = 8192;
        internal const int MaxLocalGgcIps = 24;
        private const int MaxPromotedAccelIps = 8;
        internal const int MaxFilterExtraIps = 48;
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
            "(udp.DstPort >= 1024 and udp.DstPort != 1900 and udp.DstPort != 3074 and " +
            "(udp.DstPort < 3478 or udp.DstPort > 3481) and " +
            "(udp.DstPort < 5000 or udp.DstPort > 5500) and " +
            "(udp.DstPort < 6112 or udp.DstPort > 6120) and " +
            "(udp.DstPort < 7000 or udp.DstPort > 8500) and " +
            "(udp.DstPort < 9000 or udp.DstPort > 9100) and " +
            "udp.DstPort != 9987 and " +
            "(udp.DstPort < 24000 or udp.DstPort > 27200) and " +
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
            "(inbound and (ip or ipv6) and udp and udp.SrcPort == 443 and udp.PayloadLength >= 18 and udp.Payload[0] >= 0xC0)" +
            " or " +
            "(outbound and ((ip and ip.TTL != 117 and " + PublicIpv4Dst + ") or (ipv6 and ipv6.HopLimit != 117 and " + PublicIpv6Dst + ")) and (" +
                "(tcp and " + HttpsDstPorts + " and (" +
                    "(tcp.Syn and !tcp.Ack) or " +
                    "(tcp.PayloadLength >= 6 and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01) or " +
                    "(tcp.Psh and tcp.PayloadLength >= 1 and tcp.PayloadLength <= 1460 and (tcp.PayloadLength < 3 or tcp.Payload[0] != 0x17 or tcp.Payload[1] != 0x03 or tcp.Payload[2] != 0x03))))" +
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
            public long CreatedTicks;
            public long LastActivityTicks;
            public long LastActivitySw;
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
            public long ChStartedSw;
            public long LastAttemptSw;
            public long LastSeenSw;
            public long TcpRttMs;
            public long ShieldedRstCount;
            public uint LastSeg2Seq;
            public long LastSeg2Sw;
            public byte[] PqReasmHdr;
            internal readonly byte[] PqReasmHdrInline = new byte[128];
            public int PqReasmHdrLen;
            public ParsedPacket PqReasmPkt;
            public WinDivertAddress PqReasmAddr;
            public byte[] PqReasmBuf;
            internal bool PqReasmBufPooled;
            public int PqReasmLen;
            public int PqReasmNeed;
            public long PqReasmStartSw;
            public byte[] SavedFullChBuf;
            public int SavedFullChLen;
            internal bool SavedChPooled;
            internal bool SavedFullChPooled;
            public readonly object Sync = new object();

            public void Reset()
            {
                IsIPv6 = false;
                DstIpV4 = 0;
                DstHi = 0;
                DstLo = 0;
                LocalV4 = 0;
                LocalHi = 0;
                LocalLo = 0;
                LocalPort = 0;
                RemotePort = 0;
                NetworkIfIdx = 0;
                NetworkSubIfIdx = 0;
                Sni = "";
                BaseSeq = 0;
                ClientNextSeq = 0;
                ServerNextSeq = 0;
                PendingHelloEndSeq = 0;
                PendingHelloNeedsDesync = false;
                SynAckTtl = 0;
                SynAckReceived = false;
                Strat = TcpStrategyId.PlainPassthrough;
                FirstAttemptStrat = TcpStrategyId.PlainPassthrough;
                DesyncActive = false;
                PlainPending = false;
                VerifiedWin = false;
                EcmpRehashSent = false;
                EscalationRecorded = false;
                SubnetDropRecorded = false;
                IsRacerChild = false;
                SniCompleteInSeg1 = false;
                SynBlackholeChecked = false;
                AttemptIdx = 0;
                LastDropCountedAttempt = -1;
                SavedChBuf = null;
                SavedChLen = 0;
                SavedChPooled = false;
                SavedChAddr = default(WinDivertAddress);
                SavedContSegs = null;
                RaceReemits = 0;
                RaceReemitSw = 0;
                CreatedSw = 0;
                ChStartedSw = 0;
                LastAttemptSw = 0;
                LastSeenSw = 0;
                TcpRttMs = 0;
                ShieldedRstCount = 0;
                LastSeg2Seq = 0;
                LastSeg2Sw = 0;
                PqReasmHdr = null;
                PqReasmHdrLen = 0;
                PqReasmPkt = default(ParsedPacket);
                PqReasmAddr = default(WinDivertAddress);
                PqReasmBuf = null;
                PqReasmBufPooled = false;
                PqReasmLen = 0;
                PqReasmNeed = 0;
                PqReasmStartSw = 0;
                SavedFullChBuf = null;
                SavedFullChLen = 0;
                SavedFullChPooled = false;
            }

            public uint Slash24Key()
            {
                return IsIPv6 ? IpUtil.Slash24FromIPv6(DstHi, DstLo) : IpUtil.Slash24(DstIpV4);
            }
        }

        private sealed class QuicFlowTrack
        {
            public int DecoyWaves;
            public long LastDecoySw;
            public long InboundOkSw;
            public long LastSeenSw;
        }

        private sealed class QuicIpWatch
        {
            public int InitialCount;
            public int ProbeInitials;
            public long WindowStartSw;
            public long LastInitialSw;
            public long FirstUnansweredSw;
            public long LastProbeSw;
            public long LastInboundOkSw;
            public long BlockedUntilSw;
            public long DecoyWaveWindowSw;
            public int DecoyWaveCount;
            public long LastDecoySw;
            public byte LastInTtl;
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
            public bool IsHttpsEmptyFallback;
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
        private readonly ConcurrentDictionary<FlowKeyUnified, QuicFlowTrack> _quicFlows = new ConcurrentDictionary<FlowKeyUnified, QuicFlowTrack>();
        private readonly ConcurrentDictionary<IpKey, QuicIpWatch> _quicWatchByIp = new ConcurrentDictionary<IpKey, QuicIpWatch>();
        private readonly ConcurrentDictionary<IpKey, EcmpRateBucket> _ecmpRateByIp = new ConcurrentDictionary<IpKey, EcmpRateBucket>();
        private readonly ConcurrentDictionary<TelegramNatKey, TelegramNatEntry> _tgNatTable = new ConcurrentDictionary<TelegramNatKey, TelegramNatEntry>();
        private readonly ConcurrentDictionary<TelegramNatKey, TelegramNatEntry> _ggcNatTable = new ConcurrentDictionary<TelegramNatKey, TelegramNatEntry>();
        private readonly ConcurrentDictionary<uint, int> _ggcNatCountByIp = new ConcurrentDictionary<uint, int>();
        private readonly ConcurrentDictionary<DnsPendingKey, PendingDnsQuery> _pendingDnsQueries = new ConcurrentDictionary<DnsPendingKey, PendingDnsQuery>();
        private readonly ConcurrentDictionary<uint, SiblingsCacheEntry> _ipv4Siblings = new ConcurrentDictionary<uint, SiblingsCacheEntry>();
        private readonly ConcurrentDictionary<uint, long> _blackholedIpv4 = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, WinCacheEntry> _ipVerifiedWins = new ConcurrentDictionary<uint, WinCacheEntry>();
        private readonly ConcurrentDictionary<uint, WinCacheEntry> _ipSilentFails = new ConcurrentDictionary<uint, WinCacheEntry>();
        private const int MaxNonGgcSkippedFlows = 4096;
        private readonly ConcurrentDictionary<FlowKeyUnified, long> _nonGgcSkippedFlows = new ConcurrentDictionary<FlowKeyUnified, long>();
        private readonly ConcurrentDictionary<uint, uint> _synBlackholeEdgeMap = new ConcurrentDictionary<uint, uint>();
        private readonly ConcurrentDictionary<uint, string> _synBlackholeLabels = new ConcurrentDictionary<uint, string>();
        private readonly ConcurrentDictionary<uint, long> _synBlackholeExpires = new ConcurrentDictionary<uint, long>();

        private const int EmitBatchMaxPackets = 32;
        private const int EmitBatchBufSize = 32768;

        [ThreadStatic]
        private static byte[] t_emitBatchBuf;

        [ThreadStatic]
        private static WinDivertAddress[] t_emitBatchAddrs;

        [ThreadStatic]
        private static byte[] t_quicLadderBuf;

        [ThreadStatic]
        private static byte[] t_icmpBuf;

        [ThreadStatic]
        private static byte[] t_rstCopyBuf;

        [ThreadStatic]
        private static byte[] t_raceCopyBuf;

        private const int MaxFlowPool = 1024;
        private readonly ConcurrentStack<FlowTrack> _flowPool = new ConcurrentStack<FlowTrack>();
        private int _flowPoolCount;
        private long _approxUtcTicks = DateTime.UtcNow.Ticks;

        private long ApproxUtcTicks()
        {
            long t = Volatile.Read(ref _approxUtcTicks);
            return t != 0 ? t : DateTime.UtcNow.Ticks;
        }

        private FlowTrack RentFlowTrack()
        {
            FlowTrack ft;
            if (_flowPool.TryPop(out ft))
            {
                Interlocked.Decrement(ref _flowPoolCount);
                ft.Reset();
                return ft;
            }
            return new FlowTrack();
        }

        private void ReturnFlowTrack(FlowTrack ft)
        {
            if (ft == null) return;
            lock (ft.Sync)
            {
                ReleaseSavedBuffers(ft);
            }
            ft.Reset();
            if (Interlocked.Increment(ref _flowPoolCount) <= MaxFlowPool)
                _flowPool.Push(ft);
            else
                Interlocked.Decrement(ref _flowPoolCount);
        }

        private static void ReleaseSavedBuffers(FlowTrack ft)
        {
            byte[] ch = ft.SavedChBuf;
            if (ch != null)
            {
                bool pooled = ft.SavedChPooled;
                ft.SavedChBuf = null;
                ft.SavedChLen = 0;
                ft.SavedChPooled = false;
                if (pooled) ByteBufferPool.Return(ch);
            }
            byte[] fch = ft.SavedFullChBuf;
            if (fch != null)
            {
                bool pooled = ft.SavedFullChPooled;
                ft.SavedFullChBuf = null;
                ft.SavedFullChLen = 0;
                ft.SavedFullChPooled = false;
                if (pooled) ByteBufferPool.Return(fch);
            }
            byte[] pq = ft.PqReasmBuf;
            if (pq != null)
            {
                bool pooled = ft.PqReasmBufPooled;
                ft.PqReasmBuf = null;
                ft.PqReasmLen = 0;
                ft.PqReasmBufPooled = false;
                if (pooled) ByteBufferPool.Return(pq);
            }
            ft.SavedContSegs = null;
        }

        private struct SniCacheSlot
        {
            public uint Hash;
            public int Gen;
            public string Sni;
            public byte Flags;
        }

        private const byte HostFlagPureDomestic = 1;
        private const byte HostFlagGoogleVideo = 2;
        private const byte HostFlagVpnInfra = 4;
        private const byte HostFlagTargetBlocked = 8;

        [ThreadStatic]
        private static SniCacheSlot[] t_sniCache;

        private static void ResolveSniCached(byte[] buf, int sniOff, int sniLen, out string sni, out byte flags)
        {
            if (sniOff < 0 || sniLen <= 0 || buf == null || sniOff + sniLen > buf.Length)
            {
                sni = "";
                flags = 0;
                return;
            }
            SniCacheSlot[] cache = t_sniCache;
            if (cache == null)
            {
                cache = new SniCacheSlot[256];
                t_sniCache = cache;
            }
            uint h = 2166136261u;
            int end = sniOff + sniLen;
            for (int i = sniOff; i < end; i++)
            {
                byte b = buf[i];
                if (b >= (byte)'A' && b <= (byte)'Z') b = (byte)(b + 32);
                h = (h ^ b) * 16777619u;
            }
            int gen = IpUtil.CustomRulesGeneration;
            int idx = (int)(h & 255u);
            SniCacheSlot slot = cache[idx];
            if (slot.Gen == gen && slot.Hash == h && slot.Sni != null && slot.Sni.Length == sniLen)
            {
                string cachedSni = slot.Sni;
                bool match = true;
                for (int i = 0; i < sniLen; i++)
                {
                    byte b = buf[sniOff + i];
                    if (b >= (byte)'A' && b <= (byte)'Z') b = (byte)(b + 32);
                    if (cachedSni[i] != (char)b) { match = false; break; }
                }
                if (match)
                {
                    sni = cachedSni;
                    flags = slot.Flags;
                    return;
                }
            }
            string decoded = TlsAndQuicParser.DecodeAsciiLowerPublic(buf, sniOff, sniLen);
            byte fl = 0;
            if (IpUtil.IsPureDomesticOrSkipForDesync(decoded)) fl |= HostFlagPureDomestic;
            if (IpUtil.IsGoogleVideoHost(decoded)) fl |= HostFlagGoogleVideo;
            if (IpUtil.IsVpnOrProxyInfrastructureHost(decoded)) fl |= HostFlagVpnInfra;
            if (IpUtil.IsTargetBlockedDomain(decoded)) fl |= HostFlagTargetBlocked;
            cache[idx] = new SniCacheSlot { Hash = h, Gen = gen, Sni = decoded, Flags = fl };
            sni = decoded;
            flags = fl;
        }

        [ThreadStatic]
        private static bool t_isMainThread;

        [ThreadStatic]
        private static long t_mainIoctlTicks;

        private int _kernelWarmupSamples;
        private volatile bool _netDirty;
        private volatile bool _hasGlobalIpv6;
        private long _lastNetRefreshSw;
        private long _lastFullNetScanSw;
        private uint _lastBestIfIdx;

        private static long _emitBatchSent;
        private static long _emitBatchFallback;

        private readonly ConcurrentDictionary<uint, HostCacheEntry> _hostByIpv4 = new ConcurrentDictionary<uint, HostCacheEntry>();
        private readonly ConcurrentDictionary<uint, long> _dnsGgcIps = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, long> _localGgcIps = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, long> _promotedAccelIps = new ConcurrentDictionary<uint, long>();
        private readonly ConcurrentDictionary<uint, WinCacheEntry> _synNoAckCount = new ConcurrentDictionary<uint, WinCacheEntry>();
        private readonly ConcurrentDictionary<uint, long> _synProbeInFlight = new ConcurrentDictionary<uint, long>();
        private volatile Dictionary<uint, byte> _virtualIfIndices = new Dictionary<uint, byte>();
        private long _virtualIfMask;
        private int _deferredGgcHotSwap;

        private bool IsVirtualInterface(uint ifIdx)
        {
            if (ifIdx == 0) return false;
            if (ifIdx < 64) return (Volatile.Read(ref _virtualIfMask) & (1L << (int)ifIdx)) != 0;
            return _virtualIfIndices.ContainsKey(ifIdx);
        }
        private readonly object _lifecycleLock = new object();
        private readonly object _edgeRedirectLock = new object();
        private volatile BlockingCollection<DnsRescueItem> _dnsQueue;
        private int _flowsCount;
        private int _tgNatCount;
        private int _ggcNatCount;
        private int _pendingDnsCount;
        private int _dnsGgcCount;
        private int _localGgcCount;
        private int _hostByIpv4Count;
        private int _activePqPending;
        private long _pqArmSeq;
        private int _ggcHotSwapQueued;
        private string _lastNetSignature = "";
        private int _ggcPrio = 6;
        private int _ggcOutPrio = 8;
        private int _ggcOutSlot;
        private readonly byte[][] _ggcOutSingleBufs = { new byte[MaxPacketBuf], new byte[MaxPacketBuf] };
        private readonly byte[][] _ggcOutBatchBufs = { new byte[MaxPacketBuf], new byte[MaxPacketBuf] };
        private readonly WinDivertAddress[][] _ggcOutBatchAddrs = { new WinDivertAddress[NatBatchMaxSegs], new WinDivertAddress[NatBatchMaxSegs] };
        private long _lastBanditSaveSw;
        private int _deadlineRunning;
        private int _reaperRunning;

        private IntPtr _hMain = IntPtr.Zero;
        private IntPtr _hTelegram = IntPtr.Zero;
        private IntPtr _hGgc = IntPtr.Zero;
        private IntPtr _hGgcOut = IntPtr.Zero;
        private IntPtr _hDns = IntPtr.Zero;
        private const uint CREATE_WAITABLE_TIMER_HIGH_RESOLUTION = 0x00000002u;
        private const uint TIMER_ALL_ACCESS = 0x001F0003u;
        private const int ProcessPowerThrottling = 4;

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_POWER_THROTTLING_STATE
        {
            public uint Version;
            public uint ControlMask;
            public uint StateMask;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateWaitableTimerExW(
            IntPtr lpTimerAttributes, string lpTimerName, uint dwFlags, uint dwDesiredAccess);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetWaitableTimerEx(
            IntPtr hTimer, ref long lpDueTime, int lPeriod,
            IntPtr pfnCompletionRoutine, IntPtr lpArgToCompletionRoutine,
            IntPtr WakeContext, uint TolerableDelay);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateEventW(
            IntPtr lpEventAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool bManualReset,
            [MarshalAs(UnmanagedType.Bool)] bool bInitialState,
            string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetEvent(IntPtr hEvent);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForMultipleObjects(
            uint nCount, IntPtr[] lpHandles,
            [MarshalAs(UnmanagedType.Bool)] bool bWaitAll, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentThread();

        [DllImport("kernel32.dll")]
        private static extern uint SetThreadIdealProcessor(IntPtr hThread, uint dwIdealProcessor);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetProcessInformation(
            IntPtr hProcess, int ProcessInformationClass,
            ref PROCESS_POWER_THROTTLING_STATE ProcessInformation, uint ProcessInformationSize);

        [DllImport("winmm.dll")]
        private static extern uint timeBeginPeriod(uint uPeriod);

        [DllImport("winmm.dll")]
        private static extern uint timeEndPeriod(uint uPeriod);

        private int _highResTimerActive;
        private long _earliestDueSw = long.MaxValue;
        private IntPtr _hPacedWake = IntPtr.Zero;

        private void EnableHighResTimers()
        {
            if (Interlocked.CompareExchange(ref _highResTimerActive, 1, 0) != 0) return;
            try
            {
                var state = new PROCESS_POWER_THROTTLING_STATE
                {
                    Version = 1,
                    ControlMask = 0x5u, // EXECUTION_SPEED (0x1) | IGNORE_TIMER_RESOLUTION (0x4)
                    StateMask = 0u
                };
                uint sz = (uint)Marshal.SizeOf(typeof(PROCESS_POWER_THROTTLING_STATE));
                if (!SetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, ref state, sz))
                {
                    // Win10 fallback when IGNORE_TIMER_RESOLUTION (0x4) is unrecognized.
                    state.ControlMask = 0x1u;
                    SetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, ref state, sz);
                }
            }
            catch { }
            try
            {
                if (timeBeginPeriod(1) != 0)
                    Interlocked.Exchange(ref _highResTimerActive, 0);
            }
            catch
            {
                Interlocked.Exchange(ref _highResTimerActive, 0);
            }
        }

        private void DisableHighResTimers()
        {
            if (Interlocked.Exchange(ref _highResTimerActive, 0) != 0)
            {
                try { timeEndPeriod(1); } catch { }
            }
        }

        private struct PacedSeg
        {
            public IntPtr Handle;
            public byte[] Data;
            public WinDivertAddress Addr;
            public long DueSw;
        }

        private readonly object _pacedLock = new object();
        private readonly List<PacedSeg> _pacedSegs = new List<PacedSeg>(64);
        private readonly AutoResetEvent _pacedWake = new AutoResetEvent(false);
        private Thread _tPaced;

        private void EnqueuePacedSeg(IntPtr h, byte[] data, WinDivertAddress addr, long dueSw)
        {
            if (!IsValidHandle(h) || data == null || data.Length == 0) return;
            bool overflow = false;
            bool shouldWake = false;
            IntPtr hWake = IntPtr.Zero;
            lock (_pacedLock)
            {
                if (_pacedSegs.Count >= 2048)
                {
                    overflow = true;
                }
                else
                {
                    _pacedSegs.Add(new PacedSeg { Handle = h, Data = data, Addr = addr, DueSw = dueSw });
                    long curEarliest = Volatile.Read(ref _earliestDueSw);
                    if (dueSw < curEarliest)
                    {
                        Volatile.Write(ref _earliestDueSw, dueSw);
                        shouldWake = true;
                    }
                    else if (_pacedSegs.Count == 1)
                    {
                        shouldWake = true;
                    }
                    if (shouldWake)
                    {
                        hWake = _hPacedWake;
                        if (hWake != IntPtr.Zero)
                        {
                            try { SetEvent(hWake); } catch { }
                        }
                    }
                }
            }
            if (overflow)
            {
                // Never silently drop ClientHello segments under burst load — flush immediately.
                uint sent;
                WinDivertAddress a = addr;
                WinDivertNative.WinDivertSend(h, data, (uint)data.Length, out sent, ref a);
                return;
            }
            if (shouldWake && hWake == IntPtr.Zero)
                _pacedWake.Set();
        }

        private void PacedTxLoop()
        {
            long freq = Stopwatch.Frequency;
            long spinThresholdTicks = (freq * 350L) / 1000000L; // 0.35ms
            IntPtr hWake = _hPacedWake;
            IntPtr hTimer = IntPtr.Zero;
            try
            {
                IntPtr t = CreateWaitableTimerExW(IntPtr.Zero, null, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
                if (t != IntPtr.Zero && t != new IntPtr(-1))
                    hTimer = t;
            }
            catch { hTimer = IntPtr.Zero; }

            IntPtr[] waitHandles = (hWake != IntPtr.Zero && hTimer != IntPtr.Zero)
                ? new IntPtr[] { hWake, hTimer }
                : null;

            try
            {
                while (_running)
                {
                    PacedSeg next = default(PacedSeg);
                    bool hasItem = false;
                    long targetDueSw = long.MaxValue;
                    long waitTicks = long.MaxValue;
                    lock (_pacedLock)
                    {
                        if (_pacedSegs.Count > 0)
                        {
                            int bestIdx = 0;
                            long bestDue = _pacedSegs[0].DueSw;
                            for (int i = 1; i < _pacedSegs.Count; i++)
                            {
                                if (_pacedSegs[i].DueSw < bestDue) { bestDue = _pacedSegs[i].DueSw; bestIdx = i; }
                            }
                            long now = Stopwatch.GetTimestamp();
                            if (bestDue <= now)
                            {
                                next = _pacedSegs[bestIdx];
                                int last = _pacedSegs.Count - 1;
                                if (bestIdx != last) _pacedSegs[bestIdx] = _pacedSegs[last];
                                _pacedSegs.RemoveAt(last);
                                hasItem = true;
                                long nextEarliest = long.MaxValue;
                                for (int i = 0; i < _pacedSegs.Count; i++)
                                {
                                    if (_pacedSegs[i].DueSw < nextEarliest) nextEarliest = _pacedSegs[i].DueSw;
                                }
                                Volatile.Write(ref _earliestDueSw, nextEarliest);
                            }
                            else
                            {
                                targetDueSw = bestDue;
                                waitTicks = bestDue - now;
                                Volatile.Write(ref _earliestDueSw, bestDue);
                            }
                        }
                        else
                        {
                            Volatile.Write(ref _earliestDueSw, long.MaxValue);
                        }
                    }

                    if (hasItem)
                    {
                        if (_running && next.Handle == _hMain && IsValidHandle(next.Handle))
                        {
                            uint sent;
                            WinDivertAddress a = next.Addr;
                            WinDivertNative.WinDivertSend(next.Handle, next.Data, (uint)next.Data.Length, out sent, ref a);
                        }
                        continue;
                    }

                    if (waitTicks == long.MaxValue)
                    {
                        if (hWake != IntPtr.Zero) WaitForSingleObject(hWake, 200u);
                        else _pacedWake.WaitOne(200);
                    }
                    else if (waitTicks > spinThresholdTicks)
                    {
                        if (waitHandles != null)
                        {
                            long wait100ns = (waitTicks / freq) * 10000000L + ((waitTicks % freq) * 10000000L) / freq;
                            long due100ns = -(wait100ns - 2500L);
                            if (due100ns > -1000L) due100ns = -1000L;
                            if (SetWaitableTimerEx(hTimer, ref due100ns, 0, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0u))
                                WaitForMultipleObjects(2u, waitHandles, false, 200u);
                            else
                                WaitForSingleObject(hWake, 1u);
                        }
                        else
                        {
                            // Win7/8 fallback when high-res waitable timer is unavailable.
                            long remMs = (waitTicks * 1000L) / freq;
                            if (remMs >= 2)
                            {
                                if (hWake != IntPtr.Zero) WaitForSingleObject(hWake, (uint)Math.Min(remMs - 1L, 200L));
                                else _pacedWake.WaitOne((int)Math.Min(remMs - 1L, 200L));
                            }
                            else
                            {
                                _pacedWake.WaitOne(1);
                            }
                        }
                    }
                    else
                    {
                        // Final <= 0.35ms precision spin OUTSIDE _pacedLock (zero lock contention with MainLoop).
                        while (_running &&
                               Stopwatch.GetTimestamp() < targetDueSw &&
                               Volatile.Read(ref _earliestDueSw) >= targetDueSw)
                        {
                            Thread.SpinWait(64);
                        }
                    }
                }
            }
            finally
            {
                if (hTimer != IntPtr.Zero)
                {
                    try { CloseHandle(hTimer); } catch { }
                }
                lock (_pacedLock)
                {
                    _pacedSegs.Clear();
                    Volatile.Write(ref _earliestDueSw, long.MaxValue);
                }
            }
        }

        internal static byte ComputeImpostorFakeTtl(int tspuHop, int serverHops = 14)
        {
            // WinDivert decrements IPv4 TTL / IPv6 HopLimit by 1 on outbound Impostor reinjection;
            // clamp wire TTL <= serverHops - 2 so a fake ClientHello never reaches the origin server.
            int safeMax = serverHops > 2 ? Math.Min(16, serverHops - 2) : 0;
            if (safeMax < 6) return 0;
            int wireTtl = Math.Max(6, Math.Min(safeMax, tspuHop + 1));
            return (byte)(wireTtl + 1);
        }

        private bool EmitRacerPacedClientHello(
            IntPtr h, byte[] buf, int len, ParsedPacket pkt, FlowTrack ft, ref WinDivertAddress addr,
            bool sendGoogleFake, int sniOff, int sniLen, bool fallbackBadSeqIfNoFake = false)
        {
            if (!IsValidHandle(h) || pkt.PayloadLen <= 0) return false;
            WinDivertAddress tmpl = addr;
            tmpl.Impostor = true;
            tmpl.IPChecksum = true;
            tmpl.TCPChecksum = true;
            tmpl.UDPChecksum = true;

            int serverHops = _bandit.EstimateServerHopsByKey(DstSlash24Key(pkt));
            bool allowGoogleFake = sendGoogleFake &&
                !pkt.IsIPv6 &&
                IpUtil.IsGoogleVideoIp(pkt.IPv4Dst) &&
                (ft.TcpRttMs == 0 || ft.TcpRttMs >= 25) &&
                serverHops >= 13;
            TcpStrategyId usedStrat = TcpStrategyId.ColexitCleanDisorder;
            bool emittedFake = false;
            if (allowGoogleFake)
            {
                int tspuHop = _bandit.Topology != null ? _bandit.Topology.EstimatedTspuHop : 11;
                byte fakeTtl = ComputeImpostorFakeTtl(tspuHop, serverHops);
                byte[] fk = fakeTtl > 0 ? (DecoyRings.TryDequeueTlsGoogle(null) ?? DecoyRings.BuildFakeTlsClientHello("www.google.com", null)) : null;
                if (fk != null && fk.Length > 0)
                {
                    int fl = Math.Min(fk.Length, DesyncBuilder.MaxSegPayload);
                    int ipLen = pkt.IpHeaderLen, thl = pkt.L4HeaderLen;
                    int tot = ipLen + thl + fl;
                    byte[] fp = new byte[tot];
                    Buffer.BlockCopy(buf, 0, fp, 0, ipLen);
                    Buffer.BlockCopy(buf, pkt.L4Offset, fp, ipLen, thl);
                    Buffer.BlockCopy(fk, 0, fp, ipLen + thl, fl);
                    if (!pkt.IsIPv6)
                    {
                        IpUtil.WriteUInt16Be(fp, 2, (ushort)tot);
                        IpUtil.WriteUInt16Be(fp, 4, pkt.IpId);
                        fp[8] = fakeTtl;
                    }
                    else
                    {
                        IpUtil.WriteUInt16Be(fp, 4, (ushort)((ipLen - 40) + thl + fl));
                        fp[7] = fakeTtl;
                    }
                    IpUtil.WriteUInt32Be(fp, ipLen + 4, pkt.TcpSeq);
                    IpUtil.WriteUInt32Be(fp, ipLen + 8, pkt.TcpAck);
                    fp[ipLen + 13] = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);
                    IpUtil.WriteUInt16Be(fp, ipLen + 18, 0);
                    Checksums.UpdateIpAndTransportChecksums(fp, tot, pkt.IsIPv6, ipLen, 6, ipLen, thl + fl);
                    uint sFake;
                    long tiF = Stopwatch.GetTimestamp();
                    WinDivertNative.WinDivertSend(h, fp, (uint)tot, out sFake, ref tmpl);
                    if (t_isMainThread) t_mainIoctlTicks += Stopwatch.GetTimestamp() - tiF;
                    emittedFake = true;
                }
            }
            if (!emittedFake && fallbackBadSeqIfNoFake)
                usedStrat = TcpStrategyId.ColexitFakeBadSeqDisorder;

            var list = DesyncBuilder.BuildTcpTlsDesync(
                buf, len, pkt, usedStrat, 0, ft.Sni, sniOff, sniLen, null);
            if (list == null || list.Count == 0) return false;

            long paceTicks = (3L * Stopwatch.Frequency) / 1000L;
            long nowSw = Stopwatch.GetTimestamp();
            bool hasLeadingBadSeq = (usedStrat == TcpStrategyId.ColexitFakeBadSeqDisorder && list.Count > 1);
            for (int i = 0; i < list.Count; i++)
            {
                PacketEmission e = list[i];
                if (e == null || e.Data == null || e.Length <= 0) continue;
                byte[] d = e.Data;
                int ipLen = pkt.IpHeaderLen;
                if (d.Length >= ipLen + 14)
                {
                    // Set PSH|ACK on every paced reverse segment (matches ggc_lab Clean_1_Mid_d3ms).
                    d[ipLen + 13] = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);
                    Checksums.UpdateIpAndTransportChecksums(d, e.Length, pkt.IsIPv6, ipLen, 6, ipLen, e.Length - ipLen);
                }
                int paceSlot = hasLeadingBadSeq ? (i <= 1 ? 0 : (i - 1)) : i;
                if (paceSlot == 0)
                {
                    uint s0;
                    long ti0 = Stopwatch.GetTimestamp();
                    WinDivertNative.WinDivertSend(h, d, (uint)e.Length, out s0, ref tmpl);
                    if (t_isMainThread) t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti0;
                }
                else
                {
                    byte[] copy = d.Length == e.Length ? d : new byte[e.Length];
                    if (copy != d) Buffer.BlockCopy(d, 0, copy, 0, e.Length);
                    EnqueuePacedSeg(h, copy, tmpl, nowSw + paceTicks * paceSlot);
                }
            }
            ft.Strat = usedStrat;
            ft.FirstAttemptStrat = usedStrat;
            ft.LastAttemptSw = nowSw;
            return true;
        }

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
        private long _p95KernelUsX100;

        [ThreadStatic] private static long[] t_latRing;
        [ThreadStatic] private static long[] t_latSort;
        [ThreadStatic] private static int t_latCount;
        [ThreadStatic] private static int t_latPos;
        [ThreadStatic] private static int t_latTick;

        private const int SynRingSize = 4096;
        private const int SynRingMask = SynRingSize - 1;
        internal const int SynFlagOccupied = 1;
        internal const int SynFlagSynAck = 2;
        internal const int SynFlagRacer = 4;
        internal const int SynFlagDomestic = 8;

        internal struct SynRingSlot
        {
            public uint SrcIp;
            public uint DstIp;
            public uint Ports;         // (srcPort << 16) | dstPort
            public uint BaseSeq;       // syn.Seq + 1
            public uint ServerNextSeq; // synAck.Seq + 1
            public long CreatedSw;
            public long SynAckSw;
            public uint NetworkIfIdx;
            public uint NetworkSubIfIdx;
            public byte SynAckTtl;
        }

        private struct TtlQuickSlot
        {
            public uint Ip;
            public byte Ttl;
            public long LastSw;
        }

        private readonly SynRingSlot[] _synRing = new SynRingSlot[SynRingSize];
        private readonly int[] _synRingFlags = new int[SynRingSize];
        private readonly long[] _synRingLastCheckedSw = new long[SynRingSize];
        private int _synRingActive;
        private readonly TtlQuickSlot[] _ttlQuick = new TtlQuickSlot[1024];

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
        internal volatile int _lastStartError;
        public int LastStartError => _lastStartError;
        public bool LastStartBlockedByAntiCheat { get; private set; }

        private bool TryOpenMainHandleWithRecovery(out IntPtr hMain)
        {
            hMain = WinDivertNative.WinDivertOpen(MainFilter, (int)WinDivertLayer.Network, 0, 0);
            if (IsValidHandle(hMain)) return true;

            int openErr = Marshal.GetLastWin32Error();
            RingLog.Info("WinDivertOpen(Main) failed: win32=" + openErr + " (0x" + openErr.ToString("X8") + ")");

            bool blockedByAc = false;
            if (openErr == WinDivertNative.FwpErrorInUse || openErr == 5 || openErr == 1058 || openErr == 1072 || openErr == 1275)
            {
                string acBlockers = WinDivertNative.DetectBlockingAntiCheats();
                string procBlockers = WinDivertNative.DetectCompetingWinDivertProcesses();
                if (!string.IsNullOrEmpty(acBlockers))
                {
                    blockedByAc = true;
                }
                else if ((openErr == WinDivertNative.FwpErrorInUse || openErr == 1058 || openErr == 1072) &&
                         string.IsNullOrEmpty(procBlockers))
                {
                    RingLog.Info("WinDivert занят/завис (" + openErr + "), выполняю сброс службы и повторную попытку...");
                    WinDivertNative.TryStopDeleteAndWaitService("WinDivert");
                    Thread.Sleep(350);
                    hMain = WinDivertNative.WinDivertOpen(MainFilter, (int)WinDivertLayer.Network, 0, 0);
                    if (IsValidHandle(hMain))
                    {
                        RingLog.Info("WinDivert восстановлен после сброса службы.");
                        return true;
                    }
                    openErr = Marshal.GetLastWin32Error();
                    RingLog.Info("WinDivertOpen(Main) retry failed: win32=" + openErr + " (0x" + openErr.ToString("X8") + ")");
                    if (openErr == WinDivertNative.FwpErrorInUse || openErr == 5 || openErr == 1058 || openErr == 1072 || openErr == 1275)
                        blockedByAc = !string.IsNullOrEmpty(WinDivertNative.DetectBlockingAntiCheats());
                }
            }

            _lastStartError = openErr;
            LastStartBlockedByAntiCheat = blockedByAc;
            RingLog.Info("Ошибка драйвера WinDivert: " + WinDivertNative.DescribeWin32ErrorWithBlockers(openErr));
            hMain = IntPtr.Zero;
            return false;
        }

        public bool Start()
        {
            lock (_lifecycleLock)
            {
                if (_running) return true;
                _lastStartError = 0;
                LastStartBlockedByAntiCheat = false;
                string activeDir, loadErr;
                if (!WinDivertNative.EnsureNativeLoaded(out activeDir, out loadErr))
                {
                    RingLog.Info("WinDivert load failed: " + loadErr);
                    return false;
                }
                WinDivertNative.TryRepairStaleWinDivertService(activeDir, msg => RingLog.Info(msg));

                var oldQ = _dnsQueue;
                if (oldQ != null) { try { oldQ.Dispose(); } catch { } }
                _dnsQueue = new BlockingCollection<DnsRescueItem>(256);
                RefreshNetworkState(logTransition: false);
                DesyncBuilder.WarmStaticTemplates();
                Volatile.Write(ref _approxUtcTicks, DateTime.UtcNow.Ticks);
                for (int fp = _flowPoolCount; fp < 256; fp++)
                {
                    if (Interlocked.Increment(ref _flowPoolCount) <= MaxFlowPool)
                        _flowPool.Push(new FlowTrack());
                    else
                    {
                        Interlocked.Decrement(ref _flowPoolCount);
                        break;
                    }
                }
                WarmMainHotPath();
                Interlocked.Exchange(ref _kernelWarmupSamples, 0);
                Interlocked.Exchange(ref _avgKernelUsX100, 0);
                Interlocked.Exchange(ref _p95KernelUsX100, 0);
                Array.Clear(_synRingFlags, 0, _synRingFlags.Length);
                Array.Clear(_synRingLastCheckedSw, 0, _synRingLastCheckedSw.Length);
                Volatile.Write(ref _synRingActive, 0);

                IntPtr hMain;
                if (!TryOpenMainHandleWithRecovery(out hMain))
                    return false;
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
                _ggcOutPrio = 8;
                _ggcOutSlot = 0;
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
                    hGgcOut = WinDivertNative.WinDivertOpen(ggcOutFilter, (int)WinDivertLayer.Network, (short)_ggcOutPrio, 0);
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

                EnableHighResTimers();
                lock (_pacedLock)
                {
                    _pacedSegs.Clear();
                    Volatile.Write(ref _earliestDueSw, long.MaxValue);
                    if (_hPacedWake == IntPtr.Zero)
                    {
                        try
                        {
                            IntPtr ev = CreateEventW(IntPtr.Zero, false, false, null);
                            if (ev != IntPtr.Zero && ev != new IntPtr(-1))
                                _hPacedWake = ev;
                        }
                        catch { _hPacedWake = IntPtr.Zero; }
                    }
                }

                HookNetworkEvents();

                _tMain = new Thread(MainLoop)
                {
                    IsBackground = true,
                    Priority = ThreadPriority.Highest,
                    Name = "Colexit-Main-Inline"
                };
                _tMain.Start();

                _tPaced = new Thread(PacedTxLoop)
                {
                    IsBackground = true,
                    Priority = ThreadPriority.Highest,
                    Name = "Colexit-PacedTx"
                };
                _tPaced.Start();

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
                    int initialSlot = _ggcOutSlot;
                    _tGgcOut = new Thread(() => GgcOutBatchedLoop(
                        initialGgcOutHandle,
                        _ggcOutSingleBufs[initialSlot],
                        _ggcOutBatchBufs[initialSlot],
                        _ggcOutBatchAddrs[initialSlot]))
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
                        Priority = ThreadPriority.Highest,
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

                _deadlineTimer = new Timer(_ => OnDeadlineTick(), null, 10, 10);
                _reaperTimer = new Timer(_ => RunReaper(), null, 15000, 15000);
                _lastBanditSaveSw = Stopwatch.GetTimestamp();

                RingLog.Info("Ядро Colexit v19.4 · HyperGate запущено · Обманка Mirage" +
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
                Array.Clear(_synRingFlags, 0, _synRingFlags.Length);
                Volatile.Write(ref _synRingActive, 0);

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
                lock (_pacedLock)
                {
                    if (_hPacedWake != IntPtr.Zero)
                    {
                        try { SetEvent(_hPacedWake); } catch { }
                    }
                }
                try { _pacedWake.Set(); } catch { }
                var tp = Interlocked.Exchange(ref _tPaced, null);
                bool pacedExited = true;
                if (tp != null)
                {
                    try { pacedExited = tp.Join(500); } catch { pacedExited = false; }
                }
                if (pacedExited)
                {
                    lock (_pacedLock)
                    {
                        if (_hPacedWake != IntPtr.Zero)
                        {
                            try { CloseHandle(_hPacedWake); } catch { }
                            _hPacedWake = IntPtr.Zero;
                        }
                    }
                }
                DisableHighResTimers();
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
                        _ggcRacer.RemoveNatClientPort(kv.Key.ClientPort, kv.Key.OrigDstIp, kv.Value != null ? kv.Value.CreatedTicks : 0L);
                }
                _ggcNatTable.Clear();
                _ggcNatCountByIp.Clear();
                _flows.Clear();
                _pendingFlows.Clear();
                _quicFlows.Clear();
                _quicWatchByIp.Clear();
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
                Interlocked.Exchange(ref _localGgcCount, 0);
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
            _quicFlows.Clear();
            _quicWatchByIp.Clear();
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
            snap.EngineModeTag = "Colexit v19.4 · HyperGate";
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
                ? string.Format(" ggcStall=p:{0}/t:{1}/w:{2} ggcPool={3}/{4} cleanPorts={5}/{6}/{7}/p{8}",
                    _ggcRacer.StalledPostResets, _ggcRacer.StalledPartialTlsResets, _ggcRacer.StalledWindowResets,
                    _ggcRacer.WarmPoolReady, _ggcRacer.WarmPoolHits,
                    _ggcRacer.CleanPortCount, _ggcRacer.CleanPortHits, _ggcRacer.CleanPortBindFails, _ggcRacer.CleanPortPreempts)
                : "";
            string stealthTail = string.Format(System.Globalization.CultureInfo.InvariantCulture, " kP95={0:F2}us",
                Interlocked.Read(ref _p95KernelUsX100) / 100.0);
            snap.StealthStats = string.Format(
                "rstShield={0} retransRot={1} ecmp={2} pq2={3} tgNat={4} nsdi=v4:{5}/v6:{6} qDecoy={7} qOk={8} flows={9} batch={10}/{11}{12}{13}",
                snap.RstShielded, snap.RetransRotations, snap.EcmpRehashes, snap.PqSeg2Desyncs,
                snap.TgNatFlows, snap.NsdiRescuedV4, snap.NsdiRescuedV6,
                snap.QuicDecoysSent, snap.QuicInboundOk, snap.TrackedFlows,
                Interlocked.Read(ref _emitBatchSent), Interlocked.Read(ref _emitBatchFallback), ggcStallPart, stealthTail);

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

        internal bool HandleOutboundQuicForTest(IntPtr h, byte[] buf, int len, ParsedPacket pkt, ref WinDivertAddress addr)
        {
            return HandleOutboundQuic(h, buf, len, pkt, ref addr);
        }

        internal bool HandleGgcOutboundNatForTest(IntPtr h, byte[] buf, int recvLen, ParsedPacket pkt, ref WinDivertAddress addr, bool isStaticGgcRange = true)
        {
            return HandleGgcOutboundNat(h, buf, recvLen, pkt, ref addr, null, null, DateTime.UtcNow.Ticks, 0, true, isStaticGgcRange);
        }

        internal int ActivePqPendingCountForTest => Volatile.Read(ref _activePqPending);
        internal int LocalGgcIpCountForTest => _localGgcIps.Count;
        internal uint[] GetCombinedRedirectIpsForTest() => GetCombinedRedirectIps();
        internal void SetActivePqPendingForTest(int val) => Interlocked.Exchange(ref _activePqPending, val);
        internal void RunReaperForTest() => RunReaperInternal(true);
        internal object ReplaceGgcNatEntryForTest(ushort clientPort, uint origDstIp, long nowTicks)
        {
            var key = new TelegramNatKey(clientPort, origDstIp);
            var entry = new TelegramNatEntry
            {
                OrigSrcIp = IpUtil.ParseIpv4Be("192.168.0.3"),
                OrigDstIp = origDstIp,
                OrigDstPort = 443,
                CreatedTicks = nowTicks,
                LastActivityTicks = nowTicks,
                LastActivitySw = Stopwatch.GetTimestamp()
            };
            UpsertGgcNatEntry(key, entry);
            if (_ggcRacer != null) _ggcRacer.RegisterNatClientPort(clientPort, origDstIp, 443, 0, true, nowTicks);
            return entry;
        }
        internal void RemoveGgcNatEntryForTest(ushort clientPort, uint origDstIp, object expected)
        {
            RemoveGgcNatEntry(new TelegramNatKey(clientPort, origDstIp), expected as TelegramNatEntry);
        }
        internal bool HasGgcNatEntryForTest(ushort clientPort, uint origDstIp)
        {
            TelegramNatEntry e;
            return _ggcNatTable.TryGetValue(new TelegramNatKey(clientPort, origDstIp), out e) && e != null;
        }

        internal void SeedFlowForTest(FlowKeyUnified key, FlowTrack ft)
        {
            if (ft != null) ReplaceFlow(key, ft);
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
            {
                long ticks = DateTime.UtcNow.Ticks;
                Volatile.Write(ref _approxUtcTicks, ticks);
                _blackholedIpv4[ipBe] = ticks + TimeSpan.FromMinutes(DeadIpBlackholeMinutes).Ticks;
            }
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
            WinCacheEntry failEntry = _ipSilentFails.AddOrUpdate(ipBe,
                _ => new WinCacheEntry { Count = 1, LastTicks = nowTicks },
                (_, prev) => new WinCacheEntry
                {
                    Count = (prev != null && (nowTicks - prev.LastTicks) < TimeSpan.FromMinutes(10).Ticks && prev.Count < 1000000) ? prev.Count + 1 : 1,
                    LastTicks = nowTicks
                });
            if (failEntry.Count >= DeadIpFailThreshold && HasHealthySibling(ipBe, nowTicks))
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
            return Math.Max(FastRaceMinGapMs, Math.Min(FastRaceMaxGapMs, tcpRttMs * 2 + 60));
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
            long shieldRef = ft.ChStartedSw != 0 ? ft.ChStartedSw : ft.CreatedSw;
            if (shieldRef == 0) shieldRef = ft.LastAttemptSw;
            return ElapsedMs(shieldRef, nowSw) <= RstShieldWindowMs;
        }

        public static bool IsRetransmissionDue(FlowTrack ft, uint tcpSeq, long nowSw)
        {
            if (ft == null || ft.VerifiedWin || !ft.DesyncActive) return false;
            if (tcpSeq != ft.BaseSeq) return false;
            if (ElapsedMs(ft.LastAttemptSw, nowSw) < RetransMinGapMs) return false;
            long chRef = ft.ChStartedSw != 0 ? ft.ChStartedSw : ft.CreatedSw;
            return ElapsedMs(chRef, nowSw) <= MaxFlowRetransAgeMs;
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

        // ---------------- Plane 1: Batched Zero-Parse Fast-Path Main Data Loop (LSOv2-safe) ----------------

        internal static int ExtractPacketLengthFromBatch(byte[] buf, int off, int totalRecvLen, int pktIndex, int pktCount)
        {
            if (buf == null || off < 0 || off >= totalRecvLen || totalRecvLen > buf.Length) return 0;
            int rem = totalRecvLen - off;
            if (pktCount <= 1 || pktIndex >= pktCount - 1)
                return rem;
            if (rem < 20) return 0;
            int ver = (buf[off] >> 4) & 0x0F;
            if (ver == 4)
            {
                int ihl = (buf[off] & 0x0F) * 4;
                if (ihl < 20 || ihl > rem) return 0;
                int tot = IpUtil.ToUInt16Be(buf, off + 2);
                if (tot == 0) return rem;
                return (tot >= ihl && tot <= rem) ? tot : 0;
            }
            if (ver == 6)
            {
                if (rem < 40) return 0;
                int pl = IpUtil.ToUInt16Be(buf, off + 4);
                if (pl == 0) return rem;
                int tot = 40 + pl;
                return (tot >= 40 && tot <= rem) ? tot : 0;
            }
            return 0;
        }

        private static void FlushPendingRawBatch(
            IntPtr h, byte[] rawFlushBuf, WinDivertAddress[] rawFlushAddrs,
            ref int rawFlushCount, ref int rawFlushOff)
        {
            int cnt = rawFlushCount;
            int totBytes = rawFlushOff;
            if (cnt <= 0 || totBytes <= 0)
            {
                rawFlushCount = 0;
                rawFlushOff = 0;
                return;
            }
            rawFlushCount = 0;
            rawFlushOff = 0;
            if (!IsValidHandle(h)) return;

            long ti = Stopwatch.GetTimestamp();
            if (cnt == 1)
            {
                WinDivertAddress a0 = rawFlushAddrs[0];
                uint s0;
                WinDivertNative.WinDivertSend(h, rawFlushBuf, (uint)totBytes, out s0, ref a0);
            }
            else
            {
                uint sBatch;
                if (!WinDivertNative.WinDivertSendEx(
                        h, rawFlushBuf, (uint)totBytes, out sBatch, 0,
                        rawFlushAddrs, (uint)(cnt * WinDivertNative.AddressSizeBytes), IntPtr.Zero))
                {
                    int off = 0;
                    for (int i = 0; i < cnt && off < totBytes; i++)
                    {
                        int pLen = ExtractPacketLengthFromBatch(rawFlushBuf, off, totBytes, i, cnt);
                        if (pLen <= 0 || off + pLen > totBytes) break;
                        WinDivertAddress ai = rawFlushAddrs[i];
                        uint s1;
                        if (off == 0)
                        {
                            WinDivertNative.WinDivertSend(h, rawFlushBuf, (uint)pLen, out s1, ref ai);
                        }
                        else
                        {
                            byte[] tmp = ByteBufferPool.Rent(pLen);
                            Buffer.BlockCopy(rawFlushBuf, off, tmp, 0, pLen);
                            WinDivertNative.WinDivertSend(h, tmp, (uint)pLen, out s1, ref ai);
                            ByteBufferPool.Return(tmp);
                        }
                        off += pLen;
                    }
                }
            }
            t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti;
        }

        private static void QueueOrSendRaw(
            IntPtr h, byte[] srcBuf, int off, int pktLen, ref WinDivertAddress addr,
            int pktCount, byte[] rawFlushBuf, WinDivertAddress[] rawFlushAddrs,
            ref int rawFlushCount, ref int rawFlushOff)
        {
            if (pktLen <= 0 || !IsValidHandle(h)) return;
            if (pktCount == 1)
            {
                if (off == 0)
                {
                    SendRaw(h, srcBuf, (uint)pktLen, ref addr);
                }
                else
                {
                    Buffer.BlockCopy(srcBuf, off, rawFlushBuf, 0, pktLen);
                    SendRaw(h, rawFlushBuf, (uint)pktLen, ref addr);
                }
                return;
            }
            if (rawFlushCount >= rawFlushAddrs.Length || rawFlushOff + pktLen > rawFlushBuf.Length)
                FlushPendingRawBatch(h, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
            if (pktLen > rawFlushBuf.Length)
            {
                if (off == 0)
                {
                    SendRaw(h, srcBuf, (uint)pktLen, ref addr);
                }
                else
                {
                    byte[] tmp = ByteBufferPool.Rent(pktLen);
                    Buffer.BlockCopy(srcBuf, off, tmp, 0, pktLen);
                    SendRaw(h, tmp, (uint)pktLen, ref addr);
                    ByteBufferPool.Return(tmp);
                }
                return;
            }
            Buffer.BlockCopy(srcBuf, off, rawFlushBuf, rawFlushOff, pktLen);
            rawFlushAddrs[rawFlushCount++] = addr;
            rawFlushOff += pktLen;
        }

        private void MainLoop()
        {
            t_isMainThread = true;
            try
            {
                int cores = Environment.ProcessorCount;
                if (cores >= 2)
                    SetThreadIdealProcessor(GetCurrentThread(), (uint)(cores - 1));
            }
            catch { }
            t_latRing = new long[31];
            t_latSort = new long[31];
            t_latCount = 0;
            t_latPos = 0;
            t_latTick = 0;
            byte[] warmBatchBuf;
            WinDivertAddress[] warmBatchAddrs;
            EnsureEmitBatchBuffers(out warmBatchBuf, out warmBatchAddrs);
            if (t_quicLadderBuf == null) t_quicLadderBuf = new byte[8];
            if (t_icmpBuf == null) t_icmpBuf = new byte[256];
            if (t_rstCopyBuf == null) t_rstCopyBuf = new byte[4096];
            if (t_raceCopyBuf == null) t_raceCopyBuf = new byte[4096];
            byte[] warmG681 = DecoyRings.GetStaticTlsGoogle681();
            if (warmG681 != null && warmG681.Length > 0)
            {
                string wsni; int wso, wsl, wsido, wsidl, wtot; bool wmpq;
                TlsAndQuicParser.TryParseTlsClientHello(warmG681, 0, warmG681.Length, out wsni, out wso, out wsl, out wsido, out wsidl, out wtot, out wmpq);
                string cachedWarm; byte flWarm;
                ResolveSniCached(warmG681, wso, wsl, out cachedWarm, out flWarm);
            }

            byte[] recvBuf = new byte[MaxPacketBuf];
            WinDivertAddress[] recvAddrs = new WinDivertAddress[RecvBatchAddrs];
            byte[] rawFlushBuf = new byte[MaxPacketBuf];
            WinDivertAddress[] rawFlushAddrs = new WinDivertAddress[RecvBatchAddrs];
            byte[] copyBuf = new byte[MaxPacketBuf];
            uint fullAddrLen = (uint)(recvAddrs.Length * WinDivertNative.AddressSizeBytes);

            while (_running)
            {
                IntPtr h = _hMain;
                if (!IsValidHandle(h)) break;

                uint recvLen;
                uint addrLen = fullAddrLen;
                if (!WinDivertNative.WinDivertRecvEx(h, recvBuf, (uint)recvBuf.Length, out recvLen, 0, recvAddrs, ref addrLen, IntPtr.Zero))
                {
                    if (!_running) break;
                    Thread.Sleep(1);
                    continue;
                }

                int totalRecv = (int)recvLen;
                int pktCount = (int)(addrLen / (uint)WinDivertNative.AddressSizeBytes);
                if (pktCount <= 0 || totalRecv <= 0) continue;

                int rawFlushCount = 0;
                int rawFlushOff = 0;
                int off = 0;
                for (int p = 0; p < pktCount && off < totalRecv; p++)
                {
                    int pktLen = ExtractPacketLengthFromBatch(recvBuf, off, totalRecv, p, pktCount);
                    if (pktLen <= 0 || off + pktLen > totalRecv) break;
                    DispatchMainPacket(h, recvBuf, off, pktLen, ref recvAddrs[p], pktCount,
                        copyBuf, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                    off += pktLen;
                }
                if (rawFlushCount > 0)
                    FlushPendingRawBatch(h, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
            }
        }

        private static int SynRingHash(uint srcIp, uint dstIp, uint ports)
        {
            return (int)(((srcIp * 2654435761u) ^ (dstIp * 2246822519u) ^ (ports * 3266489917u)) & (uint)SynRingMask);
        }

        internal bool TrySynRingInsert(uint srcIp, uint dstIp, ushort sPort, ushort dPort, uint synBaseSeq, long nowSw, uint ifIdx, uint subIfIdx, bool isRacer)
        {
            uint ports = ((uint)sPort << 16) | dPort;
            int baseIdx = SynRingHash(srcIp, dstIp, ports);
            int freeSlot = -1;
            for (int p = 0; p < 8; p++)
            {
                int s = (baseIdx + p) & SynRingMask;
                int f = _synRingFlags[s];
                if ((f & SynFlagOccupied) != 0)
                {
                    if (_synRing[s].SrcIp == srcIp && _synRing[s].DstIp == dstIp && _synRing[s].Ports == ports)
                    {
                        if (_synRing[s].BaseSeq == synBaseSeq)
                            return true;
                        Volatile.Write(ref _synRingFlags[s], 0);
                        _synRing[s].BaseSeq = synBaseSeq;
                        _synRing[s].ServerNextSeq = 0;
                        _synRing[s].CreatedSw = nowSw;
                        _synRing[s].SynAckSw = 0;
                        _synRing[s].NetworkIfIdx = ifIdx;
                        _synRing[s].NetworkSubIfIdx = subIfIdx;
                        _synRing[s].SynAckTtl = 0;
                        Volatile.Write(ref _synRingFlags[s], SynFlagOccupied | (isRacer ? SynFlagRacer : 0));
                        if (!isRacer && Volatile.Read(ref _synRingActive) == 0)
                            Volatile.Write(ref _synRingActive, 1);
                        return true;
                    }
                    if (freeSlot < 0 && ElapsedMs(_synRing[s].CreatedSw, nowSw) > 15000)
                        freeSlot = s;
                }
                else if (freeSlot < 0)
                {
                    freeSlot = s;
                }
            }
            if (freeSlot < 0) return false;
            Volatile.Write(ref _synRingFlags[freeSlot], 0);
            _synRing[freeSlot].SrcIp = srcIp;
            _synRing[freeSlot].DstIp = dstIp;
            _synRing[freeSlot].Ports = ports;
            _synRing[freeSlot].BaseSeq = synBaseSeq;
            _synRing[freeSlot].ServerNextSeq = 0;
            _synRing[freeSlot].CreatedSw = nowSw;
            _synRing[freeSlot].SynAckSw = 0;
            _synRing[freeSlot].NetworkIfIdx = ifIdx;
            _synRing[freeSlot].NetworkSubIfIdx = subIfIdx;
            _synRing[freeSlot].SynAckTtl = 0;
            Volatile.Write(ref _synRingFlags[freeSlot], SynFlagOccupied | (isRacer ? SynFlagRacer : 0));
            if (!isRacer && Volatile.Read(ref _synRingActive) == 0)
                Volatile.Write(ref _synRingActive, 1);
            return true;
        }

        internal bool TrySynRingRecordSynAck(uint clientIp, uint serverIp, ushort clientPort, ushort serverPort, uint serverNextSeq, byte ttl, long nowSw)
        {
            uint ports = ((uint)clientPort << 16) | serverPort;
            int baseIdx = SynRingHash(clientIp, serverIp, ports);
            for (int p = 0; p < 8; p++)
            {
                int s = (baseIdx + p) & SynRingMask;
                int f = _synRingFlags[s];
                if ((f & SynFlagOccupied) != 0 &&
                    _synRing[s].SrcIp == clientIp && _synRing[s].DstIp == serverIp && _synRing[s].Ports == ports)
                {
                    _synRing[s].ServerNextSeq = serverNextSeq;
                    _synRing[s].SynAckTtl = ttl;
                    _synRing[s].SynAckSw = nowSw;
                    Volatile.Write(ref _synRingFlags[s], f | SynFlagSynAck);
                    int q = (int)((serverIp * 2654435761u) & 1023u);
                    if (_ttlQuick[q].Ip != serverIp || _ttlQuick[q].Ttl != ttl || ElapsedMs(_ttlQuick[q].LastSw, nowSw) >= 600000)
                    {
                        _ttlQuick[q].Ip = serverIp;
                        _ttlQuick[q].Ttl = ttl;
                        _ttlQuick[q].LastSw = nowSw;
                        long nowTicks = ApproxUtcTicks();
                        long expTicks = nowTicks + TimeSpan.FromMinutes(60).Ticks;
                        var key = new IpKey(serverIp);
                        TtlCacheEntry curTtl;
                        if (_synAckTtlByIp.TryGetValue(key, out curTtl) && curTtl != null)
                        {
                            curTtl.Ttl = ttl;
                            curTtl.ExpiresTicks = expTicks;
                        }
                        else
                        {
                            _synAckTtlByIp[key] = new TtlCacheEntry { Ttl = ttl, ExpiresTicks = expTicks };
                        }
                        _bandit.UpdateServerHopEstimateByKey(IpUtil.Slash24(serverIp), ttl, nowTicks);
                    }
                    if (!_synNoAckCount.IsEmpty)
                    {
                        WinCacheEntry ig;
                        _synNoAckCount.TryRemove(serverIp, out ig);
                    }
                    return true;
                }
            }
            return false;
        }

        internal bool TrySynRingConsume(uint srcIp, uint dstIp, ushort sPort, ushort dPort, out SynRingSlot slot, out int flags)
        {
            uint ports = ((uint)sPort << 16) | dPort;
            int baseIdx = SynRingHash(srcIp, dstIp, ports);
            for (int p = 0; p < 8; p++)
            {
                int s = (baseIdx + p) & SynRingMask;
                int f = _synRingFlags[s];
                if ((f & SynFlagOccupied) != 0 &&
                    _synRing[s].SrcIp == srcIp && _synRing[s].DstIp == dstIp && _synRing[s].Ports == ports)
                {
                    slot = _synRing[s];
                    flags = f;
                    Volatile.Write(ref _synRingFlags[s], 0);
                    return true;
                }
            }
            slot = default(SynRingSlot);
            flags = 0;
            return false;
        }

        internal bool TrySynRingMarkDomestic(uint srcIp, uint dstIp, ushort sPort, ushort dPort)
        {
            uint ports = ((uint)sPort << 16) | dPort;
            int baseIdx = SynRingHash(srcIp, dstIp, ports);
            for (int p = 0; p < 8; p++)
            {
                int s = (baseIdx + p) & SynRingMask;
                int f = _synRingFlags[s];
                if ((f & SynFlagOccupied) != 0 &&
                    _synRing[s].SrcIp == srcIp && _synRing[s].DstIp == dstIp && _synRing[s].Ports == ports)
                {
                    Volatile.Write(ref _synRingFlags[s], f | SynFlagDomestic);
                    return true;
                }
            }
            return false;
        }

        internal bool TrySynRingCheckAndClearDomestic(uint clientIp, uint serverIp, ushort clientPort, ushort serverPort)
        {
            uint ports = ((uint)clientPort << 16) | serverPort;
            int baseIdx = SynRingHash(clientIp, serverIp, ports);
            int want = SynFlagOccupied | SynFlagDomestic;
            for (int p = 0; p < 8; p++)
            {
                int s = (baseIdx + p) & SynRingMask;
                int f = _synRingFlags[s];
                if ((f & want) == want &&
                    _synRing[s].SrcIp == clientIp && _synRing[s].DstIp == serverIp && _synRing[s].Ports == ports)
                {
                    Volatile.Write(ref _synRingFlags[s], 0);
                    return true;
                }
            }
            return false;
        }

        internal bool TrySynRingClear(uint clientIp, uint serverIp, ushort clientPort, ushort serverPort)
        {
            uint ports = ((uint)clientPort << 16) | serverPort;
            int baseIdx = SynRingHash(clientIp, serverIp, ports);
            for (int p = 0; p < 8; p++)
            {
                int s = (baseIdx + p) & SynRingMask;
                int f = _synRingFlags[s];
                if ((f & SynFlagOccupied) != 0 &&
                    _synRing[s].SrcIp == clientIp && _synRing[s].DstIp == serverIp && _synRing[s].Ports == ports)
                {
                    Volatile.Write(ref _synRingFlags[s], 0);
                    return true;
                }
            }
            return false;
        }

        private byte LookupTtlQuick(uint dstIp, long nowSw)
        {
            int q = (int)((dstIp * 2654435761u) & 1023u);
            if (_ttlQuick[q].Ip == dstIp && _ttlQuick[q].Ttl > 0 && ElapsedMs(_ttlQuick[q].LastSw, nowSw) < 3600000)
                return _ttlQuick[q].Ttl;
            return 0;
        }

        private void DispatchMainPacket(
            IntPtr h, byte[] recvBuf, int off, int pktLen, ref WinDivertAddress addr, int pktCount,
            byte[] copyBuf, byte[] rawFlushBuf, WinDivertAddress[] rawFlushAddrs,
            ref int rawFlushCount, ref int rawFlushOff)
        {
            t_mainIoctlTicks = 0;
            long t0 = Stopwatch.GetTimestamp();
            if (_l4Paused || _vpnSymbiosisPaused || IsVirtualInterface(addr.NetworkIfIdx))
            {
                RecordKernelLatency(t0);
                QueueOrSendRaw(h, recvBuf, off, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                return;
            }

            // Zero-parse inline fast-paths directly over recvBuf[off..] (zero ParsedPacket parse, zero copy).
            byte vByte = recvBuf[off];
            if ((vByte >> 4) == 4 && pktLen >= 29 && (recvBuf[off + 6] & 0x1F) == 0 && recvBuf[off + 7] == 0)
            {
                byte proto = recvBuf[off + 9];
                int ihl = (vByte & 0x0F) * 4;
                if (proto == 6 && pktLen >= 40 && ihl >= 20 && ihl + 20 <= pktLen)
                {
                    int l4 = off + ihl;
                    byte flags = recvBuf[l4 + 13];
                    if (addr.Outbound && (flags & 0x16) == 0x02)
                    {
                        ushort dPortSyn = (ushort)((recvBuf[l4 + 2] << 8) | recvBuf[l4 + 3]);
                        if (IsHttpsPort(dPortSyn) && _mode != BypassMode.Relay && _mode != BypassMode.Gaming)
                        {
                            uint dstIpSyn = IpUtil.ToUInt32Be(recvBuf, off + 16);
                            if (_blackholedIpv4.IsEmpty || !IsBlackholedWithHealthySibling(dstIpSyn, ApproxUtcTicks()))
                            {
                                uint srcIpSyn = IpUtil.ToUInt32Be(recvBuf, off + 12);
                                ushort sPortSyn = (ushort)((recvBuf[l4] << 8) | recvBuf[l4 + 1]);
                                uint synBaseSeq = unchecked(IpUtil.ToUInt32Be(recvBuf, l4 + 4) + 1u);
                                byte ttlSyn = recvBuf[off + 8];
                                if (TrySynRingInsert(srcIpSyn, dstIpSyn, sPortSyn, dPortSyn, synBaseSeq, t0,
                                        addr.NetworkIfIdx, addr.NetworkSubIfIdx, ttlSyn >= 118 && ttlSyn <= 122))
                                {
                                    RecordKernelLatency(t0);
                                    QueueOrSendRaw(h, recvBuf, off, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                                    return;
                                }
                            }
                        }
                    }
                    else if (!addr.Outbound && (flags & 0x16) == 0x12)
                    {
                        ushort sPortSa = (ushort)((recvBuf[l4] << 8) | recvBuf[l4 + 1]);
                        if (IsHttpsPort(sPortSa))
                        {
                            uint srcIpSa = IpUtil.ToUInt32Be(recvBuf, off + 12);
                            uint dstIpSa = IpUtil.ToUInt32Be(recvBuf, off + 16);
                            ushort dPortSa = (ushort)((recvBuf[l4 + 2] << 8) | recvBuf[l4 + 3]);
                            uint srvNextSeq = unchecked(IpUtil.ToUInt32Be(recvBuf, l4 + 4) + 1u);
                            if (TrySynRingRecordSynAck(dstIpSa, srcIpSa, dPortSa, sPortSa, srvNextSeq, recvBuf[off + 8], t0))
                            {
                                RecordKernelLatency(t0);
                                QueueOrSendRaw(h, recvBuf, off, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                                return;
                            }
                        }
                    }
                    else if ((flags & 0x04) != 0)
                    {
                        if (addr.Outbound)
                        {
                            ushort dPortR = (ushort)((recvBuf[l4 + 2] << 8) | recvBuf[l4 + 3]);
                            if (IsHttpsPort(dPortR))
                            {
                                uint srcIpR = IpUtil.ToUInt32Be(recvBuf, off + 12);
                                uint dstIpR = IpUtil.ToUInt32Be(recvBuf, off + 16);
                                ushort sPortR = (ushort)((recvBuf[l4] << 8) | recvBuf[l4 + 1]);
                                if (!TrySynRingClear(srcIpR, dstIpR, sPortR, dPortR) && !_flows.IsEmpty)
                                {
                                    var rKey = new FlowKeyUnified(srcIpR, dstIpR, sPortR, dPortR, 6);
                                    FlowTrack rem;
                                    if (_flows.TryRemove(rKey, out rem) && rem != null)
                                    {
                                        Interlocked.Decrement(ref _flowsCount);
                                        if (!_pendingFlows.IsEmpty)
                                        {
                                            FlowTrack pIg;
                                            _pendingFlows.TryRemove(rKey, out pIg);
                                        }
                                        if (rem.PendingHelloEndSeq != 0)
                                        {
                                            lock (rem.Sync) SetPendingHelloEndSeq(rem, 0);
                                        }
                                    }
                                }
                                RecordKernelLatency(t0);
                                QueueOrSendRaw(h, recvBuf, off, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                                return;
                            }
                        }
                        else
                        {
                            ushort sPortR = (ushort)((recvBuf[l4] << 8) | recvBuf[l4 + 1]);
                            if (IsHttpsPort(sPortR) &&
                                TrySynRingClear(IpUtil.ToUInt32Be(recvBuf, off + 16), IpUtil.ToUInt32Be(recvBuf, off + 12),
                                    (ushort)((recvBuf[l4 + 2] << 8) | recvBuf[l4 + 3]), sPortR))
                            {
                                RecordKernelLatency(t0);
                                QueueOrSendRaw(h, recvBuf, off, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                                return;
                            }
                        }
                    }
                    else if ((flags & 0x06) == 0)
                    {
                        if (!addr.Outbound)
                        {
                            uint srcIp = IpUtil.ToUInt32Be(recvBuf, off + 12);
                            uint dstIp = IpUtil.ToUInt32Be(recvBuf, off + 16);
                            ushort sPort = (ushort)((recvBuf[l4] << 8) | recvBuf[l4 + 1]);
                            ushort dPort = (ushort)((recvBuf[l4 + 2] << 8) | recvBuf[l4 + 3]);
                            if (IsHttpsPort(sPort) && TrySynRingCheckAndClearDomestic(dstIp, srcIp, dPort, sPort))
                            {
                                RecordKernelLatency(t0);
                                QueueOrSendRaw(h, recvBuf, off, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                                return;
                            }
                            var inKey = new FlowKeyUnified(dstIp, srcIp, dPort, sPort, 6);
                            FlowTrack rxFt;
                            if (!_flows.TryGetValue(inKey, out rxFt) || rxFt == null || rxFt.VerifiedWin)
                            {
                                RecordKernelLatency(t0);
                                QueueOrSendRaw(h, recvBuf, off, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                                return;
                            }
                            if (IsHttpsPort(sPort))
                            {
                                int thlIn = ((recvBuf[l4 + 12] >> 4) & 0x0F) * 4;
                                if (thlIn >= 20 && ihl + thlIn + 6 <= pktLen)
                                {
                                    int pOffIn = l4 + thlIn;
                                    int pLenIn = pktLen - ihl - thlIn;
                                    if (TlsAndQuicParser.IsTlsServerHello(recvBuf, pOffIn, pLenIn))
                                    {
                                        CompleteVerifiedServerHello(rxFt, inKey, false, srcIp, IpUtil.Slash24(srcIp), t0);
                                        RecordKernelLatency(t0);
                                        QueueOrSendRaw(h, recvBuf, off, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                                        return;
                                    }
                                }
                            }
                        }
                        else
                        {
                            int thl = ((recvBuf[l4 + 12] >> 4) & 0x0F) * 4;
                            if (thl >= 20 && ihl + thl <= pktLen)
                            {
                                ushort dPort = (ushort)((recvBuf[l4 + 2] << 8) | recvBuf[l4 + 3]);
                                int pLen = pktLen - ihl - thl;
                                int pOff = l4 + thl;
                                if (IsHttpsPort(dPort) && pLen > 0)
                                {
                                    if (!(pLen >= 6 && recvBuf[pOff] == 0x16 && recvBuf[pOff + 1] == 0x03))
                                    {
                                        if (Volatile.Read(ref _activePqPending) <= 0)
                                        {
                                            RecordKernelLatency(t0);
                                            QueueOrSendRaw(h, recvBuf, off, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                                            return;
                                        }
                                        uint txSrcIp = IpUtil.ToUInt32Be(recvBuf, off + 12);
                                        uint txDstIp = IpUtil.ToUInt32Be(recvBuf, off + 16);
                                        ushort txSPort = (ushort)((recvBuf[l4] << 8) | recvBuf[l4 + 1]);
                                        FlowTrack txFt;
                                        if (!_flows.TryGetValue(new FlowKeyUnified(txSrcIp, txDstIp, txSPort, dPort, 6), out txFt) ||
                                            txFt == null || txFt.VerifiedWin || (txFt.SniCompleteInSeg1 && Volatile.Read(ref txFt.PqReasmNeed) == 0))
                                        {
                                            RecordKernelLatency(t0);
                                            QueueOrSendRaw(h, recvBuf, off, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                                            return;
                                        }
                                    }
                                    else if (pLen >= 11 && recvBuf[pOff + 5] == 0x01 &&
                                             _mode != BypassMode.Relay && _mode != BypassMode.Gaming)
                                    {
                                        int sniOffD, sniLenD, sidOffD, sidLenD, totalRecLenD;
                                        bool isMultiPqD;
                                        if (TlsAndQuicParser.TryParseTlsClientHelloSpan(recvBuf, pOff, pLen,
                                                out sniOffD, out sniLenD, out sidOffD, out sidLenD, out totalRecLenD, out isMultiPqD) &&
                                            sniOffD >= 0 && sniLenD > 0)
                                        {
                                            string domSni;
                                            byte domFlags;
                                            ResolveSniCached(recvBuf, sniOffD, sniLenD, out domSni, out domFlags);
                                            if ((domFlags & HostFlagPureDomestic) != 0)
                                            {
                                                uint srcIpD = IpUtil.ToUInt32Be(recvBuf, off + 12);
                                                uint dstIpD = IpUtil.ToUInt32Be(recvBuf, off + 16);
                                                ushort sPortD = (ushort)((recvBuf[l4] << 8) | recvBuf[l4 + 1]);
                                                TrySynRingMarkDomestic(srcIpD, dstIpD, sPortD, dPort);
                                                RecordKernelLatency(t0);
                                                QueueOrSendRaw(h, recvBuf, off, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                                                return;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                else if (addr.Outbound && proto == 17 && ihl >= 20 && ihl + 9 <= pktLen)
                {
                    int l4 = off + ihl;
                    ushort dPort = (ushort)((recvBuf[l4 + 2] << 8) | recvBuf[l4 + 3]);
                    if (dPort == 443 && (recvBuf[l4 + 8] & 0x80) == 0)
                    {
                        uint dstIp = IpUtil.ToUInt32Be(recvBuf, off + 16);
                        if (!IpUtil.IsGoogleVideoIp(dstIp) &&
                            ((Volatile.Read(ref _localGgcCount) == 0 && Volatile.Read(ref _dnsGgcCount) == 0) ||
                             (!IsLocalGgcIp(dstIp) && !IsDnsGgcIp(dstIp))))
                        {
                            RecordKernelLatency(t0);
                            QueueOrSendRaw(h, recvBuf, off, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                            return;
                        }
                    }
                }
            }

            // Preserve strict FIFO ordering: flush earlier queued passthrough packets before handling/emitting this packet.
            if (rawFlushCount > 0)
                FlushPendingRawBatch(h, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);

            byte[] workBuf;
            if (off == 0)
            {
                workBuf = recvBuf;
            }
            else
            {
                Buffer.BlockCopy(recvBuf, off, copyBuf, 0, pktLen);
                workBuf = copyBuf;
            }

            ParsedPacket pkt;
            if (!ParsedPacket.TryParse(workBuf, pktLen, out pkt) || pkt.IsIcmp)
            {
                RecordKernelLatency(t0);
                QueueOrSendRaw(h, workBuf, 0, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                return;
            }
            if (pkt.IsIPv6 && !addr.Outbound && pkt.IsTcp && !pkt.Syn && !pkt.Rst)
            {
                FlowTrack rxFt;
                if (!_flows.TryGetValue(MakeInReverseKey(pkt), out rxFt) || rxFt == null || rxFt.VerifiedWin)
                {
                    RecordKernelLatency(t0);
                    QueueOrSendRaw(h, workBuf, 0, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                    return;
                }
            }
            if (pkt.IsIPv6 && addr.Outbound && pkt.IsTcp && IsHttpsPort(pkt.DstPort) && !pkt.Syn && !pkt.Rst &&
                pkt.PayloadLen > 0 && !(pkt.PayloadLen >= 6 && workBuf[pkt.PayloadOffset] == 0x16 && workBuf[pkt.PayloadOffset + 1] == 0x03))
            {
                if (Volatile.Read(ref _activePqPending) <= 0)
                {
                    RecordKernelLatency(t0);
                    QueueOrSendRaw(h, workBuf, 0, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                    return;
                }
                FlowTrack txFt;
                if (!_flows.TryGetValue(MakeOutKey(pkt), out txFt) || txFt == null || txFt.VerifiedWin || (txFt.SniCompleteInSeg1 && Volatile.Read(ref txFt.PqReasmNeed) == 0))
                {
                    RecordKernelLatency(t0);
                    QueueOrSendRaw(h, workBuf, 0, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                    return;
                }
            }
            if (addr.Outbound && pkt.IsUdp && pkt.DstPort == 443 && pkt.PayloadLen > 0 && (workBuf[pkt.PayloadOffset] & 0x80) == 0)
            {
                if (pkt.IsIPv6 || (!IpUtil.IsGoogleVideoIp(pkt.IPv4Dst) &&
                    ((Volatile.Read(ref _localGgcCount) == 0 && Volatile.Read(ref _dnsGgcCount) == 0) ||
                    !ShouldRejectGgcQuic(pkt))))
                {
                    RecordKernelLatency(t0);
                    QueueOrSendRaw(h, workBuf, 0, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
                    return;
                }
            }

            bool consumed = false;
            try
            {
                consumed = addr.Outbound
                    ? HandleOutbound(h, workBuf, pktLen, pkt, ref addr, t0)
                    : HandleInbound(workBuf, pktLen, pkt, t0);
            }
            catch { }
            RecordKernelLatency(t0);
            if (!consumed)
                QueueOrSendRaw(h, workBuf, 0, pktLen, ref addr, pktCount, rawFlushBuf, rawFlushAddrs, ref rawFlushCount, ref rawFlushOff);
        }

        private void WarmMainHotPath()
        {
            byte[] dummy = new byte[54];
            dummy[0] = 0x45;
            IpUtil.WriteUInt16Be(dummy, 2, (ushort)dummy.Length);
            dummy[8] = 128;
            dummy[9] = 6;
            dummy[12] = 192; dummy[13] = 168; dummy[14] = 0; dummy[15] = 3;
            dummy[16] = 142; dummy[17] = 251; dummy[18] = 150; dummy[19] = 4;
            IpUtil.WriteUInt16Be(dummy, 20, 50000);
            IpUtil.WriteUInt16Be(dummy, 22, 443);
            dummy[32] = 0x50;
            dummy[33] = 0x18;
            dummy[40] = 0x16; dummy[41] = 0x03; dummy[42] = 0x03; dummy[43] = 0x00; dummy[44] = 0x09; dummy[45] = 0x02;

            ParsedPacket p;
            if (ParsedPacket.TryParse(dummy, dummy.Length, out p))
            {
                FlowKeyUnified outK = MakeOutKey(p);
                FlowKeyUnified inK = MakeInReverseKey(p);
                FlowTrack ft = RentFlowTrack();
                _flows.TryAdd(outK, ft);
                FlowTrack got;
                _flows.TryGetValue(inK, out got);
                _flows.TryGetValue(outK, out got);
                _flows.TryRemove(outK, out got);
                _pendingFlows.TryAdd(outK, ft);
                _pendingFlows.TryRemove(outK, out got);
                TtlCacheEntry tEnt;
                _synAckTtlByIp.TryGetValue(IpKey.DstOf(p), out tEnt);
                WinCacheEntry wEnt;
                _ipVerifiedWins.TryGetValue(p.IPv4Src, out wEnt);
                long exp;
                _dnsGgcIps.TryGetValue(p.IPv4Dst, out exp);
                _localGgcIps.TryGetValue(p.IPv4Dst, out exp);
                TlsAndQuicParser.IsTlsServerHello(dummy, p.PayloadOffset, p.PayloadLen);
                long _ = ApproxUtcTicks();
                ReturnFlowTrack(ft);
            }

            // JIT-warm domain classifiers, PacketCodec batch builders, StrategyBandit, and full KernelEngine
            // hot paths using an isolated scratch instance so live state and counters remain untouched.
            IpUtil.IsPureDomesticOrSkipForDesync("www.youtube.com");
            IpUtil.IsLocalOrUserExcluded("www.youtube.com");
            IpUtil.IsLocalOrUserExcluded("localhost");
            IpUtil.IsVpnOrProxyInfrastructureHost("www.youtube.com");
            IpUtil.IsGoogleVideoHost("rr1---sn-xapbiu-ov1e.googlevideo.com");
            IpUtil.IsTargetBlockedDomain("www.youtube.com");
            byte[] poolWarm = ByteBufferPool.Rent(2048);
            ByteBufferPool.Return(poolWarm);

            byte[] g681 = DecoyRings.GetStaticTlsGoogle681();
            if (g681 != null && g681.Length > 0)
            {
                string wsni; int wso, wsl, wsido, wsidl, wtot; bool wmpq;
                TlsAndQuicParser.TryParseTlsClientHello(g681, 0, g681.Length, out wsni, out wso, out wsl, out wsido, out wsidl, out wtot, out wmpq);
                int hRel, sRel, eRel;
                TlsAndQuicParser.TryFindSldBoundsNoAlloc(g681, 0, g681.Length, wso, wsl, out hRel, out sRel, out eRel);

                byte[] wCh = new byte[52 + g681.Length];
                wCh[0] = 0x45;
                IpUtil.WriteUInt16Be(wCh, 2, (ushort)wCh.Length);
                wCh[8] = 128; wCh[9] = 6;
                wCh[12] = 192; wCh[13] = 168; wCh[14] = 0; wCh[15] = 3;
                wCh[16] = 142; wCh[17] = 251; wCh[18] = 150; wCh[19] = 4;
                IpUtil.WriteUInt16Be(wCh, 20, 50001);
                IpUtil.WriteUInt16Be(wCh, 22, 443);
                IpUtil.WriteUInt32Be(wCh, 24, 10000u);
                IpUtil.WriteUInt32Be(wCh, 28, 20000u);
                wCh[32] = 0x80; wCh[33] = 0x18;
                IpUtil.WriteUInt16Be(wCh, 34, 64240);
                wCh[40] = 1; wCh[41] = 1; wCh[42] = 8; wCh[43] = 10;
                IpUtil.WriteUInt32Be(wCh, 44, 0x12345678u);
                IpUtil.WriteUInt32Be(wCh, 48, 0x00112233u);
                Buffer.BlockCopy(g681, 0, wCh, 52, g681.Length);
                Checksums.UpdateIpAndTransportChecksums(wCh, wCh.Length, false, 20, 6, 20, 32 + g681.Length);

                byte[] wSyn = new byte[40];
                wSyn[0] = 0x45; IpUtil.WriteUInt16Be(wSyn, 2, 40); wSyn[8] = 128; wSyn[9] = 6;
                Buffer.BlockCopy(wCh, 12, wSyn, 12, 8);
                IpUtil.WriteUInt16Be(wSyn, 20, 50001); IpUtil.WriteUInt16Be(wSyn, 22, 443);
                IpUtil.WriteUInt32Be(wSyn, 24, 9999u); wSyn[32] = 0x50; wSyn[33] = 0x02;

                byte[] wSynAck = new byte[40];
                wSynAck[0] = 0x45; IpUtil.WriteUInt16Be(wSynAck, 2, 40); wSynAck[8] = 56; wSynAck[9] = 6;
                Buffer.BlockCopy(wCh, 16, wSynAck, 12, 4); Buffer.BlockCopy(wCh, 12, wSynAck, 16, 4);
                IpUtil.WriteUInt16Be(wSynAck, 20, 443); IpUtil.WriteUInt16Be(wSynAck, 22, 50001);
                IpUtil.WriteUInt32Be(wSynAck, 24, 19999u); IpUtil.WriteUInt32Be(wSynAck, 28, 10000u);
                wSynAck[32] = 0x50; wSynAck[33] = 0x12;

                byte[] wSh = new byte[54];
                wSh[0] = 0x45; IpUtil.WriteUInt16Be(wSh, 2, 54); wSh[8] = 56; wSh[9] = 6;
                Buffer.BlockCopy(wSynAck, 12, wSh, 12, 8);
                IpUtil.WriteUInt16Be(wSh, 20, 443); IpUtil.WriteUInt16Be(wSh, 22, 50001);
                wSh[32] = 0x50; wSh[33] = 0x18;
                wSh[40] = 0x16; wSh[41] = 0x03; wSh[42] = 0x03; wSh[43] = 0x00; wSh[44] = 0x09; wSh[45] = 0x02;

                byte[] qPayload = DecoyRings.GetStaticQuicGoogleDecoy() ?? DecoyRings.BuildQuicV1InitialMagicScid("www.google.com");
                byte[] wQuic = new byte[28 + qPayload.Length];
                wQuic[0] = 0x45; IpUtil.WriteUInt16Be(wQuic, 2, (ushort)wQuic.Length); wQuic[8] = 128; wQuic[9] = 17;
                Buffer.BlockCopy(wCh, 12, wQuic, 12, 8);
                IpUtil.WriteUInt16Be(wQuic, 20, 50002); IpUtil.WriteUInt16Be(wQuic, 22, 443);
                IpUtil.WriteUInt16Be(wQuic, 24, (ushort)(8 + qPayload.Length));
                Buffer.BlockCopy(qPayload, 0, wQuic, 28, qPayload.Length);

                byte[] bBuf;
                WinDivertAddress[] bAddrs;
                EnsureEmitBatchBuffers(out bBuf, out bAddrs);
                WinDivertAddress wAddr = new WinDivertAddress { Outbound = true };
                int bTot;
                ParsedPacket pCh, pSyn, pSa, pSh, pQ;
                if (ParsedPacket.TryParse(wCh, wCh.Length, out pCh))
                {
                    DesyncBuilder.BuildNullGateBatch(wCh, wCh.Length, pCh, g681, 0, g681.Length, false, true, 2, "www.google.com", bBuf, bAddrs, ref wAddr, out bTot);
                    byte[] wPq = new byte[1600];
                    Buffer.BlockCopy(g681, 0, wPq, 0, Math.Min(g681.Length, wPq.Length));
                    for (int wi = g681.Length; wi < wPq.Length; wi++) wPq[wi] = (byte)(wi * 17 + 3);
                    Checksums.SumBytesForTest(0u, wPq, 0, 1360);
                    DesyncBuilder.BuildNullGateBatch(wCh, wCh.Length, pCh, wPq, 0, wPq.Length, false, true, 2, "www.google.com", bBuf, bAddrs, ref wAddr, out bTot, 0, false, wso, wsl);
                    DesyncBuilder.BuildQuadGateRandAckBatch(wCh, wCh.Length, pCh, g681, 0, g681.Length, 2, g681, wsidl > 0 ? wsido : 0, wsidl == 32 ? 32 : 0, bBuf, bAddrs, ref wAddr, out bTot);
                    DesyncBuilder.BuildTcpTlsDesyncBatch(wCh, wCh.Length, pCh, TcpStrategyId.ColexitCleanDisorder, 8, wsni, 52 + wso, wsl, null, bBuf, bAddrs, ref wAddr, out bTot);
                }
                if (ParsedPacket.TryParse(wQuic, wQuic.Length, out pQ))
                {
                    byte[] ladder = new byte[] { 10, 11 };
                    DesyncBuilder.BuildQuicMirageWaveV2Batch(wQuic, wQuic.Length, pQ, ladder, ladder.Length, bBuf, bAddrs, ref wAddr, out bTot);
                    byte[] icmpTmp = new byte[256];
                    int icmpLen;
                    DesyncBuilder.TryWriteIcmpPortUnreachableReply(wQuic, wQuic.Length, pQ, icmpTmp, out icmpLen);
                }

                var warmBandit = new StrategyBandit();
                long wNow = ApproxUtcTicks();
                uint wS24 = IpUtil.Slash24(pCh.IPv4Dst);
                int wFttl, wHops;
                warmBandit.UpdateServerHopEstimateByKey(wS24, 56, wNow);
                warmBandit.TryGetLearnedServerHopsByKey(wS24, out wHops, wNow);
                TcpStrategyId wStrat = warmBandit.SelectTcpStrategyByKey(wS24, _mode, 0, out wFttl, false, wNow);
                warmBandit.RecordTcpOutcomeByKey(wS24, wStrat, true, false, false, wNow);
                using (var warmKe = new KernelEngine(_config, warmBandit, _dns, null, null))
                {
                    if (ParsedPacket.TryParse(wSyn, wSyn.Length, out pSyn))
                        warmKe.HandleOutboundForTest(IntPtr.Zero, wSyn, wSyn.Length, pSyn, ref wAddr);
                    if (ParsedPacket.TryParse(wSynAck, wSynAck.Length, out pSa))
                        warmKe.HandleInboundForTest(wSynAck, wSynAck.Length, pSa);
                    if (ParsedPacket.TryParse(wCh, wCh.Length, out pCh))
                        warmKe.HandleOutboundForTest(IntPtr.Zero, wCh, wCh.Length, pCh, ref wAddr);
                    if (ParsedPacket.TryParse(wSh, wSh.Length, out pSh))
                        warmKe.HandleInboundForTest(wSh, wSh.Length, pSh);
                    if (ParsedPacket.TryParse(wQuic, wQuic.Length, out pQ))
                        warmKe.HandleOutboundQuicForTest(IntPtr.Zero, wQuic, wQuic.Length, pQ, ref wAddr);
                }
            }
        }

        private void RecordKernelLatency(long t0)
        {
            if (Volatile.Read(ref _kernelWarmupSamples) <= 16 && Interlocked.Increment(ref _kernelWarmupSamples) <= 16) return;
            long dt = Stopwatch.GetTimestamp() - t0 - t_mainIoctlTicks;
            if (dt < 0) dt = 0;
            long usX100 = (long)(dt * TicksToUsX100);
            long[] ring = t_latRing;
            long[] sort = t_latSort;
            if (ring == null || sort == null)
            {
                ring = new long[31];
                sort = new long[31];
                t_latRing = ring;
                t_latSort = sort;
                t_latCount = 0;
                t_latPos = 0;
                t_latTick = 0;
            }
            int pos = t_latPos;
            ring[pos] = usX100;
            pos++;
            if (pos >= 31) pos = 0;
            t_latPos = pos;
            int n = t_latCount;
            if (n < 31) { n++; t_latCount = n; }
            int tick = ++t_latTick;
            if (n < 31 || (tick & 3) == 0)
            {
                for (int i = 0; i < n; i++) sort[i] = ring[i];
                for (int i = 1; i < n; i++)
                {
                    long key = sort[i];
                    int j = i - 1;
                    while (j >= 0 && sort[j] > key)
                    {
                        sort[j + 1] = sort[j];
                        j--;
                    }
                    sort[j + 1] = key;
                }
                Interlocked.Exchange(ref _avgKernelUsX100, sort[n >> 1]);
                Interlocked.Exchange(ref _p95KernelUsX100, sort[(n * 95) / 100]);
            }
        }

        private bool HandleOutbound(IntPtr h, byte[] buf, int len, ParsedPacket pkt, ref WinDivertAddress addr, long nowSw = 0)
        {
            if (_vpnSymbiosisPaused || _mode == BypassMode.Relay || _mode == BypassMode.Gaming) return false;

            if (pkt.IsTcp)
            {
                if (IsHttpsPort(pkt.DstPort))
                    return HandleOutboundTcpHttps(h, buf, len, pkt, ref addr, nowSw);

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
                    return HandleOutboundQuic(h, buf, len, pkt, ref addr, nowSw);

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

        private static FlowKeyUnified MakeUdpOutKey(ParsedPacket pkt)
        {
            return pkt.IsIPv6
                ? new FlowKeyUnified(pkt.SrcHi, pkt.SrcLo, pkt.DstHi, pkt.DstLo, pkt.SrcPort, pkt.DstPort, 17)
                : new FlowKeyUnified(pkt.IPv4Src, pkt.IPv4Dst, pkt.SrcPort, pkt.DstPort, 17);
        }

        private static FlowKeyUnified MakeUdpInReverseKey(ParsedPacket pkt)
        {
            return pkt.IsIPv6
                ? new FlowKeyUnified(pkt.DstHi, pkt.DstLo, pkt.SrcHi, pkt.SrcLo, pkt.DstPort, pkt.SrcPort, 17)
                : new FlowKeyUnified(pkt.IPv4Dst, pkt.IPv4Src, pkt.DstPort, pkt.SrcPort, 17);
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
            return _dnsGgcIps.TryGetValue(ipBe, out exp) && exp > ApproxUtcTicks();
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
            if (endSeq != 0)
                Interlocked.Increment(ref _pqArmSeq);
            if (ft.PendingHelloEndSeq == 0 && endSeq != 0)
                Interlocked.Increment(ref _activePqPending);
            else if (ft.PendingHelloEndSeq != 0 && endSeq == 0)
                Interlocked.Decrement(ref _activePqPending);
            ft.PendingHelloEndSeq = endSeq;
        }

        private void ReplaceFlow(FlowKeyUnified key, FlowTrack ft)
        {
            if (_flows.TryAdd(key, ft))
            {
                Interlocked.Increment(ref _flowsCount);
                return;
            }
            for (int i = 0; i < 4; i++)
            {
                FlowTrack old;
                if (!_flows.TryGetValue(key, out old))
                {
                    if (_flows.TryAdd(key, ft))
                    {
                        Interlocked.Increment(ref _flowsCount);
                        return;
                    }
                    continue;
                }
                if (old != null && !ReferenceEquals(old, ft))
                {
                    lock (old.Sync) SetPendingHelloEndSeq(old, 0);
                }
                if (_flows.TryUpdate(key, ft, old))
                    return;
            }
            _flows[key] = ft;
        }

        private bool HandleOutboundTcpHttps(IntPtr h, byte[] buf, int len, ParsedPacket pkt, ref WinDivertAddress addr, long nowSw = 0)
        {
            FlowKeyUnified fKey = MakeOutKey(pkt);
            if (nowSw == 0) nowSw = Stopwatch.GetTimestamp();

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
                long synNowTicks = ApproxUtcTicks();
                if (!pkt.IsIPv6 && !_blackholedIpv4.IsEmpty && IsBlackholedWithHealthySibling(pkt.IPv4Dst, synNowTicks))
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
                if (Volatile.Read(ref _flowsCount) < MaxTrackedFlows)
                {
                    FlowTrack ft = RentFlowTrack();
                    ft.IsIPv6 = pkt.IsIPv6;
                    ft.DstIpV4 = pkt.IPv4Dst;
                    ft.DstHi = pkt.DstHi;
                    ft.DstLo = pkt.DstLo;
                    ft.LocalV4 = pkt.IPv4Src;
                    ft.LocalHi = pkt.SrcHi;
                    ft.LocalLo = pkt.SrcLo;
                    ft.LocalPort = pkt.SrcPort;
                    ft.RemotePort = pkt.DstPort;
                    ft.NetworkIfIdx = addr.NetworkIfIdx;
                    ft.NetworkSubIfIdx = addr.NetworkSubIfIdx;
                    ft.BaseSeq = synBaseSeq;
                    ft.ClientNextSeq = synBaseSeq;
                    ft.CreatedSw = nowSw;
                    ft.LastAttemptSw = nowSw;
                    ft.LastSeenSw = nowSw;
                    ft.IsRacerChild = (pkt.Ttl >= 118 && pkt.Ttl <= 122);
                    if (!_synAckTtlByIp.IsEmpty)
                    {
                        TtlCacheEntry cachedTtl;
                        if (_synAckTtlByIp.TryGetValue(IpKey.DstOf(pkt), out cachedTtl) && cachedTtl != null &&
                            cachedTtl.ExpiresTicks > synNowTicks && cachedTtl.Ttl > 0)
                            ft.SynAckTtl = cachedTtl.Ttl;
                    }
                    if (_flows.TryAdd(fKey, ft))
                    {
                        Interlocked.Increment(ref _flowsCount);
                        if (!ft.IsRacerChild || Volatile.Read(ref ft.PqReasmNeed) > 0)
                            _pendingFlows[fKey] = ft;
                        return false;
                    }
                    ReturnFlowTrack(ft);
                }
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
                if (existingSyn != null || Volatile.Read(ref _flowsCount) < MaxTrackedFlows)
                {
                    FlowTrack ft = RentFlowTrack();
                    ft.IsIPv6 = pkt.IsIPv6;
                    ft.DstIpV4 = pkt.IPv4Dst;
                    ft.DstHi = pkt.DstHi;
                    ft.DstLo = pkt.DstLo;
                    ft.LocalV4 = pkt.IPv4Src;
                    ft.LocalHi = pkt.SrcHi;
                    ft.LocalLo = pkt.SrcLo;
                    ft.LocalPort = pkt.SrcPort;
                    ft.RemotePort = pkt.DstPort;
                    ft.NetworkIfIdx = addr.NetworkIfIdx;
                    ft.NetworkSubIfIdx = addr.NetworkSubIfIdx;
                    ft.BaseSeq = synBaseSeq;
                    ft.ClientNextSeq = synBaseSeq;
                    ft.CreatedSw = nowSw;
                    ft.LastAttemptSw = nowSw;
                    ft.LastSeenSw = nowSw;
                    ft.IsRacerChild = (pkt.Ttl >= 118 && pkt.Ttl <= 122);
                    if (!_synAckTtlByIp.IsEmpty)
                    {
                        TtlCacheEntry cachedTtl;
                        if (_synAckTtlByIp.TryGetValue(IpKey.DstOf(pkt), out cachedTtl) && cachedTtl != null &&
                            cachedTtl.ExpiresTicks > synNowTicks && cachedTtl.Ttl > 0)
                            ft.SynAckTtl = cachedTtl.Ttl;
                    }
                    ReplaceFlow(fKey, ft);
                    if (!ft.IsRacerChild || Volatile.Read(ref ft.PqReasmNeed) > 0)
                        _pendingFlows[fKey] = ft;
                }
                return false;
            }

            if (pkt.PayloadLen <= 0) return false;

            FlowTrack track;
            _flows.TryGetValue(fKey, out track);

            if (track != null && track.VerifiedWin && pkt.PayloadLen >= 6 &&
                buf[pkt.PayloadOffset] == 0x16 && buf[pkt.PayloadOffset + 1] == 0x03 &&
                buf[pkt.PayloadOffset + 5] == 0x01 && pkt.TcpSeq != track.BaseSeq)
            {
                track = null;
            }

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

                    uint gapPrevEndSeq = 0;
                    bool gapPrevNeeds = false;
                    // Colexit v19.0 NullGate Full-PQ ClientHello reassembly (holds Seg 1..3 up to 6144B; 0ms gap flush, 35ms timer).
                    if (!track.VerifiedWin && Volatile.Read(ref track.PqReasmNeed) > 0)
                    {
                        uint expectedSeq = unchecked(track.BaseSeq + (uint)track.PqReasmLen);
                        if (pkt.TcpSeq == expectedSeq && pkt.PayloadLen > 0)
                        {
                            // Save Seg 2/3 into SavedContSegs too so if a non-racer flow rotates away from
                            // ColexitDualWave/ColexitChronoWave to HostFakeSplitBadAck/SeqOvlMicroDisorder on Attempt 1+,
                            // EmitSavedContinuationsSnapshot still re-emits Seg 2/3!
                            if (!track.IsRacerChild && !(track.AttemptIdx == 0 && StrategyUsesFullChReasmForTest(track.Strat)) && len > 0 && len <= 4096)
                            {
                                if (track.SavedContSegs == null) track.SavedContSegs = new List<FlowTrack.SavedContSeg>(3);
                                bool contExists = false;
                                for (int ci = 0; ci < track.SavedContSegs.Count; ci++)
                                {
                                    if (track.SavedContSegs[ci].TcpSeq == pkt.TcpSeq) { contExists = true; break; }
                                }
                                if (!contExists && track.SavedContSegs.Count < 3)
                                {
                                    byte[] segCopy = new byte[len];
                                    Buffer.BlockCopy(buf, 0, segCopy, 0, len);
                                    track.SavedContSegs.Add(new FlowTrack.SavedContSeg
                                    {
                                        TcpSeq = pkt.TcpSeq,
                                        Buf = segCopy,
                                        Len = len,
                                        Addr = addr
                                    });
                                }
                            }
                            int copyLen = Math.Min(pkt.PayloadLen, 6144 - track.PqReasmLen);
                            if (copyLen > 0)
                            {
                                if (track.PqReasmBuf == null || track.PqReasmLen + copyLen > track.PqReasmBuf.Length)
                                {
                                    int newSize = Math.Min(6144, Math.Max(track.PqReasmNeed, track.PqReasmLen + copyLen));
                                    byte[] oldBuf = track.PqReasmBuf;
                                    bool oldPooled = track.PqReasmBufPooled;
                                    byte[] grown = ByteBufferPool.Rent(newSize);
                                    if (oldBuf != null && track.PqReasmLen > 0)
                                        Buffer.BlockCopy(oldBuf, 0, grown, 0, Math.Min(track.PqReasmLen, newSize));
                                    track.PqReasmBuf = grown;
                                    track.PqReasmBufPooled = true;
                                    if (oldBuf != null && oldPooled)
                                        ByteBufferPool.Return(oldBuf);
                                }
                                Buffer.BlockCopy(buf, pkt.PayloadOffset, track.PqReasmBuf, track.PqReasmLen, copyLen);
                                track.PqReasmLen += copyLen;
                            }
                            if (track.PqReasmLen >= track.PqReasmNeed || track.PqReasmLen >= 6144)
                            {
                                CompletePqReasmAndEmit(h, track, nowSw, isTimeoutFlush: false);
                            }
                            return true;
                        }
                        if (SeqAfter(pkt.TcpSeq, expectedSeq))
                        {
                            // Non-PSH middle segment of a 3-seg PQ ClientHello bypassed MainFilter:
                            // flush Seg 1 immediately at 0ms instead of waiting for timer, then fall through to HandlePqContinuationSegment.
                            gapPrevEndSeq = track.PendingHelloEndSeq;
                            gapPrevNeeds = track.PendingHelloNeedsDesync;
                            CompletePqReasmAndEmit(h, track, nowSw, isTimeoutFlush: true);
                            if (!track.DesyncActive)
                            {
                                gapPrevEndSeq = 0;
                                gapPrevNeeds = false;
                            }
                        }
                        else if (pkt.TcpSeq == track.BaseSeq)
                        {
                            if (ElapsedMs(track.PqReasmStartSw, nowSw) >= 35)
                                CompletePqReasmAndEmit(h, track, nowSw, isTimeoutFlush: true);
                            return true;
                        }
                    }

                    // Strict PQ Seg 2 / Seg 3 continuation guard: NEVER shred non-ClientHello TLS records (CCS/Finished).
                    uint effPendingEndSeq = track.PendingHelloEndSeq != 0 ? track.PendingHelloEndSeq : gapPrevEndSeq;
                    if (!track.VerifiedWin && !track.SniCompleteInSeg1 && effPendingEndSeq != 0 &&
                        SeqAfter(pkt.TcpSeq, track.BaseSeq) && SeqBefore(pkt.TcpSeq, effPendingEndSeq))
                    {
                        if (pkt.PayloadLen >= 2 && buf[pkt.PayloadOffset] == 0x14 && buf[pkt.PayloadOffset + 1] == 0x03)
                            return false;
                        if (gapPrevNeeds && !track.PendingHelloNeedsDesync)
                            track.PendingHelloNeedsDesync = true;
                        bool contRes = HandlePqContinuationSegment(h, buf, len, pkt, track, nowSw, ref addr);
                        if (gapPrevEndSeq != 0)
                            track.PendingHelloNeedsDesync = false;
                        return contRes;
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
                                    _bandit.RecordTcpOutcomeByKey(s24, track.Strat, false, true, isGgcR, ApproxUtcTicks());
                                }
                            }
                            track.AttemptIdx++;
                            track.LastAttemptSw = nowSw;
                            int fakeTtlR;
                            TcpStrategyId stratR;
                            if (track.IsRacerChild)
                            {
                                byte[] chSrcR = (track.SavedFullChBuf != null && track.SavedFullChLen > 0) ? track.SavedFullChBuf : buf;
                                int chOffSrcR = (track.SavedFullChBuf != null && track.SavedFullChLen > 0) ? 0 : pkt.PayloadOffset;
                                int chLenSrcR = (track.SavedFullChBuf != null && track.SavedFullChLen > 0) ? track.SavedFullChLen : pkt.PayloadLen;
                                if (EmitRacerDiverseProfile(h, track, buf, pkt.PayloadOffset, pkt, chSrcR, chOffSrcR, chLenSrcR, ref addr, pkt.Ttl))
                                    return true;
                                fakeTtlR = Math.Max(4, Math.Min(32, _bandit.EstimateServerHopsByKey(s24, ApproxUtcTicks()) - 3));
                                stratR = TcpStrategyId.SeqOvlMicroDisorder;
                            }
                            else
                            {
                                long rNowTicks = ApproxUtcTicks();
                                stratR = _bandit.SelectTcpStrategyByKey(s24, _mode, track.AttemptIdx, out fakeTtlR, isGgcR, rNowTicks);
                                if (stratR == TcpStrategyId.PlainPassthrough)
                                    stratR = _bandit.SelectTcpStrategyByKey(s24, BypassMode.Auto, track.AttemptIdx, out fakeTtlR, isGgcR, rNowTicks);
                                if (stratR == TcpStrategyId.ColexitNullGate ||
                                    stratR == TcpStrategyId.ColexitNullGateInOrder ||
                                    stratR == TcpStrategyId.ColexitNullGateBadAck)
                                {
                                    byte[] chSrcR = (track.SavedFullChBuf != null && track.SavedFullChLen > 0) ? track.SavedFullChBuf : buf;
                                    int chOffSrcR = (track.SavedFullChBuf != null && track.SavedFullChLen > 0) ? 0 : pkt.PayloadOffset;
                                    int chLenSrcR = (track.SavedFullChBuf != null && track.SavedFullChLen > 0) ? track.SavedFullChLen : pkt.PayloadLen;
                                    bool inOrdR = stratR == TcpStrategyId.ColexitNullGateInOrder;
                                    bool usePawsR = stratR != TcpStrategyId.ColexitNullGateBadAck;
                                    if (EmitNullGateFlow(h, track, buf, pkt.PayloadOffset, pkt, chSrcR, chOffSrcR, chLenSrcR, ref addr, stratR, inOrdR, usePawsR, 6, "www.google.com"))
                                    {
                                        Interlocked.Increment(ref _retransRotations);
                                        if (track.SavedFullChBuf == null || track.SavedFullChLen <= 0)
                                            EmitSavedContinuations(h, track);
                                        return true;
                                    }
                                }
                                else if (stratR == TcpStrategyId.ColexitDualWave)
                                {
                                    byte[] chSrcR = (track.SavedFullChBuf != null && track.SavedFullChLen > 0) ? track.SavedFullChBuf : buf;
                                    int chOffSrcR = (track.SavedFullChBuf != null && track.SavedFullChLen > 0) ? 0 : pkt.PayloadOffset;
                                    int chLenSrcR = (track.SavedFullChBuf != null && track.SavedFullChLen > 0) ? track.SavedFullChLen : pkt.PayloadLen;
                                    if (EmitDualWaveFlow(h, track, buf, pkt.PayloadOffset, pkt, chSrcR, chOffSrcR, chLenSrcR, ref addr))
                                    {
                                        Interlocked.Increment(ref _retransRotations);
                                        if (track.SavedFullChBuf == null || track.SavedFullChLen <= 0)
                                            EmitSavedContinuations(h, track);
                                        return true;
                                    }
                                }
                                else if (stratR == TcpStrategyId.ColexitChronoWave)
                                {
                                    byte[] chSrcR = (track.SavedFullChBuf != null && track.SavedFullChLen > 0) ? track.SavedFullChBuf : buf;
                                    int chOffSrcR = (track.SavedFullChBuf != null && track.SavedFullChLen > 0) ? 0 : pkt.PayloadOffset;
                                    int chLenSrcR = (track.SavedFullChBuf != null && track.SavedFullChLen > 0) ? track.SavedFullChLen : pkt.PayloadLen;
                                    if (EmitChronoWaveFlow(h, track, buf, pkt.PayloadOffset, pkt, chSrcR, chOffSrcR, chLenSrcR, ref addr, 2, true, false))
                                    {
                                        Interlocked.Increment(ref _retransRotations);
                                        if (track.SavedFullChBuf == null || track.SavedFullChLen <= 0)
                                            EmitSavedContinuations(h, track);
                                        return true;
                                    }
                                }
                            }

                            bool skipDupSidR = stratR == TcpStrategyId.HostFakeSplitBadAck ||
                                               stratR == TcpStrategyId.ColexitBadSumDisorder ||
                                               stratR == TcpStrategyId.ColexitCleanDisorder ||
                                               stratR == TcpStrategyId.ColexitFakeBadSeqDisorder ||
                                               stratR == TcpStrategyId.ColexitNullGate ||
                                               stratR == TcpStrategyId.ColexitNullGateInOrder ||
                                               stratR == TcpStrategyId.ColexitNullGateBadAck ||
                                               stratR == TcpStrategyId.ColexitChronoWave ||
                                               stratR == TcpStrategyId.ColexitDualWave ||
                                               stratR == TcpStrategyId.SeqOvlMicroDisorder ||
                                               stratR == TcpStrategyId.SeqOvlSplit ||
                                               stratR == TcpStrategyId.MultiDisorder6;
                            byte[] dupSidR = skipDupSidR ? null : ExtractDupSid(buf, pkt);
                            int sniOffR = OffsetInPacket(buf, pkt, track.Sni);
                            int sniLenR = SniByteLen(track.Sni);
                            if (IsValidHandle(h))
                            {
                                byte[] batchBufR = t_emitBatchBuf;
                                if (batchBufR == null || batchBufR.Length < EmitBatchBufSize) { batchBufR = new byte[EmitBatchBufSize]; t_emitBatchBuf = batchBufR; }
                                WinDivertAddress[] batchAddrsR = t_emitBatchAddrs;
                                if (batchAddrsR == null || batchAddrsR.Length < EmitBatchMaxPackets) { batchAddrsR = new WinDivertAddress[EmitBatchMaxPackets]; t_emitBatchAddrs = batchAddrsR; }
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
                        long escTicks = ApproxUtcTicks() + TimeSpan.FromMinutes(30).Ticks;
                        if (!string.IsNullOrEmpty(track.Sni) && IpUtil.IsVpnOrProxyInfrastructureHost(track.Sni))
                        {
                            _cleanDisorderHosts[track.Sni] = escTicks;
                        }
                        if (!string.IsNullOrEmpty(track.Sni) && !IpUtil.IsPureDomesticOrSkipForDesync(track.Sni) &&
                            _escalatedHosts.TryAdd(track.Sni, escTicks))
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
            byte hostFlags;
            int sniOff, sniLen, sidOff, sidLen, totalRecLen;
            bool isMultiPq;
            if (!TlsAndQuicParser.TryParseTlsClientHelloSpan(buf, pkt.PayloadOffset, pkt.PayloadLen,
                    out sniOff, out sniLen, out sidOff, out sidLen, out totalRecLen, out isMultiPq))
                return false;
            ResolveSniCached(buf, sniOff, sniLen, out sni, out hostFlags);

            if ((hostFlags & HostFlagPureDomestic) != 0)
            {
                if (!pkt.IsIPv6)
                    TrySynRingMarkDomestic(pkt.IPv4Src, pkt.IPv4Dst, pkt.SrcPort, pkt.DstPort);
                if (!_pendingFlows.IsEmpty)
                {
                    FlowTrack pSkip; _pendingFlows.TryRemove(fKey, out pSkip);
                }
                return false;
            }

            // Record and promote local/non-static ISP GGC IPs synchronously so dead 9.2s local 503 hangs fast-failover via GgcPhantomRacer.
            if (!pkt.IsIPv6 && (hostFlags & HostFlagGoogleVideo) != 0 && !IpUtil.IsGoogleVideoIp(pkt.IPv4Dst))
            {
                if (_dnsGgcIps.ContainsKey(pkt.IPv4Dst) || Volatile.Read(ref _dnsGgcCount) < 2048)
                {
                    long ggcExp = ApproxUtcTicks() + TimeSpan.FromMinutes(30).Ticks;
                    if (_dnsGgcIps.TryAdd(pkt.IPv4Dst, ggcExp))
                        Interlocked.Increment(ref _dnsGgcCount);
                    else
                        _dnsGgcIps[pkt.IPv4Dst] = ggcExp;
                }
                bool isRacerChildPkt = (pkt.Ttl >= 118 && pkt.Ttl <= 122) || (track != null && track.IsRacerChild);
                bool wasUnpromoted = !IsLocalGgcIp(pkt.IPv4Dst);
                bool racerReady = !isRacerChildPkt && _running && _ggcRacer != null && _ggcRacer.IsRunning &&
                                  IsValidHandle(_hGgc) && IsValidHandle(_hGgcOut);
                if (wasUnpromoted && racerReady)
                {
                    bool added = RegisterLocalGgcIpNoSwap(pkt.IPv4Dst);
                    if (added)
                    {
                        byte[] rstGgc = null;
                        WinDivertAddress rstAddr = default(WinDivertAddress);
                        if (track != null && IsValidHandle(h))
                        {
                            lock (track.Sync)
                            {
                                if (track.ServerNextSeq != 0 && !track.EcmpRehashSent)
                                {
                                    rstGgc = DesyncBuilder.BuildInboundTcpRstForFlow(
                                        false, track.LocalV4, track.DstIpV4, 0, 0, 0, 0,
                                        track.LocalPort, track.RemotePort, track.ServerNextSeq,
                                        unchecked(pkt.TcpSeq + (uint)pkt.PayloadLen));
                                    if (rstGgc != null)
                                    {
                                        track.EcmpRehashSent = true;
                                        SetPendingHelloEndSeq(track, 0);
                                        track.PendingHelloNeedsDesync = false;
                                        track.PqReasmHdr = null;
                                        track.PqReasmHdrLen = 0;
                                        if (track.PqReasmBuf != null && track.PqReasmBufPooled)
                                            ByteBufferPool.Return(track.PqReasmBuf);
                                        track.PqReasmBuf = null;
                                        track.PqReasmBufPooled = false;
                                        track.PqReasmLen = 0;
                                        Volatile.Write(ref track.PqReasmNeed, 0);
                                        rstAddr = addr;
                                    }
                                }
                            }
                        }
                        if (rstGgc != null)
                        {
                            IntPtr capH = h;
                            byte[] capRst = rstGgc;
                            WinDivertAddress capAddr = rstAddr;
                            Task.Run(() =>
                            {
                                try
                                {
                                    HotSwapGgcPlane();
                                    if (_running && IsValidHandle(capH))
                                        InjectInbound(capH, capRst, capRst.Length, ref capAddr, false);
                                }
                                catch { }
                            });
                            return true;
                        }
                        ScheduleGgcHotSwap();
                    }
                }
                else
                {
                    RegisterLocalGgcIp(pkt.IPv4Dst);
                }
            }

            // Universal zero-wait 1-RTT stream-exact desync on ALL public HTTPS domains; plain-first symbiosis for VPN/proxy infra.
            bool isVpnInfra = (hostFlags & HostFlagVpnInfra) != 0;
            bool forceDesync = !isVpnInfra;

            FlowTrack ftNew = track;
            if (ftNew == null)
            {
                ftNew = RentFlowTrack();
                ftNew.IsIPv6 = pkt.IsIPv6;
                ftNew.DstIpV4 = pkt.IPv4Dst;
                ftNew.DstHi = pkt.DstHi;
                ftNew.DstLo = pkt.DstLo;
                ftNew.LocalV4 = pkt.IPv4Src;
                ftNew.LocalHi = pkt.SrcHi;
                ftNew.LocalLo = pkt.SrcLo;
                ftNew.LocalPort = pkt.SrcPort;
                ftNew.RemotePort = pkt.DstPort;
                ftNew.NetworkIfIdx = addr.NetworkIfIdx;
                ftNew.NetworkSubIfIdx = addr.NetworkSubIfIdx;
                ftNew.CreatedSw = nowSw;
                if (!pkt.IsIPv6)
                {
                    SynRingSlot synSlot;
                    int synFlags;
                    if (TrySynRingConsume(pkt.IPv4Src, pkt.IPv4Dst, pkt.SrcPort, pkt.DstPort, out synSlot, out synFlags))
                    {
                        if (synSlot.CreatedSw != 0) ftNew.CreatedSw = synSlot.CreatedSw;
                        if ((synFlags & SynFlagSynAck) != 0)
                        {
                            ftNew.SynAckReceived = true;
                            ftNew.SynAckTtl = synSlot.SynAckTtl;
                            ftNew.ServerNextSeq = synSlot.ServerNextSeq;
                            long rtt = ElapsedMs(synSlot.CreatedSw, synSlot.SynAckSw);
                            if (rtt > 0 && rtt < 5000) ftNew.TcpRttMs = rtt;
                        }
                        if ((synFlags & SynFlagRacer) != 0)
                            ftNew.IsRacerChild = true;
                    }
                }
            }

            lock (ftNew.Sync)
            {
                if (pkt.Ttl >= 118 && pkt.Ttl <= 122)
                    ftNew.IsRacerChild = true;
                ftNew.BaseSeq = pkt.TcpSeq;
                ftNew.ClientNextSeq = unchecked(pkt.TcpSeq + (uint)pkt.PayloadLen);
                ftNew.Sni = sni ?? "";
                ftNew.SniCompleteInSeg1 = (sniOff >= 0 && sniLen > 0);
                ftNew.ChStartedSw = nowSw;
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
                    if (!pkt.IsIPv6)
                    {
                        byte qt = LookupTtlQuick(pkt.IPv4Dst, nowSw);
                        if (qt > 0) ftNew.SynAckTtl = qt;
                    }
                    if (ftNew.SynAckTtl == 0 && !_synAckTtlByIp.IsEmpty)
                    {
                        TtlCacheEntry t;
                        if (_synAckTtlByIp.TryGetValue(IpKey.DstOf(pkt), out t) && t != null && t.ExpiresTicks > ApproxUtcTicks())
                            ftNew.SynAckTtl = t.Ttl;
                    }
                }
                if (track == null)
                {
                    ReplaceFlow(fKey, ftNew);
                    if (!ftNew.IsRacerChild)
                        _pendingFlows[fKey] = ftNew;
                }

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
                    if (ftNew.SavedChBuf != null && ftNew.SavedChPooled)
                        ByteBufferPool.Return(ftNew.SavedChBuf);
                    byte[] copy = ByteBufferPool.Rent(len);
                    Buffer.BlockCopy(buf, 0, copy, 0, len);
                    ftNew.SavedChBuf = copy;
                    ftNew.SavedChLen = len;
                    ftNew.SavedChPooled = true;
                    ftNew.SavedChAddr = addr;
                    ftNew.RaceReemits = 0;
                }

                // Colexit v19.0 NullGate: hold multi-segment PQ ClientHello Seg 1..3 (up to 6144B) so the full
                // ClientHello is emitted in a single zero-pacing WinDivertSendEx batch.
                if (totalRecLen > pkt.PayloadLen && totalRecLen <= 6144)
                {
                    bool isGgcPq = IsGgcPacket(pkt, ftNew.Sni);
                    bool useOmniPq = ftNew.IsRacerChild && (pkt.Ttl >= 118 && pkt.Ttl <= 122);
                    TcpStrategyId plannedPqStrat = TcpStrategyId.ColexitNullGate;
                    if (ftNew.IsRacerChild)
                    {
                        if (pkt.Ttl == 119) plannedPqStrat = TcpStrategyId.ColexitChronoWave;
                        else if (pkt.Ttl == 120) plannedPqStrat = TcpStrategyId.ColexitNullGateBadAck;
                        else if (pkt.Ttl == 122) plannedPqStrat = TcpStrategyId.ColexitBadSumDisorder;
                        else if (pkt.Ttl == 121) plannedPqStrat = TcpStrategyId.ColexitNullGateInOrder;
                    }
                    if (!useOmniPq && !ftNew.IsRacerChild)
                    {
                        int pqFakeTtl;
                        TcpStrategyId pqStrat = _bandit.SelectTcpStrategyByKey(DstSlash24Key(pkt), _mode, 0, out pqFakeTtl, isGgcPq, ApproxUtcTicks());
                        if (!string.IsNullOrEmpty(ftNew.Sni) && _cleanDisorderHosts.ContainsKey(ftNew.Sni))
                            pqStrat = TcpStrategyId.ColexitCleanDisorder;
                        useOmniPq = (pqStrat == TcpStrategyId.ColexitNullGate ||
                                     pqStrat == TcpStrategyId.ColexitNullGateInOrder ||
                                     pqStrat == TcpStrategyId.ColexitNullGateBadAck ||
                                     pqStrat == TcpStrategyId.ColexitDualWave ||
                                     pqStrat == TcpStrategyId.ColexitChronoWave ||
                                     pqStrat == TcpStrategyId.PlainPassthrough);
                        if (useOmniPq)
                        {
                            plannedPqStrat = pqStrat == TcpStrategyId.PlainPassthrough
                                ? TcpStrategyId.ColexitNullGate
                                : pqStrat;
                        }
                    }
                    if (useOmniPq)
                    {
                        byte[] hdrCopy = pkt.PayloadOffset <= ftNew.PqReasmHdrInline.Length
                            ? ftNew.PqReasmHdrInline
                            : new byte[pkt.PayloadOffset];
                        Buffer.BlockCopy(buf, 0, hdrCopy, 0, pkt.PayloadOffset);
                        if (ftNew.PqReasmBuf != null && ftNew.PqReasmBufPooled)
                            ByteBufferPool.Return(ftNew.PqReasmBuf);
                        byte[] chBuf = ByteBufferPool.Rent(Math.Max(totalRecLen, pkt.PayloadLen));
                        Buffer.BlockCopy(buf, pkt.PayloadOffset, chBuf, 0, pkt.PayloadLen);
                        ftNew.PqReasmHdr = hdrCopy;
                        ftNew.PqReasmHdrLen = pkt.PayloadOffset;
                        ftNew.PqReasmPkt = pkt;
                        ftNew.PqReasmAddr = addr;
                        ftNew.PqReasmBuf = chBuf;
                        ftNew.PqReasmBufPooled = true;
                        ftNew.PqReasmLen = pkt.PayloadLen;
                        ftNew.PqReasmStartSw = nowSw;
                        ftNew.PendingHelloNeedsDesync = true;
                        ftNew.Strat = plannedPqStrat;
                        ftNew.FirstAttemptStrat = plannedPqStrat;
                        SetPendingHelloEndSeq(ftNew, unchecked(pkt.TcpSeq + (uint)totalRecLen));
                        Volatile.Write(ref ftNew.PqReasmNeed, totalRecLen);
                        _pendingFlows[fKey] = ftNew;
                        return true;
                    }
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
                if (_dnsGgcIps.ContainsKey(pkt.IPv4Dst) || Volatile.Read(ref _dnsGgcCount) < 2048)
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
            long cNowTicks = ApproxUtcTicks();
            TcpStrategyId strat = ft.Strat != TcpStrategyId.PlainPassthrough
                ? ft.Strat
                : _bandit.SelectTcpStrategyByKey(s24, _mode, Math.Max(0, ft.AttemptIdx), out fakeTtl, isGgcCont, cNowTicks);
            fakeTtl = Math.Max(4, Math.Min(32, _bandit.EstimateServerHopsByKey(s24, cNowTicks) - 3));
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
            if (ft.IsRacerChild && (pkt.Ttl == 118 || pkt.Ttl == 119 || pkt.Ttl == 120) && IsValidHandle(h))
            {
                TcpStrategyId contStrat = pkt.Ttl == 119 ? TcpStrategyId.ColexitFakeBadSeqDisorder : TcpStrategyId.ColexitCleanDisorder;
                var pList = DesyncBuilder.BuildTcpContinuationDesync(
                    buf, len, pkt, contStrat, fakeTtl, contSni ?? ft.Sni, sniOff, sniLen);
                if (pList != null && pList.Count > 0)
                {
                    WinDivertAddress tmplC = addr;
                    tmplC.Impostor = true;
                    tmplC.IPChecksum = true;
                    tmplC.TCPChecksum = true;
                    tmplC.UDPChecksum = true;
                    long paceTicksC = (3L * Stopwatch.Frequency) / 1000L;
                    long nowC = Stopwatch.GetTimestamp();
                    int ipLenC = pkt.IpHeaderLen;
                    bool hasLeadingBadSeqC = (contStrat == TcpStrategyId.ColexitFakeBadSeqDisorder && pList.Count > 1);
                    for (int i = 0; i < pList.Count; i++)
                    {
                        PacketEmission pe = pList[i];
                        if (pe == null || pe.Data == null || pe.Length <= 0) continue;
                        byte[] pd = pe.Data;
                        if (pd.Length >= ipLenC + 14)
                        {
                            pd[ipLenC + 13] = (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh);
                            Checksums.UpdateIpAndTransportChecksums(pd, pe.Length, pkt.IsIPv6, ipLenC, 6, ipLenC, pe.Length - ipLenC);
                        }
                        int paceSlotC = hasLeadingBadSeqC ? (i <= 1 ? 0 : (i - 1)) : i;
                        if (paceSlotC == 0)
                        {
                            uint sc0;
                            long tiC = Stopwatch.GetTimestamp();
                            WinDivertNative.WinDivertSend(h, pd, (uint)pe.Length, out sc0, ref tmplC);
                            t_mainIoctlTicks += Stopwatch.GetTimestamp() - tiC;
                        }
                        else
                        {
                            byte[] copyC = pd.Length == pe.Length ? pd : new byte[pe.Length];
                            if (copyC != pd) Buffer.BlockCopy(pd, 0, copyC, 0, pe.Length);
                            EnqueuePacedSeg(h, copyC, tmplC, nowC + paceTicksC * paceSlotC);
                        }
                    }
                    ft.LastSeg2Seq = pkt.TcpSeq;
                    ft.LastSeg2Sw = nowSw;
                    if (ft.PendingHelloEndSeq != 0 && !SeqBefore(contEnd, ft.PendingHelloEndSeq))
                    {
                        ft.LastAttemptSw = nowSw;
                        SetPendingHelloEndSeq(ft, 0);
                    }
                    return true;
                }
            }
            if (IsValidHandle(h))
            {
                byte[] batchBuf = t_emitBatchBuf;
                if (batchBuf == null || batchBuf.Length < EmitBatchBufSize) { batchBuf = new byte[EmitBatchBufSize]; t_emitBatchBuf = batchBuf; }
                WinDivertAddress[] batchAddrs = t_emitBatchAddrs;
                if (batchAddrs == null || batchAddrs.Length < EmitBatchMaxPackets) { batchAddrs = new WinDivertAddress[EmitBatchMaxPackets]; t_emitBatchAddrs = batchAddrs; }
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
                        {
                            ft.LastAttemptSw = nowSw;
                            SetPendingHelloEndSeq(ft, 0);
                        }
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
            {
                ft.LastAttemptSw = nowSw;
                SetPendingHelloEndSeq(ft, 0);
            }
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

        internal static bool StrategyUsesFullChReasmForTest(TcpStrategyId strat)
        {
            return strat == TcpStrategyId.ColexitNullGate ||
                   strat == TcpStrategyId.ColexitNullGateInOrder ||
                   strat == TcpStrategyId.ColexitNullGateBadAck ||
                   strat == TcpStrategyId.ColexitDualWave ||
                   strat == TcpStrategyId.ColexitChronoWave;
        }

        private void EmitSavedContinuationsSnapshot(
            IntPtr h, List<FlowTrack.SavedContSeg> ordered, TcpStrategyId strat, uint s24, string ftSni)
        {
            if (ordered == null || ordered.Count == 0 ||
                strat == TcpStrategyId.PlainPassthrough || !IsValidHandle(h))
                return;
            // Full-ClientHello reassembly strategies already emit the entire CH from SavedFullChBuf.
            if (StrategyUsesFullChReasmForTest(strat))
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
                if (batchBuf == null || batchBuf.Length < EmitBatchBufSize) { batchBuf = new byte[EmitBatchBufSize]; t_emitBatchBuf = batchBuf; }
                WinDivertAddress[] batchAddrs = t_emitBatchAddrs;
                if (batchAddrs == null || batchAddrs.Length < EmitBatchMaxPackets) { batchAddrs = new WinDivertAddress[EmitBatchMaxPackets]; t_emitBatchAddrs = batchAddrs; }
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

        private void CompletePqReasmAndEmit(IntPtr h, FlowTrack ft, long nowSw, bool isTimeoutFlush)
        {
            byte[] hdr = ft.PqReasmHdr;
            int hdrLen = ft.PqReasmHdrLen;
            ParsedPacket basePkt = ft.PqReasmPkt;
            WinDivertAddress baseAddr = ft.PqReasmAddr;
            byte[] chBuf = ft.PqReasmBuf;
            bool chBufPooled = ft.PqReasmBufPooled;
            int chLen = ft.PqReasmLen;

            int prevNeed = Volatile.Read(ref ft.PqReasmNeed);
            bool incompleteTimeout = isTimeoutFlush && prevNeed > 0 && chLen < prevNeed;
            ft.PqReasmHdr = null;
            ft.PqReasmHdrLen = 0;
            ft.PqReasmBuf = null;
            ft.PqReasmBufPooled = false;
            ft.PqReasmLen = 0;
            Volatile.Write(ref ft.PqReasmNeed, 0);
            if (incompleteTimeout)
            {
                // Preserve PendingHelloEndSeq so late-arriving Seg 2 is still desynced and never leaks raw SNI.
                ft.PendingHelloNeedsDesync = true;
            }
            else
            {
                SetPendingHelloEndSeq(ft, 0);
                ft.PendingHelloNeedsDesync = false;
            }

            if (hdr == null || hdrLen <= 0 || chBuf == null || chLen <= 0 || !IsValidHandle(h))
            {
                if (chBuf != null && chBufPooled) ByteBufferPool.Return(chBuf);
                return;
            }

            try
            {
                CompletePqReasmAndEmitBody(h, ft, nowSw, isTimeoutFlush, hdr, hdrLen, basePkt, ref baseAddr, chBuf, chLen, ref chBufPooled);
            }
            finally
            {
                if (chBuf != null && chBufPooled) ByteBufferPool.Return(chBuf);
            }
        }

        private void CompletePqReasmAndEmitBody(
            IntPtr h, FlowTrack ft, long nowSw, bool isTimeoutFlush,
            byte[] hdr, int hdrLen, ParsedPacket basePkt, ref WinDivertAddress baseAddr, byte[] chBuf, int chLen, ref bool chBufPooled)
        {
            int sniOff = -1, sniLen = 0, sidOff, sidLen, totalRecLen;
            bool isMultiPq;
            string parsedSni;
            byte hostFlags = 0;
            if (TlsAndQuicParser.TryParseTlsClientHelloSpan(chBuf, 0, chLen,
                    out sniOff, out sniLen, out sidOff, out sidLen, out totalRecLen, out isMultiPq) &&
                sniOff >= 0 && sniLen > 0)
            {
                ResolveSniCached(chBuf, sniOff, sniLen, out parsedSni, out hostFlags);
                if (!string.IsNullOrEmpty(parsedSni))
                    ft.Sni = parsedSni;
            }
            else
            {
                sniOff = -1;
                sniLen = 0;
            }

            bool isPureDomestic = (sniOff >= 0)
                ? (hostFlags & HostFlagPureDomestic) != 0
                : (!string.IsNullOrEmpty(ft.Sni) && IpUtil.IsPureDomesticOrSkipForDesync(ft.Sni));
            if (isPureDomestic)
            {
                ft.DesyncActive = false;
                ft.PlainPending = false;
                SetPendingHelloEndSeq(ft, 0);
                ft.PendingHelloNeedsDesync = false;
                ReleaseSavedBuffers(ft);
                EmitUnmodifiedReassembled(h, hdr, hdrLen, basePkt, chBuf, chLen, ref baseAddr);
                return;
            }
            bool isVpnInfra = (sniOff >= 0)
                ? (hostFlags & HostFlagVpnInfra) != 0
                : (!string.IsNullOrEmpty(ft.Sni) && IpUtil.IsVpnOrProxyInfrastructureHost(ft.Sni));
            if (isVpnInfra)
            {
                ft.DesyncActive = false;
                ft.PlainPending = true;
                ft.LastAttemptSw = nowSw;
                SetPendingHelloEndSeq(ft, 0);
                ft.PendingHelloNeedsDesync = false;
                EmitUnmodifiedReassembled(h, hdr, hdrLen, basePkt, chBuf, chLen, ref baseAddr);
                return;
            }

            bool isGgcSni = (sniOff >= 0)
                ? (hostFlags & HostFlagGoogleVideo) != 0
                : (!string.IsNullOrEmpty(ft.Sni) && IpUtil.IsGoogleVideoHost(ft.Sni));
            if (!basePkt.IsIPv6 && isGgcSni && !IpUtil.IsGoogleVideoIp(basePkt.IPv4Dst))
            {
                if (_dnsGgcIps.ContainsKey(basePkt.IPv4Dst) || Volatile.Read(ref _dnsGgcCount) < 2048)
                {
                    long ggcExp = ApproxUtcTicks() + TimeSpan.FromMinutes(30).Ticks;
                    if (_dnsGgcIps.TryAdd(basePkt.IPv4Dst, ggcExp))
                        Interlocked.Increment(ref _dnsGgcCount);
                    else
                        _dnsGgcIps[basePkt.IPv4Dst] = ggcExp;
                }
                if (!ft.IsRacerChild)
                {
                    bool wasUnpromoted = !IsLocalGgcIp(basePkt.IPv4Dst);
                    bool racerReady = _running && _ggcRacer != null && _ggcRacer.IsRunning &&
                                      IsValidHandle(_hGgc) && IsValidHandle(_hGgcOut);
                    if (wasUnpromoted && racerReady)
                    {
                        bool added = RegisterLocalGgcIpNoSwap(basePkt.IPv4Dst);
                        if (added)
                        {
                            byte[] rstGgc = null;
                            if (ft.ServerNextSeq != 0 && !ft.EcmpRehashSent && IsValidHandle(h))
                            {
                                rstGgc = DesyncBuilder.BuildInboundTcpRstForFlow(
                                    false, ft.LocalV4, ft.DstIpV4, 0, 0, 0, 0,
                                    ft.LocalPort, ft.RemotePort, ft.ServerNextSeq,
                                    unchecked(basePkt.TcpSeq + (uint)chLen));
                                if (rstGgc != null)
                                {
                                    ft.EcmpRehashSent = true;
                                    SetPendingHelloEndSeq(ft, 0);
                                    ft.PendingHelloNeedsDesync = false;
                                    ft.PqReasmHdr = null;
                                    ft.PqReasmHdrLen = 0;
                                    ft.PqReasmBuf = null;
                                    ft.PqReasmLen = 0;
                                    Volatile.Write(ref ft.PqReasmNeed, 0);
                                }
                            }
                            if (rstGgc != null)
                            {
                                IntPtr capH = h;
                                byte[] capRst = rstGgc;
                                WinDivertAddress capAddr = baseAddr;
                                Task.Run(() =>
                                {
                                    try
                                    {
                                        HotSwapGgcPlane();
                                        if (_running && IsValidHandle(capH))
                                            InjectInbound(capH, capRst, capRst.Length, ref capAddr, false);
                                    }
                                    catch { }
                                });
                                return;
                            }
                            ScheduleGgcHotSwap();
                        }
                    }
                    else
                    {
                        RegisterLocalGgcIp(basePkt.IPv4Dst, awaitHotSwap: false);
                    }
                }
            }

            if (!isTimeoutFlush && !ft.IsRacerChild && chLen <= 6144)
            {
                if (ft.SavedFullChBuf != null && ft.SavedFullChPooled)
                    ByteBufferPool.Return(ft.SavedFullChBuf);
                ft.SavedFullChBuf = chBuf;
                ft.SavedFullChLen = chLen;
                ft.SavedFullChPooled = chBufPooled;
                ft.SavedChAddr = baseAddr;
                chBufPooled = false;
            }

            if (ft.IsRacerChild)
            {
                EmitRacerDiverseProfile(h, ft, hdr, hdrLen, basePkt, chBuf, 0, chLen, ref baseAddr, basePkt.Ttl, sniOff, sniLen);
            }
            else if (ft.Strat == TcpStrategyId.ColexitNullGate)
            {
                EmitNullGateFlow(h, ft, hdr, hdrLen, basePkt, chBuf, 0, chLen, ref baseAddr,
                    TcpStrategyId.ColexitNullGate, inOrder: false, usePaws: true, repeats: 6, decoySni: "www.google.com",
                    overrideTcpWindow: 0, multiSniCut: false, preSniRel: sniOff, preSniLen: sniLen);
            }
            else if (ft.Strat == TcpStrategyId.ColexitNullGateInOrder)
            {
                EmitNullGateFlow(h, ft, hdr, hdrLen, basePkt, chBuf, 0, chLen, ref baseAddr,
                    TcpStrategyId.ColexitNullGateInOrder, inOrder: true, usePaws: true, repeats: 6, decoySni: "www.google.com",
                    overrideTcpWindow: 0, multiSniCut: false, preSniRel: sniOff, preSniLen: sniLen);
            }
            else if (ft.Strat == TcpStrategyId.ColexitNullGateBadAck)
            {
                EmitNullGateFlow(h, ft, hdr, hdrLen, basePkt, chBuf, 0, chLen, ref baseAddr,
                    TcpStrategyId.ColexitNullGateBadAck, inOrder: false, usePaws: false, repeats: 6, decoySni: "www.google.com",
                    overrideTcpWindow: 0, multiSniCut: false, preSniRel: sniOff, preSniLen: sniLen);
            }
            else if (ft.Strat == TcpStrategyId.ColexitDualWave)
            {
                EmitDualWaveFlow(h, ft, hdr, hdrLen, basePkt, chBuf, 0, chLen, ref baseAddr);
            }
            else if (ft.Strat == TcpStrategyId.ColexitChronoWave)
            {
                EmitChronoWaveFlow(h, ft, hdr, hdrLen, basePkt, chBuf, 0, chLen, ref baseAddr, 2, true, false);
            }
            else
            {
                EmitNullGateFlow(h, ft, hdr, hdrLen, basePkt, chBuf, 0, chLen, ref baseAddr,
                    TcpStrategyId.ColexitNullGate, inOrder: false, usePaws: true, repeats: 6, decoySni: "www.google.com",
                    overrideTcpWindow: 0, multiSniCut: false, preSniRel: sniOff, preSniLen: sniLen);
            }
            if (!isTimeoutFlush)
                Interlocked.Increment(ref _pqSeg2Desyncs);
        }

        private static void FlushUnmodifiedBatch(
            IntPtr h, byte[] batchBuf, WinDivertAddress[] batchAddrs, ref int segIdx, ref int writeOff)
        {
            int cnt = segIdx;
            int totBytes = writeOff;
            segIdx = 0;
            writeOff = 0;
            if (cnt <= 0 || totBytes <= 0 || !IsValidHandle(h)) return;

            long ti0 = Stopwatch.GetTimestamp();
            if (cnt == 1)
            {
                uint s0;
                WinDivertNative.WinDivertSend(h, batchBuf, (uint)totBytes, out s0, ref batchAddrs[0]);
            }
            else
            {
                uint sBatch;
                if (!WinDivertNative.WinDivertSendEx(
                        h, batchBuf, (uint)totBytes, out sBatch, 0,
                        batchAddrs, (uint)(cnt * WinDivertNative.AddressSizeBytes), IntPtr.Zero))
                {
                    int off = 0;
                    for (int i = 0; i < cnt && off < totBytes; i++)
                    {
                        int pLen = ExtractPacketLengthFromBatch(batchBuf, off, totBytes, i, cnt);
                        if (pLen <= 0 || off + pLen > totBytes) break;
                        WinDivertAddress ai = batchAddrs[i];
                        uint s1;
                        if (off == 0)
                        {
                            WinDivertNative.WinDivertSend(h, batchBuf, (uint)pLen, out s1, ref ai);
                        }
                        else
                        {
                            byte[] tmp = ByteBufferPool.Rent(pLen);
                            Buffer.BlockCopy(batchBuf, off, tmp, 0, pLen);
                            WinDivertNative.WinDivertSend(h, tmp, (uint)pLen, out s1, ref ai);
                            ByteBufferPool.Return(tmp);
                        }
                        off += pLen;
                    }
                }
            }
            if (t_isMainThread) t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti0;
        }

        private static void EmitUnmodifiedReassembled(
            IntPtr h, byte[] hdr, int hdrLen, ParsedPacket basePkt, byte[] chBuf, int chLen, ref WinDivertAddress baseAddr)
        {
            if (!IsValidHandle(h) || hdr == null || chBuf == null || chLen <= 0) return;
            byte fullTtl = basePkt.Ttl >= 32 ? basePkt.Ttl : (byte)128;
            int ipLen = basePkt.IpHeaderLen;
            int thl = basePkt.L4HeaderLen;
            WinDivertAddress a = baseAddr;
            a.Impostor = true;
            a.IPChecksum = true;
            a.TCPChecksum = true;
            a.UDPChecksum = true;

            byte[] batchBuf;
            WinDivertAddress[] batchAddrs;
            EnsureEmitBatchBuffers(out batchBuf, out batchAddrs);
            int writeOff = 0;
            int segIdx = 0;
            int pos = 0;
            ushort step = 0;
            while (pos < chLen)
            {
                int take = Math.Min(DesyncBuilder.MaxSegPayload, chLen - pos);
                int tot = hdrLen + take;
                if (segIdx >= batchAddrs.Length || writeOff + tot > batchBuf.Length)
                    FlushUnmodifiedBatch(h, batchBuf, batchAddrs, ref segIdx, ref writeOff);
                Buffer.BlockCopy(hdr, 0, batchBuf, writeOff, hdrLen);
                Buffer.BlockCopy(chBuf, pos, batchBuf, writeOff + hdrLen, take);
                if (!basePkt.IsIPv6)
                {
                    IpUtil.WriteUInt16Be(batchBuf, writeOff + 2, (ushort)tot);
                    IpUtil.WriteUInt16Be(batchBuf, writeOff + 4, (ushort)(basePkt.IpId + step++));
                    batchBuf[writeOff + 8] = fullTtl;
                }
                else
                {
                    IpUtil.WriteUInt16Be(batchBuf, writeOff + 4, (ushort)((ipLen - 40) + thl + take));
                    batchBuf[writeOff + 7] = fullTtl;
                    step++;
                }
                IpUtil.WriteUInt32Be(batchBuf, writeOff + ipLen + 4, unchecked(basePkt.TcpSeq + (uint)pos));
                batchBuf[writeOff + ipLen + 13] = (pos + take >= chLen) ? (byte)(ParsedPacket.FlagAck | ParsedPacket.FlagPsh) : ParsedPacket.FlagAck;
                Checksums.UpdateIpAndTransportChecksumsAt(batchBuf, writeOff, tot, basePkt.IsIPv6, ipLen, 6, thl + take);
                batchAddrs[segIdx++] = a;
                writeOff += tot;
                pos += take;
            }
            if (segIdx > 0)
                FlushUnmodifiedBatch(h, batchBuf, batchAddrs, ref segIdx, ref writeOff);
        }

        private bool EmitPacedListFlow(
            IntPtr h, FlowTrack ft, List<PacketEmission> emissions, ref WinDivertAddress addr,
            int interSegDelayMs, bool pairDuplicates, TcpStrategyId stratTag)
        {
            if (!IsValidHandle(h) || emissions == null || emissions.Count == 0) return false;

            WinDivertAddress tmplAddr = addr;
            tmplAddr.Impostor = true;
            tmplAddr.IPChecksum = true;
            tmplAddr.TCPChecksum = true;
            tmplAddr.UDPChecksum = true;

            long nowSw = Stopwatch.GetTimestamp();
            long delayTicks = interSegDelayMs > 0 ? (interSegDelayMs * Stopwatch.Frequency) / 1000L : 0L;

            for (int i = 0; i < emissions.Count; i++)
            {
                PacketEmission em = emissions[i];
                if (em == null || em.Data == null || em.Length <= 0) continue;
                int slot = pairDuplicates ? (i >> 1) : i;
                if (slot == 0 || delayTicks <= 0)
                {
                    uint sent;
                    long ti0 = Stopwatch.GetTimestamp();
                    WinDivertNative.WinDivertSend(h, em.Data, (uint)em.Length, out sent, ref tmplAddr);
                    if (t_isMainThread) t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti0;
                }
                else
                {
                    byte[] copy = em.Data.Length == em.Length ? em.Data : new byte[em.Length];
                    if (copy != em.Data) Buffer.BlockCopy(em.Data, 0, copy, 0, em.Length);
                    EnqueuePacedSeg(h, copy, tmplAddr, nowSw + delayTicks * slot);
                }
            }

            ft.Strat = stratTag;
            if (ft.FirstAttemptStrat == TcpStrategyId.PlainPassthrough)
                ft.FirstAttemptStrat = stratTag;
            ft.LastAttemptSw = nowSw;
            return true;
        }

        private bool EmitDualWaveFlow(
            IntPtr h, FlowTrack ft, byte[] tmplHdr, int tmplHdrLen, ParsedPacket tmplPkt,
            byte[] chBuf, int chOff, int chLen, ref WinDivertAddress addr,
            int byte0DelayMs = 2)
        {
            if (!IsValidHandle(h)) return false;
            int byte0Idx;
            var emissions = DesyncBuilder.BuildDualWave(
                tmplHdr, tmplHdrLen, tmplPkt, chBuf, chOff, chLen, out byte0Idx);
            if (emissions == null || emissions.Count == 0) return false;

            long nowSw = Stopwatch.GetTimestamp();
            if (byte0DelayMs > 0 && byte0Idx >= 0 && byte0Idx < emissions.Count && emissions.Count > 1)
            {
                var head = new List<PacketEmission>(emissions.Count - 1);
                for (int i = 0; i < emissions.Count; i++)
                {
                    if (i != byte0Idx) head.Add(emissions[i]);
                }
                if (head.Count > 0)
                    SendEmissions(h, head, ref addr);

                PacketEmission em0 = emissions[byte0Idx];
                WinDivertAddress tmplAddr = addr;
                tmplAddr.Impostor = true;
                tmplAddr.IPChecksum = true;
                tmplAddr.TCPChecksum = true;
                tmplAddr.UDPChecksum = true;
                byte[] copy = em0.Data.Length == em0.Length ? em0.Data : new byte[em0.Length];
                if (copy != em0.Data) Buffer.BlockCopy(em0.Data, 0, copy, 0, em0.Length);
                EnqueuePacedSeg(h, copy, tmplAddr, nowSw + (byte0DelayMs * Stopwatch.Frequency) / 1000L);
            }
            else
            {
                SendEmissions(h, emissions, ref addr);
            }
            ft.Strat = TcpStrategyId.ColexitDualWave;
            if (ft.FirstAttemptStrat == TcpStrategyId.PlainPassthrough)
                ft.FirstAttemptStrat = TcpStrategyId.ColexitDualWave;
            ft.LastAttemptSw = nowSw;
            return true;
        }

        private static void EnsureEmitBatchBuffers(out byte[] batchBuf, out WinDivertAddress[] batchAddrs)
        {
            batchBuf = t_emitBatchBuf;
            if (batchBuf == null || batchBuf.Length < EmitBatchBufSize) { batchBuf = new byte[EmitBatchBufSize]; t_emitBatchBuf = batchBuf; }
            batchAddrs = t_emitBatchAddrs;
            if (batchAddrs == null || batchAddrs.Length < EmitBatchMaxPackets) { batchAddrs = new WinDivertAddress[EmitBatchMaxPackets]; t_emitBatchAddrs = batchAddrs; }
        }

        private static bool TryFindRealSessionIdSpan(byte[] chBuf, int chOff, int chLen, out int sidOff, out int sidLen)
        {
            string sniP;
            int soP, slP, totP;
            bool mpqP;
            if (TlsAndQuicParser.TryParseTlsClientHello(chBuf, chOff, chLen,
                    out sniP, out soP, out slP, out sidOff, out sidLen, out totP, out mpqP) &&
                sidOff >= chOff && sidLen > 0 && sidLen <= 32 &&
                sidOff + sidLen <= chOff + chLen && sidOff + sidLen <= chBuf.Length)
                return true;
            sidOff = 0;
            sidLen = 0;
            return false;
        }

        private bool EmitNullGateFlow(
            IntPtr h, FlowTrack ft, byte[] tmplHdr, int tmplHdrLen, ParsedPacket tmplPkt,
            byte[] chBuf, int chOff, int chLen, ref WinDivertAddress addr,
            TcpStrategyId strat, bool inOrder, bool usePaws, int repeats, string decoySni,
            ushort overrideTcpWindow = 0, bool multiSniCut = false, int preSniRel = -1, int preSniLen = 0)
        {
            if (!IsValidHandle(h)) return false;
            byte[] batchBuf;
            WinDivertAddress[] batchAddrs;
            EnsureEmitBatchBuffers(out batchBuf, out batchAddrs);
            int totalBytes;
            int segCount = DesyncBuilder.BuildNullGateBatch(
                tmplHdr, tmplHdrLen, tmplPkt, chBuf, chOff, chLen, inOrder, usePaws, repeats, decoySni,
                batchBuf, batchAddrs, ref addr, out totalBytes,
                overrideTcpWindow, multiSniCut, preSniRel, preSniLen);
            if (segCount > 0 && totalBytes > 0)
            {
                uint sentBatch;
                long ti0 = Stopwatch.GetTimestamp();
                bool okBatch = WinDivertNative.WinDivertSendEx(
                    h, batchBuf, (uint)totalBytes, out sentBatch, 0,
                    batchAddrs, (uint)(segCount * WinDivertNative.AddressSizeBytes), IntPtr.Zero);
                if (t_isMainThread) t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti0;
                if (okBatch)
                {
                    Interlocked.Increment(ref _emitBatchSent);
                    ft.Strat = strat;
                    if (ft.FirstAttemptStrat == TcpStrategyId.PlainPassthrough)
                        ft.FirstAttemptStrat = strat;
                    ft.LastAttemptSw = Stopwatch.GetTimestamp();
                    return true;
                }
                Interlocked.Increment(ref _emitBatchFallback);
            }

            var emissions = DesyncBuilder.BuildNullGate(
                tmplHdr, tmplHdrLen, tmplPkt, chBuf, chOff, chLen, inOrder, usePaws, repeats, decoySni,
                overrideTcpWindow, multiSniCut, preSniRel, preSniLen);
            if (emissions == null || emissions.Count == 0) return false;

            SendEmissions(h, emissions, ref addr);
            ft.Strat = strat;
            if (ft.FirstAttemptStrat == TcpStrategyId.PlainPassthrough)
                ft.FirstAttemptStrat = strat;
            ft.LastAttemptSw = Stopwatch.GetTimestamp();
            return true;
        }

        private static byte[] ExtractRealSessionId(byte[] chBuf, int chOff, int chLen)
        {
            int sidoP, sidlP;
            if (TryFindRealSessionIdSpan(chBuf, chOff, chLen, out sidoP, out sidlP))
            {
                byte[] realSid = new byte[sidlP];
                Buffer.BlockCopy(chBuf, sidoP, realSid, 0, sidlP);
                return realSid;
            }
            return null;
        }

        private bool EmitFakedDisorderDataNoAckFlow(
            IntPtr h, FlowTrack ft, byte[] tmplHdr, int tmplHdrLen, ParsedPacket tmplPkt,
            byte[] chBuf, int chOff, int chLen, ref WinDivertAddress addr,
            int preSniRel = -1, int preSniLen = 0)
        {
            if (!IsValidHandle(h)) return false;
            byte[] batchBuf;
            WinDivertAddress[] batchAddrs;
            EnsureEmitBatchBuffers(out batchBuf, out batchAddrs);
            int totalBytes;
            int segCount = DesyncBuilder.BuildFakedDisorderDataNoAckBatch(
                tmplHdr, tmplHdrLen, tmplPkt, chBuf, chOff, chLen,
                batchBuf, batchAddrs, ref addr, out totalBytes, preSniRel, preSniLen);
            if (segCount > 0 && totalBytes > 0)
            {
                uint sentBatch;
                long ti0 = Stopwatch.GetTimestamp();
                bool okBatch = WinDivertNative.WinDivertSendEx(
                    h, batchBuf, (uint)totalBytes, out sentBatch, 0,
                    batchAddrs, (uint)(segCount * WinDivertNative.AddressSizeBytes), IntPtr.Zero);
                if (t_isMainThread) t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti0;
                if (okBatch)
                {
                    Interlocked.Increment(ref _emitBatchSent);
                    ft.Strat = TcpStrategyId.ColexitCleanDisorder;
                    if (ft.FirstAttemptStrat == TcpStrategyId.PlainPassthrough)
                        ft.FirstAttemptStrat = TcpStrategyId.ColexitCleanDisorder;
                    ft.LastAttemptSw = Stopwatch.GetTimestamp();
                    return true;
                }
                Interlocked.Increment(ref _emitBatchFallback);
            }

            var emissions = DesyncBuilder.BuildFakedDisorderDataNoAck(
                tmplHdr, tmplHdrLen, tmplPkt, chBuf, chOff, chLen, preSniRel, preSniLen);
            if (emissions == null || emissions.Count == 0) return false;

            SendEmissions(h, emissions, ref addr);
            ft.Strat = TcpStrategyId.ColexitCleanDisorder;
            if (ft.FirstAttemptStrat == TcpStrategyId.PlainPassthrough)
                ft.FirstAttemptStrat = TcpStrategyId.ColexitCleanDisorder;
            ft.LastAttemptSw = Stopwatch.GetTimestamp();
            return true;
        }

        private bool EmitQuadGateBadSeqFlow(
            IntPtr h, FlowTrack ft, byte[] tmplHdr, int tmplHdrLen, ParsedPacket tmplPkt,
            byte[] chBuf, int chOff, int chLen, ref WinDivertAddress addr)
        {
            if (!IsValidHandle(h)) return false;
            int sidOff, sidLen;
            TryFindRealSessionIdSpan(chBuf, chOff, chLen, out sidOff, out sidLen);
            byte[] batchBuf;
            WinDivertAddress[] batchAddrs;
            EnsureEmitBatchBuffers(out batchBuf, out batchAddrs);
            int totalBytes;
            int segCount = DesyncBuilder.BuildQuadGateBadSeqBatch(
                tmplHdr, tmplHdrLen, tmplPkt, chBuf, chOff, chLen, 10, chBuf, sidOff, sidLen,
                batchBuf, batchAddrs, ref addr, out totalBytes);
            if (segCount > 0 && totalBytes > 0)
            {
                uint sentBatch;
                long ti0 = Stopwatch.GetTimestamp();
                bool okBatch = WinDivertNative.WinDivertSendEx(
                    h, batchBuf, (uint)totalBytes, out sentBatch, 0,
                    batchAddrs, (uint)(segCount * WinDivertNative.AddressSizeBytes), IntPtr.Zero);
                if (t_isMainThread) t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti0;
                if (okBatch)
                {
                    Interlocked.Increment(ref _emitBatchSent);
                    ft.Strat = TcpStrategyId.ColexitFakeBadSeqDisorder;
                    if (ft.FirstAttemptStrat == TcpStrategyId.PlainPassthrough)
                        ft.FirstAttemptStrat = TcpStrategyId.ColexitFakeBadSeqDisorder;
                    ft.LastAttemptSw = Stopwatch.GetTimestamp();
                    return true;
                }
                Interlocked.Increment(ref _emitBatchFallback);
            }

            byte[] realSid = ExtractRealSessionId(chBuf, chOff, chLen);
            var emissions = DesyncBuilder.BuildQuadGateBadSeq(tmplHdr, tmplHdrLen, tmplPkt, chBuf, chOff, chLen, 10, realSid);
            if (emissions == null || emissions.Count == 0) return false;

            SendEmissions(h, emissions, ref addr);
            ft.Strat = TcpStrategyId.ColexitFakeBadSeqDisorder;
            if (ft.FirstAttemptStrat == TcpStrategyId.PlainPassthrough)
                ft.FirstAttemptStrat = TcpStrategyId.ColexitFakeBadSeqDisorder;
            ft.LastAttemptSw = Stopwatch.GetTimestamp();
            return true;
        }

        private bool EmitQuadGateRandAckFlow(
            IntPtr h, FlowTrack ft, byte[] tmplHdr, int tmplHdrLen, ParsedPacket tmplPkt,
            byte[] chBuf, int chOff, int chLen, ref WinDivertAddress addr)
        {
            if (!IsValidHandle(h)) return false;
            int sidOff, sidLen;
            TryFindRealSessionIdSpan(chBuf, chOff, chLen, out sidOff, out sidLen);
            byte[] batchBuf;
            WinDivertAddress[] batchAddrs;
            EnsureEmitBatchBuffers(out batchBuf, out batchAddrs);
            int totalBytes;
            int segCount = DesyncBuilder.BuildQuadGateRandAckBatch(
                tmplHdr, tmplHdrLen, tmplPkt, chBuf, chOff, chLen, 10, chBuf, sidOff, sidLen,
                batchBuf, batchAddrs, ref addr, out totalBytes);
            if (segCount > 0 && totalBytes > 0)
            {
                uint sentBatch;
                long ti0 = Stopwatch.GetTimestamp();
                bool okBatch = WinDivertNative.WinDivertSendEx(
                    h, batchBuf, (uint)totalBytes, out sentBatch, 0,
                    batchAddrs, (uint)(segCount * WinDivertNative.AddressSizeBytes), IntPtr.Zero);
                if (t_isMainThread) t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti0;
                if (okBatch)
                {
                    Interlocked.Increment(ref _emitBatchSent);
                    ft.Strat = TcpStrategyId.ColexitNullGateBadAck;
                    if (ft.FirstAttemptStrat == TcpStrategyId.PlainPassthrough)
                        ft.FirstAttemptStrat = TcpStrategyId.ColexitNullGateBadAck;
                    ft.LastAttemptSw = Stopwatch.GetTimestamp();
                    return true;
                }
                Interlocked.Increment(ref _emitBatchFallback);
            }

            byte[] realSid = ExtractRealSessionId(chBuf, chOff, chLen);
            var emissions = DesyncBuilder.BuildQuadGateRandAck(tmplHdr, tmplHdrLen, tmplPkt, chBuf, chOff, chLen, 10, realSid);
            if (emissions == null || emissions.Count == 0) return false;

            SendEmissions(h, emissions, ref addr);
            ft.Strat = TcpStrategyId.ColexitNullGateBadAck;
            if (ft.FirstAttemptStrat == TcpStrategyId.PlainPassthrough)
                ft.FirstAttemptStrat = TcpStrategyId.ColexitNullGateBadAck;
            ft.LastAttemptSw = Stopwatch.GetTimestamp();
            return true;
        }

        private bool EmitRacerDiverseProfile(
            IntPtr h, FlowTrack ft, byte[] tmplHdr, int tmplHdrLen, ParsedPacket tmplPkt,
            byte[] chBuf, int chOff, int chLen, ref WinDivertAddress addr, byte ttl,
            int preSniRel = -1, int preSniLen = 0)
        {
            if (!IsValidHandle(h)) return false;
            if (ttl == 118)
                return EmitNullGateFlow(h, ft, tmplHdr, tmplHdrLen, tmplPkt, chBuf, chOff, chLen, ref addr,
                    TcpStrategyId.ColexitNullGate, inOrder: false, usePaws: true, repeats: 6, decoySni: "www.google.com",
                    overrideTcpWindow: 0, multiSniCut: false, preSniRel: preSniRel, preSniLen: preSniLen);
            if (ttl == 119)
                return EmitFakedDisorderDataNoAckFlow(h, ft, tmplHdr, tmplHdrLen, tmplPkt, chBuf, chOff, chLen, ref addr, preSniRel, preSniLen);
            if (ttl == 120)
                return EmitNullGateFlow(h, ft, tmplHdr, tmplHdrLen, tmplPkt, chBuf, chOff, chLen, ref addr,
                    TcpStrategyId.ColexitNullGateBadAck, inOrder: false, usePaws: false, repeats: 8, decoySni: "www.google.com",
                    overrideTcpWindow: 6, multiSniCut: false, preSniRel: preSniRel, preSniLen: preSniLen);
            if (ttl == 122)
                return EmitQuadGateBadSeqFlow(h, ft, tmplHdr, tmplHdrLen, tmplPkt, chBuf, chOff, chLen, ref addr);
            if (ttl == 121)
                return EmitNullGateFlow(h, ft, tmplHdr, tmplHdrLen, tmplPkt, chBuf, chOff, chLen, ref addr,
                    TcpStrategyId.ColexitNullGateInOrder, inOrder: true, usePaws: true, repeats: 6, decoySni: "max.ru",
                    overrideTcpWindow: 0, multiSniCut: false, preSniRel: preSniRel, preSniLen: preSniLen);
            return EmitNullGateFlow(h, ft, tmplHdr, tmplHdrLen, tmplPkt, chBuf, chOff, chLen, ref addr,
                TcpStrategyId.ColexitNullGate, inOrder: false, usePaws: true, repeats: 6, decoySni: "www.google.com",
                overrideTcpWindow: 0, multiSniCut: false, preSniRel: preSniRel, preSniLen: preSniLen);
        }

        private bool EmitChronoWaveFlow(
            IntPtr h, FlowTrack ft, byte[] tmplHdr, int tmplHdrLen, ParsedPacket tmplPkt,
            byte[] chBuf, int chOff, int chLen, ref WinDivertAddress addr,
            int byte0DelayMs, bool pshAll, bool badSumSandwich)
        {
            if (!IsValidHandle(h)) return false;
            int byte0Idx;
            var emissions = DesyncBuilder.BuildChronoWave(
                tmplHdr, tmplHdrLen, tmplPkt, chBuf, chOff, chLen, pshAll, badSumSandwich, out byte0Idx);
            if (emissions == null || emissions.Count == 0) return false;

            long nowSw = Stopwatch.GetTimestamp();
            if (byte0DelayMs > 0 && byte0Idx >= 0 && byte0Idx < emissions.Count && emissions.Count > 1)
            {
                var head = new List<PacketEmission>(emissions.Count - 1);
                for (int i = 0; i < emissions.Count; i++)
                {
                    if (i != byte0Idx) head.Add(emissions[i]);
                }
                if (head.Count > 0)
                    SendEmissions(h, head, ref addr);

                PacketEmission em0 = emissions[byte0Idx];
                WinDivertAddress tmplAddr = addr;
                tmplAddr.Impostor = true;
                tmplAddr.IPChecksum = true;
                tmplAddr.TCPChecksum = true;
                tmplAddr.UDPChecksum = true;
                byte[] copy = em0.Data.Length == em0.Length ? em0.Data : new byte[em0.Length];
                if (copy != em0.Data) Buffer.BlockCopy(em0.Data, 0, copy, 0, em0.Length);
                EnqueuePacedSeg(h, copy, tmplAddr, nowSw + (byte0DelayMs * Stopwatch.Frequency) / 1000L);
            }
            else
            {
                SendEmissions(h, emissions, ref addr);
            }
            ft.Strat = TcpStrategyId.ColexitChronoWave;
            if (ft.FirstAttemptStrat == TcpStrategyId.PlainPassthrough)
                ft.FirstAttemptStrat = TcpStrategyId.ColexitChronoWave;
            ft.LastAttemptSw = nowSw;
            return true;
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
                if (pkt.Ttl == 118 || pkt.Ttl == 119 || pkt.Ttl == 120 || pkt.Ttl == 121 || pkt.Ttl == 122)
                {
                    byte[] chSrc = (ft.SavedFullChBuf != null && ft.SavedFullChLen > 0) ? ft.SavedFullChBuf : buf;
                    int chOffSrc = (ft.SavedFullChBuf != null && ft.SavedFullChLen > 0) ? 0 : pkt.PayloadOffset;
                    int chLenSrc = (ft.SavedFullChBuf != null && ft.SavedFullChLen > 0) ? ft.SavedFullChLen : pkt.PayloadLen;
                    int passSniRel = (hasParsedTls && ReferenceEquals(chSrc, buf) && preSniOff >= pkt.PayloadOffset) ? (preSniOff - pkt.PayloadOffset) : -1;
                    int passSniLen = passSniRel >= 0 ? preSniLen : 0;
                    if (EmitRacerDiverseProfile(h, ft, buf, pkt.PayloadOffset, pkt, chSrc, chOffSrc, chLenSrc, ref addr, pkt.Ttl, passSniRel, passSniLen))
                        return true;
                }
                fakeTtl = Math.Max(4, Math.Min(32, _bandit.EstimateServerHopsByKey(s24, ApproxUtcTicks()) - 3));
                strat = pkt.Ttl == 121 ? TcpStrategyId.ColexitDualWave : TcpStrategyId.ColexitChronoWave;
            }
            else
            {
                bool isGgcFlow = IsGgcPacket(pkt, ft.Sni);
                strat = _bandit.SelectTcpStrategyByKey(s24, _mode, attemptIdx, out fakeTtl, isGgcFlow, ApproxUtcTicks());
                if (attemptIdx == 0 && !string.IsNullOrEmpty(ft.Sni) && _cleanDisorderHosts.ContainsKey(ft.Sni))
                    strat = TcpStrategyId.ColexitCleanDisorder;
                if (strat == TcpStrategyId.PlainPassthrough)
                    strat = _mode == BypassMode.WhitelistSni ? TcpStrategyId.WhitelistSniPhantom : TcpStrategyId.ColexitNullGate;
                if (strat == TcpStrategyId.ColexitNullGate ||
                    strat == TcpStrategyId.ColexitNullGateInOrder ||
                    strat == TcpStrategyId.ColexitNullGateBadAck)
                {
                    byte[] chSrc = (ft.SavedFullChBuf != null && ft.SavedFullChLen > 0) ? ft.SavedFullChBuf : buf;
                    int chOffSrc = (ft.SavedFullChBuf != null && ft.SavedFullChLen > 0) ? 0 : pkt.PayloadOffset;
                    int chLenSrc = (ft.SavedFullChBuf != null && ft.SavedFullChLen > 0) ? ft.SavedFullChLen : pkt.PayloadLen;
                    int passSniRel = (hasParsedTls && ReferenceEquals(chSrc, buf) && preSniOff >= pkt.PayloadOffset) ? (preSniOff - pkt.PayloadOffset) : -1;
                    int passSniLen = passSniRel >= 0 ? preSniLen : 0;
                    bool inOrd = strat == TcpStrategyId.ColexitNullGateInOrder;
                    bool usePaws = strat != TcpStrategyId.ColexitNullGateBadAck;
                    if (EmitNullGateFlow(h, ft, buf, pkt.PayloadOffset, pkt, chSrc, chOffSrc, chLenSrc, ref addr, strat, inOrd, usePaws, 6, "www.google.com", 0, false, passSniRel, passSniLen))
                        return true;
                }
                else if (strat == TcpStrategyId.ColexitDualWave)
                {
                    byte[] chSrc = (ft.SavedFullChBuf != null && ft.SavedFullChLen > 0) ? ft.SavedFullChBuf : buf;
                    int chOffSrc = (ft.SavedFullChBuf != null && ft.SavedFullChLen > 0) ? 0 : pkt.PayloadOffset;
                    int chLenSrc = (ft.SavedFullChBuf != null && ft.SavedFullChLen > 0) ? ft.SavedFullChLen : pkt.PayloadLen;
                    if (EmitDualWaveFlow(h, ft, buf, pkt.PayloadOffset, pkt, chSrc, chOffSrc, chLenSrc, ref addr))
                        return true;
                }
                else if (strat == TcpStrategyId.ColexitChronoWave)
                {
                    byte[] chSrc = (ft.SavedFullChBuf != null && ft.SavedFullChLen > 0) ? ft.SavedFullChBuf : buf;
                    int chOffSrc = (ft.SavedFullChBuf != null && ft.SavedFullChLen > 0) ? 0 : pkt.PayloadOffset;
                    int chLenSrc = (ft.SavedFullChBuf != null && ft.SavedFullChLen > 0) ? ft.SavedFullChLen : pkt.PayloadLen;
                    if (EmitChronoWaveFlow(h, ft, buf, pkt.PayloadOffset, pkt, chSrc, chOffSrc, chLenSrc, ref addr, 2, true, false))
                        return true;
                }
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
                              strat == TcpStrategyId.ColexitFakeBadSeqDisorder ||
                              strat == TcpStrategyId.ColexitNullGate ||
                              strat == TcpStrategyId.ColexitNullGateInOrder ||
                              strat == TcpStrategyId.ColexitNullGateBadAck ||
                              strat == TcpStrategyId.ColexitChronoWave ||
                              strat == TcpStrategyId.ColexitDualWave ||
                              strat == TcpStrategyId.SeqOvlMicroDisorder ||
                              strat == TcpStrategyId.SeqOvlSplit ||
                              strat == TcpStrategyId.MultiDisorder6;
            byte[] dupSid = skipDupSid ? null : ExtractDupSid(buf, pkt, sidOff, sidLen);

            if (IsValidHandle(h))
            {
                byte[] batchBuf = t_emitBatchBuf;
                if (batchBuf == null || batchBuf.Length < EmitBatchBufSize) { batchBuf = new byte[EmitBatchBufSize]; t_emitBatchBuf = batchBuf; }
                WinDivertAddress[] batchAddrs = t_emitBatchAddrs;
                if (batchAddrs == null || batchAddrs.Length < EmitBatchMaxPackets) { batchAddrs = new WinDivertAddress[EmitBatchMaxPackets]; t_emitBatchAddrs = batchAddrs; }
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

        internal static void ComputeQuicMirageTtls(
            int tspuHop, int serverHops, bool isExternalGgc,
            out byte primaryImpostorTtl, out byte altImpostorTtl)
        {
            int effTspu = Math.Max(6, Math.Min(18, tspuHop > 0 ? tspuHop : 11));
            int wirePrimary;
            int wireAlt;
            if (serverHops >= 4 && isExternalGgc)
            {
                int lo = Math.Max(6, effTspu - 1);
                int hi = Math.Min(17, serverHops - 1);
                if (hi < lo) hi = lo;
                wirePrimary = Math.Max(lo, Math.Min(hi, serverHops - 2));
                wireAlt = Math.Max(6, wirePrimary - 1);
            }
            else if (serverHops >= 4 && serverHops <= effTspu)
            {
                int w = Math.Min(19, Math.Max(effTspu, serverHops + 1));
                wirePrimary = w;
                wireAlt = w;
            }
            else if (serverHops >= 4 && serverHops > effTspu)
            {
                wirePrimary = Math.Max(effTspu, Math.Min(18, serverHops - 1));
                wireAlt = Math.Max(effTspu, wirePrimary - 1);
            }
            else
            {
                int baseWire = Math.Max(7, Math.Min(17, effTspu));
                wirePrimary = baseWire;
                wireAlt = Math.Max(6, baseWire - 1);
            }
            primaryImpostorTtl = (byte)Math.Max(5, Math.Min(128, wirePrimary + 1));
            altImpostorTtl = (byte)Math.Max(5, Math.Min(128, wireAlt + 1));
        }

        internal static int FillLowTtlQuicLadder(int tspuHop, int maxWireTtl, byte[] dst)
        {
            // Impostor-compensated low-TTL ladder WITHOUT 128 (zero full-TTL server echo).
            // Floor hiWire at effTspu so low-hop GGC nodes still cover TSPU hops.
            // (11, 14) -> {10..15}, (11, 9) -> {7..12}, (11, 15) -> {11..16}.
            int effTspu = Math.Max(8, Math.Min(12, tspuHop > 0 ? tspuHop : 11));
            int hiWire = Math.Max(effTspu, Math.Min(15, maxWireTtl));
            int hiImp = Math.Max(11, Math.Min(16, hiWire + 1));
            int loImp = Math.Max(6, hiImp - 5);
            int count = hiImp - loImp + 1;
            if (dst == null || count > dst.Length) return 0;
            for (int i = 0; i < count; i++)
                dst[i] = (byte)(loImp + i);
            return count;
        }

        internal static byte[] BuildLowTtlQuicLadder(int tspuHop, int maxWireTtl)
        {
            byte[] ladder = new byte[6];
            int n = FillLowTtlQuicLadder(tspuHop, maxWireTtl, ladder);
            if (n == ladder.Length) return ladder;
            byte[] exact = new byte[n];
            Buffer.BlockCopy(ladder, 0, exact, 0, n);
            return exact;
        }

        private void EmitQuicRejectFallback(IntPtr h, byte[] buf, int len, ParsedPacket pkt, ref WinDivertAddress addr)
        {
            if (!IsValidHandle(h)) return;
            // Clean ICMP Port Unreachable (IPv4/IPv6) for silent HTTP/3 -> TCP fallback without
            // forged 0xFAFAFAFA QUIC Version Negotiation (which causes Chrome ERR_QUIC_PROTOCOL_ERROR).
            if (!pkt.IsIPv6)
            {
                byte[] icmpBuf = t_icmpBuf;
                if (icmpBuf == null || icmpBuf.Length < 256) { icmpBuf = new byte[256]; t_icmpBuf = icmpBuf; }
                int unreachLen;
                if (DesyncBuilder.TryWriteIcmpPortUnreachableReply(buf, len, pkt, icmpBuf, out unreachLen))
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
                    WinDivertNative.WinDivertSend(h, icmpBuf, (uint)unreachLen, out sent, ref ia);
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

        internal bool ShouldRejectGgcQuic(ParsedPacket pkt)
        {
            if (pkt.IsIPv6) return false;
            uint dst = pkt.IPv4Dst;
            return IsLocalGgcIp(dst) || IpUtil.IsGoogleVideoIp(dst) || IsDnsGgcIp(dst);
        }

        private bool HandleOutboundQuic(IntPtr h, byte[] buf, int len, ParsedPacket pkt, ref WinDivertAddress addr, long nowSw = 0)
        {
            if (!pkt.IsIPv6 && IpUtil.IsTelegramDcIpv4(pkt.IPv4Dst)) return false;
            // All GGC nodes (local ISP and external GoogleVideo) hand off to GgcPhantomRacer TCP at 0ms via ICMP Port Unreachable,
            // even when EnableQuicDesync is false. (IPv6 2a00:1450::/32 is intentionally NOT blanket-rejected here because
            // PacketCodec has no QUIC Initial SNI extractor and KernelEngine has no _hostByIpv6 cache; blanket-blocking /32
            // would break www.youtube.com native H3.)
            if (ShouldRejectGgcQuic(pkt))
            {
                EmitQuicRejectFallback(h, buf, len, pkt, ref addr);
                return true;
            }
            if (!_config.EnableQuicDesync) return false;

            if (nowSw == 0) nowSw = Stopwatch.GetTimestamp();
            IpKey ipKey = IpKey.DstOf(pkt);

            // Strict QUIC Initial detection only (never match 0-RTT 0xD0, Handshake 0xE0, Retry 0xF0).
            bool isInit = TlsAndQuicParser.IsQuicInitial(buf, pkt.PayloadOffset, pkt.PayloadLen);
            if (!isInit)
            {
                // 1-RTT Short Header packets belong to an established HTTP/3 connection: NEVER drop or reject!
                bool isShortHdr = pkt.PayloadLen > 0 && (buf[pkt.PayloadOffset] & 0x80) == 0;
                if (isShortHdr)
                {
                    QuicFlowTrack qfShort;
                    if (_quicFlows.TryGetValue(MakeUdpOutKey(pkt), out qfShort) && qfShort != null &&
                        ElapsedMs(Volatile.Read(ref qfShort.LastSeenSw), nowSw) >= 5000)
                    {
                        Volatile.Write(ref qfShort.LastSeenSw, nowSw);
                    }
                    return false;
                }

                // Zero-lock fast-path for 0-RTT and Handshake packets.
                QuicIpWatch wFast;
                if (!_quicWatchByIp.TryGetValue(ipKey, out wFast) || wFast == null ||
                    Volatile.Read(ref wFast.BlockedUntilSw) <= nowSw)
                    return false;

                // NEVER kill an established HTTP/3 5-tuple even if another flow triggered IP block.
                QuicFlowTrack qfFast;
                if (_quicFlows.TryGetValue(MakeUdpOutKey(pkt), out qfFast) && qfFast != null &&
                    Volatile.Read(ref qfFast.InboundOkSw) != 0)
                {
                    Volatile.Write(ref qfFast.LastSeenSw, nowSw);
                    return false;
                }

                bool sendRejectFast = false;
                bool countFallbackFast = false;
                lock (wFast)
                {
                    if (Volatile.Read(ref wFast.BlockedUntilSw) <= nowSw)
                        return false;
                    if (wFast.WindowStartSw == 0 || ElapsedMs(wFast.WindowStartSw, nowSw) >= 1000)
                    {
                        wFast.WindowStartSw = nowSw;
                        wFast.InitialCount = 0;
                        countFallbackFast = true;
                    }
                    if (wFast.InitialCount < 40)
                    {
                        wFast.InitialCount++;
                        sendRejectFast = true;
                    }
                }
                if (countFallbackFast)
                    Interlocked.Increment(ref _quicTcpFallbacks);
                if (sendRejectFast)
                    EmitQuicRejectFallback(h, buf, len, pkt, ref addr);
                return true;
            }

            uint s24Key = DstSlash24Key(pkt);
            QuicIpWatch w;
            if (!_quicWatchByIp.TryGetValue(ipKey, out w) || w == null)
            {
                if (_quicWatchByIp.Count < 4096)
                    w = _quicWatchByIp.GetOrAdd(ipKey, _ => new QuicIpWatch());
                else
                    w = new QuicIpWatch();
            }

            FlowKeyUnified qFlowKey = MakeUdpOutKey(pkt);
            QuicFlowTrack qf;
            if (!_quicFlows.TryGetValue(qFlowKey, out qf) || qf == null)
            {
                if (_quicFlows.Count < 4096)
                    qf = _quicFlows.GetOrAdd(qFlowKey, _ => new QuicFlowTrack { LastSeenSw = nowSw });
                else
                    qf = null;
            }
            if (qf != null)
                Volatile.Write(ref qf.LastSeenSw, nowSw);

            bool flowEstablished = (qf != null && Volatile.Read(ref qf.InboundOkSw) != 0);
            bool blockedNow = false;
            bool triggerFallback = false;
            bool sendReject = false;
            bool countFallback = false;
            bool allowDecoy = false;
            lock (w)
            {
                if (Volatile.Read(ref w.BlockedUntilSw) > nowSw && !flowEstablished)
                {
                    blockedNow = true;
                }
                else if (!flowEstablished)
                {
                    if (w.LastInboundOkSw == 0 || ElapsedMs(w.LastInboundOkSw, nowSw) > 60000)
                    {
                        if (w.FirstUnansweredSw == 0 || (w.LastProbeSw != 0 && ElapsedMs(w.LastProbeSw, nowSw) > 5000))
                        {
                            w.FirstUnansweredSw = nowSw;
                            w.ProbeInitials = 1;
                            w.LastProbeSw = nowSw;
                        }
                        else if (ElapsedMs(w.LastProbeSw, nowSw) >= 150)
                        {
                            w.ProbeInitials++;
                            w.LastProbeSw = nowSw;
                        }
                        if (w.ProbeInitials >= 3 && ElapsedMs(w.FirstUnansweredSw, nowSw) >= 750)
                        {
                            Volatile.Write(ref w.BlockedUntilSw, nowSw + QuicBlockDurationSec * Stopwatch.Frequency);
                            w.FirstUnansweredSw = 0;
                            w.ProbeInitials = 0;
                            w.LastProbeSw = 0;
                            w.WindowStartSw = nowSw;
                            w.InitialCount = 0;
                            triggerFallback = true;
                            blockedNow = true;
                        }
                    }
                    w.LastInitialSw = nowSw;
                }
                else
                {
                    w.LastInitialSw = nowSw;
                }

                if (blockedNow)
                {
                    if (w.WindowStartSw == 0 || ElapsedMs(w.WindowStartSw, nowSw) >= 1000)
                    {
                        w.WindowStartSw = nowSw;
                        w.InitialCount = 0;
                        countFallback = true;
                    }
                    if (w.InitialCount < 40)
                    {
                        w.InitialCount++;
                        sendReject = true;
                    }
                }
                else if (!flowEstablished)
                {
                    if (w.DecoyWaveWindowSw == 0 || ElapsedMs(w.DecoyWaveWindowSw, nowSw) >= 1000)
                    {
                        w.DecoyWaveWindowSw = nowSw;
                        w.DecoyWaveCount = 0;
                    }
                    if (w.DecoyWaveCount < QuicMaxDecoyWavesPerIpPerSec)
                    {
                        if (qf != null)
                        {
                            if ((qf.LastDecoySw == 0 || ElapsedMs(qf.LastDecoySw, nowSw) >= QuicDecoyFlowCooldownMs) &&
                                qf.DecoyWaves < QuicMaxDecoyWavesPerFlow)
                            {
                                qf.LastDecoySw = nowSw;
                                qf.DecoyWaves++;
                                Volatile.Write(ref qf.LastSeenSw, nowSw);
                                w.DecoyWaveCount++;
                                w.LastDecoySw = nowSw;
                                allowDecoy = true;
                            }
                        }
                        else
                        {
                            if ((w.LastDecoySw == 0 || ElapsedMs(w.LastDecoySw, nowSw) >= QuicDecoyFlowCooldownMs) &&
                                !(w.LastInboundOkSw != 0 && ElapsedMs(w.LastInboundOkSw, nowSw) < 500))
                            {
                                w.DecoyWaveCount++;
                                w.LastDecoySw = nowSw;
                                allowDecoy = true;
                            }
                        }
                    }
                }
            }

            if (triggerFallback)
                _bandit.RecordQuicOutcomeByKey(s24Key, QuicStrategyId.MatchingDcidCutoff, 0, false);

            if (blockedNow)
            {
                if (isInit || triggerFallback || countFallback)
                    Interlocked.Increment(ref _quicTcpFallbacks);
                if (sendReject)
                    EmitQuicRejectFallback(h, buf, len, pkt, ref addr);
                return true;
            }

            if (!allowDecoy)
                return false;

            // Colexit v18.1 MirageWave v3.1: static reused 8B-DCID + 4B Magic-SCID 1200B www.google.com Initial
            // across low-TTL ladder (zero TTL=128 echo) + 0ms immediate real QUIC Initial.
            int tspuHop = _bandit.Topology != null ? _bandit.Topology.EstimatedTspuHop : 11;
            int serverHops = 0;
            bool hasLearnedHops = _bandit.TryGetLearnedServerHopsByKey(s24Key, out serverHops, ApproxUtcTicks());
            int maxWireTtl = (hasLearnedHops && serverHops >= 4) ? Math.Min(15, serverHops - 1) : 14;
            byte[] ladderBuf = t_quicLadderBuf;
            if (ladderBuf == null || ladderBuf.Length < 8) { ladderBuf = new byte[8]; t_quicLadderBuf = ladderBuf; }
            int ladderLen = FillLowTtlQuicLadder(tspuHop, maxWireTtl, ladderBuf);
            if (ladderLen > 0)
            {
                if (IsValidHandle(h))
                {
                    byte[] batchBuf;
                    WinDivertAddress[] batchAddrs;
                    EnsureEmitBatchBuffers(out batchBuf, out batchAddrs);
                    int totalBytes;
                    int segCount = DesyncBuilder.BuildQuicMirageWaveV2Batch(
                        buf, len, pkt, ladderBuf, ladderLen, batchBuf, batchAddrs, ref addr, out totalBytes);
                    if (segCount > 0 && totalBytes > 0)
                    {
                        uint sentBatch;
                        long ti0 = Stopwatch.GetTimestamp();
                        bool okBatch = WinDivertNative.WinDivertSendEx(
                            h, batchBuf, (uint)totalBytes, out sentBatch, 0,
                            batchAddrs, (uint)(segCount * WinDivertNative.AddressSizeBytes), IntPtr.Zero);
                        if (t_isMainThread) t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti0;
                        if (okBatch)
                        {
                            Interlocked.Increment(ref _emitBatchSent);
                            Interlocked.Add(ref _quicDecoysSent, segCount);
                            return false;
                        }
                        Interlocked.Increment(ref _emitBatchFallback);
                    }
                    byte[] fallbackLadder = new byte[ladderLen];
                    Buffer.BlockCopy(ladderBuf, 0, fallbackLadder, 0, ladderLen);
                    var decoys = DesyncBuilder.BuildQuicMirageWaveV2(buf, len, pkt, fallbackLadder);
                    if (decoys != null && decoys.Count > 0)
                    {
                        SendEmissions(h, decoys, ref addr);
                        Interlocked.Add(ref _quicDecoysSent, decoys.Count);
                    }
                }
                else
                {
                    Interlocked.Add(ref _quicDecoysSent, ladderLen);
                }
            }
            return false;
        }

        private void CompleteVerifiedServerHello(FlowTrack ft, FlowKeyUnified outKey, bool isIPv6, uint srcIpv4, uint s24Key, long rxNowSw)
        {
            lock (ft.Sync)
            {
                ft.LastSeenSw = rxNowSw;
                if (ft.VerifiedWin) return;
                CompleteVerifiedServerHelloLocked(ft, outKey, isIPv6, srcIpv4, s24Key, rxNowSw);
            }
        }

        private void CompleteVerifiedServerHelloLocked(FlowTrack ft, FlowKeyUnified outKey, bool isIPv6, uint srcIpv4, uint s24Key, long rxNowSw)
        {
            long shNowTicks = ApproxUtcTicks();
            ft.VerifiedWin = true;
            if (!_pendingFlows.IsEmpty)
            {
                FlowTrack pRem; _pendingFlows.TryRemove(outKey, out pRem);
            }
            ft.PlainPending = false;
            if (ft.PendingHelloEndSeq != 0)
                SetPendingHelloEndSeq(ft, 0);
            ft.PendingHelloNeedsDesync = false;
            ReleaseSavedBuffers(ft);
            if (!isIPv6 && srcIpv4 != 0)
            {
                WinCacheEntry curWin;
                if (_ipVerifiedWins.TryGetValue(srcIpv4, out curWin) && curWin != null)
                {
                    if (curWin.Count < 1000000) Interlocked.Increment(ref curWin.Count);
                    if (shNowTicks - Volatile.Read(ref curWin.LastTicks) > TimeSpan.FromSeconds(30).Ticks)
                        Volatile.Write(ref curWin.LastTicks, shNowTicks);
                }
                else
                {
                    _ipVerifiedWins[srcIpv4] = new WinCacheEntry { Count = 1, LastTicks = shNowTicks };
                }
                if (!_blackholedIpv4.IsEmpty)
                {
                    long igExp; _blackholedIpv4.TryRemove(srcIpv4, out igExp);
                }
                if (!_ipSilentFails.IsEmpty)
                {
                    WinCacheEntry igFail; _ipSilentFails.TryRemove(srcIpv4, out igFail);
                }
            }
            Interlocked.Increment(ref _serverHellosSeen);
            Interlocked.Increment(ref _verifiedWins);
            TcpStrategyId winStrat = ft.Strat;
            if (ft.RaceReemits > 0 && ft.FirstAttemptStrat != TcpStrategyId.PlainPassthrough &&
                ft.TcpRttMs > 0 && ft.RaceReemitSw > 0 &&
                ElapsedMs(ft.RaceReemitSw, rxNowSw) < Math.Max(15L, (ft.TcpRttMs * 3) / 4))
            {
                winStrat = ft.FirstAttemptStrat;
            }
            if (!ft.IsRacerChild && winStrat != TcpStrategyId.PlainPassthrough)
                _bandit.RecordTcpOutcomeByKey(s24Key, winStrat, true, false, IsGgcFlow(ft), shNowTicks);
        }

        private bool HandleInbound(byte[] buf, int len, ParsedPacket pkt, long nowSw = 0)
        {
            if (pkt.IsUdp && pkt.SrcPort == 443 && pkt.PayloadLen >= 18 && (buf[pkt.PayloadOffset] & 0x80) != 0)
            {
                // Silently drop server echoes to Magic-SCID decoys before Chrome sees them; do NOT increment QuicInboundOk.
                if (TlsAndQuicParser.IsQuicDecoyEcho(buf, pkt.PayloadOffset, pkt.PayloadLen))
                    return true;
                if (TlsAndQuicParser.IsQuicLongHeaderReply(buf, pkt.PayloadOffset, pkt.PayloadLen))
                {
                    long qNowSw = nowSw != 0 ? nowSw : Stopwatch.GetTimestamp();
                    uint s24Key = SrcSlash24Key(pkt);
                    IpKey srcKey = IpKey.SrcOf(pkt);
                    _bandit.UpdateServerHopEstimateByKey(s24Key, pkt.Ttl, ApproxUtcTicks());
                    QuicIpWatch qw = _quicWatchByIp.GetOrAdd(srcKey, _ => new QuicIpWatch());
                    lock (qw)
                    {
                        qw.LastInboundOkSw = qNowSw;
                        qw.FirstUnansweredSw = 0;
                        qw.ProbeInitials = 0;
                        qw.LastProbeSw = 0;
                        Volatile.Write(ref qw.BlockedUntilSw, 0);
                        qw.LastInTtl = pkt.Ttl;
                    }
                    FlowKeyUnified qFlowKey = MakeUdpInReverseKey(pkt);
                    QuicFlowTrack qf;
                    if (_quicFlows.TryGetValue(qFlowKey, out qf) && qf != null)
                    {
                        Volatile.Write(ref qf.InboundOkSw, qNowSw);
                        Volatile.Write(ref qf.LastSeenSw, qNowSw);
                    }
                    else if (_quicFlows.Count < 4096)
                    {
                        qf = _quicFlows.GetOrAdd(qFlowKey, _ => new QuicFlowTrack());
                        Volatile.Write(ref qf.InboundOkSw, qNowSw);
                        Volatile.Write(ref qf.LastSeenSw, qNowSw);
                    }
                    _bandit.RecordQuicOutcomeByKey(s24Key, QuicStrategyId.MatchingDcidDecoy, pkt.Ttl, true);
                    Interlocked.Increment(ref _quicInboundOk);
                }
                return false;
            }

            if (pkt.IsTcp)
            {
                if (!IsHttpsPort(pkt.SrcPort)) return false;
                FlowKeyUnified outKey = MakeInReverseKey(pkt);
                uint s24Key = SrcSlash24Key(pkt);

                if (pkt.Syn && pkt.Ack)
                {
                    IpKey srcKey = IpKey.SrcOf(pkt);
                    long expTicks = ApproxUtcTicks() + TimeSpan.FromMinutes(60).Ticks;
                    TtlCacheEntry curTtl;
                    if (_synAckTtlByIp.TryGetValue(srcKey, out curTtl) && curTtl != null)
                    {
                        curTtl.Ttl = pkt.Ttl;
                        curTtl.ExpiresTicks = expTicks;
                    }
                    else
                    {
                        _synAckTtlByIp[srcKey] = new TtlCacheEntry
                        {
                            Ttl = pkt.Ttl,
                            ExpiresTicks = expTicks
                        };
                    }
                    if (!pkt.IsIPv6 && pkt.IPv4Src != 0 && !_synNoAckCount.IsEmpty)
                    {
                        WinCacheEntry igNoAck;
                        _synNoAckCount.TryRemove(pkt.IPv4Src, out igNoAck);
                    }
                    _bandit.UpdateServerHopEstimateByKey(s24Key, pkt.Ttl, ApproxUtcTicks());
                    FlowTrack ft;
                    if (_flows.TryGetValue(outKey, out ft) && ft != null)
                    {
                        lock (ft.Sync)
                        {
                            ft.SynAckTtl = pkt.Ttl;
                            ft.SynAckReceived = true;
                            ft.ServerNextSeq = unchecked(pkt.TcpSeq + 1u);
                            long rtt = ElapsedMs(ft.CreatedSw, nowSw != 0 ? nowSw : Stopwatch.GetTimestamp());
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
                            long rstNowSw = nowSw != 0 ? nowSw : Stopwatch.GetTimestamp();
                            if (!ft.VerifiedWin && ft.PlainPending && ElapsedMs(ft.LastAttemptSw, rstNowSw) <= 2000)
                            {
                                ft.PlainPending = false;
                                if (!string.IsNullOrEmpty(ft.Sni) && !IpUtil.IsPureDomesticOrSkipForDesync(ft.Sni) &&
                                    _escalatedHosts.TryAdd(ft.Sni, ApproxUtcTicks() + TimeSpan.FromMinutes(30).Ticks))
                                {
                                    Interlocked.Increment(ref _escalatedDomains);
                                }
                            }

                            if (ShouldShieldRst(ft, rstNowSw, _config.EnableRstShield))
                            {
                                ft.ShieldedRstCount++;
                                ft.LastSeenSw = rstNowSw;
                                long rstSinceAttemptMs = ElapsedMs(ft.LastAttemptSw, rstNowSw);
                                long rstDropDelayMs = Math.Max(120L, ft.TcpRttMs + 40L);
                                bool countRstDrop = ft.ShieldedRstCount > 1 || rstSinceAttemptMs >= rstDropDelayMs;
                                if (!ft.IsRacerChild && countRstDrop && ft.LastDropCountedAttempt < ft.AttemptIdx)
                                {
                                    ft.LastDropCountedAttempt = ft.AttemptIdx;
                                    if (!ft.SubnetDropRecorded)
                                    {
                                        ft.SubnetDropRecorded = true;
                                        _bandit.RecordTcpOutcomeByKey(s24Key, ft.Strat, false, true, IsGgcFlow(ft), ApproxUtcTicks());
                                    }
                                }
                                Interlocked.Increment(ref _rstShielded);
                                rstShieldedNow = true;
                                long rstRotateDelayMs = ft.ShieldedRstCount == 1
                                    ? (ft.TcpRttMs > 0 ? Math.Max(30L, ft.TcpRttMs / 2L) : 15L)
                                    : RetransMinGapMs;
                                if (!ft.IsRacerChild && ft.SavedChBuf != null && ft.SavedChLen > 0 &&
                                    rstSinceAttemptMs >= rstRotateDelayMs)
                                {
                                    ft.AttemptIdx++;
                                    ft.RaceReemits++;
                                    ft.RaceReemitSw = rstNowSw;
                                    ft.LastAttemptSw = rstNowSw;
                                    rstRotate = true;
                                    byte[] rstCopy = t_rstCopyBuf;
                                    if (rstCopy == null || rstCopy.Length < ft.SavedChLen)
                                    {
                                        rstCopy = new byte[Math.Max(4096, ft.SavedChLen)];
                                        t_rstCopyBuf = rstCopy;
                                    }
                                    Buffer.BlockCopy(ft.SavedChBuf, 0, rstCopy, 0, ft.SavedChLen);
                                    rstSavedCh = rstCopy;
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
                                bool emitted = false;
                                bool rstHasFullCh = false;
                                TcpStrategyId emittedStrat = TcpStrategyId.PlainPassthrough;
                                lock (rstFtRef.Sync)
                                {
                                    if (!rstFtRef.VerifiedWin)
                                    {
                                        rstHasFullCh = rstFtRef.SavedFullChBuf != null && rstFtRef.SavedFullChLen > 0;
                                        emitted = EmitFreshDesync(hMainRst, rstSavedCh, rstSavedLen, rstPkt, rstFtRef, rstAttemptIdx, ref rstSavedAddr);
                                        emittedStrat = rstFtRef.Strat;
                                    }
                                }
                                if (emitted)
                                {
                                    if (!rstHasFullCh)
                                        EmitSavedContinuationsSnapshot(hMainRst, rstContSnap, emittedStrat, s24Key, rstSni);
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
                        lock (ig.Sync)
                        {
                            SetPendingHelloEndSeq(ig, 0);
                            ReleaseSavedBuffers(ig);
                        }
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
                            long rxNowSw = nowSw != 0 ? nowSw : Stopwatch.GetTimestamp();
                            ft.LastSeenSw = rxNowSw;
                            if (!ft.VerifiedWin)
                            {
                                if (TlsAndQuicParser.IsTlsServerHello(buf, pkt.PayloadOffset, pkt.PayloadLen))
                                {
                                    CompleteVerifiedServerHelloLocked(ft, outKey, pkt.IsIPv6, pkt.IPv4Src, s24Key, rxNowSw);
                                }
                                else if (ft.DesyncActive && TlsAndQuicParser.IsFatalHandshakeTlsAlert(buf, pkt.PayloadOffset, pkt.PayloadLen))
                                {
                                    byte alertCode = pkt.PayloadLen >= 7 ? buf[pkt.PayloadOffset + 6] : (byte)0;
                                    bool isDesyncFatalAlert = alertCode == 10 || alertCode == 20 || alertCode == 22 ||
                                                              alertCode == 40 || alertCode == 47 || alertCode == 50;
                                    if (!ft.IsRacerChild && !string.IsNullOrEmpty(ft.Sni) && ft.Strat != TcpStrategyId.SeqOvlMicroDisorder)
                                    {
                                        _cleanDisorderHosts[ft.Sni] = ApproxUtcTicks() + TimeSpan.FromMinutes(30).Ticks;
                                    }
                                    if (isDesyncFatalAlert && !ft.IsRacerChild &&
                                        ft.Strat != TcpStrategyId.ColexitBadSumDisorder &&
                                        ft.Strat != TcpStrategyId.ColexitCleanDisorder &&
                                        ft.Strat != TcpStrategyId.ColexitFakeBadSeqDisorder &&
                                        ft.Strat != TcpStrategyId.ColexitChronoWave &&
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
                                            _bandit.RecordTcpOutcomeByKey(s24Key, ft.Strat, false, true, IsGgcFlow(ft), ApproxUtcTicks());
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
                IsVirtualInterface(addr.NetworkIfIdx))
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
            long nowSw = Stopwatch.GetTimestamp();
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
                    CreatedTicks = nowTicks,
                    LastActivityTicks = nowTicks,
                    LastActivitySw = nowSw,
                    FinSeenTicks = 0
                };
                if (_tgNatTable.TryAdd(natKey, entry)) Interlocked.Increment(ref _tgNatCount);
                else _tgNatTable[natKey] = entry;
                if (_tgBridge != null) _tgBridge.RegisterNatClientPort(clientPort, pkt.IPv4Dst, pkt.DstPort);
                Interlocked.Increment(ref _tgNatFlows);
            }
            else if (isSyn)
            {
                entry = new TelegramNatEntry
                {
                    OrigSrcIp = pkt.IPv4Src,
                    OrigDstIp = pkt.IPv4Dst,
                    OrigDstPort = pkt.DstPort,
                    CreatedTicks = nowTicks,
                    LastActivityTicks = nowTicks,
                    LastActivitySw = nowSw,
                    FinSeenTicks = 0
                };
                _tgNatTable[natKey] = entry;
                if (_tgBridge != null) _tgBridge.RegisterNatClientPort(clientPort, pkt.IPv4Dst, pkt.DstPort);
            }
            else
            {
                Interlocked.Exchange(ref entry.LastActivityTicks, nowTicks);
                Volatile.Write(ref entry.LastActivitySw, nowSw);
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
            Volatile.Write(ref entry.LastActivitySw, Stopwatch.GetTimestamp());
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
            long nowSw = Stopwatch.GetTimestamp();
            long idleLimitMs = TelegramNatIdleEvictionMinutes * 60L * 1000L;
            long idleCutoff = now - TimeSpan.FromMinutes(TelegramNatIdleEvictionMinutes).Ticks;
            long finGraceCutoff = now - TimeSpan.FromSeconds(TelegramNatFinGraceSeconds).Ticks;
            foreach (var kv in _tgNatTable)
            {
                TelegramNatEntry entry = kv.Value;
                if (entry == null) continue;
                long lastActSw = Volatile.Read(ref entry.LastActivitySw);
                long lastAct = Interlocked.Read(ref entry.LastActivityTicks);
                long finSeen = Interlocked.Read(ref entry.FinSeenTicks);
                bool finExpired = finSeen != 0 && finSeen < finGraceCutoff && lastAct < finGraceCutoff;
                bool idleExpired = lastActSw != 0
                    ? ElapsedMs(lastActSw, nowSw) > idleLimitMs
                    : lastAct < idleCutoff;
                if (finExpired || idleExpired)
                    RemoveTelegramNatEntry(kv.Key, entry);
            }
        }

        // ---------------- Plane 2b: Consolidated External GGC Phantom-Race + Edge Redirect Loop (prio 6<->7) ----------------

        private uint[] GetCombinedRedirectIps()
        {
            var list = new List<uint>(MaxFilterExtraIps);
            long nowTicks = DateTime.UtcNow.Ticks;
            var edgeList = new List<KeyValuePair<uint, long>>(_synBlackholeEdgeMap.Count);
            foreach (var kv in _synBlackholeEdgeMap)
            {
                long exp;
                if (kv.Key != 0 && _synBlackholeExpires.TryGetValue(kv.Key, out exp) && exp > nowTicks)
                    edgeList.Add(new KeyValuePair<uint, long>(kv.Key, exp));
            }
            edgeList.Sort((a, b) => b.Value.CompareTo(a.Value));
            for (int i = 0; i < edgeList.Count && list.Count < MaxFilterExtraIps; i++)
                if (!list.Contains(edgeList[i].Key)) list.Add(edgeList[i].Key);

            var promoList = new List<KeyValuePair<uint, long>>(_promotedAccelIps.Count);
            foreach (var kv in _promotedAccelIps)
                if (kv.Key != 0 && kv.Value > nowTicks) promoList.Add(kv);
            promoList.Sort((a, b) => b.Value.CompareTo(a.Value));
            for (int i = 0; i < promoList.Count && list.Count < MaxFilterExtraIps; i++)
                if (!list.Contains(promoList[i].Key)) list.Add(promoList[i].Key);

            var localList = new List<KeyValuePair<uint, long>>(_localGgcIps.Count);
            foreach (var kv in _localGgcIps)
                if (kv.Key != 0 && kv.Value > nowTicks) localList.Add(kv);
            localList.Sort((a, b) => b.Value.CompareTo(a.Value));
            for (int i = 0; i < localList.Count && list.Count < MaxFilterExtraIps; i++)
                if (!list.Contains(localList[i].Key)) list.Add(localList[i].Key);

            return list.Count > 0 ? list.ToArray() : null;
        }

        internal bool IsLocalGgcIp(uint ipBe)
        {
            if (ipBe == 0) return false;
            long exp;
            return _localGgcIps.TryGetValue(ipBe, out exp) && exp > ApproxUtcTicks();
        }

        internal long GetLocalGgcIpExpiryForTest(uint ipBe)
        {
            long exp;
            return _localGgcIps.TryGetValue(ipBe, out exp) ? exp : 0L;
        }

        internal bool RegisterLocalGgcIp(uint ipBe, bool awaitHotSwap = false)
        {
            Volatile.Write(ref _approxUtcTicks, DateTime.UtcNow.Ticks);
            bool added = RegisterLocalGgcIpNoSwap(ipBe);
            if (added && _running && IsValidHandle(_hGgc) && IsValidHandle(_hGgcOut))
            {
                if (awaitHotSwap) HotSwapGgcPlane();
                else ScheduleGgcHotSwap();
            }
            return added;
        }

        public void SeedLocalGgcIps(IEnumerable<string> ipStrings)
        {
            if (ipStrings == null) return;
            Volatile.Write(ref _approxUtcTicks, DateTime.UtcNow.Ticks);
            int pinned = 0;
            foreach (string raw in ipStrings)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                uint ipBe = IpUtil.ParseIpv4Be(raw.Trim());
                if (ipBe == 0 || IpUtil.IsPrivateOrLoopback(ipBe) || IpUtil.IsGoogleVideoIp(ipBe) ||
                    IpUtil.IsGoogleFrontendIp(ipBe) || IpUtil.IsTelegramDcIpv4(ipBe))
                    continue;
                RegisterLocalGgcIpNoSwap(ipBe);
                if (pinned < 2 && _ggcRacer != null)
                {
                    _ggcRacer.PinWarmTarget(ipBe, 443, true);
                    pinned++;
                }
            }
        }

        private bool RegisterLocalGgcIpNoSwap(uint ipBe)
        {
            if (ipBe == 0 || IpUtil.IsPrivateOrLoopback(ipBe) || IpUtil.IsGoogleVideoIp(ipBe) ||
                IpUtil.IsGoogleFrontendIp(ipBe) || IpUtil.IsTelegramDcIpv4(ipBe))
                return false;
            long nowTicks = DateTime.UtcNow.Ticks;
            long exp = nowTicks + TimeSpan.FromHours(24).Ticks;
            long existing;
            if (_localGgcIps.TryGetValue(ipBe, out existing))
            {
                _localGgcIps[ipBe] = exp;
                return false;
            }
            if (_localGgcIps.Count >= MaxLocalGgcIps)
            {
                uint victim = 0;
                long victimExp = long.MaxValue;
                foreach (var kv in _localGgcIps)
                {
                    if (!HasActiveGgcNatForIp(kv.Key) && kv.Value < victimExp) { victimExp = kv.Value; victim = kv.Key; }
                }
                if (victim == 0) return false; // Never evict a local GGC IP with active NAT flows.
                long igEv;
                if (_localGgcIps.TryRemove(victim, out igEv))
                    Interlocked.Decrement(ref _localGgcCount);
            }
            bool added = _localGgcIps.TryAdd(ipBe, exp);
            if (added)
            {
                int newLocalCnt = Interlocked.Increment(ref _localGgcCount);
                if (_bandit != null && _bandit.RecordLocalGgcIp(IpUtil.FormatIpv4Be(ipBe)) && _running)
                    Task.Run(() => { try { _bandit.Save(); } catch { } });
                if (newLocalCnt <= 2 && _ggcRacer != null)
                    _ggcRacer.PinWarmTarget(ipBe, 443, true);
            }
            return added;
        }

        private void ScheduleGgcHotSwap()
        {
            if (!_running || !IsValidHandle(_hGgc) || !IsValidHandle(_hGgcOut)) return;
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
            if (origDstIp == 0) return false;
            int count;
            return _ggcNatCountByIp.TryGetValue(origDstIp, out count) && count > 0;
        }

        private void UpsertGgcNatEntry(TelegramNatKey natKey, TelegramNatEntry entry)
        {
            while (true)
            {
                if (_ggcNatTable.TryAdd(natKey, entry))
                {
                    Interlocked.Increment(ref _ggcNatCount);
                    _ggcNatCountByIp.AddOrUpdate(natKey.OrigDstIp, 1, (_, c) => c + 1);
                    return;
                }
                TelegramNatEntry existing;
                if (_ggcNatTable.TryGetValue(natKey, out existing) &&
                    _ggcNatTable.TryUpdate(natKey, entry, existing))
                    return;
            }
        }

        private void DecrementGgcNatCountForIp(uint origDstIp)
        {
            if (origDstIp == 0) return;
            while (true)
            {
                int cur;
                if (!_ggcNatCountByIp.TryGetValue(origDstIp, out cur)) return;
                if (cur <= 1)
                {
                    if (((ICollection<KeyValuePair<uint, int>>)_ggcNatCountByIp).Remove(new KeyValuePair<uint, int>(origDstIp, cur)))
                        return;
                }
                else
                {
                    if (_ggcNatCountByIp.TryUpdate(origDstIp, cur - 1, cur))
                        return;
                }
            }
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

        private void GgcOutBatchedLoop(IntPtr handle, byte[] singleBuf, byte[] natBatchBuf, WinDivertAddress[] natBatchAddrs)
        {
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
                IsVirtualInterface(addr.NetworkIfIdx))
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
                                hEntry.ExpiresTicks > batchTicks && !string.IsNullOrEmpty(hEntry.Host))
                            {
                                Interlocked.Exchange(ref hEntry.ExpiresTicks, batchTicks + TimeSpan.FromMinutes(180).Ticks);
                                if (!IpUtil.IsGoogleVideoHost(hEntry.Host))
                                    skipNonGgc = true;
                            }
                        }
                        if (!skipNonGgc)
                            consumed = HandleGgcOutboundNat(handle, buf, len, pkt, ref addr, natBatchBuf, natBatchAddrs, batchTicks, 0, true, true);
                        else
                            RegisterNonGgcSkippedFlow(MakeOutKey(pkt), batchTicks);
                    }
                    else if (IsLocalGgcIp(pkt.IPv4Dst))
                    {
                        if (pkt.Syn && !pkt.Ack)
                            _localGgcIps[pkt.IPv4Dst] = batchTicks + TimeSpan.FromHours(24).Ticks;
                        consumed = HandleGgcOutboundNat(handle, buf, len, pkt, ref addr, natBatchBuf, natBatchAddrs, batchTicks, 0, true, false);
                    }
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
            long nowTicks = DateTime.UtcNow.Ticks;
            long exp = nowTicks + TimeSpan.FromMinutes(15).Ticks;
            if (_promotedAccelIps.ContainsKey(ipBe))
            {
                _promotedAccelIps[ipBe] = exp;
                return;
            }
            if (_promotedAccelIps.Count >= MaxPromotedAccelIps)
            {
                uint victim = 0;
                long victimExp = long.MaxValue;
                foreach (var kv in _promotedAccelIps)
                {
                    if (!HasActiveGgcNatForIp(kv.Key) && kv.Value < victimExp) { victimExp = kv.Value; victim = kv.Key; }
                }
                if (victim == 0) return; // NEVER evict an IP with active NAT flows!
                long ig; _promotedAccelIps.TryRemove(victim, out ig);
            }
            _promotedAccelIps[ipBe] = exp;
            if (_running && IsValidHandle(_hGgc) && IsValidHandle(_hGgcOut))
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
            long nowSw = Stopwatch.GetTimestamp();

            TelegramNatEntry entry;
            if (!_ggcNatTable.TryGetValue(natKey, out entry) || entry == null)
            {
                if (!isSyn)
                {
                    // Never send orphan RST on pre-existing browser sockets (Yandex/Chrome HTTP/2 pools);
                    // pass them cleanly through Plane 1 untouched.
                    FlowKeyUnified outKey = MakeOutKey(pkt);
                    CheckAndUpdateNonGgcSkippedFlow(outKey, pkt.Rst || pkt.Fin, nowTicks);
                    return false;
                }
                if (Volatile.Read(ref _ggcNatCount) > 4096) PruneGgcNatTable();
                entry = new TelegramNatEntry
                {
                    OrigSrcIp = pkt.IPv4Src,
                    OrigDstIp = pkt.IPv4Dst,
                    OrigDstPort = pkt.DstPort,
                    CreatedTicks = nowTicks,
                    LastActivityTicks = nowTicks,
                    LastActivitySw = nowSw,
                    FinSeenTicks = 0
                };
                UpsertGgcNatEntry(natKey, entry);
                if (_ggcRacer != null) _ggcRacer.RegisterNatClientPort(clientPort, pkt.IPv4Dst, pkt.DstPort, overrideDstIp, isGgcFlow, nowTicks);
                Interlocked.Increment(ref _ggcRaceFlows);
            }
            else if (isSyn)
            {
                entry = new TelegramNatEntry
                {
                    OrigSrcIp = pkt.IPv4Src,
                    OrigDstIp = pkt.IPv4Dst,
                    OrigDstPort = pkt.DstPort,
                    CreatedTicks = nowTicks,
                    LastActivityTicks = nowTicks,
                    LastActivitySw = nowSw,
                    FinSeenTicks = 0
                };
                UpsertGgcNatEntry(natKey, entry);
                if (_ggcRacer != null) _ggcRacer.RegisterNatClientPort(clientPort, pkt.IPv4Dst, pkt.DstPort, overrideDstIp, isGgcFlow, nowTicks);
            }
            else
            {
                Volatile.Write(ref entry.LastActivityTicks, nowTicks);
                Volatile.Write(ref entry.LastActivitySw, nowSw);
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
            Volatile.Write(ref entry.LastActivitySw, Stopwatch.GetTimestamp());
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
                {
                    Interlocked.Decrement(ref _ggcNatCount);
                    DecrementGgcNatCountForIp(key.OrigDstIp);
                }
                if (_ggcRacer != null)
                    _ggcRacer.RemoveNatClientPort(key.ClientPort, key.OrigDstIp, expected != null ? expected.CreatedTicks : 0L);
            }
        }

        private void PruneGgcNatTable()
        {
            if (_ggcNatTable.IsEmpty) return;
            long now = DateTime.UtcNow.Ticks;
            long nowSw = Stopwatch.GetTimestamp();
            long idleLimitMs = GgcNatIdleEvictionMinutes * 60L * 1000L;
            long extremeCapMs = 4L * 60L * 60L * 1000L;
            long idleCutoff = now - TimeSpan.FromMinutes(GgcNatIdleEvictionMinutes).Ticks;
            long extremeCutoff = now - TimeSpan.FromHours(4).Ticks;
            long finGraceCutoff = now - TimeSpan.FromSeconds(GgcNatFinGraceSeconds).Ticks;
            foreach (var kv in _ggcNatTable)
            {
                TelegramNatEntry entry = kv.Value;
                if (entry == null) continue;
                long lastActSw = Volatile.Read(ref entry.LastActivitySw);
                long lastAct = Interlocked.Read(ref entry.LastActivityTicks);
                long finSeen = Interlocked.Read(ref entry.FinSeenTicks);
                bool finExpired = finSeen != 0 && finSeen < finGraceCutoff && lastAct < finGraceCutoff;
                bool idleExpired = lastActSw != 0
                    ? ElapsedMs(lastActSw, nowSw) > idleLimitMs
                    : lastAct < idleCutoff;
                bool extremeExpired = lastActSw != 0
                    ? ElapsedMs(lastActSw, nowSw) > extremeCapMs
                    : lastAct < extremeCutoff;
                if (!finExpired && !idleExpired) continue;
                if (finSeen == 0 && !extremeExpired && _ggcRacer != null &&
                    _ggcRacer.HasActivePipe(kv.Key.OrigDstIp, kv.Key.ClientPort))
                    continue;
                RemoveGgcNatEntry(kv.Key, entry);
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
            {
                uint victim = 0;
                long victimExp = long.MaxValue;
                foreach (var kv in _synBlackholeExpires)
                {
                    if (kv.Value == long.MaxValue) continue;
                    if (!HasActiveGgcNatForIp(kv.Key) && kv.Value < victimExp) { victimExp = kv.Value; victim = kv.Key; }
                }
                if (victim == 0) return false;
                long igE; _synBlackholeExpires.TryRemove(victim, out igE);
                uint igM; _synBlackholeEdgeMap.TryRemove(victim, out igM);
                string igL; _synBlackholeLabels.TryRemove(victim, out igL);
            }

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
            bool pinTarget = pinned;
            foreach (var kv in _synBlackholeEdgeMap)
            {
                if (kv.Key != deadIpBe && kv.Key != healthyEdgeIpBe && kv.Value == deadIpBe)
                {
                    _synBlackholeEdgeMap[kv.Key] = healthyEdgeIpBe;
                    _synBlackholeLabels[kv.Key] = safeHost + " -> " + IpUtil.FormatIpv4Be(healthyEdgeIpBe);
                    long kExp;
                    if (_synBlackholeExpires.TryGetValue(kv.Key, out kExp) && kExp == long.MaxValue)
                        pinTarget = true;
                }
            }
            if (pinTarget && _ggcRacer != null)
                _ggcRacer.PinWarmTarget(healthyEdgeIpBe, 443, false);

            if (_running && IsValidHandle(_hGgc) && IsValidHandle(_hGgcOut))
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

        internal uint GetEdgeRedirectTargetForTest(uint deadIpBe)
        {
            uint target;
            return _synBlackholeEdgeMap.TryGetValue(deadIpBe, out target) ? target : 0u;
        }

        private void HotSwapGgcPlane()
        {
            lock (_edgeRedirectLock)
            {
                if (!string.IsNullOrEmpty(WinDivertNative.DetectBlockingAntiCheats()))
                {
                    Interlocked.Exchange(ref _deferredGgcHotSwap, 1);
                    return;
                }
                Interlocked.Exchange(ref _deferredGgcHotSwap, 0);
                if (!_running || !IsValidHandle(_hGgc) || !IsValidHandle(_hGgcOut)) return;
                // Keep constant _hGgc (splitMode == 2, :ggcPort->client) untouched; swap ONLY _hGgcOut (prio 8 <-> 9).
                int nextOutPrio = _ggcOutPrio == 8 ? 9 : 8;
                int nextSlot = _ggcOutSlot ^ 1;
                uint[] redirIps = GetCombinedRedirectIps();
                string filterOut = BuildCombinedGgcFilterCore(_ggcPort, redirIps, 1);
                IntPtr hNewOut = WinDivertNative.WinDivertOpen(filterOut, (int)WinDivertLayer.Network, (short)nextOutPrio, 0);
                if (!IsValidHandle(hNewOut))
                {
                    RingLog.Info("WinDivertOpen(GgcHotSwapOut) skipped: win32=" + Marshal.GetLastWin32Error());
                    return;
                }
                ConfigureQueues(hNewOut, QueueLenTg, QueueTimeTgMs, QueueSizeTg);

                // Publish _hGgcOut BEFORE draining hOldOut and starting tNewOut so tOldOut drains older packets
                // BEFORE tNewOut starts injecting newer ones (prevents dual-thread out-of-order TCP injection).
                IntPtr hOldOut = Interlocked.Exchange(ref _hGgcOut, hNewOut);
                IntPtr capturedNewOut = hNewOut;
                byte[] sBuf = _ggcOutSingleBufs[nextSlot];
                byte[] bBuf = _ggcOutBatchBufs[nextSlot];
                WinDivertAddress[] bAddrs = _ggcOutBatchAddrs[nextSlot];
                Thread tNewOut = new Thread(() => GgcOutBatchedLoop(capturedNewOut, sBuf, bBuf, bAddrs))
                {
                    IsBackground = true,
                    Priority = ThreadPriority.Highest,
                    Name = "Colexit-GgcRaceOut-" + nextOutPrio
                };
                Thread tOldOut = Interlocked.Exchange(ref _tGgcOut, tNewOut);
                bool oldExited = true;
                if (IsValidHandle(hOldOut))
                {
                    try { WinDivertNative.WinDivertShutdown(hOldOut, (int)WinDivertShutdownHow.Recv); } catch { }
                    if (tOldOut != null)
                    {
                        try { if (!tOldOut.Join(500)) oldExited = false; } catch { oldExited = false; }
                    }
                }
                tNewOut.Start();
                _ggcOutPrio = nextOutPrio;
                _ggcOutSlot = nextSlot;
                if (IsValidHandle(hOldOut))
                {
                    if (oldExited)
                    {
                        try { WinDivertNative.WinDivertClose(hOldOut); } catch { }
                    }
                    else if (!ShutdownHandle(ref hOldOut, ref tOldOut))
                    {
                        // Rare join timeout: allocate fresh buffers for the next swap so old thread never races.
                        int oldSlot = nextSlot ^ 1;
                        _ggcOutSingleBufs[oldSlot] = new byte[MaxPacketBuf];
                        _ggcOutBatchBufs[oldSlot] = new byte[MaxPacketBuf];
                        _ggcOutBatchAddrs[oldSlot] = new WinDivertAddress[NatBatchMaxSegs];
                    }
                }
            }
        }

        private bool PromoteLocalGgcFromWireIfNeeded(byte[] wire, int off, int len, out string allHost, out System.Net.IPAddress[] allIps, out bool isGgcDns)
        {
            bool needHotSwap;
            bool ok = PromoteLocalGgcFromWireIfNeeded(wire, off, len, out allHost, out allIps, out isGgcDns, out needHotSwap);
            if (needHotSwap && _running && IsValidHandle(_hGgc) && IsValidHandle(_hGgcOut))
                ScheduleGgcHotSwap();
            return ok;
        }

        private bool PromoteLocalGgcFromWireIfNeeded(byte[] wire, int off, int len, out string allHost, out System.Net.IPAddress[] allIps, out bool isGgcDns, out bool needHotSwap)
        {
            allHost = null;
            allIps = null;
            isGgcDns = false;
            needHotSwap = false;
            if (_dns == null || wire == null || len <= 0) return false;
            bool hasAll = _dns.TryExtractAllAnswersWithHost(wire, off, len, out allHost, out allIps) &&
                          !string.IsNullOrEmpty(allHost) && allIps != null;
            if (!hasAll) return false;
            isGgcDns = IpUtil.IsGoogleVideoHost(allHost);
            if (!isGgcDns) return true;
            for (int i = 0; i < allIps.Length; i++)
            {
                if (allIps[i] == null || allIps[i].AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                byte[] ab = allIps[i].GetAddressBytes();
                if (ab.Length != 4) continue;
                uint ipBe = IpUtil.ToUInt32Be(ab, 0);
                if (ipBe != 0 && !IpUtil.IsGoogleVideoIp(ipBe) && !IsLocalGgcIp(ipBe))
                {
                    if (RegisterLocalGgcIpNoSwap(ipBe))
                        needHotSwap = true;
                }
            }
            return true;
        }

        private void RecordDnsBookkeeping(string allHost, System.Net.IPAddress[] allIps, bool isGgcDns)
        {
            if (string.IsNullOrEmpty(allHost) || allIps == null) return;
            long hostExp = DateTime.UtcNow.Ticks + TimeSpan.FromMinutes(180).Ticks;
            for (int i = 0; i < allIps.Length; i++)
            {
                if (allIps[i] == null || allIps[i].AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                byte[] ab = allIps[i].GetAddressBytes();
                if (ab.Length != 4) continue;
                uint ipBe = IpUtil.ToUInt32Be(ab, 0);
                if (ipBe == 0) continue;
                if (_hostByIpv4.ContainsKey(ipBe) || Volatile.Read(ref _hostByIpv4Count) < 8192)
                {
                    var he = new HostCacheEntry { Host = allHost, ExpiresTicks = hostExp };
                    if (_hostByIpv4.TryAdd(ipBe, he)) Interlocked.Increment(ref _hostByIpv4Count);
                    else _hostByIpv4[ipBe] = he;
                }
                if (isGgcDns)
                {
                    if (_dnsGgcIps.ContainsKey(ipBe) || Volatile.Read(ref _dnsGgcCount) < 2048)
                    {
                        if (_dnsGgcIps.TryAdd(ipBe, hostExp)) Interlocked.Increment(ref _dnsGgcCount);
                        else _dnsGgcIps[ipBe] = hostExp;
                    }
                    if (_ggcRacer != null && (IpUtil.IsGoogleVideoIp(ipBe) || IsLocalGgcIp(ipBe)))
                        _ggcRacer.HintWarmTarget(ipBe, 443);
                }
            }
        }

        internal static bool IsForgedHttpsNxdomainForTest(byte[] dnsWire, int off, int len)
        {
            if (dnsWire == null || off < 0 || len < 17 || off + len > dnsWire.Length) return false;
            if ((dnsWire[off + 2] & 0x80) == 0) return false;       // Must be a DNS response (QR == 1)
            if ((dnsWire[off + 3] & 0x0F) != 3) return false;       // RCODE == NXDOMAIN
            if (IpUtil.ToUInt16Be(dnsWire, off + 4) == 0) return false; // QDCOUNT >= 1
            if (IpUtil.ToUInt16Be(dnsWire, off + 8) != 0) return false; // NSCOUNT == 0 (forged bare NXDOMAIN; real Google SOA has NSCOUNT >= 1)

            int pos = off + 12;
            int end = off + len;
            int jumps = 0;
            while (pos < end)
            {
                byte b = dnsWire[pos];
                if (b == 0) { pos++; break; }
                if ((b & 0xC0) == 0xC0)
                {
                    if (pos + 2 > end) return false;
                    pos += 2;
                    break;
                }
                if (b > 63 || pos + 1 + b > end || ++jumps > 64) return false;
                pos += 1 + b;
            }
            if (pos + 4 > end) return false;
            ushort qtype = IpUtil.ToUInt16Be(dnsWire, pos);
            return qtype == 65 || qtype == 64;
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
                if (IsVirtualInterface(addr.NetworkIfIdx) ||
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

                    // 0ms suppression of HTTPS (65) / SVCB (64) for ALL *.googlevideo.com (external + local GGC use TCP GgcPhantomRacer),
                    // target blocked domains, and when QUIC Mirage is disabled.
                    bool suppressHttpsSvcb = (qtype == 65 || qtype == 64) &&
                        (IpUtil.IsGoogleVideoHost(qhost) ||
                         IpUtil.IsTargetBlockedDomain(qhost) ||
                         (!_config.EnableQuicDesync && IpUtil.IsYoutubeMediaOrBlockedDnsSuppressHost(qhost)));
                    bool suppressEmpty =
                        suppressHttpsSvcb ||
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
                        if ((qtype == 65 || qtype == 64) && IpUtil.IsGoogleVideoHost(qhost) &&
                            Volatile.Read(ref _pendingDnsCount) < 512)
                        {
                            byte[] qCopy65 = new byte[pkt.PayloadLen];
                            Buffer.BlockCopy(buf, pkt.PayloadOffset, qCopy65, 0, pkt.PayloadLen);
                            byte[] origHdr65 = null;
                            if (pkt.IsIPv6 && len >= 40)
                            {
                                origHdr65 = new byte[40];
                                Buffer.BlockCopy(buf, 0, origHdr65, 0, 40);
                            }
                            var pKey65 = new DnsPendingKey(pkt.SrcPort, txId);
                            var pqObj65 = new PendingDnsQuery
                            {
                                IsIPv6 = pkt.IsIPv6,
                                IsTargetBlocked = true,
                                IsHttpsEmptyFallback = true,
                                QueryWire = qCopy65,
                                OrigHdr = origHdr65,
                                OrigPkt = pkt,
                                ServerIp = pkt.IPv4Dst,
                                ClientIp = pkt.IPv4Src,
                                ServerPort = pkt.DstPort,
                                ClientPort = pkt.SrcPort,
                                NetworkIfIdx = addr.NetworkIfIdx,
                                NetworkSubIfIdx = addr.NetworkSubIfIdx,
                                SentSw = Stopwatch.GetTimestamp()
                            };
                            if (_pendingDnsQueries.TryAdd(pKey65, pqObj65)) Interlocked.Increment(ref _pendingDnsCount);
                            else _pendingDnsQueries[pKey65] = pqObj65;
                        }
                        continue;
                    }

                    long nowTicks = DateTime.UtcNow.Ticks;
                    byte[] cachedWire;
                    if (_dns.TryBuildCachedReplyWire(buf, pkt.PayloadOffset, pkt.PayloadLen,
                            ip => IsBlackholedWithHealthySibling(ip, nowTicks), out cachedWire))
                    {
                        string cHost;
                        System.Net.IPAddress[] cIps;
                        bool cIsGgc;
                        bool cNeedHotSwap;
                        bool hasC = PromoteLocalGgcFromWireIfNeeded(cachedWire, 0, cachedWire.Length, out cHost, out cIps, out cIsGgc, out cNeedHotSwap);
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
                            if (pkt.IsIPv6) Interlocked.Increment(ref _nsdiRescuedV6);
                            else Interlocked.Increment(ref _nsdiRescuedV4);
                            if (hasC) RecordDnsBookkeeping(cHost, cIps, cIsGgc);
                            if (cNeedHotSwap && _running && IsValidHandle(_hGgc) && IsValidHandle(_hGgcOut))
                            {
                                byte[] replyCopy = replyPkt;
                                WinDivertAddress addrCopy = addr;
                                bool isV6Copy = pkt.IsIPv6;
                                Task.Run(() =>
                                {
                                    try { HotSwapGgcPlane(); } catch { }
                                    try
                                    {
                                        IntPtr hSend = _hDns;
                                        if (_running && IsValidHandle(hSend))
                                            InjectInbound(hSend, replyCopy, replyCopy.Length, ref addrCopy, isV6Copy);
                                    }
                                    catch { }
                                });
                            }
                            else
                            {
                                InjectInbound(h, replyPkt, replyPkt.Length, ref addr, pkt.IsIPv6);
                            }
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

                // 0ms inbound sanitizer for forged NSDI HTTPS(65)/SVCB(64) bare NXDOMAIN (NSCOUNT == 0).
                // Genuine GoogleVideo NXDOMAIN includes authoritative SOA (NSCOUNT >= 1) and passes untouched.
                if (IsForgedHttpsNxdomainForTest(buf, pkt.PayloadOffset, pkt.PayloadLen))
                {
                    byte[] emptyWire = LocalAuthDns.BuildEmptyNoErrorReplyWire(buf, pkt.PayloadOffset, pkt.PayloadLen, 60);
                    if (emptyWire != null)
                    {
                        byte[] emptyPkt = null;
                        if (pkt.IsIPv6 && len >= 40)
                        {
                            byte[] hdr40 = new byte[40];
                            Buffer.BlockCopy(buf, 0, hdr40, 0, 40);
                            emptyPkt = DesyncBuilder.BuildIpv6UdpDnsPacket(hdr40, pkt, emptyWire);
                        }
                        else if (!pkt.IsIPv6)
                        {
                            emptyPkt = DesyncBuilder.BuildIpv4UdpDnsPacket(pkt.IPv4Src, pkt.IPv4Dst, pkt.SrcPort, pkt.DstPort, emptyWire);
                        }
                        if (emptyPkt != null)
                        {
                            InjectInbound(h, emptyPkt, emptyPkt.Length, ref addr, pkt.IsIPv6);
                            if (pkt.IsIPv6) Interlocked.Increment(ref _nsdiRescuedV6);
                            else Interlocked.Increment(ref _nsdiRescuedV4);
                            continue;
                        }
                    }
                }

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

                    // Promote newly discovered local ISP GGC IPs; offload HotSwapGgcPlane + send on new GGC so DnsLoop never blocks.
                    string allHost;
                    System.Net.IPAddress[] allIps;
                    bool isGgcDns;
                    bool needHotSwap;
                    bool hasAll = PromoteLocalGgcFromWireIfNeeded(buf, pkt.PayloadOffset, pkt.PayloadLen, out allHost, out allIps, out isGgcDns, out needHotSwap);
                    if (needHotSwap && _running && IsValidHandle(_hGgc) && IsValidHandle(_hGgcOut))
                    {
                        byte[] bufCopy = new byte[len];
                        Buffer.BlockCopy(buf, 0, bufCopy, 0, len);
                        WinDivertAddress addrCopy = addr;
                        uint sendLenCopy = recvLen;
                        if (hadAns) RecordIpv4Siblings(ansIps);
                        if (hasAll) RecordDnsBookkeeping(allHost, allIps, isGgcDns);
                        Task.Run(() =>
                        {
                            try { HotSwapGgcPlane(); } catch { }
                            try
                            {
                                IntPtr hSend = _hDns;
                                if (_running && IsValidHandle(hSend))
                                    SendRaw(hSend, bufCopy, sendLenCopy, ref addrCopy);
                            }
                            catch { }
                        });
                        continue;
                    }

                    // Send clean reply to Windows immediately BEFORE bookkeeping/warm-pool hints (0ms tax on known/non-GGC hosts!).
                    SendRaw(h, buf, recvLen, ref addr);
                    if (hadAns) RecordIpv4Siblings(ansIps);
                    if (hasAll) RecordDnsBookkeeping(allHost, allIps, isGgcDns);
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

        private static string ExtractDnsQname(byte[] wire)
        {
            if (wire == null || wire.Length < 17) return "";
            if (IpUtil.ToUInt16Be(wire, 4) == 0) return "";
            int pos = 12;
            var sb = new StringBuilder(64);
            int jumps = 0;
            while (pos < wire.Length && jumps++ < 64)
            {
                byte l = wire[pos++];
                if (l == 0) break;
                if ((l & 0xC0) != 0) return "";
                if (l > 63 || pos + l > wire.Length) return "";
                if (sb.Length > 0) sb.Append('.');
                for (int i = 0; i < l; i++)
                {
                    byte c = wire[pos + i];
                    if (c >= 'A' && c <= 'Z') c = (byte)(c + 32);
                    sb.Append((char)c);
                }
                pos += l;
            }
            return sb.ToString();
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
                            string qhost = ExtractDnsQname(item.DnsWire);
                            bool nonTargetPassBack = !confirmedRealNx &&
                                                     !string.IsNullOrEmpty(qhost) &&
                                                     !IpUtil.IsTargetBlockedDomain(qhost);
                            // Pass back confirmed authoritative NXDOMAIN, any googlevideo.com NXDOMAIN,
                            // or failed rescue on a non-target domain so Chrome never hangs 20s waiting on DNS.
                            if (confirmedRealNx || LocalAuthDns.IsGoogleVideoNxdomain(item.DnsWire) || nonTargetPassBack)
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
                    string rHost = null;
                    System.Net.IPAddress[] rIps = null;
                    bool rIsGgc = false;
                    bool rHasAll = false;
                    if (!isPassBack)
                    {
                        bool rNeedHotSwap;
                        rHasAll = PromoteLocalGgcFromWireIfNeeded(wire, 0, wire.Length, out rHost, out rIps, out rIsGgc, out rNeedHotSwap);
                        if (rNeedHotSwap && _running && IsValidHandle(_hGgc) && IsValidHandle(_hGgcOut))
                            HotSwapGgcPlane();
                    }

                    uint sent;
                    if (WinDivertNative.WinDivertSend(h, pkt, (uint)pkt.Length, out sent, ref a) && !isPassBack)
                    {
                        if (item.IsIPv6) Interlocked.Increment(ref _nsdiRescuedV6);
                        else Interlocked.Increment(ref _nsdiRescuedV4);
                        if (rHasAll)
                        {
                            RecordDnsBookkeeping(rHost, rIps, rIsGgc);
                            var sibs = new List<uint>(rIps.Length);
                            for (int i = 0; i < rIps.Length; i++)
                            {
                                if (rIps[i] == null || rIps[i].AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                                byte[] ab = rIps[i].GetAddressBytes();
                                if (ab.Length != 4) continue;
                                uint ipBe = IpUtil.ToUInt32Be(ab, 0);
                                if (ipBe != 0) sibs.Add(ipBe);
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
                Volatile.Write(ref _approxUtcTicks, DateTime.UtcNow.Ticks);
                long nowSw = Stopwatch.GetTimestamp();
            foreach (var kv in _pendingFlows)
            {
                FlowTrack ft = kv.Value;
                if (ft == null || ft.VerifiedWin)
                {
                    FlowTrack pDone; _pendingFlows.TryRemove(kv.Key, out pDone);
                    continue;
                }
                if (ft.IsRacerChild && Volatile.Read(ref ft.PqReasmNeed) == 0) continue;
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
                    if (ft.VerifiedWin) continue;
                    if (Volatile.Read(ref ft.PqReasmNeed) > 0)
                    {
                        if (ElapsedMs(ft.PqReasmStartSw, nowSw) >= 35)
                            CompletePqReasmAndEmit(_hMain, ft, nowSw, isTimeoutFlush: true);
                        continue;
                    }
                    if (ft.IsRacerChild) continue;

                    // Automatic runtime SYN-blackhole detection for ANY subdomain/www.<apex> host on any ISP.
                    if (!ft.IsIPv6 && !ft.SynAckReceived && ft.ServerNextSeq == 0 && !ft.SynBlackholeChecked &&
                        ElapsedMs(ft.CreatedSw, nowSw) >= 900)
                    {
                        ft.SynBlackholeChecked = true;
                        CheckSynBlackholeCandidate(ft.DstIpV4);
                    }

                    if (ft.DesyncActive)
                    {
                        if (ft.BaseSeq != 0 && ft.ClientNextSeq != 0 && ft.PendingHelloEndSeq == 0 &&
                            SeqAfter(ft.ClientNextSeq, unchecked(ft.BaseSeq + (uint)Math.Max(Math.Max(ft.SavedChLen, ft.SavedFullChLen), 1600) + 128u)))
                        {
                            FlowTrack pEst; _pendingFlows.TryRemove(kv.Key, out pEst);
                            continue;
                        }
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
                            byte[] raceCopy = t_raceCopyBuf;
                            if (raceCopy == null || raceCopy.Length < ft.SavedChLen)
                            {
                                raceCopy = new byte[Math.Max(4096, ft.SavedChLen)];
                                t_raceCopyBuf = raceCopy;
                            }
                            Buffer.BlockCopy(ft.SavedChBuf, 0, raceCopy, 0, ft.SavedChLen);
                            raceSavedCh = raceCopy;
                            raceSavedLen = ft.SavedChLen;
                            raceSavedAddr = ft.SavedChAddr;
                            raceAttemptIdx = ft.AttemptIdx;
                            raceS24 = ft.Slash24Key();
                            raceSni = ft.Sni;
                            if (ft.SavedContSegs != null && ft.SavedContSegs.Count > 0)
                                raceContSnap = new List<FlowTrack.SavedContSeg>(ft.SavedContSegs);
                            if (ft.RaceReemits >= 2)
                            {
                                if (ft.SavedChPooled) ByteBufferPool.Return(ft.SavedChBuf);
                                ft.SavedChBuf = null;
                                ft.SavedChLen = 0;
                                ft.SavedChPooled = false;
                                byte[] pq = ft.PqReasmBuf;
            if (pq != null)
            {
                bool pooled = ft.PqReasmBufPooled;
                ft.PqReasmBuf = null;
                ft.PqReasmLen = 0;
                ft.PqReasmBufPooled = false;
                if (pooled) ByteBufferPool.Return(pq);
            }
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
                        bool emittedRace = false;
                        bool raceHasFullCh = false;
                        TcpStrategyId raceStrat = TcpStrategyId.PlainPassthrough;
                        lock (ft.Sync)
                        {
                            if (!ft.VerifiedWin)
                            {
                                raceHasFullCh = ft.SavedFullChBuf != null && ft.SavedFullChLen > 0;
                                emittedRace = EmitFreshDesync(hMainRace, raceSavedCh, raceSavedLen, savedPkt, ft, raceAttemptIdx, ref raceSavedAddr);
                                raceStrat = ft.Strat;
                            }
                        }
                        if (emittedRace)
                        {
                            if (!raceHasFullCh)
                                EmitSavedContinuationsSnapshot(hMainRace, raceContSnap, raceStrat, raceS24, raceSni);
                            Interlocked.Increment(ref _retransRotations);
                        }
                    }
                }
            }

            // Sweep silently dropped outbound DNS queries (zero inbound reply after SilentDnsTimeoutMs).
            var dq = _dnsQueue;
            if (!_pendingDnsQueries.IsEmpty)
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
                    long dropLimit = (pq.IsTargetBlocked || pq.IsHttpsEmptyFallback) ? SilentDnsTargetTimeoutMs : SilentDnsTimeoutMs;
                    if (ElapsedMs(pq.SentSw, nowSw) < dropLimit) continue;
                    PendingDnsQuery removed;
                    if (_pendingDnsQueries.TryRemove(kv.Key, out removed) && removed != null)
                    {
                        Interlocked.Decrement(ref _pendingDnsCount);
                        if (removed.IsHttpsEmptyFallback)
                        {
                            IntPtr hDnsFb = _hDns;
                            if (IsValidHandle(hDnsFb) && removed.QueryWire != null && removed.QueryWire.Length >= 17)
                            {
                                byte[] emptyWire = LocalAuthDns.BuildEmptyNoErrorReplyWire(removed.QueryWire, 0, removed.QueryWire.Length, 60);
                                if (emptyWire != null)
                                {
                                    byte[] emptyPkt = null;
                                    if (removed.IsIPv6 && removed.OrigHdr != null && removed.OrigHdr.Length >= 40)
                                        emptyPkt = DesyncBuilder.BuildIpv6UdpDnsReplyFromQuery(removed.OrigHdr, removed.OrigPkt, emptyWire);
                                    else if (!removed.IsIPv6)
                                        emptyPkt = DesyncBuilder.BuildIpv4UdpDnsPacket(removed.ServerIp, removed.ClientIp, removed.ServerPort, removed.ClientPort, emptyWire);
                                    if (emptyPkt != null)
                                    {
                                        WinDivertAddress aFb = new WinDivertAddress();
                                        aFb.Outbound = false;
                                        aFb.Impostor = true;
                                        aFb.IPv6 = removed.IsIPv6;
                                        aFb.IPChecksum = true;
                                        aFb.UDPChecksum = true;
                                        aFb.NetworkIfIdx = removed.NetworkIfIdx;
                                        aFb.NetworkSubIfIdx = removed.NetworkSubIfIdx;
                                        uint sentFb;
                                        if (WinDivertNative.WinDivertSend(hDnsFb, emptyPkt, (uint)emptyPkt.Length, out sentFb, ref aFb))
                                        {
                                            if (removed.IsIPv6) Interlocked.Increment(ref _nsdiRescuedV6);
                                            else Interlocked.Increment(ref _nsdiRescuedV4);
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        if (dq != null && !dq.IsAddingCompleted && dq.Count < 250)
                        {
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
            if (Volatile.Read(ref _synRingActive) != 0)
            {
                bool anyOccupied = false;
                for (int i = 0; i < SynRingSize; i++)
                {
                    int f = Volatile.Read(ref _synRingFlags[i]);
                    if ((f & SynFlagOccupied) == 0) continue;
                    anyOccupied = true;
                    if ((f & (SynFlagSynAck | SynFlagRacer | SynFlagDomestic)) != 0) continue;
                    long createdSw = _synRing[i].CreatedSw;
                    uint deadCand = _synRing[i].DstIp;
                    if (Volatile.Read(ref _synRingFlags[i]) != f || _synRing[i].CreatedSw != createdSw) continue;
                    if (createdSw == _synRingLastCheckedSw[i]) continue;
                    if (ElapsedMs(createdSw, nowSw) < 900) continue;
                    _synRingLastCheckedSw[i] = createdSw;
                    CheckSynBlackholeCandidate(deadCand);
                }
                if (!anyOccupied)
                    Volatile.Write(ref _synRingActive, 0);
            }
            }
            finally { Interlocked.Exchange(ref _deadlineRunning, 0); }
        }

        private void CheckSynBlackholeCandidate(uint deadCand)
        {
            if (deadCand == 0 || IpUtil.IsPrivateOrLoopback(deadCand) ||
                IpUtil.IsGoogleVideoIp(deadCand) || IpUtil.IsGoogleFrontendIp(deadCand) ||
                IpUtil.IsTelegramDcIpv4(deadCand) || _synBlackholeEdgeMap.ContainsKey(deadCand))
                return;

            long synNowTicks = DateTime.UtcNow.Ticks;
            WinCacheEntry synEntry = _synNoAckCount.AddOrUpdate(deadCand,
                _ => new WinCacheEntry { Count = 1, LastTicks = synNowTicks },
                (_, prev) => new WinCacheEntry
                {
                    Count = (prev != null && (synNowTicks - prev.LastTicks) < TimeSpan.FromMinutes(10).Ticks && prev.Count < 1000) ? prev.Count + 1 : 1,
                    LastTicks = synNowTicks
                });
            int noAcks = synEntry.Count;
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
            RunReaperInternal(false);
        }

        private void RunReaperInternal(bool force)
        {
            if (!force && !_running) return;
            if (Interlocked.CompareExchange(ref _reaperRunning, 1, 0) != 0) return;
            try
            {
            long nowSw = Stopwatch.GetTimestamp();
            long nowTicks = DateTime.UtcNow.Ticks;
            Volatile.Write(ref _approxUtcTicks, nowTicks);
            long armBefore = Volatile.Read(ref _pqArmSeq);
            int livePq = 0;

            foreach (var kv in _flows)
            {
                FlowTrack ft = kv.Value;
                if (ft == null) continue;
                long idleMs;
                bool hasPq;
                lock (ft.Sync)
                {
                    idleMs = ElapsedMs(ft.LastSeenSw, nowSw);
                    long chRef = ft.ChStartedSw != 0 ? ft.ChStartedSw : ft.CreatedSw;
                    if ((ft.SavedChBuf != null || ft.SavedFullChBuf != null) && ElapsedMs(chRef, nowSw) > 5000)
                    {
                        ReleaseSavedBuffers(ft);
                    }
                    hasPq = ft.PendingHelloEndSeq != 0;
                }
                if (idleMs > 60000 || (ft.VerifiedWin && idleMs > 2000) || (ft.IsRacerChild && idleMs > 25000))
                {
                    FlowTrack rem;
                    if (_flows.TryRemove(kv.Key, out rem) && rem != null)
                    {
                        Interlocked.Decrement(ref _flowsCount);
                        FlowTrack pIg; _pendingFlows.TryRemove(kv.Key, out pIg);
                        lock (rem.Sync)
                        {
                            SetPendingHelloEndSeq(rem, 0);
                            ReleaseSavedBuffers(rem);
                        }
                        if (idleMs > 2000)
                            ReturnFlowTrack(rem);
                    }
                }
                else if (hasPq)
                {
                    livePq++;
                }
            }
            if (livePq == 0 && Volatile.Read(ref _pqArmSeq) == armBefore)
                Interlocked.Exchange(ref _activePqPending, 0);
            else if (Volatile.Read(ref _activePqPending) < 0)
                Interlocked.Exchange(ref _activePqPending, livePq);

            if (Volatile.Read(ref _flowsCount) > MaxTrackedFlows)
            {
                int fc = _flows.Count;
                foreach (var kv in _flows)
                {
                    FlowTrack rem;
                    if (_flows.TryRemove(kv.Key, out rem) && rem != null)
                    {
                        fc--;
                        Interlocked.Decrement(ref _flowsCount);
                        FlowTrack pIg; _pendingFlows.TryRemove(kv.Key, out pIg);
                        lock (rem.Sync) SetPendingHelloEndSeq(rem, 0);
                    }
                    if (fc <= MaxTrackedFlows / 2) break;
                }
            }

            _bandit.PruneStaleEntries();
            if (!force && Volatile.Read(ref _deferredGgcHotSwap) != 0 &&
                string.IsNullOrEmpty(WinDivertNative.DetectBlockingAntiCheats()))
            {
                if (Interlocked.Exchange(ref _deferredGgcHotSwap, 0) != 0)
                    ScheduleGgcHotSwap();
            }
            if (_lastBanditSaveSw == 0 || ElapsedMs(_lastBanditSaveSw, nowSw) >= 1800000L)
            {
                _lastBanditSaveSw = nowSw;
                if (!force) Task.Run(() => { try { _bandit.Save(); } catch { } });
            }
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
                    long ig; if (_localGgcIps.TryRemove(kv.Key, out ig)) { Interlocked.Decrement(ref _localGgcCount); accelExpired = true; }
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
            if (accelExpired && _running && IsValidHandle(_hGgc) && IsValidHandle(_hGgcOut))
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
                    WinCacheEntry igF;
                    _ipSilentFails.TryRemove(kv.Key, out igF);
                }
            }
            foreach (var kv in _ipv4Siblings)
            {
                if (kv.Value == null || kv.Value.ExpiresTicks < nowTicks)
                { SiblingsCacheEntry ig; _ipv4Siblings.TryRemove(kv.Key, out ig); }
            }
            int sibCount = _ipv4Siblings.Count;
            if (sibCount > 2048)
            {
                foreach (var kv in _ipv4Siblings)
                {
                    SiblingsCacheEntry ig;
                    if (_ipv4Siblings.TryRemove(kv.Key, out ig)) sibCount--;
                    if (sibCount < 1536) break;
                }
            }
            long winCutoff = nowTicks - TimeSpan.FromMinutes(60).Ticks;
            foreach (var kv in _ipVerifiedWins)
            {
                if (kv.Value == null || kv.Value.LastTicks < winCutoff)
                { WinCacheEntry ig; _ipVerifiedWins.TryRemove(kv.Key, out ig); }
            }
            int winCount = _ipVerifiedWins.Count;
            if (winCount > 2048)
            {
                foreach (var kv in _ipVerifiedWins)
                {
                    WinCacheEntry ig;
                    if (_ipVerifiedWins.TryRemove(kv.Key, out ig)) winCount--;
                    if (winCount < 1536) break;
                }
            }
            long failCutoff = nowTicks - TimeSpan.FromMinutes(10).Ticks;
            foreach (var kv in _ipSilentFails)
            {
                if (kv.Value == null || kv.Value.LastTicks < failCutoff)
                { WinCacheEntry ig; _ipSilentFails.TryRemove(kv.Key, out ig); }
            }
            int sfCount = _ipSilentFails.Count;
            if (sfCount > 2048)
            {
                foreach (var kv in _ipSilentFails)
                {
                    WinCacheEntry ig;
                    if (_ipSilentFails.TryRemove(kv.Key, out ig)) sfCount--;
                    if (sfCount < 1536) break;
                }
            }
            foreach (var kv in _hostByIpv4)
            {
                if (kv.Value == null || kv.Value.ExpiresTicks < nowTicks)
                { HostCacheEntry ig; _hostByIpv4.TryRemove(kv.Key, out ig); }
            }
            int hCount = _hostByIpv4.Count;
            if (hCount >= 7200)
            {
                var hList = new List<KeyValuePair<uint, long>>(hCount);
                foreach (var kv in _hostByIpv4)
                    hList.Add(new KeyValuePair<uint, long>(kv.Key, kv.Value != null ? kv.Value.ExpiresTicks : 0L));
                hList.Sort((a, b) => a.Value.CompareTo(b.Value));
                int drop = Math.Max(1, hList.Count - 5600);
                for (int i = 0; i < drop && i < hList.Count; i++)
                { HostCacheEntry ig; _hostByIpv4.TryRemove(hList[i].Key, out ig); }
            }
            foreach (var kv in _synNoAckCount)
            {
                if (kv.Value == null || kv.Value.LastTicks < failCutoff)
                { WinCacheEntry ig; _synNoAckCount.TryRemove(kv.Key, out ig); }
            }
            int snCount = _synNoAckCount.Count;
            if (snCount > 1024)
            {
                foreach (var kv in _synNoAckCount)
                {
                    WinCacheEntry ig;
                    if (_synNoAckCount.TryRemove(kv.Key, out ig)) snCount--;
                    if (snCount < 512) break;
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
            int ttlCount = _synAckTtlByIp.Count;
            if (ttlCount > 2048)
            {
                foreach (var kv in _synAckTtlByIp)
                {
                    TtlCacheEntry ig;
                    if (_synAckTtlByIp.TryRemove(kv.Key, out ig)) ttlCount--;
                    if (ttlCount < 1500) break;
                }
            }
            if (!force && _dns != null)
            {
                try { _dns.RefreshTldsIfStaleAsync(); } catch { }
            }
            int ecCount = _ecmpRateByIp.Count;
            if (ecCount > 1024)
            {
                foreach (var kv in _ecmpRateByIp)
                {
                    EcmpRateBucket ig;
                    if (_ecmpRateByIp.TryRemove(kv.Key, out ig)) ecCount--;
                    if (ecCount < 512) break;
                }
            }

            foreach (var kv in _quicFlows)
            {
                QuicFlowTrack qf = kv.Value;
                long qfIdleLimit = (qf != null && Volatile.Read(ref qf.InboundOkSw) != 0) ? 600000 : 60000;
                if (qf == null || ElapsedMs(Volatile.Read(ref qf.LastSeenSw), nowSw) > qfIdleLimit)
                { QuicFlowTrack ig; _quicFlows.TryRemove(kv.Key, out ig); }
            }
            int qfCount = _quicFlows.Count;
            if (qfCount > 4096)
            {
                foreach (var kv in _quicFlows)
                {
                    QuicFlowTrack ig;
                    if (_quicFlows.TryRemove(kv.Key, out ig)) qfCount--;
                    if (qfCount <= 2048) break;
                }
            }

            foreach (var kv in _quicWatchByIp)
            {
                QuicIpWatch qw = kv.Value;
                if (qw == null) { QuicIpWatch ig; _quicWatchByIp.TryRemove(kv.Key, out ig); continue; }
                bool stale;
                lock (qw)
                {
                    long lastAct = qw.LastInitialSw > qw.LastInboundOkSw ? qw.LastInitialSw : qw.LastInboundOkSw;
                    stale = ElapsedMs(lastAct, nowSw) > 600000 && Volatile.Read(ref qw.BlockedUntilSw) < nowSw;
                }
                if (stale) { QuicIpWatch ig; _quicWatchByIp.TryRemove(kv.Key, out ig); }
            }
            int qwCount = _quicWatchByIp.Count;
            if (qwCount > 4096)
            {
                foreach (var kv in _quicWatchByIp)
                {
                    QuicIpWatch ig;
                    if (_quicWatchByIp.TryRemove(kv.Key, out ig)) qwCount--;
                    if (qwCount <= 2048) break;
                }
            }

            Interlocked.Exchange(ref _flowsCount, _flows.Count);
            Interlocked.Exchange(ref _tgNatCount, _tgNatTable.Count);
            Interlocked.Exchange(ref _ggcNatCount, _ggcNatTable.Count);
            Interlocked.Exchange(ref _pendingDnsCount, _pendingDnsQueries.Count);
            Interlocked.Exchange(ref _dnsGgcCount, _dnsGgcIps.Count);
            Interlocked.Exchange(ref _localGgcCount, _localGgcIps.Count);
            Interlocked.Exchange(ref _hostByIpv4Count, _hostByIpv4.Count);
            var natCountsReconcile = new Dictionary<uint, int>();
            foreach (var kv in _ggcNatTable)
            {
                int prevC;
                natCountsReconcile.TryGetValue(kv.Key.OrigDstIp, out prevC);
                natCountsReconcile[kv.Key.OrigDstIp] = prevC + 1;
            }
            foreach (var kv in natCountsReconcile)
            {
                int curC;
                if (!_ggcNatCountByIp.TryGetValue(kv.Key, out curC) || curC < kv.Value)
                    _ggcNatCountByIp[kv.Key] = kv.Value;
            }
            foreach (var kv in _ggcNatCountByIp)
            {
                if (kv.Value <= 0)
                    ((ICollection<KeyValuePair<uint, int>>)_ggcNatCountByIp).Remove(kv);
            }

            if (!force && (_netDirty || _lastNetRefreshSw == 0 || ElapsedMs(_lastNetRefreshSw, nowSw) >= 120000))
            {
                bool needFull = _netDirty || _lastFullNetScanSw == 0 || ElapsedMs(_lastFullNetScanSw, nowSw) >= 600000;
                if (!needFull)
                {
                    uint curBestIf;
                    if (!NetTuner.TryGetBestInterfaceIndexFast(out curBestIf) || curBestIf != _lastBestIfIdx)
                        needFull = true;
                }
                _netDirty = false;
                if (needFull)
                    RefreshNetworkState(logTransition: true);
                else
                    _lastNetRefreshSw = nowSw;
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
            long nextVirtMask = 0;
            foreach (uint vIdx in nextVirt.Keys)
            {
                if (vIdx < 64) nextVirtMask |= (1L << (int)vIdx);
            }
            Volatile.Write(ref _virtualIfMask, nextVirtMask);
            _virtualIfIndices = nextVirt;
            _hasGlobalIpv6 = hasGlobalV6;

            string vpnName = "";
            bool fullVpn = false;
            int defIfIdx = 0;
            string defIfName = "";
            try { defIfName = NetTuner.GetActiveDefaultInterfaceName(out defIfIdx, out fullVpn); if (fullVpn) vpnName = defIfName; } catch { }
            _lastFullNetScanSw = _lastNetRefreshSw;
            _lastBestIfIdx = defIfIdx > 0 ? (uint)defIfIdx : 0u;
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
                if (adapterChanged && prev == fullVpn)
                {
                    if (_ggcRacer != null) _ggcRacer.DrainWarmPool();
                    foreach (var kv in _synBlackholeExpires)
                    {
                        if (kv.Value == long.MaxValue) continue;
                        if (HasActiveGgcNatForIp(kv.Key)) continue;
                        long igE; _synBlackholeExpires.TryRemove(kv.Key, out igE);
                        uint igM; _synBlackholeEdgeMap.TryRemove(kv.Key, out igM);
                        string igL; _synBlackholeLabels.TryRemove(kv.Key, out igL);
                    }
                    if (_running && IsValidHandle(_hGgc) && IsValidHandle(_hGgcOut)) ScheduleGgcHotSwap();
                    Task.Run(() => { try { _bandit.DetectTopology(true); } catch { } });
                    if (_dns != null) { try { _dns.DetectPublicIspPrefixAsync(); } catch { } }
                }
                if (prev != fullVpn)
                {
                    if (fullVpn)
                    {
                        _flows.Clear();
                        _pendingFlows.Clear();
                        Interlocked.Exchange(ref _flowsCount, 0);
                        Interlocked.Exchange(ref _activePqPending, 0);
                        _quicFlows.Clear();
                        _quicWatchByIp.Clear();
                        RingLog.Info("VPN Symbiosis: активен full-tunnel VPN (" + _vpnSymbiosisName + ") — ядро Colexit/NAT/DNS временно на паузе");
                    }
                    else
                    {
                        if (_ggcRacer != null) _ggcRacer.DrainWarmPool();
                        Task.Run(() => { try { _bandit.DetectTopology(true); } catch { } });
                        if (_dns != null) { try { _dns.DetectPublicIspPrefixAsync(); } catch { } }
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

        private static void SendSingleEmission(IntPtr h, PacketEmission e, ref WinDivertAddress baseAddr)
        {
            if (e == null || e.Data == null || e.Length <= 0) return;
            WinDivertAddress a = baseAddr;
            a.Impostor = true;
            // WinDivert 2.2: 1 = checksum bytes already finalized (never recalculate or fix deliberate bad checksums).
            a.IPChecksum = true;
            a.TCPChecksum = true;
            a.UDPChecksum = true;
            uint sent;
            long ti1 = Stopwatch.GetTimestamp();
            WinDivertNative.WinDivertSend(h, e.Data, (uint)e.Length, out sent, ref a);
            t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti1;
        }

        private static void SendEmissions(IntPtr h, List<PacketEmission> emissions, ref WinDivertAddress baseAddr)
        {
            if (emissions == null || emissions.Count == 0 || !IsValidHandle(h)) return;
            if (emissions.Count >= 2)
            {
                byte[] batchBuf = t_emitBatchBuf;
                if (batchBuf == null || batchBuf.Length < EmitBatchBufSize) { batchBuf = new byte[EmitBatchBufSize]; t_emitBatchBuf = batchBuf; }
                WinDivertAddress[] batchAddrs = t_emitBatchAddrs;
                if (batchAddrs == null || batchAddrs.Length < EmitBatchMaxPackets) { batchAddrs = new WinDivertAddress[EmitBatchMaxPackets]; t_emitBatchAddrs = batchAddrs; }

                int i = 0;
                int total = emissions.Count;
                while (i < total)
                {
                    int packed = 0;
                    int off = 0;
                    int chunkStart = i;
                    while (i < total)
                    {
                        PacketEmission e = emissions[i];
                        if (e == null || e.Data == null || e.Length <= 0)
                        {
                            i++;
                            continue;
                        }
                        if (packed >= EmitBatchMaxPackets || off + e.Length > batchBuf.Length)
                        {
                            if (packed == 0)
                            {
                                SendSingleEmission(h, e, ref baseAddr);
                                i++;
                            }
                            break;
                        }
                        Buffer.BlockCopy(e.Data, 0, batchBuf, off, e.Length);
                        off += e.Length;
                        WinDivertAddress a = baseAddr;
                        a.Impostor = true;
                        // WinDivert 2.2: 1 = checksum bytes already finalized (never recalculate or fix deliberate bad checksums).
                        a.IPChecksum = true;
                        a.TCPChecksum = true;
                        a.UDPChecksum = true;
                        batchAddrs[packed++] = a;
                        i++;
                    }
                    if (packed == 0) continue;
                    if (packed == 1)
                    {
                        for (int k = chunkStart; k < i; k++)
                        {
                            PacketEmission e1 = emissions[k];
                            if (e1 != null && e1.Data != null && e1.Length > 0)
                            {
                                SendSingleEmission(h, e1, ref baseAddr);
                                break;
                            }
                        }
                        continue;
                    }
                    uint sentBatch;
                    long ti0 = Stopwatch.GetTimestamp();
                    bool okBatch = WinDivertNative.WinDivertSendEx(
                            h, batchBuf, (uint)off, out sentBatch, 0,
                            batchAddrs, (uint)(packed * WinDivertNative.AddressSizeBytes), IntPtr.Zero);
                    t_mainIoctlTicks += Stopwatch.GetTimestamp() - ti0;
                    if (okBatch)
                    {
                        Interlocked.Increment(ref _emitBatchSent);
                    }
                    else
                    {
                        Interlocked.Increment(ref _emitBatchFallback);
                        for (int k = chunkStart; k < i; k++)
                        {
                            PacketEmission ef = emissions[k];
                            if (ef != null && ef.Data != null && ef.Length > 0)
                                SendSingleEmission(h, ef, ref baseAddr);
                        }
                    }
                }
                return;
            }
            SendSingleEmission(h, emissions[0], ref baseAddr);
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

        private static bool ShutdownHandle(ref IntPtr hField, ref Thread tField)
        {
            IntPtr h = Interlocked.Exchange(ref hField, IntPtr.Zero);
            Thread t = Interlocked.Exchange(ref tField, null);
            bool exited = true;
            if (IsValidHandle(h))
            {
                // Drain queued packets cleanly with Recv shutdown first so WinDivertSend keeps working during drain.
                try { WinDivertNative.WinDivertShutdown(h, (int)WinDivertShutdownHow.Recv); } catch { }
                if (t != null)
                {
                    try { if (!t.Join(2000)) exited = false; } catch { exited = false; }
                    if (!exited)
                    {
                        try { WinDivertNative.WinDivertShutdown(h, (int)WinDivertShutdownHow.Both); } catch { }
                        try { exited = t.Join(500); } catch { exited = false; }
                        if (!exited)
                        {
                            try { exited = t.Join(250); } catch { exited = false; }
                        }
                    }
                }
                try { WinDivertNative.WinDivertClose(h); } catch { }
                if (!exited) RingLog.Info("ShutdownHandle: reader thread join timed out; handle closed after Shutdown(Both)");
            }
            return exited;
        }

        private static bool IsValidHandle(IntPtr h)
        {
            return h != IntPtr.Zero && h != WinDivertNative.InvalidHandleValue;
        }
    }
}
