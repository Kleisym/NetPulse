using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Reflection;
using System.Text;
using System.Threading;

[assembly: AssemblyTitle("NetPulse v19.4.4 — Colexit HyperGate")]
[assembly: AssemblyDescription("Proprietary Colexit v19.4 HyperGate: Split-Plane GGC HTTP/3 MirageWave + TCP 950ms failover, zero-alloc direct-to-batch kernel, sub-microsecond fast-path")]
[assembly: AssemblyProduct("NetPulse Colexit")]
[assembly: AssemblyVersion("19.4.4.0")]
[assembly: AssemblyFileVersion("19.4.4.0")]

namespace NetPulse.V6
{
    public enum BypassMode
    {
        Auto = 0,
        WhitelistSni = 1,
        Gaming = 2,
        Relay = 3
    }

    public enum TcpStrategyId
    {
        PlainPassthrough = 0,
        SeqOvlMicroDisorder = 1,
        SeqOvlSplit = 2,
        BadAckMicroDisorder = 3,
        MultiDisorder6 = 4,
        FakeAutoTtlDisorder = 5,
        FakeBadTsDisorder = 6,
        WhitelistSniPhantom = 7,
        HostFakeSplitBadAck = 8,
        ColexitBadSumDisorder = 9,
        ColexitCleanDisorder = 10,
        ColexitFakeBadSeqDisorder = 11,
        ColexitChronoWave = 12,
        ColexitDualWave = 13,
        ColexitNullGate = 14,
        ColexitNullGateInOrder = 15,
        ColexitNullGateBadAck = 16
    }

    public enum QuicStrategyId
    {
        PlainPassthrough = 0,
        MatchingDcidDecoy = 1,
        MatchingDcidCutoff = 2
    }

    public enum FlowProtocol
    {
        TcpTls = 0,
        TcpHttp = 1,
        UdpQuic = 2,
        UdpVoice = 3,
        TcpMtProto = 4
    }

    public sealed class NetPulseConfig
    {
        public BypassMode Mode = BypassMode.Auto;
        public int SocksPort = 10808;
        public int HttpPort = 10809;
        public int TgWssPort = 10810;
        public int GgcRacePort = 10811;
        public bool EnableGameAccel = true;
        public bool EnableNetBoost = true;
        public bool EnableGgcPhantomRace = true;
        public bool StartMinimized = false;
        public bool MinimizeToTray = false;
        public bool AutoStart = false;
        public string RelayUri = "";
        public bool EnableNsdiGuard = true;
        public bool EnableLocalDnsRescue
        {
            get { return EnableNsdiGuard; }
            set { EnableNsdiGuard = value; }
        }
        public bool EnableRstShield = true;
        public bool EnableEcmpRehash = true;
        public bool EnableQuicDesync = true;
        public bool EnableTelegramAutoNat = true;
        public List<string> CustomBypassDomains = new List<string>();
        public List<string> CustomExcludeDomains = new List<string>();
    }

    public sealed class IspTopology
    {
        public string NetworkKey = "default";
        public string AdapterId = "";
        public string AdapterName = "";
        public string LocalIp = "";
        public string GatewayIp = "";
        public string SplitVpnName = "";
        public int CoreMaxHop = 9;
        public int EstimatedTspuHop = 11;
        public int ActiveMtu = 1500;
        public List<string> LocalGgcIps = new List<string>();
        public List<string> CleanGgcPorts = new List<string>();
        public bool DirectQuicBlocked = true;
        public bool HasDnsPoisoning = false;
        public bool Has16KbThrottle = false;
        public int ScanLatencyMs = 0;
        public bool FromCache = false;
        public DateTime UpdatedUtc = DateTime.UtcNow;

        public int SafeAutoTtl(int offset = -2)
        {
            int t = EstimatedTspuHop + offset;
            if (t < 4) return 4;
            if (t > 20) return 20;
            return t;
        }
    }

    public sealed class ProbeResult
    {
        public string Name = "";
        public string Category = "";
        public bool Ok;
        public int LatencyMs;
        public int ColdTotalMs;
        public int TcpRttMs;
        public string Detail = "";
        public DateTime CheckedUtc = DateTime.UtcNow;
    }

    public sealed class CoexistenceReport
    {
        public string SplitVpn = "";
        public List<string> ActiveHints = new List<string>();
        public List<string> InstalledInactive = new List<string>();
        public List<string> BrowserVpnExtensions = new List<string>();
        public List<string> OtherNetPulseApps = new List<string>();
        public bool FullTunnelVpnActive;
        public string FullTunnelVpnName = "";
        public bool KernelAntiCheatActive;
        public string ActiveAntiCheatName = "";
    }

    public sealed class EngineSnapshot
    {
        public bool Running;
        public bool L4SuspendedByConflict;
        public bool VpnSymbiosisActive;
        public string VpnSymbiosisName = "";
        public string ActiveDefaultInterface = "";
        public string Version = "19.4.4.0";
        public string EngineModeTag = "Colexit v19.4 · HyperGate";
        public bool NetBoostActive;
        public bool BrowserGuardActive;
        public bool BrowserRestartHint;
        public List<string> EdgeRedirects = new List<string>();
        public BypassMode Mode = BypassMode.Auto;
        public int SocksPort = 10808;
        public int HttpPort = 10809;
        public int TgWssPort = 10810;
        public IspTopology Topology = new IspTopology();
        public long TotalWins;
        public long VerifiedBidirectionalWins;
        public long ServerHellosSeen;
        public long Rotations;
        public long QuicDecoysSent;
        public long QuicInboundOk;
        public int QuicAliveCount;
        public int ActiveQuicCutoffTtl;
        public long QuicTcpFallbacks;
        public long DnsRescued;
        public long NsdiRescuedV4;
        public long NsdiRescuedV6;
        public int DnsCacheCount;
        public int TgPoolReady;
        public long TgFailovers;
        public long TgNatFlows;
        public long GgcRaceFlows;
        public long GgcRaceWins;
        public long StalledGgcResets;
        public long ActivePipes;
        public long SelfHeals;
        public int WorkingSetMb;
        public int PrivateMb;
        public long UptimeSeconds;
        public string GameName = "";
        public string GameServerIp = "";
        public int GamePingMs;
        public int GameJitterMs;
        public string StealthStats = "";
        public long RstShielded;
        public long RetransRotations;
        public long EcmpRehashes;
        public long PqSeg2Desyncs;
        public long EscalatedDomains;
        public int TrackedFlows;
        public double AvgKernelProcessUs;
        public bool ProbesInFlight;
        public string StrategySummary = "";
        public List<string> LearnedBlockedDomains = new List<string>();
        public CoexistenceReport Coexistence = new CoexistenceReport();
        public Dictionary<string, ProbeResult> ServiceProbes = new Dictionary<string, ProbeResult>(StringComparer.OrdinalIgnoreCase);
        public List<string> RecentLogs = new List<string>();
    }

    public struct FlowKey4 : IEquatable<FlowKey4>
    {
        public readonly uint SrcIp;
        public readonly uint DstIp;
        public readonly ushort SrcPort;
        public readonly ushort DstPort;
        public readonly byte Proto;

        public FlowKey4(uint srcIp, uint dstIp, ushort srcPort, ushort dstPort, byte proto)
        {
            SrcIp = srcIp;
            DstIp = dstIp;
            SrcPort = srcPort;
            DstPort = dstPort;
            Proto = proto;
        }

        public FlowKey4 Reverse()
        {
            return new FlowKey4(DstIp, SrcIp, DstPort, SrcPort, Proto);
        }

        public bool Equals(FlowKey4 other)
        {
            return SrcIp == other.SrcIp && DstIp == other.DstIp &&
                   SrcPort == other.SrcPort && DstPort == other.DstPort &&
                   Proto == other.Proto;
        }

        public override bool Equals(object obj)
        {
            return obj is FlowKey4 && Equals((FlowKey4)obj);
        }

        public override int GetHashCode()
        {
            unchecked
            {
                int h = (int)SrcIp;
                h = (h * 397) ^ (int)DstIp;
                h = (h * 397) ^ ((SrcPort << 16) | DstPort);
                h = (h * 397) ^ Proto;
                return h;
            }
        }
    }

    public struct FlowKeyUnified : IEquatable<FlowKeyUnified>
    {
        public readonly bool IsIPv6;
        public readonly ulong SrcHi;
        public readonly ulong SrcLo;
        public readonly ulong DstHi;
        public readonly ulong DstLo;
        public readonly ushort SrcPort;
        public readonly ushort DstPort;
        public readonly byte Proto;

        public FlowKeyUnified(uint srcIp, uint dstIp, ushort srcPort, ushort dstPort, byte proto)
        {
            IsIPv6 = false;
            SrcHi = 0; SrcLo = srcIp;
            DstHi = 0; DstLo = dstIp;
            SrcPort = srcPort;
            DstPort = dstPort;
            Proto = proto;
        }

        public FlowKeyUnified(ulong srcHi, ulong srcLo, ulong dstHi, ulong dstLo, ushort srcPort, ushort dstPort, byte proto)
        {
            IsIPv6 = true;
            SrcHi = srcHi; SrcLo = srcLo;
            DstHi = dstHi; DstLo = dstLo;
            SrcPort = srcPort;
            DstPort = dstPort;
            Proto = proto;
        }

        public FlowKeyUnified Reverse()
        {
            return IsIPv6
                ? new FlowKeyUnified(DstHi, DstLo, SrcHi, SrcLo, DstPort, SrcPort, Proto)
                : new FlowKeyUnified((uint)DstLo, (uint)SrcLo, DstPort, SrcPort, Proto);
        }

        public bool Equals(FlowKeyUnified other)
        {
            return IsIPv6 == other.IsIPv6 &&
                   SrcHi == other.SrcHi && SrcLo == other.SrcLo &&
                   DstHi == other.DstHi && DstLo == other.DstLo &&
                   SrcPort == other.SrcPort && DstPort == other.DstPort &&
                   Proto == other.Proto;
        }

        public override bool Equals(object obj)
        {
            return obj is FlowKeyUnified && Equals((FlowKeyUnified)obj);
        }

        public override int GetHashCode()
        {
            unchecked
            {
                ulong h = SrcLo ^ (DstLo * 0x9E3779B97F4A7C15UL) ^ (SrcHi * 0xBF58476D1CE4E5B9UL) ^ (DstHi * 0x94D049BB133111EBUL);
                h ^= ((ulong)SrcPort << 16) | DstPort;
                h ^= ((ulong)Proto << 40) | (IsIPv6 ? 0x1000000000000UL : 0UL);
                return (int)(h ^ (h >> 32));
            }
        }
    }

    public static class IpUtil
    {
        public const string TelegramWssEdgeIpStr = "149.154.167.220";
        public static readonly uint TelegramWssEdgeIpBe = ParseIpv4Be(TelegramWssEdgeIpStr);

        private static volatile string[] _customBypass = new string[0];
        private static volatile string[] _customExclude = new string[0];
        private static int _customRulesGen;

        public static int CustomRulesGeneration => Volatile.Read(ref _customRulesGen);

        public static void SetCustomDomainRules(IEnumerable<string> bypassDomains, IEnumerable<string> excludeDomains)
        {
            _customBypass = NormalizeDomainList(bypassDomains);
            _customExclude = NormalizeDomainList(excludeDomains);
            Interlocked.Increment(ref _customRulesGen);
        }

        private static string[] NormalizeDomainList(IEnumerable<string> src)
        {
            if (src == null) return new string[0];
            var list = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string raw in src)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                string d = raw.Trim().TrimStart('*').TrimStart('.').TrimEnd('.').ToLowerInvariant();
                if (d.StartsWith("http://", StringComparison.Ordinal)) d = d.Substring(7);
                if (d.StartsWith("https://", StringComparison.Ordinal)) d = d.Substring(8);
                int slash = d.IndexOf('/');
                if (slash >= 0) d = d.Substring(0, slash);
                if (d.Length >= 3 && d.Contains(".") && seen.Add(d))
                    list.Add(d);
            }
            return list.ToArray();
        }

        public static uint ToUInt32Be(byte[] buf, int offset)
        {
            return ((uint)buf[offset] << 24) | ((uint)buf[offset + 1] << 16) |
                   ((uint)buf[offset + 2] << 8) | buf[offset + 3];
        }

        public static ulong ToUInt64Be(byte[] buf, int offset)
        {
            return ((ulong)ToUInt32Be(buf, offset) << 32) | ToUInt32Be(buf, offset + 4);
        }

        public static void WriteUInt32Be(byte[] buf, int offset, uint val)
        {
            buf[offset] = (byte)(val >> 24);
            buf[offset + 1] = (byte)(val >> 16);
            buf[offset + 2] = (byte)(val >> 8);
            buf[offset + 3] = (byte)val;
        }

        public static void WriteUInt64Be(byte[] buf, int offset, ulong val)
        {
            WriteUInt32Be(buf, offset, (uint)(val >> 32));
            WriteUInt32Be(buf, offset + 4, (uint)(val & 0xFFFFFFFFu));
        }

        public static ushort ToUInt16Be(byte[] buf, int offset)
        {
            return (ushort)((buf[offset] << 8) | buf[offset + 1]);
        }

        public static void WriteUInt16Be(byte[] buf, int offset, ushort val)
        {
            buf[offset] = (byte)(val >> 8);
            buf[offset + 1] = (byte)val;
        }

        public static uint Slash24(uint ipBe)
        {
            return ipBe & 0xFFFFFF00u;
        }

        public static uint Slash24FromIPv6(ulong dstHi, ulong dstLo)
        {
            unchecked
            {
                ulong h = dstHi ^ (dstLo >> 16);
                uint fold = (uint)(h ^ (h >> 32));
                // Keep non-zero and outside private/loopback buckets so StrategyBandit treats it as a valid key
                fold |= 0x80000000u;
                return fold & 0xFFFFFF00u;
            }
        }

        public static uint ParseIpv4Be(string ip)
        {
            IPAddress addr;
            if (!IPAddress.TryParse(ip, out addr)) return 0;
            byte[] b = addr.GetAddressBytes();
            if (b.Length != 4) return 0;
            return ToUInt32Be(b, 0);
        }

        public static string FormatIpv4Be(uint ipBe)
        {
            return string.Format("{0}.{1}.{2}.{3}",
                (ipBe >> 24) & 0xFF, (ipBe >> 16) & 0xFF, (ipBe >> 8) & 0xFF, ipBe & 0xFF);
        }

        public static bool IsPrivateOrLoopback(uint ipBe)
        {
            uint a = ipBe >> 24;
            uint b = (ipBe >> 16) & 0xFF;
            if (a == 0 || a == 10 || a == 127) return true;
            if (a == 25 || a == 26) return true; // Hamachi / Radmin VPN
            if (a == 100 && b >= 64 && b <= 127) return true;
            if (a == 169 && b == 254) return true;
            if (a == 172 && b >= 16 && b <= 31) return true;
            if (a == 192 && b == 168) return true;
            if (a >= 224) return true;
            return false;
        }

        public static bool IsInPrefix(uint ipBe, uint netBe, int prefixLen)
        {
            if (prefixLen <= 0) return true;
            if (prefixLen >= 32) return ipBe == netBe;
            uint mask = 0xFFFFFFFFu << (32 - prefixLen);
            return (ipBe & mask) == (netBe & mask);
        }

        /// <summary>
        /// Matches ALL Telegram DC IPv4 CIDRs (DC1..DC5) while explicitly excluding the WSS edge 149.154.167.220
        /// so Plane 2 Auto-WSS NAT never loops its own outbound WSS connection back into itself.
        /// </summary>
        public static bool IsTelegramDcIpv4(uint ipBe)
        {
            if (ipBe == 0 || ipBe == TelegramWssEdgeIpBe) return false;
            return IsInPrefix(ipBe, 0x959AA000u, 20) || // 149.154.160.0/20
                   IsInPrefix(ipBe, 0x5B6C0400u, 22) || // 91.108.4.0/22
                   IsInPrefix(ipBe, 0x5B6C0800u, 22) || // 91.108.8.0/22
                   IsInPrefix(ipBe, 0x5B6C0C00u, 22) || // 91.108.12.0/22
                   IsInPrefix(ipBe, 0x5B6C1000u, 22) || // 91.108.16.0/22
                   IsInPrefix(ipBe, 0x5B6C1400u, 22) || // 91.108.20.0/22
                   IsInPrefix(ipBe, 0x5B6C3800u, 22) || // 91.108.56.0/22
                   IsInPrefix(ipBe, 0x5B69C000u, 23) || // 91.105.192.0/23
                   IsInPrefix(ipBe, 0xB94C9700u, 24) || // 185.76.151.0/24
                   IsInPrefix(ipBe, 0x5FA14000u, 20) || // 95.161.64.0/20
                   IsInPrefix(ipBe, 0xC2DDFA00u, 24);   // 194.221.250.0/24
        }

        public static int DetectTelegramDcFromIpv4(uint ipBe)
        {
            uint a = (ipBe >> 24) & 0xFF;
            uint b = (ipBe >> 16) & 0xFF;
            uint c = (ipBe >> 8) & 0xFF;
            uint d = ipBe & 0xFF;

            if (a == 149 && b == 154)
            {
                if (c == 175) return (d >= 100 && d <= 199) ? 3 : 1;
                if (c == 174 || c == 172 || c == 173) return 3;
                if (c == 170 || c == 171) return 5;
                if (c == 167) return (d >= 90 && d <= 199) ? 4 : 2;
                if (c >= 164 && c <= 166) return 4;
            }
            if (a == 91 && b == 108)
            {
                if (c >= 4 && c <= 23) return 4;
                if (c >= 56 && c <= 59) return 5;
            }
            if (a == 185 && b == 76 && c == 151) return 4;
            return 2;
        }

        public static bool IsTelegramWssSupportedDc(int dcId)
        {
            return dcId == 2 || dcId == 4;
        }

        public static bool IsGoogleVideoIp(uint ipBe)
        {
            uint a = ipBe >> 24;
            uint b = (ipBe >> 16) & 0xFF;
            if (a == 74 && b == 125) return true;
            if (a == 209 && b == 85 && ((ipBe >> 8) & 0xFF) >= 128) return true;
            if (a == 173 && b == 194)
            {
                uint c = (ipBe >> 8) & 0xFF;
                return c < 220 || c > 223; // Exclude Google Frontend 173.194.220.0/22 (e.g., studio.youtube.com)
            }
            if (a == 87 && b == 245 && ((ipBe >> 8) & 0xFF) >= 192) return true;
            return false;
        }

        public static bool IsYoutubeMediaOrBlockedDnsSuppressHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            return IsGoogleVideoHost(host) ||
                   IsTargetBlockedDomain(host) ||
                   IsAsciiHostSuffix(host, "googleusercontent.com") ||
                   IsAsciiHostSuffix(host, "ytimg.com") ||
                   IsAsciiHostSuffix(host, "ggpht.com");
        }

        public static bool IsGoogleFrontendIp(uint ipBe)
        {
            uint a = ipBe >> 24;
            uint b = (ipBe >> 16) & 0xFF;
            if (a == 142 && (b == 250 || b == 251)) return true; // 142.250.0.0/15
            if (IsInPrefix(ipBe, 0x40E9A000u, 19)) return true;  // 64.233.160.0/19
            if (IsInPrefix(ipBe, 0xD83AC000u, 19)) return true;  // 216.58.192.0/19
            if (a == 172 && b == 217) return true;               // 172.217.0.0/16
            if (a == 192 && (b == 178 || b == 179)) return true; // 192.178.0.0/15
            return false;
        }

        public static bool IsAsciiHostSuffix(string host, string suffix)
        {
            if (string.IsNullOrEmpty(host) || string.IsNullOrEmpty(suffix)) return false;
            if (host.Equals(suffix, StringComparison.OrdinalIgnoreCase)) return true;
            return host.Length > suffix.Length &&
                   host[host.Length - suffix.Length - 1] == '.' &&
                   host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase);
        }

        public static bool IsUserExcludedDomain(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            string[] list = _customExclude;
            for (int i = 0; i < list.Length; i++)
                if (IsAsciiHostSuffix(host, list[i])) return true;
            return false;
        }

        public static bool IsUserBypassDomain(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            string[] list = _customBypass;
            for (int i = 0; i < list.Length; i++)
                if (IsAsciiHostSuffix(host, list[i])) return true;
            return false;
        }

        public static bool IsBypassDirectRuDomain(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            if (IsUserExcludedDomain(host)) return true;
            return IsAsciiHostSuffix(host, "ru") ||
                   IsAsciiHostSuffix(host, "su") ||
                   IsAsciiHostSuffix(host, "рф") ||
                   IsAsciiHostSuffix(host, "xn--p1ai") ||
                   IsAsciiHostSuffix(host, "localhost") ||
                   IsAsciiHostSuffix(host, "local") ||
                   IsAsciiHostSuffix(host, "lan") ||
                   IsAsciiHostSuffix(host, "home") ||
                   IsAsciiHostSuffix(host, "internal") ||
                   IsAsciiHostSuffix(host, "arpa") ||
                   IsAsciiHostSuffix(host, "mshome.net") ||
                   IsAsciiHostSuffix(host, "vk.com") ||
                   IsAsciiHostSuffix(host, "vk.me") ||
                   IsAsciiHostSuffix(host, "userapi.com") ||
                   IsAsciiHostSuffix(host, "vk-cdn.net") ||
                   IsAsciiHostSuffix(host, "yandex.net") ||
                   IsAsciiHostSuffix(host, "yandex.com") ||
                   IsAsciiHostSuffix(host, "yandex.ru") ||
                   IsAsciiHostSuffix(host, "ya.ru") ||
                   IsAsciiHostSuffix(host, "gosuslugi.ru") ||
                   IsAsciiHostSuffix(host, "sberbank.ru") ||
                   IsAsciiHostSuffix(host, "tbank.ru") ||
                   IsAsciiHostSuffix(host, "ozon.ru") ||
                   IsAsciiHostSuffix(host, "wildberries.ru") ||
                   IsAsciiHostSuffix(host, "avito.ru") ||
                   IsAsciiHostSuffix(host, "dzen.ru") ||
                   IsAsciiHostSuffix(host, "ok.ru") ||
                   IsAsciiHostSuffix(host, "rutube.ru");
        }

        public static bool IsAntiCheatDomain(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            return IsAsciiHostSuffix(host, "easyanticheat.net") ||
                   IsAsciiHostSuffix(host, "easy.ac") ||
                   IsAsciiHostSuffix(host, "eac-cdn.com") ||
                   IsAsciiHostSuffix(host, "eac-prod.on.epicgames.com") ||
                   IsAsciiHostSuffix(host, "battleye.com") ||
                   IsAsciiHostSuffix(host, "faceit.com") ||
                   IsAsciiHostSuffix(host, "vanguard.riotgames.com") ||
                   IsAsciiHostSuffix(host, "vgk.riotgames.com") ||
                   IsAsciiHostSuffix(host, "vgc.riotgames.com") ||
                   IsAsciiHostSuffix(host, "eaanticheat.com") ||
                   IsAsciiHostSuffix(host, "anticheatexpert.com") ||
                   IsAsciiHostSuffix(host, "byfron.com") ||
                   IsAsciiHostSuffix(host, "hyperion.roblox.com") ||
                   IsAsciiHostSuffix(host, "nprotect.com") ||
                   IsAsciiHostSuffix(host, "nprotect.net") ||
                   IsAsciiHostSuffix(host, "wellbia.com") ||
                   IsAsciiHostSuffix(host, "xigncode.com") ||
                   IsAsciiHostSuffix(host, "ricochet.callofduty.com") ||
                   IsAsciiHostSuffix(host, "evenbalance.com") ||
                   IsAsciiHostSuffix(host, "punkbuster.com") ||
                   IsAsciiHostSuffix(host, "denuvo.com") ||
                   IsAsciiHostSuffix(host, "irdeto.com");
        }

        public static bool IsPkiOrStrictHttpHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            string h = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (h.StartsWith("ocsp.", StringComparison.Ordinal) ||
                h.StartsWith("ocsp2.", StringComparison.Ordinal) ||
                h.StartsWith("crl.", StringComparison.Ordinal) ||
                h.StartsWith("crl3.", StringComparison.Ordinal) ||
                h.StartsWith("crl4.", StringComparison.Ordinal) ||
                h.StartsWith("crt.", StringComparison.Ordinal) ||
                h.StartsWith("aia.", StringComparison.Ordinal) ||
                h.IndexOf(".ocsp.", StringComparison.Ordinal) >= 0 ||
                h.IndexOf(".crl.", StringComparison.Ordinal) >= 0)
                return true;
            return IsAsciiHostSuffix(h, "o.lencr.org") ||
                   IsAsciiHostSuffix(h, "c.lencr.org") ||
                   IsAsciiHostSuffix(h, "pki.goog") ||
                   IsAsciiHostSuffix(h, "digicert.com") ||
                   IsAsciiHostSuffix(h, "sectigo.com") ||
                   IsAsciiHostSuffix(h, "globalsign.com") ||
                   IsAsciiHostSuffix(h, "amazontrust.com") ||
                   IsAsciiHostSuffix(h, "identrust.com") ||
                   IsAsciiHostSuffix(h, "msocsp.com");
        }

        private static readonly string[] PassthroughGameDomains =
        {
            "steampowered.com", "steamcommunity.com", "steamcontent.com", "steamstatic.com",
            "steamserver.net", "steamgames.com", "steam-chat.com", "steamusercontent.com",
            "valvesoftware.com", "csgo.com", "dota2.com", "deadlock.com",
            "epicgames.com", "epicgames.dev", "epicgames.net", "fortnite.com", "unrealengine.com",
            "riotgames.com", "riotcdn.net", "valorant.com", "playvalorant.com", "leagueoflegends.com", "pvp.net",
            "roblox.com", "rbxcdn.com", "rbxinfra.net", "rbx.com", "robloxlabs.com",
            "blizzard.com", "battle.net", "ea.com", "origin.com", "ubisoft.com", "ubi.com",
            "playstation.net", "playstation.com", "sonyentertainmentnetwork.com",
            "xboxlive.com", "xbox.com", "xboxservices.com", "gamepass.com",
            "minecraft.net", "mojang.com", "rockstargames.com", "bungie.net",
            "gaijin.net", "gaijinent.com", "wargaming.net", "worldoftanks.com", "warthunder.com",
            "hoyoverse.com", "hoyolab.com", "mihoyo.com", "kurogames.com",
            "activision.com", "callofduty.com", "callofduty.net", "demonware.net",
            "escapefromtarkov.com", "tarkov.com", "battlestategames.com",
            "facepunch.com", "respawn.com", "apexlegends.com", "bhvrdbd.com", "deadbydaylight.com",
            "krafton.com", "pubg.com", "supercell.com", "supercell.net",
            "photonengine.com", "photoncloud.com", "vivox.com", "playfab.com", "playfabapi.com",
            "hathora.dev", "multiplay.com", "edgegap.com", "parsec.app"
        };

        public static bool IsPassthroughGameDomain(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            for (int i = 0; i < PassthroughGameDomains.Length; i++)
                if (IsAsciiHostSuffix(host, PassthroughGameDomains[i])) return true;
            if (IsAsciiHostSuffix(host, "amazonaws.com") &&
                (host.StartsWith("gamelift.", StringComparison.OrdinalIgnoreCase) ||
                 host.IndexOf(".gamelift.", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 host.StartsWith("ec2.", StringComparison.OrdinalIgnoreCase) ||
                 host.IndexOf(".ec2.", StringComparison.OrdinalIgnoreCase) >= 0))
                return true;
            return false;
        }

        public static bool IsGoogleVideoHost(string host)
        {
            if (string.IsNullOrEmpty(host) || host.Length < 13) return false;
            char last = host[host.Length - 1];
            if (last != 'm' && last != 'M') return false;
            return IsAsciiHostSuffix(host, "googlevideo.com") ||
                   IsAsciiHostSuffix(host, "c.youtube.com");
        }

        public static bool IsTargetBlockedDomain(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            if (IsUserExcludedDomain(host)) return false;
            if (IsUserBypassDomain(host)) return true;
            if (IsAntiCheatDomain(host) || IsPkiOrStrictHttpHost(host)) return false;

            return IsAsciiHostSuffix(host, "youtube.com") ||
                   IsAsciiHostSuffix(host, "googlevideo.com") ||
                   IsAsciiHostSuffix(host, "ytimg.com") ||
                   IsAsciiHostSuffix(host, "ggpht.com") ||
                   IsAsciiHostSuffix(host, "youtu.be") ||
                   IsAsciiHostSuffix(host, "youtube-nocookie.com") ||
                   IsAsciiHostSuffix(host, "youtubeeducation.com") ||
                   IsAsciiHostSuffix(host, "youtubei.googleapis.com") ||
                   IsAsciiHostSuffix(host, "jnn-pa.googleapis.com") ||
                   IsAsciiHostSuffix(host, "yt3.googleusercontent.com") ||
                   IsAsciiHostSuffix(host, "roblox.com") ||
                   IsAsciiHostSuffix(host, "rbxcdn.com") ||
                   IsAsciiHostSuffix(host, "rbxinfra.net") ||
                   IsAsciiHostSuffix(host, "rbx.com") ||
                   IsAsciiHostSuffix(host, "robloxlabs.com") ||
                   IsAsciiHostSuffix(host, "workbuddy.ai") ||
                   IsAsciiHostSuffix(host, "discord.com") ||
                   IsAsciiHostSuffix(host, "discord.gg") ||
                   IsAsciiHostSuffix(host, "discord.media") ||
                   IsAsciiHostSuffix(host, "discordapp.com") ||
                   IsAsciiHostSuffix(host, "discordapp.net") ||
                   IsAsciiHostSuffix(host, "discordcdn.com") ||
                   IsAsciiHostSuffix(host, "soundcloud.com") ||
                   IsAsciiHostSuffix(host, "sndcdn.com") ||
                   IsAsciiHostSuffix(host, "soundcloud.cloud") ||
                   IsAsciiHostSuffix(host, "sc-static.net") ||
                   IsAsciiHostSuffix(host, "instagram.com") ||
                   IsAsciiHostSuffix(host, "cdninstagram.com") ||
                   IsAsciiHostSuffix(host, "facebook.com") ||
                   IsAsciiHostSuffix(host, "fbcdn.net") ||
                   IsAsciiHostSuffix(host, "meta.com") ||
                   IsAsciiHostSuffix(host, "x.com") ||
                   IsAsciiHostSuffix(host, "twitter.com") ||
                   IsAsciiHostSuffix(host, "twimg.com") ||
                   IsAsciiHostSuffix(host, "t.me") ||
                   IsAsciiHostSuffix(host, "telegram.org") ||
                   IsAsciiHostSuffix(host, "telesco.pe") ||
                   IsAsciiHostSuffix(host, "rutracker.org") ||
                   IsAsciiHostSuffix(host, "ntc.party") ||
                   IsAsciiHostSuffix(host, "openai.com") ||
                   IsAsciiHostSuffix(host, "chatgpt.com") ||
                   IsAsciiHostSuffix(host, "oaistatic.com") ||
                   IsAsciiHostSuffix(host, "oaiusercontent.com") ||
                   IsAsciiHostSuffix(host, "claude.ai") ||
                   IsAsciiHostSuffix(host, "anthropic.com") ||
                   IsAsciiHostSuffix(host, "twitch.tv") ||
                   IsAsciiHostSuffix(host, "ttvnw.net") ||
                   IsAsciiHostSuffix(host, "jtvnw.net") ||
                   IsAsciiHostSuffix(host, "spotify.com") ||
                   IsAsciiHostSuffix(host, "scdn.co") ||
                   IsAsciiHostSuffix(host, "spotifycdn.com") ||
                   IsAsciiHostSuffix(host, "netflix.com") ||
                   IsAsciiHostSuffix(host, "medium.com") ||
                   IsAsciiHostSuffix(host, "patreon.com") ||
                   IsAsciiHostSuffix(host, "signal.org") ||
                   IsAsciiHostSuffix(host, "viber.com") ||
                   IsAsciiHostSuffix(host, "whatsapp.com") ||
                   IsAsciiHostSuffix(host, "whatsapp.net") ||
                   IsAsciiHostSuffix(host, "vimeo.com") ||
                   IsAsciiHostSuffix(host, "linkedin.com") ||
                   IsAsciiHostSuffix(host, "proton.me") ||
                   IsAsciiHostSuffix(host, "protonmail.com") ||
                   IsAsciiHostSuffix(host, "archive.org") ||
                   IsAsciiHostSuffix(host, "canva.com") ||
                   IsAsciiHostSuffix(host, "notion.so") ||
                   IsAsciiHostSuffix(host, "figma.com");
        }

        public static bool IsLocalOrUserExcluded(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            if (_customExclude.Length > 0 && IsUserExcludedDomain(host)) return true;
            if (_customBypass.Length > 0 && IsUserBypassDomain(host)) return false;
            char last = host[host.Length - 1];
            if (last >= 'A' && last <= 'Z') last = (char)(last | 0x20);
            switch (last)
            {
                case 't':
                    return IsAsciiHostSuffix(host, "localhost") || IsAsciiHostSuffix(host, "mshome.net");
                case 'l':
                    return IsAsciiHostSuffix(host, "local") || IsAsciiHostSuffix(host, "internal");
                case 'n':
                    return IsAsciiHostSuffix(host, "lan");
                case 'e':
                    return IsAsciiHostSuffix(host, "home");
                case 'a':
                    return IsAsciiHostSuffix(host, "arpa");
                default:
                    return false;
            }
        }

        public static bool IsPureDomesticOrSkipForDesync(string host)
        {
            return IsLocalOrUserExcluded(host);
        }

        private static readonly string[] VpnOrProxyHostTokens =
        {
            "geohide", "urban-vpn", "urbanvpn", "bunnyvpn", "bunny-vpn", "clause.su", "1vpn", "browsec",
            "veepn", "planetvpn", "hotspotshield", "hidemy", "vpn-free", "resilix",
            "mangoproxy", "adguard-vpn", "nordvpn", "surfshark", "mullvad", "protonvpn"
        };

        public static bool IsVpnOrProxyInfrastructureHost(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            int len = host.Length;
            for (int i = 0; i < len; i++)
            {
                char raw = host[i];
                if (raw > 127)
                    return IsVpnOrProxyInfrastructureHostSlow(host);
                char c = (raw >= 'A' && raw <= 'Z') ? (char)(raw | 0x20) : raw;
                if (i + 3 >= len) continue;
                switch (c)
                {
                    case 'g':
                        if (MatchAsciiLowerAt(host, i, "geohide")) return true;
                        break;
                    case 'u':
                        if (MatchAsciiLowerAt(host, i, "urban-vpn") || MatchAsciiLowerAt(host, i, "urbanvpn")) return true;
                        break;
                    case 'b':
                        if (MatchAsciiLowerAt(host, i, "bunnyvpn") || MatchAsciiLowerAt(host, i, "bunny-vpn") || MatchAsciiLowerAt(host, i, "browsec")) return true;
                        break;
                    case 'c':
                        if (MatchAsciiLowerAt(host, i, "clause.su")) return true;
                        break;
                    case '1':
                        if (MatchAsciiLowerAt(host, i, "1vpn")) return true;
                        break;
                    case 'v':
                        if (MatchAsciiLowerAt(host, i, "veepn") || MatchAsciiLowerAt(host, i, "vpn-free")) return true;
                        break;
                    case 'p':
                        if (MatchAsciiLowerAt(host, i, "planetvpn") || MatchAsciiLowerAt(host, i, "protonvpn")) return true;
                        break;
                    case 'h':
                        if (MatchAsciiLowerAt(host, i, "hotspotshield") || MatchAsciiLowerAt(host, i, "hidemy")) return true;
                        break;
                    case 'r':
                        if (MatchAsciiLowerAt(host, i, "resilix")) return true;
                        break;
                    case 'm':
                        if (MatchAsciiLowerAt(host, i, "mangoproxy") || MatchAsciiLowerAt(host, i, "mullvad")) return true;
                        break;
                    case 'a':
                        if (MatchAsciiLowerAt(host, i, "adguard-vpn")) return true;
                        break;
                    case 'n':
                        if (MatchAsciiLowerAt(host, i, "nordvpn")) return true;
                        break;
                    case 's':
                        if (MatchAsciiLowerAt(host, i, "surfshark")) return true;
                        break;
                }
            }
            return false;
        }

        private static bool MatchAsciiLowerAt(string s, int start, string lowerTok)
        {
            int tLen = lowerTok.Length;
            if (start + tLen > s.Length) return false;
            for (int k = 1; k < tLen; k++)
            {
                char raw = s[start + k];
                char c = (raw >= 'A' && raw <= 'Z') ? (char)(raw | 0x20) : raw;
                if (c != lowerTok[k]) return false;
            }
            return true;
        }

        private static bool IsVpnOrProxyInfrastructureHostSlow(string host)
        {
            for (int i = 0; i < VpnOrProxyHostTokens.Length; i++)
            {
                if (host.IndexOf(VpnOrProxyHostTokens[i], StringComparison.OrdinalIgnoreCase) >= 0)
                    return true;
            }
            return false;
        }
    }

    /// <summary>
    /// Lock-free SOH-only byte[] pool (&lt; 85 KB per buffer, ZERO LOH allocations).
    /// Each bucket is strictly capped at 256 buffers so steady-state pooled RAM never grows unbounded.
    /// </summary>
    public static class ByteBufferPool
    {
        public const int Bucket4K = 4096;
        public const int Bucket32K = 32768;
        public const int Bucket64K = 65536;
        private const int MaxPerBucket = 256;

        private static readonly ConcurrentStack<byte[]> _stack4 = new ConcurrentStack<byte[]>();
        private static readonly ConcurrentStack<byte[]> _stack32 = new ConcurrentStack<byte[]>();
        private static readonly ConcurrentStack<byte[]> _stack64 = new ConcurrentStack<byte[]>();
        private static int _c4;
        private static int _c32;
        private static int _c64;

        public static byte[] Rent(int minSize)
        {
            byte[] buf;
            if (minSize <= Bucket4K)
            {
                if (_stack4.TryPop(out buf))
                {
                    Interlocked.Decrement(ref _c4);
                    return buf;
                }
                return new byte[Bucket4K];
            }
            if (minSize <= Bucket32K)
            {
                if (_stack32.TryPop(out buf))
                {
                    Interlocked.Decrement(ref _c32);
                    return buf;
                }
                return new byte[Bucket32K];
            }
            if (minSize <= Bucket64K)
            {
                if (_stack64.TryPop(out buf))
                {
                    Interlocked.Decrement(ref _c64);
                    return buf;
                }
                return new byte[Bucket64K];
            }
            return new byte[minSize];
        }

        public static void Return(byte[] buf)
        {
            if (buf == null) return;
            int len = buf.Length;
            if (len == Bucket4K)
            {
                if (Interlocked.Increment(ref _c4) <= MaxPerBucket)
                    _stack4.Push(buf);
                else
                    Interlocked.Decrement(ref _c4);
            }
            else if (len == Bucket32K)
            {
                if (Interlocked.Increment(ref _c32) <= MaxPerBucket)
                    _stack32.Push(buf);
                else
                    Interlocked.Decrement(ref _c32);
            }
            else if (len == Bucket64K)
            {
                if (Interlocked.Increment(ref _c64) <= MaxPerBucket)
                    _stack64.Push(buf);
                else
                    Interlocked.Decrement(ref _c64);
            }
        }
    }

    public static class RingLog
    {
        private const int MaxLines = 300;
        private static readonly object LockObj = new object();
        private static readonly Queue<string> Lines = new Queue<string>(MaxLines);
        public static Action<string> OnLine;

        public static void Info(string msg)
        {
            string entry = string.Format("[{0:HH:mm:ss}] {1}", DateTime.Now, msg);
            lock (LockObj)
            {
                if (Lines.Count >= MaxLines) Lines.Dequeue();
                Lines.Enqueue(entry);
            }
            var cb = OnLine;
            if (cb != null)
            {
                try { cb(entry); } catch { }
            }
        }

        public static void Clear()
        {
            lock (LockObj)
            {
                Lines.Clear();
            }
        }

        public static List<string> Snapshot()
        {
            lock (LockObj)
            {
                return new List<string>(Lines);
            }
        }

        public static void AppendStartupLog(string line)
        {
            try
            {
                string dir = System.IO.Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetPulse");
                System.IO.Directory.CreateDirectory(dir);
                string path = System.IO.Path.Combine(dir, "startup-v7.log");
                System.IO.File.AppendAllText(path,
                    string.Format("[{0:yyyy-MM-dd HH:mm:ss.fff}] {1}{2}", DateTime.Now, line, Environment.NewLine));
            }
            catch { }
        }
    }

    public static class JsonLite
    {
        public static string Escape(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            var sb = new StringBuilder(s.Length + 8);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                switch (c)
                {
                    case '\\': sb.Append("\\\\"); break;
                    case '"': sb.Append("\\\""); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20) sb.AppendFormat("\\u{0:x4}", (int)c);
                        else sb.Append(c);
                        break;
                }
            }
            return sb.ToString();
        }
    }
}
